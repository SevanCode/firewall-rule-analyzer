package firewall.analysis;

import firewall.model.Finding;
import firewall.model.Finding.Kind;
import firewall.model.ParseResult;
import firewall.model.Rule;

import java.util.*;

/**
 * Proposes a read-only, greedy cleanup plan for supported filtering rules.
 * Each removal is simulated and the remaining rules are analyzed again.
 */
public final class CleanupPlanner {

    private final FirewallAnalyzer analyzer;

    // Declaration order defines the proposed review priority.
    public enum Reason {
        DUPLICATE,
        SAME_ACTION_SHADOW,
        POLICY_REDUNDANT
    }

    public record RemovalStep(
            int step,
            RuleIdentity.Entry rule,
            Reason reason,
            Integer witnessLine,
            String defaultPolicy,
            Finding evidence) {}

    public record Group(
            String scope,
            RuleIdentity.Entry retainedRule,
            String defaultPolicy,
            List<RemovalStep> removals) {

        public Group {
            removals = List.copyOf(removals);
        }
    }

    public record ReviewItem(
            RuleIdentity.Entry rule,
            List<Finding> findings) {

        public ReviewItem {
            findings = List.copyOf(findings);
        }
    }

    public record Plan(
            int originalRuleCount,
            List<RemovalStep> steps,
            List<Group> groups,
            List<RuleIdentity.Entry> retainedRules,
            List<ReviewItem> manualReview,
            List<String> warnings) {

        public Plan {
            steps = List.copyOf(steps);
            groups = List.copyOf(groups);
            retainedRules = List.copyOf(retainedRules);
            manualReview = List.copyOf(manualReview);
            warnings = List.copyOf(warnings);
        }

        //* Example: 8 original rules, 3 proposals -> 5 projected remaining.
        public int projectedRuleCount() {
            return retainedRules.size();
        }
    }

    private record Candidate(
            Rule rule, Reason reason, Integer witnessLine,
            String defaultPolicy, Finding evidence) {}

    private record Anchor(
            String scope, Integer retainedLine, String defaultPolicy) {}

    //* Example: new CleanupPlanner(AnalysisConfig.defaults()).
    public CleanupPlanner(AnalysisConfig config) {
        this.analyzer = new FirewallAnalyzer(config);
    }

    //* Example: three identical ACCEPT rules -> propose later two copies.
    public Plan plan(ParseResult parsed) {
        Objects.requireNonNull(parsed, "Parsed rules are required");

        List<RuleIdentity.Entry> original = RuleIdentity.index(parsed.rules());
        Map<Integer, RuleIdentity.Entry> originalByLine = new LinkedHashMap<>();

        for (var entry : original) {
            originalByLine.put(entry.rule().getLineNumber(), entry);
        }

        List<Rule> working = new ArrayList<>(
                original.stream().map(RuleIdentity.Entry::rule).toList());

        List<String> warnings = new ArrayList<>();
        warnings.add("Review only: verify intended policy, rule counters and logging before making changes.");
        warnings.add("Greedy plan for supported filtering decisions; not a proof of globally minimal rules or live equivalence.");

        if (!parsed.skipped().isEmpty()) {
            warnings.add("Incomplete input (" + parsed.skipped().size()
                    + " skipped lines): no removals are proposed.");
        }

        long unsupported = working.stream()
                .filter(r -> !RuleMatcher.isSupported(r)).count();

        if (unsupported > 0) {
            warnings.add(unsupported + " parsed rules are outside the supported scope and will be retained.");
        }

        List<RemovalStep> steps = new ArrayList<>();
        List<Finding> findings = analyzer.analyze(parsed);

        // Never propose a removal from an incomplete export.
        if (parsed.skipped().isEmpty()) {
            while (true) {
                Candidate candidate = selectCandidate(working, findings);

                if (candidate == null) break;

                int line = candidate.rule().getLineNumber();

                steps.add(new RemovalStep(
                        steps.size() + 1, originalByLine.get(line),
                        candidate.reason(), candidate.witnessLine(),
                        candidate.defaultPolicy(), candidate.evidence()));

                // Only modify the in-memory list, never the original export.
                working.removeIf(r -> r.getLineNumber() == line);

                // Preserve original line numbers and policies for the audit trail.
                findings = analyzer.analyze(
                        new ParseResult(working, parsed.policies(), List.of()));
            }
        }

        List<RuleIdentity.Entry> retained = working.stream()
                .map(r -> originalByLine.get(r.getLineNumber())).toList();

        return new Plan(original.size(), steps, groupSteps(steps, originalByLine),
                retained, reviewItems(working, findings, originalByLine), warnings);
    }

    //* Example: prefer a proven duplicate over a default-policy redundancy.
    private static Candidate selectCandidate(
            List<Rule> working, List<Finding> findings) {

        Map<Integer, Rule> byLine = new HashMap<>();
        for (Rule rule : working) byLine.put(rule.getLineNumber(), rule);

        List<Candidate> candidates = new ArrayList<>();

        for (Finding finding : findings) {
            if (finding.kind() != Kind.SHADOWED
                    && finding.kind() != Kind.POLICY_REDUNDANT) {
                continue;
            }

            for (int line : finding.affectedLines()) {
                Rule rule = byLine.get(line);

                if (rule == null || !RuleMatcher.isSupported(rule)
                        || !rule.isFilteringDecision()) {
                    continue;
                }

                if (finding.kind() == Kind.SHADOWED
                        && finding.relatedLines().size() == 1) {

                    int witnessLine = finding.relatedLines().getFirst();
                    Rule witness = byLine.get(witnessLine);

                    // An opposite-action shadow is for manual investigation.
                    if (witness == null || witnessLine >= line
                            || !witness.isFilteringDecision()
                            || !RuleMatcher.sameAction(witness, rule)
                            || !RuleMatcher.covers(witness, rule)) {
                        continue;
                    }

                    Reason reason = RuleMatcher.sameMatch(witness, rule)
                            ? Reason.DUPLICATE : Reason.SAME_ACTION_SHADOW;

                    candidates.add(new Candidate(rule, reason, witnessLine,
                            null, finding));

                } else if (finding.kind() == Kind.POLICY_REDUNDANT) {
                    candidates.add(new Candidate(rule, Reason.POLICY_REDUNDANT,
                            null, finding.criteria().get("default_policy"), finding));
                }
            }
        }

        // Same category: review later original lines first.
        return candidates.stream()
                .min(Comparator.comparing(Candidate::reason)
                        .thenComparing(Comparator.comparingInt(
                                (Candidate c) -> c.rule().getLineNumber()).reversed()))
                .orElse(null);
    }

    //* Example: copies of line 10 become one group anchored to retained line 10.
    private static List<Group> groupSteps(
            List<RemovalStep> steps,
            Map<Integer, RuleIdentity.Entry> originalByLine) {

        Map<Integer, RemovalStep> removedByLine = new HashMap<>();

        for (RemovalStep step : steps) {
            removedByLine.put(step.rule().rule().getLineNumber(), step);
        }

        Map<Anchor, List<RemovalStep>> grouped = new LinkedHashMap<>();

        for (RemovalStep step : steps) {
            Anchor anchor = finalAnchor(step, removedByLine);
            grouped.computeIfAbsent(anchor, key -> new ArrayList<>()).add(step);
        }

        List<Group> groups = new ArrayList<>();

        for (var entry : grouped.entrySet()) {
            Anchor anchor = entry.getKey();
            RuleIdentity.Entry retained = anchor.retainedLine() == null
                    ? null : originalByLine.get(anchor.retainedLine());

            groups.add(new Group(anchor.scope(), retained,
                    anchor.defaultPolicy(), entry.getValue()));
        }

        return List.copyOf(groups);
    }

    //* Example: C depends on B, B is removed using A -> final anchor A.
    private static Anchor finalAnchor(
            RemovalStep step, Map<Integer, RemovalStep> removedByLine) {

        String scope = step.rule().rule().getScope();
        RemovalStep current = step;

        // Every witness is earlier than its dependent rule, so no cycle exists.
        while (current.witnessLine() != null) {
            int witness = current.witnessLine();
            RemovalStep next = removedByLine.get(witness);

            if (next == null) return new Anchor(scope, witness, null);

            current = next;
        }

        return new Anchor(scope, null, current.defaultPolicy());
    }

    //* Example: a remaining ACCEPT shadowed by DROP becomes a manual review item.
    private static List<ReviewItem> reviewItems(
            List<Rule> working, List<Finding> findings,
            Map<Integer, RuleIdentity.Entry> originalByLine) {

        Set<Kind> structural = EnumSet.of(
                Kind.DUPLICATE, Kind.SHADOWED, Kind.CONFLICT, Kind.PARTIAL_CONFLICT, Kind.POLICY_REDUNDANT);

        List<ReviewItem> result = new ArrayList<>();

        for (Rule rule : working) {
            int line = rule.getLineNumber();
            List<Finding> affected = findings.stream()
                    .filter(f -> structural.contains(f.kind()) && f.affects(line))
                    .toList();

            if (!affected.isEmpty()) {
                result.add(new ReviewItem(originalByLine.get(line), affected));
            }
        }

        return List.copyOf(result);
    }

    //* Example: describe(plan(parsed)) prints the proposed order and groups.
    public static String describe(Plan plan) {
        StringBuilder out = new StringBuilder("CLEANUP PLAN (REVIEW ONLY)\n");

        out.append("Original rules: ").append(plan.originalRuleCount()).append('\n')
                .append("Proposed removals: ").append(plan.steps().size()).append('\n')
                .append("Projected remaining: ").append(plan.projectedRuleCount()).append('\n');

        out.append("\nRECOMMENDED REVIEW ORDER\n");

        for (RemovalStep step : plan.steps()) {
            out.append("Step ").append(step.step()).append(": original line ")
                    .append(step.rule().rule().getLineNumber()).append(" | ")
                    .append(step.reason()).append('\n')
                    .append("  ").append(step.rule().rule().getRaw()).append('\n')
                    .append("  Evidence: ");

            if (step.witnessLine() != null) {
                out.append("earlier original line ").append(step.witnessLine());
            } else {
                out.append("default policy ").append(step.defaultPolicy());
            }

            out.append("\n  ").append(step.evidence().explanation()).append('\n');
        }

        out.append("\nGROUPS (FINAL RETAINED ANCHORS)\n");

        for (Group group : plan.groups()) {
            out.append(group.scope()).append(" | ");

            if (group.retainedRule() != null) {
                out.append("retain original line ")
                        .append(group.retainedRule().rule().getLineNumber());
            } else {
                out.append("retain default policy ").append(group.defaultPolicy());
            }

            out.append(" | proposed lines ")
                    .append(group.removals().stream()
                            .map(r -> r.rule().rule().getLineNumber()).toList())
                    .append('\n');
        }

        out.append("\nMANUAL REVIEW (REMAINING STRUCTURAL FINDINGS)\n");

        for (ReviewItem item : plan.manualReview()) {
            out.append("Line ").append(item.rule().rule().getLineNumber())
                    .append(": ").append(item.findings().stream()
                            .map(Finding::kind).distinct().toList()).append('\n');

            for (Finding finding : item.findings()) {
                out.append("  ").append(finding.explanation()).append('\n');
            }
        }

        out.append("\nWARNINGS\n");
        for (String warning : plan.warnings()) out.append("- ").append(warning).append('\n');

        return out.toString();
    }
}
