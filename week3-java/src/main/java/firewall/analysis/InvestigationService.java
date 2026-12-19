package firewall.analysis;

import firewall.model.Finding;
import firewall.model.ParseResult;
import firewall.model.Rule;
import firewall.model.RuleRisk;

import java.util.*;

/** Read-only investigation of individual rules in one parsed snapshot. */
public final class InvestigationService {

    private final ParseResult parsed;
    private final List<RuleIdentity.Entry> entries;
    private final List<Finding> findings;
    private final List<RuleRisk> assessments;
    private final Map<Integer, RuleRisk> risksByLine;
    private final RiskScorer scorer;

    public enum Position { BEFORE, AFTER }

    public enum MatchRelationship {
        EQUIVALENT,
        COVERS_SELECTED,
        COVERED_BY_SELECTED,
        POSSIBLE_OVERLAP,
        UNASSESSED
    }

    public enum ActionRelationship {
        SAME_ACTION,
        OPPOSING_DECISIONS,
        DIFFERENT_ACTION
    }

    public record RelatedRule(
            RuleIdentity.Entry entry,
            Position position,
            MatchRelationship matchRelationship,
            ActionRelationship actionRelationship,
            List<Finding.Kind> linkedFindings) {

        public RelatedRule {
            linkedFindings = List.copyOf(linkedFindings);
        }
    }

    public record Investigation(
            RuleIdentity.Entry selected,
            RuleRisk risk,
            String defaultPolicy,
            List<RuleIdentity.Entry> chainRules,
            List<RelatedRule> relatedRules,
            List<Finding> findings,
            List<ParseResult.SkippedLine> skipped) {

        public Investigation {
            chainRules = List.copyOf(chainRules);
            relatedRules = List.copyOf(relatedRules);
            findings = List.copyOf(findings);
            skipped = List.copyOf(skipped);
        }
    }

    //* Example: new InvestigationService(AnalysisConfig.defaults(), snapshot.parsed()).
    // Analyze once so selecting another rule does not repeat the full analysis.
    public InvestigationService(AnalysisConfig config, ParseResult parsed) {
        this.parsed = Objects.requireNonNull(parsed);
        this.scorer = new RiskScorer(config);
        this.entries = RuleIdentity.index(parsed.rules());
        this.findings = new FirewallAnalyzer(config).analyze(parsed);
        this.assessments = scorer.score(parsed, findings);

        Map<Integer, RuleRisk> map = new HashMap<>();
        for (RuleRisk risk : assessments) {
            map.put(risk.lineNumber(), risk);
        }
        this.risksByLine = Map.copyOf(map);
    }

    //* Example: rules() lists every parsed rule's assessment in file order.
    public List<RuleRisk> rules() {
        return assessments;
    }

    //* Example: rankedRules() puts the highest assessed scores first.
    public List<RuleRisk> rankedRules() {
        return scorer.rank(assessments);
    }

    //* Example: investigate(33) returns the context for the rule on file line 33.
    public Investigation investigate(int lineNumber) {
        RuleIdentity.Entry selected = entries.stream()
                .filter(e -> e.rule().getLineNumber() == lineNumber)
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException(
                        "No parsed rule on line " + lineNumber));

        Rule rule = selected.rule();
        List<RuleIdentity.Entry> chain = entries.stream()
                .filter(e -> RuleMatcher.sameScope(rule, e.rule()))
                .toList();

        // Both affected and related roles are useful for investigation.
        List<Finding> involving = findings.stream()
                .filter(f -> f.involves(lineNumber))
                .toList();

        List<RelatedRule> related = new ArrayList<>();

        for (RuleIdentity.Entry other : chain) {
            if (other.rule().getLineNumber() == lineNumber) continue;

            MatchRelationship relationship = matchRelationship(rule, other.rule());

            // null represents disjoint supported matching conditions.
            if (relationship == null) continue;

            int otherLine = other.rule().getLineNumber();

            Position position = other.chainPosition() < selected.chainPosition()
                    ? Position.BEFORE : Position.AFTER;

            List<Finding.Kind> linked = involving.stream()
                    .filter(f -> f.involves(otherLine))
                    .map(Finding::kind)
                    .distinct()
                    .sorted()
                    .toList();

            related.add(new RelatedRule(other, position, relationship,
                    actionRelationship(rule, other.rule()), linked));
        }

        return new Investigation(selected, risksByLine.get(lineNumber),
                parsed.policies().get(rule.getScope()), chain, related,
                involving, parsed.skipped());
    }

    //* Example: investigate("fingerprint:2") selects the second identical occurrence.
    public Investigation investigate(String id) {
        RuleIdentity.Entry selected = entries.stream()
                .filter(e -> e.id().equals(id))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unknown rule ID: " + id));

        return investigate(selected.rule().getLineNumber());
    }

    //* Example: if the other rule permits a /24 and the selected rule a host
    // within it (with otherwise equivalent conditions), the other covers selected.
    private static MatchRelationship matchRelationship(Rule selected, Rule other) {
        if (!RuleMatcher.isSupported(selected) || !RuleMatcher.isSupported(other)) {
            return MatchRelationship.UNASSESSED;
        }

        if (!RuleMatcher.possiblyOverlaps(selected, other)) {
            return null;
        }

        boolean otherCovers = RuleMatcher.covers(other, selected);
        boolean selectedCovers = RuleMatcher.covers(selected, other);

        if (otherCovers && selectedCovers) return MatchRelationship.EQUIVALENT;
        if (otherCovers) return MatchRelationship.COVERS_SELECTED;
        if (selectedCovers) return MatchRelationship.COVERED_BY_SELECTED;

        return MatchRelationship.POSSIBLE_OVERLAP;
    }

    //* Example: ACCEPT vs DROP -> OPPOSING_DECISIONS; DROP vs REJECT -> DIFFERENT_ACTION.
    private static ActionRelationship actionRelationship(Rule selected, Rule other) {
        if (RuleMatcher.sameAction(selected, other)) {
            return ActionRelationship.SAME_ACTION;
        }

        if (selected.isFilteringDecision() && other.isFilteringDecision()
                && selected.getTarget().equals("ACCEPT")
                != other.getTarget().equals("ACCEPT")) {
            return ActionRelationship.OPPOSING_DECISIONS;
        }

        return ActionRelationship.DIFFERENT_ACTION;
    }

    //* Example: describe(investigate(33)) returns a readable investigation report.
    public static String describe(Investigation report) {
        RuleIdentity.Entry selected = report.selected();
        Rule rule = selected.rule();
        StringBuilder out = new StringBuilder();

        out.append("INVESTIGATION: LINE ").append(rule.getLineNumber()).append('\n')
                .append("Rule: ").append(rule.getRaw()).append('\n')
                .append("Scope: ").append(rule.getScope()).append('\n')
                .append("Parsed chain position: ").append(selected.chainPosition()).append('\n')
                .append("Rule ID: ").append(selected.id()).append('\n')
                .append("Default policy: ")
                .append(report.defaultPolicy() == null ? "UNKNOWN" : report.defaultPolicy())
                .append("\n\nRISK ASSESSMENT\n").append(report.risk()).append('\n');

        if (!report.risk().inScope()) {
            out.append("Warning: this rule is outside the supported assessment scope.\n");
        }

        if (!report.skipped().isEmpty()) {
            out.append("Warning: input is incomplete; skipped lines may change behavior.\n");
        }

        out.append("Coverage and overlap refer to written conditions, not proven live access.\n");

        out.append("\nINVOLVING FINDINGS\n");
        if (report.findings().isEmpty()) out.append("No detected findings involving this rule.\n");

        for (Finding finding : report.findings()) {
            out.append(finding.affects(rule.getLineNumber())
                    ? "[AFFECTED]\n" : "[RELATED EVIDENCE ONLY]\n");
            out.append(finding).append("\n\n");
        }

        out.append("\nRELATED RULES\n");
        if (report.relatedRules().isEmpty()) out.append("No related rules found.\n");

        for (RelatedRule related : report.relatedRules()) {
            out.append("Line ").append(related.entry().rule().getLineNumber())
                    .append(" | ").append(related.position())
                    .append(" | ").append(related.matchRelationship())
                    .append(" | ").append(related.actionRelationship())
                    .append(" | Linked findings: ").append(related.linkedFindings())
                    .append('\n');
        }

        out.append("\nFULL PARSED CHAIN (").append(rule.getScope()).append(")\n");
        for (var entry : report.chainRules()) {
            out.append(entry.id().equals(selected.id()) ? "* " : "  ")
                    .append("Line ").append(entry.rule().getLineNumber())
                    .append(": ").append(entry.rule().getRaw()).append('\n');
        }

        if (!report.skipped().isEmpty()) {
            out.append("\nSKIPPED INPUT (ALL SCOPES)\n");
            for (var skipped : report.skipped()) {
                out.append("Line ").append(skipped.lineNumber())
                        .append(": ").append(skipped.raw())
                        .append(" | Reason: ").append(skipped.reason()).append('\n');
            }
        }

        return out.toString();
    }
}
