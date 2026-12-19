package firewall.analysis;

import firewall.model.Finding;
import firewall.model.Finding.Kind;
import firewall.model.ParseResult;
import firewall.model.Rule;
import firewall.model.RuleRisk;

import java.util.*;

/**
 * Calculates transparent, configurable rule-review scores.
 * Scores are prioritization heuristics, not probabilities of exploitation.
 */
public final class RiskScorer {

    private static final List<Kind> EXPOSURE_KINDS = List.of(
            Kind.UNRESTRICTED_ACCEPT, Kind.RISKY_PORT,
            Kind.BROAD_SOURCE, Kind.BROAD_PORTS, Kind.BROAD_PROTOCOL
    );

    private final AnalysisConfig config;

    //* Example: new RiskScorer(AnalysisConfig.defaults()).
    public RiskScorer(AnalysisConfig config) {
        this.config = Objects.requireNonNull(config, "Configuration is required");
    }

    //* Example: parse a rules file, then score each parsed rule in file order.
    public List<RuleRisk> score(ParseResult parsed) {
        Objects.requireNonNull(parsed, "Parsed rules are required");
        List<Finding> findings = new FirewallAnalyzer(config).analyze(parsed);
        return score(parsed, findings);
    }

    //* Example: score(parsed, findings) reuses an already computed analysis.
    public List<RuleRisk> score(ParseResult parsed, List<Finding> findings) {
        Objects.requireNonNull(parsed, "Parsed rules are required");
        Objects.requireNonNull(findings, "Findings are required");

        List<Rule> rules = parsed.rules().stream()
                .sorted(Comparator.comparingInt(Rule::getLineNumber))
                .toList();

        Map<Integer, Rule> ruleByLine = new HashMap<>();
        for (Rule rule : rules) {
            if (ruleByLine.putIfAbsent(rule.getLineNumber(), rule) != null) {
                throw new IllegalArgumentException("Duplicate rule line number");
            }
        }

        boolean complete = parsed.skipped().isEmpty();
        Map<Integer, List<Finding>> findingsByLine = new HashMap<>();

        // Only affected lines receive findings for scoring.
        // Related lines remain available as investigation context.
        for (Finding finding : findings) {
            if (finding == null) {
                throw new IllegalArgumentException("Null finding");
            }
            if (!ruleByLine.keySet().containsAll(finding.allLines())) {
                throw new IllegalArgumentException("Finding refers to an unknown rule line");
            }
            if (!complete && (finding.kind() == Kind.SHADOWED
                    || finding.kind() == Kind.POLICY_REDUNDANT)) {
                throw new IllegalArgumentException(
                        "Definitive ordering findings require complete input");
            }

            for (Integer line : finding.affectedLines()) {
                if (!RuleMatcher.isSupported(ruleByLine.get(line))) {
                    throw new IllegalArgumentException("Finding affects an unsupported rule");
                }
                findingsByLine.computeIfAbsent(line, key -> new ArrayList<>())
                        .add(finding);
            }
        }

        List<RuleRisk> result = new ArrayList<>();
        for (Rule rule : rules) {
            if (!RuleMatcher.isSupported(rule)) {
                result.add(RuleRisk.notAssessed(rule, complete));
            } else {
                List<Finding> affected = findingsByLine.getOrDefault(
                        rule.getLineNumber(), List.of());
                result.add(scoreRule(rule, affected, complete));
            }
        }

        return List.copyOf(result);
    }

    //* Example: broad_source=25 plus broad_ports=25 gives 50, MEDIUM.
    private RuleRisk scoreRule(Rule rule, List<Finding> findings,
                               boolean complete) {

        Map<Kind, Double> weights = new EnumMap<>(Kind.class);
        boolean shadowed = false;

        for (Finding finding : findings) {
            Kind kind = finding.kind();

            if (kind == Kind.SHADOWED) shadowed = true;

            // Store each qualifying category only once, even when several
            // separate findings of that category affect the same rule.
            if (isScorable(finding)) {
                weights.putIfAbsent(kind, (double) config.weight(kind.key()));
            }
        }

        suppressOverlappingExposure(weights);

        if (shadowed) {
            applyLatentMultiplier(weights);

            // One highest contribution for overlapping ordering findings.
            keepLargest(weights,
                    List.of(Kind.SHADOWED, Kind.CONFLICT, Kind.DUPLICATE));
        }

        Map<String, Double> components = new TreeMap<>();
        weights.forEach((kind, weight) -> components.put(kind.key(), weight));

        double total = components.values().stream()
                .mapToDouble(Double::doubleValue).sum();
        double score = Math.round(Math.min(100.0, total) * 100.0) / 100.0;

        return new RuleRisk(rule, findings, components, score,
                config.riskLevel(score), true, complete);
    }

    //* Example: CONFLICT with overlap=equivalent is scored; overlap=possible is not.
    // Potential overlaps remain in the findings and can still be investigated.
    private boolean isScorable(Finding finding) {
        return finding.kind() != Kind.CONFLICT
                || "equivalent".equals(finding.criteria().get("overlap"));
    }

    //* Example: unrestricted_accept=60 replaces broad_source and broad_protocol.
    private void suppressOverlappingExposure(Map<Kind, Double> weights) {
        if (weights.containsKey(Kind.UNRESTRICTED_ACCEPT)) {
            for (Kind kind : EXPOSURE_KINDS) {
                if (kind != Kind.UNRESTRICTED_ACCEPT) weights.remove(kind);
            }
        } else {
            // The risky-port criterion already requires unrestricted sources.
            keepLargest(weights, List.of(Kind.RISKY_PORT, Kind.BROAD_SOURCE));
        }
    }

    //* Example: risky_port=40 becomes 10 with the default multiplier of 0.25.
    private void applyLatentMultiplier(Map<Kind, Double> weights) {
        for (Kind kind : EXPOSURE_KINDS) {
            if (weights.containsKey(kind)) {
                weights.put(kind, weights.get(kind) * config.latentMultiplier());
            }
        }
    }

    //* Example: shadowed=20, conflict=30, duplicate=10 -> keep conflict=30.
    // In case of a tie, prefer the first category in the supplied list.
    private void keepLargest(Map<Kind, Double> weights, List<Kind> family) {
        Kind largest = null;

        for (Kind kind : family) {
            if (weights.containsKey(kind)
                    && (largest == null || weights.get(kind) > weights.get(largest))) {
                largest = kind;
            }
        }

        for (Kind kind : family) {
            if (kind != largest) weights.remove(kind);
        }
    }

    //* Example: scores 75, 25 and 50 become 75, 50, 25.
    // Ties use original line numbers; unassessed rules are placed last.
    public List<RuleRisk> rank(List<RuleRisk> assessments) {
        Objects.requireNonNull(assessments, "Assessments are required");

        return assessments.stream()
                .sorted(Comparator.comparing((RuleRisk risk) -> !risk.inScope())
                        .thenComparing(Comparator.comparingDouble(RuleRisk::score).reversed())
                        .thenComparingInt(RuleRisk::lineNumber))
                .toList();
    }
}
