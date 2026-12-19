package firewall.model;

import java.util.*;

/**
 * Immutable assessment of one rule. RiskScorer supplies the calculated score.
 * A zero score is not proof that a rule is safe.
 */
public record RuleRisk(
        Rule rule,
        List<Finding> findings,
        Map<String, Double> scoreComponents,
        double score,
        String riskLevel,
        boolean inScope,
        boolean analysisComplete
) {

    private static final Set<String> LEVELS =
            Set.of("NONE", "LOW", "MEDIUM", "HIGH");

    //* Example: broad_source=25 and broad_ports=25 produce score 50, MEDIUM.
    public RuleRisk {
        if (rule == null || findings == null || scoreComponents == null
                || riskLevel == null) {
            throw new IllegalArgumentException("Missing risk assessment data");
        }

        if (!Double.isFinite(score) || score < 0 || score > 100) {
            throw new IllegalArgumentException("Risk score must be in 0..100");
        }

        Set<String> findingKeys = new HashSet<>();

        for (Finding finding : findings) {
            if (finding == null || !finding.affects(rule.getLineNumber())) {
                throw new IllegalArgumentException(
                        "Every finding must affect the assessed rule");
            }

            findingKeys.add(finding.kind().key());
        }

        Map<String, Double> copied = new TreeMap<>();

        for (Map.Entry<String, Double> entry : scoreComponents.entrySet()) {
            String key = entry.getKey();
            Double value = entry.getValue();

            if (!findingKeys.contains(key)) {
                throw new IllegalArgumentException(
                        "Score component has no matching finding: " + key);
            }

            if (value == null || !Double.isFinite(value)
                    || value < 0 || value > 100) {
                throw new IllegalArgumentException("Invalid score contribution");
            }

            copied.put(key, value);
        }

        // Consistency check; RiskScorer performs the scoring policy.
        double total = copied.values().stream()
                .mapToDouble(Double::doubleValue).sum();
        double expected = Math.round(Math.min(100.0, total) * 100.0) / 100.0;

        if (Math.abs(score - expected) > 1e-9) {
            throw new IllegalArgumentException(
                    "Score does not match the capped and rounded contributions");
        }

        if (inScope) {
            if (!LEVELS.contains(riskLevel)
                    || ((score == 0) != riskLevel.equals("NONE"))) {
                throw new IllegalArgumentException("Invalid risk classification");
            }
        } else {
            if (!findings.isEmpty() || !copied.isEmpty()
                    || score != 0 || !riskLevel.equals("NOT_ASSESSED")) {
                throw new IllegalArgumentException(
                        "An unsupported rule must be marked NOT_ASSESSED");
            }
        }

        findings = List.copyOf(findings);
        scoreComponents = Collections.unmodifiableMap(copied);
    }

    //* Example: a rule from the nat table is labeled NOT_ASSESSED, not safe.
    public static RuleRisk notAssessed(Rule rule, boolean analysisComplete) {
        return new RuleRisk(rule, List.of(), Map.of(), 0.0,
                "NOT_ASSESSED", false, analysisComplete);
    }

    //* Example: if the rule appeared on line 33, returns 33.
    public int lineNumber() {
        return rule.getLineNumber();
    }

    //* Example: broad_source is present -> true.
    public boolean hasFinding(Finding.Kind kind) {
        return findings.stream().anyMatch(f -> f.kind() == kind);
    }

    //* Example: a rule with a SHADOWED finding returns true.
    public boolean shadowed() {
        return hasFinding(Finding.Kind.SHADOWED);
    }

    //* Example: 60 + 40 + 25 returns 125 before the cap is applied.
    public double rawScore() {
        return scoreComponents.values().stream()
                .mapToDouble(Double::doubleValue).sum();
    }

    //* Example: contribution(BROAD_SOURCE) returns 25.0, or 0 if not counted.
    public double contribution(Finding.Kind kind) {
        return scoreComponents.getOrDefault(kind.key(), 0.0);
    }

    //* Example: a supported rule without a proven shadow -> "UNVERIFIED".
    public String reachability() {
        if (!inScope) return "NOT_ASSESSED";
        return shadowed() ? "SHADOWED" : "UNVERIFIED";
    }

    //* Example: prints the rule line, final score and contributing categories.
    @Override
    public String toString() {
        String displayScore = inScope
                ? String.valueOf(score) + "/100" : "not assessed";
        return "Line " + lineNumber() + ": " + rule.getRaw()
                + "\nRisk: " + displayScore + " (" + riskLevel + ")"
                + "\nScore components: " + scoreComponents
                + "\nFindings: " + findings.size()
                + "\nReachability: " + reachability()
                + "\nInput complete: " + analysisComplete;
    }
}
