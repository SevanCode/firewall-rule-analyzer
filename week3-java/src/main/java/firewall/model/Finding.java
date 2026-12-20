package firewall.model;

import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * One security finding in a single firewall export.
 * Stores evidence and explanations; does not detect problems or calculate risk.
 */
public record Finding(
        Kind kind,
        List<Integer> affectedLines,
        List<Integer> relatedLines,
        String title,
        String explanation,
        Map<String, String> criteria,
        String recommendation
) {

    // The names map directly to the categories in AnalysisConfig.
    public enum Kind {
        RISKY_PORT,
        DUPLICATE,
        CONFLICT,
        PARTIAL_CONFLICT,
        SHADOWED,
        BROAD_SOURCE,
        BROAD_PORTS,
        BROAD_PROTOCOL,
        UNRESTRICTED_ACCEPT,
        POLICY_REDUNDANT;

        //* Example: Kind.RISKY_PORT.key() returns "risky_port".
        public String key() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    //* Example: a SHADOWED finding may affect line 2 and relate to line 1.
    public Finding {
        if (kind == null) {
            throw new IllegalArgumentException("Finding kind is required");
        }

        affectedLines = normalizeLines(affectedLines);
        relatedLines = normalizeLines(relatedLines);

        if (affectedLines.isEmpty()) {
            throw new IllegalArgumentException("At least one affected line is required");
        }

        if (!Collections.disjoint(affectedLines, relatedLines)) {
            throw new IllegalArgumentException(
                    "A line cannot be both affected and related");
        }

        title = requireText(title, "Title");
        explanation = requireText(explanation, "Explanation");
        recommendation = requireText(recommendation, "Recommendation");
        criteria = normalizeCriteria(criteria);
    }

    //* Example: [8, 5, 5] becomes the immutable list [5, 8].
    private static List<Integer> normalizeLines(List<Integer> lines) {
        if (lines == null) {
            throw new IllegalArgumentException("Line list is required");
        }

        TreeSet<Integer> unique = new TreeSet<>();

        for (Integer line : lines) {
            if (line == null || line < 1) {
                throw new IllegalArgumentException("Line numbers must be positive");
            }
            unique.add(line);
        }

        return List.copyOf(unique);
    }

    //* Example: requireText("  Shadowed rule  ", "Title") returns "Shadowed rule".
    private static String requireText(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " is required");
        }

        return value.strip();
    }

    //* Example: {"coverage": "complete"} becomes an immutable map.
    private static Map<String, String> normalizeCriteria(Map<String, String> input) {
        if (input == null || input.isEmpty()) {
            throw new IllegalArgumentException("At least one triggering criterion is required");
        }

        Map<String, String> result = new TreeMap<>();

        for (Map.Entry<String, String> entry : input.entrySet()) {
            String key = requireText(entry.getKey(), "Criterion name");
            String value = requireText(entry.getValue(), "Criterion value");

            if (result.putIfAbsent(key, value) != null) {
                throw new IllegalArgumentException("Duplicate criterion: " + key);
            }
        }

        return Collections.unmodifiableMap(result);
    }

    //* Example: a shadowing finding for line 2 caused by line 1 -> true for 2 only.
    public boolean affects(int line) {
        return affectedLines.contains(line);
    }

    //* Example: the same shadowing finding involves both line 1 and line 2.
    public boolean involves(int line) {
        return affects(line) || relatedLines.contains(line);
    }

    //* Example: affected [2] and related [1] -> [1, 2].
    public List<Integer> allLines() {
        TreeSet<Integer> lines = new TreeSet<>(affectedLines);
        lines.addAll(relatedLines);
        return List.copyOf(lines);
    }

    //* Example: "shadowed:a[2]:r[1]".
    // Local ID only: one aggregated finding per kind and set of lines.
    public String id() {
        return kind.key() + ":a" + affectedLines + ":r" + relatedLines;
    }

    //* Example: prints the finding's type, lines, criteria and explanation.
    @Override
    public String toString() {
        return title
                + "\nType: " + kind.key()
                + "\nAffected lines: " + affectedLines
                + "\nRelated lines: " + relatedLines
                + "\nCriteria: " + criteria
                + "\nWhy: " + explanation
                + "\nRecommendation: " + recommendation;
    }
}
