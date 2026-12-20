package firewall.analysis;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Properties;
import java.util.Set;
import java.util.Map;
import java.util.TreeSet;

/** Immutable, validated settings shared by the analysis and scoring components. */
public record AnalysisConfig(
        int minPrefix, // we assign it yo 24 because of requirements, so /32, /25, will not flag but other, including /24 will flag
        int portThreshold,
        Set<Integer> riskyPorts,
        Map<String, Integer> weights,
        int mediumThreshold,
        int highThreshold,
        double latentMultiplier
) {

    // Week 2 risk weights. The names are also our finding categories.
    private static final Map<String, Integer> DEFAULT_WEIGHTS = Map.of(
            "risky_port", 40,
            "duplicate", 10,
            "conflict", 30,
            "partial_conflict", 10,
            "shadowed", 20,
            "broad_source", 25,
            "broad_ports", 25,
            "broad_protocol", 20,
            "unrestricted_accept", 60,
            "policy_redundant", 5
    );

    private static final Set<String> SETTINGS = Set.of(
            "min_prefix", "port_threshold", "risky_ports",
            "medium_threshold", "high_threshold", "latent_multiplier"
    );

    //* Example: defaults().withMinPrefix(33) throws an IllegalArgumentException.
    public AnalysisConfig {
        if (minPrefix < 0 || minPrefix > 32) {
            throw new IllegalArgumentException("min_prefix must be in 0..32");
        }

        if (portThreshold < 0 || portThreshold > 65536) {
            throw new IllegalArgumentException("port_threshold must be in 0..65536");
        }

        if (mediumThreshold < 1 || mediumThreshold >= highThreshold
                || highThreshold > 100) {
            throw new IllegalArgumentException(
                    "Risk thresholds must satisfy 1 <= medium < high <= 100");
        }

        if (!Double.isFinite(latentMultiplier)
                || latentMultiplier < 0 || latentMultiplier > 1) {
            throw new IllegalArgumentException("latent_multiplier must be in 0..1");
        }

        if (riskyPorts == null || weights == null) {
            throw new IllegalArgumentException("Risky ports and weights cannot be null");
        }

        for (Integer port : riskyPorts) {
            if (port == null || port < 1 || port > 65535) {
                throw new IllegalArgumentException("Risky ports must be in 1..65535");
            }
        }

        if (!weights.keySet().equals(DEFAULT_WEIGHTS.keySet())) {
            throw new IllegalArgumentException("Missing or unknown risk weight");
        }

        for (Integer weight : weights.values()) {
            if (weight == null || weight < 0 || weight > 100) {
                throw new IllegalArgumentException("Risk weights must be in 0..100");
            }
        }

        riskyPorts = Set.copyOf(riskyPorts);
        weights = Map.copyOf(weights);
    }

    //* Example: defaults().minPrefix() returns 24.
    public static AnalysisConfig defaults() {
        return new AnalysisConfig(
                24,
                100,
                Set.of(23, 445, 1433, 3389, 5900),
                DEFAULT_WEIGHTS,
                40,
                70,
                0.25
        );
    }

    //* Example: defaults().sourceThreshold() returns 256 IPv4 addresses.
    public long sourceThreshold() {
        return 1L << (32 - minPrefix);
    }

    //* Example: defaults().withMinPrefix(16).sourceThreshold() returns 65536.
    public AnalysisConfig withMinPrefix(int newPrefix) {
        return new AnalysisConfig(
                newPrefix, portThreshold, riskyPorts, weights,
                mediumThreshold, highThreshold, latentMultiplier
        );
    }

    //* Example: defaults().weight("risky_port") returns 40.
    public int weight(String category) {
        Integer value = weights.get(category);

        if (value == null) {
            throw new IllegalArgumentException("Unknown risk category: " + category);
        }

        return value;
    }

    //* Example: defaults().riskLevel(75) returns "HIGH".
    public String riskLevel(double score) {
        if (!Double.isFinite(score) || score < 0 || score > 100) {
            throw new IllegalArgumentException("Risk score must be in 0..100");
        }

        if (score >= highThreshold) {
            return "HIGH";
        }
        if (score >= mediumThreshold) {
            return "MEDIUM";
        }
        if (score > 0) {
            return "LOW";
        }
        return "NONE";
    }

    //* Example: a file with min_prefix=16 overrides only that default setting.
    public static AnalysisConfig load(Path path) throws IOException {
        AnalysisConfig defaults = defaults();
        Properties properties = new Properties();

        try (Reader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            properties.load(reader);
        }

        Map<String, Integer> weights = new HashMap<>(defaults.weights());

        // Reject misspelled settings rather than silently using the defaults.
        for (String key : properties.stringPropertyNames()) {
            if (key.startsWith("weight.")) {
                String category = key.substring("weight.".length());

                if (!weights.containsKey(category)) {
                    throw new IllegalArgumentException("Unknown risk weight: " + key);
                }

                weights.put(category, readInt(properties, key, weights.get(category)));

            } else if (!SETTINGS.contains(key)) {
                throw new IllegalArgumentException("Unknown configuration setting: " + key);
            }
        }

        Set<Integer> riskyPorts = properties.containsKey("risky_ports")
                ? parseRiskyPorts(properties.getProperty("risky_ports"))
                : defaults.riskyPorts();

        String latent = properties.getProperty(
                "latent_multiplier", Double.toString(defaults.latentMultiplier())
        );

        return new AnalysisConfig(
                readInt(properties, "min_prefix", defaults.minPrefix()),
                readInt(properties, "port_threshold", defaults.portThreshold()),
                riskyPorts,
                weights,
                readInt(properties, "medium_threshold", defaults.mediumThreshold()),
                readInt(properties, "high_threshold", defaults.highThreshold()),
                Double.parseDouble(latent.strip())
        );
    }

    //* Example: with port_threshold=20, readInt(properties, "port_threshold", 100) returns 20.
    private static int readInt(Properties properties, String key, int fallback) {
        String value = properties.getProperty(key);

        if (value == null) {
            return fallback;
        }

        try {
            return Integer.parseInt(value.strip());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Expected an integer for " + key, e);
        }
    }

    //* Example: parseRiskyPorts("23, 445, 3389") returns a set containing those three ports.
    private static Set<Integer> parseRiskyPorts(String text) {
        Set<Integer> ports = new TreeSet<>();

        // An explicitly empty list disables this particular criterion.
        if (text.isBlank()) {
            return ports;
        }

        for (String part : text.split(",", -1)) {
            String value = part.strip();

            if (!value.matches("[0-9]+")) {
                throw new IllegalArgumentException("Invalid risky port: " + part);
            }

            ports.add(Integer.parseInt(value));
        }

        return ports;
    }
}
