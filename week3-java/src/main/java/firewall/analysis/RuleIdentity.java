package firewall.analysis;

import firewall.model.Rule;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

public final class RuleIdentity {

    private RuleIdentity() {}

    public record Entry(
            Rule rule,
            String fingerprint,
            String matchFingerprint,
            int occurrence,
            int chainPosition) {

        //* Example: fingerprint "abc..." and occurrence
        // 2 give "abc...:2".
        public String id() {
            return fingerprint + ":" + occurrence;
        }
    }

    //* Example: TCP 22 ACCEPT on lines 2 and 10
    // have the same canonical text.
    public static String canonical(Rule rule) {
        StringBuilder out = new StringBuilder();

        appendField(out, "rule-v1");
        appendMatch(out, rule);
        appendField(out, rule.getTarget());
        appendList(out, rule.getTargetArgs());

        return out.toString();
    }

    //* Example: TCP 22 ACCEPT and TCP 22 DROP
    // have different fingerprints.
    public static String fingerprint(Rule rule) {
        return sha256(canonical(rule));
    }

    //* Example: TCP 22 ACCEPT and TCP 22 DROP
    // have the same match fingerprint.
    public static String matchFingerprint(Rule rule) {
        StringBuilder out = new StringBuilder();

        appendField(out, "match-v1");
        appendMatch(out, rule);

        return sha256(out.toString());
    }

    //* Example: two identical rules receive occurrence
    // numbers 1 and 2, but have identical fingerprints.
    public static List<Entry> index(List<Rule> rules) {
        List<Rule> ordered = new ArrayList<>(rules);

        ordered.sort(
                Comparator.comparingInt(Rule::getLineNumber)
        );

        Map<String, Integer> occurrences = new HashMap<>();
        Map<String, Integer> chainPositions = new HashMap<>();
        Set<Integer> lineNumbers = new HashSet<>();

        List<Entry> entries = new ArrayList<>();

        for (Rule rule : ordered) {

            if (!lineNumbers.add(rule.getLineNumber())) {
                throw new IllegalArgumentException(
                        "Repeated rule line number"
                );
            }

            String hash = fingerprint(rule);

            int occurrence = occurrences.merge(
                    hash, 1, Integer::sum
            );

            int chainPosition = chainPositions.merge(
                    rule.getScope(), 1, Integer::sum
            );

            entries.add(new Entry(
                    rule,
                    hash,
                    matchFingerprint(rule),
                    occurrence,
                    chainPosition
            ));
        }

        return List.copyOf(entries);
    }

    //* Example: filter/INPUT, tcp,
    // source 192.0.2.0/24, port 22.
    private static void appendMatch(
            StringBuilder out, Rule rule) {

        appendField(out, rule.getTable());
        appendField(out, rule.getChain());
        appendField(out, rule.getProtocol());

        appendList(out, rule.getSources().stream()
                .map(Object::toString)
                .sorted()
                .toList());

        appendList(out, rule.getPorts().stream()
                .map(Object::toString)
                .sorted()
                .toList());

        Map<String, String> extras =
                new TreeMap<>(rule.getExtras());

        appendField(out, Integer.toString(extras.size()));

        for (var entry : extras.entrySet()) {
            appendField(out, entry.getKey());
            appendField(out, entry.getValue());
        }
    }

    //* Example: ["22", "443"]
    // becomes "1:22:223:443".
    private static void appendList(
            StringBuilder out, List<String> values) {

        appendField(out, Integer.toString(values.size()));

        for (String value : values) {
            appendField(out, value);
        }
    }

    //* Example: "tcp" becomes "3:tcp";
    // an empty string becomes "0:".
    private static void appendField(StringBuilder out, String value) {

        out.append(value.length())
                .append(':')
                .append(value);
    }

    //* Example: "abc" produces ba7816bf...f20015ad
    // (64 hexadecimal characters).
    private static String sha256(String value) {
        try {
            MessageDigest digest =
                    MessageDigest.getInstance("SHA-256");

            byte[] bytes = digest.digest(
                    value.getBytes(StandardCharsets.UTF_8)
            );

            return HexFormat.of().formatHex(bytes);

        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(
                    "SHA-256 is unavailable", e
            );
        }
    }
}