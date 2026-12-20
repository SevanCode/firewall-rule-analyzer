package firewall.analysis;

import firewall.model.Finding;
import firewall.model.Finding.Kind;
import firewall.model.Network;
import firewall.model.ParseResult;
import firewall.model.PortRange;
import firewall.model.Rule;

import java.util.*;

/**
 * Detects written firewall rule anomalies in normalized IPv4 iptables exports.
 * Read-only: does not execute or modify firewall rules.
 */
public final class FirewallAnalyzer {

    private static final long IPV4_ADDRESS_COUNT = 1L << 32;
    private static final int PORT_COUNT = 65536;

    private static final Set<String> PORT_PROTOCOLS =
            Set.of("tcp", "udp", "sctp", "dccp");

    private static final Set<String> NON_TERMINATING =
            Set.of("LOG", "NFLOG");

    private static final Set<String> ESTABLISHED_STATES =
            Set.of("ESTABLISHED", "RELATED");

    private final AnalysisConfig config;

    //* Example: new FirewallAnalyzer(AnalysisConfig.defaults()).
    public FirewallAnalyzer(AnalysisConfig config) {
        this.config = Objects.requireNonNull(config, "Configuration is required");
    }

    //* Example: a parsed export containing a broad /24 ACCEPT returns findings.
    public List<Finding> analyze(ParseResult parsed) {
        Objects.requireNonNull(parsed, "Parsed rules are required");

        // Original file order matters for shadowing and policy redundancy.
        List<Rule> rules = parsed.rules().stream()
                .sorted(Comparator.comparingInt(Rule::getLineNumber))
                .toList();

        boolean incomplete = !parsed.skipped().isEmpty();
        List<Finding> findings = new ArrayList<>();

        // Incomplete input is not sufficient for definitive ordering claims.
        List<Finding> shadowing = incomplete
                ? List.of() : detectShadowing(rules);

        Set<Integer> shadowed = new HashSet<>();
        for (Finding finding : shadowing) {
            shadowed.addAll(finding.affectedLines());
        }

        findings.addAll(shadowing);
        findings.addAll(detectDuplicates(rules, incomplete));
        findings.addAll(detectConflicts(rules, incomplete));
        findings.addAll(detectExposure(rules, shadowed, incomplete));

        if (!incomplete) {
            findings.addAll(detectPolicyRedundancy(
                    rules, parsed.policies(), shadowed));
        }

        // Stable output order, independent of hash-map iteration.
        findings.sort(Comparator
                .comparingInt((Finding f) -> f.affectedLines().getFirst())
                .thenComparing(f -> f.kind().key())
                .thenComparing(Finding::id));

        return List.copyOf(findings);
    }

    //* Example: an earlier DROP covering a later ACCEPT shadows the ACCEPT.
    private List<Finding> detectShadowing(List<Rule> rules) {
        List<Finding> findings = new ArrayList<>();
        Map<String, List<Rule>> previousByScope = new HashMap<>();

        for (Rule later : rules) {
            List<Rule> previous = previousByScope.computeIfAbsent(
                    later.getScope(), key -> new ArrayList<>());

            if (!RuleMatcher.isSupported(later)) {
                previous.clear();
                continue;
            }

            for (Rule earlier : previous) {
                if (!RuleMatcher.covers(earlier, later)) continue;

                findings.add(new Finding(
                        Kind.SHADOWED,
                        List.of(later.getLineNumber()),
                        List.of(earlier.getLineNumber()),
                        "Shadowed rule",
                        "The earlier " + earlier.getTarget()
                                + " rule covers all supported matching conditions "
                                + "of the later rule. Matching traffic terminates "
                                + "at that earlier rule or before it in this chain.",
                        Map.of("scope", later.getScope(),
                                "coverage", "complete",
                                "earlier_target", earlier.getTarget(),
                                "later_target", later.getTarget(),
                                "reachability", "shadowed"),
                        "Review the intended decisions and rule order before changing either rule."
                ));
                break; // One covering witness per affected rule.
            }

            if (later.isFilteringDecision()) {
                previous.add(later);
            } else if (!NON_TERMINATING.contains(later.getTarget())) {
                // Conservatively stop using ordering evidence across RETURN
                // or any other control-flow action not modeled here.
                previous.clear();
            }
        }

        return findings;
    }

    //* Example: three identical ACCEPT rules form one duplicate group.
    private List<Finding> detectDuplicates(List<Rule> rules,
                                           boolean incomplete) {
        List<List<Rule>> groups = new ArrayList<>();

        for (Rule rule : rules) {
            if (!RuleMatcher.isSupported(rule) || !rule.isFilteringDecision()) {
                continue;
            }

            List<Rule> matchingGroup = null;

            for (List<Rule> group : groups) {
                Rule first = group.getFirst();

                if (RuleMatcher.sameMatch(first, rule)
                        && RuleMatcher.sameAction(first, rule)) {
                    matchingGroup = group;
                    break;
                }
            }

            if (matchingGroup == null) {
                matchingGroup = new ArrayList<>();
                groups.add(matchingGroup);
            }

            matchingGroup.add(rule);
        }

        List<Finding> findings = new ArrayList<>();

        for (List<Rule> group : groups) {
            if (group.size() < 2) continue;

            Rule first = group.getFirst();
            List<Integer> copies = group.subList(1, group.size()).stream()
                    .map(Rule::getLineNumber).toList();

            findings.add(new Finding(
                    Kind.DUPLICATE, copies, List.of(first.getLineNumber()),
                    "Duplicate rules",
                    "These written rules have equivalent supported matching conditions "
                            + "and identical actions and target arguments."
                            + incompleteNote(incomplete),
                    Map.of("scope", first.getScope(),
                            "match_conditions", "equivalent",
                            "action", first.getTarget(),
                            "copies", String.valueOf(group.size()),
                            "input_complete", String.valueOf(!incomplete)),
                    "Review later copies, rule order and accounting requirements. "
                            + "Do not delete rules automatically."
            ));
        }

        return findings;
    }

    //* Example: ACCEPT and DROP overlap on TCP ports 80 through 100.
    private List<Finding> detectConflicts(List<Rule> rules,
                                          boolean incomplete) {
        List<Finding> findings = new ArrayList<>();

        for (int i = 0; i < rules.size(); i++) {
            Rule first = rules.get(i);
            if (!RuleMatcher.isSupported(first) || !first.isFilteringDecision()) {
                continue;
            }

            for (int j = i + 1; j < rules.size(); j++) {
                Rule second = rules.get(j);

                if (!RuleMatcher.isSupported(second)
                        || !second.isFilteringDecision()
                        || !opposingDecisions(first, second)
                        || !RuleMatcher.possiblyOverlaps(first, second)) {
                    continue;
                }

                boolean identical = RuleMatcher.sameMatch(first, second);
                // With only source/protocol/destination-port conditions, the
                // normalized intersection is established in our packet model.
                // More complex extra predicates remain conservatively possible.
                boolean definiteOverlap = !identical && first.getExtras().isEmpty()
                        && second.getExtras().isEmpty();
                Kind kind = definiteOverlap ? Kind.PARTIAL_CONFLICT : Kind.CONFLICT;

                findings.add(new Finding(
                        kind,
                        List.of(first.getLineNumber(), second.getLineNumber()),
                        List.of(),
                        identical ? "Conflicting filtering decisions"
                                : definiteOverlap ? "Overlapping opposing decisions"
                                : "Potentially overlapping conflicting rules",
                        "The written rules have opposing allow/block decisions "
                                + (identical ? "for equivalent matching conditions."
                                : definiteOverlap ? "and their modeled matching conditions intersect."
                                : "and their matching conditions may overlap.")
                                + " Rule order and other earlier rules determine the outcome."
                                + incompleteNote(incomplete),
                        Map.of("scope", first.getScope(),
                                "overlap", identical ? "equivalent" : definiteOverlap ? "confirmed_partial" : "possible",
                                "earlier_target", first.getTarget(),
                                "later_target", second.getTarget(),
                                "input_complete", String.valueOf(!incomplete)),
                        "Investigate the intended decision and earlier rules before editing."
                ));
            }
        }

        return findings;
    }

    //* Example: ACCEPT vs DROP -> true; DROP vs REJECT -> false.
    private boolean opposingDecisions(Rule first, Rule second) {
        return first.getTarget().equals("ACCEPT")
                != second.getTarget().equals("ACCEPT");
    }

    //* Example: detect BROAD_SOURCE on a /24 ACCEPT with default settings.
    private List<Finding> detectExposure(List<Rule> rules,
                                         Set<Integer> shadowed,
                                         boolean incomplete) {
        List<Finding> findings = new ArrayList<>();

        for (Rule rule : rules) {
            if (!isExposureCandidate(rule)) continue;

            long sourceCount = countSources(rule);
            boolean isShadowed = shadowed.contains(rule.getLineNumber());

            // Record the composite finding and continue every independent check.
            if (sourceCount == IPV4_ADDRESS_COUNT
                    && rule.getProtocol().equals("all")
                    && rule.getPorts().isEmpty()
                    && rule.getExtras().isEmpty()) {

                findings.add(exposure(rule, Kind.UNRESTRICTED_ACCEPT,
                        "Unrestricted ACCEPT",
                        "No supported source, destination, protocol, port or other matching restriction exists.",
                        Map.of("source_addresses", String.valueOf(sourceCount),
                                "protocol", "all", "destination_ports", "any",
                                "additional_conditions", "none"),
                        "Review whether access can be restricted to required traffic.",
                        isShadowed, incomplete));
            }

            if (sourceCount >= config.sourceThreshold()) {
                findings.add(exposure(rule, Kind.BROAD_SOURCE,
                        "Broad source network",
                        "The source condition permits " + sourceCount
                                + " IPv4 addresses, meeting the configured threshold.",
                        Map.of("source_addresses", String.valueOf(sourceCount),
                                "threshold_addresses", String.valueOf(config.sourceThreshold()),
                                "minimum_prefix", String.valueOf(config.minPrefix()),
                                "comparison", ">="),
                        "Review whether the allowed sources can be narrowed.",
                        isShadowed, incomplete));
            }

            if (PORT_PROTOCOLS.contains(rule.getProtocol()) || rule.getProtocol().equals("all")) {
                int portCount = countDestinationPorts(rule);

                if (portCount > config.portThreshold()) {
                    findings.add(exposure(rule, Kind.BROAD_PORTS,
                            "Broad destination port range",
                            "The rule permits " + portCount
                                    + " destination ports, exceeding the configured threshold.",
                            Map.of("destination_port_count", String.valueOf(portCount),
                                    "threshold_ports", String.valueOf(config.portThreshold()),
                                    "comparison", ">",
                                    "protocol", rule.getProtocol()),
                            "Review whether only required destination ports can be allowed.",
                            isShadowed, incomplete));
                }

                // Independently detect sensitive destinations, including any-port
                // rules, regardless of the source-address restriction.
                List<Integer> hits = riskyPortHits(rule);
                if (!hits.isEmpty()) {
                        findings.add(exposure(rule, Kind.RISKY_PORT,
                                "Risky destination ports",
                                "The rule permits traffic to configured sensitive destination ports. "
                                        + "Review whether these services and permitted sources are appropriate.",
                                Map.of("matched_risky_ports", hits.toString(),
                                        "configured_risky_ports", new TreeSet<>(config.riskyPorts()).toString(),
                                        "source_addresses", String.valueOf(sourceCount),
                                        "protocol", rule.getProtocol()),
                                "Review the permitted sources and whether these services are required.",
                                isShadowed, incomplete));
                }
            }

            if (rule.getProtocol().equals("all")) {
                findings.add(exposure(rule, Kind.BROAD_PROTOCOL,
                        "Unrestricted protocol",
                        "The rule does not explicitly restrict the network protocol.",
                        Map.of("protocol", "all"),
                        "Review whether access can be limited to required protocols.",
                        isShadowed, incomplete));
            }
        }

        return findings;
    }

    //* Example: INPUT ACCEPT may qualify; OUTPUT ACCEPT, DROP and loopback do not.
    private boolean isExposureCandidate(Rule rule) {
        return RuleMatcher.isSupported(rule)
                && Set.of("INPUT", "FORWARD").contains(rule.getChain())
                && rule.getTarget().equals("ACCEPT")
                && rule.getTargetArgs().isEmpty()
                && !"lo".equals(rule.getExtras().get("-i"))
                && !isEstablishedOnly(rule);
    }

    //* Example: ESTABLISHED,RELATED -> true; NEW,ESTABLISHED -> false.
    private boolean isEstablishedOnly(Rule rule) {
        for (String key : List.of("--state", "--ctstate")) {
            String value = rule.getExtras().get(key);
            if (value != null) {
                Set<String> states = new HashSet<>(Arrays.asList(value.split(",")));
                return !states.isEmpty() && ESTABLISHED_STATES.containsAll(states);
            }
        }
        return false;
    }

    //* Example: a /24 covers 256 addresses; an unrestricted source covers 2^32.
    private long countSources(Rule rule) {
        if (rule.getSources().isEmpty()) return IPV4_ADDRESS_COUNT;

        // RuleParser has already merged overlapping address ranges.
        return rule.getSources().stream().mapToLong(Network::size).sum();
    }

    //* Example: 10000:10200 contains 201 ports.
    private int countDestinationPorts(Rule rule) {
        if (rule.getPorts().isEmpty()) return PORT_COUNT;

        // RuleParser has already merged overlapping port ranges.
        return rule.getPorts().stream().mapToInt(PortRange::size).sum();
    }

    //* Example: 3300:3400 contains configured risky port 3389.
    private List<Integer> riskyPortHits(Rule rule) {
        return config.riskyPorts().stream()
                .filter(port -> rule.getPorts().isEmpty() || rule.getPorts().stream()
                        .anyMatch(range -> range.contains(port)))
                .sorted()
                .toList();
    }

    //* Example: a risky-port finding records whether the rule is proven shadowed.
    private Finding exposure(Rule rule, Kind kind, String title,
                             String reason, Map<String, String> criteria,
                             String recommendation, boolean shadowed,
                             boolean incomplete) {
        Map<String, String> evidence = new TreeMap<>(criteria);
        evidence.put("scope", rule.getScope());
        evidence.put("reachability", shadowed ? "shadowed" : "unverified");
        evidence.put("input_complete", String.valueOf(!incomplete));

        String suffix = shadowed
                ? " The rule is shadowed in the supported analysis."
                : " This is a written permission, not proof of live access.";

        return new Finding(kind, List.of(rule.getLineNumber()), List.of(),
                title, reason + suffix + incompleteNote(incomplete),
                evidence, recommendation);
    }

    //* Example: DROP matching the default DROP policy may be redundant.
    private List<Finding> detectPolicyRedundancy(List<Rule> rules,
                                                 Map<String, String> policies,
                                                 Set<Integer> shadowed) {
        List<Finding> findings = new ArrayList<>();

        for (int i = 0; i < rules.size(); i++) {
            Rule rule = rules.get(i);
            String policy = policies.get(rule.getScope());

            if (!RuleMatcher.isSupported(rule)
                    || policy == null
                    || !rule.getTarget().equals(policy)
                    || !rule.getTargetArgs().isEmpty()
                    || shadowed.contains(rule.getLineNumber())) {
                continue;
            }

            boolean laterDifferentAction = false;

            for (int j = i + 1; j < rules.size(); j++) {
                Rule later = rules.get(j);

                if (RuleMatcher.sameScope(rule, later)
                        && (!RuleMatcher.isSupported(later)
                        || !RuleMatcher.sameAction(rule, later))
                        && RuleMatcher.possiblyOverlaps(rule, later)) {
                    laterDifferentAction = true;
                    break;
                }
            }

            if (!laterDifferentAction) {
                findings.add(new Finding(
                        Kind.POLICY_REDUNDANT, List.of(rule.getLineNumber()), List.of(),
                        "Default-policy redundancy",
                        "The action matches the chain's default " + policy
                                + " policy, and no later potentially overlapping rule has "
                                + "a different supported action or unknown behavior.",
                        Map.of("scope", rule.getScope(),
                                "default_policy", policy,
                                "rule_target", rule.getTarget(),
                                "later_different_action_overlap", "false",
                                "analysis_scope", "supported filtering decision only"),
                        "Review counters, documentation and intended policy before removing this candidate."
                ));
            }
        }

        return findings;
    }

    //* Example: true -> a note that some input lines could not be analyzed.
    private String incompleteNote(boolean incomplete) {
        return incomplete ? " Some input lines were skipped; analysis is incomplete." : "";
    }
}
