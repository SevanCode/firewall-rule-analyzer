package firewall.analysis;

import firewall.model.Network;
import firewall.model.PortRange;
import firewall.model.Rule;
import firewall.parser.RuleParser;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Compares normalized IPv4 rules within the same built-in filter chain.
 * This class compares packet conditions, not actual packet reachability.
 */
public final class RuleMatcher {

    private static final Set<String> CHAINS =
            Set.of("INPUT", "OUTPUT", "FORWARD");

    private static final Set<String> PROTOCOLS =
            Set.of("all", "tcp", "udp", "icmp", "sctp", "dccp");

    private static final Set<String> EXTRA_KEYS =
            Set.of("-d", "-i", "-o", "--sport", "--state", "--ctstate");

    // These conntrack flags are not mutually exclusive packet states.
    private static final Set<String> NAT_STATES = Set.of("SNAT", "DNAT");

    //* Example: RuleMatcher.covers(a, b) is called without creating an object.
    private RuleMatcher() {}

    //* Example: filter/INPUT and filter/INPUT -> true.
    public static boolean sameScope(Rule first, Rule second) {
        return first.getScope().equals(second.getScope());
    }

    //* Example: a parsed filter/INPUT TCP rule -> true; nat/INPUT -> false.
    public static boolean isSupported(Rule rule) {
        return rule.getTable().equals("filter")
                && CHAINS.contains(rule.getChain())
                && PROTOCOLS.contains(rule.getProtocol())
                && EXTRA_KEYS.containsAll(rule.getExtras().keySet());
    }

    //* Example: all covers tcp -> true; tcp covers udp -> false.
    private static boolean protocolCovers(String outer, String inner) {
        return outer.equals("all") || outer.equals(inner);
    }

    //* Example: tcp and all may overlap; tcp and udp do not.
    private static boolean protocolsOverlap(String first, String second) {
        return protocolCovers(first, second)
                || protocolCovers(second, first);
    }

    //* Example: [192.168.1.0/24] covers [192.168.1.50/32].
    // Inputs are normalized by RuleParser; an empty list means any address.
    private static boolean networksCover(List<Network> outer,
                                         List<Network> inner) {
        if (outer.isEmpty()) return true;
        if (inner.isEmpty()) return false;

        return inner.stream().allMatch(b ->
                outer.stream().anyMatch(a -> a.covers(b)));
    }

    //* Example: [192.168.1.0/24] overlaps [192.168.1.128/25].
    private static boolean networksOverlap(List<Network> first,
                                           List<Network> second) {
        if (first.isEmpty() || second.isEmpty()) return true;

        return first.stream().anyMatch(a ->
                second.stream().anyMatch(a::overlaps));
    }

    //* Example: [20:100] covers [22, 80:90].
    // Inputs are normalized by RuleParser; an empty list means any port.
    private static boolean portsCover(List<PortRange> outer,
                                      List<PortRange> inner) {
        if (outer.isEmpty()) return true;
        if (inner.isEmpty()) return false;

        return inner.stream().allMatch(b ->
                outer.stream().anyMatch(a -> a.covers(b)));
    }

    //* Example: [20:100] overlaps [80:200].
    private static boolean portsOverlap(List<PortRange> first,
                                        List<PortRange> second) {
        if (first.isEmpty() || second.isEmpty()) return true;

        return first.stream().anyMatch(a ->
                second.stream().anyMatch(b -> a.overlaps(b)));
    }

    //* Example: "-d 192.0.2.0/24" -> [192.0.2.0/24].
    private static List<Network> destinations(Rule rule) {
        String value = rule.getExtras().get("-d");
        return value == null ? List.of() : RuleParser.parseSources(value);
    }

    //* Example: "--sport 1024:65535" -> [1024:65535].
    private static List<PortRange> sourcePorts(Rule rule) {
        String value = rule.getExtras().get("--sport");
        return value == null ? List.of() : RuleParser.parsePorts(value);
    }

    //* Example: eth+ covers eth0; eth0 does not cover eth+.
    // A null interface condition means that no interface restriction exists.
    private static boolean interfaceCovers(String outer, String inner) {
        if (outer == null) return true;
        if (inner == null) return false;
        if (outer.equals(inner)) return true;

        if (outer.endsWith("+")) {
            String prefix = outer.substring(0, outer.length() - 1);
            String innerName = inner.endsWith("+")
                    ? inner.substring(0, inner.length() - 1) : inner;
            return innerName.startsWith(prefix);
        }

        return false;
    }

    //* Example: eth+ and eth0 overlap; eth0 and wlan0 do not.
    private static boolean interfacesOverlap(String first, String second) {
        return interfaceCovers(first, second)
                || interfaceCovers(second, first);
    }

    //* Example: "ESTABLISHED,RELATED" -> {"ESTABLISHED", "RELATED"}.
    private static Set<String> states(String value) {
        return new HashSet<>(Arrays.asList(value.split(",")));
    }

    //* Example: NEW,ESTABLISHED covers NEW; NEW does not cover RELATED.
    private static boolean statesCover(Rule outer, Rule inner) {
        for (String key : List.of("--state", "--ctstate")) {
            String first = outer.getExtras().get(key);

            if (first == null) continue;

            String second = inner.getExtras().get(key);
            if (second == null || !states(first).containsAll(states(second))) {
                return false;
            }
        }

        return true;
    }

    //* Example: NEW and ESTABLISHED are disjoint for the same state module.
    // Different modules or NAT flags are treated conservatively.
    private static boolean statesMayOverlap(Rule first, Rule second) {
        for (String key : List.of("--state", "--ctstate")) {
            String a = first.getExtras().get(key);
            String b = second.getExtras().get(key);

            if (a == null || b == null) continue;

            Set<String> left = states(a);
            Set<String> right = states(b);

            if (!Collections.disjoint(left, NAT_STATES)
                    || !Collections.disjoint(right, NAT_STATES)) {
                continue;
            }

            if (Collections.disjoint(left, right)) return false;
        }

        return true;
    }

    //* Example: a rule without -d covers a rule with -d 192.0.2.1.
    private static boolean extrasCover(Rule outer, Rule inner) {
        return networksCover(destinations(outer), destinations(inner))
                && portsCover(sourcePorts(outer), sourcePorts(inner))
                && interfaceCovers(outer.getExtras().get("-i"),
                inner.getExtras().get("-i"))
                && interfaceCovers(outer.getExtras().get("-o"),
                inner.getExtras().get("-o"))
                && statesCover(outer, inner);
    }

    //* Example: different destination hosts prevent overlap.
    private static boolean extrasMayOverlap(Rule first, Rule second) {
        return networksOverlap(destinations(first), destinations(second))
                && portsOverlap(sourcePorts(first), sourcePorts(second))
                && interfacesOverlap(first.getExtras().get("-i"),
                second.getExtras().get("-i"))
                && interfacesOverlap(first.getExtras().get("-o"),
                second.getExtras().get("-o"))
                && statesMayOverlap(first, second);
    }

    //* Example: TCP/22 from a /24 covers TCP/22 from a host in that /24.
    public static boolean covers(Rule outer, Rule inner) {
        if (!sameScope(outer, inner)
                || !isSupported(outer) || !isSupported(inner)) {
            return false;
        }

        return protocolCovers(outer.getProtocol(), inner.getProtocol())
                && networksCover(outer.getSources(), inner.getSources())
                && portsCover(outer.getPorts(), inner.getPorts())
                && extrasCover(outer, inner);
    }

    //* Example: TCP 20:100 and TCP 80:200 -> true in the same chain.
    // true means overlap is possible, not necessarily proven.
    public static boolean possiblyOverlaps(Rule first, Rule second) {
        if (!sameScope(first, second)) return false;
        if (!isSupported(first) || !isSupported(second)) return true;

        return protocolsOverlap(first.getProtocol(), second.getProtocol())
                && networksOverlap(first.getSources(), second.getSources())
                && portsOverlap(first.getPorts(), second.getPorts())
                && extrasMayOverlap(first, second);
    }

    //* Example: TCP/443 and TCP/https have the same normalized match.
    public static boolean sameMatch(Rule first, Rule second) {
        return covers(first, second) && covers(second, first);
    }

    //* Example: ACCEPT and ACCEPT -> true; ACCEPT and DROP -> false.
    public static boolean sameAction(Rule first, Rule second) {
        return first.getTarget().equals(second.getTarget())
                && first.getTargetArgs().equals(second.getTargetArgs());
    }
}
