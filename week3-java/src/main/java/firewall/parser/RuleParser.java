package firewall.parser;

import firewall.model.Network;
import firewall.model.PortRange;
import firewall.model.Rule;
import firewall.model.ParseResult;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Static parser for a supported subset of saved IPv4 iptables rules.
 * Does not execute firewall commands. Unsupported lines are reported.
 */
public final class RuleParser {

    private static final Set<String> TABLES =
            Set.of("filter", "nat", "mangle", "raw", "security");

    private static final Set<String> PROTOCOLS =
            Set.of("all", "tcp", "udp", "icmp", "sctp", "dccp");

    private static final Set<String> PORT_PROTOCOLS =
            Set.of("tcp", "udp", "sctp", "dccp");

    private static final Set<String> MODULES =
            Set.of("tcp", "udp", "sctp", "dccp",
                    "multiport", "comment", "conntrack", "state");

    private static final Set<String> TARGETS =
            Set.of("ACCEPT", "DROP", "REJECT", "LOG", "NFLOG", "RETURN");

    private static final Set<String> STATES =
            Set.of("NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED");

    private static final Set<String> CONNTRACK_STATES =
            Set.of("NEW", "ESTABLISHED", "RELATED", "INVALID",
                    "UNTRACKED", "SNAT", "DNAT");

    private static final Set<String> REJECT_TYPES =
            Set.of("icmp-net-unreachable", "icmp-host-unreachable",
                    "icmp-port-unreachable", "icmp-proto-unreachable",
                    "icmp-net-prohibited", "icmp-host-prohibited",
                    "icmp-admin-prohibited", "tcp-reset");

    private static final Set<String> OPTIONS =
            Set.of("-s", "-d", "-p", "-i", "-o", "--dport", "--sport",
                    "--state", "--ctstate", "--comment");

    private static final Map<String, String> PROTOCOL_NUMBERS = Map.of(
            "0", "all", "1", "icmp", "6", "tcp", "17", "udp",
            "33", "dccp", "132", "sctp");

    // Fixed service names make normalization independent of the host OS.
    private static final Map<String, Integer> SERVICES = Map.ofEntries(
            Map.entry("ftp", 21), Map.entry("ssh", 22),
            Map.entry("telnet", 23), Map.entry("smtp", 25),
            Map.entry("domain", 53), Map.entry("http", 80),
            Map.entry("pop3", 110), Map.entry("imap", 143),
            Map.entry("https", 443), Map.entry("microsoft-ds", 445),
            Map.entry("submission", 587), Map.entry("imaps", 993),
            Map.entry("pop3s", 995), Map.entry("ms-sql-s", 1433),
            Map.entry("ms-wbt-server", 3389));

    private static final Map<String, String> ALIASES = Map.ofEntries(
            Map.entry("--append", "-A"), Map.entry("--policy", "-P"),
            Map.entry("--source", "-s"), Map.entry("--src", "-s"),
            Map.entry("--destination", "-d"), Map.entry("--dst", "-d"),
            Map.entry("--protocol", "-p"), Map.entry("--match", "-m"),
            Map.entry("--jump", "-j"), Map.entry("--in-interface", "-i"),
            Map.entry("--out-interface", "-o"),
            Map.entry("--destination-port", "--dport"),
            Map.entry("--destination-ports", "--dports"),
            Map.entry("--source-port", "--sport"),
            Map.entry("--source-ports", "--sports"));

    private static final Pattern COUNTERS =
            Pattern.compile("^\\[\\d+:\\d+\\]\\s+");

    private static final Pattern CHAIN_NAME =
            Pattern.compile("[A-Za-z0-9_.:+-]+");

    private RuleParser() {}

    public static List<Network> parseSources(String specification) {
        if (specification == null || specification.isBlank()) {
            throw invalid("Invalid source specification");
        }

        List<Network> networks = new ArrayList<>();

        for (String part : specification.split(",", -1)) {
            networks.add(new Network(part));
        }

        return normalizeNetworks(networks);
    }

    /** Form the union of all address intervals, then convert to minimal CIDRs. */
    private static List<Network> normalizeNetworks(List<Network> networks) {
        if (networks.isEmpty()) {
            return List.of();
        }

        List<Network> sorted = new ArrayList<>(networks);
        sorted.sort(Comparator.comparingLong(Network::getNetworkAddress)
                .thenComparingLong(Network::getLastAddress));

        List<Network> normalized = new ArrayList<>();
        long start = sorted.getFirst().getNetworkAddress();
        long end = sorted.getFirst().getLastAddress();

        for (int i = 1; i < sorted.size(); i++) {
            Network current = sorted.get(i);

            if (current.getNetworkAddress() <= end + 1) {
                end = Math.max(end, current.getLastAddress());
            } else {
                appendCidrs(normalized, start, end);
                start = current.getNetworkAddress();
                end = current.getLastAddress();
            }
        }

        appendCidrs(normalized, start, end);

        if (normalized.size() == 1
                && normalized.getFirst().getPrefixLength() == 0) {
            return List.of();
        }

        normalized.sort(Comparator.comparingInt(Network::getPrefixLength)
                .thenComparingLong(Network::getNetworkAddress));

        return normalized;
    }

    /** Split an inclusive interval into aligned power-of-two CIDR blocks. */
    private static void appendCidrs(List<Network> out, long start, long end) {
        while (start <= end) {
            long alignment = start == 0 ? (1L << 32) : Long.lowestOneBit(start);
            long remaining = end - start + 1;
            long block = Math.min(alignment, Long.highestOneBit(remaining));
            int prefix = 32 - Long.numberOfTrailingZeros(block);

            out.add(new Network(toIp(start) + "/" + prefix));
            start += block;
        }
    }

    private static String toIp(long address) {
        return ((address >>> 24) & 255) + "."
                + ((address >>> 16) & 255) + "."
                + ((address >>> 8) & 255) + "."
                + (address & 255);
    }

    private static int parsePortNumber(String value) {
        if (value.matches("[0-9]+")) {
            return Integer.parseInt(value);
        }

        Integer service = SERVICES.get(value.toLowerCase(Locale.ROOT));
        if (service == null) {
            throw invalid("Invalid or unsupported port: " + value);
        }
        return service;
    }

    public static List<PortRange> parsePorts(String specification) {
        if (specification == null || specification.isBlank()) {
            throw invalid("Invalid port specification");
        }

        List<PortRange> ranges = new ArrayList<>();

        for (String part : specification.split(",", -1)) {
            String[] bounds = part.split(":", -1);

            if (bounds.length == 1) {
                int port = parsePortNumber(bounds[0]);
                ranges.add(new PortRange(port, port));

            } else if (bounds.length == 2) {
                int start = bounds[0].isEmpty() ? 0 : parsePortNumber(bounds[0]);
                int end = bounds[1].isEmpty() ? 65535 : parsePortNumber(bounds[1]);
                ranges.add(new PortRange(start, end));

            } else {
                throw invalid("Invalid port range: " + part);
            }
        }

        return normalizePorts(ranges);
    }

    private static List<PortRange> normalizePorts(List<PortRange> ports) {
        if (ports.isEmpty()) {
            return List.of();
        }

        List<PortRange> sorted = new ArrayList<>(ports);
        sorted.sort(Comparator.comparingInt(PortRange::getStart)
                .thenComparingInt(PortRange::getEnd));

        List<PortRange> normalized = new ArrayList<>();
        normalized.add(sorted.getFirst()); // [20:100]

        for (int i = 1; i < sorted.size(); i++) {
            PortRange current = sorted.get(i); // [80:150]
            int lastIndex = normalized.size() - 1;
            PortRange previous = normalized.get(lastIndex);

            if (previous.overlaps(current)
                    || current.getStart() == previous.getEnd() + 1) {
                normalized.set(lastIndex, new PortRange(
                        previous.getStart(),
                        Math.max(previous.getEnd(), current.getEnd())));
            } else {
                normalized.add(current);
            }
        }

        if (normalized.size() == 1
                && normalized.getFirst().getStart() == 0
                && normalized.getFirst().getEnd() == 65535) {
            return List.of();
        }

        return normalized;
    }

    private static String normalizeProtocol(String protocol) {
        String value = protocol.toLowerCase(Locale.ROOT);
        value = PROTOCOL_NUMBERS.getOrDefault(value, value);

        if (!PROTOCOLS.contains(value)) {
            throw invalid("Unsupported protocol: " + protocol);
        }
        return value;
    }

    /** Tokenize literals and quoted values, without executing shell syntax. */
    private static List<String> tokenize(String text) {
        List<String> tokens = new ArrayList<>();
        StringBuilder token = new StringBuilder();
        char quote = 0;
        boolean started = false;

        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);

            if (ch == '\\' && quote != '\'') {
                if (i + 1 >= text.length()) {
                    throw invalid("Incomplete escape");
                }
                char next = text.charAt(i + 1);
                // Inside double quotes, preserve other literal backslashes.
                if (quote == '"' && next != '"' && next != '\\'
                        && next != '$' && next != '`') {
                    token.append(ch);
                } else {
                    token.append(next);
                    i++;
                }
                started = true;

            } else if (quote != 0) {
                if (ch == quote) {
                    quote = 0;
                } else {
                    token.append(ch);
                }

            } else if (ch == '\'' || ch == '"') {
                quote = ch;
                started = true;

            } else if (Character.isWhitespace(ch)) {
                if (started) {
                    tokens.add(token.toString());
                    token.setLength(0);
                    started = false;
                }

            } else {
                token.append(ch);
                started = true;
            }
        }

        if (quote != 0) {
            throw invalid("Unclosed quotation mark");
        }

        if (started) {
            tokens.add(token.toString());
        }
        return tokens;
    }

    public static Rule parseRuleLine(int lineNumber, String raw, String table) {
        if (raw == null || raw.isBlank() || table == null
                || !TABLES.contains(table)) {
            throw invalid("Invalid rule or table");
        }

        List<String> tokens = tokenize(stripCounters(clean(raw)));

        if (tokens.size() < 2
                || !alias(tokens.get(0)).equals("-A")
                || !validChain(tokens.get(1))) {
            throw invalid("Expected -A followed by a chain name");
        }

        String chain = tokens.get(1);
        Map<String, String> options = new HashMap<>();
        Set<String> modules = new HashSet<>();
        String target = null;
        List<String> targetArgs = List.of();
        boolean pluralPorts = false;

        int i = 2;
        while (i < tokens.size()) {
            String option = alias(tokens.get(i));

            if (option.equals("!")) {
                throw invalid("Negated matches are unsupported");
            }

            if (option.equals("-j")) {
                target = requiredValue(tokens, i);
                targetArgs = List.copyOf(tokens.subList(i + 2, tokens.size()));
                break;
            }

            String value = requiredValue(tokens, i);

            if (option.equals("-m")) {
                if (!MODULES.contains(value) || !modules.add(value)) {
                    throw invalid("Unsupported or repeated match module: " + value);
                }

            } else {
                if (option.equals("--dports") || option.equals("--sports")) {
                    pluralPorts = true;
                    option = option.equals("--dports") ? "--dport" : "--sport";
                }

                if (!OPTIONS.contains(option)) {
                    throw invalid("Unsupported option: " + option);
                }

                if (options.putIfAbsent(option, value) != null) {
                    throw invalid("Repeated option: " + option);
                }
            }

            i += 2;
        }

        if (target == null || !TARGETS.contains(target)) {
            throw invalid("Missing or unsupported target: " + target);
        }

        String protocol = normalizeProtocol(options.getOrDefault("-p", "all"));
        validateOptions(options, modules, protocol, pluralPorts);
        validateTarget(target, targetArgs, protocol);

        List<Network> sources = options.containsKey("-s") ? parseSources(options.get("-s")) : List.of();
        List<PortRange> ports = options.containsKey("--dport") ? parsePorts(options.get("--dport")) : List.of();

        Map<String, String> extras = normalizeExtras(options);

        return new Rule(lineNumber, table, chain, protocol, sources, ports,
                extras, target, targetArgs, raw);
    }

    private static void validateOptions(Map<String, String> options, Set<String> modules, String protocol, boolean pluralPorts) {
        boolean hasPorts = options.containsKey("--dport") || options.containsKey("--sport");

        if (hasPorts && !PORT_PROTOCOLS.contains(protocol)) {
            throw invalid("Port options require a port-based protocol");
        }

        for (String module : modules) {
            if (PORT_PROTOCOLS.contains(module) && !module.equals(protocol)) {
                throw invalid("Match module conflicts with protocol: " + module);
            }
        }

        boolean multiport = modules.contains("multiport");
        boolean commaPorts = options.getOrDefault("--dport", "").contains(",")
                || options.getOrDefault("--sport", "").contains(",");

        if ((pluralPorts || commaPorts) && !multiport) {
            throw invalid("Multiple-port specification requires multiport");
        }

        if (multiport && !hasPorts) {
            throw invalid("Multiport requires a port condition");
        }

        if (modules.contains("conntrack") != options.containsKey("--ctstate")) {
            throw invalid("conntrack and --ctstate must be paired");
        }

        if (modules.contains("state") != options.containsKey("--state")) {
            throw invalid("state and --state must be paired");
        }

        if (options.containsKey("--state") && options.containsKey("--ctstate")) {
            throw invalid("Combined state matches are unsupported");
        }

        if (modules.contains("comment") != options.containsKey("--comment")) {
            throw invalid("comment and --comment must be paired");
        }
    }

    private static void validateTarget(String target, List<String> args, String protocol) {
        if (args.isEmpty()) {
            return;
        }

        if (!target.equals("REJECT") || args.size() != 2
                || !args.get(0).equals("--reject-with")
                || !REJECT_TYPES.contains(args.get(1))) {
            throw invalid("Unsupported target arguments");
        }

        if (args.get(1).equals("tcp-reset") && !protocol.equals("tcp")) {
            throw invalid("tcp-reset requires TCP");
        }
    }

    private static Map<String, String> normalizeExtras(Map<String, String> options) {
        Map<String, String> extras = new TreeMap<>();

        if (options.containsKey("-d")) {
            List<Network> destinations = parseSources(options.get("-d"));
            if (!destinations.isEmpty()) {
                extras.put("-d", joinValues(destinations));
            }
        }

        for (String key : List.of("-i", "-o")) {
            if (options.containsKey(key)) {
                String name = options.get(key);
                if (name.isBlank() || name.chars().anyMatch(Character::isWhitespace)) {
                    throw invalid("Invalid interface: " + name);
                }
                extras.put(key, name);
            }
        }

        if (options.containsKey("--sport")) {
            List<PortRange> sourcePorts = parsePorts(options.get("--sport"));
            if (!sourcePorts.isEmpty()) {
                extras.put("--sport", joinValues(sourcePorts));
            }
        }

        for (String key : List.of("--state", "--ctstate")) {
            if (options.containsKey(key)) {
                Set<String> allowed = key.equals("--state") ? STATES : CONNTRACK_STATES;
                Set<String> states = new TreeSet<>();

                for (String state : options.get(key)
                        .toUpperCase(Locale.ROOT).split(",", -1)) {
                    if (!allowed.contains(state)) {
                        throw invalid("Unsupported connection state: " + state);
                    }
                    states.add(state);
                }
                extras.put(key, String.join(",", states));
            }
        }

        // Comments do not restrict packet matching. They remain in Rule.raw.
        return extras;
    }

    private static String joinValues(List<?> values) {
        return values.stream().map(Object::toString).collect(Collectors.joining(","));
    }

    private static void parsePolicy(String text, String table, Map<String, String> policies) {
        boolean declaration = text.startsWith(":");
        List<String> tokens = tokenize(declaration ? text.substring(1) : text);

        if (!declaration) {
            if (tokens.isEmpty() || !alias(tokens.getFirst()).equals("-P")) {
                throw invalid("Invalid policy declaration");
            }
            tokens = tokens.subList(1, tokens.size());
        }

        if (tokens.size() < 2 || tokens.size() > (declaration ? 3 : 2)
                || !validChain(tokens.get(0))) {
            throw invalid("Invalid policy declaration");
        }

        if (tokens.size() == 3 && !tokens.get(2).matches("\\[\\d+:\\d+\\]")) {
            throw invalid("Invalid chain counters");
        }

        String chain = tokens.get(0);
        String target = tokens.get(1);

        if (declaration && target.equals("-")) {
            return; // User-defined chain: no independent default policy.
        }
        if (!target.equals("ACCEPT") && !target.equals("DROP")) {
            throw invalid("Invalid default policy: " + target);
        }

        String scope = table + "/" + chain;
        String previous = policies.putIfAbsent(scope, target);
        if (previous != null && !previous.equals(target)) {
            throw invalid("Conflicting default policies for " + scope);
        }
    }

    public static ParseResult parseFile(Path path) throws IOException {
        return parseLines(Files.readAllLines(path, StandardCharsets.UTF_8));
    }

    public static ParseResult parseLines(List<String> lines) {
        List<Rule> rules = new ArrayList<>();
        Map<String, String> policies = new LinkedHashMap<>();
        List<ParseResult.SkippedLine> skipped = new ArrayList<>();
        Set<String> seenTables = new HashSet<>();

        String table = "filter";
        boolean insideTable = false;
        boolean explicitTables = false;
        boolean unscopedEntries = false;

        for (int index = 0; index < lines.size(); index++) {
            int lineNumber = index + 1;
            String raw = lines.get(index);
            String text = clean(raw);

            if (text.isBlank() || text.startsWith("#")) {
                continue;
            }

            if (text.startsWith("*")) {
                String next = text.substring(1).strip();
                boolean invalid = insideTable || unscopedEntries
                        || !TABLES.contains(next) || !seenTables.add(next);
                explicitTables = true;
                insideTable = true;
                table = invalid ? "" : next;

                if (invalid) {
                    skipped.add(new ParseResult.SkippedLine(lineNumber, raw,
                            "Unsupported, repeated, mixed or unclosed table section",
                            "", ""));
                }
                continue;
            }

            if (text.equals("COMMIT")) {
                if (!insideTable) {
                    skipped.add(new ParseResult.SkippedLine(lineNumber, raw,
                            "COMMIT outside a table section", "", ""));
                }
                insideTable = false;
                table = "";
                continue;
            }

            try {
                if (table.isEmpty() || (explicitTables && !insideTable)) {
                    throw invalid("Rule or policy outside a valid table section");
                }

                if (!insideTable) {
                    unscopedEntries = true;
                }

                if (text.startsWith(":") || text.matches("^(?:-P|--policy)(?:\\s.*)?$")) {
                    parsePolicy(text, table, policies);
                } else {
                    rules.add(parseRuleLine(lineNumber, raw, table));
                }

            } catch (IllegalArgumentException e) {
                skipped.add(new ParseResult.SkippedLine(lineNumber, raw,
                        e.getMessage(), table, inferChain(text)));
            }
        }

        if (insideTable) {
            skipped.add(new ParseResult.SkippedLine(lines.size() + 1, "",
                    "Table section missing COMMIT", table, ""));
        }

        return new ParseResult(rules, policies, skipped);
    }

    private static String inferChain(String text) {
        // Best-effort location only. Unknown chain is kept as an empty string.
        String value = stripCounters(text);
        if (value.startsWith(":")) {
            String chain = value.substring(1).split("\\s+", 2)[0];
            return validChain(chain) ? chain : "";
        }

        String[] parts = value.split("\\s+", 3);
        if (parts.length >= 2 && Set.of("-A", "-P").contains(alias(parts[0])) && validChain(parts[1])) {
            return parts[1];
        }
        return "";
    }

    private static String requiredValue(List<String> tokens, int index) {
        if (index + 1 >= tokens.size()) {
            throw invalid("Missing value for " + tokens.get(index));
        }
        String value = tokens.get(index + 1);
        // A quoted comment may legitimately begin with '-' or be empty.
        boolean comment = tokens.get(index).equals("--comment");
        if (!comment && (value.isEmpty() || value.startsWith("-") || value.equals("!"))) {
            throw invalid("Missing or invalid value for " + tokens.get(index));
        }
        return value;
    }

    private static boolean validChain(String chain) {
        return !chain.startsWith("-") && CHAIN_NAME.matcher(chain).matches();
    }

    private static String alias(String option) {
        return ALIASES.getOrDefault(option, option);
    }

    private static String clean(String text) {
        String value = text.strip();
        if (value.startsWith("\uFEFF")) {
            value = value.substring(1).stripLeading();
        }
        return value;
    }

    private static String stripCounters(String text) {
        return COUNTERS.matcher(text).replaceFirst("");
    }

    private static IllegalArgumentException invalid(String reason) {
        return new IllegalArgumentException(reason);
    }
}
