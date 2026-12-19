package firewall;

import firewall.analysis.AnalysisConfig;
import firewall.analysis.InvestigationService;
import firewall.model.RuleRisk;
import firewall.parser.RuleParser;
import firewall.report.ReportWriter;
import firewall.storage.SnapshotStore;
import firewall.storage.SnapshotStore.Snapshot;
import firewall.storage.SnapshotStore.SnapshotInfo;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/**
 * Command-line entry point. The Python interface calls these same commands.
 * All analysis is read-only; this program never applies firewall rules.
 */
public final class Main {

    private record Options(Path store, Path configFile, Integer minPrefix,
                           Path output, List<String> command) {}

    //* Example: java -cp target/classes firewall.Main help
    public static void main(String[] args) {
        int code = run(args, System.out, System.err);
        if (code != 0) System.exit(code);
    }

    //* Example: run(["list"], out, err) returns 0; invalid options return 2.
    public static int run(String[] args, PrintStream out, PrintStream err) {
        try {
            Options options = parseOptions(args);
            List<String> command = options.command();
            if (command.isEmpty() || command.equals(List.of("help"))) {
                help(out);
                return 0;
            }

            AnalysisConfig config = options.configFile() == null
                    ? AnalysisConfig.defaults()
                    : AnalysisConfig.load(options.configFile());

            if (options.minPrefix() != null) {
                config = config.withMinPrefix(options.minPrefix());
            }

            ReportWriter writer = new ReportWriter(config);
            String operation = command.getFirst();
            List<String> values = command.subList(1, command.size());

            if (operation.equals("analyze")) {
                requireCount(values, 1, "analyze FILE");
                Path file = Path.of(values.getFirst());
                String raw = Files.readString(file, StandardCharsets.UTF_8);
                Snapshot snapshot = new Snapshot("local", file.getFileName().toString(),
                        Files.getLastModifiedTime(file).toInstant(), raw,
                        RuleParser.parseLines(raw.lines().toList()));
                emit(writer, options.output(), writer.analysisJson(snapshot), out);
                return 0;
            }

            SnapshotStore store = new SnapshotStore(options.store());
            String json;

            switch (operation) {
                case "save" -> {
                    requireCount(values, 3, "save SYSTEM SNAPSHOT FILE");
                    if (options.output() != null) throw invalid("save does not use --output");
                    Snapshot saved = store.save(values.get(0), values.get(1), Path.of(values.get(2)));
                    json = infoJson(new SnapshotInfo(saved.systemId(), saved.name(), saved.savedAt()));
                }
                case "list" -> {
                    if (values.size() > 1) throw invalid("list [SYSTEM]");
                    json = listJson(store, values.isEmpty() ? null : values.getFirst());
                }
                case "report", "parsed", "cleanup" -> {
                    requireCount(values, 2, operation + " SYSTEM SNAPSHOT");
                    Snapshot snapshot = store.load(values.get(0), values.get(1));
                    json = switch (operation) {
                        case "report" -> writer.analysisJson(snapshot);
                        case "parsed" -> writer.parsedJson(snapshot);
                        default -> writer.cleanupJson(snapshot);
                    };
                }
                case "investigate" -> {
                    requireCount(values, 3, "investigate SYSTEM SNAPSHOT LINE");
                    Snapshot snapshot = store.load(values.get(0), values.get(1));
                    int line = positiveLine(values.get(2));
                    json = writer.investigationJson(snapshot, line);
                }
                case "interactive" -> {
                    requireCount(values, 2, "interactive SYSTEM SNAPSHOT");
                    if (options.output() != null) throw invalid("interactive does not use --output");
                    Snapshot snapshot = store.load(values.get(0), values.get(1));
                    interactive(config, snapshot, out);
                    return 0;
                }
                case "compare" -> {
                    requireCount(values, 4, "compare SYSTEM BEFORE SYSTEM AFTER");
                    Snapshot before = store.load(values.get(0), values.get(1));
                    Snapshot after = store.load(values.get(2), values.get(3));
                    json = writer.comparisonJson(before, after);
                }
                case "combine" -> {
                    if (values.isEmpty() || values.size() % 2 != 0) {
                        throw invalid("combine SYSTEM SNAPSHOT [SYSTEM SNAPSHOT ...]");
                    }
                    List<Snapshot> snapshots = new ArrayList<>();
                    for (int i = 0; i < values.size(); i += 2) {
                        snapshots.add(store.load(values.get(i), values.get(i + 1)));
                    }
                    json = writer.combinedJson(snapshots);
                }
                case "evidence" -> {
                    requireCount(values, 3, "evidence SYSTEM SNAPSHOT ZIP_FILE");
                    if (options.output() != null) throw invalid("evidence uses its ZIP_FILE argument");
                    Snapshot snapshot = store.load(values.get(0), values.get(1));
                    Path output = Path.of(values.get(2));
                    writer.writeEvidenceBundle(snapshot, output);
                    out.println("Evidence saved: " + output.toAbsolutePath().normalize());
                    return 0;
                }
                default -> throw invalid("Unknown command: " + operation);
            }
            emit(writer, options.output(), json, out);
            return 0;

        } catch (IllegalArgumentException e) {
            err.println("Invalid command or input: " + e.getMessage());
            err.println("Run help for available commands.");
            return 2;
        } catch (IOException e) {
            err.println("File operation failed: " + e.getMessage());
            return 1;
        }
    }

    //* Example: --min-prefix 24 --store snapshots report web monday.
    // Global options MUST appear before the command.
    private static Options parseOptions(String[] args) {
        Path store = Path.of("snapshots");
        Path configFile = null;
        Integer minPrefix = null;
        Path output = null;
        Set<String> seen = new HashSet<>();

        int index = 0;
        while (index < args.length && args[index].startsWith("--")) {
            String option = args[index++];
            if (option.equals("--help")) {
                if (index != args.length) throw invalid("--help must be the last argument");
                return new Options(store, configFile, minPrefix, output, List.of("help"));
            }
            if (!seen.add(option)) throw invalid("Repeated option: " + option);
            if (index >= args.length) throw invalid("Missing value for " + option);
            String value = args[index++];

            switch (option) {
                case "--store" -> store = Path.of(value);
                case "--config" -> configFile = Path.of(value);
                case "--min-prefix" -> {
                    minPrefix = Integer.parseInt(value);
                    if (minPrefix < 0 || minPrefix > 32) {
                        throw invalid("Prefix must be between 0 and 32");
                    }
                }
                case "--output" -> output = Path.of(value);
                default -> throw invalid("Unknown option: " + option);
            }
        }

        return new Options(store, configFile, minPrefix, output,
                List.copyOf(Arrays.asList(args).subList(index, args.length)));
    }

    //* Example: emit(writer, null, json, out) prints JSON to the terminal.
    private static void emit(ReportWriter writer, Path output,
                             String json, PrintStream out) throws IOException {
        if (output == null) {
            out.println(json.stripTrailing());
        } else {
            writer.writeJson(output, json);
            out.println("Report saved: " + output.toAbsolutePath().normalize());
        }
    }

    //* Example: save web monday FILE requires exactly three arguments.
    private static void requireCount(List<String> args, int count, String usage) {
        if (args.size() != count) throw invalid("Usage: " + usage);
    }

    //* Example: positiveLine("33") returns 33; "0" is invalid.
    private static int positiveLine(String text) {
        int line = Integer.parseInt(text);
        if (line < 1) throw invalid("Line number must be positive");
        return line;
    }

    //* Example: listJson(store, null) lists every system and its saved snapshots.
    private static String listJson(SnapshotStore store, String system) throws IOException {
        List<String> systems = system == null ? store.listSystems() : List.of(system);
        StringJoiner result = new StringJoiner(",", "{\"systems\":[", "]}");

        for (String id : systems) {
            // store.list also validates the system name.
            List<SnapshotInfo> snapshots = store.list(id);
            StringJoiner array = new StringJoiner(",", "[", "]");
            for (SnapshotInfo snapshot : snapshots) array.add(infoJson(snapshot));
            result.add("{\"systemId\":" + safeName(id)
                    + ",\"snapshots\":" + array + "}");
        }
        return result.toString();
    }

    //* Example: infoJson(info) gives {"systemId":"web","name":"monday",...}.
    private static String infoJson(SnapshotInfo info) {
        return "{\"systemId\":" + safeName(info.systemId())
                + ",\"name\":" + safeName(info.name())
                + ",\"savedAt\":\"" + info.savedAt() + "\"}";
    }

    //* Example: safeName("web-server") -> "\"web-server\"".
    // All identifiers use a restricted alphabet, so no JSON escaping is needed here.
    private static String safeName(String name) {
        if (!name.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,63}")) {
            throw invalid("Invalid system/snapshot identifier");
        }
        return "\"" + name + "\"";
    }

    //* Example: enter 33 to investigate that rule, or q to exit.
    private static void interactive(AnalysisConfig config, Snapshot snapshot, PrintStream out) {
        InvestigationService service = new InvestigationService(config, snapshot.parsed());

        out.println("Available rules (original file line numbers):");
        for (RuleRisk risk : service.rankedRules()) {
            out.printf("Line %d | %-12s | %s%n",
                    risk.lineNumber(), risk.riskLevel(), risk.rule().getRaw());
        }

        Scanner scanner = new Scanner(System.in, StandardCharsets.UTF_8);
        while (true) {
            out.print("Select line number (q to exit): ");
            out.flush();
            if (!scanner.hasNextLine()) break;
            String input = scanner.nextLine().strip();
            if (input.equalsIgnoreCase("q")) break;
            try {
                out.println(InvestigationService.describe(service.investigate(positiveLine(input))));
            } catch (IllegalArgumentException e) {
                out.println("Cannot select rule: " + e.getMessage());
            }
        }
    }

    //* Example: invalid("Unknown command") produces a clear argument exception.
    private static IllegalArgumentException invalid(String message) {
        return new IllegalArgumentException(message);
    }

    //* Example: help prints the command syntax and all available operations.
    private static void help(PrintStream out) {
        out.println("""
                Firewall Rule Analyzer — Week 3
                Usage: java -cp target/classes firewall.Main [OPTIONS] COMMAND

                Options (before command):
                  --store DIR          Snapshot directory (default: snapshots)
                  --config FILE        Risk configuration properties
                  --min-prefix N       Broad-source prefix limit (default: 24)
                  --output FILE        Save JSON rather than print it; no overwrite

                Commands:
                  analyze FILE
                  save SYSTEM SNAPSHOT FILE
                  list [SYSTEM]
                  report SYSTEM SNAPSHOT
                  parsed SYSTEM SNAPSHOT
                  compare SYSTEM BEFORE SYSTEM AFTER
                  investigate SYSTEM SNAPSHOT LINE
                  interactive SYSTEM SNAPSHOT
                  cleanup SYSTEM SNAPSHOT
                  evidence SYSTEM SNAPSHOT ZIP_FILE
                  combine SYSTEM SNAPSHOT [SYSTEM SNAPSHOT ...]
                  help

                Reports describe possible risk in exported rules, not verified live exposure.
                """);
    }
}
