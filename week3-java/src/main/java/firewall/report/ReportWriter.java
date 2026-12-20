package firewall.report;

import firewall.analysis.*;
import firewall.model.*;
import firewall.storage.SnapshotStore.Snapshot;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Read-only report generation. No firewall commands are executed.
 * JSON schema version 1 is intended for the Java CLI and Python interface.
 */
public final class ReportWriter {

    private static final int SCHEMA_VERSION = 1;
    private final AnalysisConfig config;

    //* Example: new ReportWriter(AnalysisConfig.defaults()).
    public ReportWriter(AnalysisConfig config) {
        this.config = Objects.requireNonNull(config);
    }

    //* Example: parsedJson(monday) describes each normalized rule and its original line.
    public String parsedJson(Snapshot snapshot) {
        return toJson(parsedMap(snapshot));
    }

    //* Example: analysisJson(monday) gives rules, ranked scores and explanations.
    public String analysisJson(Snapshot snapshot) {
        return toJson(analysisMap(snapshot));
    }

    //* Example: compare Monday's rules with Tuesday's rules, exporting new exposures.
    public String comparisonJson(Snapshot before, Snapshot after) {
        var comparison = new SnapshotComparator(config).compare(before, after);

        Map<String, Object> counts = new LinkedHashMap<>();
        for (var kind : SnapshotComparator.Kind.values()) {
            counts.put(kind.name(), comparison.count(kind));
        }

        return toJson(object(
                "schemaVersion", SCHEMA_VERSION,
                "reportType", "comparison",
                "config", configMap(),
                "before", snapshotInfo(before),
                "after", snapshotInfo(after),
                "counts", counts,
                "unchangedWithoutTrackedChanges", comparison.unchangedCount(),
                "changes", comparison.changes().stream().map(ReportWriter::changeMap).toList(),
                "rankedNewExposures", comparison.rankedNewExposures().stream()
                        .map(ReportWriter::changeMap).toList(),
                "policyChanges", comparison.policyChanges().stream()
                        .map(p -> object("scope", p.scope(), "before", p.before(),
                                "after", p.after(), "newlyPermissive", p.newlyPermissive()))
                        .toList(),
                "warnings", comparison.warnings(),
                "interpretation", "Potential exposures inferred from the rules, not verified live reachability."
        ));
    }

    //* Example: investigationJson(monday, 33) shows all context for line 33.
    public String investigationJson(Snapshot snapshot, int lineNumber) {
        var result = new InvestigationService(config, snapshot.parsed())
                .investigate(lineNumber);

        return toJson(object(
                "schemaVersion", SCHEMA_VERSION,
                "reportType", "investigation",
                "config", configMap(),
                "snapshot", snapshotInfo(snapshot),
                "selected", ruleMap(result.selected()),
                "risk", riskMap(result.risk()),
                "defaultPolicy", result.defaultPolicy(),
                "chainRules", result.chainRules().stream().map(ReportWriter::ruleMap).toList(),
                "relatedRules", result.relatedRules().stream()
                        .map(r -> object("rule", ruleMap(r.entry()),
                                "position", r.position().name(),
                                "matchRelationship", r.matchRelationship().name(),
                                "actionRelationship", r.actionRelationship().name(),
                                "linkedFindings", r.linkedFindings().stream()
                                        .map(Finding.Kind::key).toList()))
                        .toList(),
                "findings", result.findings().stream().map(ReportWriter::findingMap).toList(),
                "skipped", result.skipped().stream().map(ReportWriter::skippedMap).toList()
        ));
    }

    //* Example: cleanupJson(monday) gives grouped removal suggestions in review order.
    public String cleanupJson(Snapshot snapshot) {
        var plan = new CleanupPlanner(config).plan(snapshot.parsed());

        return toJson(object(
                "schemaVersion", SCHEMA_VERSION,
                "reportType", "cleanup",
                "config", configMap(),
                "snapshot", snapshotInfo(snapshot),
                "originalRuleCount", plan.originalRuleCount(),
                "projectedRuleCount", plan.projectedRuleCount(),
                "steps", plan.steps().stream().map(ReportWriter::removalMap).toList(),
                "groups", plan.groups().stream()
                        .map(g -> object("scope", g.scope(),
                                "retainedRule", ruleMap(g.retainedRule()),
                                "defaultPolicy", g.defaultPolicy(),
                                "removals", g.removals().stream()
                                        .map(ReportWriter::removalMap).toList()))
                        .toList(),
                "retainedRules", plan.retainedRules().stream().map(ReportWriter::ruleMap).toList(),
                "manualReview", plan.manualReview().stream()
                        .map(r -> object("rule", ruleMap(r.rule()), "findings",
                                r.findings().stream().map(ReportWriter::findingMap).toList()))
                        .toList(),
                "warnings", plan.warnings()
        ));
    }

    //* Example: combinedJson(List.of(webMonday, webTuesday, dbMonday))
    // creates two systems, with the two web snapshots grouped together.
    public String combinedJson(List<Snapshot> snapshots) {
        Objects.requireNonNull(snapshots);
        Map<String, List<Map<String, Object>>> systems = new TreeMap<>();
        Map<String, Set<String>> names = new HashMap<>();

        for (Snapshot snapshot : snapshots) {
            Objects.requireNonNull(snapshot);
            if (!names.computeIfAbsent(snapshot.systemId(), k -> new HashSet<>())
                    .add(snapshot.name())) {
                throw new IllegalArgumentException("Repeated system/snapshot: "
                        + snapshot.systemId() + "/" + snapshot.name());
            }
            systems.computeIfAbsent(snapshot.systemId(), k -> new ArrayList<>())
                    .add(analysisMap(snapshot));
        }

        List<Map<String, Object>> groups = new ArrayList<>();
        systems.forEach((system, reports) -> groups.add(object(
                "systemId", system, "snapshots", reports)));

        return toJson(object(
                "schemaVersion", SCHEMA_VERSION,
                "reportType", "combined",
                "config", configMap(),
                "systemCount", systems.size(),
                "snapshotCount", snapshots.size(),
                "systems", groups
        ));
    }

    //* Example: writeJson(Path.of("reports/monday.json"), analysisJson(monday)).
    public void writeJson(Path destination, String json) throws IOException {
        writeNew(destination, json.getBytes(StandardCharsets.UTF_8));
    }

    //* Example: writeEvidenceBundle(monday, Path.of("reports/monday.zip")).
    // The archive contains the raw export, parsed rules, report and checksums.
    public void writeEvidenceBundle(Snapshot snapshot, Path destination) throws IOException {
        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put("raw.rules", snapshot.rawExport().getBytes(StandardCharsets.UTF_8));
        files.put("parsed.json", parsedJson(snapshot).getBytes(StandardCharsets.UTF_8));
        files.put("analysis.json", analysisJson(snapshot).getBytes(StandardCharsets.UTF_8));

        Map<String, Object> checksums = new LinkedHashMap<>();
        files.forEach((name, bytes) -> checksums.put(name, object(
                "bytes", bytes.length, "sha256", sha256(bytes))));

        files.put("manifest.json", toJson(object(
                "schemaVersion", SCHEMA_VERSION,
                "snapshot", snapshotInfo(snapshot),
                "config", configMap(),
                "files", checksums,
                "note", "Checksums detect mismatches; they are not signatures or proof of authenticity."
        )).getBytes(StandardCharsets.UTF_8));

        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(buffer, StandardCharsets.UTF_8)) {
            for (var file : files.entrySet()) {
                zip.putNextEntry(new ZipEntry(file.getKey()));
                zip.write(file.getValue());
                zip.closeEntry();
            }
        }
        writeNew(destination, buffer.toByteArray());
    }

    //* Example: a parsed TCP/22 rule has sources=[], ports=["22"] and lineNumber=4.
    private Map<String, Object> parsedMap(Snapshot snapshot) {
        return object(
                "schemaVersion", SCHEMA_VERSION,
                "reportType", "parsed",
                "snapshot", snapshotInfo(snapshot),
                "rules", snapshot.entries().stream().map(ReportWriter::ruleMap).toList(),
                "policies", new TreeMap<>(snapshot.parsed().policies()),
                "skipped", snapshot.parsed().skipped().stream()
                        .map(ReportWriter::skippedMap).toList()
        );
    }

    //* Example: a /24 ACCEPT has a broad_source finding, with a score contribution of 25.
    private Map<String, Object> analysisMap(Snapshot snapshot) {
        List<Finding> findings = new FirewallAnalyzer(config).analyze(snapshot.parsed());
        RiskScorer scorer = new RiskScorer(config);
        List<RuleRisk> risks = scorer.rank(scorer.score(snapshot.parsed(), findings));

        Map<Integer, RuleIdentity.Entry> byLine = new HashMap<>();
        for (var entry : snapshot.entries()) {
            byLine.put(entry.rule().getLineNumber(), entry);
        }

        Map<String, Integer> levels = new TreeMap<>();
        for (String level : List.of("NONE", "LOW", "MEDIUM", "HIGH", "NOT_ASSESSED")) {
            levels.put(level, 0);
        }
        for (RuleRisk risk : risks) {
            levels.merge(risk.riskLevel(), 1, Integer::sum);
        }

        // Policy findings apply to entire chains, not an arbitrary rule line.
        List<Map<String, Object>> policyFindings = new ArrayList<>();
        for (String scope : List.of("filter/INPUT", "filter/FORWARD")) {
            if ("ACCEPT".equals(snapshot.parsed().policies().get(scope))) {
                policyFindings.add(object("kind", "permissive_default_policy",
                        "scope", scope, "policy", "ACCEPT",
                        "title", "Permissive default policy",
                        "explanation", "Traffic reaching the end of this chain without a terminating decision is accepted.",
                        "recommendation", "Review whether the default policy matches the intended filtering policy."));
            }
        }
        Map<Integer, List<Finding>> contextByLine = new HashMap<>();
        for (Finding f : findings) {
            for (int line : f.relatedLines()) {
                contextByLine.computeIfAbsent(line, k -> new ArrayList<>()).add(f);
            }
        }
        List<String> warnings = new ArrayList<>();
        if (!snapshot.parsed().skipped().isEmpty())
            warnings.add("Incomplete input: skipped lines may affect behavior.");
        if (risks.stream().anyMatch(r -> !r.inScope()))
            warnings.add("Some parsed rules are outside the supported assessment scope.");

        return object(
                "schemaVersion", SCHEMA_VERSION,
                "reportType", "analysis",
                "snapshot", snapshotInfo(snapshot),
                "config", configMap(),
                "summary", object("ruleCount", risks.size(),
                        "findingCount", findings.size(),
                        "policyFindingCount", policyFindings.size(),
                        "skippedCount", snapshot.parsed().skipped().size(),
                        "riskLevels", levels),
                "rankedRules", risks.stream()
                        .map(r -> object("rule", ruleMap(byLine.get(r.lineNumber())),
                                "risk", riskMap(r),
                                "relatedFindings", contextByLine.getOrDefault(r.lineNumber(), List.of())
                                        .stream().map(ReportWriter::findingMap).toList())).toList(),
                "policyFindings", policyFindings,
                "findings", findings.stream().map(ReportWriter::findingMap).toList(),
                "policies", new TreeMap<>(snapshot.parsed().policies()),
                "skipped", snapshot.parsed().skipped().stream()
                        .map(ReportWriter::skippedMap).toList(),
                "warnings", warnings,
                "interpretation", "Review-priority scores, not exploitation probabilities or proof of safety."
        );
    }

    //* Example: systemId="web", name="monday", savedAt="2026-12-19T00:00:00Z".
    private static Map<String, Object> snapshotInfo(Snapshot snapshot) {
        return object("systemId", snapshot.systemId(), "name", snapshot.name(),
                "savedAt", snapshot.savedAt().toString());
    }

    //* Example: minPrefix=24, sourceThreshold=256 and weight broad_source=25.
    private Map<String, Object> configMap() {
        return object("minPrefix", config.minPrefix(),
                "sourceThreshold", config.sourceThreshold(),
                "portThreshold", config.portThreshold(),
                "riskyPorts", config.riskyPorts().stream().sorted().toList(),
                "weights", new TreeMap<>(config.weights()),
                "mediumThreshold", config.mediumThreshold(),
                "highThreshold", config.highThreshold(),
                "latentMultiplier", config.latentMultiplier());
    }

    //* Example: line 3 becomes a JSON object including its normalized fields and original text.
    private static Map<String, Object> ruleMap(RuleIdentity.Entry entry) {
        if (entry == null) return null;
        Rule rule = entry.rule();
        return object(
                "id", entry.id(),
                "fingerprint", entry.fingerprint(),
                "matchFingerprint", entry.matchFingerprint(),
                "occurrence", entry.occurrence(),
                "chainPosition", entry.chainPosition(),
                "lineNumber", rule.getLineNumber(),
                "scope", rule.getScope(),
                "table", rule.getTable(),
                "chain", rule.getChain(),
                "protocol", rule.getProtocol(),
                "sources", rule.getSources().stream().map(Network::toString).toList(),
                "ports", rule.getPorts().stream().map(PortRange::toString).toList(),
                "extras", new TreeMap<>(rule.getExtras()),
                "target", rule.getTarget(),
                "targetArgs", rule.getTargetArgs(),
                "raw", rule.getRaw()
        );
    }

    //* Example: a broad_source finding records the exact triggering criteria.
    private static Map<String, Object> findingMap(Finding finding) {
        return object("id", finding.id(), "kind", finding.kind().key(),
                "affectedLines", finding.affectedLines(), "relatedLines", finding.relatedLines(),
                "title", finding.title(), "explanation", finding.explanation(),
                "criteria", new TreeMap<>(finding.criteria()),
                "recommendation", finding.recommendation());
    }

    //* Example: an unsupported rule has score=null, not a misleading zero score.
    private static Map<String, Object> riskMap(RuleRisk risk) {
        if (risk == null) return null;
        return object("lineNumber", risk.lineNumber(),
                "score", risk.inScope() ? risk.score() : null,
                "rawScore", risk.inScope() ? risk.rawScore() : null,
                "riskLevel", risk.riskLevel(),
                "inScope", risk.inScope(),
                "analysisComplete", risk.analysisComplete(),
                "reachability", risk.reachability(),
                "shadowed", risk.shadowed(),
                "scoreComponents", new TreeMap<>(risk.scoreComponents()),
                "scoreNotes", scoreNotes(risk),
                "findings", risk.findings().stream().map(ReportWriter::findingMap).toList());
    }

    private static Map<String, String> scoreNotes(RuleRisk risk) {
        Map<String, String> notes = new TreeMap<>();
        for (Finding f : risk.findings()) {
            String key = f.kind().key();
            double value = risk.contribution(f.kind());
            String note = "Counted once for this category; every finding is retained.";
            if (f.kind() == Finding.Kind.UNRESTRICTED_ACCEPT) {
                note = "Composite summary: only any top-up to its configured minimum is counted.";
            } else if (f.kind() == Finding.Kind.CONFLICT && value == 0
                    && risk.findings().stream().noneMatch(other -> other.kind() == Finding.Kind.CONFLICT
                            && "equivalent".equals(other.criteria().get("overlap")))) {
                note = "Informational possible overlap; its matching intersection is not established by this check.";
            } else if (value == 0) {
                note = "Zero contribution under the configured weights or exposure adjustment.";
            }
            if (risk.shadowed() && Set.of("unrestricted_accept", "risky_port",
                    "broad_source", "broad_ports", "broad_protocol").contains(key)) {
                note += " Proven shadowing: configured latent exposure multiplier applied.";
            }
            notes.put(key, note);
        }
        return notes;
    }

    //* Example: an invalid CIDR on line 8 is preserved with its parser error.
    private static Map<String, Object> skippedMap(ParseResult.SkippedLine skipped) {
        return object("lineNumber", skipped.lineNumber(), "raw", skipped.raw(),
                "reason", skipped.reason(), "table", skipped.table(), "chain", skipped.chain());
    }

    //* Example: an ADDED rule has before=null and a populated after object.
    private static Map<String, Object> changeMap(SnapshotComparator.RuleChange change) {
        return object("kind", change.kind().name(),
                "before", ruleMap(change.before()), "after", ruleMap(change.after()),
                "beforeRisk", riskMap(change.beforeRisk()), "afterRisk", riskMap(change.afterRisk()),
                "reordered", change.reordered(), "riskChanged", change.riskChanged(),
                "riskDelta", change.riskDelta(), "possibleNewExposure", change.possibleNewExposure(),
                "exposurePriority", change.exposurePriority());
    }

    //* Example: step 1 suggests reviewing removal of line 4, witnessed by line 2.
    private static Map<String, Object> removalMap(CleanupPlanner.RemovalStep step) {
        return object("step", step.step(), "rule", ruleMap(step.rule()),
                "reason", step.reason().name(), "witnessLine", step.witnessLine(),
                "defaultPolicy", step.defaultPolicy(), "evidence", findingMap(step.evidence()));
    }

    //* Example: object("port", 22, "allow", true) creates an ordered Map.
    private static Map<String, Object> object(Object... pairs) {
        if (pairs.length % 2 != 0) throw new IllegalArgumentException("Expected key/value pairs");
        Map<String, Object> result = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            result.put((String) pairs[i], pairs[i + 1]);
        }
        return result;
    }

    //* Example: toJson(List.of(22, 443)) returns "[22,443]" followed by a newline.
    // Handles only the types our report schema uses; no reflection or dependencies.
    private static String toJson(Object value) {
        StringBuilder out = new StringBuilder();
        appendJson(out, value);
        return out.append('\n').toString();
    }

    //* Example: a Map becomes a JSON object; a List becomes a JSON array.
    private static void appendJson(StringBuilder out, Object value) {
        if (value == null) {
            out.append("null");
        } else if (value instanceof String s) {
            appendString(out, s);
        } else if (value instanceof Boolean b) {
            out.append(b);
        } else if (value instanceof Number n) {
            if (!Double.isFinite(n.doubleValue())) {
                throw new IllegalArgumentException("Non-finite JSON number");
            }
            out.append(n);
        } else if (value instanceof Map<?, ?> map) {
            out.append('{');
            boolean first = true;
            for (var item : map.entrySet()) {
                if (!first) out.append(',');
                appendString(out, (String) item.getKey());
                out.append(':');
                appendJson(out, item.getValue());
                first = false;
            }
            out.append('}');
        } else if (value instanceof Iterable<?> list) {
            out.append('[');
            boolean first = true;
            for (Object item : list) {
                if (!first) out.append(',');
                appendJson(out, item);
                first = false;
            }
            out.append(']');
        } else {
            throw new IllegalArgumentException("Unsupported JSON value: " + value.getClass());
        }
    }

    //* Example: a double quote inside a comment is escaped instead of ending the JSON string.
    private static void appendString(StringBuilder out, String value) {
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                default -> {
                    if (ch < 0x20 || Character.isSurrogate(ch)) {
                        out.append(String.format(Locale.ROOT, "\\u%04x", (int) ch));
                    } else {
                        out.append(ch);
                    }
                }
            }
        }
        out.append('"');
    }

    //* Example: sha256(bytes) gives a 64-character hexadecimal checksum.
    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    //* Example: writes reports/result.json; refuses to overwrite an existing result.
    private static void writeNew(Path destination, byte[] bytes) throws IOException {
        Path path = destination.toAbsolutePath().normalize();
        Path parent = path.getParent();
        if (parent == null) throw new IOException("Invalid report destination");
        Files.createDirectories(parent);
        if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new FileAlreadyExistsException(path.toString());
        }

        Path temp = Files.createTempFile(parent, ".report-", ".tmp");
        try {
            Files.write(temp, bytes);
            Files.move(temp, path); // No REPLACE_EXISTING.
        } finally {
            Files.deleteIfExists(temp);
        }
    }
}
