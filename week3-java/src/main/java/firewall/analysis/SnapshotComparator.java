package firewall.analysis;

import firewall.model.Finding;
import firewall.model.RuleRisk;
import firewall.storage.SnapshotStore.Snapshot;

import java.util.*;
import java.util.stream.Collectors;

public final class SnapshotComparator {

    private static final Set<Finding.Kind> EXPOSURE_KINDS = EnumSet.of(
            Finding.Kind.UNRESTRICTED_ACCEPT,
            Finding.Kind.RISKY_PORT,
            Finding.Kind.BROAD_SOURCE,
            Finding.Kind.BROAD_PORTS,
            Finding.Kind.BROAD_PROTOCOL
    );

    private final RiskScorer scorer;

    public enum Kind { ADDED, REMOVED, MODIFIED, UNCHANGED }

    public record RuleChange(
            Kind kind,
            RuleIdentity.Entry before,
            RuleIdentity.Entry after,
            RuleRisk beforeRisk,
            RuleRisk afterRisk,
            boolean reordered,
            boolean riskChanged,
            boolean possibleNewExposure) {

        //* Example: old score 25, new score 40 -> 15.0.
        // null means one side is absent or was not assessed.
        public Double riskDelta() {
            if (beforeRisk == null || afterRisk == null
                    || !beforeRisk.inScope() || !afterRisk.inScope()) {
                return null;
            }
            return Math.round((afterRisk.score() - beforeRisk.score()) * 100.0) / 100.0;
        }

        //* Example: risky_port=40 and broad_ports=25 -> priority 65.
        public double exposurePriority() {
            if (afterRisk == null || !afterRisk.inScope()) return 0.0;

            double sum = EXPOSURE_KINDS.stream()
                    .mapToDouble(afterRisk::contribution).sum();

            return Math.round(Math.min(100.0, sum) * 100.0) / 100.0;
        }
    }

    public record PolicyChange(String scope, String before, String after) {

        //* Example: filter/INPUT changes from DROP to ACCEPT -> true.
        public boolean newlyPermissive() {
            return scope.startsWith("filter/")
                    && "DROP".equals(before) && "ACCEPT".equals(after);
        }
    }

    public record Comparison(
            Snapshot before, Snapshot after,
            List<RuleChange> changes,
            int unchangedCount,
            List<PolicyChange> policyChanges,
            List<String> warnings) {

        public Comparison {
            changes = List.copyOf(changes);
            policyChanges = List.copyOf(policyChanges);
            warnings = List.copyOf(warnings);
        }

        //* Example: exposure priorities 25, 60, 40 -> 60, 40, 25.
        public List<RuleChange> rankedNewExposures() {
            return changes.stream()
                    .filter(RuleChange::possibleNewExposure)
                    .sorted(Comparator.comparingDouble(RuleChange::exposurePriority)
                            .reversed()
                            .thenComparing(Comparator.comparingDouble(
                                    (RuleChange c) -> c.afterRisk().score()).reversed())
                            .thenComparingInt(c -> c.after().rule().getLineNumber()))
                    .toList();
        }

        //* Example: count(ADDED) returns the number of added occurrences.
        public long count(Kind kind) {
            if (kind == Kind.UNCHANGED) {
                return unchangedCount + changes.stream()
                        .filter(c -> c.kind() == Kind.UNCHANGED).count();
            }
            return changes.stream().filter(c -> c.kind() == kind).count();
        }
    }

    private record Pair(RuleIdentity.Entry before, RuleIdentity.Entry after) {}

    //* Example: new SnapshotComparator(AnalysisConfig.defaults()).
    public SnapshotComparator(AnalysisConfig config) {
        this.scorer = new RiskScorer(config);
    }

    //* Example: compare(monday, tuesday) produces all detected changes.
    public Comparison compare(Snapshot before, Snapshot after) {
        Objects.requireNonNull(before);
        Objects.requireNonNull(after);

        List<String> warnings = new ArrayList<>();

        if (!before.systemId().equals(after.systemId())) {
            warnings.add("Different systems: differences are not evidence of changes over time.");
        }

        if (!before.parsed().skipped().isEmpty()
                || !after.parsed().skipped().isEmpty()) {
            warnings.add("Input incomplete: skipped lines may change actual filtering behavior."
                    + " Before: " + before.parsed().skipped().size()
                    + "; after: " + after.parsed().skipped().size());
        }

        Map<Integer, RuleRisk> oldRisks = byLine(scorer.score(before.parsed()));
        Map<Integer, RuleRisk> newRisks = byLine(scorer.score(after.parsed()));

        long oldUnassessed = oldRisks.values().stream().filter(r -> !r.inScope()).count();
        long newUnassessed = newRisks.values().stream().filter(r -> !r.inScope()).count();
        if (oldUnassessed > 0 || newUnassessed > 0) {
            warnings.add("Some parsed rules are outside risk assessment scope."
                    + " Before: " + oldUnassessed + "; after: " + newUnassessed);
        }

        List<RuleIdentity.Entry> oldEntries = before.entries();
        List<RuleIdentity.Entry> newEntries = after.entries();

        Map<String, RuleIdentity.Entry> remainingNew = new LinkedHashMap<>();
        for (var entry : newEntries) remainingNew.put(entry.id(), entry);

        List<Pair> pairs = new ArrayList<>();
        List<RuleIdentity.Entry> remainingOld = new ArrayList<>();

        // First match identical normalized rules, including their occurrences.
        for (var old : oldEntries) {
            var exact = remainingNew.remove(old.id());
            if (exact == null) remainingOld.add(old);
            else pairs.add(new Pair(old, exact));
        }

        // Next match unambiguous candidates with identical matching conditions.
        Map<String, List<RuleIdentity.Entry>> oldGroups = groupMatch(remainingOld);
        Map<String, List<RuleIdentity.Entry>> newGroups =
                groupMatch(remainingNew.values());
        Set<String> pairedOld = new HashSet<>();

        for (var group : oldGroups.entrySet()) {
            var olds = group.getValue();
            var news = newGroups.getOrDefault(group.getKey(), List.of());

            if (olds.size() == 1 && news.size() == 1) {
                var old = olds.getFirst();
                var next = news.getFirst();
                pairs.add(new Pair(old, next));
                pairedOld.add(old.id());
                remainingNew.remove(next.id());
            } else if (!news.isEmpty()) {
                warnings.add("Ambiguous modification in " + olds.getFirst().rule().getScope()
                        + ": " + olds.size() + " unmatched old and " + news.size()
                        + " unmatched new occurrences share matching conditions;"
                        + " reported as additions/removals.");
            }
        }

        // A change in relative order is different from a shifted position.
        Set<String> reordered = reorderedIds(pairs);
        List<RuleChange> changes = new ArrayList<>();
        int unchangedCount = 0;

        for (Pair pair : pairs) {
            boolean modified = !pair.before().fingerprint()
                    .equals(pair.after().fingerprint());

            RuleChange change = makeChange(
                    modified ? Kind.MODIFIED : Kind.UNCHANGED,
                    pair.before(), pair.after(), oldRisks, newRisks,
                    reordered.contains(pair.before().id()));

            if (modified || change.reordered() || change.riskChanged()
                    || change.possibleNewExposure()) {
                changes.add(change);
            } else {
                unchangedCount++;
            }
        }

        for (var old : remainingOld) {
            if (!pairedOld.contains(old.id())) {
                changes.add(makeChange(Kind.REMOVED, old, null,
                        oldRisks, newRisks, false));
            }
        }

        for (var next : remainingNew.values()) {
            changes.add(makeChange(Kind.ADDED, null, next,
                    oldRisks, newRisks, false));
        }

        // Changes with new lines first; removed-only entries last.
        changes.sort(Comparator.comparing((RuleChange c) -> c.after() == null)
                .thenComparingInt(c -> c.after() != null
                        ? c.after().rule().getLineNumber()
                        : c.before().rule().getLineNumber()));

        return new Comparison(before, after, changes, unchangedCount,
                comparePolicies(before.parsed().policies(), after.parsed().policies()),
                warnings);
    }

    //* Example: line 33's assessment is accessible through map.get(33).
    private static Map<Integer, RuleRisk> byLine(List<RuleRisk> risks) {
        return risks.stream().collect(Collectors.toMap(RuleRisk::lineNumber, r -> r));
    }

    //* Example: DROP TCP 22 and ACCEPT TCP 22 share one matching-condition group.
    private static Map<String, List<RuleIdentity.Entry>> groupMatch(
            Collection<RuleIdentity.Entry> entries) {

        Map<String, List<RuleIdentity.Entry>> groups = new LinkedHashMap<>();
        for (var entry : entries) {
            groups.computeIfAbsent(entry.matchFingerprint(), k -> new ArrayList<>())
                    .add(entry);
        }
        return groups;
    }

    //* Example: A,B,C -> B,A,C marks A and B; X,A,B,C marks neither.
    private static Set<String> reorderedIds(List<Pair> pairs) {
        Set<String> result = new HashSet<>();

        for (int i = 0; i < pairs.size(); i++) {
            Pair a = pairs.get(i);

            for (int j = i + 1; j < pairs.size(); j++) {
                Pair b = pairs.get(j);

                if (!a.before().rule().getScope().equals(b.before().rule().getScope())) {
                    continue;
                }

                boolean wasBefore = a.before().chainPosition() < b.before().chainPosition();
                boolean isBefore = a.after().chainPosition() < b.after().chainPosition();

                if (wasBefore != isBefore) {
                    result.add(a.before().id());
                    result.add(b.before().id());
                }
            }
        }

        return result;
    }

    //* Example: an existing ACCEPT rule can become risky when its shadow disappears.
    private static RuleChange makeChange(
            Kind kind, RuleIdentity.Entry before, RuleIdentity.Entry after,
            Map<Integer, RuleRisk> oldRisks, Map<Integer, RuleRisk> newRisks,
            boolean reordered) {

        RuleRisk oldRisk = before == null ? null
                : oldRisks.get(before.rule().getLineNumber());
        RuleRisk newRisk = after == null ? null
                : newRisks.get(after.rule().getLineNumber());

        boolean riskChanged = riskChanged(oldRisk, newRisk);
        boolean newExposure = possibleNewExposure(oldRisk, newRisk, reordered);

        return new RuleChange(kind, before, after, oldRisk, newRisk,
                reordered, riskChanged, newExposure);
    }

    //* Example: a risk score can stay equal while shadowing status changes.
    private static boolean riskChanged(RuleRisk before, RuleRisk after) {
        if (before == null || after == null) return false;

        return before.score() != after.score()
                || before.inScope() != after.inScope()
                || before.analysisComplete() != after.analysisComplete()
                || before.shadowed() != after.shadowed()
                || !before.scoreComponents().equals(after.scoreComponents())
                || !findingKinds(before).equals(findingKinds(after));
    }

    //* Example: two conflicting findings and one broad source -> two categories.
    private static Set<Finding.Kind> findingKinds(RuleRisk risk) {
        return risk.findings().stream().map(Finding::kind).collect(Collectors.toSet());
    }

    //* Example: a previously blocked risky ACCEPT is no longer proven shadowed.
    private static boolean possibleNewExposure(
            RuleRisk before, RuleRisk after, boolean reordered) {

        if (after == null || !after.inScope()
                || !"ACCEPT".equals(after.rule().getTarget()) || after.shadowed()) {
            return false;
        }

        Set<Finding.Kind> current = EnumSet.noneOf(Finding.Kind.class);
        current.addAll(findingKinds(after));
        current.retainAll(EXPOSURE_KINDS);

        if (current.isEmpty()) return false;

        if (before == null || !before.inScope()
                || !"ACCEPT".equals(before.rule().getTarget())
                || before.shadowed() || reordered) {
            return true;
        }

        current.removeAll(findingKinds(before));
        return !current.isEmpty();
    }

    //* Example: {filter/INPUT=DROP} -> {filter/INPUT=ACCEPT}.
    private static List<PolicyChange> comparePolicies(
            Map<String, String> before, Map<String, String> after) {

        Set<String> scopes = new TreeSet<>(before.keySet());
        scopes.addAll(after.keySet());
        List<PolicyChange> changes = new ArrayList<>();

        for (String scope : scopes) {
            String oldPolicy = before.get(scope);
            String newPolicy = after.get(scope);

            if (!Objects.equals(oldPolicy, newPolicy)) {
                changes.add(new PolicyChange(scope, oldPolicy, newPolicy));
            }
        }
        return List.copyOf(changes);
    }
}
