package firewall;

import firewall.analysis.*;
import firewall.model.*;
import firewall.model.Finding.Kind;
import firewall.parser.RuleParser;

import java.nio.file.Path;
import java.nio.file.Files;
import java.util.List;

/**
 * Dependency-free regression tests. Run using bash test.sh.
 * A failed test exits nonzero through AssertionError.
 */
public class FirewallAnalyzerTest {
    private static final Path FIXTURES = Path.of("src/test/resources");
    private static final AnalysisConfig CONFIG = AnalysisConfig.defaults();
    private static final FirewallAnalyzer ANALYZER = new FirewallAnalyzer(CONFIG);
    private static final RiskScorer SCORER = new RiskScorer(CONFIG);
    private static int passed;

    //* Example: check("Port is valid", true) prints PASS; false fails the run.
    private static void check(String name, boolean condition) {
        if (!condition) throw new AssertionError(name);
        passed++;
        System.out.println("PASS: " + name);
    }

    //* Example: parse("-A INPUT -j DROP") creates a one-rule ParseResult.
    private static ParseResult parse(String... lines) {
        return RuleParser.parseLines(List.of(lines));
    }

    //* Example: risk(parsed, 33) retrieves the assessment for original line 33.
    private static RuleRisk risk(ParseResult parsed, int line) {
        return SCORER.score(parsed).stream().filter(r -> r.lineNumber() == line)
                .findFirst().orElseThrow();
    }

    //* Example: checks parsing errors, source/port normalization and rule fingerprints.
    private static void testParsing() throws Exception {
        ParseResult sample = RuleParser.parseFile(FIXTURES.resolve("rules_sample.txt"));
        check("Original sample has 57 parsed rules", sample.rules().size() == 57);
        check("Original sample has no skipped entries", sample.skipped().isEmpty());
        check("Default INPUT policy parsed", "DROP".equals(sample.policies().get("filter/INPUT")));

        ParseResult broken = RuleParser.parseFile(FIXTURES.resolve("rules_broken.txt"));
        check("Broken file retains two valid rules", broken.rules().size() == 2);
        check("Six malformed or unsupported entries skipped", broken.skipped().size() == 6);
        check("Skipped entries include original text and reason",
                broken.skipped().stream().allMatch(s -> !s.raw().isBlank() && !s.reason().isBlank()));

        ParseResult normalized = RuleParser.parseFile(FIXTURES.resolve("rules_normalization.txt"));
        check("Equivalent aliases parse as three rules", normalized.rules().size() == 3);
        var entries = RuleIdentity.index(normalized.rules());
        check("Equivalent normalized rules have same hash",
                entries.stream().map(RuleIdentity.Entry::fingerprint).distinct().count() == 1);
        check("Duplicate occurrences retained in order",
                entries.stream().map(RuleIdentity.Entry::occurrence).toList().equals(List.of(1, 2, 3)));

        check("Host bits normalized", new Network("192.0.2.10/24").toString().equals("192.0.2.0/24"));
        check("IPv4 /0 contains all 2^32 addresses", new Network("0.0.0.0/0").size() == 4294967296L);
        check("IPv4 /32 contains exactly one address", new Network("192.0.2.10").size() == 1);
        check("CIDR coverage includes final address",
                new Network("192.0.2.0/24").covers(new Network("192.0.2.255")));
        check("CIDR overlap rejects adjacent separate networks",
                !new Network("192.0.2.0/24").overlaps(new Network("192.0.3.0/24")));
        check("Any-source normalization eliminates other networks",
                RuleParser.parseSources("192.0.2.10,0.0.0.0/0").isEmpty());
        check("Contained source removed",
                RuleParser.parseSources("192.0.2.10/32,192.0.2.0/24").size() == 1);
        List<PortRange> ports = RuleParser.parsePorts("80:90,85:100,101,443");
        check("Overlapping and adjacent ports merged", ports.stream().map(PortRange::toString)
                .toList().equals(List.of("80:101", "443")));
        check("Service names normalized", RuleParser.parsePorts("https").getFirst().getStart() == 443);
    }

    //* Example: earlier DROP with later identical ACCEPT is a conflict and shadow.
    private static void testConflicts() {
        ParseResult opposing = parse("-A INPUT -p tcp --dport 3389 -j DROP",
                "-A INPUT -p tcp --dport 3389 -j ACCEPT");
        var findings = ANALYZER.analyze(opposing);
        check("Opposing actions detected", findings.stream().anyMatch(f -> f.kind() == Kind.CONFLICT));
        check("Later rule shadowed by earlier terminal decision",
                findings.stream().anyMatch(f -> f.kind() == Kind.SHADOWED && f.affects(2)
                        && f.relatedLines().contains(1)));
        ParseResult differentChains = parse("-A INPUT -p tcp --dport 3389 -j DROP",
                "-A OUTPUT -p tcp --dport 3389 -j ACCEPT");
        check("Separate chains not treated as conflicts", ANALYZER.analyze(differentChains).stream()
                .noneMatch(f -> f.kind() == Kind.CONFLICT || f.kind() == Kind.SHADOWED));
        ParseResult partial = parse("-A INPUT -p tcp --dport 80:100 -j ACCEPT",
                "-A INPUT -p tcp --dport 90:120 -j DROP");
        check("Partial overlap detected", ANALYZER.analyze(partial).stream()
                .anyMatch(f -> f.kind() == Kind.PARTIAL_CONFLICT));
        check("Partial overlap not considered full shadow",
                ANALYZER.analyze(partial).stream().noneMatch(f -> f.kind() == Kind.SHADOWED));
        ParseResult incomplete = parse("-A INPUT -p tcp --dport 3389 -j DROP", "BROKEN",
                "-A INPUT -p tcp --dport 3389 -j ACCEPT");
        check("Incomplete export suppresses definitive shadowing",
                ANALYZER.analyze(incomplete).stream().noneMatch(f -> f.kind() == Kind.SHADOWED));
    }

    //* Example: broad source + broad ports yields 25 + 25 = 50.
    private static void testScoring() throws Exception {
        ParseResult broad = parse("-A INPUT -s 192.0.2.0/24 -p tcp --dport 10000:10200 -j ACCEPT");
        RuleRisk score = risk(broad, 1);
        check("Independent findings sum to 50", score.score() == 50);
        check("Score 50 is MEDIUM", score.riskLevel().equals("MEDIUM"));
        check("Broad source contributes 25", score.contribution(Kind.BROAD_SOURCE) == 25);

        RuleRisk risky = risk(parse("-A INPUT -p tcp --dport 3389 -j ACCEPT"), 1);
        check("Independent risky-port and broad-source contributions sum to 65", risky.score() == 65);
        check("Broad source and risky port are both present and scored",
                risky.contribution(Kind.BROAD_SOURCE) == 25 && risky.hasFinding(Kind.BROAD_SOURCE)
                        && risky.contribution(Kind.RISKY_PORT) == 40 && risky.hasFinding(Kind.RISKY_PORT));
        RuleRisk singleHost = risk(parse("-A INPUT -s 192.0.2.10/32 -p tcp --dport 3389 -j ACCEPT"), 1);
        check("Restricted host still has sensitive-port finding", singleHost.hasFinding(Kind.RISKY_PORT)
                && singleHost.score() == 40 && !singleHost.hasFinding(Kind.BROAD_SOURCE));
        check("/24 sensitive port scores both independent criteria", risk(parse(
                "-A INPUT -s 192.0.2.0/24 -p tcp --dport 3389 -j ACCEPT"), 1).score() == 65);
        RuleRisk anyTcp = risk(parse("-A INPUT -p tcp -j ACCEPT"), 1);
        check("Any TCP port includes sensitive ports", anyTcp.hasFinding(Kind.RISKY_PORT)
                && anyTcp.hasFinding(Kind.BROAD_PORTS) && anyTcp.score() == 90);
        check("Overlapping port range detects a contained sensitive port", risk(parse(
                "-A INPUT -s 192.0.2.10/32 -p tcp --dport 3380:3390 -j ACCEPT"), 1).hasFinding(Kind.RISKY_PORT));
        check("Ordinary restricted HTTPS does not get sensitive-port finding", !risk(parse(
                "-A INPUT -s 192.0.2.10/32 -p tcp --dport 443 -j ACCEPT"), 1).hasFinding(Kind.RISKY_PORT));
        RuleRisk unrestricted = risk(parse("-A INPUT -j ACCEPT"), 1);
        check("Unrestricted ACCEPT retains all five exposure findings",
                unrestricted.findings().stream().map(Finding::kind).distinct().count() == 5);
        check("Unrestricted ACCEPT preserves raw 110 and caps score at 100",
                unrestricted.rawScore() == 110 && unrestricted.score() == 100
                        && unrestricted.contribution(Kind.UNRESTRICTED_ACCEPT) == 0);
        RuleRisk partial = risk(parse(
                "-A INPUT -s 192.0.2.10/32 -p tcp --dport 80:90 -j DROP",
                "-A INPUT -s 192.0.2.10/32 -p tcp --dport 85:95 -j ACCEPT"), 2);
        check("Confirmed partial conflict contributes ten points", partial.score() == 10
                && partial.hasFinding(Kind.PARTIAL_CONFLICT));
        RuleRisk possible = risk(parse(
                "-A INPUT -i lo -j ACCEPT",
                "-A INPUT -p tcp --dport 443 -j DROP"), 1);
        check("Uncertain overlap retained with explicit zero contribution",
                possible.hasFinding(Kind.CONFLICT) && possible.scoreComponents().containsKey("conflict")
                        && possible.contribution(Kind.CONFLICT) == 0);

        RuleRisk shadowed = risk(parse("-A INPUT -p tcp --dport 3389 -j DROP",
                "-A INPUT -p tcp --dport 3389 -j ACCEPT"), 2);
        check("Shadowed exposure receives latent multiplier",
                shadowed.contribution(Kind.RISKY_PORT) == 10.0);
        check("Shadowed broad source receives multiplier too", shadowed.contribution(Kind.BROAD_SOURCE) == 6.25);
        check("Shadowing and conflict are separately scored", shadowed.score() == 66.25
                && shadowed.contribution(Kind.CONFLICT) == 30 && shadowed.contribution(Kind.SHADOWED) == 20);
        RuleRisk copied = risk(parse("-A INPUT -p tcp --dport 443 -j ACCEPT",
                "-A INPUT -p tcp --dport 443 -j ACCEPT"), 2);
        check("Duplicate and shadow findings are both present and scored",
                copied.contribution(Kind.DUPLICATE) == 10 && copied.contribution(Kind.SHADOWED) == 20);
        RuleRisk unsupported = risk(parse("*nat", "-A PREROUTING -p tcp --dport 443 -j ACCEPT", "COMMIT"), 2);
        check("Unsupported table is NOT_ASSESSED", !unsupported.inScope()
                && unsupported.riskLevel().equals("NOT_ASSESSED"));

        ParseResult sample = RuleParser.parseFile(FIXTURES.resolve("rules_sample.txt"));
        check("Regression: original sample line 33 is broad-source",
                risk(sample, 33).hasFinding(Kind.BROAD_SOURCE));
        check("Regression: line 33 score equals 25", risk(sample, 33).score() == 25);
        check("Changing min-prefix to 16 stops /24 finding",
                new FirewallAnalyzer(CONFIG.withMinPrefix(16)).analyze(sample).stream()
                        .noneMatch(f -> f.kind() == Kind.BROAD_SOURCE && f.affects(33)));
        check("Stored properties produce default configuration", AnalysisConfig.load(
                Path.of("src/main/resources/risk-config.properties")).equals(CONFIG));
    }

    //* Example: duplicate rules are grouped; opposite-action rules require review.
    private static void testCleanupAndInvestigation() {
        ParseResult duplicates = parse("-A INPUT -p tcp --dport 443 -j ACCEPT",
                "-A INPUT -p tcp --dport 443 -j ACCEPT",
                "-A INPUT -p tcp --dport 443 -j ACCEPT");
        var plan = new CleanupPlanner(CONFIG).plan(duplicates);
        check("Two duplicate removals proposed", plan.steps().size() == 2);
        check("One original rule retained", plan.projectedRuleCount() == 1);
        check("Redundant rules grouped", plan.groups().size() == 1);
        var investigation = new InvestigationService(CONFIG, duplicates).investigate(2);
        check("Investigation returns chosen rule", investigation.selected().rule().getLineNumber() == 2);
        check("Investigation provides related rules", !investigation.relatedRules().isEmpty());
        check("Source parse result unchanged by cleanup", duplicates.rules().size() == 3);
        var conflictPlan = new CleanupPlanner(CONFIG).plan(parse(
                "-A INPUT -p tcp --dport 443 -j DROP",
                "-A INPUT -p tcp --dport 443 -j ACCEPT"));
        check("Opposite-action conflict not automatically removed", conflictPlan.steps().isEmpty());
    }

    //* Example: the test runner executes all four groups without JUnit dependencies.
    public static void main(String[] args) throws Exception {
        testParsing();
        testConflicts();
        testScoring();
        testCleanupAndInvestigation();
        System.out.println("ALL " + passed + " JAVA CHECKS PASSED");
    }
}
