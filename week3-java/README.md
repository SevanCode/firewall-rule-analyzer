# Firewall Rule Analyzer — Week 3

**Keywords:** Firewall analysis, security auditing, snapshot comparison.

## What the project is

This project is a read-only security review tool for exported IPv4 firewall
rules. Instead of expecting an administrator to read every rule manually, it
normalizes the rules, detects potential misconfigurations, explains findings,
and ranks rules so the administrator can decide what to investigate first.
It also saves and compares multiple versions of a firewall configuration and
keeps separate analyses for different systems.

Our Java engine handles parsing, normalization, matching, risk scoring,
snapshot storage, comparison, investigation, cleanup proposals and evidence.
A Python-based interface calls the Java engine and displays its JSON reports
in a local browser. It does not reimplement the firewall analysis.

In my view, the usefulness of this project is not that it replaces a firewall
administrator. It helps an administrator review complicated configurations
more consistently, understand the reasons for warnings and preserve evidence
before making any change. Comparing versions is especially valuable because
a new rule can change how older rules behave, even when those rules have not
been edited.

## Requirements

- Java Development Kit (JDK) 21.
- Python 3 (standard library only).
- macOS or Linux terminal with Bash.
- IntelliJ IDEA is optional. Maven is optional for building; no external Java
  application libraries are required. Use the supplied test script to run the
  dependency-free tests.

Check your environment:

```bash
java -version
python3 --version
```

On macOS, if multiple JDKs are installed, select Java 21 in IntelliJ and in
the terminal (assuming the JDK is registered with macOS):

```bash
export JAVA_HOME=$(/usr/libexec/java_home -v 21)
export PATH="$JAVA_HOME/bin:$PATH"
```

## Build the project

Run these commands from the Java project folder (the directory containing
`src`, `pom.xml`, and `build.sh`):

```bash
bash build.sh
java -cp target/classes firewall.Main help
```

If you prefer Maven, and have it installed, `mvn compile` uses the provided
POM. The standalone build script is sufficient and does not need Maven.

The examples below can be shortened by defining a temporary shell function:

```bash
fw() { java -cp target/classes firewall.Main "$@"; }
```

Keep the same terminal open when using the `fw` function.

## Quick demonstration

The original sample is in `samples/rules_sample.txt`. A deliberately changed
copy, `samples/rules_changed.txt`, includes two extra sample ACCEPT rules
before the final COMMIT. It is test data, not a proposed production change.

### 1. Analyze a firewall export

```bash
fw analyze samples/rules_sample.txt
fw --output reports/analysis.json analyze samples/rules_sample.txt
```

The original sample contains 57 parsed rules. The feedback-related rule on
line 33 is flagged as `broad_source` and scores 25 with the default /24 setting.

The broader-network limit is configurable:

```bash
fw --min-prefix 24 analyze samples/rules_sample.txt
fw --min-prefix 16 analyze samples/rules_sample.txt
fw --config src/main/resources/risk-config.properties analyze samples/rules_sample.txt
```

A /24 contains 256 IPv4 addresses. Prefix values less than or equal to 24
represent equally broad or broader networks. Changing the limit to /16
excludes the sample's /24 from the broad-source criterion. Options must
precede the command.

### 2. Save and list snapshots

```bash
fw save web original samples/rules_sample.txt
fw save web changed samples/rules_changed.txt
fw save database original samples/rules_sample.txt
fw list
fw list web
```

Snapshots are stored under `snapshots/SYSTEM/SNAPSHOT.rules`. Names accept
1–64 letters, digits, underscores or hyphens, starting with a letter or digit.
Use lowercase names to avoid case-insensitive filesystem ambiguity on macOS.
The original UTF-8 export is preserved. Existing snapshots are never
intentionally overwritten; choose a new name to save another copy.

Do not run all three save commands again using the same identifiers: those
snapshots already exist. The `database` system above is a synthetic second
system using the original sample, as permitted by the exercise.

### 3. Compare two snapshots

```bash
fw compare web original web changed
fw --output reports/comparison.json compare web original web changed
```

This identifies added, removed, modified and unchanged occurrences,
tracked ordering and risk changes, and changed policies. New possible
exposures are ranked by their exposure-related score. Comparisons across
different systems are allowed, but the report warns that those differences
are not evidence of changes over time.

### 4. Investigate a rule

```bash
fw investigate web original 33
fw interactive web original
```

In the interactive terminal mode, enter an original file line number, for
example `33`, and press Return. Enter `q` to exit. The report shows the rule,
its chain, default policy, risk components, findings and related rules.

### 5. Plan cleanup

```bash
fw cleanup web original
fw --output reports/cleanup.json cleanup web original
```

Review the proposed removal order and the redundancy groups. No rule is
automatically deleted, and no firewall command is issued. The greedy cleanup
plan is a practical suggestion within the modeled subset, not a proof of the
globally smallest equivalent configuration.

### 6. Generate evidence

```bash
fw evidence web original reports/web-original.zip
unzip -l reports/web-original.zip
```

The ZIP contains:

- `raw.rules`: unchanged source rules.
- `parsed.json`: normalized rules with original line numbers and identifiers,
  policies and skipped input.
- `analysis.json`: explanations, risk rankings and the configuration used.
- `manifest.json`: SHA-256 checksums and file lengths, snapshot identity and
  configuration.

Hashes help detect mismatches, but they are not digital signatures.
Evidence can contain confidential network information, so keep it private.

### 7. Generate a combined report

```bash
fw --output reports/combined.json combine web original database original
```

Each report retains its system and snapshot identity; line numbers are never
interpreted across unrelated systems. In the browser interface, the
**All systems** view includes all saved snapshots.

### 8. Open the Python interface

After building Java, start the local browser interface (no CLI snapshot import is required):

```bash
python3 ui/app.py
```

Open `http://127.0.0.1:8765` in your browser (or run
`open http://127.0.0.1:8765` in a second macOS terminal).

- **Upload firewall configuration:** choose a UTF-8 .txt file, enter a system name
  and a unique snapshot name, then click **Upload & analyze**. The Java parser
  validates the export, saves it under the specified system, and the browser
  immediately opens its analysis. Upload the supplied sample as web/original
  and the changed file as web/changed, then compare them. Uploads are limited
  to 256 KiB and 500 nonblank, noncomment lines. A completely unrecognized
  file is rejected; recognized exports with skipped input show warnings.
  Existing snapshots are never overwritten.
- **Rules & risk:** select a snapshot, filter by risk or search for a rule/line.
  All affected finding categories are listed; related findings are identified
  separately as context. Investigation shows each individual finding, its
  criteria, recommendation, and the explanation of every score component.
- **Rule investigation:** click a rule's line number.
- **Compare snapshots:** choose the old and new snapshots and open comparison.
- **Cleanup plan:** view proposed removals and grouped redundancies.
- **All systems:** view snapshots grouped by system.
- **Download JSON / evidence ZIP:** save the full selected report or evidence.

Use Control-C in the original terminal to stop the server. The interface
binds to the local loopback address only; it is not designed as a multi-user
or public service, and has no authentication. Do not expose it through a
public tunnel or port forwarding.

To use the same nondefault configuration as the CLI, start it with:

```bash
python3 ui/app.py --config src/main/resources/risk-config.properties --min-prefix 24
```

Both Java and Python accept `--store DIR` for an alternate snapshot directory.
Use the same directory for the two programs.

## Automated tests

Run the complete suite:

```bash
bash test.sh
```

The script builds the application, compiles the Java test class, runs the Java
checks, then runs Python's standard-library unittest integration suite. There
are no JUnit or pytest dependencies. Maven alone does not execute this custom
test runner; use `test.sh`.

Tests include:

- Stored valid, malformed and normalized rule samples.
- CIDR normalization, /0 and /32, source and port ranges.
- Duplicate rule occurrences and fingerprints.
- Shadowing, conflict and partial overlap; separation by chain.
- Independent additive score components, composite floor, confirmed/possible conflicts and latent weighting.
- Regression test for the line 33 /24.
- Cleanup and investigation.
- Saving/listing snapshots, comparison ranking and combined system separation.
- Raw evidence bytes and SHA-256 verification; no overwrite.
- Local HTTP interface filtering, investigation, comparison and JSON/ZIP
  downloads, browser file upload, validation and no-overwrite checks.

The integration tests create and remove temporary snapshot and evidence
directories. They do not touch your saved snapshots.

## Project layout

```text
week3-java/
  pom.xml
  build.sh
  test.sh
  README.md
  samples/
    rules_sample.txt
    rules_changed.txt
  src/
    main/
      java/firewall/
        Main.java
        model/          Network, PortRange, Rule, ParseResult, Finding, RuleRisk
        parser/         RuleParser
        analysis/       AnalysisConfig, RuleMatcher, FirewallAnalyzer,
                        RiskScorer, RuleIdentity, SnapshotComparator,
                        InvestigationService, CleanupPlanner
        storage/        SnapshotStore
        report/         ReportWriter
      resources/risk-config.properties
    test/
      java/firewall/FirewallAnalyzerTest.java
      resources/        stored rule samples
  ui/app.py
  tests/test_integration.py
```

Generated `target/`, `snapshots/` and `reports/` directories are excluded
from Git via `.gitignore`.

## Risk model

The scores use transparent, configurable **review-priority heuristics**.

| Finding | Default weight |
|---|---:|
| Unrestricted ACCEPT (composite minimum, not additive) | 60 |
| Risky port | 40 |
| Equivalent-match conflict | 30 |
| Confirmed non-equivalent overlap with opposing decisions | 10 |
| Broad source | 25 |
| Broad port range | 25 |
| Broad protocol | 20 |
| Shadowed rule | 20 |
| Duplicate | 10 |
| Policy redundancy | 5 |

Weights are design choices for this project, not empirically validated
probabilities or standard-mandated values. Each independent finding category
contributes once per affected rule; all individual findings remain visible,
including repeated relationships, related-rule context, and zero-point
findings. Sensitive destination ports are checked independently of source
restrictions (also for any-port permissions); the list is configurable.
For example, TCP 3389 from any source scores 25 + 40 = 65; from one address
it retains the sensitive-port contribution of 40. A composite unrestricted
ACCEPT finding retains the component findings and contributes only any top-up
to the configured minimum exposure score of 60. The raw score may exceed 100,
but the final score is capped at 100.
Confirmed intersecting simple source/protocol/port predicates with opposing
decisions and non-equivalent match conditions contribute 10. More complex
possible conflicts remain informational (zero unless an equivalent-match
conflict also affects the rule); the model does not assert live overlap.
Proven shadowing reduces the exposure components by the configurable 0.25
multiplier; structural contributions are not reduced. A permissive INPUT or
FORWARD default policy is a separately displayed chain-level finding, not
an arbitrary individual rule score. Thresholds: HIGH from 70, MEDIUM from 40,
LOW above 0, NONE for 0 (no scored contributions; findings can still exist);
unsupported rules are NOT_ASSESSED.


A score of 0 does not establish safety. Findings and scores do not prove
actual reachability or exposure. The default risky-port list is a
configurable review list, not a claim that every service using those ports
is vulnerable.

## Scope and limitations

- Intended for a supported subset of IPv4 iptables-style exports and built-in
  filter chains. IPv6, arbitrary user-defined chain control flow, NAT behavior,
  unsupported options, and other firewall products are not fully modeled.
  Skipped input is preserved and flagged; incomplete inputs suppress
  definitive ordering findings and cleanup proposals where proof is unsafe.
- The tool is read-only with respect to firewalls: browser uploads save
  local analysis snapshots only. It does not inspect a running firewall,
  scan hosts, execute iptables, or apply cleanup suggestions.
- Exposure scoring focuses on new inbound/forwarded ACCEPT permissions;
  outbound rules, loopback and established/related-only traffic do not get
  the same inbound exposure findings. The analyzer is not a general service
  inventory or policy-intent verifier. Broad-source scoring remains a
  configurable threshold rather than a graded probability of exploitation.
- Snapshot time is the saved file's modification time, not an authenticated
  original collection timestamp. A snapshot records the raw export; it is
  parsed when loaded.
- Snapshot matching preserves repeated occurrences and tracks order, but
  ambiguous edits cannot always be uniquely paired.
- Full fingerprints use normalized content and SHA-256; this is hashing,
  not encryption. Identical hashes do not replace full investigation.
- The Python interface invokes Java for reports and serves only local requests.
  It uses synchronous subprocesses and in-memory reports; the implementation
  is intended for small educational exports rather than enterprise scale.
- Neither the evidence bundle nor the saved snapshots provide authenticated,
  tamper-proof chain of custody.

## Requirements checklist

| Week 3 requirement | Implementation |
|---|---|
| 1. Multiple saved snapshots and select any two | SnapshotStore, Main, Python interface |
| 2. Explanation and criteria | Finding, FirewallAnalyzer, ReportWriter |
| 3. Interactive investigation | InvestigationService, Main, Python interface |
| 4. Cleanup plan | CleanupPlanner and report |
| 5. Risky changes | SnapshotComparator and ranked new exposures |
| 6. Evidence bundle | ReportWriter + Main evidence command |
| 7. Multiple-system report | ReportWriter combined report, All systems view |
| 8. Python interface | ui/app.py |
| 9. Automated tests | FirewallAnalyzerTest and test_integration.py |
| 10. README | This file |

## Commit the code (your existing repository)

If working in your existing Git repository, keep your previous weeks and
existing commits. Copy only the Week 3 files into the correct Java project
directory. Review before committing:

```bash
git branch --show-current
git status
git add src ui tests samples build.sh test.sh README.md pom.xml .gitignore
git diff --cached --stat
git commit -m "Complete Week 3 firewall analysis and reporting"
git push -u origin HEAD
```

If this Java project is inside another Git repository, run the add/commit
commands from this Java directory. Do not create an unnecessary nested Git
repository. Do not commit private firewall exports or generated reports.
