# Firewall Rule Analyzer — Week 2

Static analysis of saved IPv4 iptables configurations. The project extends the supplied Week 1-style firewall analyzer with normalization, shadowing, exposure analysis, policy redundancy, configurable risk scoring, report export, comparison and a summary dashboard. No firewall commands are executed or rules modified.

**Keywords:** firewall analysis, network security, risk assessment.

## Requirements

Python 3.9 or newer; Python standard library only. Linux, macOS or WSL. Bash is used only for the optional test runner.

## Run from the repository root

```bash
python3 week2/rules_check.py week2/rules_sample.txt --summary
python3 week2/rules_check.py week2/rules_sample.txt
python3 week2/rules_check.py week2/rules_sample.txt --group-by source
python3 week2/rules_check.py week2/rules_sample.txt --json
cat week2/rules_sample.txt | python3 week2/rules_check.py - --summary
```

The original `--deep` option is accepted for compatibility; extended security checks now always run. Output is plain text unless `--json` is selected. `--fail-on high` returns 3 if a HIGH-severity finding exists (finding severity is distinct from the aggregate per-rule risk category).

## Test all requirements

```bash
bash run_tests.sh
python3 week2/rules_check.py week2/person2/examples/rules_custom.txt --summary
python3 week2/rules_check.py week2/person2/examples/rules_broken.txt
python3 week2/rules_check.py week2/person2/examples/rules_normalization.txt --summary
python3 week2/rules_check.py week2/person2/examples/rules_empty.txt --summary
python3 week2/rules_check.py week2/person1/examples/rules_shadowing.txt
python3 week2/rules_check.py week2/person1/examples/rules_exposure.txt
python3 week2/rules_check.py week2/person1/examples/rules_redundancy.txt
```

Export and compare:

```bash
python3 week2/rules_check.py week2/rules_sample.txt --summary --export reports/before.json
python3 week2/rules_check.py week2/person3/examples/rules_updated.txt --summary --compare reports/before.json --export reports/after.json
python3 week2/rules_check.py week2/rules_sample.txt --summary --config week2/person3/examples/custom_config.json
```

The modified sample restricts the source for port 3389, narrows the wide port range and removes one duplicate. Exported reports include original rule text, normalized contents, stable identifiers, finding reasons, all scores and ranking, configuration, policies and skipped lines. Reports may contain sensitive network information; do not publish reports from real systems without permission.

## Module responsibilities

| Workspace | Tasks | Main files |
|---|---|---|
| `week2/person1` | 3, 5, 6 | shadowing.py, exposure.py, redundancy.py |
| `week2/person2` | 1, 2, 10 | parser.py, normalizer.py, validator.py |
| `week2/person3` | 4, 7, 8, 9 | risk_score.py, risk_config.json, exporter.py, compare.py, dashboard.py |
| Shared | Integration | rules_check.py, models.py |

These are module assignments, not a record of individual authorship. `week2/reference/` retains the unmodified supplied analyzer and reference outputs. `week2/INTERFACE.md` describes shared interfaces. `verification/` contains reproducible test-run evidence.

## Risk configuration

Defaults are stored in `week2/person3/risk_config.json`. Source breadth is at least 65,536 IPv4 addresses; destination-port breadth is more than 100 ports. Score weights, risk category thresholds and the multiplier for unreachable broad permissions can be changed. The score is capped at 100. Related findings are combined to limit double-counting. Scores are a project-specific heuristic, not an official risk standard. `NONE` means no scored finding, not a guarantee that a rule is safe. A finding with severity HIGH need not have an aggregate HIGH risk score.

## Scope and limitations

The input is a saved IPv4 iptables-style rules snapshot, not a script to execute. The parser supports common append rules, IPv4 CIDRs, supported protocol names/numbers, port lists/ranges, interface restrictions and selected connection-state conditions. Unsupported negation, IPv6, custom-chain jumps, advanced modules, unsupported target arguments, and malformed lines are recorded as skipped. Missing policies remain unknown. A skipped line suppresses definitive shadowing and policy-redundancy conclusions for the snapshot; other findings describe written rules. Non-filter tables and custom-chain entries are parsed where possible but excluded from core security checks.

Shadowing proves single-earlier-rule containment in supported built-in filter chains, not combined coverage by multiple rules. Exposure checks incoming and forwarded ACCEPT rules and distinguish loopback and established/related-only permissions. Policy redundancy conservatively looks for later overlapping different actions, including logging; it assesses filtering decisions only, not preservation of counters or all observable behavior. The analyzer is not a full packet simulator and does not model network topology, packet fragmentation, NAT, actual service availability, or complex stateful behavior. No automatic rule deletion or reordering is performed. Duplicate occurrences use a content hash plus occurrence number; identical duplicates cannot be individually distinguished after arbitrary rearrangement. A changed rule is represented as a removed rule and an added rule. Comparisons warn about changed settings and incomplete analysis.

## Git workflow

Work on an agreed feature or integration branch, not directly on `main`. Review `git status` and `git diff`, run the tests, commit only intended files, and push the branch for review. Do not force-push or overwrite another member's work.
