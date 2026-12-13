# Module interfaces

All modules use the `Rule`, `Finding`, `SkippedLine`, and `RuleSyntaxError` models re-exported by `models.py`. Rules retain file order and original line numbers.

- `person2.parser.read_rules_file(path)` reads a UTF-8 text file or stdin (`-`).
- `person2.parser.scan(lines)` returns `(rules, policies, skipped)`. Policy keys are `table/chain`; unsupported inputs are stored in `SkippedLine` records. The canonical `Rule` fields are documented in the original shared class.
- `person2.normalizer.generate_rule_id(rule)` returns a stable content fingerprint. The reporting module adds an occurrence number to distinguish duplicates.
- `person1.shadowing.detect_shadowing(rules, skipped=())` returns `Finding` objects; `lines` is `(earlier, affected_later)`.
- `person1.exposure.detect_broad_exposure(rules, source_threshold=65536, port_threshold=100, shadowed_lines=None, skipped=())` returns exposure findings.
- `person1.redundancy.detect_policy_redundancy(rules, policies, skipped=(), shadowed_lines=None)` returns filtering-decision redundancy findings.
- `person3.risk_score.load_config(path=None)` reads and validates defaults and optional overrides; `score_rules(rules, findings, config)` returns individual scores and `rank_rules(rows)` orders by score.
- `person3.exporter.export_report(report, path)` writes JSON; `load_report(path)` validates and reloads the saved schema.
- `person3.compare.compare_reports(previous, current)` returns a structured comparison.
- `person3.dashboard.render_dashboard(report)` returns a compact terminal summary.
- `rules_check.analyze(lines, source='<input>', config=None, group_by='port')` orchestrates all modules and returns the complete JSON-compatible report.

The original parser and reports are preserved as reference, not used as the active parser. Findings contain descriptive reasons and suggested reviews; the application assigns display IDs and stable comparison keys.
