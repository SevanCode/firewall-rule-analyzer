#!/usr/bin/env python3
"""Week 2 firewall analyzer. Analyzes saved text; never changes a firewall."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from collections import defaultdict

# Support the original `python3 rules_check.py ...` command as well as -m.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from week2.models import Finding
from week2.reference.original_rules_check import build_groups, detect_duplicates, detect_conflicts, SEVERITY_RANK
from week2.person2.parser import read_rules_file, scan
from week2.person1.shadowing import detect_shadowing, get_conditions
from week2.person1.exposure import (detect_broad_exposure, count_source_addresses,
                                    has_loopback_restriction, is_established_only)
from week2.person1.redundancy import detect_policy_redundancy
from week2.person3.risk_score import load_config, validate_config, score_rules, rank_rules, affected_lines
from week2.person3.dashboard import summary_counts, render_dashboard, render_report
from week2.person3.exporter import export_report, load_report
from week2.person3.compare import compare_reports, render_comparison


def risky_port_findings(rules, risky, shadowed):
    """Preserve risky-port analysis for explicitly specified destination ports."""
    results = []
    for r in rules:
        if (r.table != "filter" or r.chain not in {"INPUT", "FORWARD"} or r.target != "ACCEPT"
                or r.target_args or get_conditions(r) is None or has_loopback_restriction(r)
                or is_established_only(r) or count_source_addresses(r) != 2**32):
            continue
        hits = r.risky_hits(risky)
        if not hits:
            continue
        latent = r.line_no in shadowed
        results.append(Finding(kind="risky_port", severity="LOW" if latent else "HIGH", lines=(r.line_no,),
                               title=f"L{r.line_no}: Risky ports accepted without a source restriction: {', '.join(map(str, hits))}",
                               why="The written permission matches selected sensitive ports; this does not prove live reachability.",
                               fix="Review the permitted sources and required services.", rules=(r.raw,),
                               notes=("reachability=shadowed" if latent else "reachability=unverified",)))
    return results


def analyze(lines, source="<input>", config=None, group_by="port"):
    config = load_config() if config is None else config
    validate_config(config)
    rules, policies, skipped = scan(lines)
    warnings = []
    if skipped:
        warnings.append("Skipped or unsupported input: definitive shadowing and policy redundancy are suppressed.")
    missing = sorted({r.scope for r in rules if r.table == "filter" and r.chain in {"INPUT", "OUTPUT", "FORWARD"} and r.scope not in policies})
    if missing:
        warnings.append("Default policies unavailable for: " + ", ".join(missing))
    if any(r.table != "filter" or r.chain not in {"INPUT", "OUTPUT", "FORWARD"} for r in rules):
        warnings.append("Non-filter or custom chains are parsed but outside the core security analysis scope.")
    scoped = [r for r in rules if r.table == "filter" and r.chain in {"INPUT", "OUTPUT", "FORWARD"}]
    shadowing = detect_shadowing(scoped, skipped)
    shadowed = {f.lines[-1] for f in shadowing}
    exposure = detect_broad_exposure(scoped, config["source_threshold"], config["port_threshold"], shadowed, skipped)
    redundancy = detect_policy_redundancy(scoped, policies, skipped, shadowed)
    # Keep the original duplicate/conflict checks for supported terminating rules.
    comparable = [r for r in scoped if r.target in {"ACCEPT", "DROP", "REJECT"} and get_conditions(r) is not None]
    duplicates = detect_duplicates(comparable)
    conflicts = detect_conflicts(comparable)
    for f in duplicates:
        f.fix = "Review duplicate occurrences and any accounting requirements before changing rules."
    for f in conflicts:
        f.why = "The written rules match identical conditions but specify opposite filtering decisions. Order and other earlier rules determine the actual outcome."
        f.fix = "Review the intended decision and earlier rules; do not automatically delete or reorder rules."
    findings = risky_port_findings(scoped, config["risky_ports"], shadowed) + duplicates + conflicts + shadowing + exposure + redundancy
    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.lines[-1], f.kind))
    for n, f in enumerate(findings, 1):
        f.fid = f"F{n}"
    rows = score_rules(rules, findings, config)
    line_ids = {r["line"]: r["rule_id"] for r in rows}
    exported = []
    ids_by_line = defaultdict(list)
    for f in findings:
        item = f.to_dict()
        item["rule_ids"] = [line_ids[line] for line in f.lines]
        item["affected_rule_ids"] = [line_ids[line] for line in affected_lines(f)]
        # Order is meaningful for shadowing/conflicts; duplicates retain occurrence order.
        key = json.dumps([f.kind, item["rule_ids"]], separators=(",", ":"))
        item["finding_key"] = hashlib.sha256(key.encode()).hexdigest()
        exported.append(item)
        for line in f.lines:
            ids_by_line[line].append(f.fid)
    return {"schema_version": 1, "source_file": source,
            "summary": summary_counts(rows, exported, skipped, len(lines)),
            "chain_policies": policies, "configuration": config,
            "rules": rows, "ranking": rank_rules(rows), "findings": exported,
            "advisories": [], "warnings": warnings,
            "group_by": group_by, "groups": build_groups(rules, group_by, ids_by_line),
            "skipped": [{"line": s.line_no, "text": s.text, "reason": s.reason} for s in skipped]}


def build_parser():
    p = argparse.ArgumentParser(description="Static IPv4 firewall rule analysis (Week 2).")
    p.add_argument("rules_file", help="saved rules file or '-' for stdin")
    p.add_argument("--group-by", choices=("port", "source", "action"), default="port")
    p.add_argument("--deep", action="store_true", help="compatibility option; extended checks always run")
    p.add_argument("--json", action="store_true", dest="as_json")
    p.add_argument("--summary", action="store_true", help="compact dashboard")
    p.add_argument("--config", help="JSON risk configuration (partial overrides allowed)")
    p.add_argument("--export", metavar="FILE", help="save a structured JSON report")
    p.add_argument("--compare", metavar="FILE", help="compare with a previous saved report")
    p.add_argument("--risky-ports", help="comma-separated override for risky ports")
    p.add_argument("--source-threshold", type=int)
    p.add_argument("--port-threshold", type=int)
    p.add_argument("--top", type=int, default=10, help="number of ranked rules shown")
    p.add_argument("--no-color", action="store_true", help="compatibility option; output is plain text")
    p.add_argument("--fail-on", choices=("high", "medium", "low", "none"), default="none")
    p.add_argument("--version", action="version", version="Firewall Rule Analyzer 2.0")
    return p


def main(argv=None):
    p = build_parser()
    args = p.parse_args(argv)
    if args.top < 0 or (args.as_json and args.summary):
        p.error("--top must be nonnegative; choose either --json or --summary")
    try:
        lines = read_rules_file(args.rules_file)
        config = load_config(args.config)
        if args.risky_ports is not None:
            config["risky_ports"] = list(dict.fromkeys(int(x) for x in args.risky_ports.split(",")))
        for key in ("source_threshold", "port_threshold"):
            if getattr(args, key) is not None:
                config[key] = getattr(args, key)
        report = analyze(lines, args.rules_file if args.rules_file != "-" else "<stdin>", config, args.group_by)
        if args.compare:
            report["comparison"] = compare_reports(load_report(args.compare), report)
        if args.export:
            destination = Path(args.export).resolve()
            protected = [Path(x).resolve() for x in (args.rules_file, args.config, args.compare) if x and x != "-"]
            if destination in protected:
                raise ValueError("export must not overwrite input, configuration or previous report")
            export_report(report, args.export)
        if args.as_json:
            print(json.dumps(report, indent=2, allow_nan=False))
        else:
            print((render_dashboard if args.summary else render_report)(report, args.top))
            if "comparison" in report:
                print("\n" + render_comparison(report["comparison"]))
    except BrokenPipeError:
        return 0
    except (OSError, UnicodeError, ValueError, KeyError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.fail_on != "none" and any(SEVERITY_RANK[f["severity"]] <= SEVERITY_RANK[args.fail_on.upper()] for f in report["findings"]):
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
