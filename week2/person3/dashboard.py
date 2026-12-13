"""Compact terminal summary and complete readable report."""
from collections import Counter


def summary_counts(rows, findings, skipped, total_lines):
    risks = Counter(row["risk_category"] for row in rows)
    return {"total_lines": total_lines, "parsed_rules": len(rows), "skipped_lines": len(skipped),
            "total_findings": len(findings), "flagged_rules": sum(bool(r["finding_ids"]) for r in rows),
            "by_risk_category": {k: risks[k] for k in ("HIGH", "MEDIUM", "LOW", "NONE")},
            "by_kind": dict(sorted(Counter(f["kind"] for f in findings).items())),
            "by_severity": {k: sum(f["severity"] == k for f in findings) for k in ("HIGH", "MEDIUM", "LOW")},
            "by_rule_type": dict(sorted(Counter(r["normalized"]["target"] for r in rows).items()))}


def render_dashboard(report, top=10):
    s = report["summary"]
    out = ["FIREWALL RULE ANALYZER - SUMMARY", "=" * 64,
           f"File: {report['source_file']}",
           f"Parsed rules: {s['parsed_rules']}", f"Skipped lines: {s['skipped_lines']}",
           f"Findings: {s['total_findings']} | Flagged rules: {s['flagged_rules']}",
           "Risk categories: " + " | ".join(f"{k} {v}" for k,v in s["by_risk_category"].items()),
           "Rule types: " + (" | ".join(f"{k} {v}" for k,v in s["by_rule_type"].items()) or "none"),
           "Findings by type:"]
    out.extend(f"  {k}: {v}" for k,v in s["by_kind"].items())
    if not s["by_kind"]:
        out.append("  None detected")
    out.extend(["", f"Top {min(top, len(report['ranking']))} ranked rules:", "  Line   Score  Category  Action   Scope"])
    for row in report["ranking"][:top]:
        out.append(f"  L{row['line']:<5} {row['risk_score']:>5g}  {row['risk_category']:<8}  {row['normalized']['target']:<7}  {row['scope']}")
    for warning in report["warnings"]:
        out.append(f"WARNING: {warning}")
    return "\n".join(out)


def render_report(report, top=10):
    out = [render_dashboard(report, top), "", "FINDINGS"]
    for f in report["findings"]:
        out.extend([f"{f['id']} [{f['severity']}] {f['title']}",
                    f"  Lines: {', '.join(map(str, f['lines']))}", f"  Why: {f['why']}", f"  Review: {f['fix']}"])
    if not report["findings"]:
        out.append("No supported findings detected; this is not proof of security.")
    out.extend(["", "DEFAULT POLICIES"])
    out.extend(f"  {k}: {v}" for k,v in sorted(report["chain_policies"].items()))
    out.extend(["", f"RULE GROUPS (by {report['group_by']})"])
    for group in report["groups"]:
        out.append(f"  {group['scope']} / {group['label']} ({group['count']})")
        for r in group["rules"]:
            out.append(f"    L{r['line']} {r['action']} {r['protocol']} {r['source']} {r['ports']}  {', '.join(r['findings'])}")
    if report["skipped"]:
        out.extend(["", "SKIPPED / UNSUPPORTED LINES"])
        out.extend(f"  L{s['line']}: {s['reason']} | {s['text']}" for s in report["skipped"])
    return "\n".join(out)
