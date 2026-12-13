"""Compare saved snapshots by stable normalized rule occurrence IDs."""
from collections import defaultdict


def compare_reports(previous, current):
    old = {r["rule_id"]: r for r in previous["rules"]}
    new = {r["rule_id"]: r for r in current["rules"]}
    common = old.keys() & new.keys()
    before = {f["finding_key"]: f for f in previous["findings"]}
    after = {f["finding_key"]: f for f in current["findings"]}
    def orders(rows):
        result = defaultdict(list)
        for r in rows:
            if r["rule_id"] in common:
                result[r["scope"]].append(r["rule_id"])
        return result
    a, b = orders(previous["rules"]), orders(current["rules"])
    scopes = sorted(s for s in a.keys() | b.keys() if a[s] != b[s])
    p1, p2 = previous["chain_policies"], current["chain_policies"]
    return {"added_rules": [new[k] for k in new if k not in old],
            "removed_rules": [old[k] for k in old if k not in new],
            "new_findings": [after[k] for k in after if k not in before],
            "resolved_findings": [before[k] for k in before if k not in after],
            "unchanged_findings": len(before.keys() & after.keys()),
            "changed_scores": [{"rule_id": k, "old_line": old[k]["line"], "new_line": new[k]["line"],
                                "before": old[k]["risk_score"], "after": new[k]["risk_score"]}
                               for k in new if k in common and old[k]["risk_score"] != new[k]["risk_score"]],
            "reordered_scopes": scopes,
            "policy_changes": [{"scope": s, "before": p1.get(s), "after": p2.get(s)}
                               for s in sorted(p1.keys() | p2.keys()) if p1.get(s) != p2.get(s)],
            "configuration_changed": previous["configuration"] != current["configuration"],
            "analysis_incomplete": bool(previous.get("warnings") or current.get("warnings"))}


def render_comparison(diff):
    out = ["ANALYSIS COMPARISON", "="*64]
    for key, label in (("added_rules", "Added rules"), ("removed_rules", "Removed rules"),
                       ("new_findings", "New findings"), ("resolved_findings", "No longer reported findings"),
                       ("changed_scores", "Changed scores"), ("policy_changes", "Policy changes")):
        out.append(f"{label}: {len(diff[key])}")
        for row in diff[key]:
            if "title" in row:
                out.append("  " + row["title"])
            elif "raw" in row:
                out.append(f"  L{row['line']}: {row['raw']}")
            elif "new_line" in row:
                out.append(f"  L{row['new_line']}: {row['before']} -> {row['after']}")
            else:
                out.append(f"  {row['scope']}: {row['before']} -> {row['after']}")
    out.append(f"Unchanged findings: {diff['unchanged_findings']}")
    out.append("Reordered chains: " + (", ".join(diff["reordered_scopes"]) or "none"))
    if diff["configuration_changed"]:
        out.append("WARNING: scoring or detection configuration changed; differences may not be due to firewall edits.")
    if diff["analysis_incomplete"]:
        out.append("WARNING: at least one analysis is incomplete; missing findings do not prove resolution.")
    return "\n".join(out)
