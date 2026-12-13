"""Write and reload structured reports without partial writes."""
import json
import os
import tempfile
from pathlib import Path


def export_report(report, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         delete=False, prefix=".report-") as file:
            temporary = Path(file.name)
            json.dump(report, file, indent=2, ensure_ascii=False, allow_nan=False)
            file.write("\n")
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def load_report(path):
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(report, dict) or report.get("schema_version") != 1:
        raise ValueError("unsupported report schema; export a Week 2 JSON report first")
    if not isinstance(report.get("rules"), list) or not isinstance(report.get("findings"), list):
        raise ValueError("report must contain rules and findings")
    ids = set()
    for row in report["rules"]:
        if not isinstance(row, dict) or not all(k in row for k in ("rule_id", "scope", "position", "risk_score", "line", "risk_category")):
            raise ValueError("invalid rule record in report")
        if not isinstance(row["rule_id"], str) or row["rule_id"] in ids or not isinstance(row["scope"], str) or type(row["position"]) is not int or type(row["risk_score"]) not in (int,float) or not 0 <= row["risk_score"] <= 100:
            raise ValueError("invalid rule identity or score")
        ids.add(row["rule_id"])
    for f in report["findings"]:
        if not isinstance(f, dict) or not isinstance(f.get("finding_key"), str) or not isinstance(f.get("title"), str):
            raise ValueError("invalid finding record in report")
    if not isinstance(report.get("chain_policies"), dict) or not isinstance(report.get("configuration"), dict):
        raise ValueError("report lacks policies or configuration")
    return report
