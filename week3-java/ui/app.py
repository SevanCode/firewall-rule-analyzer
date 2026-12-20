#!/usr/bin/env python3
"""Local, read-only Python interface for the Java Firewall Rule Analyzer."""

import argparse
import html
import json
from email import policy
from email.parser import BytesParser
import secrets
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import parse_qs, urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[1]
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
LEVELS = ("HIGH", "MEDIUM", "LOW", "NONE", "NOT_ASSESSED")
MAX_UPLOAD_BYTES = 256 * 1024
MAX_CONFIG_LINES = 500
UPLOAD_TOKEN = secrets.token_urlsafe(32)

CSS = """
:root{font:15px/1.55 system-ui,-apple-system,sans-serif;color:#172638;background:#f3f6fa}
*{box-sizing:border-box}body{margin:0}header{background:#162b40;color:white;padding:24px 5%}
header h1{font-size:25px;margin:0;letter-spacing:-.6px}header p{margin:5px 0 0;color:#c2d2e2}
main{max-width:1240px;margin:24px auto;padding:0 20px 40px}
nav{display:flex;gap:7px;flex-wrap:wrap;margin-bottom:18px}a{color:#175f9a}
nav a,.button,button{border:1px solid #ccd8e3;background:white;border-radius:6px;padding:8px 12px;text-decoration:none;color:#174971;font:inherit;cursor:pointer}
nav a.active,button.primary{background:#1d5e8e;color:white;border-color:#1d5e8e}
section{background:white;border:1px solid #dce4ec;border-radius:10px;padding:18px;margin:16px 0;box-shadow:0 2px 6px #1231}
h2{font-size:21px;margin:0 0 12px}h3{margin:16px 0 8px;font-size:17px}
form{display:flex;gap:12px;align-items:end;flex-wrap:wrap}label{display:flex;flex-direction:column;gap:3px;font-weight:600}
input,select{padding:8px 10px;border:1px solid #bdccd9;border-radius:5px;background:white;color:#172638;font:inherit;max-width:100%}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:10px;margin:16px 0}
.metric{border:1px solid #dce4ec;border-radius:7px;padding:12px}.metric b{display:block;font-size:25px}
.caption{font-size:13px;color:#506277}.scroll{overflow:auto}
table{border-collapse:collapse;width:100%;white-space:normal}th,td{padding:10px 9px;border-bottom:1px solid #e3eaf1;text-align:left;vertical-align:top}
th{background:#f1f5f9;font-size:13px;color:#425970}td code,pre{font-size:12px;white-space:pre-wrap;overflow-wrap:anywhere}
.badge{font-weight:700;font-size:11px;border-radius:4px;padding:3px 6px;white-space:nowrap}
.HIGH{color:#a72727;background:#fde8e7}.MEDIUM{color:#8a4d00;background:#fff0d4}.LOW{color:#24639d;background:#e2f1ff}
.NONE{color:#355d49;background:#e5f3e9}.NOT_ASSESSED{color:#526070;background:#edf0f3}
.notice{background:#fff7e8;border-left:4px solid #c78b2c;padding:10px 14px;margin:12px 0}
.actions{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}.muted{color:#506277}
details{margin:8px 0}summary{cursor:pointer;font-weight:600}
pre{background:#f6f8fa;padding:12px;border-radius:6px;max-height:520px;overflow:auto}
@media(max-width:600px){header{padding:16px}main{padding:0 12px}section{padding:12px}form label{width:100%}}
"""


# Example: JavaClient(...).json("report", "web", "monday") returns a Python dict.
class JavaClient:
    def __init__(self, store, config=None, min_prefix=None):
        self.store = Path(store).resolve()
        self.prefix = ["java", "-cp", str(ROOT / "target/classes"),
                       "firewall.Main", "--store", str(self.store)]
        if config is not None:
            self.prefix += ["--config", str(Path(config).resolve())]
        if min_prefix is not None:
            self.prefix += ["--min-prefix", str(min_prefix)]

    # Example: call("list") executes Java with an argument list, never a shell command.
    def call(self, *args):
        result = subprocess.run(self.prefix + list(args), cwd=ROOT,
                                capture_output=True, text=True, encoding="utf-8",
                                timeout=90, check=False)
        if result.returncode:
            raise ValueError(result.stderr.strip() or "Java command failed")
        return result.stdout

    # Example: json("report", "web", "monday") decodes Java's JSON output.
    def json(self, *args):
        return json.loads(self.call(*args))

    # Example: evidence("web", "monday") returns the bytes of a temporary ZIP.
    def evidence(self, system, name):
        with tempfile.TemporaryDirectory(prefix="firewall-evidence-") as folder:
            path = Path(folder) / "evidence.zip"
            self.call("evidence", system, name, str(path))
            return path.read_bytes()


# Example: e('<script>') produces escaped HTML, not executable markup.
def e(value):
    return html.escape(str(value), quote=True)


# Example: link(view="investigate", snapshot="web/monday", line=33).
def link(**values):
    return "/?" + urlencode(values)


# Example: split_snapshot("web/monday") returns ("web", "monday").
def split_snapshot(value):
    parts = value.split("/")
    if len(parts) != 2 or any(not NAME.fullmatch(p) for p in parts):
        raise ValueError("Select a valid saved snapshot")
    return tuple(parts)


# Example: snapshot_options gives <option> elements for web/monday, web/tuesday.
def snapshot_options(snapshots, selected):
    return "".join(
        f'<option value="{e(key)}"{" selected" if key == selected else ""}>{e(key)}</option>'
        for key in snapshots
    )


# Example: level_badge("HIGH") creates a red HIGH label.
def level_badge(level):
    style = level if level in LEVELS else "NOT_ASSESSED"
    return f'<span class="badge {style}">{e(level)}</span>'


# Example: table(["Line", "Score"], [["33", "25"]]) renders a table.
# Cells must already be escaped HTML from the caller.
def table(headers, rows):
    head = "".join(f"<th>{e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    if not body:
        body = f'<tr><td colspan="{len(headers)}" class="muted">No matching records.</td></tr>'
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


# Example: details(findings) displays why each rule was flagged and its criteria.
def finding_details(findings, line=None):
    if not findings:
        return '<p class="muted">No findings recorded by the supported checks.</p>'
    output = []
    for item in findings:
        criteria = "".join(f"<li><b>{e(k)}:</b> {e(v)}</li>"
                           for k, v in item["criteria"].items())
        role = " — affected rule" if line in item["affectedLines"] else " — related rule (context)" if line is not None else ""
        output.append(f'<details><summary>{e(item["title"])} — {e(item["kind"])}{e(role)}</summary>'
                      f'<p>{e(item["explanation"])}</p><ul>{criteria}</ul>'
                      f'<p>Affected lines: {e(item["affectedLines"])} · Related lines: {e(item["relatedLines"])}</p>'
                      f'<p><b>Recommendation:</b> {e(item["recommendation"])}</p></details>')
    return "".join(output)


# Example: rule_table(report["rankedRules"], "web/monday") gives clickable rule lines.
def rule_table(items, snapshot):
    return table(["Line", "Scope", "Rule", "Score", "Risk", "Findings"], [
        [f'<a href="{e(link(view="investigate", snapshot=snapshot, line=r["rule"]["lineNumber"]))}">'
         f'{r["rule"]["lineNumber"]}</a>',
         e(r["rule"]["scope"]), f'<code>{e(r["rule"]["raw"])}</code>',
         "—" if r["risk"]["score"] is None else e(r["risk"]["score"]),
         level_badge(r["risk"]["riskLevel"]),
         e(", ".join(sorted({f["kind"] for f in r["risk"]["findings"]})) or "—")
         + (f'<p class="caption">Related: {e(", ".join(sorted({f["kind"] for f in r.get("relatedFindings", [])})))}</p>'
            if r.get("relatedFindings") else "")]
        for r in items
    ])


def upload_form(selected=""):
    current_system = split_snapshot(selected)[0] if selected else "web"
    return (
        '<section><h2>Upload firewall configuration</h2>'
        '<p class="caption">Import an exported IPv4 iptables .txt file. The file is saved as a new '
        'snapshot and analyzed automatically. Existing snapshots are never overwritten.</p>'
        '<form method="post" action="/upload" enctype="multipart/form-data">'
        f'<input type="hidden" name="token" value="{e(UPLOAD_TOKEN)}">'
        '<label>System name<input name="system" required maxlength="64" '
        f'pattern="[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}" value="{e(current_system)}"></label>'
        '<label>Snapshot name<input name="snapshot" required maxlength="64" '
        'pattern="[A-Za-z0-9][A-Za-z0-9_-]{0,63}" placeholder="e.g. monday"></label>'
        '<label>Firewall export (.txt)<input type="file" name="file" accept=".txt,text/plain" required></label>'
        '<button class="primary" type="submit">Upload &amp; analyze</button></form>'
        '<p class="caption">UTF-8 text, up to 256 KiB and 500 configuration lines. '
        'No live firewall commands are executed.</p></section>'
    )


# Example: page("analysis", ...) wraps content in the same navigation and layout.
def page(view, selected, body):
    nav = []
    for key, label in (("analysis", "Rules & risk"), ("compare", "Compare snapshots"),
                       ("cleanup", "Cleanup plan"), ("combined", "All systems")):
        nav.append(f'<a class="{"active" if view == key else ""}" '
                   f'href="{e(link(view=key,snapshot=selected))}">{label}</a>')
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Firewall Rule Analyzer</title><style>" + CSS + "</style></head>"
                                                                   "<body><header><h1>Firewall Rule Analyzer</h1>"
                                                                   "<p>Read-only analysis of saved IPv4 firewall configurations</p></header>"
                                                                   "<main><nav>" + "".join(nav) + "</nav>" + (upload_form(selected) if view == "analysis" else "") + body + "</main></body></html>")


# Example: downloads("analysis", "web/monday") offers a JSON report and evidence ZIP.
def downloads(view, snapshot, **extra):
    json_url = e(link(view=view, snapshot=snapshot, download="json", **extra))
    evidence_url = e(link(view="evidence", snapshot=snapshot))
    return (f'<div class="actions"><a class="button" href="{json_url}">Download JSON</a>'
            f'<a class="button" href="{evidence_url}">Download evidence ZIP</a></div>')


# Example: render_analysis(..., risk="HIGH") shows only high-priority rows.
def render_analysis(data, selected, level, search):
    summary = data["summary"]
    metrics = "".join(f'<div class="metric"><span class="caption">{e(k)}</span><b>{e(v)}</b></div>'
                      for k, v in [("Parsed rules", summary["ruleCount"]),
                                   ("Rule findings", summary["findingCount"]),
                                   ("Policy findings", summary.get("policyFindingCount", 0)),
                                   ("Skipped", summary["skippedCount"])]
                      + [(k, summary["riskLevels"].get(k, 0)) for k in LEVELS])
    items = [r for r in data["rankedRules"]
             if (level == "ALL" or r["risk"]["riskLevel"] == level)
             and (not search or search.lower() in r["rule"]["raw"].lower()
                  or search == str(r["rule"]["lineNumber"]))]
    choices = "".join(f'<option{" selected" if x == level else ""}>{x}</option>'
                      for x in ("ALL", *LEVELS))
    warns = "".join(f'<div class="notice">{e(w)}</div>' for w in data["warnings"])
    policy_rows = "".join(
        f'<div class="notice"><strong>{e(p["title"])} — {e(p["scope"])}</strong>'
        f'<p>{e(p["explanation"])}</p><p>{e(p["recommendation"])}</p></div>'
        for p in data.get("policyFindings", []))
    skipped = data.get("skipped", [])
    skipped_panel = (f'<details><summary>Skipped input ({len(skipped)})</summary>'
                     f'<pre>{e(json.dumps(skipped, indent=2, ensure_ascii=False))}</pre></details>') if skipped else ""
    return (f'<section><h2>Risk ranking — {e(selected)}</h2><div class="metrics">{metrics}</div>{warns}'
            f'{policy_rows}{skipped_panel}'
            f'<p class="caption">Broad-source limit: /{data["config"]["minPrefix"]}. '
            f'{e(data["interpretation"])}</p>{downloads("analysis", selected)}'
            f'<form method="get"><input type="hidden" name="view" value="analysis">'
            f'<input type="hidden" name="snapshot" value="{e(selected)}">'
            f'<label>Risk level<select name="risk">{choices}</select></label>'
            f'<label>Search rule or line<input name="q" value="{e(search)}" placeholder="443, INPUT, 33"></label>'
            '<button class="primary">Filter</button></form>'
            f'<p class="caption">{len(items)} matching rules. Select a line to investigate.</p>'
            f'{rule_table(items, selected)}</section>')


# Example: render_investigation(data, "web/monday") displays line 33 and related rules.
def render_investigation(data, selected):
    rule, risk = data["selected"], data["risk"]
    relationships = table(["Line", "Position", "Match", "Action", "Rule"], [
        [e(x["rule"]["lineNumber"]), e(x["position"]), e(x["matchRelationship"]),
         e(x["actionRelationship"]), f'<code>{e(x["rule"]["raw"])}</code>']
        for x in data["relatedRules"]
    ])
    chain = table(["Line", "Rule"], [[e(x["lineNumber"]), f'<code>{e(x["raw"])}</code>']
                                     for x in data["chainRules"]])
    scores = table(["Criterion", "Contribution", "Scoring explanation"],
                   [[e(k), e(v), e(risk.get("scoreNotes", {}).get(k, ""))]
                    for k, v in risk["scoreComponents"].items()])
    raw_score = risk.get("rawScore")
    cap_note = (f'<p class="caption">Raw score: {e(raw_score)}; final score capped at 100.</p>'
                if raw_score is not None and raw_score > 100 else "")
    return (f'<section><h2>Rule investigation — line {rule["lineNumber"]}</h2>'
            f'<p><code>{e(rule["raw"])}</code></p><p>{level_badge(risk["riskLevel"])} '
            f'Score: {e(risk["score"] if risk["score"] is not None else "Not assessed")} · '
            f'Scope: {e(rule["scope"])} · Default policy: {e(data["defaultPolicy"] or "unknown")} · '
            f'Reachability: {e(risk["reachability"])}</p>'
            f'{downloads("investigate", selected, line=rule["lineNumber"])}'
            f'<h3>Score components</h3>{scores}{cap_note}<h3>All findings involving this rule</h3>'
            f'{finding_details(data["findings"], rule["lineNumber"])}<h3>Related rules</h3>{relationships}'
            f'<details><summary>All rules in this chain</summary>{chain}</details>'
            f'<details><summary>Skipped input ({len(data["skipped"])})</summary>'
            f'<pre>{e(json.dumps(data["skipped"], indent=2, ensure_ascii=False))}</pre></details></section>')


# Example: render_compare shows the most dangerous new exposures before the full changes.
def render_compare(data, selected, second):
    def row(change):
        before, after = change["before"], change["after"]
        return [e(change["kind"]), e(before["lineNumber"] if before else "—"),
                e(after["lineNumber"] if after else "—"),
                f'<code>{e(after["raw"] if after else before["raw"])}</code>',
                e(change["exposurePriority"]), e(change["riskDelta"])]
    headers = ["Change", "Old line", "New line", "Rule", "Exposure priority", "Risk delta"]
    warnings = "".join(f'<div class="notice">{e(w)}</div>' for w in data["warnings"])
    counts = " · ".join(f"{k.title()}: {v}" for k, v in data["counts"].items())
    policies = table(["Chain", "Before", "After", "Newly permissive"],
                     [[e(x["scope"]), e(x["before"]), e(x["after"]), e(x["newlyPermissive"])]
                      for x in data["policyChanges"]])
    return (f'<section><h2>Snapshot comparison</h2><p>{e(selected)} → {e(second)}</p>'
            f'<p>{e(counts)}</p>{warnings}{downloads("compare", selected, second=second)}'
            f'<h3>Potential new exposures, ranked</h3>{table(headers, [row(x) for x in data["rankedNewExposures"]])}'
            f'<h3>All tracked changes</h3>{table(headers, [row(x) for x in data["changes"]])}'
            f'<h3>Default policy changes</h3>{policies}<p class="caption">{e(data["interpretation"])}</p></section>')


# Example: render_cleanup displays the ordered proposals and groups, without deleting anything.
def render_cleanup(data, selected):
    warnings = "".join(f'<div class="notice">{e(w)}</div>' for w in data["warnings"])
    steps = table(["Step", "Line", "Reason", "Witness", "Original rule"],
                  [[e(s["step"]), e(s["rule"]["lineNumber"]), e(s["reason"]),
                    e(s["witnessLine"] if s["witnessLine"] is not None else s["defaultPolicy"]),
                    f'<code>{e(s["rule"]["raw"])}</code>'] for s in data["steps"]])
    groups = table(["Scope", "Retain", "Proposed removal lines"],
                   [[e(g["scope"]),
                     e(g["retainedRule"]["lineNumber"] if g["retainedRule"] else g["defaultPolicy"]),
                     e(", ".join(str(s["rule"]["lineNumber"]) for s in g["removals"]))]
                    for g in data["groups"]])
    review = table(["Line", "Findings"], [[e(r["rule"]["lineNumber"]),
                                           e(", ".join(f["kind"] for f in r["findings"]))]
                                          for r in data["manualReview"]])
    return (f'<section><h2>Cleanup plan — {e(selected)}</h2>{warnings}'
            f'<p>Original: {data["originalRuleCount"]} · Proposed removals: {len(data["steps"])} · '
            f'Projected remaining: {data["projectedRuleCount"]}</p>{downloads("cleanup", selected)}'
            f'<h3>Suggested review order</h3>{steps}<h3>Redundancy groups</h3>{groups}'
            f'<h3>Manual review</h3>{review}</section>')


# Example: render_combined lists snapshots under their own system.
def render_combined(data):
    pieces = ['<section><h2>Combined system report</h2>'
              f'<p>{data["systemCount"]} systems · {data["snapshotCount"]} snapshots</p>'
              f'<a class="button" href="{e(link(view="combined", download="json"))}">Download combined JSON</a>']
    for system in data["systems"]:
        rows = []
        for report in system["snapshots"]:
            name = report["snapshot"]["name"]
            key = system["systemId"] + "/" + name
            summary = report["summary"]
            rows.append([f'<a href="{e(link(view="analysis",snapshot=key))}">{e(name)}</a>',
                         e(summary["ruleCount"]), e(summary["findingCount"]),
                         e(summary["riskLevels"].get("HIGH", 0)), e(summary["skippedCount"])])
        pieces.append(f'<h3>{e(system["systemId"])}</h3>'
                      + table(["Snapshot", "Rules", "Findings", "High risk", "Skipped"], rows))
    return "".join(pieces) + "</section>"


# Example: Handler supports local GET requests and report downloads.
class Handler(BaseHTTPRequestHandler):
    client = None

    # Example: send_bytes(200, "text/html; charset=utf-8", html_bytes).
    def send_bytes(self, status, content_type, contents, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(contents)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(contents)

    def do_POST(self):
        """Accept a bounded local multipart upload, then redirect to its report."""
        hosts = (f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}")
        if self.headers.get("Host") not in hosts:
            self.send_bytes(403, "text/plain", b"Local host required.")
            return
        if self.headers.get("Origin") not in (None, *(f"http://{host}" for host in hosts)):
            self.send_bytes(403, "text/plain", b"Cross-origin upload rejected.")
            return
        if self.path != "/upload":
            self.send_bytes(404, "text/plain", b"Not found.")
            return
        try:
            content_type = self.headers.get("Content-Type", "")
            if not content_type.lower().startswith("multipart/form-data;") or "\r" in content_type or "\n" in content_type:
                raise ValueError("Select a .txt file using the upload form.")
            length = int(self.headers.get("Content-Length", "-1"))
            if length <= 0 or length > MAX_UPLOAD_BYTES + 16384:
                raise ValueError("Upload is empty or exceeds the size limit.")
            self.connection.settimeout(15)
            payload = self.rfile.read(length)
            if len(payload) != length:
                raise ValueError("Incomplete upload.")
            message = BytesParser(policy=policy.default).parsebytes(
                ("Content-Type: " + content_type + "\r\nMIME-Version: 1.0\r\n\r\n").encode("ascii") + payload)
            if not message.is_multipart() or message.defects:
                raise ValueError("Invalid upload data.")
            fields = {}
            for part in message.iter_parts():
                name = part.get_param("name", header="content-disposition")
                if name not in {"system", "snapshot", "file", "token"} or name in fields or part.is_multipart():
                    raise ValueError("Invalid or repeated upload field.")
                if part.defects:
                    raise ValueError("Invalid upload part.")
                fields[name] = part
            if set(fields) != {"system", "snapshot", "file", "token"}:
                raise ValueError("All upload fields are required.")
            def field(name):
                return fields[name].get_payload(decode=True).decode("utf-8")
            if not hmac.compare_digest(field("token").encode("utf-8"), UPLOAD_TOKEN.encode("utf-8")):
                self.send_bytes(403, "text/plain", b"Upload token invalid. Refresh the page.")
                return
            system, name = field("system").strip(), field("snapshot").strip()
            if not NAME.fullmatch(system) or not NAME.fullmatch(name):
                raise ValueError("System and snapshot names must contain 1–64 letters, digits, underscores or hyphens.")
            filename = fields["file"].get_filename()
            if not filename or not filename.lower().endswith(".txt"):
                raise ValueError("Only .txt files can be uploaded.")
            raw = fields["file"].get_payload(decode=True)
            if not raw or len(raw) > MAX_UPLOAD_BYTES:
                raise ValueError("File is empty or larger than 256 KiB.")
            text = raw.decode("utf-8")
            if not text.strip() or any(ord(c) < 32 and c not in "\r\n\t" for c in text):
                raise ValueError("The file must be nonempty UTF-8 configuration text.")
            if sum(bool(line.strip()) and not line.lstrip().startswith("#") for line in text.splitlines()) > MAX_CONFIG_LINES:
                raise ValueError("At most 500 configuration lines can be uploaded.")
            with tempfile.TemporaryDirectory(prefix="firewall-upload-") as folder:
                path = Path(folder) / "upload.txt"
                path.write_bytes(raw)
                # Validate via Java first. Do not save a wholly unrecognized file.
                result = self.client.json("analyze", str(path))
                if result["summary"]["ruleCount"] == 0 and not result["policies"]:
                    raise ValueError("No recognized firewall rules or chain policies found.")
                self.client.call("save", system, name, str(path))
            self.send_response(303)
            self.send_header("Location", link(view="analysis", snapshot=f"{system}/{name}"))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            body = f'<section><h2>Upload not completed</h2><p>{e(exc)}</p></section>'
            self.send_bytes(400, "text/html; charset=utf-8", page("analysis", "", body).encode("utf-8"))

    # Example: requesting /?view=analysis&snapshot=web%2Fmonday displays a report.
    def do_GET(self):
        # Local-only host checking also limits DNS rebinding against this service.
        if self.headers.get("Host") not in (f"127.0.0.1:{self.server.server_port}",
                                            f"localhost:{self.server.server_port}"):
            self.send_bytes(403, "text/plain", b"Local host required.")
            return
        url = urlsplit(self.path)
        if url.path != "/":
            self.send_bytes(404, "text/plain", b"Not found")
            return
        params = parse_qs(url.query)

        def get(key, default=""):
            return params.get(key, [default])[0]

        try:
            systems = self.client.json("list")["systems"]
            keys = [s["systemId"] + "/" + x["name"] for s in systems for x in s["snapshots"]]
            view = get("view", "analysis")
            if not keys:
                body = ('<section><h2>No saved snapshots yet</h2>'
                        '<p>Upload a firewall export above to create your first snapshot and see its analysis.</p></section>')
                self.send_bytes(200, "text/html; charset=utf-8", page("analysis", "", body).encode())
                return
            selected = get("snapshot") or keys[0]
            if selected not in keys:
                raise ValueError("Unknown snapshot")
            system, name = split_snapshot(selected)
            second = get("second") or next((k for k in keys if k != selected), selected)
            selector = (f'<section><form method="get"><input type="hidden" name="view" value="{e(view)}">'
                        f'<label>Snapshot<select name="snapshot">{snapshot_options(keys, selected)}</select></label>')
            filename = view + ".json"

            if view == "evidence":
                self.send_bytes(200, "application/zip", self.client.evidence(system, name),
                                f"{system}-{name}-evidence.zip")
                return
            elif view == "combined":
                args = [part for key in keys for part in split_snapshot(key)]
                data = self.client.json("combine", *args)
                body = render_combined(data)
                selector = ""
            elif view == "compare":
                if second not in keys:
                    raise ValueError("Unknown comparison snapshot")
                data = self.client.json("compare", system, name, *split_snapshot(second))
                selector += (f'<label>Compare against<select name="second">'
                             f'{snapshot_options(keys, second)}</select></label>')
                body = render_compare(data, selected, second)
            elif view == "investigate":
                line = int(get("line"))
                if line < 1:
                    raise ValueError("Invalid rule line number")
                data = self.client.json("investigate", system, name, str(line))
                body = render_investigation(data, selected)
                selector = ""  # Choose another rule from the ranking view.
            elif view == "cleanup":
                data = self.client.json("cleanup", system, name)
                body = render_cleanup(data, selected)
            elif view == "analysis":
                data = self.client.json("report", system, name)
                level = get("risk", "ALL")
                if level not in ("ALL", *LEVELS):
                    raise ValueError("Unknown risk level")
                body = render_analysis(data, selected, level, get("q")[:200])
            else:
                raise ValueError("Unknown view")

            if get("download") == "json":
                self.send_bytes(200, "application/json; charset=utf-8",
                                json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8"),
                                filename)
                return
            if selector:
                selector += '<button class="primary">Open</button></form></section>'
            self.send_bytes(200, "text/html; charset=utf-8", page(view, selected, selector + body).encode("utf-8"))
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            body = f'<section><h2>Unable to open report</h2><p>{e(exc)}</p></section>'
            self.send_bytes(400, "text/html; charset=utf-8", page("analysis", "", body).encode("utf-8"))


# Example: python3 ui/app.py --port 8765 uses http://127.0.0.1:8765.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", type=Path, default=ROOT / "snapshots")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--min-prefix", type=int, choices=range(33))
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()

    if not (ROOT / "target/classes/firewall/Main.class").is_file():
        parser.error("Java has not been compiled. Run bash build.sh first.")
    Handler.client = JavaClient(args.store, args.config, args.min_prefix)
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        print(f"Open http://127.0.0.1:{server.server_port} in your browser", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nInterface stopped.")


if __name__ == "__main__":
    main()
