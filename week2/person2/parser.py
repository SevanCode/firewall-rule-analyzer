"""Read saved IPv4 rules without executing firewall commands."""
import re
import shlex
import sys
from pathlib import Path
from ..models import Rule, SkippedLine, RuleSyntaxError
from ..reference.original_rules_check import LONG_TO_SHORT
from .normalizer import normalize_networks, normalize_ports, normalize_protocol
from .validator import PORT_PROTOCOLS, STATES, validate_rule

COUNTERS = re.compile(r"^\[\d+:\d+\]\s+")
CHAIN_NAME = re.compile(r"^[A-Za-z0-9_.:+-]+$")
TABLES = {"filter", "nat", "mangle", "raw", "security"}
OPTIONS = {"-p", "-s", "-d", "-i", "-o", "-m", "--dport", "--dports", "--sport", "--sports", "--ctstate", "--state", "--comment"}
MODULES = PORT_PROTOCOLS | {"multiport", "comment", "conntrack", "state"}
TARGETS = {"ACCEPT", "DROP", "REJECT", "LOG", "NFLOG", "RETURN"}


def read_rules_file(path):
    return (sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8-sig")).splitlines()


def parse_rule_line(line_number, line, table="filter"):
    text = COUNTERS.sub("", line.strip())
    try:
        tokens = shlex.split(text)
    except ValueError as exc:
        raise RuleSyntaxError(f"bad quoting: {exc}") from None
    if len(tokens) < 2 or tokens[0] not in {"-A", "--append"} or not CHAIN_NAME.fullmatch(tokens[1]) or tokens[1].startswith("-"):
        raise RuleSyntaxError("expected -A and a chain name")
    chain = tokens[1]
    options, modules = {}, set()
    target, target_args = None, ()
    i = 2
    while i < len(tokens):
        opt = LONG_TO_SHORT.get(tokens[i], tokens[i])
        if opt == "!":
            raise RuleSyntaxError("unsupported negated match")
        if opt in {"-j", "--jump"}:
            if i + 1 >= len(tokens) or tokens[i+1].startswith("-"):
                raise RuleSyntaxError("missing target action")
            target = tokens[i+1]
            target_args = tuple(tokens[i+2:])
            break
        if opt not in OPTIONS:
            raise RuleSyntaxError(f"unsupported option: {opt}")
        if i + 1 >= len(tokens) or tokens[i+1].startswith("-") or tokens[i+1] == "!":
            raise RuleSyntaxError(f"missing value for {opt}")
        value = tokens[i+1]
        i += 2
        if opt == "-m":
            if value not in MODULES or value in modules:
                raise RuleSyntaxError(f"unsupported or repeated match module: {value}")
            modules.add(value)
            continue
        opt = {"--dports": "--dport", "--sports": "--sport"}.get(opt, opt)
        if opt in options:
            raise RuleSyntaxError(f"repeated option: {opt}")
        options[opt] = value
    if target is None:
        raise RuleSyntaxError("missing -j target")
    if target not in TARGETS:
        raise RuleSyntaxError(f"unsupported target or custom chain: {target}")
    if target_args:
        # Preserve only explicitly supported target parameters. Others may change behavior.
        if target == "REJECT" and len(target_args) == 2 and target_args[0] == "--reject-with":
            if target_args[1] not in {"icmp-net-unreachable", "icmp-host-unreachable", "icmp-port-unreachable", "icmp-proto-unreachable", "icmp-net-prohibited", "icmp-host-prohibited", "icmp-admin-prohibited", "tcp-reset"}:
                raise RuleSyntaxError("unsupported REJECT argument")
        else:
            raise RuleSyntaxError("unsupported target arguments")
    protocol = normalize_protocol(options.get("-p", "all"))
    if (modules & PORT_PROTOCOLS) - {protocol}:
        raise RuleSyntaxError("match module conflicts with protocol")
    if any(k in options for k in ("--dport", "--sport")) and protocol not in PORT_PROTOCOLS:
        raise RuleSyntaxError("ports require a port-based protocol")
    if "--comment" in options and "comment" not in modules:
        raise RuleSyntaxError("comment requires comment module")
    if "--state" in options and "--ctstate" in options:
        raise RuleSyntaxError("combined state match is unsupported")
    for module, opt in (("state", "--state"), ("conntrack", "--ctstate")):
        if (module in modules) != (opt in options):
            raise RuleSyntaxError(f"{module} requires {opt} and vice versa")
    if "multiport" in modules and not any(k in options for k in ("--dport", "--sport")):
        raise RuleSyntaxError("multiport requires a port condition")
    sources = normalize_networks(options["-s"]) if "-s" in options else ()
    ports = normalize_ports(options["--dport"], protocol) if "--dport" in options else ()
    if ports == ((0, 65535),):
        ports = ()
    extras = []
    if "-d" in options:
        dest = normalize_networks(options["-d"])
        if dest:
            extras.append(("-d", (",".join(dest),)))
    for opt in ("-i", "-o"):
        if opt in options:
            value = options[opt]
            if not value or any(c.isspace() for c in value):
                raise RuleSyntaxError("invalid interface")
            extras.append((opt, (value,)))
    if "--sport" in options:
        ranges = normalize_ports(options["--sport"], protocol)
        if ranges != ((0, 65535),):
            extras.append(("--sport", (",".join(str(a) if a == b else f"{a}:{b}" for a,b in ranges),)))
    for opt in ("--state", "--ctstate"):
        if opt in options:
            states = set(options[opt].upper().split(","))
            if not states or not states <= STATES or (opt == "--state" and not states <= {"NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED"}):
                raise RuleSyntaxError("unsupported connection state")
            extras.append((opt, (",".join(sorted(states)),)))
    return validate_rule(Rule(line_number, table, chain, protocol, sources, False, ports,
                              tuple(sorted(extras)), target, target_args, text))


def scan(lines):
    table, active = "filter", False
    rules, policies, skipped = [], {}, []
    seen_tables = set()
    for no, raw in enumerate(lines, 1):
        line = raw.strip().lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        try:
            if line.startswith("*"):
                name = line[1:].strip()
                if active or name not in TABLES or name in seen_tables:
                    raise RuleSyntaxError("unsupported, repeated or unclosed table section")
                table, active = name, True
                seen_tables.add(name)
            elif line == "COMMIT":
                if not active:
                    raise RuleSyntaxError("COMMIT without table section")
                table, active = "filter", False
            elif line.startswith(":") or line.split()[0] in {"-P", "--policy"}:
                parts = line[1:].split() if line.startswith(":") else line.split()[1:]
                if len(parts) < 2 or not CHAIN_NAME.fullmatch(parts[0]) or parts[1] not in {"ACCEPT", "DROP", "-"}:
                    raise RuleSyntaxError("invalid default policy declaration")
                if len(parts) > 3 or (len(parts) == 3 and not re.fullmatch(r"\[\d+:\d+\]", parts[2])):
                    raise RuleSyntaxError("invalid chain declaration")
                if parts[1] != "-":
                    scope = f"{table}/{parts[0]}"
                    if scope in policies and policies[scope] != parts[1]:
                        raise RuleSyntaxError("conflicting policy declarations")
                    policies[scope] = parts[1]
            else:
                rules.append(parse_rule_line(no, line, table))
        except (RuleSyntaxError, ValueError) as exc:
            skipped.append(SkippedLine(no, line, str(exc)))
    if active:
        skipped.append(SkippedLine(len(lines), "", "table section missing COMMIT"))
    return rules, policies, skipped
