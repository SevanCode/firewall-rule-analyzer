"""Canonical matching conditions and stable rule identities."""
import hashlib
import ipaddress
import json
from ..models import RuleSyntaxError
from .validator import validate_address, validate_protocol, validate_port, validate_port_range

PROTOCOL_NUMBERS = {"0": "all", "1": "icmp", "6": "tcp", "17": "udp", "33": "dccp", "132": "sctp"}
# Fixed common service names avoid machine-dependent /etc/services results.
SERVICES = {"ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53,
            "http": 80, "pop3": 110, "imap": 143, "https": 443, "microsoft-ds": 445,
            "submission": 587, "imaps": 993, "pop3s": 995, "ms-sql-s": 1433, "ms-wbt-server": 3389}


def normalize_address(address):
    return str(validate_address(address))


def normalize_networks(text):
    nets = tuple(ipaddress.collapse_addresses(validate_address(x) for x in text.split(",")))
    if len(nets) == 1 and nets[0].prefixlen == 0:
        return ()
    return tuple(str(n) for n in nets)


def normalize_protocol(protocol):
    value = protocol.lower()
    return validate_protocol(PROTOCOL_NUMBERS.get(value, value))


def port_number(text):
    if text.isascii() and text.isdigit():
        return validate_port(int(text))
    if text.lower() in SERVICES:
        return SERVICES[text.lower()]
    raise RuleSyntaxError(f"invalid or unsupported port: {text!r}")


def merge_ranges(ranges):
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return tuple(merged)


def normalize_ports(spec, protocol="tcp"):
    ranges = []
    for part in spec.split(","):
        if not part:
            raise RuleSyntaxError("empty port value")
        start, sep, end = part.partition(":")
        if sep:
            lo = port_number(start) if start else 0
            hi = port_number(end) if end else 65535
        else:
            lo = hi = port_number(start)
        ranges.append(validate_port_range(lo, hi))
    return merge_ranges(ranges)


def normalized_rule(rule):
    return {"table": rule.table, "chain": rule.chain, "protocol": rule.protocol,
            "sources": list(rule.sources), "source_negated": rule.source_negated,
            "ports": [list(p) for p in rule.ports],
            "extras": [[k, list(v)] for k, v in rule.extras],
            "target": rule.target, "target_args": list(rule.target_args)}


def generate_rule_id(rule):
    text = json.dumps(normalized_rule(rule), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
