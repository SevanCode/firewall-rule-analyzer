"""Validation for the supported IPv4 iptables snapshot format."""
import ipaddress
from ..models import RuleSyntaxError

PROTOCOLS = {"all", "tcp", "udp", "icmp", "sctp", "dccp"}
PORT_PROTOCOLS = {"tcp", "udp", "sctp", "dccp"}
STATES = {"NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED", "SNAT", "DNAT"}


def validate_address(value):
    try:
        return ipaddress.IPv4Network(value, strict=False)
    except (ValueError, TypeError):
        raise RuleSyntaxError(f"invalid or unsupported IPv4 address: {value!r}") from None


def validate_port(port):
    if type(port) is not int or not 0 <= port <= 65535:
        raise RuleSyntaxError(f"port out of range: {port}")
    return port


def validate_port_range(start, end):
    validate_port(start)
    validate_port(end)
    if start > end:
        raise RuleSyntaxError("reversed port range")
    return start, end


def validate_protocol(protocol):
    if protocol not in PROTOCOLS:
        raise RuleSyntaxError(f"unsupported protocol: {protocol}")
    return protocol


def validate_rule(rule):
    if rule.ports and rule.protocol not in PORT_PROTOCOLS:
        raise RuleSyntaxError("destination ports require a supported port-based protocol")
    if rule.source_negated:
        raise RuleSyntaxError("negated matches are unsupported")
    return rule
