import ipaddress

from ..models import Finding
from .shadowing import get_conditions


DEFAULT_SOURCE_THRESHOLD = 65536
DEFAULT_PORT_THRESHOLD = 100
IPV4_ADDRESS_COUNT = 2 ** 32
PORT_PROTOCOLS = {"tcp", "udp", "sctp", "dccp"}


# Count unique IPv4 addresses covered by the source condition.
def count_source_addresses(rule):
    if rule.source_negated:
        return None

    if not rule.sources:
        return IPV4_ADDRESS_COUNT

    try:
        networks = [
            ipaddress.IPv4Network(source, strict=False)
            for source in rule.sources
        ]
    except (ValueError, TypeError):
        return None

    return sum(
        network.num_addresses
        for network in ipaddress.collapse_addresses(networks)
    )


# Count unique ports, even if the ranges overlap.
def count_ports(port_ranges):
    merged = []

    for start, end in sorted(port_ranges):
        if not 0 <= start <= end <= 65535:
            raise ValueError("Invalid port range")

        if merged and start <= merged[-1][1] + 1:
            old_start, old_end = merged[-1]
            merged[-1] = (old_start, max(old_end, end))
        else:
            merged.append((start, end))

    return sum(end - start + 1 for start, end in merged)


# Recognize a rule restricted to incoming loopback traffic.
def has_loopback_restriction(rule):
    conditions = get_conditions(rule)
    return conditions is not None and conditions.get("-i") == "lo"


# Recognize rules that permit established/related connections only.
def is_established_only(rule):
    conditions = get_conditions(rule)

    if conditions is None:
        return False

    states = [
        conditions[option]
        for option in ("--ctstate", "--state")
        if option in conditions
    ]

    return bool(states) and all(
        state and state <= {"ESTABLISHED", "RELATED"}
        for state in states
    )


# Create a shared Finding object for the reporting module.
def make_finding(rule, kind, severity, title, why, fix,
                 shadowed, incomplete):
    notes = []

    if shadowed:
        severity = "LOW"
        why += " The rule is fully shadowed in the supported analysis."
        notes.append("reachability=shadowed")
    else:
        why += " This describes the written rule, not confirmed live access."
        notes.append("reachability=unverified")

    if incomplete:
        notes.append("analysis_incomplete")
        why += " Some input lines were skipped; analysis may be incomplete."

    return Finding(
        kind=kind,
        severity=severity,
        lines=(rule.line_no,),
        title=f"L{rule.line_no}: {title}",
        why=why,
        fix=fix,
        rules=(rule.raw,),
        notes=tuple(notes)
    )


# Main exposure detection algorithm.
def detect_broad_exposure(
    rules,
    source_threshold=DEFAULT_SOURCE_THRESHOLD,
    port_threshold=DEFAULT_PORT_THRESHOLD,
    shadowed_lines=None,
    skipped=()
):
    if type(source_threshold) is not int or not 1 <= source_threshold <= IPV4_ADDRESS_COUNT:
        raise ValueError("Source threshold must be an integer from 1 to 2**32")

    if type(port_threshold) is not int or not 0 <= port_threshold <= 65536:
        raise ValueError("Port threshold must be an integer from 0 to 65536")

    shadowed_lines = set(shadowed_lines or ())
    incomplete = bool(skipped)
    findings = []

    for rule in rules:
        # Only analyze permissions for incoming or forwarded traffic.
        if rule.table != "filter" or rule.chain not in {"INPUT", "FORWARD"}:
            continue

        if rule.target != "ACCEPT" or rule.target_args:
            continue

        # Do not interpret unsupported conditions as unrestricted access.
        conditions = get_conditions(rule)
        source_count = count_source_addresses(rule)

        if conditions is None or source_count is None:
            continue

        if has_loopback_restriction(rule) or is_established_only(rule):
            continue

        try:
            port_count = count_ports(rule.ports)
        except (TypeError, ValueError):
            continue

        shadowed = not incomplete and rule.line_no in shadowed_lines

        # Detect unrestricted ACCEPT without repeating the same risk.
        unrestricted = (
            source_count == IPV4_ADDRESS_COUNT
            and rule.protocol == "all"
            and not rule.ports
            and not conditions
        )

        if unrestricted:
            findings.append(make_finding(
                rule, "unrestricted_accept", "HIGH",
                "Unrestricted ACCEPT rule",
                "The rule has no source, destination, protocol, port or other supported matching restriction.",
                "Review whether access can be limited to required sources, protocols and services.",
                shadowed, incomplete
            ))
            continue

        # Rule 1: overly broad source networks.
        if source_count >= source_threshold:
            findings.append(make_finding(
                rule, "broad_source", "MEDIUM",
                "Broad source network",
                f"The source condition covers {source_count:,} IPv4 addresses. "
                f"The configured threshold is {source_threshold:,} addresses.",
                "Review whether the permitted source network can be narrowed.",
                shadowed, incomplete
            ))

        # Rule 2: overly wide or unrestricted destination ports.
        if rule.protocol in PORT_PROTOCOLS:
            if not rule.ports:
                port_count = 65536

            if port_count > port_threshold:
                findings.append(make_finding(
                    rule, "broad_ports", "MEDIUM",
                    "Unrestricted destination ports" if not rule.ports else "Wide destination port range",
                    f"The written rule permits {port_count:,} destination ports "
                    f"for {rule.protocol.upper()}, exceeding the threshold of {port_threshold:,}.",
                    "Review whether only the required destination ports can be allowed.",
                    shadowed, incomplete
                ))

        # Rule 3: no explicit protocol restriction.
        if rule.protocol == "all":
            findings.append(make_finding(
                rule, "broad_protocol", "MEDIUM",
                "Unrestricted protocol",
                "The rule does not explicitly restrict the network protocol. Other matching conditions still apply.",
                "Review whether the rule can be restricted to the required protocols.",
                shadowed, incomplete
            ))

    return findings
