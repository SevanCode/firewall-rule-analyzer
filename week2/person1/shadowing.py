import ipaddress
import shlex

from ..models import Finding


TERMINATING_TARGETS = {"ACCEPT", "DROP", "REJECT"}
NON_TERMINATING_TARGETS = {"LOG", "NFLOG"}

SUPPORTED_PROTOCOLS = {
    "all", "tcp", "udp", "icmp", "sctp", "dccp"
}

SUPPORTED_EXTRAS = {
    "-d", "-i", "-o",
    "--sport", "--sports",
    "--ctstate", "--state"
}


# Check whether one IP network contains another.

def network_covers(outer, inner):

    outer_network = ipaddress.ip_network(
        outer, strict=False
    )

    inner_network = ipaddress.ip_network(
        inner, strict=False
    )

    if outer_network.version != inner_network.version:
        return False

    return inner_network.subnet_of(outer_network)


# Compare multiple IP networks.

def networks_cover(outer, inner):

    outer = outer or ("0.0.0.0/0",)
    inner = inner or ("0.0.0.0/0",)

    try:
        outer_nets = [
            ipaddress.IPv4Network(n, strict=False)
            for n in outer
        ]

        inner_nets = [
            ipaddress.IPv4Network(n, strict=False)
            for n in inner
        ]

    except (ValueError, TypeError):
        return False

    outer_nets = tuple(
        ipaddress.collapse_addresses(outer_nets)
    )

    return all(
        any(network_covers(a, b) for a in outer_nets)
        for b in inner_nets
    )


# Compare source address restrictions.

def sources_cover(earlier, later):

    # Negated conditions require separate analysis.
    if earlier.source_negated or later.source_negated:
        return False

    return networks_cover(
        earlier.sources,
        later.sources
    )


# Compare network protocols.

def protocol_covers(earlier, later):

    return (
        earlier.protocol == "all"
        or earlier.protocol == later.protocol
    )


# Compare two individual port ranges.

def range_covers(outer, inner):

    return (
        outer[0] <= inner[0]
        and outer[1] >= inner[1]
    )


# Compare multiple destination port ranges.

def ports_cover(earlier_ports, later_ports):

    if not earlier_ports:
        return True

    if not later_ports:
        return False

    return all(
        any(
            range_covers(a, b)
            for a in earlier_ports
        )
        for b in later_ports
    )


# Extract supported additional matching conditions.

def get_conditions(rule):

    try:
        if "!" in shlex.split(rule.raw):
            return None

    except ValueError:
        return None

    if rule.source_negated:
        return None

    if rule.protocol not in SUPPORTED_PROTOCOLS:
        return None

    if not networks_cover(rule.sources, rule.sources):
        return None

    if rule.ports and rule.protocol not in {
        "tcp", "udp", "sctp", "dccp"
    }:
        return None

    conditions = {}

    for option, values in rule.extras:

        if option == "-m" and values in (
            ("conntrack",),
            ("state",)
        ):
            continue

        if option not in SUPPORTED_EXTRAS:
            return None

        if len(values) != 1:
            return None

        if option in conditions:
            return None

        value = values[0]

        if option == "-d":

            networks = tuple(value.split(","))

            if not networks_cover(networks, networks):
                return None

            conditions[option] = networks

        elif option in {"--ctstate", "--state"}:

            states = frozenset(
                value.upper().split(",")
            )

            valid_states = {
                "NEW",
                "ESTABLISHED",
                "RELATED",
                "INVALID",
                "UNTRACKED",
                "SNAT",
                "DNAT"
            }

            if not states or not states <= valid_states:
                return None

            conditions[option] = states

        else:
            conditions[option] = value

    return conditions


# Compare additional matching conditions.

def conditions_cover(earlier, later):

    first = get_conditions(earlier)
    second = get_conditions(later)

    if first is None or second is None:
        return False

    for option, value in first.items():

        if option == "-d":

            if not networks_cover(
                value,
                second.get(option, ())
            ):
                return False

            continue

        if option not in second:
            return False

        if option in {"--ctstate", "--state"}:

            if not second[option] <= value:
                return False

        elif value != second[option]:
            return False

    return True


# Determine whether one complete rule covers another.

def rule_covers(earlier, later):

    if earlier.scope != later.scope:
        return False

    if earlier.table != "filter":
        return False

    return (
        protocol_covers(earlier, later)
        and sources_cover(earlier, later)
        and ports_cover(earlier.ports, later.ports)
        and conditions_cover(earlier, later)
    )


# Detect shadowed firewall rules.

def detect_shadowing(rules, skipped=()):

    # Incomplete input may affect rule order and behavior.
    if skipped:
        return []

    findings = []
    previous = {}

    for later in rules:

        earlier_rules = previous.setdefault(
            later.scope, []
        )

        for earlier in earlier_rules:

            if not rule_covers(earlier, later):
                continue

            severity = "LOW"

            if (
                earlier.target == "ACCEPT"
                and later.target in {"DROP", "REJECT"}
            ):
                severity = "MEDIUM"

            findings.append(
                Finding(
                    kind="shadowed",

                    severity=severity,

                    lines=(
                        earlier.line_no,
                        later.line_no
                    ),

                    title=(
                        f"L{later.line_no} is shadowed "
                        f"by L{earlier.line_no}"
                    ),

                    why=(
                        f"The earlier {earlier.target} "
                        f"rule covers all traffic matching "
                        f"L{later.line_no}. The later rule "
                        "cannot be reached for that traffic."
                    ),

                    fix=(
                        "Review the intended permissions "
                        "and the order of both rules."
                    ),

                    rules=(
                        earlier.raw,
                        later.raw
                    )
                )
            )

            break

        if later.target in TERMINATING_TARGETS:

            earlier_rules.append(later)

        elif later.target not in NON_TERMINATING_TARGETS:

            # Avoid comparing across unsupported actions
            # or custom-chain jumps.

            earlier_rules.clear()

    return findings