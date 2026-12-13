import ipaddress
import shlex

from ..models import Finding


TERMINATING_TARGETS = {"ACCEPT", "DROP", "REJECT"}
NON_TERMINATING_TARGETS = {"LOG", "NFLOG"}
SUPPORTED_PROTOCOLS = {"all", "tcp", "udp", "icmp", "sctp", "dccp"}
SUPPORTED_EXTRAS = {"-d", "-i", "-o", "--sport", "--sports", "--ctstate", "--state"}


def network_covers(outer, inner):
    outer_network = ipaddress.ip_network(outer, strict=False)
    inner_network = ipaddress.ip_network(inner, strict=False)

    if outer_network.version != inner_network.version:
        return False

    return inner_network.subnet_of(outer_network)


def networks_cover(outer, inner):
    # An omitted address restriction means any IPv4 address.
    outer = outer or ("0.0.0.0/0",)
    inner = inner or ("0.0.0.0/0",)

    try:
        outer_nets = [ipaddress.IPv4Network(n, strict=False) for n in outer]
        inner_nets = [ipaddress.IPv4Network(n, strict=False) for n in inner]
    except (ValueError, TypeError):
        return False

    outer_nets = tuple(ipaddress.collapse_addresses(outer_nets))

    return all(
        any(network_covers(a, b) for a in outer_nets)
        for b in inner_nets
    )


def sources_cover(earlier, later):
    # Negated conditions need separate semantic analysis.
    if earlier.source_negated or later.source_negated:
        return False

    return networks_cover(earlier.sources, later.sources)


def protocol_covers(earlier, later):
    return earlier.protocol == "all" or earlier.protocol == later.protocol


def range_covers(outer, inner):
    return outer[0] <= inner[0] and outer[1] >= inner[1]


def ports_cover(earlier_ports, later_ports):
    if not earlier_ports:
        return True
    if not later_ports:
        return False

    return all(
        any(range_covers(a, b) for a in earlier_ports)
        for b in later_ports
    )


def get_conditions(rule):
    # Return None when a rule has conditions we cannot safely compare.
    try:
        if "!" in shlex.split(rule.raw):
            return None
    except ValueError:
        return None

    if rule.source_negated or rule.protocol not in SUPPORTED_PROTOCOLS:
        return None

    if not networks_cover(rule.sources, rule.sources):
        return None

    if rule.ports and rule.protocol not in {"tcp", "udp", "sctp", "dccp"}:
        return None

    conditions = {}

    for option, values in rule.extras:
        if option == "-m" and values in (("conntrack",), ("state",)):
            continue

        if option not in SUPPORTED_EXTRAS or len(values) != 1:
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
            states = frozenset(value.upper().split(","))
            if not states or not states <= {"NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED", "SNAT", "DNAT"}:
                return None
            conditions[option] = states
        else:
            conditions[option] = value

    return conditions


def conditions_cover(earlier, later):
    first = get_conditions(earlier)
    second = get_conditions(later)

    if first is None or second is None:
        return False

    for option, value in first.items():
        if option == "-d":
            if not networks_cover(value, second.get(option, ())):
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


def rule_covers(earlier, later):
    if (earlier.scope != later.scope or earlier.table != "filter"
            or earlier.chain not in {"INPUT", "OUTPUT", "FORWARD"}):
        return False

    return (
        protocol_covers(earlier, later)
        and sources_cover(earlier, later)
        and ports_cover(earlier.ports, later.ports)
        and conditions_cover(earlier, later)
    )


def detect_shadowing(rules, skipped=()):
    # Incomplete input may change the interpretation of rule order.
    if skipped:
        return []

    findings = []
    previous = {}

    for later in rules:
        earlier_rules = previous.setdefault(later.scope, [])

        for earlier in earlier_rules:
            if not rule_covers(earlier, later):
                continue

            severity = "LOW"
            if earlier.target == "ACCEPT" and later.target in {"DROP", "REJECT"}:
                severity = "MEDIUM"

            findings.append(Finding(
                kind="shadowed",
                severity=severity,
                lines=(earlier.line_no, later.line_no),
                title=f"L{later.line_no} is shadowed by L{earlier.line_no}",
                why=(
                    f"The earlier {earlier.target} rule covers all traffic "
                    f"matching L{later.line_no}. The later rule cannot "
                    "be reached for that traffic."
                ),
                fix="Review the intended permissions and the order of both rules.",
                rules=(earlier.raw, later.raw),
            ))
            break

        if later.target in TERMINATING_TARGETS and (not later.target_args or later.target == "REJECT"):
            earlier_rules.append(later)
        elif later.target not in NON_TERMINATING_TARGETS:
            # Do not compare across an unsupported action or chain jump.
            earlier_rules.clear()

    return findings
