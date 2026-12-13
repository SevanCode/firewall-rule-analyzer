"""Conservative redundancy analysis for default ACCEPT/DROP policies."""
import ipaddress
from ..models import Finding
from .shadowing import get_conditions
from ..person2.normalizer import normalize_ports


def networks_overlap(first, second):
    first = ipaddress.ip_network(first, strict=False)
    second = ipaddress.ip_network(second, strict=False)
    return first.version == second.version and first.overlaps(second)


def network_lists_overlap(first, second):
    first = first or ("0.0.0.0/0",)
    second = second or ("0.0.0.0/0",)
    return any(networks_overlap(a, b) for a in first for b in second)


def ranges_overlap(first, second):
    return first[0] <= second[1] and second[0] <= first[1]


def ports_overlap(first_ports, second_ports):
    return not first_ports or not second_ports or any(
        ranges_overlap(a, b) for a in first_ports for b in second_ports)


def rules_overlap(first, second):
    """False means definitely disjoint; None means unknown."""
    if first.scope != second.scope:
        return False
    a, b = get_conditions(first), get_conditions(second)
    if a is None or b is None:
        return None
    if first.protocol != "all" and second.protocol != "all" and first.protocol != second.protocol:
        return False
    if not network_lists_overlap(first.sources, second.sources):
        return False
    if not ports_overlap(first.ports, second.ports):
        return False
    if not network_lists_overlap(a.get("-d", ()), b.get("-d", ())):
        return False
    for opt in ("-i", "-o"):
        if opt in a and opt in b:
            x, y = a[opt], b[opt]
            if x == y:
                continue
            if x.endswith("+") and y.endswith("+"):
                if not (x[:-1].startswith(y[:-1]) or y[:-1].startswith(x[:-1])):
                    return False
            elif x.endswith("+"):
                if not y.startswith(x[:-1]):
                    return False
            elif y.endswith("+"):
                if not x.startswith(y[:-1]):
                    return False
            else:
                return False
    try:
        if not ports_overlap(normalize_ports(a["--sport"]) if "--sport" in a else (),
                             normalize_ports(b["--sport"]) if "--sport" in b else ()):
            return False
    except ValueError:
        return None
    # State predicates can include virtual conntrack flags; do not infer
    # disjointness from unequal state lists. Treat as possibly overlapping.
    return True


def detect_policy_redundancy(rules, policies, skipped=(), shadowed_lines=None):
    if skipped:
        return []
    shadowed = set(shadowed_lines or ())
    findings = []
    for index, rule in enumerate(rules):
        if rule.table != "filter" or rule.chain not in {"INPUT", "FORWARD", "OUTPUT"}:
            continue
        policy = policies.get(rule.scope)
        if policy not in {"ACCEPT", "DROP"} or rule.target != policy or rule.target_args:
            continue
        if rule.line_no in shadowed or get_conditions(rule) is None:
            continue
        # A later overlapping different action (including LOG or RETURN)
        # prevents a definite redundancy claim. No automatic deletion.
        if any(later.scope == rule.scope
               and (later.target != policy or later.target_args)
               and rules_overlap(rule, later) is not False
               for later in rules[index + 1:]):
            continue
        findings.append(Finding(
            kind="policy_redundant", severity="LOW", lines=(rule.line_no,),
            title=f"L{rule.line_no}: Default-policy redundancy",
            why=f"The rule matches the default {policy} policy and no later potentially overlapping rule has a different action. Its removal would not change the supported filtering decision.",
            fix="Review the rule's purpose and counters before making changes; do not remove automatically.",
            rules=(rule.raw,), notes=("filtering_decision_only",)))
    return findings
