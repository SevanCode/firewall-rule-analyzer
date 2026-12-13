"""Configurable, bounded scores for individual rule occurrences."""
import json
from collections import Counter, defaultdict
from pathlib import Path
from ..person2.normalizer import generate_rule_id, normalized_rule

DEFAULT_CONFIG = Path(__file__).with_name("risk_config.json")


def load_config(path=None):
    defaults = json.loads(DEFAULT_CONFIG.read_text(encoding="utf-8"))
    if path is None:
        config = defaults
    else:
        custom = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(custom, dict) or set(custom) - set(defaults):
            raise ValueError("unknown configuration key or invalid configuration object")
        weights = custom.get("weights", {})
        if not isinstance(weights, dict) or set(weights) - set(defaults["weights"]):
            raise ValueError("invalid risk weights")
        config = {**defaults, **custom, "weights": {**defaults["weights"], **weights}}
    validate_config(config)
    return config


def validate_config(config):
    def integer(value, lo, hi):
        return type(value) is int and lo <= value <= hi
    if not integer(config["source_threshold"], 1, 2**32):
        raise ValueError("source_threshold must be in 1..2**32")
    if not integer(config["port_threshold"], 0, 65536):
        raise ValueError("port_threshold must be in 0..65536")
    if not (integer(config["medium_threshold"], 1, 99) and integer(config["high_threshold"], config["medium_threshold"]+1, 100)):
        raise ValueError("risk thresholds must satisfy 1 <= medium < high <= 100")
    if not all(integer(v, 0, 100) for v in config["weights"].values()):
        raise ValueError("weights must be integers from 0 to 100")
    factor = config["latent_multiplier"]
    if type(factor) not in (int, float) or not 0 <= factor <= 1:
        raise ValueError("latent_multiplier must be between 0 and 1")
    ports = config["risky_ports"]
    if not isinstance(ports, list) or not all(integer(p, 1, 65535) for p in ports):
        raise ValueError("risky_ports must be a list of port numbers in 1..65535")


def affected_lines(finding):
    if finding.kind == "shadowed":
        return (finding.lines[-1],)
    if finding.kind == "duplicate":
        return finding.lines[1:]
    # Conflicts are attributed to all involved rules, not just the later one.
    return finding.lines


def score_rules(rules, findings, config):
    by_line = defaultdict(list)
    for finding in findings:
        for line in affected_lines(finding):
            by_line[line].append(finding)
    occurrences, positions = Counter(), Counter()
    result = []
    for rule in rules:
        fingerprint = generate_rule_id(rule)
        occurrences[fingerprint] += 1
        positions[rule.scope] += 1
        kinds = {f.kind for f in by_line[rule.line_no]}
        shadowed = "shadowed" in kinds
        weights = {k: config["weights"].get(k, 0) for k in kinds}
        # Use the maximum within related risk families rather than summing
        # multiple descriptions of the same issue. Distinct source and port
        # breadth may both contribute when neither is subsumed by a risky port.
        if "unrestricted_accept" in kinds:
            for k in ("broad_source", "broad_ports", "broad_protocol", "risky_port"):
                weights.pop(k, None)
        elif "risky_port" in kinds and "broad_source" in kinds:
            if weights["risky_port"] >= weights["broad_source"]:
                weights.pop("broad_source")
            else:
                weights.pop("risky_port")
        if shadowed:
            for k in ("risky_port", "broad_source", "broad_ports", "broad_protocol", "unrestricted_accept"):
                if k in weights:
                    weights[k] *= config["latent_multiplier"]
            if "duplicate" in kinds or "conflict" in kinds:
                # Keep one maximum for overlapping ordering findings.
                family = [k for k in ("duplicate", "conflict", "shadowed") if k in weights]
                best = max(family, key=lambda k: (weights[k], k))
                for k in family:
                    if k != best:
                        weights.pop(k)
        score = min(100, round(sum(weights.values()), 2))
        category = ("HIGH" if score >= config["high_threshold"] else "MEDIUM" if score >= config["medium_threshold"]
                    else "LOW" if score > 0 else "NONE")
        result.append({"rule_id": f"{fingerprint}:{occurrences[fingerprint]}",
                       "fingerprint": fingerprint, "line": rule.line_no, "position": positions[rule.scope],
                       "scope": rule.scope, "normalized": normalized_rule(rule), "raw": rule.raw,
                       "risk_score": score, "risk_category": category,
                       "finding_ids": [f.fid for f in by_line[rule.line_no]],
                       "score_components": dict(sorted(weights.items())),
                       "reachability": "shadowed" if shadowed else "unverified"})
    return result


def rank_rules(rows):
    return sorted(rows, key=lambda row: (-row["risk_score"], row["line"]))
