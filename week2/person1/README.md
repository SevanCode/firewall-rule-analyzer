# Person 1 — Cybersecurity analysis

Tasks 3, 5 and 6. `shadowing.py` compares scope, protocol, network coverage, ports and supported conditions to find unreachable rules. `exposure.py` counts unique IPv4 addresses and ports, recognizes local/established traffic exceptions, and reports broad permissions. `redundancy.py` checks whether an explicit rule has the same decision as its default policy and whether a later overlapping rule could change that decision. It also considers non-terminating actions conservatively.

All functions return shared Finding objects. They do not execute firewall rules. Thresholds are supplied by Person 3's configuration. See the root README for limitations.

Run from the root:

```bash
python3 -m unittest discover -s week2/person1/tests -v
python3 week2/rules_check.py week2/person1/examples/rules_combined.txt
```
