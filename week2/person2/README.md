# Person 2 — Rule processing

Tasks 1, 2 and 10. `parser.py` reads files and stdin, preserves rule order and extracts policies. `validator.py` checks IP addresses, ports and supported conditions. `normalizer.py` canonicalizes networks, protocol aliases, port ranges and rule identities. Invalid or unsupported lines are recorded with original line numbers and reasons. Rules with equivalent contents share a fingerprint; duplicate occurrences remain separate.

The supported format is a saved IPv4 iptables snapshot; unsupported advanced conditions are skipped rather than guessed. See the root README for limitations.

```bash
python3 -m unittest discover -s week2/person2/tests -v
python3 week2/rules_check.py week2/person2/examples/rules_broken.txt
```
