# Person 3 — Risk scoring and reporting

Tasks 4, 7, 8 and 9. `risk_score.py` assigns configurable numerical scores and ranks all parsed rules. `risk_config.json` stores the default thresholds and weights. `exporter.py` writes and loads structured JSON. `compare.py` uses stable occurrence IDs to detect additions, removals, reordered rules, policy changes and changes in findings/scores. `dashboard.py` displays summary counts and ranking. The shared `rules_check.py` integrates the modules.

```bash
python3 -m unittest discover -s week2/person3/tests -v
python3 week2/rules_check.py week2/rules_sample.txt --summary --export reports/before.json
python3 week2/rules_check.py week2/person3/examples/rules_updated.txt --summary --compare reports/before.json
```

Risk scores are configurable heuristics. See the root README for scoring and comparison limitations.
