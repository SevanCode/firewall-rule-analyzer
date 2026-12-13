# Rules Report

**Keywords:** `rule parsing`, `duplicate detection`, `terminal report`

## Requirements

- Python 3.9+ (standard library only)
- Linux / macOS / WSL

## Usage

```bash
python3 rules_check.py rules_sample.txt
python3 rules_check.py rules_sample.txt --group-by source
python3 rules_check.py rules_sample.txt --deep
python3 rules_check.py rules_sample.txt --json
cat rules_sample.txt | python3 rules_check.py -
```
