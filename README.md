# Firewall Rule Analyzer

## Project Overview

Week 2 cybersecurity project focused on analyzing
firewall rules and identifying security problems.

The project extends the provided rules_check.py
implementation using Python.

## Team Responsibilities

| Member | Responsibility | Tasks |
|--------|----------------|-------|
| Person 1 | Cybersecurity Analysis | 3, 5, 6 |
| Person 2 | Parsing, Normalization and Validation | 1, 2, 10 |
| Person 3 | Risk Scoring, Reporting and Integration | 4, 7, 8, 9 |

## Individual Workspaces

- [Person 1](week2/person1/README.md)
- [Person 2](week2/person2/README.md)
- [Person 3](week2/person3/README.md)

## Requirements

- Python 3.9 or newer
- Linux or macOS
- Python standard library

## Run the Existing Analyzer

From the repository root:

```bash
cd week2
python3 rules_check.py rules_sample.txt
```

## IMPORTANT: Mandatory Git Workflow

Everyone must read these instructions before coding.

### 1. Clone the repository

Accept the collaborator invitation first.

```bash
git clone https://github.com/SevanCode/firewall-rule-analyzer.git
cd firewall-rule-analyzer
```

If you already cloned the repository, do not clone it again.

### 2. Download the latest changes

Make sure your working tree is clean.

```bash
git fetch origin
git switch main
git pull --ff-only origin main
```

### 3. Switch to your assigned branch

| Member | Branch | Workspace |
|--------|--------|-----------|
| Person 1 | week2/cybersecurity | week2/person1/ |
| Person 2 | week2/data-processing | week2/person2/ |
| Person 3 | week2/reporting | week2/person3/ |

Person 1:

```bash
git switch week2/cybersecurity
```

Person 2:

```bash
git switch week2/data-processing
```

Person 3:

```bash
git switch week2/reporting
```

Only execute the command for your assigned role.

### 4. Synchronize before starting for the first time

```bash
git pull --ff-only
git merge --ff-only origin/main
```

If a command fails, contact the team leader.
Do not force an update.

### 5. Verify your branch

```bash
git branch --show-current
git status
```

Never write code while on the main branch.

### 6. Start implementation

Read your individual README and week2/INTERFACE.md.

Work only inside your assigned folder.

Do not modify shared models or other members' files
without team approval.

Do not modify the original reference files.

Each member is responsible for testing and documenting
their own implementation.

### 7. Commit and push

For example, Person 2 should run from the repository root:

```bash
git add week2/person2/
git diff --cached
git commit -m "Implement rule processing module"
git push -u origin week2/data-processing
```

Other members must use their own folders and branches.

### 8. Final submission

Run your tests, commit all completed work and push
your changes to your assigned branch.

Notify the team leader when your work is ready.

Do not independently merge any branch into main.
Do not use git push --force.

Person 3 and the team leader will coordinate
the final integration and testing.

## Keywords

Firewall Analysis, Network Security, Risk Assessment
