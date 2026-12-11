# Shared Project Interfaces

## Shared Models

All members use the same Rule, Finding, SkippedLine
and Report models through week2/models.py.

Do not create incompatible copies of these classes.

## Person 2 - Input Processing

Returns:

- Normalized rules in their original order.
- Default chain policies.
- Skipped lines and reasons.
- Stable content-based rule identifiers.
- Warnings about incomplete or unsupported input.

The existing scan interface returns:

    rules, policies, skipped

Additional warnings and identifiers should be
coordinated with the team.

## Person 1 - Cybersecurity Analysis

Receives normalized rules and policies.

Returns structured findings for:

- Shadowing
- Broad exposure
- Default-policy redundancy

Each finding includes affected rules, reasons
and suggested improvements.

## Person 3 - Reporting

Receives normalized rules and security findings.

Produces:

- Numerical risk scores
- Ranked rules
- JSON reports
- Analysis comparisons
- Summary dashboard

Person 3 coordinates the main application integration.

## Collaboration

Shared model changes must be approved by the team.

Only the designated integration owner should modify
the main rules_check.py during final integration.
