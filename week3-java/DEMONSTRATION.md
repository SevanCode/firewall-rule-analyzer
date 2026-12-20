# Updated demonstration — browser upload

## Launch

Open the extracted `week3-java` directory in IntelliJ, then use its terminal:

    bash build.sh
    python3 ui/app.py

Open http://127.0.0.1:8765. To stop the server use Control+C. To run the tests:

    bash test.sh

On an existing project, stop its previous Python server first. Use unique
snapshot names if a snapshot already exists; the upload endpoint never
overwrites it. The new archive contains source code and demonstration files,
not your existing snapshots.

## Record the demonstration

1. Click **Upload & analyze** after choosing `samples/rules_sample.txt`,
   system `web`, snapshot `original`. This imports and analyzes the file.
2. Show the ranking. Click line 11 or 35: the broad source contributes 25
   and sensitive port contributes 40 = 65 MEDIUM. Line 33 still scores 25 LOW.
3. Upload `samples/rules_changed.txt` with system `web`, snapshot `changed`.
   Open Compare snapshots, select web/original → web/changed.
4. Open Cleanup plan for web/original. Explain the witness fields and manual
   review. Download the JSON and evidence ZIP.
5. Upload `samples/rules_sample.txt` as database/original. Open All systems:
   there are two systems and three snapshots.
6. Optional: after the main demo, upload `samples/rules_shadowed.txt` as
   teaching/shadowed. Investigate line 7. Its latent broad source contribution
   is 6.25, sensitive-port contribution 10, conflict 30, and shadow 20;
   the total is 66.25 MEDIUM. No live firewall is modified.

## Verified result changes (update the presentation)

| Metric | Original | Changed |
|---|---:|---:|
| Parsed rules | 57 | 59 |
| Rule findings | 93 | 97 |
| Policy findings | 0 | 0 |
| Skipped | 0 | 0 |
| HIGH | 1 | 1 |
| MEDIUM | 4 | 6 |
| LOW | 30 | 30 |
| NONE | 22 | 22 |
| NOT_ASSESSED | 0 | 0 |

- Slide 6: risky-port and broad-source contributions are independent and
  additive (40 + 25 = 65). Sensitive services are flagged even with
  restricted sources or implicit any-port permissions. Unrestricted ACCEPT
  is a composite minimum, not an extra 60 points on top of its components.
  Confirmed non-equivalent overlap of simple opposing conditions: 10;
  equivalent-match conflict: 30; uncertain overlaps: informational.
  Proven shadowing reduces exposure contributions by 0.25. Structural
  contributions are summed separately. NONE = zero scored contributions,
  not proof of safety. NOT_ASSESSED = no numeric score.
- Slide 7: 2 added, 0 removed, 0 modified, 57 unchanged. Both additions have
  exposure priority 65. The rule counts and line 33 regression remain intact.
- Slide 8: original cleanup still proposes 26 removals from 57, leaving 31
  projected rules. Browser file upload saves a local snapshot; it never
  applies firewall rules.
- Slide 9: replace the previous test counts with 54 Java checks and 15
  Python integration tests after running test.sh on your machine.
- Slide 11: use the actual Upload & analyze workflow in the video.

Scores are project-defined review priorities, not probabilities or live
reachability. Inbound/forwarded new-traffic permissions are the exposure
scoring scope. These files are fictional classroom data; do not apply them
to any live firewall.
