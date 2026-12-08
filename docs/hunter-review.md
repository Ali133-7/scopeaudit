# Reviewing completed bug bounty evidence

Run `audit hunter-review scope.json --output-dir ./hunter-reports` with the same state directory that holds the completed jobs. The command reads SQLite and writes a Markdown index, one draft per case and a machine-readable `review.json`. The stable index is in `hunter-reports/scope-*/index.md`. A new snapshot is published atomically when the review changes. Earlier drafts remain available.

Add `--watch` to refresh while the command is running. It checks the local database generation and scope file every five seconds. It follows changes to the selected scope file into a separate scope folder. Press Ctrl+C to stop. Review works offline and can read historical evidence after the grant expires.

## How cases are matched

The full scope-file hash, scanner engine and coverage policy define which reports are comparable. A change to the scope file creates a separate history. Completed child reports provide the evidence for workflow runs. The workflow summary is counted separately. Incomplete jobs with the same recorded scope hash appear as counts.

Stable finding fingerprints group repeat observations across comparable runs. Ambiguous findings remain separate by job. For imported web evidence the engine also considers the originating tool and rule, origin, path and parameter. Different tools may report the same underlying defect using different identifiers. The analyst decides whether those cases belong in a single disclosure.

| Queue status | Meaning |
| --- | --- |
| First observation | The first appearance of this case in the comparable history. |
| Observed again | The same observation appeared in consecutive comparable reports. |
| Observed after a gap | The case appeared again after at least one comparable report omitted it. |
| Needs a retest | The latest comparable report omitted the finding. A matched positive retest is unavailable. |
| Matching retest passed | A later, non-overlapping report recorded a pass and evidence for the same check, or a completed static `verify` recorded a pass for that exact finding and job pair. The status refers to that check. |

The queue places actionable cases first, then orders them by reported severity and confidence. Source observations and evidence identifiers carry through to drafts. The analyst supplies the demonstrated impact, reviews disclosure language and submits through the program's own channel.

## Tracking a disclosure

Use the case identifier in the index to record a decision in the local database. A unique prefix of at least eight hex characters is accepted.

```bash
audit hunter-mark scope.json CASE_ID reviewed
audit hunter-mark scope.json CASE_ID reported --reference BUG-123
```

Other dispositions are `open` and `dismissed`. The reference is an optional short ticket ID. Omitting it retains a previously recorded ID. A watcher picks up the change automatically. For one-shot use, rerun `hunter-review` to refresh the index.
