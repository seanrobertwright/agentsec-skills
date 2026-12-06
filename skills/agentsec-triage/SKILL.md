---
name: agentsec-triage
description: Triage agentsec findings as real, false positive or guard-improvement, record each verdict with a reason, and waive false positives in an expiring exception registry kept in `.security/`. Writes `.security/YYYYMMDD-HHMM-Triage Report.md`. Use when the user says a security finding is a false positive, wants to accept a risk, silence noise without a permanent ignore, or clean up the audit report.
---

# agentsec triage

Records a decision on each finding instead of deleting checks. Waivers expire (agentsec sets a
`review_by` date) and the finding comes back when they lapse. All state lives in `.security/`:

| File | Purpose |
|---|---|
| `.security/agentsec-triage.json` | One verdict per finding fingerprint, with reason and analyst |
| `.security/agentsec-exceptions.json` | Expiring waivers. The **agentsec-audit** script applies it as `--baseline` automatically |

`agentsec triage` without a `--verdict` is interactive and needs a real terminal, so this skill
always uses the non-interactive form with an explicit `--fingerprint` and `--verdict`.

## Step 1 — List the findings and their fingerprints

Use the same scanner flags as the audit being triaged (add `--guards-only` if the audit used it):

```bash
agentsec triage . --triage-file .security/agentsec-triage.json --dry-run --verdict pending
```

Each line shows `fingerprint  check  rule  location`. These triage fingerprints are not the
`fingerprint` values in `summary.json`; always take them from this listing.

## Step 2 — Decide each finding

For each finding in scope (the user's list, or the ones the audit's analyst review flagged), read
the code and choose:

| Verdict | When |
|---|---|
| `real` | A true vulnerability. It goes to **agentsec-fix**. |
| `fp` | The guard is wrong here. The reason must name what makes it safe. |
| `guard-improvement` | The guard is wrong in a way agentsec could learn from (a missed sanitizer, a test fixture). Add `--improvement "<hint>"`. |
| `pending` | Needs someone else's input. |

Present the proposed verdicts and reasons as a table and **get the user's confirmation before
writing a waiver**. A waiver hides a finding from the gate, so it is the user's decision.

## Step 3 — Record the verdicts

One command per finding. For `fp` and `guard-improvement`, the same command also writes the
expiring waiver:

```bash
agentsec triage . --triage-file .security/agentsec-triage.json \
  --fingerprint <fp> --verdict fp --reason "<why it is safe>" --triaged-by "<user's name or handle>" \
  --write-exception .security/agentsec-exceptions.json < /dev/null
```

For `real` and `pending`, drop `--write-exception`. Always pass `--verdict` together with a
selector (`--fingerprint`, `--guard`, `--rule` or `--location`). `--write-exception` on its own
starts the interactive prompt, which cannot work in this shell. The `< /dev/null` makes any prompt
fail at once instead of hanging.

For a scanner rule that is wrong everywhere in the repo (for example bandit `B101` asserts in tests),
scope with `--guard bandit --rule B101 --location tests/` instead of one fingerprint at a time.

Check the waivers that were written, including the `review_by` dates:

```bash
cat .security/agentsec-exceptions.json
```

## Step 4 — Report

Write the triage-aware report, using the current local time for the stamp:

```bash
agentsec report . --triage-file .security/agentsec-triage.json \
  --out ".security/<YYYYMMDD-HHMM>-Triage Report.md"
```

Show the user a summary (counts per verdict, the waivers written and their `review_by` dates) and
link the report. The next **agentsec-audit** run applies the waivers on its own. Route `real`
findings to **agentsec-fix**.
