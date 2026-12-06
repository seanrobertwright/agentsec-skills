---
name: agentsec-drift
description: Save an agentsec security baseline for a release and later compare the repo against it to catch security regressions, writing `.security/YYYYMMDD-HHMM-Drift Report.md`. Use when the user wants to lock in a security baseline, check whether a branch or release made security worse, find new findings since a tag, or set up a ratchet so only new issues fail CI.
---

# agentsec drift

A baseline is a named snapshot of today's findings. Drift compares a later state against it and
reports regressions (new findings) and improvements (resolved ones). This is different from the
per-run "since the previous audit" line in **agentsec-audit**: drift compares against a fixed
point you choose, such as the last release.

The baseline lives at `.security/snapshot.json`. That is committable, so the team shares one
baseline.

## Save a baseline

When the user wants to lock in the current state, for example at a release:

```bash
agentsec drift . --save --snapshot .security/snapshot.json
```

Add `--guards-only` when the CI job that will compare against it runs guards only. Scanner
findings depend on which tools are installed, so the baseline and the comparison must use the
same scanner set. Tell the user to commit `.security/snapshot.json`.

## Compare against the baseline

Use the current local time for the stamp:

```bash
agentsec drift . --snapshot .security/snapshot.json --no-fail \
  --out ".security/<YYYYMMDD-HHMM>-Drift Report.md"
```

Without `--no-fail` the command exits non-zero on any regression, which is the behavior a CI step
wants.

Summarize on screen:

- **Regressions**, listed first: each new finding with severity, title and location.
- **Resolved**: findings in the baseline that are gone.
- Superseded SQL findings that came back. agentsec reports these explicitly, so call them out.

Then link the report and offer **agentsec-fix** for the regressions.

## Ratchet in CI

To keep existing findings visible while failing CI only on new ones:

```bash
agentsec audit . --baseline-snapshot .security/snapshot.json --fail-on high
```

The **agentsec-ci** skill wires this into GitHub Actions through the action's `baseline-snapshot`
input.
