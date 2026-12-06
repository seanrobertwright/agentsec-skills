---
name: agentsec-fix
description: Fix findings from the latest agentsec security audit in `.security/`, apply agentsec's own safe mechanical fixes, make the judgment fixes by hand, then re-audit to prove each finding is gone. Use when the user says "fix the security findings", "fix C-01 / H-03", "clear the critical and high issues", or wants to act on a Security Audit report.
---

# agentsec fix

Turns the newest `.security/*-Security Audit.md` into code changes, one finding at a time, and
proves each one with a re-audit.

## Step 1 — Load the findings

Read `.security/latest.json`, then the `summary.json` it points to under `audit.summary`. When
either is missing, run the **agentsec-audit** skill first.

Scope, in order of preference:

1. The IDs the user named (`C-01`, `H-03`). IDs belong to one report, so check that the user means
   the latest one.
2. Otherwise every critical and high finding, plus any finding the analyst review marked
   **Confirmed**.
3. Leave findings the analyst review marked **Likely false positive** to **agentsec-triage**.

Show the list you plan to fix and the order before editing anything.

## Step 2 — Mechanical fixes (agentsec fix)

```bash
agentsec fix .                       # dry run: prints unified diffs, writes nothing
agentsec fix . --fix <rule> --write  # apply only the rules in scope
```

`agentsec fix` touches only an allowlist of reversible, behavior-preserving fixes, for example
`api-docs-exposed` (disables `/docs` and `/redoc`), `xxe-safe` (switches to `defusedxml`) and
`debug-default-off`. Show the dry-run diff. Write it when the user asked you to fix, or after they
approve. Everything else it lists as "report-only" goes to Step 3.

## Step 3 — Judgment fixes

For each remaining finding, in severity order:

1. Read the code at `path:line` and the finding's `fix` text in `summary.json`.
2. Make the smallest change that removes the vulnerability, using the mechanism the codebase
   already has (its auth dependency, settings module, HTTP client, rate limiter). Do not add a
   second way of doing the same thing.
3. **Sibling sweep.** Grep for the same pattern elsewhere (other routes, other `exec` calls, other
   `allow_origins`) and fix every instance in the same change. The same flaw usually appears more
   than once.
4. For an architectural finding (missing guardrail layer, no per-user cost cap, lethal trifecta),
   do not improvise a framework. Describe the concrete pattern, point to where it belongs, and ask
   before building it.

**Suppressions.** agentsec honors inline `# security: allow-<rule>` comments. Add one only when the
code is safe and you can say why in the same comment. Never use one to make a finding go away. For
an accepted risk that should come back for review later, use **agentsec-triage**, which records an
expiry date.

## Step 4 — Verify

```bash
python "<agentsec-audit skill dir>/scripts/agentsec_audit.py" . --guards-only
```

The new report's "Since the previous audit" line counts fixed and new findings. It compares only
against a previous run with the same options, so pass the same flags the original audit used when
it was not guards-only. Every finding in scope should be listed as fixed. Any new finding means a
fix introduced a problem: address it before moving on. Then run the project's own tests and linters.

## Step 5 — Report

List each finding ID with its status (fixed, suppressed with a reason, deferred) and the files
changed. Link the new report. Do not commit unless the user asks.
