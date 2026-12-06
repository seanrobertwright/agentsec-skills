---
name: agentsec-setup
description: Install and health-check agentsec and the external scanners it orchestrates (bandit, semgrep, pip-audit, gitleaks, trivy, hadolint and others), choosing only the ones the repo's stack needs, and run agentsec's self-tests. Use when the user wants to install agentsec, says an audit reported "scanners not installed", wants full-depth scanning, or asks whether agentsec is working.
---

# agentsec setup

## Step 1 — agentsec itself

```bash
agentsec --version
```

When it is missing, ask before installing, then:

```bash
pipx install ai-agent-security          # needs Python 3.12+
```

Mention the provenance caveat from agentsec's README: installing from `main` or from a tag is not
signature-verified. Release tags are signed from v0.21.14 on; checking the signature is a separate
step described in the project's SECURITY.md. To compare the installed version with the latest
release (a public fetch that sends nothing about the code):

```bash
agentsec doctor --check-updates
```

## Step 2 — See what is installed

```bash
agentsec doctor
```

This lists deterministic scanners (used by `audit`) and live scanners (used by `agentsec live`),
each marked ✓ or ✗ with an install hint.

## Step 3 — Install what this stack needs

Preview first. agentsec picks tools from the detected stack, so a repo without Docker does not get
hadolint:

```bash
agentsec setup . --dry-run
```

Show the plan and get a yes, then:

```bash
agentsec setup .
```

Notes:

- `--all` installs every scanner regardless of stack. `--include-live` adds the live DAST tooling.
- On air-gapped or policy-restricted machines, install the pipx-able ones by hand:
  `pipx install bandit pip-audit semgrep`. gitleaks, trivy and hadolint are single binaries from
  their release pages.
- Some scanners run offline only partly. `pip-audit`, `trivy`, `go-osv-hygiene` and `scorecard`
  need `--network tier1` on the audit to fetch advisories.

## Step 4 — Prove it works

```bash
agentsec doctor --canary          # every guard fires on its planted violation
agentsec doctor --clean-canary    # every guard stays quiet on known-good code
```

Both exit non-zero on a dead or noisy guard. Report the result.

## Step 5 — Hand off

Run `agentsec doctor` again and show what changed. Offer the **agentsec-audit** skill for a
full-depth run.
