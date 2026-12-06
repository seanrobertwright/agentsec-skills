---
name: agentsec-ci
description: Put agentsec security gates into a repo's CI, either the SHA-pinned agentsec GitHub Action that audits every pull request (job summary, PR annotations, SARIF, pass/fail gate) or extra gates such as gitleaks secret scanning, a Python security gate, hadolint, OpenSSF Scorecard and scheduled DAST, plus an optional pre-commit hook. Use when the user wants security checks in CI or GitHub Actions, a security gate on pull requests, secret scanning in CI, or a pre-commit security hook.
---

# agentsec CI

Everything here writes files into the repo. Preview first, show the diff, and do not commit unless
the user asks.

## Step 1 — See what applies

```bash
agentsec detect .
agentsec ci list .
```

`✓` means the component applies to this stack and `–` means it does not. Do not force an N/A
component; say which stack feature is missing instead.

| User wants | Component |
|---|---|
| agentsec on every PR (the main gate) | `self-audit` |
| leaked keys and secrets in git history | `secret-scan` |
| bandit + pip-audit + semgrep gate | `python-sec` |
| eslint and npm audit gate | `frontend-sec` |
| Dockerfile lint | `dockerfile-lint` |
| supply-chain posture score | `scorecard` |
| scheduled ZAP scan of a deployment | `dast` |
| scheduled LLM red-team (garak or promptfoo) | `garak`, `promptfoo` |

## Step 2 — The main gate: `self-audit`

```bash
agentsec ci add self-audit . --dry-run
```

The workflow calls agentsec's own GitHub Action pinned to the **commit SHA** of the installed
agentsec release (looked up once with `git ls-remote`), never a tag. A tag can be moved after you
review it. Options:

- `--advisory` reports and warns without failing the job. Use it for a first rollout on a repo with
  existing findings.
- `--with-baseline --yes` records today's findings as a ratchet snapshot, so only **new** findings
  fail the gate while old ones stay visible. Explain this before using `--yes`, which accepts the
  current high and critical findings into the baseline.
- `--path <subdir>` scopes the gate to one module of a monorepo.

After the user approves, run the same command without `--dry-run`. Then review the generated
`.github/workflows/agentsec-audit.yml`:

- Permissions are `contents: read` and nothing more. Code-scanning upload (`upload-sarif: true`)
  also needs `security-events: write`, plus `actions: read` on a private repo, and a private repo
  needs GitHub Code Security for it. Leave the upload off unless the user wants it.
- `actions/checkout` has `persist-credentials: false`.
- The trigger is `pull_request`, never `pull_request_target`, which would run untrusted PR code
  with secrets.
- `allow-repo-code` stays `false`. With `true`, a PR author's eslint config runs in the job.

Then check that the workflow will run:

```bash
agentsec ci doctor .
```

## Step 3 — Extra gates

For each component the user asked for:

```bash
agentsec ci show <id>              # manifest and the files it writes
agentsec ci add <id> . --dry-run
agentsec ci add <id> .
```

List any secret the component needs (for example `DATABASE_URL` for `db-lint`, `LLM_API_KEY` for
`garak`) and tell the user to create it under Settings → Secrets and variables → Actions. Never
write a secret value into a file.

## Step 4 — Optional pre-commit hook

To run the fast guards before each commit, add this to `.pre-commit-config.yaml`, using the release
tag that matches `agentsec --version`:

```yaml
repos:
  - repo: https://github.com/Zard-Lab/ai-agent-security
    rev: vX.Y.Z
    hooks:
      - id: agentsec-guards
```

Then run `pre-commit install`. The hook runs `agentsec audit --guards-only . --fail-on high` and
needs Python 3.12+ for its environment (add `language_version: python3.12` when pre-commit itself
runs on an older Python).

## Step 5 — Report

List the files written, the secrets to configure, the gate threshold and mode, and whether SARIF
upload is on. Show the workflow diff.
