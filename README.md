![Banner: robots scanning code, a dependency graph and a radar for security risks](docs/banner.svg)

# agentsec-skills

Claude Code skills for [agentsec](https://github.com/Zard-Lab/ai-agent-security), the stack-aware
security audit tool for FastAPI, React, Postgres / Supabase and LLM / RAG / agent apps.

The core skill runs a full audit and produces a report in two places:

- **On screen:** verdict, gate result, severity table, change since the last audit and a
  "Fix these first" list, followed by Claude's code-level verdict on each serious finding.
- **In markdown:** `.security/YYYYMMDD-HHMM-Security Audit.md` at the root of the audited repo.

## Skills

| Skill | What it does | Writes |
|---|---|---|
| `agentsec-audit` | Full audit: guards, installed scanners, lethal trifecta, AI-BOM, checklist coverage, delta since the last run, then an analyst review of critical and high findings | `.security/YYYYMMDD-HHMM-Security Audit.md` |
| `agentsec-fix` | Fixes findings by ID (`C-01`, `H-03`): agentsec's safe mechanical fixes first, then judgment fixes with a sibling sweep, then a re-audit to prove them | source changes, plus a new audit report |
| `agentsec-triage` | Records real / false-positive verdicts and turns false positives into waivers that expire | `.security/agentsec-triage.json`, `.security/agentsec-exceptions.json`, `.security/YYYYMMDD-HHMM-Triage Report.md` |
| `agentsec-drift` | Saves a release baseline and reports regressions against it | `.security/snapshot.json`, `.security/YYYYMMDD-HHMM-Drift Report.md` |
| `agentsec-ai-review` | AI-layer report: trifecta, AI bill of materials (plus CycloneDX), AI findings, answers to agentic review questions | `.security/YYYYMMDD-HHMM-AI Review.md` |
| `agentsec-setup` | Installs agentsec and the scanners this stack needs, then runs agentsec's self-tests | tools only |
| `agentsec-harden-deps` | Dependency cooldown, hash-verified locks and blocked install scripts for uv and npm / pnpm | config and lockfiles |
| `agentsec-ci` | SHA-pinned agentsec GitHub Action gate, extra CI gates, pre-commit hook | `.github/workflows/*` |

Ask in plain words ("run a security audit", "fix H-02", "is my agent vulnerable to prompt
injection?") or invoke a skill by name.

## Requirements

- [agentsec](https://github.com/Zard-Lab/ai-agent-security) on `PATH`:
  `pipx install ai-agent-security` (Python 3.12+). The `agentsec-setup` skill handles this.
- Python 3.11+ for the report script (standard library only; tested on 3.11 through 3.15).

## Install

As a Claude Code plugin, straight from GitHub:

```text
/plugin marketplace add seanrobertwright/agentsec-skills
/plugin install agentsec-skills@agentsec-skills
```

Plugin skills are namespaced, for example `/agentsec-skills:agentsec-audit`.

Or clone the repo and copy the skills into your personal skills folder (`~/.claude/skills`):

```bash
./scripts/install.sh            # macOS / Linux / Git Bash
./scripts/install.sh --project  # into ./.claude/skills of the current repo instead
```

```powershell
.\scripts\install.ps1           # Windows
.\scripts\install.ps1 -Project
```

Install all eight together. Several skills call the report script in the sibling `agentsec-audit`
folder.

## The `.security/` folder

```text
.security/
├── 20261206-0945-Security Audit.md   # one report per audit run
├── 20261206-1012-AI Review.md
├── latest.json                        # newest report and summary, paths relative to the repo root
├── agentsec-triage.json               # triage verdicts (agentsec-triage)
├── agentsec-exceptions.json           # expiring waivers, applied automatically as the baseline
├── snapshot.json                      # release baseline (agentsec-drift)
└── runs/                              # raw agentsec output per run, git-ignored
    └── 20261206-0945/
        ├── audit.md  audit.sarif  snapshot.json  summary.json
        └── coverage.json  ai-bom.json  trifecta.md  detect.txt
```

Reports, triage state, waivers and the baseline are meant to be committed as the repo's security
audit trail. `runs/` carries its own `.gitignore`. That keeps the raw JSON out of git and also out
of agentsec's later scans: `ai-bom` reads `*.json` files and would otherwise count model names from
old reports as part of your stack.

Every finding gets a short report ID: `C-` critical, `H-` high, `M-` medium, `L-` low, `I-` info,
and `X-` for superseded history. Use the IDs to ask for fixes. They are numbered per report, so
always refer to the latest one.

## The report script

`skills/agentsec-audit/scripts/agentsec_audit.py` can also be run directly:

```bash
python skills/agentsec-audit/scripts/agentsec_audit.py /path/to/repo           # markdown summary
python skills/agentsec-audit/scripts/agentsec_audit.py /path/to/repo --color   # ANSI terminal summary
python skills/agentsec-audit/scripts/agentsec_audit.py ai-review /path/to/repo
python skills/agentsec-audit/scripts/agentsec_audit.py --help
```

Useful flags: `--guards-only`, `--deterministic`, `--network tier1`, `--fail-on <severity>`,
`--gate` (exit 1 when the gate fails), `--changed-files-only <ref>`, `--exclude <pattern>`,
`--ingest kind=path`, `--allow-repo-code`, `--out-dir <dir>`.

Defaults that favor safety:

- Offline (`tier0`) unless you pass `--network`.
- `--allow-repo-code` is off. eslint and react-doctor execute the scanned repo's own code.
- agentsec runs with the repo as its working directory and repo-relative paths, so reports carry
  no absolute paths from your machine.
- The "since the previous audit" delta only compares runs made with the same options.

## Development

```bash
python -m unittest discover -s tests -v
```

The offline tests replay captured agentsec 0.24.0 output from `tests/fixtures/sample`. One
integration test runs the real CLI against `tests/fixtures/vulnerable-app`, a deliberately
vulnerable app, and is skipped when agentsec is not installed. `.agentsec/config.json` marks
`fixtures` as non-product so auditing this repo does not report the planted vulnerabilities.

## License

Licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE): MIT-style terms for everyone except Anthropic, PBC; see [the-shop/mitnc](https://github.com/the-shop/mitnc).
