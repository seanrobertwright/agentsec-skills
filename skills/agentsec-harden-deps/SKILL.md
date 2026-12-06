---
name: agentsec-harden-deps
description: Harden a repo's Python (uv) and JavaScript (npm / pnpm) dependency supply chain with agentsec by adding a release-age cooldown, a hash-verified lock and blocked install scripts, previewing every change first. Use when an audit reports python-supply-chain, js-supply-chain, npm-ignore-scripts, unpinned or unlocked dependencies, or the user asks to protect against malicious package releases, typosquats or install-script attacks.
---

# agentsec harden-deps

agentsec ships two hardeners. Both edit config files and lockfiles, so always preview first.

| Command | What it does |
|---|---|
| `agentsec harden-python` | For uv projects: sets a release-age cooldown (default 48 h, so a freshly published malicious version is not installed right away), then regenerates a hash-verified `uv.lock` |
| `agentsec harden-js` | For npm or pnpm: sets a cooldown, blocks dependency lifecycle scripts, and scaffolds an empty pnpm build-script allowlist |

## Step 1 — Detect

```bash
agentsec detect .
```

Use `harden-python` when the stack has Python and `harden-js` when it has a JS package manager.
Python on plain `pip` with `requirements.txt` and no uv is not something `harden-python` handles.
Recommend migrating to uv (`uv init` or `uv add -r requirements.txt`) or generating hashes with
`uv pip compile requirements.txt --generate-hashes -o requirements.lock`, and ask before doing
either.

## Step 2 — Preview

```bash
agentsec harden-python . --dry-run
agentsec harden-js . --dry-run
```

Show the planned changes. Use `--cooldown <hours>` when the user wants a different window. Longer
is safer, shorter gets security patches sooner.

## Step 3 — Apply

After the user agrees:

```bash
agentsec harden-python .
agentsec harden-js .
```

Then:

1. Show the diff of every changed file (`git diff` when the repo uses git).
2. Install from the new lock (`uv sync --frozen`, or `npm ci` / `pnpm install --frozen-lockfile`)
   and run the project's tests. Blocking install scripts can break packages that need a native
   build step (esbuild, sharp, bcrypt and similar). Add those to the pnpm allowlist by name, one at
   a time, and only packages the project actually depends on.
3. Re-run the **agentsec-audit** skill with `--guards-only` to confirm the supply-chain findings
   are gone.

Do not commit unless the user asks.
