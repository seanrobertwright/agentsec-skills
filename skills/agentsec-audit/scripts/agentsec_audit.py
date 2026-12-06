#!/usr/bin/env python3
"""Run agentsec against a repo and render a polished security audit report.

Subcommands:

    audit (default)   Run `agentsec audit` + detect + trifecta + coverage + ai-bom, then write
                      `<out-dir>/YYYYMMDD-HHMM-Security Audit.md` and print an on-screen summary.
    ai-review         Run trifecta + ai-bom + a guards-only audit filtered to the AI/LLM layer, then
                      write `<out-dir>/YYYYMMDD-HHMM-AI Review.md`.

Raw agentsec artifacts for every run go to `<out-dir>/runs/YYYYMMDD-HHMM/`. `<out-dir>/latest.json`
points at the newest report and its merged `summary.json`, which the other agentsec-* skills read.

Stdlib only. agentsec itself must be on PATH (or passed with --agentsec / AGENTSEC_BIN).
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
SEV_ID_PREFIX = {"critical": "C", "high": "H", "medium": "M", "low": "L", "info": "I"}
SEV_ANSI = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m",
            "low": "\033[36m", "info": "\033[37m"}
ANSI_RESET, ANSI_BOLD, ANSI_DIM = "\033[0m", "\033[1m", "\033[2m"

KNOWN_SCANNERS = ("bandit", "semgrep", "pip-audit", "node-audit", "eslint", "react-doctor",
                  "gitleaks", "trivy", "hadolint", "scorecard", "go-osv-hygiene")
REPO_CODE_SCANNERS = ("eslint", "react-doctor")
AI_TAG_PREFIXES = ("OWASP-LLM:", "OWASP-ASI:")
ANALYST_MARKER = "<!-- agentsec-skills:analyst-review -->"
MAX_DETAILS_DEFAULT = 200
STAMP_FORMAT = "%Y%m%d-%H%M"


# --------------------------------------------------------------------------------------------
# Time: the one helper every timestamp in this script goes through.
# --------------------------------------------------------------------------------------------

def now_local() -> datetime:
    """Current wall-clock time with the machine's UTC offset attached (never naive)."""
    return datetime.now().astimezone()


# --------------------------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------------------------

@dataclass
class Finding:
    id: str  # report-local id, e.g. "H-03"
    check_id: str
    rule: str
    severity: str
    title: str
    message: str
    location: str  # "path:line", "path", "." or ""
    fingerprint: str
    tags: list[str] = field(default_factory=list)
    fix: str = ""
    notes: list[str] = field(default_factory=list)
    historical: bool = False
    area: str = ""

    @property
    def path(self) -> str:
        m = re.match(r"^(.*?):(\d+)$", self.location)
        return m.group(1) if m else self.location

    @property
    def line(self) -> int | None:
        m = re.match(r"^(.*?):(\d+)$", self.location)
        return int(m.group(2)) if m else None


@dataclass
class AuditTrailer:
    stack: str = ""
    checks_run: int = 0
    checks_skipped: int = 0
    scanners_not_installed: list[str] = field(default_factory=list)
    scanners_offline: list[str] = field(default_factory=list)
    registry: str = ""
    gate_line: str = ""


# --------------------------------------------------------------------------------------------
# Running agentsec
# --------------------------------------------------------------------------------------------

class AgentsecError(RuntimeError):
    pass


def find_agentsec(explicit: str | None) -> str:
    candidate = explicit or os.environ.get("AGENTSEC_BIN") or shutil.which("agentsec")
    if not candidate:
        raise AgentsecError(
            "agentsec is not on PATH. Install it with `pipx install ai-agent-security` "
            "(Python >= 3.12), or pass --agentsec /path/to/agentsec.")
    return candidate


def run_agentsec(binary: str, args: list[str], timeout: int, cwd: Path | None = None,
                 allow_codes: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1", NO_COLOR="1")
    try:
        proc = subprocess.run([binary, *args], capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, env=env, check=False,
                              cwd=str(cwd) if cwd else None)
    except subprocess.TimeoutExpired as exc:
        raise AgentsecError(f"`agentsec {args[0]}` timed out after {timeout}s") from exc
    except OSError as exc:
        raise AgentsecError(f"could not start agentsec ({binary}): {exc}") from exc
    if proc.returncode not in allow_codes:
        tail = (proc.stderr or proc.stdout or "").strip()[-2000:]
        raise AgentsecError(f"`agentsec {' '.join(args[:2])}` exited {proc.returncode}:\n{tail}")
    return proc


# --------------------------------------------------------------------------------------------
# Parsing agentsec output
# --------------------------------------------------------------------------------------------

FINDING_LINE = re.compile(
    r"^- \S+ \*\*(?P<sev>[A-Z]+)\*\* \[(?P<check>[^\]]+)\]"
    r"(?: `(?P<loc>[^`]*)`)? — (?P<title>.*?)(?:\s+_\[(?P<tags>[^\]]*)\]_)?\s*$")


def parse_audit_markdown(text: str) -> tuple[list[dict[str, Any]], AuditTrailer]:
    """Pull each finding's message, fix and tags out of agentsec's markdown report."""
    findings: list[dict[str, Any]] = []
    trailer = AuditTrailer()
    current: dict[str, Any] | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        m = FINDING_LINE.match(line)
        if m:
            current = {
                "severity": m.group("sev").lower(),
                "check_id": m.group("check"),
                "location": m.group("loc") or "",
                "title": m.group("title").strip(),
                "tags": [t.strip() for t in (m.group("tags") or "").split(",") if t.strip()],
                "message": "", "fix": "", "notes": [],
            }
            findings.append(current)
            continue
        if current is not None and line.startswith("  - "):
            body = line[4:].strip()
            if body.startswith("_Fix:_"):
                current["fix"] = body[len("_Fix:_"):].strip()
            elif not current["message"]:
                current["message"] = body
            else:
                current["notes"].append(body)
            continue
        if line and not line.startswith("  "):
            current = None
        if line.startswith("_Stack:_"):
            trailer.stack = line[len("_Stack:_"):].strip()
        elif line.startswith("_Checks run:_"):
            trailer.checks_run = _count_csv(line.split(":_", 1)[1])
        elif line.startswith("_Skipped (N/A"):
            trailer.checks_skipped = _count_csv(line.split(":_", 1)[1])
        elif line.startswith("_Scanners not installed"):
            trailer.scanners_not_installed = _csv(line.split(":_", 1)[1])
        elif line.startswith("_Scanners skipped (offline"):
            trailer.scanners_offline = _csv(line.split(":_", 1)[1])
        elif line.startswith("_Checklist registry:_"):
            trailer.registry = line[len("_Checklist registry:_"):].strip()
    return findings, trailer


def _csv(s: str) -> list[str]:
    return [p.strip() for p in s.split(",") if p.strip()]


def _count_csv(s: str) -> int:
    return len(_csv(s))


def parse_gate_line(stdout: str) -> str:
    for line in stdout.splitlines():
        if line.startswith("agentsec:") and ("PASS" in line or "FAIL" in line):
            return line.strip()
    return ""


def parse_detect(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"profile": "", "features": []}
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("languages="):
            out["profile"] = s
        elif s.startswith("features:"):
            try:
                value = ast.literal_eval(s.split(":", 1)[1].strip())
                if isinstance(value, list):
                    out["features"] = [str(v) for v in value]
            except (ValueError, SyntaxError):
                pass
    return out


def parse_trifecta(text: str) -> dict[str, Any]:
    active = re.search(r"\*\*Trifecta active:\*\*\s*(\w+)", text)
    legs = re.findall(r"^- \*\*(private data|untrusted content|external comms)\*\*: (.*)$", text, re.M)
    mitigations = re.findall(r"^- \*\*([a-z ]+)\*\*: (✅|❌)(.*)$", text, re.M)
    return {
        "active": bool(active and active.group(1).lower() == "yes"),
        "legs": [{"leg": leg, "status": status.strip(),
                  "present": not status.strip().startswith("—")} for leg, status in legs],
        "mitigations": [{"name": name, "present": mark == "✅", "detail": rest.strip()}
                        for name, mark, rest in mitigations],
        "raw": text.strip(),
    }


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def sarif_rule_meta(sarif: Any) -> dict[str, dict[str, Any]]:
    meta: dict[str, dict[str, Any]] = {}
    if not isinstance(sarif, dict):
        return meta
    for run in sarif.get("runs", []) or []:
        for rule in ((run.get("tool") or {}).get("driver") or {}).get("rules", []) or []:
            props = rule.get("properties") or {}
            meta[str(rule.get("id", ""))] = {"tags": list(props.get("tags") or [])}
    return meta


# --------------------------------------------------------------------------------------------
# Merging and classification
# --------------------------------------------------------------------------------------------

def classify_area(check_id: str, tags: list[str]) -> str:
    c = check_id.lower()
    # Order matters: supply-chain checks carry OWASP-LLM:LLM03 too, but belong with dependencies.
    if c in ("pip-audit", "node-audit", "trivy", "scorecard", "go-osv-hygiene") or any(
            k in c for k in ("supply-chain", "dependency", "typosquat", "slopsquat", "npm-", "lockfile")):
        return "Supply chain"
    if c in ("gitleaks",) or "secret" in c or "credential" in c or "private-key" in c:
        return "Secrets"
    if any(t.startswith(AI_TAG_PREFIXES) for t in tags) or c.startswith(
            ("llm-", "rag-", "agent-", "mcp-", "prompt-", "lethal-", "system-prompt", "ml-")):
        return "AI / LLM"
    if c.startswith(("actions-", "ci-")):
        return "CI/CD"
    if c.startswith(("docker", "k8s-", "compose-", "iac-", "cfn-", "arm-", "bicep-", "terraform-",
                     "s3-", "iam-", "hadolint")):
        return "Infrastructure"
    if c.startswith(("rls-", "pg-", "supabase-", "sql")) or "rls" in c:
        return "Database"
    if c.startswith(("jwt-", "auth-", "session-", "bola", "mass-assignment", "refresh-token")) or "auth" in c:
        return "Auth & access"
    if c.startswith(("frontend-", "dom-", "jsx-", "js-", "vite-", "next-", "react", "eslint", "token-in-")):
        return "Frontend"
    return "Application"


def merge_findings(snapshot: Any, md_findings: list[dict[str, Any]],
                   rule_meta: dict[str, dict[str, Any]]) -> list[Finding]:
    """Snapshot is the authoritative list (fingerprints, rules); markdown adds fix text."""
    md_by_key: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for f in md_findings:
        md_by_key[(f["check_id"], f["location"], f["title"])].append(f)

    rows = snapshot.get("findings", []) if isinstance(snapshot, dict) else []
    merged: list[Finding] = []
    if rows:
        for row in rows:
            key = (str(row.get("check_id", "")), str(row.get("location", "")), str(row.get("title", "")))
            md = md_by_key[key].pop(0) if md_by_key.get(key) else {}
            rule = str(row.get("rule", ""))
            tags = md.get("tags") or rule_meta.get(rule, {}).get("tags", [])
            merged.append(Finding(
                id="", check_id=key[0], rule=rule,
                severity=str(row.get("severity", "info")).lower(), title=key[2],
                message=str(row.get("message") or md.get("message", "")), location=key[1],
                fingerprint=str(row.get("fingerprint", "")), tags=list(tags),
                fix=md.get("fix", ""), notes=list(md.get("notes", [])),
                historical=bool(row.get("historical", False))))
    else:  # no snapshot: fall back to the markdown alone
        for md in md_findings:
            merged.append(Finding(
                id="", check_id=md["check_id"], rule="", severity=md["severity"], title=md["title"],
                message=md["message"], location=md["location"], fingerprint="", tags=md["tags"],
                fix=md["fix"], notes=md["notes"]))

    for f in merged:
        if f.severity not in SEV_RANK:
            f.severity = "info"
        f.area = classify_area(f.check_id, f.tags)
    # Stable sort keeps agentsec's own severity x reachability x confidence order within a severity.
    merged.sort(key=lambda f: (f.historical, SEV_RANK[f.severity]))
    assign_ids(merged)
    return merged


def assign_ids(findings: list[Finding]) -> None:
    """Give each finding a short report-local id: C-01, H-02, ... (X-nn for superseded history)."""
    counters: Counter[str] = Counter()
    for f in findings:
        if f.historical:
            counters["X"] += 1
            f.id = f"X-{counters['X']:02d}"
        else:
            prefix = SEV_ID_PREFIX[f.severity]
            counters[prefix] += 1
            f.id = f"{prefix}-{counters[prefix]:02d}"


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        if not f.historical:
            counts[f.severity] += 1
    return counts


def verdict(counts: dict[str, int]) -> tuple[str, str]:
    if counts["critical"]:
        return "🔴", "Not ready to ship — critical issues an attacker could use now."
    if counts["high"]:
        return "🟠", "Needs work before shipping — serious issues to fix first."
    if counts["medium"]:
        return "🟡", "Reasonable baseline — hardening work remains."
    if counts["low"] or counts["info"]:
        return "🟢", "No serious issues found by the applicable checks."
    return "🟢", "Clean — no findings from the applicable checks."


def gate_failed(counts: dict[str, int], fail_on: str) -> bool:
    return any(counts[s] for s in SEVERITIES if SEV_RANK[s] <= SEV_RANK[fail_on])


def previous_run(runs_dir: Path, current_stamp_dir: str, mode: dict[str, Any]) -> Path | None:
    """Newest earlier full-audit run made with the same scan options, so the delta compares like
    with like (a guards-only run next to a full run would show every scanner finding as new)."""
    if not runs_dir.is_dir():
        return None
    candidates = sorted((p for p in runs_dir.iterdir()
                         if p.is_dir() and p.name < current_stamp_dir and (p / "snapshot.json").is_file()),
                        reverse=True)
    for p in candidates:
        meta = load_json(p / "summary.json")
        if isinstance(meta, dict) and meta.get("kind") == "Security Audit" and meta.get("mode") == mode:
            return p
    return None


def scan_mode(args: argparse.Namespace, guards_only: bool) -> dict[str, Any]:
    return {
        "guards_only": guards_only,
        "deterministic": bool(getattr(args, "deterministic", False)),
        "network": getattr(args, "network", None) or "tier0",
        "allow_repo_code": bool(getattr(args, "allow_repo_code", False)),
        "changed_files_only": getattr(args, "changed_files_only", None),
        "exclude": sorted(getattr(args, "exclude", None) or []),
        "ingest": sorted(getattr(args, "ingest", None) or []),
    }


def compute_delta(current: list[Finding], prev_snapshot: Any) -> dict[str, Any] | None:
    if not isinstance(prev_snapshot, dict):
        return None
    prev_rows = [r for r in prev_snapshot.get("findings", []) if not r.get("historical")]
    prev_fps = {str(r.get("fingerprint")): r for r in prev_rows if r.get("fingerprint")}
    cur_fps = {f.fingerprint: f for f in current if f.fingerprint and not f.historical}
    new = [cur_fps[fp] for fp in cur_fps if fp not in prev_fps]
    fixed = [prev_fps[fp] for fp in prev_fps if fp not in cur_fps]
    return {"new": new, "fixed": fixed, "unchanged": len(set(cur_fps) & set(prev_fps))}


# --------------------------------------------------------------------------------------------
# Markdown helpers
# --------------------------------------------------------------------------------------------

def cell(text: Any) -> str:
    """Make a value safe inside a markdown table cell."""
    return str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def prose(text: Any) -> str:
    """Escape `<` outside inline code spans in agentsec-supplied text.

    agentsec's messages contain placeholders such as max_tokens=<N> outside backticks, which
    markdown viewers swallow as HTML tags; the same escaping stops markup that came from the
    scanned code from rendering. Code spans are left alone (escaping there would show &lt;)."""
    parts = re.split(r"(`[^`]*`)", str(text))
    return "".join(p if i % 2 else p.replace("<", "&lt;") for i, p in enumerate(parts))


def bar(n: int, total: int, width: int = 20) -> str:
    if total <= 0 or n <= 0:
        return ""
    filled = max(1, round(width * n / total))
    return "█" * filled


def link_path(path: Path, start: Path) -> str:
    """A markdown link target for `path` as seen from `start`: relative when possible, else a
    file:// URI (os.path.relpath raises across Windows drives)."""
    try:
        return os.path.relpath(path, start).replace(os.sep, "/")
    except ValueError:
        return path.resolve().as_uri()


def loc_link(f: Finding, target: Path, report_dir: Path) -> str:
    if not f.location or f.location == ".":
        return "`(repo)`"
    rel = link_path(target / f.path, report_dir)
    anchor = f"#L{f.line}" if f.line else ""
    return f"[`{f.location}`](<{rel}{anchor}>)"


def demote_headings(md: str, by: int) -> str:
    return re.sub(r"^(#{1,6}) ", lambda m: "#" * min(6, len(m.group(1)) + by) + " ", md, flags=re.M)


def unique_report_path(out_dir: Path, stamp: str, label: str) -> Path:
    path = out_dir / f"{stamp}-{label}.md"
    n = 2
    while path.exists():
        path = out_dir / f"{stamp}-{label} ({n}).md"
        n += 1
    return path


# --------------------------------------------------------------------------------------------
# Report rendering
# --------------------------------------------------------------------------------------------

def render_report(ctx: dict[str, Any]) -> str:
    f_all: list[Finding] = ctx["findings"]
    live = [f for f in f_all if not f.historical]
    historical = [f for f in f_all if f.historical]
    counts = severity_counts(f_all)
    total = sum(counts.values())
    icon, verdict_text = verdict(counts)
    target: Path = ctx["target"]
    report_dir: Path = ctx["report_path"].parent
    fail_on = ctx["fail_on"]
    failed = gate_failed(counts, fail_on)
    out: list[str] = []
    w = out.append

    w(f"# Security Audit — {target.name}")
    w("")
    w(f"> {icon} **{verdict_text}**")
    w(">")
    w(f"> Gate (fail on ≥ {fail_on}): **{'❌ FAIL' if failed else '✅ PASS'}** · "
      f"{total} finding(s): " + ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])
      if total else f"> Gate (fail on ≥ {fail_on}): **✅ PASS** · no findings")
    w("")

    w("| | |")
    w("|---|---|")
    w(f"| **Target** | `{cell(ctx['target_display'])}` |")
    w(f"| **Date** | {ctx['started'].strftime('%Y-%m-%d %H:%M (UTC%z)')} |")
    w(f"| **agentsec** | {cell(ctx['agentsec_version'])} |")
    if ctx["trailer"].registry:
        w(f"| **Checklist registry** | {cell(ctx['trailer'].registry)} |")
    features = ctx["detect"].get("features") or []
    w(f"| **Stack features** | {cell(', '.join(features) or 'none detected')} |")
    w(f"| **Mode** | {cell(ctx['mode_label'])} |")
    w(f"| **Checks run / N/A** | {ctx['trailer'].checks_run} run · {ctx['trailer'].checks_skipped} "
      "skipped as not applicable |")
    w(f"| **Duration** | {ctx['duration']:.1f}s |")
    w("")

    w("## Contents")
    w("")
    sections = ["Summary", "Fix these first", "Findings by area", "Findings",
                "AI / LLM layer", "Checklist coverage", "Scanner coverage", "Analyst review",
                "Reproduce"]
    for s in sections:
        anchor = re.sub(r"[^a-z0-9 -]", "", s.lower()).replace(" ", "-")
        w(f"- [{s}](#{anchor})")
    w("")

    # Summary ---------------------------------------------------------------------------------
    w("## Summary")
    w("")
    w("| Severity | Count | |")
    w("|---|---:|---|")
    for s in SEVERITIES:
        w(f"| {SEV_ICON[s]} {s.capitalize()} | {counts[s]} | {bar(counts[s], total)} |")
    w(f"| **Total** | **{total}** | |")
    w("")
    delta = ctx.get("delta")
    if delta is not None:
        w(f"**Since the previous audit ({ctx['prev_stamp']}):** "
          f"🆕 {len(delta['new'])} new · ✅ {len(delta['fixed'])} fixed · "
          f"{delta['unchanged']} unchanged")
        w("")
        if delta["fixed"]:
            w("<details><summary>Fixed since the previous audit</summary>")
            w("")
            for r in delta["fixed"]:
                w(f"- {SEV_ICON.get(str(r.get('severity')), '⚪')} {cell(r.get('title', ''))} — "
                  f"`{cell(r.get('location', ''))}` ({cell(r.get('check_id', ''))})")
            w("")
            w("</details>")
            w("")
    else:
        w("_No previous audit in this folder to compare against._")
        w("")

    # Fix these first -------------------------------------------------------------------------
    w("## Fix these first")
    w("")
    urgent = [f for f in live if f.severity in ("critical", "high")][:10]
    if urgent:
        w("| ID | Severity | Issue | Where | Standards |")
        w("|---|---|---|---|---|")
        for f in urgent:
            new_mark = " 🆕" if delta and f in delta["new"] else ""
            w(f"| [{f.id}](#{f.id.lower()}) | {SEV_ICON[f.severity]} {f.severity} | "
              f"{cell(prose(f.title))}{new_mark} | {loc_link(f, target, report_dir)} | "
              f"{cell(', '.join(f.tags) or '—')} |")
        more = len([f for f in live if f.severity in ('critical', 'high')]) - len(urgent)
        if more > 0:
            w("")
            w(f"_…and {more} more critical/high finding(s) under [Findings](#findings)._")
    else:
        w("✅ Nothing critical or high. Work through the medium findings below as hardening.")
    w("")

    # By area / standard ----------------------------------------------------------------------
    w("## Findings by area")
    w("")
    if live:
        areas: dict[str, Counter[str]] = defaultdict(Counter)
        for f in live:
            areas[f.area][f.severity] += 1
        w("| Area | " + " | ".join(f"{SEV_ICON[s]}" for s in SEVERITIES) + " | Total |")
        w("|---|" + "---:|" * (len(SEVERITIES) + 1))
        for area, c in sorted(areas.items(), key=lambda kv: (-sum(kv[1].values()), kv[0])):
            w(f"| {area} | " + " | ".join(str(c[s] or "") for s in SEVERITIES) + f" | {sum(c.values())} |")
        w("")
        std: Counter[str] = Counter(t for f in live for t in f.tags)
        if std:
            w("<details><summary>By standard (OWASP · OWASP-LLM · CWE · CIS)</summary>")
            w("")
            w("| Standard | Findings |")
            w("|---|---:|")
            for tag, n in sorted(std.items(), key=lambda kv: (-kv[1], kv[0])):
                w(f"| {cell(tag)} | {n} |")
            w("")
            w("</details>")
            w("")
    else:
        w("_No findings._")
        w("")

    # Findings detail -------------------------------------------------------------------------
    w("## Findings")
    w("")
    max_details = ctx["max_details"]
    shown = 0
    for s in SEVERITIES:
        group = [f for f in live if f.severity == s]
        if not group:
            continue
        w(f"### {SEV_ICON[s]} {s.capitalize()} ({len(group)})")
        w("")
        for f in group:
            if shown >= max_details:
                break
            shown += 1
            w(f"#### {f.id}")
            w("")
            w(f"- **Issue:** {cell(prose(f.title))}" + (" 🆕" if delta and f in delta["new"] else ""))
            meta = [loc_link(f, target, report_dir), f"`{f.rule or f.check_id}`"]
            if f.tags:
                meta.append(" · ".join(f.tags))
            w("- " + " · ".join(meta))
            if f.message:
                w(f"- **Why it matters:** {prose(f.message)}")
            if f.fix:
                w(f"- **Fix:** {prose(f.fix)}")
            for n in f.notes:
                w(f"- {prose(n)}")
            w("")
    if shown < len(live):
        w(f"_Showing {shown} of {len(live)} findings. The full list is in "
          f"[`audit.md`](<{ctx['raw_rel']}/audit.md>) and [`audit.sarif`](<{ctx['raw_rel']}/audit.sarif>)._")
        w("")
    if not live:
        w("_No findings from the applicable checks._")
        w("")
    if historical:
        w(f"<details><summary>Superseded history ({len(historical)}) — not counted</summary>")
        w("")
        for f in historical:
            w(f"- {f.id} {cell(prose(f.title))} — `{cell(f.location)}`")
        w("")
        w("</details>")
        w("")

    # AI layer --------------------------------------------------------------------------------
    w("## AI / LLM layer")
    w("")
    w(render_ai_section(ctx, heading_level=3))

    # Coverage --------------------------------------------------------------------------------
    w("## Checklist coverage")
    w("")
    cov = ctx.get("coverage")
    if isinstance(cov, dict) and cov.get("sections"):
        totals = Counter()
        w("| Section | Covered | Partial | Manual | N/A |")
        w("|---|---:|---:|---:|---:|")
        for sec in cov["sections"]:
            for k in ("covered", "partial", "manual", "na"):
                totals[k] += int(sec.get(k, 0))
            if sum(int(sec.get(k, 0)) for k in ("covered", "partial", "manual")) == 0:
                continue  # wholly N/A for this stack
            w(f"| §{cell(sec.get('section'))} {cell(sec.get('title', ''))} | {sec.get('covered', 0)} | "
              f"{sec.get('partial', 0)} | {sec.get('manual', 0)} | {sec.get('na', 0)} |")
        w(f"| **Total** | **{totals['covered']}** | **{totals['partial']}** | **{totals['manual']}** | "
          f"**{totals['na']}** |")
        w("")
        applicable = totals["covered"] + totals["partial"] + totals["manual"]
        if applicable:
            w(f"Of {applicable} checklist items that apply to this stack, {totals['covered']} are covered "
              f"by automated checks, {totals['partial']} partially, and {totals['manual']} need a human "
              "(or Claude) to review the code.")
            w("")
        manual = sorted((i for i in cov.get("items", []) if i.get("state") == "manual"),
                        key=lambda i: (SEV_RANK.get(str(i.get("severity")), 9), str(i.get("id"))))
        if manual:
            w(f"<details><summary>Manual review items for this stack ({len(manual)})</summary>")
            w("")
            w("| Severity | Item | What to check |")
            w("|---|---|---|")
            for i in manual:
                sev = str(i.get("severity", "info"))
                w(f"| {SEV_ICON.get(sev, '⚪')} {sev} | `{cell(i.get('id'))}` | {cell(i.get('title', ''))} |")
            w("")
            w("</details>")
            w("")
    else:
        w("_Coverage data unavailable (`agentsec coverage` did not run)._")
        w("")

    # Scanners --------------------------------------------------------------------------------
    w("## Scanner coverage")
    w("")
    tr: AuditTrailer = ctx["trailer"]
    if ctx["guards_only"]:
        w("Run with `--guards-only`: only agentsec's dependency-free static guards ran. "
          "External scanners were not attempted.")
    else:
        w("| Scanner status | Scanners |")
        w("|---|---|")
        w(f"| Not installed | {cell(', '.join(tr.scanners_not_installed) or '—')} |")
        w(f"| Skipped (offline network tier) | {cell(', '.join(tr.scanners_offline) or '—')} |")
        w(f"| Repo-code scanners ({', '.join(REPO_CODE_SCANNERS)}) | "
          f"{'enabled (`--allow-repo-code`)' if ctx['allow_repo_code'] else 'disabled (default; they execute repo code)'} |")
        w("")
        if tr.scanners_not_installed:
            w("Install the missing scanners with the **agentsec-setup** skill "
              "(`agentsec setup <repo>`) for full depth.")
        if tr.scanners_offline:
            w("Offline-skipped scanners need `--network tier1` (public advisory fetch). See `agentsec network`.")
    w("")

    # Analyst review --------------------------------------------------------------------------
    w("## Analyst review")
    w("")
    w(ANALYST_MARKER)
    w("_Automated results only. The agentsec-audit skill's review step replaces this section with a "
      "code-level verdict on each critical and high finding and the manual checklist items._")
    w("")

    # Reproduce -------------------------------------------------------------------------------
    w("## Reproduce")
    w("")
    w("From the repository root:")
    w("")
    w("```bash")
    w(ctx["audit_cmd"])
    w("```")
    w("")
    w(f"Raw artifacts: [`{ctx['raw_rel']}/`](<{ctx['raw_rel']}/>) — `audit.md`, `audit.sarif` "
      "(upload to code scanning), `snapshot.json`, `coverage.json`, `ai-bom.json`, `trifecta.md`, "
      "`summary.json`.")
    w("")
    return "\n".join(out)


def render_ai_section(ctx: dict[str, Any], heading_level: int) -> str:
    h = "#" * heading_level
    out: list[str] = []
    w = out.append
    tri = ctx.get("trifecta")
    bom = ctx.get("ai_bom") if isinstance(ctx.get("ai_bom"), dict) else {}
    features = ctx["detect"].get("features") or []
    has_llm = "llm" in features or bool(bom.get("providers") or bom.get("models") or bom.get("mcp_servers"))
    if not has_llm:
        w("_No LLM / agentic code detected, so the AI-layer checks were not applicable._")
        w("")
        return "\n".join(out)

    if tri:
        legs_on = sum(1 for leg in tri["legs"] if leg["present"])
        w(f"{h} Lethal trifecta")
        w("")
        w(f"**{'⚠️ ACTIVE' if tri['active'] else 'Not active'}** — {legs_on} of 3 legs present. "
          "An agent that holds private data, reads untrusted content, and can communicate externally "
          "can be steered by prompt injection into exfiltrating that data.")
        w("")
        w("| Leg | Status |")
        w("|---|---|")
        for leg in tri["legs"]:
            w(f"| {'🔴' if leg['present'] else '⚪'} {cell(leg['leg'])} | {cell(leg['status'])} |")
        w("")
        if tri["mitigations"]:
            w("| Mitigation | Detected |")
            w("|---|---|")
            for m in tri["mitigations"]:
                w(f"| {cell(m['name'])} | {'✅' if m['present'] else '❌'} {cell(m['detail'])} |")
            w("")

    if bom:
        w(f"{h} AI bill of materials")
        w("")
        w("| Component | Found |")
        w("|---|---|")
        w(f"| Providers | {cell(', '.join(p.get('name', '?') for p in bom.get('providers', [])) or '—')} |")
        models = bom.get("models", [])
        w(f"| Models | {cell(', '.join(sorted({m.get('name', '?') for m in models})) or '—')} |")
        w(f"| MCP servers | {cell(', '.join(str(s.get('name', s)) if isinstance(s, dict) else str(s) for s in bom.get('mcp_servers', [])) or '—')} |")
        w(f"| Vector stores | {cell(', '.join(str(s.get('name', s)) if isinstance(s, dict) else str(s) for s in bom.get('vector_stores', [])) or '—')} |")
        w(f"| Frameworks | {cell(', '.join(bom.get('frameworks', [])) or '—')} |")
        deps = bom.get("dependencies", [])
        dep_names = [str(d.get("name")) + (f"=={d['version']}" if d.get("version") else "") for d in deps]
        w(f"| AI dependencies | {cell(', '.join(dep_names) or '—')} |")
        w("")
        unpinned = [d.get("name") for d in deps if not d.get("version")]
        if unpinned:
            w(f"⚠️ Unpinned AI dependencies: {cell(', '.join(str(u) for u in unpinned))}.")
            w("")

    ai_findings = [f for f in ctx["findings"] if not f.historical and f.area == "AI / LLM"]
    w(f"{h} AI-layer findings")
    w("")
    if ai_findings:
        for f in ai_findings:
            w(f"- [{f.id}](#{f.id.lower()}) {SEV_ICON[f.severity]} {cell(prose(f.title))} — `{cell(f.location)}`")
    else:
        w("_None._")
    w("")
    return "\n".join(out)


def render_ai_review(ctx: dict[str, Any]) -> str:
    target: Path = ctx["target"]
    out = [f"# AI Review — {target.name}", "",
           f"_Generated {ctx['started'].strftime('%Y-%m-%d %H:%M (UTC%z)')} by agentsec {ctx['agentsec_version']}._",
           "", "## AI / LLM layer", "", render_ai_section(ctx, heading_level=3)]
    tri = ctx.get("trifecta")
    if tri and tri["raw"]:
        questions = tri["raw"].split("## Review questions", 1)
        if len(questions) == 2:
            out += ["## Review questions", "", questions[1].split("\n", 1)[1].strip(), ""]
    out += ["## Findings detail", ""]
    report_dir = ctx["report_path"].parent
    ai_findings = [f for f in ctx["findings"] if not f.historical and f.area == "AI / LLM"]
    for f in ai_findings:
        out += [f"### {f.id}", "", f"- **Issue:** {cell(prose(f.title))}",
                f"- {loc_link(f, target, report_dir)} · `{f.rule or f.check_id}`"
                + (f" · {' · '.join(f.tags)}" if f.tags else "")]
        if f.message:
            out.append(f"- **Why it matters:** {prose(f.message)}")
        if f.fix:
            out.append(f"- **Fix:** {prose(f.fix)}")
        out.append("")
    if not ai_findings:
        out += ["_No AI-layer findings._", ""]
    out += ["## Analyst review", "", ANALYST_MARKER,
            "_Automated results only. The agentsec-ai-review skill replaces this section with answers to "
            "the review questions above._", ""]
    return "\n".join(out)


# --------------------------------------------------------------------------------------------
# On-screen summary
# --------------------------------------------------------------------------------------------

def render_screen(ctx: dict[str, Any], color: bool) -> str:
    findings: list[Finding] = ctx["findings"]
    live = [f for f in findings if not f.historical]
    counts = severity_counts(findings)
    total = sum(counts.values())
    icon, verdict_text = verdict(counts)
    failed = gate_failed(counts, ctx["fail_on"])
    report_rel = ctx["report_display"]
    delta = ctx.get("delta")
    tri = ctx.get("trifecta")
    tr: AuditTrailer = ctx["trailer"]
    cov = ctx.get("coverage") if isinstance(ctx.get("coverage"), dict) else {}
    cov_tot = Counter()
    for sec in cov.get("sections", []) if cov else []:
        for k in ("covered", "partial", "manual"):
            cov_tot[k] += int(sec.get(k, 0))

    if color:
        def sev(s: str, text: str) -> str:
            return f"{SEV_ANSI[s]}{text}{ANSI_RESET}"
        lines = [f"{ANSI_BOLD}🛡  Security Audit — {ctx['target'].name}{ANSI_RESET}",
                 f"{icon} {ANSI_BOLD}{verdict_text}{ANSI_RESET}",
                 f"Gate (≥{ctx['fail_on']}): " + (sev("high", "FAIL") if failed else "\033[32mPASS\033[0m"),
                 "",
                 "  ".join(sev(s, f" {s.upper()} {counts[s]} ") for s in SEVERITIES) + f"   total {total}"]
        if delta is not None:
            lines.append(f"{ANSI_DIM}since {ctx['prev_stamp']}:{ANSI_RESET} +{len(delta['new'])} new, "
                         f"-{len(delta['fixed'])} fixed")
        urgent = [f for f in live if f.severity in ("critical", "high")][:10]
        if urgent:
            lines += ["", f"{ANSI_BOLD}Fix these first{ANSI_RESET}"]
            for f in urgent:
                lines.append(f"  {sev(f.severity, f.id)}  {f.title}  {ANSI_DIM}{f.location}{ANSI_RESET}")
        lines += ["", f"Report: {report_rel}"]
        return "\n".join(lines)

    lines = [f"## 🛡️ Security Audit — {ctx['target'].name}", "",
             f"{icon} **{verdict_text}**  ",
             f"Gate (fail on ≥ {ctx['fail_on']}): **{'❌ FAIL' if failed else '✅ PASS'}**", "",
             "| 🔴 Critical | 🟠 High | 🟡 Medium | 🔵 Low | ⚪ Info | Total |",
             "|:-:|:-:|:-:|:-:|:-:|:-:|",
             "| " + " | ".join(str(counts[s]) for s in SEVERITIES) + f" | **{total}** |", ""]
    if delta is not None:
        lines += [f"Since the previous audit ({ctx['prev_stamp']}): 🆕 {len(delta['new'])} new · "
                  f"✅ {len(delta['fixed'])} fixed", ""]
    urgent = [f for f in live if f.severity in ("critical", "high")][:10]
    if urgent:
        lines += ["### Fix these first", "", "| ID | Issue | Where |", "|---|---|---|"]
        for f in urgent:
            lines.append(f"| {SEV_ICON[f.severity]} {f.id} | {cell(prose(f.title))} | `{cell(f.location or '(repo)')}` |")
        extra = len([f for f in live if f.severity in ("critical", "high")]) - len(urgent)
        if extra > 0:
            lines.append(f"\n_…and {extra} more critical/high in the report._")
        lines.append("")
    facts = []
    if tri and ("llm" in (ctx["detect"].get("features") or [])):
        legs_on = sum(1 for leg in tri["legs"] if leg["present"])
        facts.append(f"Lethal trifecta: {'⚠️ **active**' if tri['active'] else 'not active'} ({legs_on}/3 legs)")
    if cov_tot:
        facts.append(f"Checklist: {cov_tot['covered']} covered · {cov_tot['partial']} partial · "
                     f"{cov_tot['manual']} manual")
    if tr.scanners_not_installed and not ctx["guards_only"]:
        facts.append(f"Scanners not installed: {', '.join(tr.scanners_not_installed)}")
    if ctx["guards_only"]:
        facts.append("Mode: guards only (no external scanners)")
    lines += [f"- {x}" for x in facts]
    lines += ["", f"📄 **Report:** `{report_rel}`"]
    return "\n".join(lines)


# --------------------------------------------------------------------------------------------
# Main flow
# --------------------------------------------------------------------------------------------

def rel_to(path: Path, base: Path) -> str:
    """`path` relative to `base` (POSIX style) when it lies inside it, else the absolute path."""
    try:
        return path.resolve().relative_to(base.resolve()).as_posix() or "."
    except ValueError:
        return str(path.resolve())


def build_audit_args(args: argparse.Namespace, target: Path, raw: Path, out_dir: Path,
                     guards_only: bool) -> list[str]:
    """agentsec runs with cwd=target, so every path here is target-relative where possible."""
    r = rel_to(raw, target)
    a = ["audit", ".", "--no-fail", "--format", "markdown",
         "--out", f"{r}/audit.md", "--sarif-out", f"{r}/audit.sarif",
         "--save-snapshot", f"{r}/snapshot.json", "--fail-on", args.fail_on]
    if guards_only:
        a.append("--guards-only")
    if getattr(args, "deterministic", False):
        a.append("--deterministic")
    if getattr(args, "network", None):
        a += ["--network", args.network]
    if getattr(args, "allow_repo_code", False):
        a.append("--allow-repo-code")
    for pat in getattr(args, "exclude", None) or []:
        a += ["--exclude", pat]
    for ing in getattr(args, "ingest", None) or []:
        a += ["--ingest", ing]
    if getattr(args, "changed_files_only", None):
        a += ["--changed-files-only", args.changed_files_only]
    # Never audit our own output folder.
    rel_out = rel_to(out_dir, target)
    if not Path(rel_out).is_absolute():
        a += ["--exclude", rel_out]
    baseline = getattr(args, "baseline", None)
    if baseline:
        a += ["--baseline", str(Path(baseline).resolve())]
    elif (out_dir / "agentsec-exceptions.json").is_file():
        a += ["--baseline", rel_to(out_dir / "agentsec-exceptions.json", target)]
    return a


def shell_quote(parts: list[str]) -> str:
    def q(p: str) -> str:
        return p if re.fullmatch(r"[A-Za-z0-9_./:=@%+-]+", p) else "'" + p.replace("'", "'\\''") + "'"
    return " ".join(q(p) for p in parts)


def run(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    if not target.is_dir():
        print(f"error: target is not a directory: {target}", file=sys.stderr)
        return 2
    if args.max_details < 1:
        print("error: --max-details must be >= 1", file=sys.stderr)
        return 2
    out_dir = (Path(args.out_dir) if Path(args.out_dir).is_absolute() else target / args.out_dir).resolve()
    started = now_local()
    stamp = started.strftime(STAMP_FORMAT)
    t0 = time.monotonic()

    binary = find_agentsec(args.agentsec)
    version = run_agentsec(binary, ["--version"], 60).stdout.strip().removeprefix("agentsec ") or "unknown"

    runs_dir = out_dir / "runs"
    raw = runs_dir / stamp
    n = 2
    while raw.exists():
        raw = runs_dir / f"{stamp}-{n}"
        n += 1
    raw.mkdir(parents=True)
    # agentsec's file walk honours nested .gitignore files. Ignoring runs/ keeps the raw JSON
    # artifacts out of later scans (ai-bom reads *.json) and out of git; reports stay committable.
    runs_ignore = runs_dir / ".gitignore"
    if not runs_ignore.exists():
        runs_ignore.write_text(
            "# Raw agentsec artifacts: local only, and hidden from agentsec's own scans.\n*\n",
            encoding="utf-8")

    is_ai = args.command == "ai-review"
    guards_only = True if is_ai else args.guards_only
    audit_args = build_audit_args(args, target, raw, out_dir, guards_only)
    r = rel_to(raw, target)
    audit_proc = run_agentsec(binary, audit_args, args.timeout, cwd=target)
    detect_text = run_agentsec(binary, ["detect", "."], 300, cwd=target).stdout
    (raw / "detect.txt").write_text(detect_text, encoding="utf-8")
    trifecta_text = run_agentsec(binary, ["trifecta", "."], 300, cwd=target).stdout
    (raw / "trifecta.md").write_text(trifecta_text, encoding="utf-8")
    run_agentsec(binary, ["ai-bom", ".", "--format", "json", "--out", f"{r}/ai-bom.json"], 300, cwd=target)
    if is_ai:
        run_agentsec(binary, ["ai-bom", ".", "--format", "cyclonedx", "--out", f"{r}/ai-bom.cdx.json"],
                     300, cwd=target)
    else:
        run_agentsec(binary, ["coverage", ".", "--format", "json", "--out", f"{r}/coverage.json"],
                     300, cwd=target)

    md_text = (raw / "audit.md").read_text(encoding="utf-8", errors="replace") \
        if (raw / "audit.md").is_file() else ""
    md_findings, trailer = parse_audit_markdown(md_text)
    trailer.gate_line = parse_gate_line(audit_proc.stdout)
    findings = merge_findings(load_json(raw / "snapshot.json"), md_findings,
                              sarif_rule_meta(load_json(raw / "audit.sarif")))
    if is_ai:
        findings = [f for f in findings if f.area == "AI / LLM"]
        assign_ids(findings)

    mode = scan_mode(args, guards_only)
    prev = None if is_ai else previous_run(runs_dir, raw.name, mode)
    delta = compute_delta(findings, load_json(prev / "snapshot.json")) if prev else None

    label = "AI Review" if is_ai else "Security Audit"
    report_path = unique_report_path(out_dir, stamp, label)
    mode_bits = ["guards only" if guards_only else "guards + installed scanners"]
    if getattr(args, "deterministic", False):
        mode_bits.append("deterministic")
    mode_bits.append(f"network {getattr(args, 'network', None) or 'tier0 (offline)'}")
    if getattr(args, "allow_repo_code", False):
        mode_bits.append("repo-code scanners on")

    ctx: dict[str, Any] = {
        "target": target, "started": started, "agentsec_version": version,
        "findings": findings, "trailer": trailer, "detect": parse_detect(detect_text),
        "trifecta": parse_trifecta(trifecta_text) if trifecta_text.strip() else None,
        "ai_bom": load_json(raw / "ai-bom.json"),
        "coverage": None if is_ai else load_json(raw / "coverage.json"),
        "delta": delta, "prev_stamp": prev.name if prev else "",
        "fail_on": args.fail_on, "guards_only": guards_only,
        "allow_repo_code": getattr(args, "allow_repo_code", False),
        "report_path": report_path, "max_details": args.max_details,
        "raw_rel": link_path(raw, report_path.parent),
        "mode_label": ", ".join(mode_bits),
        "audit_cmd": shell_quote(["agentsec", *audit_args]),
        "target_display": target.name if not Path(rel_to(report_path, target)).is_absolute() else str(target),
        "duration": time.monotonic() - t0,
    }
    try:
        ctx["report_display"] = report_path.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        ctx["report_display"] = str(report_path)

    report_path.write_text(render_ai_review(ctx) if is_ai else render_report(ctx), encoding="utf-8")

    counts = severity_counts(findings)
    summary = {
        "kind": label, "target": target.name, "stamp": raw.name, "mode": mode,
        "generated_at": started.isoformat(timespec="seconds"),
        "agentsec_version": version, "report": rel_to(report_path, target), "run_dir": rel_to(raw, target),
        "fail_on": args.fail_on, "gate_failed": gate_failed(counts, args.fail_on),
        "agentsec_gate_line": trailer.gate_line, "counts": counts,
        "features": ctx["detect"].get("features", []),
        "trifecta_active": bool(ctx["trifecta"] and ctx["trifecta"]["active"]),
        "scanners_not_installed": trailer.scanners_not_installed,
        "scanners_offline": trailer.scanners_offline,
        "delta": None if delta is None else {
            "previous": ctx["prev_stamp"],
            "new": [f.id for f in delta["new"]],
            "fixed": [{k: r.get(k) for k in ("check_id", "severity", "title", "location")}
                      for r in delta["fixed"]],
        },
        "findings": [dict(asdict(f), path=f.path, line=f.line) for f in findings],
    }
    (raw / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    latest_key = "ai_review" if is_ai else "audit"
    latest_path = out_dir / "latest.json"
    latest = load_json(latest_path) or {}
    latest[latest_key] = {"report": rel_to(report_path, target),
                          "summary": rel_to(raw / "summary.json", target),
                          "stamp": raw.name}
    latest_path.write_text(json.dumps(latest, indent=2), encoding="utf-8")

    if is_ai:
        live = [f for f in findings if not f.historical]
        tri = ctx["trifecta"]
        print(f"## 🤖 AI Review — {target.name}\n")
        if tri:
            print(f"- Lethal trifecta: {'⚠️ **active**' if tri['active'] else 'not active'} "
                  f"({sum(1 for leg in tri['legs'] if leg['present'])}/3 legs)")
        print(f"- AI-layer findings: {len(live)} (" + ", ".join(
            f"{counts[s]} {s}" for s in SEVERITIES if counts[s]) + ")" if live else "- AI-layer findings: none")
        print(f"\n📄 **Report:** `{ctx['report_display']}`")
    else:
        print(render_screen(ctx, color=args.color))
    if args.gate and summary["gate_failed"]:
        return 1
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command")

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("target", nargs="?", default=".", help="Repo to audit (default: .)")
        sp.add_argument("--out-dir", default=".security",
                        help="Report folder, relative to the target unless absolute (default: .security)")
        sp.add_argument("--fail-on", choices=SEVERITIES, default="high",
                        help="Severity that fails the gate (default: high)")
        sp.add_argument("--gate", action="store_true", help="Exit 1 when the gate fails (for CI/hooks)")
        sp.add_argument("--agentsec", help="Path to the agentsec executable (default: PATH or AGENTSEC_BIN)")
        sp.add_argument("--timeout", type=int, default=1800, help="Seconds allowed for the audit run")
        sp.add_argument("--max-details", type=int, default=MAX_DETAILS_DEFAULT,
                        help=f"Cap on per-finding detail blocks in the report (default: {MAX_DETAILS_DEFAULT})")
        sp.add_argument("--baseline", help="Exception registry (default: <out-dir>/agentsec-exceptions.json if present)")
        sp.add_argument("--exclude", action="append", help="Path pattern to drop (repeatable)")
        sp.add_argument("--color", action="store_true", help="ANSI-coloured terminal summary instead of markdown")

    a = sub.add_parser("audit", help="Full security audit report (default)")
    common(a)
    a.add_argument("--guards-only", action="store_true", help="Static guards only; skip external scanners")
    a.add_argument("--deterministic", action="store_true", help="Reproducible: no live-advisory scanners")
    a.add_argument("--network", choices=("tier0", "tier1", "tier2"), help="Network-egress tier (default tier0)")
    a.add_argument("--allow-repo-code", action="store_true",
                   help="Also run eslint/react-doctor, which execute the repo's own code")
    a.add_argument("--ingest", action="append", help="Merge an external report KIND=PATH (repeatable)")
    a.add_argument("--changed-files-only", metavar="REF", help="Only findings in files changed since REF")

    r = sub.add_parser("ai-review", help="AI/LLM layer review report")
    common(r)

    argv = list(argv)
    if not argv or argv[0] not in ("audit", "ai-review", "-h", "--help"):
        argv.insert(0, "audit")
    ns = p.parse_args(argv)
    if ns.timeout < 1:
        p.error("--timeout must be >= 1")
    return ns


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        return run(args)
    except AgentsecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
