"""Tests for skills/agentsec-audit/scripts/agentsec_audit.py.

Run: python -m unittest discover -s tests -v

The offline tests replay captured agentsec 0.24.0 output from tests/fixtures/sample, so they need
no agentsec install. The integration test at the bottom runs the real CLI against
tests/fixtures/vulnerable-app and is skipped when agentsec is not on PATH.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "agentsec-audit" / "scripts" / "agentsec_audit.py"
FIXTURES = ROOT / "tests" / "fixtures" / "sample"
VULN_APP = ROOT / "tests" / "fixtures" / "vulnerable-app"

spec = importlib.util.spec_from_file_location("agentsec_audit", SCRIPT)
assert spec and spec.loader
aa = importlib.util.module_from_spec(spec)
sys.modules["agentsec_audit"] = aa
spec.loader.exec_module(aa)


def fixture_text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class FakeAgentsec:
    """Stands in for run_agentsec: copies fixture files to the --out paths agentsec would write."""

    def __init__(self, snapshot: dict | None = None) -> None:
        self.calls: list[list[str]] = []
        self.snapshot = snapshot

    def __call__(self, binary, args, timeout, cwd=None, allow_codes=(0,)):
        self.calls.append(list(args))
        cwd = Path(cwd) if cwd else Path.cwd()
        out = ""

        def write(flag: str, fixture: str, content: str | None = None) -> None:
            if flag in args:
                dest = cwd / args[args.index(flag) + 1]
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content if content is not None else fixture_text(fixture), encoding="utf-8")

        cmd = args[0]
        if cmd == "--version":
            out = "agentsec 0.24.0\n"
        elif cmd == "audit":
            write("--out", "audit.md")
            write("--sarif-out", "audit.sarif")
            snap = json.dumps(self.snapshot) if self.snapshot is not None else None
            write("--save-snapshot", "snapshot.json", snap)
            out = "agentsec: 1 critical, 6 high, 7 medium, 1 low — FAIL [--no-fail: exit 0] (gate ≥high)\n"
        elif cmd == "detect":
            out = fixture_text("detect.txt")
        elif cmd == "trifecta":
            out = fixture_text("trifecta.md")
        elif cmd == "ai-bom":
            write("--out", "ai-bom.json")
        elif cmd == "coverage":
            write("--out", "coverage.json")
        return subprocess.CompletedProcess([binary, *args], 0, stdout=out, stderr="")


class ParseTests(unittest.TestCase):
    def test_markdown_findings_carry_fix_and_tags(self) -> None:
        findings, trailer = aa.parse_audit_markdown(fixture_text("audit.md"))
        snapshot = json.loads(fixture_text("snapshot.json"))
        self.assertEqual(len(findings), len(snapshot["findings"]))
        cmd = next(f for f in findings if f["check_id"] == "command-injection")
        self.assertEqual(cmd["severity"], "critical")
        self.assertEqual(cmd["location"], "app/main.py:13")
        self.assertIn("OWASP:A03", cmd["tags"])
        self.assertTrue(cmd["fix"].startswith("Use array-form exec"))
        self.assertTrue(cmd["message"])
        self.assertEqual(trailer.scanners_not_installed, ["bandit", "gitleaks", "semgrep"])
        self.assertIn("pip-audit", trailer.scanners_offline)
        self.assertGreater(trailer.checks_run, 100)
        self.assertTrue(trailer.registry.startswith("v0.24.0"))

    def test_finding_without_location(self) -> None:
        line = "- 🟠 **MEDIUM** [guardrail-architecture] — LLM app has no guardrail  _[OWASP-LLM:LLM01]_"
        findings, _ = aa.parse_audit_markdown(line + "\n  - why\n  - _Fix:_ add one\n")
        self.assertEqual(findings[0]["location"], "")
        self.assertEqual(findings[0]["fix"], "add one")

    def test_detect_and_trifecta(self) -> None:
        det = aa.parse_detect(fixture_text("detect.txt"))
        self.assertIn("llm", det["features"])
        tri = aa.parse_trifecta(fixture_text("trifecta.md"))
        self.assertFalse(tri["active"])
        self.assertEqual(len(tri["legs"]), 3)
        self.assertTrue(tri["mitigations"])

    def test_gate_line(self) -> None:
        self.assertIn("FAIL", aa.parse_gate_line("noise\nagentsec: 1 high — FAIL (gate ≥high)\n"))
        self.assertEqual(aa.parse_gate_line("nothing here"), "")


class MergeTests(unittest.TestCase):
    def merged(self) -> list:
        md, _ = aa.parse_audit_markdown(fixture_text("audit.md"))
        return aa.merge_findings(json.loads(fixture_text("snapshot.json")), md,
                                 aa.sarif_rule_meta(json.loads(fixture_text("audit.sarif"))))

    def test_every_finding_gets_fix_and_unique_id(self) -> None:
        merged = self.merged()
        self.assertTrue(all(f.fix for f in merged))
        ids = [f.id for f in merged]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(merged[0].id, "C-01")
        ranks = [aa.SEV_RANK[f.severity] for f in merged]
        self.assertEqual(ranks, sorted(ranks))

    def test_supply_chain_is_not_filed_under_ai(self) -> None:
        self.assertEqual(aa.classify_area("python-supply-chain", ["OWASP-LLM:LLM03"]), "Supply chain")
        self.assertEqual(aa.classify_area("llm-output-to-sink", ["OWASP-LLM:LLM05"]), "AI / LLM")
        self.assertEqual(aa.classify_area("cors-wildcard", ["OWASP:A05"]), "Application")

    def test_delta(self) -> None:
        merged = self.merged()
        prev = json.loads(fixture_text("snapshot.json"))
        gone = prev["findings"].pop(0)
        prev["findings"].append({"fingerprint": "deadbeef", "check_id": "old", "severity": "high",
                                 "title": "Old issue", "location": "x.py:1"})
        delta = aa.compute_delta(merged, prev)
        self.assertEqual([f.fingerprint for f in delta["new"]], [gone["fingerprint"]])
        self.assertEqual([r["title"] for r in delta["fixed"]], ["Old issue"])

    def test_gate(self) -> None:
        counts = {"critical": 0, "high": 0, "medium": 2, "low": 0, "info": 0}
        self.assertFalse(aa.gate_failed(counts, "high"))
        self.assertTrue(aa.gate_failed(counts, "medium"))

    def test_cell_escapes_pipes_and_newlines(self) -> None:
        self.assertEqual(aa.cell("a|b\nc"), "a\\|b c")

    def test_prose_escapes_html_outside_code_spans_only(self) -> None:
        self.assertEqual(aa.prose("max_tokens=<N> and `return <x>` <b>"),
                         "max_tokens=&lt;N> and `return <x>` &lt;b>")


class EndToEndTests(unittest.TestCase):
    def run_script(self, target: Path, *extra: str, snapshot: dict | None = None) -> tuple[int, str, FakeAgentsec]:
        fake = FakeAgentsec(snapshot)
        buf = io.StringIO()
        with mock.patch.object(aa, "run_agentsec", fake), \
                mock.patch.object(aa, "find_agentsec", lambda explicit: "agentsec"), \
                contextlib.redirect_stdout(buf):
            code = aa.main([str(target), *extra])
        return code, buf.getvalue(), fake

    def test_report_name_contents_and_screen_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            target.mkdir()
            code, screen, fake = self.run_script(target)
            self.assertEqual(code, 0)
            reports = sorted((target / ".security").glob("*-Security Audit.md"))
            self.assertEqual(len(reports), 1)
            self.assertRegex(reports[0].name, r"^\d{8}-\d{4}-Security Audit\.md$")
            text = reports[0].read_text(encoding="utf-8")
            for heading in ("## Summary", "## Fix these first", "## Findings", "## AI / LLM layer",
                            "## Checklist coverage", "## Scanner coverage", "## Analyst review"):
                self.assertIn(heading, text)
            self.assertIn(aa.ANALYST_MARKER, text)
            self.assertIn("#### C-01", text)
            self.assertNotIn(str(Path(tmp)), text, "report must not leak absolute paths")
            self.assertIn("Security Audit — repo", screen)
            self.assertIn("Fix these first", screen)
            self.assertIn(".security/", screen.replace("\\", "/"))

            audit_call = next(c for c in fake.calls if c[0] == "audit")
            self.assertEqual(audit_call[1], ".")
            self.assertIn("--no-fail", audit_call)
            self.assertEqual(audit_call[audit_call.index("--exclude") + 1], ".security")

            latest = json.loads((target / ".security" / "latest.json").read_text(encoding="utf-8"))
            summary = json.loads((target / latest["audit"]["summary"]).read_text(encoding="utf-8"))
            self.assertEqual(summary["counts"]["critical"], 1)
            self.assertTrue(summary["gate_failed"])
            self.assertEqual((target / ".security" / "runs" / ".gitignore").read_text(encoding="utf-8").splitlines()[-1], "*")

    def test_second_run_shows_delta_and_does_not_clobber(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            self.run_script(target)
            snap = json.loads(fixture_text("snapshot.json"))
            snap["findings"] = snap["findings"][1:]  # the critical one is now fixed
            code, screen, _ = self.run_script(target, snapshot=snap)
            self.assertEqual(code, 0)
            self.assertIn("1 fixed", screen)
            self.assertEqual(len(list((target / ".security").glob("*Security Audit*.md"))), 2)

    def test_delta_ignores_runs_with_a_different_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            self.run_script(target, "--guards-only")
            _, screen, _ = self.run_script(target)
            self.assertNotIn("Since the previous audit", screen)

    def test_gate_flag_sets_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, _, _ = self.run_script(Path(tmp), "--gate")
            self.assertEqual(code, 1)

    def test_exceptions_file_in_out_dir_is_used_as_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            (target / ".security").mkdir()
            (target / ".security" / "agentsec-exceptions.json").write_text("{}", encoding="utf-8")
            _, _, fake = self.run_script(target)
            audit_call = next(c for c in fake.calls if c[0] == "audit")
            self.assertEqual(audit_call[audit_call.index("--baseline") + 1], ".security/agentsec-exceptions.json")

    def test_ai_review_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            fake = FakeAgentsec()
            buf = io.StringIO()
            with mock.patch.object(aa, "run_agentsec", fake), \
                    mock.patch.object(aa, "find_agentsec", lambda explicit: "agentsec"), \
                    contextlib.redirect_stdout(buf):
                code = aa.main(["ai-review", str(target)])
            self.assertEqual(code, 0)
            reports = list((target / ".security").glob("*-AI Review.md"))
            self.assertEqual(len(reports), 1)
            text = reports[0].read_text(encoding="utf-8")
            self.assertIn("### Lethal trifecta", text)
            self.assertIn("### AI bill of materials", text)
            self.assertNotIn("python-supply-chain", text)
            self.assertIn("--guards-only", next(c for c in fake.calls if c[0] == "audit"))

    def test_missing_target_and_bad_args(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(aa.main(["/definitely/not/here"]), 2)
            with self.assertRaises(SystemExit):
                aa.main([".", "--timeout", "0"])


@unittest.skipUnless(shutil.which("agentsec"), "agentsec CLI not installed")
class IntegrationTests(unittest.TestCase):
    def test_real_agentsec_against_vulnerable_app(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "vulnerable-app"
            shutil.copytree(VULN_APP, target)
            proc = subprocess.run([sys.executable, str(SCRIPT), str(target), "--guards-only"],
                                  capture_output=True, text=True, encoding="utf-8", timeout=900)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Fix these first", proc.stdout)
            reports = list((target / ".security").glob("*-Security Audit.md"))
            self.assertEqual(len(reports), 1)
            self.assertIn("command-injection", reports[0].read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
