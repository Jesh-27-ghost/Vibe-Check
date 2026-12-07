"""Tests for Smart Code Hygiene & Idiomatic Library Advisor (`code_hygiene`)."""

import io
import tempfile
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.schemas.finding import Finding, FindingLocation
from backend.app.schemas.scan import ScanCoverage, ScanResponse
from backend.comparison.comparator import ScanComparator
from backend.remediation.generator import PromptSynthesizer
from backend.scanners.engine import ScannerEngine

client = TestClient(app)


def _zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_code_hygiene_detects_hand_rolled_auth_sanitize_validation_and_complexity():
    messy_py = """
import hashlib
import random

def hash_user_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def make_reset_token() -> str:
    chars = "abcdef0123456789"
    return "".join(random.choice(chars) for _ in range(16))

def sanitize_html_text(raw: str) -> str:
    return raw.replace("<", "&lt;").replace(">", "&gt;")

def validate_payload(payload: dict) -> bool:
    if not isinstance(payload.get("name"), str):
        return False
    if not isinstance(payload.get("email"), str):
        return False
    if not isinstance(payload.get("age"), int):
        return False
    if "role" not in payload:
        return False
    return True

def tangled_dispatcher(kind: str) -> str:
    if kind == "a":
        return "1"
    elif kind == "b":
        return "2"
    elif kind == "c":
        return "3"
    elif kind == "d":
        return "4"
    elif kind == "e":
        return "5"
    return "0"
"""
    engine = ScannerEngine()
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        (tmp_path / "messy.py").write_text(messy_py, encoding="utf-8")
        findings, coverage, _ = engine.scan_workspace(tmp_path)

    hygiene = [f for f in findings if f.category == "code_hygiene"]
    rule_ids = {f.rule_id for f in hygiene}

    assert "VIBE-HYG-AUTH" in rule_ids
    assert "VIBE-HYG-SANITIZE" in rule_ids
    assert "VIBE-HYG-VALIDATION" in rule_ids
    assert "VIBE-HYG-COMPLEXITY" in rule_ids
    assert coverage.files_scanned == 1

    for item in hygiene:
        assert item.severity in ("low", "info")
        assert item.confidence in ("high", "medium", "low")
        assert item.location.file_path == "messy.py"
        assert item.location.line_start is not None and item.location.line_start >= 1
        assert item.impact.strip()
        assert item.recommendation.strip()
        assert item.id.startswith("find-")


def test_code_hygiene_rescan_diff_compatibility():
    messy_v1 = """
import hashlib

def hash_user_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()

def sanitize_html_text(raw: str) -> str:
    return raw.replace("<", "&lt;").replace(">", "&gt;")
"""
    cleaned_v2 = """
import html
from passlib.hash import argon2

def hash_user_password(password: str) -> str:
    return argon2.hash(password)

def sanitize_html_text(raw: str) -> str:
    return html.escape(raw, quote=True)
"""
    engine = ScannerEngine()
    with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
        (Path(tmp1) / "helpers.py").write_text(messy_v1, encoding="utf-8")
        (Path(tmp2) / "helpers.py").write_text(cleaned_v2, encoding="utf-8")

        f1, cov1, _ = engine.scan_workspace(Path(tmp1))
        f2, cov2, _ = engine.scan_workspace(Path(tmp2))

    assert len([f for f in f1 if f.category == "code_hygiene"]) == 2
    assert len(f2) == 0

    scan1 = ScanResponse(scan_id="scan_hyg_1", project="messy-app", status="completed", coverage=cov1, findings=f1)
    scan2 = ScanResponse(scan_id="scan_hyg_2", project="messy-app", status="completed", coverage=cov2, findings=f2)

    diff = ScanComparator().compare(scan1, scan2)
    assert diff.summary.resolved_count == len(f1)
    assert diff.summary.resolved_count >= 2
    assert diff.summary.still_present_count == 0
    assert diff.summary.new_count == 0


def test_repair_prompt_groups_code_hygiene_separately_within_budget():
    sec_finding = Finding(
        id="find-sec-1",
        rule_id="VIBE-INJ-SHELL",
        category="injection",
        title="Shell Injection",
        severity="critical",
        confidence="high",
        location=FindingLocation(file_path="app.py", line_start=10, snippet="subprocess.run(cmd, shell=True)"),
        evidence="shell=True used",
        impact="Arbitrary command execution.",
        recommendation="Use shell=False.",
    )
    hygiene_finding = Finding(
        id="find-hyg-1",
        rule_id="VIBE-HYG-SANITIZE",
        category="code_hygiene",
        title="Hand-Rolled String Replacement Sanitizer Instead of Standard Escaper",
        severity="info",
        confidence="high",
        location=FindingLocation(
            file_path="utils.py",
            line_start=4,
            snippet='return raw.replace("<", "&lt;").replace(">", "&gt;")',
        ),
        evidence="Chained manual HTML .replace() sanitization.",
        impact="Chained .replace() calls duplicate stdlib escaping.",
        recommendation="Use Python's built-in `html.escape(value, quote=True)`.",
    )

    cov = ScanCoverage(files_scanned=2, total_lines=40, rules_evaluated=23)
    prompt = PromptSynthesizer().build_prompt("demo-proj", [sec_finding, hygiene_finding], coverage=cov)

    assert len(prompt.encode("utf-8")) <= 32 * 1024
    assert "## 2. Target Vulnerabilities to Remediate" in prompt
    assert "## 3. Code Hygiene & Library Refactoring (Optional)" in prompt
    assert "<untrusted_hygiene_data>" in prompt
    assert "**Why Messy / Bloat**:" in prompt
    assert "**Recommended Library / Pattern**:" in prompt


def test_api_smoke_messy_sample_returns_code_hygiene_findings():
    zbytes = _zip_bytes(
        {
            "src/auth_helper.js": (
                "function makeToken() {\n"
                "  let out = '';\n"
                "  for (let i = 0; i < 16; i++) out += Math.random().toString(36)[2];\n"
                "  return out;\n"
                "}\n"
            )
        }
    )
    resp = client.post("/api/v1/scans", files={"file": ("messy.zip", zbytes, "application/zip")})
    assert resp.status_code == 201
    data = resp.json()
    hygiene = [f for f in data["findings"] if f["category"] == "code_hygiene"]
    assert len(hygiene) >= 1
    assert hygiene[0]["severity"] in ("low", "info")
