"""CP-2 verification tests: hardened ZIP/GitHub intake, Python AST rules, and LLM analyzer."""

import io
from pathlib import Path
from unittest.mock import MagicMock, patch
import zipfile
from fastapi.testclient import TestClient
import pytest

from backend.app.intake.exceptions import ArchiveLimitError, InvalidArchiveError, SecurityViolationError
from backend.app.intake.github import GitHubIntake, validate_branch_name, validate_github_url
from backend.app.main import app
from backend.app.schemas.llm import LLMConfig
from backend.scanners.engine import ScannerEngine
from backend.scanners.llm_analyzer import LLMAnalyzer
from backend.scanners.rules.python_ast import (
    PythonASTCommandExecRule,
    PythonASTTaintSQLiRule,
    PythonASTUnsafeDeserRule,
)

client = TestClient(app)
REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def test_samples_vulnerable_vs_corrected_with_ast_rules():
    """(a) Vulnerable sample triggers findings including AST SQLi/CMDi; corrected sample has zero findings."""
    engine = ScannerEngine()
    vuln_findings, vuln_cov, _ = engine.scan_workspace(REPO_ROOT / "samples" / "vulnerable")
    clean_findings, clean_cov, _ = engine.scan_workspace(REPO_ROOT / "samples" / "corrected")

    vuln_rule_ids = {f.rule_id for f in vuln_findings}
    assert "VIBE-PY-AST-SQLI" in vuln_rule_ids
    assert "VIBE-PY-AST-CMDI" in vuln_rule_ids
    assert vuln_cov.files_scanned >= 3

    assert len(clean_findings) == 0
    assert clean_cov.files_scanned >= 3


def test_python_ast_rules_detect_taint_and_deserialization():
    """Python AST rules catch tainted SQLi, eval/exec, pickle, and unsafe yaml.load."""
    sqli_rule = PythonASTTaintSQLiRule()
    cmdi_rule = PythonASTCommandExecRule()
    deser_rule = PythonASTUnsafeDeserRule()

    code = """
import os, pickle, yaml
def handler(request, cursor):
    uid = request.args.get("id")
    q = "SELECT * FROM users WHERE id = " + uid
    cursor.execute(q)
    cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))
    os.system("ls " + uid)
    eval(uid)
    pickle.loads(b"abc")
    yaml.load("a: 1")
    yaml.load("a: 1", Loader=yaml.SafeLoader)
"""
    sqli_matches = sqli_rule.scan_file("app.py", code)
    assert len(sqli_matches) == 1
    assert sqli_matches[0].line_start == 6

    cmdi_matches = cmdi_rule.scan_file("app.py", code)
    assert len(cmdi_matches) == 2

    deser_matches = deser_rule.scan_file("app.py", code)
    assert len(deser_matches) == 2


def test_zip_path_traversal_and_oversized_rejection():
    """(b) Archive zip-slip and oversized archive uploads are rejected cleanly."""
    # Zip-slip traversal
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../evil.py", "print('pwn')")
    resp = client.post(
        "/api/v1/scans",
        files={"file": ("evil.zip", buf.getvalue(), "application/zip")},
    )
    assert resp.status_code == 400

    # Oversized archive (non-zip / bomb entry count)
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w") as zf:
        for i in range(505):
            zf.writestr(f"f_{i}.txt", "x")
    resp_bomb = client.post(
        "/api/v1/scans",
        files={"file": ("bomb.zip", bomb_buf.getvalue(), "application/zip")},
    )
    assert resp_bomb.status_code == 413


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "http://github.com/org/repo",
        "ssh://git@github.com/org/repo.git",
        "git://github.com/org/repo.git",
        "ext::sh -c id% ",
        "https://user:pass@github.com/org/repo",
        "https://127.0.0.1/org/repo",
        "https://localhost/org/repo",
        "https://evil.com/org/repo",
        "--upload-pack=id",
        "https://github.com/org/repo?token=abc",
        "https://github.com/../etc/passwd",
    ],
)
def test_unsafe_github_urls_rejected(bad_url: str):
    """(c) Unsafe GitHub URLs and argument injection attempts are blocked."""
    with pytest.raises((SecurityViolationError, InvalidArchiveError)):
        validate_github_url(bad_url)

    resp = client.post("/api/v1/scans/github", json={"repo_url": bad_url})
    assert resp.status_code in (400, 413, 415)


def test_unsafe_branch_names_rejected():
    """Branch names with leading dashes or git ref injection tokens are rejected."""
    for bad_branch in ["--orphan", "../main", "feat..bar", "main;id", "feat@{0}"]:
        with pytest.raises(SecurityViolationError):
            validate_branch_name(bad_branch)
    assert validate_branch_name("main") == "main"
    assert validate_branch_name("feature/hardening-1") == "feature/hardening-1"


def test_github_intake_clone_uses_shell_false_and_strips_git(tmp_path: Path):
    """Mocked git clone verifies shell=False, --depth 1, -- separator, and .git cleanup."""
    def fake_run(cmd, **kwargs):
        assert kwargs.get("shell") is False
        assert "--depth" in cmd
        assert "--" in cmd
        dest = Path(cmd[-1])
        (dest / ".git").mkdir(parents=True, exist_ok=True)
        (dest / ".git" / "config").write_text("secret", encoding="utf-8")
        (dest / "app.py").write_text("print('hello')\n", encoding="utf-8")
        proc = MagicMock()
        proc.returncode = 0
        proc.stderr = ""
        return proc

    intake = GitHubIntake()
    with patch("backend.app.intake.github.subprocess.run", side_effect=fake_run):
        project_name, manifest = intake.clone_and_manifest(
            "https://github.com/gkjcodes/VibeCheck",
            tmp_path,
            branch="main",
        )

    assert project_name == "gkjcodes-VibeCheck"
    assert not (tmp_path / ".git").exists()
    assert manifest.total_files == 1
    assert manifest.files[0].relative_path == "app.py"


def test_llm_analyzer_offline_and_mocked_live_scrubber():
    """(d) Scan and LLM test work in offline mode and live mode without leaking API keys."""
    analyzer = LLMAnalyzer()

    # Offline fallback when no key is set for Gemini
    res_offline = analyzer.test_connection(LLMConfig(provider="gemini", model="gemini-2.5-flash", api_key=""))
    assert res_offline.ok is True
    assert res_offline.mode == "offline"

    # API test endpoint works
    api_test = client.post("/api/v1/llm/test", json={"provider": "offline"})
    assert api_test.status_code == 200
    assert api_test.json()["mode"] == "offline"

    # Error path scrubs API key
    fake_secret = "sk-test-super-secret-value-9999"
    with patch("backend.scanners.llm_analyzer.httpx.Client.post", side_effect=RuntimeError(f"Auth failed for {fake_secret}")):
        res_err = analyzer.test_connection(LLMConfig(provider="openai", model="gpt-4o-mini", api_key=fake_secret))
    assert res_err.ok is False
    assert fake_secret not in res_err.message

    # Scan with sample + offline fallback completes cleanly
    sample_resp = client.post("/api/v1/samples/vulnerable/analyze")
    assert sample_resp.status_code == 201
    data = sample_resp.json()
    assert len(data["findings"]) > 0


def test_zip_scan_with_live_gemini_headers_and_model_normalization():
    """Uploading a ZIP with Gemini LLM headers succeeds and normalizes model='gemini'."""
    _, model_norm, mode = LLMAnalyzer().resolve_effective_mode(
        LLMConfig(provider="gemini", model="gemini", api_key="fake-key-1234")
    )
    assert model_norm == "gemini-2.5-flash"
    assert mode == "live"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("server.py", "debug=True\n")

    with patch("backend.scanners.llm_analyzer.LLMAnalyzer._call_provider", return_value='{"notes": []}'):
        resp = client.post(
            "/api/v1/scans",
            files={"file": ("app.zip", buf.getvalue(), "application/zip")},
            headers={
                "X-VibeCheck-LLM-Provider": "gemini",
                "X-VibeCheck-LLM-Model": "gemini",
                "X-VibeCheck-LLM-Key": "fake-key-1234",
            },
        )
    assert resp.status_code == 201
    assert any("gemini-2.5-flash" in lim for lim in resp.json()["limitations"])
