"""Tests for plain-English remediation explanations, rule-definition patch safeguard, and fix report UI."""

import io
from pathlib import Path
import zipfile
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.schemas.finding import Finding, FindingLocation
from backend.remediation.explanations import get_plain_explanation
from backend.remediation.patcher import (
    apply_findings_to_sandbox,
    generate_finding_diff_preview,
    generate_patch_for_text,
)
from backend.scanners.rules import get_default_rules


client = TestClient(app)


def _make_zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_all_default_rules_have_plain_english_explanations():
    for rule in get_default_rules():
        finding = Finding(
            id=f"f_{rule.rule_id}",
            rule_id=rule.rule_id,
            title=rule.title,
            severity=rule.severity,
            confidence="high",
            category=rule.category,
            location=FindingLocation(file_path="app.py", line_start=1, snippet="x = 1"),
            evidence="x = 1",
            impact="Security impact",
            recommendation="Fix it",
        )
        expl = get_plain_explanation(finding, patched=True)
        assert expl["plain_what_was_wrong"]
        assert expl["plain_why_it_matters"]
        assert expl["plain_how_we_fixed_it"]


def test_scanner_rules_directory_excluded_from_auto_patching(tmp_path: Path):
    rule_rel = "backend/scanners/rules/config.py"
    rule_src = 'description = "Example verify=False in rule metadata"\n'
    finding = Finding(
        id="f_rule_meta",
        rule_id="VIBE-CFG-TLS",
        title="Disabled TLS",
        severity="high",
        confidence="high",
        category="config",
        location=FindingLocation(file_path=rule_rel, line_start=1, snippet=rule_src.strip()),
        evidence=rule_src.strip(),
        impact="TLS verification disabled",
        recommendation="Set verify=True",
    )

    new_text, diff, changed = generate_patch_for_text(rule_rel, rule_src, [finding])
    assert changed is False
    assert diff == ""
    assert new_text == rule_src

    preview_diff, patchable = generate_finding_diff_preview(finding)
    assert preview_diff is None
    assert patchable is False

    target = tmp_path / rule_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(rule_src, encoding="utf-8")
    applied_count, applied_diffs = apply_findings_to_sandbox(tmp_path, [finding])
    assert applied_count == 0
    assert applied_diffs == []
    assert target.read_text(encoding="utf-8") == rule_src


def test_proposals_and_apply_fixes_return_structured_explanations_and_ui_elements():
    zip_bytes = _make_zip(
        {
            "server.py": (
                "import requests\n"
                "def fetch():\n"
                "    return requests.get('https://example.com', verify=False)\n"
            )
        }
    )
    scan_res = client.post("/api/v1/scans", files={"file": ("demo.zip", zip_bytes, "application/zip")})
    assert scan_res.status_code in (200, 201), scan_res.text
    scan_id = scan_res.json()["scan_id"]

    prop_res = client.get(f"/api/v1/scans/{scan_id}/remediation/proposals")
    assert prop_res.status_code == 200
    proposals = prop_res.json()["proposals"]
    assert len(proposals) >= 1
    first = proposals[0]
    assert first["plain_what_was_wrong"]
    assert first["plain_why_it_matters"]
    assert first["plain_how_we_fixed_it"]

    apply_res = client.post(
        f"/api/v1/scans/{scan_id}/remediation/apply-fixes",
        json={"approved_proposal_ids": [first["proposal_id"]], "confirm_approval": True},
    )
    assert apply_res.status_code == 200, apply_res.text
    data = apply_res.json()
    assert data["before_count"] >= 1
    assert data["after_count"] == 0
    assert data["resolved_count"] >= 1
    assert len(data["applied_fixes"]) == 1
    fx = data["applied_fixes"][0]
    assert fx["status"] == "fixed_verified"
    assert fx["plain_what_was_wrong"]
    assert fx["plain_why_it_matters"]
    assert fx["plain_how_we_fixed_it"]

    html = client.get("/").text
    assert 'id="applyBeforeCount"' in html
    assert 'id="applyAfterCount"' in html
    assert 'id="applyResolvedBadge"' in html


def test_llm_analyzer_discovers_findings_when_static_findings_empty(tmp_path: Path):
    from unittest.mock import patch
    from backend.app.schemas.llm import LLMConfig
    from backend.scanners.llm_analyzer import LLMAnalyzer

    app_file = tmp_path / "src" / "proxy.py"
    app_file.parent.mkdir(parents=True, exist_ok=True)
    app_file.write_text("def forward(url):\n    return fetch(url)\n", encoding="utf-8")

    mock_response = (
        '{"findings": ['
        '{"file_path": "src/proxy.py", "line_start": 2, "severity": "high", '
        '"category": "ssrf", "title": "Unvalidated URL forwarding (SSRF)", '
        '"snippet": "return fetch(url)", '
        '"impact": "Attackers can make the server fetch internal metadata endpoints.", '
        '"recommendation": "Validate target host against an explicit allowlist."},'
        '{"file_path": "../../etc/passwd", "line_start": 1, "severity": "critical", '
        '"category": "other", "title": "Traversal attempt", "snippet": "root:x:0", '
        '"impact": "x", "recommendation": "y"}'
        '], "notes": []}'
    )

    analyzer = LLMAnalyzer()
    cfg = LLMConfig(provider="gemini", model="gemini-2.5-flash", api_key="test-key-123456")
    with patch.object(LLMAnalyzer, "_call_provider", return_value=mock_response):
        result_findings, note = analyzer.analyze_workspace([], tmp_path, cfg)

    assert len(result_findings) == 1
    assert result_findings[0].rule_id == "VIBE-AI-REVIEW"
    assert result_findings[0].location.file_path == "src/proxy.py"
    assert result_findings[0].location.line_start == 2
    assert "discovered 1 AI finding(s)" in note


def test_github_intake_falls_back_to_https_zipball_when_git_missing(tmp_path: Path):
    from unittest.mock import MagicMock, patch
    from backend.app.intake.github import GitHubIntake

    zip_bytes = _make_zip({"owner-repo-123/app.py": "print('hello')\n"})
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.content = zip_bytes
    mock_resp.url = MagicMock()
    mock_resp.url.host = "codeload.github.com"

    intake = GitHubIntake()
    dest = tmp_path / "repo_dest"
    dest.mkdir()
    with patch("subprocess.run", side_effect=FileNotFoundError("git not found")), patch(
        "httpx.Client.get", return_value=mock_resp
    ):
        proj, manifest = intake.clone_and_manifest("https://github.com/owner/repo", dest)

    assert proj == "owner-repo"
    assert len(manifest.files) == 1
    assert manifest.files[0].relative_path.endswith("app.py")
