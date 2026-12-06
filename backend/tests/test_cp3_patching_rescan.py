"""CP-3 verification tests: real code patching, auto-rescan, rollback, and patched ZIP download."""

import io
from pathlib import Path
import zipfile
from fastapi.testclient import TestClient
import pytest

from backend.app.intake.exceptions import SecurityViolationError
from backend.app.main import app
from backend.app.schemas.finding import Finding, FindingLocation
from backend.remediation.patcher import apply_findings_to_sandbox

client = TestClient(app)


def test_cp3_apply_fixes_auto_rescan_and_download_zip():
    """Applying fixes on vulnerable sample patches files, rescans, reduces findings, and returns valid ZIP."""
    scan_resp = client.post("/api/v1/samples/vulnerable/analyze")
    assert scan_resp.status_code == 201
    scan_data = scan_resp.json()
    scan_id = scan_data["scan_id"]
    before_count = len(scan_data["findings"])
    assert before_count > 0

    prop_resp = client.get(f"/api/v1/scans/{scan_id}/remediation/proposals")
    assert prop_resp.status_code == 200
    proposals = prop_resp.json()["proposals"]
    assert len(proposals) == before_count
    assert any(p["patchable"] and p["diff_preview"] for p in proposals)

    approved_ids = [p["proposal_id"] for p in proposals]
    apply_resp = client.post(
        f"/api/v1/scans/{scan_id}/remediation/apply-fixes",
        json={"approved_proposal_ids": approved_ids, "confirm_approval": True},
    )
    assert apply_resp.status_code == 200
    apply_data = apply_resp.json()

    assert apply_data["before_count"] == before_count
    assert apply_data["after_count"] is not None
    assert apply_data["after_count"] < before_count
    assert apply_data["resolved_count"] > 0
    assert apply_data["rescan_scan_id"] is not None
    assert len(apply_data["applied_diffs"]) > 0
    assert apply_data["download_url"]

    dl_resp = client.get(apply_data["download_url"])
    assert dl_resp.status_code == 200
    assert dl_resp.headers["content-type"] == "application/zip"

    zf = zipfile.ZipFile(io.BytesIO(dl_resp.content))
    names = zf.namelist()
    assert "server.py" in names
    patched_server = zf.read("server.py").decode("utf-8")
    assert "verify=True" in patched_server
    assert "debug=False" in patched_server
    assert "shell=False" in patched_server


def test_cp3_blocks_out_of_bounds_patch_path(tmp_path: Path):
    """apply_findings_to_sandbox rejects any path escaping the sandbox workspace."""
    outside = tmp_path.parent / "outside_secret.py"
    outside.write_text("debug=True\n", encoding="utf-8")
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()

    bad_finding = Finding(
        id="f-oob",
        rule_id="VIBE-DEBUG-MODE",
        category="insecure-config",
        title="Debug mode",
        severity="medium",
        confidence="high",
        location=FindingLocation(file_path="../outside_secret.py", line_start=1, line_end=1, snippet="debug=True"),
        evidence="debug=True",
        impact="Info leak",
        recommendation="Set debug=False",
    )
    with pytest.raises(SecurityViolationError):
        apply_findings_to_sandbox(sandbox, [bad_finding])
    assert outside.read_text(encoding="utf-8") == "debug=True\n"


def test_cp3_download_missing_returns_404():
    """Requesting download for a scan without applied patches returns 404."""
    scan_resp = client.post("/api/v1/samples/corrected/analyze")
    assert scan_resp.status_code == 201
    scan_id = scan_resp.json()["scan_id"]
    dl_resp = client.get(f"/api/v1/scans/{scan_id}/remediation/download")
    assert dl_resp.status_code == 404
