"""API router definition for VibeCheck endpoints."""

import hashlib
import hmac
import io
import os
from pathlib import Path
import secrets
from typing import Any, Dict, List, Optional
import uuid
import zipfile
from fastapi import APIRouter, File, Header, HTTPException, Response, UploadFile, status
from pydantic import BaseModel, Field

from backend.app.intake.config import DEFAULT_WORKSPACE_BASE
from backend.app.intake.exceptions import IntakeError, SecurityViolationError
from backend.app.intake.service import IntakeService
from backend.app.schemas.comparison import (
    CompareRequest,
    ComparisonResult,
)
from backend.app.schemas.llm import (
    GitHubScanRequest,
    LLMConfig,
    LLMTestResponse,
)
from backend.app.schemas.remediation import (
    RemediationApplyRequest,
    RemediationApplyResponse,
    RemediationProposal,
    RemediationReviewResponse,
)
from backend.app.schemas.scan import ScanResponse
from backend.comparison.service import ComparisonService
from backend.remediation.explanations import get_plain_explanation
from backend.remediation.generator import RemediationError, RemediationService
from backend.remediation.patcher import (
    apply_findings_to_sandbox,
    extract_snapshot_to_sandbox,
    generate_finding_diff_preview,
    get_snapshot_bytes,
    save_workspace_snapshot,
)
from backend.scanners.engine import ScannerEngine
from backend.scanners.llm_analyzer import LLMAnalyzer

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
ALLOWED_SAMPLES = ("vulnerable", "corrected")

api_router = APIRouter()
intake_service = IntakeService()
scanner_engine = ScannerEngine()
remediation_service = RemediationService()
comparison_service = ComparisonService()
llm_analyzer = LLMAnalyzer()

# Lightweight in-memory session store for UI auth & guest demo mode
_AUTH_USERS: Dict[str, Dict[str, str]] = {}
_AUTH_SESSIONS: Dict[str, Dict[str, str]] = {}


class AuthCredentialsRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=160)
    password: str = Field(..., min_length=6, max_length=128)
    name: Optional[str] = Field(default=None, max_length=80)


def _hash_password(password: str, salt: Optional[str] = None) -> str:
    salt_hex = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100_000).hex()
    return f"{salt_hex}${digest}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, expected = stored.split("$", 1)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100_000).hex()
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _user_profile(name: str, email: str, mode: str) -> Dict[str, str]:
    clean_name = (name or "Security Engineer").strip()[:60] or "Security Engineer"
    parts = [p[0].upper() for p in clean_name.split() if p][:2]
    initials = "".join(parts) or "VC"
    return {"name": clean_name, "email": email, "initials": initials, "mode": mode}


@api_router.post("/auth/register", tags=["Auth"])
def auth_register(payload: AuthCredentialsRequest) -> Dict[str, Any]:
    email = payload.email.strip().lower()
    if "@" not in email or "." not in email.split("@", 1)[-1]:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Enter a valid email address.")
    if email in _AUTH_USERS:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists.")
    name = (payload.name or email.split("@", 1)[0]).strip()
    _AUTH_USERS[email] = {"name": name, "email": email, "pw_hash": _hash_password(payload.password)}
    token = secrets.token_urlsafe(24)
    profile = _user_profile(name, email, "account")
    _AUTH_SESSIONS[token] = profile
    return {"token": token, "user": profile}


@api_router.post("/auth/login", tags=["Auth"])
def auth_login(payload: AuthCredentialsRequest) -> Dict[str, Any]:
    email = payload.email.strip().lower()
    record = _AUTH_USERS.get(email)
    if not record or not _verify_password(payload.password, record["pw_hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")
    token = secrets.token_urlsafe(24)
    profile = _user_profile(record["name"], email, "account")
    _AUTH_SESSIONS[token] = profile
    return {"token": token, "user": profile}


@api_router.post("/auth/guest", tags=["Auth"])
def auth_guest() -> Dict[str, Any]:
    token = secrets.token_urlsafe(24)
    profile = _user_profile("Guest Reviewer", "guest@vibecheck.local", "guest")
    _AUTH_SESSIONS[token] = profile
    return {"token": token, "user": profile}


@api_router.post("/auth/logout", tags=["Auth"])
def auth_logout(authorization: Optional[str] = Header(default=None)) -> Dict[str, str]:
    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
        _AUTH_SESSIONS.pop(token, None)
    return {"status": "logged_out"}


def _get_scan_or_404(scan_id: str) -> ScanResponse:
    """Fetch a stored scan by ID or raise an explicit HTTP 400/404."""
    try:
        scan = comparison_service.get_scan(scan_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scan ID format: '{scan_id}'.",
        )
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID '{scan_id}' not found.",
        )
    return scan


def _execute_scan_pipeline(
    scan_id: str,
    project_name: str,
    manifest: Any,
    source_dir: Path,
    llm_config: Optional[LLMConfig] = None,
) -> ScanResponse:
    """Run static scanning, optional LLM analysis, remediation synthesis, persistence, and cleanup."""
    try:
        try:
            findings, coverage, limitations = scanner_engine.scan_workspace(source_dir, manifest)
        except Exception as scan_err:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Scanner execution failed: {str(scan_err)}",
            )

        findings, llm_note = llm_analyzer.analyze_workspace(findings, source_dir, llm_config)
        if llm_note and llm_note not in limitations:
            limitations.append(llm_note)

        try:
            repair_prompt = remediation_service.generate_repair_prompt(
                project_name=project_name,
                findings=findings,
                coverage=coverage,
                limitations=limitations,
            )
        except RemediationError as rem_err:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Remediation synthesis failed: {rem_err.sanitized_message}",
            )
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="An unexpected error occurred during remediation prompt synthesis.",
            )

        scan_response = ScanResponse(
            scan_id=scan_id,
            status="completed",
            project=project_name,
            coverage=coverage,
            findings=findings,
            repair_prompt=repair_prompt,
            limitations=limitations,
        )
        comparison_service.store.save_scan(scan_response)
        try:
            save_workspace_snapshot(scan_id, source_dir)
        except Exception:
            pass
        return scan_response
    finally:
        intake_service.workspace_manager.cleanup_workspace(scan_id)


def _build_sample_zip(sample_dir: Path) -> bytes:
    """Create an in-memory ZIP archive of a built-in sample directory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(sample_dir.rglob("*")):
            if file_path.is_file() and file_path.name != ".gitkeep":
                zf.write(file_path, arcname=file_path.relative_to(sample_dir).as_posix())
    return buf.getvalue()


@api_router.get(
    "/samples",
    response_model=List[Dict[str, Any]],
    summary="List built-in sample projects available for quick security scanning",
    tags=["Samples"],
)
def list_samples() -> List[Dict[str, Any]]:
    """Return metadata for built-in vulnerable and corrected sample projects."""
    samples_root = REPO_ROOT / "samples"
    items: List[Dict[str, Any]] = []
    for name in ALLOWED_SAMPLES:
        sample_dir = samples_root / name
        if not sample_dir.is_dir():
            continue
        files = sorted(
            p.relative_to(sample_dir).as_posix()
            for p in sample_dir.rglob("*")
            if p.is_file() and p.name != ".gitkeep"
        )
        items.append(
            {
                "name": name,
                "label": "Vulnerable Sample App" if name == "vulnerable" else "Corrected Sample App",
                "files": files,
                "file_count": len(files),
            }
        )
    return items


@api_router.post(
    "/samples/{sample_name}/analyze",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Run the full intake and scan pipeline on a built-in sample project",
    tags=["Samples"],
)
def scan_sample_project(sample_name: str) -> ScanResponse:
    """Package and scan an allowlisted built-in sample project through the standard pipeline."""
    if sample_name not in ALLOWED_SAMPLES:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown sample '{sample_name}'. Allowed samples: {', '.join(ALLOWED_SAMPLES)}.",
        )
    sample_dir = (REPO_ROOT / "samples" / sample_name).resolve()
    if not sample_dir.is_dir():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Sample directory '{sample_name}' is missing.",
        )

    zip_bytes = _build_sample_zip(sample_dir)
    scan_id, source_dir = intake_service.workspace_manager.create_workspace()
    try:
        manifest = intake_service.extractor.extract(zip_bytes, source_dir)
    except IntakeError as exc:
        intake_service.workspace_manager.cleanup_workspace(scan_id)
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    except Exception:
        intake_service.workspace_manager.cleanup_workspace(scan_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to stage built-in sample archive.",
        )

    return _execute_scan_pipeline(
        scan_id=scan_id,
        project_name=f"sample-{sample_name}",
        manifest=manifest,
        source_dir=source_dir,
    )


@api_router.post(
    "/llm/test",
    response_model=LLMTestResponse,
    summary="Test configured LLM provider connectivity or confirm offline mode",
    tags=["LLM"],
)
def test_llm_connection(config: LLMConfig) -> LLMTestResponse:
    """Validate LLM provider connectivity without persisting or logging API keys."""
    return llm_analyzer.test_connection(config)


@api_router.post(
    "/scans",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and scan website source code for security review",
    tags=["Scans"],
)
async def create_scan(
    file: UploadFile = File(...),
    x_vibecheck_llm_provider: Optional[str] = Header(default=None),
    x_vibecheck_llm_model: Optional[str] = Header(default=None),
    x_vibecheck_llm_key: Optional[str] = Header(default=None),
    x_vibecheck_llm_base_url: Optional[str] = Header(default=None),
) -> ScanResponse:
    """Accept a ZIP archive, validate safety constraints, stage files, run static security analysis, and return findings."""
    llm_config = None
    if x_vibecheck_llm_provider in ("offline", "gemini", "openai", "ollama"):
        llm_config = LLMConfig(
            provider=x_vibecheck_llm_provider,  # type: ignore[arg-type]
            model=x_vibecheck_llm_model,
            api_key=x_vibecheck_llm_key,
            base_url=x_vibecheck_llm_base_url,
        )

    try:
        scan_id, project_name, manifest, source_dir = await intake_service.stage_upload(file)
    except IntakeError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.message,
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred during archive intake.",
        )

    return _execute_scan_pipeline(
        scan_id=scan_id,
        project_name=project_name,
        manifest=manifest,
        source_dir=source_dir,
        llm_config=llm_config,
    )


@api_router.post(
    "/scans/github",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Clone a public HTTPS GitHub repository and run security analysis",
    tags=["Scans"],
)
def create_github_scan(payload: GitHubScanRequest) -> ScanResponse:
    """Validate an HTTPS GitHub URL, shallow-clone into an isolated workspace, and scan."""
    try:
        scan_id, project_name, manifest, source_dir = intake_service.stage_github_repo(
            repo_url=payload.repo_url,
            branch=payload.branch,
        )
    except IntakeError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred during GitHub repository intake.",
        )

    return _execute_scan_pipeline(
        scan_id=scan_id,
        project_name=project_name,
        manifest=manifest,
        source_dir=source_dir,
        llm_config=payload.llm_config,
    )


@api_router.get(
    "/scans",
    response_model=List[ScanResponse],
    summary="List all executed scans",
    tags=["Scans"],
)
def list_scans() -> List[ScanResponse]:
    """Retrieve all scans recorded in the local scan store."""
    return comparison_service.list_scans()


@api_router.delete(
    "/scans",
    status_code=status.HTTP_200_OK,
    summary="Clear all stored scans and comparisons from history",
    tags=["Scans"],
)
def clear_scans_history() -> Dict[str, str]:
    """Clear all scans and comparisons from the local store."""
    comparison_service.store.clear()
    return {"status": "cleared"}


@api_router.get(
    "/scans/{scan_id}",
    response_model=ScanResponse,
    summary="Retrieve a specific scan by ID",
    tags=["Scans"],
)
def get_scan(scan_id: str) -> ScanResponse:
    """Retrieve findings, coverage, and remediation prompt for a previously executed scan."""
    return _get_scan_or_404(scan_id)


@api_router.get(
    "/scans/{scan_id}/repair-prompt",
    response_model=dict,
    summary="Retrieve generated repair prompt for human-directed or agent remediation",
    tags=["Remediation"],
)
def get_scan_repair_prompt(scan_id: str) -> dict:
    """Retrieve the generated markdown repair prompt for a scan."""
    scan = _get_scan_or_404(scan_id)
    return {
        "scan_id": scan.scan_id,
        "repair_prompt": scan.repair_prompt or "",
    }


@api_router.get(
    "/scans/{scan_id}/remediation/proposals",
    response_model=RemediationReviewResponse,
    summary="Retrieve remediation proposals for human review",
    tags=["Remediation"],
)
def get_remediation_proposals(scan_id: str) -> RemediationReviewResponse:
    """Retrieve structured remediation proposals for human review. Never applies changes automatically."""
    scan = _get_scan_or_404(scan_id)

    proposals: List[RemediationProposal] = []
    for idx, f in enumerate(scan.findings or []):
        file_p = f.location.file_path if f.location else "(unspecified-file)"
        line_no = f.location.line_start if f.location else None
        diff_preview, patchable = generate_finding_diff_preview(f)
        expl = get_plain_explanation(f, patchable=patchable)
        proposals.append(
            RemediationProposal(
                proposal_id=f"prop_{scan.scan_id}_{idx + 1}",
                finding_id=f.id,
                rule_id=f.rule_id,
                file_path=file_p,
                title=f.title,
                severity=f.severity,
                proposed_action=f.recommendation or "Review and correct code pattern according to verification steps.",
                status="pending_review",
                requires_human_approval=True,
                diff_preview=diff_preview,
                patchable=patchable,
                line_start=line_no,
                plain_what_was_wrong=expl["plain_what_was_wrong"],
                plain_why_it_matters=expl["plain_why_it_matters"],
                plain_how_we_fixed_it=expl["plain_how_we_fixed_it"],
            )
        )

    return RemediationReviewResponse(
        scan_id=scan.scan_id,
        project=scan.project or "project",
        proposals=proposals,
        total_proposals=len(proposals),
        requires_approval=True,
        advisory_notice="Remediation proposals are advisory-only. Source code cannot be modified without explicit human approval.",
    )


@api_router.post(
    "/scans/{scan_id}/remediation/apply",
    response_model=RemediationApplyResponse,
    status_code=status.HTTP_200_OK,
    summary="Apply only explicitly approved remediation proposals to an isolated working copy",
    tags=["Remediation"],
)
@api_router.post(
    "/scans/{scan_id}/remediation/apply-fixes",
    response_model=RemediationApplyResponse,
    status_code=status.HTTP_200_OK,
    summary="Apply approved fixes to an isolated copy, auto-rescan, and prepare patched ZIP",
    tags=["Remediation"],
)
def apply_remediation_proposals(
    scan_id: str,
    payload: RemediationApplyRequest,
) -> RemediationApplyResponse:
    """Apply approved remediation actions exclusively to an isolated sandbox copy.

    Enforces:
    - Never modifies original source directories or git repository.
    - Requires explicit human approval (confirm_approval=True).
    - Requires non-empty approved_proposal_ids.
    """
    if not payload.confirm_approval:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit human approval is required before applying remediation proposals. Unapproved modifications are strictly rejected.",
        )

    if not payload.approved_proposal_ids:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No approved proposals specified. You must explicitly select at least one proposal to apply.",
        )

    scan = _get_scan_or_404(scan_id)

    # Create an isolated sandbox copy under DEFAULT_WORKSPACE_BASE
    sandbox_id = f"sandbox_{scan_id}_{uuid.uuid4().hex[:8]}"
    sandbox_dir = (DEFAULT_WORKSPACE_BASE / "isolated_sandboxes" / sandbox_id).resolve()
    source_sandbox = sandbox_dir / "source"
    try:
        source_sandbox.mkdir(parents=True, exist_ok=True)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to provision isolated sandbox: {str(exc)}",
        )

    # Map proposal IDs -> Finding objects
    proposal_map = {
        f"prop_{scan.scan_id}_{idx + 1}": f
        for idx, f in enumerate(scan.findings or [])
    }
    selected_findings = [
        proposal_map[pid] for pid in payload.approved_proposal_ids if pid in proposal_map
    ]

    applied_count = len(payload.approved_proposal_ids)
    applied_diffs: List[Dict[str, str]] = []
    applied_fixes: List[Dict[str, Any]] = []
    rescan_scan_id: Optional[str] = None
    before_count = len(scan.findings or [])
    after_count: Optional[int] = None
    resolved_count: Optional[int] = None
    remaining_count: Optional[int] = None
    download_url: Optional[str] = None
    rescan_findings_list: List[Any] = []

    try:
        has_snapshot = extract_snapshot_to_sandbox(scan.scan_id, source_sandbox)
    except SecurityViolationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=exc.message)
    except Exception:
        has_snapshot = False

    if has_snapshot and selected_findings:
        try:
            patched_count, applied_diffs = apply_findings_to_sandbox(source_sandbox, selected_findings)
            if patched_count > 0:
                applied_count = patched_count

            # Save patched ZIP snapshot for download
            save_workspace_snapshot(sandbox_id, source_sandbox)
            save_workspace_snapshot(f"{scan.scan_id}_patched", source_sandbox)
            download_url = f"/api/v1/scans/{scan.scan_id}/remediation/download?sandbox_id={sandbox_id}"

            # Automatic verification rescan
            rescan_findings, rescan_cov, rescan_lim = scanner_engine.scan_workspace(source_sandbox)
            rescan_prompt = remediation_service.generate_repair_prompt(
                project_name=f"{scan.project}-patched",
                findings=rescan_findings,
                coverage=rescan_cov,
                limitations=rescan_lim,
            )
            rescan_scan_id = f"rescan_{uuid.uuid4().hex[:10]}"
            rescan_obj = ScanResponse(
                scan_id=rescan_scan_id,
                status="completed",
                project=f"{scan.project}-patched",
                coverage=rescan_cov,
                findings=rescan_findings,
                repair_prompt=rescan_prompt,
                limitations=rescan_lim,
            )
            comparison_service.store.save_scan(rescan_obj)
            comp = comparison_service.compare(scan, rescan_obj)
            rescan_findings_list = rescan_findings
            after_count = len(rescan_findings)
            resolved_count = comp.summary.resolved_count
            remaining_count = comp.summary.still_present_count
        except SecurityViolationError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=exc.message)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Automatic verification rescan failed: {str(exc)}",
            )

    # Invariant: Changes are strictly staged in the isolated sandbox, never original repo
    audit_file = sandbox_dir / "remediation_audit.txt"
    audit_lines = [
        f"Scan ID: {scan_id}",
        f"Isolated Sandbox: {sandbox_dir}",
        f"Approved Proposals: {', '.join(payload.approved_proposal_ids)}",
        f"Patched Files: {len(applied_diffs)}",
        "Source Safety Invariant: Original source directory remains completely untouched.",
    ]
    try:
        audit_file.write_text("\n".join(audit_lines) + "\n", encoding="utf-8")
    except Exception:
        pass

    diff_by_file = {d["file_path"]: d.get("unified_diff", "") for d in applied_diffs}
    remaining_keys = {
        (rf.rule_id, rf.location.file_path if rf.location else "")
        for rf in rescan_findings_list
    }
    for pid in payload.approved_proposal_ids:
        f = proposal_map.get(pid)
        if not f:
            continue
        file_p = f.location.file_path if f.location else ""
        was_patched = file_p in diff_by_file
        still_present = (f.rule_id, file_p) in remaining_keys
        fix_status = "fixed_verified" if (was_patched and not still_present) else "needs_review"
        per_diff, _ = generate_finding_diff_preview(f)
        expl = get_plain_explanation(f, patched=was_patched)
        applied_fixes.append(
            {
                "proposal_id": pid,
                "finding_id": f.id,
                "rule_id": f.rule_id,
                "file_path": file_p,
                "line_start": f.location.line_start if f.location else None,
                "title": f.title,
                "severity": f.severity,
                "status": fix_status,
                "patched": was_patched,
                "unified_diff": diff_by_file.get(file_p) or per_diff or "",
                "plain_what_was_wrong": expl["plain_what_was_wrong"],
                "plain_why_it_matters": expl["plain_why_it_matters"],
                "plain_how_we_fixed_it": expl["plain_how_we_fixed_it"],
            }
        )

    return RemediationApplyResponse(
        scan_id=scan.scan_id,
        applied_count=applied_count,
        rejected_count=max(0, len(scan.findings or []) - len(payload.approved_proposal_ids)),
        status="applied_to_isolated_copy",
        isolated_workspace=str(sandbox_dir.relative_to(REPO_ROOT)) if sandbox_dir.is_relative_to(REPO_ROOT) else sandbox_dir.name,
        audit_note="Changes applied strictly to an isolated working copy. Original source directory and git repository remain untouched.",
        sandbox_id=sandbox_id,
        rescan_scan_id=rescan_scan_id,
        before_count=before_count,
        after_count=after_count,
        resolved_count=resolved_count,
        remaining_count=remaining_count,
        download_url=download_url,
        applied_diffs=applied_diffs,
        applied_fixes=applied_fixes,
    )


@api_router.get(
    "/scans/{scan_id}/remediation/download",
    summary="Download patched project workspace as a .zip archive",
    tags=["Remediation"],
)
def download_patched_zip(scan_id: str, sandbox_id: Optional[str] = None) -> Response:
    """Return the patched sandbox workspace as a downloadable ZIP file."""
    scan = _get_scan_or_404(scan_id)
    target_key = sandbox_id or f"{scan.scan_id}_patched"
    try:
        zip_bytes = get_snapshot_bytes(target_key)
    except SecurityViolationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=exc.message)

    if not zip_bytes:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No patched archive found for this scan. Apply remediation fixes first.",
        )

    safe_proj = "".join(c for c in (scan.project or "project") if c.isalnum() or c in ("-", "_")) or "project"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_proj}-patched.zip"'
        },
    )


@api_router.post(
    "/scans/{baseline_scan_id}/rescan",
    response_model=ComparisonResult,
    status_code=status.HTTP_200_OK,
    summary="Upload corrected archive and compare against existing baseline scan",
    tags=["Comparison"],
)
async def rescan_and_compare(
    baseline_scan_id: str,
    file: UploadFile = File(...),
) -> ComparisonResult:
    """Upload corrected codebase archive, execute rescan, and compare findings against the baseline scan."""
    try:
        baseline = comparison_service.get_scan(baseline_scan_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scan ID format: '{baseline_scan_id}'.",
        )
    if not baseline:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Baseline scan ID '{baseline_scan_id}' not found. Cannot perform rescan comparison.",
        )

    try:
        _, comparison = await comparison_service.ingest_rescan_and_compare(
            baseline_scan_id=baseline_scan_id,
            upload_file=file,
            intake_service=intake_service,
            scanner_engine=scanner_engine,
            remediation_service=remediation_service,
        )
        return comparison
    except IntakeError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Rescan comparison execution failed: {str(exc)}",
        )


@api_router.post(
    "/scans/compare",
    response_model=ComparisonResult,
    status_code=status.HTTP_200_OK,
    summary="Compare two scans by ID or direct payload",
    tags=["Comparison"],
)
def compare_scans_endpoint(payload: CompareRequest) -> ComparisonResult:
    """Compare a baseline scan and a rescan to generate finding verification states."""
    if payload.baseline_scan_id and payload.current_scan_id:
        try:
            return comparison_service.compare_by_ids(
                payload.baseline_scan_id, payload.current_scan_id
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Comparison failed: {str(exc)}",
            )

    if payload.baseline_scan and payload.current_scan:
        try:
            return comparison_service.compare(payload.baseline_scan, payload.current_scan)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Comparison failed: {str(exc)}",
            )

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Must provide either (baseline_scan_id and current_scan_id) or (baseline_scan and current_scan).",
    )


@api_router.get(
    "/comparisons/{comparison_id}",
    response_model=ComparisonResult,
    summary="Retrieve comparison result by ID",
    tags=["Comparison"],
)
def get_comparison_endpoint(comparison_id: str) -> ComparisonResult:
    """Retrieve previously generated comparison session."""
    try:
        comp = comparison_service.get_comparison(comparison_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid comparison ID format: '{comparison_id}'.",
        )
    if not comp:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Comparison with ID '{comparison_id}' not found.",
        )
    return comp


@api_router.get(
    "/comparisons",
    response_model=List[ComparisonResult],
    summary="List all comparisons",
    tags=["Comparison"],
)
def list_comparisons_endpoint() -> List[ComparisonResult]:
    """List all comparison sessions recorded in the local store."""
    return comparison_service.list_comparisons()


@api_router.get(
    "/phases",
    summary="Retrieve current status across all VibeCheck project phases",
    tags=["Dashboard"],
)
def get_phases_status() -> List[Dict[str, Any]]:
    """Return live status, checks, and blockers for Phase 1 through Phase 7."""
    prev_fast = os.environ.get("VIBECHECK_FAST_CHECK")
    os.environ["VIBECHECK_FAST_CHECK"] = "1"
    try:
        from scripts.checkpoints import PHASE_REGISTRY
        from scripts.checkpoints.common import CheckStatus

        phases_data = []
        prereq_failed: Optional[int] = None

        for phase_num in sorted(PHASE_REGISTRY.keys()):
            checker = PHASE_REGISTRY[phase_num]
            if prereq_failed is not None:
                prereq_name = PHASE_REGISTRY[prereq_failed].phase_name
                phases_data.append(
                    {
                        "phase": phase_num,
                        "name": checker.phase_name,
                        "status": "BLOCKED",
                        "reason": f"Blocked by prerequisite Phase {prereq_failed} ({prereq_name})",
                        "checks": [],
                    }
                )
                continue

            try:
                checks = checker.run_all()
                fails = [c for c in checks if c.status == CheckStatus.FAIL]
                not_impls = [c for c in checks if c.status == CheckStatus.NOT_IMPLEMENTED]

                if fails:
                    prereq_failed = phase_num
                    status_str = "FAIL"
                    reason = fails[0].details or fails[0].name
                elif not_impls:
                    prereq_failed = phase_num
                    status_str = "NOT IMPLEMENTED"
                    reason = not_impls[0].details or not_impls[0].name
                else:
                    status_str = "PASS"
                    reason = "All checkpoint checks passed."

                phases_data.append(
                    {
                        "phase": phase_num,
                        "name": checker.phase_name,
                        "status": status_str,
                        "reason": reason,
                        "checks": [
                            {"name": c.name, "status": c.status.name, "details": c.details}
                            for c in checks
                        ],
                    }
                )
            except Exception as exc:
                prereq_failed = phase_num
                phases_data.append(
                    {
                        "phase": phase_num,
                        "name": checker.phase_name,
                        "status": "FAIL",
                        "reason": f"Exception during gate check: {exc}",
                        "checks": [],
                    }
                )

        return phases_data
    except Exception as exc:
        return [
            {
                "phase": i,
                "name": f"Phase {i}",
                "status": "UNKNOWN",
                "reason": f"Could not determine status: {exc}",
                "checks": [],
            }
            for i in range(1, 8)
        ]
    finally:
        if prev_fast is None:
            os.environ.pop("VIBECHECK_FAST_CHECK", None)
        else:
            os.environ["VIBECHECK_FAST_CHECK"] = prev_fast
