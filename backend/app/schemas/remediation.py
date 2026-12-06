"""Pydantic schemas for remediation review, proposals, and approved changes."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class RemediationProposal(BaseModel):
    """Proposal for remediating an identified security vulnerability."""

    proposal_id: str = Field(..., description="Unique proposal identifier.")
    finding_id: str = Field(..., description="Correlated finding identifier.")
    rule_id: str = Field(..., description="Security rule identifier.")
    file_path: str = Field(..., description="Target file path (relative POSIX).")
    title: str = Field(..., description="Finding title.")
    severity: str = Field(..., description="Severity level.")
    proposed_action: str = Field(..., description="Proposed safe remediation instructions.")
    status: str = Field("pending_review", description="Status: pending_review, approved, or rejected.")
    requires_human_approval: bool = Field(True, description="Strict requirement for explicit human approval.")
    diff_preview: Optional[str] = Field(default=None, description="Unified diff preview for this finding.")
    patchable: bool = Field(default=False, description="Whether an automated safe patch is available.")
    line_start: Optional[int] = Field(default=None, description="Starting line number of the finding.")
    plain_what_was_wrong: str = Field(default="", description="Plain-English explanation of what was wrong.")
    plain_why_it_matters: str = Field(default="", description="Plain-English explanation of real-world risk.")
    plain_how_we_fixed_it: str = Field(default="", description="Plain-English explanation of the fix.")


class RemediationReviewResponse(BaseModel):
    """Collection of remediation proposals for human review."""

    scan_id: str = Field(..., description="Scan identifier.")
    project: str = Field(..., description="Project name.")
    proposals: List[RemediationProposal] = Field(default_factory=list, description="Remediation proposals.")
    total_proposals: int = Field(..., description="Total proposals count.")
    requires_approval: bool = Field(True, description="Human approval flag.")
    advisory_notice: str = Field(
        "Remediation proposals are advisory-only. Source code cannot be modified without explicit human approval.",
        description="Safety notice.",
    )


class RemediationApplyRequest(BaseModel):
    """Request to apply approved remediation proposals."""

    approved_proposal_ids: List[str] = Field(
        default_factory=list,
        description="Explicit list of approved proposal IDs.",
    )
    confirm_approval: bool = Field(
        False,
        description="Explicit confirmation flag for human approval.",
    )


class RemediationApplyResponse(BaseModel):
    """Result of applying approved remediations to an isolated sandbox."""

    scan_id: str = Field(..., description="Scan identifier.")
    applied_count: int = Field(..., description="Count of successfully applied proposals.")
    rejected_count: int = Field(..., description="Count of rejected/unapproved proposals.")
    status: str = Field(..., description="Execution status.")
    isolated_workspace: str = Field(
        ...,
        description="Path to isolated sandbox copy where changes were applied.",
    )
    audit_note: str = Field(
        "Changes applied strictly to an isolated working copy. Original source directory and git repository remain untouched.",
        description="Audit verification notice.",
    )
    sandbox_id: Optional[str] = Field(default=None, description="Identifier for the patched sandbox.")
    rescan_scan_id: Optional[str] = Field(default=None, description="Scan ID of the automatic verification rescan.")
    before_count: Optional[int] = Field(default=None, description="Finding count before patching.")
    after_count: Optional[int] = Field(default=None, description="Finding count after automatic rescan.")
    resolved_count: Optional[int] = Field(default=None, description="Findings conclusively resolved by patching.")
    remaining_count: Optional[int] = Field(default=None, description="Findings still present after patching.")
    download_url: Optional[str] = Field(default=None, description="API URL to download patched project ZIP.")
    applied_diffs: List[dict] = Field(default_factory=list, description="Per-file unified diffs applied in sandbox.")
    applied_fixes: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Structured per-fix report entries with verification status, diff, and plain-English explanation.",
    )
