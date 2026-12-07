"""Deterministic static security scanner engine for VibeCheck."""

import hashlib
import logging
import os
from pathlib import Path
import time
from typing import Dict, List, Optional, Tuple

from backend.app.intake.config import (
    IGNORED_DIRECTORIES,
    MAX_ARCHIVE_ENTRIES,
    MAX_INDIVIDUAL_FILE_BYTES,
)
from backend.app.intake.extractor import ProjectManifest
from backend.app.schemas.finding import Finding, FindingLocation
from backend.app.schemas.scan import ScanCoverage
from backend.scanners.masking import sanitize_relative_path, sanitize_text
from backend.scanners.rules import BaseRule, get_default_rules

logger = logging.getLogger("vibecheck.scanner")

SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

DEFAULT_LIMITATIONS = [
    "Deterministic static text analysis only; source code is never executed, imported, or dynamically tested.",
    "Third-party build artifacts and excluded directories (e.g. node_modules, .git) were skipped from scanning.",
    "A scan with zero findings indicates that no vulnerabilities matched the active rule set, not that the application is guaranteed secure.",
]


DEFAULT_SCAN_TIMEOUT_SECONDS = float(os.getenv("VIBECHECK_SCAN_TIMEOUT_SECONDS", "30"))


class ScannerError(Exception):
    """Raised when scanner engine encounters an unrecoverable failure."""
    pass


class ScannerEngine:
    """Orchestrates deterministic static security analysis over an extracted project workspace."""

    def __init__(
        self,
        rules: Optional[List[BaseRule]] = None,
        max_file_bytes: int = MAX_INDIVIDUAL_FILE_BYTES,
        max_files_scanned: int = MAX_ARCHIVE_ENTRIES,
        scan_timeout_seconds: float = DEFAULT_SCAN_TIMEOUT_SECONDS,
    ):
        self.rules: List[BaseRule] = rules if rules is not None else get_default_rules()
        self.max_file_bytes = max_file_bytes
        self.max_files_scanned = max_files_scanned
        self.scan_timeout_seconds = scan_timeout_seconds
        self._rule_ext_map: Dict[str, List[BaseRule]] = {}
        self._init_rule_map()

    def _init_rule_map(self) -> None:
        for rule in self.rules:
            for ext in rule.supported_extensions:
                norm_ext = ext.lower()
                self._rule_ext_map.setdefault(norm_ext, []).append(rule)

    @property
    def total_rules_count(self) -> int:
        return len(self.rules)

    def scan_workspace(
        self,
        workspace_dir: Path,
        manifest: Optional[ProjectManifest] = None,
    ) -> Tuple[List[Finding], ScanCoverage, List[str]]:
        """Perform static analysis on files within an isolated scan workspace.
        
        Args:
            workspace_dir: Absolute Path to the extracted project workspace.
            manifest: Optional ProjectManifest from the safe extractor.
            
        Returns:
            Tuple of (findings_list, coverage_info, limitations_list)
        """
        resolved_workspace = workspace_dir.resolve()
        if not resolved_workspace.is_dir():
            raise ScannerError(f"Workspace directory does not exist or is not a directory: {resolved_workspace}")

        start_time = time.monotonic()
        findings_map: Dict[str, Finding] = {}
        files_scanned_count = 0
        total_lines_evaluated = 0
        skipped_files: List[str] = []
        limitations: List[str] = list(DEFAULT_LIMITATIONS)
        extra_limitations: List[str] = []

        if manifest:
            skipped_files.extend(manifest.skipped_files)

        # Collect candidate files
        candidate_rel_paths: List[str] = []
        if manifest and manifest.files:
            candidate_rel_paths = [f.relative_path for f in manifest.files]
        else:
            for p in resolved_workspace.rglob("*"):
                if p.is_symlink() or not p.is_file():
                    continue
                try:
                    rel = p.relative_to(resolved_workspace).as_posix()
                except ValueError:
                    continue
                if any(part in IGNORED_DIRECTORIES for part in rel.split("/")):
                    skipped_files.append(rel)
                    continue
                candidate_rel_paths.append(rel)

        for rel_path in sorted(candidate_rel_paths):
            if time.monotonic() - start_time > self.scan_timeout_seconds:
                raise ScannerError(
                    f"Static security scan exceeded time budget ({self.scan_timeout_seconds:.1f}s)."
                )

            clean_rel = sanitize_relative_path(rel_path)
            raw_target = resolved_workspace / clean_rel
            if raw_target.is_symlink():
                logger.warning(f"Symlink {clean_rel} skipped during scan.")
                skipped_files.append(clean_rel)
                continue

            target_file = raw_target.resolve()

            # Workspace containment assertion: prevent path traversal or symlink escapes
            try:
                target_file.relative_to(resolved_workspace)
            except ValueError:
                logger.warning(f"File {clean_rel} escapes workspace {resolved_workspace}, skipping.")
                skipped_files.append(clean_rel)
                continue

            if not target_file.is_file():
                continue

            # Check if any rule supports this file extension (or exact filename like Dockerfile)
            ext = target_file.suffix.lower() or target_file.name.lower()
            applicable_rules = self._rule_ext_map.get(ext, [])
            if not applicable_rules:
                skipped_files.append(clean_rel)
                continue

            if files_scanned_count >= self.max_files_scanned:
                skipped_files.append(clean_rel)
                cap_msg = (
                    f"Scan file count cap ({self.max_files_scanned}) reached; remaining files were skipped."
                )
                if cap_msg not in extra_limitations:
                    extra_limitations.append(cap_msg)
                continue

            # Read file safely as plain text with size cap (never execute or import)
            try:
                if target_file.stat().st_size > self.max_file_bytes:
                    skipped_files.append(clean_rel)
                    size_msg = (
                        f"One or more files exceeded the per-file scan limit ({self.max_file_bytes} bytes) and were skipped."
                    )
                    if size_msg not in extra_limitations:
                        extra_limitations.append(size_msg)
                    continue
                with open(target_file, "rb") as f:
                    raw_bytes = f.read(self.max_file_bytes + 1)
                if len(raw_bytes) > self.max_file_bytes:
                    skipped_files.append(clean_rel)
                    continue
                if b"\x00" in raw_bytes[:8192]:
                    skipped_files.append(clean_rel)
                    bin_msg = "Binary files containing null bytes were skipped from static text analysis."
                    if bin_msg not in extra_limitations:
                        extra_limitations.append(bin_msg)
                    continue
                content = raw_bytes.decode("utf-8", errors="replace")
            except Exception as read_err:
                logger.warning(f"Failed to read file {clean_rel}: {read_err}")
                skipped_files.append(clean_rel)
                continue

            lines = content.splitlines()
            files_scanned_count += 1
            total_lines_evaluated += len(lines)

            # Apply all matching rules
            for rule in applicable_rules:
                if time.monotonic() - start_time > self.scan_timeout_seconds:
                    raise ScannerError(
                        f"Static security scan exceeded time budget ({self.scan_timeout_seconds:.1f}s)."
                    )
                try:
                    matches = rule.scan_file(clean_rel, content)
                except Exception as rule_err:
                    logger.error(f"Rule {rule.rule_id} failed on file {clean_rel}: {rule_err}")
                    continue

                for match in matches:
                    dedup_key = f"{clean_rel}:{match.line_start}:{match.rule_id}"
                    if dedup_key in findings_map:
                        continue

                    # Stable deterministic ID
                    id_hash = hashlib.sha256(dedup_key.encode("utf-8")).hexdigest()[:10]
                    finding_id = f"find-{id_hash}"

                    # Ensure snippet and evidence have all secrets masked
                    sanitized_snippet = sanitize_text(match.snippet) if match.snippet else None
                    sanitized_evidence = sanitize_text(match.evidence)

                    finding = Finding(
                        id=finding_id,
                        rule_id=match.rule_id,
                        category=match.category,
                        title=match.title,
                        severity=match.severity,
                        confidence=match.confidence,
                        status="open",
                        location=FindingLocation(
                            file_path=clean_rel,
                            line_start=match.line_start,
                            line_end=match.line_end,
                            snippet=sanitized_snippet,
                        ),
                        evidence=sanitized_evidence,
                        impact=match.impact,
                        recommendation=match.recommendation,
                        verification_steps=match.verification_steps,
                    )
                    findings_map[dedup_key] = finding

        # Stable sorting by severity rank, then file path, line, rule_id
        sorted_findings = sorted(
            findings_map.values(),
            key=lambda f: (
                SEVERITY_RANK.get(f.severity.lower(), 99),
                f.location.file_path,
                f.location.line_start or 0,
                f.rule_id,
            ),
        )

        coverage = ScanCoverage(
            files_scanned=files_scanned_count,
            total_lines=total_lines_evaluated,
            rules_evaluated=self.total_rules_count,
            skipped_files=sorted(list(set(skipped_files))),
        )

        return sorted_findings, coverage, limitations + extra_limitations
