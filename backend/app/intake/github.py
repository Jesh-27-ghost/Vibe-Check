"""Hardened GitHub repository intake over HTTPS with strict URL, branch, and workspace limits."""

import ipaddress
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Optional, Set, Tuple
from urllib.parse import urlparse
import httpx

from backend.app.intake.config import (
    DISALLOWED_EXTENSIONS,
    IGNORED_DIRECTORIES,
    MAX_ARCHIVE_ENTRIES,
    MAX_DIRECTORY_DEPTH,
    MAX_INDIVIDUAL_FILE_BYTES,
    MAX_TOTAL_UNCOMPRESSED_BYTES,
    MAX_UPLOAD_SIZE_BYTES,
)
from backend.app.intake.exceptions import (
    ArchiveLimitError,
    InvalidArchiveError,
    SecurityViolationError,
    UnsupportedFileTypeError,
)
from backend.app.intake.extractor import TEXT_EXTENSIONS, ManifestFile, ProjectManifest, SafeExtractor

DEFAULT_CLONE_TIMEOUT_SECONDS = int(os.getenv("VIBECHECK_GIT_CLONE_TIMEOUT_SECONDS", "30"))

# Only github.com by default; enterprise hosts can be explicitly allowlisted via env
_EXTRA_HOSTS = os.getenv("VIBECHECK_ALLOWED_GITHUB_HOSTS", "")
ALLOWED_GITHUB_HOSTS: Set[str] = {"github.com"} | {
    h.strip().lower() for h in _EXTRA_HOSTS.split(",") if h.strip()
}

# Strict owner/repo path regex (no leading -, ., or ..)
_GITHUB_PATH_RE = re.compile(
    r"^/([A-Za-z0-9](?:[A-Za-z0-9._-]{0,38}))/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$"
)

# Strict branch/ref regex (blocks leading '-', '..', spaces, control chars, git special tokens)
_SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_FORBIDDEN_BRANCH_TOKENS = ("..", "~", "^", ":", "\\", "?", "*", "[", "@{", "//")


def validate_github_url(repo_url: str, allowed_hosts: Optional[Set[str]] = None) -> Tuple[str, str, str]:
    """Validate and canonicalize a GitHub HTTPS repository URL.

    Blocks:
    - Non-HTTPS schemes (file://, http://, ssh://, git://, ext::, etc.)
    - Leading '-' argument injection
    - Embedded userinfo/credentials (user:pass@github.com)
    - Query strings, fragments, whitespace, control characters
    - IP literals, localhost, private/internal hostnames not in allowlist
    - Path traversal ('..') or malformed owner/repo segments

    Returns:
        (canonical_https_url, owner, repo)
    """
    if not isinstance(repo_url, str):
        raise SecurityViolationError("Repository URL must be a string.")

    raw = repo_url.strip()
    if not raw or raw.startswith("-"):
        raise SecurityViolationError("Invalid repository URL: empty or leading dash not allowed.")

    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise SecurityViolationError("Invalid repository URL: whitespace or control characters are not allowed.")

    if "ext::" in raw.lower():
        raise SecurityViolationError("Blocked unsafe git transport protocol.")

    parsed = urlparse(raw)
    if parsed.scheme.lower() != "https":
        raise SecurityViolationError("Only HTTPS GitHub repository URLs (https://...) are permitted.")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SecurityViolationError("Embedded credentials or userinfo in repository URL are not allowed.")

    if parsed.query or parsed.fragment:
        raise SecurityViolationError("Query parameters and fragments are not allowed in repository URLs.")

    if parsed.port is not None and parsed.port != 443:
        raise SecurityViolationError("Non-standard ports are not allowed in GitHub repository URLs.")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise SecurityViolationError("Repository URL is missing a valid hostname.")

    # Block IP literals and local domains unconditionally
    try:
        ipaddress.ip_address(hostname)
        raise SecurityViolationError("Direct IP addresses are not allowed in repository URLs.")
    except ValueError:
        pass

    if hostname in ("localhost", "127.0.0.1", "::1") or hostname.endswith((".local", ".internal")):
        raise SecurityViolationError("Local or internal hostnames are not allowed.")

    hosts = allowed_hosts if allowed_hosts is not None else ALLOWED_GITHUB_HOSTS
    if hostname not in hosts:
        raise SecurityViolationError(
            f"Host '{hostname}' is not in the allowed GitHub host list ({', '.join(sorted(hosts))})."
        )

    match = _GITHUB_PATH_RE.match(parsed.path or "")
    if not match:
        raise InvalidArchiveError(
            "Repository URL must point to a valid GitHub repository path: https://github.com/<owner>/<repo>"
        )

    owner, repo = match.group(1), match.group(2)
    if ".." in owner or ".." in repo or repo in (".", ".."):
        raise SecurityViolationError("Path traversal segments are not allowed in repository URL.")

    canonical_url = f"https://{hostname}/{owner}/{repo}.git"
    return canonical_url, owner, repo


def validate_branch_name(branch: Optional[str]) -> Optional[str]:
    """Validate an optional git branch/tag name against argument injection and unsafe characters."""
    if branch is None:
        return None
    cleaned = branch.strip()
    if not cleaned:
        return None
    if cleaned.startswith("-") or cleaned.endswith("/") or cleaned.endswith(".lock"):
        raise SecurityViolationError("Invalid branch name.")
    if any(tok in cleaned for tok in _FORBIDDEN_BRANCH_TOKENS):
        raise SecurityViolationError("Branch name contains forbidden characters.")
    if not _SAFE_BRANCH_RE.match(cleaned):
        raise SecurityViolationError("Branch name contains unsupported characters.")
    return cleaned


class GitHubIntake:
    """Safely clones public HTTPS GitHub repositories into an isolated workspace and builds a manifest."""

    def __init__(
        self,
        timeout_seconds: int = DEFAULT_CLONE_TIMEOUT_SECONDS,
        max_entries: int = MAX_ARCHIVE_ENTRIES,
        max_total_bytes: int = MAX_TOTAL_UNCOMPRESSED_BYTES,
        max_file_bytes: int = MAX_INDIVIDUAL_FILE_BYTES,
        max_depth: int = MAX_DIRECTORY_DEPTH,
        allowed_hosts: Optional[Set[str]] = None,
    ):
        self.timeout_seconds = timeout_seconds
        self.max_entries = max_entries
        self.max_total_bytes = max_total_bytes
        self.max_file_bytes = max_file_bytes
        self.max_depth = max_depth
        self.allowed_hosts = allowed_hosts

    def clone_and_manifest(
        self,
        repo_url: str,
        workspace_dir: Path,
        branch: Optional[str] = None,
    ) -> Tuple[str, ProjectManifest]:
        """Validate URL/branch, shallow-clone repo with shell=False, strip .git, and enforce limits."""
        canonical_url, owner, repo = validate_github_url(repo_url, allowed_hosts=self.allowed_hosts)
        safe_branch = validate_branch_name(branch)
        dest_root = workspace_dir.resolve()

        cmd = [
            "git",
            "clone",
            "--depth",
            "1",
            "--single-branch",
            "-c",
            "core.symlinks=false",
        ]
        if safe_branch:
            cmd.extend(["--branch", safe_branch])
        cmd.extend(["--", canonical_url, str(dest_root)])

        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_ASKPASS"] = "echo"

        used_zipball = False
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise InvalidArchiveError(
                f"GitHub repository clone timed out after {self.timeout_seconds} seconds."
            )
        except FileNotFoundError:
            self._download_github_zipball(canonical_url, owner, repo, safe_branch, dest_root)
            used_zipball = True
        except Exception:
            raise InvalidArchiveError("Failed to execute git clone for repository intake.")

        if not used_zipball and proc.returncode != 0:
            # Never leak local workspace paths or tokens in stderr
            raise InvalidArchiveError(
                f"Unable to clone repository '{owner}/{repo}'. Verify the repository is public and the branch exists."
            )

        # Remove .git metadata immediately so it is never scanned or packaged
        git_dir = dest_root / ".git"
        if git_dir.exists():
            shutil.rmtree(git_dir, ignore_errors=True)

        manifest = self._build_manifest_and_enforce_limits(dest_root)
        project_name = f"{owner}-{repo}"[:64]
        return project_name, manifest

    def _download_github_zipball(
        self,
        canonical_url: str,
        owner: str,
        repo: str,
        safe_branch: Optional[str],
        dest_root: Path,
    ) -> None:
        """Pure-HTTPS fallback when git CLI is unavailable (e.g. serverless environments)."""
        host = (urlparse(canonical_url).hostname or "").lower()
        if host != "github.com":
            raise InvalidArchiveError("Git CLI is not installed on this server for non-github.com hosts.")

        ref_suffix = f"/{safe_branch}" if safe_branch else ""
        zip_url = f"https://api.github.com/repos/{owner}/{repo}/zipball{ref_suffix}"
        allowed_zip_hosts = {"api.github.com", "github.com", "codeload.github.com", "objects.githubusercontent.com"}

        try:
            with httpx.Client(timeout=self.timeout_seconds, follow_redirects=True) as client:
                resp = client.get(
                    zip_url,
                    headers={
                        "User-Agent": "VibeCheck-Scanner/1.0",
                        "Accept": "application/vnd.github+json",
                    },
                )
        except httpx.TimeoutException:
            raise InvalidArchiveError(
                f"GitHub archive download timed out after {self.timeout_seconds} seconds."
            )
        except Exception:
            raise InvalidArchiveError(f"Failed to download public repository '{owner}/{repo}' from GitHub.")

        final_host = (resp.url.host or "").lower()
        if final_host not in allowed_zip_hosts:
            raise SecurityViolationError(f"Blocked unexpected redirect host '{final_host}' during GitHub archive fetch.")

        if resp.status_code != 200:
            raise InvalidArchiveError(
                f"Unable to fetch repository '{owner}/{repo}'. Verify the repository is public and the branch exists."
            )

        if len(resp.content) > MAX_UPLOAD_SIZE_BYTES:
            raise ArchiveLimitError("GitHub repository archive exceeds maximum 25 MB size limit.")

        tmp_zip = dest_root.parent / f"{dest_root.name}_zipball.zip"
        try:
            tmp_zip.write_bytes(resp.content)
            extractor = SafeExtractor(
                max_entries=self.max_entries,
                max_total_bytes=self.max_total_bytes,
                max_file_bytes=self.max_file_bytes,
            )
            extractor.extract(tmp_zip, dest_root)
        finally:
            tmp_zip.unlink(missing_ok=True)

    def _build_manifest_and_enforce_limits(self, dest_root: Path) -> ProjectManifest:
        """Walk cloned workspace, strip symlinks/ignored dirs, and enforce file/byte caps."""
        manifest = ProjectManifest()
        file_count = 0
        total_bytes = 0

        for item in sorted(dest_root.rglob("*")):
            if item.is_symlink():
                try:
                    rel = item.relative_to(dest_root).as_posix()
                except ValueError:
                    rel = item.name
                manifest.skipped_files.append(rel)
                item.unlink(missing_ok=True)
                continue

            if not item.is_file():
                continue

            try:
                resolved = item.resolve()
                resolved.relative_to(dest_root)
            except ValueError:
                raise SecurityViolationError("Cloned file resolved outside workspace boundary.")

            rel_path = resolved.relative_to(dest_root).as_posix()
            parts = rel_path.split("/")

            if len(parts) > self.max_depth:
                raise ArchiveLimitError(
                    f"Repository directory depth ({len(parts)}) exceeds limit ({self.max_depth})."
                )

            if any(part in IGNORED_DIRECTORIES for part in parts[:-1]):
                manifest.skipped_files.append(rel_path)
                continue

            ext = resolved.suffix.lower()
            if ext in DISALLOWED_EXTENSIONS:
                raise UnsupportedFileTypeError(
                    f"Disallowed binary executable '{rel_path}' found in repository."
                )

            file_count += 1
            if file_count > self.max_entries:
                raise ArchiveLimitError(
                    f"Repository file count exceeds limit ({self.max_entries})."
                )

            size = resolved.stat().st_size
            if size > self.max_file_bytes:
                raise ArchiveLimitError(
                    f"File '{rel_path}' ({size} bytes) exceeds individual file limit ({self.max_file_bytes} bytes)."
                )

            total_bytes += size
            if total_bytes > self.max_total_bytes:
                raise ArchiveLimitError(
                    f"Total repository size exceeds limit ({self.max_total_bytes} bytes)."
                )

            line_count: Optional[int] = None
            if ext in TEXT_EXTENSIONS:
                try:
                    raw = resolved.read_bytes()
                    if b"\x00" not in raw[:1024]:
                        text = raw.decode("utf-8", errors="replace")
                        line_count = len(text.splitlines()) if text else 0
                        manifest.total_lines += line_count
                except Exception:
                    pass

            manifest.files.append(
                ManifestFile(
                    relative_path=rel_path,
                    size_bytes=size,
                    extension=ext,
                    line_count=line_count,
                )
            )
            manifest.total_files += 1
            manifest.total_uncompressed_bytes += size

        return manifest
