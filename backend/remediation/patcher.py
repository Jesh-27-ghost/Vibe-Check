"""Safe code patching, unified diff generation, rollback, and snapshot ZIP packaging."""

import ast
import difflib
import io
from pathlib import Path
import re
from typing import Dict, List, Optional, Tuple
import zipfile

from backend.app.intake.config import DEFAULT_WORKSPACE_BASE, IGNORED_DIRECTORIES
from backend.app.intake.exceptions import SecurityViolationError
from backend.app.intake.extractor import SafeExtractor
from backend.app.schemas.finding import Finding
from backend.scanners.masking import sanitize_relative_path


SNAPSHOTS_DIR = (DEFAULT_WORKSPACE_BASE / "snapshots").resolve()


def _snapshot_path(snapshot_id: str) -> Path:
    if not re.match(r"^[a-zA-Z0-9_-]+$", snapshot_id):
        raise SecurityViolationError("Invalid snapshot identifier.")
    SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    target = (SNAPSHOTS_DIR / f"{snapshot_id}.zip").resolve()
    try:
        target.relative_to(SNAPSHOTS_DIR)
    except ValueError:
        raise SecurityViolationError("Snapshot path escapes snapshot storage directory.")
    return target


def save_workspace_snapshot(snapshot_id: str, source_dir: Path) -> Path:
    """Package a staged workspace directory into a clean ZIP snapshot for later patching/download."""
    resolved_src = source_dir.resolve()
    zip_path = _snapshot_path(snapshot_id)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(resolved_src.rglob("*")):
            if item.is_symlink() or not item.is_file():
                continue
            try:
                resolved_item = item.resolve()
                resolved_item.relative_to(resolved_src)
            except ValueError:
                continue
            rel = resolved_item.relative_to(resolved_src).as_posix()
            if any(part in IGNORED_DIRECTORIES for part in rel.split("/")[:-1]):
                continue
            zf.write(resolved_item, arcname=rel)
    zip_path.write_bytes(buf.getvalue())
    return zip_path


def extract_snapshot_to_sandbox(snapshot_id: str, sandbox_dir: Path) -> bool:
    """Safely extract a saved scan snapshot into sandbox_dir using SafeExtractor."""
    zip_path = _snapshot_path(snapshot_id)
    if not zip_path.is_file():
        return False
    extractor = SafeExtractor()
    extractor.extract(zip_path, sandbox_dir)
    return True


def get_snapshot_bytes(snapshot_id: str) -> Optional[bytes]:
    """Read a saved snapshot ZIP if it exists."""
    zip_path = _snapshot_path(snapshot_id)
    if zip_path.is_file():
        return zip_path.read_bytes()
    return None


def _is_protected_rule_definition_path(file_path: str) -> bool:
    """Exclude scanner rule definitions from auto-patching so VibeCheck never corrupts its own rules."""
    norm = (file_path or "").replace("\\", "/").lstrip("./").lower()
    return (
        norm.startswith("backend/scanners/rules/")
        or norm.startswith("scanners/rules/")
        or "/scanners/rules/" in norm
    )


def _patch_line(line: str, rule_id: str, file_path: str) -> Tuple[str, bool]:
    """Apply a deterministic, targeted security fix to a single line of code."""
    ext = Path(file_path).suffix.lower()
    rid = rule_id.upper()

    # 1. TLS verification disabled
    if "TLS" in rid or "verify=False" in line:
        new_line = re.sub(r"verify\s*=\s*False", "verify=True", line)
        if new_line != line:
            return new_line, True

    # 2. Debug mode enabled
    if "DEBUG" in rid or "debug=True" in line:
        new_line = re.sub(r"debug\s*=\s*True", "debug=False", line)
        if new_line != line:
            return new_line, True

    # 3. Permissive CORS
    if "CORS" in rid:
        new_line = re.sub(r'(["\'])\*\1', r'\1https://app.example.com\1', line)
        if new_line != line:
            return new_line, True

    # 4. Python subprocess shell=True -> list form or shell=False
    if rid in ("VIBE-PY-AST-CMDI", "VIBE-CMD-INJECTION") and "subprocess." in line and "shell=True" in line:
        # Handle f-string command like subprocess.run(f"tar -czf backup.tar.gz {folder_name}", shell=True)
        m = re.match(
            r'^(\s*subprocess\.\w+\()\s*f(["\'])(.+?)\2\s*,\s*shell\s*=\s*True(.*)$',
            line,
        )
        if m:
            prefix, _, cmd_tpl, suffix = m.groups()
            tokens = cmd_tpl.split()
            py_items = []
            for tok in tokens:
                if tok.startswith("{") and tok.endswith("}") and tok[1:-1].isidentifier():
                    py_items.append(tok[1:-1])
                else:
                    py_items.append(f'"{tok}"')
            return f"{prefix}[{', '.join(py_items)}], shell=False{suffix}", True
        new_line = re.sub(r"shell\s*=\s*True", "shell=False", line)
        if new_line != line:
            return new_line, True

    # 5. Python SQL injection in execute(f"...")
    if rid in ("VIBE-PY-AST-SQLI", "VIBE-SQL-INJECTION") and ext == ".py":
        m = re.match(
            r'^(\s*.*?\.(?:execute|executemany)\()\s*f(["\'])(.+?)\2(\s*\).*)$',
            line,
        )
        if m:
            prefix, quote, sql_tpl, suffix = m.groups()
            params: List[str] = []

            def _repl_var(vm: re.Match) -> str:
                expr = vm.group(1).strip()
                params.append(expr)
                return "%s"

            # Replace '{var}' or {var} with %s
            clean_sql = re.sub(r"'\{([A-Za-z_][A-Za-z0-9_]*)\}'", _repl_var, sql_tpl)
            clean_sql = re.sub(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", _repl_var, clean_sql)
            if params:
                param_tuple = f"({', '.join(params)},)" if len(params) == 1 else f"({', '.join(params)})"
                return f"{prefix}{quote}{clean_sql}{quote}, {param_tuple}{suffix}", True

    # 6. DOM innerHTML -> textContent
    if "INNERHTML" in rid or ".innerHTML" in line:
        new_line = line.replace(".innerHTML", ".textContent")
        if new_line != line:
            return new_line, True

    # 7. JS eval(...) -> JSON.parse(...)
    if rid in ("VIBE-JS-EVAL", "VIBE-DANGEROUS-EVAL") and ext in (".js", ".jsx", ".ts", ".tsx"):
        new_line = re.sub(r"\beval\s*\(", "JSON.parse(", line)
        if new_line != line:
            return new_line, True

    # 8. Insecure HTTP -> HTTPS (excluding localhost/127.0.0.1)
    if "HTTP" in rid and "http://" in line and "localhost" not in line and "127.0.0.1" not in line:
        new_line = line.replace("http://", "https://")
        if new_line != line:
            return new_line, True

    # 9. Unsafe yaml.load -> yaml.safe_load
    if rid == "VIBE-PY-AST-DESER" and "yaml.load(" in line:
        new_line = line.replace("yaml.load(", "yaml.safe_load(")
        if new_line != line:
            return new_line, True

    # 10. Hardcoded secret / credential assignment -> env lookup
    if "SECRET" in rid or "CREDENTIAL" in rid:
        m = re.match(r'^(\s*(?:const|let|var|export\s+const)?\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(["\'])[^"\']+\4(.*)$', line)
        if m:
            lead, var_name, eq, _, tail = m.groups()
            env_name = var_name.upper()
            if ext == ".py":
                return f'{lead}{var_name}{eq}os.getenv("{env_name}", ""){tail}', True
            if ext in (".js", ".jsx", ".ts", ".tsx"):
                return f'{lead}{var_name}{eq}process.env.{env_name} || ""{tail}', True

    return line, False


def generate_patch_for_text(
    file_path: str,
    source_text: str,
    findings: List[Finding],
) -> Tuple[str, str, bool]:
    """Apply fixes for all matching findings in source_text and return (new_text, unified_diff, changed)."""
    if _is_protected_rule_definition_path(file_path):
        return source_text, "", False
    lines = source_text.splitlines(keepends=True)
    if not lines:
        return source_text, "", False

    changed = False
    for f in findings:
        lineno = f.location.line_start or 1
        idx = lineno - 1
        if 0 <= idx < len(lines):
            raw_line = lines[idx]
            ending = "\n" if raw_line.endswith("\n") else ""
            core = raw_line[:-1] if ending else raw_line
            patched_core, did_patch = _patch_line(core, f.rule_id, file_path)
            if did_patch:
                lines[idx] = patched_core + ending
                changed = True

    if not changed:
        return source_text, "", False

    new_text = "".join(lines)
    diff = "".join(
        difflib.unified_diff(
            source_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="\n",
        )
    )
    return new_text, diff, True


def generate_finding_diff_preview(finding: Finding, file_text: Optional[str] = None) -> Tuple[Optional[str], bool]:
    """Generate a unified diff preview for a single finding using file_text or its snippet."""
    rel = sanitize_relative_path(finding.location.file_path)
    if _is_protected_rule_definition_path(rel):
        return None, False
    if file_text is not None:
        _, diff, patchable = generate_patch_for_text(rel, file_text, [finding])
        return (diff or None), patchable

    snippet = finding.location.snippet or ""
    if not snippet:
        return None, False
    patched_core, did_patch = _patch_line(snippet, finding.rule_id, rel)
    if not did_patch:
        return None, False
    diff = "".join(
        difflib.unified_diff(
            [snippet + "\n"],
            [patched_core + "\n"],
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
            lineterm="\n",
        )
    )
    return diff, True


def apply_findings_to_sandbox(
    sandbox_dir: Path,
    selected_findings: List[Finding],
) -> Tuple[int, List[Dict[str, str]]]:
    """Patch selected findings strictly inside sandbox_dir with per-file rollback on syntax error.

    Returns:
        (applied_finding_count, list_of_{file_path, unified_diff})
    """
    resolved_sandbox = sandbox_dir.resolve()
    by_file: Dict[str, List[Finding]] = {}
    for f in selected_findings:
        raw_p = (f.location.file_path or "").replace("\\", "/")
        if not raw_p or raw_p.startswith("/") or ".." in raw_p.split("/") or ":" in raw_p:
            raise SecurityViolationError(f"Unsafe patch target path '{f.location.file_path}' rejected.")
        rel = sanitize_relative_path(raw_p)
        by_file.setdefault(rel, []).append(f)

    applied_count = 0
    applied_diffs: List[Dict[str, str]] = []

    for rel_path, file_findings in sorted(by_file.items()):
        if _is_protected_rule_definition_path(rel_path):
            continue
        target = (resolved_sandbox / rel_path).resolve()
        try:
            target.relative_to(resolved_sandbox)
        except ValueError:
            raise SecurityViolationError(f"Patch target '{rel_path}' escapes sandbox workspace.")

        if target.is_symlink() or not target.is_file():
            continue

        original_bytes = target.read_bytes()
        original_text = original_bytes.decode("utf-8", errors="replace")
        new_text, diff, changed = generate_patch_for_text(rel_path, original_text, file_findings)
        if not changed:
            continue

        # Validate Python syntax before committing write; rollback on syntax error
        if target.suffix.lower() == ".py":
            try:
                ast.parse(new_text)
            except SyntaxError:
                target.write_bytes(original_bytes)
                continue

        target.write_text(new_text, encoding="utf-8")
        applied_count += len(file_findings)
        applied_diffs.append({"file_path": rel_path, "unified_diff": diff})

    return applied_count, applied_diffs
