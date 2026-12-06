"""Smart Code Hygiene & Idiomatic Library Advisor rules for VibeCheck.

Detects messy, over-engineered, or reinvented AI-generated code where a
well-known standard library or clean idiomatic construct is cleaner, safer,
and shorter. Strictly static/AST analysis (zero execution) and strictly
scoped to `code_hygiene` (`low` / `info`) without inflating security severity.
"""

import ast
import re
from typing import List, Set

from backend.scanners.masking import sanitize_text
from backend.scanners.rules.base import BaseRule, RuleMatch

_CODE_EXTS: Set[str] = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
_PY_EXTS: Set[str] = {".py"}
_JS_EXTS: Set[str] = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}


def _line_snippet(lines: List[str], line_no: int) -> str:
    idx = max(0, min(line_no - 1, len(lines) - 1))
    return sanitize_text(lines[idx].strip()[:220]) if lines else ""


class HandRolledAuthCryptoHygieneRule(BaseRule):
    """Detects hand-rolled password hashing or token generation instead of standard libraries."""

    rule_id = "VIBE-HYG-AUTH"
    category = "code_hygiene"
    title = "Hand-Rolled Password/Token Helper Instead of Standard Library"
    severity = "low"
    confidence = "high"
    supported_extensions = _CODE_EXTS
    description = (
        "Flags custom password hashing (raw md5/sha1/sha256) or manual character-loop "
        "token generators where standard libraries (passlib/argon2/bcrypt, secrets, crypto) are cleaner."
    )

    _RAW_HASH_RE = re.compile(
        r"\b(?:hashlib\.(?:md5|sha1|sha256)|crypto\.createHash\(\s*['\"](?:md5|sha1|sha256)['\"]\s*\))"
    )
    _PASSWORD_CTX_RE = re.compile(r"(?:pass(?:word|wd|hash)?|pwd|credential|auth|login)", re.IGNORECASE)
    _WEAK_RAND_RE = re.compile(r"\b(?:random\.(?:choice|randint|randrange)|Math\.random\s*\()")
    _TOKEN_CTX_RE = re.compile(r"(?:token|session|secret|otp|nonce|api_?key|reset_?code|salt)", re.IGNORECASE)

    def scan_file(self, file_path: str, content: str) -> List[RuleMatch]:
        matches: List[RuleMatch] = []
        lines = content.splitlines()
        seen_lines: Set[int] = set()

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue

            window = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 2)])

            if self._RAW_HASH_RE.search(line) and self._PASSWORD_CTX_RE.search(window):
                seen_lines.add(idx)
                matches.append(
                    RuleMatch(
                        rule_id=self.rule_id,
                        category=self.category,
                        title=self.title,
                        severity=self.severity,
                        confidence=self.confidence,
                        file_path=file_path,
                        line_start=idx,
                        line_end=idx,
                        snippet=_line_snippet(lines, idx),
                        evidence=f"Reinvented password/auth hashing helper detected: `{_line_snippet(lines, idx)}`",
                        impact="Custom raw-hash password helpers add boilerplate for salting/iterations and reinvent solved library primitives.",
                        recommendation="Replace with a dedicated password/crypto library such as `passlib`, `argon2-cffi`, `bcrypt`, or `cryptography`.",
                        verification_steps=[
                            "Verify password hashing uses `passlib`/`argon2`/`bcrypt` instead of manual digest calls.",
                            "Confirm existing login/registration tests pass with the library helper.",
                        ],
                    )
                )
            elif idx not in seen_lines and self._WEAK_RAND_RE.search(line) and self._TOKEN_CTX_RE.search(window):
                seen_lines.add(idx)
                matches.append(
                    RuleMatch(
                        rule_id=self.rule_id,
                        category=self.category,
                        title=self.title,
                        severity=self.severity,
                        confidence=self.confidence,
                        file_path=file_path,
                        line_start=idx,
                        line_end=idx,
                        snippet=_line_snippet(lines, idx),
                        evidence=f"Manual token/ID generation using non-idiomatic RNG loop: `{_line_snippet(lines, idx)}`",
                        impact="Hand-rolled character loops for tokens or session IDs are verbose and unnecessary when built-in generators exist.",
                        recommendation="Use Python `secrets.token_urlsafe(32)` / `uuid.uuid4()` or Node `crypto.randomBytes(32).toString('hex')`.",
                        verification_steps=[
                            "Replace custom character-picking loop with `secrets.token_urlsafe()` or `crypto.randomBytes()`.",
                        ],
                    )
                )

        return matches


class HandRolledSanitizationHygieneRule(BaseRule):
    """Detects chained manual string .replace() HTML escaping instead of standard escaping libraries."""

    rule_id = "VIBE-HYG-SANITIZE"
    category = "code_hygiene"
    title = "Hand-Rolled String Replacement Sanitizer Instead of Standard Escaper"
    severity = "info"
    confidence = "high"
    supported_extensions = _CODE_EXTS
    description = (
        "Flags chained manual `.replace('<', '&lt;')` escaping helpers where `html.escape()` "
        "or `DOMPurify` / `escape-html` is shorter and cleaner."
    )

    _HTML_REPLACE_CHAIN_RE = re.compile(
        r"""\.replace\(\s*['"][<>&"']['"]\s*,\s*['"]&(?:lt|gt|amp|quot|#39);['"]\s*\)\s*\.replace\(""",
        re.IGNORECASE,
    )

    def scan_file(self, file_path: str, content: str) -> List[RuleMatch]:
        matches: List[RuleMatch] = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue
            if self._HTML_REPLACE_CHAIN_RE.search(line):
                is_py = file_path.lower().endswith(".py")
                rec = (
                    "Use Python's built-in `html.escape(value, quote=True)` instead of chained `.replace()` calls."
                    if is_py
                    else "Use `DOMPurify.sanitize(value)` or `escape-html` instead of chained `.replace()` calls."
                )
                matches.append(
                    RuleMatch(
                        rule_id=self.rule_id,
                        category=self.category,
                        title=self.title,
                        severity=self.severity,
                        confidence=self.confidence,
                        file_path=file_path,
                        line_start=idx,
                        line_end=idx,
                        snippet=_line_snippet(lines, idx),
                        evidence=f"Chained manual HTML `.replace()` sanitization: `{_line_snippet(lines, idx)}`",
                        impact="Chained `.replace()` escaping is noisy, easy to miss edge-case entities, and duplicates standard library behavior.",
                        recommendation=rec,
                        verification_steps=[
                            "Replace chained `.replace()` calls with `html.escape()` or `DOMPurify`.",
                        ],
                    )
                )

        return matches


class VerboseValidationBoilerplateRule(BaseRule):
    """Detects repetitive manual input-validation boilerplate instead of Pydantic / Zod schemas."""

    rule_id = "VIBE-HYG-VALIDATION"
    category = "code_hygiene"
    title = "Repetitive Manual Input Validation Boilerplate"
    severity = "info"
    confidence = "medium"
    supported_extensions = _CODE_EXTS
    description = (
        "Flags clusters of 4+ repetitive manual type/presence checks (`isinstance`, `typeof`, "
        "`not in payload`, `!body.field`) where `pydantic` or `zod` declarative schemas are cleaner."
    )

    _CHECK_LINE_RE = re.compile(
        r"^\s*(?:if|elif|else\s+if)\s+(?:"
        r"not\s+isinstance\s*\(|isinstance\s*\(|"
        r"['\"][A-Za-z0-9_]+['\"]\s+not\s+in\s+|"
        r"typeof\s+[A-Za-z0-9_.$\[\]]+\s*[!=]==|"
        r"![A-Za-z0-9_]+\.[A-Za-z0-9_]+"
        r")"
    )

    def scan_file(self, file_path: str, content: str) -> List[RuleMatch]:
        matches: List[RuleMatch] = []
        lines = content.splitlines()
        cluster_start = None
        cluster_count = 0
        last_match_line = -10

        def _flush(end_line: int) -> None:
            if cluster_start is not None and cluster_count >= 4:
                is_py = file_path.lower().endswith(".py")
                rec = (
                    "Consolidate repetitive manual checks into a declarative `pydantic.BaseModel` schema."
                    if is_py
                    else "Consolidate repetitive manual checks into a declarative `zod` (`z.object({...})`) schema."
                )
                matches.append(
                    RuleMatch(
                        rule_id=self.rule_id,
                        category=self.category,
                        title=self.title,
                        severity=self.severity,
                        confidence=self.confidence,
                        file_path=file_path,
                        line_start=cluster_start,
                        line_end=end_line,
                        snippet=_line_snippet(lines, cluster_start),
                        evidence=f"Detected {cluster_count} repetitive manual field/type checks starting at line {cluster_start}.",
                        impact="Hand-written multi-branch field validation adds boilerplate and obscures business logic.",
                        recommendation=rec,
                        verification_steps=[
                            "Replace imperative field/type checks with a `pydantic` or `zod` schema.",
                        ],
                    )
                )

        for idx, line in enumerate(lines, start=1):
            if self._CHECK_LINE_RE.search(line):
                if cluster_start is None or idx - last_match_line > 5:
                    _flush(last_match_line)
                    cluster_start = idx
                    cluster_count = 1
                else:
                    cluster_count += 1
                last_match_line = idx
            elif cluster_start is not None and idx - last_match_line > 5:
                _flush(last_match_line)
                cluster_start = None
                cluster_count = 0

        _flush(last_match_line)
        return matches


class OverlongTangledFunctionRule(BaseRule):
    """Detects overly long or deeply branched/nested functions suitable for modular refactoring."""

    rule_id = "VIBE-HYG-COMPLEXITY"
    category = "code_hygiene"
    title = "Overly Long or Tangled Multi-Branch Function"
    severity = "low"
    confidence = "medium"
    supported_extensions = _CODE_EXTS
    description = (
        "Flags long (>55 lines) or deeply nested / repetitive multi-branch functions where "
        "modular helpers, early returns, or dictionary/map dispatch tables improve readability."
    )

    MAX_FUNC_LINES = 55
    MAX_BRANCH_COUNT = 5

    _JS_FUNC_RE = re.compile(
        r"^\s*(?:export\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)\s*\{"
    )

    def scan_file(self, file_path: str, content: str) -> List[RuleMatch]:
        ext = "." + file_path.rsplit(".", 1)[-1].lower() if "." in file_path else ""
        if ext in _PY_EXTS:
            return self._scan_python(file_path, content)
        if ext in _JS_EXTS:
            return self._scan_js(file_path, content)
        return []

    def _scan_python(self, file_path: str, content: str) -> List[RuleMatch]:
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return []

        lines = content.splitlines()
        matches: List[RuleMatch] = []

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            start = getattr(node, "lineno", 0)
            end = getattr(node, "end_lineno", start)
            span = end - start + 1

            # Count chained if/elif branches inside the function
            max_elif_chain = 0
            for child in ast.walk(node):
                if isinstance(child, ast.If):
                    chain = 1
                    cur = child
                    while len(cur.orelse) == 1 and isinstance(cur.orelse[0], ast.If):
                        chain += 1
                        cur = cur.orelse[0]
                    if chain > max_elif_chain:
                        max_elif_chain = chain

            if span > self.MAX_FUNC_LINES or max_elif_chain >= self.MAX_BRANCH_COUNT:
                reason = (
                    f"Function `{node.name}` spans {span} lines"
                    if span > self.MAX_FUNC_LINES
                    else f"Function `{node.name}` has a {max_elif_chain}-branch if/elif chain"
                )
                matches.append(
                    RuleMatch(
                        rule_id=self.rule_id,
                        category=self.category,
                        title=self.title,
                        severity=self.severity,
                        confidence=self.confidence,
                        file_path=file_path,
                        line_start=start,
                        line_end=end,
                        snippet=_line_snippet(lines, start),
                        evidence=f"{reason} (lines {start}-{end}).",
                        impact="Monolithic or deeply branched functions are harder to read, test, and maintain without regressions.",
                        recommendation="Split into small single-purpose helpers, apply early returns, or replace long `if/elif` chains with a `dict` dispatch table.",
                        verification_steps=[
                            f"Refactor `{node.name}` into smaller focused helpers while preserving identical inputs/outputs.",
                        ],
                    )
                )

        return matches

    def _scan_js(self, file_path: str, content: str) -> List[RuleMatch]:
        lines = content.splitlines()
        matches: List[RuleMatch] = []
        i = 0
        while i < len(lines):
            m = self._JS_FUNC_RE.match(lines[i])
            if not m:
                i += 1
                continue

            func_name = m.group(1) or m.group(2) or "anonymous"
            start = i + 1
            depth = lines[i].count("{") - lines[i].count("}")
            j = i + 1
            else_if_count = 0
            while j < len(lines) and depth > 0:
                ln = lines[j]
                if re.search(r"\belse\s+if\s*\(", ln):
                    else_if_count += 1
                depth += ln.count("{") - ln.count("}")
                j += 1

            end = j
            span = end - start + 1
            if span > self.MAX_FUNC_LINES or else_if_count >= self.MAX_BRANCH_COUNT - 1:
                reason = (
                    f"Function `{func_name}` spans {span} lines"
                    if span > self.MAX_FUNC_LINES
                    else f"Function `{func_name}` has {else_if_count + 1} chained if/else-if branches"
                )
                matches.append(
                    RuleMatch(
                        rule_id=self.rule_id,
                        category=self.category,
                        title=self.title,
                        severity=self.severity,
                        confidence=self.confidence,
                        file_path=file_path,
                        line_start=start,
                        line_end=end,
                        snippet=_line_snippet(lines, start),
                        evidence=f"{reason} (lines {start}-{end}).",
                        impact="Overlong or deeply branched functions increase cognitive load and duplicate control flow.",
                        recommendation="Extract small focused helpers, use early returns, or replace repetitive `else if` chains with a `Map` or object lookup.",
                        verification_steps=[
                            f"Refactor `{func_name}` into modular helpers without changing runtime behavior.",
                        ],
                    )
                )
            i = max(i + 1, j)

        return matches
