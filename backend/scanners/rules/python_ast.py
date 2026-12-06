"""Python AST & taint-aware static security analysis rules."""

import ast
from typing import List, Set

from backend.scanners.rules.base import BaseRule, RuleMatch

_USER_INPUT_ATTRS = frozenset({"args", "form", "json", "values", "data", "cookies", "headers", "GET", "POST"})
_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"})


def _extract_snippet(lines: List[str], lineno: int) -> str:
    idx = max(0, lineno - 1)
    if idx < len(lines):
        return lines[idx].strip()[:240]
    return ""


def _expr_is_dynamic_sql(node: ast.AST, tainted_vars: Set[str]) -> bool:
    """Return True if an AST expression represents dynamically constructed or tainted SQL."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            return True
    if isinstance(node, ast.Name) and node.id in tainted_vars:
        return True
    return False


def _expr_has_taint(node: ast.AST, tainted_vars: Set[str]) -> bool:
    """Check if an AST expression references user input, tainted vars, or dynamic formatting."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tainted_vars:
            return True
        if isinstance(sub, ast.Attribute):
            if isinstance(sub.value, ast.Name) and sub.value.id in ("request", "req"):
                if sub.attr in _USER_INPUT_ATTRS:
                    return True
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Name) and sub.func.id == "input":
                return True
    return False


class PythonASTTaintSQLiRule(BaseRule):
    """AST-based taint-aware detection for SQL injection in Python execute() calls."""

    rule_id = "VIBE-PY-AST-SQLI"
    category = "injection"
    title = "AST Taint-Aware SQL Injection Risk"
    severity = "critical"
    confidence = "high"
    supported_extensions = {".py"}
    description = "Detects dynamically formatted or tainted SQL queries passed to database execute() calls."

    def scan_file(self, file_path: str, content: str) -> List[RuleMatch]:
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return []

        lines = content.splitlines()
        matches: List[RuleMatch] = []
        seen_lines: Set[int] = set()

        def visit_block(stmts: List[ast.stmt], tainted: Set[str]) -> None:
            local_taint = set(tainted)
            for stmt in stmts:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn_taint = set(local_taint)
                    for arg in stmt.args.args + stmt.args.kwonlyargs:
                        fn_taint.add(arg.arg)
                    visit_block(stmt.body, fn_taint)
                    continue

                if isinstance(stmt, ast.Assign):
                    if _expr_has_taint(stmt.value, local_taint) or _expr_is_dynamic_sql(stmt.value, local_taint):
                        for target in stmt.targets:
                            if isinstance(target, ast.Name):
                                local_taint.add(target.id)

                for node in ast.walk(stmt):
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                        if node.func.attr in ("execute", "executemany") and node.args:
                            query_arg = node.args[0]
                            if _expr_is_dynamic_sql(query_arg, local_taint):
                                lineno = getattr(node, "lineno", 1)
                                if lineno in seen_lines:
                                    continue
                                seen_lines.add(lineno)
                                snippet = _extract_snippet(lines, lineno)
                                matches.append(
                                    RuleMatch(
                                        rule_id=self.rule_id,
                                        category=self.category,
                                        title=self.title,
                                        severity=self.severity,
                                        confidence=self.confidence,
                                        file_path=file_path,
                                        line_start=lineno,
                                        line_end=getattr(node, "end_lineno", lineno) or lineno,
                                        snippet=snippet,
                                        evidence=f"AST detected dynamic/tainted SQL expression in `{node.func.attr}()` at line {lineno}.",
                                        impact="Attackers can manipulate SQL query structure to read, modify, or delete database records.",
                                        recommendation="Pass a static SQL string with parameter placeholders (e.g. `cursor.execute('SELECT ... WHERE id = %s', (user_id,))`).",
                                        verification_steps=[
                                            "Replace f-strings, concatenation, or .format() in SQL queries with parameterized placeholders.",
                                            "Re-run VibeCheck scan to confirm AST SQLi finding is resolved.",
                                        ],
                                    )
                                )

        visit_block(tree.body, set())
        return matches


class PythonASTCommandExecRule(BaseRule):
    """AST-based detection for unsafe OS command execution and dynamic Python eval/exec."""

    rule_id = "VIBE-PY-AST-CMDI"
    category = "injection"
    title = "AST Unsafe Command or Code Execution"
    severity = "critical"
    confidence = "high"
    supported_extensions = {".py"}
    description = "Detects subprocess shell=True, os.system/popen, and eval/exec calls via Python AST."

    def scan_file(self, file_path: str, content: str) -> List[RuleMatch]:
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return []

        lines = content.splitlines()
        matches: List[RuleMatch] = []
        seen_lines: Set[int] = set()

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            lineno = getattr(node, "lineno", 1)
            if lineno in seen_lines:
                continue

            triggered_reason = None

            # subprocess.*(..., shell=True)
            if isinstance(node.func, ast.Attribute) and node.func.attr in _SUBPROCESS_FUNCS:
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            triggered_reason = f"subprocess.{node.func.attr}() called with shell=True"
                            break
                    if node.func.attr in ("getoutput", "getstatusoutput"):
                        triggered_reason = f"subprocess.{node.func.attr}() executes via system shell"

            # os.system(...) / os.popen(...)
            elif isinstance(node.func, ast.Attribute) and node.func.attr in ("system", "popen"):
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                    triggered_reason = f"os.{node.func.attr}() invokes a shell subcommand"

            # eval(...) / exec(...)
            elif isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                triggered_reason = f"Built-in `{node.func.id}()` executes arbitrary Python code"

            if triggered_reason:
                seen_lines.add(lineno)
                matches.append(
                    RuleMatch(
                        rule_id=self.rule_id,
                        category=self.category,
                        title=self.title,
                        severity=self.severity,
                        confidence=self.confidence,
                        file_path=file_path,
                        line_start=lineno,
                        line_end=getattr(node, "end_lineno", lineno) or lineno,
                        snippet=_extract_snippet(lines, lineno),
                        evidence=f"AST detected {triggered_reason} at line {lineno}.",
                        impact="Arbitrary OS command execution or remote code execution if untrusted data reaches the call.",
                        recommendation="Use `subprocess.run([...], shell=False, check=True)` with an argument list and avoid `eval()`/`exec()`.",
                        verification_steps=[
                            "Pass an explicit argument list to subprocess with shell=False.",
                            "Replace eval()/exec() with ast.literal_eval() or explicit dispatch.",
                        ],
                    )
                )

        return matches


class PythonASTUnsafeDeserRule(BaseRule):
    """AST-based detection for unsafe deserialization (pickle, marshal, yaml.load)."""

    rule_id = "VIBE-PY-AST-DESER"
    category = "insecure-config"
    title = "AST Unsafe Deserialization Call"
    severity = "high"
    confidence = "high"
    supported_extensions = {".py"}
    description = "Detects pickle.load/loads, marshal.load/loads, and yaml.load without SafeLoader."

    def scan_file(self, file_path: str, content: str) -> List[RuleMatch]:
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return []

        lines = content.splitlines()
        matches: List[RuleMatch] = []
        seen_lines: Set[int] = set()

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue

            lineno = getattr(node, "lineno", 1)
            if lineno in seen_lines:
                continue

            mod_name = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            attr = node.func.attr
            reason = None

            if mod_name in ("pickle", "cPickle", "marshal") and attr in ("load", "loads"):
                reason = f"{mod_name}.{attr}() can execute arbitrary code on untrusted input"
            elif mod_name == "yaml" and attr == "load":
                has_safe_loader = False
                for kw in node.keywords:
                    if kw.arg == "Loader":
                        loader_name = ""
                        if isinstance(kw.value, ast.Name):
                            loader_name = kw.value.id
                        elif isinstance(kw.value, ast.Attribute):
                            loader_name = kw.value.attr
                        if loader_name in ("SafeLoader", "CSafeLoader"):
                            has_safe_loader = True
                if not has_safe_loader:
                    reason = "yaml.load() called without SafeLoader"

            if reason:
                seen_lines.add(lineno)
                matches.append(
                    RuleMatch(
                        rule_id=self.rule_id,
                        category=self.category,
                        title=self.title,
                        severity=self.severity,
                        confidence=self.confidence,
                        file_path=file_path,
                        line_start=lineno,
                        line_end=getattr(node, "end_lineno", lineno) or lineno,
                        snippet=_extract_snippet(lines, lineno),
                        evidence=f"AST detected {reason} at line {lineno}.",
                        impact="Deserializing untrusted payloads can lead to arbitrary code execution.",
                        recommendation="Use JSON (`json.loads`) or `yaml.safe_load()` instead of pickle/unsafe yaml.load.",
                        verification_steps=[
                            "Replace unsafe deserialization with json.loads() or yaml.safe_load().",
                        ],
                    )
                )

        return matches
