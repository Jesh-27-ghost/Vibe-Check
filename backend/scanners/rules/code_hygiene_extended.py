"""Extended Smart Code Hygiene & Idiomatic Library Advisor rules (9 rules)."""

import re
from typing import List, Type

from backend.scanners.rules.base import BaseRule
from backend.scanners.rules.pattern_factory import PatternRuleSpec, build_rule_classes

_PY = {".py"}
_JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
_CODE = _PY | _JS

_SPECS: List[PatternRuleSpec] = [
    PatternRuleSpec(
        rule_id="VIBE-HYG-RETRY-LOOP",
        category="code_hygiene",
        title="Hand-Rolled Retry / Backoff Sleep Loop Instead of Retry Library",
        severity="info",
        confidence="medium",
        supported_extensions=_PY,
        pattern=re.compile(r"\btime\.sleep\s*\(\s*(?:2\s*\*\*|attempt|retry|backoff)"),
        impact="Custom exponential backoff loops clutter business logic and miss jitter/max-delay guards.",
        recommendation="Use `tenacity` (`@retry(wait=wait_exponential(...))`) instead of manual sleep loops.",
        verification_steps=("Replace manual backoff loop with `tenacity`.",),
    ),
    PatternRuleSpec(
        rule_id="VIBE-HYG-CSV-SPLIT",
        category="code_hygiene",
        title="Manual CSV Line Splitting Instead of csv / PapaParse",
        severity="info",
        confidence="medium",
        supported_extensions=_CODE,
        pattern=re.compile(r"\.split\(\s*['\"],['\"]\s*\).*\b(?:csv|row|header|columns)\b|\b(?:csv|row|header|columns)\b.*\.split\(\s*['\"],['\"]\s*\)", re.IGNORECASE),
        impact="Splitting CSV rows with `.split(',')` breaks on quoted commas and escaped newlines.",
        recommendation="Use Python's `csv.DictReader` or JS `papaparse` / `csv-parse`.",
        verification_steps=("Parse CSV data with `csv` stdlib or `papaparse`.",),
    ),
    PatternRuleSpec(
        rule_id="VIBE-HYG-URL-CONCAT",
        category="code_hygiene",
        title="Manual Query String Concatenation Instead of URLSearchParams / urlencode",
        severity="info",
        confidence="medium",
        supported_extensions=_CODE,
        pattern=re.compile(r"""['"][?&][A-Za-z0-9_]+=['"]\s*\+\s*|\?\$\{[^}]+\}&"""),
        impact="Hand-concatenating URL query parameters risks broken encoding and parameter injection.",
        recommendation="Use `urllib.parse.urlencode()` (Python) or `new URLSearchParams()` (JS/TS).",
        verification_steps=("Build query strings with `urlencode()` or `URLSearchParams`.",),
    ),
    PatternRuleSpec(
        rule_id="VIBE-HYG-PATH-JOIN-OPEN",
        category="code_hygiene",
        title="Verbose os.path.join() + open() Boilerplate Instead of pathlib.Path",
        severity="info",
        confidence="low",
        supported_extensions=_PY,
        pattern=re.compile(r"\bopen\s*\(\s*os\.path\.join\s*\("),
        impact="Nesting `os.path.join` inside `open()` is verbose compared to modern `pathlib.Path`.",
        recommendation="Use `pathlib.Path(base) / name` with `.read_text()` or `.open()`.",
        verification_steps=("Prefer `pathlib.Path` over `os.path.join`.",),
    ),
    PatternRuleSpec(
        rule_id="VIBE-HYG-DICT-GET",
        category="code_hygiene",
        title="Verbose Key-Presence Ternary Instead of dict.get()",
        severity="info",
        confidence="medium",
        supported_extensions=_PY,
        pattern=re.compile(r"""\b([A-Za-z_][A-Za-z0-9_]*)\[['"][A-Za-z0-9_]+['"]\]\s+if\s+['"][A-Za-z0-9_]+['"]\s+in\s+\1\b"""),
        impact="Writing `d['k'] if 'k' in d else default` is verbose boilerplate.",
        recommendation="Use idiomatic `d.get('k', default)`.",
        verification_steps=("Simplify ternary key check to `dict.get()`.",),
    ),
    PatternRuleSpec(
        rule_id="VIBE-HYG-JWT-SPLIT",
        category="code_hygiene",
        title="Hand-Rolled JWT Base64 String Splitting Instead of PyJWT / jose",
        severity="low",
        confidence="high",
        supported_extensions=_CODE,
        pattern=re.compile(r"""\.split\(\s*['"]\.['"]\s*\)\s*\[\s*1\s*\]"""),
        impact="Manually splitting JWTs on `.` and base64-decoding skips signature and exp checks.",
        recommendation="Use `PyJWT` (`jwt.decode`) or `jose` (`jwtVerify`) instead of manual `.split('.')`.",
        verification_steps=("Parse and verify JWTs with `PyJWT` or `jose`.",),
    ),
    PatternRuleSpec(
        rule_id="VIBE-HYG-DATE-SLICE",
        category="code_hygiene",
        title="Fragile ISO Date String Slicing Instead of datetime / date-fns",
        severity="info",
        confidence="low",
        supported_extensions=_CODE,
        pattern=re.compile(r"\b(?:date_str|timestamp|iso_date|created_at)\s*\[\s*:\s*10\s*\]"),
        impact="Slicing `[:10]` on date strings breaks on timezone offsets and non-padded formats.",
        recommendation="Use `datetime.fromisoformat()` (Python) or `Intl.DateTimeFormat` / `date-fns` (JS).",
        verification_steps=("Use standard date parsing/formatting APIs.",),
    ),
    PatternRuleSpec(
        rule_id="VIBE-HYG-XML-STRING",
        category="code_hygiene",
        title="Hand-Built XML/HTML Tag Concatenation Instead of Template/Builder",
        severity="info",
        confidence="medium",
        supported_extensions=_CODE,
        pattern=re.compile(r"""['"]<[A-Za-z]+>['"]\s*\+\s*[^+]+\+\s*['"]</[A-Za-z]+>['"]"""),
        impact="String-concatenated XML/HTML tags are noisy and prone to unescaped delimiter bugs.",
        recommendation="Use a proper serializer/template engine or JSX/ElementTree builder.",
        verification_steps=("Replace raw tag concatenation with a template or builder.",),
    ),
    PatternRuleSpec(
        rule_id="VIBE-HYG-LOOP-APPEND",
        category="code_hygiene",
        title="Verbose Empty List + .append() Loop Where Comprehension/map Fits",
        severity="info",
        confidence="low",
        supported_extensions=_PY,
        pattern=re.compile(r"^\s*for\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+[^:]+:\s*[A-Za-z_][A-Za-z0-9_]*\.append\("),
        impact="Single-line `for ...: out.append(...)` loops are more verbose than Python comprehensions.",
        recommendation="Use an idiomatic list comprehension `[transform(x) for x in items]`.",
        verification_steps=("Convert trivial `for ...: append(...)` to a list comprehension.",),
    ),
]

CODE_HYGIENE_EXTENDED_RULES: List[Type[BaseRule]] = build_rule_classes(_SPECS)
