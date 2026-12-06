"""Sensitive data redaction and masking utilities for security findings."""

import re
from typing import Optional

# Common secret pattern regexes for secondary defense-in-depth masking
SECRET_PATTERNS = [
    re.compile(r"((?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,})"),
    re.compile(r"(AIzaSy[0-9A-Za-z-_]{33})"),
    re.compile(r"(gh[pousr]_[0-9a-zA-Z]{36})"),
    re.compile(r"(xox[baprs]-[0-9a-zA-Z-]{10,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
]

# Extended patterns for private keys, assignments, Bearer tokens, and JSON secrets
PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN (?:[A-Z0-9_-]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9_-]+ )?PRIVATE KEY-----"
)
QUOTED_ASSIGNMENT_REGEX = re.compile(
    r"""(?i)\b(password|passwd|pwd|client_secret|api_secret|api_key|auth_token|access_token|secret_key|db_pass)\b(\s*[:=]\s*)(['"])([^'"\r\n]{4,})(['"])"""
)
UNQUOTED_ASSIGNMENT_REGEX = re.compile(
    r"""(?i)\b(password|passwd|pwd|client_secret|api_secret|api_key|auth_token|access_token|secret_key|db_pass)\b(\s*[:=]\s*)([^\s'"#;`]{4,})"""
)
BEARER_REGEX = re.compile(r"""(?i)\b(Bearer\s+)([A-Za-z0-9_\-\.]{15,})""")
JSON_SECRET_REGEX = re.compile(
    r"""(?i)"(password|passwd|client_secret|api_key|api_secret|secret|token)"(\s*:\s*")([^"\r\n]{4,})(")"""
)
ADDITIONAL_TOKEN_PATTERNS = [
    re.compile(r"((?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,})"),
    re.compile(r"(AIzaSy[0-9A-Za-z-_]{20,})"),
    re.compile(r"(gh[pousr]_[0-9a-zA-Z]{20,})"),
    re.compile(r"(xox[baprs]-[0-9a-zA-Z-]{10,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
]


def _already_masked(value: str) -> bool:
    """Return True if value already contains a redaction marker."""
    return "****" in value or "[REDACTED" in value


def mask_secret(secret: str) -> str:
    """Mask a secret value so sensitive credentials are never leaked in plain text.
    
    Examples:
        sk_test_51MzXYZ1234567890abcdef -> sk_test_****cdef
        AIzaSyA12345678901234567890123456 -> AIzaSy****3456
        supersecretpassword -> supe****word
    """
    if not secret:
        return "[REDACTED]"

    clean_secret = secret.strip().strip("'\"`")
    if _already_masked(clean_secret):
        return clean_secret

    length = len(clean_secret)

    if length <= 8:
        return "****"

    # Known structured key prefixes
    for prefix in ("sk_live_", "sk_test_", "pk_live_", "pk_test_", "AIzaSy", "ghp_", "AKIA"):
        if clean_secret.startswith(prefix):
            suffix_len = min(4, max(2, length - len(prefix) - 4))
            suffix = clean_secret[-suffix_len:] if suffix_len > 0 else ""
            return f"{prefix}****{suffix}"

    # Generic masking: show first 4 and last 4
    prefix_len = min(4, length // 4)
    suffix_len = min(4, length // 4)
    return f"{clean_secret[:prefix_len]}****{clean_secret[-suffix_len:]}"


def _scrub_known_patterns(text: str) -> str:
    """Apply baseline SECRET_PATTERNS sweep to text."""
    sanitized = text
    for pattern in SECRET_PATTERNS:
        matches = pattern.findall(sanitized)
        for match in matches:
            if isinstance(match, tuple):
                match = match[0]
            if match and len(match) > 6 and not _already_masked(match):
                sanitized = sanitized.replace(match, mask_secret(match))
    return sanitized


def scrub_all_secrets(text: str) -> str:
    """Defense-in-depth sanitization of sensitive values across text buffers.

    Note: Static pattern-based redaction provides best-effort defense-in-depth for
    recognized credential shapes and private-key blocks; it cannot guarantee universal
    detection of arbitrary secrets or custom encodings.
    """
    if not text:
        return ""

    sanitized = text

    # 1. Redact full private key blocks first
    if "-----BEGIN" in sanitized:
        sanitized = PRIVATE_KEY_PATTERN.sub("[REDACTED_PRIVATE_KEY_BLOCK]", sanitized)

    # 2. Redact quoted credential variable assignments (skip env lookups or already masked)
    def _mask_quoted_assignment(match: re.Match) -> str:
        val = match.group(4)
        if _already_masked(val):
            return match.group(0)
        return f"{match.group(1)}{match.group(2)}{match.group(3)}{mask_secret(val)}{match.group(5)}"

    sanitized = QUOTED_ASSIGNMENT_REGEX.sub(_mask_quoted_assignment, sanitized)

    # 3. Redact unquoted credential variable assignments
    def _mask_unquoted_assignment(match: re.Match) -> str:
        val = match.group(3)
        if _already_masked(val) or val.startswith(("process.env", "os.getenv", "os.environ")):
            return match.group(0)
        return f"{match.group(1)}{match.group(2)}{mask_secret(val)}"

    sanitized = UNQUOTED_ASSIGNMENT_REGEX.sub(_mask_unquoted_assignment, sanitized)

    # 4. Redact Bearer tokens
    def _mask_bearer(match: re.Match) -> str:
        val = match.group(2)
        if _already_masked(val):
            return match.group(0)
        return f"{match.group(1)}{mask_secret(val)}"

    sanitized = BEARER_REGEX.sub(_mask_bearer, sanitized)

    # 5. Redact JSON credential pairs
    def _mask_json_secret(match: re.Match) -> str:
        val = match.group(3)
        if _already_masked(val):
            return match.group(0)
        return f'"{match.group(1)}"{match.group(2)}{mask_secret(val)}{match.group(4)}'

    sanitized = JSON_SECRET_REGEX.sub(_mask_json_secret, sanitized)

    # 6. Redact specific known token prefixes
    for pat in ADDITIONAL_TOKEN_PATTERNS:
        sanitized = pat.sub(
            lambda m: m.group(1) if _already_masked(m.group(1)) else mask_secret(m.group(1)),
            sanitized,
        )

    # 7. Apply baseline scanner masking patterns
    return _scrub_known_patterns(sanitized)


def sanitize_text(text: str, specific_secret: Optional[str] = None) -> str:
    """Mask specific and recognized secrets within a text snippet or evidence string."""
    if not text:
        return ""

    sanitized = text

    # First, replace the specifically identified secret
    if specific_secret and specific_secret in sanitized:
        masked = mask_secret(specific_secret)
        sanitized = sanitized.replace(specific_secret, masked)

    return scrub_all_secrets(sanitized)


def sanitize_relative_path(path_str: str) -> str:
    """Ensure a file path is clean, relative, and normalized using POSIX forward slashes."""
    if not path_str:
        return ""

    # Convert backslashes
    normalized = path_str.replace("\\", "/").strip()

    # Strip Windows drive letters (e.g. C:/)
    normalized = re.sub(r"^[a-zA-Z]:/", "", normalized)

    # Strip leading slashes
    normalized = normalized.lstrip("/")

    # Strip parent traversal segments
    parts = [p for p in normalized.split("/") if p and p != ".." and p != "."]
    return "/".join(parts)


def sanitize_relative_path(path_str: str) -> str:
    """Ensure a file path is clean, relative, and normalized using POSIX forward slashes."""
    if not path_str:
        return ""

    # Convert backslashes
    normalized = path_str.replace("\\", "/").strip()

    # Strip Windows drive letters (e.g. C:/)
    normalized = re.sub(r"^[a-zA-Z]:/", "", normalized)

    # Strip leading slashes
    normalized = normalized.lstrip("/")

    # Strip parent traversal segments
    parts = [p for p in normalized.split("/") if p and p != ".." and p != "."]
    return "/".join(parts)
