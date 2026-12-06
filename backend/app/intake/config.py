"""Configuration limits and constants for source code intake."""

import os
from pathlib import Path
import tempfile

# Size and entry limits (configurable via environment variables)
# Default max upload: 1 GB (1024 MB)
MAX_UPLOAD_SIZE_BYTES = int(os.getenv("MAX_UPLOAD_SIZE_MB", "1024")) * 1024 * 1024

# Default max archive entries: 10,000 files
MAX_ARCHIVE_ENTRIES = int(os.getenv("MAX_ARCHIVE_ENTRIES", "10000"))

# Default max total uncompressed size: 1 GB (1024 MB)
MAX_TOTAL_UNCOMPRESSED_BYTES = (
    int(os.getenv("MAX_TOTAL_UNCOMPRESSED_MB", "1024")) * 1024 * 1024
)

# Default max individual extracted file size: 1 GB (1024 MB)
MAX_INDIVIDUAL_FILE_BYTES = (
    int(os.getenv("MAX_INDIVIDUAL_FILE_MB", "1024")) * 1024 * 1024
)

# Directory traversal & tree depth limits
MAX_DIRECTORY_DEPTH = int(os.getenv("MAX_DIRECTORY_DEPTH", "15"))

# Unnecessary or dangerous directories excluded from extraction
IGNORED_DIRECTORIES = frozenset(
    {
        ".git",
        ".svn",
        ".hg",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".idea",
        ".vscode",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".cache",
    }
)

# Dangerous binary executables disallowed in source archives
DISALLOWED_EXTENSIONS = frozenset(
    {
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".elf",
        ".com",
        ".scr",
        ".msi",
        ".apk",
        ".jar",
        ".war",
    }
)

# Default workspace root directory (defaults to system temp dir to keep repo clean)
_WORKSPACE_ENV = os.getenv("VIBECHECK_WORKSPACE_DIR") or os.getenv("VIBESHIELD_WORKSPACE_DIR")
DEFAULT_WORKSPACE_BASE = (
    Path(_WORKSPACE_ENV).resolve()
    if _WORKSPACE_ENV
    else (Path(tempfile.gettempdir()) / "vibecheck_workspaces").resolve()
)
