"""Pytest configuration isolating test scan/workspace storage from the live workbench store."""

import os
from pathlib import Path
import shutil
import tempfile

_PYTEST_WORKSPACE_DIR = Path(tempfile.mkdtemp(prefix="vibecheck_pytest_")).resolve()
os.environ["VIBECHECK_WORKSPACE_DIR"] = str(_PYTEST_WORKSPACE_DIR)


def pytest_sessionfinish(session, exitstatus):
    """Clean up temporary pytest workspace and store after test session."""
    shutil.rmtree(_PYTEST_WORKSPACE_DIR, ignore_errors=True)
