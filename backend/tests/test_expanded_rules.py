"""Tests for the 100-rule Static + AST Security & Code Hygiene Engine and SKILL.md."""

from pathlib import Path
import tempfile

from backend.scanners.engine import ScannerEngine
from backend.scanners.rules import ALL_RULE_CLASSES, get_default_rules

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def test_rule_registry_has_100_unique_rules():
    rules = get_default_rules()
    assert len(ALL_RULE_CLASSES) == 100
    assert len(rules) == 100
    rule_ids = [r.rule_id for r in rules]
    assert len(set(rule_ids)) == 100


def test_master_skill_md_registered():
    skill_path = REPO_ROOT / ".agent" / "skills" / "ultimate-ast-hygiene-security" / "SKILL.md"
    assert skill_path.is_file()
    text = skill_path.read_text(encoding="utf-8")
    assert "ultimate-ast-hygiene-security" in text
    assert "code_hygiene" in text
    assert "Clean scan != 100% secure" in text


def test_expanded_rules_true_positives_and_true_negatives():
    bad_files = {
        "app.py": (
            "import yaml, tempfile, os\n"
            "data = yaml.load(raw)\n"
            "tmp = tempfile.mktemp()\n"
            "os.chmod('/tmp/f', 0o777)\n"
            "try:\n"
            "    do_work()\n"
            "except:\n"
            "    pass\n"
            "assert user.is_admin\n"
            "payload = token.split('.')[1]\n"
        ),
        "client.js": (
            "const { exec } = require('child_process');\n"
            "exec('ls -la');\n"
            "document.write(userHtml);\n"
            "try { risky(); } catch (e) {}\n"
        ),
        "Dockerfile": (
            "FROM python:latest\n"
            "USER root\n"
            "EXPOSE 22\n"
        ),
        ".github/workflows/ci.yml": (
            "on: pull_request_target\n"
            "steps:\n"
            "  - uses: actions/checkout@main\n"
        ),
    }

    good_files = {
        "app.py": (
            "import yaml, tempfile, os, jwt\n"
            "data = yaml.safe_load(raw)\n"
            "with tempfile.NamedTemporaryFile() as tmp:\n"
            "    os.chmod(tmp.name, 0o600)\n"
            "try:\n"
            "    do_work()\n"
            "except ValueError as err:\n"
            "    log_error(err)\n"
            "if not user.is_admin:\n"
            "    raise PermissionError('forbidden')\n"
            "payload = jwt.decode(token, key, algorithms=['HS256'])\n"
        ),
        "client.js": (
            "const { execFile } = require('child_process');\n"
            "execFile('ls', ['-la']);\n"
            "el.textContent = userHtml;\n"
            "try { risky(); } catch (e) { console.error(e); }\n"
        ),
        "Dockerfile": (
            "FROM python:3.12-slim\n"
            "USER appuser\n"
            "EXPOSE 8000\n"
        ),
        ".github/workflows/ci.yml": (
            "on: pull_request\n"
            "steps:\n"
            "  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
        ),
    }

    engine = ScannerEngine()
    with tempfile.TemporaryDirectory() as bad_dir, tempfile.TemporaryDirectory() as good_dir:
        for rel, content in bad_files.items():
            p = Path(bad_dir) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        for rel, content in good_files.items():
            p = Path(good_dir) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")

        bad_findings, bad_cov, _ = engine.scan_workspace(Path(bad_dir))
        good_findings, good_cov, _ = engine.scan_workspace(Path(good_dir))

    assert bad_cov.rules_evaluated == 100
    assert good_cov.rules_evaluated == 100

    bad_ids = {f.rule_id for f in bad_findings}
    for expected in (
        "VIBE-PY-YAML",
        "VIBE-SYS-MKTEMP",
        "VIBE-CFG-CHMOD-777",
        "VIBE-SYS-BARE-EXCEPT",
        "VIBE-SYS-ASSERT-AUTH",
        "VIBE-HYG-JWT-SPLIT",
        "VIBE-JS-EXEC",
        "VIBE-JS-DOCWRITE",
        "VIBE-SYS-EMPTY-CATCH",
        "VIBE-IAC-DOCKER-LATEST",
        "VIBE-IAC-DOCKER-ROOT",
        "VIBE-IAC-DOCKER-SSH",
        "VIBE-CI-GHA-PR-TARGET",
        "VIBE-CI-GHA-UNPINNED",
    ):
        assert expected in bad_ids, f"Missing expected rule {expected}"

    assert good_findings == []
