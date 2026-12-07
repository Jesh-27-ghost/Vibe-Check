---
name: ultimate-ast-hygiene-security
description: >-
  Master Static + AST Security & Code Hygiene specification for VibeCheck.
  Enforces zero execution of untrusted code, strict secret masking, separation
  between security vulnerabilities and code_hygiene library advice, honest
  coverage disclosures, and deterministic fingerprinting.
---

# Ultimate Static + AST Security & Code Hygiene Specification

## 1. Zero-Execution & Containment Invariants
- **Never execute, import, `eval()`, `exec()`, or run package installs** on uploaded `.zip` archives or cloned repositories.
- **Static plain-text & `ast.parse()` only**: Python syntax trees are parsed safely in memory without evaluation.
- **Strict workspace containment**:
  - Reject path traversal (`../`), absolute paths, and symlinks escaping the isolated temporary workspace root.
  - Enforce archive bomb caps (max entry count, max uncompressed size, per-file byte limit) and skip binary files containing null bytes.

## 2. Strict Separation: Security vs. `code_hygiene`
- **Security Categories** (`exposed_secret`, `unsafe_default`, `injection_taint`, `auth_access_flaw`, `supply_chain_risk`, `systems_resilience`, `insecure-config`, `dangerous-js`, `frontend`):
  - Represent exploitable flaws, credential exposure, unsafe production defaults, or operational/supply-chain hazards.
  - Severity calibrated honestly (`critical`, `high`, `medium`, `low`).
- **Code Hygiene & Idiomatic Library Advice** (`code_hygiene`):
  - Represent reinvented helpers, over-verbose boilerplate, custom crypto/auth/sanitization loops, or overly long/tangled functions where standard libraries (`passlib`/`argon2`/`bcrypt`, `secrets`, `html.escape`/`DOMPurify`, `pydantic`/`zod`, `tenacity`, `pathlib`, `csv`) are shorter, safer, and cleaner.
  - Strictly `low` or `info` severity. Never inflate `code_hygiene` items into critical security exploits or mix them into the security posture penalty.

## 3. Mandatory Secret Redaction & Key Rotation
- **Mask every raw secret, API key, token, JWT, DB password, and private key** before persistence, UI rendering, diff generation, or LLM prompt synthesis (e.g., `sk-live-****89ab`).
- Whenever an exposed credential is detected, explicitly instruct the developer to **rotate/revoke the leaked credential** and load replacements from environment variables or a secret manager.

## 4. Honesty & Coverage Disclosure
- **Clean scan != 100% secure.** Every report and prompt must explicitly disclose:
  - Total files scanned, lines evaluated, and active rules evaluated (computed dynamically from the rule registry).
  - Exact skipped files/paths (unsupported extensions, binaries, symlinks, ignored build directories).
  - Static-analysis scope boundaries (cannot prove absence of runtime or business-logic flaws).

## 5. AST-Over-Regex, Fingerprints & Rule Quality Discipline
- Prefer Python `ast.parse()` taint/structural inspection over brittle line regexes wherever syntax structure matters.
- Every finding must emit: `rule_id`, `category`, `severity`, `confidence`, `location` (`file_path`, `line_start`, `snippet`), deterministic `id` fingerprint (`find-...` compatible with `resolved`, `still_present`, `new`, `not_verifiable` rescan diffs), concise `impact` (why risky / why messy), and concrete `recommendation` (fix / recommended library).
- Every new rule must include **true-positive** and **true-negative** tests to keep false positives near zero.
