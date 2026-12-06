# VibeCheck

> **"Vibe se code banao, check karke ship karo."**
> AI-Assisted Application Security, Auto-Remediation & Verification Workbench

VibeCheck inspects uploaded `.zip` archives and public HTTPS GitHub repositories without ever executing untrusted code. It combines deterministic static rules, Python AST taint analysis, optional live LLM security review (Gemini / OpenAI / Ollama), automatic secret masking, isolated sandbox patching, before/after verification rescans, and plain-English explanations designed for vibe-coders and developers.

---

## Key Capabilities

- **Hardened Code Intake (`.zip` + Public GitHub HTTPS):**
  - Zip-slip, symlink, and archive-bomb protection (`1 GB` archive cap, `1 GB` uncompressed cap, `10,000` files max).
  - Public `https://github.com/owner/repo` shallow-clone intake (`--depth 1`, `shell=False`, SSRF/private-IP and argument-injection guards).
- **Hybrid Security Scanner (19 Deterministic Rules + Python AST + Optional Live AI):**
  - **16 text/pattern rules** + **3 Python AST rules** (`VIBE-PY-AST-SQLI`, `VIBE-PY-AST-CMDI`, `VIBE-PY-AST-DESER`) across 5 categories (`hardcoded-secret`, `dangerous-js`, `injection`, `frontend-risk`, `insecure-config`).
  - **Live AI Code Discovery & Enrichment:** Supports **Gemini** (`gemini-3.5-flash-lite` / `gemini-3.5-flash`), **OpenAI** (`gpt-4o-mini`), and **Ollama** (`qwen2.5-coder:7b`) with request/session-scoped API keys (never persisted to disk) and automatic deterministic offline fallback.
  - **Zero-Execution & Secret Masking:** Source code is never executed, imported, or compiled. API keys, tokens, and private keys are automatically redacted before storage, LLM prompts, or UI rendering.
- **Human-in-the-Loop Sandbox Patching & Verification Rescan:**
  - Generates unified diff previews and requires explicit human approval (`confirm_approval=True`) before modifying an isolated sandbox copy (original workspace and `backend/scanners/rules/` remain untouched).
  - Automatically runs a verification rescan after patching, computes Before/After KPIs (`RESOLVED`, `STILL_PRESENT`, `NEW`, `NOT_VERIFIABLE`), and packages a downloadable patched `.zip`.
- **Plain-English "View Explanation" Mode:**
  - Every remediation proposal and applied fix includes a 3-part jargon-free breakdown (*What Was Wrong*, *Why It Matters / Real-World Risk*, and *What We Changed & How It Works*) backed by rule-specific deterministic templates and AI context.
- **Studio-Grade Multi-View Frontend (`frontend/`):**
  - **Landing Page** with interactive live scan/diff/rescan preview, 5-step pipeline showcase, Feature Bento Grid, and Honesty Edge callout.
  - **Session-Scoped Auth & Guest Workspace** (PBKDF2-HMAC-SHA256 + instant guest mode).
  - **Security Workbench** with Dark/Light themes, Quick Sample Lab, Scan History, Findings Inspector, Consolidated 32 KiB AI Repair Prompt, Structured Fix Report, and Scan Comparison.

---

## Phase Implementation Status

| Phase | Gate Name | Status | Summary |
|---|---|---|---|
| **Phase 1** | Foundation & Contracts | **PASSED** | Core schemas, JSON contracts, FastAPI readiness `/health`, baseline tests. |
| **Phase 2** | Secure Source Code Intake | **PASSED** | `.zip` & GitHub HTTPS intake, archive safety limits, zip-slip/bomb protection, sandboxed staging. |
| **Phase 3** | Security Scanner Integration | **PASSED** | 19 deterministic + Python AST rules, optional live LLM analyzer, secret masking, zero-execution guarantee. |
| **Phase 4** | Findings & Remediation | **PASSED** | Deduplication, prompt-injection-hardened 32 KiB repair prompt, plain-English explanations. |
| **Phase 5** | Rescan Comparison & Verification | **PASSED** | Deterministic finding matcher (`RESOLVED`, `STILL_PRESENT`, `NEW`, `NOT_VERIFIABLE`), honest resolution guards. |
| **Phase 6** | End-to-End MVP | **PASSED** | Full user journey from intake to human-approved sandbox patching, rescan verification, and patched ZIP download. |
| **Phase 7** | Release Gate | **PASSED** | Release qualification audit, secret hygiene, and full regression suite passing (`167` tests, `7/7` phases). |

Detailed specifications and evidence are documented in [CHECKPOINTS.md](CHECKPOINTS.md).

---

## Rule Catalog (19 Deterministic + AST Rules)

| Rule ID | Category | Title | Severity | Target Files |
|---|---|---|---|---|
| `VIBE-SEC-KEY` | `hardcoded-secret` | Exposed Production API Key or Access Token | Critical | All text files |
| `VIBE-SEC-CRED` | `hardcoded-secret` | Hardcoded Password or Client Secret | High | `.py`, `.js`, `.ts`, `.env`, configs |
| `VIBE-SEC-PRIVKEY` | `hardcoded-secret` | Hardcoded Private Key Material | Critical | All text files |
| `VIBE-JS-EVAL` | `dangerous-js` | Dangerous JavaScript `eval()` Invocation | High | `.js`, `.jsx`, `.ts`, `.tsx`, `.html` |
| `VIBE-JS-INNERHTML` | `dangerous-js` | Unsafe Assignment to `innerHTML` | Medium | `.js`, `.jsx`, `.ts`, `.tsx`, `.html` |
| `VIBE-JS-NEWFUNC` | `dangerous-js` | Dynamic Code Construction via `Function` Constructor | High | `.js`, `.jsx`, `.ts`, `.tsx` |
| `VIBE-INJ-SQL` | `injection` | Potential SQL Injection via String Interpolation | Critical | `.py`, `.js`, `.ts`, `.mjs` |
| `VIBE-INJ-SHELL` | `injection` | Potential Command Injection via Shell Execution | Critical | `.py`, `.js`, `.ts`, `.mjs` |
| `VIBE-INJ-DYNAMIC` | `injection` | Unsafe Dynamic Python `eval()` or `exec()` Execution | High | `.py`, `.pyw` |
| `VIBE-PY-AST-SQLI` | `injection` | AST Taint-Aware SQL Injection Risk | Critical | `.py`, `.pyw` |
| `VIBE-PY-AST-CMDI` | `injection` | AST Unsafe Command or Code Execution | Critical | `.py`, `.pyw` |
| `VIBE-PY-AST-DESER` | `injection` | AST Unsafe Deserialization Call | High | `.py`, `.pyw` |
| `VIBE-FE-INLINE` | `frontend-risk` | Inline JavaScript Event Handler in Markup | Medium | `.html`, `.vue`, `.svelte`, `.jsx` |
| `VIBE-FE-DANGEROUS-HTML` | `frontend-risk` | Potentially Unsafe HTML Injection (`dangerouslySetInnerHTML`) | High | `.jsx`, `.tsx`, `.js`, `.ts` |
| `VIBE-FE-HTTP-RESOURCE` | `frontend-risk` | Insecure Cleartext HTTP Resource Reference | Medium | `.html`, `.jsx`, `.tsx`, `.js` |
| `VIBE-CFG-TLS` | `insecure-config` | Disabled TLS / SSL Certificate Verification | Critical | `.py`, `.js`, `.ts`, `.env` |
| `VIBE-CFG-DEBUG` | `insecure-config` | Debug Mode Enabled in Application Configuration | High | `.py`, `.env`, `.ini`, `.yaml` |
| `VIBE-CFG-CORS` | `insecure-config` | Permissive Wildcard CORS with Credentials | High | `.py`, `.js`, `.ts`, `.mjs` |
| `VIBE-CFG-COOKIE` | `insecure-config` | Insecure Cookie Missing `Secure` or `HttpOnly` | Medium | `.py`, `.js`, `.ts` |

*(Plus `VIBE-AI-REVIEW` findings when a live LLM provider is configured.)*

---

## API Endpoints

- `GET /` — Multi-view VibeCheck UI (`frontend/index.html`, `/static/styles.css`, `/static/app.js`)
- `GET /health` — Service readiness probe
- `POST /api/v1/auth/register`, `/login`, `/guest`, `/logout` — Session-scoped authentication & guest workspace
- `GET /api/v1/samples` & `POST /api/v1/samples/{sample_name}/analyze` — Built-in vulnerable/corrected sample lab
- `POST /api/v1/scans` — Upload `.zip` archive and run baseline scan
- `POST /api/v1/scans/github` — Shallow-clone and scan a public `https://github.com/` repository
- `GET /api/v1/scans`, `GET /api/v1/scans/{scan_id}`, `DELETE /api/v1/scans` — Manage stored scans
- `POST /api/v1/llm/test` — Test live LLM provider connectivity (Gemini / OpenAI / Ollama)
- `GET /api/v1/scans/{scan_id}/repair-prompt` — Retrieve 32 KiB prompt-injection-hardened repair prompt
- `GET /api/v1/scans/{scan_id}/remediation/proposals` — Retrieve remediation proposals with plain-English explanations
- `POST /api/v1/scans/{scan_id}/remediation/apply` & `/apply-fixes` — Apply approved fixes in an isolated sandbox & auto-rescan
- `GET /api/v1/scans/{scan_id}/remediation/download` — Download patched project `.zip`
- `POST /api/v1/scans/{baseline_scan_id}/rescan` & `POST /api/v1/scans/compare` — Rescan & before/after comparison
- `GET /api/v1/phases` — Live status across Phases 1–7

---

## Running Locally & Verification

### Start the App (Frontend + Backend)
```bash
# Windows
py -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# macOS / Linux
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000/` in your browser (API docs at `http://127.0.0.1:8000/docs`).

### Run Automated Tests & Release Gate Checks
```bash
# Full pytest suite (167 tests)
py -m pytest

# All 7 phase checkpoint gates
py scripts/phase_check.py --all
```
