(() => {
  "use strict";

  const API_BASE = "/api/v1";
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const SEV_COLORS = {
    critical: "var(--sev-critical)",
    high: "var(--sev-high)",
    medium: "var(--sev-medium)",
    low: "var(--sev-low)",
    info: "var(--sev-info)",
  };

  const state = {
    scans: [],
    activeScan: null,
    selectedFindingId: null,
    severityFilter: "ALL",
    hygieneOnlyFilter: false,
    diffLayout: "split", // "split" | "unified"
    proposals: [],
    comparison: null,
    selectedFile: null,
    llmConfig: {
      provider: "offline",
      model: "",
      api_key: "",
      base_url: "",
    },
  };

  // --- DOM Helpers ---
  const $ = (id) => document.getElementById(id);

  function escapeHtml(val) {
    if (val === null || val === undefined) return "";
    return String(val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showAlert(kind, message) {
    const stack = $("alertStack");
    const box = document.createElement("div");
    box.className = `alert ${kind === "error" ? "alert-error" : "alert-success"}`;
    box.innerHTML = `
      <span>${escapeHtml(message)}</span>
      <button class="alert-close" type="button" aria-label="Dismiss">&times;</button>
    `;
    box.querySelector(".alert-close").addEventListener("click", () => box.remove());
    stack.prepend(box);
    setTimeout(() => {
      if (box.parentNode) box.remove();
    }, kind === "error" ? 9000 : 4500);
  }

  async function copyText(text, okMessage) {
    if (!text) {
      showAlert("error", "Nothing available to copy.");
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      showAlert("success", okMessage || "Copied to clipboard.");
    } catch {
      showAlert("error", "Clipboard write failed in this browser context.");
    }
  }

  function formatBytes(bytes) {
    if (!bytes && bytes !== 0) return "";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  // --- Theme, Spotlight & Navigation ---
  function initTheme() {
    applyTheme("dark");
    initCursorSpotlight();
  }

  function applyTheme() {
    document.documentElement.setAttribute("data-theme", "dark");
    localStorage.setItem("vibecheck_theme", "dark");
  }

  function initCursorSpotlight() {
    const spot = $("cursorSpotlight");
    if (!spot) return;
    let raf = null;
    let mx = "50vw";
    let my = "28vh";
    window.addEventListener(
      "pointermove",
      (ev) => {
        mx = `${ev.clientX}px`;
        my = `${ev.clientY}px`;
        if (raf) return;
        raf = requestAnimationFrame(() => {
          raf = null;
          spot.style.setProperty("--mx", mx);
          spot.style.setProperty("--my", my);
        });
      },
      { passive: true }
    );
  }

  function showView(viewName) {
    ["landing", "auth", "workbench"].forEach((v) => {
      const el = $(`view-${v}`);
      if (!el) return;
      const show = v === viewName;
      el.classList.toggle("hidden", !show);
      if (show) {
        el.classList.remove("view-enter");
        void el.offsetWidth;
        el.classList.add("view-enter");
      }
    });
    window.scrollTo({ top: 0, behavior: "instant" });
  }

  // --- Interactive Landing Preview & 5-Step Workflow ---
  const WORKFLOW_STEPS = {
    "1": {
      kicker: "STAGE 01 — HARDENED INTAKE",
      title: "Zero-execution .ZIP & HTTPS GitHub repository staging",
      desc: "Archives are streamed through magic-byte verification, zip-slip traversal blocks, symlink rejection, and 1 GB / 500-file bomb caps. GitHub clones enforce HTTPS-only allowlists, shallow depth, and shell=False.",
    },
    "2": {
      kicker: "STAGE 02 — HYBRID SCAN & MASKING",
      title: "Deterministic rules + Python AST taint checks + automatic secret redaction",
      desc: "Source code is analyzed via regex heuristics and Python AST taint tracking without ever importing or executing files. API keys, tokens, and private keys are masked before storage or LLM enrichment.",
    },
    "3": {
      kicker: "STAGE 03 — AI REPAIR & DIFF PATCH",
      title: "Prompt-injection-hardened remediation & human-approved sandbox patching",
      desc: "Untrusted snippets are fenced inside strict data boundaries to synthesize a project-specific repair prompt. Patchable findings render unified diffs and apply exclusively to an isolated sandbox copy with AST rollback.",
    },
    "4": {
      kicker: "STAGE 04 — VERIFIED RE-SCAN",
      title: "Automatic post-patch rescan inside the isolated workspace",
      desc: "Applying approved fixes immediately triggers a fresh security scan on the patched sandbox so you never rely on unverified claims—measuring exact before vs. after vulnerability counts.",
    },
    "5": {
      kicker: "STAGE 05 — BEFORE/AFTER PROOF",
      title: "Auditable comparison delta & downloadable patched .ZIP",
      desc: "Every finding is classified as Resolved, Still Present, New, or Not Verifiable with explicit scope & coverage disclosures, and the clean patched project can be downloaded as a .zip archive.",
    },
  };

  function initLandingInteractions() {
    document.querySelectorAll(".preview-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.preview;
        document.querySelectorAll(".preview-tab").forEach((b) => b.classList.toggle("active", b === btn));
        ["scan", "diff", "rescan"].forEach((p) => {
          const pane = $(`preview-pane-${p}`);
          if (pane) pane.classList.toggle("hidden", p !== target);
        });
        const badge = $("previewStatusBadge");
        if (badge) {
          if (target === "scan") {
            badge.className = "badge badge-critical";
            badge.textContent = "2 CRITICAL";
          } else if (target === "diff") {
            badge.className = "badge badge-info";
            badge.textContent = "3 PATCHES";
          } else {
            badge.className = "badge badge-resolved";
            badge.textContent = "VERIFIED: 0 CRITICAL";
          }
        }
      });
    });

    document.querySelectorAll(".workflow-step").forEach((btn) => {
      btn.addEventListener("click", () => {
        const step = btn.dataset.step;
        document.querySelectorAll(".workflow-step").forEach((b) => b.classList.toggle("active", b === btn));
        const info = WORKFLOW_STEPS[step];
        if (info) {
          $("wfKicker").textContent = info.kicker;
          $("wfTitle").textContent = info.title;
          $("wfDesc").textContent = info.desc;
        }
      });
    });

    document.querySelectorAll(".pricing-cta").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (state.session) {
          showView("workbench");
        } else {
          enterGuestWorkspace();
        }
      });
    });

    initObsidianCanvas();
    initScrollChoreography();
  }

  function initObsidianCanvas() {
    const canvas = $("heroObsidianCanvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let rafId = null;
    let width = 0;
    let height = 0;
    const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    function resize() {
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = Math.max(1, rect.width);
      height = Math.max(1, rect.height);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    function drawFrame(ts) {
      const scrollBoost = (window.scrollY || 0) * 0.0014;
      const t = (ts || 0) * 0.0005 + scrollBoost;
      ctx.clearRect(0, 0, width, height);

      const cx = width * 0.72;
      const cy = height * 0.48;
      const r = Math.min(width, height) * 0.22;

      // Chaotic amber code filaments on left -> aligned crystalline beams on right
      for (let i = -3; i <= 3; i++) {
        const yBase = cy + i * 26;
        ctx.beginPath();
        for (let step = 0; step <= 14; step++) {
          const frac = step / 14;
          const x = cx - r * 1.9 + frac * (r * 1.9);
          const chaos = (1 - frac) * Math.sin(t * 3.1 + i * 1.7 + step * 0.9) * 14;
          if (step === 0) ctx.moveTo(x, yBase + chaos);
          else ctx.lineTo(x, yBase + chaos);
        }
        ctx.strokeStyle = "rgba(245, 158, 11, 0.24)";
        ctx.lineWidth = 1;
        ctx.stroke();

        // Aligned emerald / electric-blue laser output
        ctx.beginPath();
        ctx.moveTo(cx, cy + i * 12);
        ctx.lineTo(cx + r * 2.1, cy + i * 18);
        ctx.strokeStyle = i % 2 === 0 ? "rgba(59, 130, 246, 0.34)" : "rgba(16, 185, 129, 0.28)";
        ctx.lineWidth = 1.25;
        ctx.stroke();
      }

      // 3D Octahedron Prism (smoked glass + brushed obsidian)
      const cosY = Math.cos(t);
      const sinY = Math.sin(t);
      const cosX = Math.cos(0.45 + Math.sin(t * 0.7) * 0.12);
      const sinX = Math.sin(0.45 + Math.sin(t * 0.7) * 0.12);

      const rawVerts = [
        [0, -1.25, 0],
        [1, 0, 0],
        [0, 0, 1],
        [-1, 0, 0],
        [0, 0, -1],
        [0, 1.25, 0],
      ];

      const verts = rawVerts.map(([vx, vy, vz]) => {
        const x1 = vx * cosY - vz * sinY;
        const z1 = vx * sinY + vz * cosY;
        const y2 = vy * cosX - z1 * sinX;
        const z2 = vy * sinX + z1 * cosX;
        const persp = 3.4 / (3.4 - z2);
        return {
          x: cx + x1 * r * persp,
          y: cy + y2 * r * persp,
          z: z2,
        };
      });

      const faces = [
        [0, 1, 2], [0, 2, 3], [0, 3, 4], [0, 4, 1],
        [5, 2, 1], [5, 3, 2], [5, 4, 3], [5, 1, 4],
      ];

      const sortedFaces = faces
        .map((idxList, fIdx) => ({
          idxList,
          fIdx,
          depth: idxList.reduce((acc, idx) => acc + verts[idx].z, 0) / 3,
        }))
        .sort((a, b) => a.depth - b.depth);

      for (const face of sortedFaces) {
        const [a, b, c] = face.idxList.map((idx) => verts[idx]);
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.lineTo(c.x, c.y);
        ctx.closePath();

        const isFront = face.depth > 0;
        ctx.fillStyle = isFront
          ? face.fIdx % 2 === 0
            ? "rgba(17, 24, 39, 0.72)"
            : "rgba(15, 23, 42, 0.64)"
          : "rgba(9, 10, 15, 0.52)";
        ctx.fill();
        ctx.strokeStyle = isFront ? "rgba(59, 130, 246, 0.55)" : "rgba(16, 185, 129, 0.25)";
        ctx.lineWidth = isFront ? 1.25 : 0.8;
        ctx.stroke();
      }

      if (!reducedMotion) {
        rafId = requestAnimationFrame(drawFrame);
      }
    }

    resize();
    window.addEventListener("resize", resize, { passive: true });
    drawFrame(0);
    if (!reducedMotion && !rafId) {
      rafId = requestAnimationFrame(drawFrame);
    }
  }

  function initScrollChoreography() {
    const track = $("scroll-choreography");
    const termFile = $("choreoTermFile");
    const termStatus = $("choreoTermStatus");
    const termBody = $("choreoTermBody");
    const progressFill = $("choreoProgressFill");
    const buttons = Array.from(document.querySelectorAll(".choreo-stage-btn"));
    if (!track || !termBody || buttons.length === 0) return;

    const STAGES = [
      {
        file: "stage_01_intake.log",
        badge: "STAGE 01 / 04",
        body: [
          "$ vibecheck intake --zip vibe-app.zip",
          "[OK] Magic bytes verified (PK\\x03\\x04)",
          "[OK] Zip-slip & symlink check passed (0 violations)",
          "[OK] Bomb caps: 14 files / 82 KB (< 1 GB limit)",
          "[SAFE] Workspace isolated in temp dir — 0 untrusted executions",
        ].join("\n"),
      },
      {
        file: "stage_02_static_hygiene.json",
        badge: "STAGE 02 / 04",
        body: [
          "1. [CRITICAL] VIBE-SEC-KEY (app.js:3)",
          "   Evidence : const STRIPE = \"sk-live-****89ab\"",
          "2. [HIGH]     VIBE-CFG-DEBUG (server.py:18)",
          "   Evidence : app.run(debug=True)",
          "3. [LOW]      VIBE-HYG-AUTH (code_hygiene • auth.py:9)",
          "   Bloat    : Hand-rolled hashlib.md5 password helper",
          "   Library  : Replace with passlib / argon2-cffi",
        ].join("\n"),
      },
      {
        file: "stage_03_repair_prompt.md",
        badge: "STAGE 03 / 04",
        body: [
          "## 2. Target Vulnerabilities to Remediate",
          "- Rotate exposed key `sk-live-****89ab` -> `process.env.STRIPE_KEY`",
          "- Gate `DEBUG` via `os.getenv(\"DEBUG\") == \"true\"`",
          "",
          "## 3. Code Hygiene & Library Refactoring (Optional)",
          "- [auth.py:9] Refactor `hashlib.md5` -> `argon2.hash(pwd)`",
          "[BOUNDED] 6.4 KB / 32 KiB UTF-8 • Prompt-injection fenced",
        ].join("\n"),
      },
      {
        file: "stage_04_rescan_diff.json",
        badge: "STAGE 04 / 04",
        body: [
          "Rescan Delta Summary:",
          "  resolved_by_checks : 3",
          "  still_present      : 0",
          "  new                : 0",
          "  not_verified       : 0",
          "",
          "Honesty Disclosure: Clean scan != 100% secure.",
          "Static + AST checks prove pattern resolution, not business logic.",
        ].join("\n"),
      },
    ];

    let activeIdx = -1;
    function setStage(idx, pct) {
      const clamped = Math.max(0, Math.min(STAGES.length - 1, idx));
      if (progressFill && typeof pct === "number") {
        progressFill.style.width = `${Math.max(12, Math.min(100, pct))}%`;
      }
      if (clamped === activeIdx) return;
      activeIdx = clamped;
      const st = STAGES[clamped];
      buttons.forEach((b, i) => b.classList.toggle("active", i === clamped));
      if (termFile) termFile.textContent = st.file;
      if (termStatus) termStatus.textContent = st.badge;
      termBody.textContent = st.body;
    }

    buttons.forEach((btn, i) => {
      btn.addEventListener("click", () => setStage(i, ((i + 1) / STAGES.length) * 100));
    });

    let ticking = false;
    function onScroll() {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(() => {
        ticking = false;
        const rect = track.getBoundingClientRect();
        const scrollable = Math.max(1, track.offsetHeight - window.innerHeight);
        const progress = Math.max(0, Math.min(1, -rect.top / scrollable));
        const stageIdx = Math.min(STAGES.length - 1, Math.floor(progress * STAGES.length));
        setStage(stageIdx, Math.max(25, progress * 100));
      });
    }

    window.addEventListener("scroll", onScroll, { passive: true });
    setStage(0, 25);
  }

  // --- Auth & Session Management ---
  let authMode = "signin"; // "signin" | "signup"

  function setAuthMode(mode) {
    authMode = mode;
    $("authTabSignIn").classList.toggle("active", mode === "signin");
    $("authTabSignUp").classList.toggle("active", mode === "signup");
    $("authNameGroup").classList.toggle("hidden", mode === "signin");
    $("btnAuthSubmit").textContent = mode === "signin" ? "Sign In to Workbench" : "Create Account & Enter";
    $("authErrorBox").classList.add("hidden");
  }

  function applyAuthenticatedSession(sessionData, remember = true) {
    state.session = sessionData;
    const storage = remember ? localStorage : sessionStorage;
    storage.setItem("vibecheck_session", JSON.stringify(sessionData));
    if (sessionData && sessionData.user) {
      $("userAvatarInitials").textContent = sessionData.user.initials || "VC";
      $("userDisplayName").textContent = sessionData.user.name || "Engineer";
    }
    showView("workbench");
  }

  function restoreSession() {
    try {
      const raw = localStorage.getItem("vibecheck_session") || sessionStorage.getItem("vibecheck_session");
      if (!raw) return false;
      const parsed = JSON.parse(raw);
      if (parsed && parsed.user) {
        state.session = parsed;
        $("userAvatarInitials").textContent = parsed.user.initials || "VC";
        $("userDisplayName").textContent = parsed.user.name || "Engineer";
        return true;
      }
    } catch {
      return false;
    }
    return false;
  }

  async function enterGuestWorkspace() {
    try {
      const res = await fetch(`${API_BASE}/auth/guest`, { method: "POST" });
      if (res.ok) {
        const data = await res.json();
        applyAuthenticatedSession(data, false);
        return;
      }
    } catch {
      // Fallback if offline
    }
    applyAuthenticatedSession(
      { token: "guest-local", user: { name: "Guest Reviewer", email: "guest@vibecheck.local", initials: "GR", mode: "guest" } },
      false
    );
  }

  async function handleAuthSubmit(e) {
    e.preventDefault();
    const errBox = $("authErrorBox");
    errBox.classList.add("hidden");
    const email = ($("authEmail").value || "").trim();
    const password = $("authPassword").value || "";
    const name = ($("authName").value || "").trim();
    const remember = $("authRemember").checked;

    if (!email || !email.includes("@")) {
      errBox.textContent = "Please enter a valid work email address.";
      errBox.classList.remove("hidden");
      return;
    }
    if (password.length < 6) {
      errBox.textContent = "Password must be at least 6 characters.";
      errBox.classList.remove("hidden");
      return;
    }

    const endpoint = authMode === "signup" ? `${API_BASE}/auth/register` : `${API_BASE}/auth/login`;
    const btn = $("btnAuthSubmit");
    btn.disabled = true;
    try {
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, name: name || undefined }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || "Authentication failed.");
      }
      applyAuthenticatedSession(data, remember);
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    } finally {
      btn.disabled = false;
    }
  }

  async function handleLogout() {
    const token = state.session && state.session.token;
    try {
      if (token) {
        await fetch(`${API_BASE}/auth/logout`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
        });
      }
    } catch {
      // Ignore
    }
    state.session = null;
    localStorage.removeItem("vibecheck_session");
    sessionStorage.removeItem("vibecheck_session");
    showView("landing");
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    ["intake", "findings", "remediation", "compare"].forEach((name) => {
      const panel = $(`tab-${name}`);
      if (name === tabName) {
        panel.classList.remove("hidden");
      } else {
        panel.classList.add("hidden");
      }
    });
  }

  // --- API Health & System Gates ---
  async function checkHealth() {
    const pill = $("healthPill");
    const txt = $("healthText");
    try {
      const res = await fetch("/health");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      pill.classList.remove("offline");
      txt.textContent = data.ready ? `API Ready (v${data.version || "0.1.0"})` : "API Degraded";
    } catch {
      pill.classList.add("offline");
      txt.textContent = "API Offline";
    }
  }

  async function openPhasesModal() {
    $("phasesModal").classList.add("open");
    const grid = $("phaseGrid");
    grid.innerHTML = `<div class="empty-state">Evaluating live verification gates...</div>`;
    try {
      const res = await fetch(`${API_BASE}/phases`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const phases = await res.json();
      grid.innerHTML = phases
        .map((p) => {
          const st = String(p.status || "UNKNOWN").toUpperCase();
          const badgeCls =
            st === "PASS"
              ? "badge-resolved"
              : st === "FAIL"
                ? "badge-critical"
                : st === "BLOCKED"
                  ? "badge-high"
                  : "badge-medium";
          return `
            <div class="phase-card">
              <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:6px;">
                <span style="font-family:var(--font-mono); font-size:11px; color:var(--text-muted);">PHASE ${escapeHtml(p.phase)}</span>
                <span class="badge ${badgeCls}">${escapeHtml(st)}</span>
              </div>
              <div style="font-weight:600; font-size:13px;">${escapeHtml(p.name)}</div>
              ${p.reason && st !== "PASS" ? `<div style="font-size:11px; color:var(--text-muted); margin-top:4px;">${escapeHtml(p.reason)}</div>` : ""}
            </div>
          `;
        })
        .join("");
    } catch (err) {
      grid.innerHTML = `<div class="alert alert-error">Failed to load system gates: ${escapeHtml(err.message)}</div>`;
    }
  }

  // --- Samples & Scan History ---
  async function loadSamples() {
    try {
      const res = await fetch(`${API_BASE}/samples`);
      if (!res.ok) return;
      const samples = await res.json();
      const names = new Set(samples.map((s) => s.name));
      $("btnSampleVuln").disabled = !names.has("vulnerable");
      $("btnSampleClean").disabled = !names.has("corrected");
      $("btnSampleCompare").disabled = !(names.has("vulnerable") && names.has("corrected"));
    } catch {
      // Keep disabled if endpoint unavailable
    }
  }

  let _telemetryTimer = null;

  function setPipelineStage(stageNum, labelText, pct) {
    const wrap = $("uploadProgressWrap");
    const lbl = $("uploadProgressLabel");
    const pctEl = $("uploadProgressPct");
    const fill = $("uploadProgressFill");
    if (wrap) wrap.classList.remove("hidden");
    if (lbl && labelText) lbl.textContent = labelText;
    if (pctEl && typeof pct === "number") pctEl.textContent = `${pct}%`;
    if (fill && typeof pct === "number") fill.style.width = `${pct}%`;

    document.querySelectorAll("#scanPipelineSteps .pipe-step").forEach((el) => {
      const idx = Number(el.dataset.pipe || "0");
      el.classList.toggle("done", idx < stageNum);
      el.classList.toggle("active", idx === stageNum);
    });
  }

  function startScanTelemetry(initialLabel) {
    clearInterval(_telemetryTimer);
    let step = 1;
    const labels = [
      "[1/4] Isolating workspace (0 executions)...",
      "[2/4] Redacting secrets & tokens...",
      "[3/4] Checking unsafe defaults & code_hygiene...",
      "[4/4] Compiling consolidated repair prompt...",
    ];
    setPipelineStage(1, initialLabel || labels[0], 22);
    _telemetryTimer = setInterval(() => {
      step = Math.min(4, step + 1);
      setPipelineStage(step, labels[step - 1], step * 23);
    }, 280);
  }

  function finishScanTelemetry() {
    clearInterval(_telemetryTimer);
    _telemetryTimer = null;
    setPipelineStage(5, "Verification telemetry complete.", 100);
    setTimeout(() => {
      const wrap = $("uploadProgressWrap");
      if (wrap) wrap.classList.add("hidden");
    }, 450);
  }

  async function runSampleScan(sampleName) {
    const btn = sampleName === "vulnerable" ? $("btnSampleVuln") : $("btnSampleClean");
    btn.disabled = true;
    startScanTelemetry(`Scanning '${sampleName}' sample in isolated workspace...`);
    try {
      const res = await fetch(`${API_BASE}/samples/${encodeURIComponent(sampleName)}/analyze`, {
        method: "POST",
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(err.detail || "Sample scan failed");
      }
      const scan = await res.json();
      finishScanTelemetry();
      showAlert("success", `Sample '${sampleName}' scanned (${scan.findings.length} findings).`);
      await loadScanHistory(scan.scan_id);
      setActiveScan(scan);
      switchTab("findings");
    } catch (err) {
      finishScanTelemetry();
      showAlert("error", `Sample scan failed: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  }

  async function runSampleCompareDemo() {
    const btn = $("btnSampleCompare");
    btn.disabled = true;
    try {
      const [vulnRes, cleanRes] = await Promise.all([
        fetch(`${API_BASE}/samples/vulnerable/analyze`, { method: "POST" }),
        fetch(`${API_BASE}/samples/corrected/analyze`, { method: "POST" }),
      ]);
      if (!vulnRes.ok || !cleanRes.ok) {
        throw new Error("Failed to scan built-in vulnerable/corrected samples.");
      }
      const vulnScan = await vulnRes.json();
      const cleanScan = await cleanRes.json();

      const cmpRes = await fetch(`${API_BASE}/scans/compare`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          baseline_scan_id: vulnScan.scan_id,
          current_scan_id: cleanScan.scan_id,
        }),
      });
      if (!cmpRes.ok) {
        const err = await cmpRes.json().catch(() => ({ detail: `HTTP ${cmpRes.status}` }));
        throw new Error(err.detail || "Comparison failed");
      }
      const comp = await cmpRes.json();
      await loadScanHistory(vulnScan.scan_id);
      $("cmpBaselineSelect").value = vulnScan.scan_id;
      $("cmpTargetSelect").value = cleanScan.scan_id;
      displayComparison(comp);
      switchTab("compare");
      showAlert(
        "success",
        `Compared vulnerable vs. corrected samples: ${comp.summary.resolved_count} resolved.`
      );
    } catch (err) {
      showAlert("error", `Sample comparison error: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  }

  async function loadScanHistory(preserveScanId) {
    try {
      const res = await fetch(`${API_BASE}/scans`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const scans = await res.json();
      state.scans = scans.slice().reverse();
      renderScanHistory();
      populateCompareSelects();

      if (preserveScanId) {
        const match = state.scans.find((s) => s.scan_id === preserveScanId);
        if (match) setActiveScan(match, { skipReloadProposals: true });
      }
    } catch (err) {
      $("historyList").innerHTML = `<div class="empty-state">Could not load scans: ${escapeHtml(err.message)}</div>`;
    }
  }

  function renderScanHistory() {
    const list = $("historyList");
    const query = ($("historySearch").value || "").trim().toLowerCase();
    const filtered = state.scans.filter((s) => {
      if (!query) return true;
      return (
        (s.project || "").toLowerCase().includes(query) ||
        (s.scan_id || "").toLowerCase().includes(query)
      );
    });

    if (filtered.length === 0) {
      list.innerHTML = `<div class="empty-state">No stored scans found.</div>`;
      return;
    }

    list.innerHTML = filtered
      .map((s) => {
        const count = (s.findings || []).length;
        const isActive = state.activeScan && state.activeScan.scan_id === s.scan_id;
        const badgeCls = count === 0 ? "badge-resolved" : "badge-high";
        return `
          <button class="history-item ${isActive ? "active" : ""}" data-scan-id="${escapeHtml(s.scan_id)}" type="button">
            <div class="history-top">
              <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(s.project || "project")}</span>
              <span class="badge ${badgeCls}">${count}</span>
            </div>
            <div class="history-meta">
              <span>${escapeHtml(s.scan_id)}</span>
              <span>${escapeHtml(s.coverage ? `${s.coverage.files_scanned} files` : "")}</span>
            </div>
          </button>
        `;
      })
      .join("");

    list.querySelectorAll(".history-item").forEach((btn) => {
      btn.addEventListener("click", () => loadScanById(btn.dataset.scanId));
    });
  }

  async function loadScanById(scanId) {
    try {
      const res = await fetch(`${API_BASE}/scans/${encodeURIComponent(scanId)}`);
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(err.detail || "Failed to retrieve scan");
      }
      const scan = await res.json();
      setActiveScan(scan);
      switchTab("findings");
    } catch (err) {
      showAlert("error", `Failed to load scan: ${err.message}`);
    }
  }

  function populateCompareSelects() {
    const selects = [$("cmpBaselineSelect"), $("cmpTargetSelect"), $("rescanBaselineSelect")];
    if (state.scans.length === 0) {
      selects.forEach((sel) => {
        sel.innerHTML = `<option value="">-- No scans available --</option>`;
      });
      return;
    }

    const opts = state.scans
      .map((s) => {
        const count = (s.findings || []).length;
        return `<option value="${escapeHtml(s.scan_id)}">${escapeHtml(s.project)} — ${escapeHtml(s.scan_id)} (${count} findings)</option>`;
      })
      .join("");

    selects.forEach((sel) => {
      const prev = sel.value;
      sel.innerHTML = opts;
      if (prev && state.scans.some((s) => s.scan_id === prev)) {
        sel.value = prev;
      }
    });

    if (state.scans.length >= 2 && !$("cmpTargetSelect").value) {
      $("cmpBaselineSelect").value = state.scans[1].scan_id;
      $("cmpTargetSelect").value = state.scans[0].scan_id;
    }
  }

  // --- Upload & Dropzone ---
  function initDropzone() {
    const dz = $("dropzone");
    const input = $("baselineFileInput");

    const setFile = (file) => {
      if (!file) return;
      state.selectedFile = file;
      const chip = $("selectedFileChip");
      chip.textContent = `${file.name} (${formatBytes(file.size)})`;
      chip.classList.remove("hidden");
    };

    dz.addEventListener("click", () => input.click());
    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        input.click();
      }
    });
    input.addEventListener("change", () => {
      if (input.files && input.files[0]) setFile(input.files[0]);
    });

    dz.addEventListener("dragover", (e) => {
      e.preventDefault();
      dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
        setFile(e.dataTransfer.files[0]);
      }
    });

    $("btnRunBaseline").addEventListener("click", uploadAndScan);
  }

  function uploadAndScan() {
    const file = state.selectedFile || ($("baselineFileInput").files && $("baselineFileInput").files[0]);
    if (!file) {
      showAlert("error", "Please select or drop a .zip archive to scan.");
      return;
    }

    const btn = $("btnRunBaseline");
    const wrap = $("uploadProgressWrap");
    const fill = $("uploadProgressFill");
    const pct = $("uploadProgressPct");
    const lbl = $("uploadProgressLabel");

    btn.disabled = true;
    wrap.classList.remove("hidden");
    fill.style.width = "0%";
    pct.textContent = "0%";
    lbl.textContent = `Uploading ${file.name}...`;

    const formData = new FormData();
    formData.append("file", file);

    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${API_BASE}/scans`, true);
    if (state.llmConfig && state.llmConfig.provider !== "offline") {
      xhr.setRequestHeader("X-VibeCheck-LLM-Provider", state.llmConfig.provider);
      if (state.llmConfig.model) xhr.setRequestHeader("X-VibeCheck-LLM-Model", state.llmConfig.model);
      if (state.llmConfig.api_key) xhr.setRequestHeader("X-VibeCheck-LLM-Key", state.llmConfig.api_key);
      if (state.llmConfig.base_url) xhr.setRequestHeader("X-VibeCheck-LLM-Base-Url", state.llmConfig.base_url);
    }

    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable) {
        const p = Math.round((ev.loaded / ev.total) * 100);
        fill.style.width = `${p}%`;
        pct.textContent = `${p}%`;
        if (p >= 100) {
          lbl.textContent = "Extracting safely & running static security rules...";
        }
      }
    };

    xhr.onload = async () => {
      btn.disabled = false;
      wrap.classList.add("hidden");
      let payload = null;
      try {
        payload = JSON.parse(xhr.responseText);
      } catch {
        payload = null;
      }

      if (xhr.status >= 200 && xhr.status < 300 && payload) {
        showAlert("success", `Scan ${payload.scan_id} completed (${payload.findings.length} findings).`);
        await loadScanHistory(payload.scan_id);
        setActiveScan(payload);
        switchTab("findings");
      } else {
        const detail = (payload && payload.detail) || `Intake rejected archive (HTTP ${xhr.status}).`;
        showAlert("error", detail);
      }
    };

    xhr.onerror = () => {
      btn.disabled = false;
      wrap.classList.add("hidden");
      showAlert("error", "Network error while uploading archive.");
    };

    xhr.send(formData);
  }

  // --- Active Scan Overview & Findings Inspector ---
  function computePosture(findings) {
    const weights = { critical: 25, high: 15, medium: 7, low: 3, info: 1 };
    let penalty = 0;
    for (const f of findings) {
      if ((f.category || "").toLowerCase() === "code_hygiene") continue;
      const sev = (f.severity || "medium").toLowerCase();
      penalty += weights[sev] || 5;
    }
    const score = Math.max(0, 100 - penalty);
    let grade = "LOW RISK";
    let cls = "badge-resolved";
    if (score < 40) {
      grade = "CRITICAL RISK";
      cls = "badge-critical";
    } else if (score < 70) {
      grade = "ELEVATED RISK";
      cls = "badge-high";
    } else if (score < 95) {
      grade = "MODERATE RISK";
      cls = "badge-medium";
    }
    return { score, grade, cls };
  }

  function setActiveScan(scan, opts = {}) {
    state.activeScan = scan;
    state.severityFilter = "ALL";
    state.hygieneOnlyFilter = false;
    state.selectedFindingId = scan.findings && scan.findings.length > 0 ? scan.findings[0].id : null;

    $("activeScanBadge").textContent = `${scan.project} (${scan.scan_id})`;
    $("tabFindingsCount").textContent = String((scan.findings || []).length);

    renderScanHistory();
    renderScanOverview(scan);
    renderRemediationTab(scan, opts);
  }

  function renderScanOverview(scan) {
    $("noScanLoaded").classList.add("hidden");
    $("scanOverviewWrap").classList.remove("hidden");

    const findings = scan.findings || [];
    const cov = scan.coverage || {};
    $("ovProjectName").textContent = scan.project || "submitted-project";
    $("ovScanId").textContent = scan.scan_id;

    const posture = computePosture(findings);
    $("postureScore").textContent = String(posture.score);
    const gradeEl = $("postureGrade");
    gradeEl.textContent = posture.grade;
    gradeEl.className = `score-grade ${posture.cls}`;

    $("statFindings").textContent = String(findings.length);
    $("statFiles").textContent = String(cov.files_scanned ?? 0);
    $("statLines").textContent = String(cov.total_lines ?? 0);
    $("statRules").textContent = String(cov.rules_evaluated ?? 0);

    // Severity counts & distribution bar
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    findings.forEach((f) => {
      const s = (f.severity || "medium").toLowerCase();
      counts[s] = (counts[s] || 0) + 1;
    });

    const total = findings.length;
    $("severityBar").innerHTML =
      total === 0
        ? `<div class="sev-seg" style="width:100%; background: var(--ok);"></div>`
        : SEVERITIES.map((sev) => {
            const pct = (counts[sev] / total) * 100;
            return pct > 0
              ? `<div class="sev-seg" style="width:${pct}%; background:${SEV_COLORS[sev]};" title="${sev.toUpperCase()}: ${counts[sev]}"></div>`
              : "";
          }).join("");

    const hygieneCount = findings.filter((f) => (f.category || "").toLowerCase() === "code_hygiene").length;
    const pillHtml = [
      `<button class="sev-pill ${state.severityFilter === "ALL" && !state.hygieneOnlyFilter ? "active" : ""}" data-sev="ALL" type="button">All (${total})</button>`,
      ...SEVERITIES.map(
        (sev) => `
          <button class="sev-pill ${state.severityFilter === sev && !state.hygieneOnlyFilter ? "active" : ""}" data-sev="${sev}" type="button">
            <span style="width:8px; height:8px; border-radius:50%; background:${SEV_COLORS[sev]};"></span>
            ${sev.toUpperCase()} (${counts[sev]})
          </button>
        `
      ),
      ...(hygieneCount > 0
        ? [
            `<button class="sev-pill ${state.hygieneOnlyFilter ? "active" : ""}" data-hygiene="1" type="button" title="Low-noise idiomatic library & code refactoring tips">
              <span style="width:8px; height:8px; border-radius:50%; background:var(--accent);"></span>
              Library &amp; Hygiene Tips (${hygieneCount})
            </button>`,
          ]
        : []),
    ].join("");
    $("severityPills").innerHTML = pillHtml;
    $("severityPills")
      .querySelectorAll(".sev-pill")
      .forEach((pill) => {
        pill.addEventListener("click", () => {
          if (pill.dataset.hygiene) {
            state.hygieneOnlyFilter = !state.hygieneOnlyFilter;
            state.severityFilter = "ALL";
          } else {
            state.hygieneOnlyFilter = false;
            state.severityFilter = pill.dataset.sev;
          }
          renderScanOverview(scan);
        });
      });

    // Populate category and file dropdowns
    const categories = Array.from(new Set(findings.map((f) => f.category).filter(Boolean))).sort();
    const files = Array.from(new Set(findings.map((f) => f.location && f.location.file_path).filter(Boolean))).sort();

    const prevCat = $("filterCategory").value;
    $("filterCategory").innerHTML =
      `<option value="ALL">All Categories</option>` +
      categories
        .map((c) => {
          const label = c === "code_hygiene" ? "Library & Hygiene Tips (code_hygiene)" : c;
          return `<option value="${escapeHtml(c)}">${escapeHtml(label)}</option>`;
        })
        .join("");
    if (categories.includes(prevCat)) $("filterCategory").value = prevCat;

    const prevFile = $("filterFile").value;
    $("filterFile").innerHTML =
      `<option value="ALL">All Files</option>` +
      files.map((fp) => `<option value="${escapeHtml(fp)}">${escapeHtml(fp)}</option>`).join("");
    if (files.includes(prevFile)) $("filterFile").value = prevFile;

    // Limitations & skipped files
    const lims = scan.limitations || [];
    $("scanLimitationsList").innerHTML = lims.map((l) => `<li>${escapeHtml(l)}</li>`).join("");
    const skipped = cov.skipped_files || [];
    $("skippedCountLabel").textContent = `${skipped.length} skipped`;
    if (skipped.length > 0) {
      $("skippedFilesWrap").classList.remove("hidden");
      $("skippedFilesText").textContent = skipped.join("\n");
    } else {
      $("skippedFilesWrap").classList.add("hidden");
    }

    renderFindingsInspector();
  }

  function getFilteredFindings() {
    if (!state.activeScan) return [];
    const findings = state.activeScan.findings || [];
    const q = ($("findingSearch").value || "").trim().toLowerCase();
    const cat = $("filterCategory").value;
    const fp = $("filterFile").value;

    return findings.filter((f) => {
      if (state.hygieneOnlyFilter && (f.category || "").toLowerCase() !== "code_hygiene") {
        return false;
      }
      if (state.severityFilter !== "ALL" && (f.severity || "").toLowerCase() !== state.severityFilter) {
        return false;
      }
      if (cat !== "ALL" && f.category !== cat) return false;
      if (fp !== "ALL" && (!f.location || f.location.file_path !== fp)) return false;
      if (q) {
        const hay = [
          f.rule_id,
          f.title,
          f.category,
          f.evidence,
          f.location && f.location.file_path,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function suggestRemediatedSnippet(finding) {
    const raw = (finding.location && finding.location.snippet) || "";
    const rule = (finding.rule_id || "").toUpperCase();
    const fp = (finding.location && finding.location.file_path) || "";
    const isPy = fp.endsWith(".py") || fp.endsWith(".pyw");

    if (rule === "VIBE-SEC-KEY" || rule === "VIBE-SEC-CRED") {
      const m = raw.match(/(?:const|let|var)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*[:=]/);
      const varName = m ? m[1] : "SECRET_VALUE";
      const envKey = varName.toUpperCase();
      return isPy
        ? `${varName} = os.environ["${envKey}"]`
        : `const ${varName} = process.env.${envKey};`;
    }
    if (rule === "VIBE-SEC-PRIVKEY") {
      return isPy
        ? `private_key = os.environ["SIGNING_PRIVATE_KEY"]`
        : `const privateKey = process.env.SIGNING_PRIVATE_KEY;`;
    }
    if (rule === "VIBE-JS-EVAL") {
      return raw.replace(/\beval\s*\(/, "JSON.parse(");
    }
    if (rule === "VIBE-JS-INNERHTML") {
      return raw.replace(/\b(?:innerHTML|outerHTML)\s*=\s*[^;]+/, "textContent = sanitizedValue");
    }
    if (rule === "VIBE-JS-NEWFUNC") {
      return "// Pass a static function or arrow callback instead of dynamic string compilation";
    }
    if (rule === "VIBE-INJ-SQL") {
      return isPy
        ? `cursor.execute("SELECT * FROM table WHERE id = %s", (user_input,))`
        : `db.query("SELECT * FROM table WHERE id = $1", [userInput]);`;
    }
    if (rule === "VIBE-INJ-SHELL") {
      return isPy
        ? `subprocess.run(["command", arg], shell=False, check=True)`
        : `execFile("command", [arg]);`;
    }
    if (rule === "VIBE-INJ-DYNAMIC") {
      return "import ast\nparsed = ast.literal_eval(trusted_literal)";
    }
    if (rule === "VIBE-FE-INLINE") {
      return `<button id="action-btn">Action</button>\n<!-- Attach via element.addEventListener("click", handler) -->`;
    }
    if (rule === "VIBE-FE-DANGEROUS-HTML") {
      return `dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(content) }}`;
    }
    if (rule === "VIBE-FE-HTTP-RESOURCE") {
      return raw.replace(/http:\/\//gi, "https://");
    }
    if (rule === "VIBE-CFG-TLS") {
      if (/verify\s*=\s*False/i.test(raw)) return raw.replace(/verify\s*=\s*False/i, "verify=True");
      if (/rejectUnauthorized\s*:\s*false/i.test(raw)) {
        return raw.replace(/rejectUnauthorized\s*:\s*false/i, "rejectUnauthorized: true");
      }
      return "NODE_TLS_REJECT_UNAUTHORIZED=1";
    }
    if (rule === "VIBE-CFG-DEBUG") {
      return raw
        .replace(/debug\s*=\s*True/i, 'debug=os.getenv("DEBUG", "false").lower() == "true"')
        .replace(/DEBUG\s*=\s*True/i, 'DEBUG = os.getenv("DEBUG", "false").lower() == "true"');
    }
    if (rule === "VIBE-CFG-CORS") {
      return isPy
        ? `allow_origins=[os.environ["FRONTEND_ORIGIN"]], allow_credentials=True`
        : `cors({ origin: process.env.FRONTEND_ORIGIN, credentials: true })`;
    }
    if (rule === "VIBE-CFG-COOKIE") {
      return raw
        .replace(/secure\s*=\s*False/i, "secure=True")
        .replace(/httponly\s*=\s*False/i, "httponly=True")
        .replace(/secure\s*:\s*false/i, "secure: true")
        .replace(/httpOnly\s*:\s*false/i, "httpOnly: true");
    }
    return finding.recommendation || "Apply recommended remediation.";
  }

  function renderFindingsInspector() {
    const items = getFilteredFindings();
    $("findingsShownLabel").textContent = `${items.length} shown`;

    const listEl = $("findingsList");
    const detailEl = $("findingDetailPane");

    if (items.length === 0) {
      listEl.innerHTML = `<div class="empty-state">No findings match the current filter.</div>`;
      detailEl.innerHTML = `<div class="empty-state">${
        state.activeScan && (state.activeScan.findings || []).length === 0
          ? "Zero findings detected by the active static rule set."
          : "Adjust filters to inspect a finding."
      }</div>`;
      return;
    }

    if (!items.some((f) => f.id === state.selectedFindingId)) {
      state.selectedFindingId = items[0].id;
    }

    listEl.innerHTML = items
      .map((f, idx) => {
        const sev = (f.severity || "medium").toLowerCase();
        const isHygiene = (f.category || "").toLowerCase() === "code_hygiene";
        const loc = f.location ? `${f.location.file_path}:${f.location.line_start ?? "?"}` : "unknown";
        const selected = f.id === state.selectedFindingId ? "selected" : "";
        const delayMs = Math.min(idx * 24, 240);
        return `
          <button class="finding-row ${selected}" style="animation-delay:${delayMs}ms" data-finding-id="${escapeHtml(f.id)}" type="button">
            <div class="finding-row-top">
              <span class="finding-rule-id">${escapeHtml(f.rule_id)}</span>
              <span style="display:inline-flex; gap:4px; align-items:center;">
                ${isHygiene ? `<span class="badge badge-info" style="font-size:9.5px; padding:1px 6px;">HYGIENE</span>` : ""}
                <span class="badge badge-${escapeHtml(sev)}">${escapeHtml(sev)}</span>
              </span>
            </div>
            <div class="finding-row-title">${escapeHtml(f.title)}</div>
            <div class="finding-row-loc">${escapeHtml(loc)}</div>
          </button>
        `;
      })
      .join("");

    listEl.querySelectorAll(".finding-row").forEach((row) => {
      row.addEventListener("click", () => {
        state.selectedFindingId = row.dataset.findingId;
        renderFindingsInspector();
      });
    });

    const active = items.find((f) => f.id === state.selectedFindingId) || items[0];
    renderFindingDetail(active);
  }

  function renderFindingDetail(f) {
    const detailEl = $("findingDetailPane");
    const sev = (f.severity || "medium").toLowerCase();
    const isHygiene = (f.category || "").toLowerCase() === "code_hygiene";
    const loc = f.location || {};
    const lineLabel =
      loc.line_start != null
        ? loc.line_end && loc.line_end !== loc.line_start
          ? `${loc.line_start}–${loc.line_end}`
          : String(loc.line_start)
        : "N/A";
    const vulnSnippet = loc.snippet || "(No code snippet captured)";
    const fixedSnippet = suggestRemediatedSnippet(f);

    const diffMarkup =
      state.diffLayout === "unified"
        ? `
          <div class="diff-grid unified">
            <div class="diff-box vuln">
              <div class="diff-box-head"><span>- VULNERABLE (${escapeHtml(loc.file_path || "")}:${escapeHtml(lineLabel)})</span></div>
              <pre class="diff-code">- ${escapeHtml(vulnSnippet)}</pre>
            </div>
            <div class="diff-box fixed">
              <div class="diff-box-head"><span>+ SUGGESTED REMEDIATION</span></div>
              <pre class="diff-code">+ ${escapeHtml(fixedSnippet)}</pre>
            </div>
          </div>
        `
        : `
          <div class="diff-grid">
            <div class="diff-box vuln">
              <div class="diff-box-head"><span>Vulnerable Code</span><span>Line ${escapeHtml(lineLabel)}</span></div>
              <pre class="diff-code">${escapeHtml(vulnSnippet)}</pre>
            </div>
            <div class="diff-box fixed">
              <div class="diff-box-head"><span>Suggested Fix Pattern</span><span>Advisory</span></div>
              <pre class="diff-code">${escapeHtml(fixedSnippet)}</pre>
            </div>
          </div>
        `;

    const stepsHtml = (f.verification_steps || [])
      .map((s) => `<li>${escapeHtml(s)}</li>`)
      .join("");

    detailEl.innerHTML = `
      <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap;">
        <div>
          <div style="font-family:var(--font-mono); font-size:12px; color:var(--accent);">${escapeHtml(f.rule_id)} &bull; ${escapeHtml(f.category)}</div>
          <h3 style="font-size:17px; font-weight:700; margin-top:4px;">${escapeHtml(f.title)}</h3>
        </div>
        <span class="badge badge-${escapeHtml(sev)}">${escapeHtml(sev)}</span>
      </div>

      <div class="detail-meta-grid">
        <div><span class="lbl">File</span><code>${escapeHtml(loc.file_path || "N/A")}</code></div>
        <div><span class="lbl">Line(s)</span><code>${escapeHtml(lineLabel)}</code></div>
        <div><span class="lbl">Confidence</span><code>${escapeHtml(f.confidence || "N/A")}</code></div>
        <div><span class="lbl">Finding ID</span><code>${escapeHtml(f.id)}</code></div>
      </div>

      <div>
        <div class="diff-header" style="margin-bottom:8px;">
          <strong style="font-size:12px; text-transform:uppercase; letter-spacing:0.5px; color:var(--text-secondary);">
            ${isHygiene ? "Current vs. Idiomatic Library Pattern" : "Vulnerable vs. Remediated Diff"}
          </strong>
          <div style="display:flex; gap:6px;">
            <button id="btnDiffSplit" class="btn btn-ghost btn-sm" type="button">${state.diffLayout === "split" ? "Unified Diff" : "Side-by-Side"}</button>
            <button id="btnCopyFix" class="btn btn-primary btn-sm" type="button">Copy Fix</button>
          </div>
        </div>
        ${diffMarkup}
      </div>

      <div>
        <strong style="font-size:12px; text-transform:uppercase; letter-spacing:0.5px; color:var(--text-secondary);">Masked Evidence</strong>
        <div class="code-block" style="margin-top:6px;">${escapeHtml(f.evidence)}</div>
      </div>

      <div style="display:grid; grid-template-columns:1fr 1fr; gap:14px;">
        <div>
          <strong style="font-size:12px; text-transform:uppercase; letter-spacing:0.5px; color:var(--text-secondary);">${isHygiene ? "Why Messy / Bloat" : "Security Impact"}</strong>
          <p style="margin-top:5px; font-size:13px; color:var(--text-secondary);">${escapeHtml(f.impact)}</p>
        </div>
        <div>
          <strong style="font-size:12px; text-transform:uppercase; letter-spacing:0.5px; color:var(--text-secondary);">${isHygiene ? "Recommended Library / Pattern" : "Recommendation"}</strong>
          <p style="margin-top:5px; font-size:13px; color:var(--text-secondary);">${escapeHtml(f.recommendation)}</p>
        </div>
      </div>

      ${stepsHtml ? `
        <div>
          <strong style="font-size:12px; text-transform:uppercase; letter-spacing:0.5px; color:var(--text-secondary);">Verification Steps</strong>
          <ul style="margin-top:6px; padding-left:18px; font-size:13px; color:var(--text-secondary); display:flex; flex-direction:column; gap:4px;">${stepsHtml}</ul>
        </div>
      ` : ""}
    `;

    $("btnDiffSplit").addEventListener("click", () => {
      state.diffLayout = state.diffLayout === "split" ? "unified" : "split";
      renderFindingDetail(f);
    });
    $("btnCopyFix").addEventListener("click", () => {
      copyText(fixedSnippet, "Suggested fix copied to clipboard.");
    });
  }

  // --- Remediation Prompt & Proposals ---
  async function renderRemediationTab(scan, opts = {}) {
    $("noRemediationScan").classList.add("hidden");
    $("remediationWrap").classList.remove("hidden");
    $("applyResultBox").classList.add("hidden");
    $("chkHumanApproval").checked = false;

    $("txtRepairPrompt").value = scan.repair_prompt || "";
    if (!scan.repair_prompt) {
      try {
        const res = await fetch(`${API_BASE}/scans/${encodeURIComponent(scan.scan_id)}/repair-prompt`);
        if (res.ok) {
          const data = await res.json();
          $("txtRepairPrompt").value = data.repair_prompt || "";
        }
      } catch {
        // ignore
      }
    }

    if (opts.skipReloadProposals) {
      await fetchProposals(scan.scan_id);
    } else {
      await fetchProposals(scan.scan_id);
    }
  }

  function renderExplanationCard(item) {
    const what = item.plain_what_was_wrong || "VibeCheck detected a potentially unsafe code pattern in this file.";
    const why = item.plain_why_it_matters || "Leaving this pattern unfixed may expose user data or allow unintended behavior.";
    const how = item.plain_how_we_fixed_it || "Review the suggested patch and run a verification rescan to confirm resolution.";
    return `
      <div class="explanation-card hidden">
        <div class="explanation-step">
          <div class="explanation-label">1. What Was Wrong (Kya Problem Thi)</div>
          <p class="explanation-text">${escapeHtml(what)}</p>
        </div>
        <div class="explanation-step">
          <div class="explanation-label">2. Why It Matters / Real-World Risk</div>
          <p class="explanation-text">${escapeHtml(why)}</p>
        </div>
        <div class="explanation-step">
          <div class="explanation-label">3. What We Changed &amp; How It Works</div>
          <p class="explanation-text">${escapeHtml(how)}</p>
        </div>
      </div>
    `;
  }

  async function fetchProposals(scanId) {
    const listEl = $("proposalsList");
    listEl.innerHTML = `<div class="empty-state">Loading remediation proposals...</div>`;
    try {
      const res = await fetch(`${API_BASE}/scans/${encodeURIComponent(scanId)}/remediation/proposals`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      state.proposals = data.proposals || [];
      $("lblAdvisoryNotice").textContent = data.advisory_notice || "Advisory-only.";

      if (state.proposals.length === 0) {
        listEl.innerHTML = `<div class="empty-state">No remediation proposals required for this scan.</div>`;
        return;
      }

      listEl.innerHTML = state.proposals
        .map((p) => {
          const sev = (p.severity || "medium").toLowerCase();
          const diffHtml = p.diff_preview ? renderUnifiedDiff(p.diff_preview) : "";
          const patchBadge = p.patchable
            ? `<span class="badge badge-resolved">AUTO-PATCHABLE</span>`
            : `<span class="badge badge-info">ADVISORY</span>`;
          const lineTag = p.line_start ? `:${escapeHtml(String(p.line_start))}` : "";
          return `
            <div class="proposal-card">
              <input class="prop-check" type="checkbox" value="${escapeHtml(p.proposal_id)}" checked style="margin-top:4px; width:16px; height:16px;">
              <div style="flex:1; min-width:0;">
                <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
                  <span style="font-family:var(--font-mono); font-size:11px; color:var(--accent);">${escapeHtml(p.rule_id)} &bull; ${escapeHtml(p.file_path)}${lineTag}</span>
                  <div style="display:flex; gap:6px; align-items:center;">
                    ${patchBadge}
                    <span class="badge badge-${escapeHtml(sev)}">${escapeHtml(sev)}</span>
                  </div>
                </div>
                <div style="font-weight:600; font-size:13px; margin:4px 0;">${escapeHtml(p.title)}</div>
                <div class="code-block" style="font-size:12px;">${escapeHtml(p.proposed_action)}</div>
                ${diffHtml}
                <div class="fix-card-actions" style="margin-top:10px;">
                  <button class="btn btn-ghost btn-sm btn-toggle-explanation" type="button" aria-expanded="false">View Explanation</button>
                </div>
                ${renderExplanationCard(p)}
              </div>
            </div>
          `;
        })
        .join("");
    } catch (err) {
      listEl.innerHTML = `<div class="alert alert-error">Failed to load proposals: ${escapeHtml(err.message)}</div>`;
    }
  }

  function renderUnifiedDiff(diffText) {
    if (!diffText) return "";
    const lines = String(diffText).split("\n").map((line) => {
      let cls = "diff-line";
      if (line.startsWith("+") && !line.startsWith("+++")) cls += " diff-line-add";
      else if (line.startsWith("-") && !line.startsWith("---")) cls += " diff-line-del";
      else if (line.startsWith("@@")) cls += " diff-line-hunk";
      return `<div class="${cls}">${escapeHtml(line)}</div>`;
    });
    return `<div class="diff-viewer">${lines.join("")}</div>`;
  }

  async function applyApprovedProposals() {
    if (!state.activeScan) {
      showAlert("error", "Select a scan first.");
      return;
    }
    const ids = Array.from(document.querySelectorAll(".prop-check:checked")).map((c) => c.value);
    const confirmed = $("chkHumanApproval").checked;

    if (ids.length === 0) {
      showAlert("error", "Select at least one remediation proposal.");
      return;
    }
    if (!confirmed) {
      showAlert("error", "Please check the explicit human approval box before applying.");
      return;
    }

    const btn = $("btnApplyProposals");
    btn.disabled = true;
    try {
      const res = await fetch(`${API_BASE}/scans/${encodeURIComponent(state.activeScan.scan_id)}/remediation/apply-fixes`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ approved_proposal_ids: ids, confirm_approval: true }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(err.detail || "Apply failed");
      }
      const result = await res.json();
      $("applyResultStatus").textContent = `Applied ${result.applied_count} proposal(s) (${result.rejected_count} unselected).`;
      $("applyIsolatedPath").textContent = result.isolated_workspace;
      $("applyAuditNote").textContent = result.audit_note;

      const beforeEl = $("applyBeforeCount");
      const afterEl = $("applyAfterCount");
      const resolvedBadge = $("applyResolvedBadge");
      const metricsEl = $("applyRescanMetrics");
      if (result.before_count !== null && result.before_count !== undefined) {
        beforeEl.textContent = `${result.before_count} before`;
      } else {
        beforeEl.textContent = "—";
      }
      if (result.after_count !== null && result.after_count !== undefined) {
        afterEl.textContent = `${result.after_count} after`;
        const resCount = result.resolved_count ?? 0;
        resolvedBadge.textContent = `${resCount} Resolved`;
        resolvedBadge.classList.remove("hidden");
        metricsEl.textContent = `${result.remaining_count ?? result.after_count} remaining after verification rescan`;
      } else {
        afterEl.textContent = "—";
        resolvedBadge.classList.add("hidden");
        metricsEl.textContent = "Rescan metrics unavailable";
      }

      const dlBtn = $("btnDownloadPatchedZip");
      if (result.download_url && typeof result.download_url === "string" && result.download_url.startsWith("/api/v1/")) {
        dlBtn.href = result.download_url;
        dlBtn.classList.remove("hidden");
      } else {
        dlBtn.removeAttribute("href");
        dlBtn.classList.add("hidden");
      }

      const inspectBtn = $("btnInspectRescan");
      if (result.rescan_scan_id) {
        inspectBtn.dataset.scanId = result.rescan_scan_id;
        inspectBtn.classList.remove("hidden");
        await loadScanHistory(result.rescan_scan_id);
      } else {
        inspectBtn.classList.add("hidden");
      }

      const diffsEl = $("applyDiffsContainer");
      const fixes = Array.isArray(result.applied_fixes) && result.applied_fixes.length > 0
        ? result.applied_fixes
        : (result.applied_diffs || []).map((d) => ({
            file_path: d.file_path,
            title: `Patched ${d.file_path}`,
            severity: "medium",
            status: "fixed_verified",
            unified_diff: d.unified_diff,
          }));

      if (fixes.length === 0) {
        diffsEl.innerHTML = `<div class="empty-state">No file diffs were modified in the sandbox for the selected proposals.</div>`;
      } else {
        diffsEl.innerHTML = fixes
          .map((fx) => {
            const sev = (fx.severity || "medium").toLowerCase();
            const isVerified = fx.status === "fixed_verified";
            const statusBadge = isVerified
              ? `<span class="badge badge-resolved">FIXED &amp; VERIFIED</span>`
              : `<span class="badge badge-medium">NEEDS REVIEW</span>`;
            const lineInfo = fx.line_start ? `Line ${escapeHtml(String(fx.line_start))}` : "File patch";
            const hasDiff = Boolean(fx.unified_diff && fx.unified_diff.trim());
            const diffSection = hasDiff
              ? `
                <button class="btn btn-ghost btn-sm btn-toggle-diff" type="button" aria-expanded="false">Show Code Diff</button>
              `
              : `<span class="badge badge-info">ADVISORY ONLY</span>`;
            return `
              <div class="fix-card">
                <div class="fix-card-head">
                  <div class="fix-card-title-wrap">
                    <span class="fix-card-title">${escapeHtml(fx.file_path || "file")} &middot; ${escapeHtml(fx.title || "Security Fix")}</span>
                    <span class="fix-card-meta tabular-nums">${lineInfo}${fx.rule_id ? ` &bull; ${escapeHtml(fx.rule_id)}` : ""}</span>
                  </div>
                  <div class="fix-card-badges">
                    ${statusBadge}
                    <span class="badge badge-${escapeHtml(sev)}">${escapeHtml(sev)}</span>
                  </div>
                </div>
                <div class="fix-card-actions">
                  ${diffSection}
                  <button class="btn btn-ghost btn-sm btn-toggle-explanation" type="button" aria-expanded="false">View Explanation</button>
                </div>
                ${hasDiff ? `<div class="fix-diff-collapse hidden">${renderUnifiedDiff(fx.unified_diff)}</div>` : ""}
                ${renderExplanationCard(fx)}
              </div>
            `;
          })
          .join("");
      }

      $("applyResultBox").classList.remove("hidden");
      showAlert("success", `Patched & rescanned in isolated sandbox (${result.resolved_count ?? 0} resolved).`);
    } catch (err) {
      showAlert("error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  // --- Scan Comparison Mode ---
  async function compareStoredScans() {
    const baseId = $("cmpBaselineSelect").value;
    const currId = $("cmpTargetSelect").value;
    if (!baseId || !currId) {
      showAlert("error", "Select both a baseline scan and a target scan to compare.");
      return;
    }
    const btn = $("btnCompareStored");
    btn.disabled = true;
    try {
      const res = await fetch(`${API_BASE}/scans/compare`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ baseline_scan_id: baseId, current_scan_id: currId }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(err.detail || "Comparison failed");
      }
      const comp = await res.json();
      displayComparison(comp);
      showAlert("success", `Comparison ${comp.comparison_id} ready.`);
    } catch (err) {
      showAlert("error", `Comparison error: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  }

  async function uploadRescanAndCompare() {
    const baseId = $("rescanBaselineSelect").value;
    const input = $("rescanFileInput");
    if (!baseId) {
      showAlert("error", "Select a baseline scan first.");
      return;
    }
    if (!input.files || !input.files[0]) {
      showAlert("error", "Choose a corrected .zip archive to rescan.");
      return;
    }

    const btn = $("btnRunRescan");
    btn.disabled = true;
    const formData = new FormData();
    formData.append("file", input.files[0]);

    try {
      const res = await fetch(`${API_BASE}/scans/${encodeURIComponent(baseId)}/rescan`, {
        method: "POST",
        body: formData,
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(err.detail || "Rescan failed");
      }
      const comp = await res.json();
      await loadScanHistory();
      displayComparison(comp);
      showAlert("success", `Rescan verified against ${baseId}.`);
    } catch (err) {
      showAlert("error", `Rescan error: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  }

  function displayComparison(comp) {
    state.comparison = comp;
    const panel = $("comparisonResultPanel");
    panel.classList.remove("hidden");

    const s = comp.summary || {};
    $("cmpMetaLine").textContent = `${comp.project} | ${comp.baseline_scan_id} -> ${comp.current_scan_id} (${comp.comparison_id})`;
    const st = (comp.status || "completed").toLowerCase();
    const stBadge = $("cmpStatusBadge");
    stBadge.textContent = st.toUpperCase();
    stBadge.className = `badge ${st === "completed" ? "badge-resolved" : st === "inconclusive" ? "badge-not_verifiable" : "badge-critical"}`;

    $("cmpBaseTotal").textContent = String(s.baseline_total ?? 0);
    $("cmpCurrTotal").textContent = String(s.current_total ?? 0);
    $("cmpResolved").textContent = String(s.resolved_count ?? 0);
    $("cmpStillPresent").textContent = String(s.still_present_count ?? 0);
    $("cmpNew").textContent = String(s.new_count ?? 0);
    $("cmpNotVerifiable").textContent = String(s.not_verifiable_count ?? 0);

    const allLims = Array.from(new Set([...(comp.limitations || []), ...(s.verification_limitations || [])]));
    if (allLims.length > 0) {
      $("cmpLimitationsBox").classList.remove("hidden");
      $("cmpLimitationsList").innerHTML = allLims.map((l) => `<li>${escapeHtml(l)}</li>`).join("");
    } else {
      $("cmpLimitationsBox").classList.add("hidden");
    }

    renderComparisonItems();
  }

  function renderComparisonItems() {
    if (!state.comparison) return;
    const disp = $("cmpFilterDisposition").value;
    const sev = $("cmpFilterSeverity").value;
    const items = (state.comparison.findings || []).filter((item) => {
      if (disp !== "ALL" && item.disposition !== disp) return false;
      if (sev !== "ALL") {
        const b = (item.severity_before || "").toUpperCase();
        const a = (item.severity_after || "").toUpperCase();
        if (b !== sev && a !== sev) return false;
      }
      return true;
    });

    $("cmpCountLabel").textContent = `${items.length} items`;
    const container = $("cmpItemsContainer");
    if (items.length === 0) {
      container.innerHTML = `<div class="empty-state">No comparison items match the selected filter.</div>`;
      return;
    }

    container.innerHTML = items
      .map((item) => {
        const d = (item.disposition || "").toLowerCase();
        const locBefore = item.location_before
          ? `${item.location_before.file_path}:${item.location_before.line_start ?? "?"}`
          : "None";
        const locAfter = item.location_after
          ? `${item.location_after.file_path}:${item.location_after.line_start ?? "?"}`
          : "None";

        return `
          <div class="comp-item">
            <div class="comp-item-head">
              <div>
                <div style="font-family:var(--font-mono); font-size:11px; color:var(--accent);">
                  ${escapeHtml(item.rule_id)} &bull; ${escapeHtml(item.category)}
                </div>
                <div style="font-weight:700; font-size:14px; margin-top:2px;">${escapeHtml(item.title)}</div>
              </div>
              <span class="badge badge-${escapeHtml(d)}">${escapeHtml(d.replace("_", " "))}</span>
            </div>

            <div class="diff-grid">
              <div class="diff-box vuln">
                <div class="diff-box-head">
                  <span>Baseline (${escapeHtml((item.severity_before || "N/A").toUpperCase())})</span>
                  <span>${escapeHtml(locBefore)}</span>
                </div>
                <pre class="diff-code">${escapeHtml(item.snippet_before || item.evidence_before || "Not present in baseline")}</pre>
              </div>
              <div class="diff-box fixed">
                <div class="diff-box-head">
                  <span>Rescan (${escapeHtml((item.severity_after || "NONE").toUpperCase())})</span>
                  <span>${escapeHtml(locAfter)}</span>
                </div>
                <pre class="diff-code">${escapeHtml(item.snippet_after || item.evidence_after || "Eliminated in rescan")}</pre>
              </div>
            </div>

            ${item.match_rationale ? `<div style="font-size:12px; color:var(--text-secondary);"><strong>Rationale:</strong> ${escapeHtml(item.match_rationale)}</div>` : ""}
            ${item.unverifiable_reason ? `<div class="alert alert-error" style="padding:8px 10px; font-size:12px;"><strong>Verification Warning:</strong> ${escapeHtml(item.unverifiable_reason)}</div>` : ""}
          </div>
        `;
      })
      .join("");
  }

  // --- GitHub Intake & Model Config Modal ---
  async function runGithubScan() {
    const repoUrl = ($("githubRepoUrl").value || "").trim();
    const branch = ($("githubBranch").value || "").trim();
    if (!repoUrl) {
      showAlert("error", "Enter a public HTTPS GitHub repository URL.");
      return;
    }

    const btn = $("btnRunGithubScan");
    btn.disabled = true;
    btn.textContent = "Cloning & Scanning...";
    try {
      const res = await fetch(`${API_BASE}/scans/github`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          repo_url: repoUrl,
          branch: branch || null,
          llm_config: state.llmConfig.provider !== "offline" ? state.llmConfig : null,
        }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(err.detail || "GitHub repository intake failed.");
      }
      const payload = await res.json();
      showAlert("success", `GitHub scan ${payload.scan_id} completed (${payload.findings.length} findings).`);
      await loadScanHistory(payload.scan_id);
      setActiveScan(payload);
      switchTab("findings");
    } catch (err) {
      showAlert("error", err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Clone & Scan Repo";
    }
  }

  const DEFAULT_LLM_MODELS = {
    offline: "",
    gemini: "gemini-3.5-flash-lite",
    openai: "gpt-4o-mini",
    ollama: "qwen2.5-coder:7b",
  };

  function syncLlmModalFields() {
    const provider = $("llmProvider").value;
    const modelInput = $("llmModel");
    const current = (modelInput.value || "").trim();
    const knownDefaults = Object.values(DEFAULT_LLM_MODELS);
    if (!current || knownDefaults.includes(current)) {
      modelInput.value = DEFAULT_LLM_MODELS[provider] || "";
    }
    $("llmBaseUrlWrap").classList.toggle("hidden", provider !== "openai" && provider !== "ollama");
    $("llmApiKeyWrap").classList.toggle("hidden", provider !== "gemini" && provider !== "openai");
  }

  function openLlmModal() {
    $("llmProvider").value = state.llmConfig.provider || "offline";
    $("llmModel").value = state.llmConfig.model || "";
    $("llmBaseUrl").value = state.llmConfig.base_url || "";
    $("llmApiKey").value = state.llmConfig.api_key || "";
    $("llmTestStatus").classList.add("hidden");
    syncLlmModalFields();
    $("llmModal").classList.add("open");
  }

  function readLlmModalConfig() {
    return {
      provider: $("llmProvider").value,
      model: ($("llmModel").value || "").trim() || null,
      api_key: ($("llmApiKey").value || "").trim() || null,
      base_url: ($("llmBaseUrl").value || "").trim() || null,
    };
  }

  async function testLlmConnection() {
    const cfg = readLlmModalConfig();
    const btn = $("btnTestLlm");
    const statusEl = $("llmTestStatus");
    btn.disabled = true;
    statusEl.classList.remove("hidden");
    statusEl.textContent = "Testing connection...";
    try {
      const res = await fetch(`${API_BASE}/llm/test`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(cfg),
      });
      const data = await res.json();
      statusEl.textContent = `[${(data.mode || "offline").toUpperCase()}] ${data.message}`;
    } catch (err) {
      statusEl.textContent = `Connection test error: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  }

  function saveLlmConfig() {
    const cfg = readLlmModalConfig();
    state.llmConfig = {
      provider: cfg.provider || "offline",
      model: cfg.model || "",
      api_key: cfg.api_key || "",
      base_url: cfg.base_url || "",
    };
    const pill = $("llmModePill");
    if (state.llmConfig.provider === "offline") {
      pill.textContent = "Offline";
    } else if (
      (state.llmConfig.provider === "gemini" || state.llmConfig.provider === "openai") &&
      !state.llmConfig.api_key
    ) {
      pill.textContent = `${state.llmConfig.provider} (Fallback)`;
    } else {
      pill.textContent = `${state.llmConfig.provider}`;
    }
    $("llmModal").classList.remove("open");
    showAlert("success", `Session model config updated (${pill.textContent}).`);
  }

  // --- Wire Events & Boot ---
  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initDropzone();

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("btnOpenPhases").addEventListener("click", openPhasesModal);
    $("btnClosePhases").addEventListener("click", () => $("phasesModal").classList.remove("open"));
    $("phasesModal").addEventListener("click", (e) => {
      if (e.target === $("phasesModal")) $("phasesModal").classList.remove("open");
    });

    $("btnOpenLlmModal").addEventListener("click", openLlmModal);
    $("btnCloseLlm").addEventListener("click", () => $("llmModal").classList.remove("open"));
    $("llmModal").addEventListener("click", (e) => {
      if (e.target === $("llmModal")) $("llmModal").classList.remove("open");
    });
    $("llmProvider").addEventListener("change", syncLlmModalFields);
    $("btnTestLlm").addEventListener("click", testLlmConnection);
    $("btnSaveLlm").addEventListener("click", saveLlmConfig);
    $("btnRunGithubScan").addEventListener("click", runGithubScan);
    $("btnInspectRescan").addEventListener("click", () => {
      const targetId = $("btnInspectRescan").dataset.scanId;
      if (targetId) selectStoredScan(targetId);
    });

    document.addEventListener("click", (e) => {
      const explBtn = e.target.closest(".btn-toggle-explanation");
      if (explBtn) {
        const card = explBtn.closest(".fix-card, .proposal-card");
        const box = card ? card.querySelector(".explanation-card") : null;
        if (box) {
          const isOpen = !box.classList.contains("hidden");
          box.classList.toggle("hidden", isOpen);
          explBtn.setAttribute("aria-expanded", isOpen ? "false" : "true");
          explBtn.textContent = isOpen ? "View Explanation" : "Hide Explanation";
        }
        return;
      }
      const diffBtn = e.target.closest(".btn-toggle-diff");
      if (diffBtn) {
        const card = diffBtn.closest(".fix-card");
        const box = card ? card.querySelector(".fix-diff-collapse") : null;
        if (box) {
          const isOpen = !box.classList.contains("hidden");
          box.classList.toggle("hidden", isOpen);
          diffBtn.setAttribute("aria-expanded", isOpen ? "false" : "true");
          diffBtn.textContent = isOpen ? "Show Code Diff" : "Hide Code Diff";
        }
      }
    });

    if ($("btnLandingTheme")) $("btnLandingTheme").addEventListener("click", () => applyTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark"));
    if ($("btnAuthTheme")) $("btnAuthTheme").addEventListener("click", () => applyTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark"));

    initLandingInteractions();

    $("btnNavLogin").addEventListener("click", () => showView("auth"));
    $("btnNavLaunch").addEventListener("click", () => {
      if (state.session) showView("workbench");
      else showView("auth");
    });
    $("btnHeroStartScan").addEventListener("click", () => {
      if (state.session) {
        showView("workbench");
        switchTab("intake");
      } else {
        showView("auth");
      }
    });
    $("btnHeroTrySample").addEventListener("click", async () => {
      if (!state.session) await enterGuestWorkspace();
      else showView("workbench");
      await runSampleScan("vulnerable");
    });
    $("btnBackToLanding").addEventListener("click", () => showView("landing"));

    $("btnAuthBack").addEventListener("click", () => showView("landing"));
    $("authTabSignIn").addEventListener("click", () => setAuthMode("signin"));
    $("authTabSignUp").addEventListener("click", () => setAuthMode("signup"));
    $("btnTogglePassword").addEventListener("click", () => {
      const inp = $("authPassword");
      const isHidden = inp.type === "password";
      inp.type = isHidden ? "text" : "password";
      $("btnTogglePassword").textContent = isHidden ? "Hide" : "Show";
    });
    $("authForm").addEventListener("submit", handleAuthSubmit);
    $("btnAuthGuest").addEventListener("click", enterGuestWorkspace);
    $("btnAuthGithub").addEventListener("click", () => {
      applyAuthenticatedSession(
        { token: "gh-demo", user: { name: "GitHub Developer", email: "dev@github.local", initials: "GH", mode: "github" } },
        false
      );
    });
    $("btnLogout").addEventListener("click", handleLogout);

    $("btnToggleSidebar").addEventListener("click", () => {
      $("workbenchSidebar").classList.toggle("collapsed");
      $("workbenchShell").classList.toggle("sidebar-collapsed");
    });

    $("btnSampleVuln").addEventListener("click", () => runSampleScan("vulnerable"));
    $("btnSampleClean").addEventListener("click", () => runSampleScan("corrected"));
    $("btnSampleCompare").addEventListener("click", runSampleCompareDemo);

    $("btnRefreshHistory").addEventListener("click", () => loadScanHistory());
    $("btnClearHistory").addEventListener("click", async () => {
      try {
        const res = await fetch(`${API_BASE}/scans`, { method: "DELETE" });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        state.scans = [];
        state.activeScan = null;
        renderScanHistory();
        showAlert("success", "Scan history cleared.");
      } catch (err) {
        showAlert("error", `Failed to clear history: ${err.message}`);
      }
    });
    $("historySearch").addEventListener("input", renderScanHistory);

    $("findingSearch").addEventListener("input", renderFindingsInspector);
    $("filterCategory").addEventListener("change", renderFindingsInspector);
    $("filterFile").addEventListener("change", renderFindingsInspector);
    $("btnClearFilters").addEventListener("click", () => {
      $("findingSearch").value = "";
      $("filterCategory").value = "ALL";
      $("filterFile").value = "ALL";
      state.severityFilter = "ALL";
      if (state.activeScan) renderScanOverview(state.activeScan);
    });

    $("btnGoToRemediation").addEventListener("click", () => switchTab("remediation"));
    $("btnUseAsBaseline").addEventListener("click", () => {
      if (state.activeScan) {
        $("cmpBaselineSelect").value = state.activeScan.scan_id;
        $("rescanBaselineSelect").value = state.activeScan.scan_id;
      }
      switchTab("compare");
    });

    $("btnCopyPrompt").addEventListener("click", async () => {
      await copyText($("txtRepairPrompt").value, "Repair prompt copied to clipboard.");
      const btn = $("btnCopyPrompt");
      const prev = btn.textContent;
      btn.textContent = "Copied ✓";
      btn.classList.add("badge-resolved");
      setTimeout(() => {
        btn.textContent = prev;
        btn.classList.remove("badge-resolved");
      }, 1800);
    });
    $("btnToggleSelectAllProps").addEventListener("click", () => {
      const boxes = Array.from(document.querySelectorAll(".prop-check"));
      if (boxes.length === 0) return;
      const allChecked = boxes.every((b) => b.checked);
      boxes.forEach((b) => {
        b.checked = !allChecked;
      });
    });
    $("btnApplyProposals").addEventListener("click", applyApprovedProposals);

    $("btnCompareStored").addEventListener("click", compareStoredScans);
    $("btnRunRescan").addEventListener("click", uploadRescanAndCompare);
    $("cmpFilterDisposition").addEventListener("change", renderComparisonItems);
    $("cmpFilterSeverity").addEventListener("change", renderComparisonItems);

    if (restoreSession()) {
      showView("workbench");
    } else {
      showView("landing");
    }

    checkHealth();
    loadSamples();
    loadScanHistory();
  });
})();
