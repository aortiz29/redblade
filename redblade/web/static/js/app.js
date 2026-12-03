/* Redblade Web UI — vanilla JS dashboard controller. */

const state = {
  jobId: null,
  pollTimer: null,
  phases: {},
  activeApprovalId: null,
  activeApprovalKind: null,
  activePromptId: null,
};

// ---------------------------------------------------------------------
// Tabs (generic helper for both source tabs and main content tabs)
// ---------------------------------------------------------------------
function wireTabs(tabSelector, panelAttr, tabAttr) {
  document.querySelectorAll(tabSelector).forEach((tab) => {
    tab.addEventListener("click", () => {
      const group = tab.parentElement;
      group.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      const key = tab.dataset[tabAttr];
      const panels = document.querySelectorAll(`[data-${panelAttr}]`);
      panels.forEach((p) => {
        p.classList.toggle("active", p.dataset[panelAttr] === key);
      });
    });
  });
}
wireTabs("#sourceTabs .tab", "src-panel", "src");
wireTabs("#mainTabs .tab", "panel", "tab");

document.querySelectorAll("#mainTabs .tab").forEach((t) => {
  t.addEventListener("click", () => {
    if (t.dataset.tab === "history") loadHistory();
    if (t.dataset.tab === "results") loadReportTargets();
    if (t.dataset.tab === "interrogation") loadInterroTargets();
  });
});

// ---------------------------------------------------------------------
// Phase toggles
// ---------------------------------------------------------------------
async function loadPhases() {
  const res = await fetch("/api/phases");
  const data = await res.json();
  state.phases = data.phases;
  const container = document.getElementById("phaseToggles");
  container.innerHTML = "";
  Object.entries(data.phases).forEach(([key, p]) => {
    const dotClass = p.guardrail_level === 3 ? "destructive" : p.guardrail_level === 2 ? "active" : "passive";
    const row = document.createElement("div");
    row.className = "phase-row";
    row.innerHTML = `
      <span class="phase-dot ${dotClass}"></span>
      <span class="phase-name">${String(p.number).padStart(2, "0")}. ${p.description ? key : key}</span>
      <label class="switch">
        <input type="checkbox" data-phase="${key}" checked>
        <span class="slider"></span>
      </label>`;
    row.title = p.description || "";
    container.appendChild(row);
  });
  renderPipelineBar();
}

function selectedPhases() {
  return Array.from(document.querySelectorAll('#phaseToggles input[type=checkbox]:checked')).map(
    (el) => el.dataset.phase
  );
}

// ---------------------------------------------------------------------
// LLM mode / model selectors
// ---------------------------------------------------------------------
document.querySelectorAll('#llmModeOptions .radio-option').forEach((opt) => {
  opt.addEventListener("click", () => {
    document.querySelectorAll('#llmModeOptions .radio-option').forEach((o) => o.classList.remove("selected"));
    opt.classList.add("selected");
    opt.querySelector("input").checked = true;
    const mode = opt.dataset.mode;
    document.getElementById("modelSelectorApi").classList.toggle("hidden", !(mode === "api" || mode === "hybrid"));
    document.getElementById("modelSelectorLocal").classList.toggle("hidden", mode !== "local");
  });
});

document.getElementById("fModelLocal").addEventListener("change", (e) => {
  document.getElementById("fModelLocalCustom").classList.toggle("hidden", e.target.value !== "custom");
});

function currentLlmMode() {
  const checked = document.querySelector('#llmModeOptions input[name=llmMode]:checked');
  return checked ? checked.value : "hybrid";
}

// ---------------------------------------------------------------------
// Pipeline bar
// ---------------------------------------------------------------------
function renderPipelineBar(currentPhase, phasesDone, selected) {
  const bar = document.getElementById("pipelineBar");
  bar.innerHTML = "";
  phasesDone = phasesDone || [];
  const entries = Object.entries(state.phases).sort((a, b) => a[1].number - b[1].number);
  entries.forEach(([key, p], idx) => {
    const isSelected = !selected || selected.includes(key);
    let cls = "pending";
    let icon = p.number;
    if (!isSelected) {
      cls = "skipped"; icon = "—";
    } else if (phasesDone.includes(key)) {
      cls = "done"; icon = "✓";
    } else if (currentPhase === key) {
      cls = "running";
    }
    const step = document.createElement("div");
    step.className = `pipeline-step ${cls === "skipped" ? "skipped" : ""}`;
    step.innerHTML = `<div class="dot ${cls}">${icon}</div><div class="name">${key}</div>`;
    bar.appendChild(step);
    if (idx < entries.length - 1) {
      const arrow = document.createElement("div");
      arrow.className = "pipeline-arrow";
      arrow.textContent = "→";
      bar.appendChild(arrow);
    }
  });
}

// ---------------------------------------------------------------------
// Run assessment
// ---------------------------------------------------------------------
async function uploadIfNeeded(fileInputEl) {
  if (!fileInputEl.files || !fileInputEl.files.length) return "";
  const form = new FormData();
  form.append("file", fileInputEl.files[0]);
  const res = await fetch("/api/upload", { method: "POST", body: form });
  const data = await res.json();
  return data.path || "";
}

document.getElementById("btnRun").addEventListener("click", async () => {
  const btn = document.getElementById("btnRun");
  btn.disabled = true;
  btn.textContent = "Starting...";

  try {
    const activeSrcTab = document.querySelector("#sourceTabs .tab.active").dataset.src;
    let source = "";
    let batchPath = "";
    if (activeSrcTab === "git") source = document.getElementById("fSourceGit").value.trim();
    else if (activeSrcTab === "url") source = document.getElementById("fTargetUrl").value.trim();
    else if (activeSrcTab === "zip") source = await uploadIfNeeded(document.getElementById("fSourceZip"));
    else if (activeSrcTab === "csv") batchPath = await uploadIfNeeded(document.getElementById("fSourceCsv"));

    const body = {
      target: document.getElementById("fTarget").value.trim(),
      source: source || batchPath,
      target_url: document.getElementById("fTargetUrl").value.trim(),
      auth_token: document.getElementById("fAuthToken").value.trim(),
      endpoints: document.getElementById("fEndpoints").value.trim(),
      phases: selectedPhases(),
      llm_mode: currentLlmMode(),
      model: document.getElementById("fModel").value,
      model_local: document.getElementById("fModelLocal").value === "custom"
        ? document.getElementById("fModelLocalCustom").value.trim()
        : document.getElementById("fModelLocal").value,
      bounty: document.getElementById("fBounty").checked,
      autofix: document.getElementById("fAutofix").checked,
      accepted_risks: document.getElementById("fAcceptedRisks").value.trim(),
      postman_collection: document.getElementById("fPostman").value.trim(),
    };

    const urlRe = /^https?:\/\//i;
    if (activeSrcTab === "url" && !urlRe.test(body.source)) {
      alert("La URL de origen debe empezar con http:// o https://");
      return;
    }
    if (body.target_url && !urlRe.test(body.target_url)) {
      alert("El Target URL debe empezar con http:// o https://");
      return;
    }

    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok) {
      if (res.status === 409) {
        if (confirm((data.error || "Ya hay un scan corriendo.") + "\n¿Cancelar el scan colgado para poder reintentar?")) {
          await fetch("/api/scans/reset", { method: "POST" });
          alert("Scan previo cancelado. Volvé a tocar ▶ Run Assessment.");
        }
        return;
      }
      alert(data.error || "Failed to start scan");
      return;
    }
    state.jobId = data.job_id;
    document.getElementById("footerConn").textContent = `Running job ${data.job_id.slice(0, 8)}`;
    startPolling();
  } finally {
    btn.disabled = false;
    btn.textContent = "▶ Run Assessment";
  }
});

// ---------------------------------------------------------------------
// Status polling
// ---------------------------------------------------------------------
function startPolling() {
  if (state.pollTimer) clearInterval(state.pollTimer);
  state.pollTimer = setInterval(pollStatus, 2000);
  pollStatus();
}

async function pollStatus() {
  if (!state.jobId) return;
  const res = await fetch(`/api/scan/${state.jobId}/status`);
  if (res.status === 404) {
    clearInterval(state.pollTimer);
    state.jobId = null;
    document.getElementById("footerConn").textContent = "El job ya no existe (el server se reinició). Iniciá un nuevo scan.";
    return;
  }
  if (!res.ok) return;
  const s = await res.json();

  renderPipelineBar(s.current_phase, s.phases_done, selectedPhases());
  updateStats(s.findings, s.phases_done.length, s.total_phases);
  renderLog(s.log_lines);
  renderAgentPanel(s.current_phase);
  handleApprovals(s.pending_approvals);
  handlePrompts(s.pending_llm_prompts);

  if (s.status === "done" || s.status === "error") {
    clearInterval(state.pollTimer);
    document.getElementById("footerConn").textContent = s.status === "done" ? "Scan complete" : `Error: ${s.error}`;
    loadReportGrid(s.target);
  }
}

function updateStats(findings, done, total) {
  document.getElementById("statCritical").textContent = findings.critical || 0;
  document.getElementById("statHigh").textContent = findings.high || 0;
  document.getElementById("statMedium").textContent = findings.medium || 0;
  document.getElementById("statLow").textContent = findings.low || 0;
  const totalFindings = Object.values(findings).reduce((a, b) => a + b, 0);
  document.getElementById("statTotal").textContent = totalFindings;
  document.getElementById("statPhasesDone").textContent = `${done}/${total}`;
}

function renderLog(lines) {
  const log = document.getElementById("liveLog");
  log.innerHTML = lines.map((l) => `<div class="log-line">${escapeHtml(l)}</div>`).join("");
  log.scrollTop = log.scrollHeight;
}

function renderAgentPanel(currentPhase) {
  const panel = document.getElementById("agentPanel");
  const show = currentPhase === "static-analysis" || currentPhase === "pentest";
  panel.style.display = show ? "block" : "none";
  if (!show) return;
  const list = document.getElementById("agentList");
  if (!list.dataset.rendered || list.dataset.rendered !== currentPhase) {
    list.innerHTML = `<div class="agent-row"><span>🤖 Coordinator</span><span class="agent-status running">RUNNING</span></div>
      <div class="agent-row"><span>Specialist agents will appear here as they activate</span></div>`;
    list.dataset.rendered = currentPhase;
  }
}

async function loadReportGrid(target) {
  if (!target) return;
  const res = await fetch(`/api/report/${encodeURIComponent(target)}`);
  if (!res.ok) return;
  const data = await res.json();
  const grid = document.getElementById("resultsGrid");
  grid.innerHTML = "";
  Object.entries(data.reports || {}).forEach(([filename, content]) => {
    const findingBlocks = content.split(/\n### \d+\./).slice(1);
    const card = document.createElement("div");
    card.className = "result-card";
    const findingsHtml = findingBlocks.slice(0, 5).map((block) => {
      const sevMatch = block.match(/\[(CRITICAL|HIGH|MEDIUM|LOW|INFO)\]/i);
      const titleMatch = block.match(/^\s*([^\n]+)/);
      const sev = (sevMatch ? sevMatch[1] : "info").toLowerCase();
      return `<div class="finding-item"><span class="sev-badge ${sev}">${sev.slice(0, 4).toUpperCase()}</span>
        <span>${escapeHtml(titleMatch ? titleMatch[1] : "Finding")}</span></div>`;
    }).join("");
    card.innerHTML = `<div class="card-head"><strong>${filename}</strong><span class="badge done">DONE</span></div>${findingsHtml || "<div style='color:var(--text-dim);font-size:0.8rem'>No findings</div>"}`;
    grid.appendChild(card);
  });
}

// ---------------------------------------------------------------------
// Guardrail modals
// ---------------------------------------------------------------------
function handleApprovals(pending) {
  if (!pending || !pending.length) {
    document.getElementById("modalLevel2").classList.remove("open");
    document.getElementById("modalLevel3").classList.remove("open");
    state.activeApprovalId = null;
    return;
  }
  const item = pending[0];
  if (state.activeApprovalId === item.id) return; // already showing this one
  state.activeApprovalId = item.id;
  state.activeApprovalKind = item.kind;

  if (item.kind === "phase") {
    document.getElementById("l2Phase").textContent = item.phase_name;
    document.getElementById("l2Target").textContent = document.getElementById("fTarget").value || "(target)";
    document.getElementById("modalLevel2").classList.add("open");
  } else {
    document.getElementById("l3Action").textContent = item.action;
    document.getElementById("l3Target").textContent = item.target;
    document.getElementById("l3Impact").textContent = item.impact;
    document.getElementById("l3Reversible").textContent = item.reversible ? "Yes" : "NO";
    document.getElementById("modalLevel3").classList.add("open");
  }
}

async function postApproval(decision) {
  if (!state.jobId || !state.activeApprovalId) return;
  await fetch(`/api/scan/${state.jobId}/approve`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ approval_id: state.activeApprovalId, decision }),
  });
  document.getElementById("modalLevel2").classList.remove("open");
  document.getElementById("modalLevel3").classList.remove("open");
  state.activeApprovalId = null;
  pollStatus();
}

document.getElementById("l2Authorize").addEventListener("click", () => postApproval(true));
document.getElementById("l2Skip").addEventListener("click", () => postApproval(false));
document.getElementById("l3Approve").addEventListener("click", () => postApproval(true));
document.getElementById("l3Deny").addEventListener("click", () => postApproval(false));
document.getElementById("l3DenyAll").addEventListener("click", () => postApproval("deny_all"));

// ---------------------------------------------------------------------
// Claude Code interaction modal
// ---------------------------------------------------------------------
function handlePrompts(pending) {
  if (!pending || !pending.length) {
    document.getElementById("modalClaude").classList.remove("open");
    state.activePromptId = null;
    return;
  }
  const item = pending[0];
  if (state.activePromptId === item.id) return;
  state.activePromptId = item.id;
  document.getElementById("ccPhase").textContent = item.phase_name;
  document.getElementById("ccSystemPrompt").textContent = item.system_prompt_preview || "";
  document.getElementById("ccUserPrompt").textContent = item.user_prompt_preview || "";
  document.getElementById("ccResponse").value = "";
  document.getElementById("modalClaude").classList.add("open");
}

document.getElementById("ccCopy").addEventListener("click", () => {
  const text = document.getElementById("ccSystemPrompt").textContent + "\n\n---\n\n" + document.getElementById("ccUserPrompt").textContent;
  navigator.clipboard.writeText(text).catch(() => {});
});

document.getElementById("ccSubmit").addEventListener("click", async () => {
  if (!state.jobId || !state.activePromptId) return;
  await fetch(`/api/scan/${state.jobId}/llm-response`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ prompt_id: state.activePromptId, response: document.getElementById("ccResponse").value }),
  });
  document.getElementById("modalClaude").classList.remove("open");
  state.activePromptId = null;
  pollStatus();
});

document.getElementById("ccSkip").addEventListener("click", async () => {
  if (!state.jobId || !state.activePromptId) return;
  await fetch(`/api/scan/${state.jobId}/llm-response`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ prompt_id: state.activePromptId, skip: true }),
  });
  document.getElementById("modalClaude").classList.remove("open");
  state.activePromptId = null;
  pollStatus();
});

// ---------------------------------------------------------------------
// History tab
// ---------------------------------------------------------------------
async function loadHistory() {
  const res = await fetch("/api/history");
  const data = await res.json();
  const list = document.getElementById("historyList");
  list.innerHTML = "";
  (data.history || []).forEach((h) => {
    const row = document.createElement("div");
    row.className = "history-item";
    const totalFindings = Object.values(h.findings || {}).reduce((a, b) => a + b, 0);
    row.innerHTML = `
      <div>
        <strong>${escapeHtml(h.target || "")}</strong>
        <div style="font-size:0.75rem;color:var(--text-dim)">${h.date || ""} · ${(h.phases_run || []).length} phases · ${totalFindings} findings</div>
      </div>
      <button class="del-btn" data-target="${escapeHtml(h.target || "")}">✕ Delete</button>`;
    row.addEventListener("click", (e) => {
      if (e.target.classList.contains("del-btn")) return;
      document.querySelector('#mainTabs .tab[data-tab=results]').click();
      document.getElementById("reportTargetSelect").value = h.target;
      loadReportFiles(h.target);
    });
    row.querySelector(".del-btn").addEventListener("click", async (e) => {
      e.stopPropagation();
      if (!confirm(`Delete assessment "${h.target}"?`)) return;
      await fetch(`/api/history/${encodeURIComponent(h.target)}`, { method: "DELETE" });
      loadHistory();
    });
    list.appendChild(row);
  });
}

// ---------------------------------------------------------------------
// Results tab (report viewer)
// ---------------------------------------------------------------------
async function loadReportTargets() {
  const res = await fetch("/api/history");
  const data = await res.json();
  const select = document.getElementById("reportTargetSelect");
  select.innerHTML = (data.history || []).map((h) => `<option value="${escapeHtml(h.target)}">${escapeHtml(h.target)}</option>`).join("");
  if (select.value) loadReportFiles(select.value);
}

document.getElementById("reportTargetSelect").addEventListener("change", (e) => loadReportFiles(e.target.value));
document.getElementById("reportFileSelect").addEventListener("change", () => renderSelectedReport());
document.getElementById("btnDownloadReport").addEventListener("click", () => {
  const md = document.getElementById("markdownView").dataset.raw || "";
  const filename = document.getElementById("reportFileSelect").value || "report.md";
  const blob = new Blob([md], { type: "text/markdown" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
});

async function loadReportFiles(target) {
  if (!target) return;
  const res = await fetch(`/api/report/${encodeURIComponent(target)}`);
  if (!res.ok) return;
  const data = await res.json();
  const select = document.getElementById("reportFileSelect");
  select.dataset.target = target;
  // Show the consolidated report first (12-full-assessment.md), then the rest
  // in natural phase order, so the executive summary is what opens by default.
  const files = Object.keys(data.reports || {}).sort((a, b) => {
    const fa = a.includes("full-assessment") ? "00" : a;
    const fb = b.includes("full-assessment") ? "00" : b;
    return fa.localeCompare(fb);
  });
  select.innerHTML = files.map((f) => {
    const label = f.includes("full-assessment") ? `\u2b50 ${f} (consolidated)` : f;
    return `<option value="${escapeHtml(f)}">${escapeHtml(label)}</option>`;
  }).join("");
  renderSelectedReport();
}

async function renderSelectedReport() {
  const target = document.getElementById("reportFileSelect").dataset.target;
  const filename = document.getElementById("reportFileSelect").value;
  if (!target || !filename) return;
  const res = await fetch(`/api/report/${encodeURIComponent(target)}/${encodeURIComponent(filename)}`);
  if (!res.ok) return;
  const data = await res.json();
  const view = document.getElementById("markdownView");
  view.dataset.raw = data.markdown;
  view.innerHTML = window.marked ? window.marked.parse(data.markdown) : data.html;
}

// ---------------------------------------------------------------------
// Interrogation tab
// ---------------------------------------------------------------------
async function loadInterroTargets() {
  const res = await fetch("/api/history");
  const data = await res.json();
  const select = document.getElementById("interroTargetSelect");
  select.innerHTML = (data.history || []).map((h) => `<option value="${escapeHtml(h.target)}">${escapeHtml(h.target)}</option>`).join("");
}

document.getElementById("btnAsk").addEventListener("click", async () => {
  const target = document.getElementById("interroTargetSelect").value;
  const question = document.getElementById("interroQuestion").value.trim();
  if (!target || !question) return;
  const answerBox = document.getElementById("interroAnswer");
  answerBox.classList.remove("hidden");
  answerBox.textContent = "Thinking...";
  const res = await fetch("/api/ask", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target, question }),
  });
  const data = await res.json();
  answerBox.textContent = data.answer || data.error || "No response.";
});

// ---------------------------------------------------------------------
// Header buttons
// ---------------------------------------------------------------------
document.getElementById("btnHistory").addEventListener("click", () => {
  document.querySelector('#mainTabs .tab[data-tab=history]').click();
});
document.getElementById("btnSettings").addEventListener("click", () => {
  alert("Settings: configure ANTHROPIC_API_KEY, Kali MCP host, and local model URL via .env (REDBLADE_* variables).");
});

// ---------------------------------------------------------------------
// Utils
// ---------------------------------------------------------------------
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

// Init
loadPhases();
