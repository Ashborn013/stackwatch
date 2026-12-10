const state = {
  apps: [],
  modules: [],
  findings: [],
  ecosystems: [],
  sources: [],
  scans: [],
  selectedAppId: null,
  activeScanId: null,
  pollTimer: null,
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function fmtDate(iso) {
  if (!iso) return "Never";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function toast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add("hidden"), 3500);
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

// --- Tabs & Modals ---

function initTabs() {
  $$(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      $$(".tab").forEach((t) => t.classList.remove("active"));
      $$(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`#tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  $$(".modal-close").forEach((btn) => {
    btn.addEventListener("click", () => {
      btn.closest(".modal").classList.add("hidden");
    });
  });

  $$(".modal").forEach((m) => {
    m.addEventListener("click", (e) => {
      if (e.target === m) m.classList.add("hidden");
    });
  });
}

// --- Data Loaders ---

async function loadAll() {
  const [sumData, appsData, findingsData, scansData] = await Promise.all([
    api("/api/summary"),
    api("/api/apps"),
    api(buildFindingsUrl()),
    api("/api/scans"),
  ]);

  state.ecosystems = sumData.ecosystems || [];
  state.sources = sumData.sources || [];
  state.apps = appsData.apps || [];
  state.findings = findingsData.findings || [];
  state.scans = scansData.scans || [];

  renderKPIs(sumData);
  populateSelectors();
  renderApps();
  await selectApp(state.selectedAppId ?? (state.apps[0]?.id || null));
  renderFindings();
  renderScans();
  renderSourcesCatalog();
}

function renderKPIs(sum) {
  $("#kpi-apps").textContent = sum.apps_count ?? 0;
  $("#kpi-modules").textContent = sum.modules_count ?? 0;
  $("#kpi-findings").textContent = sum.findings_count ?? 0;
  const sev = sum.severity_breakdown || {};
  $("#kpi-critical").textContent = sev.CRITICAL || 0;
  $("#kpi-high").textContent = sev.HIGH || 0;
  $("#kpi-kev").textContent = sum.kev_findings || 0;
  $("#tab-cve-badge").textContent = sum.findings_count ?? 0;
}

function populateSelectors() {
  const ecoOpts = state.ecosystems.map((e) => `<option value="${esc(e.id)}">${esc(e.label)}</option>`).join("");
  $("#module-ecosystem").innerHTML = ecoOpts;
  $("#bulk-ecosystem").innerHTML = ecoOpts;

  const curAppFilter = $("#filter-app").value;
  $("#filter-app").innerHTML =
    `<option value="">All Apps</option>` +
    state.apps.map((a) => `<option value="${a.id}">${esc(a.name)}</option>`).join("");
  $("#filter-app").value = curAppFilter;

  const curSrcFilter = $("#filter-source").value;
  $("#filter-source").innerHTML =
    `<option value="">All Sources</option>` +
    state.sources.map((s) => `<option value="${esc(s.name)}">${esc(s.name)}</option>`).join("");
  $("#filter-source").value = curSrcFilter;
}

// --- Apps & Modules ---

function renderApps() {
  const list = $("#apps-list");
  if (!state.apps.length) {
    list.innerHTML = `<p class="muted">No applications yet. Click "+ Add App" to get started.</p>`;
    return;
  }
  list.innerHTML = state.apps
    .map(
      (a) => `
      <div class="app-item ${a.id === state.selectedAppId ? "active" : ""}" data-id="${a.id}">
        <div class="app-item-top">
          <span class="app-item-name">${esc(a.name)}</span>
          <span class="badge">${esc(a.environment)}</span>
        </div>
        <div class="app-item-meta">
          <span>${a.module_count || 0} modules</span>
          <span>${a.finding_count || 0} CVEs</span>
          ${a.critical_count ? `<span style="color:#f87171">${a.critical_count} CRIT</span>` : ""}
          ${a.kev_count ? `<span style="color:#fb7185">🔥 ${a.kev_count} KEV</span>` : ""}
        </div>
      </div>`
    )
    .join("");

  $$(".app-item").forEach((el) => {
    el.addEventListener("click", () => selectApp(Number(el.dataset.id)));
  });
}

async function selectApp(appId) {
  state.selectedAppId = appId;
  renderApps();

  const app = state.apps.find((a) => a.id === appId);
  if (!app) {
    $("#selected-app-title").textContent = "Select or Create an App";
    $("#selected-app-meta").textContent = "";
    $("#app-actions-group").style.display = "none";
    $("#modules-tbody").innerHTML =
      `<tr><td colspan="8" class="empty-cell">Select an app on the left or create a new app to add its tech stacks and modules.</td></tr>`;
    return;
  }

  $("#selected-app-title").textContent = app.name;
  $("#selected-app-meta").textContent = `${app.environment}${app.owner ? ` • Owner: ${app.owner}` : ""}${app.description ? ` — ${app.description}` : ""}`;
  $("#app-actions-group").style.display = "flex";

  const data = await api(`/api/modules?app_id=${appId}`);
  state.modules = data.modules || [];
  renderModules();
}

function renderModules() {
  const tbody = $("#modules-tbody");
  if (!state.modules.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">No modules added to this app yet. Use "+ Add Module" or "Bulk Import".</td></tr>`;
    return;
  }
  tbody.innerHTML = state.modules
    .map(
      (m) => `
      <tr>
        <td><strong>${esc(m.name)}</strong>${m.notes ? `<div class="muted">${esc(m.notes)}</div>` : ""}</td>
        <td><code>${esc(m.version)}</code></td>
        <td>${esc(m.tech_stack || "—")}</td>
        <td><span class="badge">${esc(m.ecosystem)}</span></td>
        <td>${esc(m.vendor || "—")}</td>
        <td>
          <strong>${m.finding_count || 0}</strong>
          ${m.critical_count ? `<span class="pill sev-CRITICAL">${m.critical_count} C</span>` : ""}
          ${m.high_count ? `<span class="pill sev-HIGH">${m.high_count} H</span>` : ""}
          ${m.kev_count ? `<span class="pill pill-kev">🔥 ${m.kev_count}</span>` : ""}
        </td>
        <td class="muted">${fmtDate(m.last_scanned_at)}</td>
        <td>
          <div class="btn-group">
            <button class="btn btn-primary btn-sm btn-scan-mod" data-id="${m.id}">Scan</button>
            <button class="btn btn-secondary btn-sm btn-edit-mod" data-id="${m.id}">Edit</button>
            <button class="btn btn-danger btn-sm btn-del-mod" data-id="${m.id}">Del</button>
          </div>
        </td>
      </tr>`
    )
    .join("");

  $$(".btn-scan-mod").forEach((b) =>
    b.addEventListener("click", () => startScan({ module_id: Number(b.dataset.id) }))
  );
  $$(".btn-edit-mod").forEach((b) =>
    b.addEventListener("click", () => openModuleModal(state.modules.find((x) => x.id === Number(b.dataset.id))))
  );
  $$(".btn-del-mod").forEach((b) =>
    b.addEventListener("click", async () => {
      if (!confirm("Delete this module and its findings?")) return;
      await api(`/api/modules/${b.dataset.id}`, { method: "DELETE" });
      toast("Module deleted");
      await loadAll();
    })
  );
}

// --- Findings / CVE Check Table ---

function buildFindingsUrl(base = "/api/findings") {
  const p = new URLSearchParams();
  const q = $("#filter-search")?.value.trim();
  const appId = $("#filter-app")?.value;
  const sev = $("#filter-severity")?.value;
  const src = $("#filter-source")?.value;
  const triage = $("#filter-triage")?.value;
  const kev = $("#filter-kev")?.checked;
  if (q) p.set("search", q);
  if (appId) p.set("app_id", appId);
  if (sev) p.set("severity", sev);
  if (src) p.set("source", src);
  if (triage) p.set("triage_status", triage);
  if (kev) p.set("kev_only", "true");
  const qs = p.toString();
  return qs ? `${base}?${qs}` : base;
}

async function refreshFindings() {
  const data = await api(buildFindingsUrl());
  state.findings = data.findings || [];
  renderFindings();
}

function renderFindings() {
  const tbody = $("#findings-tbody");
  if (!state.findings.length) {
    tbody.innerHTML = `<tr><td colspan="10" class="empty-cell">No CVE findings match the current filters.</td></tr>`;
    return;
  }
  tbody.innerHTML = state.findings
    .map((f) => {
      const epssPct = f.epss_score != null ? `${(f.epss_score * 100).toFixed(2)}%` : "—";
      const cvss = f.cvss_score != null ? f.cvss_score.toFixed(1) : "—";
      const fixed = (f.fixed_versions || []).slice(0, 3).map((v) => `<code>${esc(v)}</code>`).join(" ") || "—";
      const sources = (f.sources || []).map((s) => `<span class="pill pill-source">${esc(s)}</span>`).join("");
      return `
      <tr>
        <td>
          <strong>${esc(f.cve_id)}</strong>
          ${f.in_kev ? `<span class="pill pill-kev">🔥 KEV</span>` : ""}
          <div class="muted" style="max-width:250px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(f.summary)}">${esc(f.summary)}</div>
        </td>
        <td>
          <div><strong>${esc(f.app_name)}</strong></div>
          <div class="muted">${esc(f.module_name)} <code>${esc(f.module_version)}</code></div>
        </td>
        <td>${esc(f.tech_stack || f.ecosystem)}</td>
        <td>
          <span class="pill sev-${esc(f.severity)}">${esc(f.severity)}</span>
          <span class="muted" style="margin-left:4px;">${cvss}</span>
        </td>
        <td>${epssPct}</td>
        <td><span class="badge">${esc(f.match_confidence)}</span></td>
        <td>${fixed}</td>
        <td style="max-width:220px;">${sources}</td>
        <td>
          <select class="triage-select" data-id="${f.id}">
            ${["open", "investigating", "mitigated", "accepted_risk", "false_positive"]
              .map((st) => `<option value="${st}" ${f.triage_status === st ? "selected" : ""}>${st.replace("_", " ")}</option>`)
              .join("")}
          </select>
        </td>
        <td><button class="btn btn-secondary btn-sm btn-detail" data-id="${f.id}">Inspect</button></td>
      </tr>`;
    })
    .join("");

  $$(".triage-select").forEach((sel) => {
    sel.addEventListener("change", async () => {
      await api(`/api/findings/${sel.dataset.id}`, {
        method: "PATCH",
        body: JSON.stringify({ triage_status: sel.value }),
      });
      toast("Triage status updated");
    });
  });

  $$(".btn-detail").forEach((btn) => {
    btn.addEventListener("click", () => {
      const f = state.findings.find((x) => x.id === Number(btn.dataset.id));
      if (f) openCveDetail(f);
    });
  });
}

function openCveDetail(f) {
  $("#detail-cve-id").textContent = `${f.cve_id}${f.in_kev ? " — 🔥 CISA KEV" : ""}`;
  $("#detail-subtitle").textContent = `${f.app_name} → ${f.module_name} (${f.module_version}) • ${f.ecosystem}`;

  const refsHtml = (f.references || [])
    .map((r) => `<a href="${esc(r)}" target="_blank" rel="noopener noreferrer">${esc(r)}</a>`)
    .join("");

  const kevBox = f.in_kev
    ? `<div class="detail-box" style="border-color:#e11d48;">
         <strong>🔥 CISA Known Exploited Vulnerability</strong>
         <div class="muted">Date Added: ${esc(f.kev_date_added)} | Due Date: ${esc(f.kev_due_date)} | Ransomware: ${esc(f.kev_ransomware || "Unknown")}</div>
         <p style="margin-top:6px;font-size:13px;">${esc(f.kev_required_action)}</p>
       </div>`
    : "";

  $("#detail-body").innerHTML = `
    <div class="detail-grid">
      <div class="detail-box">
        <div class="muted">Severity / CVSS</div>
        <div><span class="pill sev-${esc(f.severity)}">${esc(f.severity)}</span> <strong>${f.cvss_score ?? "N/A"}</strong></div>
        <div class="muted" style="margin-top:4px;word-break:break-all;">${esc(f.cvss_vector || "")}</div>
      </div>
      <div class="detail-box">
        <div class="muted">FIRST EPSS</div>
        <div><strong>${f.epss_score != null ? (f.epss_score * 100).toFixed(3) + "%" : "N/A"}</strong></div>
        <div class="muted">${f.epss_percentile != null ? "Percentile: " + (f.epss_percentile * 100).toFixed(1) + "%" : ""}</div>
      </div>
      <div class="detail-box">
        <div class="muted">Fixed Versions</div>
        <div>${(f.fixed_versions || []).map((v) => `<code>${esc(v)}</code>`).join(" ") || "Not specified"}</div>
      </div>
      <div class="detail-box">
        <div class="muted">CWEs &amp; Aliases</div>
        <div>${(f.cwe_ids || []).join(", ") || "—"}</div>
        <div class="muted">${(f.aliases || []).join(", ")}</div>
      </div>
    </div>
    ${kevBox}
    <div class="detail-box">
      <div class="muted" style="margin-bottom:4px;">Description</div>
      <p style="font-size:13px;white-space:pre-wrap;">${esc(f.description || f.summary || "No description available.")}</p>
    </div>
    <div class="detail-box">
      <div class="muted" style="margin-bottom:4px;">Matched &amp; Enriched Sources</div>
      <div>${(f.sources || []).map((s) => `<span class="pill pill-source">${esc(s)}</span>`).join("")}</div>
    </div>
    <div class="detail-box">
      <div class="muted" style="margin-bottom:4px;">References</div>
      <div class="detail-links">${refsHtml || '<span class="muted">No references</span>'}</div>
    </div>
    <div class="detail-box">
      <div class="muted" style="margin-bottom:6px;">Triage Notes</div>
      <textarea id="detail-triage-notes" rows="3" style="width:100%;background:var(--surface);border:1px solid var(--border);color:var(--text);border-radius:6px;padding:8px;">${esc(f.triage_notes || "")}</textarea>
      <div style="margin-top:8px;display:flex;justify-content:flex-end;">
        <button id="btn-save-notes" class="btn btn-primary btn-sm">Save Notes</button>
      </div>
    </div>
  `;

  $("#btn-save-notes").addEventListener("click", async () => {
    const notes = $("#detail-triage-notes").value;
    await api(`/api/findings/${f.id}`, {
      method: "PATCH",
      body: JSON.stringify({ triage_notes: notes }),
    });
    f.triage_notes = notes;
    toast("Triage notes saved");
  });

  $("#modal-cve-detail").classList.remove("hidden");
}

// --- Scanning & Polling ---

async function startScan(payload = {}) {
  try {
    const res = await api("/api/scan", { method: "POST", body: JSON.stringify(payload) });
    const scan = res.scan;
    state.activeScanId = scan.id;
    renderScanBanner(scan);
    if (scan.status === "running") {
      pollScan(scan.id);
    } else {
      await loadAll();
    }
  } catch (err) {
    toast(`Scan error: ${err.message}`);
  }
}

function pollScan(scanId) {
  clearInterval(state.pollTimer);
  state.pollTimer = setInterval(async () => {
    try {
      const res = await api(`/api/scans/${scanId}`);
      const scan = res.scan;
      renderScanBanner(scan);
      if (scan.status !== "running") {
        clearInterval(state.pollTimer);
        toast(`Scan finished: ${scan.total_findings} findings across ${scan.completed_modules} module(s)`);
        await loadAll();
      }
    } catch {
      clearInterval(state.pollTimer);
    }
  }, 1500);
}

function renderScanBanner(scan) {
  const banner = $("#scan-banner");
  banner.classList.remove("hidden");
  const title =
    scan.status === "running"
      ? `⏳ Scanning (${scan.completed_modules}/${scan.total_modules} modules)...`
      : scan.status === "completed"
      ? `✅ Scan Complete — ${scan.total_findings} finding(s) across ${scan.total_modules} module(s)`
      : `❌ Scan Failed: ${scan.error_message}`;
  $("#scan-banner-title").textContent = title;
  $("#scan-banner-meta").textContent = ` Run #${scan.id}`;

  const stats = scan.source_stats || {};
  $("#scan-source-pills").innerHTML = Object.entries(stats)
    .map(([src, info]) => {
      const st = info.status || "ok";
      return `<span class="pill pill-${esc(st)}" title="${esc(info.message || "")}">${esc(src)}: ${info.hits ?? 0} (${esc(st)})</span>`;
    })
    .join("");
}

function renderScans() {
  const container = $("#scans-list");
  if (!state.scans.length) {
    container.innerHTML = `<p class="muted">No scans executed yet.</p>`;
    return;
  }
  container.innerHTML = state.scans
    .map((s) => {
      const pills = Object.entries(s.source_stats || {})
        .map(
          ([src, info]) =>
            `<span class="pill pill-${esc(info.status || "ok")}" title="${esc(info.message || "")}">${esc(src)}: ${info.hits ?? 0}</span>`
        )
        .join(" ");
      return `
      <div class="scan-card">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
          <strong>Scan #${s.id} — ${esc(s.status.toUpperCase())}</strong>
          <span class="muted">${fmtDate(s.started_at)}</span>
        </div>
        <div class="muted" style="margin-bottom:8px;">
          Modules: ${s.completed_modules}/${s.total_modules} • Total Findings: ${s.total_findings}
          ${s.error_message ? ` • Error: ${esc(s.error_message)}` : ""}
        </div>
        <div class="source-pills">${pills}</div>
      </div>`;
    })
    .join("");
}

function renderSourcesCatalog() {
  $("#sources-catalog").innerHTML = state.sources
    .map(
      (s) => `
      <div class="source-card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <strong>${esc(s.name)}</strong>
          <span class="badge">${esc(s.role)}</span>
        </div>
        <p class="muted" style="margin-top:4px;">${esc(s.description)}</p>
      </div>`
    )
    .join("");
}

// --- Modal Openers & Forms ---

function openAppModal(app = null) {
  $("#modal-app-title").textContent = app ? "Edit Application" : "Add Application";
  $("#app-id").value = app?.id || "";
  $("#app-name").value = app?.name || "";
  $("#app-env").value = app?.environment || "production";
  $("#app-owner").value = app?.owner || "";
  $("#app-desc").value = app?.description || "";
  $("#modal-app").classList.remove("hidden");
}

function openModuleModal(mod = null) {
  $("#modal-module-title").textContent = mod ? "Edit Tech Stack / Module" : "Add Tech Stack / Module";
  $("#module-id").value = mod?.id || "";
  $("#module-name").value = mod?.name || "";
  $("#module-version").value = mod?.version || "";
  $("#module-ecosystem").value = mod?.ecosystem || "pypi";
  $("#module-stack").value = mod?.tech_stack || "";
  $("#module-vendor").value = mod?.vendor || "";
  $("#module-purl").value = mod?.purl || "";
  $("#module-cpe").value = mod?.cpe || "";
  $("#module-notes").value = mod?.notes || "";
  $("#modal-module").classList.remove("hidden");
}

async function openSettingsModal() {
  const s = await api("/api/settings");
  $("#set-nvd-key").value = "";
  $("#set-gh-token").value = "";
  $("#set-nvd-status").textContent = s.has_nvd_api_key ? "✓ NVD API Key configured" : "Not configured (public rate limit)";
  $("#set-gh-status").textContent = s.has_github_token ? "✓ GitHub Token configured" : "Not configured (public rate limit)";

  const enabled = new Set(s.enabled_sources || []);
  $("#settings-sources-list").innerHTML = state.sources
    .map(
      (src) => `
      <label class="source-check-card">
        <input type="checkbox" class="src-toggle" value="${esc(src.id)}" ${enabled.has(src.id) ? "checked" : ""} />
        <div>
          <strong style="color:var(--text);font-size:13px;">${esc(src.name)}</strong>
          <div class="muted">${esc(src.role)}</div>
        </div>
      </label>`
    )
    .join("");
  $("#modal-settings").classList.remove("hidden");
}

function bindEvents() {
  $("#btn-new-app").addEventListener("click", () => openAppModal(null));
  $("#btn-edit-app").addEventListener("click", () => {
    const app = state.apps.find((a) => a.id === state.selectedAppId);
    if (app) openAppModal(app);
  });
  $("#btn-delete-app").addEventListener("click", async () => {
    if (!state.selectedAppId || !confirm("Delete this application and all its modules/findings?")) return;
    await api(`/api/apps/${state.selectedAppId}`, { method: "DELETE" });
    state.selectedAppId = null;
    toast("Application deleted");
    await loadAll();
  });

  $("#btn-add-module").addEventListener("click", () => openModuleModal(null));
  $("#btn-bulk-module").addEventListener("click", () => $("#modal-bulk").classList.remove("hidden"));
  $("#btn-scan-app").addEventListener("click", () => {
    if (state.selectedAppId) startScan({ app_id: state.selectedAppId });
  });
  $("#btn-scan-all").addEventListener("click", () => startScan({}));
  $("#btn-open-settings").addEventListener("click", openSettingsModal);
  $("#btn-refresh-scans").addEventListener("click", loadAll);
  $("#btn-dismiss-banner").addEventListener("click", () => $("#scan-banner").classList.add("hidden"));

  $("#btn-export-csv").addEventListener("click", () => {
    window.location.href = buildFindingsUrl("/api/findings/export") + (buildFindingsUrl().includes("?") ? "&format=csv" : "?format=csv");
  });
  $("#btn-export-json").addEventListener("click", () => {
    window.location.href = buildFindingsUrl("/api/findings/export") + (buildFindingsUrl().includes("?") ? "&format=json" : "?format=json");
  });

  ["#filter-search", "#filter-app", "#filter-severity", "#filter-source", "#filter-triage", "#filter-kev"].forEach((sel) => {
    $(sel).addEventListener(sel === "#filter-search" ? "input" : "change", refreshFindings);
  });

  $("#form-app").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = $("#app-id").value;
    const body = {
      name: $("#app-name").value,
      environment: $("#app-env").value,
      owner: $("#app-owner").value,
      description: $("#app-desc").value,
    };
    const res = id
      ? await api(`/api/apps/${id}`, { method: "PUT", body: JSON.stringify(body) })
      : await api("/api/apps", { method: "POST", body: JSON.stringify(body) });
    state.selectedAppId = res.app.id;
    $("#modal-app").classList.add("hidden");
    toast(id ? "Application updated" : "Application created");
    await loadAll();
  });

  $("#form-module").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = $("#module-id").value;
    const body = {
      app_id: state.selectedAppId,
      name: $("#module-name").value,
      version: $("#module-version").value,
      ecosystem: $("#module-ecosystem").value,
      tech_stack: $("#module-stack").value,
      vendor: $("#module-vendor").value,
      purl: $("#module-purl").value,
      cpe: $("#module-cpe").value,
      notes: $("#module-notes").value,
    };
    if (id) {
      await api(`/api/modules/${id}`, { method: "PUT", body: JSON.stringify(body) });
    } else {
      await api("/api/modules", { method: "POST", body: JSON.stringify(body) });
    }
    $("#modal-module").classList.add("hidden");
    toast(id ? "Module updated" : "Module added");
    await loadAll();
  });

  $("#form-bulk").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await api("/api/modules/bulk", {
      method: "POST",
      body: JSON.stringify({
        app_id: state.selectedAppId,
        ecosystem: $("#bulk-ecosystem").value,
        tech_stack: $("#bulk-stack").value,
        raw_text: $("#bulk-text").value,
      }),
    });
    $("#modal-bulk").classList.add("hidden");
    $("#bulk-text").value = "";
    toast(`Imported ${res.count} module(s)`);
    await loadAll();
  });

  $("#form-settings").addEventListener("submit", async (e) => {
    e.preventDefault();
    const enabled = $$(".src-toggle:checked").map((c) => c.value);
    const body = { enabled_sources: enabled };
    const nvd = $("#set-nvd-key").value.trim();
    const gh = $("#set-gh-token").value.trim();
    if (nvd) body.nvd_api_key = nvd;
    if (gh) body.github_token = gh;
    await api("/api/settings", { method: "PUT", body: JSON.stringify(body) });
    $("#modal-settings").classList.add("hidden");
    toast("Settings saved");
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  initTabs();
  bindEvents();
  await loadAll();
});
