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

function toast(msg, variant = "alert-info") {
  const el = $("#toast");
  el.className = `alert ${variant} shadow-lg text-sm py-2.5 px-4`;
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add("hidden"), 3500);
}

function openModal(sel) {
  const dlg = $(sel);
  if (!dlg) return;
  if (typeof dlg.showModal === "function") {
    if (!dlg.open) dlg.showModal();
  } else {
    dlg.classList.add("modal-open");
  }
}

function closeModal(sel) {
  const dlg = typeof sel === "string" ? $(sel) : sel;
  if (!dlg) return;
  if (typeof dlg.close === "function") {
    if (dlg.open) dlg.close();
  } else {
    dlg.classList.remove("modal-open");
  }
}

function sevBadgeClass(sev) {
  switch ((sev || "UNKNOWN").toUpperCase()) {
    case "CRITICAL":
      return "sev-critical";
    case "HIGH":
      return "sev-high";
    case "MEDIUM":
      return "sev-medium";
    case "LOW":
      return "sev-low";
    case "NONE":
    case "INFO":
    case "INFORMATIONAL":
      return "sev-info";
    default:
      return "badge-ghost";
  }
}

function sevLabel(sev) {
  const upper = (sev || "UNKNOWN").toUpperCase();
  if (upper === "NONE" || upper === "INFO" || upper === "INFORMATIONAL") {
    return "INFORMATIONAL";
  }
  return upper;
}

function statusBadgeClass(status) {
  switch (status) {
    case "ok":
    case "completed":
      return "badge-success";
    case "error":
    case "failed":
      return "badge-error";
    case "rate_limited":
    case "running":
      return "badge-warning";
    default:
      return "badge-ghost";
  }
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

// --- Theme & Tabs & Modals ---

function initTheme() {
  const sel = $("#theme-select");
  const saved = localStorage.getItem("stackwatch_theme") || "night";
  document.documentElement.setAttribute("data-theme", saved);
  if (sel) {
    sel.value = saved;
    sel.addEventListener("change", () => {
      const theme = sel.value || "night";
      document.documentElement.setAttribute("data-theme", theme);
      localStorage.setItem("stackwatch_theme", theme);
    });
  }
}

function initTabs() {
  $$(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      $$(".tab").forEach((t) => t.classList.remove("tab-active"));
      $$(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("tab-active");
      $(`#tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  $$(".modal-close").forEach((btn) => {
    btn.addEventListener("click", () => {
      closeModal(btn.closest("dialog.modal"));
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
    list.innerHTML = `<p class="text-xs text-base-content/60">No applications yet. Click "+ Add App" to get started.</p>`;
    return;
  }
  list.innerHTML = state.apps
    .map((a) => {
      const isActive = a.id === state.selectedAppId;
      const cls = isActive
        ? "border-primary bg-primary/10 shadow-xs"
        : "border-base-300 bg-base-200/70 hover:border-base-content/30";
      return `
      <div class="app-item cursor-pointer rounded-box border p-3 transition-colors ${cls}" data-id="${a.id}">
        <div class="flex items-center justify-between gap-2">
          <span class="font-semibold text-sm truncate">${esc(a.name)}</span>
          <span class="badge badge-xs badge-soft badge-neutral">${esc(a.environment)}</span>
        </div>
        <div class="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-base-content/60">
          <span>${a.module_count || 0} modules</span>
          <span>${a.finding_count || 0} CVEs</span>
          ${a.critical_count ? `<span class="badge badge-xs ${sevBadgeClass("CRITICAL")}">${a.critical_count} CRIT</span>` : ""}
          ${a.kev_count ? `<span class="badge badge-xs badge-soft badge-secondary">🔥 ${a.kev_count} KEV</span>` : ""}
        </div>
      </div>`;
    })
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
      `<tr><td colspan="9" class="text-center text-base-content/60 py-8">Select an app on the left or create a new app to add its tech stacks and modules.</td></tr>`;
    return;
  }

  $("#selected-app-title").textContent = app.name;
  $("#selected-app-meta").textContent = `${app.environment}${app.owner ? ` • Owner: ${app.owner}` : ""}${app.description ? ` — ${app.description}` : ""}`;
  $("#app-actions-group").style.display = "flex";

  const data = await api(`/api/modules?app_id=${appId}`);
  state.modules = data.modules || [];
  renderModules();
}

function renderLatestVersionCell(latestVersion, versionStatus) {
  if (!latestVersion) {
    return `<span class="text-xs text-base-content/50">—</span>`;
  }
  let badge = "";
  if (versionStatus === "outdated") {
    badge = `<span class="badge badge-xs badge-soft badge-warning">Update available</span>`;
  } else if (versionStatus === "current") {
    badge = `<span class="badge badge-xs badge-soft badge-success">Up to date</span>`;
  } else if (versionStatus === "ahead") {
    badge = `<span class="badge badge-xs badge-soft badge-info">Ahead</span>`;
  }
  return `<div class="flex flex-wrap items-center gap-1.5 whitespace-nowrap"><code class="kbd kbd-xs font-mono">${esc(latestVersion)}</code>${badge}</div>`;
}

function renderModules() {
  const tbody = $("#modules-tbody");
  if (!state.modules.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="text-center text-base-content/60 py-8">No modules added to this app yet. Use "+ Add Module" or "Bulk Import".</td></tr>`;
    return;
  }
  tbody.innerHTML = state.modules
    .map(
      (m) => `
      <tr class="hover:bg-base-200/50">
        <td>
          <div class="font-semibold">${esc(m.name)}</div>
          ${m.notes ? `<div class="text-xs text-base-content/60">${esc(m.notes)}</div>` : ""}
        </td>
        <td><code class="kbd kbd-xs font-mono">${esc(m.version)}</code></td>
        <td>${renderLatestVersionCell(m.latest_version, m.version_status)}</td>
        <td class="text-xs">${esc(m.tech_stack || "—")}</td>
        <td><span class="badge badge-xs badge-outline">${esc(m.ecosystem)}</span></td>
        <td class="text-xs">${esc(m.vendor || "—")}</td>
        <td>
          <div class="flex flex-wrap items-center gap-1">
            <strong>${m.finding_count || 0}</strong>
            ${m.critical_count ? `<span class="badge badge-xs ${sevBadgeClass("CRITICAL")}">${m.critical_count} C</span>` : ""}
            ${m.high_count ? `<span class="badge badge-xs ${sevBadgeClass("HIGH")}">${m.high_count} H</span>` : ""}
            ${m.kev_count ? `<span class="badge badge-xs badge-soft badge-secondary">🔥 ${m.kev_count}</span>` : ""}
          </div>
        </td>
        <td class="text-xs text-base-content/60 whitespace-nowrap">${fmtDate(m.last_scanned_at)}</td>
        <td>
          <div class="flex items-center gap-1.5 whitespace-nowrap">
            <button class="btn btn-primary btn-xs btn-scan-mod" data-id="${m.id}">Scan</button>
            <button class="btn btn-soft btn-xs btn-edit-mod" data-id="${m.id}">Edit</button>
            <button class="btn btn-error btn-soft btn-xs btn-del-mod" data-id="${m.id}">Del</button>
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
    tbody.innerHTML = `<tr><td colspan="10" class="text-center text-base-content/60 py-8">No CVE findings match the current filters.</td></tr>`;
    return;
  }
  tbody.innerHTML = state.findings
    .map((f) => {
      const epssPct = f.epss_score != null ? `${(f.epss_score * 100).toFixed(2)}%` : "—";
      const cvss = f.cvss_score != null ? f.cvss_score.toFixed(1) : "—";
      const fixed = (f.fixed_versions || []).slice(0, 3).map((v) => `<code class="kbd kbd-xs font-mono whitespace-nowrap">${esc(v)}</code>`).join(" ") || "—";
      const sources = (f.sources || []).map((s) => `<span class="badge badge-xs badge-soft badge-info whitespace-nowrap">${esc(s)}</span>`).join(" ");
      return `
      <tr class="hover:bg-base-200/50">
        <td class="min-w-[210px]">
          <div class="flex items-center gap-1.5 flex-wrap">
            <strong class="whitespace-nowrap">${esc(f.cve_id)}</strong>
            ${f.in_kev ? `<span class="badge badge-xs badge-error whitespace-nowrap">🔥 KEV</span>` : ""}
          </div>
          <div class="text-xs text-base-content/60 max-w-[240px] truncate" title="${esc(f.summary)}">${esc(f.summary)}</div>
        </td>
        <td class="min-w-[140px]">
          <div class="font-semibold text-xs">${esc(f.app_name)}</div>
          <div class="text-xs text-base-content/60 whitespace-nowrap">${esc(f.module_name)} <code class="kbd kbd-xs font-mono">${esc(f.module_version)}</code></div>
          ${f.latest_version ? `<div class="text-[11px] text-base-content/70 whitespace-nowrap mt-0.5">Latest: <code class="kbd kbd-xs font-mono">${esc(f.latest_version)}</code>${f.version_status === "outdated" ? ` <span class="badge badge-xs badge-soft badge-warning">Outdated</span>` : ""}</div>` : ""}
        </td>
        <td class="text-xs min-w-[100px]">${esc(f.tech_stack || f.ecosystem)}</td>
        <td class="whitespace-nowrap">
          <span class="badge badge-xs ${sevBadgeClass(f.severity)} font-semibold">${esc(sevLabel(f.severity))}</span>
          <span class="text-xs text-base-content/60 ml-1">${cvss}</span>
        </td>
        <td class="text-xs whitespace-nowrap">${epssPct}</td>
        <td class="whitespace-nowrap"><span class="badge badge-xs badge-outline">${esc(f.match_confidence)}</span></td>
        <td class="min-w-[90px]"><div class="flex flex-wrap gap-1">${fixed}</div></td>
        <td class="min-w-[230px] max-w-[280px]"><div class="flex flex-wrap gap-1">${sources}</div></td>
        <td>
          <select class="select select-xs min-w-[125px] triage-select" data-id="${f.id}">
            ${["open", "investigating", "mitigated", "accepted_risk", "false_positive"]
              .map((st) => `<option value="${st}" ${f.triage_status === st ? "selected" : ""}>${st.replace("_", " ")}</option>`)
              .join("")}
          </select>
        </td>
        <td><button class="btn btn-outline btn-xs btn-detail" data-id="${f.id}">Inspect</button></td>
      </tr>`;
    })
    .join("");

  $$(".triage-select").forEach((sel) => {
    sel.addEventListener("change", async () => {
      await api(`/api/findings/${sel.dataset.id}`, {
        method: "PATCH",
        body: JSON.stringify({ triage_status: sel.value }),
      });
      toast("Triage status updated", "alert-success");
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
  const latestNote = f.latest_version ? ` • Latest: ${f.latest_version}` : "";
  $("#detail-subtitle").textContent = `${f.app_name} → ${f.module_name} (${f.module_version}${latestNote}) • ${f.ecosystem}`;

  const refsHtml = (f.references || [])
    .map((r) => `<a href="${esc(r)}" target="_blank" rel="noopener noreferrer" class="link link-info text-xs break-all">${esc(r)}</a>`)
    .join("");

  const kevBox = f.in_kev
    ? `<div class="alert alert-error alert-soft border border-error/40 flex-col items-start gap-1">
         <strong>🔥 CISA Known Exploited Vulnerability</strong>
         <div class="text-xs opacity-80">Date Added: ${esc(f.kev_date_added)} | Due Date: ${esc(f.kev_due_date)} | Ransomware: ${esc(f.kev_ransomware || "Unknown")}</div>
         <p class="text-xs mt-1">${esc(f.kev_required_action)}</p>
       </div>`
    : "";

  $("#detail-body").innerHTML = `
    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
      <div class="rounded-box bg-base-200 border border-base-300 p-3">
        <div class="text-xs text-base-content/60 mb-1">Severity / CVSS</div>
        <div class="flex items-center gap-2">
          <span class="badge badge-sm ${sevBadgeClass(f.severity)} font-semibold">${esc(sevLabel(f.severity))}</span>
          <strong>${f.cvss_score ?? "N/A"}</strong>
        </div>
        <div class="text-[11px] text-base-content/60 mt-1 break-all">${esc(f.cvss_vector || "")}</div>
      </div>
      <div class="rounded-box bg-base-200 border border-base-300 p-3">
        <div class="text-xs text-base-content/60 mb-1">FIRST EPSS</div>
        <div><strong>${f.epss_score != null ? (f.epss_score * 100).toFixed(3) + "%" : "N/A"}</strong></div>
        <div class="text-xs text-base-content/60">${f.epss_percentile != null ? "Percentile: " + (f.epss_percentile * 100).toFixed(1) + "%" : ""}</div>
      </div>
      <div class="rounded-box bg-base-200 border border-base-300 p-3">
        <div class="text-xs text-base-content/60 mb-1">Fixed Versions</div>
        <div class="flex flex-wrap gap-1">${(f.fixed_versions || []).map((v) => `<code class="kbd kbd-xs font-mono">${esc(v)}</code>`).join("") || "<span class='text-xs'>Not specified</span>"}</div>
      </div>
      <div class="rounded-box bg-base-200 border border-base-300 p-3">
        <div class="text-xs text-base-content/60 mb-1">CWEs &amp; Aliases</div>
        <div class="text-xs font-medium">${(f.cwe_ids || []).join(", ") || "—"}</div>
        <div class="text-xs text-base-content/60 break-words mt-0.5">${(f.aliases || []).join(", ")}</div>
      </div>
    </div>
    ${kevBox}
    <div class="rounded-box bg-base-200 border border-base-300 p-3">
      <div class="text-xs text-base-content/60 mb-1">Description</div>
      <p class="text-xs whitespace-pre-wrap leading-relaxed">${esc(f.description || f.summary || "No description available.")}</p>
    </div>
    <div class="rounded-box bg-base-200 border border-base-300 p-3">
      <div class="text-xs text-base-content/60 mb-1.5">Matched &amp; Enriched Sources</div>
      <div class="flex flex-wrap gap-1.5">${(f.sources || []).map((s) => `<span class="badge badge-sm badge-soft badge-info">${esc(s)}</span>`).join("")}</div>
    </div>
    <div class="rounded-box bg-base-200 border border-base-300 p-3">
      <div class="text-xs text-base-content/60 mb-1">References</div>
      <div class="flex flex-col gap-1 max-h-36 overflow-y-auto">${refsHtml || '<span class="text-xs text-base-content/60">No references</span>'}</div>
    </div>
    <div class="rounded-box bg-base-200 border border-base-300 p-3">
      <div class="text-xs text-base-content/60 mb-1.5">Triage Notes</div>
      <textarea id="detail-triage-notes" rows="3" class="textarea w-full text-xs">${esc(f.triage_notes || "")}</textarea>
      <div class="mt-2 flex justify-end">
        <button id="btn-save-notes" class="btn btn-primary btn-xs">Save Notes</button>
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
    toast("Triage notes saved", "alert-success");
  });

  openModal("#modal-cve-detail");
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
    toast(`Scan error: ${err.message}`, "alert-error");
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
        toast(`Scan finished: ${scan.total_findings} findings across ${scan.completed_modules} module(s)`, "alert-success");
        await loadAll();
      }
    } catch {
      clearInterval(state.pollTimer);
    }
  }, 1500);
}

function renderScanBanner(scan) {
  const banner = $("#scan-banner");
  banner.classList.remove("hidden", "alert-info", "alert-success", "alert-error");
  if (scan.status === "completed") banner.classList.add("alert-success");
  else if (scan.status === "running") banner.classList.add("alert-info");
  else banner.classList.add("alert-error");

  const title =
    scan.status === "running"
      ? `⏳ Scanning (${scan.completed_modules}/${scan.total_modules} modules)...`
      : scan.status === "completed"
      ? `✅ Scan Complete — ${scan.total_findings} finding(s) across ${scan.total_modules} module(s)`
      : `❌ Scan Failed: ${scan.error_message}`;
  $("#scan-banner-title").textContent = title;
  $("#scan-banner-meta").textContent = `Run #${scan.id}`;

  const stats = scan.source_stats || {};
  $("#scan-source-pills").innerHTML = Object.entries(stats)
    .map(([src, info]) => {
      const st = info.status || "ok";
      return `<span class="badge badge-xs badge-soft ${statusBadgeClass(st)}" title="${esc(info.message || "")}">${esc(src)}: ${info.hits ?? 0} (${esc(st)})</span>`;
    })
    .join("");
}

function renderScans() {
  const container = $("#scans-list");
  if (!state.scans.length) {
    container.innerHTML = `<p class="text-xs text-base-content/60">No scans executed yet.</p>`;
    return;
  }
  container.innerHTML = state.scans
    .map((s) => {
      const pills = Object.entries(s.source_stats || {})
        .map(
          ([src, info]) =>
            `<span class="badge badge-xs badge-soft ${statusBadgeClass(info.status || "ok")}" title="${esc(info.message || "")}">${esc(src)}: ${info.hits ?? 0}</span>`
        )
        .join(" ");
      return `
      <div class="rounded-box bg-base-200 border border-base-300 p-3">
        <div class="flex items-center justify-between gap-2 mb-1">
          <div class="flex items-center gap-2">
            <strong class="text-sm">Scan #${s.id}</strong>
            <span class="badge badge-xs ${statusBadgeClass(s.status)}">${esc(s.status.toUpperCase())}</span>
          </div>
          <span class="text-xs text-base-content/60">${fmtDate(s.started_at)}</span>
        </div>
        <div class="text-xs text-base-content/60 mb-2">
          Modules: ${s.completed_modules}/${s.total_modules} • Total Findings: ${s.total_findings}
          ${s.error_message ? ` • Error: ${esc(s.error_message)}` : ""}
        </div>
        <div class="flex flex-wrap gap-1">${pills}</div>
      </div>`;
    })
    .join("");
}

function renderSourcesCatalog() {
  $("#sources-catalog").innerHTML = state.sources
    .map(
      (s) => `
      <div class="rounded-box bg-base-200 border border-base-300 p-3">
        <div class="flex items-center justify-between gap-2">
          <strong class="text-sm">${esc(s.name)}</strong>
          <span class="badge badge-xs badge-outline">${esc(s.role)}</span>
        </div>
        <p class="text-xs text-base-content/60 mt-1">${esc(s.description)}</p>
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
  openModal("#modal-app");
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
  openModal("#modal-module");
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
      <label class="label cursor-pointer justify-start gap-2.5 rounded-box bg-base-200 border border-base-300 p-2.5 hover:border-primary/50">
        <input type="checkbox" class="checkbox checkbox-xs checkbox-primary src-toggle" value="${esc(src.id)}" ${enabled.has(src.id) ? "checked" : ""} />
        <div class="min-w-0">
          <div class="font-semibold text-xs text-base-content truncate">${esc(src.name)}</div>
          <div class="text-[11px] text-base-content/60 truncate">${esc(src.role)}</div>
        </div>
      </label>`
    )
    .join("");
  openModal("#modal-settings");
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
  $("#btn-bulk-module").addEventListener("click", () => openModal("#modal-bulk"));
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
    closeModal("#modal-app");
    toast(id ? "Application updated" : "Application created", "alert-success");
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
    closeModal("#modal-module");
    toast(id ? "Module updated" : "Module added", "alert-success");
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
    closeModal("#modal-bulk");
    $("#bulk-text").value = "";
    toast(`Imported ${res.count} module(s)`, "alert-success");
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
    closeModal("#modal-settings");
    toast("Settings saved", "alert-success");
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  initTheme();
  initTabs();
  bindEvents();
  await loadAll();
});
