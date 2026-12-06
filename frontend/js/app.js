import { api } from "./api.js";

const state = {
  user: null,
  currentPage: "overview",
  overviewTab: "summary",
  scanPollTimer: null,
  livePollTimer: null,
  liveCountdownTimer: null,
  livePaused: false,
  lastLiveData: null,
};

/** Safe DOM builder using textContent by default to prevent DOM XSS. */
function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined) continue;
    if (k === "class") {
      node.className = v;
    } else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

function clear(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

function showToast(message, isError = false) {
  const banner = document.getElementById("toast-banner");
  banner.textContent = message;
  banner.className = isError ? "toast alert-danger" : "toast";
  banner.classList.remove("hidden");
  setTimeout(() => banner.classList.add("hidden"), 5000);
}

function showLoginScreen() {
  stopScanPolling();
  stopLivePolling();
  const backendField = document.getElementById("backend-url-field");
  const backendInput = document.getElementById("login-api-url");
  if (api.needsBackendConfig) {
    backendField.classList.remove("hidden");
    backendInput.required = true;
    backendInput.value = api.baseUrl || "";
  } else {
    backendField.classList.add("hidden");
    backendInput.required = false;
  }
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("login-screen").classList.remove("hidden");
}

function showAppShell(user) {
  state.user = user;
  document.getElementById("operator-name").textContent = `${user.username} (${user.role})`;
  document.getElementById("login-screen").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
}

function stopScanPolling() {
  if (state.scanPollTimer) {
    clearInterval(state.scanPollTimer);
    state.scanPollTimer = null;
  }
}

function stopLivePolling() {
  if (state.livePollTimer) {
    clearTimeout(state.livePollTimer);
    state.livePollTimer = null;
  }
  if (state.liveCountdownTimer) {
    clearInterval(state.liveCountdownTimer);
    state.liveCountdownTimer = null;
  }
}

function formatDurationSeconds(totalSeconds) {
  const s = Math.max(0, Math.floor(totalSeconds || 0));
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  if (hrs > 0) return `${hrs}h ${String(mins).padStart(2, "0")}m ${String(secs).padStart(2, "0")}s`;
  return `${String(mins).padStart(2, "0")}m ${String(secs).padStart(2, "0")}s`;
}

function formatShortTime(iso) {
  if (!iso) return "--:--:--";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleTimeString();
}

function switchPage(pageName) {
  state.currentPage = pageName;
  const titles = {
    overview: "Overview",
    live: "Live Monitor",
    scans: "Scan Center",
    findings: "Findings",
    targets: "Targets",
    bounties: "Bug Bounty Scopes",
    settings: "Settings",
    reports: "Reports",
  };
  document.getElementById("page-title").textContent = titles[pageName] || "Overview";
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.page === pageName);
  });
  document.querySelectorAll(".page").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `page-${pageName}`);
  });
  document.getElementById("sidebar").classList.remove("open");

  if (pageName !== "scans") {
    stopScanPolling();
  }
  if (pageName !== "live" && pageName !== "overview") {
    stopLivePolling();
  }
  loadPage(pageName);
}

function switchOverviewTab(tabName) {
  state.overviewTab = tabName === "live" ? "live" : "summary";
  document.querySelectorAll("[data-overview-tab]").forEach((btn) => {
    const active = btn.dataset.overviewTab === state.overviewTab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  const sumPane = document.getElementById("overview-pane-summary");
  const livePane = document.getElementById("overview-pane-live");
  if (sumPane) sumPane.classList.toggle("active", state.overviewTab === "summary");
  if (livePane) livePane.classList.toggle("active", state.overviewTab === "live");

  if (state.overviewTab === "live") {
    if (state.lastLiveData) {
      renderLiveMonitor(document.getElementById("overview-live-root"), state.lastLiveData);
    }
    triggerLiveRefreshNow();
  }
}

async function refreshHealth() {
  const pill = document.getElementById("health-pill");
  try {
    const h = await api.request("/api/health");
    const gl = h.gitleaks_available ? "Gitleaks Ready" : "Custom+Entropy";
    pill.textContent = `DB: ${h.database} · ${gl}`;
    pill.className = h.status === "ok" ? "status-pill status-ok" : "status-pill status-warn";
  } catch {
    pill.textContent = "Backend unreachable";
    pill.className = "status-pill status-bad";
  }
}

async function loadPage(pageName) {
  await refreshHealth();
  try {
    if (pageName === "overview") await loadOverview();
    else if (pageName === "live") await loadLiveMonitorPage();
    else if (pageName === "scans") await loadScanCenter();
    else if (pageName === "findings") await loadFindings();
    else if (pageName === "targets") await loadTargets();
    else if (pageName === "bounties") await loadBounties();
    else if (pageName === "settings") await loadSettings();
    else if (pageName === "reports") await loadReports();
  } catch (err) {
    if (err.status === 401) {
      showLoginScreen();
      return;
    }
    showToast(err.message || "Request failed", true);
  }
}

/* ==================== OVERVIEW ==================== */
async function loadOverview() {
  const [summary, liveData] = await Promise.all([
    api.request("/api/reports/summary"),
    api.request("/api/scans/live"),
  ]);
  state.lastLiveData = liveData;
  updateLiveIndicators(liveData);
  if (state.overviewTab === "live") {
    renderLiveMonitor(document.getElementById("overview-live-root"), liveData);
  }
  ensureLivePolling();

  const kpiGrid = document.getElementById("overview-kpis");
  clear(kpiGrid);

  const kpis = [
    ["Total Scans", summary.total_scans],
    ["Total Findings", summary.total_findings],
    ["Critical Findings", summary.critical_findings],
    ["High-Risk Findings", summary.high_findings],
    ["New Findings", summary.new_findings],
    ["Resolved Findings", summary.resolved_findings],
    ["False Positives", summary.false_positive_findings],
  ];
  for (const [label, val] of kpis) {
    kpiGrid.appendChild(
      el("div", { class: "kpi-card" }, [
        el("div", { class: "kpi-label" }, label),
        el("div", { class: "kpi-value" }, val),
      ])
    );
  }

  const breakdowns = document.getElementById("overview-breakdowns");
  clear(breakdowns);
  const totalF = Math.max(1, summary.total_findings);
  const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"];
  for (const sev of severities) {
    const cnt = summary.severity_breakdown[sev] || 0;
    const pct = Math.round((cnt / totalF) * 100);
    const fill = el("div", { class: "bar-fill" });
    fill.style.width = `${pct}%`;
    breakdowns.appendChild(
      el("div", { class: "bar-row" }, [
        el("div", { class: "bar-meta" }, [el("span", {}, sev), el("span", {}, `${cnt} (${pct}%)`)]),
        el("div", { class: "bar-track" }, [fill]),
      ])
    );
  }

  const alertsEl = document.getElementById("overview-alerts");
  clear(alertsEl);
  if (!summary.recent_alerts.length) {
    alertsEl.appendChild(el("p", { class: "muted small" }, "No unresolved CRITICAL or HIGH alerts."));
  } else {
    for (const a of summary.recent_alerts) {
      const card = el(
        "div",
        {
          class: "subcard clickable",
          onClick: () => openFindingModal(a.id),
        },
        [
          el("div", { class: "bar-meta" }, [
            el("span", { class: `sev-badge sev-${a.severity}` }, a.severity),
            el("span", { class: "muted small" }, formatDate(a.detected_at)),
          ]),
          el("div", { class: "small" }, `${a.repository} — ${a.file_path}${a.line_number ? `:${a.line_number}` : ""}`),
          el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-top:6px" }, [
            el("span", { class: "preview-chip" }, `${a.secret_category}: ${a.redacted_preview}`),
            buildFindingSourceButtons(a, { compact: true }),
          ]),
        ]
      );
      card.style.marginBottom = "8px";
      card.style.cursor = "pointer";
      alertsEl.appendChild(card);
    }
  }

  const recentWrap = document.getElementById("overview-recent-scans");
  clear(recentWrap);
  if (!summary.recent_scans.length) {
    recentWrap.appendChild(el("p", { class: "muted small" }, "No scans executed yet."));
  } else {
    recentWrap.appendChild(
      buildTable(
        ["Mode", "Status", "Files", "New", "Deduped", "Created"],
        summary.recent_scans.map((s) => [
          s.scan_mode,
          statusPill(s.status),
          s.files_scanned,
          s.findings_new,
          s.findings_deduplicated,
          formatDate(s.created_at),
        ])
      )
    );
  }

  const limitsEl = document.getElementById("overview-limitations");
  clear(limitsEl);
  const ul = el("ul", { class: "small" });
  ul.style.margin = "0";
  ul.style.paddingLeft = "18px";
  for (const item of summary.github_limitations) {
    const li = el("li", {}, item);
    li.style.marginBottom = "6px";
    ul.appendChild(li);
  }
  limitsEl.appendChild(ul);
}

/* ==================== LIVE MONITOR (DYNAMIC OVERVIEW SUB-TAB & FULL TAB) ==================== */
function updateLiveIndicators(liveData) {
  const summary = (liveData && liveData.summary) || {
    active_count: 0,
    running_count: 0,
    queued_count: 0,
    waiting_rate_limit_count: 0,
  };
  const isRunning = summary.running_count > 0 || summary.queued_count > 0;
  const isWaiting = !isRunning && summary.waiting_rate_limit_count > 0;

  const dotClass = isRunning ? "live-dot running" : (isWaiting ? "live-dot waiting" : "live-dot idle");
  ["sidebar-live-dot", "overview-live-dot"].forEach((id) => {
    const node = document.getElementById(id);
    if (node) node.className = dotClass;
  });
  ["sidebar-live-badge", "overview-live-badge"].forEach((id) => {
    const badge = document.getElementById(id);
    if (!badge) return;
    if (summary.active_count > 0) {
      badge.textContent = String(summary.active_count);
      badge.className = isWaiting ? "live-nav-badge waiting" : "live-nav-badge";
    } else {
      badge.className = "live-nav-badge hidden";
    }
  });

  const banner = document.getElementById("overview-live-banner");
  if (!banner) return;
  clear(banner);
  if (summary.active_count > 0 && liveData.active_scans && liveData.active_scans.length) {
    const head = liveData.active_scans[0];
    banner.className = isWaiting ? "live-banner-strip is-waiting" : "live-banner-strip";
    banner.appendChild(
      el("div", { style: "display:flex;align-items:center;gap:10px;flex:1;min-width:240px" }, [
        el("span", { class: dotClass }),
        el("div", {}, [
          el("div", { class: "small" }, [
            el("strong", {}, isWaiting ? "WAITING RATE LIMIT: " : "SCANNING LIVE: "),
            head.progress_message,
          ]),
          el(
            "div",
            { class: "muted small" },
            `${summary.active_count} active · ${head.files_scanned} files · ${head.commits_scanned} commits · ${head.findings_new} new findings`
          ),
        ]),
      ])
    );
    banner.appendChild(
      el("div", { class: "button-row" }, [
        el(
          "button",
          {
            type: "button",
            class: "btn btn-primary btn-sm",
            onClick: () => switchOverviewTab("live"),
          },
          "Watch Live Inside Overview"
        ),
        el(
          "button",
          {
            type: "button",
            class: "btn btn-secondary btn-sm",
            onClick: () => switchPage("live"),
          },
          "Full Monitor"
        ),
      ])
    );
  } else {
    banner.className = "live-banner-strip hidden";
  }
}

function updateLiveCountdowns() {
  const nowMs = Date.now();
  document.querySelectorAll("[data-countdown-target]").forEach((node) => {
    const targetIso = node.dataset.countdownTarget;
    if (!targetIso) return;
    const diffSec = Math.max(0, Math.floor((new Date(targetIso).getTime() - nowMs) / 1000));
    node.textContent = `Resuming in ${formatDurationSeconds(diffSec)}`;
  });
  document.querySelectorAll("[data-elapsed-start]").forEach((node) => {
    const startIso = node.dataset.elapsedStart;
    if (!startIso) return;
    const diffSec = Math.max(0, Math.floor((nowMs - new Date(startIso).getTime()) / 1000));
    node.textContent = `${formatDurationSeconds(diffSec)} elapsed`;
  });
}

function startLiveCountdownTicker() {
  if (!state.liveCountdownTimer) {
    state.liveCountdownTimer = setInterval(updateLiveCountdowns, 1000);
  }
}

function ensureLivePolling() {
  startLiveCountdownTicker();
  if (state.livePollTimer || state.livePaused) return;
  const activeCount = state.lastLiveData && state.lastLiveData.summary ? state.lastLiveData.summary.active_count : 0;
  const viewingLive = state.currentPage === "live" || (state.currentPage === "overview" && state.overviewTab === "live");
  const delayMs = activeCount > 0 ? (viewingLive ? 1200 : 2500) : (viewingLive ? 3500 : 9000);
  state.livePollTimer = setTimeout(pollLiveOnce, delayMs);
}

async function triggerLiveRefreshNow() {
  if (state.livePollTimer) {
    clearTimeout(state.livePollTimer);
    state.livePollTimer = null;
  }
  await pollLiveOnce();
}

async function pollLiveOnce() {
  state.livePollTimer = null;
  const loginVisible = !document.getElementById("login-screen").classList.contains("hidden");
  if (loginVisible || state.livePaused) return;
  if (state.currentPage !== "live" && state.currentPage !== "overview") return;

  try {
    const liveData = await api.request("/api/scans/live");
    state.lastLiveData = liveData;
    updateLiveIndicators(liveData);
    if (state.currentPage === "live") {
      renderLiveMonitor(document.getElementById("live-page-root"), liveData);
    } else if (state.currentPage === "overview" && state.overviewTab === "live") {
      renderLiveMonitor(document.getElementById("overview-live-root"), liveData);
    }
    ensureLivePolling();
  } catch (err) {
    if (err && err.status === 401) {
      showLoginScreen();
    } else {
      ensureLivePolling();
    }
  }
}

async function loadLiveMonitorPage() {
  const liveData = await api.request("/api/scans/live");
  state.lastLiveData = liveData;
  updateLiveIndicators(liveData);
  renderLiveMonitor(document.getElementById("live-page-root"), liveData);
  ensureLivePolling();
}

function renderLiveMonitor(containerEl, data) {
  if (!containerEl || !data) return;

  // Preserve terminal scroll position smoothly
  const existingTerm = containerEl.querySelector(".live-terminal");
  const wasNearBottom = existingTerm
    ? (existingTerm.scrollHeight - existingTerm.scrollTop - existingTerm.clientHeight) < 36
    : true;

  clear(containerEl);

  const summary = data.summary || {};
  const isRunning = (summary.running_count || 0) > 0 || (summary.queued_count || 0) > 0;
  const isWaiting = !isRunning && (summary.waiting_rate_limit_count || 0) > 0;
  const heroStateClass = isRunning ? "is-running" : (isWaiting ? "is-waiting" : "is-idle");

  // 1. Hero status bar + Radar + GitHub API Quota meter + Quick controls
  const rl = data.github_rate_limit || {};
  const hasRl = rl.remaining !== null && rl.remaining !== undefined && rl.limit;
  const rlPct = hasRl ? Math.max(0, Math.min(100, Math.round((rl.remaining / rl.limit) * 100))) : 0;

  const quotaNode = el("div", { class: "quota-box" }, [
    el("div", { class: "bar-meta" }, [
      el("span", { class: "muted small" }, "GitHub API Quota"),
      el("strong", { class: "small" }, hasRl ? `${rl.remaining} / ${rl.limit}` : "Awaiting call"),
    ]),
    el("div", { class: "quota-track" }, [
      el("div", { class: "quota-fill", style: `width:${hasRl ? rlPct : 100}%;opacity:${hasRl ? 1 : 0.25}` }),
    ]),
    el(
      "div",
      { class: "muted small", style: "margin-top:4px;font-size:0.74rem" },
      rl.reset_at ? `Resets: ${formatShortTime(rl.reset_at)}` : "Tracked automatically during scans"
    ),
  ]);

  const heroTitle = isRunning
    ? `Scanning Live (${summary.running_count} running${summary.queued_count ? `, ${summary.queued_count} queued` : ""})`
    : (isWaiting
      ? `Waiting for GitHub Rate-Limit Reset (${summary.waiting_rate_limit_count})`
      : "Scanner Ready — Idle");
  const heroSubtitle = isRunning
    ? "Live telemetry updating every 1.2s · Redacted secrets stream automatically"
    : (isWaiting
      ? "Checkpoints saved · Auto-resume timer active"
      : `Last checked ${formatShortTime(data.server_time)} · Launch a bug bounty or targeted scan anytime`);

  const heroCard = el("div", { class: `live-hero-card ${heroStateClass}` }, [
    el("div", { class: "live-hero-left" }, [
      el("div", { class: "live-radar", "aria-hidden": "true" }, [
        el("div", { class: "live-radar-sweep" }),
        el("div", { class: "live-radar-core" }),
      ]),
      el("div", {}, [
        el("div", { style: "display:flex;align-items:center;gap:8px;flex-wrap:wrap" }, [
          el("h3", { style: "margin:0;font-size:1.08rem" }, heroTitle),
          el(
            "span",
            { class: `status-pill ${isRunning ? "status-ok" : (isWaiting ? "status-warn" : "status-neutral")}` },
            state.livePaused ? "PAUSED" : (isRunning ? "LIVE" : (isWaiting ? "AUTO-WAIT" : "IDLE"))
          ),
        ]),
        el("div", { class: "muted small", style: "margin-top:4px" }, heroSubtitle),
      ]),
    ]),
    el("div", { class: "live-hero-controls" }, [
      quotaNode,
      el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary btn-sm",
          onClick: () => {
            state.livePaused = !state.livePaused;
            if (!state.livePaused) triggerLiveRefreshNow();
            else renderLiveMonitor(containerEl, data);
          },
        },
        state.livePaused ? "Resume Feed" : "Pause Feed"
      ),
      el(
        "button",
        {
          type: "button",
          class: "btn btn-primary btn-sm",
          onClick: () => switchPage("bounties"),
        },
        "Scan Bug Bounties"
      ),
      el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary btn-sm",
          onClick: () => switchPage("scans"),
        },
        "New Scan"
      ),
    ]),
  ]);
  containerEl.appendChild(heroCard);

  // 2. Live Metric Cards
  const totalFpm = (data.active_scans || []).reduce((acc, item) => acc + (item.files_per_minute || 0), 0);
  const kpiCards = [
    ["Active Queue", summary.active_count || 0, `${summary.running_count || 0} run · ${summary.waiting_rate_limit_count || 0} wait`, "tone-green"],
    ["Items Discovered", summary.active_items_discovered || 0, "Repos & candidate files", "tone-sky"],
    ["Files Inspected", summary.active_files_scanned || 0, `${totalFpm.toFixed(1)} files/min`, "tone-sky"],
    ["Commits Checked", summary.active_commits_scanned || 0, "Incremental diff checks", "tone-amber"],
    ["New Secrets Caught", summary.active_findings_new || 0, `${(data.recent_findings || []).length} recent total`, "tone-red"],
  ];
  const kpiGrid = el("div", { class: "live-kpi-grid" });
  for (const [label, val, sub, tone] of kpiCards) {
    kpiGrid.appendChild(
      el("div", { class: `live-kpi-card ${tone}` }, [
        el("div", { class: "kpi-label" }, label),
        el("div", { class: "kpi-value" }, String(val)),
        el("div", { class: "live-kpi-sub" }, sub),
      ])
    );
  }
  containerEl.appendChild(kpiGrid);

  // 3. Active & Waiting Scans Pipeline Cards
  const activeCard = el("div", { class: "card" }, [
    el("div", { class: "card-header" }, [
      el("h3", {}, "Active & Waiting Scans"),
      el("span", { class: "tag-pill" }, `${(data.active_scans || []).length} active`),
    ]),
  ]);
  const activeBody = el("div", { class: "card-body" });
  if (!data.active_scans || !data.active_scans.length) {
    activeBody.appendChild(
      el("div", { class: "subcard", style: "display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px" }, [
        el("div", {}, [
          el("strong", {}, "No active scans running right now."),
          el("div", { class: "muted small" }, "Launch a scan from Bug Bounties or Scan Center to watch real-time file inspection here."),
        ]),
        el("div", { class: "button-row" }, [
          el("button", { type: "button", class: "btn btn-primary btn-sm", onClick: () => switchPage("bounties") }, "Browse Bug Bounties"),
          el("button", { type: "button", class: "btn btn-secondary btn-sm", onClick: () => switchPage("scans") }, "Open Scan Center"),
        ]),
      ])
    );
  } else {
    const listWrap = el("div", { class: "live-scan-card-list" });
    for (const s of data.active_scans) {
      const scanRunning = s.status === "running";
      const scanWaiting = s.status === "waiting_rate_limit";

      const actionBtns = [];
      if (scanWaiting) {
        actionBtns.push(
          el("button", {
            type: "button",
            class: "btn btn-secondary btn-sm",
            onClick: async () => {
              try {
                await api.request(`/api/scans/${s.id}/resume`, { method: "POST" });
                showToast("Manual resume triggered.");
                triggerLiveRefreshNow();
              } catch (err) {
                showToast(err.message, true);
              }
            },
          }, "Resume Now")
        );
      }
      actionBtns.push(
        el("button", {
          type: "button",
          class: "btn btn-danger btn-sm",
          onClick: async () => {
            try {
              await api.request(`/api/scans/${s.id}/cancel`, { method: "POST" });
              showToast("Cancellation requested.");
              triggerLiveRefreshNow();
            } catch (err) {
              showToast(err.message, true);
            }
          },
        }, "Cancel")
      );

      let progressBarWidth = "30%";
      if (scanRunning) progressBarWidth = "100%";
      else if (scanWaiting) progressBarWidth = "68%";

      const timingNode = scanWaiting && s.next_resume_at
        ? el("span", {
            class: "status-pill status-warn",
            "data-countdown-target": s.next_resume_at,
          }, `Resuming in ${formatDurationSeconds(s.seconds_until_resume)}`)
        : el("span", {
            class: "muted small",
            "data-elapsed-start": s.started_at || s.created_at,
          }, `${formatDurationSeconds(s.elapsed_seconds)} elapsed`);

      listWrap.appendChild(
        el("div", { class: `live-scan-card ${scanRunning ? "is-running" : (scanWaiting ? "is-waiting" : "")}` }, [
          el("div", { class: "live-scan-top" }, [
            el("div", { style: "display:flex;align-items:center;gap:8px;flex-wrap:wrap" }, [
              el("span", { class: "tag-pill" }, s.scan_mode.toUpperCase()),
              statusPill(s.status),
              timingNode,
              s.files_per_minute > 0 ? el("span", { class: "muted small" }, `· ${s.files_per_minute} files/min`) : null,
            ]),
            el("div", { class: "button-row" }, actionBtns),
          ]),
          el("div", { class: "scan-progress-track" }, [
            el("div", {
              class: `scan-progress-fill ${scanRunning ? "is-running" : (scanWaiting ? "is-waiting" : "")}`,
              style: `width:${progressBarWidth}`,
            }),
          ]),
          el("div", { class: "small" }, s.progress_message),
          el("div", { class: "live-scan-stats" }, [
            el("span", {}, `Discovered: ${s.items_discovered}`),
            el("span", {}, `Files: ${s.files_scanned}`),
            el("span", {}, `Commits: ${s.commits_scanned}`),
            el("span", {}, `New Secrets: ${s.findings_new}`),
            el("span", {}, `Deduplicated: ${s.findings_deduplicated}`),
            s.auto_resume_on_rate_limit
              ? el("span", {}, `Auto-resume: attempt ${s.resume_attempts}/${s.max_resume_attempts}`)
              : null,
          ]),
        ])
      );
    }
    activeBody.appendChild(listWrap);
  }
  activeCard.appendChild(activeBody);
  containerEl.appendChild(activeCard);

  // 4. Split Panels: Real-Time Activity Stream + Live Discovered Findings
  const termBox = el("div", { class: "live-terminal" });
  const events = data.feed_events || [];
  if (!events.length) {
    termBox.appendChild(el("div", { class: "muted" }, "[idle] Waiting for scan events..."));
  } else {
    for (const ev of events) {
      const lvl = ev.level || "info";
      const tagMap = { info: "SCAN", finding: "HIT!", warn: "WAIT", success: "DONE", error: "ERR" };
      termBox.appendChild(
        el("div", { class: "live-log-row" }, [
          el("span", { class: "live-log-ts" }, formatShortTime(ev.timestamp)),
          el("span", { class: `live-log-tag ${lvl}` }, tagMap[lvl] || "INFO"),
          el("span", {}, ev.message),
        ])
      );
    }
  }

  const findingsWrap = el("div", { class: "live-findings-list" });
  const recentFindings = data.recent_findings || [];
  if (!recentFindings.length) {
    findingsWrap.appendChild(el("p", { class: "muted small" }, "No redacted findings recorded yet."));
  } else {
    for (const f of recentFindings) {
      findingsWrap.appendChild(
        el(
          "div",
          {
            class: `live-finding-item sev-${f.severity}`,
            onClick: () => openFindingModal(f.id),
          },
          [
            el("div", { class: "bar-meta" }, [
              el("span", {}, [
                el("span", { class: `sev-badge sev-${f.severity}`, style: "margin-right:6px" }, f.severity),
                el("strong", {}, f.secret_category),
              ]),
              el("span", { class: "muted small" }, formatShortTime(f.last_seen_at)),
            ]),
            el("div", { class: "small" }, `${f.repository_full_name} → ${f.file_path}${f.line_number ? `:${f.line_number}` : ""}`),
            el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-top:4px" }, [
              el("span", { class: "preview-chip" }, f.redacted_preview),
              buildFindingSourceButtons(f, { compact: true }),
            ]),
          ]
        )
      );
    }
  }

  containerEl.appendChild(
    el("div", { class: "two-col-grid" }, [
      el("div", { class: "card" }, [
        el("div", { class: "card-header" }, [
          el("h3", {}, "Live Scanner Activity Stream"),
          el("span", { class: "muted small" }, `${events.length} events`),
        ]),
        el("div", { class: "card-body" }, [termBox]),
      ]),
      el("div", { class: "card" }, [
        el("div", { class: "card-header" }, [
          el("h3", {}, "Live Redacted Findings Feed"),
          el("button", { type: "button", class: "btn btn-ghost btn-sm", onClick: () => switchPage("findings") }, "All Findings →"),
        ]),
        el("div", { class: "card-body" }, [findingsWrap]),
      ]),
    ])
  );

  // 5. Recent Completed / Rate-Limited History
  const recentCard = el("div", { class: "card" }, [
    el("div", { class: "card-header" }, [
      el("h3", {}, "Recent Finished & Paused Scans"),
      el("button", { type: "button", class: "btn btn-ghost btn-sm", onClick: () => switchPage("scans") }, "Scan Queue →"),
    ]),
  ]);
  const recentBody = el("div", { class: "card-body table-wrap" });
  const recentScans = data.recent_scans || [];
  if (!recentScans.length) {
    recentBody.appendChild(el("p", { class: "muted small" }, "No completed scans yet."));
  } else {
    const tbl = el("table");
    tbl.appendChild(
      el("thead", {}, [
        el("tr", {}, [
          el("th", {}, "Mode"),
          el("th", {}, "Status"),
          el("th", {}, "Summary"),
          el("th", {}, "Files / Commits"),
          el("th", {}, "New / Dedup"),
          el("th", {}, "Duration"),
          el("th", {}, "Action"),
        ]),
      ])
    );
    const tbody = el("tbody");
    for (const s of recentScans) {
      const actionCell = s.status === "rate_limited"
        ? el("button", {
            type: "button",
            class: "btn btn-secondary btn-sm",
            onClick: async () => {
              try {
                await api.request(`/api/scans/${s.id}/resume`, { method: "POST" });
                showToast("Resuming scan from checkpoint...");
                triggerLiveRefreshNow();
              } catch (err) {
                showToast(err.message, true);
              }
            },
          }, "Resume")
        : el("span", { class: "muted small" }, formatDate(s.completed_at || s.created_at));
      tbody.appendChild(
        el("tr", {}, [
          el("td", {}, s.scan_mode),
          el("td", {}, [statusPill(s.status)]),
          el("td", { class: "small" }, s.progress_message),
          el("td", {}, `${s.files_scanned} / ${s.commits_scanned}`),
          el("td", {}, `${s.findings_new} / ${s.findings_deduplicated}`),
          el("td", {}, formatDurationSeconds(s.elapsed_seconds)),
          el("td", {}, [actionCell]),
        ])
      );
    }
    tbl.appendChild(tbody);
    recentBody.appendChild(tbl);
  }
  recentCard.appendChild(recentBody);
  containerEl.appendChild(recentCard);

  if (wasNearBottom) {
    termBox.scrollTop = termBox.scrollHeight;
  }
}

/* ==================== SCAN CENTER ==================== */
async function loadScanCenter() {
  const [rules, targets, scans] = await Promise.all([
    api.request("/api/rules"),
    api.request("/api/targets"),
    api.request("/api/scans?limit=25"),
  ]);

  const ruleSel = document.getElementById("global-rule-selector");
  clear(ruleSel);
  for (const r of rules.filter((item) => item.enabled)) {
    const cb = el("input", { type: "checkbox", value: r.rule_id, name: "global-rule" });
    ruleSel.appendChild(el("label", { class: "rule-chip" }, [cb, r.rule_id]));
  }

  const tgtList = document.getElementById("targeted-saved-list");
  clear(tgtList);
  const enabledTargets = targets.filter((t) => t.enabled);
  if (!enabledTargets.length) {
    tgtList.appendChild(el("span", { class: "muted small" }, "No saved targets. Add targets or enter ad-hoc targets below."));
  } else {
    for (const t of enabledTargets) {
      const cb = el("input", { type: "checkbox", value: t.id, name: "targeted-id" });
      const labelText = `${t.target_type}: ${t.identifier}${t.allow_private ? " [private authorized]" : ""}`;
      tgtList.appendChild(el("label", { class: "checkbox-align" }, [cb, el("span", {}, labelText)]));
    }
  }

  renderScansTable(scans);
  const isActiveScan = (s) =>
    s.status === "queued" || s.status === "running" || s.status === "waiting_rate_limit";
  const hasActive = scans.some(isActiveScan);
  if (hasActive && !state.scanPollTimer) {
    state.scanPollTimer = setInterval(async () => {
      try {
        const latest = await api.request("/api/scans?limit=25");
        renderScansTable(latest);
        if (!latest.some(isActiveScan)) {
          stopScanPolling();
        }
      } catch {
        stopScanPolling();
      }
    }, 2500);
  }
}

function renderScansTable(scans) {
  const wrap = document.getElementById("scans-table-wrap");
  clear(wrap);
  if (!scans.length) {
    wrap.appendChild(el("p", { class: "muted small" }, "No scans recorded yet."));
    return;
  }

  const table = el("table");
  const thead = el("thead", {}, [
    el("tr", {}, [
      el("th", {}, "Mode"),
      el("th", {}, "Status"),
      el("th", {}, "Progress"),
      el("th", {}, "Files / Commits"),
      el("th", {}, "New / Dedup"),
      el("th", {}, "Started"),
      el("th", {}, "Action"),
    ]),
  ]);
  const tbody = el("tbody");
  for (const s of scans) {
    const canCancel = s.status === "queued" || s.status === "running" || s.status === "waiting_rate_limit";
    const canResume = s.status === "rate_limited" || s.status === "waiting_rate_limit";
    const actionButtons = [];
    if (canResume) {
      actionButtons.push(
        el("button", {
          type: "button",
          class: "btn btn-secondary btn-sm",
          onClick: async () => {
            try {
              await api.request(`/api/scans/${s.id}/resume`, { method: "POST" });
              showToast("Scan resumed from checkpoint.");
              await loadScanCenter();
            } catch (err) {
              showToast(err.message, true);
            }
          },
        }, s.status === "waiting_rate_limit" ? "Resume Now" : "Resume")
      );
    }
    if (canCancel) {
      actionButtons.push(
        el("button", {
          type: "button",
          class: "btn btn-danger btn-sm",
          onClick: async () => {
            try {
              await api.request(`/api/scans/${s.id}/cancel`, { method: "POST" });
              showToast("Cancellation requested.");
              await loadScanCenter();
            } catch (err) {
              showToast(err.message, true);
            }
          },
        }, "Cancel")
      );
    }
    const actionNode = actionButtons.length
      ? el("div", { style: "display:flex;gap:6px;flex-wrap:wrap" }, actionButtons)
      : el("span", { class: "muted small" }, "—");

    const resumeMeta = s.status === "waiting_rate_limit" && s.next_resume_at
      ? el("div", { class: "muted small" }, `Next auto-resume: ${formatDate(s.next_resume_at)} (attempt ${(s.resume_attempts || 0) + 1}/${s.max_resume_attempts || 3})`)
      : (s.resume_attempts > 0
        ? el("div", { class: "muted small" }, `Resumed ${s.resume_attempts}/${s.max_resume_attempts || 3} time(s)`)
        : null);

    const progressCell = el("div", {}, [
      el("div", {}, s.progress_message),
      resumeMeta,
      s.error_message ? el("div", { class: "small", style: "color:#fca5a5" }, s.error_message) : null,
    ]);

    tbody.appendChild(
      el("tr", {}, [
        el("td", {}, s.scan_mode),
        el("td", {}, [statusPill(s.status)]),
        el("td", {}, [progressCell]),
        el("td", {}, `${s.files_scanned} / ${s.commits_scanned}`),
        el("td", {}, `${s.findings_new} / ${s.findings_deduplicated}`),
        el("td", {}, formatDate(s.started_at || s.created_at)),
        el("td", {}, [actionNode]),
      ])
    );
  }
  table.appendChild(thead);
  table.appendChild(tbody);
  wrap.appendChild(table);
}

function buildFindingSourceButtons(f, { compact = false, primary = false } = {}) {
  const repoSlug = f.repository_full_name || f.repository || "";
  const repoHref = safeExternalUrl(f.repository_url) || (repoSlug ? `https://github.com/${repoSlug}` : null);
  const pathClean = String(f.file_path || "").replace(/^\/+/, "");
  const fallbackFileUrl = repoHref && pathClean
    ? `${repoHref.replace(/\/+$/, "")}/blob/${f.commit_sha || "HEAD"}/${pathClean}${f.line_number && !f.commit_sha ? `#L${f.line_number}` : ""}`
    : repoHref;
  const sourceHref = safeExternalUrl(f.source_url) || fallbackFileUrl;
  const commitHref = safeExternalUrl(f.commit_url)
    || (repoHref && f.commit_sha ? `${repoHref.replace(/\/+$/, "")}/commit/${f.commit_sha}` : null);

  const buttons = [];
  if (sourceHref) {
    const lineHint = !compact && f.line_number && !f.commit_sha ? ` (Line ${f.line_number})` : "";
    buttons.push(
      el(
        "a",
        {
          href: sourceHref,
          target: "_blank",
          rel: "noopener noreferrer",
          class: `btn ${primary ? "btn-primary" : "btn-secondary"} btn-sm`,
          title: "Open the original file directly on GitHub to view unredacted source",
          onClick: (e) => e.stopPropagation(),
        },
        compact ? "Open Original ↗" : `Open Original File on GitHub${lineHint} ↗`
      )
    );
  }
  if (commitHref) {
    buttons.push(
      el(
        "a",
        {
          href: commitHref,
          target: "_blank",
          rel: "noopener noreferrer",
          class: "btn btn-ghost btn-sm",
          title: "View commit diff on GitHub",
          onClick: (e) => e.stopPropagation(),
        },
        compact ? "Commit ↗" : "View Commit Diff ↗"
      )
    );
  }
  if (!compact && repoHref) {
    buttons.push(
      el(
        "a",
        {
          href: repoHref,
          target: "_blank",
          rel: "noopener noreferrer",
          class: "btn btn-ghost btn-sm",
          onClick: (e) => e.stopPropagation(),
        },
        "Repository ↗"
      )
    );
  }
  return el("div", { class: "button-row", style: "gap:6px;flex-wrap:nowrap" }, buttons);
}

/* ==================== FINDINGS ==================== */
async function loadFindings() {
  const params = new URLSearchParams();
  const q = document.getElementById("filter-search").value.trim();
  const sev = document.getElementById("filter-severity").value;
  const st = document.getElementById("filter-status").value;
  const cat = document.getElementById("filter-category").value;
  const repo = document.getElementById("filter-repo").value.trim();
  const org = document.getElementById("filter-org").value.trim();

  if (q) params.set("search", q);
  if (sev) params.set("severity", sev);
  if (st) params.set("status", st);
  if (cat) params.set("category", cat);
  if (repo) params.set("repository", repo);
  if (org) params.set("organization", org);

  const data = await api.request(`/api/findings?${params.toString()}`);
  const wrap = document.getElementById("findings-table-wrap");
  clear(wrap);

  if (!data.items.length) {
    wrap.appendChild(el("p", { class: "muted small" }, "No findings match the current filter."));
    return;
  }

  const table = el("table");
  table.appendChild(
    el("thead", {}, [
      el("tr", {}, [
        el("th", {}, "Severity"),
        el("th", {}, "Score"),
        el("th", {}, "Category / Rule"),
        el("th", {}, "Repository"),
        el("th", {}, "File"),
        el("th", {}, "Redacted Preview"),
        el("th", {}, "Status"),
        el("th", {}, "Seen"),
        el("th", {}, "Original Source"),
      ]),
    ])
  );
  const tbody = el("tbody");
  for (const f of data.items) {
    const tr = el(
      "tr",
      {
        class: "clickable",
        onClick: () => openFindingModal(f.id),
      },
      [
        el("td", {}, [el("span", { class: `sev-badge sev-${f.severity}` }, f.severity)]),
        el("td", {}, String(f.risk_score)),
        el("td", {}, [
          el("div", {}, f.secret_category),
          el("div", { class: "muted small" }, f.rule_id),
        ]),
        el("td", {}, f.repository_full_name),
        el("td", {}, `${f.file_path}${f.line_number ? `:${f.line_number}` : ""}`),
        el("td", {}, [el("span", { class: "preview-chip" }, f.redacted_preview)]),
        el("td", {}, [statusPill(f.status)]),
        el("td", {}, `${f.occurrence_count}× (${formatDate(f.last_seen_at)})`),
        el("td", {}, [buildFindingSourceButtons(f, { compact: true })]),
      ]
    );
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
}

async function openFindingModal(findingId) {
  const f = await api.request(`/api/findings/${findingId}`);
  const modal = document.getElementById("finding-modal");
  const body = document.getElementById("modal-body");
  document.getElementById("modal-title").textContent = `Finding ${f.id}`;
  clear(body);

  body.appendChild(
    el("div", { class: "setting-status-grid" }, [
      el("div", { class: "setting-status-item" }, [
        el("div", { class: "muted" }, "Severity & Risk"),
        el("strong", {}, `${f.severity} (${f.risk_score}/100 · conf ${f.confidence})`),
      ]),
      el("div", { class: "setting-status-item" }, [
        el("div", { class: "muted" }, "Category / Engine"),
        el("strong", {}, `${f.secret_category} · ${f.detection_engine}`),
      ]),
      el("div", { class: "setting-status-item" }, [
        el("div", { class: "muted" }, "Repository & Path"),
        el("strong", {}, `${f.repository_full_name} → ${f.file_path}:${f.line_number || "?"}`),
      ]),
      el("div", { class: "setting-status-item" }, [
        el("div", { class: "muted" }, "HMAC Fingerprint"),
        el("code", { class: "small" }, `${f.fingerprint.slice(0, 24)}...`),
      ]),
    ])
  );

  body.appendChild(el("div", { class: "field" }, [
    el("div", { style: "display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap" }, [
      el("span", {}, "Redacted Preview & Context (click button to inspect original on GitHub)"),
      buildFindingSourceButtons(f, { compact: false, primary: true }),
    ]),
    el("pre", { class: "code-block mono" }, `${f.redacted_preview}\n\n${f.redacted_context || "(no context line)"}`),
  ]));

  const factorsUl = el("ul", { class: "small" });
  factorsUl.style.margin = "0";
  factorsUl.style.paddingLeft = "18px";
  for (const factor of f.risk_factors || []) {
    factorsUl.appendChild(el("li", {}, factor));
  }
  body.appendChild(el("div", { class: "subcard" }, [el("strong", {}, "Risk Factors"), factorsUl]));

  const disc = f.disclosure_channel || {};
  const discList = el("ul", { class: "small" });
  discList.style.margin = "6px 0 0";
  discList.style.paddingLeft = "18px";
  for (const step of disc.guidance || []) {
    discList.appendChild(el("li", {}, step));
  }
  const secUrl = safeExternalUrl(disc.security_policy_url);
  const ownerUrl = safeExternalUrl(disc.owner_profile_url);
  body.appendChild(
    el("div", { class: "auth-box" }, [
      el("strong", {}, "Responsible Disclosure Guidance"),
      el("div", { class: "small" }, [
        "Security Policy URL: ",
        secUrl ? el("a", { href: secUrl, target: "_blank", rel: "noopener noreferrer" }, secUrl) : "N/A",
      ]),
      el("div", { class: "small" }, [
        "Owner Profile: ",
        ownerUrl ? el("a", { href: ownerUrl, target: "_blank", rel: "noopener noreferrer" }, ownerUrl) : "N/A",
      ]),
      discList,
    ])
  );

  const statusSel = el("select", { id: "modal-status" });
  for (const opt of ["new", "previously_observed", "duplicate", "acknowledged", "resolved", "false_positive"]) {
    const option = el("option", { value: opt }, opt);
    if (f.status === opt) option.selected = true;
    statusSel.appendChild(option);
  }
  const dupInput = el("input", { id: "modal-dup-id", type: "text", value: f.duplicate_of_id || "", placeholder: "Optional parent finding UUID" });
  const noteInput = el("textarea", { id: "modal-note", rows: "3", placeholder: "Triage / remediation notes" }, f.resolution_note || "");

  const form = el(
    "form",
    {
      class: "stack-form",
      onSubmit: async (e) => {
        e.preventDefault();
        await api.request(`/api/findings/${f.id}`, {
          method: "PATCH",
          body: {
            status: statusSel.value,
            duplicate_of_id: dupInput.value.trim() || null,
            resolution_note: noteInput.value,
          },
        });
        modal.classList.add("hidden");
        showToast("Finding status updated.");
        await loadPage(state.currentPage);
      },
    },
    [
      el("div", { class: "inline-fields" }, [
        el("label", { class: "field" }, [el("span", {}, "Resolution Status"), statusSel]),
        el("label", { class: "field" }, [el("span", {}, "Duplicate Parent Finding ID"), dupInput]),
      ]),
      el("label", { class: "field" }, [el("span", {}, "Triage / Disclosure Notes"), noteInput]),
      el("button", { type: "submit", class: "btn btn-primary" }, "Save Triage Update"),
    ]
  );
  body.appendChild(form);
  modal.classList.remove("hidden");
}

/* ==================== TARGETS ==================== */
async function loadTargets() {
  const targets = await api.request("/api/targets");
  const wrap = document.getElementById("targets-table-wrap");
  clear(wrap);
  if (!targets.length) {
    wrap.appendChild(el("p", { class: "muted small" }, "No monitoring targets configured."));
    return;
  }

  const table = el("table");
  table.appendChild(
    el("thead", {}, [
      el("tr", {}, [
        el("th", {}, "Type"),
        el("th", {}, "Identifier"),
        el("th", {}, "Private Access"),
        el("th", {}, "Status"),
        el("th", {}, "Actions"),
      ]),
    ])
  );
  const tbody = el("tbody");
  for (const t of targets) {
    const toggleBtn = el("button", {
      type: "button",
      class: "btn btn-secondary btn-sm",
      onClick: async () => {
        await api.request(`/api/targets/${t.id}`, {
          method: "PATCH",
          body: { enabled: !t.enabled },
        });
        await loadTargets();
      },
    }, t.enabled ? "Disable" : "Enable");

    const scanBtn = el("button", {
      type: "button",
      class: "btn btn-primary btn-sm",
      onClick: async () => {
        await api.request("/api/scans/targeted", {
          method: "POST",
          body: { target_ids: [t.id] },
        });
        showToast(`Targeted scan started for ${t.identifier}.`);
        switchPage("scans");
      },
    }, "Scan");

    const delBtn = el("button", {
      type: "button",
      class: "btn btn-danger btn-sm",
      onClick: async () => {
        await api.request(`/api/targets/${t.id}`, { method: "DELETE" });
        showToast(`Deleted target ${t.identifier} (historical findings preserved).`);
        await loadTargets();
      },
    }, "Delete");

    tbody.appendChild(
      el("tr", {}, [
        el("td", {}, t.target_type),
        el("td", {}, [
          el("strong", {}, t.identifier),
          t.authorization_note ? el("div", { class: "muted small" }, t.authorization_note) : null,
        ]),
        el("td", {}, t.allow_private ? "Authorized" : "Public only"),
        el("td", {}, [statusPill(t.enabled ? "enabled" : "disabled")]),
        el("td", { class: "button-row" }, [scanBtn, toggleBtn, delBtn]),
      ])
    );
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
}

/* ==================== BUG BOUNTY SCOPES ==================== */
function safeExternalUrl(raw) {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return trimmed.startsWith("https://") || trimmed.startsWith("http://") ? trimmed : null;
}

function getSelectedBountyAssetIds() {
  return Array.from(document.querySelectorAll('input[name="bounty-asset-select"]:checked')).map((el) => el.value);
}

function buildBountyScanOptions() {
  return {
    scan_commits: document.getElementById("bounty-scan-commits").checked,
    max_files_per_repo: Number(document.getElementById("bounty-scan-max-files").value || 40),
    max_commits_per_repo: 10,
    auto_resume_on_rate_limit: document.getElementById("bounty-scan-auto-resume").checked,
    max_resume_attempts: 3,
  };
}

async function loadBounties() {
  const platFilter = document.getElementById("bounty-filter-platform");
  const currentPlatVal = platFilter.value;

  const params = new URLSearchParams();
  if (currentPlatVal) params.set("platform", currentPlatVal);
  const tType = document.getElementById("bounty-filter-type").value;
  if (tType) params.set("target_type", tType);
  const q = document.getElementById("bounty-filter-search").value.trim();
  if (q) params.set("search", q);
  if (document.getElementById("bounty-filter-bounty-only").checked) params.set("bounty_only", "true");
  if (document.getElementById("bounty-filter-open-only").checked) params.set("open_only", "true");
  params.set("limit", document.getElementById("bounty-filter-limit").value || "50");

  const [platforms, assetsResp] = await Promise.all([
    api.request("/api/bounties/platforms"),
    api.request(`/api/bounties/assets?${params.toString()}`),
  ]);

  const statsEl = document.getElementById("bounty-platform-stats");
  clear(statsEl);
  for (const p of platforms) {
    statsEl.appendChild(
      el("div", { class: "setting-status-item" }, [
        el("div", { class: "muted" }, p.display_name),
        el("div", { class: "small" }, `${p.assets_count} GitHub targets · ${p.programs_count} programs`),
        el("div", { class: "muted small" }, p.last_synced_at ? `Synced: ${formatDate(p.last_synced_at)}` : "Not synced yet"),
      ])
    );
  }

  // Keep platform dropdown synced with any custom imported platforms
  clear(platFilter);
  platFilter.appendChild(el("option", { value: "" }, "All Platforms"));
  for (const p of platforms) {
    const opt = el("option", { value: p.platform }, `${p.display_name} (${p.assets_count})`);
    if (p.platform === currentPlatVal) opt.selected = true;
    platFilter.appendChild(opt);
  }

  document.getElementById("bounty-assets-summary").textContent =
    `Showing ${assetsResp.items.length} of ${assetsResp.total} in-scope GitHub targets`;

  const wrap = document.getElementById("bounty-assets-table-wrap");
  clear(wrap);
  if (!assetsResp.items.length) {
    wrap.appendChild(
      el(
        "p",
        { class: "muted small" },
        "No matching in-scope bug bounty GitHub targets cached yet. Click \"Sync Bug Bounty Scopes\" or import a custom program above."
      )
    );
    return;
  }

  const table = el("table");
  table.appendChild(
    el("thead", {}, [
      el("tr", {}, [
        el("th", {}, "Sel"),
        el("th", {}, "Platform"),
        el("th", {}, "Program"),
        el("th", {}, "GitHub Scope Target"),
        el("th", {}, "Bounty / State"),
        el("th", {}, "Target Status"),
        el("th", {}, "Actions"),
      ]),
    ])
  );
  const tbody = el("tbody");
  for (const a of assetsResp.items) {
    const cb = el("input", { type: "checkbox", name: "bounty-asset-select", value: a.id });
    const progHref = safeExternalUrl(a.program_url);
    const progNode = progHref
      ? el("a", { href: progHref, target: "_blank", rel: "noopener noreferrer" }, a.program_name)
      : el("strong", {}, a.program_name);

    const ghHref = `https://github.com/${a.identifier}`;
    const targetLink = el("a", { href: ghHref, target: "_blank", rel: "noopener noreferrer", class: "mono small" }, a.identifier);

    const importBtn = el("button", {
      type: "button",
      class: "btn btn-secondary btn-sm",
      onClick: async () => {
        try {
          const res = await api.request("/api/bounties/import-targets", {
            method: "POST",
            body: { asset_ids: [a.id] },
          });
          showToast(res.targets_created ? `Imported ${a.identifier} into Targets.` : `Linked ${a.identifier} to existing Target.`);
          await loadBounties();
        } catch (err) {
          showToast(err.message, true);
        }
      },
    }, a.target_id ? "Synced" : "Import");

    const scanBtn = el("button", {
      type: "button",
      class: "btn btn-primary btn-sm",
      onClick: async () => {
        try {
          await api.request("/api/bounties/scan", {
            method: "POST",
            body: {
              asset_ids: [a.id],
              ...buildBountyScanOptions(),
            },
          });
          showToast(`Authorized scan started for ${a.identifier} (${a.program_name}).`);
          switchPage("scans");
        } catch (err) {
          showToast(err.message, true);
        }
      },
    }, "Scan");

    const bountyLabel = a.offers_bounties && a.eligible_for_bounty
      ? (a.max_severity ? `Bounty · ${a.max_severity}` : (a.max_bounty ? `Bounty (${a.max_bounty})` : "Bounty"))
      : "VDP / Non-paid";

    tbody.appendChild(
      el("tr", {}, [
        el("td", {}, [cb]),
        el("td", {}, [el("span", { class: "tag-pill" }, a.platform)]),
        el("td", {}, [
          progNode,
          a.instruction ? el("div", { class: "muted small" }, a.instruction.slice(0, 120)) : null,
        ]),
        el("td", {}, [
          el("span", { class: "status-pill status-neutral", style: "margin-right:6px" }, a.target_type),
          targetLink,
        ]),
        el("td", {}, [
          el("div", { class: "small" }, bountyLabel),
          el("div", { class: "muted small" }, a.submission_state),
        ]),
        el("td", {}, [statusPill(a.target_id ? "enabled" : "queued")]),
        el("td", { class: "button-row" }, [scanBtn, importBtn]),
      ])
    );
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
}

/* ==================== SETTINGS ==================== */
async function loadSettings() {
  const [cfg, rules] = await Promise.all([
    api.request("/api/settings"),
    api.request("/api/rules"),
  ]);

  const statusGrid = document.getElementById("settings-status-summary");
  clear(statusGrid);
  const statusItems = [
    ["Database", `${cfg.database_dialect} (${cfg.database_url_masked})`],
    ["GitHub Token", cfg.github_token_configured ? cfg.github_token_masked : "Not configured"],
    ["Telegram Alerts", cfg.telegram_configured ? `${cfg.telegram_bot_token_masked} → ${cfg.telegram_chat_id}` : "Not configured"],
    ["Discord Webhook", cfg.discord_configured ? cfg.discord_webhook_masked : "Not configured"],
    ["Gitleaks Binary", cfg.gitleaks_available ? "Available" : "Not installed on host"],
    ["Environment", cfg.app_env],
  ];
  for (const [k, v] of statusItems) {
    statusGrid.appendChild(
      el("div", { class: "setting-status-item" }, [
        el("div", { class: "muted" }, k),
        el("div", { class: "mono small" }, v),
      ])
    );
  }

  document.getElementById("set-telegram-chat").value = cfg.telegram_chat_id || "";
  document.getElementById("set-notify-severity").value = cfg.notify_min_severity;
  document.getElementById("set-entropy").value = cfg.entropy_threshold;
  document.getElementById("set-max-file-bytes").value = cfg.max_file_size_bytes;
  document.getElementById("set-enable-gitleaks").checked = Boolean(cfg.enable_gitleaks);

  const rulesWrap = document.getElementById("rules-table-wrap");
  clear(rulesWrap);
  const table = el("table");
  table.appendChild(
    el("thead", {}, [
      el("tr", {}, [
        el("th", {}, "Rule ID"),
        el("th", {}, "Category"),
        el("th", {}, "Severity"),
        el("th", {}, "State"),
        el("th", {}, "Toggle"),
      ]),
    ])
  );
  const tbody = el("tbody");
  for (const r of rules) {
    const toggleBtn = el("button", {
      type: "button",
      class: "btn btn-secondary btn-sm",
      onClick: async () => {
        await api.request(`/api/rules/${r.rule_id}`, {
          method: "PATCH",
          body: { enabled: !r.enabled },
        });
        await loadSettings();
      },
    }, r.enabled ? "Disable" : "Enable");
    tbody.appendChild(
      el("tr", {}, [
        el("td", {}, [el("strong", {}, r.rule_id), el("div", { class: "muted small" }, r.name)]),
        el("td", {}, r.category),
        el("td", {}, [el("span", { class: `sev-badge sev-${r.severity}` }, r.severity)]),
        el("td", {}, [statusPill(r.enabled ? "enabled" : "disabled")]),
        el("td", {}, [toggleBtn]),
      ])
    );
  }
  table.appendChild(tbody);
  rulesWrap.appendChild(table);
}

/* ==================== REPORTS ==================== */
async function loadReports() {
  const [summary, logs] = await Promise.all([
    api.request("/api/reports/summary"),
    api.request("/api/audit-logs?limit=40"),
  ]);

  const topWrap = document.getElementById("reports-top-repos");
  clear(topWrap);
  if (!summary.top_repositories.length) {
    topWrap.appendChild(el("p", { class: "muted small" }, "No repository findings recorded yet."));
  } else {
    topWrap.appendChild(
      buildTable(
        ["Repository", "Redacted Findings"],
        summary.top_repositories.map((r) => [r.repository, r.count])
      )
    );
  }

  const auditWrap = document.getElementById("reports-audit-logs");
  clear(auditWrap);
  if (!logs.length) {
    auditWrap.appendChild(el("p", { class: "muted small" }, "No audit entries yet."));
  } else {
    auditWrap.appendChild(
      buildTable(
        ["Time", "Actor", "Action", "Resource"],
        logs.map((l) => [formatDate(l.timestamp), l.actor, l.action, `${l.resource_type}:${l.resource_id || "-"}`])
      )
    );
  }
}

/* ==================== SHARED UI HELPERS ==================== */
function statusPill(status) {
  const map = {
    completed: "status-ok",
    enabled: "status-ok",
    resolved: "status-ok",
    running: "status-warn",
    waiting_rate_limit: "status-info",
    queued: "status-neutral",
    acknowledged: "status-warn",
    previously_observed: "status-warn",
    new: "status-bad",
    failed: "status-bad",
    rate_limited: "status-bad",
    cancelled: "status-neutral",
    disabled: "status-neutral",
    false_positive: "status-neutral",
    duplicate: "status-neutral",
  };
  return el("span", { class: `status-pill ${map[status] || "status-neutral"}` }, status);
}

function buildTable(headers, rows) {
  const table = el("table");
  table.appendChild(el("thead", {}, [el("tr", {}, headers.map((h) => el("th", {}, h)))]));
  const tbody = el("tbody");
  for (const row of rows) {
    tbody.appendChild(
      el("tr", {}, row.map((cell) => el("td", {}, cell instanceof Node ? cell : String(cell))))
    );
  }
  table.appendChild(tbody);
  return table;
}

/* ==================== EVENT WIRING ==================== */
function wireEvents() {
  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errBox = document.getElementById("login-error");
    errBox.classList.add("hidden");
    try {
      if (api.needsBackendConfig) {
        api.setBackendUrl(document.getElementById("login-api-url").value);
      }
      const res = await api.request("/api/auth/login", {
        method: "POST",
        body: {
          username: document.getElementById("login-username").value.trim(),
          password: document.getElementById("login-password").value,
        },
      });
      api.setAuthSession(res);
      document.getElementById("login-password").value = "";
      showAppShell({ username: res.username, role: res.role });
      switchPage("overview");
    } catch (err) {
      errBox.textContent = err.message || "Authentication failed.";
      errBox.classList.remove("hidden");
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    try {
      await api.request("/api/auth/logout", { method: "POST" });
    } catch {
      /* ignore */
    }
    api.clearSession();
    showLoginScreen();
  });

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchPage(btn.dataset.page));
  });

  document.querySelectorAll("[data-overview-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchOverviewTab(btn.dataset.overviewTab));
  });

  document.getElementById("overview-popout-live-btn").addEventListener("click", () => {
    switchPage("live");
  });

  document.getElementById("open-sidebar-btn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.add("open");
  });
  document.getElementById("close-sidebar-btn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.remove("open");
  });

  document.getElementById("refresh-btn").addEventListener("click", () => loadPage(state.currentPage));
  document.getElementById("refresh-scans-btn").addEventListener("click", () => loadScanCenter());

  document.getElementById("global-scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const queries = document.getElementById("global-queries").value
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    const checkedRules = Array.from(document.querySelectorAll('input[name="global-rule"]:checked')).map((i) => i.value);
    try {
      await api.request("/api/scans/global", {
        method: "POST",
        body: {
          queries,
          max_results_per_query: Number(document.getElementById("global-max-results").value),
          max_files_to_fetch: Number(document.getElementById("global-max-files").value),
          rule_ids: checkedRules.length ? checkedRules : null,
          use_gitleaks: document.getElementById("global-use-gitleaks").checked,
          use_entropy: document.getElementById("global-use-entropy").checked,
          notify_on_findings: document.getElementById("global-notify").checked,
          auto_resume_on_rate_limit: document.getElementById("global-auto-resume").checked,
          max_resume_attempts: Number(document.getElementById("global-max-resumes").value || 3),
        },
      });
      showToast("Global Discovery scan launched.");
      await loadScanCenter();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("targeted-scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const targetIds = Array.from(document.querySelectorAll('input[name="targeted-id"]:checked')).map((i) => i.value);
    const adHocLines = document.getElementById("targeted-adhoc").value
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    const adHocTargets = adHocLines.map((line) => {
      if (line.includes(":")) {
        const [t, ident] = line.split(":", 2);
        return { target_type: t.trim().toLowerCase(), identifier: ident.trim() };
      }
      return { target_type: line.includes("/") ? "repo" : "user", identifier: line };
    });

    try {
      await api.request("/api/scans/targeted", {
        method: "POST",
        body: {
          target_ids: targetIds,
          ad_hoc_targets: adHocTargets,
          scan_commits: document.getElementById("targeted-scan-commits").checked,
          max_files_per_repo: Number(document.getElementById("targeted-max-files").value),
          max_commits_per_repo: Number(document.getElementById("targeted-max-commits").value),
          use_gitleaks: document.getElementById("targeted-use-gitleaks").checked,
          use_entropy: document.getElementById("targeted-use-entropy").checked,
          notify_on_findings: document.getElementById("targeted-notify").checked,
          auto_resume_on_rate_limit: document.getElementById("targeted-auto-resume").checked,
          max_resume_attempts: Number(document.getElementById("targeted-max-resumes").value || 3),
        },
      });
      showToast("Targeted Monitoring scan launched.");
      await loadScanCenter();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("findings-filter-form").addEventListener("submit", (e) => {
    e.preventDefault();
    loadFindings();
  });
  document.getElementById("clear-filters-btn").addEventListener("click", () => {
    ["filter-search", "filter-severity", "filter-status", "filter-category", "filter-repo", "filter-org"].forEach((id) => {
      document.getElementById(id).value = "";
    });
    loadFindings();
  });

  document.getElementById("add-target-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api.request("/api/targets", {
        method: "POST",
        body: {
          target_type: document.getElementById("target-type").value,
          identifier: document.getElementById("target-identifier").value.trim(),
          display_name: document.getElementById("target-display-name").value.trim() || null,
          max_commits: Number(document.getElementById("target-max-commits").value),
          scan_commits: document.getElementById("target-scan-commits").checked,
          allow_private: document.getElementById("target-allow-private").checked,
          authorization_note: document.getElementById("target-auth-note").value.trim() || null,
        },
      });
      document.getElementById("target-identifier").value = "";
      document.getElementById("target-display-name").value = "";
      document.getElementById("target-auth-note").value = "";
      document.getElementById("target-allow-private").checked = false;
      showToast("Target added.");
      await loadTargets();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("bounty-sync-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const platforms = Array.from(document.querySelectorAll('input[name="bounty-sync-platform"]:checked')).map((i) => i.value);
    const customFeedUrl = document.getElementById("bounty-custom-feed-url").value.trim() || null;
    if (!platforms.length && !customFeedUrl) {
      showToast("Select at least one bug bounty platform or enter a custom scope URL.", true);
      return;
    }
    const syncBtn = document.getElementById("bounty-sync-btn");
    syncBtn.disabled = true;
    syncBtn.textContent = "Syncing Scopes...";
    try {
      const res = await api.request("/api/bounties/sync", {
        method: "POST",
        body: {
          platforms,
          custom_feed_url: customFeedUrl,
          custom_platform: document.getElementById("bounty-custom-feed-platform").value.trim() || "custom",
          custom_program_name: document.getElementById("bounty-custom-feed-name").value.trim() || null,
        },
      });
      const errSuffix = res.errors && res.errors.length ? ` (${res.errors.length} feed error(s))` : "";
      showToast(
        `Synced ${res.platforms_synced.join(", ") || "0"}: ${res.assets_upserted} GitHub targets across ${res.programs_with_github} programs${errSuffix}.`,
        Boolean(res.errors && res.errors.length && !res.assets_upserted)
      );
      await loadBounties();
    } catch (err) {
      showToast(err.message, true);
    } finally {
      syncBtn.disabled = false;
      syncBtn.textContent = "Sync Bug Bounty Scopes";
    }
  });

  document.getElementById("bounty-custom-import-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api.request("/api/bounties/import-custom", {
        method: "POST",
        body: {
          platform: document.getElementById("custom-bounty-platform").value.trim() || "custom",
          program_name: document.getElementById("custom-bounty-name").value.trim(),
          program_url: document.getElementById("custom-bounty-url").value.trim() || null,
          max_bounty: document.getElementById("custom-bounty-max").value.trim() || null,
          offers_bounties: document.getElementById("custom-bounty-offers").checked,
          scope_text: document.getElementById("custom-bounty-scope").value,
        },
      });
      document.getElementById("custom-bounty-scope").value = "";
      document.getElementById("custom-bounty-name").value = "";
      document.getElementById("custom-bounty-url").value = "";
      document.getElementById("custom-bounty-max").value = "";
      showToast(`Imported ${res.assets_extracted} GitHub scope target(s) for ${res.program.name}.`);
      await loadBounties();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("bounty-filter-form").addEventListener("submit", (e) => {
    e.preventDefault();
    loadBounties();
  });

  document.getElementById("bounty-select-visible-btn").addEventListener("click", () => {
    const boxes = Array.from(document.querySelectorAll('input[name="bounty-asset-select"]'));
    const allChecked = boxes.length > 0 && boxes.every((b) => b.checked);
    boxes.forEach((b) => {
      b.checked = !allChecked;
    });
  });

  document.getElementById("bounty-import-selected-btn").addEventListener("click", async () => {
    const ids = getSelectedBountyAssetIds();
    if (!ids.length) {
      showToast("Select at least one in-scope GitHub target first.", true);
      return;
    }
    try {
      const res = await api.request("/api/bounties/import-targets", {
        method: "POST",
        body: { asset_ids: ids },
      });
      showToast(`Imported ${res.targets_created} new target(s) (${res.targets_existing} already present).`);
      await loadBounties();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("bounty-scan-selected-btn").addEventListener("click", async () => {
    const ids = getSelectedBountyAssetIds();
    if (!ids.length) {
      showToast("Select at least one target checkbox or use Scan Top 10 Filtered.", true);
      return;
    }
    if (ids.length > 50) {
      showToast("Select at most 50 targets per scan batch.", true);
      return;
    }
    try {
      await api.request("/api/bounties/scan", {
        method: "POST",
        body: {
          asset_ids: ids,
          ...buildBountyScanOptions(),
        },
      });
      showToast(`Started scan across ${ids.length} bug bounty target(s).`);
      switchPage("scans");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("bounty-scan-top-btn").addEventListener("click", async () => {
    try {
      const scan = await api.request("/api/bounties/scan", {
        method: "POST",
        body: {
          platform: document.getElementById("bounty-filter-platform").value || null,
          bounty_only: document.getElementById("bounty-filter-bounty-only").checked,
          open_only: document.getElementById("bounty-filter-open-only").checked,
          limit: 10,
          ...buildBountyScanOptions(),
        },
      });
      showToast(`Started authorized scan (${scan.id.slice(0, 8)}) for top matching bug bounty targets.`);
      switchPage("scans");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api.request("/api/settings", {
        method: "PUT",
        body: {
          github_token: document.getElementById("set-github-token").value.trim() || null,
          clear_github_token: document.getElementById("set-clear-github").checked,
          telegram_bot_token: document.getElementById("set-telegram-token").value.trim() || null,
          telegram_chat_id: document.getElementById("set-telegram-chat").value.trim(),
          discord_webhook_url: document.getElementById("set-discord-url").value.trim() || null,
          notify_min_severity: document.getElementById("set-notify-severity").value,
          entropy_threshold: Number(document.getElementById("set-entropy").value),
          max_file_size_bytes: Number(document.getElementById("set-max-file-bytes").value),
          enable_gitleaks: document.getElementById("set-enable-gitleaks").checked,
        },
      });
      document.getElementById("set-github-token").value = "";
      document.getElementById("set-telegram-token").value = "";
      document.getElementById("set-discord-url").value = "";
      document.getElementById("set-clear-github").checked = false;
      showToast("Settings saved securely.");
      await loadSettings();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("test-github-btn").addEventListener("click", async () => {
    const out = document.getElementById("settings-test-result");
    out.classList.remove("hidden", "alert-danger", "alert-success");
    try {
      const res = await api.request("/api/settings/github/test", { method: "POST" });
      out.textContent = res.ok
        ? `GitHub API connected (auth=${res.authenticated}, user=${res.login || "anonymous"}, core_remaining=${res.core_remaining ?? "?"}).`
        : `GitHub API error: ${res.error}`;
      out.classList.add(res.ok ? "alert-success" : "alert-danger");
    } catch (err) {
      out.textContent = err.message;
      out.classList.add("alert-danger");
    }
  });

  document.getElementById("test-notify-btn").addEventListener("click", async () => {
    const out = document.getElementById("settings-test-result");
    out.classList.remove("hidden", "alert-danger", "alert-success");
    try {
      const res = await api.request("/api/settings/notifications/test", { method: "POST" });
      const tgText = res.telegram.configured
        ? (res.telegram.sent ? "sent" : `failed (${res.telegram.error || "unknown error"})`)
        : "not configured";
      const dcText = res.discord.configured
        ? (res.discord.sent ? "sent" : `failed (${res.discord.error || "unknown error"})`)
        : "not configured";
      const anyFailed = (res.telegram.configured && !res.telegram.sent) || (res.discord.configured && !res.discord.sent);
      out.textContent = `Telegram: ${tgText} · Discord: ${dcText}`;
      out.classList.add(anyFailed ? "alert-danger" : "alert-success");
    } catch (err) {
      out.textContent = err.message;
      out.classList.add("alert-danger");
    }
  });

  document.getElementById("add-rule-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api.request("/api/rules", {
        method: "POST",
        body: {
          rule_id: document.getElementById("rule-id").value.trim(),
          name: document.getElementById("rule-name").value.trim(),
          category: document.getElementById("rule-category").value,
          severity: document.getElementById("rule-severity").value,
          pattern: document.getElementById("rule-pattern").value,
        },
      });
      document.getElementById("add-rule-form").reset();
      showToast("Custom detection rule added.");
      await loadSettings();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  const exportQuery = () => {
    const params = new URLSearchParams();
    const sev = document.getElementById("export-severity").value;
    const st = document.getElementById("export-status").value;
    if (sev) params.set("severity", sev);
    if (st) params.set("status", st);
    return params.toString();
  };

  document.getElementById("export-json-btn").addEventListener("click", async () => {
    try {
      const qs = exportQuery();
      await api.download(`/api/reports/export?format=json${qs ? `&${qs}` : ""}`, "ghei-findings-report.json");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("export-csv-btn").addEventListener("click", async () => {
    try {
      const qs = exportQuery();
      await api.download(`/api/reports/export?format=csv${qs ? `&${qs}` : ""}`, "ghei-findings-report.csv");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("modal-close-btn").addEventListener("click", () => {
    document.getElementById("finding-modal").classList.add("hidden");
  });
  document.getElementById("modal-backdrop").addEventListener("click", () => {
    document.getElementById("finding-modal").classList.add("hidden");
  });
}

async function bootstrap() {
  wireEvents();
  if (api.isCrossOrigin && !api.hasBearerToken()) {
    showLoginScreen();
    return;
  }
  try {
    const profile = await api.request("/api/auth/me");
    api.setCsrfToken(profile.csrf_token);
    showAppShell(profile);
    switchPage("overview");
  } catch {
    api.clearSession();
    showLoginScreen();
  }
}

bootstrap();
