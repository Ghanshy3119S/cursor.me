const TOKEN = new URLSearchParams(window.location.search).get("t") || "";
let toastTimer = null;
let failCount = 0;
let lastData = null;
let trafficFilter = "all";
let trafficQuery = "";
let appsQuery = "";
let svcFilter = "net";
let svcQuery = "";
let fwFilter = "all";
let fwQuery = "";
let guideStep = 0;
let licenseDismissedForSession = false;

function esc(val) {
  return String(val ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[ch]));
}

function toast(msg) {
  const el = document.getElementById("toastMsg");
  if (!el) return;
  el.textContent = msg || "";
  clearTimeout(toastTimer);
  if (msg) toastTimer = setTimeout(() => { el.textContent = ""; }, 4200);
}

// Custom Obsidian Glass Confirm Dialog (zero native window.confirm!)
let confirmResolve = null;
function askConfirm({ badge = "CONFIRM", badgeCls = "warn", title = "confirm action", desc = "", okLabel = "confirm" }) {
  return new Promise((resolve) => {
    const m = document.getElementById("confirmModal");
    const b = document.getElementById("cmBadge");
    b.textContent = badge;
    b.className = `modal-badge ${badgeCls}`;
    document.getElementById("cmTitle").textContent = title;
    document.getElementById("cmDesc").textContent = desc;
    document.getElementById("cmOk").textContent = okLabel;
    m.classList.remove("hidden");
    confirmResolve = resolve;
  });
}
function closeConfirm(val) {
  document.getElementById("confirmModal").classList.add("hidden");
  if (confirmResolve) { const fn = confirmResolve; confirmResolve = null; fn(Boolean(val)); }
}
document.getElementById("cmCancel").addEventListener("click", () => closeConfirm(false));
document.getElementById("cmOk").addEventListener("click", () => closeConfirm(true));
document.getElementById("confirmModal").addEventListener("click", (e) => { if (e.target.id === "confirmModal") closeConfirm(false); });

async function apiGet(path) {
  const res = await fetch(path, { headers: { "X-CM-Token": TOKEN } });
  if (!res.ok) throw new Error("request failed");
  return res.json();
}
async function apiPost(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CM-Token": TOKEN },
    body: JSON.stringify(body || {}),
  });
  return res.json();
}

async function sendAction(action, extra = {}) {
  try {
    const data = await apiPost("/api/action", { action, ...extra });
    if (data.message) toast(data.message);
    pollNow();
    return data;
  } catch (e) {
    toast("connection lost — restart cursor.me");
    return { ok: false };
  }
}

async function killPid(pid, name) {
  const yes = await askConfirm({
    badge: "KILL PID",
    badgeCls: "bad",
    title: `terminate ${name} (pid ${pid})?`,
    desc: "stops the running process immediately. protected windows system processes are always refused.",
    okLabel: "terminate",
  });
  if (!yes) return;
  const data = await apiPost("/api/kill", { pid });
  toast(data.message || (data.ok ? "terminated" : "failed"));
  pollNow();
}

async function svcAction(name, disp, op) {
  if (op === "stop" || op === "restart") {
    const yes = await askConfirm({
      badge: "SERVICE",
      badgeCls: op === "stop" ? "bad" : "warn",
      title: `${op} service "${disp}"?`,
      desc: `service id: ${name}. core windows boot, dns, dhcp, and firewall services are protected and cannot be stopped.`,
      okLabel: op,
    });
    if (!yes) return;
  }
  const data = await apiPost("/api/service", { name, op });
  toast(data.message || "done");
  loadServices();
  pollNow();
}

async function openProcessInspector(pid) {
  const m = document.getElementById("procModal");
  m.classList.remove("hidden");
  document.getElementById("pmBody").innerHTML = `<div class="muted">loading telemetry for pid ${Number(pid)}...</div>`;
  document.getElementById("pmActions").innerHTML = "";
  try {
    const d = await apiGet(`/api/process?pid=${Number(pid)}`);
    if (!d.ok) {
      document.getElementById("pmBody").innerHTML = `<div class="muted">${esc(d.message || "unavailable")}</div>`;
      return;
    }
    document.getElementById("pmName").textContent = (d.app || d.name || "process").toLowerCase();
    document.getElementById("pmPid").textContent = `pid ${d.pid} · ppid ${d.ppid}`;
    const bd = document.getElementById("pmBadge");
    bd.textContent = d.is_fw_blocked ? "BLOCKED" : d.is_protected ? "PROTECTED" : "LIVE";
    bd.className = `modal-badge ${d.is_fw_blocked ? "bad" : d.is_protected ? "warn" : "ok"}`;

    const svcs = (d.services || []).length ? d.services.map((s) => `<span class="svc-chip">${esc(s)}</span>`).join("") : `<span class="muted">none</span>`;
    const lports = (d.listening_ports || []).length ? d.listening_ports.join(", ") : "none";
    const conns = (d.connections || []).map((c) => `
      <div class="pm-conn">
        <span class="muted">${esc(c.proto.toLowerCase())} · ${esc(c.direction.toLowerCase())}</span>
        <span class="tr-cell">${esc(c.host)} <span class="muted">${esc(c.remote_ip)}${c.remote_port ? `:${c.remote_port}` : ""}</span></span>
        <span class="muted tr-cell">${esc(c.country || c.org || c.status)}</span>
        <span class="right">${c.remote_ip && c.remote_ip !== "*" ? `<button class="mini-act bad pm-blk-ip" data-ip="${esc(c.remote_ip)}">blk ip</button>` : ""}</span>
      </div>`).join("") || `<div class="muted" style="padding:8px 0;">no open sockets</div>`;

    document.getElementById("pmBody").innerHTML = `
      <div class="pm-grid">
        <div class="pm-kv"><div class="k">status</div><div class="v">${esc(d.status)}</div></div>
        <div class="pm-kv"><div class="k">memory</div><div class="v">${Number(d.rss_mb || 0).toFixed(1)} MB</div></div>
        <div class="pm-kv"><div class="k">threads</div><div class="v">${Number(d.threads || 0)}</div></div>
        <div class="pm-kv"><div class="k">listening</div><div class="v" style="font-size:10.5px;">${esc(lports)}</div></div>
      </div>
      <div class="pm-box"><span class="muted">exe:</span> ${esc(d.exe_path || "restricted")}</div>
      ${d.cmdline ? `<div class="pm-box"><span class="muted">cmd:</span> ${esc(d.cmdline)}</div>` : ""}
      <div class="pm-box"><span class="muted">services:</span> ${svcs}</div>
      <div class="m-label" style="margin:6px 0 4px;">active connections (${(d.connections || []).length})</div>
      <div class="pm-box" style="max-height:210px;overflow-y:auto;">${conns}</div>`;

    document.querySelectorAll(".pm-blk-ip").forEach((b) => {
      b.addEventListener("click", () => sendAction("fw_add", { kind: "ip", target: b.dataset.ip, direction: "both" }));
    });

    const acts = [];
    if (d.exe_path) acts.push(`<button class="btn" id="pmFolder">open folder</button>`);
    if (d.is_fw_blocked && d.fw_rule_id) {
      acts.push(`<button class="btn" id="pmUncut">restore net</button>`);
    } else if (d.exe_path && !d.is_protected) {
      acts.push(`<button class="btn" id="pmCut">cut net</button>`);
    }
    if (!d.is_protected && d.pid > 4) {
      acts.push(`<button class="btn invert" id="pmKill" style="background:#fb7185;border-color:#fb7185;">kill pid</button>`);
    }
    document.getElementById("pmActions").innerHTML = acts.join("");
    document.getElementById("pmFolder")?.addEventListener("click", async () => {
      const r = await apiPost("/api/open_folder", { exe_path: d.exe_path });
      toast(r.message || "done");
    });
    document.getElementById("pmCut")?.addEventListener("click", async () => {
      const yes = await askConfirm({ badge: "BLOCK", badgeCls: "warn", title: `cut network for ${d.name}?`, desc: "adds a reversible windows firewall outbound block rule for this executable.", okLabel: "cut net" });
      if (!yes) return;
      await sendAction("fw_add", { kind: "app", target: d.exe_path, direction: "out", label: `block app ${d.name}` });
      openProcessInspector(d.pid);
    });
    document.getElementById("pmUncut")?.addEventListener("click", async () => {
      await sendAction("fw_remove", { id: d.fw_rule_id, kind: "app", target: d.exe_path });
      openProcessInspector(d.pid);
    });
    document.getElementById("pmKill")?.addEventListener("click", async () => {
      m.classList.add("hidden");
      await killPid(d.pid, d.name || d.app);
    });
  } catch (e) {
    document.getElementById("pmBody").innerHTML = `<div class="muted">failed to read process telemetry</div>`;
  }
}
document.getElementById("pmClose").addEventListener("click", () => document.getElementById("procModal").classList.add("hidden"));
document.getElementById("procModal").addEventListener("click", (e) => { if (e.target.id === "procModal") document.getElementById("procModal").classList.add("hidden"); });

async function loadServices() {
  const el = document.getElementById("servicesList");
  if (!el) return;
  try {
    const q = encodeURIComponent(svcQuery);
    const active = svcFilter === "net" ? "1" : "0";
    const data = await apiGet(`/api/services?q=${q}&active=${active}`);
    const rows = data.services || [];
    if (!rows.length) {
      el.innerHTML = `<div class="empty">no matching windows services</div>`;
      return;
    }
    el.innerHTML = rows.map((s) => {
      const running = s.status === "running";
      const ports = (s.ports || []).length ? `:${s.ports.join(", :")}` : "—";
      const prot = s.protected ? `<span class="svc-chip prot">core</span>` : "";
      const net = s.has_net ? `<span class="svc-chip">net</span>` : "";
      const btns = running
        ? `<button class="mini-act warn svc-op" data-n="${esc(s.name)}" data-d="${esc(s.display_name)}" data-op="restart" ${s.protected ? "disabled" : ""}>restart</button>
           <button class="mini-act bad svc-op" data-n="${esc(s.name)}" data-d="${esc(s.display_name)}" data-op="stop" ${s.protected ? "disabled" : ""}>stop</button>`
        : `<button class="mini-act ok svc-op" data-n="${esc(s.name)}" data-d="${esc(s.display_name)}" data-op="start">start</button>`;
      return `
        <div class="svc-grid">
          <div class="tr-cell"><span class="app-name">${esc(s.display_name)}</span>${net}${prot}<span class="tr-sub">${esc(s.name)}</span></div>
          <div class="tr-cell"><span>${s.pid ? `pid ${s.pid}` : "—"}</span><span class="tr-sub">${esc(ports)}</span></div>
          <div class="tr-cell"><span class="${running ? "st-ok" : "muted"}">${esc(s.status)}</span><span class="tr-sub">${esc(s.start_type)}</span></div>
          <div class="app-st">${btns}</div>
        </div>`;
    }).join("");
    el.querySelectorAll(".svc-op").forEach((b) => {
      b.addEventListener("click", () => svcAction(b.dataset.n, b.dataset.d, b.dataset.op));
    });
  } catch (e) {
    el.innerHTML = `<div class="empty">unable to load services</div>`;
  }
}

// First-time quick interactive guide (4 steps)
const GUIDE_STEPS = [
  {
    title: "01 // living cursor engine",
    desc: "cursor.me stays your exact default system cursor during everyday work. It morphs fluidly into 04 comet across all 14 cursor types (arrow, typing i-beam, link hand, wait, resize, crosshair) only when an active event hits.",
    points: [
      ["events mode", "normal cursor always; activates on scans, alerts & whispers"],
      ["all 14 types", "matches hand, i-beam, wait, resize, crosshair & arrow"],
      ["restore safe", "1-click reset & automatic restore on quit or uninstall"],
    ],
    tryAction: () => sendAction("test_whisper", { kind: "scan" }),
  },
  {
    title: "02 // quiet link scanner & popups",
    desc: "Drag-selects stay 100% silent on normal text, code, and filenames — only real links, threats, secrets, IPs, and hashes trigger a frosted micro-popup right beside your cursor.",
    points: [
      ["ctrl+alt+d", "manually inspect any highlighted text, code, or link"],
      ["5 styles", "01 rail · 02 chip · 03 chain · 04 term · 05 capsule"],
      ["zero clutter", "15s dedup & 3s calm cooldown on non-urgent items"],
    ],
    tryAction: () => sendAction("test_whisper", { kind: "fake" }),
  },
  {
    title: "03 // clipboard vault & wheel paste",
    desc: "Everything you copy lives strictly in RAM (secrets/passwords are refused). Flick through clips beside your cursor and safely auto-paste only inside real editable fields.",
    points: [
      ["ctrl+alt+v", "open searchable ram-only vault with clean+paste & pin"],
      ["alt + scroll", "hold shortcut + wheel to cycle · release auto-pastes"],
      ["safe paste", "blocks desktop, explorer & password boxes automatically"],
    ],
    tryAction: () => sendAction("open_clipboard"),
  },
  {
    title: "04 // direct traffic, apps & services",
    desc: "See every connection on the live world map, inspect any PID's executable/command line/services, block IPs/ports/domains locally, or stop non-core Windows services.",
    points: [
      ["apps tab", "inspect pid, cut/restore net, open folder, kill process"],
      ["services tab", "start / stop / restart non-protected windows services"],
      ["alt+i / space", "inspect last alert or open the command palette"],
    ],
    tryAction: () => switchTab("services"),
  },
];

function renderGuideStep() {
  const s = GUIDE_STEPS[guideStep];
  document.getElementById("gdStepBadge").textContent = `STEP ${guideStep + 1} OF ${GUIDE_STEPS.length}`;
  document.getElementById("gdContent").innerHTML = `
    <div class="gd-title">${esc(s.title)}</div>
    <div class="gd-desc">${esc(s.desc)}</div>
    <div class="gd-points">${s.points.map(([k, v]) => `<div class="gd-pt"><span class="gd-key">${esc(k)}</span><span>${esc(v)}</span></div>`).join("")}</div>`;
  document.getElementById("gdDots").innerHTML = GUIDE_STEPS.map((_, i) => `<i class="gd-dot ${i === guideStep ? "active" : ""}"></i>`).join("");
  document.getElementById("btnGuidePrev").style.visibility = guideStep === 0 ? "hidden" : "visible";
  document.getElementById("btnGuideNext").textContent = guideStep === GUIDE_STEPS.length - 1 ? "open cursor.me" : "next →";
}

async function finishGuide() {
  document.getElementById("guideModal").classList.add("hidden");
  await apiPost("/api/license", { op: "finish_guide" });
  pollNow();
}
document.getElementById("btnGuideSkip").addEventListener("click", finishGuide);
document.getElementById("btnGuidePrev").addEventListener("click", () => { if (guideStep > 0) { guideStep -= 1; renderGuideStep(); } });
document.getElementById("btnGuideTry").addEventListener("click", () => GUIDE_STEPS[guideStep].tryAction());
document.getElementById("btnGuideNext").addEventListener("click", () => {
  if (guideStep < GUIDE_STEPS.length - 1) { guideStep += 1; renderGuideStep(); } else finishGuide();
});

// Auth / Licensing gate wiring
function setAuthMsg(msg, cls = "") {
  const el = document.getElementById("authMsg");
  el.textContent = msg;
  el.className = `auth-note ${cls}`;
}
document.querySelectorAll("#authTabs .seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#authTabs .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".auth-pane").forEach((p) => p.classList.toggle("active", p.id === `auth-${btn.dataset.at}`));
  });
});
async function handleLicenseResp(res) {
  if (res.ok) {
    setAuthMsg(res.message || "ok", "ok");
    licenseDismissedForSession = true;
    document.getElementById("authGate").classList.add("hidden");
    pollNow();
  } else {
    setAuthMsg(res.message || "failed", "err");
  }
}
document.getElementById("btnAuthSignIn").addEventListener("click", async () => {
  handleLicenseResp(await apiPost("/api/license", {
    op: "sign_in",
    email: document.getElementById("auEmail").value.trim(),
    name: document.getElementById("auName").value.trim(),
    key: document.getElementById("auKey").value.trim(),
  }));
});
document.getElementById("btnAuthActivate").addEventListener("click", async () => {
  handleLicenseResp(await apiPost("/api/license", {
    op: "activate",
    key: document.getElementById("actKey").value.trim(),
    email: document.getElementById("actEmail").value.trim(),
  }));
});
document.getElementById("btnStartCommunity").addEventListener("click", async () => handleLicenseResp(await apiPost("/api/license", { op: "community" })));
document.getElementById("btnStartTrial").addEventListener("click", async () => handleLicenseResp(await apiPost("/api/license", { op: "trial" })));

function fmtShortRate(kbps) { return kbps >= 1024 ? `${(kbps / 1024).toFixed(1)}M` : `${Math.round(kbps)}K`; }

function setToggle(id, on, danger = false) {
  const btn = document.getElementById(id);
  if (!btn) return;
  btn.className = "toggle-pill";
  if (on) btn.classList.add(danger ? "danger-on" : "on");
  const lbl = btn.querySelector(".tp-lbl");
  if (lbl) lbl.textContent = on ? "on" : "off";
}

function switchTab(tabName) {
  document.querySelectorAll("#tabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === `page-${tabName}`));
  if (tabName === "services") loadServices();
}

function renderSpark(dlHist, ulHist) {
  const svg = document.getElementById("sparkSvg");
  if (!svg) return;
  const arr = (dlHist || []).slice(-18);
  if (!arr.length) { svg.innerHTML = ""; return; }
  const maxV = Math.max(10, ...arr, ...(ulHist || []).slice(-18));
  const step = 64 / Math.max(1, arr.length - 1);
  const pts = arr.map((v, i) => `${(i * step).toFixed(1)},${(19 - (v / maxV) * 16).toFixed(1)}`).join(" ");
  const uarr = (ulHist || []).slice(-18);
  const upts = uarr.map((v, i) => `${(i * step).toFixed(1)},${(19 - (v / maxV) * 16).toFixed(1)}`).join(" ");
  svg.innerHTML = `<polyline fill="none" stroke="#93c5fd" stroke-opacity="0.55" stroke-width="1.2" points="${upts}" /><polyline fill="none" stroke="#34d399" stroke-width="1.5" points="${pts}" />`;
}

function renderTrafficReport(d) {
  const strip = document.getElementById("countryStrip");
  const countries = d.country_summary || [];
  strip.innerHTML = !countries.length
    ? `<span class="muted">resolving public server countries (lazy, ram-only)...</span>`
    : countries.map((c) => `
      <button class="c-chip" data-cc="${esc(c.cc)}" title="${esc((c.orgs || []).join(", "))}">
        <span class="c-cc">${esc(c.cc)}</span><span>${esc((c.country || "").slice(0, 14))}</span><span class="c-cnt">${Number(c.links)}</span>
      </button>`).join("");
  strip.querySelectorAll(".c-chip").forEach((el) => {
    el.addEventListener("click", () => {
      const q = el.dataset.cc.toLowerCase();
      trafficQuery = trafficQuery === q ? "" : q;
      document.getElementById("trafficSearch").value = trafficQuery;
      renderTrafficReport(lastData || d);
    });
  });

  const rows = (d.traffic_report || []).filter((r) => {
    if (trafficFilter === "outbound" && !r.is_external) return false;
    if (trafficFilter === "listen" && r.direction !== "LISTEN") return false;
    if (trafficFilter === "warn" && r.safety_key === "ok") return false;
    if (trafficFilter === "blocked" && !r.is_blocked) return false;
    if (trafficQuery) {
      const hay = `${r.app} ${r.proc} ${r.pid} ${r.remote_ip} ${r.remote_port} ${r.host} ${r.org} ${r.city} ${r.cc} ${r.country} ${r.verdict}`.toLowerCase();
      if (!hay.includes(trafficQuery)) return false;
    }
    return true;
  });

  const el = document.getElementById("trafficList");
  if (!rows.length) { el.innerHTML = `<div class="empty">no connections match this filter</div>`; return; }
  el.innerHTML = rows.slice(0, 120).map((r) => {
    const cls = r.safety_key === "danger" ? "st-bad" : r.safety_key === "warn" ? "st-warn" : "st-ok";
    const loc = r.city && r.cc ? `${r.city}, ${r.cc}` : r.cc || (r.is_external ? "resolving..." : "local");
    const blkBtn = r.is_external && r.remote_ip && r.remote_ip !== "*" ? `<button class="mini-blk tr-blk-btn" data-ip="${esc(r.remote_ip)}">blk</button>` : "";
    const inspBtn = r.pid > 0 ? `<button class="mini-act tr-insp-btn" data-pid="${Number(r.pid)}">info</button>` : "";
    return `
      <div class="tr-row">
        <div class="tr-cell"><span class="app-name">${esc(r.app.toLowerCase())}</span><span class="tr-sub">${esc(r.proc)} · pid ${Number(r.pid)}</span></div>
        <div class="tr-cell"><span>${esc(r.host)}</span><span class="tr-sub">${esc(r.local)} → ${esc(r.remote_ip)}${r.remote_port ? `:${r.remote_port}` : ""}</span></div>
        <div class="tr-cell"><span>${esc(loc)}</span><span class="tr-sub">${esc(r.org || "—")}</span></div>
        <div class="tr-cell"><span>${esc((r.proto || "").toLowerCase())} · ${esc((r.direction || "").toLowerCase())}</span><span class="tr-sub">${esc((r.status || "").toLowerCase())}</span></div>
        <div class="tr-cell right"><span class="${cls}">${esc((r.verdict || "ok").toLowerCase().slice(0, 7))}</span> ${inspBtn}${blkBtn}</div>
      </div>`;
  }).join("");
  el.querySelectorAll(".tr-blk-btn").forEach((b) => b.addEventListener("click", () => sendAction("fw_add", { kind: "ip", target: b.dataset.ip, direction: "both" })));
  el.querySelectorAll(".tr-insp-btn").forEach((b) => b.addEventListener("click", () => openProcessInspector(Number(b.dataset.pid))));
}

function renderFwRules(d) {
  const pw = d.powers || {};
  const all = pw.fw_rules || [];
  document.getElementById("fwCount").textContent = `${all.length} active`;
  const listEl = document.getElementById("fwRulesList");
  const rows = all.filter((r) => {
    if (fwFilter !== "all") {
      if (fwFilter === "in" || fwFilter === "out") { if (r.direction !== fwFilter && r.direction !== "both") return false; }
      else if (r.kind !== fwFilter) return false;
    }
    if (fwQuery && !`${r.kind} ${r.target} ${r.action} ${r.direction} ${r.proto} ${r.label}`.toLowerCase().includes(fwQuery)) return false;
    return true;
  });
  if (!rows.length) { listEl.innerHTML = `<div class="empty">no custom firewall/divert rules matching filter</div>`; return; }
  listEl.innerHTML = rows.map((r) => `
    <div class="fw-row">
      <div class="fw-left"><span class="fw-tag ${esc(r.kind)}">${esc(r.kind)}</span><span class="fw-target">${esc(r.target)}</span><span class="fw-meta">${esc(r.action)} · ${esc(r.direction)} · ${esc(r.proto)}</span></div>
      <button class="stop-btn fw-rm-btn" data-id="${esc(r.id)}" data-kind="${esc(r.kind)}" data-target="${esc(r.target)}">remove</button>
    </div>`).join("");
  listEl.querySelectorAll(".fw-rm-btn").forEach((b) => b.addEventListener("click", () => sendAction("fw_remove", { id: b.dataset.id, kind: b.dataset.kind, target: b.dataset.target })));
}

function downloadFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1500);
}

function renderApps(d) {
  const pw = d.powers || {};
  const cutRules = (pw.fw_rules || []).filter((r) => r.kind === "app");
  const cutByExe = new Map(cutRules.map((r) => [String(r.target || "").toLowerCase(), r]));
  const stoppedList = d.recent_stopped || [];
  const undoBar = document.getElementById("appsUndoBar");
  if (!cutRules.length && !stoppedList.length) {
    undoBar.classList.add("hidden"); undoBar.innerHTML = "";
  } else {
    undoBar.classList.remove("hidden");
    const chips = [];
    for (const r of cutRules) chips.push(`<span class="undo-chip"><span>cut: ${esc(String(r.target || "").split(/[\\/]/).pop() || r.label)}</span><button class="undo-btn undo-cut-btn" data-id="${esc(r.id)}" data-target="${esc(r.target)}">restore net</button></span>`);
    for (const s of stoppedList) chips.push(`<span class="undo-chip"><span>stopped: ${esc((s.name || s.proc || "").toLowerCase())}</span><button class="undo-btn relaunch-btn" data-exe="${esc(s.exe_path)}">relaunch</button></span>`);
    undoBar.innerHTML = `<span class="m-label">undo //</span>${chips.join("")}`;
    undoBar.querySelectorAll(".undo-cut-btn").forEach((b) => b.addEventListener("click", () => sendAction("fw_remove", { id: b.dataset.id, kind: "app", target: b.dataset.target })));
    undoBar.querySelectorAll(".relaunch-btn").forEach((b) => b.addEventListener("click", () => sendAction("relaunch_app", { exe_path: b.dataset.exe })));
  }

  const apps = (d.apps || []).filter((a) => {
    if (!appsQuery) return true;
    return `${a.name} ${a.targets} ${a.pid} ${(a.services || []).join(" ")} ${(a.listen_ports || []).join(" ")}`.toLowerCase().includes(appsQuery);
  });
  document.getElementById("appsSummary").textContent = `${apps.length} active network app(s) — click inspect for full sockets & service details`;
  const appsList = document.getElementById("appsList");
  if (!apps.length) { appsList.innerHTML = `<div class="empty">no external app traffic right now</div>`; return; }
  appsList.innerHTML = apps.map((a) => {
    const svcs = (a.services || []).map((s) => `<span class="svc-chip">${esc(s)}</span>`).join("");
    const lps = (a.listen_ports || []).length ? ` · listen :${a.listen_ports.join(",:")}` : "";
    const matchRule = a.exe_path ? cutByExe.get(String(a.exe_path).toLowerCase()) : null;
    const cutBtn = matchRule
      ? `<button class="undo-btn row-uncut-btn" data-id="${esc(matchRule.id)}" data-target="${esc(matchRule.target)}">uncut</button>`
      : (a.exe_path ? `<button class="mini-act warn app-cut-btn" data-exe="${esc(a.exe_path)}" data-name="${esc(a.name)}">cut</button>` : "");
    const stopBtn = a.can_stop ? `<button class="mini-act bad stop-btn" data-pid="${Number(a.pid)}" data-name="${esc(a.name)}">kill</button>` : "";
    const inspBtn = a.pid > 0 ? `<button class="mini-act app-insp-btn" data-pid="${Number(a.pid)}">inspect</button>` : "";
    return `
      <div class="app-row apps-grid">
        <div class="tr-cell"><span class="app-name">${esc(a.name.toLowerCase())}</span><span class="tr-sub">pid ${Number(a.pid)}${esc(lps)}</span></div>
        <div class="tr-cell"><span class="app-dst">${esc(a.targets.toLowerCase())}</span>${svcs}</div>
        <span class="app-cnt">${Number(a.links)}</span>
        <span class="app-st">${inspBtn}${cutBtn}${stopBtn}</span>
      </div>`;
  }).join("");
  appsList.querySelectorAll(".app-insp-btn").forEach((b) => b.addEventListener("click", () => openProcessInspector(Number(b.dataset.pid))));
  appsList.querySelectorAll(".stop-btn").forEach((b) => b.addEventListener("click", () => killPid(Number(b.dataset.pid), b.dataset.name)));
  appsList.querySelectorAll(".row-uncut-btn").forEach((b) => b.addEventListener("click", () => sendAction("fw_remove", { id: b.dataset.id, kind: "app", target: b.dataset.target })));
  appsList.querySelectorAll(".app-cut-btn").forEach((b) => b.addEventListener("click", async () => {
    const yes = await askConfirm({ badge: "BLOCK APP", badgeCls: "warn", title: `block internet for ${b.dataset.name}?`, desc: "adds a reversible windows firewall outbound block rule for this executable.", okLabel: "cut net" });
    if (yes) sendAction("fw_add", { kind: "app", target: b.dataset.exe, direction: "out", label: `block app ${b.dataset.name}` });
  }));
}

function render(d) {
  lastData = d;
  const isBad = d.threat_level === "SPICY" || d.threat_level === "MAXIMUM EFFORT";
  const isWarn = d.threat_level === "SUS";
  const pw = d.powers || {};
  const lic = d.license || null;

  if (lic) {
    const planText = lic.plan === "trial" ? `trial · ${lic.trial_days_left}d` : (lic.plan || "community");
    document.getElementById("planPill").textContent = planText;
    document.getElementById("licenseSummary").textContent = `${lic.plan}${lic.email ? ` · ${lic.email}` : ""}${lic.license_key_masked ? ` · ${lic.license_key_masked}` : ""} (local offline verification)`;
    const gate = document.getElementById("authGate");
    const guide = document.getElementById("guideModal");
    if (!lic.signed_in && !licenseDismissedForSession) {
      gate.classList.remove("hidden");
      guide.classList.add("hidden");
    } else {
      gate.classList.add("hidden");
      if (lic.signed_in && !lic.onboarding_completed && guide.classList.contains("hidden")) {
        guideStep = 0;
        renderGuideStep();
        guide.classList.remove("hidden");
      }
    }
  }

  document.getElementById("topDot").className = `status-dot ${isBad ? "bad" : isWarn ? "warn" : ""}`;
  document.getElementById("cursorState").textContent = `cursor: ${d.cursor_status.toLowerCase()}`;
  const perm = document.getElementById("adminPill");
  perm.textContent = d.elevated_admin ? "admin" : "user";
  perm.classList.toggle("admin", d.elevated_admin);

  const sLine = document.getElementById("statusLine");
  sLine.className = `status-line ${isBad ? "bad" : isWarn ? "warn" : ""}`;
  sLine.textContent = `status: ${isBad ? "alert" : isWarn ? "review" : "ok"} // shield ${Math.round(d.healing_factor)}%`;

  const subnet = d.local_ip ? `${d.local_ip.split(".").slice(0, 3).join(".")}.0/24` : "local subnet";
  const headline = document.getElementById("headline");
  if (d.crawling) headline.textContent = `scanning ${subnet}...`;
  else if (isBad) headline.textContent = "unauthorized activity detected";
  else if (isWarn) headline.textContent = "new device or port detected";
  else headline.textContent = `all quiet on ${subnet}`;

  document.getElementById("subline").textContent = d.active_alert_count
    ? (d.alerts[0]?.hint || d.verdict).toLowerCase()
    : "default cursor always · fluid comet morph on active events · direct traffic & service control";

  const lockBtn = document.getElementById("btnLockdown");
  lockBtn.textContent = d.lockdown_active ? "lift_lockdown" : "lockdown";
  lockBtn.classList.toggle("active", d.lockdown_active);

  document.getElementById("mSpeed").textContent = `${fmtShortRate(d.download_kbps)} / ${fmtShortRate(d.upload_kbps)}`;
  renderSpark(d.download_history, d.upload_history);
  document.getElementById("mWifi").textContent = `${d.wifi_count} active`;
  document.getElementById("mApps").textContent = `${d.apps_count} online`;
  const mAlerts = document.getElementById("mAlerts");
  mAlerts.textContent = `${d.active_alert_count} open`;
  mAlerts.className = `m-val ${d.active_alert_count ? "bad" : "ok"}`;

  const arcs = d.world_arcs || [];
  const countries = d.country_summary || [];
  const wstats = d.world_stats || {};
  document.getElementById("mapMeta").textContent = arcs.length
    ? `out ${wstats.outbound || 0} · in ${wstats.inbound || 0} · blk ${wstats.blocked || 0} · ${countries.length} countr${countries.length === 1 ? "y" : "ies"}${wstats.lockdown ? " · sealed" : ""}`
    : (d.external_connections ? "resolving public server locations..." : "no active external traffic");
  if (window.renderWorldTrafficMap) {
    window.renderWorldTrafficMap(document.getElementById("worldMapMount"), d.world_home, arcs, wstats, (cc) => {
      trafficFilter = "all"; trafficQuery = String(cc).toLowerCase();
      document.getElementById("trafficSearch").value = trafficQuery;
      document.querySelectorAll("#trafficFilters .seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.tf === "all"));
      switchTab("traffic"); renderTrafficReport(d);
    });
  }

  const setChip = (id, text, on) => { const el = document.getElementById(id); if (el) { el.textContent = text; el.className = `sh-item ${on ? "on" : ""}`; } };
  setChip("shAds", `ads: ${pw.adblock_active ? "on" : "off"}`, !!pw.adblock_active);
  setChip("shAdult", `adult: ${pw.adult_ban_active ? "on" : "off"}`, !!pw.adult_ban_active);
  setChip("shAuto", `auto: ${d.prefs.auto_solve !== false ? "on" : "off"}`, d.prefs.auto_solve !== false);
  setChip("shClean", `clean: ${d.prefs.auto_clean_links !== false ? "on" : "off"}`, d.prefs.auto_clean_links !== false);
  setChip("shXray", `xray: ${d.prefs.link_xray !== false ? "on" : "off"}`, d.prefs.link_xray !== false);
  setChip("shDl", `dl_watch: ${d.prefs.downloads_sentinel !== false ? "on" : "off"}`, d.prefs.downloads_sentinel !== false);
  setChip("shPopup", `popup: ${d.prefs.whisper_style || "chip"}`, true);
  setChip("shDns", `dns: ${pw.dns_preset || "dhcp"}`, Boolean(pw.dns_preset && pw.dns_preset !== "dhcp"));

  const feedEl = document.getElementById("feedList");
  const lines = d.recent_feed || [];
  feedEl.innerHTML = !lines.length ? `<div class="muted">monitoring active...</div>` : lines.map((l) => {
    const badgeCls = `fb-${["warn","ok","clean","xray","select","clip","dl","auto","fw"].includes(l.lvl) ? l.lvl : "note"}`;
    return `<div class="feed-line"><span class="feed-ts">${esc(l.ts)}</span><span class="feed-badge ${badgeCls}">${esc(l.lvl)}</span><span class="feed-msg">${esc(l.msg.toLowerCase())}</span></div>`;
  }).join("");

  renderTrafficReport(d);
  renderApps(d);

  document.getElementById("wifiSummary").textContent = `subnet ${subnet} · ${d.wifi_count} active (click ip to copy)`;
  const devList = document.getElementById("devicesList");
  devList.innerHTML = d.devices.map((dev) => {
    const cls = dev.status_key === "danger" ? "st-bad" : dev.is_new ? "st-warn" : dev.is_self ? "st-self" : "muted";
    const st = dev.is_gateway ? "gw" : dev.is_self ? "self" : dev.is_new ? "new" : dev.status_key === "danger" ? "spoof!" : dev.alive ? "ok" : "stale";
    const approveBtn = dev.is_new ? `<button class="pill-mini trust-btn" data-mac="${esc(dev.mac)}" data-lbl="${esc(dev.name)}">approve</button>` : "";
    return `<div class="wifi-row"><div class="wifi-left"><span class="wifi-ip ip-copy" data-ip="${esc(dev.ip)}">${esc(dev.ip)}</span><span class="wifi-lbl">${esc(dev.name.toLowerCase())}</span><span class="wifi-mac">${esc(dev.mac)}</span></div><div class="feed-actions">${approveBtn}<span class="${cls}">${st}</span></div></div>`;
  }).join("");
  devList.querySelectorAll(".ip-copy").forEach((el) => el.addEventListener("click", () => navigator.clipboard?.writeText(el.dataset.ip).then(() => toast(`copied ${el.dataset.ip}`)).catch(() => {})));
  devList.querySelectorAll(".trust-btn").forEach((b) => b.addEventListener("click", () => sendAction("trust_mac", { mac: b.dataset.mac, label: b.dataset.lbl })));

  setToggle("pwAdblock", !!pw.adblock_active);
  setToggle("pwAdult", !!pw.adult_ban_active, true);
  setToggle("pwHostsAds", !!pw.hosts_ads);
  setToggle("pwCtxMenu", !!pw.context_menu);
  setToggle("pwAutoSolve", d.prefs.auto_solve !== false);
  setToggle("pwLockdown", !!d.lockdown_active, true);
  document.getElementById("btnUndoAutoBlocks").textContent = `undo auto-blocks (${(pw.autoblocked_domains || []).length})`;

  document.getElementById("dnsIface").textContent = `dns_shield // iface: ${(pw.iface || "auto").toLowerCase()} · active: ${(d.dns_servers || []).join(", ") || "dhcp"}`;
  const dnsGrid = document.getElementById("dnsGrid");
  dnsGrid.innerHTML = (pw.dns_presets || []).map((p) => {
    const active = p.key === pw.dns_preset;
    return `<button class="dns-card ${active ? "active" : ""}" data-preset="${esc(p.key)}"><div>${active ? "● " : "○ "}${esc(p.label)}</div><div class="dns-sub">${esc(p.desc)}</div></button>`;
  }).join("");
  dnsGrid.querySelectorAll(".dns-card").forEach((card) => card.addEventListener("click", () => sendAction("set_dns", { preset: card.dataset.preset })));
  renderFwRules(d);

  setToggle("swCursorGlow", !!d.prefs.cursor_glow);
  setToggle("swCursorAll", d.prefs.cursor_all_types !== false);
  setToggle("swWhisper", !!d.prefs.whisper);
  setToggle("swSelWhisper", d.prefs.selection_whisper !== false);
  setToggle("swAutoClean", d.prefs.auto_clean_links !== false);
  setToggle("swPasteIntent", d.prefs.paste_intent !== false);
  setToggle("swWheelClip", d.prefs.wheel_clip !== false);
  setToggle("swWheelAutopaste", d.prefs.wheel_autopaste !== false);
  setToggle("swLinkXray", d.prefs.link_xray !== false);
  setToggle("swDlSentinel", d.prefs.downloads_sentinel !== false);
  setToggle("swAutoSolve", d.prefs.auto_solve !== false);
  setToggle("swTrayAnim", !!d.prefs.animate_tray);
  setToggle("swMute", !!d.prefs.mute);

  document.querySelectorAll(".cm-btn").forEach((b) => b.classList.toggle("active", b.dataset.cm === String(d.prefs.cursor_mode || "events")));
  document.querySelectorAll(".wt-btn").forEach((b) => b.classList.toggle("active", b.dataset.wt === String(d.prefs.wheel_trigger || "alt")));
  document.querySelectorAll(".fps-btn").forEach((b) => b.classList.toggle("active", Number(b.dataset.fps) === Number(d.prefs.cursor_fps || 30)));
  document.querySelectorAll(".ws-btn").forEach((b) => b.classList.toggle("active", b.dataset.ws === String(d.prefs.whisper_style || "chip")));

  const simOn = !!d.prefs.sim_loop;
  const simLbl = simOn ? `sim loop: on (${Number(d.prefs.sim_next_s || 0)}s)` : "sim loop: off";
  for (const id of ["btnSimLoop", "btnSimLoopCfg"]) {
    const el = document.getElementById(id);
    if (el) { el.textContent = simLbl; el.classList.toggle("danger", simOn); }
  }
  document.getElementById("footMeta").textContent = `${d.local_ip || "..."} · gw ${d.gateway_ip || "..."} · pwr:${d.prefs.power_mode || "active"} · keys 1-7`;
}

async function pollNow() {
  try { render(await apiGet("/api/state")); failCount = 0; }
  catch (e) { failCount += 1; if (failCount >= 3) toast("backend offline — relaunch cursor.me"); }
}

document.querySelectorAll("#tabs .tab").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));
document.getElementById("btnOpenReport").addEventListener("click", () => switchTab("traffic"));
document.querySelectorAll("#trafficFilters .seg-btn").forEach((btn) => btn.addEventListener("click", () => {
  trafficFilter = btn.dataset.tf;
  document.querySelectorAll("#trafficFilters .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
  if (lastData) renderTrafficReport(lastData);
}));
document.getElementById("trafficSearch").addEventListener("input", (e) => { trafficQuery = e.target.value.trim().toLowerCase(); if (lastData) renderTrafficReport(lastData); });
document.getElementById("appsSearch").addEventListener("input", (e) => { appsQuery = e.target.value.trim().toLowerCase(); if (lastData) renderApps(lastData); });
document.querySelectorAll("#svcFilters .seg-btn").forEach((btn) => btn.addEventListener("click", () => {
  svcFilter = btn.dataset.sf;
  document.querySelectorAll("#svcFilters .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
  loadServices();
}));
document.getElementById("svcSearch").addEventListener("input", (e) => { svcQuery = e.target.value.trim().toLowerCase(); loadServices(); });
document.getElementById("btnSvcRefresh").addEventListener("click", loadServices);

document.getElementById("btnExportCsv").addEventListener("click", () => {
  if (!lastData) return;
  const rows = lastData.traffic_report || [];
  const hdr = "app,proc,pid,proto,local,remote_ip,remote_port,host,org,city,country,direction,status,verdict\n";
  const body = rows.map((r) => [r.app, r.proc, r.pid, r.proto, r.local, r.remote_ip, r.remote_port, r.host, r.org, r.city, r.country, r.direction, r.status, r.verdict]
    .map((v) => `"${String(v ?? "").replace(/"/g, '""')}"`).join(",")).join("\n");
  downloadFile("cursor_me_network_report.csv", hdr + body, "text/csv");
  toast(`exported ${rows.length} rows (csv)`);
});
document.getElementById("btnExportJson").addEventListener("click", () => {
  if (!lastData) return;
  downloadFile("cursor_me_network_report.json", JSON.stringify({ generated_at: new Date().toISOString(), local_ip: lastData.local_ip, gateway_ip: lastData.gateway_ip, country_summary: lastData.country_summary, traffic_report: lastData.traffic_report }, null, 2), "application/json");
  toast("exported network report (json)");
});

let lastBugReportText = "";

async function openLicenseInfo() {
  const m = document.getElementById("licenseInfoModal");
  m.classList.remove("hidden");
  document.getElementById("liBody").innerHTML = `<div class="muted">loading package &amp; license info...</div>`;
  try {
    const info = await apiGet("/api/about");
    const lic = info.license || {};
    document.getElementById("liBody").innerHTML = `
      <div class="pm-grid" style="grid-template-columns:repeat(2,minmax(0,1fr));">
        <div class="pm-kv"><div class="k">version / channel</div><div class="v">${esc(info.version)} (${esc(info.channel)})</div></div>
        <div class="pm-kv"><div class="k">plan</div><div class="v">${esc(lic.plan || "unlicensed")}${lic.plan === "trial" ? ` (${lic.trial_days_left}d left)` : ""}</div></div>
        <div class="pm-kv"><div class="k">publisher</div><div class="v">${esc(info.publisher)}</div></div>
        <div class="pm-kv"><div class="k">verification</div><div class="v">${esc(lic.verification || "local-offline")}</div></div>
      </div>
      <div class="pm-box"><span class="muted">copyright:</span> ${esc(info.copyright)}</div>
      <div class="pm-box"><span class="muted">account:</span> ${esc(lic.email || "not signed in")} ${lic.license_key_masked ? `· ${esc(lic.license_key_masked)}` : ""}</div>
      <div class="pm-box"><span class="muted">build:</span> ${esc(info.build_mode)} · admin:${info.admin ? "yes" : "no"} · ${esc(info.os)}</div>
      <div class="pm-box"><span class="muted">exe sha-256:</span> ${esc(info.exe_sha256)}</div>
      <div class="pm-box"><span class="muted">website:</span> <a href="https://ghanshyamnishad.me/tools/cursor.me" target="_blank" rel="noreferrer" style="color:var(--ok);">${esc(info.website || "https://ghanshyamnishad.me/tools/cursor.me")}</a></div>
      <div class="pm-box"><span class="muted">github:</span> <a href="${esc(info.github_url || "https://github.com/Ghanshy3119S/cursor.me")}" target="_blank" rel="noreferrer" style="color:var(--accent, #38bdf8);">${esc(info.github_repo || "Ghanshy3119S/cursor.me")}</a></div>
      <div class="pm-box"><span class="muted">data dir:</span> ${esc(info.data_dir)}</div>
      <div class="pm-box"><span class="muted">cursor credits:</span> ${esc(info.cursor_theme_credit || "")}</div>
      <div class="muted" style="font-size:10px;line-height:1.45;">${esc(info.signed_note)}</div>`;
  } catch (e) {
    document.getElementById("liBody").innerHTML = `<div class="muted">failed to load license info</div>`;
  }
}

async function runUpdateCheck() {
  const el = document.getElementById("updateSummary");
  if (el) el.textContent = "checking GitHub Releases for updates...";
  toast("checking GitHub Releases...");
  try {
    const r = await apiPost("/api/check_update", {});
    if (el) {
      if (r.status === "update_available" && r.download_url && r.download_url.startsWith("https://")) {
        el.innerHTML = `${esc(r.message)} · <a href="${esc(r.download_url)}" target="_blank" rel="noreferrer" style="color:var(--ok);">download</a>`;
      } else {
        el.textContent = r.message || "up to date";
      }
    }
    toast(r.message || "checked updates");
  } catch (e) {
    if (el) el.textContent = "update check offline";
    toast("could not reach GitHub Releases");
  }
}

function openBugModal() {
  document.getElementById("licenseInfoModal").classList.add("hidden");
  document.getElementById("bgMsg").textContent = "saved locally to %LOCALAPPDATA%\\cursor.me\\reports\\ (never uploaded automatically).";
  document.getElementById("bgMsg").className = "auth-note";
  document.getElementById("bugModal").classList.remove("hidden");
}

document.getElementById("liClose").addEventListener("click", () => document.getElementById("licenseInfoModal").classList.add("hidden"));
document.getElementById("liCheckUpd").addEventListener("click", runUpdateCheck);
document.getElementById("liOpenBug").addEventListener("click", openBugModal);
document.getElementById("btnLicenseInfo").addEventListener("click", openLicenseInfo);
document.getElementById("btnCheckUpdate").addEventListener("click", runUpdateCheck);
document.getElementById("btnBugReport").addEventListener("click", openBugModal);
document.getElementById("bgClose").addEventListener("click", () => document.getElementById("bugModal").classList.add("hidden"));
document.getElementById("bgOpenFolder").addEventListener("click", async () => { const r = await apiPost("/api/open_reports", {}); toast(r.message || "opened"); });
document.getElementById("bgCopyLast").addEventListener("click", () => {
  if (!lastBugReportText) { toast("save a report first"); return; }
  navigator.clipboard?.writeText(lastBugReportText).then(() => toast("copied bug report markdown")).catch(() => toast("copy failed"));
});
document.getElementById("bgSubmit").addEventListener("click", async () => {
  const res = await apiPost("/api/bug_report", {
    area: document.getElementById("bgArea").value,
    severity: document.getElementById("bgSev").value,
    summary: document.getElementById("bgSummary").value.trim(),
    steps: document.getElementById("bgSteps").value.trim(),
    include_logs: document.getElementById("bgLogs").checked,
  });
  const m = document.getElementById("bgMsg");
  if (res.ok) {
    lastBugReportText = res.report_text || "";
    m.textContent = `${res.message} — click 'copy markdown' or 'open reports'`;
    m.className = "auth-note ok";
    toast(res.message);
  } else {
    m.textContent = res.message || "failed";
    m.className = "auth-note err";
  }
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    if (!document.getElementById("confirmModal").classList.contains("hidden")) { closeConfirm(false); return; }
    if (!document.getElementById("procModal").classList.contains("hidden")) { document.getElementById("procModal").classList.add("hidden"); return; }
    if (!document.getElementById("licenseInfoModal").classList.contains("hidden")) { document.getElementById("licenseInfoModal").classList.add("hidden"); return; }
    if (!document.getElementById("bugModal").classList.contains("hidden")) { document.getElementById("bugModal").classList.add("hidden"); return; }
  }
  if (e.key === "Enter" && !document.getElementById("confirmModal").classList.contains("hidden")) { closeConfirm(true); return; }
  if (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA") return;
  const tabMap = { "1": "overview", "2": "traffic", "3": "apps", "4": "services", "5": "wifi", "6": "powers", "7": "config" };
  if (tabMap[e.key]) switchTab(tabMap[e.key]);
  else if (e.key.toLowerCase() === "r") sendAction("crawl");
  else if (e.key.toLowerCase() === "h") sendAction("heal");
});

document.getElementById("btnScan").addEventListener("click", () => sendAction("crawl"));
document.getElementById("btnClipVault").addEventListener("click", () => sendAction("open_clipboard"));
document.getElementById("btnLastAlert").addEventListener("click", () => sendAction("inspect_last_alert"));
document.getElementById("btnHeroPalette").addEventListener("click", () => sendAction("open_palette"));
document.getElementById("btnRescan").addEventListener("click", () => sendAction("crawl"));
document.getElementById("btnApprove").addEventListener("click", () => sendAction("trust"));
document.getElementById("btnSimAttack").addEventListener("click", () => sendAction("sim_attack_link"));
document.getElementById("btnSimAttackCfg").addEventListener("click", () => sendAction("sim_attack_link"));
document.getElementById("btnSimLoop").addEventListener("click", () => sendAction("toggle_sim_loop"));
document.getElementById("btnSimLoopCfg").addEventListener("click", () => sendAction("toggle_sim_loop"));
document.getElementById("btnClearAlerts").addEventListener("click", () => sendAction("heal"));
document.getElementById("btnLockdown").addEventListener("click", () => sendAction("toggle_lockdown"));
document.getElementById("btnQuit").addEventListener("click", async () => { await sendAction("quit"); window.close(); });

document.getElementById("btnReplayGuide").addEventListener("click", async () => {
  guideStep = 0; renderGuideStep();
  document.getElementById("guideModal").classList.remove("hidden");
  await apiPost("/api/license", { op: "reset_guide" });
});
document.getElementById("btnManageLicense").addEventListener("click", () => {
  licenseDismissedForSession = false;
  document.getElementById("authGate").classList.remove("hidden");
});
document.getElementById("btnSignOut").addEventListener("click", async () => {
  const yes = await askConfirm({ badge: "ACCOUNT", badgeCls: "warn", title: "sign out of cursor.me?", desc: "clears your local account session. you can sign back in or continue free anytime.", okLabel: "sign out" });
  if (!yes) return;
  await apiPost("/api/license", { op: "sign_out" });
  licenseDismissedForSession = false;
  pollNow();
});

// Powers
document.getElementById("pwAdblock").addEventListener("click", () => sendAction("one_click_adblock"));
document.getElementById("pwAdult").addEventListener("click", () => sendAction("toggle_adult_ban"));
document.getElementById("pwHostsAds").addEventListener("click", () => sendAction("toggle_hosts_ads"));
document.getElementById("pwCtxMenu").addEventListener("click", () => sendAction("toggle_context_menu"));
document.getElementById("pwAutoSolve").addEventListener("click", () => sendAction("toggle_auto_solve"));
document.getElementById("btnUndoAutoBlocks").addEventListener("click", () => sendAction("clear_autoblocks"));
document.getElementById("pwLockdown").addEventListener("click", () => sendAction("toggle_lockdown"));
document.getElementById("btnFlushDns").addEventListener("click", () => sendAction("flush_dns"));
document.getElementById("btnCheckClip").addEventListener("click", () => sendAction("check_clipboard"));

document.getElementById("btnFwAdd").addEventListener("click", () => {
  const kind = document.getElementById("fwKind").value;
  const target = document.getElementById("fwTarget").value.trim();
  const direction = document.getElementById("fwDir").value;
  const extra = document.getElementById("fwExtra").value;
  if (!target) { toast("enter an ip, port, .exe path, or domain"); return; }
  const payload = { kind, target, direction };
  if (kind === "divert") payload.sink_ip = extra.includes(".") ? extra : "0.0.0.0";
  else payload.proto = extra === "UDP" ? "UDP" : "TCP";
  sendAction("fw_add", payload);
  document.getElementById("fwTarget").value = "";
});
document.getElementById("btnFwClearAll").addEventListener("click", async () => {
  const yes = await askConfirm({ badge: "CLEAR RULES", badgeCls: "bad", title: "remove all custom firewall & divert rules?", desc: "removes every CURSORME_RULE_ firewall rule and hosts divert entry.", okLabel: "clear all" });
  if (yes) sendAction("fw_clear_all");
});
document.querySelectorAll("#fwFilters .seg-btn").forEach((btn) => btn.addEventListener("click", () => {
  fwFilter = btn.dataset.ff;
  document.querySelectorAll("#fwFilters .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
  if (lastData) renderFwRules(lastData);
}));
document.getElementById("fwSearch").addEventListener("input", (e) => { fwQuery = e.target.value.trim().toLowerCase(); if (lastData) renderFwRules(lastData); });

// Config
document.getElementById("swCursorGlow").addEventListener("click", () => sendAction("toggle_cursor_glow"));
document.getElementById("swCursorAll").addEventListener("click", () => sendAction("toggle_cursor_all_types"));
document.getElementById("btnInstallTheme").addEventListener("click", () => sendAction("install_theme"));
document.getElementById("btnRestoreTheme").addEventListener("click", () => sendAction("restore_theme"));
document.getElementById("swWhisper").addEventListener("click", () => sendAction("toggle_whisper"));
document.getElementById("swSelWhisper").addEventListener("click", () => sendAction("toggle_selection_whisper"));
document.getElementById("swAutoClean").addEventListener("click", () => sendAction("toggle_auto_clean"));
document.getElementById("swPasteIntent").addEventListener("click", () => sendAction("toggle_paste_intent"));
document.getElementById("swWheelClip").addEventListener("click", () => sendAction("toggle_wheel_clip"));
document.getElementById("swWheelAutopaste").addEventListener("click", () => sendAction("toggle_wheel_autopaste"));
document.getElementById("swLinkXray").addEventListener("click", () => sendAction("toggle_link_xray"));
document.getElementById("swDlSentinel").addEventListener("click", () => sendAction("toggle_downloads_sentinel"));
document.getElementById("swAutoSolve").addEventListener("click", () => sendAction("toggle_auto_solve"));
document.getElementById("swTrayAnim").addEventListener("click", () => sendAction("toggle_animate"));
document.getElementById("swMute").addEventListener("click", () => sendAction("toggle_mute"));
document.getElementById("btnPalette").addEventListener("click", () => sendAction("open_palette"));

document.querySelectorAll("[data-test]").forEach((btn) => btn.addEventListener("click", () => sendAction("test_whisper", { kind: btn.dataset.test })));
document.querySelectorAll(".cm-btn").forEach((btn) => btn.addEventListener("click", () => sendAction("set_cursor_mode", { mode: btn.dataset.cm })));
document.querySelectorAll(".wt-btn").forEach((btn) => btn.addEventListener("click", () => sendAction("set_wheel_trigger", { trigger: btn.dataset.wt })));
document.querySelectorAll(".fps-btn").forEach((btn) => btn.addEventListener("click", () => sendAction("set_cursor_fps", { fps: Number(btn.dataset.fps) })));
document.querySelectorAll(".ws-btn").forEach((btn) => btn.addEventListener("click", () => sendAction("set_whisper_style", { style: btn.dataset.ws })));

pollNow();
setInterval(() => { if (!document.hidden) pollNow(); }, 1500);
document.addEventListener("visibilitychange", () => { if (!document.hidden) pollNow(); });
