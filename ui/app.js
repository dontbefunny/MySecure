"use strict";
const TOKEN = document.querySelector('meta[name="mysecure-token"]').content;
if (new URLSearchParams(location.search).has("native")) document.documentElement.classList.add("native");
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const SEV = ["critical", "high", "medium", "low", "info"];
const SEV_TR = { critical: "Kritik", high: "Yüksek", medium: "Orta", low: "Düşük", info: "Bilgi" };
const SEV_COLOR = { critical: "#f43f5e", high: "#fb923c", medium: "#facc15", low: "#60a5fa", info: "#94a3b8" };

const I = {
  home: '<path d="M3 11.5 12 4l9 7.5"/><path d="M5 10v10h14V10"/>',
  bug: '<rect x="7" y="8" width="10" height="12" rx="5"/><path d="M12 8V5M9 5l1.5 2M15 5l-1.5 2M3 13h4M17 13h4M4 19l3.5-2M20 19l-3.5-2M4 7l3.5 2M20 7l-3.5 2"/>',
  rocket: '<path d="M12 15c5-3 7-7 7-12-5 0-9 2-12 7l5 5Z"/><path d="M7 10H4l3-4h4M14 17v3l4-3v-4"/><path d="M7 15c-2 1-3 3-3 5 2 0 4-1 5-3"/>',
  cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" width="5" height="5" rx="1"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/>',
  lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
  trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
  box: '<path d="M3 7.5 12 3l9 4.5v9L12 21l-9-4.5v-9Z"/><path d="M3 7.5 12 12l9-4.5M12 12v9"/>',
  chev: '<path d="m9 6 6 6-6 6"/>',
  list: '<path d="M9 6h11M9 12h11M9 18h11"/><circle cx="4.5" cy="6" r="1"/><circle cx="4.5" cy="12" r="1"/><circle cx="4.5" cy="18" r="1"/>',
  pulse: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  refresh: '<path d="M20 11a8 8 0 0 0-14.9-4M4 5v3h3M4 13a8 8 0 0 0 14.9 4M20 19v-3h-3"/>',
  shield: '<path d="M12 3 5 6v5c0 4.5 3 8 7 9.5 4-1.5 7-5 7-9.5V6l-7-3Z"/><path d="m9 12 2 2 4-4"/>',
  eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>',
  grid: '<rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><path d="M16.5 13v7M13 16.5h7"/>',
  wrench: '<path d="M14.5 6.5a4 4 0 0 0 5 5l-8.5 8.5a2.1 2.1 0 0 1-3-3l8.5-8.5a4 4 0 0 1-2-2Z"/><path d="M14.5 6.5 17 4l3 3-2.5 2.5"/>',
  hand: '<path d="M12 3a4 4 0 0 0-4 4v3M16 7a4 4 0 0 0-8 0M5 11a7 7 0 0 0 14 0M9 21c1-2 1-4 0-6M15 21c-1-2-1-4 0-6M12 11v10"/>',
  pie: '<path d="M12 3v9l7.8 4.5A9 9 0 1 1 12 3Z"/><path d="M15 3.5A9 9 0 0 1 20.5 13H15Z"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
};
const icon = (n, size = 18) => `<svg viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${I[n]}</svg>`;

const PAGES = [
  { key: "overview", label: "Genel Bakış", icon: "home" },
  { group: "Canlı" },
  { key: "protection", label: "Koruma Merkezi", icon: "shield", desc: "Açık kaynak güvenlik araçları tek yerde: durum, kurallar, klavye dinleyicileri" },
  { key: "live", label: "Canlı İşlemler", icon: "pulse", desc: "RAM ve CPU'da çalışan her işlem, 1-5 şüphe seviyesiyle" },
  { key: "stealth", label: "Gizli Gözlem", icon: "eye", desc: "Kimse izlemiyorken ve izlenirken sistemin davranışı karşılaştırılır" },
  { group: "Tehditler" },
  { key: "review", label: "Tüm Bulgular", icon: "list", desc: "Bütün tarama bulguları tek listede; önem derecesine göre süzün, inceleyin veya yok sayın" },
  { key: "malware", label: "Zararlı Yazılım", icon: "bug", color: "#f43f5e", desc: "Apple XProtect, ClamAV, imza doğrulaması ve isteğe bağlı YARA-Forge" },
  { key: "persistence", label: "Başlangıç Öğeleri", icon: "rocket", color: "#fb923c", desc: "LaunchAgent, Daemon, cron, kabuk dosyaları" },
  { key: "processes", label: "İşlemler ve Ağ", icon: "cpu", color: "#a78bfa", desc: "İmzasız işlemler, açık portlar" },
  { key: "browser", label: "Tarayıcı ve Ağ", icon: "globe", color: "#22d3ee", desc: "Uzantılar, hosts, proxy" },
  { key: "security", label: "Sistem Güvenliği", icon: "lock", color: "#34d399", desc: "SIP, Gatekeeper, FileVault, güvenlik duvarı" },
  { group: "Bakım" },
  { key: "junk", label: "Gereksiz Dosyalar", icon: "trash", color: "#60a5fa", desc: "Önbellekler, günlükler, eski yükleyiciler" },
  { key: "updates", label: "Güncellemeler", icon: "refresh", color: "#a78bfa", desc: "Homebrew, App Store ve macOS güncellemeleri" },
  { key: "apps", label: "Uygulamalar", icon: "grid", desc: "Uygulamaları ayar, önbellek ve destek dosyalarıyla birlikte kaldırın" },
  { key: "maint", label: "Bakım Araçları", icon: "wrench", desc: "Apple'ın kendi bakım komutları, tek tuşla" },
  { key: "privacy", label: "Gizlilik", icon: "hand", desc: "Tarayıcı geçmişi, çerezler ve macOS'un tuttuğu kayıtlar" },
  { key: "disk", label: "Disk Haritası", icon: "pie", desc: "Diskinizde en çok yer kaplayan klasörler" },
  { key: "quarantine", label: "Karantina", icon: "box" },
];

const ACTION_LABEL = {
  reveal: "Finder'da Göster", trash: "Çöp Sepeti'ne Taşı", quarantine: "Karantinaya Al",
  disable_agent: "Devre Dışı Bırak", clean_trash: "Çöp Sepeti'ni Boşalt", brew_upgrade: "Güncelle", mas_upgrade: "Güncelle", freshclam: "İmzaları Güncelle", lynis_audit: "Denetimi Çalıştır", ignore: "Yok Say",
};
const CONFIRM = {
  trash: ["Çöp Sepeti'ne taşınsın mı?", "Öğe Çöp Sepeti'ne taşınacak. Gerekirse oradan geri alabilirsiniz."],
  quarantine: ["Karantinaya alınsın mı?", "Dosya ~/.mysecure/quarantine içine taşınıp erişime kapatılacak. Karantina sayfasından geri yükleyebilirsiniz."],
  disable_agent: ["Başlangıç öğesi devre dışı bırakılsın mı?", "Öğe durdurulacak ve plist dosyası Çöp Sepeti'ne taşınacak. Ait olduğu uygulama düzgün çalışmayabilir."],
  clean_trash: ["Çöp Sepeti kalıcı olarak boşaltılsın mı?", "Bu işlem GERİ ALINAMAZ."],
  mas_upgrade: ["App Store'dan güncellensin mi?", "mas ile güncellenir. macOS yönetici şifrenizi kendi penceresinde soracak; MySecure şifreyi görmez. Uygulama açıksa kapatılabilir."],
  brew_upgrade: ["Homebrew ile güncellensin mi?", "Güncelleme arka planda çalışır; açık olan uygulamayı kapatmanız gerekebilir. Bazı paketler yönetici şifresi isteyebilir; o zaman Terminal'de kendiniz çalıştırın."],
};

let state = { report: null, running: false, history: [], quarantine: [] };
let page = "overview";
const ui = { showInfo: {}, filter: "", open: new Set(), selected: new Set() };

/* ---------------- API ---------------- */
async function api(path, body) {
  const r = await fetch(path, {
    method: body ? "POST" : "GET",
    headers: { "X-Token": TOKEN, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

function toast(msg, kind = "ok") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function confirmBox(title, body, okLabel = "Onayla") {
  return new Promise((res) => {
    $("#modal-title").textContent = title;
    $("#modal-body").textContent = body;
    $("#modal-ok").textContent = okLabel;
    $("#modal").classList.remove("hidden");
    const done = (v) => { $("#modal").classList.add("hidden"); $("#modal-ok").onclick = $("#modal-cancel").onclick = null; res(v); };
    $("#modal-ok").onclick = () => done(true);
    $("#modal-cancel").onclick = () => done(false);
  });
}

/* ---------------- Helpers ---------------- */
const human = (n) => {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i < 2 ? 0 : 1)} ${u[i]}`;
};
// "%5" in Turkish, "5%" in English
const PCT = (v) => (window.LANG === "en" ? `${v}%` : `%${v}`);
const LOCALE = window.LANG === "en" ? "en-US" : "tr-TR";
const fmtDate = (s) => new Date(s).toLocaleString(LOCALE, { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
const findings = (mod) => (state.report?.findings || []).filter((f) => !mod || f.module === mod);
const counts = (list) => Object.fromEntries(SEV.map((s) => [s, list.filter((f) => f.severity === s).length]));
const issues = (list) => list.filter((f) => f.severity !== "info");

function scoreMeta(score) {
  if (score >= 90) return ["Mükemmel", "Ciddi bir sorun görünmüyor.", "#34d399"];
  if (score >= 75) return ["İyi", "Birkaç küçük konu gözden geçirilmeli.", "#22d3ee"];
  if (score >= 55) return ["Dikkat", "İncelenmesi gereken bulgular var.", "#facc15"];
  return ["Risk altında", "Hemen ilgilenilmesi gereken bulgular var.", "#f43f5e"];
}

/* ---------------- Nav ---------------- */
function renderNav() {
  const html = PAGES.map((p) => {
    if (p.group) return `<div class="nav-label">${p.group}</div>`;
    let badge = "";
    const SCAN_MODULES = ["malware", "persistence", "processes", "browser", "security", "junk", "updates"];
    if (p.key === "protection" && pc.data) {
      const w = pc.data.tools.filter((t) => t.state === "warn").length;
      badge = `<span class="badge ${w ? "medium" : "ok"}">${w || "✓"}</span>`;
    }
    if (p.key === "stealth" && st.data) {
      const hi = st.data.findings.filter((f) => f.level >= 4).length;
      badge = hi ? `<span class="badge high">${hi}</span>` : "";
    }
    if (state.report && SCAN_MODULES.includes(p.key)) {
      const l = findings(p.key);
      if (p.key === "junk") {
        const n = l.filter((f) => f.severity !== "info").length;
        badge = n ? `<span class="badge">${n}</span>` : "";
      } else {
        const c = counts(l);
        const n = c.critical + c.high + c.medium + c.low;
        const cls = c.critical ? "critical" : c.high ? "high" : c.medium ? "medium" : n ? "" : "ok";
        badge = `<span class="badge ${cls}">${n || "✓"}</span>`;
      }
    }
    if (p.key === "live" && live.data) {
      const b = live.data.summary.by_level; const n = b[4] + b[5];
      badge = `<span class="badge ${b[5] ? "critical" : b[4] ? "high" : "ok"}">${n || "✓"}</span>`;
    }
    if (p.key === "review" && state.report) {
      const c = counts(findings().filter((f) => f.module !== "junk"));
      const n = c.critical + c.high + c.medium + c.low;
      badge = `<span class="badge ${c.critical ? "critical" : c.high ? "high" : c.medium ? "medium" : n ? "" : "ok"}">${n || "✓"}</span>`;
    }
    if (p.key === "quarantine" && state.quarantine.length) badge = `<span class="badge">${state.quarantine.length}</span>`;
    return `<button class="nav-item ${page === p.key ? "active" : ""}" data-page="${p.key}">${icon(p.icon)}<span class="grow">${p.label}</span>${badge}</button>`;
  }).join("");
  $("#nav").innerHTML = html;
  $("#nav").querySelectorAll("[data-page]").forEach((b) => (b.onclick = () => go(b.dataset.page)));
  const r = state.report;
  $("#sidebar-foot").innerHTML = r
    ? `Son tarama: ${fmtDate(r.time)}<br>${r.deep ? "Derin" : "Hızlı"} tarama · ${r.findings.length} kayıt${state.ignored ? ` · <a href="#" id="unignore" title="Yok sayılan bulguları geri getir">${state.ignored} yok sayıldı</a>` : ""}`
    : "Henüz tarama yapılmadı";
  const un = $("#unignore");
  if (un) un.onclick = async (ev) => {
    ev.preventDefault();
    const ok = await confirmBox(`${state.ignored} yok sayılan bulgu geri getirilsin mi?`,
      "Yok saydığınız bulgular bir sonraki taramada yeniden listelenir ve puana yeniden sayılır.", "Geri getir");
    if (!ok) return;
    try { const res = await api("/api/unignore_all", {}); toast(res.message); refresh(); } catch (e) { toast(e.message, "err"); }
  };
}

function go(p) {
  page = p;
  if (p === "live") startLive(); else stopLive();
  if (p === "stealth") loadStealth();
  if (p === "protection") loadProtection();
  if (p === "overview" || p === "protection") loadFootprint();
  if (p === "apps") loadApps();
  if (p === "maint") loadMaint();
  if (p === "privacy") loadPrivacy();
  if (p === "disk") loadDisk(false);
  ui.selected.clear();
  render();
  $("#view").scrollTop = 0;
}

/* ---------------- Views ---------------- */
function ringSVG(score, color) {
  const r = 86, c = 2 * Math.PI * r, off = c * (1 - score / 100);
  return `<div class="ring"><svg width="200" height="200" viewBox="0 0 200 200">
    <defs><linearGradient id="rg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${color}"/><stop offset="1" stop-color="#8b5cf6"/></linearGradient></defs>
    <circle cx="100" cy="100" r="${r}" stroke="rgba(148,163,184,.12)" stroke-width="14" fill="none"/>
    <circle cx="100" cy="100" r="${r}" stroke="url(#rg)" stroke-width="14" fill="none" stroke-linecap="round"
      stroke-dasharray="${c}" stroke-dashoffset="${c}" style="transition:stroke-dashoffset 1.2s cubic-bezier(.2,.8,.2,1)" data-off="${off}"/>
  </svg><div class="ring-val"><div class="ring-num" style="color:${color}">${score}</div><div class="ring-lbl">Sağlık Puanı</div></div></div>`;
}

function historySVG(hist) {
  if (hist.length < 2) return `<div class="subtitle" style="margin:auto">Puan geçmişi birkaç taramadan sonra burada görünecek.</div>`;
  const W = 600, H = 110, P = 8;
  const pts = hist.map((h, i) => [P + (i * (W - 2 * P)) / (hist.length - 1), H - P - (h.score / 100) * (H - 2 * P)]);
  const line = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join("");
  const area = `${line}L${pts.at(-1)[0]},${H}L${pts[0][0]},${H}Z`;
  return `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
    <defs><linearGradient id="hg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#22d3ee" stop-opacity=".35"/><stop offset="1" stop-color="#22d3ee" stop-opacity="0"/></linearGradient></defs>
    <path d="${area}" fill="url(#hg)"/><path d="${line}" fill="none" stroke="#22d3ee" stroke-width="2.5" vector-effect="non-scaling-stroke"/>
    ${pts.map((p, i) => `<circle cx="${p[0]}" cy="${p[1]}" r="3.5" fill="#0a0e16" stroke="#22d3ee" stroke-width="2" vector-effect="non-scaling-stroke"><title>${fmtDate(hist[i].time)}: ${hist[i].score}</title></circle>`).join("")}
  </svg>`;
}

function viewWelcome() {
  return `<div class="card welcome">
    <svg class="shield" viewBox="0 0 24 24" fill="none"><path d="M12 2.5 4 5.6v6.1c0 4.9 3.4 8.6 8 9.8 4.6-1.2 8-4.9 8-9.8V5.6L12 2.5Z" fill="url(#lg)"/><path d="m8.5 12 2.4 2.4 4.6-4.8" stroke="#0b0f17" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
    <h2>Mac'inizin sağlık kontrolüne hazır mısınız?</h2>
    <p>MySecure; zararlı yazılımları (Apple XProtect, ClamAV ve diğer katmanlar), şüpheli başlangıç öğelerini, imzasız işlemleri, riskli tarayıcı uzantılarını, sistem güvenlik ayarlarını ve gereksiz dosyaları tarar. Hiçbir şey sizin onayınız olmadan silinmez.</p>
    <button class="btn primary" id="btn-first">${icon("eye", 16)} İlk taramayı başlat</button>
  </div>`;
}

function viewOverview() {
  const r = state.report;
  if (!r) return viewWelcome();
  const nonJunk = r.findings.filter((f) => f.module !== "junk");
  const c = counts(nonJunk);
  const [st, desc, color] = scoreMeta(r.score);
  const disk = r.disk;
  const top = issues(nonJunk).sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity)).slice(0, 6);

  const mods = PAGES.filter((p) => p.desc && ["malware", "persistence", "processes", "browser", "security", "junk", "updates"].includes(p.key)).map((p) => {
    const l = findings(p.key);
    const cc = counts(l);
    let pills;
    if (p.key === "junk") {
      const bytes = l.filter((f) => f.severity !== "info").reduce((a, f) => a + (f.size || 0), 0);
      pills = `<span class="badge">${human(bytes)} temizlenebilir</span>`;
    } else {
      pills = SEV.slice(0, 4).filter((s) => cc[s]).map((s) => `<span class="badge ${s === "low" ? "" : s}">${cc[s]} ${SEV_TR[s].toLowerCase()}</span>`).join("") || `<span class="badge ok">Temiz</span>`;
    }
    return `<div class="card mod" data-go="${p.key}">
      <div class="mod-ic" style="background:${p.color}1f;color:${p.color}">${icon(p.icon, 22)}</div>
      <div><div class="mod-t">${p.label}</div><div class="mod-s">${p.desc}</div><div class="pills">${pills}</div></div>
    </div>`;
  }).join("");

  return `
  <div class="hero">
    <div class="card score-card">${ringSVG(r.score, color)}
      <div class="score-status" style="color:${color}">${st}</div><div class="score-desc">${desc}</div></div>
    <div class="hero-right">
      <div class="stats">
        <div class="card stat clickable" style="--c:#f43f5e" data-review="hi"><div class="k">Kritik / Yüksek</div><div class="v">${c.critical + c.high}</div><div class="s">${c.critical} kritik, ${c.high} yüksek</div></div>
        <div class="card stat clickable" style="--c:#facc15" data-review="mid"><div class="k">Gözden geçir</div><div class="v">${c.medium + c.low}</div><div class="s">${c.medium} orta, ${c.low} düşük</div></div>
        <div class="card stat clickable" style="--c:#22d3ee" data-go="junk"><div class="k">Temizlenebilir alan</div><div class="v">${human(r.junk_bytes)}</div><div class="s">önbellek, günlük, yükleyici</div></div>
        <div class="card stat clickable" style="--c:#8b5cf6" data-go="disk"><div class="k">Boş disk</div><div class="v">${disk ? human(disk.free) : "—"}</div><div class="s">${disk ? `toplam ${human(disk.total)} · %${Math.round((disk.free / disk.total) * 100)} boş` : ""}</div></div>
      </div>
      <div class="card history"><h3>Puan geçmişi</h3>${historySVG(state.history)}</div>
    </div>
  </div>
  ${footprintHTML()}
  <div class="modules">${mods}</div>
  <div class="section-h">Öncelikli bulgular</div>
  ${top.length ? `<div class="list">${top.map(itemHTML).join("")}</div>`
    : `<div class="card empty"><div class="big">🛡️</div><h3>Her şey yolunda</h3><div>Önemli bir bulgu yok.</div></div>`}`;
}

/* ---------------- Uygulama simgeleri (her sayfada ortak) ----------------
 * appIc(key, req) önce boş bir yer tutucu çizer, motordan simgeyi toplu ister ve gelince yerine koyar.
 * Motorun cevabı: PNG (simge bulundu), null (uygulamaya ait ama simgesi yok → varsayılan simge),
 * "" (uygulamayla ilgisi yok → hiçbir şey gösterilmez). Sonuçlar oturum boyunca saklanır. */
const ICONS = new Map();
const ICON_REQ = new Map();
const ICON_INFLIGHT = new Set();
let iconTimer = null;
// Uygulama simgesi olmayan kayıtlar için türünü anlatan kendi simgelerimiz: [çizim, açıklama, renk]
const FILE_PATH = '<path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8Z"/><path d="M14 3v5h5"/>';
const GLYPHS = {
  app: ['<rect x="4" y="4" width="16" height="16" rx="4"/><path d="M10 9.5a2 2 0 1 1 2.8 1.8c-.5.3-.8.7-.8 1.2v.5M12 16h.01"/>', "Uygulama simgesi bulunamadı", "#94a3b8"],
  gone: ['<rect x="4" y="4" width="16" height="16" rx="4"/><path d="m9.5 9.5 5 5M14.5 9.5l-5 5"/>', "Uygulama artık yüklü değil", "#94a3b8"],
  cli: ['<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M12.5 15h4.5"/>', "Komut satırı aracı", "#34d399"],
  sys: ['<circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1"/>', "macOS sistem bileşeni", "#a5b4fc"],
  file: [FILE_PATH, "Dosya", "#60a5fa"],
  missing: [FILE_PATH + '<path d="m9.5 12.5 5 5M14.5 12.5l-5 5"/>', "Dosya bulunamadı (silinmiş)", "#f87171"],
  folder: ['<path d="M3 6.5a1.5 1.5 0 0 1 1.5-1.5H9l2 2h8.5A1.5 1.5 0 0 1 21 8.5v9a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5Z"/>', "Klasör", "#22d3ee"],
  archive: [FILE_PATH + '<path d="M10 7h1M10 10h1M10 13h1M9.5 16h2.5v2.5H9.5z"/>', "Arşiv", "#c084fc"],
  disk: ['<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>', "Disk görüntüsü / yükleyici", "#c084fc"],
  media: ['<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m10 9 5 3-5 3Z"/>', "Video / ses dosyası", "#f472b6"],
  pkg: ['<path d="M3 7.5 12 3l9 4.5v9L12 21l-9-4.5v-9Z"/><path d="M3 7.5 12 12l9-4.5M12 12v9"/>', "Homebrew paketi (komut satırı aracı)", "#fbbf24"],
  net: ['<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/>', "Ağ servisi", "#22d3ee"],
  setting: ['<path d="M12 3 5 6v5c0 4.5 3 8 7 9.5 4-1.5 7-5 7-9.5V6l-7-3Z"/>', "Sistem ayarı", "#34d399"],
};
function glyphIc(kind, cls = "") {
  const [svg, title, color] = GLYPHS[kind] || GLYPHS.file;
  return `<span class="app-ic glyph ${kind === "app" || kind === "gone" ? "noicon" : ""} ${cls}" style="--gc:${color}" title="${title}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${svg}</svg></span>`;
}
function iconHTML(v, cls = "") {
  if (v === null) return glyphIc("app", cls);
  if (!v) return "";
  if (v.startsWith("k:")) return glyphIc(v.slice(2), cls);
  return `<img class="app-ic ${cls}" src="${v}" alt="" draggable="false">`;
}
function appIc(key, req, cls = "") {
  if (ICONS.has(key)) return iconHTML(ICONS.get(key), cls);
  if (!ICON_INFLIGHT.has(key)) {
    ICON_REQ.set(key, { key, ...req });
    clearTimeout(iconTimer); iconTimer = setTimeout(fetchIcons, 20);
  }
  return `<span class="app-ic pending ${cls}" data-ik="${esc(key)}"></span>`;
}
async function fetchIcons() {
  const items = [...ICON_REQ.values()]; ICON_REQ.clear();
  items.forEach((it) => ICON_INFLIGHT.add(it.key));
  for (let i = 0; i < items.length; i += 60) {
    const chunk = items.slice(i, i + 60);
    let r = null;
    try { r = await api("/api/icons", { items: chunk }); } catch { /* simgeler isteğe bağlı */ }
    for (const it of chunk) {
      ICON_INFLIGHT.delete(it.key);
      if (!r) continue;
      const v = it.key in r.icons ? r.icons[it.key] : "";
      ICONS.set(it.key, v);
      document.querySelectorAll(`[data-ik="${CSS.escape(it.key)}"]`).forEach((el) => {
        const cls = [...el.classList].filter((c) => c !== "app-ic" && c !== "pending").join(" ");
        el.outerHTML = iconHTML(v, cls);
      });
    }
  }
}
function findingIcon(f) {
  const m = f.module, t = f.title || "", path = f.path || "";
  if (/^brew:(formula|all):/.test(path)) return glyphIc("pkg", "sm");
  if (m === "junk" && /^Kaldırılmış uygulama kalıntısı/.test(t)) return glyphIc("gone", "sm");
  if (m === "security") {
    const n = t.match(/^(.+?) etkin$/);
    return n ? appIc("t:" + n[1], { name: n[1], fallback: "cli" }, "sm") : glyphIc("setting", "sm");
  }
  if (!path) {
    if (m === "processes") return glyphIc("net", "sm");
    if (m === "updates") return appIc("f:" + f.id, { title: t, fallback: "sys" }, "sm");
    return glyphIc("setting", "sm");
  }
  const n = t.match(/^(?:Önbellek|Uygulama içi önbellek|Günlük dosyaları): (.+)$/);
  return appIc("f:" + f.id, { path, title: t, name: n ? n[1] : "" }, "sm");
}

const UPD_ACTS = ["brew_upgrade", "mas_upgrade"];
const isUpd = (f) => f.actions.some((a) => UPD_ACTS.includes(a));
const UPD_STATUS = {
  queued: ["Sırada", ""], running: ["Güncelleniyor…", "run"], ok: ["✓ Güncellendi", "ok"], fail: ["Başarısız", "fail"],
};
const SRC_NAME = {
  xprotect: "Apple XProtect", xpr: "XProtect Remediator", clamav: "ClamAV", forge: "YARA-Forge", gatekeeper: "Gatekeeper",
  tcc: "Gizlilik izinleri", extensions: "Sistem uzantıları", quarantine: "İndirme geçmişi",
};
let METHOD = null, methodLoading = false, forgePolling = false;
async function loadMethod() {
  if (methodLoading) return;
  methodLoading = true;
  try { METHOD = await api("/api/method"); } catch (e) { METHOD = { layers: [], error: e.message }; }
  methodLoading = false;
  if (page === "malware") render();
  if (METHOD.forge_running) forgePoll();
}
async function forgePoll() {
  if (forgePolling) return;
  forgePolling = true;
  while (true) {
    await new Promise((r) => setTimeout(r, 1500));
    let m; try { m = await api("/api/method"); } catch { break; }
    $("#task-msg").textContent = (await api("/api/state").catch(() => ({}))).task || "";
    if (!m.forge_running) { METHOD = m; break; }
  }
  forgePolling = false;
  if (page === "malware") render();
}
function methodHTML() {
  if (!METHOD) { loadMethod(); return `<div class="card method"><div class="subtitle">Tarama katmanları yükleniyor…</div></div>`; }
  const st = (state.report?.findings || []).find((f) => f.module === "malware" && / dosya kontrol edildi$/.test(f.title));
  const rows = METHOD.layers.map((l) => `<div class="m-row">
      <span class="m-dot ${l.ok ? "ok" : ""}"></span>
      <div class="m-main"><div class="m-name">${esc(l.name)} <span class="m-by">· ${esc(l.by)} · ${esc(l.license)}</span></div>
        <div class="m-txt"><b>Bulur:</b> ${esc(l.finds)}</div>
        <div class="m-txt m-miss"><b>Sınırı:</b> ${esc(l.misses)}</div></div>
      <div class="m-ver">${l.version ? esc(l.version) : l.ok ? "Etkin" : l.installable ? "Kurulu değil" : "Bulunamadı"}
        ${l.installable ? (METHOD.forge_running ? `<div><span class="spin"></span></div>`
          : l.installed ? `<div class="m-acts"><button class="btn sm" data-forge="get">Güncelle</button><button class="btn sm" data-forge="rm">Kaldır</button></div>`
          : `<div class="m-acts"><button class="btn sm primary" data-forge="get">İndir</button></div>`) : ""}</div>
    </div>`).join("");
  return `<details class="card method" ${ui.methodOpen ? "open" : ""}>
    <summary><b>Nasıl tarıyoruz?</b> <span class="subtitle">${METHOD.layers.filter((l) => l.ok).length} katman etkin${st ? " · " + esc(st.title) : ""} · her bulgunun yanında onu bulan katman yazar</span></summary>
    <div class="m-list">${rows}</div>
    <div class="subtitle m-foot">Hiçbir antivirüs her şeyi bulamaz; bu yüzden birbirinden bağımsız kaynakları birlikte kullanıyoruz. MySecure dosyalarınızı hiçbir yere göndermez; tüm taramalar bu Mac'te yapılır.</div>
  </details>`;
}
async function forgeAction(kind) {
  if (kind === "rm") {
    try { const r = await api("/api/forge", { remove: true }); toast(r.message); METHOD = null; render(); } catch (e) { toast(e.message, "err"); }
    return;
  }
  const ok = await confirmBox("YARA-Forge kuralları indirilsin mi?",
    "Dosya: yara-forge-rules-core.zip (~2 MB)\nKaynak: github.com/YARAHQ/yara-forge (resmi sürüm sayfası)\n\n" +
    "Kurallar ~/.mysecure/rules klasörüne kaydedilir ve bu Mac'te derlenir. Lisansı açık kaynak olmayan Elastic kuralları ayıklanır.\n" +
    "Kurallar desen aradığı için bazen yanlış alarm verebilir; bulgular 'şüpheli' olarak gösterilir.", "İndir");
  if (!ok) return;
  try { const r = await api("/api/forge", {}); toast(r.message); METHOD.forge_running = true; render(); forgePoll(); } catch (e) { toast(e.message, "err"); }
}

const INVEST = {};  // bulgu id -> {loading} | sonuç
const INV_MODS = ["malware", "persistence", "processes", "browser", "security"];
const canInvestigate = (f) => f.severity !== "info" && f.path && INV_MODS.includes(f.module) && !/^(brew|mas):/.test(f.path);
const INV_ICON = { ok: "✓", warn: "!", bad: "✕", info: "i" };
function investHTML(f) {
  const r = INVEST[f.id];
  if (!r) return "";
  if (r.loading) return `<div class="inv"><span class="spin"></span> Ayrıntılı inceleniyor: imza, kaynak, yeniden tarama… (birkaç saniye sürebilir)</div>`;
  if (r.error) return `<div class="inv inv-err">${esc(r.error)}</div>`;
  return `<div class="inv">
    <div class="inv-verdict v-${r.verdict}">${esc(r.verdict_text)}</div>
    <div class="inv-why"><b>Neden işaretlendi?</b> ${esc(r.why)}${r.reason ? `<div class="inv-reason">${esc(r.reason)}</div>` : ""}</div>
    ${r.checks.length ? `<div class="inv-checks">${r.checks.map(([st, label, txt]) => `<div class="inv-c c-${st}"><span class="inv-i">${INV_ICON[st]}</span><div><b>${esc(label)}</b><div class="inv-t">${esc(txt)}</div></div></div>`).join("")}</div>` : ""}
    ${r.summary ? `<div class="inv-sum">${esc(r.summary)}</div>` : ""}
    <div class="inv-foot">Bu inceleme tamamen bu Mac'te yapıldı; hiçbir dosya bir yere gönderilmedi.${r.seconds ? ` · ${r.seconds} sn` : ""} <span style="display:flex;gap:6px">${r.verdict !== "risk" ? `<button class="btn sm" data-act="ignore" data-fid="${f.id}">Yok say</button>` : ""}<button class="btn sm" data-inv="${f.id}">Yeniden incele</button></span></div>
  </div>`;
}
async function runInvestigate(fid) {
  INVEST[fid] = { loading: true };
  ui.open.add(fid);
  render();
  try { INVEST[fid] = await api("/api/investigate", { id: fid }); }
  catch (e) { INVEST[fid] = { error: e.message }; }
  render();
}

function itemHTML(f, selectable = false) {
  const open = ui.open.has(f.id);
  const us = f.module === "updates" ? state.updates?.items?.[f.id] : null;
  const uerr = us === "fail" ? state.updates.errors[f.id] : "";
  const sub = uerr || (f.module === "updates" && f.detail ? f.detail.split("\n")[0]
    : f.path ? f.path.replace(/^\/Users\/[^/]+/, "~") : (f.detail || "").split("\n")[0]);
  const busy = us === "queued" || us === "running";
  const acts = [...f.actions, ...(f.severity !== "info" ? ["ignore"] : [])].filter((a) => !(busy && UPD_ACTS.includes(a)));
  return `<div class="card item ${open ? "open" : ""}" data-id="${f.id}">
    <div class="item-h">
      ${selectable ? `<input type="checkbox" data-sel="${f.id}" ${ui.selected.has(f.id) ? "checked" : ""}>` : ""}
      <span class="sev-dot sev-${f.severity}"></span>
      ${findingIcon(f)}
      <div class="item-t"><div class="item-title">${esc(f.title)}</div><div class="item-sub ${uerr ? "err" : ""}">${esc(sub)}</div></div>
      ${us ? `<span class="ustat ${UPD_STATUS[us][1]}">${us === "running" ? '<span class="spin"></span>' : ""}${UPD_STATUS[us][0]}</span>` : ""}
      ${f.size ? `<span class="size">${human(f.size)}</span>` : ""}
      ${f.source && SRC_NAME[f.source] ? `<span class="src-tag" title="Bu bulguyu bulan tarama katmanı">${SRC_NAME[f.source]}</span>` : ""}
      <span class="sev-tag tag-${f.severity}">${SEV_TR[f.severity]}</span>
      <span class="chev">${icon("chev", 16)}</span>
    </div>
    <div class="item-b">
      ${f.detail ? `<pre class="detail">${esc(f.detail)}</pre>` : ""}
      ${f.advice ? `<div class="advice">💡 <span>${esc(f.advice)}</span></div>` : ""}
      <div class="acts">${canInvestigate(f) && !INVEST[f.id] ? `<button class="btn sm primary" data-inv="${f.id}">Gerçekten risk var mı? İncele</button>` : ""}${acts.map((a) => `<button class="btn sm ${["trash", "quarantine", "disable_agent", "clean_trash"].includes(a) ? "danger" : ""}" data-act="${a}" data-fid="${f.id}">${ACTION_LABEL[a] || a}</button>`).join("")}</div>
      ${investHTML(f)}
    </div>
  </div>`;
}

function viewModule(key) {
  if (!state.report) return viewWelcome();
  const p = PAGES.find((x) => x.key === key);
  let list = findings(key);
  const showInfo = ui.showInfo[key] ?? (key === "browser" || key === "junk");
  const infoCount = list.filter((f) => f.severity === "info").length;
  if (!showInfo) list = list.filter((f) => f.severity !== "info");
  if (ui.filter) {
    const q = ui.filter.toLowerCase();
    list = list.filter((f) => (f.title + " " + f.detail + " " + (f.path || "")).toLowerCase().includes(q));
  }
  list.sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || (b.size || 0) - (a.size || 0));

  const toolbar = `<div class="toolbar">
    <input class="search" id="search" placeholder="Bulgularda ara…" value="${esc(ui.filter)}">
    ${infoCount ? `<button class="chip ${showInfo ? "on" : ""}" id="toggle-info">Bilgi kayıtlarını göster (${infoCount})</button>` : ""}
    <span class="spacer"></span>
    ${key === "malware" && METHOD && !METHOD.layers.find((l) => l.id === "forge")?.installed && !METHOD.forge_running ? `<button class="btn sm" data-forge="get">YARA-Forge kurallarını indir</button>` : ""}
    ${key === "malware" ? `<button class="btn sm" id="btn-fresh">ClamAV imzalarını güncelle</button>` : ""}
  </div>`;

  let head = "";
  if (key === "junk") {
    const cleanable = list.filter((f) => f.actions.includes("trash") && f.severity !== "info");
    const total = findings("junk").filter((f) => f.severity !== "info").reduce((a, f) => a + (f.size || 0), 0);
    const selBytes = [...ui.selected].map((id) => findings("junk").find((f) => f.id === id)).filter(Boolean).reduce((a, f) => a + (f.size || 0), 0);
    const d = state.report.disk;
    head = `<div class="card junk-hero">
      <div><div class="subtitle">Temizlenebilir alan</div><div class="junk-num">${human(total)}</div></div>
      <div style="flex:1">${d ? `<div class="subtitle">Disk: ${human(d.total - d.free)} kullanılıyor · ${human(d.free)} boş</div>
        <div class="diskbar"><div style="width:${((d.total - d.free - total) / d.total) * 100}%;background:#475569"></div><div style="width:${(total / d.total) * 100}%;background:linear-gradient(90deg,#22d3ee,#8b5cf6)"></div></div>` : ""}</div>
      <div style="display:flex;gap:8px;flex-direction:column;align-items:flex-end">
        <button class="btn sm" id="sel-all">${cleanable.length && cleanable.every((f) => ui.selected.has(f.id)) ? "Seçimi kaldır" : "Tümünü seç"}</button>
        <button class="btn primary" id="clean-sel" ${ui.selected.size ? "" : "disabled"}>Seçilenleri temizle${ui.selected.size ? ` (${human(selBytes)})` : ""}</button>
      </div>
    </div>`;
  }

  if (key === "malware") head = methodHTML();

  if (key === "updates") {
    const up = state.updates || { running: false };
    const can = findings("updates").filter(isUpd);
    const sel = can.filter((f) => ui.selected.has(f.id));
    const hasStore = can.some((f) => f.actions.includes("mas_upgrade"));
    head = `<div class="card junk-hero">
      <div><div class="subtitle">Güncellenebilir</div><div class="junk-num">${can.length}</div></div>
      <div style="flex:1" class="subtitle">${up.running ? `<span class="spin"></span> ${esc(state.task || "Güncelleniyor…")}`
        : `Homebrew paketleri sırayla güncellenir.${hasStore ? " App Store uygulamaları için macOS yönetici şifrenizi kendi penceresinde sorar; MySecure şifreyi görmez." : ""} macOS güncellemeleri yeniden başlatma gerektirdiği için Sistem Ayarları'ndan yapılır.`}</div>
      <div style="display:flex;gap:8px;flex-direction:column;align-items:flex-end">
        <button class="btn sm" id="usel-all" ${up.running || !can.length ? "disabled" : ""}>${can.length && can.every((f) => ui.selected.has(f.id)) ? "Seçimi kaldır" : "Tümünü seç"}</button>
        <div style="display:flex;gap:8px">
          <button class="btn" id="upd-sel" ${!sel.length || up.running ? "disabled" : ""}>Seçilenleri güncelle${sel.length ? ` (${sel.length})` : ""}</button>
          <button class="btn primary" id="upd-all" ${!can.length || up.running ? "disabled" : ""}>Tümünü güncelle (${can.length})</button>
        </div>
      </div>
    </div>`;
  }

  if (!list.length) {
    return head + toolbar + `<div class="card empty"><div class="big">✨</div><h3>Burada sorun yok</h3><div>${p.desc}</div></div>`;
  }
  let body = "";
  for (const s of SEV) {
    const g = list.filter((f) => f.severity === s);
    if (!g.length) continue;
    body += `<div class="group-h"><span class="sev-dot sev-${s}"></span>${SEV_TR[s]} · ${g.length}</div><div class="list">${g.map((f) => itemHTML(f, (key === "junk" && f.actions.includes("trash")) || (key === "updates" && isUpd(f) && !state.updates?.running))).join("")}</div>`;
  }
  return head + toolbar + body;
}

const REVIEW_SEV = { hi: ["critical", "high"], mid: ["medium", "low"], all: ["critical", "high", "medium", "low"] };
function viewReview() {
  if (!state.report) return viewWelcome();
  const sevs = REVIEW_SEV[ui.reviewSev || "all"];
  const base = findings().filter((f) => f.module !== "junk" && f.severity !== "info");
  let list = base.filter((f) => sevs.includes(f.severity));
  if (ui.filter) {
    const q = ui.filter.toLowerCase();
    list = list.filter((f) => (f.title + " " + f.detail + " " + (f.path || "")).toLowerCase().includes(q));
  }
  const c = counts(base);
  const chip = (k, label, n) => `<button class="chip ${(ui.reviewSev || "all") === k ? "on" : ""}" data-rsev="${k}">${label} (${n})</button>`;
  const toolbar = `<div class="toolbar">
    <input class="search" id="search" placeholder="Bulgularda ara…" value="${esc(ui.filter)}">
    ${chip("all", "Tümü", base.length)}${chip("hi", "Kritik / Yüksek", c.critical + c.high)}${chip("mid", "Orta / Düşük", c.medium + c.low)}
    <span class="spacer"></span>
  </div>
  <div class="subtitle review-hint">Dosyayla ilgili bulgularda <b>Gerçekten risk var mı? İncele</b> düğmesi, bulgunun neden çıktığını ve gerçek bir risk olup olmadığını bu Mac'te kontrol eder. Risk görmezseniz yok sayabilirsiniz.</div>`;
  if (!list.length) {
    const msg = ui.reviewSev === "hi" ? "Kritik veya yüksek önemde bulgu yok." : ui.reviewSev === "mid" ? "Gözden geçirilecek orta veya düşük bulgu yok." : "Bulgu yok.";
    return toolbar + `<div class="card empty"><div class="big">🛡️</div><h3>Burada sorun yok</h3><div>${msg}</div></div>`;
  }
  let body = "";
  for (const p of PAGES.filter((x) => x.key && !["overview", "review", "junk"].includes(x.key))) {
    const g = list.filter((f) => f.module === p.key);
    if (!g.length) continue;
    g.sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
    body += `<div class="group-h review-mod" data-go="${p.key}">${p.icon ? icon(p.icon, 15) : ""}${p.label} · ${g.length}<span class="review-go">Sayfaya git ›</span></div><div class="list">${g.map((f) => itemHTML(f)).join("")}</div>`;
  }
  const other = list.filter((f) => !PAGES.some((x) => x.key === f.module));
  if (other.length) body += `<div class="group-h">Diğer · ${other.length}</div><div class="list">${other.map((f) => itemHTML(f)).join("")}</div>`;
  return toolbar + body;
}

function viewQuarantine() {
  const q = state.quarantine;
  if (!q.length) return `<div class="card empty"><div class="big">📦</div><h3>Karantina boş</h3><div>Karantinaya alınan dosyalar burada listelenir ve geri yüklenebilir.</div></div>`;
  return `<div class="list">${q.map((x) => `<div class="card item"><div class="item-h">
    <span class="sev-dot sev-critical"></span>
    <div class="item-t"><div class="item-title">${esc(x.original.split("/").pop())}</div><div class="item-sub">${esc(x.original)} · ${esc(x.time)}</div></div>
    <button class="btn sm" data-restore="${esc(x.stored)}">Geri yükle</button></div></div>`).join("")}</div>`;
}

function render() {
  renderNav();
  const p = PAGES.find((x) => x.key === page);
  $("#page-title").textContent = p.label;
  const r = state.report;
  $("#page-sub").textContent = page === "overview"
    ? (r ? `Son tarama ${fmtDate(r.time)} · ${Object.values(r.timings || {}).reduce((a, b) => a + b, 0).toFixed(0)} sn sürdü` : "Mac'iniz için güvenlik ve bakım raporu")
    : p.desc || "";
  const v = $("#view");
  v.innerHTML = page === "overview" ? viewOverview() : page === "quarantine" ? viewQuarantine() : page === "live" ? viewLive() : page === "stealth" ? viewStealth() : page === "protection" ? viewProtection()
    : page === "review" ? viewReview() : page === "apps" ? viewApps() : page === "maint" ? viewMaint() : page === "privacy" ? viewPrivacy() : page === "disk" ? viewDisk() : viewModule(page);
  bindView();
  requestAnimationFrame(() => document.querySelectorAll("[data-off]").forEach((c) => (c.style.strokeDashoffset = c.dataset.off)));
}

function bindView() {
  const v = $("#view");
  v.querySelectorAll("[data-go]").forEach((e) => (e.onclick = () => go(e.dataset.go)));
  v.querySelectorAll(".item-h").forEach((h) => (h.onclick = (ev) => {
    if (ev.target.closest("button,input")) return;
    const it = h.closest(".item"); const id = it.dataset.id; if (!id) return;
    ui.open.has(id) ? ui.open.delete(id) : ui.open.add(id);
    it.classList.toggle("open");
  }));
  v.querySelectorAll("[data-act]").forEach((b) => (b.onclick = () => doAction(b.dataset.fid, b.dataset.act)));
  v.querySelectorAll("[data-review]").forEach((e) => (e.onclick = () => { ui.reviewSev = e.dataset.review; ui.filter = ""; go("review"); }));
  v.querySelectorAll("[data-rsev]").forEach((e) => (e.onclick = () => { ui.reviewSev = e.dataset.rsev; render(); }));
  v.querySelectorAll("[data-inv]").forEach((b) => (b.onclick = () => runInvestigate(b.dataset.inv)));
  v.querySelectorAll("[data-sel]").forEach((c) => (c.onchange = () => {
    c.checked ? ui.selected.add(c.dataset.sel) : ui.selected.delete(c.dataset.sel); render();
  }));
  v.querySelectorAll("[data-restore]").forEach((b) => (b.onclick = async () => {
    try { const r = await api("/api/restore", { stored: b.dataset.restore }); toast(r.message); refresh(); } catch (e) { toast(e.message, "err"); }
  }));
  const s = $("#search");
  if (s) s.oninput = () => { ui.filter = s.value; const pos = s.selectionStart; render(); const n = $("#search"); n.focus(); n.setSelectionRange(pos, pos); };
  const ti = $("#toggle-info");
  if (ti) ti.onclick = () => { ui.showInfo[page] = !(ui.showInfo[page] ?? (page === "browser" || page === "junk")); render(); };
  const ly = $("#btn-lynis");
  if (ly) ly.onclick = async () => { try { const r = await api("/api/lynis", {}); toast(r.message); } catch (e) { toast(e.message, "err"); } };
  v.querySelectorAll("[data-forge]").forEach((b) => (b.onclick = (ev) => { ev.preventDefault(); forgeAction(b.dataset.forge); }));
  const md = v.querySelector("details.method");
  if (md) md.ontoggle = () => (ui.methodOpen = md.open);
  const fr = $("#btn-fresh");
  if (fr) fr.onclick = async () => { try { const r = await api("/api/freshclam", {}); toast(r.message); } catch (e) { toast(e.message, "err"); } };
  const sa = $("#sel-all");
  if (sa) sa.onclick = () => {
    const ids = findings("junk").filter((f) => f.actions.includes("trash") && f.severity !== "info").map((f) => f.id);
    const all = ids.every((i) => ui.selected.has(i));
    ids.forEach((i) => (all ? ui.selected.delete(i) : ui.selected.add(i)));
    render();
  };
  bindLive();
  bindStealth();
  bindProtection();
  bindApps(); bindMaint(); bindPrivacy(); bindDisk(); bindFootprint();
  const bf = $("#btn-first");
  if (bf) bf.onclick = () => startScan(false);
  const cs = $("#clean-sel");
  if (cs) cs.onclick = cleanSelected;
  const us = $("#usel-all");
  if (us) us.onclick = () => {
    const ids = findings("updates").filter(isUpd).map((f) => f.id);
    const all = ids.every((i) => ui.selected.has(i));
    ids.forEach((i) => (all ? ui.selected.delete(i) : ui.selected.add(i)));
    render();
  };
  const ub = $("#upd-sel");
  if (ub) ub.onclick = () => runUpdates(findings("updates").filter((f) => isUpd(f) && ui.selected.has(f.id)));
  const ua = $("#upd-all");
  if (ua) ua.onclick = () => runUpdates(findings("updates").filter(isUpd));
}

/* ---------------- Canlı işlemler ---------------- */
const LV = {
  1: ["Güvenli", "#34d399", "Apple sistem işlemi"],
  2: ["Düşük", "#60a5fa", "İmzalı, tanınan geliştirici"],
  3: ["Dikkat", "#facc15", "Küçük işaretler var"],
  4: ["Şüpheli", "#fb923c", "Ciddi işaretler var"],
  5: ["Tehlikeli", "#f43f5e", "Hemen inceleyin"],
};
const live = { data: null, timer: null, levels: new Set([2, 3, 4, 5]), sort: "level", auto: true, q: "", busy: false };

async function loadLive() {
  if (live.busy) return; live.busy = true;
  try { live.data = await api("/api/processes"); if (page === "live") render(); else renderNav(); }
  catch (e) { toast(e.message, "err"); }
  live.busy = false;
}
function startLive() {
  stopLive();
  if (!live.data) loadLive();
  live.timer = setInterval(() => { if (live.auto && !document.hidden && !$(".modal:not(.hidden)")) loadLive(); }, 5000);
}
function stopLive() { if (live.timer) clearInterval(live.timer); live.timer = null; }

function lvBadge(l) {
  const [n, c] = LV[l];
  return `<span class="lv" style="--c:${c}"><b>${l}</b>${n}</span>`;
}

function viewLive() {
  const d = live.data;
  if (!d) return `<div class="card empty"><div class="big">⏳</div><h3>İşlemler analiz ediliyor…</h3><div>İlk analiz birkaç saniye sürebilir.</div></div>`;
  const s = d.summary;
  const memPct = s.mem_total ? Math.min(100, Math.round((s.rss_total / s.mem_total) * 100)) : 0;
  const loadRatio = s.load / s.ncpu;
  const loadColor = loadRatio > 3 ? "#f43f5e" : loadRatio > 1.2 ? "#facc15" : "#34d399";
  let list = d.processes.filter((p) => live.levels.has(p.level));
  if (live.q) { const q = live.q.toLowerCase(); list = list.filter((p) => (p.name + p.path + p.signer).toLowerCase().includes(q)); }
  const sorters = { level: (a, b) => b.level - a.level || b.cpu - a.cpu, cpu: (a, b) => b.cpu - a.cpu, ram: (a, b) => b.rss - a.rss };
  list.sort(sorters[live.sort]);

  const chips = [5, 4, 3, 2, 1].map((l) => `<button class="lvchip ${live.levels.has(l) ? "on" : ""}" data-lv="${l}" style="--c:${LV[l][1]}">
      <span class="lvn">${l}</span><span><b>${s.by_level[l]}</b> ${LV[l][0]}</span></button>`).join("");

  const rows = list.slice(0, 300).map((p) => {
    const open = ui.open.has("p:" + p.id);
    const cpuW = Math.min(100, p.cpu);
    return `<div class="card item ${open ? "open" : ""}" data-pid="${esc(p.id)}">
      <div class="item-h prow">
        ${lvBadge(p.level)}
        ${appIc("p:" + p.path, { path: p.path, name: p.name, app: true }, "sm")}
        <div class="item-t"><div class="item-title">${esc(p.name)}${p.count > 1 ? ` <span class="cnt">×${p.count}</span>` : ""}</div>
          <div class="item-sub">${esc(p.reasons[0] || p.signer)}</div></div>
        <div class="meter" title="İşlemci"><div class="mlabel">${PCT(p.cpu.toFixed(1))}</div><div class="mbar"><div style="width:${cpuW}%"></div></div></div>
        <span class="size">${human(p.rss)}</span>
        <span class="chev">${icon("chev", 16)}</span>
      </div>
      <div class="item-b">
        <pre class="detail">Yol: ${esc(p.path)}
İmza: ${esc(p.signer)}
Kullanıcı: ${esc(p.user)} · PID: ${p.pids.slice(0, 12).join(", ")}${p.pids.length > 12 ? "…" : ""} · Çalışma süresi: ${esc(p.etime)}
Ağ: ${p.conns} dış bağlantı${p.ports.length ? ` · dinlenen portlar: ${p.ports.join(", ")}` : ""}</pre>
        ${p.reasons.length ? `<div class="advice"><span>🔎</span><span>${p.reasons.map(esc).join("<br>")}</span></div>` : ""}
        <div class="acts">
          ${p.revealable ? `<button class="btn sm" data-preveal="${esc(p.id)}">Finder'da Göster</button>` : ""}
          ${p.trustable ? `<button class="btn sm" data-ptrust="${esc(p.id)}">✓ Güvenilir İşaretle</button>` : ""}
          ${p.trusted ? `<button class="btn sm" data-puntrust="${esc(p.id)}">Güvenilir işaretini kaldır</button>` : ""}
          ${p.killable ? `<button class="btn sm danger" data-pkill="${esc(p.id)}">İşlemi Kapat</button>` : ""}
        </div>
      </div></div>`;
  }).join("");

  return `
  <div class="live-top">
    <div class="card stat" style="--c:${loadColor}"><div class="k">İşlemci yükü</div><div class="v" style="color:${loadColor}">${s.load.toFixed(1)}</div><div class="s">${s.ncpu} çekirdek · ${loadRatio > 1.2 ? "aşırı yüklü" : "normal"}</div></div>
    <div class="card stat" style="--c:#8b5cf6"><div class="k">Bellek kullanımı</div><div class="v">${PCT(memPct)}</div><div class="s">${human(s.rss_total)} / ${human(s.mem_total)} · swap ${human(s.swap_mb * 1048576)}</div></div>
    <div class="card stat" style="--c:#22d3ee"><div class="k">Çalışan işlem</div><div class="v">${s.total}</div><div class="s">${s.groups} farklı program</div></div>
    <div class="card stat" style="--c:#f43f5e"><div class="k">Şüpheli (4-5)</div><div class="v">${s.by_level[4] + s.by_level[5]}</div><div class="s">${s.by_level[3]} dikkat gerektiren${s.trusted ? ` · ${s.trusted} güvenilir` : ""}</div></div>
  </div>
  <div class="lvchips">${chips}</div>
  <div class="toolbar">
    <input class="search" id="psearch" placeholder="İşlem ara…" value="${esc(live.q)}">
    <span class="subtitle">Sırala:</span>
    ${[["level", "Şüphe"], ["cpu", "İşlemci"], ["ram", "Bellek"]].map(([k, l]) => `<button class="chip ${live.sort === k ? "on" : ""}" data-psort="${k}">${l}</button>`).join("")}
    <span class="spacer"></span>
    <span class="subtitle">${d.time} · ${list.length} kayıt</span>
    <button class="chip ${live.auto ? "on" : ""}" id="pauto">${live.auto ? "● Canlı (5 sn)" : "Duraklatıldı"}</button>
    <button class="btn sm" id="prefresh">Yenile</button>
  </div>
  <div class="list">${rows || `<div class="card empty"><div class="big">✨</div><h3>Bu seviyede işlem yok</h3></div>`}</div>`;
}

function bindLive() {
  if (page !== "live") return;
  const v = $("#view");
  v.querySelectorAll("[data-lv]").forEach((b) => (b.onclick = () => { const l = +b.dataset.lv; live.levels.has(l) ? live.levels.delete(l) : live.levels.add(l); render(); }));
  v.querySelectorAll("[data-psort]").forEach((b) => (b.onclick = () => { live.sort = b.dataset.psort; render(); }));
  v.querySelectorAll("[data-pid] .item-h").forEach((h) => (h.onclick = (ev) => {
    if (ev.target.closest("button")) return;
    const it = h.closest(".item"); const k = "p:" + it.dataset.pid;
    ui.open.has(k) ? ui.open.delete(k) : ui.open.add(k); it.classList.toggle("open");
  }));
  v.querySelectorAll("[data-preveal]").forEach((b) => (b.onclick = () => api("/api/proc_reveal", { id: b.dataset.preveal }).catch((e) => toast(e.message, "err"))));
  v.querySelectorAll("[data-pkill]").forEach((b) => (b.onclick = async () => {
    const p = live.data.processes.find((x) => x.id === b.dataset.pkill);
    const ok = await confirmBox(`${p.name} kapatılsın mı?`, `${p.count} işlem kapatılacak. Kaydedilmemiş verileriniz varsa kaybolabilir.\n\n${p.path}`, "Kapat");
    if (!ok) return;
    try { const r = await api("/api/kill", { id: p.id }); toast(r.message); setTimeout(loadLive, 800); } catch (e) { toast(e.message, "err"); }
  }));
  v.querySelectorAll("[data-ptrust]").forEach((b) => (b.onclick = async () => {
    const p = live.data.processes.find((x) => x.id === b.dataset.ptrust);
    const ok = await confirmBox(`${p.name} güvenilir olarak işaretlensin mi?`,
      `Seviye 1'e (Güvenli) inecek ve varsayılan listede görünmeyecek. Dosyanın parmak izi kaydedilir; dosya ileride değişirse tekrar "Şüpheli" olarak gösterilir.\n\n${p.path}`, "İşaretle");
    if (!ok) return;
    try { const r = await api("/api/trust", { id: p.id }); toast(r.message); loadLive(); } catch (e) { toast(e.message, "err"); }
  }));
  v.querySelectorAll("[data-puntrust]").forEach((b) => (b.onclick = async () => {
    try { const r = await api("/api/untrust", { id: b.dataset.puntrust }); toast(r.message); loadLive(); } catch (e) { toast(e.message, "err"); }
  }));
  const ps = $("#psearch");
  if (ps) ps.oninput = () => { live.q = ps.value; const pos = ps.selectionStart; render(); const n = $("#psearch"); n.focus(); n.setSelectionRange(pos, pos); };
  const pa = $("#pauto"); if (pa) pa.onclick = () => { live.auto = !live.auto; render(); };
  const pr = $("#prefresh"); if (pr) pr.onclick = loadLive;
}

/* ---------------- Koruma Merkezi ---------------- */
const pc = { data: null, ruleFilter: "issues" };
async function loadProtection() {
  try { pc.data = await api("/api/protection"); if (page === "protection") render(); } catch (e) { toast(e.message, "err"); }
}
const TSTATE = { ok: ["Etkin", "#34d399"], warn: ["Dikkat", "#facc15"], missing: ["Kurulu değil", "#64748b"] };

function viewProtection() {
  const d = pc.data;
  if (!d) return `<div class="card empty"><div class="big">⏳</div><h3>Araçlar kontrol ediliyor…</h3></div>`;
  const tiers = ["çekirdek", "önerilen", "isteğe bağlı", "veri koruma", "bakım"];
  const tierTitle = { "çekirdek": "Tarama motorları", "önerilen": "Gerçek zamanlı koruma (önerilen)", "bakım": "Bakım ve temizlik araçları", "isteğe bağlı": "İsteğe bağlı güvenlik araçları", "veri koruma": "Veri koruma: parola, şifreleme, yedekleme" };
  const card = (t) => {
    const [sn, sc] = TSTATE[t.state];
    return `<div class="card tool ${t.state}">
      <div class="tool-h">${appIc("t:" + t.name, { name: t.name, fallback: "cli" }, "sm")}<span class="tdot" style="--c:${sc}"></span><div class="grow"><div class="tool-n">${esc(t.name)} <span class="tool-v">${esc(t.version || "")}</span></div>
        <div class="tool-by">${esc(t.by)} · ${esc(t.license)} · açık kaynak</div></div><span class="tstate" style="--c:${sc}">${sn}</span></div>
      <div class="tool-r">${esc(t.role)}</div>
      ${t.issues.filter((i) => i.level !== "info" || t.state !== "missing").map((i) => `<div class="tissue ${i.level}">${i.level === "info" ? "ℹ️" : "⚠️"} ${esc(i.text)}</div>`).join("")}
      <div class="acts">
        ${!t.installed ? `<button class="btn sm primary" data-copy="${esc(t.install)}">Kurulum komutunu kopyala</button>` : ""}
        ${t.key === "lynis" && t.installed ? `<button class="btn sm primary" id="btn-lynis">Denetimi çalıştır</button>` : ""}
        <a class="btn sm ghost" href="${esc(t.repo)}" target="_blank" rel="noopener">GitHub ↗</a>
      </div></div>`;
  };
  const pickNote = `<div class="subtitle pick-note">Buradaki araçlar şu ölçütlerle seçildi: açık kaynak lisanslı, GitHub'da aktif geliştirilen, toplulukta yaygın kullanılan ve Homebrew ile kurulabilen. Her biri MySecure'un yaptığı işin alternatifi değil, ona yeni bir yetenek ekliyor. MySecure hiçbirini kendiliğinden kurmaz; kurulum komutunu kopyalayıp Terminal'de siz çalıştırırsınız.</div>`;
  const toolsHTML = pickNote + tiers.map((tr) => {
    const ts = d.tools.filter((t) => t.tier === tr);
    return ts.length ? `<div class="section-h" style="margin-top:6px">${tierTitle[tr]}</div><div class="tools">${ts.map(card).join("")}</div>` : "";
  }).join("");

  const ok = d.tools.filter((t) => t.state === "ok").length;
  const warn = d.tools.filter((t) => t.state === "warn").length;
  const miss = d.tools.filter((t) => t.state === "missing" && t.tier === "önerilen").length;

  let rules = d.lulu_rules;
  const rIssues = rules.filter((r) => r.level >= 3 || !r.allow);
  if (pc.ruleFilter === "issues") rules = rIssues;
  else if (pc.ruleFilter === "user") rules = rules.filter((r) => r.type.startsWith("Sizin"));
  const rulesHTML = d.lulu_rules.length ? `
    <div class="card" style="padding:16px 18px;margin-top:18px">
      <div class="toolbar" style="margin:0 0 10px"><div class="section-h" style="margin:0">LuLu kuralları · ${d.lulu_rules.length}</div><span class="spacer"></span>
        ${[["issues", `Dikkat gerektiren (${rIssues.length})`], ["user", "Sizin kararlarınız"], ["all", "Tümü"]].map(([k, l]) => `<button class="chip ${pc.ruleFilter === k ? "on" : ""}" data-rf="${k}">${l}</button>`).join("")}</div>
      ${rules.length ? `<div class="rtable">${rules.map((r) => `<div class="rrow">${lvBadge(r.level)}
        ${appIc("p:" + r.path, { path: r.path, name: r.name, app: true }, "sm")}
        <span class="rall ${r.allow ? "a" : "b"}">${r.allow ? "İzin" : "Engel"}</span>
        <div class="item-t"><div class="item-title">${esc(r.name)}${r.temporary ? ' <span class="cnt">geçici</span>' : ""}</div>
        <div class="item-sub" title="${esc(r.path)}">${esc(r.note ? r.note + " · " : "")}${esc(r.type)} · ${esc(r.endpoint)}</div></div></div>`).join("")}</div>`
        : `<div class="subtitle">Bu filtrede kural yok. ${pc.ruleFilter === "issues" ? "LuLu'daki izinlerinizde dikkat gerektiren bir şey yok ✓" : ""}</div>`}
    </div>` : "";

  const taps = d.keytaps;
  const tapsHTML = `<div class="card" style="padding:16px 18px;margin-top:18px">
    <div class="section-h">Klavyeyi dinleyen programlar <span class="subtitle">· keylogger kontrolü (ReiKey yöntemi)</span></div>
    ${taps.length ? `<div class="rtable">${taps.map((k) => `<div class="rrow">${lvBadge(k.level)}
      ${appIc("p:" + k.path, { path: k.path, name: k.name, app: true }, "sm")}
      <div class="item-t"><div class="item-title">${esc(k.name)}</div><div class="item-sub" title="${esc(k.path)}">${esc(k.note)}${k.modify ? " · tuşları değiştirebilir" : " · yalnızca dinler"}</div></div></div>`).join("")}</div>`
      : `<div class="subtitle">Klavyeyi dinleyen program yok.</div>`}
    <div class="subtitle" style="margin-top:8px">Apple servisleri (Siri, Dikte, Erişilebilirlik) ve klavye/fare yazılımları normaldir. İmzasız bir program burada görünürse tehlikelidir.</div></div>`;

  return `<div class="live-top">
      <div class="card stat" style="--c:#34d399"><div class="k">Etkin araç</div><div class="v">${ok}</div><div class="s">sorunsuz çalışıyor</div></div>
      <div class="card stat" style="--c:#facc15"><div class="k">Dikkat</div><div class="v">${warn}</div><div class="s">ayar veya izin eksik</div></div>
      <div class="card stat" style="--c:#64748b"><div class="k">Önerilen, kurulu değil</div><div class="v">${miss}</div><div class="s">tek komutla kurulabilir</div></div>
      <div class="card stat" style="--c:#8b5cf6"><div class="k">Klavye dinleyicisi</div><div class="v">${taps.filter((k) => k.level >= 2).length}</div><div class="s">Apple dışı · ${taps.filter((k) => k.level >= 4).length} şüpheli</div></div>
    </div>
    <div class="subtitle" style="margin:-4px 0 14px">MySecure bu araçların işini yeniden yapmaz. Hepsini tek yerden izler, kapatılırsa veya ayarları zayıflatılırsa sizi uyarır. <button class="btn sm ghost" id="pcref">Yenile</button></div>
    ${footprintHTML()}${toolsHTML}${rulesHTML}${tapsHTML}`;
}

function bindProtection() {
  if (page !== "protection") return;
  const v = $("#view");
  v.querySelectorAll("[data-copy]").forEach((b) => (b.onclick = async () => {
    try { await navigator.clipboard.writeText(b.dataset.copy); toast("Kopyalandı: Terminal'e yapıştırın"); }
    catch { toast(b.dataset.copy); }
  }));
  v.querySelectorAll("[data-rf]").forEach((b) => (b.onclick = () => { pc.ruleFilter = b.dataset.rf; render(); }));
  const r = $("#pcref"); if (r) r.onclick = () => { pc.data = null; render(); loadProtection(); };
}


/* ---------------- MySecure'un aldığı güç ---------------- */
const fp = { data: null, open: false };
async function loadFootprint() {
  try { fp.data = await api("/api/footprint"); if (page === "overview" || page === "protection") render(); } catch (e) { /* sessiz */ }
}
function footprintHTML() {
  const d = fp.data;
  if (!d) return "";
  const t = d.total;
  const ramPct = d.mem_total ? (t.ram / d.mem_total) * 100 : 0;
  const diskPct = d.disk_total ? (t.disk / d.disk_total) * 100 : 0;
  const dec = window.LANG === "en" ? "." : ",";
  const pct = (x) => (x < 0.1 ? "<0" + dec + "1" : x.toFixed(1).replace(".", dec));
  const rows = d.rows.map((r) => `<tr>
      <td><span class="tdot" style="--c:${r.running ? "#34d399" : "#64748b"}"></span> <b>${esc(r.name)}</b><div class="tool-by">${esc(r.role)}</div></td>
      <td>${r.running ? PCT(pct(r.cpu)) : "—"}</td><td>${r.running ? human(r.ram) : "—"}</td><td>${human(r.disk)}</td>
      <td class="tool-by">${r.running ? `çalışıyor${r.procs > 1 ? ` · ${r.procs} işlem` : ""}` : "şu an kapalı"}</td></tr>`).join("");
  return `<div class="card fp" style="padding:16px 18px;margin:18px 0">
    <div class="toolbar" style="margin:0 0 10px"><div class="section-h" style="margin:0">MySecure ve araçlarının Mac'inizden aldığı güç</div><span class="spacer"></span>
      <button class="btn sm ghost" id="fpref">Yenile</button><button class="btn sm" id="fptog">${fp.open ? "Gizle" : "Ayrıntı"}</button></div>
    <div class="fpsum">
      <div><div class="k">İşlemci</div><div class="v">${PCT(pct(t.cpu))}</div><div class="s">tüm Mac şu an %${pct(d.sys_cpu)}</div></div>
      <div><div class="k">Bellek</div><div class="v">${human(t.ram)}</div><div class="s">toplam belleğin %${pct(ramPct)}'i</div></div>
      <div><div class="k">Disk</div><div class="v">${human(t.disk)}</div><div class="s">diskin %${pct(diskPct)}'i</div></div>
    </div>
    ${fp.open ? `<table class="fptable"><thead><tr><th>Bileşen</th><th>İşlemci</th><th>Bellek</th><th>Disk</th><th>Durum</th></tr></thead><tbody>${rows}</tbody></table>
      <div class="subtitle" style="margin-top:8px">${esc(d.note)}</div>` : ""}
  </div>`;
}
function bindFootprint() {
  const a = $("#fptog"); if (a) a.onclick = () => { fp.open = !fp.open; render(); };
  const r = $("#fpref"); if (r) r.onclick = loadFootprint;
}
/* ---------------- Uygulamalar (kaldırıcı) ---------------- */
const ap = { data: null, q: "", sort: "size", filter: "all", open: null, files: {}, sel: new Set(), timer: null, busy: false };
async function loadApps() {
  try {
    ap.data = await api("/api/apps");
    if (page === "apps") render();
    clearTimeout(ap.timer);
    if (ap.data.sizes_pending && page === "apps") ap.timer = setTimeout(loadApps, 4000);
  } catch (e) { toast(e.message, "err"); }
}
function appIcon(a) { return appIc("a:" + a.path, { path: a.path, app: true }); }
const DAY = 86400;
const idleDays = (a) => (a.last_used ? (Date.now() / 1000 - a.last_used) / DAY : null);
function usedTone(a) {
  const d = idleDays(a);
  return d == null ? "unk" : d < 30 ? "fresh" : d < 180 ? "mid" : "old";
}
const ago = (t) => {
  if (!t) return "bilinmiyor";
  const d = Math.floor((Date.now() / 1000 - t) / 86400);
  return d <= 0 ? "bugün" : d === 1 ? "dün" : d < 60 ? `${d} gün önce` : d < 730 ? `${Math.round(d / 30)} ay önce` : `${Math.round(d / 365)} yıl önce`;
};

function viewApps() {
  const d = ap.data;
  if (!d) return `<div class="card empty"><div class="big">⏳</div><h3>Uygulamalar listeleniyor…</h3></div>`;
  const isUnused = (a) => !a.blocked && idleDays(a) != null && idleDays(a) > 180;
  const FILTERS = [
    ["all", "Tümü", () => true],
    ["unused", "6 aydır kullanılmayan", isUnused],
    ["brew", "Homebrew", (a) => a.source === "Homebrew"],
    ["store", "App Store", (a) => a.source === "App Store"],
    ["other", "Diğer", (a) => a.source === "Diğer" && !a.blocked],
    ["locked", "Korumalı", (a) => !!a.blocked],
  ];
  const fl = FILTERS.find((f) => f[0] === ap.filter) || FILTERS[0];
  let list = d.apps.filter(fl[2]);
  if (ap.q) { const q = ap.q.toLowerCase(); list = list.filter((a) => (a.name + a.bundle_id + a.signer).toLowerCase().includes(q)); }
  const so = { size: (a, b) => (b.size || 0) - (a.size || 0), name: (a, b) => a.name.localeCompare(b.name, LOCALE), last: (a, b) => (a.last_used || 0) - (b.last_used || 0) };
  list.sort(so[ap.sort]);
  const total = d.apps.reduce((a, x) => a + (x.size || 0), 0);
  const unused = d.apps.filter(isUnused);
  const maxSize = Math.max(1, ...d.apps.map((a) => a.size || 0));
  const rows = list.map((a) => {
    const open = ap.open === a.path;
    const fd = ap.files[a.path];
    let body = "";
    if (open) {
      const meta = `<div class="app-meta">
          <div><span>Geliştirici</span><b>${esc(a.signer)}</b></div>
          <div><span>Kaynak</span><b>${esc(a.source)}${a.cask ? ` · ${esc(a.cask)}` : ""}</b></div>
          <div><span>Sürüm</span><b>${esc(a.version || "—")}</b></div>
          <div><span>Son kullanım</span><b>${ago(a.last_used)}</b></div>
        </div>
        <div class="app-path" data-no-i18n>${esc(a.path)}</div>`;
      if (a.blocked) body = meta + `<div class="advice">${icon("lock", 15)} <span>${esc(a.blocked)}</span></div>
          <div class="acts"><button class="btn sm" data-areveal="${esc(a.path)}">Finder'da Göster</button></div>`;
      else if (!fd) body = meta + `<div class="subtitle">İlgili dosyalar aranıyor…</div>`;
      else {
        const selBytes = fd.app_size + fd.files.filter((f) => ap.sel.has(f.path)).reduce((x, f) => x + f.size, 0);
        body = meta + `<div class="afiles-h"><b>İlgili dosyalar</b><span class="subtitle">${fd.files.length ? `${fd.files.length} öğe` : ""}</span></div>
          <div class="afiles">${fd.files.length ? fd.files.map((f) => `<label class="afile"><input type="checkbox" data-afile="${esc(f.path)}" ${ap.sel.has(f.path) ? "checked" : ""}>
            <span class="grow" data-no-i18n>${esc(f.short)}</span><span class="size">${human(f.size)}</span></label>`).join("") : `<div class="subtitle">Kullanıcı klasörünüzde bu uygulamaya ait ek dosya bulunamadı.</div>`}</div>
          ${fd.system.length ? `<div class="advice">ℹ️ <span>Tüm kullanıcılara ait ${fd.system.length} öğe de var (yönetici izni gerektirir, MySecure silmez):<br>${fd.system.map((f) => esc(f.path)).join("<br>")}<br>Bunları da kaldırmak için Pearcleaner'ı kullanabilirsiniz.</span></div>` : ""}
          ${a.cask ? `<div class="subtitle" style="margin-bottom:8px">Homebrew ile kurulmuş (${esc(a.cask)}); kaldırınca Homebrew kaydı da silinir.</div>` : ""}
          <div class="subtitle" style="margin-bottom:10px">Uygulama paketi (${human(fd.app_size)}) ve seçtiğiniz dosyalar Çöp Sepeti'ne taşınır; Çöp Sepeti'ni boşaltana kadar geri alınabilir.</div>
          <div class="acts">
            <button class="btn sm danger" data-uninstall="${esc(a.path)}" ${a.running ? "disabled" : ""}>${a.running ? "Önce uygulamadan çıkın" : `Kaldır (${human(selBytes)})`}</button>
            <button class="btn sm" data-areveal="${esc(a.path)}">Finder'da Göster</button>
          </div>`;
      }
    }
    const pct = a.size ? Math.max(2, Math.round((a.size / maxSize) * 100)) : 0;
    return `<div class="card item app-row ${open ? "open" : ""} ${a.blocked ? "locked" : ""}" data-app="${esc(a.path)}">
      <div class="item-h">
        ${appIcon(a)}
        <div class="item-t"><div class="item-title"><span data-no-i18n>${esc(a.name)}</span> <span class="tool-v" data-no-i18n>${esc(a.version)}</span>${a.running ? ` <span class="badge ok">açık</span>` : ""}${a.blocked ? ` <span class="badge lock">${icon("lock", 11)} korumalı</span>` : ""}</div>
          <div class="item-sub"><span>${esc(a.signer)}</span> · ${esc(a.source)}</div></div>
        <div class="app-used ${usedTone(a)}"><i></i>${ago(a.last_used)}</div>
        <div class="app-size">${a.size == null ? `<span class="size">${a.blocked ? "—" : "…"}</span>` : `<span class="size">${human(a.size)}</span><div class="app-bar"><i style="width:${pct}%"></i></div>`}</div>
        <span class="chev">${icon("chev", 16)}</span>
      </div>
      <div class="item-b">${body}</div></div>`;
  }).join("");
  const count = (f) => d.apps.filter(f[2]).length;
  return `<div class="live-top">
    <div class="card stat" style="--c:#22d3ee"><div class="k">Kurulu uygulama</div><div class="v">${d.apps.length}</div><div class="s">${d.apps.filter((a) => a.source === "Homebrew").length} Homebrew · ${d.apps.filter((a) => a.source === "App Store").length} App Store</div></div>
    <div class="card stat" style="--c:#8b5cf6"><div class="k">Toplam boyut</div><div class="v">${human(total)}</div><div class="s">${d.sizes_pending ? `${d.sizes_pending} uygulama ölçülüyor…` : "uygulama paketleri"}</div></div>
    <div class="card stat clickable" style="--c:#facc15" data-afilter="unused"><div class="k">6 aydır kullanılmayan</div><div class="v">${unused.length}</div><div class="s">${human(unused.reduce((a, x) => a + (x.size || 0), 0))} yer kaplıyor</div></div>
    <div class="card stat" style="--c:#34d399"><div class="k">Şu an açık</div><div class="v">${d.apps.filter((a) => a.running).length}</div><div class="s">${d.apps.filter((a) => a.blocked).length} korumalı uygulama</div></div>
  </div>
  <div class="app-toolbar card">
    <div class="app-search">${icon("search", 15)}<input class="search" id="asearch" placeholder="Uygulama ara…" value="${esc(ap.q)}"></div>
    <span class="spacer"></span>
    <label class="app-sort"><span class="subtitle">Sırala:</span>
      <select id="asort">${[["size", "Boyut"], ["last", "En eski kullanım"], ["name", "Ad"]].map(([k, l]) => `<option value="${k}" ${ap.sort === k ? "selected" : ""}>${l}</option>`).join("")}</select></label>
    <button class="btn sm icon-btn" id="arefresh" title="Yenile">${icon("refresh", 15)}</button>
    <div class="break"></div>
    <div class="seg">${FILTERS.map((f) => `<button class="${ap.filter === f[0] ? "on" : ""}" data-afilter="${f[0]}">${f[1]} <em>${count(f)}</em></button>`).join("")}</div>
  </div>
  <div class="app-head"><span></span><span>Uygulama</span><span>Son kullanım</span><span>Boyut</span><span></span></div>
  <div class="list app-list">${rows || `<div class="card empty"><h3>Eşleşen uygulama yok</h3></div>`}</div>`;
}

function bindApps() {
  if (page !== "apps") return;
  const v = $("#view");
  v.querySelectorAll("[data-app] > .item-h").forEach((h) => (h.onclick = async () => {
    const p = h.closest("[data-app]").dataset.app;
    ap.open = ap.open === p ? null : p;
    render();
    const a = ap.data.apps.find((x) => x.path === p);
    if (ap.open && !a.blocked && !ap.files[p]) {
      try {
        const fd = await api("/api/app_files", { path: p });
        ap.files[p] = fd; fd.files.forEach((f) => ap.sel.add(f.path)); render();
      } catch (e) { toast(e.message, "err"); }
    }
  }));
  v.querySelectorAll("[data-afile]").forEach((c) => (c.onchange = () => { c.checked ? ap.sel.add(c.dataset.afile) : ap.sel.delete(c.dataset.afile); render(); }));
  const so = $("#asort"); if (so) so.onchange = () => { ap.sort = so.value; render(); };
  v.querySelectorAll("[data-afilter]").forEach((b) => (b.onclick = () => { ap.filter = ap.filter === b.dataset.afilter && b.classList.contains("stat") ? "all" : b.dataset.afilter; render(); }));
  v.querySelectorAll("[data-areveal]").forEach((b) => (b.onclick = () => api("/api/app_reveal", { path: b.dataset.areveal }).catch((e) => toast(e.message, "err"))));
  v.querySelectorAll("[data-uninstall]").forEach((b) => (b.onclick = async () => {
    const p = b.dataset.uninstall; const a = ap.data.apps.find((x) => x.path === p); const fd = ap.files[p];
    const files = fd.files.filter((f) => ap.sel.has(f.path));
    const bytes = fd.app_size + files.reduce((x, f) => x + f.size, 0);
    const ok = await confirmBox(`${a.name} kaldırılsın mı?`,
      `Uygulama ve ${files.length} ilgili dosya (toplam ${human(bytes)}) Çöp Sepeti'ne taşınacak.\nÇöp Sepeti'ni boşaltana kadar geri alabilirsiniz.\n\n${p}`, "Kaldır");
    if (!ok) return;
    b.disabled = true; b.textContent = "Kaldırılıyor…";
    try {
      const r = await api("/api/uninstall", { path: p, files: files.map((f) => f.path) });
      toast(`${a.name} kaldırıldı · ${human(r.freed)} Çöp Sepeti'ne taşındı${r.note ? " · " + r.note : ""}`);
      if (r.failed?.length) toast(`${r.failed.length} dosya taşınamadı: ${r.failed[0]}`, "err");
      ap.open = null; delete ap.files[p]; loadApps();
    } catch (e) { toast(e.message, "err"); b.disabled = false; b.textContent = "Kaldır"; }
  }));
  const s = $("#asearch");
  if (s) s.oninput = () => { ap.q = s.value; const pos = s.selectionStart; render(); const n = $("#asearch"); n.focus(); n.setSelectionRange(pos, pos); };
  const r = $("#arefresh"); if (r) r.onclick = () => { ap.files = {}; loadApps(); };
}

/* ---------------- Bakım araçları ---------------- */
const mt = { data: null, timer: null };
async function loadMaint() {
  try {
    mt.data = await api("/api/maint");
    if (page === "maint") render();
    clearTimeout(mt.timer);
    if (mt.data.tasks.some((t) => t.running) && page === "maint") mt.timer = setTimeout(loadMaint, 2000);
  } catch (e) { toast(e.message, "err"); }
}
function viewMaint() {
  const d = mt.data;
  if (!d) return `<div class="card empty"><div class="big">⏳</div><h3>Yükleniyor…</h3></div>`;
  const cards = d.tasks.map((t) => {
    const l = t.last;
    const last = l ? `<div class="tissue ${l.ok ? "info" : "high"}">${l.ok ? "✓" : "✕"} Son çalışma: ${tfmt(l.time)} · ${l.secs} sn${l.output ? `<pre class="detail" style="margin-top:6px">${esc(l.output)}</pre>` : ""}</div>` : "";
    return `<div class="card tool">
      <div class="tool-h"><div class="grow"><div class="tool-n">${esc(t.title)}</div>
        <div class="tool-by">${t.admin ? "🔑 Yönetici şifresi ister (macOS penceresi)" : "Şifre gerekmez"} · yaklaşık ${esc(t.minutes)} dk${t.extra ? " · " + esc(t.extra) : ""}</div></div></div>
      <div class="tool-r">${esc(t.desc)}</div>${last}
      <div class="acts"><button class="btn sm ${t.key === "spotlight" ? "" : "primary"}" data-mrun="${t.key}" ${t.running || t.disabled ? "disabled" : ""}>${t.running ? "Çalışıyor…" : t.disabled ? esc(t.disabled) : "Çalıştır"}</button></div>
    </div>`;
  }).join("");
  return `<div class="subtitle" style="margin:-4px 0 14px">Burada yalnızca Apple'ın macOS ile birlikte gelen bakım komutları var. MySecure sisteme kendi yöntemiyle müdahale etmez; şifre gerekirse macOS kendi penceresinde sorar, MySecure şifreyi görmez.</div>
    <div class="tools">${cards}</div>`;
}
function bindMaint() {
  if (page !== "maint") return;
  $("#view").querySelectorAll("[data-mrun]").forEach((b) => (b.onclick = async () => {
    const t = mt.data.tasks.find((x) => x.key === b.dataset.mrun);
    if (t.key === "spotlight" || t.key === "tm_snapshots") {
      const ok = await confirmBox(`${t.title}?`, t.desc, "Çalıştır");
      if (!ok) return;
    }
    try { const r = await api("/api/maint_run", { key: t.key }); toast(r.message); loadMaint(); } catch (e) { toast(e.message, "err"); }
  }));
}

/* ---------------- Gizlilik ---------------- */
const pv = { data: null };
async function loadPrivacy() {
  try { pv.data = await api("/api/privacy"); if (page === "privacy") render(); } catch (e) { toast(e.message, "err"); }
}
function viewPrivacy() {
  const d = pv.data;
  if (!d) return `<div class="card empty"><div class="big">⏳</div><h3>Yükleniyor…</h3></div>`;
  const KIC = { history: "🕘", cookies: "🍪", recents: "📄", downloads: "⬇️" };
  const cards = d.items.map((it) => `<div class="card tool">
    <div class="tool-h"><div class="grow"><div class="tool-n">${KIC[it.kind] || ""} ${esc(it.title)}</div>
      <div class="tool-by">${esc(it.count_label)}${it.size ? " · " + human(it.size) : ""}${it.profiles > 1 ? ` · ${it.profiles} profil` : ""}</div></div></div>
    <div class="tool-r">${esc(it.note)}</div>
    ${it.running ? `<div class="tissue">${esc(it.browser)} şu an açık; temizlemek için önce tarayıcıdan çıkın (⌘Q).</div>` : ""}
    ${it.clearable ? `<div class="acts"><button class="btn sm danger" data-pclear="${esc(it.id)}" ${it.running ? "disabled" : ""}>Temizle</button></div>`
      : it.how ? `<div class="advice">👉 <span>${esc(it.how)}</span></div>` : ""}
  </div>`).join("");
  const blocked = d.items.some((it) => /izin vermedi|Tam Disk/.test(it.count_label));
  const fda = blocked ? `<div class="card" style="padding:14px 18px;margin-bottom:14px;border-color:rgba(250,204,21,.35)">
      <div class="section-h" style="margin:0 0 6px">macOS, MySecure'un tarayıcı verilerini okumasına izin vermiyor</div>
      <div class="subtitle">Sayıları görmek ve temizlemek için: System Settings › Privacy &amp; Security › Full Disk Access › MySecure'u açın, sonra MySecure'u yeniden başlatın. İzin vermezseniz bu sayfa yalnızca dosya boyutlarını gösterir.</div></div>` : "";
  return fda + `<div class="subtitle" style="margin:-4px 0 14px">Tarayıcıların kendi dosyaları yalnızca tarayıcı kapalıyken ve sizin onayınızla Çöp Sepeti'ne taşınır. Safari ve macOS'un tuttuğu kayıtlar için Apple'ın kendi menüsü gösterilir. <button class="btn sm ghost" id="pvref">Yenile</button></div>
    <div class="tools">${cards}</div>`;
}
function bindPrivacy() {
  if (page !== "privacy") return;
  $("#view").querySelectorAll("[data-pclear]").forEach((b) => (b.onclick = async () => {
    const it = pv.data.items.find((x) => x.id === b.dataset.pclear);
    const ok = await confirmBox(`${it.title} temizlensin mi?`, `${it.note}\n\nDosyalar Çöp Sepeti'ne taşınır.`, "Temizle");
    if (!ok) return;
    try { const r = await api("/api/privacy_clear", { id: it.id }); toast(r.message); loadPrivacy(); } catch (e) { toast(e.message, "err"); }
  }));
  const r = $("#pvref"); if (r) r.onclick = loadPrivacy;
}

/* ---------------- Disk haritası ---------------- */
const dk = { data: null, timer: null };
async function loadDisk(start) {
  try {
    dk.data = await api("/api/disk", { start: start || (!dk.data?.result && !dk.data?.running) });
    if (page === "disk") render();
    clearTimeout(dk.timer);
    if (dk.data.running && page === "disk") dk.timer = setTimeout(() => loadDisk(false), 2500);
  } catch (e) { toast(e.message, "err"); }
}
function viewDisk() {
  const d = dk.data;
  if (!d || (!d.result && d.running)) return `<div class="card empty"><div class="big">📊</div><h3>Klasörler ölçülüyor…</h3><div>Ev klasörünüzün boyutuna göre 1-3 dakika sürebilir.</div></div>`;
  if (!d.result) return `<div class="card empty"><div class="big">📊</div><h3>Henüz ölçüm yok</h3><button class="btn primary" id="dkstart">Ölç</button></div>`;
  const r = d.result; const disk = r.disk;
  const bars = (rows) => {
    const max = Math.max(...rows.map((x) => x.size), 1);
    return rows.map((x) => `<div class="barrow"><span class="bname">${esc(x.short)}</span>
      <div class="mbar"><div style="width:${(x.size / max) * 100}%"></div></div><span class="size">${human(x.size)}</span>
      ${d.grandperspective ? `<button class="btn sm ghost" data-gp="${esc(x.path)}">Haritada aç</button>` : ""}</div>`).join("");
  };
  return `<div class="card junk-hero">
      <div><div class="subtitle">Boş alan</div><div class="junk-num">${human(disk.free)}</div></div>
      <div style="flex:1"><div class="subtitle">Disk: ${human(disk.total - disk.free)} kullanılıyor · toplam ${human(disk.total)}</div>
        <div class="diskbar"><div style="width:${((disk.total - disk.free) / disk.total) * 100}%;background:linear-gradient(90deg,#22d3ee,#8b5cf6)"></div></div></div>
      <div style="display:flex;gap:8px;flex-direction:column;align-items:flex-end">
        <button class="btn sm" id="dkstart" ${d.running ? "disabled" : ""}>${d.running ? "Ölçülüyor…" : "Yeniden ölç"}</button>
        ${d.grandperspective ? `<button class="btn sm primary" data-gp="~">Tüm ev klasörünü haritada aç</button>` : `<span class="subtitle">Görsel harita için: brew install --cask grandperspective</span>`}
      </div></div>
    <div class="subtitle" style="margin:4px 0 12px">Ölçüm: ${tfmt(r.time)} · Görsel ve tıklanabilir harita için GrandPerspective (açık kaynak) kullanılır.</div>
    <div class="section-h">Ev klasörü</div><div class="card" style="padding:12px 16px;margin-bottom:16px">${bars(r.home)}</div>
    <div class="section-h">~/Library içinde</div><div class="card" style="padding:12px 16px">${bars(r.library)}</div>`;
}
function bindDisk() {
  if (page !== "disk") return;
  const v = $("#view");
  v.querySelectorAll("[data-gp]").forEach((b) => (b.onclick = async () => {
    try { const r = await api("/api/disk_open", { path: b.dataset.gp }); toast(r.message); } catch (e) { toast(e.message, "err"); }
  }));
  const s = $("#dkstart"); if (s) s.onclick = () => loadDisk(true);
}

/* ---------------- Gizli gözlem ---------------- */
const st = { data: null, busy: false };
async function loadStealth() {
  try { st.data = await api("/api/stealth"); if (page === "stealth") render(); } catch (e) { toast(e.message, "err"); }
}
const KIND = { quiet: ["Sessiz", "#34d399"], claude: ["Yalnız Claude açık", "#60a5fa"], watched: ["İzleniyor", "#fb923c"] };
const tfmt = (t) => new Date(t * 1000).toLocaleString(LOCALE, { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });

function viewStealth() {
  const d = st.data;
  if (!d) return `<div class="card empty"><div class="big">⏳</div><h3>Yükleniyor…</h3></div>`;
  const c = d.counts;
  const install = !d.installed ? `<div class="card" style="padding:20px 22px;margin-bottom:16px;border-color:rgba(250,204,21,.35)">
      <div class="section-h">Gizli gözlemci henüz kurulu değil</div>
      <div class="subtitle" style="margin-bottom:10px">Terminal'de şu komutu bir kez çalıştırın; size bir ad soracak. Kendi seçtiğiniz bir ad verin (ör. bir kırpma aracı adı):</div>
      <pre class="detail">${esc(d.install_script || "stealth/install.sh")}</pre>
      <div class="subtitle">Kaldırmak için aynı klasördeki uninstall.sh dosyasını çalıştırın.</div></div>` : "";
  const tl = d.timeline.map((x) => `<span class="tl" style="--c:${KIND[x.k][1]}" title="${tfmt(x.t)} · ${KIND[x.k][0]}${x.w.length ? " (" + esc(x.w.join(", ")) + ")" : ""}"></span>`).join("");
  const progress = Math.min(100, Math.round(((Math.min(c.quiet, 3) + Math.min(c.watched, 2)) / 5) * 100));
  const items = d.findings.map((f, i) => {
    const k = "s:" + i + f.title; const open = ui.open.has(k);
    return `<div class="card item ${open ? "open" : ""}" data-sk="${esc(k)}"><div class="item-h">${lvBadge(f.level)}
      ${f.path ? appIc("p:" + f.path, { path: f.path, app: true }, "sm") : ""}
      <div class="item-t"><div class="item-title">${esc(f.title)}</div><div class="item-sub">${esc((f.detail || "").split("\n")[0])}</div></div>
      <span class="chev">${icon("chev", 16)}</span></div>
      <div class="item-b"><pre class="detail">${esc(f.detail)}</pre>
      ${f.path ? `<div class="acts"><button class="btn sm" data-sreveal="${esc(f.path)}">Yolu kopyala</button></div>` : ""}</div></div>`;
  }).join("");
  let body;
  if (!d.ready) {
    body = `<div class="card empty"><div class="big">🕵️</div><h3>Gözlem verisi toplanıyor</h3>
      <div>Anlamlı bir karşılaştırma için en az 3 sessiz ve 2 izlenen görüntü gerekiyor.<br>
      Şu an: ${c.quiet} sessiz · ${c.watched} izlenen. ${esc(d.info?.name || "Gözlemci")} 30 dakikada bir, rastgele zamanlarda görüntü alır.</div>
      <div class="bar" style="max-width:320px;margin:16px auto 0"><div class="bar-fill" style="width:${progress}%"></div></div></div>`
      + (items ? `<div class="section-h" style="margin-top:18px">Şimdiye kadarki işaretler</div><div class="list">${items}</div>` : "");
  } else if (!items) {
    body = `<div class="card empty"><div class="big">🛡️</div><h3>Fark bulunamadı</h3><div>Mac'iniz izlenirken ve kimse bakmıyorken aynı davranıyor. Kendini gizleyen bir yazılım belirtisi yok.</div></div>`;
  } else {
    body = `<div class="list">${items}</div>`;
  }
  return install + `
  <div class="live-top">
    <div class="card stat" style="--c:#34d399"><div class="k">Sessiz görüntü</div><div class="v">${c.quiet}</div><div class="s">MySecure, Claude ve izleme araçları kapalıyken</div></div>
    <div class="card stat" style="--c:#fb923c"><div class="k">İzlenen görüntü</div><div class="v">${c.watched}</div><div class="s">MySecure veya izleme aracı açıkken</div></div>
    <div class="card stat" style="--c:#60a5fa"><div class="k">Toplam</div><div class="v">${c.total}</div><div class="s">${d.first ? tfmt(d.first) + " → " + tfmt(d.last) : "henüz yok"}</div></div>
    <div class="card stat" style="--c:#8b5cf6"><div class="k">Gözlemci${d.info?.name ? ": " + esc(d.info.name) : ""}</div><div class="v">${d.findings.some((f) => f.title.includes("(gözlemci)")) ? "⚠" : d.installed ? "✓" : "—"}</div>
      <div class="s">${d.shots_total ? `ekran görüntüsü ${d.shots_ok}/${d.shots_total} başarılı` : "kendini doğrulama aktif"}${d.max_gap_h ? ` · en uzun ara ${d.max_gap_h} sa` : ""}</div></div>
  </div>
  <div class="card" style="padding:14px 18px;margin-bottom:14px">
    <div class="toolbar" style="margin:0 0 8px"><div class="section-h" style="margin:0">Zaman çizelgesi</div><span class="spacer"></span>
      ${Object.values(KIND).map(([n, col]) => `<span class="subtitle"><span class="tl" style="--c:${col}"></span> ${n}</span>`).join("")}
      <button class="btn sm" id="ssnap">Şimdi izlenen görüntü al</button><button class="btn sm" id="srefresh">Yenile</button></div>
    <div class="tlrow">${tl || '<span class="subtitle">Henüz görüntü yok</span>'}</div>
    ${d.baseline_note ? `<div class="subtitle" style="margin-top:8px">ℹ️ ${esc(d.baseline_note)}</div>` : ""}
  </div>` + body;
}

function bindStealth() {
  if (page !== "stealth") return;
  const v = $("#view");
  v.querySelectorAll("[data-sk] .item-h").forEach((h) => (h.onclick = () => {
    const it = h.closest(".item"); const k = it.dataset.sk; ui.open.has(k) ? ui.open.delete(k) : ui.open.add(k); it.classList.toggle("open");
  }));
  v.querySelectorAll("[data-sreveal]").forEach((b) => (b.onclick = () => { navigator.clipboard?.writeText(b.dataset.sreveal); toast("Yol kopyalandı"); }));
  const sn = $("#ssnap");
  if (sn) sn.onclick = async () => {
    sn.disabled = true; sn.textContent = "Alınıyor…";
    try { const r = await api("/api/stealth_snap", {}); toast(r.message); await loadStealth(); } catch (e) { toast(e.message, "err"); sn.disabled = false; }
  };
  const sr = $("#srefresh"); if (sr) sr.onclick = loadStealth;
}

/* ---------------- Actions ---------------- */
async function doAction(fid, act) {
  const f = findings().find((x) => x.id === fid);
  if (CONFIRM[act]) {
    const [t, b] = CONFIRM[act];
    const ok = await confirmBox(t, `${f?.title || ""}\n${f?.path ? f.path.replace(/^\/Users\/[^/]+/, "~") : ""}\n\n${b}`, ACTION_LABEL[act]);
    if (!ok) return;
  }
  try {
    const r = await api("/api/action", { id: fid, action: act });
    if (act !== "reveal") toast(r.message);
    if (UPD_ACTS.includes(act)) return updPoll();
    await refresh();
  } catch (e) { toast(e.message, "err"); }
}

async function runUpdates(items) {
  if (!items.length) return;
  const store = items.filter((f) => f.actions.includes("mas_upgrade")).length;
  const ok = await confirmBox(`${items.length} güncelleme yapılsın mı?`,
    items.map((f) => "• " + f.title.split(": ").pop()).slice(0, 15).join("\n") + (items.length > 15 ? `\n… ve ${items.length - 15} tane daha` : "") +
    `\n\nGüncellemeler arka planda sırayla yapılır; açık olan uygulamalar kapatılabilir.` +
    (store ? `\nApp Store uygulamaları için macOS yönetici şifrenizi kendi penceresinde soracak; MySecure şifreyi görmez.` : ""), "Güncelle");
  if (!ok) return;
  try {
    const r = await api("/api/updates", { ids: items.map((f) => f.id) });
    toast(r.message);
    items.forEach((f) => ui.selected.delete(f.id));
    updPoll();
  } catch (e) { toast(e.message, "err"); }
}
let updPolling = false;
async function updPoll() {
  if (updPolling) return;
  updPolling = true;
  try {
    for (;;) {
      const s = await api("/api/state");
      state.updates = s.updates; state.task = s.task;
      $("#task-msg").textContent = s.task || "";
      if (page === "updates") render();
      if (!s.updates?.running) break;
      await new Promise((r) => setTimeout(r, 1500));
    }
    await refresh();
  } catch (e) { /* sessiz */ }
  updPolling = false;
}

async function cleanSelected() {
  const items = [...ui.selected].map((id) => findings().find((f) => f.id === id)).filter(Boolean);
  const bytes = items.reduce((a, f) => a + (f.size || 0), 0);
  const ok = await confirmBox(`${items.length} öğe Çöp Sepeti'ne taşınsın mı?`,
    `Toplam ${human(bytes)}. Öğeler Çöp Sepeti'ne taşınır; Çöp Sepeti'ni boşaltana kadar geri alınabilir.`, "Temizle");
  if (!ok) return;
  let done = 0, freed = 0;
  for (const f of items) {
    try { await api("/api/action", { id: f.id, action: "trash" }); done++; freed += f.size || 0; ui.selected.delete(f.id); }
    catch (e) { toast(`${f.title}: ${e.message}`, "err"); }
  }
  toast(`${done} öğe temizlendi · ${human(freed)} Çöp Sepeti'ne taşındı`);
  refresh();
}

async function startScan(deep) {
  if (deep) {
    const ok = await confirmBox("Derin tarama başlatılsın mı?",
      "Belgeler, Uygulamalar ve Application Support klasörleri de taranır ve bekleyen sistem güncellemeleri kontrol edilir. Disk boyutuna göre 10-40 dakika sürebilir.", "Başlat");
    if (!ok) return;
  }
  try { await api("/api/scan", { deep }); state.running = true; showOverlay(); poll(); }
  catch (e) { toast(e.message, "err"); }
}

function showOverlay() {
  $("#scan-overlay").classList.toggle("hidden", !state.running);
  $("#btn-quick").disabled = $("#btn-deep").disabled = state.running;
}

let polling = false;
async function poll() {
  if (polling) return; polling = true;
  try {
    while (true) {
      const s = await api("/api/state");
      $("#scan-step").textContent = s.step || "";
      const pct = Math.round((s.progress || 0) * 100);
      $("#scan-bar").style.width = Math.max(3, pct) + "%";
      $("#scan-pct").textContent = pct + "%";
      if (!s.running) { await refresh(); toast("Tarama tamamlandı"); break; }
      await new Promise((r) => setTimeout(r, 800));
    }
  } catch (e) { toast(e.message, "err"); }
  polling = false;
}

async function refresh() {
  const s = await api("/api/state");
  state = s;
  $("#task-msg").textContent = s.task || "";
  showOverlay();
  render();
  if (s.running) poll();
  if (s.updates?.running && !updPolling) updPoll();
}

$("#btn-quick").onclick = () => startScan(false);
$("#btn-deep").onclick = () => startScan(true);
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("#modal").classList.contains("hidden")) $("#modal-cancel").click(); });
// Sunucuya canlı olduğumuzu bildir; pencere kapanınca sunucu kendini kapatır.
setInterval(() => api("/api/state").then((s) => {
  $("#task-msg").textContent = s.task || "";
  if (s.running && !polling) { state.running = true; showOverlay(); poll(); }
  if (s.updates?.running && !updPolling) updPoll();  // başka yerden başlatılan taramayı da göster
}).catch(() => {}), 5000);
window.startScan = startScan;
document.querySelectorAll("#lang-switch [data-lang]").forEach((b) => {
  b.classList.toggle("on", b.dataset.lang === window.LANG);
  b.onclick = async () => {
    if (b.dataset.lang === window.LANG) return;
    try { await api("/api/settings", { lang: b.dataset.lang }); location.reload(); } catch (e) { toast(e.message, "err"); }
  };
});
refresh().catch((e) => toast("Sunucuya bağlanılamadı: " + e.message, "err"));
loadProtection().then(renderNav);
loadFootprint();
