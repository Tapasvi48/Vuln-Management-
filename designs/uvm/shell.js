/* ============================================================
   UVM console — shared shell
   Renders the icon rail, top bar and the mock-set page switcher
   so every page carries identical chrome. Also holds the icon
   sprite and the small formatting helpers the pages reuse.

   Usage: <body data-page="search" data-title="Search"> then
   include this file at the end of <body>.
   ============================================================ */

/* ---------- icons: one place, one stroke weight ---------- */
const I = {
  home:'<path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.8V20h14V9.8"/>',
  grid:'<rect x="3.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.6"/>',
  compass:'<circle cx="12" cy="12" r="8.5"/><path d="M15.2 8.8l-2 4.4-4.4 2 2-4.4z"/>',
  bell:'<path d="M18 8.5a6 6 0 1 0-12 0c0 5-2 6.5-2 6.5h16s-2-1.5-2-6.5"/><path d="M10.3 18.5a2 2 0 0 0 3.4 0"/>',
  sliders:'<path d="M6 3v6M6 15v6M12 3v10M12 19v2M18 3v3M18 12v9"/><circle cx="6" cy="12" r="2.1"/><circle cx="12" cy="16" r="2.1"/><circle cx="18" cy="9" r="2.1"/>',
  alertc:'<circle cx="12" cy="12" r="8.5"/><path d="M12 8v4.6M12 16h.01"/>',
  bolt:'<path d="M13.5 2.5 5 13.5h5l-1.5 8 8.5-11h-5z"/>',
  nodes:'<circle cx="6.5" cy="6.5" r="2.6"/><circle cx="6.5" cy="17.5" r="2.6"/><circle cx="17.5" cy="12" r="2.6"/><path d="M9 7.6c3.4.6 4.6 2 5.9 3.6M9 16.4c3.4-.6 4.6-2 5.9-3.6"/>',
  case:'<rect x="3.2" y="7" width="17.6" height="13" rx="2"/><path d="M9 7V5.4A1.4 1.4 0 0 1 10.4 4h3.2A1.4 1.4 0 0 1 15 5.4V7"/>',
  /* A toothed cog. The circle-plus-radiating-spokes version reads as a
     brightness control, not as settings. */
  gear:'<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  spark:'<path d="M12 3l1.7 5.1L19 9.8l-4.2 3.2.6 5.3-4.4-2.6-4.4 2.6.6-5.3L3 9.8l5.3-1.7z"/>',
  search:'<circle cx="10.5" cy="10.5" r="6.5"/><path d="M15.4 15.4 20 20"/>',
  chevD:'<path d="M6 9.5l6 6 6-6"/>',
  chevR:'<path d="M9.5 6l6 6-6 6"/>',
  sortv:'<path d="M8 10 12 6l4 4M8 14l4 4 4-4"/>',
  table:'<rect x="3.5" y="4.5" width="17" height="15" rx="2"/><path d="M3.5 9.5h17M9 9.5V19.5"/>',
  kebab:'<circle cx="12" cy="5.5" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="12" cy="18.5" r="1.4"/>',
  copy:'<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M15 6.5V5.5A1.5 1.5 0 0 0 13.5 4H5.5A1.5 1.5 0 0 0 4 5.5v8A1.5 1.5 0 0 0 5.5 15h1"/>',
  thumbup:'<path d="M7 21V10l4.5-7 .9.5A2.5 2.5 0 0 1 13.5 6l-.6 4h5.3a2 2 0 0 1 2 2.4l-1.3 6.6a2 2 0 0 1-2 1.6z"/><path d="M7 10H4v11h3"/>',
  thumbdown:'<path d="M17 3v11l-4.5 7-.9-.5A2.5 2.5 0 0 1 10.5 18l.6-4H5.8a2 2 0 0 1-2-2.4l1.3-6.6a2 2 0 0 1 2-1.6z"/><path d="M17 14h3V3h-3"/>',
  pencil:'<path d="M4 20h4l10.5-10.5a2.1 2.1 0 0 0-3-3L5 17z"/>',
  plus:'<path d="M12 5.5v13M5.5 12h13"/>',
  check:'<path d="M4.5 12.5l5 5 10-11"/>',
  chip:'<rect x="7" y="7" width="10" height="10" rx="1.6"/><path d="M10 3.5v3.5M14 3.5v3.5M10 17v3.5M14 17v3.5M3.5 10H7M3.5 14H7M17 10h3.5M17 14h3.5"/>',
  /* Reads as a rack unit rather than an empty box: two bays and a status lamp.
     A bare rounded rect at 14px is indistinguishable from a placeholder. */
  server:'<rect x="3" y="5" width="18" height="6" rx="1.6"/><rect x="3" y="13" width="18" height="6" rx="1.6"/><path d="M6.5 8h.01M6.5 16h.01"/><path d="M10 8h5M10 16h5"/>',
  net:'<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.6 2.4 2.6 14.1 0 17M12 3.5c-2.6 2.4-2.6 14.1 0 17"/>',
  key:'<circle cx="8" cy="12" r="3.6"/><path d="M11.6 12H21M18 12v3M15 12v2.4"/>',
  link:'<path d="M10.5 13.5a4 4 0 0 0 5.7 0l2.3-2.3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M13.5 10.5a4 4 0 0 0-5.7 0l-2.3 2.3a4 4 0 0 0 5.7 5.7l1-1"/>',
  clipboard:'<rect x="4.5" y="3.5" width="15" height="17" rx="2"/><path d="M9 3.5h6v3H9z"/><path d="M8.6 12.4l2.3 2.3 4.5-4.5"/>',
  user:'<circle cx="12" cy="8" r="3.4"/><path d="M5.5 20c0-3.3 2.9-5.6 6.5-5.6s6.5 2.3 6.5 5.6"/>',
  folder:'<path d="M3.2 7.4A1.9 1.9 0 0 1 5.1 5.5h4l2 2.4h7.8a1.9 1.9 0 0 1 1.9 1.9v7.3a1.9 1.9 0 0 1-1.9 1.9H5.1a1.9 1.9 0 0 1-1.9-1.9z"/>',
  mail:'<rect x="3" y="5.5" width="18" height="13" rx="2"/><path d="M3.6 6.6 12 13l8.4-6.4"/>',
  building:'<rect x="4" y="3.5" width="16" height="17" rx="2"/><path d="M8 7.5h2M14 7.5h2M8 11.5h2M14 11.5h2M10 20.5v-4h4v4"/>',
  shield:'<path d="M12 3.2l7.2 2.6v5.4c0 4.4-3 7.6-7.2 9.6-4.2-2-7.2-5.2-7.2-9.6V5.8z"/>',
  scale:'<path d="M9 3.5 7.5 20.5M16.5 3.5 15 20.5M3.5 9h17M3 15h17"/>',
  binoc:'<circle cx="6.5" cy="15" r="3.6"/><circle cx="17.5" cy="15" r="3.6"/><path d="M6.5 11.4V6.2A1.7 1.7 0 0 1 8.2 4.5h1M17.5 11.4V6.2a1.7 1.7 0 0 0-1.7-1.7h-1M10.1 15h3.8"/>',
  x:'<path d="M6 6l12 12M18 6 6 18"/>',
  zin:'<path d="M12 6v12M6 12h12"/>',
  zout:'<path d="M6 12h12"/>',
  fit:'<path d="M4 9V5.5A1.5 1.5 0 0 1 5.5 4H9M15 4h3.5A1.5 1.5 0 0 1 20 5.5V9M20 15v3.5A1.5 1.5 0 0 1 18.5 20H15M9 20H5.5A1.5 1.5 0 0 1 4 18.5V15"/>',
  share:'<circle cx="6" cy="12" r="2.4"/><circle cx="17.5" cy="6.5" r="2.4"/><circle cx="17.5" cy="17.5" r="2.4"/><path d="M8.2 11 15.4 7.5M8.2 13l7.2 3.5"/>',
  ext:'<path d="M14 4h6v6M20 4l-8.5 8.5"/><path d="M18 14v5.5A1.5 1.5 0 0 1 16.5 21h-11A1.5 1.5 0 0 1 4 19.5v-11A1.5 1.5 0 0 1 5.5 7H11"/>',
  upload:'<path d="M12 16V4.5M7.5 9 12 4.5 16.5 9"/><path d="M4.5 15v3.5A1.5 1.5 0 0 0 6 20h12a1.5 1.5 0 0 0 1.5-1.5V15"/>',
  trash:'<path d="M4.5 7h15M9.5 7V4.8A1.3 1.3 0 0 1 10.8 3.5h2.4A1.3 1.3 0 0 1 14.5 4.8V7"/><path d="M6.5 7l.9 12.2A1.5 1.5 0 0 0 8.9 20.5h6.2a1.5 1.5 0 0 0 1.5-1.3L17.5 7"/>',
};
function ic(name,size,sw){
  return `<svg width="${size||18}" height="${size||18}" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    stroke-width="${sw||1.6}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${I[name]||''}</svg>`;
}

/* ---------- vendor marks ---------- */
const SRC = {
  CrowdStrike:{c:"#e34a3a",d:"M3 15.5c2.6 2.6 6.3 3.4 9.8 3.4-1.6-1-2.6-2-3.4-3.2 1.9 1 4.2 1.5 6.6 1.5-2-1.1-3.4-2.4-4.4-4 1.9.9 4 1.3 6.2 1.3C13.6 12.4 9.7 9 7 4.6c-.5 3.4-2 6.6-4 10.9"},
  SentinelOne:{c:"#8b5cf6",d:"M6 3.5v11c0 3 2.7 6 6 6s6-3 6-6v-11M9.4 3.5v10.8M14.6 3.5v10.8"},
  "Tenable.io":{c:"#7dd3fc",d:"M12 3.6a8.4 8.4 0 1 0 0 16.8 8.4 8.4 0 0 0 0-16.8m0 3.6a4.8 4.8 0 1 1 0 9.6 4.8 4.8 0 0 1 0-9.6"},
  Wiz:{c:"#60a5fa",d:"M3 7.5h4.4l2.2 6 2.2-6h4.4M12.6 16.5H21"},
  Qualys:{c:"#ef4444",d:"M12 3.6c-3 0-5.4 2.4-5.4 5.4 0 4 5.4 11.4 5.4 11.4s5.4-7.4 5.4-11.4c0-3-2.4-5.4-5.4-5.4m0 3a2.4 2.4 0 1 1 0 4.8 2.4 2.4 0 0 1 0-4.8"},
  AWS:{c:"#f59e0b",d:"M4 14.4c2.6 1.5 5.3 2.2 8 2.2s5.4-.7 8-2.2M6.5 10.5l1.6-4.8 1.6 4.8M8.1 9h3.2M14 5.7v4.8h2.6"},
};
function srcMark(name,size){
  const s=SRC[name]||SRC.Wiz, px=size||16;
  return `<svg width="${px}" height="${px}" viewBox="0 0 24 24" fill="none" stroke="${s.c}"
    stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${s.d}"/></svg>`;
}

/* ---------- rail + topbar + switcher ---------- */
const RAIL = [
  ["home","Home","search"],
  ["grid","Dashboards",null],
  ["compass","Explore","assets"],
  ["bell","Alerts",null],
  ["sliders","Filters",null],
  ["alertc","Vulnerabilities","vulnerabilities"],
  ["bolt","Automations",null],
  ["nodes","Lines of business","lob"],
  ["case","Cases",null],
];

const PAGES = [
  ["search","Search"],
  ["results","Query results"],
  ["vulnerabilities","Vulnerabilities"],
  ["assets","All assets"],
  ["asset","Asset detail"],
  ["lob","Lines of business"],
  ["settings","Settings"],
];

function buildShell(){
  const page = document.body.dataset.page || "";
  const title = document.body.dataset.title || "";

  const rail = document.getElementById("rail");
  if(rail){
    rail.innerHTML = `
      <span class="mark" aria-label="Unified Vulnerability Management">
        <svg width="26" height="26" viewBox="0 0 26 26" fill="none" aria-hidden="true">
          <circle cx="13" cy="13" r="11.25" stroke="#34d399" stroke-width="1.5"/>
          <path d="M5.5 15.5c3.6 0 5.2-2.4 7.5-2.4s3.9 2.4 7.5 2.4" stroke="#34d399" stroke-width="1.5" stroke-linecap="round"/>
          <circle cx="13" cy="9" r="1.9" fill="#34d399"/>
        </svg>
      </span>
      ${RAIL.map(([i,label,target])=>{
        const cur = target===page ? ' aria-current="page"' : '';
        const href = target ? `${target}.html` : '#';
        return `<a class="rnav" href="${href}" aria-label="${label}" title="${label}"${cur}>${ic(i,19)}</a>`;
      }).join("")}
      <span class="spacer"></span>
      <a class="rnav" href="settings.html" aria-label="Settings" title="Settings"${page==="settings"?' aria-current="page"':''}>${ic("gear",19)}</a>
      <a class="rnav" href="#" aria-label="Notifications" title="Notifications">${ic("bell",19)}</a>
      <span class="avatar" title="Signed in">TA</span>`;
  }

  const bar = document.getElementById("topbar");
  if(bar && !bar.dataset.custom){
    bar.innerHTML = `<h1>${title}</h1>
      <button class="askai">${ic("spark",15,1.7)} Ask AI</button>`;
  }

  const sw = document.getElementById("switch");
  if(sw){
    sw.innerHTML = PAGES.map(([p,label])=>
      `<a href="${p}.html"${p===page?' aria-current="page"':''}>${label}</a>`).join("");
  }
}

/* ---------- helpers pages reuse ---------- */
function cvssClass(v){ return v>=9 ? "c-crit" : v>=7.5 ? "c-high" : "c-med"; }
function sevPill(s){
  if(s==="Critical") return `<span class="pill s-crit">${ic("alertc",11,2.3)}Critical</span>`;
  const cls={High:"s-high",Medium:"s-med",Low:"s-low",Info:"s-info"}[s]||"s-info";
  return `<span class="pill ${cls}">${s}</span>`;
}

/* ---------- drawer (opt-in per page) ---------- */
let lastFocus=null;
function openDrawer(){
  const s=document.getElementById("scrim"), d=document.getElementById("drawer");
  if(!s||!d) return;
  lastFocus=document.activeElement; s.classList.add("on"); d.classList.add("on"); d.focus();
}
function closeDrawer(){
  const s=document.getElementById("scrim"), d=document.getElementById("drawer");
  if(!s||!d) return;
  s.classList.remove("on"); d.classList.remove("on");
  if(lastFocus) lastFocus.focus();
}
function wireDrawer(){
  const s=document.getElementById("scrim"), c=document.getElementById("dClose");
  if(s) s.addEventListener("click",closeDrawer);
  if(c) c.addEventListener("click",closeDrawer);
  document.addEventListener("keydown",e=>{
    const d=document.getElementById("drawer");
    if(e.key==="Escape" && d && d.classList.contains("on")) closeDrawer();
  });
}

/* ---------- generic tab wiring: [role=tablist] with data-panel ---------- */
function wireTablists(root){
  (root||document).querySelectorAll('[role="tablist"]').forEach(list=>{
    list.querySelectorAll('[role="tab"]').forEach(t=>{
      t.addEventListener("click",()=>{
        list.querySelectorAll('[role="tab"]').forEach(x=>x.setAttribute("aria-selected", x===t));
        const target=t.dataset.panel;
        if(!target) return;
        const group=list.dataset.group;
        document.querySelectorAll(`[data-panel-for="${group}"]`).forEach(p=>{
          p.classList.toggle("hidden", p.dataset.panelId!==target);
        });
      });
    });
  });
}

/* ---------- toggles ---------- */
function wireToggles(){
  document.querySelectorAll('.toggle').forEach(t=>{
    t.addEventListener("click",()=>{
      t.setAttribute("aria-pressed", t.getAttribute("aria-pressed")!=="true");
    });
  });
}

/* ---------- sliders keep their readout honest ---------- */
function wireSliders(){
  document.querySelectorAll('.slider input[type=range]').forEach(r=>{
    const out=r.closest('.slider').querySelector('.val');
    const sync=()=>{ if(out) out.textContent = r.dataset.suffix ? r.value+r.dataset.suffix : r.value; };
    r.addEventListener("input",sync); sync();
  });
}

document.addEventListener("DOMContentLoaded",()=>{
  buildShell(); wireDrawer(); wireTablists(); wireToggles(); wireSliders();
});
