/* ═══════════════════════════════════════════════════════════════
   BlueStrike — script.js
   All frontend logic: navigation, API calls via SSE,
   port scanner, host discovery, network map, exploit modal.
   Backend: Flask app.py on http://localhost:5000
═══════════════════════════════════════════════════════════════ */

'use strict';

const API = 'http://localhost:5000/api';

/* ─────────────────────────────────────────────────────────────
   STATE
───────────────────────────────────────────────────────────── */
let scanning     = false;
let discovering  = false;
let scanResults  = [];          // [{port, state, service, info, cve, severity}]
let allVulns     = [];          // [{port, service, cve, name, severity}]
let discoveredHosts = [];       // from backend /api/hosts
let mapZoom      = 1.0;
let mapOffX      = 0, mapOffY = 0;
let mapNodes     = [];
let mapDragging  = false;
let mapDragStart = { x: 0, y: 0 };
let mapOffStart  = { x: 0, y: 0 };
let selectedNse  = new Set();

/* ─────────────────────────────────────────────────────────────
   DOM SHORTCUTS
───────────────────────────────────────────────────────────── */
const $  = id => document.getElementById(id);
const $$ = sel => document.querySelectorAll(sel);

/* ─────────────────────────────────────────────────────────────
   NAVIGATION
───────────────────────────────────────────────────────────── */
const PAGE_META = {
  'port-scanner':  ['Port Scanner',   'Nmap-based vulnerability scanning with auto-exploitation'],
  'host-discovery':['Host Discovery', 'NetDiscover ARP-based scanning — MAC & vendor identification'],
  'network-map':   ['Network Map',    'Visual topology of discovered network hosts'],
};

function showPage(pageId) {
  $$('.page').forEach(p => p.classList.remove('active'));
  $$('.menu-item').forEach(m => m.classList.remove('active'));

  const page = $(`page-${pageId}`);
  if (page) page.classList.add('active');

  const nav = document.querySelector(`[data-page="${pageId}"]`);
  if (nav) nav.classList.add('active');

  const meta = PAGE_META[pageId];
  if (meta) {
    $('pageTitle').textContent    = meta[0];
    $('pageSubtitle').textContent = meta[1];
  }

  if (pageId === 'network-map') drawNetworkMap();
}

// NOTE: sidebar [data-page] items get their click handler from the
// MY SYSTEM section below (which also forwards data-subtab). Binding them
// here as well would double-fire showPage on every click.

$('goDiscoverBtn').addEventListener('click', () => showPage('host-discovery'));
$('viewMapBtn').addEventListener('click', () => showPage('network-map'));

/* ─────────────────────────────────────────────────────────────
   BACKEND INFO — populate interfaces & network range on load
───────────────────────────────────────────────────────────── */
async function loadBackendInfo() {
  try {
    const res  = await fetch(`${API}/info`);
    const data = await res.json();

    // Populate interfaces
    const sel = $('ndInterface');
    if (data.interfaces && data.interfaces.length) {
      sel.innerHTML = data.interfaces
        .map(i => `<option>${i}</option>`)
        .join('');
    }

    // Populate network range
    if (data.network_range) {
      $('ndRange').value = data.network_range;
    }

    $('sysStatusText').textContent = data.is_root
      ? 'Root — full scan capabilities'
      : 'Non-root — limited scans';

    if (!data.nmap_available) {
      termLog('[!] nmap not found — install nmap for real scanning', 'c-orange');
    }
    if (!data.netdiscover_available) {
      ndLog('[!] netdiscover not found — will use nmap -sn fallback', 'nd-warn');
    }
  } catch {
    termLog('[!] Backend not reachable — run: python app.py', 'c-orange');
    $('sysStatusText').textContent = 'Backend offline';
    $('sysStatusDot').style.background = '#ff4455';
  }
}

/* ─────────────────────────────────────────────────────────────
   TECHNIQUE SELECTION
───────────────────────────────────────────────────────────── */
$$('input[name="scanTechnique"]').forEach(radio => {
  radio.addEventListener('change', function () {
    $$('.technique').forEach(t => t.classList.remove('active'));
    this.closest('.technique').classList.add('active');
  });
});

/* ─────────────────────────────────────────────────────────────
   TERMINAL HELPERS
───────────────────────────────────────────────────────────── */
function termLog(msg, cls = '') {
  const t   = $('terminal');
  const div = document.createElement('div');
  div.textContent = msg;
  if (cls) div.className = cls;
  t.appendChild(div);
  t.scrollTop = t.scrollHeight;
}

function termClear() {
  $('terminal').innerHTML = '';
}

/* ─────────────────────────────────────────────────────────────
   PROGRESS
───────────────────────────────────────────────────────────── */
function setProgress(pct, status) {
  $('progressFill').style.width = pct + '%';
  $('progressPct').textContent  = pct + '%';
  $('progressStatus').textContent = status;
}

/* ─────────────────────────────────────────────────────────────
   SCAN COMMAND BUILDER  (mirrors app.py build_nmap_cmd)
───────────────────────────────────────────────────────────── */
function buildScanPayload() {
  const tech = document.querySelector('input[name="scanTechnique"]:checked')?.value || 'syn';
  return {
    target:    $('targetInput').value.trim(),
    ports:     $('portInput').value.trim()  || '1-1000',
    profile:   $('profileInput').value,
    timing:    $('timingInput').value,
    technique: tech,
    opt_sv:    $('optSV').checked,
    opt_os:    $('optOS').checked,
    opt_vuln:  $('optVuln').checked,
    opt_pn:    $('optPn').checked,
  };
}

/* ─────────────────────────────────────────────────────────────
   PORT SCANNER
───────────────────────────────────────────────────────────── */
function validateTarget(t) {
  if (!t) return false;
  return /^[\d.\/]+$|^[a-zA-Z0-9.\-]+$/.test(t);
}

function startPortScan() {
  if (scanning) return;
  const payload = buildScanPayload();
  if (!validateTarget(payload.target)) {
    alert('Enter a valid IP, hostname or CIDR target.');
    return;
  }

  scanning    = true;
  scanResults = [];
  allVulns    = [];

  $('startBtn').disabled      = true;
  $('stopBtn').disabled       = false;
  $('exploitAllBtn').disabled = true;
  $('progressWrap').style.display = '';
  $('vulnSection').style.display  = 'none';
  $('statHosts').textContent    = '0';
  $('statOpen').textContent     = '0';
  $('statVulns').textContent    = '0';
  $('statDuration').textContent = '--';
  $('portResults').innerHTML    = '<tr><td colspan="7" class="tbl-empty">Scanning in progress...</td></tr>';
  $('scanBadge').className = 'badge-scanning';
  $('scanBadge').innerHTML = '<span></span> SCANNING';

  termClear();
  setProgress(5, 'Connecting to backend...');

  // Scan requires a POST body, so stream via fetch + ReadableStream
  // (EventSource only supports GET).
  streamPost(`${API}/scan`, payload, handleScanEvent, () => finishPortScan());
}

function handleScanEvent(ev) {
  const { event, data } = ev;

  if (event === 'cmd') {
    $('termCmd').textContent = data;
    $('progressCmd').textContent = data;
    termLog('$ ' + data, 'c-green');
    setProgress(10, 'Scan started');
  }
  else if (event === 'log') {
    termLog(data, guessLogClass(data));
    // Bump progress based on nmap status lines
    if (data.includes('host discovery')) setProgress(20, 'Host discovery...');
    else if (data.includes('SYN Stealth') || data.includes('TCP')) setProgress(40, 'Port enumeration...');
    else if (data.includes('service')) setProgress(60, 'Service detection...');
    else if (data.includes('script')) setProgress(75, 'Running NSE scripts...');
    else if (data.includes('OS')) setProgress(85, 'OS fingerprinting...');
  }
  else if (event === 'result') {
    setProgress(98, 'Parsing results...');
    renderScanResult(data);
  }
  else if (event === 'error') {
    termLog('[ERROR] ' + data, 'c-red');
    setProgress(0, 'Error');
  }
}

function guessLogClass(line) {
  if (line.includes('open'))   return 'c-green';
  if (line.includes('ERROR') || line.includes('error')) return 'c-red';
  if (line.includes('warn') || line.includes('WARN'))   return 'c-orange';
  return 'c-gray';
}

function renderScanResult(data) {
  const ports    = data.ports    || [];
  const services = data.services || {};
  const vulns    = data.vulnerabilities || [];
  const elapsed  = data.elapsed || 0;

  allVulns = vulns;
  $('portResults').innerHTML = '';

  if (!ports.length) {
    $('portResults').innerHTML = '<tr><td colspan="7" class="tbl-empty">No open ports found</td></tr>';
  } else {
    ports.forEach(port => {
      const svc  = services[String(port)] || {};
      const vuln = vulns.find(v => v.port == port);
      appendPortRow(port, 'open', svc.service || '—', svc.info || '—',
                    vuln?.cve || '—', vuln?.severity || '—', data.target);
      scanResults.push({ port, state: 'open', service: svc.service, info: svc.info });
    });
  }

  // Stats
  $('statHosts').textContent    = '1';
  $('statOpen').textContent     = ports.length;
  $('statVulns').textContent    = vulns.length;
  $('statDuration').textContent = elapsed + 's';

  // Terminal summary
  termLog('');
  termLog('PORT      STATE   SERVICE', 'c-green');
  ports.forEach(p => {
    const s = services[String(p)] || {};
    termLog(`${String(p).padEnd(9)} open    ${s.service || '?'}   ${s.info || ''}`);
  });
  termLog('');
  termLog(`${ports.length} open port(s) — ${vulns.length} vulnerability/ies detected.`, 'c-green');
  termLog(`Scan duration: ${elapsed}s`);

  // Vulnerabilities panel
  if (vulns.length) {
    $('vulnSection').style.display = '';
    $('vulnCountLabel').textContent = vulns.length + ' found';
    $('vulnList').innerHTML = '';
    vulns.forEach(v => {
      const di = document.createElement('div');
      di.className = 'vuln-item';
      di.innerHTML = `
        <div class="vuln-info">
          <div class="vuln-name">${v.name}</div>
          <div class="vuln-meta">
            <span class="vuln-cve">${v.cve}</span>
            <span>Port: ${v.port} / ${v.service}</span>
            <span class="state-badge ${sevClass(v.severity)}">${v.severity}</span>
          </div>
        </div>
        <div>
          <button class="btn-attack" data-exploit
            data-target="${escAttr(data.target)}" data-port="${v.port}"
            data-cve="${escAttr(v.cve)}" data-name="${escAttr(v.name)}">⚡ Exploit</button>
        </div>`;
      $('vulnList').appendChild(di);
    });
    $('exploitAllBtn').disabled = false;
  }
}

function appendPortRow(port, state, service, info, cve, severity, target) {
  const tb  = $('portResults');
  if (tb.querySelector('.tbl-empty')) tb.innerHTML = '';
  const vuln = allVulns.find(v => v.port == port);
  const attackBtn = (vuln && state === 'open')
    ? `<button class="btn-attack" data-exploit
         data-target="${escAttr(target)}" data-port="${port}"
         data-cve="${escAttr(vuln.cve)}" data-name="${escAttr(vuln.name)}">⚡ Attack</button>`
    : '—';
  const tr = document.createElement('tr');
  tr.innerHTML = `
    <td class="td-port">${port}/tcp</td>
    <td><span class="state-badge state-${state}">${state.toUpperCase()}</span></td>
    <td><strong>${service}</strong></td>
    <td style="color:var(--muted);font-size:11px;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${info}">${info}</td>
    <td style="font-size:11px;">${cve !== '—' ? `<span style="color:var(--orange)">${cve}</span>` : '—'}</td>
    <td>${severity !== '—' ? `<span class="state-badge ${sevClass(severity)}">${severity}</span>` : '—'}</td>
    <td>${attackBtn}</td>`;
  tb.appendChild(tr);
}

function sevClass(s) {
  const m = { CRITICAL: 'sev-critical', HIGH: 'sev-high', MEDIUM: 'sev-medium', LOW: 'sev-low' };
  return m[s] || '';
}

function finishPortScan() {
  scanning = false;
  $('startBtn').disabled = false;
  $('stopBtn').disabled  = true;
  $('scanBadge').className = 'badge-ready';
  $('scanBadge').innerHTML = '<span></span> DONE';
  setProgress(100, 'Scan complete');
  $('sysStatusText').textContent = 'Scan complete';
}

function stopScan() {
  fetch(`${API}/scan/stop`, { method: 'POST' });
  termLog('[!] Scan stop requested', 'c-orange');
  finishPortScan();
}

function resetScan() {
  stopScan();
  scanResults = []; allVulns = [];
  termClear();
  termLog('$ nmap --interactive', 'c-green');
  termLog('BlueStrike ready.', 'c-gray');
  $('portResults').innerHTML = '<tr><td colspan="7" class="tbl-empty">Run a scan to see results</td></tr>';
  $('vulnSection').style.display = 'none';
  $('statHosts').textContent = $('statOpen').textContent = $('statVulns').textContent = '0';
  $('statDuration').textContent = '--';
  setProgress(0, 'Ready');
  $('progressWrap').style.display = 'none';
  $('scanBadge').className = 'badge-ready';
  $('scanBadge').innerHTML = '<span></span> READY';
  $('exploitAllBtn').disabled = true;
}

/* Port result search/filter */
$('portSearch').addEventListener('input', function () {
  const q = this.value.toLowerCase();
  $$('#portResults tr').forEach(tr => {
    tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
  });
});

/* Buttons */
$('startBtn').addEventListener('click', startPortScan);
$('stopBtn').addEventListener('click', stopScan);
$('resetBtn').addEventListener('click', resetScan);
$('btnRefresh').addEventListener('click', resetScan);
$('exploitAllBtn').addEventListener('click', openExploitAll);

/* ─────────────────────────────────────────────────────────────
   HOST DISCOVERY
───────────────────────────────────────────────────────────── */
function ndLog(msg, cls = 'c-cyan') {
  const log = $('ndLog');
  const br  = document.createElement('br');
  const sp  = document.createElement('span');
  sp.className   = cls;
  sp.textContent = msg;
  log.appendChild(br);
  log.appendChild(sp);
  log.scrollTop = log.scrollHeight;
}

function startDiscovery() {
  if (discovering) return;
  const range   = $('ndRange').value.trim();
  const iface   = $('ndInterface').value;
  const mode    = $('ndMode').value;
  const timeout = $('ndTimeout').value || '15';

  if (!range) { alert('Enter a CIDR range'); return; }

  discovering     = true;
  discoveredHosts = [];

  $('discoverBtn').disabled    = true;
  $('stopDiscoverBtn').disabled = false;
  $('viewMapBtn').disabled     = true;
  $('discoverBadge').className = 'badge-scanning';
  $('discoverBadge').innerHTML = '<span></span> SCANNING';
  $('hdDiscovered').textContent = $('hdOnline').textContent =
  $('hdOffline').textContent   = '0';
  $('hdLatency').textContent   = '-- ms';
  $('ndLog').innerHTML = '';
  renderHostGrid([]);   // clear

  const payload = { range, interface: iface, mode, timeout: parseInt(timeout) };

  ndLog(`$ netdiscover -r ${range} -i ${iface}${mode === 'passive' ? ' -p' : ''}`, 'c-cyan');

  streamPost(`${API}/discover`, payload, handleDiscoverEvent, finishDiscovery);
}

function handleDiscoverEvent(ev) {
  const { event, data } = ev;
  if (event === 'log') {
    ndLog(data, data.startsWith('[!]') ? 'nd-warn' : 'c-cyan');
  }
  else if (event === 'raw') {
    ndLog(data, 'c-gray');
  }
  else if (event === 'host') {
    discoveredHosts.push(data);
    ndLog(`[FOUND] ${data.ip.padEnd(16)} ${data.mac}  ${data.vendor}`, 'nd-found');
    updateDiscoveryStats();
    renderHostGrid(discoveredHosts);
  }
  else if (event === 'error') {
    ndLog('[ERROR] ' + data, 'nd-warn');
  }
  else if (event === 'done') {
    if (data.hosts && data.hosts.length) {
      discoveredHosts = data.hosts;
      renderHostGrid(discoveredHosts);
      updateDiscoveryStats();
    }
  }
}

function updateDiscoveryStats() {
  const online  = discoveredHosts.filter(h => h.status === 'up');
  const offline = discoveredHosts.filter(h => h.status !== 'up');
  $('hdDiscovered').textContent = discoveredHosts.length;
  $('hdOnline').textContent     = online.length;
  $('hdOffline').textContent    = offline.length;
  $('hdLatency').textContent    = '—';
}

function renderHostGrid(hosts) {
  const grid = $('hostGrid');

  // Apply search/filter
  const q      = $('hostSearch').value.toLowerCase();
  const filter = $('hostFilter').value;

  const filtered = hosts.filter(h => {
    const matchQ = !q || [h.ip, h.mac, h.vendor].some(v => (v || '').toLowerCase().includes(q));
    const matchF = filter === 'all' || (filter === 'up' && h.status === 'up') || (filter === 'down' && h.status !== 'up');
    return matchQ && matchF;
  });

  if (!filtered.length) {
    grid.className = 'empty-state';
    grid.innerHTML = `
      <div class="host-empty">
        <div class="host-empty-icon">◎</div>
        <strong>${hosts.length ? 'No matching hosts' : 'No hosts discovered yet'}</strong>
        <small>${hosts.length ? 'Try another search or filter' : 'Start host discovery to scan the local network'}</small>
      </div>`;
    return;
  }

  grid.className = '';
  grid.style.display = 'grid';
  grid.style.gridTemplateColumns = 'repeat(3,1fr)';
  grid.style.gap = '12px';
  grid.innerHTML = '';

  filtered.forEach(h => {
    const online  = h.status === 'up';
    const card    = document.createElement('div');
    card.className = `host-card ${online ? 'online' : 'offline'}`;
    card.innerHTML = `
      <div class="host-card-top">
        <span class="host-icon">${online ? '◉' : '○'}</span>
        <span class="${online ? 'host-badge-online' : 'host-badge-offline'}">${online ? '● ONLINE' : '○ OFFLINE'}</span>
      </div>
      <div class="host-ip">${h.ip}</div>
      <div class="host-name">${h.mac || '—'}</div>
      <div class="host-detail-row">
        <div class="host-detail"><span>VENDOR</span><strong>${h.vendor || '—'}</strong></div>
        <div class="host-detail"><span>COUNT</span><strong>${h.count || '—'}</strong></div>
      </div>
      <button class="btn-host-scan" onclick="scanHostFromDiscovery('${h.ip}')">⌕ Port Scan this Host</button>`;
    grid.appendChild(card);
  });
}

function finishDiscovery() {
  discovering = false;
  $('discoverBtn').disabled     = false;
  $('stopDiscoverBtn').disabled = true;
  $('discoverBadge').className  = 'badge-ready';
  $('discoverBadge').innerHTML  = '<span></span> DONE';
  if (discoveredHosts.length) {
    $('viewMapBtn').disabled = false;
    ndLog(`[✓] Discovery complete — ${discoveredHosts.length} host(s) found`, 'nd-found');
  } else {
    ndLog('[!] No hosts found', 'nd-warn');
  }
}

function stopDiscovery() {
  fetch(`${API}/discover/stop`, { method: 'POST' })
    .then(r => r.json())
    .then(d => {
      if (d.hosts) {
        discoveredHosts = d.hosts;
        renderHostGrid(discoveredHosts);
        updateDiscoveryStats();
      }
    });
  ndLog('[!] Discovery stopped by user', 'nd-warn');
  finishDiscovery();
}

function clearDiscovery() {
  stopDiscovery();
  discoveredHosts = [];
  renderHostGrid([]);
  $('hdDiscovered').textContent = $('hdOnline').textContent = $('hdOffline').textContent = '0';
  $('hdLatency').textContent    = '-- ms';
  $('ndLog').innerHTML = '<span class="c-cyan">$ netdiscover — cleared.</span>';
  $('viewMapBtn').disabled = true;
}

function scanHostFromDiscovery(ip) {
  $('targetInput').value = ip;
  showPage('port-scanner');
  setTimeout(startPortScan, 200);
}

/* Host search / filter */
$('hostSearch').addEventListener('input', () => renderHostGrid(discoveredHosts));
$('hostFilter').addEventListener('change', () => renderHostGrid(discoveredHosts));

$('discoverBtn').addEventListener('click', startDiscovery);
$('stopDiscoverBtn').addEventListener('click', stopDiscovery);
$('clearDiscoverBtn').addEventListener('click', clearDiscovery);

/* ─────────────────────────────────────────────────────────────
   NSE SCRIPT ENGINE
───────────────────────────────────────────────────────────── */
const NSE_SCRIPTS = [
  { name:'http-title',              category:'discovery', severity:'info', description:'Obtains the title of HTTP services.' },
  { name:'http-headers',            category:'discovery', severity:'safe', description:'Displays HTTP response headers.' },
  { name:'http-methods',            category:'discovery', severity:'safe', description:'Enumerates supported HTTP methods.' },
  { name:'http-server-header',      category:'version',   severity:'info', description:'Retrieves the HTTP server header.' },
  { name:'ssh-hostkey',             category:'discovery', severity:'safe', description:'Displays SSH host key information.' },
  { name:'ssh-auth-methods',        category:'auth',      severity:'auth', description:'Reports supported SSH authentication methods.' },
  { name:'ssl-cert',                category:'version',   severity:'info', description:'Retrieves SSL certificate information.' },
  { name:'ssl-enum-ciphers',        category:'version',   severity:'info', description:'Enumerates supported TLS cipher suites.' },
  { name:'dns-service-discovery',   category:'discovery', severity:'safe', description:'Collects DNS service information.' },
  { name:'smb-os-discovery',        category:'discovery', severity:'safe', description:'Attempts to identify SMB host info.' },
  { name:'ftp-anon',                category:'auth',      severity:'auth', description:'Checks for anonymous FTP access.' },
  { name:'http-vuln-cve2021-41773', category:'vuln',      severity:'vuln', description:'Checks for Apache HTTP Server path traversal.' },
  { name:'http-security-headers',   category:'safe',      severity:'safe', description:'Checks common HTTP security headers.' },
  { name:'banner',                  category:'version',   severity:'info', description:'Attempts to retrieve service banners.' },
  { name:'vuln',                    category:'vuln',      severity:'vuln', description:'Runs all vulnerability detection scripts.' },
  { name:'smb-vuln-ms17-010',       category:'vuln',      severity:'vuln', description:'Detects EternalBlue (MS17-010) vulnerability.' },
];

function renderNseScripts() {
  const q    = $('nseSearch').value.toLowerCase();
  const cat  = $('nseCategory').value;
  const list = $('nseList');
  list.innerHTML = '';

  const filtered = NSE_SCRIPTS.filter(s =>
    (cat === 'all' || s.category === cat) &&
    (s.name.includes(q) || s.description.toLowerCase().includes(q))
  );

  if (!filtered.length) {
    list.innerHTML = '<div style="padding:20px;text-align:center;color:var(--muted);font-size:12px;">No scripts found</div>';
    return;
  }

  filtered.forEach(s => {
    const lbl = document.createElement('label');
    lbl.className = 'nse-script' + (selectedNse.has(s.name) ? ' selected' : '');
    lbl.innerHTML = `
      <input type="checkbox" value="${s.name}" ${selectedNse.has(s.name) ? 'checked' : ''}>
      <span class="nse-check"></span>
      <div>
        <div class="nse-name"><strong>${s.name}</strong>
          <span class="nse-badge badge-${s.severity}">${s.severity.toUpperCase()}</span>
        </div>
        <div class="nse-desc">${s.description}</div>
      </div>`;
    lbl.querySelector('input').addEventListener('change', function () {
      if (this.checked) { selectedNse.add(this.value); lbl.classList.add('selected'); }
      else              { selectedNse.delete(this.value); lbl.classList.remove('selected'); }
      $('nseCount').textContent = selectedNse.size;
    });
    list.appendChild(lbl);
  });
  $('nseCount').textContent = selectedNse.size;
}

$('nseSearch').addEventListener('input', renderNseScripts);
$('nseCategory').addEventListener('change', renderNseScripts);
$('selectAllNse').addEventListener('click', () => {
  NSE_SCRIPTS.forEach(s => selectedNse.add(s.name));
  renderNseScripts();
});
$('clearNse').addEventListener('click', () => {
  selectedNse.clear();
  renderNseScripts();
});

/* ─────────────────────────────────────────────────────────────
   EXPLOIT MODAL
───────────────────────────────────────────────────────────── */
// Escape a value for safe interpolation into an HTML attribute (double-quoted).
function escAttr(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Delegated handler for every ⚡ Exploit / Attack button (data-exploit).
// Replaces inline onclick handlers (which broke on quotes in CVE names
// and were an injection vector).
document.addEventListener('click', e => {
  const btn = e.target.closest('[data-exploit]');
  if (!btn) return;
  openExploit(btn.dataset.target, parseInt(btn.dataset.port, 10),
              btn.dataset.cve, btn.dataset.name);
});

function openExploit(target, port, cve, name) {
  $('exploitTitle').textContent = name || 'Exploit';
  $('exploitMeta').textContent  = `Target: ${target}:${port}  |  CVE: ${cve}`;
  $('exploitLog').innerHTML     = '';
  $('exploitModal').classList.add('open');

  streamExploit(`${API}/exploit`, { target, port, cve });
}

function openExploitAll() {
  if (!allVulns.length) return;
  const target = $('targetInput').value.trim();
  $('exploitTitle').textContent = `Auto-Exploit All (${allVulns.length} vulns)`;
  $('exploitMeta').textContent  = `Target: ${target}`;
  $('exploitLog').innerHTML     = '';
  $('exploitModal').classList.add('open');

  streamExploit(`${API}/exploit/all`, { target, vulnerabilities: allVulns });
}

function streamExploit(url, payload) {
  const log = $('exploitLog');
  streamPost(url, payload, ev => {
    if (ev.line !== undefined) {
      const d = document.createElement('div');
      d.textContent = ev.line;
      d.className =
        ev.line.startsWith('[+]') || ev.line.startsWith('[✓]') ? 'log-ok'   :
        ev.line.startsWith('[*]')                              ? 'log-info' :
        ev.line.startsWith('[!]')                              ? 'log-warn' :
        ev.line.startsWith('═')                               ? 'log-sep'  : '';
      log.appendChild(d);
      log.scrollTop = log.scrollHeight;
    }
  }, () => {});
}

function closeExploit() {
  $('exploitModal').classList.remove('open');
}
$('closeExploit').addEventListener('click', closeExploit);
$('closeExploitBtn').addEventListener('click', closeExploit);
$('exploitModal').addEventListener('click', e => {
  if (e.target === $('exploitModal')) closeExploit();
});

/* ─────────────────────────────────────────────────────────────
   NETWORK MAP
───────────────────────────────────────────────────────────── */
function drawNetworkMap() {
  const wrap   = $('mapWrap');
  const canvas = $('topoCanvas');
  const empty  = $('mapEmpty');

  if (!discoveredHosts.length) {
    canvas.style.display = 'none';
    empty.style.display  = 'flex';
    return;
  }

  empty.style.display  = 'none';
  canvas.style.display = 'block';
  canvas.width  = wrap.clientWidth  || 900;
  canvas.height = wrap.clientHeight || 520;

  buildMapNodes(canvas.width, canvas.height);
  renderCanvas(canvas);
}

function buildMapNodes(W, H) {
  mapNodes = [];

  // Internet at top
  mapNodes.push({
    id: 'internet', label: 'INTERNET', sub: 'External Network',
    x: W / 2, y: 80, type: 'internet', online: true,
  });

  // Gateway (first host)
  const gw = discoveredHosts[0];
  mapNodes.push({
    id: gw.ip, label: 'GATEWAY', sub: gw.ip, extra: 'ONLINE',
    x: W / 2, y: 220, type: 'gateway', online: true, host: gw,
  });

  // Rest spread in arc
  const others = discoveredHosts.slice(1);
  const cx = W / 2;
  const cy = 390;
  const radius = Math.min(W / 2.6, 260);

  others.forEach((h, i) => {
    const angle = (Math.PI / (others.length + 1)) * (i + 1);
    const x = cx + radius * Math.cos(Math.PI - angle);
    const y = cy + Math.abs(Math.sin(angle)) * 60;
    const typeMap = ['desktop', 'server', 'printer', 'router', 'desktop', 'server'];
    mapNodes.push({
      id: h.ip, label: (h.vendor || 'HOST').split(' ')[0].toUpperCase(),
      sub: h.ip, extra: h.status === 'up' ? 'ONLINE' : 'OFFLINE',
      x, y, type: typeMap[i % typeMap.length],
      online: h.status === 'up', host: h,
    });
  });
}

function renderCanvas(canvas) {
  const ctx = canvas.getContext('2d');
  const W = canvas.width, H = canvas.height;

  ctx.clearRect(0, 0, W, H);
  ctx.save();
  ctx.translate(mapOffX, mapOffY);
  ctx.scale(mapZoom, mapZoom);

  // Draw links
  const intNode = mapNodes.find(n => n.type === 'internet');
  const gwNode  = mapNodes.find(n => n.type === 'gateway');

  if (intNode && gwNode) drawLink(ctx, intNode, gwNode, true);
  mapNodes.forEach(n => {
    if (n.type !== 'internet' && n.type !== 'gateway' && gwNode) {
      drawLink(ctx, gwNode, n, false);
    }
  });

  mapNodes.forEach(n => drawNode(ctx, n));
  ctx.restore();
}

function drawLink(ctx, a, b, solid) {
  ctx.beginPath();
  ctx.setLineDash(solid ? [] : [8, 6]);
  ctx.strokeStyle = solid ? 'rgba(0,229,255,0.3)' : 'rgba(0,229,255,0.15)';
  ctx.lineWidth   = 1.5;
  ctx.moveTo(a.x, a.y);
  ctx.lineTo(b.x, b.y);
  ctx.stroke();
  ctx.setLineDash([]);
}

function drawNode(ctx, n) {
  const cx = n.x, cy = n.y;
  const big  = n.type === 'internet' || n.type === 'gateway';
  const sz   = big ? 58 : 48;
  const bx = cx - sz / 2 - 8, by = cy - sz / 2 - 8;
  const bw = sz + 16, bh = sz + 16;

  ctx.fillStyle   = big ? '#0c1825' : '#0a1520';
  ctx.strokeStyle = big
    ? 'rgba(0,229,255,0.45)'
    : n.online
      ? 'rgba(0,230,118,0.25)'
      : 'rgba(68,85,102,0.35)';
  ctx.lineWidth = 1.5;
  roundRect(ctx, bx, by, bw, bh, 10);
  ctx.fill();
  ctx.stroke();

  // Icon
  const icons = { internet: '◎', gateway: '●', desktop: '▪', server: '▪', printer: '▪', router: '◇' };
  ctx.fillStyle    = '#00e5ff';
  ctx.font         = `${big ? 18 : 14}px Arial`;
  ctx.textAlign    = 'center';
  ctx.textBaseline = 'middle';
  ctx.shadowColor  = '#00e5ff';
  ctx.shadowBlur   = 10;
  ctx.fillText(icons[n.type] || '▪', cx, cy - 4);
  ctx.shadowBlur   = 0;

  // Labels
  ctx.fillStyle    = '#e5edf6';
  ctx.font         = `bold ${big ? 12 : 11}px Arial`;
  ctx.textBaseline = 'top';
  ctx.fillText(n.label, cx, cy + sz / 2 - 8);

  ctx.fillStyle = big ? 'rgba(0,229,255,0.85)' : '#6f7e91';
  ctx.font      = '10px monospace';
  ctx.fillText(n.sub, cx, cy + sz / 2 + 4);

  if (n.extra) {
    ctx.fillStyle = n.extra === 'ONLINE' ? '#00e676' : '#445566';
    ctx.font      = 'bold 9px Arial';
    ctx.fillText(n.extra, cx, cy + sz / 2 + 16);
  }

  ctx.textAlign    = 'left';
  ctx.textBaseline = 'alphabetic';
}

function roundRect(ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.lineTo(x + w - r, y); ctx.arcTo(x + w, y,     x + w, y + r,     r);
  ctx.lineTo(x + w, y + h - r); ctx.arcTo(x + w, y + h, x + w - r, y + h, r);
  ctx.lineTo(x + r, y + h); ctx.arcTo(x,     y + h, x,     y + h - r, r);
  ctx.lineTo(x,     y + r); ctx.arcTo(x,     y,     x + r, y,         r);
  ctx.closePath();
}

/* Zoom */
function zoomMap(delta) {
  mapZoom = Math.max(0.4, Math.min(2.5, mapZoom + delta));
  $('zoomLabel').textContent = Math.round(mapZoom * 100) + '%';
  const c = $('topoCanvas');
  if (c.style.display !== 'none') renderCanvas(c);
}
function resetMapView() {
  mapZoom = 1; mapOffX = 0; mapOffY = 0;
  $('zoomLabel').textContent = '100%';
  const c = $('topoCanvas');
  if (c.style.display !== 'none') renderCanvas(c);
}
$('zoomIn').addEventListener('click', () => zoomMap(0.15));
$('zoomOut').addEventListener('click', () => zoomMap(-0.15));
$('zoomReset').addEventListener('click', resetMapView);

/* Drag-to-pan */
const canvas = $('topoCanvas');
canvas.addEventListener('mousedown', e => {
  mapDragging  = true;
  mapDragStart = { x: e.clientX, y: e.clientY };
  mapOffStart  = { x: mapOffX, y: mapOffY };
});
window.addEventListener('mousemove', e => {
  if (!mapDragging) return;
  mapOffX = mapOffStart.x + (e.clientX - mapDragStart.x);
  mapOffY = mapOffStart.y + (e.clientY - mapDragStart.y);
  if (canvas.style.display !== 'none') renderCanvas(canvas);
});
window.addEventListener('mouseup', () => (mapDragging = false));

/* Tooltip on hover */
canvas.addEventListener('mousemove', e => {
  if (mapDragging) return;
  const rect = canvas.getBoundingClientRect();
  const mx = (e.clientX - rect.left  - mapOffX) / mapZoom;
  const my = (e.clientY - rect.top   - mapOffY) / mapZoom;
  const tip = $('nodeTooltip');
  let hit = null;
  mapNodes.forEach(n => {
    if (Math.abs(mx - n.x) < 40 && Math.abs(my - n.y) < 40) hit = n;
  });
  if (hit) {
    $('ttIp').textContent  = hit.sub;
    $('ttInfo').innerHTML  = hit.host
      ? `Vendor: ${hit.host.vendor || '—'}<br>MAC: ${hit.host.mac || '—'}<br>Status: ${hit.host.status || '—'}`
      : hit.label;
    tip.style.display = 'block';
    tip.style.left    = (e.clientX - rect.left + 14) + 'px';
    tip.style.top     = (e.clientY - rect.top  - 10) + 'px';
  } else {
    tip.style.display = 'none';
  }
});

/* Resize observer */
new ResizeObserver(() => {
  const c = $('topoCanvas');
  const w = $('mapWrap');
  if (c.style.display !== 'none') {
    c.width  = w.clientWidth  || 900;
    c.height = w.clientHeight || 520;
    renderCanvas(c);
  }
}).observe($('mapWrap'));

/* ─────────────────────────────────────────────────────────────
   SSE STREAMING via fetch (POST + ReadableStream)
   Handles text/event-stream from Flask.
───────────────────────────────────────────────────────────── */
async function streamPost(url, payload, onEvent, onDone) {
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

    if (!res.body) {
      onDone();
      return;
    }

    const reader  = res.body.getReader();
    const decoder = new TextDecoder();
    let   buf     = '';

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      buf += decoder.decode(value, { stream: true });
      const lines = buf.split('\n');
      buf = lines.pop(); // keep incomplete line

      for (const line of lines) {
        if (!line.startsWith('data: ')) continue;
        try {
          const parsed = JSON.parse(line.slice(6));
          // Exploit streams send {line, done} directly; scan sends {event, data}
          if (parsed.event !== undefined) {
            onEvent(parsed);
            if (parsed.event === 'done') { onDone(); return; }
          } else {
            onEvent(parsed);
            if (parsed.done) { onDone(); return; }
          }
        } catch { /* skip malformed */ }
      }
    }
    onDone();
  } catch (err) {
    termLog('[ERROR] ' + err.message, 'c-red');
    onDone();
  }
}

/* ─────────────────────────────────────────────────────────────
   INIT
───────────────────────────────────────────────────────────── */
renderNseScripts();
loadBackendInfo();
console.log('BlueStrike frontend initialized.');
/* ═════════════════════════════════════════════════════════════
   MY SYSTEM — Frontend Logic
═════════════════════════════════════════════════════════════ */

// ── Extend PAGE_META ─────────────────────────────────────────
PAGE_META['my-system'] = ['My System', 'Live system monitor — OS, CPU, RAM, GPU, Network & Security Logs'];

// ── State ────────────────────────────────────────────────────
let _sysRefreshTimer = null;
let _logRefreshTimer = null;
let _currentSysSubtab = 'os';
let _sysDisplayedLogs = [];   // currently shown logs (for clear-view)

// ── Extend showPage to handle my-system ──────────────────────
const _origShowPage = showPage;
showPage = function(pageId, subtab) {
  _origShowPage(pageId);
  if (pageId === 'my-system') {
    const tab = subtab || _currentSysSubtab || 'os';
    switchSysTab(tab);
    fetchSystemStats();
    startSysAutoRefresh();
    startLogAutoRefresh();
  } else {
    stopSysAutoRefresh();
    stopLogAutoRefresh();
  }
};

// ── Navigation patch: handle subtab data attrs ───────────────
document.querySelectorAll('[data-page]').forEach(el => {
  el.addEventListener('click', () => {
    const page   = el.dataset.page;
    const subtab = el.dataset.subtab;
    showPage(page, subtab);
  });
});

// ── Sub-tab switching ─────────────────────────────────────────
function switchSysTab(tab) {
  _currentSysSubtab = tab;
  document.querySelectorAll('.sys-tab').forEach(b => {
    b.classList.toggle('active', b.dataset.subtab === tab);
  });
  document.querySelectorAll('.systab').forEach(d => {
    d.classList.toggle('active', d.id === `systab-${tab}`);
  });
  if (tab === 'services') fetchServices();
  if (tab === 'logs')     fetchLogs();
}

document.querySelectorAll('.sys-tab').forEach(btn => {
  btn.addEventListener('click', () => switchSysTab(btn.dataset.subtab));
});

// ── Refresh button ────────────────────────────────────────────
$('sysRefreshBtn').addEventListener('click', () => {
  fetchSystemStats();
  if (_currentSysSubtab === 'services') fetchServices();
  if (_currentSysSubtab === 'logs')     fetchLogs();
});

// ── Auto-refresh timers ───────────────────────────────────────
function startSysAutoRefresh() {
  stopSysAutoRefresh();
  _sysRefreshTimer = setInterval(fetchSystemStats, 5000);
}
function stopSysAutoRefresh() {
  if (_sysRefreshTimer) { clearInterval(_sysRefreshTimer); _sysRefreshTimer = null; }
}
function startLogAutoRefresh() {
  stopLogAutoRefresh();
  _logRefreshTimer = setInterval(() => {
    if (_currentSysSubtab === 'logs') fetchLogs();
  }, 3000);
}
function stopLogAutoRefresh() {
  if (_logRefreshTimer) { clearInterval(_logRefreshTimer); _logRefreshTimer = null; }
}

// ── Fetch system stats ────────────────────────────────────────
async function fetchSystemStats() {
  try {
    const res  = await fetch(`${API}/system/stats`);
    const data = await res.json();
    renderSystemStats(data);
    $('sysLastUpdate').textContent = 'Updated ' + new Date().toLocaleTimeString();
  } catch (e) {
    $('sysLastUpdate').textContent = '⚠ Backend offline';
  }
}

function renderSystemStats(d) {
  const cpu  = d.cpu  || {};
  const ram  = d.ram  || {};
  const disk = d.disk || {};
  const net  = d.network || {};
  const os   = d.os  || {};
  const gpu  = d.gpu  || {};

  // OS Banner
  $('sysOsName').textContent  = os.distro || os.system || 'Unknown OS';
  $('sysOsMeta').textContent  = `${os.machine || ''} | ${os.release || ''} | ${os.hostname || ''}`;
  $('sysUptime').textContent  = os.uptime || '--';

  // CPU
  $('cpuFreq').textContent    = cpu.freq_mhz ? `${cpu.freq_mhz} MHz` : '-- MHz';
  $('cpuUsage').textContent   = `${cpu.usage ?? '--'} %`;
  $('cpuTemp').textContent    = cpu.temp_c  ? `${cpu.temp_c} °C` : '-- °C';
  $('cpuCores').textContent   = cpu.cores || '--';
  $('cpuModel').textContent   = cpu.model  || '--';
  setBar('cpuFreqBar',  (cpu.freq_mhz || 0) / 5000 * 100);
  setBar('cpuUsageBar', cpu.usage || 0);

  // GPU
  $('gpuName').textContent    = gpu.name   || 'Unknown / Integrated';
  $('gpuUsage').textContent   = `${gpu.usage_pct ?? '--'} %`;
  $('gpuTemp').textContent    = gpu.temp_c ? `${gpu.temp_c} °C` : '-- °C';
  $('gpuMem').textContent     = gpu.mem_used_mb  ? `${gpu.mem_used_mb} MB / ${gpu.mem_total_mb} MB` : '-- MB';
  $('gpuPower').textContent   = gpu.power_w ? `${gpu.power_w} W` : '-- W';
  setBar('gpuUsageBar', gpu.usage_pct || 0);

  // Network
  $('netHostname').textContent = net.hostname || '--';
  $('netIp').textContent       = net.local_ip  || '--';
  const ifaceList = $('netIfaceList');
  ifaceList.innerHTML = (net.interfaces || []).map(i =>
    `<div class="sys-iface-row">
       <span class="sys-iface-name">${i.iface}</span>
       <span class="sys-iface-stat">↓ ${i.rx_mb} MB &nbsp; ↑ ${i.tx_mb} MB</span>
     </div>`
  ).join('') || '<div class="sys-iface-stat">No interfaces detected</div>';

  // RAM
  $('ramUsed').textContent = `${ram.used_gb ?? '--'} / ${ram.total_gb ?? '--'} GB`;
  $('ramPct').textContent  = `${ram.usage_pct ?? '--'} %`;
  $('ramFree').textContent = `${ram.free_gb ?? '--'} GB`;
  setBar('ramBar', ram.usage_pct || 0);

  // Disk
  $('diskUsed').textContent = `${disk.used_gb ?? '--'} / ${disk.total_gb ?? '--'} GB`;
  $('diskPct').textContent  = `${disk.usage_pct ?? '--'} %`;
  setBar('diskBar', disk.usage_pct || 0);
}

function setBar(id, pct) {
  const el = $(id);
  if (el) el.style.width = Math.min(100, Math.max(0, pct)) + '%';
}

// ── Fetch running services ────────────────────────────────────
async function fetchServices() {
  try {
    const res  = await fetch(`${API}/system/services`);
    const data = await res.json();
    renderServices(data.services || []);
  } catch (e) {
    $('svcTableBody').innerHTML = `<tr><td colspan="4" class="tbl-empty" style="color:var(--red)">⚠ Backend offline</td></tr>`;
  }
}

function renderServices(svcs) {
  $('svcCount').textContent = `${svcs.length} services`;
  const query = ($('svcSearch').value || '').toLowerCase();
  const filtered = svcs.filter(s =>
    s.name.toLowerCase().includes(query) ||
    (s.description || '').toLowerCase().includes(query)
  );
  if (!filtered.length) {
    $('svcTableBody').innerHTML = `<tr><td colspan="4" class="tbl-empty">No services found</td></tr>`;
    return;
  }
  $('svcTableBody').innerHTML = filtered.map(s => {
    const activeClass = s.active === 'active' ? 'svc-active' : 'svc-inactive';
    return `<tr>
      <td style="color:var(--cyan);font-weight:600">${escHtml(s.name)}</td>
      <td class="${activeClass}">${escHtml(s.active)}</td>
      <td style="color:var(--muted)">${escHtml(s.sub)}</td>
      <td style="color:var(--muted);font-size:11px">${escHtml(s.description)}</td>
    </tr>`;
  }).join('');
}

$('svcSearch').addEventListener('input', () => {
  // re-render with filter — refetch to get latest list
  fetchServices();
});

// ── Fetch security logs ───────────────────────────────────────
async function fetchLogs() {
  const level = $('logLevelFilter').value;
  const cat   = $('logCatFilter').value;
  try {
    const res  = await fetch(`${API}/system/logs?limit=200&level=${level}&category=${cat}`);
    const data = await res.json();
    renderLogs(data.logs || []);
  } catch (e) {
    $('logStream').innerHTML = `<div style="color:var(--red)">⚠ Backend offline</div>`;
  }
}

function renderLogs(logs) {
  if (!logs.length) {
    $('logStream').innerHTML = `<div class="sys-log-empty">No events match the current filter.</div>`;
    return;
  }
  $('logStream').innerHTML = logs.map(l => `
    <div class="sys-log-row">
      <span class="sys-log-ts">${escHtml(l.timestamp)}</span>
      <span class="sys-log-level level-${l.level}">${l.level}</span>
      <span class="sys-log-cat">[${l.category}]</span>
      <span class="sys-log-msg">${escHtml(l.message)}
        ${l.detail ? `<span class="sys-log-detail"> — ${escHtml(l.detail)}</span>` : ''}
      </span>
    </div>`).join('');
}

function escHtml(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// Filter change listeners
$('logLevelFilter').addEventListener('change', fetchLogs);
$('logCatFilter').addEventListener('change',   fetchLogs);
$('clearLogsBtn').addEventListener('click', () => {
  $('logStream').innerHTML = `<div class="sys-log-empty">Log view cleared. New events will appear on next refresh.</div>`;
});

// Scan / discovery / exploit security events are logged server-side by the
// backend routes (see _log_*_event in app.py), so no frontend hooks are
// needed here. (The previous version bound to a non-existent 'scanBtn' id
// and to [data-cve] attributes that were never rendered, so it never fired.)

console.log('MY SYSTEM module loaded.');

/* ═════════════════════════════════════════════════════════════
   BACKUP FILE — Frontend Logic (v2 — real file upload)
═════════════════════════════════════════════════════════════ */

if (typeof PAGE_META !== 'undefined') {
  PAGE_META['backup'] = ['Backup File', 'AES-256-GCM file encryption & secure key store'];
}

// ── State ─────────────────────────────────────────────────────
let _bkFiles    = [];   // FileList for encrypt
let _bkDecFile  = null; // Single File for decrypt

// ── Helpers ───────────────────────────────────────────────────
function bkLog(logId, msg, cls = 'bk-log-info') {
  const el = document.getElementById(logId);
  if (!el) return;
  const ts = new Date().toLocaleTimeString();
  el.innerHTML += `<div class="${cls}">[${ts}] ${msg}</div>`;
  el.scrollTop = el.scrollHeight;
}
function bkLogClear(logId) {
  const el = document.getElementById(logId);
  if (el) el.innerHTML = '';
}
function setPill(state, text) {
  const p = document.getElementById('bkStatusPill');
  if (!p) return;
  p.className = 'bk-status-pill ' + state;
  p.textContent = text;
}
function fmtSize(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024*1024) return (bytes/1024).toFixed(1) + ' KB';
  return (bytes/1024/1024).toFixed(2) + ' MB';
}
function escH(s) {
  return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// ── Tab switching ─────────────────────────────────────────────
function switchBkTab(tab) {
  document.querySelectorAll('.bk-tab').forEach(b =>
    b.classList.toggle('active', b.dataset.bktab === tab));
  document.querySelectorAll('.bktab').forEach(d =>
    d.classList.toggle('active', d.id === `bktab-${tab}`));
  if (tab === 'keystore') loadKeyStore();
}
document.querySelectorAll('.bk-tab').forEach(btn =>
  btn.addEventListener('click', () => switchBkTab(btn.dataset.bktab)));
document.querySelectorAll('[data-bktab]').forEach(el =>
  el.addEventListener('click', () => {
    if (typeof showPage === 'function') showPage('backup');
    switchBkTab(el.dataset.bktab);
  }));

// ── Password eye toggles ──────────────────────────────────────
function togglePass(inputId) {
  const el = document.getElementById(inputId);
  if (el) el.type = el.type === 'password' ? 'text' : 'password';
}
document.getElementById('bkPassEye').addEventListener('click',    () => togglePass('bkPassword'));
document.getElementById('bkDecPassEye').addEventListener('click', () => togglePass('bkDecPassword'));

// ── Password strength ─────────────────────────────────────────
document.getElementById('bkPassword').addEventListener('input', function () {
  const pw  = this.value;
  const bar = document.getElementById('bkStrengthBar');
  const lbl = document.getElementById('bkStrengthLabel');
  let score = 0;
  if (pw.length >= 8)           score++;
  if (pw.length >= 12)          score++;
  if (/[A-Z]/.test(pw))         score++;
  if (/[0-9]/.test(pw))         score++;
  if (/[^A-Za-z0-9]/.test(pw))  score++;
  const lvls = [
    {w:'0%',   bg:'transparent',   t:''},
    {w:'25%',  bg:'var(--red)',     t:'⚠ Weak'},
    {w:'50%',  bg:'var(--orange)',  t:'◑ Fair'},
    {w:'75%',  bg:'#f0c040',        t:'◕ Good'},
    {w:'90%',  bg:'var(--green)',   t:'✓ Strong'},
    {w:'100%', bg:'var(--cyan)',    t:'★ Very Strong'},
  ];
  const lv = lvls[Math.min(score, 5)];
  bar.style.width      = lv.w;
  bar.style.background = lv.bg;
  lbl.textContent      = lv.t;
});

// ══════════════════════════════════════════════════════════════
//  ENCRYPT — File selection (picker + drag & drop)
// ══════════════════════════════════════════════════════════════

function renderEncryptFileList(files) {
  _bkFiles = files;
  const listEl  = document.getElementById('bkFileList');
  const itemsEl = document.getElementById('bkFileItems');
  const countEl = document.getElementById('bkFileCount');

  if (!files || files.length === 0) {
    listEl.style.display = 'none';
    _bkFiles = [];
    return;
  }

  listEl.style.display = 'block';
  countEl.textContent  = `${files.length} file${files.length > 1 ? 's' : ''} selected`;

  itemsEl.innerHTML = Array.from(files).map(f =>
    `<div class="bk-file-item">
       <span>📄 ${escH(f.name)}</span>
       <span class="bk-file-size">${fmtSize(f.size)}</span>
     </div>`
  ).join('');

  // Auto-fill key name from first file if empty
  const keyInput = document.getElementById('bkKeyName');
  if (!keyInput.value) {
    keyInput.value = files[0].name.replace(/\.[^.]+$/, '').replace(/[^a-zA-Z0-9_-]/g, '-')
      + '-' + new Date().toISOString().slice(0, 10);
  }
}

// Choose file(s) button
document.getElementById('bkPickFileBtn').addEventListener('click', () => {
  document.getElementById('bkFilePicker').click();
});
document.getElementById('bkFilePicker').addEventListener('change', function () {
  if (this.files.length) renderEncryptFileList(this.files);
});

// Choose folder button
document.getElementById('bkPickFolderBtn').addEventListener('click', () => {
  document.getElementById('bkFolderPicker').click();
});
document.getElementById('bkFolderPicker').addEventListener('change', function () {
  if (this.files.length) renderEncryptFileList(this.files);
});

// Clear selection
document.getElementById('bkClearFiles').addEventListener('click', () => {
  _bkFiles = [];
  document.getElementById('bkFilePicker').value   = '';
  document.getElementById('bkFolderPicker').value = '';
  document.getElementById('bkFileList').style.display = 'none';
  document.getElementById('bkKeyName').value = '';
});

// Drag & drop on encrypt dropzone
const encDropzone = document.getElementById('bkDropzone');
encDropzone.addEventListener('dragover',  e => { e.preventDefault(); encDropzone.classList.add('dragover'); });
encDropzone.addEventListener('dragleave', () => encDropzone.classList.remove('dragover'));
encDropzone.addEventListener('drop', e => {
  e.preventDefault();
  encDropzone.classList.remove('dragover');
  const files = e.dataTransfer.files;
  if (files.length) renderEncryptFileList(files);
});

// ══════════════════════════════════════════════════════════════
//  ENCRYPT — Submit via FormData
// ══════════════════════════════════════════════════════════════

document.getElementById('bkEncryptBtn').addEventListener('click', async () => {
  const keyName = document.getElementById('bkKeyName').value.trim();
  const pw      = document.getElementById('bkPassword').value;
  const pw2     = document.getElementById('bkPasswordConfirm').value;

  if (!_bkFiles || _bkFiles.length === 0) return alert('Please select at least one file.');
  if (!keyName)      return alert('Please enter a Key Name.');
  if (pw.length < 8) return alert('Password must be at least 8 characters.');
  if (pw !== pw2)    return alert('Passwords do not match.');

  bkLogClear('bkEncLog');
  bkLog('bkEncLog', `Starting AES-256-GCM encryption...`, 'bk-log-info');
  bkLog('bkEncLog', `Files  : ${_bkFiles.length} selected`, 'bk-log-info');
  bkLog('bkEncLog', `Key    : ${keyName}`, 'bk-log-info');
  setPill('running', '⟳ Encrypting...');
  document.getElementById('bkEncryptBtn').disabled = true;

  try {
    const form = new FormData();
    form.append('key_name', keyName);
    form.append('password', pw);
    Array.from(_bkFiles).forEach(f => form.append('file', f));

    const res  = await fetch(`${API}/backup/encrypt`, { method: 'POST', body: form });
    const data = await res.json();

    if (data.ok) {
      bkLog('bkEncLog', `✓ Uploaded ${_bkFiles.length} file(s) to server`, 'bk-log-ok');
      bkLog('bkEncLog', `✓ Random AES-256 key generated`, 'bk-log-ok');
      bkLog('bkEncLog', `✓ Encrypted with AES-256-GCM (${data.crypto_lib})`, 'bk-log-ok');
      bkLog('bkEncLog', `✓ Key wrapped with PBKDF2-SHA256 (100k rounds)`, 'bk-log-ok');
      bkLog('bkEncLog', `✓ Key saved → keystore/${keyName}.bkkey  [ONE-TIME USE]`, 'bk-log-ok');
      bkLog('bkEncLog', `✓ Output  → ${data.out_file}`, 'bk-log-ok');
      bkLog('bkEncLog', `✓ Folder  → ${data.enc_dir}`, 'bk-log-ok');
      bkLog('bkEncLog', `✓ Size    → ${fmtSize(data.size_bytes)}`, 'bk-log-ok');
      bkLog('bkEncLog', `⚠ Key is ONE-TIME — auto-deletes after restore`, 'bk-log-warn');
      bkLog('bkEncLog', `━━━ DONE — file is secure 🔐 ━━━`, 'bk-log-ok');
      setPill('done', '✓ Encrypted');

      // Reset form
      _bkFiles = [];
      document.getElementById('bkFilePicker').value   = '';
      document.getElementById('bkFolderPicker').value = '';
      document.getElementById('bkFileList').style.display = 'none';
      document.getElementById('bkKeyName').value         = '';
      document.getElementById('bkPassword').value        = '';
      document.getElementById('bkPasswordConfirm').value = '';
      document.getElementById('bkStrengthBar').style.width = '0%';
      document.getElementById('bkStrengthLabel').textContent = '';

      if (document.getElementById('bktab-keystore').classList.contains('active')) loadKeyStore();
    } else {
      bkLog('bkEncLog', `✗ Error: ${data.error}`, 'bk-log-error');
      setPill('error', '✗ Failed');
    }
  } catch (e) {
    bkLog('bkEncLog', `✗ Network error: ${e.message}`, 'bk-log-error');
    setPill('error', '✗ Error');
  }
  document.getElementById('bkEncryptBtn').disabled = false;
});

// ══════════════════════════════════════════════════════════════
//  DECRYPT — File selection (picker + drag & drop)
// ══════════════════════════════════════════════════════════════

function renderDecryptFile(file) {
  _bkDecFile = file;
  const listEl  = document.getElementById('bkDecFileList');
  const nameEl  = document.getElementById('bkDecFileName');
  if (!file) { listEl.style.display = 'none'; return; }
  listEl.style.display = 'block';
  nameEl.innerHTML = `<span style="color:var(--cyan)">🔒 ${escH(file.name)}</span>
                      <span class="bk-file-size">${fmtSize(file.size)}</span>`;

  // Auto-fill key name from filename
  const keyIn = document.getElementById('bkDecKeyName');
  if (!keyIn.value) {
    keyIn.value = file.name.replace('.bkenc', '').replace(/\.[^.]+$/, '');
  }
}

document.getElementById('bkDecPickBtn').addEventListener('click', () =>
  document.getElementById('bkDecFilePicker').click());
document.getElementById('bkDecFilePicker').addEventListener('change', function () {
  if (this.files[0]) renderDecryptFile(this.files[0]);
});
document.getElementById('bkDecClearFile').addEventListener('click', () => {
  _bkDecFile = null;
  document.getElementById('bkDecFilePicker').value = '';
  document.getElementById('bkDecFileList').style.display = 'none';
  document.getElementById('bkDecKeyName').value = '';
});

// Drag & drop on decrypt dropzone
const decDropzone = document.getElementById('bkDecDropzone');
decDropzone.addEventListener('dragover',  e => { e.preventDefault(); decDropzone.classList.add('dragover'); });
decDropzone.addEventListener('dragleave', () => decDropzone.classList.remove('dragover'));
decDropzone.addEventListener('drop', e => {
  e.preventDefault();
  decDropzone.classList.remove('dragover');
  const f = e.dataTransfer.files[0];
  if (f) {
    if (!f.name.endsWith('.bkenc')) {
      alert('Please drop a .bkenc file.');
      return;
    }
    renderDecryptFile(f);
  }
});

// ══════════════════════════════════════════════════════════════
//  DECRYPT — Submit via FormData
// ══════════════════════════════════════════════════════════════

document.getElementById('bkDecryptBtn').addEventListener('click', async () => {
  const keyName = document.getElementById('bkDecKeyName').value.trim();
  const pw      = document.getElementById('bkDecPassword').value;

  if (!_bkDecFile) return alert('Please select a .bkenc file.');
  if (!keyName)    return alert('Please enter the Key Name.');
  if (!pw)         return alert('Please enter your Master Password.');

  bkLogClear('bkDecLog');
  bkLog('bkDecLog', `Starting decryption...`, 'bk-log-info');
  bkLog('bkDecLog', `File : ${_bkDecFile.name}`, 'bk-log-info');
  bkLog('bkDecLog', `Key  : ${keyName}`, 'bk-log-info');
  setPill('running', '⟳ Decrypting...');
  document.getElementById('bkDecryptBtn').disabled = true;

  try {
    const form = new FormData();
    form.append('key_name', keyName);
    form.append('password', pw);
    form.append('file', _bkDecFile);

    const res  = await fetch(`${API}/backup/decrypt`, { method: 'POST', body: form });
    const data = await res.json();

    if (data.ok) {
      bkLog('bkDecLog', `✓ File uploaded to server`, 'bk-log-ok');
      bkLog('bkDecLog', `✓ Key loaded from keystore/${keyName}.bkkey`, 'bk-log-ok');
      bkLog('bkDecLog', `✓ PBKDF2-SHA256 key derivation...`, 'bk-log-ok');
      bkLog('bkDecLog', `✓ AES-256-GCM decryption complete`, 'bk-log-ok');
      bkLog('bkDecLog', `✓ Restored → ${data.out_path}`, 'bk-log-ok');
      bkLog('bkDecLog', `✓ Size    → ${fmtSize(data.size_bytes)}`, 'bk-log-ok');
      if (data.key_deleted) {
        bkLog('bkDecLog', `🗑 Key "${keyName}" auto-deleted (one-time use)`, 'bk-log-warn');
      }
      bkLog('bkDecLog', `━━━ DONE — file restored 🔓 ━━━`, 'bk-log-ok');
      setPill('done', '✓ Restored');

      // Reset form
      _bkDecFile = null;
      document.getElementById('bkDecFilePicker').value = '';
      document.getElementById('bkDecFileList').style.display = 'none';
      document.getElementById('bkDecKeyName').value    = '';
      document.getElementById('bkDecPassword').value   = '';

      if (document.getElementById('bktab-keystore').classList.contains('active')) loadKeyStore();
    } else {
      bkLog('bkDecLog', `✗ Error: ${data.error}`, 'bk-log-error');
      setPill('error', '✗ Failed');
    }
  } catch (e) {
    bkLog('bkDecLog', `✗ Network error: ${e.message}`, 'bk-log-error');
    setPill('error', '✗ Error');
  }
  document.getElementById('bkDecryptBtn').disabled = false;
});

// ══════════════════════════════════════════════════════════════
//  KEY STORE
// ══════════════════════════════════════════════════════════════

let _ksDeleteTarget = null;

document.getElementById('bkLoadKeysBtn').addEventListener('click', async () => {
  try {
    const res  = await fetch(`${API}/backup/keys`);
    const data = await res.json();
    if (!data.keys.length) return alert('No keys found in keystore.');
    const names = data.keys.map(k => k.key_name).join('\n• ');
    alert('Available keys:\n• ' + names);
  } catch (e) { alert('Could not load keys: ' + e.message); }
});

async function loadKeyStore() {
  try {
    const res  = await fetch(`${API}/backup/keys`);
    const data = await res.json();
    const ksPath = document.getElementById('ksPathInput');
    if (ksPath) ksPath.value = data.keystore_dir || 'keystore/';
    renderKeyTable(data.keys || []);
  } catch (e) {
    const tb = document.getElementById('ksTableBody');
    if (tb) tb.innerHTML = `<tr><td colspan="5" class="tbl-empty" style="color:var(--red)">⚠ Backend offline</td></tr>`;
  }
}

function renderKeyTable(keys) {
  const searchEl = document.getElementById('ksSearch');
  const query    = searchEl ? searchEl.value.toLowerCase() : '';
  const filtered = keys.filter(k =>
    k.key_name.toLowerCase().includes(query) ||
    (k.source_file || '').toLowerCase().includes(query));

  const tb = document.getElementById('ksTableBody');
  if (!tb) return;
  if (!filtered.length) {
    tb.innerHTML = `<tr><td colspan="5" class="tbl-empty">No keys found</td></tr>`;
    return;
  }
  tb.innerHTML = filtered.map(k => `
    <tr>
      <td style="color:var(--cyan);font-weight:700">${escH(k.key_name)}</td>
      <td style="color:var(--muted);font-size:11px">${escH(k.created)}</td>
      <td><span style="color:var(--green);font-size:11px">${escH(k.algorithm)}</span></td>
      <td style="color:var(--muted);font-size:11px;max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">
        ${escH(k.source_file)}</td>
      <td>
        <button class="ks-action-btn" onclick="ksUseKey('${escH(k.key_name)}')">Use</button>
        <button class="ks-action-btn del" onclick="ksConfirmDelete('${escH(k.key_name)}')">🗑</button>
      </td>
    </tr>`).join('');
}

function ksUseKey(name) {
  document.getElementById('bkDecKeyName').value = name;
  switchBkTab('decrypt');
}
function ksConfirmDelete(name) {
  _ksDeleteTarget = name;
  document.getElementById('ksDeleteKeyName').textContent = name;
  document.getElementById('ksDeleteModal').style.display = 'flex';
}

const ksDeleteClose   = document.getElementById('ksDeleteClose');
const ksDeleteCancel  = document.getElementById('ksDeleteCancel');
const ksDeleteConfirm = document.getElementById('ksDeleteConfirm');
const ksRefreshBtn    = document.getElementById('ksRefreshBtn');
const ksSearchEl      = document.getElementById('ksSearch');

if (ksDeleteClose)   ksDeleteClose.addEventListener('click',  () => document.getElementById('ksDeleteModal').style.display = 'none');
if (ksDeleteCancel)  ksDeleteCancel.addEventListener('click', () => document.getElementById('ksDeleteModal').style.display = 'none');
if (ksDeleteConfirm) ksDeleteConfirm.addEventListener('click', async () => {
  if (!_ksDeleteTarget) return;
  try {
    await fetch(`${API}/backup/keys/${encodeURIComponent(_ksDeleteTarget)}`, { method: 'DELETE' });
    document.getElementById('ksDeleteModal').style.display = 'none';
    loadKeyStore();
  } catch (e) { alert('Delete failed: ' + e.message); }
});
if (ksRefreshBtn) ksRefreshBtn.addEventListener('click', loadKeyStore);
if (ksSearchEl)   ksSearchEl.addEventListener('input', loadKeyStore);

// ── Check crypto lib on load ──────────────────────────────────
async function checkBackupReady() {
  try {
    const res  = await fetch(`${API}/backup/status`);
    const data = await res.json();
    if (!data.ready) {
      const logEl = document.getElementById('bkEncLog');
      if (logEl) logEl.innerHTML = `<div class="bk-log-error">
⚠ No crypto library found.<br>
Run: <b>pip install pycryptodome</b> then restart app.py</div>`;
    }
  } catch (_) {}
}
checkBackupReady();

console.log('Backup File v2 module loaded.');

/* ═════════════════════════════════════════════════════════════
   PACKET SNIFFER — Frontend Logic
   Live SSE capture, protocol dissection, security alerts, stats,
   follow-TCP-stream and exports. Backend: /api/sniff/* in app.py
═════════════════════════════════════════════════════════════ */

if (typeof PAGE_META !== 'undefined') {
  PAGE_META['packet-sniffer'] =
    ['Packet Sniffer', 'Live scapy capture with protocol dissection & threat detection'];
}

// ── State ─────────────────────────────────────────────────────
let psRunning      = false;
let psPackets      = [];            // ring buffer of captured packets
let psAlerts       = [];
let psSelected     = null;
let psDisplayFilter = '';
let psBuffer       = [];            // packets awaiting render
let psFlushTimer   = null;
let psStartTime    = 0;
const PS_MAX       = 10000;         // cap kept in memory
const PS_MAX_ROWS  = 5000;          // cap rendered rows

const PS_PROTO_COLORS = {
  TCP:'rgba(52,152,219,.14)', UDP:'rgba(155,89,182,.14)', HTTP:'rgba(0,230,118,.14)',
  HTTPS:'rgba(39,174,96,.14)', DNS:'rgba(241,196,15,.14)', DHCP:'rgba(230,126,34,.14)',
  ARP:'rgba(231,76,60,.14)', ICMP:'rgba(149,165,166,.14)', SSH:'rgba(22,160,133,.14)',
  FTP:'rgba(243,156,18,.14)', SMTP:'rgba(192,57,43,.16)', TELNET:'rgba(142,68,173,.16)',
  RDP:'rgba(41,128,185,.14)', MySQL:'rgba(211,84,0,.16)', SMB:'rgba(192,57,43,.18)',
  NetBIOS:'rgba(142,68,173,.18)', NTP:'rgba(26,188,156,.14)', SNMP:'rgba(125,60,152,.16)',
};
function psRowColor(protocols) {
  for (let i = protocols.length - 1; i >= 0; i--) {
    if (PS_PROTO_COLORS[protocols[i]]) return PS_PROTO_COLORS[protocols[i]];
  }
  return 'transparent';
}

// ── Interfaces ────────────────────────────────────────────────
async function loadSniffInterfaces() {
  try {
    const res  = await fetch(`${API}/sniff/interfaces`);
    const data = await res.json();
    const sel = $('psInterface');
    sel.innerHTML = '<option value="any">any (all interfaces)</option>';
    (data.interfaces || []).forEach(i => {
      const o = document.createElement('option');
      o.value = i; o.textContent = i; sel.appendChild(o);
    });
    if (!data.scapy) {
      $('psBadge').className = 'badge-ready';
      $('psBadge').innerHTML = '<span></span> NO SCAPY';
    }
  } catch { /* backend offline — leave default */ }
}

// ── Start / Stop / Clear ──────────────────────────────────────
function startSniff() {
  if (psRunning) return;
  const iface  = $('psInterface').value;
  const filter = $('psFilter').value.trim();

  psRunning = true;
  psPackets = []; psAlerts = []; psBuffer = []; psSelected = null;
  psStartTime = Date.now();
  $('psTableBody').innerHTML = '';
  $('psAlertList').innerHTML = '<div class="tbl-empty">No alerts yet</div>';
  $('psTree').innerHTML = '<div class="tbl-empty">Select a packet</div>';
  $('psDtab-hex').textContent = '';
  $('psDtab-security').textContent = '';
  $('psDtab-raw').textContent = '';
  psSetStat('psStatTotal', 0); psSetStat('psStatSusp', 0);
  psSetStat('psStatAlerts', 0); $('psStatRate').textContent = '-- /s';

  $('psStartBtn').disabled = true;
  $('psStopBtn').disabled  = false;
  $('psFollowBtn').disabled = false;
  $('psBadge').className = 'badge-scanning';
  $('psBadge').innerHTML = '<span></span> CAPTURING';

  if (psFlushTimer) clearInterval(psFlushTimer);
  psFlushTimer = setInterval(flushSniffBuffer, 120);

  streamPost(`${API}/sniff/start`, { interface: iface, filter }, handleSniffEvent, finishSniff);
}

function handleSniffEvent(ev) {
  const { event, data } = ev;
  if (event === 'packet') {
    psBuffer.push(data);
  } else if (event === 'alert') {
    addPsAlert(data);
  } else if (event === 'error') {
    psModalAlert('Capture Error', data);
    finishSniff();
  } else if (event === 'started') {
    // capture confirmed running
  }
}

function finishSniff() {
  psRunning = false;
  if (psFlushTimer) { clearInterval(psFlushTimer); psFlushTimer = null; }
  flushSniffBuffer();
  $('psStartBtn').disabled = false;
  $('psStopBtn').disabled  = true;
  $('psBadge').className = 'badge-ready';
  $('psBadge').innerHTML = '<span></span> STOPPED';
}

function stopSniff() {
  fetch(`${API}/sniff/stop`, { method: 'POST' }).catch(() => {});
  finishSniff();
}

function clearSniff() {
  stopSniff();
  psPackets = []; psAlerts = []; psBuffer = [];
  $('psTableBody').innerHTML = '<tr><td colspan="8" class="tbl-empty">Start a capture to see live packets</td></tr>';
  $('psAlertList').innerHTML = '<div class="tbl-empty">No alerts yet</div>';
  $('psTree').innerHTML = '<div class="tbl-empty">Select a packet</div>';
  $('psDtab-hex').textContent = $('psDtab-security').textContent = $('psDtab-raw').textContent = '';
  psSetStat('psStatTotal', 0); psSetStat('psStatSusp', 0); psSetStat('psStatAlerts', 0);
  $('psStatRate').textContent = '-- /s';
  $('psQuickStats').textContent = 'Waiting for packets…';
  $('psShownLabel').textContent = '0 shown';
  $('psBadge').className = 'badge-ready';
  $('psBadge').innerHTML = '<span></span> READY';
}

// ── Batched rendering (like the PyQt update timer) ────────────
function flushSniffBuffer() {
  if (!psBuffer.length) { updateSniffStats(); return; }
  const batch = psBuffer;
  psBuffer = [];

  const body = $('psTableBody');
  if (body.querySelector('.tbl-empty')) body.innerHTML = '';

  body.parentElement.style.pointerEvents = 'none';  // avoid reflow churn
  for (const pkt of batch) {
    psPackets.push(pkt);
    if (psPackets.length > PS_MAX) psPackets.shift();
    if (psDisplayFilter && !psMatchesFilter(pkt, psDisplayFilter)) continue;
    appendPsRow(pkt);
  }
  // Cap rendered rows
  while (body.rows.length > PS_MAX_ROWS) body.deleteRow(0);
  body.parentElement.style.pointerEvents = '';

  // Auto-scroll to newest
  const wrap = body.closest('.ps-table-wrap');
  if (wrap) wrap.scrollTop = wrap.scrollHeight;

  updateSniffStats();
  updateQuickStats();
}

function appendPsRow(pkt) {
  const body = $('psTableBody');
  const tr = document.createElement('tr');
  if (pkt.is_suspicious) tr.classList.add('ps-susp');
  else tr.style.background = psRowColor(pkt.protocols);
  tr._pkt = pkt;

  const src = pkt.src_port ? `${pkt.src_ip}:${pkt.src_port}` : (pkt.src_ip || '—');
  const dst = pkt.dst_port ? `${pkt.dst_ip}:${pkt.dst_port}` : (pkt.dst_ip || '—');
  const proto = pkt.protocols.length ? pkt.protocols[pkt.protocols.length - 1] : 'Unknown';

  tr.innerHTML =
    `<td class="ps-alert-dot" style="text-align:center">${pkt.is_suspicious ? '⚠' : ''}</td>` +
    `<td>${pkt.no}</td><td>${pkt.time}</td>` +
    `<td title="${escHtml(src)}">${escHtml(src)}</td>` +
    `<td title="${escHtml(dst)}">${escHtml(dst)}</td>` +
    `<td>${escHtml(proto)}</td><td>${pkt.length}</td>` +
    `<td title="${escHtml(pkt.info)}">${escHtml(pkt.info)}</td>`;

  tr.addEventListener('click', () => selectPsPacket(tr));
  body.appendChild(tr);
}

// ── Selection → detail panes ──────────────────────────────────
function selectPsPacket(tr) {
  $$('#psTableBody tr').forEach(r => r.classList.remove('ps-selected'));
  tr.classList.add('ps-selected');
  const pkt = tr._pkt;
  psSelected = pkt;
  renderPsTree(pkt);
  $('psDtab-hex').textContent = pkt.hex || '(no data)';
  $('psDtab-security').textContent = psSecurityText(pkt);
  $('psDtab-raw').textContent = psRawText(pkt);
}

function renderPsTree(pkt) {
  const rows = [];
  const node = (cls, label, val) =>
    rows.push(`<div class="ps-tree-node ${cls}">${val !== undefined
      ? `<b>${escHtml(label)}:</b> ${escHtml(String(val))}` : escHtml(label)}</div>`);

  node('root', `Frame — ${pkt.length} bytes on wire`);
  node('child', 'Arrival Time', pkt.timestamp);
  node('child', 'Protocols', pkt.protocols.join(' / '));

  if (pkt.src_mac || pkt.dst_mac) {
    node('root', 'Ethernet II');
    if (pkt.src_mac) node('child', 'Source MAC', pkt.src_mac);
    if (pkt.dst_mac) node('child', 'Destination MAC', pkt.dst_mac);
  }
  if (pkt.src_ip) {
    node('root', pkt.protocols.includes('IPv6') ? 'Internet Protocol v6' : 'Internet Protocol v4');
    node('child', 'Source Address', pkt.src_ip);
    node('child', 'Destination Address', pkt.dst_ip);
    if (pkt.ttl) node('child', 'Time to Live', pkt.ttl);
  }
  if (pkt.src_port) {
    node('root', pkt.protocols.includes('TCP') ? 'Transmission Control Protocol' : 'User Datagram Protocol');
    node('child', 'Source Port', pkt.src_port);
    node('child', 'Destination Port', pkt.dst_port);
    if (pkt.flags) node('child', 'Flags', pkt.flags);
    if (pkt.protocols.includes('TCP')) {
      node('child', 'Window', pkt.window);
      node('child', 'Seq', pkt.seq);
      node('child', 'Ack', pkt.ack);
    }
  }
  if (pkt.is_suspicious) node('root', '⚠️ Suspicious: ' + pkt.reasons.join(', '));
  $('psTree').innerHTML = rows.join('');
}

function psSecurityText(pkt) {
  if (!pkt.is_suspicious) {
    return 'No suspicious activity detected in this packet.\n\nThis appears to be normal network traffic.';
  }
  let t = '⚠️ SUSPICIOUS PACKET DETECTED ⚠️\n\nReasons:\n';
  pkt.reasons.forEach(r => t += `  • ${r}\n`);
  t += '\nThis packet may indicate:\n  • Network reconnaissance\n  • Attack attempt\n  • Misconfiguration\n  • Malicious activity\n';
  if (pkt.protocols.includes('ARP'))    t += '\n⚠️ ARP packets can be used for ARP spoofing attacks!';
  if (pkt.protocols.includes('ICMP'))   t += '\n⚠️ ICMP can be used for network mapping and DoS!';
  if (pkt.protocols.includes('TELNET')) t += '\n⚠️ Telnet is unencrypted — credentials can be intercepted!';
  if (pkt.protocols.includes('SMB'))    t += '\n⚠️ SMB is often targeted by ransomware and exploits!';
  if (pkt.flags && pkt.flags.includes('SYN') && !pkt.flags.includes('ACK'))
    t += '\n⚠️ SYN-only packets may indicate port scanning!';
  if (pkt.ttl === 0) t += '\n⚠️ TTL=0 is highly unusual and may indicate an attack!';
  return t;
}

function psRawText(pkt) {
  let t = `Protocols : ${pkt.protocols.join(' / ')}\nInfo      : ${pkt.info}\n`;
  t += `Length    : ${pkt.length} bytes\n`;
  if (pkt.flags)  t += `TCP Flags : ${pkt.flags}\n`;
  t += '\n── Payload (printable) ──\n';
  t += pkt.payload ? pkt.payload : '[no application payload]';
  return t;
}

// ── Display filter (ported packet_matches_filter) ─────────────
function psMatchesFilter(pkt, expr) {
  if (!expr) return true;
  const fl = expr.toLowerCase();
  const info = (pkt.info || '').toLowerCase();
  const checks = {
    tcp: pkt.protocols.includes('TCP'), udp: pkt.protocols.includes('UDP'),
    http: pkt.protocols.includes('HTTP'), https: pkt.protocols.includes('HTTPS'),
    dns: pkt.protocols.includes('DNS'), dhcp: pkt.protocols.includes('DHCP'),
    arp: pkt.protocols.includes('ARP'), icmp: pkt.protocols.includes('ICMP'),
    ssh: pkt.protocols.includes('SSH'), ftp: pkt.protocols.includes('FTP'),
    suspicious: pkt.is_suspicious,
  };
  for (const [proto, ok] of Object.entries(checks)) {
    if (new RegExp(`\\b${proto}\\b`).test(fl) && !ok) return false;
  }
  const parts = expr.split(/\s+/);
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i].toLowerCase();
    if ((p === 'host' || p === 'src' || p === 'dst') && parts[i + 1]) {
      const ip = parts[i + 1];
      if ((p === 'host' || p === 'src') && ip !== pkt.src_ip &&
          (p === 'host' || p === 'dst') && ip !== pkt.dst_ip) return false;
      if (p === 'src' && ip !== pkt.src_ip) return false;
      if (p === 'dst' && ip !== pkt.dst_ip) return false;
    }
    if (p === 'port' && parts[i + 1]) {
      const port = parts[i + 1];
      if (port !== pkt.src_port && port !== pkt.dst_port) return false;
    }
  }
  if (!/\b(tcp|udp|http|https|dns|dhcp|arp|icmp|ssh|ftp|suspicious|host|src|dst|port)\b/.test(fl)) {
    return info.includes(fl);
  }
  return true;
}

function applyPsDisplayFilter() {
  psDisplayFilter = $('psDisplayFilter').value.trim();
  const body = $('psTableBody');
  body.innerHTML = '';
  const matches = psPackets.filter(p => psMatchesFilter(p, psDisplayFilter));
  matches.slice(-PS_MAX_ROWS).forEach(appendPsRow);
  if (!matches.length) body.innerHTML = '<tr><td colspan="8" class="tbl-empty">No packets match the filter</td></tr>';
  $('psShownLabel').textContent = `${matches.length} shown`;
}
function clearPsDisplayFilter() {
  $('psDisplayFilter').value = '';
  psDisplayFilter = '';
  applyPsDisplayFilter();
}

// ── Stats ─────────────────────────────────────────────────────
function psSetStat(id, v) { $(id).textContent = v; }

function updateSniffStats() {
  psSetStat('psStatTotal', psPackets.length);
  psSetStat('psStatSusp', psPackets.reduce((n, p) => n + (p.is_suspicious ? 1 : 0), 0));
  psSetStat('psStatAlerts', psAlerts.length);
  const shown = $('psTableBody').querySelectorAll('tr:not(:has(.tbl-empty))').length;
  $('psShownLabel').textContent = `${shown} shown`;
  const elapsed = (Date.now() - psStartTime) / 1000;
  if (psRunning && elapsed > 0) {
    $('psStatRate').textContent = (psPackets.length / elapsed).toFixed(1) + ' /s';
  }
}

function updateQuickStats() {
  if (!psPackets.length) return;
  const counts = {};
  psPackets.slice(-100).forEach(p => p.protocols.forEach(pr => counts[pr] = (counts[pr] || 0) + 1));
  let t = `Total Packets : ${psPackets.length}\n`;
  t += `Suspicious    : ${psPackets.reduce((n, p) => n + (p.is_suspicious ? 1 : 0), 0)}\n`;
  t += `Alerts        : ${psAlerts.length}\n\nRecent Protocols:\n`;
  Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 6)
    .forEach(([k, v]) => t += `  ${k.padEnd(8)} ${v}\n`);
  $('psQuickStats').textContent = t;
}

// ── Alerts ────────────────────────────────────────────────────
function addPsAlert(alert) {
  psAlerts.push(alert);
  const list = $('psAlertList');
  if (list.querySelector('.tbl-empty')) list.innerHTML = '';
  const div = document.createElement('div');
  div.className = `ps-alert-item sev-${alert.severity}`;
  div.innerHTML =
    `<div class="ps-a-top"><span class="ps-a-type">${escHtml(alert.type)}</span>` +
    `<span class="ps-a-time">${escHtml(alert.time)} · ${escHtml(alert.severity)}</span></div>` +
    `<div class="ps-a-desc">${escHtml(alert.description)}</div>`;
  list.insertBefore(div, list.firstChild);
  while (list.children.length > 100) list.removeChild(list.lastChild);
  $('psAlertCount').textContent = `${psAlerts.length} active`;
  psSetStat('psStatAlerts', psAlerts.length);
}

// ── Modal helpers ─────────────────────────────────────────────
function psOpenModal(title, html) {
  $('psModalTitle').textContent = title;
  $('psModalBody').innerHTML = html;
  $('psModal').classList.add('open');
}
function psCloseModal() { $('psModal').classList.remove('open'); }
function psModalAlert(title, msg) { psOpenModal(title, `<p style="color:var(--muted)">${escHtml(msg)}</p>`); }

// ── Statistics dialogs ────────────────────────────────────────
function psProtocolStats() {
  if (!psPackets.length) return psModalAlert('Protocols', 'No packets captured yet.');
  const stats = {}, susp = {};
  psPackets.forEach(p => {
    p.protocols.forEach(pr => stats[pr] = (stats[pr] || 0) + 1);
    if (p.is_suspicious) p.reasons.forEach(r => susp[r] = (susp[r] || 0) + 1);
  });
  let html = psStatTable(['Protocol', 'Count'], Object.entries(stats).sort((a, b) => b[1] - a[1]));
  if (Object.keys(susp).length) {
    html += '<div class="ps-modal-section" style="margin-top:14px"><h4>Suspicious Activity</h4></div>';
    html += psStatTable(['Reason', 'Count'], Object.entries(susp).sort((a, b) => b[1] - a[1]));
  }
  psOpenModal('Protocol Hierarchy', html);
}

function psEndpointStats() {
  if (!psPackets.length) return psModalAlert('Endpoints', 'No packets captured yet.');
  const ep = {};
  const get = ip => ep[ip] || (ep[ip] = { sent: 0, recv: 0, bytes: 0, susp: 0 });
  psPackets.forEach(p => {
    if (p.src_ip) { const e = get(p.src_ip); e.sent++; e.bytes += p.length; if (p.is_suspicious) e.susp++; }
    if (p.dst_ip) { get(p.dst_ip).recv++; }
  });
  const rows = Object.entries(ep).sort((a, b) => b[1].bytes - a[1].bytes)
    .map(([ip, e]) => [ip, e.sent, e.recv, e.bytes, e.susp]);
  psOpenModal('Endpoints', psStatTable(['IP', 'Sent', 'Received', 'Bytes', 'Suspicious'], rows));
}

function psSecurityStats() {
  if (!psAlerts.length) return psModalAlert('Security', 'No security alerts have been generated.');
  const types = {}, sev = {}, src = {};
  psAlerts.forEach(a => {
    types[a.type] = (types[a.type] || 0) + 1;
    sev[a.severity] = (sev[a.severity] || 0) + 1;
    src[a.source] = (src[a.source] || 0) + 1;
  });
  let html = `<div class="ps-modal-section"><h4>Severity Breakdown</h4>` +
    psStatTable(['Severity', 'Count'], Object.entries(sev).sort((a, b) => b[1] - a[1])) + '</div>';
  html += `<div class="ps-modal-section"><h4>Alert Types</h4>` +
    psStatTable(['Type', 'Count'], Object.entries(types).sort((a, b) => b[1] - a[1])) + '</div>';
  html += `<div class="ps-modal-section"><h4>Top Sources</h4>` +
    psStatTable(['Source', 'Alerts'], Object.entries(src).sort((a, b) => b[1] - a[1]).slice(0, 10)) + '</div>';
  psOpenModal('Security Statistics', html);
}

function psStatTable(headers, rows) {
  let h = '<div class="table-wrap"><table><thead><tr>' +
    headers.map(x => `<th>${escHtml(x)}</th>`).join('') + '</tr></thead><tbody>';
  rows.forEach(r => h += '<tr>' + r.map(c => `<td>${escHtml(String(c))}</td>`).join('') + '</tr>');
  return h + '</tbody></table></div>';
}

// ── Follow TCP stream ─────────────────────────────────────────
function psFollowStream() {
  if (!psSelected || !psSelected.protocols.includes('TCP'))
    return psModalAlert('Follow TCP Stream', 'Select a TCP packet first.');
  const a = psSelected;
  const stream = psPackets.filter(p => p.protocols.includes('TCP') && (
    (p.src_ip === a.src_ip && p.src_port === a.src_port && p.dst_ip === a.dst_ip && p.dst_port === a.dst_port) ||
    (p.src_ip === a.dst_ip && p.src_port === a.dst_port && p.dst_ip === a.src_ip && p.dst_port === a.src_port)
  ));
  if (!stream.length) return psModalAlert('Follow TCP Stream', 'No related packets found.');
  let text = '';
  stream.forEach(p => {
    const dir = (p.src_ip === a.src_ip && p.src_port === a.src_port) ? '→' : '←';
    const mark = p.is_suspicious ? '⚠️ ' : '';
    text += `${p.time} ${mark}${dir} ${p.payload || '[no payload]'}\n`;
  });
  psOpenModal(`TCP Stream — ${a.src_ip}:${a.src_port} ↔ ${a.dst_ip}:${a.dst_port}`,
              `<div class="ps-stream-text">${escHtml(text)}</div>`);
}

// ── Alert threshold config ────────────────────────────────────
async function psAlertConfig() {
  let cur = { arp_spoof: 2, ping_flood: 50, syn_flood: 100, port_scan: 20, icmp_redirect: 1, smb_attack: 5 };
  try { cur = (await (await fetch(`${API}/sniff/config`)).json()).thresholds || cur; } catch {}
  const labels = {
    arp_spoof: 'ARP Spoofing', ping_flood: 'Ping Flood (/s)', syn_flood: 'SYN Flood (/s)',
    port_scan: 'Port Scan (ports/10s)', icmp_redirect: 'ICMP Redirect', smb_attack: 'SMB Attacks',
  };
  let html = '<div class="ps-modal-section"><h4>Alert Thresholds</h4>';
  Object.keys(labels).forEach(k => {
    html += `<div class="ps-cfg-row"><label>${labels[k]}</label>` +
      `<input type="number" min="1" id="psCfg_${k}" value="${cur[k]}"></div>`;
  });
  html += '</div><button class="btn-start" id="psCfgSave" style="width:100%">Save Thresholds</button>';
  psOpenModal('Configure Alerts', html);
  $('psCfgSave').addEventListener('click', async () => {
    const body = {};
    Object.keys(labels).forEach(k => body[k] = parseInt($(`psCfg_${k}`).value, 10) || cur[k]);
    try {
      await fetch(`${API}/sniff/config`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
      });
      psCloseModal();
    } catch (e) { psModalAlert('Error', e.message); }
  });
}

// ── Exports ───────────────────────────────────────────────────
function psDownload(name, text, mime) {
  const blob = new Blob([text], { type: mime });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
function psExport(fmt) {
  if (!fmt) return;
  if (fmt === 'pcap') {
    if (!psPackets.length) return psModalAlert('Export', 'No packets to export.');
    window.open(`${API}/sniff/export/pcap`, '_blank');
    return;
  }
  if (!psPackets.length) return psModalAlert('Export', 'No packets to export.');
  const ts = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  if (fmt === 'csv') {
    let c = 'Suspicious,No,Time,Source,Destination,Protocol,Length,Info\n';
    psPackets.forEach(p => {
      const s = p.src_port ? `${p.src_ip}:${p.src_port}` : p.src_ip;
      const d = p.dst_port ? `${p.dst_ip}:${p.dst_port}` : p.dst_ip;
      c += `${p.is_suspicious},${p.no},${p.time},${s},${d},${p.protocols.join('/')},${p.length},"${(p.info||'').replace(/"/g,'""')}"\n`;
    });
    psDownload(`capture_${ts}.csv`, c, 'text/csv');
  } else if (fmt === 'json') {
    psDownload(`capture_${ts}.json`, JSON.stringify(psPackets, null, 2), 'application/json');
  } else if (fmt === 'txt') {
    let t = '';
    psPackets.forEach(p => {
      t += `Packet ${p.no}:\n`;
      if (p.is_suspicious) t += `  ⚠️ SUSPICIOUS: ${p.reasons.join(', ')}\n`;
      t += `  Time: ${p.time}\n  Source: ${p.src_ip}:${p.src_port}\n  Destination: ${p.dst_ip}:${p.dst_port}\n`;
      t += `  Protocols: ${p.protocols.join(', ')}\n  Length: ${p.length}\n  Info: ${p.info}\n\n`;
    });
    psDownload(`capture_${ts}.txt`, t, 'text/plain');
  }
}

// ── Wiring ────────────────────────────────────────────────────
(function initPacketSniffer() {
  const byId = id => document.getElementById(id);
  if (!byId('psStartBtn')) return;   // page not present

  byId('psStartBtn').addEventListener('click', startSniff);
  byId('psStopBtn').addEventListener('click', stopSniff);
  byId('psClearBtn').addEventListener('click', clearSniff);
  byId('psFilter').addEventListener('keydown', e => { if (e.key === 'Enter') startSniff(); });

  byId('psApplyDisplay').addEventListener('click', applyPsDisplayFilter);
  byId('psClearDisplay').addEventListener('click', clearPsDisplayFilter);
  byId('psDisplayFilter').addEventListener('keydown', e => { if (e.key === 'Enter') applyPsDisplayFilter(); });

  byId('psFollowBtn').addEventListener('click', psFollowStream);
  byId('psProtoStatsBtn').addEventListener('click', psProtocolStats);
  byId('psEndpointBtn').addEventListener('click', psEndpointStats);
  byId('psSecStatsBtn').addEventListener('click', psSecurityStats);
  byId('psAlertCfgBtn').addEventListener('click', psAlertConfig);
  byId('psExportSel').addEventListener('change', function () { psExport(this.value); this.value = ''; });

  byId('psModalClose').addEventListener('click', psCloseModal);
  byId('psModalOkBtn').addEventListener('click', psCloseModal);
  byId('psModal').addEventListener('click', e => { if (e.target === byId('psModal')) psCloseModal(); });

  // Detail sub-tabs
  document.querySelectorAll('.ps-dtab').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.ps-dtab').forEach(b => b.classList.toggle('active', b === btn));
      document.querySelectorAll('.ps-dpane').forEach(p =>
        p.classList.toggle('active', p.id === `psDtab-${btn.dataset.dtab}`));
    });
  });

  // Lazy-load interfaces when the page is opened (and once now)
  const navItem = document.querySelector('.menu-item[data-page="packet-sniffer"]');
  if (navItem) navItem.addEventListener('click', loadSniffInterfaces);
  loadSniffInterfaces();
})();

console.log('Packet Sniffer module loaded.');
