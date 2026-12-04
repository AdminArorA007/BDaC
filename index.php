<?php
declare(strict_types=1);

// ============================================================================
// CONFIGURATION (Keep 'data_dir' identical in both api.php and index.php)
// ============================================================================
$dataDirConfig = '/var/www/it-india.org/data/bdac';
$trustCloudflare = 'auto'; // 'auto' | true | false

// ============================================================================
// SECURITY HEADERS & IP-BOUND SESSION TOKEN
// ============================================================================
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('X-Robots-Tag: noindex, nofollow');
header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
header('Cache-Control: no-store, no-cache, must-revalidate');
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none';");

function resolvePrivateDataDirUi(string $configured): string
{
    $candidates = [];
    if (trim($configured) !== '') {
        $candidates[] = rtrim($configured, '/\\');
    }
    $docRoot = isset($_SERVER['DOCUMENT_ROOT']) ? @realpath((string) $_SERVER['DOCUMENT_ROOT']) : false;
    if ($docRoot) {
        $parent = dirname($docRoot);
        if ($parent !== $docRoot) {
            $candidates[] = $parent . '/.bdac_data_' . substr(hash('sha256', __DIR__), 0, 12);
        }
    }
    $candidates[] = rtrim(sys_get_temp_dir(), '/\\') . '/bdac_' . substr(hash('sha256', __DIR__), 0, 12);

    foreach ($candidates as $dir) {
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        if (is_dir($dir) && is_writable($dir)) {
            return $dir;
        }
    }
    $fallback = __DIR__ . '/.bdac_data';
    if (!is_dir($fallback)) {
        @mkdir($fallback, 0750, true);
    }
    return $fallback;
}

function ipInCidrUi(string $ip, string $cidr): bool
{
    if (strpos($cidr, '/') === false) {
        return $ip === $cidr;
    }
    [$subnet, $bitsStr] = explode('/', $cidr, 2);
    $ipBin = @inet_pton($ip);
    $subBin = @inet_pton($subnet);
    if ($ipBin === false || $subBin === false || strlen($ipBin) !== strlen($subBin)) {
        return false;
    }
    $bits = (int) $bitsStr;
    $fullBytes = intdiv($bits, 8);
    $remBits = $bits % 8;
    if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($subBin, 0, $fullBytes)) {
        return false;
    }
    if ($remBits > 0) {
        $mask = (0xFF << (8 - $remBits)) & 0xFF;
        if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($subBin[$fullBytes]) & $mask)) {
            return false;
        }
    }
    return true;
}

function getClientIpUi(bool|string $trustCf): string
{
    $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    $cfHeader = trim((string) ($_SERVER['HTTP_CF_CONNECTING_IP'] ?? ''));
    if ($cfHeader !== '' && filter_var($cfHeader, FILTER_VALIDATE_IP)) {
        if ($trustCf === true) {
            return $cfHeader;
        }
        if ($trustCf === 'auto') {
            $cfCidrs = [
                '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
                '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
                '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
                '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
                '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
                '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
            ];
            foreach ($cfCidrs as $cidr) {
                if (ipInCidrUi($remote, $cidr)) {
                    return $cfHeader;
                }
            }
        }
    }
    return $remote;
}

$dataDir = resolvePrivateDataDirUi($dataDirConfig);
$secretFile = $dataDir . '/.secret';
if (file_exists($secretFile) && strlen(trim((string) file_get_contents($secretFile))) >= 32) {
    $secret = trim((string) file_get_contents($secretFile));
} else {
    $secret = bin2hex(random_bytes(32));
    @file_put_contents($secretFile, $secret, LOCK_EX);
    @chmod($secretFile, 0600);
}

$clientIp = getClientIpUi($trustCloudflare);
$ipBin = @inet_pton($clientIp);
$ipNetKey = $ipBin === false
    ? $clientIp
    : (strlen($ipBin) === 16 ? bin2hex(substr($ipBin, 0, 8)) : bin2hex($ipBin));

$ts = (string) time();
$ua = substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255);
$sessionToken = $ts . '.' . hash_hmac('sha256', $ts . '|' . $ipNetKey . '|' . hash('sha256', $ua), $secret);
?>
<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Bulk Domain Availability Checker</title>
<style>
  :root {
    --bg: #f8fafc; --surface: #ffffff; --border: #e2e8f0;
    --text: #0f172a; --muted: #64748b; --primary: #2563eb; --primary-hover: #1d4ed8;
    --avail-bg: #f0fdf4; --avail-border: #bbf7d0; --avail-text: #15803d;
    --taken-bg: #fef2f2; --taken-border: #fecaca; --taken-text: #b91c1c;
    --warn-bg: #fffbeb; --warn-border: #fde68a; --warn-text: #b45309;
    --chip-bg: #f1f5f9;
  }
  [data-theme="dark"] {
    --bg: #0b1120; --surface: #1e293b; --border: #334155;
    --text: #f1f5f9; --muted: #94a3b8; --primary: #3b82f6; --primary-hover: #60a5fa;
    --avail-bg: rgba(22, 101, 52, 0.22); --avail-border: #166534; --avail-text: #4ade80;
    --taken-bg: rgba(153, 27, 27, 0.22); --taken-border: #991b1b; --taken-text: #f87171;
    --warn-bg: rgba(146, 64, 14, 0.25); --warn-border: #92400e; --warn-text: #fbbf24;
    --chip-bg: #0f172a;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.5; padding: 24px 16px;
  }
  .container { max-width: 820px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
  header h1 { font-size: 1.35rem; margin: 0; font-weight: 700; letter-spacing: -0.02em; }
  header p { margin: 2px 0 0; font-size: 0.85rem; color: var(--muted); }
  .icon-btn {
    background: var(--surface); border: 1px solid var(--border); color: var(--text);
    padding: 7px 12px; border-radius: 8px; cursor: pointer; font-size: 0.85rem;
  }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.04);
  }
  textarea {
    width: 100%; min-height: 76px; padding: 12px; border-radius: 8px;
    border: 1px solid var(--border); background: var(--bg); color: var(--text);
    font-size: 0.95rem; font-family: inherit; resize: vertical;
  }
  textarea:focus { outline: 2px solid var(--primary); border-color: transparent; }
  .tld-section { margin-top: 16px; }
  .tld-header { display: flex; justify-content: space-between; align-items: center; font-size: 0.82rem; color: var(--muted); margin-bottom: 8px; }
  .tld-actions button {
    background: none; border: none; color: var(--primary); cursor: pointer; font-size: 0.82rem; padding: 0 4px;
  }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
  .chip {
    padding: 5px 11px; border-radius: 999px; font-size: 0.82rem; font-weight: 500;
    border: 1px solid var(--border); background: var(--chip-bg); color: var(--muted);
    cursor: pointer; user-select: none; transition: all 0.12s ease;
  }
  .chip.active { background: var(--primary); color: #fff; border-color: var(--primary); }
  .custom-tld-row { display: flex; gap: 8px; margin-top: 8px; }
  .custom-tld-row input {
    flex: 1; max-width: 220px; padding: 7px 10px; border-radius: 8px;
    border: 1px solid var(--border); background: var(--bg); color: var(--text); font-size: 0.85rem;
  }
  .btn-primary {
    width: 100%; margin-top: 16px; padding: 12px; border: none; border-radius: 8px;
    background: var(--primary); color: #fff; font-size: 0.98rem; font-weight: 600;
    cursor: pointer; transition: background 0.15s;
  }
  .btn-primary:hover { background: var(--primary-hover); }
  .btn-primary:disabled { opacity: 0.6; cursor: not-allowed; }
  .progress-wrap { height: 4px; background: var(--border); border-radius: 4px; overflow: hidden; margin-top: 14px; display: none; }
  .progress-bar { height: 100%; width: 0%; background: var(--primary); transition: width 0.15s ease; }
  .notice {
    display: none; margin-top: 14px; padding: 10px 14px; border-radius: 8px; font-size: 0.88rem;
    background: var(--warn-bg); border: 1px solid var(--warn-border); color: var(--warn-text);
  }

  .toolbar {
    display: none; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;
    margin: 22px 0 12px; padding-bottom: 10px; border-bottom: 1px solid var(--border);
  }
  .toolbar-left { display: flex; align-items: center; gap: 12px; font-size: 0.9rem; }
  .toolbar-right { display: flex; gap: 8px; }
  .badge-timer {
    background: var(--chip-bg); border: 1px solid var(--border); padding: 2px 9px;
    border-radius: 999px; font-size: 0.78rem; color: var(--muted); font-weight: 600;
  }
  .results { display: flex; flex-direction: column; gap: 8px; }
  .row {
    display: flex; justify-content: space-between; align-items: center;
    padding: 12px 16px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--surface); font-size: 0.95rem;
  }
  .row.available { background: var(--avail-bg); border-color: var(--avail-border); }
  .row.taken { background: var(--taken-bg); border-color: var(--taken-border); }
  .row.error { background: var(--warn-bg); border-color: var(--warn-border); }
  .domain-name { font-weight: 600; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .meta { font-size: 0.75rem; color: var(--muted); margin-left: 8px; }
  .status-pill { font-weight: 600; font-size: 0.85rem; display: flex; align-items: center; gap: 8px; }
  .available .status-pill { color: var(--avail-text); }
  .taken .status-pill { color: var(--taken-text); }
  .error .status-pill { color: var(--warn-text); }
  .inspect-btn {
    background: var(--surface); border: 1px solid var(--border); color: var(--text);
    font-size: 0.75rem; padding: 3px 8px; border-radius: 6px; cursor: pointer;
  }
  dialog {
    border: 1px solid var(--border); border-radius: 12px; background: var(--surface);
    color: var(--text); max-width: 480px; width: 92%; padding: 20px;
  }
  dialog::backdrop { background: rgba(0,0,0,0.5); }
  .rdap-grid { display: grid; grid-template-columns: 110px 1fr; gap: 8px; font-size: 0.88rem; margin: 14px 0; }
  .rdap-label { color: var(--muted); font-weight: 600; }
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>Bulk Domain Availability Checker</h1>
      <p>Zero ads. Zero tracking. Direct RDAP &amp; DNS lookup.</p>
    </div>
    <button class="icon-btn" id="themeToggle" title="Toggle Dark/Light Mode">Theme</button>
  </header>

  <div class="card">
    <textarea id="domainInput" placeholder="Enter keywords or full domains (one per line or comma-separated)&#10;Example: thehsclub, mysideproject"></textarea>

    <div class="tld-section">
      <div class="tld-header">
        <span>Extensions to append to keywords:</span>
        <div class="tld-actions">
          <button type="button" onclick="selectGroup('Popular')">Popular</button> ·
          <button type="button" onclick="selectAll(true)">All</button> ·
          <button type="button" onclick="selectAll(false)">None</button>
        </div>
      </div>
      <div class="chips" id="tldChips"></div>
      <div class="custom-tld-row">
        <input type="text" id="customTld" placeholder="Add custom TLD (e.g. club, store)">
        <button type="button" class="icon-btn" onclick="addCustomTld()">+ Add</button>
      </div>
    </div>

    <button class="btn-primary" id="checkBtn" onclick="startCheck()">Check Availability</button>
    <div class="progress-wrap" id="progressWrap"><div class="progress-bar" id="progressBar"></div></div>
    <div class="notice" id="noticeBox"></div>
  </div>

  <div class="toolbar" id="toolbar">
    <div class="toolbar-left">
      <strong>Results (<span id="countText">0/0</span>)</strong>
      <span class="badge-timer" id="timerBadge">0.00s</span>
      <label style="font-size:0.83rem; cursor:pointer;">
        <input type="checkbox" id="availOnly" onchange="applyFilter()"> Available only
      </label>
    </div>
    <div class="toolbar-right">
      <button class="icon-btn" onclick="copyAvailable()">Copy Available</button>
      <button class="icon-btn" onclick="exportCsv()">Export CSV</button>
    </div>
  </div>

  <div class="results" id="results"></div>
</div>

<dialog id="rdapModal">
  <div style="display:flex; justify-content:space-between; align-items:center;">
    <strong id="modalTitle">Domain Details</strong>
    <button class="icon-btn" onclick="document.getElementById('rdapModal').close()">Close</button>
  </div>
  <div id="modalBody" style="margin-top:12px; font-size:0.9rem;">Loading RDAP data...</div>
</dialog>

<script>
const SESSION_TOKEN = <?= json_encode($sessionToken, JSON_HEX_TAG | JSON_HEX_AMP) ?>;
const MAX_BATCH_SIZE = 50;

let tldGroups = {
  Popular:  ['com', 'net', 'org', 'co', 'io', 'ai', 'app', 'dev', 'xyz', 'me'],
  Regional: ['in', 'co.in', 'org.in', 'uk', 'co.uk', 'ca', 'de', 'eu'],
  Tech:     ['tech', 'cloud', 'software', 'digital', 'systems', 'code', 'site']
};
let selectedTlds = new Set(tldGroups.Popular);
let allResults = [];

// Safe DOM builder — prevents HTML injection from external RDAP responses
function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? '' : String(v));
  }
  for (const child of children) {
    if (child !== null && child !== undefined) node.append(child);
  }
  return node;
}

const savedTheme = localStorage.getItem('bdc_theme') || 'light';
document.documentElement.setAttribute('data-theme', savedTheme);
document.getElementById('themeToggle').onclick = () => {
  const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  localStorage.setItem('bdc_theme', next);
};

renderChips();
fetch('api.php?action=config')
  .then(r => r.json())
  .then(data => {
    if (data && data.tlds) {
      tldGroups = data.tlds;
      renderChips();
    }
  })
  .catch(() => {});

function showNotice(msg) {
  const box = document.getElementById('noticeBox');
  if (!msg) {
    box.style.display = 'none';
    box.textContent = '';
    return;
  }
  box.textContent = msg;
  box.style.display = 'block';
}

function renderChips() {
  const container = document.getElementById('tldChips');
  container.replaceChildren();
  const all = new Set([...Object.values(tldGroups).flat(), ...selectedTlds]);
  all.forEach(tld => {
    container.appendChild(el('span', {
      class: 'chip' + (selectedTlds.has(tld) ? ' active' : ''),
      text: '.' + tld,
      onclick: () => {
        selectedTlds.has(tld) ? selectedTlds.delete(tld) : selectedTlds.add(tld);
        renderChips();
      }
    }));
  });
}

function selectGroup(name) {
  selectedTlds = new Set(tldGroups[name] || []);
  renderChips();
}

function selectAll(flag) {
  selectedTlds = flag ? new Set(Object.values(tldGroups).flat()) : new Set();
  renderChips();
}

function addCustomTld() {
  const input = document.getElementById('customTld');
  const val = input.value.trim().toLowerCase().replace(/^\.+/, '').replace(/[^a-z0-9.]/g, '');
  if (val) {
    selectedTlds.add(val);
    input.value = '';
    renderChips();
  }
}

function buildDomainQueue() {
  const raw = document.getElementById('domainInput').value;
  const tokens = raw.split(/[\n,;\s]+/).map(s => s.trim().toLowerCase()).filter(Boolean);
  const queue = new Set();

  tokens.forEach(token => {
    token = token.replace(/^https?:\/\//, '').replace(/^www\./, '').replace(/\/.*$/, '');
    if (!token) return;
    if (token.includes('.')) {
      queue.add(token);
    } else {
      const clean = token.replace(/[^a-z0-9-]/g, '');
      if (clean) {
        selectedTlds.forEach(tld => queue.add(`${clean}.${tld}`));
      }
    }
  });
  return Array.from(queue);
}

async function startCheck() {
  showNotice('');
  let queue = buildDomainQueue();
  if (!queue.length) {
    showNotice('Please enter at least one keyword (with a TLD selected) or a full domain name.');
    return;
  }

  if (queue.length > MAX_BATCH_SIZE) {
    showNotice(`Batch capped at ${MAX_BATCH_SIZE} domains per search to keep lookups fast and prevent rate limits.`);
    queue = queue.slice(0, MAX_BATCH_SIZE);
  }

  const btn = document.getElementById('checkBtn');
  const resultsEl = document.getElementById('results');
  const toolbar = document.getElementById('toolbar');
  const progressWrap = document.getElementById('progressWrap');
  const progressBar = document.getElementById('progressBar');

  btn.disabled = true;
  resultsEl.replaceChildren();
  toolbar.style.display = 'flex';
  progressWrap.style.display = 'block';
  progressBar.style.width = '0%';
  allResults = [];

  const startTime = performance.now();
  let completed = 0;
  let aborted = false;
  const concurrency = 6;

  queue.forEach(domain => {
    const row = el('div', {
      class: 'row',
      id: 'row-' + btoa(domain).replace(/=/g, ''),
      'data-pending': '1'
    }, [
      el('span', { class: 'domain-name', text: domain }),
      el('span', { class: 'status-pill', style: 'color:var(--muted)', text: 'Checking...' })
    ]);
    resultsEl.appendChild(row);
  });

  async function worker(items) {
    while (items.length && !aborted) {
      const domain = items.shift();
      try {
        const res = await fetch(`api.php?action=check&domain=${encodeURIComponent(domain)}`, {
          headers: { 'X-BDAC-Token': SESSION_TOKEN }
        });
        const data = await res.json();
        if (res.status === 429 || res.status === 403 || res.status === 405) {
          aborted = true;
          showNotice(data.error || 'Request blocked by rate limit or session check.');
          renderRow({ domain, status: 'error', method: 'Blocked', ms: 0 });
          break;
        }
        allResults.push(data);
        renderRow(data);
      } catch (e) {
        renderRow({ domain, status: 'error', ms: 0 });
      }
      completed++;
      progressBar.style.width = `${Math.round((completed / queue.length) * 100)}%`;
      document.getElementById('countText').textContent = `${completed}/${queue.length}`;
      document.getElementById('timerBadge').textContent = `${((performance.now() - startTime) / 1000).toFixed(2)}s`;
    }
  }

  const pool = [...queue];
  await Promise.all(Array.from({ length: Math.min(concurrency, queue.length) }, () => worker(pool)));

  if (aborted) {
    document.querySelectorAll('.results .row[data-pending="1"]').forEach(row => {
      const dom = row.querySelector('.domain-name')?.textContent || '';
      renderRow({ domain: dom, status: 'error', method: 'Aborted', ms: 0 });
    });
  }

  btn.disabled = false;
  applyFilter();
}

function renderRow(data) {
  const row = document.getElementById('row-' + btoa(data.domain).replace(/=/g, ''));
  if (!row) return;
  delete row.dataset.pending;
  row.className = `row ${data.status}`;
  row.dataset.status = data.status;

  let label = 'Error';
  if (data.status === 'available') label = '✓ Available';
  if (data.status === 'taken') label = '✕ Taken';

  const left = el('div', {}, [
    el('span', { class: 'domain-name', text: data.domain }),
    el('span', {
      class: 'meta',
      text: `${data.method || ''} · ${data.ms || 0}ms${data.cached ? ' (cached)' : ''}`
    })
  ]);

  const rightKids = [];
  if (data.status === 'taken') {
    rightKids.push(el('button', {
      type: 'button',
      class: 'inspect-btn',
      text: 'RDAP',
      onclick: () => inspectDomain(data.domain)
    }));
  }
  rightKids.push(el('span', { text: label }));

  row.replaceChildren(left, el('div', { class: 'status-pill' }, rightKids));
}

function applyFilter() {
  const onlyAvail = document.getElementById('availOnly').checked;
  document.querySelectorAll('.results .row').forEach(row => {
    row.style.display = (onlyAvail && row.dataset.status !== 'available') ? 'none' : 'flex';
  });
}

function copyAvailable() {
  const avail = allResults.filter(r => r.status === 'available').map(r => r.domain);
  if (!avail.length) return showNotice('No available domains to copy.');
  navigator.clipboard.writeText(avail.join('\n'));
  showNotice(`Copied ${avail.length} available domain(s) to clipboard.`);
}

function exportCsv() {
  if (!allResults.length) return;
  const rows = [['Domain', 'Status', 'Engine', 'Response_ms']];
  allResults.forEach(r => rows.push([r.domain, r.status, r.method || '', r.ms || 0]));
  const csv = rows.map(r => r.join(',')).join('\n');
  const blob = new Blob([csv], { type: 'text/csv' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'domain-check-results.csv';
  a.click();
}

async function inspectDomain(domain) {
  const modal = document.getElementById('rdapModal');
  const title = document.getElementById('modalTitle');
  const body = document.getElementById('modalBody');
  title.textContent = domain;
  body.textContent = 'Fetching RDAP record...';
  modal.showModal();

  try {
    const res = await fetch(`api.php?action=inspect&domain=${encodeURIComponent(domain)}`, {
      headers: { 'X-BDAC-Token': SESSION_TOKEN }
    });
    const d = await res.json();
    if (d.error) {
      body.textContent = d.error;
      return;
    }

    const nsContainer = el('div');
    const nsList = Array.isArray(d.nameservers) && d.nameservers.length ? d.nameservers : ['N/A'];
    nsList.forEach((ns, idx) => {
      if (idx > 0) nsContainer.appendChild(document.createElement('br'));
      nsContainer.appendChild(document.createTextNode(String(ns)));
    });

    const rows = [
      ['Registrar', d.registrar || d.source || 'N/A'],
      ['Registered', d.registered || 'N/A'],
      ['Expires', d.expires || 'N/A'],
      ['Updated', d.updated || 'N/A'],
    ];

    const grid = el('div', { class: 'rdap-grid' });
    rows.forEach(([label, val]) => {
      grid.append(
        el('div', { class: 'rdap-label', text: label }),
        el('div', { text: String(val) })
      );
    });
    grid.append(el('div', { class: 'rdap-label', text: 'Nameservers' }), nsContainer);

    body.replaceChildren(grid);
  } catch (e) {
    body.textContent = 'Failed to fetch RDAP details.';
  }
}
</script>
</body>
</html>
