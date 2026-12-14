// Wardgate dashboard. The admin key is never kept in the browser: it is sent
// once to POST /ui/api/session, and from then on an HttpOnly session cookie
// authenticates the requests. This file must stay free of inline styles and
// inline event handlers in the HTML it builds; the Content-Security-Policy of
// the page blocks them.
const API_BASE = '/ui/api';

// Earlier versions kept the admin key in localStorage. Remove it.
try { localStorage.removeItem('wardgate_admin_key'); } catch {}

let refreshInterval = null;
let knownApprovalIds = new Set();
let firstLoad = true;

// DOM elements
const loginView = document.getElementById('login-view');
const dashboardView = document.getElementById('dashboard-view');
const loginForm = document.getElementById('login-form');
const loginError = document.getElementById('login-error');
const pendingList = document.getElementById('pending-list');
const historyList = document.getElementById('history-list');
const logsList = document.getElementById('logs-list');
const logsEmpty = document.getElementById('logs-empty');
const tabs = document.querySelectorAll('.tab');
const pendingTab = document.getElementById('pending-tab');
const historyTab = document.getElementById('history-tab');
const logsTab = document.getElementById('logs-tab');
const filterEndpoint = document.getElementById('filter-endpoint');
const filterAgent = document.getElementById('filter-agent');
const filterDecision = document.getElementById('filter-decision');
const filterMethod = document.getElementById('filter-method');

// API calls
// The session cookie is sent by the browser (same origin only). The custom
// header marks the request as coming from this script.
function request(path, method, body) {
  const headers = { 'X-Wardgate-UI': '1' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  return fetch(API_BASE + path, {
    method,
    credentials: 'same-origin',
    headers,
    body
  });
}

async function api(path, method = 'GET') {
  const res = await request(path, method);
  if (res.status === 401) {
    showLogin();
    throw new Error('Unauthorized');
  }
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}

// Auth
async function checkAuth() {
  try {
    const res = await request('/session', 'GET');
    if (!res.ok) return false;
    return (await res.json()).authenticated === true;
  } catch {
    return false;
  }
}

function showLogin() {
  clearInterval(refreshInterval);
  loginView.style.display = 'block';
  dashboardView.style.display = 'none';
}

async function logout() {
  try {
    await request('/session', 'DELETE');
  } catch {}
  showLogin();
}

// Toast
function showToast(message, type = 'success') {
  const toast = document.getElementById('toast');
  toast.textContent = message;
  toast.className = 'toast show ' + type;
  setTimeout(() => toast.className = 'toast', 3000);
}

// Render helpers
function formatTime(dateStr) {
  const d = new Date(dateStr);
  return d.toLocaleString();
}

function getExpiryText(expiresAt) {
  const now = new Date();
  const exp = new Date(expiresAt);
  const diff = exp - now;
  if (diff <= 0) return { text: 'Expired', soon: true };
  const mins = Math.floor(diff / 60000);
  const secs = Math.floor((diff % 60000) / 1000);
  if (mins > 0) return { text: mins + 'm ' + secs + 's', soon: mins < 1 };
  return { text: secs + 's', soon: true };
}

function renderApproval(req, showActions = true) {
  const expiry = getExpiryText(req.expires_at);
  const methodClass = 'method-' + escapeHtml(req.method);
  const id = escapeHtml(req.id);

  let contentHtml = '';
  if (req.content_type === 'exec' && req.headers) {
    if (req.headers['Conclave']) {
      contentHtml += '<div class="content-label">Conclave</div><div class="meta-value meta-value-spaced"><span class="strong">' + escapeHtml(req.headers['Conclave']) + '</span></div>';
    }
    contentHtml += '<div class="content-label">Command</div><div class="content-preview mono">' + escapeHtml(req.body || req.headers['Command'] || '-') + '</div>';
    if (req.headers['Cwd']) {
      contentHtml += '<div class="content-label content-label-spaced">Working Directory</div><div class="content-preview mono">' + escapeHtml(req.headers['Cwd']) + '</div>';
    }
    if (req.headers['Text supplied by agent']) {
      contentHtml += '<div class="content-label content-label-spaced">Text supplied by agent (not what was evaluated)</div><div class="content-preview mono">' + escapeHtml(req.headers['Text supplied by agent']) + '</div>';
    }
  } else if (req.body) {
    let bodyDisplay = req.body;
    try {
      bodyDisplay = JSON.stringify(JSON.parse(req.body), null, 2);
    } catch {}
    contentHtml = '<div class="content-label">Request Body</div><div class="content-preview">' + escapeHtml(bodyDisplay) + '</div>';
  }

  return '<div class="card">' +
    '<div class="card-header">' +
      '<div>' +
        '<span class="method ' + methodClass + '">' + escapeHtml(req.method) + '</span> ' +
        '<strong>' + escapeHtml(req.endpoint) + '</strong>' +
        '<span class="path-muted"> ' + escapeHtml(req.path) + '</span>' +
        (req.summary ? '<div class="summary">' + escapeHtml(req.summary) + '</div>' : '') +
      '</div>' +
      (showActions ? '<div class="card-actions">' +
        '<button class="btn btn-success btn-sm" data-action="approve" data-id="' + id + '">Approve</button>' +
        '<button class="btn btn-success btn-sm" data-action="approve" data-id="' + id + '" data-grant="10m" title="Approve and allow for 10 minutes">+10m</button>' +
        '<button class="btn btn-success btn-sm" data-action="approve" data-id="' + id + '" data-grant="1h" title="Approve and allow for 1 hour">+1h</button>' +
        '<button class="btn btn-success btn-sm" data-action="approve" data-id="' + id + '" data-grant="always" title="Approve and always allow">Always</button>' +
        '<button class="btn btn-danger btn-sm" data-action="deny" data-id="' + id + '">Deny</button>' +
      '</div>' : '<span class="status status-' + escapeHtml(req.status) + '">' + escapeHtml(req.status) + '</span>') +
    '</div>' +
    '<div class="card-body">' +
      '<div class="request-meta">' +
        '<div class="meta-item"><div class="meta-label">Agent</div><div class="meta-value">' + escapeHtml(req.agent_id || '-') + '</div></div>' +
        '<div class="meta-item"><div class="meta-label">Created</div><div class="meta-value">' + formatTime(req.created_at) + '</div></div>' +
        (showActions ? '<div class="meta-item"><div class="meta-label">Expires</div><div class="meta-value expiry' + (expiry.soon ? ' soon' : '') + '">' + expiry.text + '</div></div>' : '') +
        (req.content_type ? '<div class="meta-item"><div class="meta-label">Type</div><div class="meta-value">' + escapeHtml(req.content_type) + '</div></div>' : '') +
      '</div>' +
      contentHtml +
    '</div>' +
  '</div>';
}

function escapeHtml(str) {
  if (!str) return '';
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function renderEmpty(message) {
  return '<div class="empty-state">' +
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>' +
    '<p>' + message + '</p>' +
  '</div>';
}

// Data loading
async function loadPending() {
  try {
    const data = await api('/approvals');
    const approvals = data.approvals || [];
    if (approvals.length > 0) {
      pendingList.innerHTML = approvals.map(r => renderApproval(r, true)).join('');
    } else {
      pendingList.innerHTML = renderEmpty('No pending approvals');
    }
    // Detect new approvals and notify
    const currentIds = new Set(approvals.map(r => r.id));
    if (!firstLoad) {
      for (const req of approvals) {
        if (!knownApprovalIds.has(req.id)) {
          notifyNewApproval(req);
        }
      }
    }
    knownApprovalIds = currentIds;
    firstLoad = false;
  } catch (err) {
    pendingList.innerHTML = '<div class="empty-state"><p>Error loading approvals</p></div>';
  }
}

function notifyNewApproval(req) {
  if (Notification.permission !== 'granted') return;
  const n = new Notification('Approval Required', {
    body: req.method + ' ' + req.endpoint + req.path,
    icon: undefined,
    tag: 'wardgate-' + req.id
  });
  n.onclick = function() {
    window.focus();
    n.close();
  };
}

async function loadHistory() {
  try {
    const data = await api('/history');
    if (data.history && data.history.length > 0) {
      historyList.innerHTML = data.history.map(r => renderApproval(r, false)).join('');
    } else {
      historyList.innerHTML = renderEmpty('No history yet');
    }
  } catch (err) {
    historyList.innerHTML = '<div class="empty-state"><p>Error loading history</p></div>';
  }
}

// Actions
async function approve(id, grant) {
  try {
    var url = '/approvals/' + id + '/approve';
    if (grant) url += '?grant=' + grant;
    await api(url, 'POST');
    var msg = 'Request approved';
    if (grant) msg += ' (grant: ' + grant + ')';
    showToast(msg);
    loadPending();
    loadHistory();
  } catch (err) {
    showToast('Failed to approve: ' + err.message, 'error');
  }
}

async function deny(id) {
  try {
    await api('/approvals/' + id + '/deny', 'POST');
    showToast('Request denied');
    loadPending();
    loadHistory();
  } catch (err) {
    showToast('Failed to deny: ' + err.message, 'error');
  }
}

// The buttons are built as HTML strings, so their clicks are handled here by
// delegation: data-action says what to do, data-id and data-grant with what.
pendingList.addEventListener('click', (e) => {
  const button = e.target.closest('button[data-action]');
  if (!button || !pendingList.contains(button)) return;
  if (button.dataset.action === 'approve') {
    approve(button.dataset.id, button.dataset.grant);
  } else if (button.dataset.action === 'deny') {
    deny(button.dataset.id);
  }
});

// Logs functions
async function loadLogsFilters() {
  try {
    const data = await api('/logs/filters');

    // Populate endpoint filter
    filterEndpoint.innerHTML = '<option value="">All</option>';
    (data.endpoints || []).forEach(ep => {
      filterEndpoint.innerHTML += '<option value="' + escapeHtml(ep) + '">' + escapeHtml(ep) + '</option>';
    });

    // Populate agent filter
    filterAgent.innerHTML = '<option value="">All</option>';
    (data.agents || []).forEach(agent => {
      filterAgent.innerHTML += '<option value="' + escapeHtml(agent) + '">' + escapeHtml(agent) + '</option>';
    });
  } catch (err) {
    console.error('Failed to load log filters:', err);
  }
}

async function loadLogs() {
  try {
    let url = '/logs?limit=100';
    if (filterEndpoint.value) url += '&endpoint=' + encodeURIComponent(filterEndpoint.value);
    if (filterAgent.value) url += '&agent=' + encodeURIComponent(filterAgent.value);
    if (filterDecision.value) url += '&decision=' + encodeURIComponent(filterDecision.value);
    if (filterMethod.value) url += '&method=' + encodeURIComponent(filterMethod.value);

    const data = await api(url);
    const logs = data.logs || [];

    if (logs.length === 0) {
      logsList.innerHTML = '';
      logsEmpty.style.display = 'block';
      return;
    }

    logsEmpty.style.display = 'none';
    logsList.innerHTML = logs.map(renderLogRow).join('');
  } catch (err) {
    logsList.innerHTML = '';
    logsEmpty.innerHTML = '<p>Error loading logs</p>';
    logsEmpty.style.display = 'block';
  }
}

function renderLogRow(log) {
  const methodClass = 'method-' + escapeHtml(log.method);
  const decisionClass = 'decision-' + escapeHtml(log.decision);
  const time = new Date(log.timestamp).toLocaleString();

  let bodyHtml = '';
  if (log.request_body) {
    let bodyDisplay = log.request_body;
    try {
      bodyDisplay = JSON.stringify(JSON.parse(log.request_body), null, 2);
    } catch {}
    bodyHtml = '<tr class="log-body-row hidden"><td colspan="8"><div class="log-body">' + escapeHtml(bodyDisplay) + '</div></td></tr>';
  }

  return '<tr>' +
    '<td class="log-time">' + time + '</td>' +
    '<td>' + escapeHtml(log.endpoint) + '</td>' +
    '<td><span class="method ' + methodClass + '">' + escapeHtml(log.method) + '</span></td>' +
    '<td class="log-path" title="' + escapeHtml(log.path) + '">' + escapeHtml(log.path) + '</td>' +
    '<td>' + escapeHtml(log.agent || '-') + '</td>' +
    '<td><span class="decision ' + decisionClass + '">' + escapeHtml(log.decision) + '</span></td>' +
    '<td class="log-duration">' + (log.duration_ms || 0) + 'ms</td>' +
    '<td>' + (log.upstream_status || '-') + '</td>' +
  '</tr>' + bodyHtml;
}

document.getElementById('logs-refresh').addEventListener('click', loadLogs);

// Tab switching
tabs.forEach(tab => {
  tab.addEventListener('click', () => {
    tabs.forEach(t => t.classList.remove('active'));
    tab.classList.add('active');
    pendingTab.style.display = 'none';
    historyTab.style.display = 'none';
    logsTab.style.display = 'none';

    if (tab.dataset.tab === 'pending') {
      pendingTab.style.display = 'block';
    } else if (tab.dataset.tab === 'history') {
      historyTab.style.display = 'block';
      loadHistory();
    } else if (tab.dataset.tab === 'logs') {
      logsTab.style.display = 'block';
      loadLogsFilters();
      loadLogs();
    }
  });
});

// Login
loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const input = document.getElementById('admin-key');
  if (!input.value) return;

  // The key goes to the server once and is not kept: the field is cleared
  // and the server answers with a session cookie the script cannot read.
  const body = JSON.stringify({ key: input.value });
  input.value = '';
  let res;
  try {
    res = await request('/session', 'POST', body);
  } catch {
    res = null;
  }
  if (res && res.status === 204) {
    loginError.style.display = 'none';
    loginView.style.display = 'none';
    dashboardView.style.display = 'block';
    startDashboard();
    return;
  }
  if (res && res.status === 429) {
    loginError.textContent = 'Too many failed attempts. Try again later.';
  } else if (res && res.status === 403) {
    loginError.textContent = 'This key cannot log in to the dashboard. Use the admin key.';
  } else {
    loginError.textContent = 'Invalid admin key';
  }
  loginError.style.display = 'block';
});

// Logout
document.getElementById('logout-btn').addEventListener('click', logout);

// Dashboard start
function startDashboard() {
  if ('Notification' in window && Notification.permission === 'default') {
    Notification.requestPermission();
  }
  loadPending();
  loadHistory();
  refreshInterval = setInterval(loadPending, 3000);
}

// Init
(async () => {
  if (await checkAuth()) {
    loginView.style.display = 'none';
    dashboardView.style.display = 'block';
    startDashboard();
  }
})();
