import type { IncomingMessage, ServerResponse } from 'http';
import { randomBytes } from 'crypto';
import type { RouteHandler, Authenticate, Principal } from '../runtime/contracts.js';
import { readJsonBody, sendJson } from '../runtime/contracts.js';
import { computeStats, readLedgerEntries } from '../stats/index.js';
import { AuditLedger } from '../ledger/index.js';
import { ledgerPath, EVENTS } from '../runtime/contracts.js';
import { listApprovals, approve as approveRequest, deny as denyRequest } from '../approvals/queue.js';
import { isKilled, kill as killAgent, resume as resumeAgent } from '../control/killswitch.js';
import { existsSync, readdirSync, readFileSync } from 'fs';
import { join } from 'path';

interface DashboardOptions {
  root: string;
  authenticate: Authenticate;
  /** True when the server offers company sign in at /auth/login. */
  ssoLogin?: boolean;
  /** Console mode: ledgers pushed by teams. Kill and approve stay in each repo, so their buttons are hidden. */
  teamLedgers?: () => Array<{ source: string; path: string; count: number; lastPush?: string; forks: number }>;
  /** Console mode: kill state and approvals held by the console control plane. */
  consoleControl?: () => { kill: any; approvals: any[] };
  /** Public demo console: shows a banner saying the data is sample data. */
  demo?: boolean;
  /** Public URL for security headers. */
  publicUrl?: string;
}

let csrfToken = '';

function hasRole(principal: Principal, ...roles: Array<'admin' | 'approver' | 'viewer' | 'agent'>): boolean {
  return roles.some(role => principal.roles.includes(role));
}

function getPath(url: string): string {
  const idx = url.indexOf('?');
  return idx >= 0 ? url.slice(0, idx) : url;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildHtmlPage(csrfToken: string, nonce: string, ssoLogin = false, demo = false): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="csrf-token" content="${escapeHtml(csrfToken)}">
  <meta name="archrig-sso" content="${ssoLogin ? '1' : '0'}">
  <title>ArchRig Dashboard</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font: 13px/1.45 Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; color: #0f172a; background: #f6f7fb; padding: 20px; -webkit-font-smoothing: antialiased; }
    .container { max-width: 1280px; margin: 0 auto; }
    .topbar { display: flex; align-items: center; justify-content: space-between; margin-bottom: 14px; }
    .brand { display: flex; align-items: center; gap: 10px; }
    .logo { width: 26px; height: 26px; border-radius: 7px; background: linear-gradient(135deg, #4f46e5, #7c3aed); display: grid; place-items: center; color: #fff; font-weight: 700; font-size: 13px; }
    h1 { font-size: 15px; font-weight: 600; letter-spacing: -0.01em; }
    h2 { font-size: 12px; font-weight: 600; color: #334155; text-transform: uppercase; letter-spacing: 0.05em; }
    .live { display: inline-flex; align-items: center; gap: 6px; font-size: 11px; color: #64748b; margin-left: 10px; }
    .live i { width: 6px; height: 6px; border-radius: 50%; background: #10b981; box-shadow: 0 0 0 3px #d1fae5; }
    .demo-note { margin-bottom: 14px; padding: 8px 12px; border: 1px solid #e0e7ff; border-radius: 8px; background: #eef2ff; color: #3730a3; font-size: 12px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 10px; margin-bottom: 14px; }
    .kpi-card { background: #fff; border: 1px solid #e8eaf0; border-radius: 10px; padding: 10px 12px; }
    .kpi-label { font-size: 11px; color: #64748b; }
    .kpi-value { font-size: 18px; font-weight: 600; letter-spacing: -0.01em; margin-top: 2px; font-variant-numeric: tabular-nums; }
    .kpi-status { font-size: 11px; color: #94a3b8; }
    .muted { color: #94a3b8; font-weight: 500; }
    .grid2 { display: grid; grid-template-columns: minmax(0, 1.55fr) minmax(0, 1fr); gap: 14px; align-items: start; }
    .col { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
    .card { background: #fff; border: 1px solid #e8eaf0; border-radius: 10px; padding: 12px 14px; min-width: 0; }
    .card-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px; gap: 8px; }
    .count { font-size: 11px; color: #94a3b8; font-weight: 500; margin-left: 6px; text-transform: none; letter-spacing: 0; }
    table { width: 100%; border-collapse: collapse; }
    th { text-align: left; font-weight: 500; color: #94a3b8; font-size: 11px; padding: 4px 8px; border-bottom: 1px solid #eef0f4; white-space: nowrap; }
    td { padding: 7px 8px; border-bottom: 1px solid #f3f4f7; vertical-align: middle; }
    tr:last-child td { border-bottom: 0; }
    td.num { font-variant-numeric: tabular-nums; color: #334155; }
    td.right, th.right { text-align: right; white-space: nowrap; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; color: #475569; }
    .sub { display: block; font-size: 11px; color: #94a3b8; margin-top: 1px; }
    .pill { display: inline-flex; align-items: center; gap: 5px; padding: 1px 8px; border-radius: 999px; font-size: 11px; font-weight: 500; white-space: nowrap; }
    .pill::before { content: ""; width: 5px; height: 5px; border-radius: 50%; background: currentColor; }
    .pill-ok { background: #ecfdf5; color: #047857; }
    .pill-bad { background: #fef2f2; color: #b91c1c; }
    .pill-warn { background: #fffbeb; color: #b45309; }
    .status-ok { color: #059669; }
    .status-warning { color: #d97706; }
    .status-error { color: #dc2626; }
    .btn { display: inline-flex; align-items: center; height: 24px; padding: 0 9px; font-size: 11.5px; font-weight: 500; border-radius: 6px; border: 1px solid transparent; cursor: pointer; transition: background .12s, border-color .12s; white-space: nowrap; font-family: inherit; }
    .btn + .btn { margin-left: 4px; }
    .btn-primary { background: #4f46e5; color: #fff; }
    .btn-primary:hover { background: #4338ca; }
    .btn-success { background: #4f46e5; color: #fff; }
    .btn-success:hover { background: #4338ca; }
    .btn-danger { background: #fff; color: #b91c1c; border-color: #fecaca; }
    .btn-danger:hover { background: #fef2f2; border-color: #fca5a5; }
    .btn-ghost { background: #fff; color: #334155; border-color: #e2e8f0; }
    .btn-ghost:hover { background: #f8fafc; }
    .btn:disabled { opacity: .5; cursor: not-allowed; }
    .event-list { max-height: 560px; overflow-y: auto; margin: 0 -14px -12px; }
    .event-item { display: grid; grid-template-columns: 62px 1fr auto; gap: 8px; align-items: center; padding: 6px 14px; border-top: 1px solid #f3f4f7; font-size: 12px; }
    .event-time { color: #94a3b8; font-size: 11px; font-variant-numeric: tabular-nums; }
    .event-main { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .event-type { display: inline-block; padding: 0 6px; border-radius: 4px; font-size: 10.5px; font-weight: 500; margin-right: 6px; }
    .event-decision { background: #eff6ff; color: #1d4ed8; }
    .event-approval { background: #fffbeb; color: #b45309; }
    .event-control { background: #fef2f2; color: #b91c1c; }
    .event-other { background: #f3f4f6; color: #4b5563; }
    .error-message { background: #fef2f2; color: #991b1b; padding: 8px 10px; border-radius: 8px; margin-top: 10px; font-size: 12px; }
    .empty-state { text-align: center; padding: 18px; color: #94a3b8; font-size: 12px; }
    .badge { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 11px; font-weight: 500; }
    .badge-pending { background: #fffbeb; color: #b45309; }
    .badge-approved { background: #ecfdf5; color: #047857; }
    .badge-denied { background: #fef2f2; color: #b91c1c; }
    .linkbtn { background: none; border: 0; color: #4f46e5; font-size: 12px; cursor: pointer; padding: 0; font-family: inherit; }
    .signin { max-width: 400px; margin: 56px auto 0; padding: 20px; background: #fff; border: 1px solid #e8eaf0; border-radius: 12px; }
    .signin h2 { font-size: 15px; margin-bottom: 4px; text-transform: none; letter-spacing: 0; color: #0f172a; }
    .signin p { color: #64748b; margin-bottom: 14px; }
    .signin .sso { display: block; text-align: center; padding: 8px 12px; border-radius: 8px; background: #4f46e5; color: #fff; text-decoration: none; font-weight: 500; margin-bottom: 14px; }
    .signin label { display: block; font-size: 12px; color: #475569; margin-bottom: 6px; }
    .signin input { width: 100%; padding: 7px 10px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 13px; margin-bottom: 10px; }
    .signin button[type=submit] { width: 100%; padding: 8px 12px; border-radius: 8px; border: 1px solid #cbd5e1; background: #f8fafc; font-size: 13px; font-weight: 500; cursor: pointer; }
    .signin .err { color: #b91c1c; font-size: 12px; margin-bottom: 10px; }
    [hidden] { display: none !important; }
    @media (max-width: 1100px) { .kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); } .grid2 { grid-template-columns: 1fr; } }
    @media (max-width: 640px) { body { padding: 12px; } .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } .hide-sm { display: none; } }
    #teams-container, #approvals-container, #agents-container { overflow-x: auto; }
    .note { color: #64748b; font-size: 12px; margin-bottom: 8px; }
    .src { color: #94a3b8; font-size: 11px; margin-left: 6px; }
  </style>
</head>
<body>
  <div class="container">
    ${demo ? '<div class="demo-note">Live demo with sample teams. Every entry is a real ArchRig decision on scripted agent actions. Stop a team or approve a request: the sample agents act on it within about 20 seconds. Data resets daily.</div>' : ''}
    <div class="topbar">
      <div class="brand"><div class="logo">A</div><h1>ArchRig Console</h1><span class="live"><i></i><span id="updated">Live</span></span></div>
      <button class="linkbtn" id="signout" hidden>Sign out</button>
    </div>

    <div class="signin" id="signin" hidden>
      <h2>Sign in</h2>
      <p>Sign in to see approvals, agents and events.</p>
      <a class="sso" id="sso-link" href="/auth/login" hidden>Sign in with your company account</a>
      <form id="key-form">
        <label for="key">Access key</label>
        <input id="key" type="password" autocomplete="off" spellcheck="false" placeholder="Paste the key from your administrator">
        <div class="err" id="key-err" hidden>That key did not work. Check it and try again.</div>
        <button type="submit">Open dashboard</button>
      </form>
    </div>

    <div id="app">
    <div class="kpi-grid" id="kpi-grid"></div>

    <div class="grid2">
      <div class="col">
        <div class="card" id="teams-card" hidden>
          <div class="card-head"><h2>Teams</h2></div>
          <div id="teams-container"></div>
        </div>
        <div class="card">
          <div class="card-head"><h2>Pending approvals<span class="count" id="approvals-count"></span></h2></div>
          <div id="approvals-container"></div>
        </div>
        <div class="card">
          <div class="card-head"><h2>Agents<span class="count" id="agents-count"></span></h2><span id="agents-actions"></span></div>
          <div id="agents-container"></div>
        </div>
      </div>
      <div class="col">
        <div class="card">
          <div class="card-head"><h2>Recent events</h2></div>
          <div class="event-list" id="events-container"></div>
        </div>
      </div>
    </div>
    </div>
  </div>

  <script nonce="${escapeHtml(nonce)}">
    const csrfToken = document.querySelector('meta[name="csrf-token"]').getAttribute('content');
    // Parse token from hash: #token=abc123...
    // Token arrives once in the URL hash (never sent to the server), is kept for this tab only,
    // and the hash is removed so it does not stay in history or screenshots.
    const params = new URLSearchParams(window.location.hash.slice(1));
    if (params.get('token')) {
      sessionStorage.setItem('archrig-token', params.get('token'));
      history.replaceState(null, '', window.location.pathname);
    }
    const authToken = sessionStorage.getItem('archrig-token') || '';
    const ssoLogin = document.querySelector('meta[name="archrig-sso"]').getAttribute('content') === '1';
    let signedOut = false;

    // Signed out: hide the empty dashboard and show one sign in panel.
    // Company sign in when the server offers it, an access key otherwise (or as well).
    function showSignin(badKey) {
      signedOut = true;
      if (badKey) sessionStorage.removeItem('archrig-token');
      document.getElementById('app').hidden = true;
      document.getElementById('signout').hidden = true;
      document.getElementById('signin').hidden = false;
      document.getElementById('sso-link').hidden = !ssoLogin;
      document.getElementById('key-err').hidden = !badKey;
    }

    document.getElementById('key-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const v = document.getElementById('key').value.trim();
      if (!v) return;
      sessionStorage.setItem('archrig-token', v);
      window.location.reload();
    });

    document.getElementById('signout').addEventListener('click', () => {
      sessionStorage.removeItem('archrig-token');
      window.location.href = ssoLogin ? '/auth/logout' : '/dashboard';
    });


    async function apiFetch(path, options = {}) {
      const headers = {
        'Authorization': 'Bearer ' + authToken,
        ...options.headers
      };

      const response = await fetch(path, { ...options, headers });

      if (response.status === 401) {
        showSignin(!!authToken);
        throw new Error('signed out');
      }
      if (!response.ok) {
        const data = await response.json().catch(() => ({ error: response.statusText }));
        throw new Error(data.error || 'Request failed');
      }

      return response.json();
    }

    function escapeHtml(text) {
      return String(text ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function formatTimestamp(iso) {
      const date = new Date(iso);
      return date.toLocaleString();
    }

    function fmtNum(n) { return Number(n || 0).toLocaleString(); }
    function shortTime(iso) {
      const d = new Date(iso);
      const today = new Date().toDateString() === d.toDateString();
      return today ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : d.toLocaleDateString([], { day: 'numeric', month: 'short' }) + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    }

    function renderKPIs(data) {
      const stats = data.stats;
      const ledgerStatus = data.ledger;
      const killState = data.killState;
      const approvals = data.approvals;
      const sum = (o) => Object.values(o || {}).reduce((a, b) => a + b, 0);
      const blocked = ['block', 'deny'].reduce((n, a) => n + (stats.tools?.byAction?.[a] || 0) + (stats.hooks?.byAction?.[a] || 0), 0) + (stats.gateway?.blocked || 0);
      const total = sum(stats.tools?.byAction) + sum(stats.hooks?.byAction);
      const verified = stats.claims?.verifiedRate != null ? (stats.claims.verifiedRate * 100).toFixed(1) + '%' : '<span class="muted">None yet</span>';
      const pending = approvals.filter(a => a.status === 'pending').length;
      const pct = total ? Math.round(blocked / total * 100) + '% of decisions' : '';
      const teamsStopped = Object.values(killState.sources || {}).filter((r) => r && r.killed).length;
      const sys = killState.all ? ['All stopped', 'status-error'] : teamsStopped ? [teamsStopped + ' team' + (teamsStopped > 1 ? 's' : '') + ' stopped', 'status-warning'] : ['Running', 'status-ok'];
      const tile = (label, value, sub, cls) => '<div class="kpi-card"><div class="kpi-label">' + label + '</div><div class="kpi-value ' + (cls || '') + '">' + value + '</div>' + (sub ? '<div class="kpi-status">' + sub + '</div>' : '') + '</div>';
      document.getElementById('kpi-grid').innerHTML =
        tile('Decisions', fmtNum(total), 'tool calls checked') +
        tile('Blocked', fmtNum(blocked), pct, blocked ? 'status-error' : '') +
        tile('Pending approvals', pending, pending ? 'waiting for a person' : 'nothing waiting', pending ? 'status-warning' : '') +
        tile('Claims verified', verified, '') +
        tile('Audit chain', ledgerStatus.valid ? 'Valid' : 'Broken', 'hash chained, signed', ledgerStatus.valid ? 'status-ok' : 'status-error') +
        tile('System', sys[0], '', sys[1]);
    }

    let consoleMode = false;

    function renderTeams(teams) {
      if (!teams) return;
      document.getElementById('teams-card').hidden = false;
      if (teams.length === 0) {
        document.getElementById('teams-container').innerHTML = '<div class="empty-state">No team has sent its audit log yet. In each repo run: archrig ledger push --url ' + escapeHtml(location.origin) + '</div>';
        return;
      }
      let html = '<table><thead><tr><th>Team</th><th class="right">Entries</th><th class="hide-sm">Last sent</th><th class="hide-sm">Chain</th><th>Status</th><th class="right"></th></tr></thead><tbody>';
      teams.forEach(t => {
        html += '<tr>';
        html += '<td><strong>' + escapeHtml(t.source) + '</strong></td><td class="num right">' + fmtNum(t.count) + '</td><td class="hide-sm num">' + escapeHtml(t.lastPush ? shortTime(t.lastPush) : '-') + '</td>';
        html += t.forks ? '<td class="hide-sm"><span class="pill pill-bad">' + t.forks + ' fork alert' + (t.forks > 1 ? 's' : '') + '</span></td>' : '<td class="hide-sm"><span class="pill pill-ok">Intact</span></td>';
        html += t.killed ? '<td><span class="pill pill-bad">Stopped</span></td>' : '<td><span class="pill pill-ok">Running</span></td>';
        html += t.killed
          ? '<td class="right"><button class="btn btn-success" data-act="resume-team" data-source="' + escapeHtml(t.source) + '">Resume</button></td>'
          : '<td class="right"><button class="btn btn-danger" data-act="kill-team" data-source="' + escapeHtml(t.source) + '">Stop team</button></td>';
        html += '</tr>';
      });
      document.getElementById('teams-container').innerHTML = html + '</tbody></table>';
    }

    function renderApprovals(approvals) {
      const pending = approvals.filter(a => a.status === 'pending');
      document.getElementById('approvals-count').textContent = pending.length ? String(pending.length) : '';
      const shown = pending.length ? pending : [];
      if (shown.length === 0) {
        document.getElementById('approvals-container').innerHTML = '<div class="empty-state">Nothing waiting for approval</div>';
        return;
      }
      let html = '<table><thead><tr>' + (consoleMode ? '<th>Team</th>' : '') + '<th>Request</th><th class="right hide-sm">Approvers</th><th class="right hide-sm">Asked</th><th class="right"></th></tr></thead><tbody>';
      shown.forEach(a => {
        html += '<tr>';
        if (consoleMode) html += '<td><strong>' + escapeHtml(a.source || '-') + '</strong></td>';
        html += '<td>' + escapeHtml(a.summary) + '<span class="sub mono">' + escapeHtml(a.tool) + ' · ' + escapeHtml(a.agent) + '</span></td>';
        html += '<td class="num right hide-sm">' + a.approvers.length + ' of ' + a.minApprovers + '</td>';
        html += '<td class="num right hide-sm">' + escapeHtml(shortTime(a.createdAt)) + '</td><td class="right">';
        const id = escapeHtml(a.id), src = escapeHtml(a.source || '');
        html += consoleMode
          ? '<button class="btn btn-success" data-act="console-approve" data-source="' + src + '" data-id="' + id + '">Approve</button><button class="btn btn-danger" data-act="console-deny" data-source="' + src + '" data-id="' + id + '">Deny</button>'
          : '<button class="btn btn-success" data-act="approve" data-id="' + id + '">Approve</button><button class="btn btn-danger" data-act="deny" data-id="' + id + '">Deny</button>';
        html += '</td></tr>';
      });
      document.getElementById('approvals-container').innerHTML = html + '</tbody></table>';
    }

    let showAllAgents = false;
    function renderAgents(data) {
      const agents = data.agents || {};
      const killState = data.killState;
      const ids = Object.keys(agents).sort((x, y) => (agents[y].events || 0) - (agents[x].events || 0));
      document.getElementById('agents-count').textContent = ids.length ? String(ids.length) : '';
      document.getElementById('agents-actions').innerHTML = killState.all
        ? '<button class="btn btn-success" data-act="resume-all">Resume all agents</button>'
        : '<button class="btn btn-danger" data-act="kill-all">Stop all agents</button>';
      if (ids.length === 0) {
        document.getElementById('agents-container').innerHTML = '<div class="empty-state">No agent activity yet</div>';
        return;
      }
      const LIMIT = 8;
      const list = showAllAgents ? ids : ids.slice(0, LIMIT);
      let html = '<table><thead><tr><th>Agent</th><th class="right">Events</th><th>Status</th><th class="right"></th></tr></thead><tbody>';
      list.forEach(id => {
        const killed = killState.agents?.[id];
        html += '<tr><td class="mono">' + escapeHtml(id) + '</td><td class="num right hide-sm">' + fmtNum(agents[id].events) + '</td>';
        html += killed ? '<td><span class="pill pill-bad">Stopped</span></td>' : '<td><span class="pill pill-ok">Active</span></td>';
        html += '<td class="right">' + (killed
          ? '<button class="btn btn-success" data-act="resume-agent" data-agent="' + escapeHtml(id) + '">Resume</button>'
          : '<button class="btn btn-danger" data-act="kill-agent" data-agent="' + escapeHtml(id) + '">Stop</button>') + '</td></tr>';
      });
      html += '</tbody></table>';
      if (ids.length > LIMIT) html += '<div style="text-align:center;padding-top:8px"><button class="linkbtn" data-act="toggle-agents">' + (showAllAgents ? 'Show fewer' : 'Show all ' + ids.length) + '</button></div>';
      document.getElementById('agents-container').innerHTML = html;
    }

    function renderEvents(events) {
      if (events.length === 0) {
        document.getElementById('events-container').innerHTML = '<div class="empty-state">No recent events</div>';
        return;
      }
      let html = '';
      events.forEach(e => {
        let cls = 'event-other';
        if (e.type.includes('decision')) cls = 'event-decision';
        if (e.type.includes('approval')) cls = 'event-approval';
        if (e.type === 'kill' || e.type === 'resume') cls = 'event-control';
        const label = e.type === 'hook_decision' ? 'hook' : e.type === 'tool_decision' ? 'tool' : e.type.replace(/_/g, ' ');
        const dec = e.decision ? '<span class="pill ' + (e.decision === 'allow' ? 'pill-ok' : (e.decision === 'ask' || e.decision === 'approve' || e.decision === 'redact') ? 'pill-warn' : 'pill-bad') + '">' + escapeHtml(e.decision) + '</span>' : '';
        html += '<div class="event-item"><span class="event-time">' + escapeHtml(new Date(e.time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })) + '</span>';
        html += '<span class="event-main"><span class="event-type ' + cls + '">' + escapeHtml(label) + '</span>' + (e.tool ? '<strong>' + escapeHtml(e.tool) + '</strong> ' : '') + (e.agent ? '<span class="mono">' + escapeHtml(e.agent) + '</span>' : '') + (e.source ? '<span class="src">' + escapeHtml(e.source) + '</span>' : '') + '</span>' + dec + '</div>';
      });
      document.getElementById('events-container').innerHTML = html;
    }

    async function refresh() {
      if (signedOut) return;
      try {
        const data = await apiFetch('/dashboard/api/summary');
        consoleMode = !!data.teams;
        renderTeams(data.teams);
        document.getElementById('signout').hidden = ${demo ? 'true' : 'false'};
        renderKPIs(data);
        renderApprovals(data.approvals);
        renderAgents({ agents: data.stats.agents, killState: data.killState });
        renderEvents(data.events);
      } catch (error) {
        console.error('Refresh failed:', error);
      }
    }

    async function handleApprove(id) {
      try {
        await apiFetch(\`/dashboard/api/approvals/\${encodeURIComponent(id)}/approve\`, {
          method: 'POST',
          headers: { 'x-archrig-csrf': csrfToken }
        });
        refresh();
      } catch (error) {
        alert('Approve failed: ' + error.message);
      }
    }

    async function handleDeny(id) {
      const reason = prompt('Reason for denial (optional):');
      if (reason === null) return;

      try {
        await apiFetch(\`/dashboard/api/approvals/\${encodeURIComponent(id)}/deny\`, {
          method: 'POST',
          headers: {
            'x-archrig-csrf': csrfToken,
            'content-type': 'application/json'
          },
          body: JSON.stringify({ reason })
        });
        refresh();
      } catch (error) {
        alert('Deny failed: ' + error.message);
      }
    }

    async function handleKillAll() {
      const reason = prompt('Reason for killing all agents:');
      if (!reason) return;

      try {
        const url = consoleMode ? '/api/control/kill' : '/dashboard/api/kill';
        await apiFetch(url, {
          method: 'POST',
          headers: {
            'x-archrig-csrf': csrfToken,
            'content-type': 'application/json'
          },
          body: JSON.stringify({ scope: 'all', reason })
        });
        refresh();
      } catch (error) {
        alert('Kill failed: ' + error.message);
      }
    }

    async function handleKillAgent(agent) {
      const reason = prompt(\`Reason for killing \${agent}:\`);
      if (!reason) return;

      try {
        const url = consoleMode ? '/api/control/kill' : '/dashboard/api/kill';
        await apiFetch(url, {
          method: 'POST',
          headers: {
            'x-archrig-csrf': csrfToken,
            'content-type': 'application/json'
          },
          body: JSON.stringify({ scope: 'agent', agent, reason })
        });
        refresh();
      } catch (error) {
        alert('Kill failed: ' + error.message);
      }
    }

    async function handleResumeAll() {
      try {
        const url = consoleMode ? '/api/control/resume' : '/dashboard/api/resume';
        await apiFetch(url, {
          method: 'POST',
          headers: {
            'x-archrig-csrf': csrfToken,
            'content-type': 'application/json'
          },
          body: JSON.stringify({ scope: 'all' })
        });
        refresh();
      } catch (error) {
        alert('Resume failed: ' + error.message);
      }
    }

    async function handleResumeAgent(agent) {
      try {
        const url = consoleMode ? '/api/control/resume' : '/dashboard/api/resume';
        await apiFetch(url, {
          method: 'POST',
          headers: {
            'x-archrig-csrf': csrfToken,
            'content-type': 'application/json'
          },
          body: JSON.stringify({ scope: 'agent', agent })
        });
        refresh();
      } catch (error) {
        alert('Resume failed: ' + error.message);
      }
    }

    document.addEventListener('click', async (e) => {
      const b = e.target.closest && e.target.closest('button[data-act]');
      if (!b) return;
      const act = b.getAttribute('data-act');
      const source = b.getAttribute('data-source');
      const id = b.getAttribute('data-id');
      const agent = b.getAttribute('data-agent');
      // Every button goes through this one listener; values come from data attributes, never from inline script.
      if (act === 'toggle-agents') { showAllAgents = !showAllAgents; return refresh(); }
      if (act === 'console-approve') return handleConsoleApprove(source, id);
      if (act === 'console-deny') return handleConsoleDeny(source, id);
      if (act === 'approve') return handleApprove(id);
      if (act === 'deny') return handleDeny(id);
      if (act === 'kill-all') return handleKillAll();
      if (act === 'resume-all') return handleResumeAll();
      if (act === 'kill-agent') return handleKillAgent(agent);
      if (act === 'resume-agent') return handleResumeAgent(agent);
      try {
        if (act === 'kill-team') {
          const reason = prompt('Reason for stopping team ' + source + ':');
          if (!reason) return;
          await apiFetch('/api/control/kill', { method: 'POST', headers: { 'x-archrig-csrf': csrfToken, 'content-type': 'application/json' }, body: JSON.stringify({ scope: 'source', source, reason }) });
        } else {
          await apiFetch('/api/control/resume', { method: 'POST', headers: { 'x-archrig-csrf': csrfToken, 'content-type': 'application/json' }, body: JSON.stringify({ scope: 'source', source }) });
        }
        refresh();
      } catch (error) { alert('Action failed: ' + error.message); }
    });

    async function handleConsoleApprove(source, id) {
      try {
        await apiFetch(\`/api/control/approvals/\${encodeURIComponent(source)}/\${encodeURIComponent(id)}/approve\`, {
          method: 'POST',
          headers: { 'x-archrig-csrf': csrfToken }
        });
        refresh();
      } catch (error) {
        alert('Approve failed: ' + error.message);
      }
    }

    async function handleConsoleDeny(source, id) {
      const reason = prompt('Reason for denial (optional):');
      if (reason === null) return;

      try {
        await apiFetch(\`/api/control/approvals/\${encodeURIComponent(source)}/\${encodeURIComponent(id)}/deny\`, {
          method: 'POST',
          headers: {
            'x-archrig-csrf': csrfToken,
            'content-type': 'application/json'
          },
          body: JSON.stringify({ reason })
        });
        refresh();
      } catch (error) {
        alert('Deny failed: ' + error.message);
      }
    }

    // Initial load - only after page is fully loaded
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', () => {
        setTimeout(refresh, 100); // Small delay to ensure hash is available
      });
    } else {
      setTimeout(refresh, 100);
    }

    // Auto-refresh every 5 seconds
    setInterval(refresh, 5000);
  </script>
</body>
</html>`;
}

export function createDashboardHandler(opts: DashboardOptions): RouteHandler {
  const { root, authenticate, ssoLogin = false, teamLedgers, demo = false, publicUrl } = opts;

  // Generate CSRF token once per process
  if (!csrfToken) {
    csrfToken = randomBytes(16).toString('hex');
  }

  return async (req: IncomingMessage, res: ServerResponse): Promise<boolean> => {
    const path = getPath(req.url || '');

    // Only handle /dashboard paths
    if (!path.startsWith('/dashboard')) {
      return false;
    }

    // GET /dashboard - the HTML shell holds no data, so a browser can open it without a token.
    // Every data and action endpoint below requires authentication.
    if (path === '/dashboard' && req.method === 'GET') {
      const nonce = randomBytes(16).toString('base64');
      const cspParts = [
        "default-src 'none'",
        `script-src 'nonce-${nonce}'`,
        "style-src 'unsafe-inline'",
        "connect-src 'self'",
        "frame-ancestors 'none'",
      ];
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'content-security-policy': cspParts.join('; '),
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        'permissions-policy': 'geolocation=(), camera=(), microphone=()',
        'cross-origin-opener-policy': 'same-origin',
        ...(publicUrl?.startsWith('https://') ? { 'strict-transport-security': 'max-age=31536000; includeSubDomains' } : {}),
      });
      res.end(buildHtmlPage(csrfToken, nonce, ssoLogin, demo));
      return true;
    }

    // Authenticate
    const principal = await authenticate(req);
    if (!principal) {
      sendJson(res, 401, { error: 'Unauthorized' });
      return true;
    }

    // GET /dashboard/api/summary - JSON summary
    if (path === '/dashboard/api/summary' && req.method === 'GET') {
      if (!hasRole(principal, 'admin', 'approver', 'viewer', 'agent')) {
        sendJson(res, 403, { error: 'Forbidden: viewer role required' });
        return true;
      }

      const teams = teamLedgers ? teamLedgers() : undefined;
      const teamPaths = (teams || []).map((t) => t.path);
      const sourceOf = new Map((teams || []).map((t) => [t.path, t.source]));
      const stats = computeStats(root, undefined, teamPaths);
      const ledger = new AuditLedger(ledgerPath(root));
      const ledgerStatus = ledger.verify();

      // Console mode reads approvals and kill state from the console control plane; a local dashboard reads the repo.
      const control = opts.consoleControl ? opts.consoleControl() : undefined;
      const approvals = control ? control.approvals : listApprovals(root);
      const killState: { all?: boolean; agents?: Record<string, boolean>; sources?: Record<string, boolean> } = {};
      if (control) {
        if (control.kill.all?.killed) killState.all = true;
        killState.agents = Object.fromEntries(Object.entries(control.kill.agents || {}).filter(([, v]: any) => v?.killed).map(([k]) => [k, true]));
        killState.sources = Object.fromEntries(Object.entries(control.kill.sources || {}).filter(([, v]: any) => v?.killed).map(([k]) => [k, true]));
      } else {
        if (isKilled(root).killed) killState.all = true;
        if (stats.agents) {
          killState.agents = {};
          for (const agentId of Object.keys(stats.agents)) {
            if (isKilled(root, agentId).killed) killState.agents[agentId] = true;
          }
        }
      }

      // Get recent 50 events
      // Push checkpoints are bookkeeping, not agent activity, so they are left out of the event list.
      const entries = readLedgerEntries(root, teamPaths).filter(e => e.event !== 'ledger_pushed' && e.event !== 'console_request' && e.event !== 'token_rejected').slice(-50).reverse();
      const events = entries.map(entry => ({
        source: entry.source ? sourceOf.get(entry.source) : undefined,
        type: entry.event,
        agent: entry.data.agent as string | undefined,
        tool: entry.data.tool as string | undefined,
        time: entry.timestamp,
        decision: (entry.data.action ?? entry.data.decision) as string | undefined
      }));

      sendJson(res, 200, {
        stats,
        ledger: ledgerStatus,
        killState,
        approvals,
        events,
        ...(teams ? { teams: teams.map(({ path, ...t }) => ({ ...t, killed: !!killState.sources?.[t.source] })) } : {})
      });
      return true;
    }

    // Check CSRF for POST requests
    if (req.method === 'POST') {
      const providedToken = req.headers['x-archrig-csrf'] as string;
      if (providedToken !== csrfToken) {
        sendJson(res, 403, { error: 'CSRF token mismatch' });
        return true;
      }
    }

    // POST /dashboard/api/approvals/:id/approve
    if (path.startsWith('/dashboard/api/approvals/') && path.endsWith('/approve') && req.method === 'POST') {
      if (!hasRole(principal, 'admin', 'approver')) {
        sendJson(res, 403, { error: 'Forbidden: approver role required' });
        return true;
      }

      const id = path.split('/')[4];
      try {
        const record = approveRequest(root, id, principal.subject);
        sendJson(res, 200, { record });
      } catch (error) {
        sendJson(res, 400, { error: (error as Error).message });
      }
      return true;
    }

    // POST /dashboard/api/approvals/:id/deny
    if (path.startsWith('/dashboard/api/approvals/') && path.endsWith('/deny') && req.method === 'POST') {
      if (!hasRole(principal, 'admin', 'approver')) {
        sendJson(res, 403, { error: 'Forbidden: approver role required' });
        return true;
      }

      const id = path.split('/')[4];
      try {
        const body = await readJsonBody(req) as { reason?: string };
        const record = denyRequest(root, id, principal.subject, body.reason);
        sendJson(res, 200, { record });
      } catch (error) {
        const err = error as Error & { status?: number };
        sendJson(res, err.status || 400, { error: err.message });
      }
      return true;
    }

    // POST /dashboard/api/kill
    if (path === '/dashboard/api/kill' && req.method === 'POST') {
      if (!hasRole(principal, 'admin')) {
        sendJson(res, 403, { error: 'Forbidden: admin role required' });
        return true;
      }

      try {
        const body = await readJsonBody(req) as { agent?: string; reason: string };
        const state = killAgent(root, { agent: body.agent, reason: body.reason, by: principal.subject });
        sendJson(res, 200, { state });
      } catch (error) {
        const err = error as Error & { status?: number };
        sendJson(res, err.status || 400, { error: err.message });
      }
      return true;
    }

    // POST /dashboard/api/resume
    if (path === '/dashboard/api/resume' && req.method === 'POST') {
      if (!hasRole(principal, 'admin')) {
        sendJson(res, 403, { error: 'Forbidden: admin role required' });
        return true;
      }

      try {
        const body = await readJsonBody(req) as { agent?: string };
        resumeAgent(root, { agent: body.agent, by: principal.subject });
        sendJson(res, 200, { ok: true });
      } catch (error) {
        const err = error as Error & { status?: number };
        sendJson(res, err.status || 400, { error: err.message });
      }
      return true;
    }

    // Not found
    sendJson(res, 404, { error: 'Not found' });
    return true;
  };
}
