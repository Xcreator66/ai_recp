'use strict';
const $ = id => document.getElementById(id);
let token = '', refreshToken = '', expiresAt = 0, adminEmail = '', pendingFactorId = '', pendingChallengeId = '', expiryTimer = null, refreshPromise = null;
let offset = 0, selected = null, paused = false, loading = false;
const money = n => new Intl.NumberFormat('en-IN', {style: 'currency', currency: 'INR'}).format(Number(n || 0) / 100);
function node(tag, value) { const e = document.createElement(tag); e.textContent = String(value ?? '—'); return e; }
function button(text, fn) { const b = node('button', text); b.type = 'button'; b.addEventListener('click', fn); return b; }
function notice(t) { $('notice').textContent = t; }

function parseExpiresAt(data) {
  if (data && data.expires_at != null && !Number.isNaN(Number(data.expires_at))) {
    return Number(data.expires_at) * 1000;
  }
  return Date.now() + Number((data && data.expires_in) || 3600) * 1000;
}

async function readError(r, fallback) {
  try {
    const payload = await r.json();
    if (payload && typeof payload.detail === 'string' && payload.detail.trim()) return payload.detail.trim();
  } catch (_) {}
  return fallback;
}

function resetAuthViews(step) {
  $('auth-signin').hidden = step !== 'signin';
  $('auth-enroll').hidden = step !== 'enroll';
  $('auth-verify').hidden = step !== 'verify';
  $('enroll-code').value = '';
  $('verify-code').value = '';
  if (step === 'signin') {
    $('mfa-qr').removeAttribute('src');
    $('mfa-secret').textContent = '';
    $('mfa-factor').replaceChildren();
    $('mfa-factor-wrap').hidden = true;
    pendingFactorId = '';
    pendingChallengeId = '';
  }
}

function updateSessionStatus() {
  const el = $('session-status');
  if (!el) return;
  if (token && expiresAt && $('console') && !$('console').hidden) {
    const mins = Math.max(0, Math.ceil((expiresAt - Date.now()) / 60000));
    el.textContent = (adminEmail ? adminEmail + ' · ' : '') + 'MFA AAL2 · ' + mins + 'm left';
    el.hidden = false;
  } else {
    el.textContent = '';
    el.hidden = true;
  }
}

function stopSessionTimer() {
  if (expiryTimer) { clearInterval(expiryTimer); expiryTimer = null; }
}

function startSessionTimer() {
  stopSessionTimer();
  expiryTimer = setInterval(() => {
    if (!token || $('console').hidden) return;
    if (expiresAt && Date.now() >= expiresAt) {
      lock('Session expired. Sign in again.');
      return;
    }
    if (expiresAt && refreshToken && expiresAt - Date.now() <= 90000) {
      ensureFreshSession(false).then(updateSessionStatus).catch(e => {
        if (!token) return;
        lock(e && e.message ? e.message : 'Session expired. Sign in again.');
      });
    } else {
      updateSessionStatus();
    }
  }, 15000);
}

async function authRequest(path, body, bearer) {
  const r = await fetch('/admin/api/auth/' + path, {
    method: 'POST',
    cache: 'no-store',
    headers: {
      'Content-Type': 'application/json',
      ...(bearer ? {Authorization: 'Bearer ' + bearer} : {}),
    },
    body: JSON.stringify(body || {}),
  });
  if (!r.ok) {
    throw new Error(await readError(r, 'Authentication request rejected (' + r.status + ').'));
  }
  return r.json();
}

async function ensureFreshSession(force) {
  if (!token) throw new Error('Sign in required.');
  if (!force && (!expiresAt || Date.now() < expiresAt - 60000)) return true;
  if (!refreshToken) {
    if (expiresAt && Date.now() >= expiresAt) throw new Error('Session expired. Sign in again.');
    return true;
  }
  if (!refreshPromise) {
    refreshPromise = authRequest('refresh', {refresh_token: refreshToken})
      .then(d => {
        token = d.access_token;
        refreshToken = d.refresh_token || refreshToken;
        expiresAt = parseExpiresAt(d);
        updateSessionStatus();
        return true;
      })
      .finally(() => { refreshPromise = null; });
  }
  return refreshPromise;
}

async function api(path, body, method) {
  try {
    await ensureFreshSession(false);
  } catch (e) {
    const msg = (e && e.message) || 'Session expired. Sign in again.';
    lock(msg);
    throw new Error(msg);
  }
  const send = () => fetch('/admin/api/' + path, {
    cache: 'no-store',
    headers: {Authorization: 'Bearer ' + token, ...(body ? {'Content-Type': 'application/json'} : {})},
    ...(body ? {method: method || 'POST', body: JSON.stringify(body)} : {}),
  });
  let r = await send();
  if (r.status === 401 && refreshToken) {
    try {
      await ensureFreshSession(true);
      r = await send();
    } catch (e) {
      const msg = (e && e.message) || 'Session expired. Sign in again.';
      lock(msg);
      throw new Error(msg);
    }
  }
  if (!r.ok) {
    const msg = await readError(r, 'Request rejected (' + r.status + '). Check access or action eligibility.');
    if (r.status === 401 || r.status === 403) lock(msg);
    throw new Error(msg);
  }
  return r.json();
}

function lock(msg) {
  stopSessionTimer();
  token = '';
  refreshToken = '';
  expiresAt = 0;
  adminEmail = '';
  pendingFactorId = '';
  pendingChallengeId = '';
  refreshPromise = null;
  offset = 0;
  selected = null;
  $('auth-email').value = '';
  $('auth-password').value = '';
  resetAuthViews('signin');
  $('console').hidden = true;
  $('login').hidden = false;
  $('logout').hidden = true;
  $('detail').hidden = true;
  updateSessionStatus();
  for (const id of ['metrics', 'workspaces', 'audit', 'invoices', 'details', 'ops-metrics', 'commercial-controls', 'provider-readiness', 'env-registry', 'runtime-config-list']) {
    const el = $(id);
    if (el) el.replaceChildren();
  }
  $('rates').reset();
  $('business').textContent = '';
  $('health').textContent = '';
  $('rc7-release').textContent = 'Release flags not checked.';
  $('ops-health').textContent = 'Not checked';
  $('page').textContent = '';
  if (msg) notice(msg);
}

function signOut(msg) {
  const activeToken = token;
  lock(msg || 'Signed out.');
  if (activeToken) {
    authRequest('logout', {}, activeToken).catch(() => {});
  }
}

async function safe(fn) {
  if (loading) return;
  loading = true;
  try {
    notice('');
    await fn();
  } catch (e) {
    notice((e && e.message) || 'Request failed');
  } finally {
    loading = false;
  }
}

function metric(title, value) { const d = node('div', ''); d.className = 'metric'; d.append(node('small', title), node('strong', value)); return d; }

async function refresh() {
  const d = await api('dashboard?offset=' + offset);
  paused = d.paused;
  $('metrics').replaceChildren(metric('Workspaces', d.workspace_count), metric('Suspended', d.suspended_count), metric('Issued outstanding', money(d.issued_paise)), metric('Verified receipts', money(d.paid_receipts_paise)));
  $('health').textContent = 'Worker: ' + (d.worker ? ('last heartbeat ' + d.worker.last_tick + ' · email ' + (d.worker.last_email_ok ? 'OK' : 'issue') + ' · voice ' + (d.worker.last_voice_ok ? 'OK' : 'issue')) : 'No heartbeat recorded');
  $('global').textContent = paused ? 'Lift platform pause' : 'Emergency pause platform';
  $('page').textContent = (d.workspace_count ? offset + 1 : 0) + '–' + (offset + d.workspaces.length) + ' of ' + d.workspace_count;
  $('prev').disabled = offset === 0;
  $('next').disabled = offset + 50 >= d.workspace_count;
  const rows = d.workspaces.map(w => {
    const r = node('tr', '');
    for (const v of [w.name, w.admin_suspended ? 'Suspended' : w.automation_ready ? 'Ready' : w.automation_on ? 'Not ready' : 'Off', (w.website_enabled ? 'Web ✓' : 'Web —') + ' / ' + (w.gmail_connected ? 'Email ✓' : 'Email —'), w.leads + ' / ' + w.needs_you, money(w.outstanding_paise)]) r.append(node('td', v));
    const c = node('td', '');
    c.append(button('Manage', () => safe(() => open(w))));
    r.append(c);
    return r;
  });
  $('workspaces').replaceChildren(...rows);
  $('audit').replaceChildren(...d.audit.map(a => {
    const x = node('div', '');
    x.className = 'audit';
    x.append(node('strong', a.action), node('p', a.reason), node('small', a.created_at + ' · ' + (a.actor || 'Erased actor') + ' · ' + (a.business_id || 'Platform')));
    return x;
  }));
  $('login').hidden = true;
  $('logout').hidden = false;
  $('console').hidden = false;
  updateSessionStatus();
  await refreshOperations();
  await refreshRelease();
  await refreshConfigCenter();
}

async function refreshConfigCenter() {
  try {
    const [rd, rt] = await Promise.all([api('config/readiness'), api('config/runtime')]);
    const cards = Object.entries(rd.providers || {}).map(([k, v]) => metric(k.replaceAll('_', ' '), v.state + ' — ' + v.label));
    if (rd.scheduler_readiness) {
      const sr = rd.scheduler_readiness;
      cards.push(metric('Scheduler readiness', (sr.scheduler_enabled ? 'Enabled' : 'Disabled') + ' · Cron ' + (sr.cron_installed === null ? 'unknown' : sr.cron_installed ? 'installed (' + sr.cron_active_jobs + ' jobs)' : 'not installed') + ' · Secret ' + (sr.scheduler_secret_configured ? 'set' : 'missing') + ' · Endpoint ' + (sr.endpoint_ready ? 'ready' : 'not ready') + ' · Last run ' + (sr.last_successful_execution || 'Never')));
      cards.push(metric('Voice runtime', (sr.voice_runtime_ready && sr.voice_runtime_ready.ready ? 'Ready' : 'Disabled / incomplete') + ' · Hosting: ' + ((sr.hosting_limitations || [])[0] || 'Standard')));
    }
    $('provider-readiness').replaceChildren(...cards);
    const envRows = (rd.env_registry || []).map(e => {
      const tr = node('tr', '');
      for (const val of [e.key, e.provider, e.category + ' (' + (e.where || 'Render env') + ')', e.present ? 'Present' : 'Missing (' + (e.format || '') + ')', e.action + ' [Approval: ' + (e.external_approval || 'None') + ']']) tr.append(node('td', val));
      return tr;
    });
    $('env-registry').replaceChildren(...envRows);
    const cfgList = $('runtime-config-list');
    cfgList.replaceChildren(...Object.entries(rt.config || {}).map(([k, v]) => {
      const row = node('div', '');
      row.className = 'audit';
      row.append(node('strong', k + ' = ' + JSON.stringify(v.value)), node('p', v.description + ' (' + v.category + (v.read_only ? ' · read-only policy' : '') + ')'));
      if (!v.read_only) {
        row.append(button('Edit ' + k, () => safe(async () => {
          const nextRaw = window.prompt('New JSON value for ' + k, JSON.stringify(v.value));
          if (nextRaw === null) return;
          const why = window.prompt('Reason (5–300 chars)');
          if (!why || why.trim().length < 5) return;
          await api('config/runtime', {key: k, value: JSON.parse(nextRaw), reason: why.trim()}, 'PUT');
          await refreshConfigCenter();
          notice('Updated ' + k);
        })));
      }
      return row;
    }));
  } catch (e) {
    notice('Config center unavailable: ' + (e.message || 'error'));
  }
}

async function refreshOperations() {
  $('ops-metrics').replaceChildren();
  $('ops-health').textContent = 'Checking…';
  try {
    const d = await api('operations');
    const mode = d.execution_mode || 'continuous_worker';
    const s = d.scheduler || null;
    if (mode === 'scheduled' && s) {
      $('ops-health').textContent = 'Mode: scheduled (' + s.scheduler_status + ') · HTTP: ' + (s.last_http_status ?? 'none') + (s.last_http_timed_out ? ' [timeout]' : '') + (s.last_http_error ? ' [' + s.last_http_error + ']' : '') + ' · Invoked: ' + (s.last_successful_invocation || 'Never') + ' · Completed: ' + (s.last_completed_execution || 'Never') + ' · Next: ' + (s.next_scheduled_execution || '—') + ' · Delay: ' + (s.execution_delay_seconds ?? 0) + 's · Disabled: ' + ((s.disabled_capabilities || []).join(', ') || 'None') + ' · ' + Object.entries(d.loops || {}).map(([k, v]) => k + ': ' + v).join(' · ');
    } else {
      $('ops-health').textContent = 'Mode: ' + mode + ' (' + d.worker_state + ') · ' + Object.entries(d.loops || {}).map(([k, v]) => k + ': ' + v).join(' · ');
    }
    const labels = {mailbox_attention: 'Mailbox attention', mailbox_unverified_or_stale: 'Mailbox stale / unverified', new_leads_over_15m: 'New leads > 15 min', held_calls_over_15m: 'Held calls > 15 min', uncertain_emails: 'Uncertain emails', uncertain_calls: 'Uncertain calls', uncertain_payments: 'Uncertain payments', overdue_invoices: 'Overdue invoices', unmetered_draft_invoices: 'Unmetered invoice drafts'};
    const items = Object.entries(labels).map(([k, v]) => metric(v, d.counts[k]));
    if (s) {
      items.push(metric('Pending jobs', s.pending_job_count ?? '—'), metric('Oldest overdue (s)', s.oldest_overdue_seconds ?? 0), metric('Failed dispatches', s.failed_dispatches ?? 0), metric('Uncertain dispatches', s.uncertain_dispatches ?? 0));
    }
    $('ops-metrics').replaceChildren(...items);
  } catch (e) {
    $('ops-health').textContent = 'Monitoring unavailable';
  }
}

async function open(w) {
  const d = await api('workspaces/' + w.id);
  selected = w;
  $('detail').hidden = false;
  $('business').textContent = w.name;
  $('suspend').textContent = w.admin_suspended ? 'Reactivate workspace' : 'Suspend outbound contact';
  $('details').replaceChildren(node('p', 'Workspace ' + w.id), node('p', 'Current month usage: ' + JSON.stringify(d.usage)), node('p', d.rates ? 'Rates (paise): ' + JSON.stringify(d.rates) : 'No billing rates configured'));
  $('rates').hidden = !!d.rates;
  $('rates').reset();
  $('invoices').replaceChildren(...d.invoices.map(i => {
    const r = node('tr', '');
    for (const x of [i.period, money(i.total_paise), i.status, i.payment_status || '—']) r.append(node('td', x));
    const c = node('td', '');
    if (i.status === 'draft' && i.unmetered === 0) c.append(button('Issue', () => safe(() => act('issue_invoice', w.id, {invoice_id: i.id}))));
    else c.textContent = i.unmetered ? 'Unmetered usage' : '—';
    r.append(c);
    return r;
  }));
  await showCommercial(w.id);
  $('detail').scrollIntoView({block: 'nearest'});
}

async function act(action, business_id, extra = {}) {
  const reason = window.prompt('Reason for ' + action.replaceAll('_', ' ') + '. Do not include customer personal information.');
  if (reason === null) return;
  if (reason.trim().length < 5 || reason.trim().length > 300) {
    notice('Enter a reason of 5–300 characters.');
    return;
  }
  if (!window.confirm('Confirm ' + action.replaceAll('_', ' ') + (business_id ? ' for the selected workspace' : ' across the platform') + '?')) return;
  await api('action', {action, business_id, reason, confirm: true, ...extra});
  selected = null;
  $('detail').hidden = true;
  await refresh();
  notice('Action recorded.');
}

async function handleLoginSubmit(e) {
  e.preventDefault();
  await safe(async () => {
    const email = $('auth-email').value.trim();
    const password = $('auth-password').value;
    $('auth-password').value = '';
    if (!email || !password) throw new Error('Enter your administrator email and password.');
    const d = await authRequest('login', {email, password});
    token = d.access_token;
    refreshToken = d.refresh_token || '';
    expiresAt = parseExpiresAt(d);
    adminEmail = d.email || email;
    if (d.mfa_enrolled && Array.isArray(d.factors) && d.factors.length) {
      const sel = $('mfa-factor');
      sel.replaceChildren(...d.factors.map(f => {
        const opt = document.createElement('option');
        opt.value = f.id;
        opt.textContent = f.friendly_name || 'Authenticator TOTP';
        return opt;
      }));
      $('mfa-factor-wrap').hidden = d.factors.length <= 1;
      pendingFactorId = d.factors[0].id;
      pendingChallengeId = '';
      resetAuthViews('verify');
      $('verify-code').focus();
      notice('Password verified. Enter the 6-digit code from your authenticator app.');
    } else {
      const en = await authRequest('mfa/enroll', {friendly_name: 'SAGI Operations TOTP'}, token);
      pendingFactorId = en.factor_id;
      pendingChallengeId = en.challenge_id || '';
      $('mfa-qr').src = en.qr_data_url;
      $('mfa-secret').textContent = en.manual_secret || '';
      resetAuthViews('enroll');
      $('enroll-code').focus();
      notice('Account authorized. Scan the QR code with your authenticator app and enter the 6-digit code.');
    }
  });
}

async function handleMfaSubmit(e, codeInputId, isEnroll) {
  e.preventDefault();
  await safe(async () => {
    const code = $(codeInputId).value.replace(/\s+/g, '');
    $(codeInputId).value = '';
    if (!/^[0-9]{6}$/.test(code)) {
      $(codeInputId).focus();
      throw new Error('Enter a valid 6-digit numeric TOTP code.');
    }
    const factorId = isEnroll ? pendingFactorId : ($('mfa-factor').value || pendingFactorId);
    if (!factorId || !token) {
      lock('Session expired. Sign in again.');
      return;
    }
    let vd;
    try {
      vd = await authRequest('mfa/verify', {factor_id: factorId, challenge_id: pendingChallengeId || null, code}, token);
    } catch (err) {
      pendingChallengeId = '';
      $(codeInputId).focus();
      throw err;
    }
    $('mfa-qr').removeAttribute('src');
    $('mfa-secret').textContent = '';
    pendingFactorId = '';
    pendingChallengeId = '';
    token = vd.access_token;
    refreshToken = vd.refresh_token || refreshToken;
    expiresAt = parseExpiresAt(vd);
    startSessionTimer();
    await refresh();
  });
}

$('auth-login-form').addEventListener('submit', handleLoginSubmit);
$('enroll-form').addEventListener('submit', e => handleMfaSubmit(e, 'enroll-code', true));
$('verify-form').addEventListener('submit', e => handleMfaSubmit(e, 'verify-code', false));
$('enroll-cancel').onclick = () => { if (!loading) signOut('Sign in with an authorized administrator account.'); };
$('verify-cancel').onclick = () => { if (!loading) signOut('Sign in with an authorized administrator account.'); };
$('logout').onclick = () => { if (!loading) signOut('Signed out.'); };
$('refresh').onclick = () => safe(async () => { selected = null; $('detail').hidden = true; await refresh(); });
if ($('refresh-config')) $('refresh-config').onclick = () => safe(refreshConfigCenter);
$('prev').onclick = () => safe(async () => { offset = Math.max(0, offset - 50); selected = null; $('detail').hidden = true; await refresh(); });
$('next').onclick = () => safe(async () => { offset += 50; selected = null; $('detail').hidden = true; await refresh(); });
$('global').onclick = () => safe(() => act(paused ? 'resume_all' : 'pause_all', null));
$('close').onclick = () => { selected = null; $('detail').hidden = true; };
$('suspend').onclick = () => safe(() => selected && act(selected.admin_suspended ? 'reactivate' : 'suspend', selected.id));
$('note').onclick = () => safe(() => selected && act('note', selected.id));
$('rates').onsubmit = e => {
  e.preventDefault();
  safe(() => {
    if (!selected) return;
    const f = new FormData(e.target);
    return act('configure_rates', selected.id, {rates: {start_month: f.get('start_month'), email_paise: Number(f.get('email_paise')), call_minute_paise: Number(f.get('call_minute_paise')), ai_ktoken_paise: Number(f.get('ai_ktoken_paise')), tax_bps: Number(f.get('tax_bps')), tax_included: f.has('tax_included')}});
  });
};

async function refreshRelease() {
  const field = $('rc7-release');
  try {
    const r = await fetch('/release-capabilities', {cache: 'no-store'});
    if (!r.ok) throw Error('Unavailable');
    const d = await r.json();
    field.textContent = String(d.release) + ' · RC7 reviews ' + (d.rc7_review_enabled ? 'enabled' : 'off') + ' · campaign approval ' + (d.rc7_campaign_scheduling ? 'enabled' : 'off') + ' · RC7 campaign dispatch ' + (d.rc7_campaign_dispatch ? 'enabled' : 'off') + ' · phone/WhatsApp service routing not activated. Flags are configuration, not provider or database health.';
  } catch (e) {
    field.textContent = 'RC7 release flags unavailable.';
  }
}
