(function () {
  'use strict';

  /* ---------- Config ---------- */
  var USE_MOCK = false;                       // set false once the REST resource is in place
  var PLUGIN_NAME = 'SSLCertificateInventory';
  var REST_PATH = 'sslcerts/list';           // @Path on your BasePluginResource
  var NOTIFY_PATH = 'sslcerts/notify';       // POST {alias, sha256, to[], cc[], subject, body}
  var CONTACTS_PATH = 'sslcerts/contacts';   // POST {alias, sha256, emails[]}  (store in a Custom object)
  var IGNORE_PATH = 'sslcerts/ignore';       // POST {sha256, alias, issuedTo, ignore, reason, until}
  var CONFIG_PATH = 'sslcerts/config';       // GET {reminderDays, remindExpired, autoEnabled, taskName}
  var SENDER_TEAM = 'IAM Team';              // signature used in the email body

  /* ---------- Mock data (dates relative to today so every status shows) ---------- */
    var MOCK = [];

  /* ---------- State ---------- */
  var root = document.getElementById('sslcm');
  var all = [], sortKey = 'daysLeft', sortDir = 1, cardFilter = '';
  var selected = {};                         // key -> true
  var $ = function (id) { return document.getElementById(id); };

  /* ---------- App team contacts ----------
     Mock mode keeps contacts in this browser (localStorage).
     Plugin mode: the list endpoint should return appTeam[] and lastReminded per cert,
     and saves go to CONTACTS_PATH so every IIQ admin sees the same contacts. */
  var LS_KEY = 'sslcm.contacts.v1';
  function lsGet() { try { return JSON.parse(localStorage.getItem(LS_KEY) || '{}'); } catch (e) { return {}; } }
  function lsSet(o) { try { localStorage.setItem(LS_KEY, JSON.stringify(o)); } catch (e) {} }
  var local = lsGet();
  function keyOf(c) { return c.sha256 || c.alias; }

  // Plugin mode: stored on the IIQ server (Custom object "SSLCertificateContacts").
  // Mock mode: stored in this browser only.
  function saveContacts(c, emails) {
    var apply = function () { c.appTeam = emails; c.teamStr = emails.join(', '); };
    if (!USE_MOCK) {
      return post(CONTACTS_PATH, { alias: c.alias, sha256: c.sha256, issuedTo: c.issuedTo, emails: emails }).then(apply);
    }
    apply();
    local[keyOf(c)] = local[keyOf(c)] || {}; local[keyOf(c)].emails = emails; lsSet(local);
    return Promise.resolve();
  }
  function markReminded(c, type) {
    c.lastReminded = new Date().toISOString(); c.lastReminderType = type || 'manual';
    if (USE_MOCK) {   // in plugin mode the server records this in the notify call
      local[keyOf(c)] = local[keyOf(c)] || {};
      local[keyOf(c)].lastReminded = c.lastReminded; local[keyOf(c)].lastReminderType = c.lastReminderType;
      lsSet(local);
    }
  }

  function todayStr() {
    var d = new Date(), p = function (n) { return (n < 10 ? '0' : '') + n; };
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
  }

  function saveIgnore(c, ignore, reason, until) {
    var apply = function () {
      c.ignored = ignore; c.ignoreReason = ignore ? reason : null; c.ignoreUntil = ignore ? until : null;
      c.ignoredBy = ignore ? 'you' : null; c.ignoredOn = ignore ? new Date().toISOString() : null;
    };
    if (!USE_MOCK) {
      return post(IGNORE_PATH, { sha256: c.sha256, alias: c.alias, issuedTo: c.issuedTo, ignore: ignore, reason: reason, until: until })
        .then(apply);
    }
    apply();
    var e = local[keyOf(c)] = local[keyOf(c)] || {};
    e.ignored = ignore; e.ignoreReason = c.ignoreReason; e.ignoreUntil = c.ignoreUntil;
    e.ignoredBy = c.ignoredBy; e.ignoredOn = c.ignoredOn; lsSet(local);
    return Promise.resolve();
  }

  function showAutoInfo(cfg) {
    $('autoInfo').innerHTML = cfg.autoEnabled === false
      ? 'Automatic reminders are <b>off</b>. Manual reminders still work.'
      : '<b>Automatic reminders:</b> the scheduled task <span class="mono">' + esc(cfg.taskName || 'SSL Certificate Expiry Reminder') +
        '</span> emails the app team <b>every day</b> for certificates expiring within <b>' + (cfg.reminderDays || 30) + ' days</b>' +
        (cfg.remindExpired === false ? '.' : ', and for certificates that have already expired.') +
        ' Ignored certificates are skipped, and certificates with no app team email are listed in the task result.' +
        (cfg.cacertsPath ? '<br><span class="muted">cacerts: <span class="mono">' + esc(cfg.cacertsPath) + '</span> (change it under Plugin Settings)</span>' : '');
  }
  function post(path, payload) {
    return fetch(PluginHelper.getPluginRestUrl(path), {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type':'application/json', 'Accept':'application/json', 'X-XSRF-TOKEN': PluginHelper.getCsrfToken() },
      body: JSON.stringify(payload)
    }).then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.text(); });
  }

  var EMAIL_RE = /^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$/;
  function parseEmails(s) { return String(s || '').split(/[,;\s]+/).map(function (x) { return x.trim(); }).filter(Boolean); }
  function badEmails(list) { return list.filter(function (e) { return !EMAIL_RE.test(e); }); }

  function toast(msg) {
    var t = $('toast'); t.textContent = msg; t.style.display = 'block';
    clearTimeout(toast._t); toast._t = setTimeout(function () { t.style.display = 'none'; }, 3500);
  }

  /* ---------- Helpers ---------- */
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
    return { '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]; }); }
  function fmt(iso) { var x = new Date(iso); return isNaN(x) ? '' : x.toLocaleDateString(undefined,{year:'numeric',month:'short',day:'2-digit'}); }
  function daysBetween(iso) { return Math.floor((new Date(iso) - new Date()) / 86400000); }

  function enrich(c) {
    c.daysLeft = daysBetween(c.validTo);
    var total = Math.max(1, (new Date(c.validTo) - new Date(c.validFrom)) / 86400000);
    c.lifePct = Math.min(100, Math.max(0, Math.round((1 - c.daysLeft / total) * 100)));
    c.status = c.daysLeft < 0 ? 'EXPIRED' : c.daysLeft <= 30 ? 'EXPIRING_30' : c.daysLeft <= 90 ? 'EXPIRING_90' : 'VALID';
    c.warnings = [];
    if (/SHA1|MD5/i.test(c.signatureAlgorithm)) c.warnings.push('Weak signature algorithm (' + c.signatureAlgorithm + ')');
    if (c.keyAlgorithm === 'RSA' && c.keySize < 2048) c.warnings.push('RSA key below 2048 bits');
    if (c.selfSigned && c.entryType === 'Trusted Certificate' && c.keyUsage.indexOf('Certificate Sign') < 0) c.warnings.push('Self-signed end-entity certificate');
    var saved = local[keyOf(c)] || {};
    c.appTeam = (c.appTeam && c.appTeam.length) ? c.appTeam : (saved.emails || []);
    c.lastReminded = c.lastReminded || saved.lastReminded || null;
    c.lastReminderType = c.lastReminderType || saved.lastReminderType || 'manual';
    c.teamStr = c.appTeam.join(', ');
    if (USE_MOCK && saved.ignored !== undefined) {
      c.ignored = saved.ignored && (!saved.ignoreUntil || todayStr() <= saved.ignoreUntil);
      c.ignoreReason = saved.ignoreReason; c.ignoreUntil = saved.ignoreUntil;
      c.ignoredBy = saved.ignoredBy; c.ignoredOn = saved.ignoredOn;
    }
    c.ignored = !!c.ignored;
    return c;
  }

  var STATUS = {
    VALID:       { label:'Valid',            cls:'b-ok',   color:'var(--ok)' },
    EXPIRING_90: { label:'90 days or less',  cls:'b-warn', color:'var(--warn)' },
    EXPIRING_30: { label:'30 days or less',  cls:'b-crit', color:'var(--crit)' },
    EXPIRED:     { label:'Expired',          cls:'b-exp',  color:'var(--exp)' }
  };

  /* ---------- Data load ---------- */
  function load() {
    $('rows').innerHTML = '<tr><td colspan="12" class="empty">Loading certificates...</td></tr>';
    if (USE_MOCK) showAutoInfo({ reminderDays: 30, remindExpired: true });
    else fetch(PluginHelper.getPluginRestUrl(CONFIG_PATH), { credentials: 'same-origin', headers: { 'Accept': 'application/json', 'X-XSRF-TOKEN': PluginHelper.getCsrfToken() } })
      .then(function (r) { return r.ok ? r.json() : {}; }).then(showAutoInfo).catch(function () {});
    if (USE_MOCK) { setTimeout(function () { onData(JSON.parse(JSON.stringify(MOCK))); }, 250); return; }

    // IIQ plugin page: PluginHelper is provided by IIQ on plugin pages/snippets
    var url = PluginHelper.getPluginRestUrl(REST_PATH);
    fetch(url, {
      credentials: 'same-origin',
      headers: { 'Accept':'application/json', 'X-XSRF-TOKEN': PluginHelper.getCsrfToken() }
    })
      .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
      .then(onData)
      .catch(function (e) {
        $('rows').innerHTML = '<tr><td colspan="12" class="empty">Failed to load certificates: ' + esc(e.message) + '</td></tr>';
      });
  }

  function onData(list) {
    var ksErrors = list.filter(function (c) { return c.keystoreError; });
    all = list.filter(function (c) { return !c.keystoreError; }).map(enrich);
    if (ksErrors.length) toast('Could not read: ' + ksErrors.map(function (e) { return e.keystore + ' (' + e.message + ')'; }).join('; '));
    var stores = {}; all.forEach(function (c) { stores[c.keystore] = 1; });
    $('fStore').innerHTML = '<option value="">All keystores</option>' +
      Object.keys(stores).sort().map(function (s) { return '<option>' + esc(s) + '</option>'; }).join('');
    $('foot').textContent = 'Last refreshed: ' + new Date().toLocaleString();
    render();
  }

  /* ---------- Rendering ---------- */
  function filtered() {
    var q = $('q').value.trim().toLowerCase(), st = $('fStore').value, ty = $('fType').value, tm = $('fTeam').value;
    var fs = cardFilter || $('fStatus').value;
    return all.filter(function (c) {
      if (st && c.keystore !== st) return false;
      if (tm === 'HAS' && !c.appTeam.length) return false;
      if (tm === 'NONE' && c.appTeam.length) return false;
      var ig = $('fIgnore').value;
      if (cardFilter === 'IGNORED' && !c.ignored) return false;
      if (ig === 'ACTIVE' && c.ignored) return false;
      if (ig === 'IGNORED' && !c.ignored) return false;
      if (ty && c.entryType !== ty) return false;
      if (fs === 'EXPIRING_90' && !(c.status === 'EXPIRING_90' || c.status === 'EXPIRING_30')) return false;
      if (fs && fs !== 'EXPIRING_90' && fs !== 'IGNORED' && c.status !== fs) return false;
      if (q) {
        var hay = [c.alias, c.issuedTo, c.subjectDN, c.issuedBy, c.serial, c.keystore, c.sans.join(' '), c.usedBy.join(' '), c.teamStr].join(' ').toLowerCase();
        if (hay.indexOf(q) < 0) return false;
      }
      return true;
    }).sort(function (a, b) {
      var x = a[sortKey], y = b[sortKey];
      if (Array.isArray(x)) { x = x.join(); y = y.join(); }
      if (sortKey === 'validFrom' || sortKey === 'validTo') { x = new Date(x); y = new Date(y); }
      return (x > y ? 1 : x < y ? -1 : 0) * sortDir;
    });
  }

  function renderCards() {
    var n = function (f) { return all.filter(f).length; };
    var defs = [
      { k:'',            l:'Total',                 v:all.length,                                                      c:'' },
      { k:'VALID',       l:'Valid',                 v:n(function (c) { return c.status === 'VALID'; }),               c:'ok' },
      { k:'EXPIRING_90', l:'Expiring in 90 days',   v:n(function (c) { return c.status === 'EXPIRING_90' || c.status === 'EXPIRING_30'; }), c:'warn' },
      { k:'EXPIRING_30', l:'Expiring in 30 days',   v:n(function (c) { return c.status === 'EXPIRING_30'; }),         c:'crit' },
      { k:'EXPIRED',     l:'Expired',               v:n(function (c) { return c.status === 'EXPIRED'; }),             c:'exp' },
      { k:'IGNORED',     l:'Ignored',               v:n(function (c) { return c.ignored; }),                          c:'ign' }
    ];
    $('cards').innerHTML = defs.map(function (d) {
      return '<div class="card ' + d.c + (cardFilter === d.k && d.k ? ' active' : '') + '" data-k="' + d.k + '">' +
             '<div class="l">' + d.l + '</div><div class="n">' + d.v + '</div></div>';
    }).join('');
  }

  function render() {
    renderCards();
    var rows = filtered();
    document.querySelectorAll('#sslcm th[data-k]').forEach(function (th) {
      th.querySelector('.arr').className = th.dataset.k === sortKey ? (sortDir > 0 ? 'arr asc' : 'arr desc') : 'arr';
    });
    updateBulk(rows);
    if (!rows.length) { $('rows').innerHTML = '<tr><td colspan="12" class="empty">No certificates match the current filters.</td></tr>'; return; }
    $('rows').innerHTML = rows.map(function (c) {
      var s = STATUS[c.status], k = esc(keyOf(c));
      var team = c.appTeam.length
        ? c.appTeam.map(function (e) { return '<span class="email" title="' + esc(e) + '">' + esc(e) + '</span>'; }).join('') +
          ' <span class="link" data-act="edit" data-key="' + k + '">edit</span>'
        : '<span class="link" data-act="edit" data-key="' + k + '">+ Add email</span>';
      var ignTip = c.ignored ? 'Ignored ' + (c.ignoreUntil ? 'until ' + c.ignoreUntil : 'permanently') +
        (c.ignoredBy ? ' by ' + c.ignoredBy : '') + (c.ignoreReason ? '\nReason: ' + c.ignoreReason : '') : '';
      return '<tr data-alias="' + esc(c.alias) + '"' + (c.ignored ? ' class="ign"' : '') + '>' +
        '<td class="cb"><input type="checkbox" data-act="sel" data-key="' + k + '"' + (selected[keyOf(c)] ? ' checked' : '') + '></td>' +
        '<td><span class="badge ' + s.cls + '">' + s.label + '</span>' + (c.warnings.length ? ' <span title="' + esc(c.warnings.join('\n')) + '" class="warnflag">Review</span>' : '') +
          (c.ignored ? '<div style="margin-top:4px"><span class="badge b-ign" title="' + esc(ignTip) + '">Ignored' + (c.ignoreUntil ? ' until ' + esc(c.ignoreUntil) : '') + '</span></div>' : '') + '</td>' +
        '<td class="mono">' + esc(c.alias) + '<div class="muted">' + esc(c.entryType) + '</div></td>' +
        '<td>' + esc(c.issuedTo) + (c.sans.length ? '<div class="muted">+' + c.sans.length + ' SAN</div>' : '') + '</td>' +
        '<td>' + esc(c.issuedBy) + (c.selfSigned ? '<div><span class="chip">Self-signed</span></div>' : '') + '</td>' +
        '<td>' + fmt(c.validFrom) + '</td>' +
        '<td>' + fmt(c.validTo) + '<div class="bar"><span style="width:' + c.lifePct + '%;background:' + s.color + '"></span></div></td>' +
        '<td><b style="color:' + s.color + '">' + c.daysLeft + '</b></td>' +
        '<td>' + esc(c.keystore) + '</td>' +
        '<td>' + c.usedBy.map(function (u) { return '<span class="chip">' + esc(u) + '</span>'; }).join('') + '</td>' +
        '<td>' + team + '</td>' +
        '<td><div class="acts"><button class="btn sm" data-act="remind" data-key="' + k + '">Send reminder</button>' +
          (c.ignored
            ? '<button class="btn sm" data-act="resume" data-key="' + k + '" title="Turn automatic reminders back on">Resume</button>'
            : '<button class="btn sm" data-act="ignore" data-key="' + k + '" title="Skip automatic reminders for this certificate">Ignore</button>') +
          '</div>' +
          (c.lastReminded ? '<div class="sent">Last sent ' + fmt(c.lastReminded) + ' (' + esc(c.lastReminderType) + ')</div>' : '') + '</td>' +
        '</tr>';
    }).join('');
  }

  function byKey(k) { return all.filter(function (c) { return keyOf(c) === k; })[0]; }

  function updateBulk(rows) {
    var n = Object.keys(selected).length;
    $('btnBulk').textContent = 'Send reminder to selected (' + n + ')';
    $('btnBulk').disabled = !n;
    var shown = rows || filtered();
    $('cbAll').checked = shown.length > 0 && shown.every(function (c) { return selected[keyOf(c)]; });
  }

  /* ---------- Email content ---------- */
  function emailFor(c) {
    var exp = c.daysLeft < 0;
    var when = exp ? 'EXPIRED ' + (-c.daysLeft) + ' days ago' : 'expires in ' + c.daysLeft + ' days';
    var subject = (exp ? '[URGENT] ' : '[Action Required] ') + 'SSL certificate "' + c.issuedTo + '" ' + when + ' (' + fmt(c.validTo) + ')';
    var body =
      'Hello Team,\n\n' +
      'This is a reminder that the SSL certificate below, used by SailPoint IdentityIQ, ' +
      (exp ? 'has expired. ' : 'is about to expire. ') +
      'Please renew it and share the new certificate (or its full chain) with the IAM team so we can update the IdentityIQ keystore before it affects the integration.\n\n' +
      'Certificate details\n' +
      '-------------------\n' +
      'Issued To (CN)     : ' + c.issuedTo + '\n' +
      'Issued By          : ' + c.issuedBy + '\n' +
      'Valid From         : ' + fmt(c.validFrom) + '\n' +
      'Expires On         : ' + fmt(c.validTo) + '  (' + when + ')\n' +
      'Serial Number      : ' + c.serial + '\n' +
      'SHA-256 Fingerprint: ' + c.sha256 + '\n' +
      'Keystore / Alias   : ' + c.keystore + ' / ' + c.alias + '\n' +
      (c.usedBy.length ? 'Used By            : ' + c.usedBy.join(', ') + '\n' : '') +
      (c.sans.length ? 'Subject Alt Names  : ' + c.sans.join(', ') + '\n' : '') +
      '\nPlease reply to this email with the planned renewal date.\n\n' +
      'Regards,\n' + SENDER_TEAM;
    return { subject: subject, body: body };
  }

  /* ---------- Single reminder modal ---------- */
  var cur = null;
  function openRemind(c, focusTo) {
    cur = c;
    var e = emailFor(c);
    $('mCertLine').innerHTML = esc(c.alias) + ' - ' + esc(c.issuedTo) + ' - <span class="badge ' + STATUS[c.status].cls + '">' + STATUS[c.status].label + '</span>';
    $('mTo').value = c.appTeam.join(', ');
    $('mCc').value = '';
    $('mSubject').value = e.subject;
    $('mBody').value = e.body;
    $('mToErr').textContent = '';
    $('mSave').checked = true;
    $('mRemind').classList.add('open');
    setTimeout(function () { (focusTo || !c.appTeam.length ? $('mTo') : $('mSend')).focus(); }, 30);
  }
  function closeRemind() { $('mRemind').classList.remove('open'); cur = null; }

  function validateRemind() {
    var to = parseEmails($('mTo').value), cc = parseEmails($('mCc').value);
    if (!to.length) { $('mToErr').textContent = 'Enter at least one app team email address.'; return null; }
    var bad = badEmails(to.concat(cc));
    if (bad.length) { $('mToErr').textContent = 'Invalid address: ' + bad.join(', '); return null; }
    $('mToErr').textContent = '';
    return { to: to, cc: cc };
  }

  function sendRemind() {
    var v = validateRemind(); if (!v) return;
    var c = cur, btn = $('mSend');
    var payload = { alias: c.alias, sha256: c.sha256, to: v.to, cc: v.cc, subject: $('mSubject').value, body: $('mBody').value };
    var saving = $('mSave').checked ? saveContacts(c, v.to) : Promise.resolve();
    btn.disabled = true; btn.textContent = 'Sending...';
    var sending = USE_MOCK
      ? new Promise(function (r) { setTimeout(r, 400); })           // mock: pretend IIQ sent it
      : post(NOTIFY_PATH, payload);
    Promise.all([saving, sending]).then(function () {
      markReminded(c); closeRemind(); render();
      toast((USE_MOCK ? '[Mock] ' : '') + 'Reminder sent to ' + v.to.join(', '));
    }).catch(function (e) {
      $('mToErr').textContent = 'Send failed: ' + e.message;
    }).then(function () { btn.disabled = false; btn.textContent = 'Send via IIQ'; });
  }

  function saveOnly() {
    var list = parseEmails($('mTo').value), bad = badEmails(list);
    if (bad.length) { $('mToErr').textContent = 'Invalid address: ' + bad.join(', '); return; }
    var c = cur, btn = $('mSaveOnly');
    btn.disabled = true;
    saveContacts(c, list).then(function () {
      closeRemind(); render();
      toast(list.length ? 'App team email saved for ' + c.issuedTo : 'App team email removed for ' + c.issuedTo);
    }).catch(function (e) { $('mToErr').textContent = 'Save failed: ' + e.message; })
      .then(function () { btn.disabled = false; });
  }

  function mailtoRemind() {
    var v = validateRemind(); if (!v) return;
    if ($('mSave').checked) saveContacts(cur, v.to);
    var href = 'mailto:' + v.to.map(encodeURIComponent).join(',') +
      '?subject=' + encodeURIComponent($('mSubject').value) +
      (v.cc.length ? '&cc=' + v.cc.map(encodeURIComponent).join(',') : '') +
      '&body=' + encodeURIComponent($('mBody').value);
    markReminded(cur);
    window.location.href = href;
    closeRemind(); render();
  }

  /* ---------- Ignore / resume ---------- */
  var igCur = null;
  function openIgnore(c) {
    igCur = c;
    $('iCertLine').innerHTML = esc(c.alias) + ' - ' + esc(c.issuedTo) + ' - expires ' + fmt(c.validTo);
    $('iReason').value = ''; $('iErr').textContent = '';
    document.querySelector('#sslcm input[name=iMode][value=perm]').checked = true;
    $('iUntil').disabled = true; $('iUntil').value = ''; $('iUntil').min = todayStr();
    $('mIgnore').classList.add('open');
    setTimeout(function () { $('iReason').focus(); }, 30);
  }
  function closeIgnore() { $('mIgnore').classList.remove('open'); igCur = null; }
  function saveIgnoreClick() {
    var reason = $('iReason').value.trim();
    var mode = document.querySelector('#sslcm input[name=iMode]:checked').value;
    var until = mode === 'until' ? $('iUntil').value : null;
    if (!reason) { $('iErr').textContent = 'Enter a reason.'; return; }
    if (mode === 'until' && !until) { $('iErr').textContent = 'Pick the date to ignore until.'; return; }
    if (until && until < todayStr()) { $('iErr').textContent = 'The date cannot be in the past.'; return; }
    var c = igCur, btn = $('iSave'); btn.disabled = true;
    saveIgnore(c, true, reason, until).then(function () {
      delete selected[keyOf(c)];
      closeIgnore(); render();
      toast('Reminders ignored for ' + c.issuedTo + (until ? ' until ' + until : ''));
    }).catch(function (e) { $('iErr').textContent = 'Save failed: ' + e.message; })
      .then(function () { btn.disabled = false; });
  }
  function resume(c) {
    saveIgnore(c, false, null, null).then(function () {
      render(); toast('Reminders resumed for ' + c.issuedTo);
    }).catch(function (e) { toast('Resume failed: ' + e.message); });
  }

  /* ---------- Bulk reminder modal ---------- */
  function openBulk() {
    var picked = Object.keys(selected).map(byKey).filter(Boolean);
    var list = picked.filter(function (c) { return !c.ignored; });
    if (picked.length !== list.length) toast((picked.length - list.length) + ' ignored certificate(s) left out of the bulk send');
    if (!list.length) return;
    $('bList').innerHTML = list.map(function (c) {
      var s = STATUS[c.status];
      return '<div><span><span class="badge ' + s.cls + '">' + s.label + '</span> <b>' + esc(c.issuedTo) + '</b>' +
        '<br><span class="muted mono">' + esc(c.alias) + ' - ' + fmt(c.validTo) + '</span></span>' +
        '<input type="text" data-key="' + esc(keyOf(c)) + '" value="' + esc(c.appTeam.join(', ')) + '" placeholder="app-team@company.com" style="width:240px"></div>';
    }).join('');
    $('bCc').value = ''; $('bErr').textContent = '';
    bulkCount();
    $('mBulk').classList.add('open');
  }
  function bulkCount() {
    var ins = $('bList').querySelectorAll('input'), n = 0;
    ins.forEach(function (i) { if (parseEmails(i.value).length) n++; });
    $('bCount').textContent = n + ' of ' + ins.length + ' will be sent' + (ins.length - n ? ' (' + (ins.length - n) + ' skipped, no email)' : '');
  }
  function closeBulk() { $('mBulk').classList.remove('open'); }

  function sendBulk() {
    var cc = parseEmails($('bCc').value), jobs = [], bad = badEmails(cc);
    $('bList').querySelectorAll('input').forEach(function (i) {
      var to = parseEmails(i.value); if (!to.length) return;
      bad = bad.concat(badEmails(to));
      jobs.push({ c: byKey(i.dataset.key), to: to });
    });
    if (bad.length) { $('bErr').textContent = 'Invalid address: ' + bad.join(', '); return; }
    if (!jobs.length) { $('bErr').textContent = 'Enter at least one app team email.'; return; }
    var btn = $('bSend'); btn.disabled = true; btn.textContent = 'Sending...';
    var ok = 0, fail = [];
    Promise.all(jobs.map(function (j) {
      var e = emailFor(j.c);
      var p = USE_MOCK ? new Promise(function (r) { setTimeout(r, 300); })
        : post(NOTIFY_PATH, { alias: j.c.alias, sha256: j.c.sha256, to: j.to, cc: cc, subject: e.subject, body: e.body });
      return Promise.all([saveContacts(j.c, j.to), p])
        .then(function () { ok++; markReminded(j.c); delete selected[keyOf(j.c)]; })
        .catch(function (err) { fail.push(j.c.alias + ' (' + err.message + ')'); });
    })).then(function () {
      btn.disabled = false; btn.textContent = 'Send reminders';
      render();
      if (fail.length) { $('bErr').textContent = 'Failed: ' + fail.join(', '); return; }
      closeBulk();
      toast((USE_MOCK ? '[Mock] ' : '') + ok + ' reminder' + (ok === 1 ? '' : 's') + ' sent');
    });
  }

  /* ---------- Detail drawer ---------- */
  function openDetail(alias) {
    var c = all.filter(function (x) { return x.alias === alias; })[0]; if (!c) return;
    var s = STATUS[c.status];
    var kv = function (pairs) { return '<div class="kv">' + pairs.map(function (p) { return '<div>' + p[0] + '</div><div>' + p[1] + '</div>'; }).join('') + '</div>'; };
    var list = function (a) { return a.length ? a.map(function (x) { return '<span class="chip">' + esc(x) + '</span>'; }).join('') : '<span class="muted">None</span>'; };
    $('drawer').innerHTML =
      '<div style="display:flex;justify-content:space-between;align-items:start">' +
        '<div><h2>' + esc(c.issuedTo) + '</h2><span class="badge ' + s.cls + '">' + s.label + '</span> ' +
        '<span class="muted">' + (c.daysLeft < 0 ? 'Expired ' + (-c.daysLeft) + ' days ago' : c.daysLeft + ' days remaining') + '</span></div>' +
        '<button class="btn" id="btnClose">Close</button></div>' +
      (c.warnings.length ? '<div style="margin-top:12px;padding:10px;border-radius:3px;background:var(--chip);border-left:3px solid var(--warn)"><b>Review:</b> ' + c.warnings.map(esc).join('<br>') + '</div>' : '') +
      '<div class="sec">General</div>' + kv([
        ['Alias', '<span class="mono">' + esc(c.alias) + '</span>'],
        ['Entry Type', esc(c.entryType)],
        ['Keystore', esc(c.keystore)],
        ['Used By', list(c.usedBy)],
        ['App Team Email', list(c.appTeam)],
        ['Last Reminder', c.lastReminded ? new Date(c.lastReminded).toLocaleString() + ' (' + esc(c.lastReminderType) + ')' : '<span class="muted">Never</span>']
      ]) +
      (c.ignored ? '<div style="margin-top:12px;padding:10px;border-radius:6px;background:var(--chip);border-left:3px solid #6b7785">Automatic reminders ignored ' +
        (c.ignoreUntil ? 'until <b>' + esc(c.ignoreUntil) + '</b>' : '<b>permanently</b>') +
        (c.ignoredBy ? ' by ' + esc(c.ignoredBy) : '') + (c.ignoredOn ? ' on ' + fmt(c.ignoredOn) : '') +
        (c.ignoreReason ? '<br>Reason: ' + esc(c.ignoreReason) : '') + '</div>' : '') +
      '<div style="margin-top:12px"><button class="btn primary" id="btnDrawerRemind">Send reminder to app team</button></div>' +
      '<div class="sec">Subject and Issuer</div>' + kv([
        ['Issued To (CN)', esc(c.issuedTo)],
        ['Subject DN', esc(c.subjectDN)],
        ['Issued By', esc(c.issuedBy)],
        ['Issuer DN', esc(c.issuerDN)],
        ['Self-signed', c.selfSigned ? 'Yes' : 'No'],
        ['Chain Length', c.chainLength],
        ['Subject Alt Names', list(c.sans)]
      ]) +
      '<div class="sec">Validity</div>' + kv([
        ['Created / Valid From', new Date(c.validFrom).toLocaleString()],
        ['Expires On', new Date(c.validTo).toLocaleString()],
        ['Lifetime Used', c.lifePct + '%']
      ]) +
      '<div class="sec">Technical</div>' + kv([
        ['Serial Number', '<span class="mono">' + esc(c.serial) + '</span>'],
        ['Version', 'V' + c.version],
        ['Public Key', esc(c.keyAlgorithm) + ' ' + c.keySize + '-bit'],
        ['Signature Algorithm', esc(c.signatureAlgorithm)],
        ['Key Usage', list(c.keyUsage)],
        ['Extended Key Usage', list(c.extKeyUsage)],
        ['SHA-256 Fingerprint', '<span class="mono">' + esc(c.sha256) + '</span>']
      ]);
    $('drawer').classList.add('open'); $('overlay').classList.add('open');
    $('btnClose').onclick = closeDetail;
    $('btnDrawerRemind').onclick = function () { closeDetail(); openRemind(c); };
  }
  function closeDetail() { $('drawer').classList.remove('open'); $('overlay').classList.remove('open'); }

  /* ---------- CSV ---------- */
  function exportCsv() {
    var cols = ['alias','entryType','keystore','status','issuedTo','subjectDN','issuedBy','issuerDN','validFrom','validTo','daysLeft',
                'serial','keyAlgorithm','keySize','signatureAlgorithm','sha256','sans','usedBy','selfSigned','appTeam','lastReminded','lastReminderType','ignored','ignoreReason','ignoreUntil','ignoredBy'];
    var q = function (v) { v = Array.isArray(v) ? v.join('; ') : v; return '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"'; };
    var csv = [cols.join(',')].concat(filtered().map(function (c) { return cols.map(function (k) { return q(c[k]); }).join(','); })).join('\r\n');
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type:'text/csv' }));
    a.download = 'iiq-ssl-certificates-' + new Date().toISOString().slice(0,10) + '.csv';
    document.body.appendChild(a); a.click(); a.remove();
  }

  /* ---------- Events ---------- */
  ['q','fStore','fType','fStatus','fTeam'].forEach(function (id) {
    $(id).addEventListener('input', function () { if (id === 'fStatus') cardFilter = ''; render(); });
  });
  $('cbAll').addEventListener('change', function () {
    var on = this.checked;
    filtered().forEach(function (c) { if (on) selected[keyOf(c)] = true; else delete selected[keyOf(c)]; });
    render();
  });
  $('btnBulk').addEventListener('click', openBulk);
  $('mCancel').addEventListener('click', closeRemind);
  $('mSend').addEventListener('click', sendRemind);
  $('mMailto').addEventListener('click', mailtoRemind);
  $('mSaveOnly').addEventListener('click', saveOnly);
  $('iCancel').addEventListener('click', closeIgnore);
  $('iReason').addEventListener('input', function () { $('iErr').textContent = ''; });
  $('iSave').addEventListener('click', saveIgnoreClick);
  $('mIgnore').addEventListener('click', function (e) { if (e.target === this) closeIgnore(); });
  document.querySelectorAll('#sslcm input[name=iMode]').forEach(function (r) {
    r.addEventListener('change', function () { $('iUntil').disabled = this.value !== 'until'; if (this.value === 'until') $('iUntil').focus(); });
  });
  $('fIgnore').addEventListener('input', function () { render(); });
  $('bCancel').addEventListener('click', closeBulk);
  $('bSend').addEventListener('click', sendBulk);
  $('bList').addEventListener('input', bulkCount);
  $('mTo').addEventListener('input', function () { $('mToErr').textContent = ''; });
  $('mRemind').addEventListener('click', function (e) { if (e.target === this) closeRemind(); });
  $('mBulk').addEventListener('click', function (e) { if (e.target === this) closeBulk(); });
  $('cards').addEventListener('click', function (e) {
    var card = e.target.closest('.card'); if (!card) return;
    cardFilter = card.dataset.k; $('fStatus').value = ''; render();
  });
  document.querySelector('#sslcm thead').addEventListener('click', function (e) {
    var th = e.target.closest('th'); if (!th || !th.dataset.k) return;
    if (sortKey === th.dataset.k) sortDir *= -1; else { sortKey = th.dataset.k; sortDir = 1; }
    render();
  });
  $('rows').addEventListener('click', function (e) {
    var act = e.target.closest('[data-act]');
    if (act) {
      var c = byKey(act.dataset.key);
      if (act.dataset.act === 'sel') { if (act.checked) selected[keyOf(c)] = true; else delete selected[keyOf(c)]; updateBulk(); }
      else if (act.dataset.act === 'remind') openRemind(c);
      else if (act.dataset.act === 'edit') openRemind(c, true);
      else if (act.dataset.act === 'ignore') openIgnore(c);
      else if (act.dataset.act === 'resume') resume(c);
      return;
    }
    if (e.target.closest('td.cb')) return;
    var tr = e.target.closest('tr[data-alias]'); if (tr) openDetail(tr.dataset.alias);
  });
  $('overlay').addEventListener('click', closeDetail);
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') { closeDetail(); closeRemind(); closeBulk(); closeIgnore(); } });
  $('btnRefresh').addEventListener('click', load);
  $('btnCsv').addEventListener('click', exportCsv);

  (function () {   // tab icon
    var l = document.createElement('link'); l.rel = 'icon'; l.type = 'image/svg+xml';
    l.href = document.querySelector('#sslcm .lock').src;
    document.querySelectorAll('link[rel~=icon]').forEach(function (x) { x.remove(); });
    document.head.appendChild(l);
  })();
  load();
})();
