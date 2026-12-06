// Entra Policy Suite web app (DESIGN §2). One same-origin script (the sign-in front's CSP: no inline script, no other origin).
// Rules kept here: every value a person reads goes through ONE number formatter (BRAND-2.6) and ONE time formatter
// (local time, BRAND-2.10); the DOM is built with textContent ONLY - directory values (object names, tag values someone
// else wrote) are attacker-controlled text and never become markup; a changing call sends X-EPS-Request: 1 + JSON (the
// server's anti-forgery check) and a reason for the audit trail.
'use strict';
(function () {
  var LOADED_VERSION = document.documentElement.getAttribute('data-version');
  // DOC-LINKS: the setting help links point at invardia.com/docs/eps, which is published only when the owner makes
  // Entra Policy Suite public there - until then the "Read more" link is not shown (a customer would get a 404).
  // 2.1.92 (SETTING-INFO-1 / SCRIPT-DOC-1, Invardia's audit): Invardia's site renders EPS's settings catalog (one page per
  // setting, docs/eps/settings/<key>/) and the scripts' .doc.json (docs/eps/scripts/<Script>), so the links are on
  var DOCS_LIVE = true;
  var me = null;
  var store = {
    get: function (k, d) { try { var v = localStorage.getItem(k); return v === null ? d : v; } catch (e) { return d; } },
    set: function (k, v) { try { localStorage.setItem(k, v); } catch (e) { } }
  };

  // ---- formatters ------------------------------------------------------------------------------------------------
  function locale() { var l = store.get('eps.numbers', 'auto'); return l === 'auto' ? (navigator.language || 'en-US') : l; }
  function fmtNum(n) { if (n === null || n === undefined || n === '') return ''; var x = Number(n); return isNaN(x) ? String(n) : new Intl.NumberFormat(locale()).format(x); }
  function pad(n) { return (n < 10 ? '0' : '') + n; }
  function fmtTime(iso) {
    if (!iso) return '';
    var d = new Date(iso); if (isNaN(d.getTime())) return String(iso);
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  }

  // ---- DOM (textContent only) ------------------------------------------------------------------------------------
  function el(tag, attrs) {
    var e = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) return;
      if (k === 'text') e.textContent = String(v);
      else if (k === 'class') e.className = v;
      else if (k.indexOf('on') === 0) e.addEventListener(k.substring(2), v);
      else e.setAttribute(k, v === true ? '' : String(v));
    });
    // a child is a node or text, alone or in an array (owner 2026-11-09, Tag types "Could not load: Failed to execute
    // 'appendChild'": "set by rule #3, #7" passed its ', ' separators as text INSIDE an array, which went in as-is)
    var add = function (x) { if (x === null || x === undefined || x === false) return; if (Array.isArray(x)) { x.forEach(add); return; } e.appendChild(typeof x === 'string' || typeof x === 'number' ? document.createTextNode(String(x)) : x); };
    for (var i = 2; i < arguments.length; i++) add(arguments[i]);
    // a page's long explanation opens on a click (GUI-WALK 2026-11-09; the CSS .guide.clamp, the click handler below)
    if (e.className === 'guide' && (e.textContent || '').length > 200) e.className = 'guide clamp';
    return e;
  }
  // 2.1.90 UX-C (owner 2026-12-05 "messages is not customer fiendly"): a page explanation is at most two sentences on what
  // the page is for and what to do first; the rest is behind "Read more" (never clamped mid-sentence)
  function guideMore(short, rest) {
    var more = el('span', { class: 'guide-more', hidden: true, text: ' ' + rest });
    var tg = el('button', { type: 'button', class: 'link guide-toggle', 'aria-expanded': 'false', text: 'Read more', onclick: function () {
      var open = more.hidden; more.hidden = !open; tg.textContent = open ? 'Show less' : 'Read more'; tg.setAttribute('aria-expanded', open ? 'true' : 'false'); } });
    return el('div', { class: 'guide guide-split' }, short, rest ? more : null, rest ? tg : null);
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
  function timeEl(iso) { return el('time', { datetime: iso || '', title: iso ? 'UTC ' + iso : null, text: fmtTime(iso) }); }

  // ---- API ---------------------------------------------------------------------------------------------------------
  // 2.1.35 Microsoft's built-in sign-in (owner 2026-11-14): the platform keeps the session (8 h) and the access token
  // (about 1 h) - an expired token is renewed ONCE through the platform's /.auth/refresh, then the call is sent again;
  // a refresh that fails shows "Sign in again". Behind the older sign-in front /.auth/refresh is not there (404): the
  // page is reloaded as before.
  var authMode = '';   // '' unknown, 'builtin' (/.auth/refresh answered), 'front' (it did not exist)
  function refreshToken() {
    return fetch('/.auth/refresh', { method: 'GET', credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
      .then(function (r) { if (r.status === 404) { authMode = 'front'; return false; } authMode = 'builtin'; return r.ok; }, function () { return false; });
  }
  function api(method, path, body, retried) {
    var opt = { method: method, credentials: 'same-origin', headers: { 'Accept': 'application/json' } };
    if (method !== 'GET') { opt.headers['X-EPS-Request'] = '1'; opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body || {}); }
    return fetch(path, opt).then(function (r) {
      if (r.status === 401 && !retried && authMode !== 'front') {
        return refreshToken().then(function (ok) { if (ok) return api(method, path, body, true); document.getElementById('sessionBar').hidden = false; throw new Error('not signed in'); });
      }
      if (r.status === 401) { document.getElementById('sessionBar').hidden = false; throw new Error('not signed in'); }
      var v = r.headers.get('X-EPS-Version'); if (v) checkVersion(v);
      return r.json().then(function (j) { if (!r.ok) { var e = new Error(j && j.error ? j.error : ('HTTP ' + r.status)); e.status = r.status; throw e; } return j; });
    });
  }
  function qs(o) { return Object.keys(o).filter(function (k) { return o[k] !== '' && o[k] !== null && o[k] !== undefined; }).map(function (k) { return encodeURIComponent(k) + '=' + encodeURIComponent(o[k]); }).join('&'); }
  function status(t) { document.getElementById('statusText').textContent = t || ''; }
  function isRole(r) { var rank = { Reader: 1, Admin: 2, SuperAdmin: 3 }; return me && rank[me.role] >= rank[r]; }

  // a changing action: the reason dialog, then the call
  // a configuration change is applied by the engine (SEC-AUDIT-1 S1): follow the request until it is done, then redraw
  // a notice people SEE (owner 2026-11-02: "when i click adopt, nothing happens" - it was applied a minute later, and
  // the only sign was the status line at the bottom): what was sent, then what the engine did
  var pendingReqs = {};
  // QUIET-BAR (owner 2026-11-25, his choice "Quiet bar": "the popup that comes up when i make a change in EPS is
  // anonynoying and worthless. mesasge shows api cmdlets which makes do sense for user. and when i close it, it comes up
  // again"): while a change waits for the engine the bar shows ONE plain line (QUIET_SENT), never an API method or path;
  // once closed it stays closed until the next change; the result is shown only in the status line at the bottom
  var noticeClosed = false;
  // 2.1.90 UX-C (owner 2026-12-05 "messages is not customer fiendly"): the result, and when - never "the engine" as the subject
  var QUIET_SENT = 'Saved. It takes effect within 5 minutes.';
  // NO-SILENT-ACTION-1 (framework, 2.1.88): a notice may carry ONE link - where to change what stopped it ([href, text])
  function notice(t, kind, link) {
    var b = document.getElementById('noticeBar'); if (!b) { status(t); return; }
    var nt = clear(document.getElementById('noticeText')); nt.appendChild(document.createTextNode(t || ''));
    if (link) { nt.appendChild(document.createTextNode(' ')); nt.appendChild(el('a', { href: link[0], text: link[1] })); }
    b.className = 'bar ' + (kind === 'warn' ? 'bar-warn' : 'bar-info'); b.hidden = !t;
    document.getElementById('noticeClose').onclick = function () { b.hidden = true; noticeClosed = true; };
    status(t);
  }
  // the follow-up of a pending change: the bar only while it is open, the status line always
  function followNotice(t) {
    var b = document.getElementById('noticeBar');
    if (b && !noticeClosed) { notice(t); return; }
    status(t);
  }
  // the result (NO-SILENT-ACTION-1: the outcome is shown where the click was): in the bar unless the person closed it
  // (QUIET-BAR: a closed bar stays closed), always in the status line
  function resultNotice(t) {
    var b = document.getElementById('noticeBar');
    if (b && !noticeClosed) { notice(t); return; }
    status(t);
  }
  // SILENT-REFUSAL-1 (owner 2026-12-04, live): a job whose feature setting (<Job>.Enabled) is off is refused by the engine -
  // the page says so AT THE CLICK, with the setting and a link to it, instead of sending a request that is refused later.
  // The values come from GET /api/settings (what the Settings page reads), kept a minute; a save of a setting drops them.
  var featCache = null;
  function loadFeatures() {
    if (featCache && Date.now() - featCache.at < 60000) return Promise.resolve(featCache);
    return api('GET', '/api/settings').then(function (j) {
      var rows = {}, groups = {};
      (j.rows || []).forEach(function (r) { rows[r.key] = r; });
      (j.groups || []).forEach(function (g) { groups[g.id] = g.label; });
      featCache = { at: Date.now(), rows: rows, groups: groups }; return featCache;
    });
  }
  // null = on (or not known: the engine still checks, and the follow-up shows its answer); else what is off and where
  function featureOff(job) {
    return loadFeatures().then(function (f) {
      var r = f.rows[job + '.Enabled']; if (!r) return null;
      var v = r.isSet ? r.value : r.default;
      if (String(v) === 'true') return null;
      return { key: r.key, label: r.label, group: r.group, groupLabel: f.groups[r.group] || r.group };
    }).catch(function () { return null; });
  }
  function featureLink(off) { return ['#settings/' + off.group, 'Switch it on in Settings > ' + off.groupLabel]; }
  // a refusal's text names the setting ("the feature is switched off (UserTagging.Enabled)" from the engine, or
  // "UserTagging is switched off (Settings)" from the web app): the link to it
  // the WHOLE key is read (CA.Monitoring.Enabled, Uplink.Alerts.Enabled - review A: not the middle word); without the
  // setting's own group the link goes to its FIRST segment's group
  // 2.1.90 UX-C (owner 2026-12-05 "messages is not customer fiendly"): the server now says "<Label> is switched off -
  // switch it on in Settings > <Group>" (Get-EpsSwitchedOffText) - the group's NAME gives the link; the older texts with
  // the setting key (a request refused before 2.1.90) still give it too
  var SETTINGS_GROUP_FALLBACK = { General: 'Platform', 'Alert mail': 'Mail', Updates: 'Update', Backups: 'Backup', 'Invardia support link': 'Uplink' };
  function featureLinkOf(t) {
    var g0 = /[Ss]witch (?:it|them) on in Settings > ([A-Za-z][^.;)\n]*?)(?=[.;)\n]|$)/.exec(t || '');
    if (g0) {
      var lbl = g0[1].trim(), gid = null;
      if (featCache) Object.keys(featCache.groups).forEach(function (k) { if (!gid && featCache.groups[k] === lbl) gid = k; });
      gid = gid || SETTINGS_GROUP_FALLBACK[lbl] || lbl.replace(/(^|\s)([a-z])/g, function (x, s, c) { return c.toUpperCase(); }).replace(/\s+/g, '');
      return ['#settings/' + gid, 'Switch it on in Settings > ' + lbl];
    }
    var m = /\b([A-Z][A-Za-z]*(?:\.[A-Za-z]+)*)\.Enabled\b/.exec(t || '') || /^([A-Z][A-Za-z]+) is switched off \(Settings\)/.exec(t || '');
    if (!m) return null;
    var first = m[1].split('.')[0];
    var r = featCache && featCache.rows[m[1] + '.Enabled'], g = r ? r.group : first;
    return ['#settings/' + g, 'Switch it on in Settings > ' + ((featCache && featCache.groups[g]) || jobName(first))];
  }
  // 2.1.90 UX-C: a setting key is never shown - settingLabel('<Job>.Enabled') = "User tagging is switched off.
  // Switch it on in Settings > User tagging." (the label and group from the settings catalog, featCache; without it the
  // key's words)
  function keyWords(k) { var w = String(k || '').replace(/\.Enabled$/, '').split('.')[0].replace(/([a-z])([A-Z])/g, '$1 $2'); return w.charAt(0) + w.substring(1).toLowerCase(); }
  function settingLabel(key) {
    var r = featCache && featCache.rows[key];
    if (/^Platform\.JobsEnabled$/.test(key)) return 'All jobs are switched off. Switch them on in Settings > ' + ((featCache && featCache.groups.Platform) || 'General') + '.';
    var first = String(key).split('.')[0], gl = featCache && featCache.groups[first];
    var group = r ? (featCache.groups[r.group] || r.group) : gl || keyWords(key);
    // <Feature>.Enabled: the feature's name is its settings group (as the server's Get-EpsSwitchedOffText says it)
    var label = key === first + '.Enabled' && gl ? gl : r ? r.label : keyWords(key), many = /[^s]s$/.test(label);
    return label + (many ? ' are' : ' is') + ' switched off. Switch ' + (many ? 'them' : 'it') + ' on in Settings > ' + group + '.';
  }
  // a refusal text from before 2.1.90 (or the web app's) in plain words: the setting key becomes settingLabel()
  function plainRefusal(t) {
    return String(t === null || t === undefined ? '' : t)
      .replace(/all jobs are switched off \((Platform\.JobsEnabled)\)/g, function (m0, k) { return settingLabel(k).replace(/\.$/, ''); })
      .replace(/the feature is switched off \(([A-Z][A-Za-z]*(?:\.[A-Za-z]+)*\.Enabled)\)/g, function (x, k) { return settingLabel(k).replace(/\.$/, ''); })
      .replace(/\b([A-Z][A-Za-z]+) is switched off \(Settings\)/g, function (x, j) { return settingLabel(j + '.Enabled').replace(/\.$/, ''); });
  }
  // 2.1.90 UX-C (owner 2026-12-05 "messages is not customer fiendly"): an error as a person reads it - no HTTP code
  var ROLE_WHO = { Reader: 'A Reader', Admin: 'An Admin or a SuperAdmin', SuperAdmin: 'A SuperAdmin' };
  function friendlyError(e) {
    var s = e && e.status, m = plainRefusal(e && e.message).trim();
    var sentence = function (x) { x = String(x || '').trim(); if (!x) return ''; x = x.charAt(0).toUpperCase() + x.substring(1); return /[.!?]$/.test(x) ? x : x + '.'; };
    if (s === 401 || /^not signed in$/i.test(m)) return 'Your sign-in has expired - sign in again.';
    if (s === 403) {
      var need = /needs (?:the |a )?(Reader|Admin|SuperAdmin)\b/.exec(m);
      if (need) return 'You can\'t do this: your role is ' + ((me && me.role) || 'not known') + '. ' + ROLE_WHO[need[1]] + ' can.';
      return 'You can\'t do this: ' + sentence(m || 'your role does not allow it');
    }
    if (s === 409) return sentence(m || 'Someone changed this meanwhile') + ' Reload and try again.';
    if (s >= 500 || /^HTTP 5\d\d$/.test(m)) return 'Something went wrong on the server - try again; if it keeps failing, contact support.';
    return 'Not done: ' + sentence(/^HTTP \d+$/.test(m) ? 'the request was refused' : m);
  }
  // BULK-1 (owner 2026-11-02: "wording is wrong 'the engine applies them...'"): the engine takes changes at its next
  // check (every 5 minutes) - say so, show how many are applied, and follow them all with ONE call per round
  var pend = { total: 0, done: 0, failed: [], since: null, timer: null, rounds: 0, last: '', link: null, started: {} };
  // SILENT-REFUSAL-1: what the engine did with each request, per request (opts.onResult of withReason), once it is final
  var pendingCbs = {};
  function pendingText() {
    var left = Object.keys(pendingReqs).length; if (!left) return '';
    // NO-SILENT-ACTION-1 point 2: "accepted" is shown too - the engine took it up and works on it
    if (Object.keys(pendingReqs).every(function (k) { return pend.started[k]; })) return 'Working on it...';
    return QUIET_SENT;
  }
  // -Resumed: a change taken up again after a reload - followed in the status line, the bar stays as it is
  // -OnResult: called once with the request's row ({ Status: Done | Refused | Failed, StatusText }) when it is final
  function watchRequest(id, label, at, resumed, onResult) {
    if (!Object.keys(pendingReqs).length) { pend.total = 0; pend.done = 0; pend.failed = []; pend.rounds = 0; pend.link = null; pend.started = {}; pend.since = new Date(Date.now() - 120000).toISOString(); }
    // a request taken up again after a reload is older: read from its own time
    if (at) { var t = new Date(new Date(at).getTime() - 60000); if (!isNaN(t) && t.toISOString() < pend.since) pend.since = t.toISOString(); }
    var key = String(id).toLowerCase();
    pendingReqs[key] = label || 'your change'; pend.total++;
    if (typeof onResult === 'function') pendingCbs[key] = onResult;
    loadFeatures().catch(function () { /* 2.1.90 UX-C: the setting names for a refusal's words - a help, not a must */ });
    if (resumed) status(pendingText()); else { noticeClosed = false; notice(pendingText()); }
    if (!pend.timer) pend.timer = setTimeout(pollRequests, 4000);
  }
  function requestResult(id, q) {
    var cb = pendingCbs[id]; delete pendingCbs[id];
    if (cb) { try { cb(q); } catch (e) { /* a follow-up never breaks the others */ } }
    loadAttention();   // 2.1.90 UX-A: an action's result can clear (or add) a red count - read them again at once
  }
  function pollRequests() {
    pend.timer = null;
    api('GET', '/api/requests/mine?since=' + encodeURIComponent(pend.since)).then(function (d) {
      (d.rows || []).forEach(function (q) {
        var id = String(q.RequestId).toLowerCase(); if (!pendingReqs[id]) return;
        if (q.Status === 'Done') { pend.done++; pend.last = q.StatusText || ''; delete pendingReqs[id]; requestResult(id, q); }
        else if (q.Status === 'Refused' || q.Status === 'Failed') {
          pend.failed.push(pendingReqs[id] + ' - ' + (q.Status === 'Refused' ? 'refused' : 'failed') + (q.StatusText ? ': ' + plainRefusal(q.StatusText) : ''));
          pend.link = pend.link || featureLinkOf(q.StatusText);
          delete pendingReqs[id]; requestResult(id, q);
        }
        else if (q.Status === 'Dispatched' || q.Status === 'Running') pend.started[id] = true;
      });
      followUp();
    }).catch(followUp);
  }
  function followUp() {
    var left = Object.keys(pendingReqs).length;
    if (!left) {
      // SILENT-REFUSAL-1: a refusal is shown in the bar (even after it was closed), with the server's reason and where to change it
      if (pend.failed.length) { noticeClosed = false; notice((pend.total === 1 ? 'Not done: ' + pend.failed[0] : fmtNum(pend.total - pend.failed.length) + ' of ' + fmtNum(pend.total) + ' applied; ' + fmtNum(pend.failed.length) + ' not: ' + pend.failed.slice(0, 3).join('; ') + (pend.failed.length > 3 ? ' ...' : '')), 'warn', pend.link); }
      else resultNotice(pend.total === 1 ? 'Done.' + (pend.last ? ' ' + pend.last : '') : 'Done: all ' + fmtNum(pend.total) + ' changes are in effect.');
      render(); return;
    }
    followNotice(pendingText());
    if (++pend.rounds < 120) pend.timer = setTimeout(pollRequests, pend.rounds < 36 ? 5000 : 10000);   // every 5 s for 3 minutes, then every 10 s; followed for about 20 minutes
    else { noticeClosed = false; notice(fmtNum(left) + ' change(s) are not done yet after 20 minutes - Jobs > Requests shows where they are.', 'warn', ['#jobs', 'Open Jobs']); pendingReqs = {}; pendingCbs = {}; }
  }
  // SILENT-REFUSAL-1: EVERY answer with a request id is followed (a job run's 202 carries no "queued" - it was never followed,
  // so a run the engine refused said nothing); a staged change (pendingId) is not a request
  function afterAction(r, label, onResult) {
    if (r && r.requestIds) {
      if (r.errors && r.errors.length) notice(r.errors.length + ' of ' + r.count + ' not done: ' + r.errors.slice(0, 3).map(plainRefusal).join('; '), 'warn', featureLinkOf(r.errors[0]));
      r.requestIds.forEach(function (id) { watchRequest(id, label, null, false, onResult); });
      if (!r.requestIds.length && !(r.errors && r.errors.length)) { notice('Done.'); render(); }
      return;
    }
    if (r && r.requestId && !r.staged) watchRequest(r.requestId, label, null, false, onResult);
    else { notice(r && r.text ? r.text : 'Done.'); if (typeof onResult === 'function' && !(r && r.staged)) onResult({ Status: 'Done', StatusText: r && r.text, Direct: true }); render(); }
  }
  // CA-MONPEND (owner 2026-11-05: "it was not shown even though i refreshed the page ... no info"): a reload forgot the
  // changes this person sent and the engine had not applied yet - take them up again, so the bar keeps following them
  function resumeRequests() {
    api('GET', '/api/requests/mine?since=' + encodeURIComponent(new Date(Date.now() - 3600000).toISOString())).then(function (d) {
      (d.rows || []).forEach(function (q) {
        if (q.Job !== 'Config' || ['Pending', 'Dispatched', 'Running'].indexOf(q.Status) < 0) return;
        var mm = /^\/api\/ca\/monitors\/(.+)$/.exec(q.Path || '');
        // QUIET-BAR: never the API method or path in what a person reads
        watchRequest(q.RequestId, mm ? (q.Method === 'DELETE' ? 'Delete monitor ' : 'Save monitor ') + decodeURIComponent(mm[1]) : 'your change', q.RequestedAtUtc, true);
      });
    }).catch(function () { /* the bar is a help, not a must */ });
  }
  // NOTE-OFF (owner 2026-11-05: "i hate this, turn if off by default and make a setting to allow to turn on"): the setting
  // Platform.AskForNote (off by default). Off: an action that only reads is sent at once; one that changes something asks
  // OK / Cancel without the note field. On: the note field as before.
  // ADMIN-WALK 2026-11-05: a read is marked EXPLICITLY by its caller (opts.readOnly) - never guessed from the help text
  // (the text match sent Release, Adopt, Import v1, Discard and monitor saves on one click). Unmarked = it asks.
  // opts.feature: the job whose <Job>.Enabled must be on - off = said at the click with a link to the setting, nothing sent
  // (SILENT-REFUSAL-1). opts.onResult(q): called once the engine's answer is final (Done / Refused / Failed).
  function withReason(title, text, fn, opts) {
    opts = opts || {};
    if (opts.feature) {
      featureOff(opts.feature).then(function (off) {
        if (off) { noticeClosed = false; notice(title + ': not sent - ' + off.label + ' is switched off.', 'warn', featureLink(off)); return; }
        askReason(title, text, fn, opts);
      });
      return;
    }
    askReason(title, text, fn, opts);
  }
  // SCHEDULE-SAVE-1 (owner 2026-12-04, live: his schedule Save + OK sent a stale "UserTagging Apply on everyone" and the
  // schedule never reached the server): the ONE shared dialog has exactly one live submit handler per open. A dialog
  // closed with Esc used to leave its handler on the form, so the next OK ran the old action as well. Now the handler is
  // taken off on EVERY close (OK, Cancel, Esc), a new open first takes off whatever is left, and it fires at most once.
  var reasonDetach = null;
  function askReason(title, text, fn, opts) {
    var ask = !!(me && me.askForNote);
    var send = function (reason) {
      notice('Sending: ' + title + ' ...');
      // NO-SILENT-ACTION-1 point 3: a refusal shows the server's words AND its code, and the link to a switched-off setting
      // 2.1.90 UX-C (owner 2026-12-05 "messages is not customer fiendly"): the reason in plain words, no status code
      fn(reason).then(function (r) { afterAction(r, title, opts.onResult); }).catch(function (e) { noticeClosed = false; notice(friendlyError(e), 'warn', featureLinkOf(e.message)); });
    };
    if (!ask && opts && opts.readOnly === true) { send(''); return; }
    if (reasonDetach) reasonDetach();
    var d = document.getElementById('reasonDialog');
    document.getElementById('reasonTitle').textContent = title;
    document.getElementById('reasonText').textContent = text;
    var inp = document.getElementById('reasonInput'); inp.value = '';
    inp.hidden = !ask; document.querySelector('label[for="reasonInput"]').hidden = !ask;
    var form = document.getElementById('reasonForm');
    var live = true;
    var detach = function () {
      if (!live) return false;
      live = false; form.removeEventListener('submit', done); d.removeEventListener('close', detach);
      if (reasonDetach === detach) reasonDetach = null;
      return true;
    };
    var done = function (ev) {
      ev.preventDefault();
      if (!detach()) return;   // fires once
      var reason = inp.value.trim();   // optional (owner 2026-11-02)
      if (d.open) d.close();
      send(reason);
    };
    form.addEventListener('submit', done);
    d.addEventListener('close', detach);   // Esc, Cancel or any other close: the handler goes with the dialog
    reasonDetach = detach;
    document.getElementById('reasonCancel').onclick = function () { detach(); if (d.open) d.close(); };
    if (!d.open) d.showModal();
    if (ask) inp.focus(); else document.getElementById('reasonOk').focus();
  }

  // ---- tables (BRAND-2.7) ----------------------------------------------------------------------------------------
  // cols: [{ key, label, type: 'text'|'cat'|'num'|'date', render(row) -> node, wrap }]. Small tables: sort + filter here.
  var SEV_RANK = { Critical: 5, High: 4, Medium: 3, Normal: 2, Low: 2, Info: 1 };
  function table(rows, cols, opts) {
    // opts.bulk: [{ label, run(rows) -> Promise }] - a checkbox per row, "select all shown", and the actions on the
    // selection (owner 2026-11-02: "i also need multi-select options everywhere in the gui"). A 'cat' column filters
    // on SEVERAL values (a checklist), not one.
    opts = opts || {};
    var bulk = (opts.bulk || []).filter(function (b) { return !b.role || isRole(b.role); });
    var state = { sort: opts.sort || null, dir: opts.dir || -1, f: {}, q: '' };
    var sel = [], lastIdx = -1, shown = [];
    var host = el('div');
    var search = el('input', { type: 'search', placeholder: 'Search all columns', 'aria-label': 'Search' });
    var count = el('span', { class: 'count' });
    var clearBtn = el('button', { type: 'button', class: 'link', text: 'Clear filters' });
    var selInfo = el('span', { class: 'count' });
    var bulkBtns = bulk.map(function (b) {
      var btn = el('button', { type: 'button', class: 'secondary', text: b.label });
      btn.addEventListener('click', function () { var pick = shown.filter(function (r) { return sel.indexOf(r) >= 0; }); if (pick.length) b.run(pick); });
      return btn;
    });
    var tb = el('tbody');
    var head = el('tr'), filt = el('tr', { class: 'filters' });
    var allBox = null;
    if (bulk.length) {
      allBox = el('input', { type: 'checkbox', 'aria-label': 'Select all shown rows' });
      allBox.addEventListener('change', function () { sel = allBox.checked ? shown.slice() : []; draw(); });
      head.appendChild(el('th', { class: 'selcol' }, allBox)); filt.appendChild(el('th'));
    }
    cols.forEach(function (c) {
      var th = el('th', { class: c.type === 'num' ? 'num' : null, scope: 'col', text: c.label });
      th.addEventListener('click', function () { if (state.sort === c.key) state.dir = -state.dir; else { state.sort = c.key; state.dir = 1; } draw(); });
      head.appendChild(th);
      var fc = el('th');
      if (c.type === 'cat') {
        var vals = {}; rows.forEach(function (r) { catVals(r, c).forEach(function (v) { vals[v] = 1; }); });
        var sum = el('summary', { text: 'any' });
        var box = el('div', { class: 'msel-list' });
        var picked = {};
        var upd = function () {
          var on = Object.keys(picked).filter(function (k) { return picked[k]; });
          state.f[c.key] = on.length ? on : null;
          sum.textContent = !on.length ? 'any' : on.length === 1 ? (on[0] === '' ? '(empty)' : on[0]) : on.length + ' selected';
          draw();
        };
        Object.keys(vals).sort().forEach(function (v) {
          var cb = el('input', { type: 'checkbox' });
          cb.addEventListener('change', function () { picked[v] = cb.checked; upd(); });
          box.appendChild(el('label', { class: 'msel-item' }, cb, ' ', v === '' ? '(empty)' : v));
        });
        var dt = el('details', { class: 'msel', 'aria-label': 'Filter ' + c.label }, sum, box);
        dt._reset = function () { picked = {}; Array.prototype.forEach.call(box.querySelectorAll('input'), function (x) { x.checked = false; }); sum.textContent = 'any'; };
        fc.appendChild(dt);
      } else if (c.type !== 'num' && !c.nofilter && !(c.render && /^_/.test(c.key || ''))) {
        // ADMIN-WALK: no "contains" box over a render-only column (actions, check boxes) - it has nothing to filter on
        var i = el('input', { type: 'search', placeholder: c.type === 'date' ? 'contains (yyyy-mm-dd)' : 'contains', 'aria-label': 'Filter ' + c.label });
        i.addEventListener('input', function () { state.f[c.key] = i.value.toLowerCase(); draw(); }); fc.appendChild(i);
      }
      filt.appendChild(fc);
    });
    search.addEventListener('input', function () { state.q = search.value.toLowerCase(); draw(); });
    clearBtn.addEventListener('click', function () {
      state.f = {}; state.q = ''; search.value = '';
      Array.prototype.forEach.call(filt.querySelectorAll('input[type=search]'), function (x) { x.value = ''; });
      Array.prototype.forEach.call(filt.querySelectorAll('details.msel'), function (x) { x._reset(); x.open = false; });
      draw();
    });
    // a 'cat' column's values for one row: one value, or - with multi (a separator) - each part of a joined list, so a row
    // in two personas ("Users-Internal, Pilots") matches either (CA-LIMITS fix 3)
    // ADMIN-WALK-2: a 'cat' column with a render filters on what the column SHOWS (On / Off, a job's name), never the raw
    // value (true / false, UserTagging); the search matches what is shown too
    function shownText(r, c) {
      if (!c.render) return null;
      try { var o = c.render(r); if (o === null || o === undefined) return ''; if (typeof o === 'string' || typeof o === 'number') return String(o); return textOf(o.textContent); } catch (e) { return null; }
    }
    function catVals(r, c) { var s = c.type === 'cat' ? shownText(r, c) : null; var v = s !== null ? s : (r[c.key] === null || r[c.key] === undefined ? '' : String(r[c.key])); return c.multi && v ? v.split(c.multi) : [v]; }
    function cellText(r, c) { var v = r[c.key]; if (c.type === 'date') return fmtTime(v).toLowerCase(); var s = c.type === 'cat' ? shownText(r, c) : null; if (s !== null && s !== '') return (s + ' ' + (v === null || v === undefined ? '' : String(v))).toLowerCase(); return v === null || v === undefined ? '' : String(v).toLowerCase(); }
    function draw() {
      var list = rows.filter(function (r) {
        for (var k in state.f) { if (!state.f[k] || (Array.isArray(state.f[k]) && !state.f[k].length)) continue; var c = cols.filter(function (x) { return x.key === k; })[0];
          if (c.type === 'cat') { var fv = state.f[k]; if (!catVals(r, c).some(function (v) { return fv.indexOf(v) >= 0; })) return false; } else if (cellText(r, c).indexOf(state.f[k]) < 0) return false; }
        if (state.q) { var hit = cols.some(function (c) { return cellText(r, c).indexOf(state.q) >= 0; }); if (!hit) return false; }
        return true;
      });
      if (state.sort) {
        var c = cols.filter(function (x) { return x.key === state.sort; })[0];
        list.sort(function (a, b) {
          var x = a[state.sort], y = b[state.sort];
          if (c && c.key === 'Severity') { x = SEV_RANK[x] || 0; y = SEV_RANK[y] || 0; }
          else if (c && c.type === 'num') { x = Number(x) || 0; y = Number(y) || 0; }
          else { x = x === null || x === undefined ? '' : String(x); y = y === null || y === undefined ? '' : String(y); }
          return (x < y ? -1 : x > y ? 1 : 0) * state.dir;
        });
      }
      shown = list;
      sel = sel.filter(function (r) { return list.indexOf(r) >= 0; });   // a filter drops what it hides from the selection
      var off = bulk.length ? 1 : 0;
      Array.prototype.forEach.call(head.children, function (th, i) { if (i < off) return; var k = cols[i - off].key; th.textContent = cols[i - off].label + (state.sort === k ? (state.dir > 0 ? ' ▲' : ' ▼') : ''); });
      clear(tb);
      list.forEach(function (r, idx) {
        var tr = el('tr', { class: sel.indexOf(r) >= 0 ? 'selected' : null });
        if (bulk.length) {
          var cb = el('input', { type: 'checkbox', 'aria-label': 'Select row' }); cb.checked = sel.indexOf(r) >= 0;
          cb.addEventListener('click', function (ev) {
            // shift-click selects the range from the last click
            var range = ev.shiftKey && lastIdx >= 0 ? list.slice(Math.min(lastIdx, idx), Math.max(lastIdx, idx) + 1) : [r];
            range.forEach(function (x) { var at = sel.indexOf(x); if (cb.checked && at < 0) sel.push(x); if (!cb.checked && at >= 0) sel.splice(at, 1); });
            lastIdx = idx; draw();
          });
          tr.appendChild(el('td', { class: 'selcol' }, cb));
        }
        cols.forEach(function (c) {
          // ADMIN-WALK-2: a date never wraps over three lines
          var td = el('td', { class: (c.type === 'num' ? 'num ' : '') + (c.wrap ? 'wrap ' : '') + (c.type === 'date' || c.nowrap ? 'nowrap ' : '') + (c.cls ? c.cls(r) : '') });
          if (c.render) { var n = c.render(r); if (n) td.appendChild(typeof n === 'string' ? document.createTextNode(n) : n); }
          else if (c.type === 'date') td.appendChild(timeEl(r[c.key]));
          else if (c.type === 'num') td.textContent = fmtNum(r[c.key]);
          else td.textContent = r[c.key] === null || r[c.key] === undefined ? '' : String(r[c.key]);
          tr.appendChild(td);
        });
        tb.appendChild(tr);
      });
      count.textContent = fmtNum(list.length) + ' of ' + fmtNum(rows.length);
      if (bulk.length) {
        selInfo.textContent = sel.length ? fmtNum(sel.length) + ' selected' : 'Select rows for: ';
        bulkBtns.forEach(function (b) { b.disabled = !sel.length; });
        allBox.checked = !!list.length && sel.length === list.length; allBox.indeterminate = sel.length > 0 && sel.length < list.length;
      }
    }
    host.appendChild(el('div', { class: 'toolbar' }, search, count, clearBtn, opts.tools || null));
    if (bulk.length) host.appendChild(el('div', { class: 'toolbar bulkbar' }, selInfo, bulkBtns));
    host.appendChild(el('div', { class: 'twrap' }, el('table', { class: 'grid' }, el('thead', null, head, filt), tb)));
    if (!rows.length) host.appendChild(el('div', { class: 'empty', text: opts.empty || 'Nothing here yet.' }));
    draw();
    return host;
  }
  // a bulk action: ONE confirmation for the selection, then one call per row; every queued change is followed
  var bulkBusy = false;   // BULK-1: a second click while the first selection is still being sent sends nothing twice
  function bulkAction(title, text, rows, call) {
    if (bulkBusy) { notice('Still sending the previous selection - wait for it to finish.', 'warn'); return; }
    withReason(title + ' (' + rows.length + ')', text, function (reason) {
      var ids = [], errs = [], i = 0;
      bulkBusy = true;
      notice('Sending ' + fmtNum(rows.length) + ' changes ...');
      var next = function () {
        if (i >= rows.length) { bulkBusy = false; return Promise.resolve({ requestIds: ids, errors: errs, count: rows.length }); }
        var r = rows[i++];
        return call(r, reason).then(function (res) { if (res && res.queued && res.requestId) ids.push(res.requestId); }, function (e) { errs.push(e.message); }).then(next);
      };
      return next();
    });
  }
  // a server-paged table: the server filters, sorts (newest first) and counts (BRAND-2.7 "big or unbounded")
  function pagedTable(path, filters, cols, opts) {
    opts = opts || {};
    var st = { page: 1, values: {} };
    var host = el('div'), body = el('div'), info = el('span', { class: 'count' });
    var bar = el('div', { class: 'toolbar' });
    filters.forEach(function (f) {
      if (f.hidden) { st.values[f.key] = f.value; return; }   // a fixed filter the page sets (no input)
      var inp;
      if (f.options) { inp = el('select', { 'aria-label': f.label }, f.options.map(function (o) { return el('option', { value: o, text: f.optionText && f.optionText[o] !== undefined ? f.optionText[o] : (o === '' ? f.label + ': any' : jobName(o)) }); })); inp.addEventListener('change', function () { st.values[f.key] = inp.value; st.page = 1; load(); }); }
      else { inp = el('input', { type: f.type || 'search', placeholder: f.label, 'aria-label': f.label }); inp.addEventListener('change', function () { st.values[f.key] = inp.value; st.page = 1; load(); }); }
      if (f.value) { inp.value = f.value; st.values[f.key] = f.value; }
      bar.appendChild(inp);
    });
    bar.appendChild(info);
    var exp = opts.exportPath ? el('a', { href: '#', text: 'Export CSV (the whole filtered result)' }) : null;
    if (exp) { exp.addEventListener('click', function (ev) { ev.preventDefault(); window.location.href = opts.exportPath + '?' + qs(st.values); }); bar.appendChild(exp); }
    var prev = el('button', { type: 'button', class: 'secondary', text: 'Previous' }), next = el('button', { type: 'button', class: 'secondary', text: 'Next' });
    prev.addEventListener('click', function () { if (st.page > 1) { st.page--; load(); } });
    next.addEventListener('click', function () { st.page++; load(); });
    host.appendChild(bar); host.appendChild(body); host.appendChild(el('div', { class: 'pager' }, prev, next));
    function load() {
      var q = Object.assign({}, st.values, { page: st.page, pageSize: 100 });
      api('GET', path + '?' + qs(q)).then(function (j) {
        clear(body).appendChild(table(j.rows, cols, { empty: 'No rows match.' }));
        var from = (st.page - 1) * 100 + 1, to = from + j.rows.length - 1;
        info.textContent = j.total ? fmtNum(from) + '-' + fmtNum(to) + ' of ' + fmtNum(j.total) : '0 rows';
        prev.disabled = st.page <= 1; next.disabled = to >= j.total;
      }).catch(function (e) { clear(body).appendChild(el('div', { class: 'empty', text: e.message })); });
    }
    load();
    return host;
  }

  // ---- pages -------------------------------------------------------------------------------------------------------
  // a count; with href the whole card is a link to what it counts (ADMIN-WALK: "click 3 open tag changes to get to them")
  function card(num, label, alert, href) {
    var c = el(href ? 'a' : 'div', { class: 'card' + (alert ? ' alert' : '') + (href ? ' card-link' : ''), href: href || null }, el('div', { class: 'num', text: num === null || num === undefined || num === '' ? '-' : (typeof num === 'number' ? fmtNum(num) : String(num)) }), el('div', { class: 'lbl', text: label }));
    return c;
  }
  function stCell(key) { return function (r) { return 'st-' + r[key]; }; }

  // ---- settings (SETTING-INFO-1): rendered from the catalog, nothing per setting is written in the page --------------
  function parseList(v) { try { var a = JSON.parse(v || '[]'); return Array.isArray(a) ? a.map(String) : []; } catch (e) { return []; } }
  function showValue(r, v) {
    if (v === null || v === undefined || v === '') return r.type === 'list' ? '(none)' : '(empty)';
    if (r.type === 'boolean') return v === 'true' ? 'On' : 'Off';
    if (r.type === 'list') { var a = parseList(v); return a.length ? a.join(', ') : '(none)'; }
    if (r.type === 'int' || r.type === 'number') return fmtNum(v);
    return String(v);
  }
  // the confirmation a switch needs (the catalog's confirm rules), compared with the value in force now
  function confirmFor(r, now, next) {
    var lower = function (a) { return a.map(function (x) { return x.toLowerCase(); }); };
    return (r.confirm || []).filter(function (c) {
      if (c.when === 'on') return next === 'true' && now !== 'true';
      if (c.when === 'off') return next === 'false' && now === 'true';
      if (c.when === 'value') return next === c.value && now !== c.value;
      if (c.when === 'raise') return Number(next) > Number(now);
      if (c.when === 'change') return next !== now;
      var a = lower(parseList(now)), b = lower(parseList(next));
      if (c.when === 'widen') return b.some(function (x) { return a.indexOf(x) < 0; });
      if (c.when === 'narrow') return a.some(function (x) { return b.indexOf(x) < 0; });
      return false;
    })[0] || null;
  }
  function infoPanel(r) {
    var i = r.info || {}, on = r.type === 'boolean' ? 'When on' : 'When set', off = r.type === 'boolean' ? 'When off' : 'When empty or default';
    var dl = el('dl', { class: 'info' });
    [['What it does', i.what], [on, i.enabled], [off, i.disabled], ['Risk and security', i.risk], ['Requires', i.requires], ['Recommended', i.recommended]].forEach(function (x) {
      if (x[1]) { dl.appendChild(el('dt', { text: x[0] })); dl.appendChild(el('dd', { text: x[1] })); }
    });
    dl.appendChild(el('dt', { text: 'Default' })); dl.appendChild(el('dd', { text: showValue(r, r.default) + (r.role === 'SuperAdmin' ? '. Changed by a SuperAdmin.' : '') }));
    var box = el('div', { class: 'infobox' }, dl);
    // DOC-LINKS: shown while Entra Policy Suite is public on invardia.com (DOCS_LIVE, on from 2.1.92)
    if (DOCS_LIVE && i.docUrl && i.docUrl.indexOf('https://invardia.com/') === 0) box.appendChild(el('a', { href: i.docUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Read more on invardia.com' }));
    return box;
  }
  // SCRIPT-DOC-1 point 1 (framework §12.7): every place that shows a script command has "What does this script do?" beside
  // its Copy - the script's page on invardia.com (the docUrl of its .doc.json and its help's .LINK); off with DOCS_LIVE
  function scriptDocLink(script) {
    var n = String(script || '').replace(/^.*[\\\/]/, '').replace(/\.ps1$/i, '');
    if (!DOCS_LIVE || !/^[A-Za-z][A-Za-z0-9-]{2,80}$/.test(n)) return null;
    return el('span', { class: 'script-doc' }, ' ', el('a', { href: 'https://invardia.com/docs/eps/scripts/' + n, target: '_blank', rel: 'noopener noreferrer', text: 'What does this script do?' }));
  }
  function historyPanel(r) {
    var box = el('div', { class: 'infobox' }, el('span', { class: 'count', text: 'Loading the history ...' }));
    api('GET', '/api/settings/' + encodeURIComponent(r.key) + '/history').then(function (j) {
      clear(box);
      var val = function (js) { try { var o = JSON.parse(js); return o.value; } catch (e) { return null; } };
      var cols = [{ key: 'AtUtc', label: 'When', type: 'date' }, { key: 'Actor', label: 'Who' }, { key: 'Action', label: 'Action', type: 'cat' },
        { key: 'BeforeJson', label: 'Was', wrap: true, render: function (h) { return h.BeforeJson ? showValue(r, val(h.BeforeJson)) : '(not set)'; } },
        { key: 'AfterJson', label: 'Now', wrap: true, render: function (h) { return showValue(r, val(h.AfterJson)); } }];
      if (r.editable && isRole(r.role)) cols.push({ key: '_undo', label: '', render: function (h) {
        if (!h.BeforeJson) return null;
        return el('button', { type: 'button', class: 'secondary', text: 'Put this back', onclick: function () { saveSetting(r, val(h.BeforeJson)); } });
      } });
      box.appendChild(table(j.rows, cols, { sort: 'AtUtc', dir: -1, empty: 'Not changed since the install.' }));
    }).catch(function (e) { clear(box).appendChild(el('span', { text: 'Could not load: ' + e.message })); });
    return box;
  }
  // card (optional, the Settings page's card - SETTINGS-PAGE-1, 2.1.92): { sent(), failed(text), stored(row, value, ok) } -
  // the card itself says "Saving ...", then the value as the store holds it (as PIM's "Saved ✓ (read back from the store)")
  function saveSetting(r, next, card) {
    var now = r.isSet ? r.value : r.default;
    var c = confirmFor(r, now, next);
    var title = c ? c.title : 'Change ' + r.label;
    var text = (c ? c.body + ' ' + (r.info && r.info.risk ? r.info.risk + ' ' : '') : '') + 'Now: ' + showValue(r, now) + '. New: ' + showValue(r, next) + '.';
    withReason(title, text, function (reason) {
      return api('PUT', '/api/settings/' + encodeURIComponent(r.key), { value: next, expected: r.isSet ? r.value : null, reason: reason })
        .then(function (x) { if (card) card.sent(); return x; }, function (e) { if (card) card.failed('not saved - ' + friendlyError(e)); throw e; });
    }, { onResult: function (q) {
      featCache = null;
      if (q.Status === 'Done') settingReadBack(r, next, card);
      else if (card) card.failed('not saved - ' + String(q.Status).toLowerCase() + (q.StatusText ? ': ' + q.StatusText : ''));
    } });
  }
  // NO-SILENT-ACTION-1 point 3: a setting save is read back from the store - the value the store holds now, or why not
  function settingReadBack(r, next, card) {
    api('GET', '/api/settings').then(function (j) {
      var row = (j.rows || []).filter(function (x) { return x.key === r.key; })[0];
      var got = row ? (row.isSet ? row.value : row.default) : null;
      // review A: compared as the Save button compares them (a list as its parsed items, else the text)
      var norm = function (v) { return r.type === 'list' ? JSON.stringify(parseList(v)) : String(v === null || v === undefined ? '' : v); };
      var ok = !!row && norm(got) === norm(next);
      if (card) card.stored(row, got, ok);
      if (!ok) { noticeClosed = false; notice(r.label + ': saved, but the setting now reads ' + (row ? showValue(row, got) : 'nothing') + ' - not the new value. Open it and check.', 'warn', ['#settings/' + r.key, 'Open the setting']); return; }
      resultNotice(r.label + ' saved: ' + showValue(row, got) + ' (read back from the store).');
      if (r.type === 'boolean' && String(next) === 'true') featureRightsCheck(r);
    }).catch(function (e) { if (card) card.failed('saved, but it could not be read back - ' + friendlyError(e)); noticeClosed = false; notice(r.label + ': saved, but it could not be read back - ' + friendlyError(e), 'warn'); });
  }
  // FEATURE-RIGHTS-ON-1 (owner 2026-12-04): a feature switched on whose rights the engine does not hold says so at once,
  // with the rights and the script that adds them (GET /api/optional-components - read only, no new right)
  function featureRightsCheck(r) {
    api('GET', '/api/optional-components').then(function (oc) {
      var hit = (oc.components || []).filter(function (c) { return (c.switchedOnBy || []).indexOf(r.key) >= 0 && (c.missing || []).length; });
      if (!hit.length) return;
      var c = hit[0], miss = [];
      hit.forEach(function (x) { (x.missing || []).forEach(function (m) { if (miss.indexOf(m) < 0) miss.push(m); }); });
      noticeClosed = false;
      notice(r.label + ' is on, but Entra Policy Suite is missing the rights: ' + miss.join(', ') + '. ' + (c.script ? 'Run ' + c.script + ' to add exactly those rights.' : 'Add them before it runs.'), 'warn', ['#optional', 'Open Optional components']);
    }).catch(function () { /* the Optional components page still shows it */ });
  }
  // ADMIN-WALK (owner: "too shaky for a text field"): a text setting whose values are KNOWN is picked from a list - the
  // tenant's names the engine stored (the CA editor's picker route) or a fixed list; the stored value stays an option
  var AZURE_REGIONS = ['westeurope', 'northeurope', 'swedencentral', 'norwayeast', 'denmarkeast', 'germanywestcentral', 'francecentral', 'uksouth', 'ukwest', 'switzerlandnorth', 'polandcentral', 'italynorth', 'spaincentral', 'eastus', 'eastus2', 'centralus', 'westus2', 'westus3', 'canadacentral', 'brazilsouth', 'australiaeast', 'japaneast', 'southeastasia', 'centralindia', 'southafricanorth', 'uaenorth'];
  // which list a setting is picked from is the catalog's "pick" (never a setting key written here): a kind of the tenant's
  // names, or a fixed list
  // WIZARD-1 PICK (2.1.89): reportColumn = the identity report's tag columns (GET /api/pick, SQL / code only)
  var SETTING_PICK = { authStrength: { kind: 'authStrength' }, location: { kind: 'location' }, azureRegion: { list: AZURE_REGIONS }, reportColumn: { pickList: 'reportColumn' } };
  function settingPickSelect(r, now) {
    var src = SETTING_PICK[r.pick];
    var s = el('select', { 'aria-label': r.label });
    var fill = function (names) {
      clear(s);
      var seen = {};
      [''].concat(now ? [String(now)] : []).concat(names).forEach(function (v) { if (seen[v]) return; seen[v] = 1; s.appendChild(el('option', { value: v, text: v === '' ? '(not set)' : v })); });
      s.value = now === null || now === undefined ? '' : String(now);
    };
    if (src.list) fill(src.list);
    else if (src.pickList) {
      fill([]);
      api('GET', '/api/pick?' + qs({ list: src.pickList })).then(function (d) { fill((d.rows || []).map(function (x) { return x.value; })); }).catch(function () { fill([]); });
    } else {
      fill([]); s.appendChild(el('option', { value: '', disabled: true, text: 'loading the tenant\'s names ...' }));
      api('GET', '/api/capolicies/pick?' + qs({ kind: src.kind, q: '' })).then(function (d) { fill((d.rows || []).map(function (x) { return x.name; }).filter(function (x) { return x; })); })
        .catch(function () { fill([]); });
    }
    return s;
  }
  // TIMEZONE-PICK-1: the IANA time zones the browser knows (Intl.supportedValuesOf), UTC and the stored value always among
  // them, the stored value filled in; a browser without the list keeps the plain text box. The saved value is the IANA id.
  function tzZones() {
    try { if (typeof Intl.supportedValuesOf === 'function') return Intl.supportedValuesOf('timeZone') || []; } catch (e) { /* an older browser */ }
    return [];
  }
  function tzPicker(r, now) {
    var inp = el('input', { type: 'text', 'aria-label': r.label, maxlength: r.maxLength || null, autocomplete: 'off', spellcheck: 'false' });
    var zones = tzZones();
    if (!zones.length) return { input: inp, list: null };
    var id = 'tzlist-' + String(r.key).replace(/[^A-Za-z0-9]/g, '-'), seen = {};
    var list = el('datalist', { id: id });
    ['UTC'].concat(now ? [String(now)] : []).concat(zones).forEach(function (z) { if (!z || seen[z]) return; seen[z] = 1; list.appendChild(el('option', { value: z })); });
    inp.setAttribute('list', id); inp.setAttribute('placeholder', 'type to search, e.g. Europe/Copenhagen');
    inp.setAttribute('title', fmtNum(Object.keys(seen).length) + ' time zones - type part of a city or region');
    return { input: inp, list: list };
  }
  // ONE control per setting (WIZARD-1 "one store", 2.1.89): the Settings page AND Get Started build a setting's field here
  // and save it through the same PUT /api/settings/{key} - never a second copy. { node, ctl, read(), now, changed() }
  function settingNorm(r, v) { return r.type === 'list' ? JSON.stringify(parseList(v)) : String(v === null || v === undefined ? '' : v); }
  function settingControl(r) {
    var now = r.isSet ? r.value : r.default;
    var ctl = null, tzList = null, extra = null;
    // TIMEZONE-PICK-1 (owner 2026-12-04): a time zone is picked from the browser's IANA list (type to search)
    if (r.type === 'timezone') { var tz = tzPicker(r, now); ctl = tz.input; tzList = tz.list; }
    else if (r.type === 'boolean') ctl = el('select', { 'aria-label': r.label }, el('option', { value: 'true', text: 'On' }), el('option', { value: 'false', text: 'Off' }));
    // a stored value outside the list (e.g. v1's raw 'Dynamic' from an import) stays visible as its own option
    else if (r.type === 'enum') ctl = el('select', { 'aria-label': r.label }, (r.values || []).concat((now !== null && now !== undefined && (r.values || []).indexOf(String(now)) < 0) ? [String(now)] : []).map(function (v) { return el('option', { value: v, text: v === '' ? '(not set)' : ((r.values || []).indexOf(v) < 0 ? v + ' (as imported)' : ((r.valueLabels && r.valueLabels[v]) || v)) }); }));   // GUI-WALK round 2: a value's label (Mail.Mode), the stored value unchanged
    else if (r.type === 'text' && SETTING_PICK[r.pick]) ctl = settingPickSelect(r, now);
    else if (r.type === 'list') ctl = el('textarea', { rows: 3, 'aria-label': r.label, placeholder: 'one per line' + (r.itemHint ? ': ' + r.itemHint : '') });
    else ctl = el('input', { type: 'text', 'aria-label': r.label, inputmode: (r.type === 'int' || r.type === 'number') ? 'decimal' : null, maxlength: r.maxLength || null });
    if (!(r.type === 'text' && SETTING_PICK[r.pick])) ctl.value = r.type === 'list' ? parseList(now).join('\n') : (now === null || now === undefined ? '' : String(now));
    var read = function () { return r.type === 'list' ? JSON.stringify(ctl.value.split('\n').map(function (x) { return x.trim(); }).filter(function (x) { return x; })) : ctl.value.trim(); };
    // ADMIN-WALK-2 + WIZARD-1 PICK (2.1.89): a list whose values are KNOWN (the catalog's "pick": people, mail addresses,
    // devices, applications, tag values, verified domains) gets a searchable picker that adds a line; the list itself stays
    // for a wildcard pattern (Sync_*@contoso.com)
    if (r.type === 'list' && LIST_PICK[r.pick]) extra = listPicker(r, ctl);
    return { node: el('div', { class: 'sctl' }, ctl, tzList, extra), ctl: ctl, read: read, now: now, changed: function () { return settingNorm(r, read()) !== settingNorm(r, now); } };
  }
  // what a setting row says under the field: set by a script (the runnable command, with Copy), who may change it, when it changed
  function settingMeta(r, canEdit) {
    var meta = el('div', { class: 'smeta' });
    if (!r.editable) {
      // ADMIN-WALK: a setting a script sets shows the command, with Copy (as the Hybrid worker page)
      var scr = /([A-Za-z-]+)\.ps1/.exec(r.setBy || '');
      if (scr) {
        // ADMIN-WALK-2 N6: runnable, never "-?" - the tenant filled in, the rest as <values> to fill in
        var scrArgs = { 'Initialize-EpsMailSender': " -SubscriptionId <subscription id> -Sender '<eps-alerts@contoso.com>' -Recipients '<alerts@contoso.com>'" }[scr[1]] || ' -SubscriptionId <subscription id>';
        var cmd = 'Invoke-WebRequest https://invardia.com/support/eps/' + scr[1] + '.ps1 -OutFile .\\' + scr[1] + '.ps1; .\\' + scr[1] + '.ps1 -TenantId ' + ((me && me.tenantId) || '<tenant id>') + scrArgs;
        meta.appendChild(document.createTextNode('Set by the script ' + scr[1] + '.ps1, not here: '));
        meta.appendChild(el('code', { text: cmd })); meta.appendChild(document.createTextNode(' '));
        meta.appendChild(el('button', { type: 'button', class: 'link', text: 'Copy', onclick: function () { if (navigator.clipboard) navigator.clipboard.writeText(cmd).then(function () { notice('Copied: ' + scr[1] + '.ps1 - fill in the <values>.'); }); } }));
        var sd = scriptDocLink(scr[1]); if (sd) meta.appendChild(sd);
        meta.appendChild(document.createTextNode(' '));
      } else meta.appendChild(document.createTextNode('Set by ' + r.setBy + ', not here. '));
    }
    else if (!canEdit) meta.appendChild(document.createTextNode('Changed by a' + (r.role === 'Admin' ? 'n Admin' : ' SuperAdmin') + '. '));
    if (r.isSet && r.updatedAtUtc) { meta.appendChild(document.createTextNode('Changed ')); meta.appendChild(timeEl(r.updatedAtUtc)); if (r.updatedBy) meta.appendChild(document.createTextNode(' by ' + r.updatedBy)); meta.appendChild(document.createTextNode('.')); }
    else meta.appendChild(document.createTextNode('Default: ' + showValue(r, r.default).replace(/^\((.*)\)$/, '$1') + '.'));
    return meta;
  }
  function settingRow(r) {
    var now = r.isSet ? r.value : r.default;
    var canEdit = r.editable && isRole(r.role);
    var head = el('div', { class: 'srow' });
    // GUI-WALK (owner 2026-11-09): the internal key is a tooltip on the label, not a subtitle that pushes the help out
    var name = el('div', { class: 'sname' }, el('div', { class: 'slabel', text: r.label, title: r.key }));
    if (!r.active) name.appendChild(el('span', { class: 'badge', text: 'not used in this release' }));
    head.appendChild(name);
    var c = null;
    if (canEdit) { c = settingControl(r); head.appendChild(c.node); }
    else head.appendChild(el('div', { class: 'sctl sval', text: showValue(r, now) }));
    var panel = el('div', { class: 'spanel', hidden: true });
    // SETTINGS-PAGE-1 + NO-SILENT-ACTION-1 (2.1.92): the card says what happened to its save - "Saving ...", then the value
    // as the store holds it (the card is drawn again from the store's row), or why it was not saved
    var msg = el('div', { class: 'smeta set-saved', role: 'status', hidden: true });
    var node = null;
    var card = {
      sent: function () { msg.hidden = false; msg.className = 'smeta set-saved'; msg.textContent = 'Saving - it takes effect within 5 minutes; the value is then read back from the store.'; },
      failed: function (t) { msg.hidden = false; msg.className = 'errors set-saved'; msg.textContent = r.label + ': ' + t; },
      stored: function (row, got, ok) {
        var at = node;
        if (row && node && node.parentNode) { var fresh = settingRow(row); fresh.setAttribute('data-find', node.getAttribute('data-find') || ''); fresh.hidden = node.hidden; node.parentNode.replaceChild(fresh, node); at = fresh; }
        var m = at && at.querySelector('.set-saved');
        if (m) { m.hidden = false; m.className = (ok ? 'c-good' : 'errors') + ' set-saved'; m.textContent = ok ? 'Saved ✓ ' + showValue(row, got) + ' (read back from the store).' : 'Not saved as sent: the store holds ' + (row ? showValue(row, got) : 'nothing') + '.'; }
      }
    };
    var toggle = function (make) { return function () { var open = !panel.hidden && panel.getAttribute('data-kind') === make.name; clear(panel); panel.hidden = open; if (!open) { panel.setAttribute('data-kind', make.name); panel.appendChild(make(r)); } }; };
    var acts = el('div', { class: 'sacts' }, el('button', { type: 'button', class: 'link', text: 'More info', onclick: toggle(infoPanel) }), ' ',
      el('button', { type: 'button', class: 'link', text: 'History', onclick: toggle(historyPanel) }));
    if (canEdit) {
      acts.appendChild(document.createTextNode(' '));
      // GUI-WALK: Save is quiet until the field is changed, then it is the one filled button on the row
      var saveBtn = el('button', { type: 'button', class: 'secondary', text: 'Save', onclick: function () {
        if (!c.changed()) { status('No change to save for ' + r.label + '.'); return; }
        saveSetting(r, c.read(), card);
      } });
      acts.appendChild(saveBtn);
      var dirty = function () { saveBtn.className = c.changed() ? '' : 'secondary'; };
      c.ctl.addEventListener('input', dirty); c.ctl.addEventListener('change', dirty);
      if (r.isSet && r.value !== r.default) { acts.appendChild(document.createTextNode(' ')); acts.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Use default', onclick: function () { saveSetting(r, r.default, card); } })); }
    }
    head.appendChild(acts);
    node = el('div', { class: 'setting', id: 's-' + String(r.key).replace(/[^A-Za-z0-9]/g, '-') }, head, settingMeta(r, canEdit), msg, panel);
    return node;
  }

  // ---- WIZARD-1 PICK + PEOPLE-SEARCH-1 (framework §12.4 / §12.4d, 2.1.89): known values are PICKED, never typed --------
  // The page makes no Graph call: people, groups, devices, applications and verified domains come from Entra Policy
  // Suite's OWN directory list (GET /api/directory/find, SQL only), which the engine fills - a scoped daily collect, and a
  // lookup of a typed name an Admin asks for (POST /api/directory/lookup: one validated request; the engine answers it in
  // about a minute). No list yet = 503 directory-unavailable, said in words - never "nobody found". The catalog's "pick"
  // names the list; nothing per setting is written here.
  var LIST_PICK = {
    user: { kinds: ['user'], label: 'Pick people', what: 'a person' },
    mail: { kinds: ['user', 'group'], mail: true, label: 'Pick addresses', what: 'a mailbox or a mail-enabled group' },
    device: { kinds: ['device'], label: 'Pick devices', what: 'a device' },
    writer: { kinds: ['application', 'user'], label: 'Pick an application or a person', what: 'an application or a person' },
    apiApp: { kinds: ['application'], label: 'Pick an application', what: 'an application', role: true },
    tagValue: { pickList: 'tagValue', label: 'Pick tag values', what: 'a tag value' },
    upnSuffix: { kinds: ['domain'], label: 'Pick a domain', what: 'a verified domain', env: true }
  };
  function listLines(ctl) { return ctl.value.split('\n').map(function (x) { return x.trim(); }).filter(function (x) { return x; }); }
  function listPicker(r, ctl) {
    var src = LIST_PICK[r.pick];
    var box = el('div', { class: 'cap-pick', hidden: true });
    var role = src.role ? el('select', { 'aria-label': 'Role of the application' }, el('option', { value: 'Reader', text: 'Reader' }), el('option', { value: 'Admin', text: 'Admin' })) : null;
    var env = src.env ? el('input', { type: 'text', 'aria-label': 'AD environment name', placeholder: 'AD environment, e.g. DMZ_Prod', maxlength: 50 }) : null;
    var addLine = function (v) {
      if (!v) return;
      var lines = listLines(ctl), have = lines.map(function (x) { return x.toLowerCase(); });
      if (have.indexOf(String(v).toLowerCase()) >= 0) { status(v + ' is in the list already.'); return; }
      ctl.value = lines.concat([v]).join('\n');
      ctl.dispatchEvent(new Event('input'));
      status('Added ' + v + ' - save to keep it.');
    };
    var onPick = function (row) {
      if (src.role) { addLine(row.value + ':' + role.value); return; }
      if (src.env) {
        var e = env.value.trim();
        if (!/^[A-Za-z0-9_-]{1,50}$/.test(e)) { status('Type the AD environment name first (letters, digits, _ and -).'); env.focus(); return; }
        addLine(row.value + '=' + e); return;
      }
      addLine(row.value);
    };
    var btn = el('button', { type: 'button', class: 'secondary', text: src.label, onclick: function () {
      box.hidden = !box.hidden;
      if (!box.hidden && !box.firstChild) {
        if (role) box.appendChild(el('label', { class: 'smeta' }, 'Role ', role));
        if (env) box.appendChild(el('label', { class: 'smeta' }, 'AD environment ', env));
        if (src.pickList) staticPicker(box, src.pickList, onPick); else dirPicker(box, src.kinds, { mail: !!src.mail, onPick: onPick });
      }
      if (!box.hidden) { var i = box.querySelector('input[type=search]'); if (i) i.focus(); }
    } });
    return el('div', null, el('div', { class: 'toolbar' }, btn, el('span', { class: 'smeta', text: 'or type ' + (src.pickList ? 'a value or a pattern' : 'a value') + ' on its own line' })), box);
  }
  // a search over a known list (GET /api/pick): the tag values, the identity report's columns
  function staticPicker(box, list, onPick) {
    var inp = el('input', { type: 'search', placeholder: 'Type to search', 'aria-label': 'Search the list' });
    var out = el('div', { class: 'cap-pick-list' }), msg = el('div', { class: 'smeta', text: 'Loading ...' });
    var all = [];
    var draw = function () {
      var q = inp.value.trim().toLowerCase(); clear(out);
      var hit = all.filter(function (x) { return !q || String(x.value).toLowerCase().indexOf(q) >= 0; }).slice(0, 50);
      hit.forEach(function (x) { out.appendChild(el('div', { class: 'cap-pick-row' }, el('button', { type: 'button', class: 'link', text: x.value, onclick: function () { onPick(x); } }), x.detail ? el('span', { class: 'smeta', text: x.detail }) : null)); });
      msg.textContent = all.length ? (hit.length ? fmtNum(hit.length) + ' shown of ' + fmtNum(all.length) : 'Nothing on the list matches - type the value itself.') : 'The list is empty - type the value itself.';
    };
    inp.addEventListener('input', draw);
    box.appendChild(inp); box.appendChild(msg); box.appendChild(out);
    api('GET', '/api/pick?' + qs({ list: list })).then(function (d) { all = d.rows || []; draw(); }).catch(function (e) { msg.textContent = 'Could not load the list: ' + friendlyError(e); });
  }
  // the people store's picker: search as you type; "Look it up in the tenant" (Admin) when the list holds too little, its
  // answer followed until it is in (or failed) - NO-SILENT-ACTION-1
  function dirPicker(box, kinds, opts) {
    opts = opts || {};
    var inp = el('input', { type: 'search', placeholder: 'Type part of a name' + (kinds.indexOf('user') >= 0 ? ' or a user principal name' : ''), 'aria-label': 'Search the directory list', autocomplete: 'off' });
    var out = el('div', { class: 'cap-pick-list' }), msg = el('div', { class: 'smeta' });
    var look = el('button', { type: 'button', class: 'secondary', text: 'Look it up in the tenant', hidden: true });
    var timer = null, poll = null, polls = 0, q = '';
    var alive = function () { return document.body.contains(box); };
    var draw = function (rows) {
      clear(out);
      (rows || []).forEach(function (x) {
        out.appendChild(el('div', { class: 'cap-pick-row' }, el('button', { type: 'button', class: 'link', text: x.name || x.value, onclick: function () { if (opts.onPick) opts.onPick(x); } }),
          el('span', { class: 'chip-kind', text: x.kind }), el('span', { class: 'smeta', text: x.value !== x.name ? x.value + (x.detail ? ' · ' + x.detail : '') : (x.detail || '') })));
      });
    };
    var lookKind = function () { return kinds.length > 1 && /@/.test(q) && kinds.indexOf('user') >= 0 ? 'user' : kinds[0]; };
    var search = function () {
      if (poll) { clearTimeout(poll); poll = null; }
      api('GET', '/api/directory/find?' + qs({ kind: kinds.join(','), q: q, mail: opts.mail ? '1' : '' })).then(function (j) {
        if (!alive()) return;
        var rows = j.rows || [], lk = j.lookup;
        draw(rows);
        var t = rows.length ? fmtNum(rows.length) + ' found in the directory list.' : (q ? 'Nothing in the directory list matches.' : 'Type part of a name.');
        if (lk && lk.status === 'Pending') {
          t = 'Looking "' + q + '" up in the tenant - about a minute.';
          if (polls++ < 18) poll = setTimeout(function () { if (alive()) search(); }, 10000);
          else t = 'No answer yet - the engine answers at its next check (within 5 minutes). Search again later.';
        } else if (lk && lk.status === 'Failed') t += ' The lookup in the tenant failed: ' + lk.error;
        else if (lk && lk.status === 'Done' && !rows.length) t = 'Looked up in the tenant: nothing matches "' + q + '".';
        msg.textContent = t;
        look.hidden = !(isRole('Admin') && q.length >= 2 && rows.length < 5 && !(lk && lk.status === 'Pending'));
      }).catch(function (e) {
        if (!alive()) return;
        draw([]);
        if (e.status === 503) msg.textContent = 'The directory list is not filled yet (directory-unavailable): the engine fills it at its next daily collect. ' + (isRole('Admin') ? 'Look the name up in the tenant now, or type the value.' : 'Type the value.');
        else msg.textContent = 'Could not search: ' + friendlyError(e);
        look.hidden = !(isRole('Admin') && q.length >= 2);
      });
    };
    inp.addEventListener('input', function () { q = inp.value.trim(); polls = 0; if (timer) clearTimeout(timer); timer = setTimeout(search, 250); });
    look.addEventListener('click', function () {
      look.disabled = true; msg.textContent = 'Asking the engine to look "' + q + '" up ...';
      api('POST', '/api/directory/lookup', { kind: lookKind(), q: q }).then(function (x) {
        look.disabled = false; polls = 0;
        msg.textContent = (x && x.text) || 'Looking this up - about a minute.';
        poll = setTimeout(function () { if (alive()) search(); }, x && x.result === 'answered' ? 0 : 8000);
      }).catch(function (e) { look.disabled = false; msg.textContent = 'Not looked up: ' + friendlyError(e); });
    });
    box.appendChild(el('div', { class: 'toolbar' }, inp, look)); box.appendChild(msg); box.appendChild(out);
    search();
  }

  // ---- rules (DESIGN §5.9): one card per rule, no group number; a save that would break a reference is refused ------
  function textOf(v) { return v === null || v === undefined ? '' : String(v); }
// the job names people see (owner 2026-11-02: "chane the wording from tick to engine, we dont understand tick");
// the stored name stays 'Tick'
// ADMIN-WALK (2026-11-05): every job by a name people understand, not its internal one
var JOB_NAMES = { Tick: 'Engine', UserTagging: 'User tagging', DeviceTagging: 'Device tagging', IdentityReport: 'Identity report', NamedLocations: 'Named locations (Azure service tags)',
  TamperMonitor: 'Tamper monitor', PolicyDeploy: 'Policy deploy', CAPolicyAnalyzer: 'CA Policy Analyzer', Config: 'Configuration changes', Uplink: 'Invardia support link',
  Update: 'Update check', Backup: 'Backup', CaOptions: 'Conditional Access options from Graph', SignInMethods: 'Sign-in methods',
  SupportAccess: 'Invardia support access', Wake: 'Quick start of waiting work', TamperRestore: 'Tamper restore' };   // 2.1.90 UX-A: no internal name on the Runs page
function jobName(j) { return JOB_NAMES[j] || textOf(j); }
// 2.1.90 UX-C (owner 2026-12-05 "messages is not customer fiendly"): ONE map of the run / request / change states as people
// read them - every 'cat' column, filter and text that shows a state uses it (the stored value stays the filter's key)
var STATE_NAMES = { PartlyFailed: 'Partly done', Held: 'Stopped by the safety limit', Dispatched: 'Starting', Pending: 'Waiting', Queued: 'Queued',
  Cancelled: 'Cancelled', Planned: 'Would change', Running: 'Running', Succeeded: 'Succeeded', Failed: 'Failed', Done: 'Done', Refused: 'Refused',
  Applied: 'Written', Skipped: 'Skipped', Discarded: 'Discarded' };
function stateName(s) { return STATE_NAMES[s] || textOf(s); }
var MODE_NAMES = { Apply: 'Writes tags', Preview: 'Preview only' };
function modeName(m) { return MODE_NAMES[m] || textOf(m); }
// a table column's render for a state / mode field; a pagedTable filter's optionText from the same maps
function stateCol(key) { return function (r) { return stateName(r[key]); }; }
function modeCol(key) { return function (r) { return modeName(r[key]); }; }
function stateOptionText(list) { var o = {}; list.forEach(function (s) { if (s) o[s] = stateName(s); }); return o; }
// TICK-LOG-1: the engine check's decisions (eps.Run.SummaryJson of a Tick run) as rows; what it did in words
var TICK_ACTIONS = { NotDue: 'Not due', Started: 'Started', Skipped: 'Skipped', Refused: 'Refused', StartFailed: 'Could not start' };
function tickDecisions(json) {
  var a = null;
  try { a = typeof json === 'string' ? JSON.parse(json) : json; } catch (e) { a = null; }
  // the engine pipes its list into ConvertTo-Json: ONE decision is stored as an object, not a list of one
  if (a && !Array.isArray(a) && typeof a === 'object' && a.Action !== undefined) a = [a];
  if (!Array.isArray(a)) return [];
  return a.filter(function (d) { return d && typeof d === 'object'; }).map(function (d) {
    return { Job: textOf(d.Job), Action: textOf(d.Action), What: TICK_ACTIONS[d.Action] || textOf(d.Action), Reason: textOf(d.Reason), Execution: textOf(d.Execution) };
  });
}
// a schedule in words, and a picker for it (ADMIN-WALK: frequency + time / day, never a free-text box). The value it
// produces is the scheduler's own text: 'daily HH:mm' | 'weekly <mon..sun> HH:mm' | 'monthly <1-28> HH:mm' | 'every <N>m|h' | 'manual'
var SCHED_DAYS = [['mon', 'Monday'], ['tue', 'Tuesday'], ['wed', 'Wednesday'], ['thu', 'Thursday'], ['fri', 'Friday'], ['sat', 'Saturday'], ['sun', 'Sunday']];
function schedText(s) {
  var t = textOf(s).trim().toLowerCase(), m;
  if (t === 'manual') return 'Only by Run now';
  if ((m = /^daily (\d\d:\d\d)$/.exec(t))) return 'Every day at ' + m[1];
  if ((m = /^weekly (\w{3}) (\d\d:\d\d)$/.exec(t))) { var d = SCHED_DAYS.filter(function (x) { return x[0] === m[1]; })[0]; return 'Every ' + (d ? d[1] : m[1]) + ' at ' + m[2]; }
  if ((m = /^monthly (\d{1,2}) (\d\d:\d\d)$/.exec(t))) return 'On day ' + m[1] + ' of every month at ' + m[2];
  if ((m = /^every (\d+)m$/.exec(t))) return 'Every ' + m[1] + ' minutes';
  if ((m = /^every (\d+)h$/.exec(t))) return 'Every ' + m[1] + ' hour' + (m[1] === '1' ? '' : 's');
  return textOf(s);
}
// ADMIN-WALK-2: the scheduler's start note in words ("requested on its queue" / "started <execution>" / "start failed: x")
function lastStartText(s) {
  var t = textOf(s), m;
  if (!t) return '';
  if (/requested on its queue/i.test(t)) return 'Started (handed to the engine)';
  if ((m = /^start failed: (.*)$/i.exec(t))) return 'Did not start: ' + m[1];
  if (/^started /i.test(t)) return el('span', { title: t, text: 'Started' });
  return t;
}

// ---- 2.1.90 UX-A: a problem shown the same way on every page ------------------------------------------------------
// (owner 2026-12-05: "here it is red, but what is the problem", "where is the run now button", "i as admin need ... a
// button to create or info about what is missing or cmdlets on how to fix"). failLine(what, why, actions): what failed,
// why (the first error line, kept as the engine wrote it - an admin needs the real text - with a plain hint in front),
// and the ways out. An action is { text, href } (a link) or { text, run, cls, title } (a button) or { note } (plain text).
function failLine(what, why, actions) {
  var acts = (actions || []).filter(function (a) { return a; });
  var w = plainWhy(why);
  return el('div', { class: 'failline' },
    el('span', { class: 'failline-what', text: what }),
    w.text ? el('span', { class: 'failline-why' }, ' - ', w.hint ? el('strong', { text: w.hint + ' ' }) : null, w.text) : null,
    acts.length || w.link ? el('span', { class: 'failline-acts' }, acts.map(function (a) {
      if (a.note) return el('span', { class: 'smeta', text: a.note });
      if (a.href) return el('a', { href: a.href, title: a.title || null, text: a.text });
      return el('button', { type: 'button', class: a.cls || 'secondary', title: a.title || null, text: a.text, onclick: a.run });
    }), w.link ? el('a', { href: w.link[0], text: w.link[1] }) : null) : null);
}
// the error text as the engine wrote it (first line, without PowerShell's "Exception calling ..." wrapper), and - for the
// errors an admin meets most - a plain hint and where to fix it
var PLAIN_WHY = [
  [/\b403\b|Forbidden|Authorization_RequestDenied|Insufficient privileges|AccessDenied/i, 'A permission is missing:', ['#optional', 'See which rights are missing (Optional components)']],
  [/\b401\b|Unauthorized|AADSTS\d+/i, 'The engine could not sign in:', null],
  [/\b429\b|throttl|TooManyRequests/i, 'Microsoft asked it to slow down (throttled) - the next run tries again:', null],
  [/timed? ?out|timeout/i, 'It took too long (timeout):', null],
  [/could not be read|not read\b/i, 'A source could not be read:', null],
  [/mass-change guard/i, 'Held by the mass-change guard (more changes than the limits allow):', null]];
function plainWhy(t) {
  var s = textOf(t).split('\n')[0].replace(/^Exception calling "[^"]*" with "\d+" argument\(s\): /, '').replace(/^"|"$/g, '').trim();
  if (!s) return { text: '', hint: '', link: null };
  var hit = PLAIN_WHY.filter(function (p) { return p[0].test(s); })[0];
  return { text: s, hint: hit ? hit[1] : '', link: (hit && hit[2]) || featureLinkOf(s) };
}
// the jobs that run by themselves in the background (the engine check, configuration changes, support access, sign-in
// methods, the tamper monitor): the Runs list hides them unless "Show background checks" is ticked
var BACKGROUND_JOBS = ['Tick', 'Config', 'SupportAccess', 'SignInMethods', 'TamperMonitor', 'Wake'];
// Run now per kind of job (ADMIN-WALK: scope + Preview / Apply only where they mean something - tagging). SHARED (2.1.90
// UX-A): the Jobs page, the attention list and a run's "What went wrong" start a job the same way. 'text' is what the
// job does when it runs now (the confirm title and the tooltip); every button reads "Run now".
var RUN_ONLY = { Backup: { text: 'Back up now', what: 'Stores every Conditional Access policy, named location and authentication strength, and the tagging configuration, now. It only reads the tenant.', ro: true },
  CaOptions: { text: 'Read the options now', what: 'Reads which values Graph offers per Conditional Access setting, and the tenant\'s strengths, locations and roles. It only reads.', ro: true },
  IdentityReport: { text: 'Run the report now', what: 'Builds a new identity report snapshot. It only reads the tenant and AD.', ro: true },
  NamedLocations: { text: 'Run now', what: 'Reads the Azure service tags and updates the Azure.Network.ServiceTag.* named locations whose ranges changed (as on its schedule).', ro: false },
  Uplink: { text: 'Send now', what: 'Sends Entra Policy Suite\'s health and run results to Invardia support now.', ro: false },
  Update: { text: 'Check for an update now', what: 'Checks which release is approved for this install\'s ring, and installs it if it is newer (between runs, as on its schedule).', ro: false } };
// SILENT-REFUSAL-1: a job whose feature is off says so at the click (feature: r.Job), and its outcome is followed
function runOnlyNow(r) {
  var ro = RUN_ONLY[r.Job];
  withReason(ro.text + ': ' + jobName(r.Job), ro.what, function (reason) { return api('POST', '/api/jobs/' + r.Job + '/run', { mode: 'Apply', reason: reason }); }, { readOnly: ro.ro, feature: r.Job === 'Backup' ? null : r.Job });
}
// a tagging job on EVERYONE (the Jobs page has the scope picker): Preview writes nothing, Apply writes tags
function tagRunAgain(job, mode) {
  withReason((mode === 'Apply' ? 'Apply' : 'Preview') + ': ' + jobName(job), mode === 'Apply' ? 'The job CHANGES the directory for EVERYONE (the mass-change guard still applies).' : 'The job computes every change for EVERYONE and writes none.',
    function (reason) { return api('POST', '/api/jobs/' + job + '/run', { mode: mode, reason: reason }); }, { readOnly: mode !== 'Apply', feature: mode === 'Apply' ? job : null });
}
// "Runs every 15 minutes by itself" - for a job nobody starts by hand
function selfRunText(schedule) {
  var t = schedText(schedule);
  if (!t || textOf(schedule).trim().toLowerCase() === 'manual') return '';
  return 'Runs ' + t.charAt(0).toLowerCase() + t.substring(1) + ' by itself';
}
// the way to start a job again: Run again (Admin), Analyze again for the analyzer, or - a job that runs by itself - when
function runAgainAction(job, mode, schedule) {
  if (job === 'CAPolicyAnalyzer') return { text: 'Analyze again', href: '#ca', title: 'The CA Policy Analyzer runs from its own page (Analyse now / a monitor)' };
  if (isRole('Admin') && RUN_ONLY[job]) return { text: 'Run again', title: RUN_ONLY[job].text + ': ' + RUN_ONLY[job].what, run: function () { runOnlyNow({ Job: job }); } };
  if (isRole('Admin') && (job === 'UserTagging' || job === 'DeviceTagging') && mode !== 'Undo') { var m = mode === 'Apply' ? 'Apply' : 'Preview'; return { text: 'Run again', title: m === 'Apply' ? 'Apply on everyone again (writes tags)' : 'Preview on everyone again (writes nothing)', run: function () { tagRunAgain(job, m); } }; }
  var s = selfRunText(schedule);
  return s ? { note: s } : null;
}
// "Mark as seen...": the run no longer counts as needing attention (the next run that fails counts again)
function ackAction(runId, job) {
  if (!isRole('Admin')) return null;
  return { text: 'Mark as seen...', title: 'It no longer counts as needing attention; the next run that fails counts again', run: function () {
    withReason('Mark as seen: ' + jobName(job), 'This run no longer counts as needing attention (the red number). The next run of the job that fails counts again. The mark is in the audit trail.',
      function (reason) { return api('POST', '/api/runs/' + runId + '/ack', { reason: reason }); }, { onResult: function () { loadAttention(); } }); } };
}
// a tag run's sources it could not read, from its SummaryJson (the server's ConvertTo-EpsSourceGap): { UnknownTags, Sources }
function sourceGapOf(json) {
  var j = null; try { j = typeof json === 'string' ? JSON.parse(json) : json; } catch (e) { j = null; }
  if (!j || Array.isArray(j) || !(Number(j.UnknownTags) > 0) || (j.Codes || []).indexOf('eps-src-0101') < 0) return null;
  var names = Object.keys(j.Unavailable || {}).filter(function (k) { return !/^the condition .* failed$/.test(k) && !/^unknown condition type /.test(k); })
    .map(function (k) { return k.replace(/\s+(were|was)\s+not\s+read.*$/, '').replace(/\s+not\s+read.*$/, '').trim(); });
  if (!names.length) names = (j.Sources || []).map(String);
  return { UnknownTags: Number(j.UnknownTags), Sources: names.filter(function (n, i) { return n && names.indexOf(n) === i; }) };
}
function sourceGapWords(g) { return g && g.Sources && g.Sources.length ? g.Sources.join(', ') : 'a source'; }
var STATUS_WORDS = { Failed: 'failed', PartlyFailed: 'partly failed', Held: 'was held', Running: 'is still running', Cancelled: 'was cancelled' };
// one line per run that needs attention (GET /api/runs/attention), with its ways out
function attentionLine(it) {
  var name = jobName(it.Job), what, why = it.FirstError || it.HeldReason || '';
  if (it.Kind === 'unread') what = name + ' could not read ' + sourceGapWords(it.Unread) + ' - ' + fmtNum((it.Unread && it.Unread.UnknownTags) || 0) + ' tag(s) were left as they are this run, so the Matched counts are too low (' + fmtTime(it.StartedAtUtc) + ')';
  else if (it.Kind === 'stuck') { what = name + ' has been running since ' + fmtTime(it.StartedAtUtc) + ' (over 3 hours)'; why = why || 'no end recorded - the engine closes a run that stopped making progress'; }
  else what = name + ' ' + (STATUS_WORDS[it.Status] || textOf(it.Status).toLowerCase()) + ' ' + fmtTime(it.StartedAtUtc);
  var acts = [{ text: 'Open the run', href: '#run/' + it.RunId }];
  if (it.Kind !== 'unread') acts.push(runAgainAction(it.Job, it.Mode, it.Schedule));
  if (it.Status === 'Held' && /^(User|Device)Tagging$/.test(it.Job)) acts.push(isRole('Admin') ? { text: 'Preview first', title: 'See every change the run would make, writing nothing', run: function () { tagRunAgain(it.Job, 'Preview'); } } : null, { text: 'The guard limits', href: '#settings/' + it.Job });
  if (it.Status === 'PartlyFailed') acts.push({ text: 'Show the failed tag writes', href: '#changes/' + it.RunId + '/Failed' });
  if (it.Kind === 'unread') acts.push({ text: 'Tagging Rules', href: '#rules/' + (it.Job === 'DeviceTagging' ? 'Device' : 'User') });
  acts.push(ackAction(it.RunId, it.Job));
  return failLine(what, why, acts);
}
// the box at the top of the Runs page (#runs/attention, and #runs when there is something): "Needs your attention (n)"
function drawAttentionBox(host, always) {
  return api('GET', '/api/runs/attention').then(function (a) {
    var rows = a.rows || [];
    if (!rows.length) { if (always) host.appendChild(el('div', { class: 'bar bar-info att-box' }, el('strong', { text: 'Nothing needs attention' }), ' - the last run of every job completed.')); return; }
    host.appendChild(el('div', { class: 'bar bar-block att-box' }, el('h3', { text: 'Needs your attention (' + fmtNum(rows.length) + ')' }), rows.map(attentionLine)));
  }).catch(function (e) { if (always) host.appendChild(el('div', { class: 'bar bar-warn', text: 'Could not read what needs attention: ' + e.message })); });
}
// a run's "What went wrong" box (the run page), before its raw log; null = nothing went wrong
function whatWentWrong(r, log, changes) {
  var gap = r.Status === 'Succeeded' ? sourceGapOf(r.SummaryJson) : null;
  var stuck = r.Status === 'Running' && (Date.now() - new Date(r.StartedAtUtc).getTime()) > 3 * 3600 * 1000;
  if (['Failed', 'PartlyFailed', 'Held'].indexOf(r.Status) < 0 && !gap && !stuck) return null;
  var firstErr = (log || []).filter(function (l) { return l.Level === 'Error'; })[0], firstWarn = (log || []).filter(function (l) { return l.Level === 'Warning' && / not read/.test(textOf(l.Message)); })[0];
  var acts = [], what, why;
  if (gap) {
    what = jobName(r.Job) + ' could not read ' + sourceGapWords(gap) + ' in this run, so the rules that need it decided nobody - ' + fmtNum(gap.UnknownTags) + ' tag(s) were left as they are and the Matched counts are too low';
    why = firstWarn ? firstWarn.Message : '';
    acts.push({ text: 'Tagging Rules', href: '#rules/' + (r.Job === 'DeviceTagging' ? 'Device' : 'User') });
  } else if (stuck) {
    what = 'This run has been running for over 3 hours'; why = 'no end recorded - the engine closes a run that stopped making progress';
  } else {
    what = 'This run ' + (STATUS_WORDS[r.Status] || r.Status);
    why = firstErr ? firstErr.Message : r.HeldReason;
    acts.push(runAgainAction(r.Job, r.Mode, null));
    if (r.Status === 'Held' && /^(User|Device)Tagging$/.test(r.Job)) {
      // a held run is released by changing its rules or the guard limits - no route lets a run past the guard (a request
      // cannot carry an approval: EPS full review 2026-11-26), so the page offers none
      if (isRole('Admin')) acts.push({ text: 'Preview first', title: 'See every change the run would make, writing nothing', run: function () { tagRunAgain(r.Job, 'Preview'); } });
      acts.push({ text: 'Change the guard limits', href: '#settings/' + r.Job }, { note: 'A held run is released by changing the rules or the guard limits, then running again.' });
    }
    if (r.Status === 'PartlyFailed') {
      var nf = ((changes || []).filter(function (c) { return c.Status === 'Failed'; })[0] || {}).Count || r.Failed || 0;
      acts.push({ text: 'Show the ' + fmtNum(nf) + ' failed tag write' + (nf === 1 ? '' : 's'), href: '#changes/' + r.RunId + '/Failed' });
    }
  }
  if (r.AckedAtUtc) acts.push({ note: 'Marked as seen by ' + textOf(r.AckedBy) + ' ' + fmtTime(r.AckedAtUtc) + '.' });
  else acts.push(ackAction(r.RunId, r.Job));
  return el('div', { class: 'bar ' + (gap ? 'bar-warn' : 'bar-block') + ' att-box' }, el('h3', { text: 'What went wrong' }), failLine(what, why, acts));
}
function schedPicker(current, job) {
  var t = textOf(current).trim().toLowerCase(), m;
  var kind = el('select', { 'aria-label': 'How often ' + jobName(job) + ' runs' }, [['daily', 'Every day'], ['weekly', 'Every week'], ['monthly', 'Every month'], ['minutes', 'Every N minutes'], ['hours', 'Every N hours'], ['manual', 'Only by Run now']].map(function (k) { return el('option', { value: k[0], text: k[1] }); }));
  // ADMIN-WALK-2 N3: a 24-hour time from two lists (an <input type=time> shows the browser's 12-hour clock: "12:30 AM")
  var hh = el('select', { 'aria-label': 'Hour (24-hour)' }), mm = el('select', { 'aria-label': 'Minute' });
  for (var h = 0; h < 24; h++) hh.appendChild(el('option', { value: ('0' + h).slice(-2), text: ('0' + h).slice(-2) }));
  for (var mi = 0; mi < 60; mi += 5) mm.appendChild(el('option', { value: ('0' + mi).slice(-2), text: ('0' + mi).slice(-2) }));
  var time = { node: el('span', null, hh, ':', mm) };
  Object.defineProperty(time, 'value', { get: function () { return hh.value + ':' + mm.value; }, set: function (v) {
    var x = /^(\d\d):(\d\d)/.exec(v || '01:00') || [0, '01', '00'];
    if (!mm.querySelector('option[value="' + x[2] + '"]')) mm.appendChild(el('option', { value: x[2], text: x[2] }));
    hh.value = x[1]; mm.value = x[2]; } });
  time.value = '01:00';
  var day = el('select', { 'aria-label': 'Day of the week' }, SCHED_DAYS.map(function (d) { return el('option', { value: d[0], text: d[1] }); }));
  var mday = el('select', { 'aria-label': 'Day of the month' }); for (var i = 1; i <= 28; i++) mday.appendChild(el('option', { value: String(i), text: String(i) }));
  var mins = el('select', { 'aria-label': 'Minutes' }, [5, 10, 15, 20, 30, 45].map(function (n) { return el('option', { value: String(n), text: n + ' min' }); }));
  var hrs = el('select', { 'aria-label': 'Hours' }, [1, 2, 3, 4, 6, 8, 12, 24].map(function (n) { return el('option', { value: String(n), text: n + ' h' }); }));
  if ((m = /^daily (\d\d:\d\d)$/.exec(t))) { kind.value = 'daily'; time.value = m[1]; }
  else if ((m = /^weekly (\w{3}) (\d\d:\d\d)$/.exec(t))) { kind.value = 'weekly'; day.value = m[1]; time.value = m[2]; }
  else if ((m = /^monthly (\d{1,2}) (\d\d:\d\d)$/.exec(t))) { kind.value = 'monthly'; mday.value = String(+m[1]); time.value = m[2]; }
  else if ((m = /^every (\d+)m$/.exec(t))) { kind.value = 'minutes'; if (!mins.querySelector('option[value="' + m[1] + '"]')) mins.appendChild(el('option', { value: m[1], text: m[1] + ' min' })); mins.value = m[1]; }
  else if ((m = /^every (\d+)h$/.exec(t))) { kind.value = 'hours'; if (!hrs.querySelector('option[value="' + m[1] + '"]')) hrs.appendChild(el('option', { value: m[1], text: m[1] + ' h' })); hrs.value = m[1]; }
  else if (t === 'manual') kind.value = 'manual';
  var node = el('span');
  var draw = function () {
    clear(node); node.appendChild(kind);
    var k = kind.value;
    if (k === 'weekly') node.appendChild(day);
    if (k === 'monthly') { node.appendChild(document.createTextNode(' day ')); node.appendChild(mday); }
    if (k === 'daily' || k === 'weekly' || k === 'monthly') { node.appendChild(document.createTextNode(' at ')); node.appendChild(time.node); }
    if (k === 'minutes') node.appendChild(mins);
    if (k === 'hours') node.appendChild(hrs);
  };
  kind.addEventListener('change', draw); draw();
  return { node: node, read: function () {
    var k = kind.value, tm = (time.value || '01:00').substring(0, 5);
    return k === 'daily' ? 'daily ' + tm : k === 'weekly' ? 'weekly ' + day.value + ' ' + tm : k === 'monthly' ? 'monthly ' + mday.value + ' ' + tm : k === 'minutes' ? 'every ' + mins.value + 'm' : k === 'hours' ? 'every ' + hrs.value + 'h' : 'manual';
  } };
}
  // owner 2026-11-09 ("what does first mean ?"): the value mode in words - which matching rule's value is written
  function valueModeText(m) {
    return m === 'Last' ? 'the last matching rule wins' : m === 'Multiple' ? 'all matching values, comma-separated' : 'the first matching rule wins';
  }
  // 2.1.90 UX-C (owner 2026-12-05 "where ae the menu item to manage the tag values"): next to every value picker, the way
  // to the place where values are added; a rule editor dialog it sits in closes on the click (its unsaved edits stay
  // nowhere - the person chose to leave)
  function addValueLink() {
    return el('a', { href: '#tagtypes', class: 'add-value-link', text: 'Missing a value? Add it under Tag types', onclick: function (ev) {
      var d = ev.currentTarget.closest ? ev.currentTarget.closest('dialog') : null; if (d) { try { d.close(); } catch (e) { /* already closed */ } } } });
  }
  function valueInput(tt, cur, label) {
    // owner 2026-11-09 ("then it should be a drop down here ... and not a text field"): a tag type WITH a value list is
    // picked from that list - nothing to type, so nothing the server refuses. A pattern entry (e.g. v1's Exchange_*)
    // adds "Other value matching <pattern>", which opens a field for that one value. Only a tag type WITHOUT a list
    // (free text, e.g. AccountInfo) keeps a text field. A stored value that is no longer on the list stays selectable,
    // marked, so opening an old rule never changes it silently.
    var vals = (tt && tt.values) || [];
    var fixed = vals.filter(function (v) { return !v.isPattern; }), pats = vals.filter(function (v) { return v.isPattern; });
    var curText = textOf(cur);
    if (!vals.length) {
      var inp = el('input', { type: 'text', 'aria-label': label, placeholder: label + ' (free text)', maxlength: 1024 });
      inp.value = curText;
      return { node: el('span', null, inp), input: inp };
    }
    var OTHER = '\u0000other';
    var onList = function (x) { return fixed.some(function (v) { return String(v.value).toLowerCase() === String(x).toLowerCase(); }); };
    var sel = el('select', { 'aria-label': label },
      el('option', { value: '', text: '- no value -' }),
      fixed.map(function (v) { return el('option', { value: v.value, text: v.value + (v.description ? ' - ' + v.description : '') }); }));
    if (pats.length) sel.appendChild(el('option', { value: OTHER, text: 'Other value matching ' + pats.map(function (v) { return v.value; }).join(' or ') + '...' }));
    var other = el('input', { type: 'text', 'aria-label': label + ' (matching ' + pats.map(function (v) { return v.value; }).join(', ') + ')', placeholder: 'a value matching ' + pats.map(function (v) { return v.value; }).join(' or '), maxlength: 1024, hidden: true });
    if (curText && !onList(curText)) {
      if (pats.length) { sel.value = OTHER; other.value = curText; other.hidden = false; }
      else { sel.appendChild(el('option', { value: curText, text: curText + ' (not on the list - pick a listed value)' })); sel.value = curText; }
    } else {
      sel.value = curText ? fixed.filter(function (v) { return String(v.value).toLowerCase() === curText.toLowerCase(); })[0].value : '';
    }
    sel.addEventListener('change', function () { other.hidden = sel.value !== OTHER; if (!other.hidden) other.focus(); });
    var hint = el('div', { class: 'smeta' }, addValueLink());
    // the caller reads .input.value: the picked value, or the typed one for "Other value matching ..."
    var proxy = {}; Object.defineProperty(proxy, 'value', { get: function () { return sel.value === OTHER ? other.value : sel.value; } });
    return { node: el('span', null, sel, other, hint), input: proxy };
  }
  // WIZARD-1 PICK (2.1.89): the known targets of a condition - TRUE / FALSE, the user types, the mailbox types, and for a
  // UPN / mail pattern *@<verified domain> from the people store (GET /api/directory/find: SQL only)
  var COND_TARGETS = { bool: ['TRUE', 'FALSE'], userType: ['Member', 'Guest'], recipient: ['UserMailbox', 'SharedMailbox', 'RoomMailbox', 'EquipmentMailbox', 'SchedulingMailbox', 'LinkedMailbox', 'MailUser', 'MailContact'] };
  var condDomains = null;
  function condTargetSuggest(d, tl) {
    clear(tl);
    if (!d) return;
    var put = function (vals) { clear(tl); vals.forEach(function (v) { tl.appendChild(el('option', { value: v })); }); };
    if (d.operator === 'boolMatch' || d.operator === 'boolEquals') { put(COND_TARGETS.bool); return; }
    if (/UserType/i.test(d.id)) { put(COND_TARGETS.userType); return; }
    if (/RecipientTypeDetails/i.test(d.id)) { put(COND_TARGETS.recipient); return; }
    if (/UPN|Mail/i.test(d.id) && !/Mailbox/i.test(d.id)) {
      var fill = function () { put(condDomains.map(function (x) { return '*@' + x; })); };
      if (condDomains) { fill(); return; }
      api('GET', '/api/directory/find?' + qs({ kind: 'domain', q: '' })).then(function (r) { condDomains = (r.rows || []).map(function (x) { return x.value; }); fill(); }).catch(function () { condDomains = []; });
    }
  }
  function ruleEditor(ot, j, card, opts) {
    // card = an existing card (edit), a copy (duplicate) or {} (new); opts = { insertAfter, title, onDone }
    var box = el('div', { class: 'editor' });
    box.appendChild(el('h3', { text: opts.title }));
    var errs = el('div', { class: 'errors', hidden: true });
    var types = j.tagTypes.filter(function (t) { return t.enabled || t.name === card.TagType; });
    var tsel = el('select', { 'aria-label': 'Tag type' }, el('option', { value: '', text: '- tag type -' }), types.map(function (t) { return el('option', { value: t.name, text: t.name + ' (' + t.attribute + ') - ' + valueModeText(t.valueMode) + (t.enabled ? '' : ' - switched off') }); }));
    tsel.value = textOf(card.TagType);
    // ADMIN-WALK: the persona offers the ones the rules already use (a new one can still be typed)
    var pid = 'personas-' + Math.random().toString(36).substring(2);
    var known = {}; (j.rows || []).forEach(function (r) { if (r.Persona) known[r.Persona] = 1; });
    var persona = el('input', { type: 'text', 'aria-label': 'Persona', placeholder: 'pick one the rules use, or type a new one (e.g. Internal_Admin)', maxlength: 200, list: pid }); persona.value = textOf(card.Persona);
    var personaList = el('datalist', { id: pid }, Object.keys(known).sort().map(function (n) { return el('option', { value: n }); }));
    var notes = el('input', { type: 'text', 'aria-label': 'Notes', placeholder: 'why this rule exists (optional)', maxlength: 1000 }); notes.value = textOf(card.Notes);
    var enabled = el('input', { type: 'checkbox', 'aria-label': 'Enabled' }); enabled.checked = card.Enabled !== false;
    // RULE-EDITOR (owner 2026-11-02: "impossible to see the names, values etc"): a two-column form - a label, then the
    // field across the whole width - so a long tag type, value, note or condition target is readable in full
    var form = el('div', { class: 'rf-grid' });
    var fieldRow = function (label, node) { form.appendChild(el('div', { class: 'rf-l', text: label })); form.appendChild(el('div', { class: 'rf-c' }, node)); return node; };
    var valHost = el('div', { class: 'rf-vals' }), vAD = null, vCloud = null, vDev = null;
    function drawValues() {
      clear(valHost);
      var tt = j.tagTypes.filter(function (t) { return t.name === tsel.value; })[0];
      if (ot === 'User') {
        vAD = valueInput(tt, vAD ? vAD.input.value : card.TagValueAD, 'value for AD-synced users'); vCloud = valueInput(tt, vCloud ? vCloud.input.value : card.TagValueCloud, 'value for cloud users');
        // owner 2026-11-09 ("50% of the time the have to be identitically. consider a button so the are identitically - or
        // as its peer - propose it by default"): picking one side PROPOSES the other - its peer when the list has one
        // (Internal_User_AD_Synced_MFA <-> Internal_User_Cloud_MFA), else the same value - until that side is picked by
        // hand; "Same as AD" / "Use the peer" set it in one click. One hint for both fields.
        [vAD, vCloud].forEach(function (v) { var h = v.node.querySelector('.smeta'); if (h) h.parentNode.removeChild(h); });
        valHost.appendChild(el('label', { class: 'rf-val' }, el('span', { text: 'AD-synced users' }), vAD.node));
        valHost.appendChild(el('label', { class: 'rf-val' }, el('span', { text: 'Cloud users' }), vCloud.node));
        var listed = function (x) { return ((tt && tt.values) || []).some(function (v) { return !v.isPattern && String(v.value).toLowerCase() === String(x).toLowerCase(); }); };
        var hasList = !!((tt && tt.values) || []).length;
        var peerOf = function (x, toCloud) {
          if (!x) return '';
          var p = toCloud ? String(x).replace(/AD_Synced/i, 'Cloud') : String(x).replace(/Cloud/i, 'AD_Synced');
          if (p !== x && (!hasList || listed(p))) return p;   // the peer, when the tag type has it
          return x;                                            // else the same value
        };
        var selOf = function (v) { return v.node.querySelector('select') || v.node.querySelector('input'); };
        var adSel = selOf(vAD), cloudSel = selOf(vCloud), cloudByHand = !!textOf(card.TagValueCloud) && textOf(card.TagValueCloud) !== peerOf(textOf(card.TagValueAD), true), adByHand = false;
        var setVal = function (s, x) { if (!s) return; if (s.tagName === 'SELECT' && !Array.prototype.some.call(s.options, function (o) { return o.value === x; })) return; s.value = x; s.dispatchEvent(new Event('change')); };
        if (adSel) adSel.addEventListener('change', function (ev) { if (ev.isTrusted && !cloudByHand && vAD.input.value) setVal(cloudSel, peerOf(vAD.input.value, true)); });
        if (cloudSel) cloudSel.addEventListener('change', function (ev) { if (ev.isTrusted) { cloudByHand = true; if (!adByHand && !vAD.input.value && vCloud.input.value) setVal(adSel, peerOf(vCloud.input.value, false)); } });
        if (adSel) adSel.addEventListener('change', function (ev) { if (ev.isTrusted) adByHand = true; });
        valHost.appendChild(el('div', { class: 'toolbar rf-val-tools' },
          el('button', { type: 'button', class: 'secondary', text: 'Same as AD-synced', title: 'Cloud users get the same value as AD-synced users', onclick: function () { setVal(cloudSel, vAD.input.value); cloudByHand = true; } }),
          el('button', { type: 'button', class: 'secondary', text: 'Use the cloud peer', title: 'Cloud users get the cloud counterpart of the AD-synced value (AD_Synced -> Cloud), when the tag type has it', onclick: function () { setVal(cloudSel, peerOf(vAD.input.value, true)); cloudByHand = true; } }),
          el('span', { class: 'smeta' }, hasList ? 'Picking the AD-synced value proposes the cloud value (its peer, else the same). ' : 'Free text: picking the AD-synced value proposes the cloud value.', hasList ? addValueLink() : null)));
      } else { vDev = valueInput(tt, vDev ? vDev.input.value : card.TagValue, 'value (empty = clear the attribute)'); valHost.appendChild(vDev.node); }
    }
    tsel.addEventListener('change', drawValues); drawValues();
    // 2.1.90 UX-C (owner 2026-12-05 "when can i see from the dropdown the new tagvalue i added. i have committed"): when
    // the tag types are read again (a commit, the tab shown again) an open editor redraws its pickers - the picked values
    // are kept, the new ones are offered
    box._refreshTagTypes = function () {
      var keep = tsel.value, have = {};
      Array.prototype.forEach.call(tsel.options, function (o) { have[o.value] = 1; });
      j.tagTypes.filter(function (t) { return (t.enabled || t.name === card.TagType) && !have[t.name]; }).forEach(function (t) { tsel.appendChild(el('option', { value: t.name, text: t.name + ' (' + t.attribute + ') - ' + valueModeText(t.valueMode) + (t.enabled ? '' : ' - switched off') })); });
      tsel.value = keep; drawValues();
    };
    var condHost = el('div', { class: 'conds' });
    var ctypes = j.conditionTypes;
    function condRow(c) {
      var s = el('select', { 'aria-label': 'Condition type' }, el('option', { value: '', text: '- condition -' }), ctypes.map(function (d) { return el('option', { value: d.id, text: d.id + (d.shipped ? '' : ' (yours)') }); }));
      s.value = textOf(c.ConditionType);
      var t = el('input', { type: 'text', 'aria-label': 'Target', placeholder: 'target, e.g. *@contoso.com or TRUE', maxlength: 1024 }); t.value = textOf(c.Target);
      var help = el('div', { class: 'smeta cond-help' });
      // ADMIN-WALK: a group condition's target is picked from the tenant's groups (the stored names, or "Search the
      // tenant"), not typed; the group's display name goes in (v1's MemberOfGroup names the group)
      var gPick = el('div', { class: 'cap-pick', hidden: true }), gBtn = el('button', { type: 'button', class: 'secondary', text: 'Pick a group', hidden: true });
      gBtn.addEventListener('click', function () { gPick.hidden = !gPick.hidden; if (!gPick.hidden && !gPick.firstChild) capPicker(gPick, 'group', [], { known: {} }, function (v, name) { t.value = name || v; gPick.hidden = true; }, function () { return []; }); });
      // WIZARD-1 PICK (2.1.89): a target with a known set of values offers them as a searchable list (a pattern can still be typed)
      var tl = el('datalist', { id: 'ct-' + Math.random().toString(36).substring(2) }); t.setAttribute('list', tl.id);
      var showHelp = function () { var d = ctypes.filter(function (x) { return x.id === s.value; })[0]; help.textContent = d ? d.description + (d.modifiesValue ? ' (it also sets the value)' : '') : ''; gBtn.hidden = !/MemberOfGroup/i.test(s.value); if (gBtn.hidden) gPick.hidden = true; condTargetSuggest(d, tl); };
      s.addEventListener('change', showHelp); showHelp();
      var row = el('div', { class: 'cond' }, s, el('span', { class: 'cond-target' }, t, tl, gBtn), el('button', { type: 'button', class: 'link', text: 'Remove', onclick: function () { condHost.removeChild(row); } }), help, gPick);
      row._read = function () { return { conditionType: s.value, target: t.value }; };
      condHost.appendChild(row);
    }
    (card.Conditions && card.Conditions.length ? card.Conditions : [{}]).forEach(condRow);
    if (ot === 'User') fieldRow('Persona', el('span', null, persona, personaList));
    fieldRow('Tag type', tsel);
    fieldRow(ot === 'User' ? 'Values' : 'Value', valHost);
    fieldRow('Enabled', el('label', { class: 'rf-check' }, enabled, ' the rule runs'));
    fieldRow('Notes', notes);
    box.appendChild(form);
    box.appendChild(el('h4', { class: 'rf-sub', text: 'Conditions - ALL must match' }));
    box.appendChild(el('div', { class: 'smeta', text: 'Rules run top to bottom; for a First tag type the first rule that matches sets the tag.' }));
    box.appendChild(condHost);
    box.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Add condition', onclick: function () { condRow({}); } }));
    box.appendChild(errs);
    var read = function () {
      var b = { tagType: tsel.value, enabled: enabled.checked, notes: notes.value, conditions: Array.prototype.map.call(condHost.children, function (r) { return r._read(); }) };
      if (ot === 'User') { b.persona = persona.value; b.tagValueAD = vAD.input.value; b.tagValueCloud = vCloud.input.value; } else b.tagValue = vDev.input.value;
      return b;
    };
    var save = function () {
      var b = read();
      var call = card.RuleId && !opts.insertAfter && !opts.restore ? function (reason) { b.reason = reason; b.expected = card.UpdatedAtUtc; return api('PUT', '/api/rules/' + ot + '/' + card.RuleId, b); }
        : function (reason) { b.reason = reason; if (opts.insertAfter) b.insertAfter = opts.insertAfter; return api('POST', '/api/rules/' + ot, b); };
      withReason(opts.title, j.queueOn ? 'The change waits in the commit queue until an admin commits it; nothing is written to the directory by saving.' : 'A preview on everyone is queued after the save (when the feature is on); nothing is written to the directory by saving.', function (reason) {
        return call(reason).then(function (r) { if (opts.onSaved) opts.onSaved(); return r; }).catch(function (e) { errs.hidden = false; errs.textContent = 'Not saved: ' + plainRefusal(e.message); throw e; });
      });
    };
    box.appendChild(el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: opts.onDone }), el('button', { type: 'button', text: 'Save', onclick: save })));
    return box;
  }
  function openRuleEditor(ot, j, card, opts) {
    // RULE-EDITOR: the editor opens as a WIDE dialog, not inside the narrow side panel; it closes on Cancel, Esc or a
    // save (the notice bar then follows the change)
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': opts.title });
    var closed = false, ed = null;
    var close = function () { if (closed) return; closed = true; RULES_LIVE.editors = RULES_LIVE.editors.filter(function (x) { return x.f !== (ed && ed._refreshTagTypes); }); try { d.close(); } catch (e) { /* already closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    ed = ruleEditor(ot, j, card, Object.assign({}, opts, { onDone: function () { close(); if (opts.onDone) opts.onDone(); }, onSaved: close }));
    d.appendChild(ed);
    if (ed._refreshTagTypes) RULES_LIVE.editors.push({ ot: ot, j: j, f: ed._refreshTagTypes });   // 2.1.90 UX-C: redrawn when the tag types are read again
    d.addEventListener('close', close);
    document.body.appendChild(d);
    d.showModal();
    var first = d.querySelector('input[type=text], select'); if (first) first.focus();
  }
  function fromJournal(js) {
    // a journal row's card -> the shape the editor reads
    var o = {}; try { o = JSON.parse(js) || {}; } catch (e) { }
    return { RuleId: o.ruleId, Persona: o.persona, TagType: o.tagType, TagValueAD: o.tagValueAD, TagValueCloud: o.tagValueCloud, TagValue: o.tagValue, Enabled: o.enabled, Notes: o.notes,
      Conditions: (o.conditions || []).map(function (c) { return { ConditionType: c.conditionType, Target: c.target }; }) };
  }
  // ---- the commit queue (owner 2026-10-31, PIM's setup): staged rule changes, committed by hand -------------------------
  function prettyJson(s) { if (!s) return ''; try { var o = JSON.parse(s); delete o.reason; delete o.expected; return JSON.stringify(o, null, 1); } catch (e) { return textOf(s); } }
  // ADMIN-WALK-2: a staged change as a FIELD diff - the fields that change, before -> after, highlighted; the rest folded
  var QD_SKIP = { reason: 1, expected: 1, ruleId: 1, ruleSet: 1, order: 1, updatedAtUtc: 1, UpdatedAtUtc: 1 };
  // owner 2026-11-09 (the commit queue showed "tagValueAD" / "tagValueCloud"): the field names in words, keyed lower-case
  var QD_LABEL = { tagvaluead: 'Value for AD-synced users', tagvaluecloud: 'Value for cloud users', tagvalue: 'Value', tagtype: 'Tag type',
    persona: 'Persona', enabled: 'Runs (enabled)', notes: 'Notes', conditions: 'Conditions', attribute: 'Attribute', valuemode: 'Which rule wins',
    allowmultiple: 'Allows several values', fallbackad: 'Fallback for AD-synced users', fallbackcloud: 'Fallback for cloud users', description: 'Description',
    value: 'Value', ispattern: 'A pattern', name: 'Name', insertafter: 'Placed after rule' };
  function qdVal(v) {
    if (v === null || v === undefined || v === '') return '(empty)';
    if (Array.isArray(v)) return v.length ? v.map(function (x) { return x && typeof x === 'object' ? (x.conditionType || x.ConditionType ? (x.conditionType || x.ConditionType) + ' = ' + textOf(x.target !== undefined ? x.target : x.Target) : JSON.stringify(x)) : String(x); }).join('\n') : '(none)';
    if (typeof v === 'object') return JSON.stringify(v);
    if (v === true) return 'yes'; if (v === false) return 'no';
    return String(v);
  }
  function queueDiff(r) {
    var parse = function (s) { try { return JSON.parse(s) || {}; } catch (e) { return null; } };
    var b = r.BeforeJson ? parse(r.BeforeJson) : {}, a = r.Op === 'Delete' ? {} : parse(r.BodyJson);
    if (b === null || a === null) return el('pre', { text: prettyJson(r.BodyJson) });
    // a key only one side has is not part of this change - unless the change creates or deletes the whole item
    var src = r.Op === 'Delete' ? b : a, keys = Object.keys(src).filter(function (k) { return !QD_SKIP[k]; });
    var lc = {}; Object.keys(b).forEach(function (k) { lc[k.toLowerCase()] = k; });
    var changed = [], same = [];
    keys.forEach(function (k) {
      var bk = b.hasOwnProperty(k) ? k : lc[k.toLowerCase()];
      var bv = r.Op === 'Create' || !r.BeforeJson ? undefined : b[bk], av = r.Op === 'Delete' ? undefined : a[k];
      // a Create has no Before: an empty, plain cell (a struck-out "(new)" made a new rule look like a deletion)
      var row = el('tr', null, el('th', { text: QD_LABEL[k.toLowerCase()] || k }), el('td', { class: r.Op === 'Create' ? 'qd-none' : 'qd-before', text: r.Op === 'Create' ? '' : qdVal(bv) }), el('td', { class: 'qd-after', text: r.Op === 'Delete' ? '(deleted)' : qdVal(av) }));
      (r.Op === 'Create' || r.Op === 'Delete' || qdVal(bv) !== qdVal(av) ? changed : same).push(row);
    });
    var t = el('table', { class: 'qd' }, el('thead', null, el('tr', null, el('th', { text: 'Field' }), el('th', { text: 'Before' }), el('th', { text: 'After' }))), el('tbody', null, changed));
    changed.forEach(function (x) { x.className = 'qd-changed'; });
    var out = el('div', { class: 'qdiff' }, changed.length ? t : el('span', { class: 'smeta', text: 'no field changes (a move or a re-save)' }));
    if (same.length) out.appendChild(el('details', null, el('summary', { text: fmtNum(same.length) + ' field(s) unchanged' }), el('table', { class: 'qd' }, el('tbody', null, same))));
    return out;
  }
  function drawQueue(p) {
    // 2.1.90 UX-C: two sentences first, the rest behind "Read more"
    p.appendChild(guideMore('Changes to rules, tag types, tag values and condition types wait here until an admin commits them. Test them first, then Commit - new tag values are offered in the rule editors right after.',
      'A commit writes the chosen changes (each is checked again; one that someone changed meanwhile fails and says so) and then starts ONE tagging run on everyone, in the job\'s own mode - the mass-change guard still holds an unusually large run. Nothing is committed automatically. Discard keeps the change in the list as discarded.'));
    return api('GET', '/api/queue').then(function (j) {
      if (!j.enabled) p.appendChild(el('div', { class: 'guide' }, 'The commit queue is switched off (', el('a', { href: '#settings/CommitQueue', text: 'Settings > Commit queue' }), '): saves are written at once.'));
      var pending = j.rows.filter(function (r) { return r.Status === 'Pending'; });
      var done = j.rows.filter(function (r) { return r.Status !== 'Pending'; });
      // ADMIN-WALK: before / after shown inline (not behind "show"), side by side
      var diffCol = { key: '_diff', label: 'What changes', render: queueDiff };
      // ADMIN-WALK-2: with a second approver required, your OWN staged changes are committed by another admin - said per row
      var mine = function (r) { return !!(me && r.StagedBy && String(r.StagedBy).toLowerCase() === String(me.identity || '').toLowerCase()); };
      var twoMen = j.secondApprover === 'all';
      var cols = [{ key: 'Id', label: '#', type: 'num' }, { key: 'ObjectType', label: 'For', type: 'cat' },
        { key: 'Op', label: 'Change', type: 'cat' }, { key: 'Summary', label: 'What', wrap: true },
        { key: 'StagedBy', label: 'Staged by', render: function (r) { return twoMen && r.Status === 'Pending' && mine(r) ? el('span', null, textOf(r.StagedBy), el('div', { class: 'smeta', text: 'yours - another admin commits it (second approver)' })) : textOf(r.StagedBy); } },
        { key: 'StagedAtUtc', label: 'Staged', type: 'date' },
        { key: 'StageReason', label: 'Why', wrap: true }, diffCol];
      // what a commit starts, in words: "UserTagging APPLY on 92 users" per object type of the chosen changes
      var effect = function (rows) {
        var ots = {}; rows.forEach(function (r) { ots[r.ObjectType] = 1; });
        return Object.keys(ots).map(function (ot) {
          var jb = (j.jobs || {})[ot]; if (!jb) return '';
          if (!jb.enabled) return jb.job + ' is switched off: no run starts.';
          var who = jb.objects !== null && jb.objects !== undefined ? fmtNum(jb.objects) + ' ' + (ot === 'User' ? 'users' : 'devices') + ' (the last run on everyone)' : 'everyone';
          return jobName(jb.job) + ' ' + (jb.mode === 'Apply' ? 'APPLY - it WRITES the tags' : 'PREVIEW - it writes nothing') + ' on ' + who + '.';
        }).join(' ');
      };
      var commit = function (rows) {
        if (!rows.length) { notice('Select at least one change.', 'warn'); return; }
        if (twoMen) {
          var own = rows.filter(mine); rows = rows.filter(function (r) { return !mine(r); });
          if (!rows.length) { notice('A second approver is required: another admin commits the change(s) you staged.', 'warn'); return; }
          if (own.length) notice(fmtNum(own.length) + ' of the chosen change(s) are yours - left for another admin (second approver).', 'warn');
        }
        var x = rows.map(function (r) { return r.Id; });
        // 2.1.90 UX-C (owner 2026-12-05 "when can i see from the dropdown the new tagvalue i added. i have committed"):
        // once a commit with tag types / values is done the rule editors are given them at once, and the result says so
        var vals = queueTouchesValues(rows);
        withReason('Commit ' + x.length + ' change(s)', 'The changes are written now, then the tagging run starts within 5 minutes: ' + effect(rows) + ' Test them first with Tagging > Test runs > "Test these staged changes".' + (j.secondApprover === 'all' ? ' A second approver is required: you cannot commit a change you staged.' : ''), function (reason) { return api('POST', '/api/queue/commit', { ids: x, reason: reason }); }, {
          onResult: function (q) {
            if (q.Status !== 'Done' || !vals) return;
            var t = 'New values are in the rule editors now.';
            if (q.Direct) resultNotice((q.StatusText ? String(q.StatusText).replace(/\.?\s*$/, '. ') : '') + t);
            else pend.last = (pend.last ? String(pend.last).replace(/\.?\s*$/, '. ') : '') + t;
            refreshRuleTagTypes();
          } });
      };
      var bulk = isRole('Admin') ? [{ label: 'Commit selected', run: commit },
        { label: 'Discard selected', run: function (rows) { var x = rows.map(function (r) { return r.Id; });
          withReason('Discard ' + x.length + ' change(s)', 'They are not written; they stay in the list as discarded.', function (reason) { return api('POST', '/api/queue/discard', { ids: x, reason: reason }); }); } }] : [];
      var tools = el('div', { class: 'toolbar' }, el('span', { class: 'count', text: fmtNum(pending.length) + ' change(s) waiting' }));
      if (isRole('Admin') && pending.length) {
        // owner 2026-11-09 (the commit queue: "impossible to read"): the main action is Commit (the filled button), testing
        // first is the secondary one, and Discard all is a red danger button - not a plain link that looks harmless
        var allMine = twoMen && pending.every(mine);
        tools.appendChild(el('button', { type: 'button', text: 'Commit all (' + pending.length + ')', disabled: allMine, title: allMine ? 'A second approver is required: another admin commits the changes you staged.' : null, onclick: function () { commit(pending); } }));
        var stOts = {}; pending.forEach(function (r) { if (r.ObjectType) stOts[r.ObjectType] = 1; }); Object.keys(stOts).forEach(function (ot) { tools.appendChild(el('a', { href: '#tagtest/' + ot + '/staged', class: 'btn-link secondary', text: 'Test the ' + (ot === 'User' ? 'user' : 'device') + ' changes first' })); });
        if (allMine) tools.appendChild(el('span', { class: 'smeta', text: 'Every waiting change is yours: another admin commits them (second approver).' }));
        if (isRole('SuperAdmin')) tools.appendChild(el('button', { type: 'button', class: 'danger', text: 'Discard all (' + pending.length + ')', onclick: function () {
          withReason('Discard ALL ' + pending.length + ' waiting change(s)', 'Every waiting change is discarded, also other admins\' changes.', function (reason) { return api('POST', '/api/queue/discard-all', { expectedCount: pending.length, reason: reason }); }); } }));
      }
      p.appendChild(tools);
      p.appendChild(el('h3', { text: 'Waiting' }));
      p.appendChild(table(pending, cols, { sort: 'Id', dir: 1, bulk: bulk, empty: 'Nothing waiting.' }));
      p.appendChild(el('h3', { text: 'Committed and discarded' }));
      p.appendChild(table(done, [{ key: 'Id', label: '#', type: 'num' }, { key: 'Status', label: 'State', type: 'cat', cls: stCell('Status'), render: stateCol('Status') }].concat(cols.slice(1)).concat([
        { key: 'CommittedBy', label: 'Committed / discarded by', render: function (r) { return textOf(r.CommittedBy || r.DiscardedBy); } },
        { key: 'Error', label: 'Result', wrap: true, render: function (r) { return textOf(r.Error || r.DiscardReason || (r.Status === 'Applied' ? 'written' : '')); } }]), { sort: 'Id', dir: -1, empty: 'Nothing committed yet.' }));
    });
  }
  function queueBanner(p) {
    return api('GET', '/api/queue').then(function (j) {
      // every staged item counts (rules, tag types, values, condition types) - ADMIN-WALK: the banner and the queue agree
      var n = j.rows.filter(function (r) { return r.Status === 'Pending'; }).length;
      // below the page heading, not above it (ADMIN-WALK)
      var h = p.querySelector('h2'); var at = h && h.parentNode === p ? h.nextSibling : p.firstChild;
      if (n) p.insertBefore(el('div', { class: 'guide' }, fmtNum(n) + ' change(s) wait in the commit queue and are NOT applied yet. ', el('a', { href: '#queue', text: 'Review and commit' }), ' · ', el('a', { href: '#tagtest/' + (location.hash.indexOf('Device') >= 0 ? 'Device' : 'User') + '/staged', text: 'Test them first' })), at);
    }).catch(function () { });
  }

  // ---- the rules grid (RULES-GRID, owner 2026-11-01: "does the rules support things like multi select, duplicate, copy
  // paste values search move" / "like excel edits"). The rules edit like a spreadsheet: select (click, shift, ctrl, all),
  // edit in place, copy / paste with Excel (tab-separated), fill down, duplicate, move a block, bulk on / off / delete /
  // set value, CSV export + import, the v1 files. Every change is ONE batch: the server checks it first (every cell, what
  // would change, the hints of the result), then it is staged in the commit queue with one reason - never written here.
  // undo / redo (RULES-GRID extras): the page's own unsaved edits (edits, new rows, rows marked for delete), step by step,
  // until "Review and stage"; a staged change is undone by discarding it in the commit queue. At most GRID_UNDO steps.
  var GRID = { ot: null, edits: {}, added: [], dels: {}, addSeq: 0, keys: {}, anchor: null, act: null, c1: 0, c2: 0, editing: null, setCol: '', setVal: '', moveTo: 'top', moveRef: '', undo: [], redo: [] };
  var GRID_UNDO = 100;
  var gridActive = null;   // the grid on screen: its copy / paste (the document's clipboard events land here)
  function gridCols(ot) {
    var c = [{ key: 'pos', label: '#', ro: true }, { key: 'enabled', label: 'On', kind: 'bool' }];   // the rule id is on the # cell's hover (owner 2026-11-03: # and Rule were redundant)
    if (ot === 'User') c.push({ key: 'persona', label: 'Persona' });
    c.push({ key: 'tagType', label: 'Tag type', kind: 'tagtype' });
    if (ot === 'User') { c.push({ key: 'tagValueAD', label: 'Value (AD-synced)', kind: 'value' }); c.push({ key: 'tagValueCloud', label: 'Value (cloud)', kind: 'value' }); }
    else c.push({ key: 'tagValue', label: 'Value', kind: 'value' });
    c.push({ key: 'conditions', label: 'Conditions (all must match)', kind: 'conds', wide: true });
    c.push({ key: 'notes', label: 'Description', wide: true });
    c.push({ key: 'matched', label: 'Matched', ro: true }); c.push({ key: 'state', label: 'State', ro: true });
    return c;
  }
  function cardBody(ot, c) {
    var b = { tagType: textOf(c.TagType), enabled: c.Enabled !== false, notes: textOf(c.Notes), conditions: (c.Conditions || []).map(function (x) { return { conditionType: textOf(x.ConditionType), target: textOf(x.Target) }; }) };
    if (ot === 'User') { b.persona = textOf(c.Persona); b.tagValueAD = textOf(c.TagValueAD); b.tagValueCloud = textOf(c.TagValueCloud); } else b.tagValue = textOf(c.TagValue);
    return b;
  }
  function blankBody(ot) { var b = { tagType: '', enabled: true, notes: '', conditions: [] }; if (ot === 'User') { b.persona = ''; b.tagValueAD = ''; b.tagValueCloud = ''; } else b.tagValue = ''; return b; }
  function cloneBody(b) { return JSON.parse(JSON.stringify(b)); }
  // conditions as one cell: "UPN_Like adm-* AND UserType_Like Member" (a target holding " AND " is edited in the side panel)
  function condText(conds) { return (conds || []).map(function (x) { return (textOf(x.conditionType) + ' ' + textOf(x.target)).trim(); }).join(' AND '); }
  function parseConds(s) {
    var out = [], parts = textOf(s).split(/\s+AND\s+/);
    for (var i = 0; i < parts.length; i++) { var p = parts[i].trim(); if (!p) continue; var m = /^([^\s:=]+)[:=]?\s*([\s\S]*)$/.exec(p); out.push({ conditionType: m[1], target: m[2] }); }
    return out;
  }
  function parseBool(s) { var v = textOf(s).trim().toLowerCase(); if (/^(true|1|yes|on|ja)$/.test(v)) return true; if (/^(false|0|no|off|nej)$/.test(v)) return false; return null; }
  // Excel's clipboard: tab-separated, a cell with a tab / new line / quote in quotes. A cell that starts with = + - @ is
  // written with a leading ' so Excel keeps it as text (a directory value is attacker-controlled text), and read back without
  function parseTsv(s) {
    s = textOf(s).replace(/\r\n?/g, '\n'); if (s.slice(-1) === '\n') s = s.slice(0, -1);
    var rows = [], row = [], cell = '', q = false;
    for (var i = 0; i < s.length; i++) {
      var ch = s.charAt(i);
      if (q) { if (ch === '"') { if (s.charAt(i + 1) === '"') { cell += '"'; i++; } else q = false; } else cell += ch; continue; }
      if (ch === '"' && cell === '') { q = true; continue; }
      if (ch === '\t') { row.push(cell); cell = ''; continue; }
      if (ch === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; continue; }
      cell += ch;
    }
    row.push(cell); rows.push(row);
    return rows;
  }
  function toTsv(m) {
    return m.map(function (line) { return line.map(function (v) { var s = textOf(v); if (/^[=+\-@]/.test(s)) s = "'" + s; return /[\t\n\r"]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; }).join('\t'); }).join('\r\n');
  }
  function undefuse(v) { var s = textOf(v); return /^'[=+\-@]/.test(s) ? s.substring(1) : s; }
  function cellSet(body, col, text) {
    if (col.ro) return null;
    if (col.kind === 'bool') { var b = parseBool(text); if (b === null) return col.label + ' is TRUE or FALSE, not "' + textOf(text) + '"'; body.enabled = b; return null; }
    if (col.kind === 'conds') { body.conditions = parseConds(text); return null; }
    if (/[\u0000-\u001f]/.test(textOf(text))) return col.label + ': one line of text only';
    body[col.key] = textOf(text).trim(); return null;
  }

  // the review: what the batch would change, checked by the server - then ONE reason and it is staged
  function reviewBatch(ot, j, ops, title, done) {
    if (!ops.length) { status('Nothing to stage.'); return; }
    status('Checking ' + fmtNum(ops.length) + ' change(s) ...');
    api('POST', '/api/rules/' + ot + '/batch/check', { ops: ops }).then(function (chk) { status(''); showReview(ot, j, ops, chk, title, done, null); }).catch(function (e) { status('Could not check: ' + e.message); });
  }
  function showReview(ot, j, ops, chk, title, done, extra) {
    var d = el('dialog', { class: 'rg-dlg' }); document.body.appendChild(d);
    var close = function () { if (d.open) d.close(); if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', function () { if (d.parentNode) d.parentNode.removeChild(d); });
    d.appendChild(el('h3', { text: title }));
    if (extra) d.appendChild(extra);
    d.appendChild(el('div', { class: chk.ok ? 'guide' : 'errors', text: (chk.ok ? 'What would change: ' : 'Not possible as it is: ') + textOf(chk.summary) }));
    var errs = chk.errors || [];
    if (errs.length) d.appendChild(el('div', { class: 'errors', text: errs.slice(0, 40).join('\n') + (errs.length > 40 ? '\n... and ' + fmtNum(errs.length - 40) + ' more' : '') }));
    var tb = el('tbody');
    (chk.items || []).forEach(function (it) {
      var label = it.op === 'addvalue' ? 'add tag value' : it.op + (it.ruleId ? ' ' + it.ruleId : '') + (it.row ? ' (row ' + it.row + ')' : '');
      var ch = it.unchanged ? [{ field: '', before: '', after: '(no change - left out)' }] : (it.changes || []);
      if (!ch.length) ch = [{ field: '', before: '', after: '' }];
      ch.forEach(function (c, i) { tb.appendChild(el('tr', { class: it.errors.length ? 'rg-bad' : null }, el('td', { text: i ? '' : label }), el('td', { text: textOf(c.field) }), el('td', { class: 'wrap', text: c.before === null ? '' : textOf(c.before) }), el('td', { class: 'wrap', text: c.after === null ? '(deleted)' : textOf(c.after) }))); });
      if (it.errors.length) tb.appendChild(el('tr', { class: 'rg-bad' }, el('td'), el('td', { colspan: '3', class: 'wrap', text: 'Refused: ' + it.errors.join('; ') })));
      if (it.hints && it.hints.length) tb.appendChild(el('tr', null, el('td'), el('td', { colspan: '3', class: 'wrap smeta', text: 'Hint: ' + it.hints.join(' ') })));
    });
    d.appendChild(el('div', { class: 'rg-dlgscroll' }, el('table', { class: 'grid' }, el('thead', null, el('tr', null, el('th', { text: 'Change' }), el('th', { text: 'Field' }), el('th', { text: 'Before' }), el('th', { text: 'After' }))), tb)));
    var bad = (chk.items || []).filter(function (it) { return it.errors.length; }).map(function (it) { return it.index; });
    var btns = el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close }));
    if (!chk.ok && bad.length && bad.length < ops.length) btns.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Leave out the ' + fmtNum(bad.length) + ' refused change(s) and check again', onclick: function () { close(); reviewBatch(ot, j, ops.filter(function (o, i) { return bad.indexOf(i) < 0; }), title, done); } }));
    if (chk.ok) btns.appendChild(el('button', { type: 'button', text: j.queueOn ? 'Stage in the commit queue' : 'Apply', onclick: function () {
      close();
      withReason(title, j.queueOn ? 'The changes wait in the commit queue as ONE entry until an admin commits it (checked again then); nothing is written by staging.' : 'They are written within 5 minutes (checked again then); a preview on everyone follows when the feature is on.', function (reason) {
        return api('POST', '/api/rules/' + ot + '/batch', { ops: ops, reason: reason }).then(function (r) { if (done) done(); return r; });
      });
    } }));
    d.appendChild(btns);
    d.showModal();
  }
  // toggle (v1): read the files again with / without "add the missing values" (they are then added in the SAME batch)
  function importInfo(plan, toggle) {
    var box = el('div');
    if (plan.rowErrors && plan.rowErrors.length) box.appendChild(el('div', { class: 'errors', text: 'Rows not read (left out):\n' + plan.rowErrors.slice(0, 40).join('\n') }));
    var v = plan.v1;
    if (v) {
      box.appendChild(el('div', { class: 'smeta', text: 'Read ' + v.files.join(', ') + ': ' + fmtNum(v.rows) + ' rows = ' + fmtNum(v.cards) + ' rules (v1\'s grouping: one rule per Persona / tag type / values / ConditionGroup). ' + (v.mode === 'replace-imported' ? 'The rules an earlier v1 import made are deleted first.' : 'The rules are added after the last rule.') }));
      if (v.missingValues.length) {
        if (toggle) {
          var cb = el('input', { type: 'checkbox' }); cb.checked = !!v.addValues;
          cb.addEventListener('change', function () { var dl = cb.closest ? cb.closest('dialog') : null; if (dl && dl.open) dl.close(); toggle(cb.checked); });
          box.appendChild(el('label', { class: 'guide' }, cb, ' add these ' + fmtNum(v.missingValues.length) + ' value(s) to their tag types - in the same change as the rules (staged and committed together; plain values only, a pattern stays as it is)'));
        }
        box.appendChild(el('div', { class: 'guide', text: v.addValues ? 'These values are added to their tag type\'s list by this change, before the rules that set them:' : 'These values are not on their tag type\'s list yet - tick the box above to add them with the rules, or add them on the Tag types page first; else the rules that set them are refused:' }));
        var tb = el('tbody'); v.missingValues.forEach(function (x) { tb.appendChild(el('tr', null, el('td', { text: x.tagType }), el('td', { text: x.value }), el('td', { class: 'num', text: fmtNum(x.rules) }))); });
        box.appendChild(el('table', { class: 'grid' }, el('thead', null, el('tr', null, el('th', { text: 'Tag type' }), el('th', { text: 'Value' }), el('th', { class: 'num', text: 'Rules' }))), tb));
      }
      if (v.hints.length) { var h = el('details'); h.appendChild(el('summary', { text: 'Hints (' + fmtNum(v.hints.length) + ') - never blocking' })); v.hints.forEach(function (x) { h.appendChild(el('div', { class: 'smeta', text: x })); }); box.appendChild(h); }
    }
    return box;
  }
  function importDialog(ot, j, onDone) {
    var d = el('dialog', { class: 'rg-dlg' }); document.body.appendChild(d);
    var close = function () { if (d.open) d.close(); if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', function () { if (d.parentNode) d.parentNode.removeChild(d); });
    var fmt = el('select', { 'aria-label': 'Format' }, el('option', { value: 'v2', text: 'This app\'s CSV export (v2)' }), el('option', { value: 'v1', text: 'v1 ' + (ot === 'User' ? 'Identity_Tagging*.csv' : 'Device_Tagging*.csv') + ' (one or more files)' }));
    var file = el('input', { type: 'file', accept: '.csv,text/csv', 'aria-label': 'CSV file' });
    var delMissing = el('input', { type: 'checkbox' }), replace = el('input', { type: 'checkbox' });
    var opt2 = el('label', { class: 'c-danger' }, delMissing, ' DELETE every rule that is not in the file'), opt1 = el('label', null, replace, ' replace the rules an earlier v1 import made (instead of adding them)')
    // V1-ORDER-1 (review B): the same v1 order as the Import v1 page - the PowerShell v1 runs on, and its culture
    var v1o = el('select', { 'aria-label': 'Which PowerShell v1 runs on' }, el('option', { value: 'Pwsh7Sorted', text: 'v1 runs on PowerShell 7 (default)' }), el('option', { value: 'InputOrder', text: 'v1 runs on Windows PowerShell 5.1' }));
    var v1c = el('input', { type: 'text', 'aria-label': 'The v1 server culture', placeholder: 'culture, e.g. da-DK (empty = invariant)', maxlength: 32 });
    var opt3 = el('span', null, v1o, ' ', v1c);
    var sync = function () { file.multiple = fmt.value === 'v1'; opt2.hidden = fmt.value !== 'v2'; opt1.hidden = fmt.value !== 'v1'; opt3.hidden = fmt.value !== 'v1'; };
    fmt.addEventListener('change', sync); sync();
    var errs = el('div', { class: 'errors', hidden: true });
    var fail = function (t) { errs.hidden = false; errs.textContent = t; };
    d.appendChild(el('h3', { text: 'Import ' + ot.toLowerCase() + ' rules from CSV' }));
    d.appendChild(el('div', { class: 'smeta', text: 'Reading the file writes nothing: you see every change first, then stage it in the commit queue. v2 = this app\'s export (a row with a RuleId changes that rule, a row without one is a new rule placed after the row above it). v1 = the old tagging files, read as the setup import reads them (v1\'s grouping and hints).' }));
    d.appendChild(el('div', { class: 'form' }, el('label', null, 'Format ', fmt), el('label', { class: 'wide' }, 'File ', file), opt2, opt1, opt3));
    d.appendChild(errs);
    d.appendChild(el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close }), el('button', { type: 'button', text: 'Read the file', onclick: function () {
      var fs = Array.prototype.slice.call(file.files || []);
      if (!fs.length) { fail('Choose a file.'); return; }
      var demo = fs.filter(function (f) { return /demo/i.test(f.name); })[0];
      if (demo) { fail(demo.name + ' is demo material - it is never read.'); return; }
      if (fs.some(function (f) { return f.size > 900 * 1024; })) { fail('A file is larger than 900 KB.'); return; }
      var run = function (body, first) {
        return api('POST', '/api/rules/' + ot + '/import', body).then(function (plan) {
          if (first) close();
          var again = body.format === 'v1' ? function (on) { body.addValues = on; status('Reading the files again ...'); run(body, false).then(function () { status(''); }).catch(function (e) { status('Could not read the files again: ' + e.message); }); } : null;
          showReview(ot, j, plan.ops || [], plan.check, 'Import ' + ot.toLowerCase() + ' rules (' + plan.format + ')', onDone, importInfo(plan, again));
        });
      };
      Promise.all(fs.map(function (f) { return f.text().then(function (t) { return { name: f.name, text: t }; }); })).then(function (arr) {
        var body = fmt.value === 'v2' ? { format: 'v2', text: arr[0].text, deleteMissing: delMissing.checked } : { format: 'v1', files: arr, mode: replace.checked ? 'replace-imported' : 'append', addValues: false, v1Order: v1o.value, v1Culture: v1c.value.trim() };
        return run(body, true);
      }).catch(function (e) { fail(e.message); });
    } })));
    d.showModal();
  }
  function pasteDialog(onText) {
    var d = el('dialog', { class: 'rg-dlg' }); document.body.appendChild(d);
    var close = function () { if (d.open) d.close(); if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', function () { if (d.parentNode) d.parentNode.removeChild(d); });
    var ta = el('textarea', { rows: '10', 'aria-label': 'Cells from Excel', placeholder: 'Paste the cells here (Ctrl+V)' });
    d.appendChild(el('h3', { text: 'Paste from Excel' }));
    d.appendChild(el('div', { class: 'smeta', text: 'Into the cells from the active cell down and right; one value into every selected cell; with a header row (the grid\'s column names) a row with a Rule number changes that rule and a row without one is a new rule. Nothing is staged until you review it.' }));
    d.appendChild(ta);
    d.appendChild(el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close }), el('button', { type: 'button', text: 'Paste', onclick: function () { var t = ta.value; close(); onText(t); } })));
    d.showModal(); ta.focus();
  }

  function drawRuleGrid(host, x) {
    // ADMIN-WALK: the grid's answers are shown where the admin looks (the notice), not only in the footer line
    var gridMsg = function (t) { status(t); if (t) notice(t, /^(Not taken|Select|Click|Give|Editing|Pasting|The browser|Nothing|That is)/.test(t) ? 'warn' : null); };
    var ot = x.ot, j = x.j, admin = x.admin, G = GRID;
    var gridTagTypes = (j.tagTypes || []).filter(function (t) { return t.enabled; }).map(function (t) { return t.name; });   // RULES-MATCHED: the test run's tag types
    if (G.ot !== ot) { G.ot = ot; G.edits = {}; G.added = []; G.dels = {}; G.keys = {}; G.anchor = null; G.act = null; G.c1 = 0; G.c2 = 0; G.setCol = ''; G.undo = []; G.redo = []; }
    // drag and drop reorders only the run order as it is: not while a search or filter hides rules (a drop between two
    // shown rules would say nothing about the hidden ones in between)
    var dragOk = admin && !x.filtered, drag = null, pendClick = null;
    var cols = gridCols(ot), lastC = cols.length - 1, colIdx = {};
    cols.forEach(function (c, i) { colIdx[c.key] = i; });
    var editable = cols.filter(function (c) { return !c.ro; });
    if (!G.setCol) G.setCol = editable[0].key;
    var byId = {}; x.all.forEach(function (r) { if (r.id) byId[r.id] = r; });
    var R = [];
    var wOf = function (r) { var base = cardBody(ot, r.card); return { key: r.id ? 'r' + r.id : 's' + r.staged, id: r.id, r: r, base: base, body: r.id && G.edits[r.id] ? G.edits[r.id] : base, ro: !r.id }; };
    var build = function () {
      R = x.list.slice().sort(function (a, b) { return (a.pos || 1e9) - (b.pos || 1e9); }).map(wOf);
      G.added.forEach(function (a) { R.push({ key: 'a' + a.k, id: null, r: null, added: a, base: null, body: a.body, ro: false }); });
    };
    var rowIndex = function (k) { for (var i = 0; i < R.length; i++) if (R[i].key === k) return i; return -1; };
    var actRow = function () { return G.act ? rowIndex(G.act.k) : -1; };
    var cellGet = function (w, c) {
      switch (c.key) {
        case 'pos': return w.added ? '+' : (w.r.pos ? String(w.r.pos) : 'new');
        case 'id': return w.id ? String(w.id) : '';
        case 'enabled': return w.body.enabled === false ? 'FALSE' : 'TRUE';
        case 'conditions': return condText(w.body.conditions);
        case 'matched': return w.r && w.r.matched !== null && w.r.matched !== undefined ? String(w.r.matched) : '';
        case 'state': return w.added ? 'new - not staged' + (w.added.after ? ', goes after rule ' + w.added.after : '') : w.id && G.dels[w.id] ? 'delete - not staged' : (w.r.staged ? 'staged: ' + w.r.staged : ({ off: 'off', hint: 'hint: ' + w.r.hints.map(function (h) { return h.text; }).join(' '), on: 'on', staged: 'staged' })[x.stateOf(w.r)]);
        default: return textOf(w.body[c.key]);
      }
    };
    var ensureDraft = function (w) { if (w.added) return w.added.body; if (!G.edits[w.id]) G.edits[w.id] = cloneBody(w.base); w.body = G.edits[w.id]; return w.body; };
    var prune = function (w) { if (w.id && G.edits[w.id] && JSON.stringify(G.edits[w.id]) === JSON.stringify(w.base)) delete G.edits[w.id]; };
    var setCell = function (w, c, text) { if (!c || c.ro || w.ro) return null; var b = ensureDraft(w); var e = cellSet(b, c, text); prune(w); return e; };
    var isDraft = function (w, c) { if (c.ro) return false; if (w.added) return true; return !!(w.id && G.edits[w.id]) && cellGet({ body: G.edits[w.id], r: w.r }, c) !== cellGet({ body: w.base, r: w.r }, c); };
    var selRows = function () { return R.filter(function (w) { return G.keys[w.key]; }); };
    var selExisting = function () { return selRows().filter(function (w) { return w.id && !w.ro; }); };
    var selectOnly = function (i, c, full) { var w = R[i]; if (!w) return; G.keys = {}; G.keys[w.key] = true; G.anchor = { k: w.key, c: c }; G.act = { k: w.key, c: c }; G.c1 = full ? 0 : c; G.c2 = full ? lastC : c; };
    var extendTo = function (i, c, full) {
      var a = G.anchor ? rowIndex(G.anchor.k) : -1; if (a < 0) { selectOnly(i, c, full); return; }
      var lo = Math.min(a, i), hi = Math.max(a, i); G.keys = {}; for (var k = lo; k <= hi; k++) G.keys[R[k].key] = true;
      G.c1 = full ? 0 : Math.min(G.anchor.c, c); G.c2 = full ? lastC : Math.max(G.anchor.c, c); G.act = { k: R[i].key, c: c };
    };
    var selectAll = function () { G.keys = {}; R.forEach(function (w) { G.keys[w.key] = true; }); G.c1 = 0; G.c2 = lastC; if (R.length && actRow() < 0) { G.act = { k: R[0].key, c: 2 }; G.anchor = { k: R[0].key, c: 0 }; } };
    var moveAct = function (dr, dc, extend) { var i = actRow(); if (i < 0) i = 0; var ni = Math.max(0, Math.min(R.length - 1, i + dr)), nc = Math.max(0, Math.min(lastC, (G.act ? G.act.c : 2) + dc)); if (extend) extendTo(ni, nc, false); else selectOnly(ni, nc, false); };
    var lastSelId = function () { var s = selExisting(); return s.length ? s[s.length - 1].id : null; };
    var newRow = function (after) { var a = { k: ++G.addSeq, body: blankBody(ot), after: after || null }; G.added.push(a); return { key: 'a' + a.k, id: null, r: null, added: a, body: a.body, ro: false }; };
    var need = function (t) { gridMsg(t || 'Select one or more rules first (click, shift-click, ctrl-click).'); };
    // the history: a snapshot of the page's drafts before each change that changed something
    var snapOf = function () { return JSON.stringify({ e: G.edits, a: G.added, d: G.dels, s: G.addSeq }); };
    var restoreSnap = function (t) { var o = JSON.parse(t); G.edits = o.e; G.added = o.a; G.dels = o.d; G.addSeq = o.s; };
    var change = function (fn) {
      var before = snapOf(); fn();
      if (snapOf() !== before) { G.undo.push(before); if (G.undo.length > GRID_UNDO) G.undo.shift(); G.redo = []; }
    };
    var undo = function () {
      if (!G.undo.length) { gridMsg('Nothing to undo on this page. A change already staged is undone by discarding it in the commit queue.'); return; }
      G.redo.push(snapOf()); restoreSnap(G.undo.pop()); paint(); wrap.focus();
      gridMsg('Undone - ' + fmtNum(G.undo.length) + ' more step(s) can be undone, Ctrl+Y redoes.');
    };
    var redo = function () {
      if (!G.redo.length) { gridMsg('Nothing to redo.'); return; }
      G.undo.push(snapOf()); restoreSnap(G.redo.pop()); paint(); wrap.focus();
      gridMsg('Redone - ' + fmtNum(G.redo.length) + ' more step(s) can be redone.');
    };
    var staged = function () { G.edits = {}; G.added = []; G.dels = {}; G.undo = []; G.redo = []; };

    var bar = el('div', { class: 'toolbar rg-bar' });
    var wrap = el('div', { class: 'rg-wrap', tabindex: '0', role: 'grid', 'aria-label': 'The rules as a grid: arrows move, Enter edits, Ctrl+C / Ctrl+V copy and paste with Excel' });
    var table = el('table', { class: 'rg' }), tbody = el('tbody'), hr = el('tr');
    cols.forEach(function (c) { hr.appendChild(el('th', { scope: 'col', class: c.wide ? 'rg-wide' : null, text: c.label, title: c.ro ? 'read only' : 'Enter or double-click to edit' })); });
    table.appendChild(el('thead', null, hr)); table.appendChild(tbody); wrap.appendChild(table);
    host.appendChild(bar); host.appendChild(wrap);
    host.appendChild(el('div', { class: 'smeta', text: 'Click a cell; shift-click a range; ctrl-click more rules; click # for whole rows. Arrows move (shift extends), Enter / F2 or typing edits, Esc cancels, Ctrl+A all shown, Ctrl+C / Ctrl+V with Excel, Ctrl+D fills down, Delete marks the selected rules for delete (again = unmark). Edits stay on this page (marked) until you review and stage them; Ctrl+Z / Ctrl+Y (Undo / Redo) take them back and forth, step by step (up to ' + GRID_UNDO + ' steps). Once staged, a change is undone by discarding it in the commit queue. To reorder: select the rules, then drag their # between two rules (without a search or filter), or use Move - both are reviewed at once. Conditions: "UPN_Like adm-* AND UserType_Like Member".' }));

    var scrollAct = function () { var i = actRow(); if (i < 0) return; var td = tbody.querySelector('td[data-r="' + i + '"][data-c="' + G.act.c + '"]'); if (td && td.scrollIntoView) td.scrollIntoView({ block: 'nearest', inline: 'nearest' }); };
    var paint = function () {
      build(); clear(tbody);
      var ai = actRow();
      R.forEach(function (w, ri) {
        // ADMIN-WALK-2: a rule with a change waiting in the commit queue is marked on its row (rg-staged), not only in a column
        var tr = el('tr', { class: (w.ro ? 'rg-rro ' : '') + (w.added ? 'rg-new ' : '') + (w.id && G.dels[w.id] ? 'rg-del ' : '') + (w.r && w.r.staged ? 'rg-staged ' : '') + (G.keys[w.key] ? 'rg-rsel' : ''), title: w.r && w.r.staged ? 'Waiting in the commit queue: ' + w.r.staged : null });
        cols.forEach(function (c, ci) {
          var cls = [];
          if (c.ro || w.ro) cls.push('rg-ro');
          if (G.keys[w.key] && ci >= G.c1 && ci <= G.c2) cls.push('rg-sel');
          if (ri === ai && G.act.c === ci) cls.push('rg-act');
          if (isDraft(w, c)) cls.push('rg-draft');
          if (c.wide) cls.push('rg-wide');
          if (c.key === 'pos' || c.key === 'id' || c.key === 'matched') cls.push('num');
          var v = cellGet(w, c), tip = c.wide && v.length > 40 ? v : (c.key === 'pos' && w.id ? 'Rule ' + w.id : null), grab = false;
          if (ci === 0 && admin && w.id && !w.ro) {
            if (dragOk) { grab = true; cls.push('rg-grab'); tip = 'Rule ' + w.id + ' - select the rules, then drag their # to a new place in the run order'; }
            else tip = 'Clear the search and filters to drag rules to a new place (Move works with a filter too)';
          }
          // RULES-MATCHED (owner 2026-11-03 "but a button with more context" - NEXT TO the count): the Matched cell = the count
          // + a small icon button that opens who the rule decided; it never selects, edits or touches the grid's undo
          if (c.key === 'matched' && w.r && w.id) {
            tr.appendChild(el('td', { 'data-r': String(ri), 'data-c': String(ci), class: cls.join(' '), title: tip }, v !== '' ? fmtNum(v) : '',
              el('button', { type: 'button', class: 'rg-who', tabindex: '-1', text: 'ⓘ', title: 'Who this rule decided in the last run - and why, if nobody', 'aria-label': 'Who rule ' + w.id + ' matched',
                onclick: function (ev) { ev.stopPropagation(); ev.preventDefault(); openRuleMatched(ot, w.r, gridTagTypes); } })));
            return;
          }
          // GUI-WALK round 2: the import's note "v1: Identity_Tagging.csv:2, ..." is a small "from v1" badge (the rows on its
          // hover); any text after it stays. Shown only - editing the cell still edits the whole note.
          var v1m = c.key === 'notes' ? /^v1: ([^;]*?)(?:;\s*(.*))?$/.exec(v) : null;
          if (v1m) {
            tr.appendChild(el('td', { 'data-r': String(ri), 'data-c': String(ci), class: cls.join(' '), title: 'Imported from v1: ' + v1m[1] }, el('span', { class: 'badge', text: 'from v1' }), v1m[2] ? ' ' + v1m[2] : ''));
            return;
          }
          tr.appendChild(el('td', { 'data-r': String(ri), 'data-c': String(ci), class: cls.join(' '), title: tip, draggable: grab ? 'true' : null, text: c.key === 'matched' && v !== '' ? fmtNum(v) : v }));
        });
        tbody.appendChild(tr);
      });
      if (!R.length) tbody.appendChild(el('tr', null, el('td', { colspan: String(cols.length), class: 'empty', text: x.all.length ? 'No rule matches the filters.' : 'No rules yet - import them, or add a row.' })));
      drawBar();
    };

    // in-place edit of the active cell (seed = the key that started it)
    var startEdit = function (seed) {
      var ri = actRow(); if (ri < 0) return;
      if (!admin) { gridMsg('Editing the rules needs the Admin role.'); return; }
      var w = R[ri], c = cols[G.act.c];
      if (c.ro) { gridMsg(c.label + ' is not edited here.'); return; }
      if (w.ro) { gridMsg('A staged new rule is changed in the commit queue (discard it there).'); return; }
      var td = tbody.querySelector('td[data-r="' + ri + '"][data-c="' + G.act.c + '"]'); if (!td) return;
      var cur = cellGet(w, c), inp, extra = null;
      if (c.kind === 'bool') { inp = el('select', { 'aria-label': c.label }, el('option', { value: 'TRUE', text: 'TRUE' }), el('option', { value: 'FALSE', text: 'FALSE' })); inp.value = cur; }
      else if (c.kind === 'tagtype') { inp = el('select', { 'aria-label': c.label }, el('option', { value: '', text: '-' }), j.tagTypes.filter(function (t) { return t.enabled || t.name === cur; }).map(function (t) { return el('option', { value: t.name, text: t.name }); })); inp.value = cur; }
      else if (c.kind === 'value' && (function () { var t0 = j.tagTypes.filter(function (t) { return t.name === w.body.tagType; })[0]; return t0 && t0.values.length && !t0.values.some(function (v) { return v.isPattern; }); })()) {
        // owner 2026-11-09 ("then it should be a drop down here ... and not a text field"): a tag type with a value list is
        // picked, as in the rule editor; a stored value no longer on the list stays, marked (a pattern list keeps the field)
        var tv = j.tagTypes.filter(function (t) { return t.name === w.body.tagType; })[0].values;
        inp = el('select', { 'aria-label': c.label }, el('option', { value: '', text: '- no value -' }), tv.map(function (v) { return el('option', { value: v.value, text: v.value }); }));
        if (cur && !tv.some(function (v) { return String(v.value).toLowerCase() === String(cur).toLowerCase(); })) inp.appendChild(el('option', { value: cur, text: cur + ' (not on the list)' }));
        inp.value = cur;
      }
      else {
        inp = el('input', { type: 'text', 'aria-label': c.label, maxlength: c.kind === 'conds' ? '20000' : '1024' });
        inp.value = seed !== undefined ? seed : cur;
        if (c.kind === 'value') { var tt = j.tagTypes.filter(function (t) { return t.name === w.body.tagType; })[0]; if (tt && tt.values.length) { var lid = 'rgv-' + ri + '-' + G.act.c; inp.setAttribute('list', lid); extra = el('datalist', { id: lid }, tt.values.map(function (v) { return el('option', { value: v.value }); })); } }
      }
      inp.className = 'rg-in';
      clear(td).appendChild(inp); if (extra) td.appendChild(extra);
      G.editing = { inp: inp };
      var finish = function (save, mv) {
        if (!G.editing) return; G.editing = null;
        if (save) change(function () { var e = setCell(w, c, inp.value); if (e) gridMsg('Not taken: ' + e); });
        if (mv) moveAct(mv[0], mv[1], false);
        paint(); wrap.focus(); scrollAct();
      };
      inp.addEventListener('keydown', function (e) {
        e.stopPropagation();
        if (e.key === 'Enter') { e.preventDefault(); finish(true, [1, 0]); }
        else if (e.key === 'Tab') { e.preventDefault(); finish(true, [0, e.shiftKey ? -1 : 1]); }
        else if (e.key === 'Escape') { e.preventDefault(); finish(false); }
      });
      inp.addEventListener('blur', function () { finish(true); });
      inp.focus();
      if (inp.select && seed === undefined) inp.select();
    };

    // copy / paste (Excel), fill down, bulk actions - each a batch reviewed by the server first
    var copyText = function (withHead) {
      var ws = selRows(); if (!ws.length) { if (!withHead) return null; ws = R; }
      var cs = withHead ? cols : cols.slice(G.c1, G.c2 + 1);
      var m = ws.map(function (w) { return cs.map(function (c) { return cellGet(w, c); }); });
      if (withHead) m.unshift(cs.map(function (c) { return c.label; }));
      return toTsv(m);
    };
    var copyOut = function (withHead) {
      var t = copyText(withHead); if (t === null) { need(); return; }
      var ok = function () { gridMsg('Copied ' + fmtNum(t.split('\r\n').length) + ' row(s) - paste them into Excel.'); };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(t).then(ok).catch(function () { gridMsg('The browser refused the clipboard - select cells and press Ctrl+C.'); });
      else gridMsg('The browser has no clipboard access - select cells and press Ctrl+C.');
    };
    var headerOf = function (line) {
      var map = {}, hit = 0;
      for (var i = 0; i < line.length; i++) {
        var h = textOf(line[i]).trim().toLowerCase(); if (!h) continue;
        var c = cols.filter(function (k) { return k.label.toLowerCase() === h || k.key.toLowerCase() === h; })[0];
        if (!c) return null; map[c.key] = i; hit++;
      }
      return hit >= 2 ? map : null;
    };
    var pasteText = function (t) { change(function () { pasteRaw(t); }); };
    var pasteRaw = function (t) {
      if (!admin) { gridMsg('Pasting changes the rules: that needs the Admin role.'); return; }
      var m = parseTsv(t);
      if (!m.length || (m.length === 1 && m[0].length === 1 && m[0][0] === '')) return;
      var errs = [], n = 0;
      var put = function (w, c, v) { if (!c || c.ro || w.ro) return; var e = setCell(w, c, undefuse(v)); if (e) errs.push(e); else n++; };
      var hm = headerOf(m[0]);
      if (hm) {
        var after = lastSelId();
        m.slice(1).forEach(function (line) {
          if (!line.join('').trim()) return;
          var id = hm.id !== undefined ? textOf(line[hm.id]).trim() : '';
          var w = id && byId[id] ? wOf(byId[id]) : newRow(after);
          Object.keys(hm).forEach(function (key) { put(w, cols[colIdx[key]], line[hm[key]]); });
        });
      } else {
        var i0 = actRow(); if (i0 < 0) { gridMsg('Click the cell to paste into first.'); return; }
        var c0 = G.act.c, cells = 0;
        R.forEach(function (w) { if (G.keys[w.key]) cells += G.c2 - G.c1 + 1; });
        if (m.length === 1 && m[0].length === 1 && cells > 1) selRows().forEach(function (w) { for (var ci = G.c1; ci <= G.c2; ci++) put(w, cols[ci], m[0][0]); });
        else { var snap = R.slice(); m.forEach(function (line, li) { var w = snap[i0 + li] || newRow(null); line.forEach(function (v, lj) { put(w, cols[c0 + lj], v); }); }); }
      }
      paint();
      gridMsg((errs.length ? 'Not taken: ' + errs.slice(0, 3).join('; ') + '. ' : '') + 'Pasted ' + fmtNum(n) + ' cell(s) - marked; review and stage them when done (every cell is checked by the server then).');
    };
    var fillDown = function () {
      if (!admin) { gridMsg('Editing the rules needs the Admin role.'); return; }
      var ws = selRows().filter(function (w) { return !w.ro; });
      if (ws.length < 2) { need('Select two or more rows (shift-click) to fill down.'); return; }
      var cs = cols.slice(G.c1, G.c2 + 1).filter(function (c) { return !c.ro; });
      if (!cs.length) { need('Select an editable column to fill down.'); return; }
      change(function () { ws.slice(1).forEach(function (w) { cs.forEach(function (c) { setCell(w, c, cellGet(ws[0], c)); }); }); });
      paint(); gridMsg('Filled ' + fmtNum(ws.length - 1) + ' row(s) from the first - review and stage them when done.');
    };
    var draftOps = function () {
      var ops = [];
      Object.keys(G.edits).forEach(function (id) { var r = byId[id]; if (r && !G.dels[id]) ops.push({ op: 'update', id: Number(id), expected: r.card.UpdatedAtUtc, rule: G.edits[id] }); });
      G.added.forEach(function (a, i) { ops.push({ op: 'create', rule: a.body, insertAfter: i > 0 && G.added[i - 1].after === a.after ? 'prev' : (a.after || 0) }); });
      // the deletes last: a new row may go after a rule this batch deletes
      Object.keys(G.dels).forEach(function (id) { var r = byId[id]; if (r) ops.push({ op: 'delete', id: Number(id), expected: r.card.UpdatedAtUtc }); });
      return ops;
    };
    // On / Off, Delete and Duplicate are page edits too (marked, undoable) until "Review and stage"
    var bulkEnable = function (on) {
      if (!admin) return;
      var ws = selRows().filter(function (w) { return !w.ro; }); if (!ws.length) { need(); return; }
      change(function () { ws.forEach(function (w) { setCell(w, cols[colIdx.enabled], on ? 'TRUE' : 'FALSE'); }); });
      paint(); gridMsg((on ? 'Switched on: ' : 'Switched off: ') + fmtNum(ws.length) + ' rule(s) - marked; review and stage them when done (Ctrl+Z undoes).');
    };
    var deleteSel = function () {
      if (!admin) return;
      var ws = selRows();
      var adds = ws.filter(function (w) { return w.added; });
      var ex = ws.filter(function (w) { return w.id && !w.ro; });
      if (!adds.length && !ex.length) { need(); return; }
      var unmark = ex.length > 0 && ex.every(function (w) { return G.dels[w.id]; });
      change(function () {
        if (adds.length) G.added = G.added.filter(function (a) { return !adds.some(function (w) { return w.added.k === a.k; }); });
        ex.forEach(function (w) { if (unmark) delete G.dels[w.id]; else G.dels[w.id] = true; });
      });
      paint();
      gridMsg(unmark ? 'No longer marked for delete: ' + fmtNum(ex.length) + ' rule(s).' : (ex.length ? fmtNum(ex.length) + ' rule(s) marked for delete' : '') + (adds.length ? (ex.length ? ', ' : '') + fmtNum(adds.length) + ' new row(s) removed' : '') + ' - review and stage when done (Ctrl+Z undoes).');
    };
    var duplicateSel = function () {
      if (!admin) return;
      var ws = selExisting(); if (!ws.length) { need(); return; }
      var last = ws[ws.length - 1];
      change(function () { ws.forEach(function (w) { var nw = newRow(last.id); nw.added.body = cloneBody(w.body); }); });
      paint(); gridMsg('Duplicated ' + fmtNum(ws.length) + ' rule(s) - the copies (new rows at the end of the grid) go right after rule ' + last.id + ' when staged. Ctrl+Z undoes.');
    };
    var moveOp = function (ws, to, ref, refPos) {
      var op = { op: 'move', ids: ws.map(function (w) { return w.id; }), to: to };
      if (ref) op.ref = ref;
      reviewBatch(ot, j, [op], 'Move ' + fmtNum(ws.length) + ' rule(s) ' + (ref ? to + ' #' + refPos : 'to the ' + to), null);
    };
    var moveSel = function () {
      var ws = selExisting(); if (!ws.length) { need(); return; }
      if (G.moveTo === 'before' || G.moveTo === 'after') {
        var pos = parseInt(G.moveRef, 10), ref = x.all.filter(function (r) { return r.id && r.pos === pos; })[0];
        if (!ref) { gridMsg('Give the number (#) of the rule to move them ' + G.moveTo + '.'); return; }
        moveOp(ws, G.moveTo, ref.id, pos); return;
      }
      moveOp(ws, G.moveTo, null, null);
    };
    var setValueSel = function () {
      var ws = selRows().filter(function (w) { return !w.ro; }); if (!ws.length) { need(); return; }
      var c = cols[colIdx[G.setCol]], errs = [];
      change(function () { ws.forEach(function (w) { var e = setCell(w, c, G.setVal); if (e) errs.push(e); }); });
      paint(); gridMsg(errs.length ? 'Not taken: ' + errs[0] : c.label + ' set on ' + fmtNum(ws.length) + ' rule(s) - marked; review and stage them when done.');
    };
    var addRow = function () { var w = null; change(function () { w = newRow(lastSelId()); }); build(); var i = rowIndex(w.key); selectOnly(i, colIdx[ot === 'User' ? 'persona' : 'tagType'], false); paint(); scrollAct(); wrap.focus(); };
    var nDraft = function () { return Object.keys(G.edits).filter(function (id) { return !G.dels[id]; }).length + G.added.length + Object.keys(G.dels).length; };

    var drawBar = function () {
      clear(bar);
      var nSel = selRows().length, nd = nDraft();
      bar.appendChild(el('span', { class: 'count', text: fmtNum(R.length) + ' shown, ' + fmtNum(nSel) + ' selected' }));
      bar.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Select all shown', onclick: function () { selectAll(); paint(); wrap.focus(); } }));
      bar.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Copy', title: 'the selected cells, tab-separated (Excel)', onclick: function () { copyOut(false); } }));
      bar.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Copy with headers', title: 'every column of the selected rules (or all shown) with the column names - paste it back to change them', onclick: function () { copyOut(true); } }));
      bar.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Export CSV', onclick: function () { window.location.href = '/api/rules/' + ot + '/export'; } }));
      if (admin) {
        bar.appendChild(el('span', { class: 'rg-grp' },
          el('button', { type: 'button', class: 'secondary', text: 'Undo', disabled: !G.undo.length, title: 'Ctrl+Z - the last edit on this page (' + fmtNum(G.undo.length) + ' step(s)); a staged change is discarded in the commit queue', onclick: undo }),
          el('button', { type: 'button', class: 'secondary', text: 'Redo', disabled: !G.redo.length, title: 'Ctrl+Y (or Ctrl+Shift+Z) - ' + fmtNum(G.redo.length) + ' step(s)', onclick: redo })));
        if (nd) {
          bar.appendChild(el('button', { type: 'button', text: 'Review and stage ' + fmtNum(nd) + ' edited rule(s)', onclick: function () { reviewBatch(ot, j, draftOps(), 'Stage ' + fmtNum(nd) + ' edited / new / deleted rule(s)', staged); } }));
          bar.appendChild(el('button', { type: 'button', class: 'link', text: 'Discard the edits', onclick: function () { change(function () { G.edits = {}; G.added = []; G.dels = {}; }); paint(); gridMsg('The edits on this page are discarded (nothing was staged) - Undo brings them back.'); } }));
        }
        var g1 = el('span', { class: 'rg-grp' },
          el('button', { type: 'button', class: 'secondary', text: 'Paste ...', title: 'paste cells from Excel (or press Ctrl+V in the grid)', onclick: function () { pasteDialog(pasteText); } }),
          el('button', { type: 'button', class: 'secondary', text: 'Fill down', title: 'Ctrl+D', onclick: fillDown }),
          el('button', { type: 'button', class: 'secondary', text: 'Add row', onclick: addRow }),
          el('button', { type: 'button', class: 'secondary', text: 'Duplicate', onclick: duplicateSel }),
          el('button', { type: 'button', class: 'secondary', text: 'On', title: 'switch the selected rules on', onclick: function () { bulkEnable(true); } }),
          el('button', { type: 'button', class: 'secondary', text: 'Off', title: 'switch the selected rules off', onclick: function () { bulkEnable(false); } }),
          el('button', { type: 'button', class: 'link', text: 'Delete', onclick: deleteSel }));
        var sc = el('select', { 'aria-label': 'Column to set' }, editable.map(function (c) { return el('option', { value: c.key, text: c.label }); })); sc.value = G.setCol;
        sc.addEventListener('change', function () { G.setCol = sc.value; });
        var sv = el('input', { type: 'text', 'aria-label': 'Value to set', placeholder: 'value', maxlength: '1024' }); sv.value = G.setVal;
        sv.addEventListener('input', function () { G.setVal = sv.value; });
        // ADMIN-WALK-2: the bulk set says what it does ("In the selected rules, set the column ... to ...")
        var g2 = el('span', { class: 'rg-grp', title: 'Writes one value into this column of every selected rule (on this page; staged with Review and stage)' }, 'In the selected rules, set ', sc, ' to ', sv, el('button', { type: 'button', class: 'secondary', text: 'Set in the selection', onclick: setValueSel }), ' ', addValueLink());   // 2.1.90 UX-C: the way to a missing value
        var mt = el('select', { 'aria-label': 'Move to' }, [['top', 'to the top'], ['bottom', 'to the bottom'], ['before', 'before #'], ['after', 'after #']].map(function (o) { return el('option', { value: o[0], text: o[1] }); })); mt.value = G.moveTo;
        var mr = el('input', { type: 'text', 'aria-label': 'Rule number', placeholder: '#', size: '4', maxlength: '6' }); mr.value = G.moveRef;
        mt.addEventListener('change', function () { G.moveTo = mt.value; }); mr.addEventListener('input', function () { G.moveRef = mr.value; });
        var g3 = el('span', { class: 'rg-grp' }, 'Move ', mt, mr, el('button', { type: 'button', class: 'secondary', text: 'Move', onclick: moveSel }));
        bar.appendChild(g1); bar.appendChild(g2); bar.appendChild(g3);
        bar.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Import CSV ...', onclick: function () { importDialog(ot, j, null); } }));
      }
    };

    // the Matched cell's "who" button is not a cell click: no selection, no edit (RULES-MATCHED)
    var isWho = function (e) { return !!(e.target.closest && e.target.closest('.rg-who')); };
    tbody.addEventListener('mousedown', function (e) {
      if (isWho(e)) return;
      var td = e.target.closest ? e.target.closest('td[data-c]') : null;
      if (!td || G.editing) return;
      var ri = Number(td.getAttribute('data-r')), ci = Number(td.getAttribute('data-c')), full = ci <= 1;
      // the # of a SELECTED rule is the drag handle: keep the selection (no repaint, which would end the drag before it
      // starts); a plain click on it without a drag selects that row alone (the click event below)
      if (ci === 0 && dragOk && R[ri] && R[ri].id && !R[ri].ro && G.keys[R[ri].key] && !e.shiftKey && !e.ctrlKey && !e.metaKey) { pendClick = ri; wrap.focus(); return; }
      pendClick = null;
      e.preventDefault();
      if (e.shiftKey && G.anchor) extendTo(ri, ci, full);
      else if (e.ctrlKey || e.metaKey) { var k = R[ri].key; if (G.keys[k]) delete G.keys[k]; else G.keys[k] = true; G.act = { k: k, c: ci }; G.anchor = { k: k, c: ci }; if (full) { G.c1 = 0; G.c2 = lastC; } }
      else { selectOnly(ri, ci, full); if (R[ri].r && R[ri].id) x.side(R[ri].r); }
      paint(); wrap.focus();
    });
    tbody.addEventListener('click', function () {
      if (pendClick === null) return;
      var ri = pendClick; pendClick = null; if (!R[ri]) return;
      selectOnly(ri, 0, true); if (R[ri].r && R[ri].id) x.side(R[ri].r); paint(); wrap.focus();
    });
    tbody.addEventListener('dblclick', function (e) { if (isWho(e)) return; var td = e.target.closest ? e.target.closest('td[data-c]') : null; if (td && !G.editing) startEdit(); });

    // drag and drop (RULES-GRID extras): the selected rules' # dragged between two rules = the same move-to-position as
    // "Move before / after #" (one block, kept in its run order), reviewed by the server first. Only on the unfiltered
    // run order (dragOk); Move (and the keyboard) stays for everything else.
    var dropMark = null;
    var clearDrop = function () { if (dropMark) { dropMark.classList.remove('rg-drop-before'); dropMark.classList.remove('rg-drop-after'); dropMark = null; } };
    var dropAt = function (e) {
      var td = e.target.closest ? e.target.closest('td[data-r]') : null; if (!td || !drag) return null;
      var w = R[Number(td.getAttribute('data-r'))]; if (!w || !w.id || w.ro || drag.keys[w.key]) return null;
      var tr = td.parentNode, rc = tr.getBoundingClientRect();
      return { w: w, tr: tr, before: e.clientY < rc.top + rc.height / 2 };
    };
    var dropChanges = function (t) {
      // a drop right next to the block leaves the run order as it is: not a change
      var ids = R.filter(function (w) { return w.id && !w.ro; }).map(function (w) { return w.id; });
      var rest = ids.filter(function (id) { return drag.ids.indexOf(id) < 0; }), at = rest.indexOf(t.w.id) + (t.before ? 0 : 1);
      return rest.slice(0, at).concat(drag.ids, rest.slice(at)).join(',') !== ids.join(',');
    };
    tbody.addEventListener('dragstart', function (e) {
      var ws = selExisting();
      if (!dragOk || G.editing || !ws.length) { e.preventDefault(); return; }
      pendClick = null;
      drag = { ids: ws.map(function (w) { return w.id; }), keys: {} }; ws.forEach(function (w) { drag.keys[w.key] = true; });
      if (e.dataTransfer) { e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', drag.ids.join(',')); }
      gridMsg('Drop the ' + fmtNum(ws.length) + ' selected rule(s) between two rules (Esc cancels).');
    });
    tbody.addEventListener('dragover', function (e) {
      var t = dropAt(e); clearDrop(); if (!t) return;
      e.preventDefault(); if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
      dropMark = t.tr; dropMark.classList.add(t.before ? 'rg-drop-before' : 'rg-drop-after');
    });
    tbody.addEventListener('drop', function (e) {
      var t = dropAt(e); clearDrop(); if (!t) return;
      e.preventDefault();
      var ws = selExisting().filter(function (w) { return drag.keys[w.key]; }), moves = dropChanges(t);
      drag = null;
      if (!moves) { gridMsg('That is where they are already.'); return; }
      moveOp(ws, t.before ? 'before' : 'after', t.w.id, t.w.r.pos);
    });
    tbody.addEventListener('dragend', function () { clearDrop(); if (drag) gridMsg(''); drag = null; });

    wrap.addEventListener('keydown', function (e) {
      if (G.editing) return;
      var k = e.key, ctl = e.ctrlKey || e.metaKey;
      // undo / redo of the page's own edits (an input being edited keeps its own Ctrl+Z: its keydown stops here)
      if (ctl && !e.altKey && (k === 'z' || k === 'Z')) { e.preventDefault(); if (e.shiftKey) redo(); else undo(); return; }
      if (ctl && !e.altKey && (k === 'y' || k === 'Y')) { e.preventDefault(); redo(); return; }
      if (!R.length) return;
      if (actRow() < 0 && k !== 'Tab') { selectOnly(0, 2, false); paint(); }
      var mv = { ArrowUp: [-1, 0], ArrowDown: [1, 0], ArrowLeft: [0, -1], ArrowRight: [0, 1] }[k];
      if (mv) { e.preventDefault(); moveAct(mv[0], mv[1], e.shiftKey); paint(); scrollAct(); return; }
      if (ctl && (k === 'a' || k === 'A')) { e.preventDefault(); selectAll(); paint(); return; }
      if (ctl && (k === 'd' || k === 'D')) { e.preventDefault(); fillDown(); return; }
      if (ctl || e.altKey || k === 'Tab') return;   // Ctrl+C / Ctrl+V arrive as the copy / paste events; Tab leaves the grid
      if (k === 'Enter' || k === 'F2') { e.preventDefault(); startEdit(); return; }
      if (k === 'Escape') { var i = actRow(); if (i >= 0) { selectOnly(i, G.act.c, false); paint(); } return; }
      if (k === 'Delete') { e.preventDefault(); deleteSel(); return; }
      if (k === 'Backspace') { e.preventDefault(); startEdit(''); return; }
      if (k.length === 1) { e.preventDefault(); startEdit(k); }
    });
    gridActive = { wrap: wrap, copy: function () { return copyText(false); }, paste: pasteText, editing: function () { return !!G.editing; } };
    paint();
  }
  // the clipboard events reach the document; the grid on screen takes them while it has the focus (and no cell is edited)
  document.addEventListener('copy', function (e) {
    if (!gridActive || !document.body.contains(gridActive.wrap) || !gridActive.wrap.contains(document.activeElement) || gridActive.editing()) return;
    var t = gridActive.copy(); if (t === null || !e.clipboardData) return;
    e.clipboardData.setData('text/plain', t); e.preventDefault(); gridMsg('Copied - paste it into Excel.');
  });
  document.addEventListener('paste', function (e) {
    if (!gridActive || !document.body.contains(gridActive.wrap) || !gridActive.wrap.contains(document.activeElement) || gridActive.editing() || !e.clipboardData) return;
    e.preventDefault(); gridActive.paste(e.clipboardData.getData('text/plain'));
  });

  // ---- the rules view (RULES-UX, owner 2026-10-31: "it must be grouped differently. like condition groups. why not
  // grids. filter options" - the mock-up approved: "love it"). A grid grouped by persona (each rule = one condition
  // group, its conditions ANDed, the alternatives for a tag type ORed in run order), filters with counts, a side panel
  // for the selected rule, and the Test run button (TAG-TEST). Staged changes from the commit queue show in place.
  // TAGTYPES-PAGE-1 (2.1.89): the v1 layout (one row per rule) is the default view
  var RULES = { view: store.get('eps.rules.view', 'table'), groupBy: store.get('eps.rules.groupBy', 'persona'), q: '',tags: {}, states: {}, conds: {}, open: {}, sel: null, tryReq: null, tryOut: null };
  var RULE_STATE_TEXT = { off: 'Off', staged: 'Staged - not applied', hint: 'Hint', on: 'On' };
  // 2.1.90 UX-C (owner 2026-12-05 "when can i see from the dropdown the new tagvalue i added. i have committed"): the
  // rules page's tag types (j.tagTypes, what the rule editor and the grid pick from) are read again after a commit and
  // whenever the tab is shown again - updated IN PLACE, so the grid's next edit and every open rule editor offer the new
  // values at once, without a reload and without losing the grid's unsaved edits
  // editors: the open rule editors { j: the answer they were drawn from, f: redraw their pickers }
  var RULES_LIVE = { ot: null, j: null, editors: [] };
  function syncRuleTagTypes(tagTypes) {
    var same = function (a) { return a === tagTypes; };
    [RULES_LIVE.j].concat(RULES_LIVE.editors.map(function (x) { return x.j; })).forEach(function (oj) {
      if (oj && oj.tagTypes && !same(oj.tagTypes)) { oj.tagTypes.length = 0; Array.prototype.push.apply(oj.tagTypes, tagTypes); }
    });
    RULES_LIVE.editors.forEach(function (x) { try { x.f(); } catch (e) { /* one editor never stops the others */ } });
  }
  function refreshRuleTagTypes() {
    if (!RULES_LIVE.j || current().id !== 'rules') return Promise.resolve(false);
    var lj = RULES_LIVE.j;
    return api('GET', '/api/rules?objectType=' + RULES_LIVE.ot).then(function (n) {
      if (RULES_LIVE.j !== lj || !n || !n.tagTypes) return false;
      syncRuleTagTypes(n.tagTypes.slice());
      return true;
    }).catch(function () { return false; });
  }
  document.addEventListener('visibilitychange', function () { if (document.visibilityState === 'visible') refreshRuleTagTypes(); });
  // a queue row that adds, changes or removes tag types or values (also a grid batch that adds values, the v1 import)
  function queueTouchesValues(rows) {
    return rows.some(function (r) { return r.Entity === 'TagType' || r.Entity === 'TagValue' || (r.Op === 'Batch' && /"op"\s*:\s*"addvalue"/.test(textOf(r.BodyJson))); });
  }
  function drawRules(p, ot, j) {
    var admin = isRole('Admin'), S = RULES;
    // a redraw (after any change) brings fresh tag types: an editor still open from the last draw gets them too
    RULES_LIVE.editors = RULES_LIVE.editors.filter(function (x) { return x.ot === ot; });
    RULES_LIVE.ot = ot; RULES_LIVE.j = j;
    if (RULES_LIVE.editors.length) syncRuleTagTypes(j.tagTypes.slice());
    var attr = {}; j.tagTypes.forEach(function (t) { attr[t.name] = t.attribute; });
    var ttNames = j.tagTypes.filter(function (t) { return t.enabled; }).map(function (t) { return t.name; });   // the test run's tag types
    var valueOf = function (r) { return ot === 'User' ? (textOf(r.TagValueAD) === textOf(r.TagValueCloud) ? (textOf(r.TagValueAD) || '-') : 'AD ' + (textOf(r.TagValueAD) || '-') + ' / cloud ' + (textOf(r.TagValueCloud) || '-')) : (textOf(r.TagValue) || '(clear)'); };
    var rows = j.rows.map(function (r, i) { return { id: r.RuleId, pos: i + 1, card: r, persona: ot === 'User' ? textOf(r.Persona) : textOf(r.TagType), tagType: r.TagType, value: valueOf(r),
      conds: r.Conditions || [], enabled: r.Enabled, hints: r.Hints || [], matched: r.Matched, staged: null }; });
    var host = el('div', { class: 'rx' }); p.appendChild(host);

    var build = function (queue) {
      // staged changes from the commit queue: a changed / deleted / moved rule is marked; a new rule shows as a row of its own
      rows = rows.filter(function (r) { return r.id; }); rows.forEach(function (r) { r.staged = null; });   // build runs again on Clear filters
      var stagedNew = function (b, q) {
        var c = { Persona: b.persona, TagType: b.tagType, TagValueAD: b.tagValueAD, TagValueCloud: b.tagValueCloud, TagValue: b.tagValue, Notes: b.notes, Enabled: b.enabled !== false,
          Conditions: (b.conditions || []).map(function (x) { return { ConditionType: x.conditionType, Target: x.target }; }) };
        rows.push({ id: null, pos: null, card: c, persona: ot === 'User' ? textOf(b.persona) : textOf(b.tagType), tagType: b.tagType, value: valueOf(c),
          conds: c.Conditions, enabled: b.enabled !== false, hints: [], matched: null, staged: 'new (#' + q.Id + ')' });
      };
      var markStaged = function (id, what) { var hit = rows.filter(function (r) { return r.id && String(r.id) === String(id); })[0]; if (hit) hit.staged = what; };
      (queue || []).filter(function (q) { return q.Status === 'Pending' && q.Entity === ot + 'TagRule'; }).forEach(function (q) {
        var b = {}; try { b = JSON.parse(q.BodyJson) || {}; } catch (e) { }
        if (q.Op === 'Batch') {
          // a grid batch (RULES-GRID): every rule it touches is marked, its new rules show as rows of their own
          (b.ops || []).forEach(function (o) {
            if (o.op === 'create') stagedNew(o.rule || {}, q);
            else if (o.op === 'move') (o.ids || []).forEach(function (id) { markStaged(id, 'move (#' + q.Id + ')'); });
            else if (o.op === 'addvalue') return;   // a tag value the batch adds (the v1 import): no rule to mark
            else markStaged(o.id, o.op + ' (#' + q.Id + ')');
          });
        } else if (q.Op === 'Create') stagedNew(b, q);
        else markStaged(q.Op === 'Move' ? String(q.EntityKey).split(':')[1] : String(q.EntityKey).split(':').pop(), q.Op.toLowerCase() + ' (#' + q.Id + ')');
      });
      clear(host);
      if (!j.featureEnabled) host.appendChild(el('div', { class: 'guide', text: (ot === 'User' ? 'User' : 'Device') + ' tagging is switched off (Settings): rules can be edited, nothing runs.' }));
      // ADMIN-WALK: the banner counts EVERY waiting item (rules, tag types, values, condition types) - as the queue does
      var nStaged = (queue || []).filter(function (q) { return q.Status === 'Pending'; }).length;
      var nRuleRows = rows.filter(function (r) { return r.staged; }).length;
      if (nStaged) host.appendChild(el('div', { class: 'bar bar-warn rx-banner' }, el('strong', { text: fmtNum(nStaged) + ' change(s) wait in the commit queue' }), ' - not applied yet' + (nRuleRows ? '; ' + fmtNum(nRuleRows) + ' rule(s) marked "staged" below' : '') + '. ', el('a', { href: '#tagtest/' + ot + '/staged', text: 'Test them first' }), ' · ', el('a', { href: '#queue', text: 'Review and commit' })));

      var stateOf = function (r) { return !r.enabled ? 'off' : r.staged ? 'staged' : r.hints.length ? 'hint' : 'on'; };
      var search = el('input', { type: 'search', placeholder: 'persona, value, condition, target ...', 'aria-label': 'Search the rules' }); search.value = S.q;
      var group = el('select', { 'aria-label': 'Group by' }, [['persona', ot === 'User' ? 'Persona (condition groups)' : 'Tag type'], ['tagtype', ot === 'User' ? 'Tag type' : 'Value'], ['condition', 'Condition type'], ['none', 'None - run order']].map(function (o) { return el('option', { value: o[0], text: o[1] }); }));
      group.value = S.groupBy;
      var bar = el('div', { class: 'toolbar rx-bar' },
        el('span', { class: 'rx-seg' }, el('a', { href: '#rules/User', class: ot === 'User' ? 'on' : null, text: 'User tagging rules' }), el('a', { href: '#rules/Device', class: ot === 'Device' ? 'on' : null, text: 'Device tagging rules' })),
        el('span', { class: 'rx-seg', role: 'group', 'aria-label': 'View' }, [['table', 'One row per rule (v1)'], ['cards', 'Groups'], ['grid', 'Grid (Excel-like)']].map(function (v) {
          return el('button', { type: 'button', class: S.view === v[0] ? 'on' : null, 'aria-pressed': S.view === v[0] ? 'true' : 'false', text: v[1], onclick: function () { S.view = v[0]; store.set('eps.rules.view', v[0]); build(queue); } }); })),
        el('label', { class: 'rx-search' }, 'Search ', search), S.view === 'grid' || S.view === 'table' ? null : el('label', null, 'Group by ', group),
        admin ? el('button', { type: 'button', text: 'New rule', onclick: function () { side(null, 'new'); } }) : null,
        // TAG-TEST (owner 2026-11-05): test the rules on the people you pick, see per person why, then go live
        admin ? el('button', { type: 'button', class: 'secondary', text: 'Test run', onclick: function () { openTestRun(ot, j.tagTypes.filter(function (t) { return t.enabled; }).map(function (t) { return t.name; })); } }) : null,
        // GUI-WALK round 2: New rule and Test run are the actions; the rest sits in one More menu
        rowMenu('More for the ' + (ot === 'User' ? 'user' : 'device') + ' rules', [['Test runs', function () { location.hash = '#tagtest/' + ot; }]]
          .concat(admin ? [['Deleted rules', function () { side(null, 'deleted'); }]] : []).concat([['Condition types', function () { location.hash = '#conditions'; }]]), 'More'));
      host.appendChild(bar);
      var lay = el('div', { class: 'rx-lay' }), filt = el('aside', { class: 'rx-filters', 'aria-label': 'Filters' }), main = el('div', { class: 'rx-main' }), sideBox = el('aside', { class: 'rx-side', 'aria-label': 'The selected rule' });
      // ADMIN-WALK (1366 px): the filter pane can be folded away - folded by default in the grid view on a laptop screen
      var fKey = 'eps.rules.filters.' + S.view, fSaved = store.get(fKey);
      filt.hidden = fSaved ? fSaved === 'hidden' : (S.view === 'grid' && window.innerWidth < 1500);
      bar.appendChild(el('button', { type: 'button', class: 'link', text: filt.hidden ? 'Show filters' : 'Hide filters', onclick: function (ev) { filt.hidden = !filt.hidden; store.set(fKey, filt.hidden ? 'hidden' : 'shown'); ev.target.textContent = filt.hidden ? 'Show filters' : 'Hide filters'; } }));
      // ADMIN-WALK-2 (1366 px): the rule panel folds too in the grid view below 1500 px - the grid gets the width; a
      // button opens it (remembered per view)
      if (S.view === 'grid') {
        var sKey = 'eps.rules.side.grid', sSaved = store.get(sKey);
        sideBox.hidden = sSaved ? sSaved === 'hidden' : window.innerWidth < 1500;
        bar.appendChild(el('button', { type: 'button', class: 'link', text: sideBox.hidden ? 'Show the rule panel' : 'Hide the rule panel', onclick: function (ev) { sideBox.hidden = !sideBox.hidden; store.set(sKey, sideBox.hidden ? 'hidden' : 'shown'); ev.target.textContent = sideBox.hidden ? 'Show the rule panel' : 'Hide the rule panel'; lay.classList.toggle('rx-noside', sideBox.hidden); } }));
        if (sideBox.hidden) lay.classList.add('rx-noside');
      }
      lay.appendChild(filt); lay.appendChild(main); lay.appendChild(sideBox); host.appendChild(lay);

      var anyOn = function (o) { return Object.keys(o).some(function (k) { return o[k]; }); };
      var visible = function () {
        var q = S.q.trim().toLowerCase();
        return rows.filter(function (r) {
          if (anyOn(S.tags) && !S.tags[r.tagType]) return false;
          if (anyOn(S.states) && !S.states[stateOf(r)]) return false;
          if (anyOn(S.conds) && !r.conds.some(function (c) { return S.conds[c.ConditionType]; })) return false;
          if (q && [r.persona, r.tagType, r.value].concat(r.conds.map(function (c) { return c.ConditionType + ' ' + textOf(c.Target); })).join(' ').toLowerCase().indexOf(q) < 0) return false;
          return true;
        });
      };
      var facet = function (title, key, names, test, label) {
        var box = el('div', { class: 'rx-facet' }, el('strong', { text: title }));
        names.forEach(function (n) {
          var cb = el('input', { type: 'checkbox' }); cb.checked = !!S[key][n];
          cb.addEventListener('change', function () { S[key][n] = cb.checked; drawMain(); });
          box.appendChild(el('label', null, cb, ' ', el('span', { class: 'rx-fname', text: label ? label(n) : n }), el('span', { class: 'count', text: fmtNum(rows.filter(function (r) { return test(r, n); }).length) })));
        });
        return box;
      };
      var uniq = function (a) { return a.filter(function (x, i) { return x && a.indexOf(x) === i; }).sort(); };
      filt.appendChild(facet('Tag type', 'tags', uniq(rows.map(function (r) { return r.tagType; })), function (r, n) { return r.tagType === n; }, function (n) { return n; }));
      filt.appendChild(facet('Show only', 'states', ['staged', 'hint', 'off', 'on'], function (r, n) { return stateOf(r) === n; }, function (n) { return { staged: 'Staged in the queue', hint: 'Has a hint', off: 'Switched off', on: 'On' }[n]; }));
      filt.appendChild(facet('Condition type', 'conds', uniq([].concat.apply([], rows.map(function (r) { return r.conds.map(function (c) { return c.ConditionType; }); }))), function (r, n) { return r.conds.some(function (c) { return c.ConditionType === n; }); }));
      filt.appendChild(el('button', { type: 'button', class: 'link', text: 'Clear filters', onclick: function () { S.q = ''; S.tags = {}; S.states = {}; S.conds = {}; build(queue); } }));

      var stCls = { off: 'rx-st rx-off', staged: 'rx-st rx-staged', hint: 'rx-st rx-hint', on: 'rx-st rx-on' };
      var moveRule = function (r, d) { withReason('Move rule ' + r.id + ' ' + d, 'For a First tag type a rule higher up wins over the ones below it.', function (reason) { return api('POST', '/api/rules/' + ot + '/' + r.id + '/move', { direction: d, reason: reason }); }); };
      // TAGTYPES-PAGE-1 (owner 2026-12-04 on v1's Identity_Tagging.csv, "yes fix that"): v1's structure - users and devices
      // apart, ONE ROW PER RULE (= one v1 ConditionGroup, its conditions AND-ed), in run order: Persona -> the tag type with its
      // extension attribute as a clear label -> the value for AD-synced / cloud users -> the conditions; the actions are real
      // buttons; a long condition list and the hints fold under "More info"
      var drawRuleTable = function (list) {
        if (!list.length) { main.appendChild(el('div', { class: 'empty', text: rows.length ? 'No rule matches the filters.' : 'No rules yet. Import them (Grid > Import CSV: this app\'s export or the v1 files), or make a new rule.' })); return; }
        var heads = ['#'].concat(ot === 'User' ? ['Persona'] : []).concat(['Tag type (attribute)', ot === 'User' ? 'Value AD-synced' : 'Value']).concat(ot === 'User' ? ['Value cloud'] : []).concat(['Conditions (all must match)', 'Matched', 'State']).concat(admin ? ['Actions'] : []);
        var tb = el('tbody');
        list.forEach(function (r) {
          var c = r.card, st = stateOf(r), conds = r.conds || [];
          var chips = el('div', { class: 'rx-chips' });
          conds.slice(0, 3).forEach(function (x, ci) { if (ci) chips.appendChild(el('span', { class: 'rx-and', text: 'AND' })); chips.appendChild(el('span', { class: 'rx-chip' }, el('code', { text: x.ConditionType }), ' ', textOf(x.Target))); });
          if (!conds.length) chips.appendChild(el('span', { class: 'smeta', text: '(no condition: matches every ' + (ot === 'User' ? 'user' : 'device') + ')' }));
          if (conds.length > 3) {
            var more = el('details', { class: 'rx-more' }, el('summary', { text: 'More info (' + fmtNum(conds.length - 3) + ' more condition' + (conds.length - 3 === 1 ? '' : 's') + ')' }));
            conds.slice(3).forEach(function (x) { more.appendChild(el('div', { class: 'rx-chip rx-chip-l' }, el('span', { class: 'rx-and', text: 'AND' }), ' ', el('code', { text: x.ConditionType }), ' ', textOf(x.Target))); });
            more.addEventListener('click', function (ev) { ev.stopPropagation(); });
            chips.appendChild(more);
          }
          var stop = function (fn) { return function (ev) { ev.stopPropagation(); fn(); }; };
          var tds = [el('td', { class: 'num', text: r.pos ? '#' + r.pos : 'new' })];
          if (ot === 'User') tds.push(el('td', null, el('strong', { text: textOf(c.Persona) || '-' })));
          tds.push(el('td', null, el('span', { text: textOf(r.tagType) }), ' ', el('span', { class: 'tt-attr', title: 'The extension attribute this tag is written to', text: attr[r.tagType] || 'no attribute' })));
          if (ot === 'User') { tds.push(el('td', null, el('code', { text: textOf(c.TagValueAD) || '-' }))); tds.push(el('td', null, el('code', { text: textOf(c.TagValueCloud) || '-' }))); }
          else tds.push(el('td', null, el('code', { text: textOf(c.TagValue) || '(clear)' })));
          tds.push(el('td', null, chips));
          tds.push(el('td', { class: 'num', text: r.matched === null || r.matched === undefined ? '-' : fmtNum(r.matched) }));
          var hints = r.hints.length ? el('details', { class: 'rx-more' }, el('summary', { text: 'More info (' + fmtNum(r.hints.length) + ' hint' + (r.hints.length === 1 ? '' : 's') + ')' }), r.hints.map(function (h) { return el('div', { class: 'smeta', text: h.text }); })) : null;
          if (hints) hints.addEventListener('click', function (ev) { ev.stopPropagation(); });
          tds.push(el('td', null, el('span', { class: stCls[st], text: r.staged ? 'Staged: ' + r.staged : RULE_STATE_TEXT[st] }), hints));
          if (admin) tds.push(el('td', { class: 'rx-v1-acts' }, r.id ? [
            el('button', { type: 'button', class: 'secondary', text: 'Edit', onclick: stop(function () { openRuleEditor(ot, j, c, { title: 'Edit rule ' + r.id }); }) }),
            el('button', { type: 'button', class: 'secondary', text: 'Duplicate', onclick: stop(function () { openRuleEditor(ot, j, Object.assign({}, c, { RuleId: null }), { insertAfter: r.id, title: 'New rule after rule ' + r.id + ' (a copy - change what differs)' }); }) }),
            el('button', { type: 'button', class: 'secondary', text: 'Up', title: 'Move rule ' + r.id + ' up', 'aria-label': 'Move rule ' + r.id + ' up', onclick: stop(function () { moveRule(r, 'up'); }) }),
            el('button', { type: 'button', class: 'secondary', text: 'Down', title: 'Move rule ' + r.id + ' down', 'aria-label': 'Move rule ' + r.id + ' down', onclick: stop(function () { moveRule(r, 'down'); }) }),
            el('button', { type: 'button', class: 'danger', text: 'Delete', onclick: stop(function () { withReason('Delete rule ' + r.id, 'Objects it tagged keep their tag until another rule or the fallback changes it. Deleted rules can put it back.', function (reason) { return api('DELETE', '/api/rules/' + ot + '/' + r.id, { expected: c.UpdatedAtUtc, reason: reason }); }); }) })] : el('span', { class: 'smeta', text: 'staged' })));
          var tr = el('tr', { class: 'rx-row' + (S.sel === r ? ' sel' : ''), tabindex: '0' }, tds);
          var pick = function () { S.sel = r; drawMain(); side(r); };
          tr.addEventListener('click', pick); tr.addEventListener('keydown', function (e) { if (e.key === 'Enter' && e.target === tr) pick(); });
          tb.appendChild(tr);
        });
        main.appendChild(el('div', { class: 'rx-scroll' }, el('table', { class: 'rx-table rx-v1' }, el('thead', null, el('tr', null, heads.map(function (h) { return el('th', { scope: 'col', class: h === '#' || h === 'Matched' ? 'num' : null, text: h }); }))), tb)));
      };
      var drawMain = function () {
        clear(main);
        var list = visible();
        main.appendChild(el('div', { class: 'rx-head' }, el('h2', { text: (ot === 'User' ? 'User' : 'Device') + ' tagging rules' }), el('span', { class: 'count', text: fmtNum(list.length) + ' of ' + fmtNum(rows.length) + ' rules' }),
          el('span', { class: 'smeta', text: 'Per tag type the FIRST matching rule wins, top down.' + (j.matchedRun ? ' Matched = objects the rule decided in the last run (' + j.matchedRun.mode + ', ' + fmtTime(j.matchedRun.startedAtUtc) + ').' : ' Matched shows after the next run on everyone.') })));
        // 2.1.90 UX-A (owner 2026-12-05 "the 0 matched seems wrong"): the run behind the Matched counts could not read a
        // source (Exchange, the licence list, group members) - the rules that need it decided nobody: say so above the counts
        var mu = j.matchedRun && j.matchedRun.unread;
        if (mu && mu.UnknownTags > 0) main.appendChild(el('div', { class: 'bar bar-warn', role: 'status' }, el('strong', { text: sourceGapWords(mu) + ' could not be read in that run' }),
          ', so the rules that need it decided nobody - the Matched counts are too low (' + fmtNum(mu.UnknownTags) + ' tag(s) were left as they are). ', el('a', { href: '#run/' + j.matchedRun.runId, text: 'Open the run' })));
        if (S.view === 'grid') { drawRuleGrid(main, { ot: ot, j: j, admin: admin, list: list, all: rows, filtered: list.length !== rows.length, stateOf: stateOf, side: function (r) { S.sel = r; side(r); } }); return; }
        if (S.view === 'table') { drawRuleTable(list); return; }
        var keys = {
          persona: [function (r) { return [r.persona]; }, function (r) { return r.tagType; }],
          tagtype: [function (r) { return [ot === 'User' ? r.tagType : r.tagType + ' = ' + r.value]; }, function (r) { return r.persona; }],
          condition: [function (r) { return uniq(r.conds.map(function (c) { return c.ConditionType; })); }, function (r) { return r.tagType; }],
          none: [function () { return ['All rules in run order']; }, function () { return ''; }]
        }[S.groupBy] || null;
        var gmap = {}, gorder = [];
        list.forEach(function (r) { keys[0](r).forEach(function (g) { if (!gmap[g]) { gmap[g] = []; gorder.push(g); } gmap[g].push(r); }); });
        // expand / collapse every group at once (owner 2026-11-02: "i need a expand/collapse all button in the rules")
        if (gorder.length > 1) main.appendChild(el('div', { class: 'toolbar' },
          el('button', { type: 'button', class: 'link', text: 'Expand all', onclick: function () { gorder.forEach(function (g) { S.open[g] = true; }); drawMain(); } }),
          el('button', { type: 'button', class: 'link', text: 'Collapse all', onclick: function () { S.open = {}; drawMain(); } })));
        if (!gorder.length) main.appendChild(el('div', { class: 'empty', text: rows.length ? 'No rule matches the filters.' : 'No rules yet. Import them (Grid > Import CSV: this app\'s export or the v1 files), or make a new rule.' }));
        gorder.forEach(function (g) {
          var grs = gmap[g].slice().sort(function (a, b) { return (a.pos || 1e9) - (b.pos || 1e9); });
          var open = !!S.open[g] || !!S.q;   // collapsed by default (owner 2026-11-03); a search shows what it found
          var tts = uniq(grs.map(function (r) { return r.tagType; }));
          var maxM = grs.reduce(function (m, r) { return Math.max(m, r.matched || 0); }, 0);
          var sec = el('section', { class: 'rx-group' });
          sec.appendChild(el('button', { type: 'button', class: 'rx-ghead', 'aria-expanded': open ? 'true' : 'false', onclick: function () { S.open[g] = !open; drawMain(); } },
            el('span', { class: 'rx-caret', 'aria-hidden': 'true', text: open ? '▾' : '▸' }), el('strong', { text: g }),
            el('span', { class: 'count', text: grs.length + ' rule' + (grs.length === 1 ? '' : 's') + (S.groupBy === 'persona' ? ' · ' + tts.length + ' tag type' + (tts.length === 1 ? '' : 's') : '') }),
            j.matchedRun ? el('span', { class: 'rx-gm', text: fmtNum(maxM) + ' matched (largest rule)' }) : null));
          if (open) {
            var body = el('div', { class: 'rx-gbody' }); sec.appendChild(body);
            var smap = {}, sorder = [];
            grs.forEach(function (r) { var k = keys[1](r); if (!smap[k]) { smap[k] = []; sorder.push(k); } smap[k].push(r); });
            sorder.forEach(function (k) {
              if (k) body.appendChild(el('div', { class: 'rx-sub' }, el('strong', { text: k + (S.groupBy !== 'tagtype' && attr[k] ? ' (' + attr[k] + ')' : '') }),
                smap[k].length > 1 ? el('span', { class: 'smeta', text: smap[k].length + ' alternatives, tried top down - the first that matches wins' }) : null));
              var tb = el('tbody');
              smap[k].forEach(function (r, i) {
                if (i > 0) tb.appendChild(el('tr', { class: 'rx-or' }, el('td', { colspan: '5' }, el('span', { text: 'OR' }))));
                var chips = el('div', { class: 'rx-chips' });
                r.conds.forEach(function (c, ci) { if (ci) chips.appendChild(el('span', { class: 'rx-and', text: 'AND' })); chips.appendChild(el('span', { class: 'rx-chip' }, el('code', { text: c.ConditionType }), ' ', textOf(c.Target))); });
                if (!r.conds.length) chips.appendChild(el('span', { class: 'smeta', text: '(no condition)' }));
                var st = stateOf(r);
                var tr = el('tr', { class: 'rx-row' + (S.sel === r ? ' sel' : ''), tabindex: '0' },
                  el('td', { class: 'num', text: r.pos ? '#' + r.pos : 'new' }), el('td', null, chips), el('td', null, el('code', { text: r.value })),
                  el('td', { class: 'num' }, r.matched === null || r.matched === undefined ? '-' : fmtNum(r.matched),
                    r.id && j.matchedRun ? el('button', { type: 'button', class: 'link rx-who', text: 'who?', title: 'Who this rule decided in the last run - and why, if nobody', onclick: function (ev) { ev.stopPropagation(); openRuleMatched(ot, r, ttNames); } }) : null),
                  el('td', null, el('span', { class: stCls[st], text: (r.staged ? 'Staged: ' + r.staged : RULE_STATE_TEXT[st]) }), r.hints.length ? el('div', { class: 'smeta', text: r.hints.map(function (h) { return h.text; }).join(' ') }) : null));
                var pick = function () { S.sel = r; drawMain(); side(r); };
                tr.addEventListener('click', pick); tr.addEventListener('keydown', function (e) { if (e.key === 'Enter') pick(); });
                tb.appendChild(tr);
              });
              body.appendChild(el('div', { class: 'rx-scroll' }, el('table', { class: 'rx-table' },
                el('thead', null, el('tr', null, el('th', { class: 'num', scope: 'col', text: 'Order' }), el('th', { scope: 'col', text: 'Conditions (all must match)' }), el('th', { scope: 'col', text: 'Tag Value' }), el('th', { class: 'num', scope: 'col', text: 'Matched', title: j.matchedRun ? 'How many ' + (ot === 'User' ? 'users' : 'devices') + ' this rule decided in the last run on everyone (' + j.matchedRun.mode + ', ' + fmtTime(j.matchedRun.startedAtUtc) + ') - "who?" lists them' : 'Counted by the first run on everyone' }), el('th', { scope: 'col', text: 'State' }))), tb)));
            });
          }
          main.appendChild(sec);
        });
      };

      // the side panel: the selected rule and its actions (testing the rules is the Test run button - TAG-TEST)
      var side = function (r, mode) {
        clear(sideBox);
        var panel = el('div');
        if (mode === 'new') { openRuleEditor(ot, j, {}, { title: 'New ' + ot.toLowerCase() + ' rule' }); mode = null; r = S.sel; }
        if (mode === 'deleted') {
          panel.appendChild(el('h3', { text: 'Deleted rules' }));
          api('GET', '/api/rules/' + ot + '/deleted').then(function (d) {
            panel.appendChild(table(d.rows, [{ key: 'AtUtc', label: 'Deleted', type: 'date' }, { key: 'EntityKey', label: 'Rule' },
              { key: 'BeforeJson', label: 'The rule', wrap: true, render: function (h) { var c = fromJournal(h.BeforeJson); return (c.Persona || c.TagType) + ': ' + c.Conditions.map(function (x) { return x.ConditionType + ' ' + textOf(x.Target); }).join(' AND '); } },
              { key: '_b', label: '', render: function (h) { return admin ? el('button', { type: 'button', class: 'secondary', text: 'Put back', onclick: function () { openRuleEditor(ot, j, fromJournal(h.BeforeJson), { restore: true, title: 'Put back rule ' + h.EntityKey + ' (as a new rule, last)' }); } }) : null; } }],
              { sort: 'AtUtc', dir: -1, empty: 'No rule was deleted.' }));
          }).catch(function (e) { status('Could not load: ' + e.message); });
        } else if (r) {
          var c = r.card, st = stateOf(r);
          panel.appendChild(el('div', { class: 'rx-sidehead' }, el('h3', { text: r.id ? 'Rule ' + r.id + (r.pos ? ' - number ' + r.pos : '') : 'New rule (staged)' }), el('span', { class: stCls[st], text: r.staged ? 'Staged: ' + r.staged : RULE_STATE_TEXT[st] })));
          var dl = el('dl', { class: 'rx-dl' });
          [[ot === 'User' ? 'Persona' : 'Tag type', r.persona], ['Tag type', r.tagType + (attr[r.tagType] ? ' (' + attr[r.tagType] + ')' : '')], ['Value', r.value],
           ['Matched', r.matched === null || r.matched === undefined ? 'not run yet' : fmtNum(r.matched) + ' in the last run'], ['Notes', textOf(c.Notes) || '-']].forEach(function (x) { dl.appendChild(el('dt', { text: x[0] })); dl.appendChild(el('dd', { text: x[1] })); });
          panel.appendChild(dl);
          // RULES-MATCHED: the context of the count - who it decided, and why nobody when 0
          if (r.id) panel.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: r.matched ? 'Who it matched (' + fmtNum(r.matched) + ')' : 'Why nothing matched', onclick: function () { openRuleMatched(ot, r, ttNames); } })));
          panel.appendChild(el('strong', { class: 'smeta', text: 'Conditions - all must match' }));
          r.conds.forEach(function (x) { panel.appendChild(el('div', { class: 'rx-chip rx-chip-l' }, el('code', { text: x.ConditionType }), ' ', textOf(x.Target))); });
          r.hints.forEach(function (h) { panel.appendChild(el('div', { class: 'guide', text: h.text })); });
          var slot = el('div');
          if (r.id) {
            var acts = el('div', { class: 'rx-acts' });
            if (admin) {
              acts.appendChild(el('button', { type: 'button', text: 'Edit', onclick: function () { openRuleEditor(ot, j, c, { title: 'Edit rule ' + r.id }); } }));
              acts.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Duplicate', onclick: function () { openRuleEditor(ot, j, Object.assign({}, c, { RuleId: null }), { insertAfter: r.id, title: 'New rule after rule ' + r.id + ' (a copy - change what differs)' }); } }));
              ['up', 'down'].forEach(function (d) { acts.appendChild(el('button', { type: 'button', class: 'secondary', text: d === 'up' ? 'Move up' : 'Move down', onclick: function () { withReason('Move rule ' + r.id + ' ' + d, 'For a First tag type a rule higher up wins over the ones below it.', function (reason) { return api('POST', '/api/rules/' + ot + '/' + r.id + '/move', { direction: d, reason: reason }); }); } })); });
            }
            acts.appendChild(el('button', { type: 'button', class: 'secondary', text: 'History', onclick: function () {
              api('GET', '/api/rules/' + ot + '/' + r.id + '/history').then(function (h) {
                clear(slot).appendChild(table(h.rows, [{ key: 'AtUtc', label: 'When', type: 'date' }, { key: 'Actor', label: 'Who' }, { key: 'Action', label: 'Action', type: 'cat' },
                  { key: '_r', label: '', render: function (x) { if (!admin || x.Action !== 'Update' || !x.BeforeJson) return null; return el('button', { type: 'button', class: 'secondary', text: 'Restore the version before', onclick: function () {
                    var o = fromJournal(x.BeforeJson); o.RuleId = r.id; o.UpdatedAtUtc = c.UpdatedAtUtc; openRuleEditor(ot, j, o, { title: 'Restore rule ' + r.id + ' as it was before ' + fmtTime(x.AtUtc) }); } }); } }],
                  { sort: 'AtUtc', dir: -1, empty: 'No change recorded (imported as it is).' }));
              }).catch(function (e) { status('Could not load: ' + e.message); });
            } }));
            if (admin) acts.appendChild(el('button', { type: 'button', class: 'link', text: 'Delete', onclick: function () { withReason('Delete rule ' + r.id, 'Objects it tagged keep their tag until another rule or the fallback changes it. Deleted rules can put it back.', function (reason) { return api('DELETE', '/api/rules/' + ot + '/' + r.id, { expected: c.UpdatedAtUtc, reason: reason }); }); } }));
            // ADMIN-WALK: test this rule on a few people from here, its tag type pre-ticked (Test writes nothing)
            if (admin) acts.appendChild(el('button', { type: 'button', class: 'link', text: 'Test this rule…', onclick: function () { openTestRun(ot, j.tagTypes.filter(function (t) { return t.enabled; }).map(function (t) { return t.name; }), { tagTypes: [c.TagType], staged: !!nStaged }); } }));
            panel.appendChild(acts);
            if (j.queueOn) panel.appendChild(el('div', { class: 'smeta', text: 'Edits wait in the commit queue - nothing changes until a commit.' }));
          }
          panel.appendChild(slot);
        } else panel.appendChild(el('div', { class: 'smeta', text: 'Select a rule to see it, change it, or see its history.' }));
        sideBox.appendChild(panel);
      };

      search.addEventListener('input', function () { S.q = search.value; drawMain(); });
      group.addEventListener('change', function () { S.groupBy = group.value; S.open = {}; store.set('eps.rules.groupBy', group.value); drawMain(); });
      if (S.sel && !rows.some(function (r) { return r.id && S.sel && r.id === S.sel.id; })) S.sel = null;
      if (S.sel) S.sel = rows.filter(function (r) { return r.id === S.sel.id; })[0];
      drawMain(); side(S.sel);
    };
    api('GET', '/api/queue').then(function (q) { build(q.rows); }).catch(function () { build([]); });
  }

  // ---- TAG-TEST: test runs (owner 2026-11-05: "tagging troubeshooting mode must be a button, where i can scope the
  // target group (who) is impacted ... test something in test mode and then move to prod"). WHO / WHAT / HOW -> the
  // engine runs it -> the result per person (the troubleshooting view) -> Go live = ONE Apply on everyone with the rules
  // the test proved. Tagging stays automatic: Go live never changes the schedule or the mode setting.
  var TT_KINDS = [['Objects', 'People I name'], ['Filter', 'A filter (a property like a pattern)'], ['Group', 'Members of a group'], ['OU', 'Users in an OU (AD-synced users)'], ['Saved', 'A saved scope']];
  function openTestRun(ot, tagTypes, preset) {
    preset = preset || {};
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': 'Test run' });
    var close = function () { try { d.close(); } catch (e) { /* closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    var noun = ot === 'User' ? 'users' : 'devices';
    d.appendChild(el('h3', { text: 'Test run - ' + noun }));
    d.appendChild(guideMore('Run the ' + ot.toLowerCase() + ' tagging rules on the ' + noun + ' you pick. Start with Test: it writes nothing and shows per ' + (ot === 'User' ? 'person' : 'device') + ' every tag as it is now and as the rules would set it, and why.',
      'Apply to this scope writes the tags of exactly these ' + noun + '. From a good test you can go live: one run on everyone with the same rules. The scheduled runs go on as they are.'));
    var form = el('div', { class: 'rf-grid' });
    var row = function (label, node) { form.appendChild(el('div', { class: 'rf-l', text: label })); form.appendChild(el('div', { class: 'rf-c' }, node)); return node; };
    var kind = el('select', { 'aria-label': 'Who' }, TT_KINDS.filter(function (k) { return ot === 'User' || k[0] !== 'OU'; }).map(function (k) { return el('option', { value: k[0], text: k[1] }); }));
    kind.value = preset.kind || 'Objects';
    row('Who', kind);
    var whoBox = el('div', { class: 'rf-vals' }); row('', whoBox);
    var list = el('textarea', { rows: 5, style: 'width:100%', 'aria-label': 'The ' + noun, placeholder: ot === 'User' ? 'anna@contoso.com - one per line (UPN, object id or display name)' : 'PC-0042 - one per line (name or object id)' });
    var count = el('span', { class: 'smeta' });
    var prop = el('input', { type: 'text', 'aria-label': 'Property', value: ot === 'User' ? 'userPrincipalName' : 'displayName' });
    var pat = el('input', { type: 'text', 'aria-label': 'Pattern', placeholder: ot === 'User' ? '*@pilot.contoso.com' : 'KIOSK-*' });
    var saved = el('select', { 'aria-label': 'Saved scope' });
    var lines = function () { return list.value.split(/[\n;]/).map(function (x) { return x.trim(); }).filter(function (x) { return x; }); };
    var drawWho = function () {
      clear(whoBox); var k = kind.value;
      if (k === 'Objects' || k === 'Group' || k === 'OU') {
        list.placeholder = k === 'Group' ? 'the group\'s display name - one per line, at most 5 (its direct members)' : k === 'OU' ? 'OU=Pilot,OU=Users,DC=contoso,DC=com - one per line, at most 5' : (ot === 'User' ? 'anna@contoso.com - one per line (UPN, object id or display name)' : 'PC-0042 - one per line (name or object id)');
        whoBox.appendChild(list); whoBox.appendChild(count);
        count.textContent = k === 'Objects' ? fmtNum(lines().length) + ' named' : 'found and counted when the test runs';
        // ADMIN-WALK-2: pick people / groups from the directory instead of typing them (the list stays for a paste)
        var pk = k === 'Group' ? 'group' : (k === 'Objects' && ot === 'User' ? 'user' : null);
        if (pk) {
          var pickHost = el('div', { class: 'cap-pick', hidden: true });
          var pickBtn = el('button', { type: 'button', class: 'secondary', text: pk === 'group' ? 'Pick a group' : 'Pick people' });
          pickBtn.addEventListener('click', function () {
            pickHost.hidden = !pickHost.hidden;
            if (!pickHost.hidden && !pickHost.firstChild) capPicker(pickHost, pk, [], { known: {} }, function (v, name, detail) {
              var u = pk === 'user' ? String([detail, name, v].filter(function (x) { return x && String(x).indexOf('@') > 0; })[0] || name || v) : String(name || v);
              if (lines().indexOf(u) < 0) { list.value = lines().concat([u]).join('\n'); list.dispatchEvent(new Event('input')); }
            }, lines);
          });
          whoBox.appendChild(el('div', { class: 'toolbar' }, pickBtn)); whoBox.appendChild(pickHost);
        }
      } else if (k === 'Filter') { whoBox.appendChild(el('span', null, prop, ' like ', pat)); whoBox.appendChild(el('span', { class: 'smeta', text: 'who matches is counted when the test runs' })); }
      else { whoBox.appendChild(saved); }
    };
    list.addEventListener('input', function () { if (kind.value === 'Objects') count.textContent = fmtNum(lines().length) + ' named'; });
    kind.addEventListener('change', drawWho);
    api('GET', '/api/scopes').then(function (s) { clear(saved); (s.rows || []).filter(function (x) { return x.ObjectType === ot; }).forEach(function (x) { saved.appendChild(el('option', { value: x.Name, text: x.Name + ' (' + x.Kind + ')' })); }); if (!saved.options.length) saved.appendChild(el('option', { value: '', text: '(no saved ' + ot.toLowerCase() + ' scope)' })); }).catch(function () { /* the other kinds still work */ });
    if (preset.values) list.value = preset.values.join('\n');
    drawWho();
    var what = el('div', { class: 'values' });
    var boxes = (tagTypes || []).map(function (n) { var cb = el('input', { type: 'checkbox', value: n }); cb.checked = (preset.tagTypes || []).indexOf(n) >= 0; what.appendChild(el('label', { class: 'rf-check' }, cb, ' ' + n)); return cb; });
    row('Tag types', el('div', null, what, el('div', { class: 'smeta', text: 'None ticked = all tag types. Go live needs a test of all of them.' })));
    // ADMIN-WALK: test the STAGED rules (the commit queue's waiting changes, in memory) before they are committed - a test only
    var rsC = el('input', { type: 'radio', name: 'ttrules', value: 'committed' }), rsS = el('input', { type: 'radio', name: 'ttrules', value: 'staged' });
    (preset.staged ? rsS : rsC).checked = true;
    var stagedNote = el('span', { class: 'smeta' });
    row('Which rules', el('div', null, el('label', { class: 'rf-check' }, rsC, ' The rules as they are now'), ' ', el('label', { class: 'rf-check' }, rsS, ' With the changes waiting in the commit queue (not committed yet)'), el('div', null, stagedNote)));
    api('GET', '/api/queue').then(function (q) { var n = (q.rows || []).filter(function (r) { return r.Status === 'Pending' && r.ObjectType === ot; }).length; stagedNote.textContent = n ? fmtNum(n) + ' ' + ot.toLowerCase() + ' change(s) wait in the commit queue.' : 'No ' + ot.toLowerCase() + ' change waits in the commit queue.'; if (!n) { rsS.disabled = true; rsC.checked = true; }
      // ADMIN-WALK-2 N1: with changes waiting, a test without a preset tests THEM (the admin just staged a change)
      else if (preset.staged === undefined) { rsS.checked = true; }
      syncHow(); }).catch(function () { /* the choice still works */ });
    var howT = el('input', { type: 'radio', name: 'tthow', value: 'Test', checked: true }), howA = el('input', { type: 'radio', name: 'tthow', value: 'Apply' });
    var syncHow = function () { if (rsS.checked) { howT.checked = true; howA.disabled = true; } else howA.disabled = false; };
    rsC.addEventListener('change', syncHow); rsS.addEventListener('change', syncHow);
    row('How', el('div', null, el('label', { class: 'rf-check' }, howT, ' Test - writes nothing'), ' ', el('label', { class: 'rf-check' }, howA, ' Apply to these ' + noun + ' only - writes their tags (not with the waiting changes: commit them first)')));
    syncHow();
    var reason = el('input', { type: 'text', style: 'width:100%', placeholder: 'Reason (needed for Apply) - e.g. the new Finance rules on the pilot' });
    row('Reason', reason);
    d.appendChild(form);
    var go = el('button', { type: 'button', text: 'Start the test run' });
    go.addEventListener('click', function () {
      var k = kind.value, who;
      if (k === 'Objects' || k === 'Group' || k === 'OU') { if (!lines().length) { list.focus(); return; } who = { kind: k, values: lines() }; }
      else if (k === 'Filter') { if (!pat.value.trim()) { pat.focus(); return; } who = { kind: 'Filter', property: prop.value.trim(), pattern: pat.value.trim() }; }
      else { if (!saved.value) return; who = { kind: 'Saved', name: saved.value }; }
      var how = howA.checked ? 'Apply' : 'Test';
      if (how === 'Apply' && !reason.value.trim()) { reason.focus(); notice('Apply to these ' + noun + ' writes their tags: give a reason.', 'warn'); return; }
      go.disabled = true; close();
      api('POST', '/api/tagging/' + ot + '/testrun', { who: who, tagTypes: boxes.filter(function (b) { return b.checked; }).map(function (b) { return b.value; }), how: how, staged: rsS.checked, reason: reason.value.trim() })
        .then(function (r) { location.hash = '#tagtest/' + ot; afterAction(r, (how === 'Test' ? 'Test run on ' : 'Apply to ') + r.who); })
        .catch(function (e) { notice(friendlyError(e), 'warn'); });
    });
    d.appendChild(el('div', { class: 'toolbar' }, go, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close })));
    document.body.appendChild(d); d.showModal();
  }
  var TT_STATUS = { Planned: 'would change', Applied: 'written', Failed: 'failed', Queued: 'queued for the hybrid worker', Skipped: 'skipped', 'Already so': '✔ correct in Entra' };
  function ttPerson(runId, p) {
    // one person: the whole decision - every rule top down, each condition's real value against its target
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': p.name });
    var close = function () { try { d.close(); } catch (e) { /* closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    var body = el('div', null, el('p', { class: 'smeta', text: 'Reading ...' }));
    d.appendChild(el('h3', { text: p.name + (p.synced ? ' (AD-synced)' : '') })); d.appendChild(body);
    d.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close })));
    document.body.appendChild(d); d.showModal();
    api('GET', '/api/tagging/testruns/' + encodeURIComponent(runId) + '/people/' + encodeURIComponent(p.objectId)).then(function (x) {
      clear(body);
      if (x.note) body.appendChild(el('div', { class: 'guide', text: x.note }));
      if (x.decisions && x.decisions.length) {
        body.appendChild(el('h4', { text: 'The tag per tag type' }));
        body.appendChild(table(x.decisions.map(function (dd) { return { TagType: dd.TagType, Now: textOf(dd.Current), Wanted: textOf(dd.Wanted), Action: dd.Action === 'Change' ? 'would change' : dd.Action === 'Skipped' ? 'skipped: ' + textOf(dd.Why) : '✔ correct in Entra', By: dd.Persona ? 'rule for ' + dd.Persona : textOf(dd.Reason) }; }),
          [{ key: 'TagType', label: 'Tag type' }, { key: 'Now', label: 'Now' }, { key: 'Wanted', label: 'The rules want' }, { key: 'Action', label: '', type: 'cat' }, { key: 'By', label: 'Decided by', wrap: true }], { sort: null }));
      }
      if (x.rules && x.rules.length) {
        body.appendChild(el('h4', { text: 'Every rule, top down' }));
        x.rules.forEach(function (rr) {
          var head = '#' + rr.RuleId + ' ' + textOf(rr.Persona) + ' / ' + rr.TagType + ': ' + ({ Matched: 'MATCHED', NotMatched: 'no match', Skipped: 'skipped', NotNeeded: 'not needed' }[rr.Result] || rr.Result) + (rr.Reason ? ' - ' + rr.Reason : '');
          var box = el('div', { class: 'rule' + (rr.Result === 'Matched' ? '' : ' off') }, el('strong', { text: head }));
          (rr.Conditions || []).forEach(function (k) { box.appendChild(el('div', { class: 'smeta' }, el('span', { class: k.Met ? 'c-good' : 'c-danger', text: k.Met ? 'yes ' : 'NO ' }), el('code', { text: k.ConditionType }), ' wants ' + textOf(k.Target) + ' - ' + (k.Unavailable ? 'not available: ' + k.Unavailable : 'is ' + (textOf(k.Actual) || '(empty)')))); });
          body.appendChild(box);
        });
      }
      if (x.changes && x.changes.length) {
        body.appendChild(el('h4', { text: 'Its changes in this run' }));
        body.appendChild(table(x.changes, [{ key: 'TagType', label: 'Tag type' }, { key: 'OldValue', label: 'Now' }, { key: 'NewValue', label: 'New' }, { key: 'Status', label: 'Status', type: 'cat' }, { key: 'Error', label: 'Error', wrap: true }], { sort: null }));
      }
    }).catch(function (e) { clear(body).appendChild(el('p', { class: 'c-danger', text: e.message })); });
  }
  // RULES-MATCHED (owner 2026-11-03: "what is this matched. maybe give more context here which users are in scope like a
  // list" / "i like the matched" / "but a button with more context"): who ONE rule decided in a run - each object with the
  // value the rule set and the value it had, its full decision when a test run traced it, else "Test this one"; and when
  // the rule decided nobody, why (off, never wins, changed after the run, no object met all its conditions) with the
  // closest misses of the newest test run and a shortcut to test the rule's tag type
  function openRuleMatched(ot, rule, tagTypes) {
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': 'Who rule ' + rule.id + ' decided' });
    var close = function () { try { d.close(); } catch (e) { /* closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    var noun = ot === 'User' ? 'user' : 'device';
    var st = { runId: '', q: '', page: 1 };
    var body = el('div', null, el('p', { class: 'smeta', text: 'Reading ...' }));
    d.appendChild(el('h3', { text: 'Rule ' + (rule.pos ? '#' + rule.pos + ' ' : '') + '(id ' + rule.id + ') - ' + rule.tagType + ' = ' + textOf(rule.value) }));
    d.appendChild(body);
    d.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close })));
    document.body.appendChild(d); d.showModal();
    var testThese = function (names, types) { close(); openTestRun(ot, tagTypes, { kind: 'Objects', values: names, tagTypes: types || [rule.tagType] }); };
    var load = function () {
      return api('GET', '/api/rules/' + ot + '/' + encodeURIComponent(rule.id) + '/matched?' + qs({ runId: st.runId, q: st.q, page: st.page })).then(function (x) {
        clear(body);
        var run = x.run;
        // which run: the newest on everyone by default; any run that kept a list can be picked
        var runSel = el('select', { 'aria-label': 'Run' }, (x.runs || []).map(function (r) {
          return el('option', { value: r.runId, text: (r.test ? 'Test run' : r.everyone ? 'Run on everyone' : 'Scoped run') + ' (' + r.mode + ', ' + r.status + ') ' + fmtTime(r.startedAtUtc) }); }));
        if (run) runSel.value = run.runId;
        runSel.addEventListener('change', function () { st.runId = runSel.value; st.page = 1; load(); });
        body.appendChild(el('div', { class: 'guide', text: run
          ? 'Matched = the ' + noun + 's this rule DECIDED in the ' + (run.test ? 'test run' : run.everyone ? 'last run on everyone' : 'scoped run') + ' of ' + fmtTime(run.startedAtUtc) + ' (' + run.mode + '): its conditions all met, and it set (or confirmed) ' + rule.tagType + '. A ' + noun + ' an earlier rule already decided for this tag type is not counted here.'
          : 'No run on everyone has finished yet, so nothing is counted. The next scheduled run counts it, or start a Test run on a few ' + noun + 's.' }));
        if ((x.runs || []).length) body.appendChild(el('div', { class: 'toolbar' }, el('span', { text: 'Run: ' }), runSel));
        if (x.why && x.why.length && (!x.total || x.why.length)) {
          var box = el('div', { class: x.total ? 'bar bar-info' : 'bar bar-warn' });
          box.appendChild(el('strong', { text: x.total ? 'Note' : 'Why nobody' }));
          var ul = el('ul'); x.why.forEach(function (w) { ul.appendChild(el('li', { text: w })); }); box.appendChild(ul);
          body.appendChild(box);
        }
        if (!x.total) {
          if (x.misses && x.misses.length) {
            body.appendChild(el('h4', { text: 'Closest misses - from the test run of ' + fmtTime(x.missRun.startedAtUtc) }));
            body.appendChild(table(x.misses, [
              { key: 'name', label: noun === 'user' ? 'User' : 'Device', render: function (r) { return el('button', { type: 'button', class: 'link', text: r.name, onclick: function () { ttPerson(x.missRun.runId, { objectId: r.objectId, name: r.name }); } }); } },
              { key: 'met', label: 'Conditions met', render: function (r) { return r.met + ' of ' + r.of; } },
              { key: 'failed', label: 'Not met', wrap: true, render: function (r) { return (r.failed || []).join('; '); } }], { sort: null }));
          }
          if (isRole('Admin')) body.appendChild(el('div', { class: 'toolbar' },
            el('button', { type: 'button', text: 'Test run on ' + rule.tagType, onclick: function () { close(); openTestRun(ot, tagTypes, { tagTypes: [rule.tagType] }); } }),
            el('span', { class: 'smeta', text: 'Pick a few ' + noun + 's you expect this rule to hit: the test run shows per ' + noun + ' every condition\'s real value against its target.' })));
          return;
        }
        var shown = fmtNum(x.total) + ' decided' + (x.capped ? ' - the list keeps the first ' + fmtNum(x.hitMax) : '');
        if (!x.kept) { body.appendChild(el('div', { class: 'bar bar-info', text: shown + '. That run did not keep the list (a run before this version, or an older one) - the next run keeps it.' })); return; }
        var search = el('input', { type: 'search', placeholder: 'Search a name or value', value: st.q, 'aria-label': 'Search' });
        var go = function () { st.q = search.value.trim(); st.page = 1; load(); };
        search.addEventListener('keydown', function (e) { if (e.key === 'Enter') go(); });
        body.appendChild(el('div', { class: 'toolbar' }, search, el('button', { type: 'button', class: 'secondary', text: 'Search', onclick: go }),
          el('span', { class: 'count', text: shown + (st.q ? ' - ' + fmtNum(x.stored) + ' found' : '') }),
          el('a', { href: '/api/rules/' + ot + '/' + encodeURIComponent(rule.id) + '/matched?' + qs({ runId: run.runId, q: st.q, format: 'csv' }), text: 'Export CSV' }),
          isRole('Admin') && x.rows.length ? el('button', { type: 'button', class: 'secondary', text: 'Test run on this page', title: 'A test run (writes nothing) on the ' + noun + 's shown, for ' + rule.tagType, onclick: function () { testThese(x.rows.map(function (r) { return r.name || r.objectId; })); } }) : null));
        body.appendChild(table(x.rows, [
          { key: 'name', label: noun === 'user' ? 'User' : 'Device', render: function (r) {
            if (r.traced) return el('button', { type: 'button', class: 'link', text: r.name || r.objectId, title: 'Its whole decision in that test run', onclick: function () { ttPerson(run.runId, { objectId: r.objectId, name: r.name }); } });
            return el('span', null, r.name || r.objectId, isRole('Admin') ? el('button', { type: 'button', class: 'link', text: 'Why? (test)', title: 'A test run on this ' + noun + ' (writes nothing) shows every rule and condition for it', onclick: function () { testThese([r.name || r.objectId], []); } }) : null); } },
          { key: 'tagType', label: 'Tag type', type: 'cat' },
          { key: 'value', label: 'The rule set', render: function (r) { return el('code', { text: r.value || '(empty)' }); } },
          { key: 'current', label: 'It had', render: function (r) { return el('code', { text: r.current || '(empty)' }); } },
          // 2.1.90 (owner 2026-12-05 "what does already so mean" / "maybe show as validated mark"): a check mark and what it means
          { key: 'changed', label: 'Result', type: 'cat', render: function (r) { return r.changed ? el('span', { class: 'c-warning', text: run.mode === 'Apply' ? 'changed - written to Entra' : 'would change' }) : el('span', { class: 'c-good', title: 'Entra already had this value when the run read it - nothing to write', text: '✔ correct in Entra' }); } }],
          { sort: null, empty: 'No ' + noun + ' matches the search.' }));
        var pages = Math.max(1, Math.ceil(x.stored / x.pageSize));
        if (pages > 1) body.appendChild(el('div', { class: 'pager' },
          el('button', { type: 'button', class: 'secondary', text: 'Previous', disabled: st.page <= 1, onclick: function () { st.page--; load(); } }),
          el('span', { text: 'Page ' + st.page + ' of ' + pages }),
          el('button', { type: 'button', class: 'secondary', text: 'Next', disabled: st.page >= pages, onclick: function () { st.page++; load(); } })));
      }).catch(function (e) { clear(body).appendChild(el('p', { class: 'c-danger', text: 'Could not read: ' + e.message })); });
    };
    load();
  }
  function drawTagTests(p, arg) {
    var m = /^run\/(.+)$/.exec(arg || '');
    if (m) return drawTagTestRun(p, m[1]);
    var ot = /^Device/.test(arg || '') ? 'Device' : 'User';
    // #tagtest/<User|Device>/staged (the commit queue's "Test these staged changes"): opens the dialog on the staged rules
    // ADMIN-WALK-2 N2: opened ONCE - the hash is replaced at once (no hashchange), so a redraw never opens it again
    if (/\/staged$/.test(arg || '') && history.replaceState) history.replaceState(null, '', '#tagtest/' + ot);
    if (/\/staged$/.test(arg || '') && isRole('Admin')) api('GET', '/api/rules?' + qs({ objectType: ot })).then(function (r) { openTestRun(ot, r.tagTypes.filter(function (t) { return t.enabled; }).map(function (t) { return t.name; }), { staged: true }); }).catch(function () { /* the page still shows */ });
    return api('GET', '/api/tagging/' + ot + '/testruns').then(function (j) {
      p.appendChild(el('div', { class: 'toolbar rx-bar' },
        el('span', { class: 'rx-seg' }, el('a', { href: '#tagtest/User', class: ot === 'User' ? 'on' : null, text: 'User tagging' }), el('a', { href: '#tagtest/Device', class: ot === 'Device' ? 'on' : null, text: 'Device tagging' })),
        isRole('Admin') ? el('button', { type: 'button', text: 'New test run', onclick: function () { api('GET', '/api/rules?' + qs({ objectType: ot })).then(function (r) { openTestRun(ot, r.tagTypes.filter(function (t) { return t.enabled; }).map(function (t) { return t.name; })); }); } }) : null,
        el('a', { href: '#rules/' + ot, text: 'The rules' })));
      p.appendChild(el('div', { class: 'guide', text: 'A test run tries the rules on the people you pick: Test writes nothing, Apply writes only their tags. Open one to see per person every tag and why. From a finished test of all tag types, Go live runs the same rules once on everyone. The scheduled tagging runs go on as they are.' }));
      if (!j.featureEnabled) p.appendChild(el('div', { class: 'bar bar-warn', text: (ot === 'User' ? 'User' : 'Device') + ' tagging is switched off (Settings): a test run is refused.' }));
      if (j.waiting.length) {
        p.appendChild(el('h3', { text: 'Waiting to start (within 5 minutes)' }));
        p.appendChild(table(j.waiting, [{ key: 'kind', label: 'What', type: 'cat' }, { key: 'who', label: 'Who', wrap: true }, { key: 'status', label: 'Status', type: 'cat' }, { key: 'requestedBy', label: 'By' }, { key: 'requestedAtUtc', label: 'Asked', type: 'date' }], { sort: null }));
      }
      p.appendChild(el('h3', { text: 'Test runs and go lives' }));
      p.appendChild(table(j.rows, [
        { key: 'startedAtUtc', label: 'Started', type: 'date', render: function (r) { return el('a', { href: '#tagtest/run/' + r.runId }, timeEl(r.startedAtUtc)); } },
        { key: 'kind', label: 'What', type: 'cat' }, { key: 'who', label: 'Who', wrap: true }, { key: 'status', label: 'Status', type: 'cat', cls: stCell('status'), render: stateCol('status') },
        { key: 'objects', label: 'In scope', type: 'num' }, { key: 'planned', label: 'Changes', type: 'num' }, { key: 'applied', label: 'Written', type: 'num' }, { key: 'failed', label: 'Failed', type: 'num' },
        { key: 'rulesSame', label: 'Rules', type: 'cat', render: function (r) { return el('span', { class: r.rulesSame ? 'c-good' : null, text: r.rulesSame ? 'as now' : 'changed since' }); } }],
        { sort: 'startedAtUtc', dir: -1, empty: 'No test run yet - start one from the rules (Test run).' }));
    });
  }
  function drawTagTestRun(p, runId) {
    var page = 1, q = '';
    var host = el('div'); p.appendChild(host);
    var load = function () {
      return api('GET', '/api/tagging/testruns/' + encodeURIComponent(runId) + '?' + qs({ page: page, q: q })).then(function (j) {
        clear(host);
        var r = j.run, ot = r.objectType;
        host.appendChild(el('p', null, el('a', { href: '#tagtest/' + ot, text: 'Test runs' }), ' > ' + j.kind));
        host.appendChild(el('h2', { text: j.kind + ' - ' + j.who + ' - ' + r.status }));
        host.appendChild(el('p', null, 'Started ', timeEl(r.startedAtUtc), r.endedAtUtc ? ', ended ' : '', r.endedAtUtc ? timeEl(r.endedAtUtc) : null, '. ', el('a', { href: '#run/' + r.runId, text: 'Its log' }),
          j.goLiveOf ? el('span', null, ' - the go live of ', el('a', { href: '#tagtest/run/' + j.goLiveOf, text: 'this test run' })) : null));
        if (r.heldReason) host.appendChild(el('div', { class: 'bar bar-warn', text: (r.status === 'Held' ? 'HELD: ' : r.status === 'Cancelled' && !/^cancelled\b/i.test(r.heldReason) ? 'Cancelled: ' : '') + r.heldReason }));
        // ADMIN-WALK: which rules this test ran on - as committed, or with the commit queue's waiting changes
        if (j.ruleSet === 'staged') {
          var sg = j.staged || {};
          host.appendChild(el('div', { class: 'bar bar-info' }, el('strong', { text: 'Tested the STAGED rules' }), ': the rules with ' + fmtNum((sg.applied || []).length) + ' of ' + fmtNum(sg.waiting || 0) + ' change(s) waiting in the commit queue, applied in memory - nothing was committed. ',
            (sg.skipped || []).length ? el('span', { class: 'c-warning', text: 'Left out (a commit would refuse them): ' + sg.skipped.map(function (x) { return '#' + x.id + ' ' + x.why; }).join('; ') + '. ' }) : null,
            // ADMIN-WALK-3 M2: a commit already starts one run on everyone in the job's own mode - say so, so Go live is not
            // taken for the step that makes it live (it is for a job left in Preview)
            j.rulesSame ? 'These are now the committed rules.' : el('span', null, 'Commit them in the ', el('a', { href: '#queue', text: 'commit queue' }), ' - the commit itself starts one run on everyone in the job\'s mode (in Apply that run IS going live). Go live is only needed when the job is in Preview.'),
            el('span', { class: 'smeta', text: ' Rule set ' + textOf(j.ruleSetHash).substring(0, 12) })));
        } else host.appendChild(el('div', { class: 'smeta', text: 'Tested the rules as committed (rule set ' + textOf(j.ruleSetHash).substring(0, 12) + ').' }));
        var c = j.counts;
        host.appendChild(el('div', { class: 'cards' }, card(c.objects, 'in scope'), card(c.changes, r.mode === 'Apply' ? 'changes' : 'would change'), card(c.objectsChanged, 'of them changed'), card(c.unchanged, 'tags already right'), card(c.overwrites, 'overwrite a value'), card(c.applied, 'written'), card(c.failed, 'failed', c.failed > 0)));
        // the next step: Go live (SuperAdmin), or why not; repeat the test, or apply it to the same people
        var acts = el('div', { class: 'toolbar' });
        if (j.kind !== 'Go live') {
          if (isRole('SuperAdmin')) acts.appendChild(el('button', { type: 'button', text: 'Go live - run these rules on everyone', disabled: !j.canGoLive, title: j.canGoLive ? null : j.goLiveWhy, onclick: function () {
            withReason('Go live: ' + (ot === 'User' ? 'user' : 'device') + ' tagging on everyone', 'ONE Apply run on everyone with exactly the rules this test proved, within 5 minutes. It writes tags. The mass-change guard holds it if it changes too much. The scheduled runs go on as they are.', function (reason) { return api('POST', '/api/tagging/testruns/' + encodeURIComponent(runId) + '/golive', { reason: reason }); });
          } }));
          if (isRole('Admin')) {
            acts.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Test again', onclick: function () { withReason('Test again on the same people', 'A new test run: nothing is written.', function (reason) { return api('POST', '/api/tagging/' + ot + '/testrun', { fromRun: runId, how: 'Test', reason: reason }); }, { readOnly: true }); } }));
            if (r.mode !== 'Apply' && j.ruleSet !== 'staged') acts.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Apply to these people', disabled: !j.rulesSame, title: j.rulesSame ? null : 'the rules changed since this test - test again first', onclick: function () { withReason('Apply to the people of this test run', 'Writes the tags of exactly the people this test ran on, with the rules it tested.', function (reason) { return api('POST', '/api/tagging/' + ot + '/testrun', { fromRun: runId, how: 'Apply', reason: reason }); }); } }));
          }
          if (!j.canGoLive && j.goLiveWhy) acts.appendChild(el('span', { class: 'smeta', text: 'Go live: ' + j.goLiveWhy }));
        }
        host.appendChild(acts);
        if (j.unavailable.length) host.appendChild(el('div', { class: 'bar bar-warn', text: 'Not available in this run (those conditions could not be checked): ' + j.unavailable.map(function (u) { return u.what + ' (' + fmtNum(u.checks) + ')'; }).join('; ') }));
        host.appendChild(el('h3', { text: 'Per tag value' }));
        host.appendChild(table(j.byValue, [{ key: 'tagType', label: 'Tag type', type: 'cat' }, { key: 'value', label: 'Value' }, { key: 'changes', label: 'Changes', type: 'num' }], { sort: 'changes', dir: -1, empty: 'No change.' }));
        host.appendChild(el('h3', { text: 'Per rule' }));
        host.appendChild(table(j.byRule, [{ key: 'rule', label: 'Rule', wrap: true }, { key: 'changes', label: 'Changes', type: 'num' }, { key: 'decided', label: 'Decided (changed or already right)', type: 'num' }], { sort: null, empty: 'No rule decided anything.' }));
        host.appendChild(el('h3', { text: 'Per ' + (ot === 'User' ? 'person' : 'device') + ' (' + fmtNum(j.total) + ')' }));
        host.appendChild(el('p', { class: 'smeta', text: 'Every tag: now -> what the rules want, and the rule that decided it. The first ' + fmtNum(j.tracedMax || 200) + ' of a test run show every tag type (also the ones already right); the others their changes. Open one for the full decision.' }));
        var sb = el('input', { type: 'search', placeholder: 'name contains ...', 'aria-label': 'Search people' }); sb.value = q;
        sb.addEventListener('change', function () { q = sb.value.trim(); page = 1; load(); });
        host.appendChild(el('div', { class: 'toolbar' }, sb, el('span', { class: 'count', text: 'page ' + page + ' of ' + Math.max(1, Math.ceil(j.total / j.pageSize)) }),
          el('button', { type: 'button', class: 'secondary', text: 'Previous', disabled: page <= 1, onclick: function () { page--; load(); } }),
          el('button', { type: 'button', class: 'secondary', text: 'Next', disabled: page * j.pageSize >= j.total, onclick: function () { page++; load(); } })));
        var list = el('div', { class: 'rules' });
        j.people.forEach(function (pp) {
          var box = el('div', { class: 'rule' });
          box.appendChild(el('div', { class: 'rhead' }, el('button', { type: 'button', class: 'link', text: pp.name || pp.objectId, onclick: function () { ttPerson(runId, pp); } }), pp.synced ? el('span', { class: 'badge', text: 'AD-synced' }) : null, pp.traced ? null : el('span', { class: 'smeta', text: 'changes only' })));
          var ul = el('ul', { class: 'rx-dec' });
          pp.tags.forEach(function (t) { ul.appendChild(el('li', null, el('strong', { text: t.tagType + ': ' }), el('code', { text: t.now || '(empty)' }), ' -> ', el('code', { text: t.next || '(empty)' }), ' - ' + (TT_STATUS[t.status] || t.status) + (t.persona ? ' (rule for ' + t.persona + ')' : t.reason && t.reason !== 'Rule' ? ' (' + t.reason + ')' : '') + (t.error ? ': ' + t.error : ''))); });
          box.appendChild(ul); list.appendChild(box);
        });
        if (!j.people.length) list.appendChild(el('div', { class: 'empty', text: q ? 'Nobody matches.' : 'Nobody in this run - the scope found no one, or nothing would change.' }));
        host.appendChild(list);
      }).catch(function (e) { clear(host).appendChild(el('p', { class: 'c-danger', text: 'Could not load: ' + e.message })); });
    };
    return load();
  }

  // ---- tag types and their values (DESIGN §5.6a) -------------------------------------------------------------------
  // the tag types as last read (the Tag types page, Get Started) - the attribute list says which attribute is in use
  var TT_ALL = [];
  function tagTypeEditor(t, onDone) {
    var isNew = !t.Name;
    var box = el('div', { class: 'editor' }, el('h3', { text: isNew ? 'New tag type' : 'Edit ' + t.ObjectType.toLowerCase() + ' tag type ' + t.Name }));
    var ot = el('select', { 'aria-label': 'Object', disabled: !isNew }, el('option', { value: 'User', text: 'users' }), el('option', { value: 'Device', text: 'devices' })); ot.value = t.ObjectType || 'User';
    var name = el('input', { type: 'text', 'aria-label': 'Name', placeholder: 'e.g. Department', maxlength: 60, disabled: !isNew }); name.value = textOf(t.Name);
    // WIZARD-1 PICK (2.1.89): extensionAttribute1..15, each said with the tag type that holds it (Active / Off) or "free"
    var attr = el('select', { 'aria-label': 'Attribute' });
    var attrFill = function () {
      var keep = attr.value || t.Attribute || '';
      clear(attr);
      for (var i = 1; i <= 15; i++) {
        var a = 'extensionAttribute' + i;
        var u = TT_ALL.filter(function (x) { return x.ObjectType === ot.value && textOf(x.Attribute).toLowerCase() === a.toLowerCase() && x.Name !== t.Name; })[0];
        attr.appendChild(el('option', { value: a, text: a + (u ? ' - used by ' + u.Name + (u.Enabled ? ' (Active)' : ' (Off)') : ' - free') }));
      }
      attr.value = keep || 'extensionAttribute10';
    };
    attrFill(); ot.addEventListener('change', attrFill);
    var mode = el('select', { 'aria-label': 'Value mode' }, ['First', 'Last', 'Multiple'].map(function (m) { return el('option', { value: m, text: m + ' - ' + valueModeText(m) }); })); mode.value = t.ValueMode || 'First';
    var multi = el('input', { type: 'checkbox' }); multi.checked = !!t.AllowMultiple;
    var en = el('input', { type: 'checkbox' }); en.checked = t.Enabled !== false;
    var desc = el('input', { type: 'text', 'aria-label': 'Description', maxlength: 1000 }); desc.value = textOf(t.Description);
    var fa = el('input', { type: 'text', 'aria-label': 'Fallback AD', maxlength: 1024 }); fa.value = textOf(t.FallbackAD);
    var fc = el('input', { type: 'text', 'aria-label': 'Fallback cloud', maxlength: 1024 }); fc.value = textOf(t.FallbackCloud);
    box.appendChild(el('div', { class: 'form' }, el('label', null, 'For ', ot), el('label', null, 'Name ', name), el('label', null, 'Attribute ', attr), el('label', null, 'Value mode ', mode),
      el('label', null, multi, ' allow several values'), el('label', null, en, ' enabled'), el('label', { class: 'wide' }, 'Description ', desc),
      el('label', null, 'Fallback (AD-synced) ', fa), el('label', null, 'Fallback (cloud) ', fc)));
    box.appendChild(el('div', { class: 'smeta', text: 'The fallback is what an object gets when no rule matches. First: the first matching rule wins; Last: the last; Multiple: every match is kept (only with "allow several values" - Conditional Access reads single values).' }));
    var errs = el('div', { class: 'errors', hidden: true }); box.appendChild(errs);
    box.appendChild(el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: onDone }), el('button', { type: 'button', text: 'Save', onclick: function () {
      var off = !isNew && t.Enabled && !en.checked;
      withReason(isNew ? 'Create tag type ' + name.value : 'Save tag type ' + t.Name, off ? 'Switched off, no rule sets this tag any more and the tamper monitor stops watching its attribute. Rules of it cannot be saved while it is off.' : 'The next run uses it.', function (reason) {
        return api('PUT', '/api/tagtypes/' + ot.value + '/' + encodeURIComponent(name.value.trim()), { attribute: attr.value, valueMode: mode.value, allowMultiple: multi.checked, enabled: en.checked, description: desc.value, fallbackAD: fa.value, fallbackCloud: fc.value, expected: isNew ? null : t.UpdatedAtUtc, reason: reason })
          .catch(function (e) { errs.hidden = false; errs.textContent = 'Not saved: ' + plainRefusal(e.message); throw e; });
      });
    } })));
    return box;
  }
  // TAGTYPES-PAGE-1 (owner 2026-12-04: "this is confusing and initially must be structured in user vs. device. make real
  // buttons - it is also very hard to see which exte attri - too cramped to much info, hide some under more info"; and
  // "it should be clear which extensions are active and which are off"): per object type an overview of
  // extensionAttribute1..15 (which tag type, Active / Off, or free), then one card per tag type - its name, an Active / Off
  // badge, the extension attribute as a badge, the value mode in words, its rules; Edit / Add value / Switch on-off /
  // Delete as real buttons; the values and the fallbacks under "More info (N values)". A tag type that copies a property
  // when no rule matches (FallbackFromProperty, e.g. Company copies companyName) says so instead of "Fallback: -".
  function tagTypeFallbackText(t) {
    if (textOf(t.FallbackFromProperty)) return 'copies ' + textOf(t.FallbackFromProperty) + ' when no rule matches';
    var ad = textOf(t.FallbackAD), cl = textOf(t.FallbackCloud);
    if (!ad && !cl) return 'when no rule matches, nothing is written';
    if (t.ObjectType !== 'User') return 'when no rule matches: ' + (ad || cl);
    return 'when no rule matches: AD-synced users get ' + (ad || 'no value') + ', cloud users ' + (cl || 'no value');
  }
  // review B: "free" = the attributes no tag type uses (distinct extensionAttribute1..15 in use), never 15 minus the types
  function tagAttrsUsed(list) {
    var seen = {};
    list.forEach(function (t) { var a = textOf(t.Attribute).toLowerCase(), m = /^extensionattribute([1-9]|1[0-5])$/.exec(a); if (m) seen[a] = 1; });
    return Object.keys(seen).length;
  }
  // the 15 extension attributes of one object type: which tag type holds each, Active or Off, or free
  function tagAttrOverview(list) {
    var row = el('div', { class: 'tt-attrs', role: 'list' });
    for (var i = 1; i <= 15; i++) {
      var a = 'extensionAttribute' + i;
      var t = list.filter(function (x) { return textOf(x.Attribute).toLowerCase() === a.toLowerCase(); })[0];
      var st = !t ? 'free' : t.Enabled ? 'Active' : 'Off';
      row.appendChild(el('span', { class: 'tt-slot tt-slot-' + st.toLowerCase(), role: 'listitem', title: a + ': ' + (t ? t.Name + ' (' + st + ')' : 'free - no tag type writes it') },
        el('span', { class: 'tt-slot-n', text: String(i) }), el('span', { class: 'tt-slot-t', text: t ? t.Name : 'free' }), t ? el('span', { class: 'tt-slot-s', text: st }) : null));
    }
    return row;
  }
  function drawTagTypes(p, rows) {
    var admin = isRole('Admin'), panel = el('div');
    TT_ALL = rows || [];
    if (admin) p.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', text: 'New tag type', onclick: function () { clear(panel).appendChild(tagTypeEditor({}, function () { clear(panel); })); } })));
    p.appendChild(panel);
    [['User', 'User tag types'], ['Device', 'Device tag types']].forEach(function (sec) {
      var list = rows.filter(function (t) { return t.ObjectType === sec[0]; });
      p.appendChild(el('h3', { class: 'tt-section', text: sec[1] + ' (' + fmtNum(list.length) + ')' }));
      p.appendChild(el('div', { class: 'smeta', text: 'Extension attributes of ' + sec[0].toLowerCase() + 's: ' + fmtNum(list.filter(function (t) { return t.Enabled; }).length) + ' active, ' + fmtNum(list.filter(function (t) { return !t.Enabled; }).length) + ' off, ' + fmtNum(15 - tagAttrsUsed(list)) + ' free.' }));
      p.appendChild(tagAttrOverview(list));
      if (!list.length) { p.appendChild(el('div', { class: 'empty', text: 'No ' + sec[0].toLowerCase() + ' tag type yet.' })); return; }
      var grid = el('div', { class: 'tt-cards' });
      list.forEach(function (t) { grid.appendChild(tagTypeCard(t, admin)); });
      p.appendChild(grid);
    });
  }
  function tagTypeCard(t, admin) {
    var slot = el('div');
    var vals = el('div', { class: 'values' });
    (t.Values || []).forEach(function (v) {
      // ADMIN-WALK: who uses a value is shown on it; Remove only where no rule sets it, and it always asks
      var used = v.UsedByRules || [];
      // ADMIN-WALK-2 N5: the tag type's fallback values are what most objects carry - in use, never removable here
      var lc = function (x) { return textOf(x).toLowerCase(); };
      var fbk = [lc(t.FallbackAD) === lc(v.Value) ? 'AD-synced' : null, lc(t.FallbackCloud) === lc(v.Value) ? 'cloud' : null].filter(Boolean);
      var ruleLinks = used.slice(0, 5).map(function (id) { return el('a', { href: '#rules/' + t.ObjectType + '/' + id, text: '#' + id }); });
      vals.appendChild(el('span', { class: 'val' }, el('span', { text: v.Value + (v.IsPattern ? ' (pattern)' : '') }), v.Description ? el('span', { class: 'skey', text: ' ' + v.Description }) : null,
        fbk.length ? el('span', { class: 'skey', text: ' · the ' + fbk.join(' and ') + ' fallback' }) : null,
        used.length ? el('span', { class: 'skey' }, ' · set by rule ', ruleLinks.reduce(function (a, x, i) { if (i) a.push(', '); a.push(x); return a; }, []), used.length > 5 ? ' +' + (used.length - 5) : '')
          : (fbk.length ? null : el('span', { class: 'skey', text: ' · no rule sets it' })),
        admin && !used.length && !fbk.length ? el('button', { type: 'button', class: 'link', text: 'Remove', onclick: function () { withReason('Remove the value ' + v.Value + ' from ' + t.Name, 'No rule sets it. Objects that carry it keep it until a rule or the fallback changes it. Look at the dynamic groups and Conditional Access policies that read the value before you remove it.', function (reason) { return api('DELETE', '/api/tagtypes/' + t.ObjectType + '/' + encodeURIComponent(t.Name) + '/values', { value: v.Value, reason: reason }); }); } }) : null));
    });
    if (!(t.Values || []).length) vals.appendChild(el('span', { class: 'skey', text: 'no list: any value (free text)' }));
    var acts = el('div', { class: 'sacts' });
    if (admin) {
      acts.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Edit', onclick: function () { clear(slot).appendChild(tagTypeEditor(t, function () { clear(slot); })); } }));
      // 2.1.90 UX-C (owner 2026-12-05 "where ae the menu item to manage the tag values"): "Add value" is at the END of the
      // open values list - where a person looks for a missing value - not among the card's buttons
      vals.appendChild(el('button', { type: 'button', class: 'secondary tt-addval', text: 'Add value', onclick: function () {
        var v = el('input', { type: 'text', 'aria-label': 'Value', maxlength: 1024 }), d = el('input', { type: 'text', 'aria-label': 'Description', placeholder: 'what it means', maxlength: 1000 }), pt = el('input', { type: 'checkbox' });
        clear(slot).appendChild(el('div', { class: 'editor' }, el('div', { class: 'form' }, el('label', null, 'Value ', v), el('label', { class: 'wide' }, 'Description ', d), el('label', null, pt, ' a pattern (wildcards, for generated values)')),
          el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: function () { clear(slot); } }), el('button', { type: 'button', text: 'Add', onclick: function () {
            withReason('Add a value to ' + t.Name, v.value, function (reason) { return api('PUT', '/api/tagtypes/' + t.ObjectType + '/' + encodeURIComponent(t.Name) + '/values', { value: v.value, description: d.value, isPattern: pt.checked, reason: reason }); }); } }))));
        v.focus();
      } }));
      // On / Off through the tag type's own save (the same route as Edit > Save, every other field as stored)
      acts.appendChild(el('button', { type: 'button', class: t.Enabled ? 'danger' : '', text: t.Enabled ? 'Switch off' : 'Switch on', onclick: function () {
        withReason((t.Enabled ? 'Switch off ' : 'Switch on ') + t.Name, t.Enabled ? 'Switched off, no rule sets this tag any more and the tamper monitor stops watching ' + textOf(t.Attribute) + '. Rules of it cannot be saved while it is off.' : 'The next run writes ' + t.Name + ' to ' + textOf(t.Attribute) + ' again.', function (reason) {
          return api('PUT', '/api/tagtypes/' + t.ObjectType + '/' + encodeURIComponent(t.Name), { attribute: t.Attribute, valueMode: t.ValueMode, allowMultiple: !!t.AllowMultiple, enabled: !t.Enabled, description: textOf(t.Description), fallbackAD: textOf(t.FallbackAD), fallbackCloud: textOf(t.FallbackCloud), expected: t.UpdatedAtUtc, reason: reason }); }); } }));
      if (!t.Shipped) acts.appendChild(el('button', { type: 'button', class: 'danger', text: 'Delete', onclick: function () { withReason('Delete tag type ' + t.Name, 'Only a tag type without rules and values can be deleted.', function (reason) { return api('DELETE', '/api/tagtypes/' + t.ObjectType + '/' + encodeURIComponent(t.Name), { reason: reason }); }); } }));
    }
    var nVals = (t.Values || []).length;
    // 2.1.90 UX-C (owner 2026-12-05): the values are OPEN under "Values (n)"; only the fallback stays folded
    var valsHead = el('div', { class: 'tt-vals-head', text: 'Values (' + fmtNum(nVals) + ')' });
    var more = el('details', { class: 'tt-more' }, el('summary', { text: 'Fallback' }),
      el('div', { class: 'smeta', text: 'Fallback: ' + tagTypeFallbackText(t) + '.' }));
    return el('div', { class: 'rule tt-card' + (t.Enabled ? '' : ' off') },
      el('div', { class: 'rhead' }, el('span', { class: 'slabel', text: t.Name }),
        el('span', { class: 'tt-state ' + (t.Enabled ? 'tt-on' : 'tt-off'), text: t.Enabled ? 'Active' : 'Off' }),
        el('span', { class: 'tt-attr', title: 'The extension attribute this tag is written to', text: textOf(t.Attribute) || 'no attribute' }),
        t.Shipped ? el('span', { class: 'badge', text: 'shipped' }) : null),
      el('div', { class: 'tt-facts' }, el('span', { text: valueModeText(t.ValueMode) }), ' · ', el('a', { href: '#rules/' + t.ObjectType, text: fmtNum(t.Rules) + ' rule' + (Number(t.Rules) === 1 ? '' : 's') }),
        textOf(t.FallbackFromProperty) ? el('span', { class: 'tt-copies', text: ' · ' + tagTypeFallbackText(t) }) : null),
      t.Description ? el('div', { class: 'smeta', text: t.Description }) : null,
      acts, valsHead, vals, slot, more);
  }

  // ---- the customer's own condition types (DESIGN §5.6b kind 1) ---------------------------------------------------
  function drawConditions(p, rows) {
    var admin = isRole('Admin'), panel = el('div');
    var edit = function (c) {
      var ot = el('select', { disabled: !!c.id }, el('option', { value: 'User', text: 'users' }), el('option', { value: 'Device', text: 'devices' })); ot.value = c.objectType || 'User';
      var id = el('input', { type: 'text', 'aria-label': 'Id', placeholder: 'e.g. Department_Like', maxlength: 100, disabled: !!c.id }); id.value = textOf(c.id);
      var prop = el('input', { type: 'text', 'aria-label': 'Property', placeholder: 'e.g. department', maxlength: 200 }); prop.value = textOf(c.property);
      var op = el('select', null, ['like', 'notlike', 'equals', 'boolMatch', 'boolEquals', 'contains', 'notcontains'].map(function (o) { return el('option', { value: o, text: o }); })); op.value = c.operator || 'like';
      var g = el('select', null, [['none', 'empty compares as empty text'], ['notNull', 'no value never matches'], ['notEmpty', 'an empty value never matches'], ['emptyMatches', 'an empty value matches']].map(function (o) { return el('option', { value: o[0], text: o[1] }); })); g.value = c.guard || 'none';
      var d = el('input', { type: 'text', 'aria-label': 'Description', maxlength: 1000 }); d.value = textOf(c.description);
      var en = el('input', { type: 'checkbox' }); en.checked = c.enabled !== false;
      clear(panel).appendChild(el('div', { class: 'editor' }, el('h3', { text: c.id ? 'Edit ' + c.id : 'New condition type' }),
        el('div', { class: 'form' }, el('label', null, 'For ', ot), el('label', null, 'Id ', id), el('label', null, 'Graph property ', prop), el('label', null, 'Compare ', op), el('label', null, 'Empty value ', g), el('label', null, en, ' enabled'), el('label', { class: 'wide' }, 'Description ', d)),
        el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: function () { clear(panel); } }), el('button', { type: 'button', text: 'Save', onclick: function () {
          withReason((c.id ? 'Save ' : 'Create ') + (id.value || 'condition type'), 'The next run reads the property (one fetch for every rule).', function (reason) { return api('PUT', '/api/conditions/' + ot.value + '/' + encodeURIComponent(id.value.trim()), { property: prop.value, operator: op.value, guard: g.value, description: d.value, enabled: en.checked, reason: reason }); }); } }))));
    };
    if (admin) p.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', text: 'New condition type', onclick: function () { edit({}); } })));
    p.appendChild(panel);
    var cols = [{ key: 'objectType', label: 'For', type: 'cat' }, { key: 'id', label: 'Condition type' }, { key: 'kind', label: 'Kind', type: 'cat' }, { key: 'shipped', label: 'Shipped', type: 'cat' },
      { key: 'property', label: 'Property' }, { key: 'operator', label: 'Compare', type: 'cat' }, { key: 'enabled', label: 'Enabled', type: 'cat' }, { key: 'description', label: 'What it tests', wrap: true }];
    if (admin) cols.push({ key: '_e', label: '', render: function (c) { if (c.shipped) return null; return el('span', null, el('button', { type: 'button', class: 'link', text: 'Edit', onclick: function () { edit(c); } }),
      el('button', { type: 'button', class: 'link', text: 'Delete', onclick: function () { withReason('Delete ' + c.id, 'Refused while a rule uses it.', function (reason) { return api('DELETE', '/api/conditions/' + c.objectType + '/' + encodeURIComponent(c.id), { reason: reason }); }); } })); } });
    p.appendChild(table(rows, cols, { sort: 'id', dir: 1 }));
  }

  // ---- scopes (DESIGN §5.8): run on one user or a subset --------------------------------------------------------------
  function scopeFields() {
    var kind = el('select', { 'aria-label': 'Scope' }, el('option', { value: 'Objects', text: 'named objects' }), el('option', { value: 'Filter', text: 'a filter' }));
    var objs = el('textarea', { rows: 3, 'aria-label': 'Objects', placeholder: 'one per line: UPN, display name or object id' });
    var prop = el('input', { type: 'text', 'aria-label': 'Property', placeholder: 'property, e.g. userPrincipalName' }), pat = el('input', { type: 'text', 'aria-label': 'Pattern', placeholder: 'pattern, e.g. *@pilot.contoso.com' });
    var fil = el('span', { hidden: true }, prop, ' like ', pat);
    // ADMIN-WALK-2: people are picked from the directory (their UPN goes into the list); the list stays for a paste
    var objLines = function () { return objs.value.split('\n').map(function (x) { return x.trim(); }).filter(function (x) { return x; }); };
    var pickHost = el('div', { class: 'cap-pick', hidden: true });
    var pickBtn = el('button', { type: 'button', class: 'secondary', text: 'Pick people' });
    pickBtn.addEventListener('click', function () {
      pickHost.hidden = !pickHost.hidden;
      if (!pickHost.hidden && !pickHost.firstChild) capPicker(pickHost, 'user', [], { known: {} }, function (v, nm, detail) {
        var u = String([detail, nm, v].filter(function (x) { return x && String(x).indexOf('@') > 0; })[0] || nm || v).toLowerCase();
        if (objLines().map(function (x) { return x.toLowerCase(); }).indexOf(u) < 0) objs.value = objLines().concat([u]).join('\n');
      }, objLines);
    });
    var objBox = el('span', null, objs, pickBtn, pickHost);
    kind.addEventListener('change', function () { objBox.hidden = kind.value !== 'Objects'; fil.hidden = kind.value !== 'Filter'; });
    return { node: el('span', { class: 'scope' }, kind, ' ', objBox, fil), read: function () {
      return kind.value === 'Objects' ? { kind: 'Objects', values: objs.value.split('\n').map(function (x) { return x.trim(); }).filter(function (x) { return x; }) } : { kind: 'Filter', property: prop.value, pattern: pat.value }; } };
  }
  function describeScope(def) { try { var d = JSON.parse(def); return d.Kind === 'Objects' ? fmtNum(d.Values.length) + ' object(s): ' + d.Values.slice(0, 5).join(', ') + (d.Values.length > 5 ? ' ...' : '') : d.Property + ' like ' + d.Pattern; } catch (e) { return textOf(def); } }

  // ---- the CA Policy Analyzer (DESIGN §5.7): READ ONLY towards the tenant; ad hoc first, sign-in logs by default ------
  // CA-ONE (owner 2026-11-02: "merge the ca policy analyzer and new monitor into one module, so either you analyze first,
  // then you can setup monitor or setup monitor. dont make them 2 separate"; about the options: "we dont understand,
  // simplify"): ONE form in three steps - 1. which policies, 2. which sign-ins, 3. Analyze now / Save as monitor - whose
  // first control picks a new or an existing monitor (CA-MONADD: "need an easy way to add/remove ca policy to
  // existing/new monitor"). CA-PERSONA ("it should be possible edit/delete/create existing monitors persona. this
  // functionality replaces the series button"): the personas are a list the admin manages (Manage personas).
  // CA-LIMITS (owner 2026-11-02: "fix all 4 limits"; "templates is a import only feature. then it is the real policies in
  // scope for mgmt and monitor, not the templates"): a persona and a monitor each have their own "left out" list; the
  // groups here are the MANAGED personas over the real policies - a policy in none is under "No persona"
  var CA_OTHER = 'No persona';
  var CA_NAME = /^[A-Za-z0-9_.-]{1,100}$/;
  // a monitor name may hold spaces (owner 2026-11-09 "why is space not allowed"); the server's EpsCaMonitorNamePattern
  var CA_MON_NAME = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$/;
  var CA_PERIODS = [[24, 'the last 24 hours'], [72, 'the last 3 days'], [168, 'the last 7 days'], [336, 'the last 14 days'], [720, 'the last 30 days']];
  // the persona groups: Global first, the personas A-Z, Other last (an explicit rank: the old sort keyed Other on a tilde, which localeCompare ignores)
  function personaRank(g) { return g === 'Global' ? 0 : g === CA_OTHER ? 2 : 1; }
  function personaSort(x, y) { return personaRank(x) - personaRank(y) || (x < y ? -1 : x > y ? 1 : 0); }
  // a name rule (the engine's Test-EpsCaNameRule): * ? are wildcards; a full number CA006 never takes CA0060; a shorter
  // series such as CA2 takes every policy that starts with it
  function caRuleMatch(name, rule) {
    var n = textOf(name).toLowerCase(), x = String(rule).trim().toLowerCase();
    if (!x) return false;
    if (/[*?]/.test(x)) { var re = new RegExp('^' + x.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$'); return re.test(n); }
    if (n.indexOf(x) !== 0) return false;
    if (!/^ca\d{3}$/.test(x)) return true;
    return n.length === x.length || !/[0-9a-z]/.test(n.charAt(x.length));
  }
  function splitList(s) { return String(s || '').split(/[,;\n]+/).map(function (x) { return x.trim(); }).filter(function (x) { return x; }); }
  function caPeriodText(h) { var x = CA_PERIODS.filter(function (p) { return String(p[0]) === String(h); })[0]; return x ? x[1] : 'the last ' + fmtNum(h) + ' hours'; }

  function caOneForm(data, onSaved) {
    // data: { policies (with Personas + Monitors), personas (with takes + monitors), monitors }
    var policies = data.policies, monitors = data.monitors, personas = data.personas;
    var byId = {}; policies.forEach(function (p) { byId[String(p.PolicyId).toLowerCase()] = p; });
    var groups = {};
    personas.forEach(function (pe) { groups[pe.name] = (pe.takes || []).map(function (id) { return byId[String(id).toLowerCase()]; }).filter(function (x) { return x; }); });
    var others = policies.filter(function (p) { return !(p.Personas || []).length; });
    if (others.length) groups[CA_OTHER] = others;
    var gnames = Object.keys(groups).sort(personaSort);
    var st = { mon: '', picked: {}, personas: {}, excluded: {}, open: {}, series: { prefixes: [], patterns: [], names: [] }, dropSeries: false };
    // ADMIN-WALK: #ca/policy:<id> (from a policy's page) opens the Analyzer with that policy ticked and its group open
    if (data.preset) {
      var pid = String(data.preset).toLowerCase(); st.picked[pid] = true;
      gnames.forEach(function (g) { if (groups[g].some(function (x) { return String(x.PolicyId).toLowerCase() === pid; })) st.open[g] = true; });
    }

    // the Monitor chooser: a new monitor, or an existing one (its selection loads into the tree)
    var chooser = el('select', { 'aria-label': 'Monitor' }, el('option', { value: '', text: 'New ...' }), monitors.map(function (m) { return el('option', { value: m.Name, text: m.Name + (m.Enabled ? '' : ' (off)') }); }));
    chooser.addEventListener('change', function () { load(chooser.value); });

    // 1. Which policies
    var filter = el('input', { type: 'search', placeholder: 'filter: name, CA2, persona ...', 'aria-label': 'Filter policies' });
    var listBox = el('div', { class: 'plist' });
    var pickInfo = el('div', { class: 'smeta' });
    var seriesBox = el('div', { class: 'smeta' });
    // covered = the monitor takes the policy through a ticked persona or an older series rule (not one by one)
    function bySeries(p) { if (st.dropSeries) return false; var rules = st.series.prefixes.concat(st.series.patterns); return rules.some(function (r) { return caRuleMatch(p.DisplayName, r); }) || st.series.names.some(function (x) { return x.toLowerCase() === textOf(p.DisplayName).toLowerCase(); }); }
    function covered(p) { return (p.Personas || []).some(function (x) { return st.personas[x]; }) || bySeries(p); }
    function selection() {
      var n = {};
      Object.keys(st.personas).forEach(function (g) { if (st.personas[g]) (groups[g] || []).forEach(function (p) { n[String(p.PolicyId).toLowerCase()] = 1; }); });
      Object.keys(st.picked).forEach(function (id) { if (st.picked[id]) n[id] = 1; });
      policies.forEach(function (p) { if (bySeries(p)) n[String(p.PolicyId).toLowerCase()] = 1; });
      // the monitor's own "left out" policies (CA-LIMITS) never count
      return Object.keys(n).filter(function (id) { return !st.excluded[id]; });
    }
    function leftOut() { return Object.keys(st.excluded).filter(function (k) { return st.excluded[k]; }); }
    function info() {
      var ps = Object.keys(st.personas).filter(function (k) { return st.personas[k]; });
      var ids = Object.keys(st.picked).filter(function (k) { return st.picked[k]; });
      var lo = leftOut();
      clear(pickInfo);
      pickInfo.appendChild(document.createTextNode((ps.length ? 'Personas: ' + ps.join(', ') + '. ' : '') + (ids.length ? fmtNum(ids.length) + ' single policy(ies). ' : '') + 'Takes ' + fmtNum(selection().length) + ' policy(ies) now.'));
      if (lo.length) {
        // left out of this monitor: each with a way to take it back
        pickInfo.appendChild(el('div', { class: 'leftout' }, 'Left out of this monitor (' + fmtNum(lo.length) + '): ', lo.map(function (id) {
          var p = byId[id];
          return el('span', { class: 'mtag out' }, p ? p.DisplayName : id, ' ', el('button', { type: 'button', class: 'link', text: 'take back', title: 'take it back into this monitor', onclick: function () { delete st.excluded[id]; if (!p || !covered(p)) st.picked[id] = true; drawList(); } }));
        })));
      }
      clear(seriesBox);
      var old = st.series.prefixes.concat(st.series.patterns);
      if (old.length && !st.dropSeries) {
        seriesBox.appendChild(document.createTextNode('Older series rules of this monitor (still applied): ' + old.join(', ') + '. Personas replace them. '));
        seriesBox.appendChild(el('button', { type: 'button', class: 'link', text: 'Remove them', onclick: function () { st.dropSeries = true; drawList(); } }));
      } else if (old.length) {
        seriesBox.appendChild(document.createTextNode('The older series rules (' + old.join(', ') + ') go when you save. '));
        seriesBox.appendChild(el('button', { type: 'button', class: 'link', text: 'Keep them', onclick: function () { st.dropSeries = false; drawList(); } }));
      }
    }
    function drawList() {
      clear(listBox); var f = filter.value.trim().toLowerCase();
      gnames.forEach(function (g) {
        var all = groups[g], isOther = g === CA_OTHER;
        var items = all.filter(function (p) { return !f || textOf(p.DisplayName).toLowerCase().indexOf(f) >= 0 || g.toLowerCase().indexOf(f) >= 0; });
        if (!items.length && f) return;
        var nOn = all.filter(function (p) { return st.picked[String(p.PolicyId).toLowerCase()]; }).length;
        var gcb = el('input', { type: 'checkbox', 'aria-label': 'All of ' + g });
        gcb.checked = isOther ? (!!all.length && nOn === all.length) : !!st.personas[g];
        gcb.addEventListener('change', function () {
          // Other is not a persona: ticking it picks its policies one by one
          if (isOther) all.forEach(function (p) { st.picked[String(p.PolicyId).toLowerCase()] = gcb.checked; }); else st.personas[g] = gcb.checked;
          drawList();
        });
        var tog = el('button', { type: 'button', class: 'link', text: (st.open[g] || f) ? '▾' : '▸', 'aria-label': 'Show the policies of ' + g });
        tog.addEventListener('click', function () { st.open[g] = !st.open[g]; drawList(); });
        listBox.appendChild(el('div', { class: 'pgroup' }, tog, ' ', el('label', null, gcb, ' ', el('b', { text: g })),
          el('span', { class: 'skey', text: ' ' + fmtNum(all.length) + ' policies' + (!isOther && st.personas[g] ? ' - all, also new ones' : nOn ? ' - ' + fmtNum(nOn) + ' picked' : '') })));
        if (!(st.open[g] || f)) return;
        items.forEach(function (p) {
          var id = String(p.PolicyId).toLowerCase(), cov = covered(p), out = !!st.excluded[id];
          // CA-LIMITS: a policy a ticked persona (or an older series rule) takes can be unticked - it is then LEFT OUT of
          // this monitor (excludePolicyIds); ticking it again takes it back
          var cb = el('input', { type: 'checkbox', title: cov ? (out ? 'left out of this monitor - tick to take it back' : 'in a ticked persona - untick to leave it out of this monitor') : null });
          cb.checked = !out && (cov || !!st.picked[id]);
          cb.addEventListener('change', function () {
            if (cb.checked) { delete st.excluded[id]; if (!cov) st.picked[id] = true; }
            else { st.picked[id] = false; if (cov) st.excluded[id] = true; }
            drawList();
          });
          // the monitors the policy is in now (CA-MONADD)
          var tags = (p.Monitors || []).map(function (m) { return el('span', { class: 'mtag' + (m === st.mon ? ' on' : ''), title: 'in monitor ' + m, text: m }); });
          listBox.appendChild(el('label', { class: 'pitem pindent' }, cb, ' ', p.DisplayName, el('span', { class: 'skey', text: ' ' + textOf(p.State) }), out ? el('span', { class: 'mtag out', text: 'left out of this monitor' }) : null, tags));
        });
      });
      if (!policies.length) listBox.appendChild(el('div', { class: 'smeta', text: 'No policy list yet: Refresh the list reads it from your tenant (read only).' }));
      info();
    }
    var allOpen = el('button', { type: 'button', class: 'link', text: 'Expand all', onclick: function () { gnames.forEach(function (g) { st.open[g] = true; }); drawList(); } });
    var allShut = el('button', { type: 'button', class: 'link', text: 'Collapse all', onclick: function () { st.open = {}; drawList(); } });
    var noneBtn = el('button', { type: 'button', class: 'link', text: 'Clear', onclick: function () { st.picked = {}; st.personas = {}; st.excluded = {}; drawList(); } });
    var manageBtn = el('button', { type: 'button', class: 'secondary', text: 'Manage personas', onclick: function () { personaManager(data); } });
    filter.addEventListener('input', drawList);
    var refresh = el('button', { type: 'button', class: 'link', text: 'Refresh the list', onclick: function () { withReason('Refresh the policy list', 'Read only: the Conditional Access policies are read again; nothing changes.', function (reason) { return api('POST', '/api/ca/analyze', { listOnly: true, reason: reason }); }, { readOnly: true }); } });
    var listInfo = el('span', { class: 'count' }, fmtNum(policies.length) + ' policies' + (policies.length ? ', read ' : ''), policies.length ? timeEl(policies[0].SeenAtUtc) : null, ' ', refresh);

    // 2. Which sign-ins: a period; the rest under More options (closed)
    var period = el('select', { 'aria-label': 'Period' }, CA_PERIODS.map(function (x) { return el('option', { value: String(x[0]), text: x[1] }); }));
    var nonInt = el('input', { type: 'checkbox' }), guests = el('input', { type: 'checkbox' }), disabled = el('input', { type: 'checkbox' });
    var slice = el('input', { type: 'text', inputmode: 'numeric', 'aria-label': 'Hours per part', maxlength: 3, size: 3 }); slice.value = '0';
    // V1-PARITY P13 (v1's CAPolicyEvaluator / Test-Policies-by-SigninLogs.ps1): policy numbers and ranges, a state filter,
    // a fixed window (one analysis only - a monitor reads the last hours) and a sign-in cap
    var nums = el('input', { type: 'text', 'aria-label': 'Policy numbers', placeholder: 'e.g. 6,200-249', maxlength: 500 });
    var stSel = el('select', { 'aria-label': 'Only policies that are' }, [['', 'any state'], ['enabled', 'on'], ['enabledForReportingButNotEnforced', 'report-only'], ['disabled', 'off']].map(function (x) { return el('option', { value: x[0], text: x[1] }); }));
    var wFrom = el('input', { type: 'datetime-local', 'aria-label': 'Window from (UTC)' }), wTo = el('input', { type: 'datetime-local', 'aria-label': 'Window to (UTC)' });
    var cap = el('input', { type: 'text', inputmode: 'numeric', 'aria-label': 'At most this many sign-ins', placeholder: 'no cap', maxlength: 7, size: 8 });
    var isoUtc = function (v) { return v ? v + (v.length === 16 ? ':00' : '') + 'Z' : ''; };
    var more = el('details', { class: 'more' }, el('summary', { text: 'More options' }),
      el('div', { class: 'form' },
        el('label', { class: 'wide' }, nonInt, ' Include non-interactive sign-ins (apps signing in for the user - a much larger log)'),
        el('label', { class: 'wide' }, guests, ' Include guests'),
        el('label', { class: 'wide' }, disabled, ' Include disabled accounts'),
        el('label', { class: 'wide' }, 'Also the policies with the numbers ', nums, el('span', { class: 'smeta', text: ' (v1\'s list: 6 = CA006, 200-249 = CA200 to CA249)' })),
        el('label', { class: 'wide' }, 'Only policies that are ', stSel),
        el('label', { class: 'wide' }, 'Instead of the period, a fixed window from ', wFrom, ' to ', wTo, el('span', { class: 'smeta', text: ' (UTC, within the last 30 days; Analyze now only - a monitor reads the last hours)' })),
        el('label', { class: 'wide' }, 'At most ', cap, ' sign-ins (empty = every sign-in of the window)'),
        // CA-ANALYZER-PARTS (owner 2026-11-03: "this is too complex for people to dcide on"): EPS decides how it reads a
        // large log - the field is gone; a window longer than a day is read a day at a time
        el('p', { class: 'smeta', text: 'A window longer than a day is read a day at a time - Entra Policy Suite decides this, there is nothing to set.' })));

    // 3. Analyze now / Save as monitor; name, schedule, on and Alert to only for saving
    var name = el('input', { type: 'text', 'aria-label': 'Monitor name', maxlength: 100, placeholder: 'e.g. users-internal', title: 'Letters, digits, spaces, - _ and .' });
    // owner 2026-11-09 (typed "int users", got "A monitor name is 1-100 letters, digits, - _ or ." only on Save): a space
    // becomes - as you type, any other character that a name cannot hold is dropped - the field never holds a refused name
    // then "why is space not allowed": spaces ARE allowed now; only a character a name cannot hold is dropped as you type
    name.addEventListener('input', function () { var v = name.value.replace(/[^A-Za-z0-9 _.-]/g, ''); if (v !== name.value) name.value = v; });
    var sch = el('input', { type: 'text', 'aria-label': 'Schedule', placeholder: 'daily 07:00' }); sch.value = 'daily 07:00';
    var en = el('input', { type: 'checkbox' }); en.checked = true;
    var alertTo = el('input', { type: 'text', 'aria-label': 'Alert to', placeholder: 'team@contoso.com, other@contoso.com (empty = the alert recipients in Settings)' });
    var saveBox = el('div', { class: 'editor', hidden: true },
      el('div', { class: 'form' }, el('label', null, 'Name ', name), el('label', null, 'Schedule ', sch), el('label', null, en, ' on'),
        el('label', { class: 'wide' }, 'Alert to ', alertTo),
        el('div', { class: 'wide smeta', text: 'Name: letters, digits, spaces, - _ and . Schedule examples: daily 07:00 (every day at 07:00), every 4h, weekly mon 06:00. An alert mail goes out only when users are impacted.' })),
      el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: function () { saveBox.hidden = true; } }), el('button', { type: 'button', text: 'Save', onclick: save })));
    var saveBtn = el('button', { type: 'button', class: 'secondary', text: 'Save as monitor', onclick: function () { saveBox.hidden = false; (st.mon ? sch : name).focus(); } });
    var runBtn = el('button', { type: 'button', text: 'Analyze now', onclick: analyze });

    function read() {
      var ser = st.dropSeries ? { prefixes: [], patterns: [], names: st.series.names } : st.series;
      return { personas: Object.keys(st.personas).filter(function (k) { return st.personas[k]; }), policyIds: Object.keys(st.picked).filter(function (k) { return st.picked[k] && !st.excluded[k]; }),
        excludePolicyIds: leftOut(), policyNames: ser.names, policyPrefixes: ser.prefixes, policyPatterns: ser.patterns,
        mode: 'SignInLogs', lookbackHours: period.value, sliceHours: slice.value.trim() || '0', includeNonInteractive: nonInt.checked, includeGuests: guests.checked, includeDisabled: disabled.checked,
        policyNumbers: nums.value.trim(), policyStates: stSel.value ? [stSel.value] : [], maxSignIns: cap.value.trim() };
    }
    function describe(b) { return [b.personas.length ? b.personas.join(', ') : '', b.policyIds.length ? fmtNum(b.policyIds.length) + ' picked' : '', b.policyPrefixes.concat(b.policyPatterns).join(', ')].filter(function (x) { return x; }).join(' + ') + (b.excludePolicyIds.length ? ' (' + fmtNum(b.excludePolicyIds.length) + ' left out)' : ''); }
    function analyze() {
      var b = read();
      if (wFrom.value || wTo.value) { if (!wFrom.value || !wTo.value) { notice('A fixed window needs both a from and a to.', 'warn'); return; } b.windowStart = isoUtc(wFrom.value); b.windowEnd = isoUtc(wTo.value); }
      if (!selection().length && !b.personas.length && !b.policyNumbers) { notice('Pick a persona or a policy first (step 1), or give policy numbers under More options.', 'warn'); return; }
      withReason('Analyze ' + (st.mon ? 'monitor ' + st.mon + ': ' : '') + describe(b), 'Read only: reads the policies and the sign-ins of ' + caPeriodText(b.lookbackHours) + ' and changes nothing.', function (reason) { b.reason = reason; return api('POST', '/api/ca/analyze', b); }, { readOnly: true, feature: 'CAPolicyAnalyzer' });
    }
    function save() {
      var n = st.mon || name.value.trim();
      if (!CA_MON_NAME.test(n)) { notice('A monitor name starts with a letter or digit and holds up to 100 letters, digits, spaces, - _ or .', 'warn'); name.focus(); return; }
      if (!st.mon && monitors.some(function (m) { return m.Name.toLowerCase() === n.toLowerCase(); })) { notice('A monitor ' + n + ' exists already - pick it under Monitor to change it.', 'warn'); return; }
      var b = read(); b.alertTo = splitList(alertTo.value);
      if (wFrom.value || wTo.value) { notice('A monitor reads the last hours at each run - clear the fixed window to save it.', 'warn'); return; }
      if (!selection().length && !b.personas.length && !b.policyNumbers) { notice('Pick a persona or a policy first (step 1), or give policy numbers under More options.', 'warn'); return; }
      withReason((st.mon ? 'Save monitor ' : 'Save as monitor ') + n, 'It analyses ' + describe(b) + ' (' + caPeriodText(b.lookbackHours) + ') ' + (en.checked ? sch.value : '(off)') + ', read only.', function (reason) {
        return api('PUT', '/api/ca/monitors/' + encodeURIComponent(n), { definition: b, schedule: sch.value, enabled: en.checked, reason: reason }).then(function (r) { saveBox.hidden = true; if (onSaved) onSaved(n); return r; }); });
    }
    function load(mn) {
      var m = monitors.filter(function (x) { return x.Name === mn; })[0];
      var def = {}; if (m) { try { def = JSON.parse(m.Definition || '{}') || {}; } catch (e) { def = {}; } }
      st.mon = m ? m.Name : ''; chooser.value = st.mon; st.picked = {}; st.personas = {}; st.excluded = {}; st.dropSeries = false;
      (def.policyIds || []).forEach(function (id) { st.picked[String(id).toLowerCase()] = true; });
      (def.excludePolicyIds || []).forEach(function (id) { st.excluded[String(id).toLowerCase()] = true; });
      (def.personas || []).forEach(function (x) { st.personas[x] = true; st.open[x] = true; });
      st.series = { prefixes: (def.policyPrefixes || []).slice(), patterns: (def.policyPatterns || []).slice(), names: (def.policyNames || []).slice() };
      var h = String(def.lookbackHours || 24);
      if (!CA_PERIODS.some(function (x) { return String(x[0]) === h; })) period.appendChild(el('option', { value: h, text: 'the last ' + fmtNum(h) + ' hours' }));
      period.value = h;
      nonInt.checked = !!def.includeNonInteractive; guests.checked = !!def.includeGuests; disabled.checked = !!def.includeDisabled; slice.value = textOf(def.sliceHours || 0);
      nums.value = textOf(def.policyNumbers); stSel.value = (def.policyStates || [])[0] || ''; cap.value = def.maxSignIns ? textOf(def.maxSignIns) : ''; wFrom.value = ''; wTo.value = '';
      more.open = false;
      name.value = st.mon; name.disabled = !!st.mon; sch.value = m ? textOf(m.Schedule) : 'daily 07:00'; en.checked = m ? !!m.Enabled : true; alertTo.value = (def.alertTo || []).join(', ');
      saveBtn.textContent = st.mon ? 'Save monitor' : 'Save as monitor'; saveBox.hidden = true;
      drawList();
    }
    var node = el('div', { class: 'ca-one', id: 'caOne' },
      el('div', { class: 'toolbar' }, el('label', null, 'Monitor ', chooser), el('span', { class: 'smeta', text: 'New = analyze now and / or save as a new monitor; pick a monitor to change it.' })),
      el('h4', { class: 'ca-step', text: '1. Which policies' }),
      el('div', { class: 'toolbar' }, filter, allOpen, allShut, noneBtn, manageBtn, listInfo), listBox, pickInfo, seriesBox,
      el('h4', { class: 'ca-step', text: '2. Which sign-ins' }),
      el('div', { class: 'toolbar' }, el('label', null, 'Sign-ins of ', period)), more,
      el('h4', { class: 'ca-step', text: '3. Analyze or save' }),
      el('div', { class: 'toolbar' }, runBtn, saveBtn), saveBox);
    load('');
    return { node: node, load: function (mn) { load(mn); node.scrollIntoView(); } };
  }

  // Manage personas (CA-PERSONA): create, rename, add / remove policies and rules, delete - written by the engine
  function personaManager(data) {
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': 'Manage personas' }); document.body.appendChild(d);
    var close = function () { if (d.open) d.close(); if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', function () { if (d.parentNode) d.parentNode.removeChild(d); });
    var body = el('div', { class: 'editor' }); d.appendChild(body);
    var policies = data.policies.slice().sort(function (a, b) { return textOf(a.DisplayName) < textOf(b.DisplayName) ? -1 : 1; });
    function list() {
      clear(body);
      body.appendChild(el('h3', { text: 'Personas' }));
      body.appendChild(el('div', { class: 'smeta', text: 'A persona is a group of policies a monitor can name: picked policies and / or name rules (CA2 = every CA2xx, CA006 = the CA006 policies, CA6* = a wildcard). A monitor resolves its personas at each run, so a change here - or a new policy a rule takes - joins at its next run. A policy a rule takes can be unticked: it is left out of the persona. The starting list was made once from the built-in personas and your policies; change or delete any of them - an empty list stays empty.' + (data.seeded ? '' : ' (The starting list is made the first time the analyzer runs or you change a persona.)') }));
      body.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', text: 'New persona', onclick: function () { edit(null); } })));
      body.appendChild(table(data.personas.map(function (pe) { return { Name: pe.name, Source: pe.managed === false ? 'from the template (not managed yet - edit to manage it)' : (pe.source === 'custom' ? 'yours' : 'starting list'), Rules: (pe.rules || []).join(', '), Picked: (pe.policyIds || []).length, Out: (pe.excludeIds || []).length, Takes: (pe.takes || []).length, Monitors: (pe.monitors || []).join(', '), _pe: pe }; }), [
        { key: 'Name', label: 'Persona' }, { key: 'Rules', label: 'Name rules', wrap: true }, { key: 'Picked', label: 'Picked', type: 'num' }, { key: 'Out', label: 'Left out', type: 'num' }, { key: 'Takes', label: 'Takes now', type: 'num' },
        { key: 'Monitors', label: 'Used by monitors', wrap: true }, { key: 'Source', label: 'From', type: 'cat' },
        { key: '_a', label: '', render: function (r) { return el('span', null, el('button', { type: 'button', class: 'link', text: 'Edit', onclick: function () { edit(r._pe); } }), ' ', el('button', { type: 'button', class: 'link', text: 'Delete', onclick: function () { del(r._pe); } })); } }],
        { sort: 'Name', dir: 1, empty: 'No persona yet.' }));
      body.appendChild(el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close })));
    }
    function edit(pe) {
      clear(body);
      var picked = {}; ((pe && pe.policyIds) || []).forEach(function (id) { picked[String(id).toLowerCase()] = true; });
      // CA-LIMITS: the persona's EXCLUDE list - a policy a rule takes, unticked, stays out; ticking it again takes it back
      var excl = {}; ((pe && pe.excludeIds) || []).forEach(function (id) { excl[String(id).toLowerCase()] = true; });
      var nm = el('input', { type: 'text', 'aria-label': 'Persona name', maxlength: 100, placeholder: 'e.g. Users-Internal' }); nm.value = pe ? pe.name : '';
      var rules = el('input', { type: 'text', 'aria-label': 'Name rules', placeholder: 'e.g. CA2 (every CA2xx), CA006, CA6* - comma separated' }); rules.value = pe ? (pe.rules || []).join(', ') : '';
      var hits = el('div', { class: 'smeta' }), filter = el('input', { type: 'search', placeholder: 'filter policies', 'aria-label': 'Filter policies' });
      var box = el('div', { class: 'plist' });
      function draw() {
        var rs = splitList(rules.value), f = filter.value.trim().toLowerCase();
        var byRule = policies.filter(function (p) { return rs.some(function (r) { return caRuleMatch(p.DisplayName, r); }); });
        var n = {}; byRule.forEach(function (p) { n[String(p.PolicyId).toLowerCase()] = 1; }); Object.keys(picked).forEach(function (k) { if (picked[k]) n[k] = 1; });
        var nOut = Object.keys(n).filter(function (k) { return excl[k]; }).length;
        hits.textContent = 'The rules take ' + fmtNum(byRule.length) + (byRule.length ? ': ' + byRule.slice(0, 30).map(function (p) { return p.DisplayName; }).join(', ') + (byRule.length > 30 ? ', ...' : '') : '') + '.' + (nOut ? ' ' + fmtNum(nOut) + ' left out.' : '') + ' The persona takes ' + fmtNum(Object.keys(n).length - nOut) + ' policy(ies) now.';
        clear(box);
        policies.forEach(function (p) {
          if (f && textOf(p.DisplayName).toLowerCase().indexOf(f) < 0) return;
          var id = String(p.PolicyId).toLowerCase(), viaRule = rs.some(function (r) { return caRuleMatch(p.DisplayName, r); }), out = viaRule && !!excl[id];
          var cb = el('input', { type: 'checkbox', title: viaRule ? (out ? 'left out - tick to take it back' : 'taken by a name rule - untick to leave it out') : null });
          cb.checked = !out && (viaRule || !!picked[id]);
          cb.addEventListener('change', function () {
            if (cb.checked) { delete excl[id]; if (!viaRule) picked[id] = true; }
            else { picked[id] = false; if (viaRule) excl[id] = true; }
            draw();
          });
          box.appendChild(el('label', { class: 'pitem' }, cb, ' ', p.DisplayName, viaRule ? el('span', { class: 'skey', text: out ? ' (by a rule - left out)' : ' (by a rule)' }) : null));
        });
      }
      rules.addEventListener('input', draw); filter.addEventListener('input', draw);
      body.appendChild(el('h3', { text: pe ? 'Persona ' + pe.name : 'New persona' }));
      if (pe && (pe.monitors || []).length) body.appendChild(el('div', { class: 'smeta', text: 'Named by the monitor(s) ' + pe.monitors.join(', ') + ': a rename is followed by them; a change joins at their next run.' }));
      body.appendChild(el('div', { class: 'form' }, el('label', { class: 'wide' }, 'Name ', nm), el('label', { class: 'wide' }, 'Name rules ', rules), el('div', { class: 'wide' }, hits)));
      body.appendChild(el('div', { class: 'toolbar' }, filter, el('span', { class: 'smeta', text: 'Tick single policies. A policy a rule takes is ticked already - untick it to leave it out.' })));
      body.appendChild(box);
      body.appendChild(el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'secondary', text: 'Back', onclick: list }), el('button', { type: 'button', text: 'Save', onclick: function () {
        var n = nm.value.trim(), rs = splitList(rules.value), ids = Object.keys(picked).filter(function (k) { return picked[k]; });
        if (!CA_NAME.test(n)) { notice('A persona name is 1-100 letters, digits, - _ or .', 'warn'); nm.focus(); return; }
        var clash = data.personas.filter(function (x) { return x.name.toLowerCase() === n.toLowerCase() && (!pe || x.name !== pe.name); })[0];
        if (clash) { notice('A persona ' + clash.name + ' exists already.', 'warn'); return; }
        if (!rs.length && !ids.length) { notice('A persona takes at least one policy or one name rule.', 'warn'); return; }
        // excludeIds: only the left-out policies a rule still takes (an exclude without a rule means nothing)
        var xs = policies.filter(function (p) { var id = String(p.PolicyId).toLowerCase(); return excl[id] && rs.some(function (r) { return caRuleMatch(p.DisplayName, r); }); }).map(function (p) { return String(p.PolicyId).toLowerCase(); });
        var b = { policyIds: ids, rules: rs, excludeIds: xs }; if (pe && n !== pe.name) b.newName = n;
        close();
        withReason(pe ? (b.newName ? 'Rename persona ' + pe.name + ' to ' + n : 'Save persona ' + n) : 'New persona ' + n, (b.newName && (pe.monitors || []).length ? 'The monitor(s) ' + pe.monitors.join(', ') + ' follow the new name. ' : '') + 'Monitors take the change at their next run. Nothing in the tenant changes.', function (reason) {
          b.reason = reason; return api('PUT', '/api/ca/personas/' + encodeURIComponent(pe ? pe.name : n), b); });
      } })));
      draw(); nm.focus();
    }
    function del(pe) {
      var used = pe.monitors || [];
      close();
      // a persona a monitor names: the delete names the monitors and asks again (force takes it out of them)
      withReason('Delete persona ' + pe.name, used.length ? 'The monitor(s) ' + used.join(', ') + ' name this persona: it is taken out of them (a monitor left with nothing to analyze is switched off). The policies themselves stay.' : 'No monitor names it. The policies themselves stay.', function (reason) {
        return api('DELETE', '/api/ca/personas/' + encodeURIComponent(pe.name), { reason: reason, force: used.length > 0 }); });
    }
    list();
    d.showModal();
  }

  function drawCa(p, preset) {
    var admin = isRole('Admin');
    p.appendChild(el('div', { class: 'guide', text: 'Before you move a policy to pilot or production: put it in report-only (or on for the pilot), then analyze the sign-in logs - who it would have blocked or challenged, and why. Analyze once, or save the same choice as a monitor that runs on a schedule. The analyzer only READS: it never changes a Conditional Access policy.' }));
    return Promise.all([api('GET', '/api/ca/policies'), api('GET', '/api/ca/monitors'), api('GET', '/api/ca/personas')]).then(function (all) {
      var data = { policies: all[0].rows || [], monitors: all[1].rows || [], personas: all[2].rows || [], seeded: !!all[2].seeded, preset: preset || '' };
      var form = null;
      if (admin) { form = caOneForm(data); p.appendChild(form.node); }
      p.appendChild(el('h3', { text: 'Analyses' }));
      p.appendChild(pagedTable('/api/ca/analyses', [{ key: 'q', label: 'Search policy' }, { key: 'monitor', label: 'Monitor' }], [
        { key: 'CreatedAtUtc', label: 'When', type: 'date' }, { key: 'DisplayName', label: 'Policy' }, { key: 'PolicyState', label: 'State', type: 'cat' }, { key: 'Mode', label: 'Method', type: 'cat' },
        { key: 'InScope', label: 'In scope', type: 'num' }, { key: 'Impacted', label: 'Impacted', type: 'num', cls: function (r) { return r.Impacted > 0 ? 'c-danger' : ''; } }, { key: 'Errors', label: 'Errors', type: 'num' },
        { key: 'Monitor', label: 'Monitor', type: 'cat' }, { key: 'AnalysisId', label: '', render: function (r) { return el('a', { href: '#ca/' + r.AnalysisId, text: 'users' }); } }]));
      p.appendChild(el('h3', { text: 'Monitors' }));
      // CA-MONPEND: a save the engine has not applied yet is not in the table - say it is on its way
      if ((all[1].pending || []).length) p.appendChild(el('div', { class: 'bar bar-info' }, caPendingText(all[1].pending) + ' ', el('button', { type: 'button', class: 'link', text: 'Reload', onclick: function () { render(); } })));
      p.appendChild(guideMore('A monitor is a saved analysis that runs on a schedule and mails when users are impacted. Edit loads a monitor into the form above to change it.',
        'Several run side by side, e.g. one per persona (Users-Internal, Admins, ...) and one for the global policies (CA00x). A persona takes all its policies, also ones added later. The alert mail goes to the monitor\'s own recipients (a team) or else to the alert recipients in Settings.'));
      var mcols = [{ key: 'Name', label: 'Monitor' }, { key: 'Schedule', label: 'Schedule' }, { key: 'Enabled', label: 'On', type: 'cat' },
        { key: 'Definition', label: 'Policies', wrap: true, render: function (m) { try { var d = JSON.parse(m.Definition); var ids = (d.policyIds || []).length; var old = (d.policyPrefixes || []).concat(d.policyPatterns || []); return [].concat((d.personas || []).map(function (x) { return 'persona ' + x; }), ids ? [ids + ' picked'] : [], old.length ? ['older series ' + old.join(', ')] : [], (d.excludePolicyIds || []).length ? [d.excludePolicyIds.length + ' left out'] : []).join(', ') + ((d.alertTo || []).length ? ' · alert to ' + d.alertTo.join(', ') : ''); } catch (e) { return ''; } } },
        { key: 'LastStartedUtc', label: 'Last start', type: 'date' }, { key: 'LastStartResult', label: 'Result', wrap: true }];
      if (admin) mcols.push({ key: '_e', label: '', render: function (m) { return el('span', null, el('button', { type: 'button', class: 'link', text: 'Edit', onclick: function () { form.load(m.Name); } }),
        el('button', { type: 'button', class: 'link', text: 'Delete', onclick: function () { withReason('Delete monitor ' + m.Name, 'Its analyses stay.', function (reason) { return api('DELETE', '/api/ca/monitors/' + encodeURIComponent(m.Name), { reason: reason }); }); } })); } });
      p.appendChild(table(data.monitors, mcols, { sort: 'Name', dir: 1, empty: 'No monitor yet.', bulk: admin ? [{ label: 'Delete', run: function (rows) { bulkAction('Delete monitors', 'Their analyses stay.', rows, function (m, reason) { return api('DELETE', '/api/ca/monitors/' + encodeURIComponent(m.Name), { reason: reason }); }); } }] : [] }));
    });
  }
  // CA-MONADD on the Conditional Access page: the selected policies into / out of a monitor - pick the monitor, ONE
  // confirmation, ONE change of that monitor. CA-LIMITS (owner 2026-11-02: "fix all 4 limits"): Remove takes out ANY
  // policy - a single-picked one is unpicked; one that comes through a persona or an older series rule goes on the
  // monitor's own "left out" list (excludePolicyIds). Add takes a left-out policy back. The confirmation says per policy
  // what happens.
  function caMonitorPick(kind, sel) {
    Promise.all([api('GET', '/api/ca/monitors'), api('GET', '/api/ca/policies'), api('GET', '/api/ca/personas')]).then(function (all) {
      var mons = all[0].rows || [], waiting = all[0].pending || [];
      // CA-MONPEND (owner 2026-11-05: "nothing happens when i click add to monitor"): a saved monitor the engine has not
      // applied yet is not in the list - say so instead of "no monitor"; a monitor with a change still waiting is not
      // changed again (this PUT would overwrite it)
      var waitFor = function (n) { return waiting.filter(function (w) { return String(w.Name).toLowerCase() === String(n).toLowerCase(); }).length > 0; };
      if (!mons.length) { notice(waiting.length ? caPendingText(waiting) + ' Try again when it is applied.' : 'No monitor yet - make one on the CA Policy Analyzer page (Save as monitor).', 'warn'); return; }
      var pols = all[1].rows || [], takes = {};
      (all[2].rows || []).forEach(function (pe) { takes[pe.name.toLowerCase()] = (pe.takes || []).map(function (x) { return String(x).toLowerCase(); }); });
      var d = el('dialog', { class: 'rg-dlg', 'aria-label': 'Pick the monitor' }); document.body.appendChild(d);
      var close = function () { if (d.open) d.close(); if (d.parentNode) d.parentNode.removeChild(d); };
      d.addEventListener('close', function () { if (d.parentNode) d.parentNode.removeChild(d); });
      var pick = el('select', { 'aria-label': 'Monitor' }, mons.map(function (m) { return el('option', { value: m.Name, text: m.Name + (m.Enabled ? '' : ' (off)') + (waitFor(m.Name) ? ' (a change takes effect within 5 minutes)' : '') }); }));
      d.appendChild(el('h3', { text: (kind === 'add' ? 'Add ' : 'Remove ') + fmtNum(sel.length) + ' policy(ies) ' + (kind === 'add' ? 'to' : 'from') + ' a monitor' }));
      d.appendChild(el('div', { class: 'form' }, el('label', null, 'Monitor ', pick)));
      d.appendChild(el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close }), el('button', { type: 'button', text: 'Next', onclick: function () {
        var m = mons.filter(function (x) { return x.Name === pick.value; })[0]; close(); if (!m) return;
        if (waitFor(m.Name)) { notice('Monitor ' + m.Name + ' has a change that takes effect within 5 minutes - try again after that, so this change does not overwrite it.', 'warn'); return; }
        var def = {}; try { def = JSON.parse(m.Definition || '{}') || {}; } catch (e) { def = {}; }
        var plan = caMonitorPlan(kind, def, sel, takes, pols);
        if (!plan.changed) { notice(plan.lines.join(' '), 'warn'); return; }
        var title = (kind === 'add' ? 'Add to monitor ' : 'Remove from monitor ') + m.Name + ': ' + plan.summary;
        withReason(title, plan.lines.join('\n') + '\n' + (kind === 'add' ? 'It analyses them from its next run - read only.' : 'The policies themselves stay as they are.'), function (reason) {
          return api('PUT', '/api/ca/monitors/' + encodeURIComponent(m.Name), { definition: plan.def, schedule: m.Schedule, enabled: !!m.Enabled, reason: reason }); });
      } })));
      d.showModal();
    }).catch(function (e) { notice('Could not read the monitors: ' + e.message, 'warn'); });
  }
  // CA-MONPEND: the monitor saves / deletes the engine has not applied yet, in one sentence
  function caPendingText(waiting) {
    return 'Taking effect within 5 minutes: ' + waiting.map(function (w) {
      return (w.Method === 'DELETE' ? 'delete' : 'save') + ' monitor ' + w.Name + ' (requested ' + fmtTime(w.RequestedAtUtc) + (w.RequestedBy ? ' by ' + w.RequestedBy : '') + ')'; }).join('; ') + '.';
  }
  // the change to ONE monitor's definition and a plain line per policy - kept apart from the dialog so it can be read
  // on its own: { def, changed, lines, summary }
  function caMonitorPlan(kind, def, sel, takes, pols) {
    var lc = function (x) { return String(x).toLowerCase(); };
    var nd = JSON.parse(JSON.stringify(def || {}));
    var ids = (nd.policyIds || []).map(lc), out = (nd.excludePolicyIds || []).map(lc);
    var nameOf = {}; (pols || []).forEach(function (p) { nameOf[lc(p.PolicyId)] = p.DisplayName; });
    // through what else the monitor takes a policy: a persona it names, or an older series rule
    var via = function (r) {
      var id = lc(r.PolicyId), why = [];
      (nd.personas || []).forEach(function (pn) { if ((takes[lc(pn)] || []).indexOf(id) >= 0) why.push('persona ' + pn); });
      var rules = (nd.policyPrefixes || []).concat(nd.policyPatterns || []);
      if (rules.some(function (x) { return caRuleMatch(r.DisplayName, x); }) || (nd.policyNames || []).some(function (x) { return lc(x) === lc(r.DisplayName); })) why.push('an older series rule');
      return why;
    };
    var lines = [], n = { added: 0, back: 0, unpicked: 0, left: 0, none: 0 };
    sel.forEach(function (r) {
      var id = lc(r.PolicyId), nm = r.DisplayName || nameOf[id] || id, why = via(r), isPicked = ids.indexOf(id) >= 0, isOut = out.indexOf(id) >= 0;
      if (kind === 'add') {
        if (isOut) { out = out.filter(function (x) { return x !== id; }); if (!why.length && !isPicked) ids.push(id); n.back++; lines.push(nm + ': taken back (it was left out of this monitor).'); }
        else if (isPicked || why.length) { n.none++; lines.push(nm + ': in it already' + (why.length ? ' (through ' + why.join(', ') + ')' : '') + ' - nothing changes.'); }
        else { ids.push(id); n.added++; lines.push(nm + ': added.'); }
      } else {
        if (isOut) { n.none++; lines.push(nm + ': left out already - nothing changes.'); return; }
        if (!isPicked && !why.length) { n.none++; lines.push(nm + ': not in this monitor - nothing changes.'); return; }
        if (isPicked) ids = ids.filter(function (x) { return x !== id; });
        if (why.length) { out.push(id); n.left++; lines.push(nm + ': left out of this monitor' + (isPicked ? ' and unpicked' : '') + ' (it comes through ' + why.join(', ') + ').'); }
        else { n.unpicked++; lines.push(nm + ': removed (it was picked one by one).'); }
      }
    });
    nd.policyIds = ids; nd.excludePolicyIds = out;
    var parts = kind === 'add' ? [[n.added, 'added'], [n.back, 'taken back'], [n.none, 'in it already']] : [[n.unpicked, 'removed'], [n.left, 'left out'], [n.none, 'unchanged']];
    return { def: nd, changed: kind === 'add' ? (n.added + n.back) > 0 : (n.unpicked + n.left) > 0, lines: lines,
      summary: parts.filter(function (x) { return x[0]; }).map(function (x) { return fmtNum(x[0]) + ' ' + x[1]; }).join(', ') };
  }  function drawCaAnalysis(p, id) {
    var all = false;
    var host = el('div');
    var load = function () {
      clear(host);
      return api('GET', '/api/ca/analyses/' + encodeURIComponent(id) + '?pageSize=1').then(function (j) {
        var a = j.analysis;
        host.appendChild(el('h2', { text: a.DisplayName + ' - ' + (a.Mode === 'SignInLogs' ? 'observed (sign-in logs)' : 'predicted (What-If)') }));
        host.appendChild(el('div', { class: 'cards' }, card(a.InScope, 'in scope'), card(a.Impacted, 'impacted (blocked / challenged)', a.Impacted > 0), card(a.NotImpacted, 'not impacted'), card(a.Errors, 'errors', a.Errors > 0)));
        host.appendChild(el('p', null, 'State ' + textOf(a.PolicyState) + '. ', a.WindowStartUtc ? 'Window ' : '', a.WindowStartUtc ? timeEl(a.WindowStartUtc) : null, a.WindowStartUtc ? ' - ' : '', a.WindowEndUtc ? timeEl(a.WindowEndUtc) : null, '. Analyzed ', timeEl(a.CreatedAtUtc), a.Monitor ? ' by monitor ' + a.Monitor : '', '.'));
        var notes = [].concat(JSON.parse(a.WarningsJson || '[]'), JSON.parse(a.UnresolvedJson || '[]').map(function (x) { return 'not simulated: ' + x; }));
        if (notes.length) host.appendChild(el('ul', { class: 'hints' }, notes.map(function (n) { return el('li', { text: n }); })));
        var toggle = el('button', { type: 'button', class: 'secondary', text: all ? 'Only impacted users' : 'All in-scope users', onclick: function () { all = !all; load(); } });
        host.appendChild(el('div', { class: 'toolbar' }, toggle, el('a', { href: '/api/ca/analyses/' + encodeURIComponent(id) + '/export', text: 'Export CSV (every user)' }), ' ',
      el('a', { href: '/api/ca/analyses/' + encodeURIComponent(id) + '/export?format=xlsx', text: 'Excel' }), ' ',
      el('a', { href: '/api/ca/analyses/' + encodeURIComponent(id) + '/export?format=html', text: 'HTML' })));
        host.appendChild(pagedTable('/api/ca/analyses/' + encodeURIComponent(id), [{ key: 'q', label: 'Search user or classification' }, { key: 'all', hidden: true, value: all ? '1' : '' }], [
          { key: 'DisplayName', label: 'User' }, { key: 'UserPrincipalName', label: 'UPN' }, { key: 'Classification', label: 'Result', type: 'cat', cls: function (r) { return r.Impacted ? 'c-danger' : ''; } },
          { key: 'Reason', label: 'Why', wrap: true }, { key: 'GrantControls', label: 'Controls' }, { key: 'LastSignInUtc', label: 'Last sign-in', type: 'date' }, { key: 'Country', label: 'Country', type: 'cat' },
          { key: 'Application', label: 'App' }, { key: 'DeviceOS', label: 'OS', type: 'cat' }, { key: 'ClientApp', label: 'Client', type: 'cat' }, { key: 'SignInCount', label: 'Sign-ins', type: 'num' }, { key: 'FailureReason', label: 'Failure', wrap: true }]));
      });
    };
    p.appendChild(host);
    return load();
  }

  // ---- the identity report (DESIGN §5.4; owner 2026-10-31: "gui view with filters", "lots of relevant views", "that
  // shows gaps", "similar to excel pivots", "save views like fx si can"). Read only: the engine's last snapshot.
  var ID_OPS = [['contains', 'contains'], ['notContains', 'does not contain'], ['equals', 'is'], ['startsWith', 'starts with'], ['anyOf', 'is one of'], ['atLeast', 'at least'], ['atMost', 'at most']];
  var ID_SEV_CLS = { High: 'c-danger', Medium: 'c-warning', Low: '', Info: 'smeta' };
  function newUuid() { if (window.crypto && crypto.randomUUID) return crypto.randomUUID(); return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function (c) { var r = Math.random() * 16 | 0; return (c === 'x' ? r : (r & 3 | 8)).toString(16); }); }
  // ID-ACTIONS (owner 2026-11-03: "we need a way to add 4 fields per user: notes + action (dropdwn) like disable, delete,
  // investigate, remove sync cloud + ActionWho (text field) + ActionStatus (not started, in progress, closed). it must be
  // possible to do multiselect"): one dialog for many users; a field left on "leave as it is" is not changed
  function idActionDialog(lists, what, body) {
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': 'Set action' });
    var closed = false;
    var close = function () { if (closed) return; closed = true; try { d.close(); } catch (e) { /* closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    var KEEP = '__keep', CLEAR = '';
    var pick = function (vals) { return el('select', null, [el('option', { value: KEEP, text: '(leave as it is)' }), el('option', { value: CLEAR, text: '(clear)' })].concat(vals.map(function (v) { return el('option', { value: v, text: v }); }))); };
    var act = pick(lists.actions || []), stat = pick(lists.states || []);
    var who = el('input', { type: 'text', maxlength: 200, placeholder: '(leave as it is) - e.g. the AD team / a name', style: 'width:100%' });
    var notes = el('textarea', { rows: 3, maxlength: 2000, placeholder: '(leave as it is) - e.g. service account, not needed in the cloud: take it out of the sync scope', style: 'width:100%' });
    var clrWho = el('input', { type: 'checkbox' }), clrNotes = el('input', { type: 'checkbox' });
    d.appendChild(el('h3', { text: 'Set action on ' + what }));
    d.appendChild(el('div', { class: 'guide', text: 'A record for follow-up, kept per user across report runs and shown in every view (filter, sort, pivot, export). Nothing in the tenant or AD changes.' }));
    [['Action', act], ['Status', stat]].forEach(function (x) { d.appendChild(el('label', { class: 'fld' }, el('span', { text: x[0] }), x[1])); });
    d.appendChild(el('label', { class: 'fld' }, el('span', { text: 'Who (responsible)' }), who, el('label', null, clrWho, ' clear it')));
    d.appendChild(el('label', { class: 'fld' }, el('span', { text: 'Notes' }), notes, el('label', null, clrNotes, ' clear it')));
    var go = el('button', { type: 'button', text: 'Set' });
    go.addEventListener('click', function () {
      var set = {};
      if (act.value !== KEEP) set.action = act.value;
      if (stat.value !== KEEP) set.actionStatus = stat.value;
      if (clrWho.checked) set.actionWho = ''; else if (who.value.trim()) set.actionWho = who.value.trim();
      if (clrNotes.checked) set.notes = ''; else if (notes.value.trim()) set.notes = notes.value.trim();
      if (!Object.keys(set).length) { notice('Nothing to change: pick an action, a status, a name or a note.', 'warn'); return; }
      close();
      withReason('Set action on ' + what, 'Sets the follow-up fields only - nothing in the tenant or AD changes.', function (reason) { body.set = set; body.reason = reason; return api('POST', '/api/identity/actions', body); });
    });
    d.appendChild(el('div', { class: 'toolbar' }, go, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close })));
    document.body.appendChild(d); d.showModal();
  }
  // ADMIN-WALK (2026-11-05): the identity report's columns by readable names, not their internal property names
  var ID_COL_LABELS = { Id: 'Object id', UserPrincipalName: 'UPN', IsMfaRegistered: 'MFA registered', ActionWho: 'Action by', ActionStatus: 'Action status', UserAuthMethodType: 'Authentication tag', UserClassification: 'Classification tag', MfaStrength: 'MFA strength',
    OnPremisesSyncEnabled: 'Synced from AD', AccountEnabled: 'Account on', LastSignInUtc: 'Last sign-in', CreatedDateTime: 'Created', DisplayName: 'Name' };
  function idColLabel(c) {
    if (ID_COL_LABELS[c]) return ID_COL_LABELS[c];
    var s = String(c).replace(/_/g, ' ').replace(/^Is(?=[A-Z])/, '').replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2').replace(/\bUtc\b/, '').trim();
    return s.charAt(0).toUpperCase() + s.slice(1).toLowerCase().replace(/\b(mfa|ad|upn|id|ou|sspr|fido2?|tap|whfb|ca|pim|os|ext\d*)\b/g, function (w) { return w.toUpperCase(); });
  }
  // ADMIN-WALK-2: the audit trail in words - the action's area, then what was done; a target "Entity|key" as "Entity key";
  // the change as before -> after per field (never two raw JSON blobs)
  var AUDIT_AREA = { '': 'Area: any', access: 'Access', setting: 'Settings', rule: 'Tagging rules', rules: 'Tagging rules', tagtype: 'Tag types', tagvalue: 'Tag values', condition: 'Condition types', scope: 'Saved scopes',
    queue: 'Commit queue', job: 'Jobs', run: 'Jobs', tamper: 'Tamper', mail: 'Mail', audit: 'Audit', changes: 'Tag changes', runs: 'Runs', auth: 'Sign-in', web: 'Web requests', guard: 'Guards', identity: 'Identity report',
    ca: 'Conditional Access', setup: 'Setup', update: 'Update', support: 'Invardia support', backup: 'Backups', v1import: 'Import v1', worker: 'Hybrid worker', optional: 'Optional components', onboarding: 'Get started', config: 'Configuration', directory: 'People and group search',
    view: 'Saved views', breakglass: 'Break-glass list' };
  var AUDIT_TEXT = { 'auth.signin': 'Signed in', 'auth.request.refused': 'Sign-in refused', 'web.request.refused': 'Request refused', 'guard.trip': 'A guard stopped a change', 'identity.view': 'Looked at the identity report',
    'ca.analysis.view': 'Looked at an analysis', 'queue.stage': 'Staged a change', 'queue.commit': 'Committed changes', 'queue.discard': 'Discarded changes', 'queue.discard-all': 'Discarded every waiting change',
    'job.run.request': 'Asked for a job run', 'job.test.request': 'Started a test run', 'job.golive.request': 'Went live', 'job.run.undo': 'Undid a tagging run', 'config.request': 'Saved a change',
    'tamper.event.accept': 'Accepted a foreign change', 'tamper.event.accept.request': 'Asked to accept a foreign change', 'tamper.event.restore.request': 'Asked to restore a value', 'tamper.event.restore': 'Restored a value' };
  function auditActionText(a) {
    var s = textOf(a); if (AUDIT_TEXT[s]) return AUDIT_TEXT[s];
    var parts = s.split('.'), area = AUDIT_AREA[parts[0]] || parts[0];
    return area + ': ' + parts.slice(1).join(' ').replace(/-/g, ' ');
  }
  // GUI-WALK round 2 ("the audit's raw ids and API paths -> summaries"): a request target ("POST /api/capolicies/policies/
  // <id>/adopt") in words, ids shortened; the full target stays on the cell's hover
  var AUDIT_ROUTE_TEXT = [
    [/^POST \/api\/queue\/commit$/, function () { return 'Commit the queue'; }],
    [/^POST \/api\/capolicies\/policies\/([^/]+)\/(adopt|release)$/, function (m) { return (m[2] === 'adopt' ? 'Adopt' : 'Release') + ' CA policy ' + auditShortId(m[1]); }],
    [/^POST \/api\/worker\/retry$/, function () { return 'Retry the worker\'s failed items'; }],
    [/^(PUT|DELETE) \/api\/ca\/monitors\/([^/]+)$/, function (m) { return (m[1] === 'PUT' ? 'Save' : 'Delete') + ' monitor ' + auditDecode(m[2]); }],
    [/^\/api\/identity\/rows\|view=(.+)$/, function (m) { return 'Identity report: ' + m[1].replace(/_/g, ' '); }],
    [/^\/api\/identity$/, function () { return 'Identity report'; }]];
  function auditShortId(s) { return /^[0-9a-f]{8}-[0-9a-f-]{27}$/i.test(s) ? s.substring(0, 8) + '…' : auditDecode(s); }
  function auditDecode(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }
  function auditTargetWords(s) {
    for (var k = 0; k < AUDIT_ROUTE_TEXT.length; k++) { var m = AUDIT_ROUTE_TEXT[k][0].exec(s); if (m) return AUDIT_ROUTE_TEXT[k][1](m); }
    var p = /^(GET |POST |PUT |PATCH |DELETE )?\/api\/(.+)$/.exec(s);
    if (p) { var verb = { 'PUT ': 'Save ', 'PATCH ': 'Change ', 'DELETE ': 'Delete ' }[p[1] || ''] || ''; return verb + p[2].split(/[/|]/).map(function (x) { return /^[0-9a-f]{8}-[0-9a-f-]{27}$/i.test(x) ? auditShortId(x) : auditDecode(x).replace(/[-_=]/g, ' '); }).join(' › '); }
    var i = s.indexOf('|'); return i > 0 ? s.substring(0, i).replace(/([a-z])([A-Z])/g, '$1 $2') + ' ' + s.substring(i + 1) : s;
  }
  function auditTargetText(t) { var s = textOf(t), w = auditTargetWords(s); return w === s ? s : el('span', { title: s, text: w }); }
  function auditChange(r) {
    var pj = function (s) { if (!s) return null; try { return JSON.parse(s); } catch (e) { return undefined; } };
    var b = pj(r.BeforeJson), a = pj(r.AfterJson);
    if (b === undefined || a === undefined) return textOf((r.BeforeJson ? r.BeforeJson + ' -> ' : '') + (r.AfterJson || ''));
    if (!b && !a) return '';
    var isObj = function (x) { return x && typeof x === 'object' && !Array.isArray(x); };
    if (!isObj(b) && !isObj(a)) return (b !== null ? qdVal(b) + ' -> ' : '') + qdVal(a);
    var keys = {}; [b, a].forEach(function (o) { if (isObj(o)) Object.keys(o).forEach(function (k) { if (!QD_SKIP[k]) keys[k] = 1; }); });
    var rows = Object.keys(keys).filter(function (k) { return !b || !a || qdVal(isObj(b) ? b[k] : undefined) !== qdVal(isObj(a) ? a[k] : undefined); });
    if (!rows.length) return el('span', { class: 'smeta', text: 'no field changed' });
    return el('table', { class: 'qd' }, el('tbody', null, rows.slice(0, 12).map(function (k) {
      return el('tr', { class: 'qd-changed' }, el('th', { text: k }), el('td', { class: 'qd-before', text: b ? qdVal(isObj(b) ? b[k] : undefined) : '' }), el('td', { class: 'qd-after', text: a ? qdVal(isObj(a) ? a[k] : undefined) : '' }));
    }), rows.length > 12 ? el('tr', null, el('td', { colspan: '3', class: 'smeta', text: '+' + (rows.length - 12) + ' more field(s) - Export CSV has every value' })) : null));
  }
  // ADMIN-WALK-2: Graph's authentication method names in words ("microsoftAuthenticatorPush" -> "Microsoft Authenticator (push)")
  var ID_METHOD_TEXT = { microsoftAuthenticatorPush: 'Microsoft Authenticator (push)', microsoftAuthenticatorPasswordless: 'Microsoft Authenticator (passwordless)', softwareOneTimePasscode: 'Authenticator code (software)',
    hardwareOneTimePasscode: 'Hardware token code', mobilePhone: 'Phone (SMS / call)', alternateMobilePhone: 'Alternate phone', officePhone: 'Office phone', email: 'Email', fido2: 'FIDO2 security key',
    passKeyDeviceBound: 'Passkey (device-bound)', passKeyDeviceBoundAuthenticator: 'Passkey in Microsoft Authenticator', passKeyDeviceBoundWindowsHello: 'Passkey (Windows Hello)', windowsHelloForBusiness: 'Windows Hello for Business',
    temporaryAccessPass: 'Temporary Access Pass', securityQuestion: 'Security questions', appPassword: 'App password', password: 'Password', microsoftAuthenticatorOath: 'Authenticator code', macOsSecureEnclaveKey: 'macOS platform SSO key' };
  // 2.1.90 UX-C (owner 2026-12-05 "messages is not customer fiendly"): an authentication strength's combinations
  // (Graph's authenticationMethodModes, "fido2", "password,microsoftAuthenticatorPush") in the Entra admin center's names
  var AUTH_MODE_TEXT = { password: 'Password', voice: 'Voice call', sms: 'SMS', hardwareOath: 'Hardware OATH token', softwareOath: 'Software OATH token',
    fido2: 'FIDO2 security key', windowsHelloForBusiness: 'Windows Hello for Business', microsoftAuthenticatorPush: 'Microsoft Authenticator (push)',
    deviceBasedPush: 'Microsoft Authenticator (passwordless phone sign-in)', temporaryAccessPassOneTime: 'Temporary Access Pass (one-time use)',
    temporaryAccessPassMultiUse: 'Temporary Access Pass (multi-use)', temporaryAccessPass: 'Temporary Access Pass', microsoftAuthenticator: 'Microsoft Authenticator',
    email: 'Email one-time passcode', x509CertificateSingleFactor: 'Certificate-based authentication (single-factor)',
    x509CertificateMultiFactor: 'Certificate-based authentication (multifactor)', federatedSingleFactor: 'Federated single-factor', federatedMultiFactor: 'Federated multifactor', qrCodePin: 'QR code' };
  // only the list after "allowed combinations:" / "combinations:" is turned into names (plain words elsewhere stay as they are)
  function authMethodWords(t) {
    var one = function (c) { return c.split(',').map(function (w) { w = w.trim(); return AUTH_MODE_TEXT[w] || ID_METHOD_TEXT[w] || w; }).join(' and '); };
    return String(t === null || t === undefined ? '' : t).replace(/(combinations: )(.*)$/, function (m, a, rest) {
      return a + rest.split(' -> ').map(function (side) { return side.split(' + ').map(one).join(' + '); }).join(' -> ');
    });
  }
  function idValText(col, v) {
    var s = String(v);
    if (!/method/i.test(String(col))) return s;
    return s.split(/\s*[,;]\s*/).map(function (x) { return ID_METHOD_TEXT[x] || x; }).join(', ');
  }
  function idObjectDialog(r, kind, types) {
    // one person / device of the report: every value it has, and "Test run on this ..." (the tagging rules on just them)
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': r.DisplayName || r.UserPrincipalName || 'Object' });
    var close = function () { try { d.close(); } catch (e) { /* closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    var ot = kind === 'Device' ? 'Device' : 'User';
    d.appendChild(el('h3', { text: textOf(r.DisplayName || r.UserPrincipalName || r.Id) }));
    var dl = el('dl', { class: 'info' });
    Object.keys(r).sort(function (a, b) { return idColLabel(a).localeCompare(idColLabel(b)); }).forEach(function (k) {
      var v = r[k]; if (v === null || v === undefined || v === '') return;
      dl.appendChild(el('dt', { text: idColLabel(k) })); dl.appendChild(el('dd', null, (types || {})[k] === 'date' ? timeEl(v) : document.createTextNode(v === true ? 'yes' : v === false ? 'no' : idValText(k, v))));
    });
    d.appendChild(el('div', { class: 'rg-dlgscroll' }, dl));
    var acts = el('div', { class: 'toolbar' });
    var who = ot === 'User' ? (r.UserPrincipalName || r.Id) : (r.DisplayName || r.Id);
    if (isRole('Admin') && who) acts.appendChild(el('button', { type: 'button', text: 'Test run on this ' + (ot === 'User' ? 'user' : 'device'), onclick: function () {
      close(); api('GET', '/api/rules?' + qs({ objectType: ot })).then(function (x) { openTestRun(ot, x.tagTypes.filter(function (t) { return t.enabled; }).map(function (t) { return t.name; }), { kind: 'Objects', values: [who] }); }); } }));
    // ADMIN-WALK-2: the tag changes of THIS person / device, not all changes
    acts.appendChild(el('a', { href: '#changes/q:' + encodeURIComponent(textOf(ot === 'User' ? (r.UserPrincipalName || r.DisplayName) : r.DisplayName) || r.Id), text: 'Tag changes of this ' + (ot === 'User' ? 'user' : 'device') }));
    acts.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close }));
    d.appendChild(acts);
    document.body.appendChild(d); d.showModal();
  }
  function drawIdentity(p, arg) {
    return Promise.all([api('GET', '/api/identity'), api('GET', '/api/identity/saved')]).then(function (res) {
      var j = res[0], saved = res[1].rows || [];
      var views = j.views || [], byName = {}; views.forEach(function (v) { byName[v.name] = v; });
      var prev = (j.history || [])[1], prevCounts = {}; try { prevCounts = prev ? JSON.parse(prev.ViewCountsJson || '{}') : {}; } catch (e) { }
      var admin = isRole('Admin'), superAdmin = isRole('SuperAdmin');
      // the header: the snapshot, what it could not see, Run now
      var head = el('div', { class: 'toolbar' });
      if (j.snapshot) head.appendChild(el('span', null, 'Snapshot ', timeEl(j.snapshot.CreatedAtUtc), ' · ' + fmtNum(j.snapshot.Users) + ' users · ' + fmtNum(j.snapshot.Devices) + ' devices'));
      else head.appendChild((j.enabled ? el('span', { text: 'No snapshot yet - Run now, or wait for the schedule (Jobs).' }) : el('span', null, 'The identity report is off - switch it on in ', el('a', { href: '#settings/IdentityReport', text: 'Settings > Identity report' }), '.')));
      if (j.ad) head.appendChild(el('span', { class: 'count', text: j.ad.RefreshedAtUtc ? ' · AD read ' + fmtTime(j.ad.RefreshedAtUtc) + (j.ad.Users ? ' (' + fmtNum(j.ad.Users) + ' users)' : '') : ' · AD not read yet (needs the hybrid worker)' }));
      if (admin && j.enabled) head.appendChild(el('button', { type: 'button', text: 'Run now', onclick: function () { withReason('Run the identity report now', 'Read only: nothing in the tenant or AD is changed. The page shows the new snapshot when it is done (a few minutes).', function (reason) { return api('POST', '/api/identity/run', { reason: reason }); }, { readOnly: true }); } }));
      p.appendChild(head);
      var notes = []; try { notes = JSON.parse((j.snapshot && j.snapshot.NotesJson) || '[]'); } catch (e) { }
      if (notes.length) p.appendChild(el('ul', { class: 'hints' }, notes.map(function (n) { return el('li', { text: n }); })));
      if (!j.snapshot) return;
      var gapsOf = function (sev) { return views.filter(function (v) { return v.severity === sev && v.count > 0; }); };
      var sum = function (a) { return a.reduce(function (t, v) { return t + v.count; }, 0); };
      p.appendChild(el('div', { class: 'cards' },
        card(gapsOf('High').length, 'High gaps open (' + fmtNum(sum(gapsOf('High'))) + ' objects)', gapsOf('High').length > 0),
        card(gapsOf('Medium').length, 'Medium gaps open (' + fmtNum(sum(gapsOf('Medium'))) + ' objects)'),
        card(gapsOf('Low').length, 'Low gaps open'), card(j.snapshot.Users, 'users'), card(j.snapshot.Devices, 'devices')));

      var layout = el('div', { class: 'idlayout' }), nav = el('nav', { class: 'idnav', 'aria-label': 'Views' }), pane = el('div', { class: 'idpane' });
      layout.appendChild(nav); layout.appendChild(pane); p.appendChild(layout);
      var active = null;
      var navItem = function (label, count, sev, delta, onClick, key) {
        var b = el('button', { type: 'button', class: 'idnav-item' + (active === key ? ' on' : ''), onclick: function () { active = key; Array.prototype.forEach.call(nav.querySelectorAll('.idnav-item'), function (x) { x.classList.remove('on'); }); b.classList.add('on'); onClick(); } },
          // owner 2026-11-09 ("what does the colos mean"): a view's name is coloured by its severity ONLY when it finds
          // something - a High check with 0 stays plain (red = needs you, framework §12.5); the severity is in the tooltip
          el('span', { class: 'idnav-l ' + (count > 0 ? (ID_SEV_CLS[sev] || '') : (sev === 'Info' ? 'smeta' : '')), title: sev ? sev + ' severity' + (count > 0 ? '' : ' - nothing found') : null, text: label }),
          count === null || count === undefined ? null : el('span', { class: 'badge' + (sev === 'High' && count > 0 ? ' danger' : ''), text: fmtNum(count) }),
          delta ? el('span', { class: 'iddelta ' + (delta > 0 ? 'c-danger' : 'c-good'), title: 'since the previous snapshot', text: (delta > 0 ? '+' : '') + fmtNum(delta) }) : null);
        b.setAttribute('data-key', key);
        return b;
      };
      // saved views first, then the open gaps by severity, then every view by topic, then the ready-made pivots
      var mine = saved.filter(function (s) { return !s.Shared; }), shared = saved.filter(function (s) { return s.Shared; });
      var openSaved = function (s) { var d = {}; try { d = JSON.parse(s.Definition); } catch (e) { } openView(d.base, d, s); };
      if (shared.length) { nav.appendChild(el('h4', { text: 'Shared views' })); shared.forEach(function (s) { nav.appendChild(navItem(s.Name + (s.IsDefault ? ' (default)' : ''), null, '', 0, function () { openSaved(s); }, 'saved:' + s.ViewId)); }); }
      if (mine.length) { nav.appendChild(el('h4', { text: 'My views' })); mine.forEach(function (s) { nav.appendChild(navItem(s.Name, null, '', 0, function () { openSaved(s); }, 'saved:' + s.ViewId)); }); }
      var groups = []; views.forEach(function (v) { if (groups.indexOf(v.group) < 0) groups.push(v.group); });
      var sevOrder = { High: 0, Medium: 1, Low: 2, Info: 3, '': 4 };
      groups.forEach(function (g) {
        nav.appendChild(el('h4', { text: g }));
        views.filter(function (v) { return v.group === g; }).sort(function (a, b) { return (sevOrder[a.severity] - sevOrder[b.severity]) || ((b.count || 0) - (a.count || 0)); }).forEach(function (v) {
          var d = (prevCounts[v.name] !== undefined && v.count !== null) ? v.count - prevCounts[v.name] : 0;
          nav.appendChild(navItem(v.title, v.count, v.severity, v.severity && v.severity !== 'Info' ? d : 0, function () { openView(v.name, null, null); }, 'view:' + v.name));
        });
      });
      if ((j.pivots || []).length) {
        nav.appendChild(el('h4', { text: 'Pivots' }));
        j.pivots.forEach(function (pv) { nav.appendChild(navItem(pv.Title, null, '', 0, function () { openPivot(pv); }, 'pivot:' + pv.Name)); });
      }
      // V1-PARITY P11: v1's exposure lists (Log Analytics: the report's users + the Entra sign-in logs), read after each run
      nav.appendChild(el('h4', { text: 'Exposure (Log Analytics)' }));
      [['service', 'Service accounts'], ['shared', 'Shared device users']].forEach(function (s) { nav.appendChild(navItem(s[1], null, '', 0, function () { openExposure(s[0], s[1]); }, 'exposure:' + s[0])); });

      function openExposure(set, label) {
        clear(pane);
        pane.appendChild(el('h3', { text: 'Exposure: ' + label }));
        pane.appendChild(el('div', { class: 'guide', text: 'v1\'s exposure reports: the report\'s users go to Log Analytics (EntraUsersMetadata_CL) after each run, and these lists are read back with the Entra sign-in logs of the last 90 days - who signs in from a trusted or a non-trusted location, and who did not sign in at all.' }));
        var box = el('div'); pane.appendChild(box);
        api('GET', '/api/identity/exposure').then(function (x) {
          if (!x.enabled || !x.setUp) {
            box.appendChild(el('div', { class: 'bar bar-info', text: !x.setUp ? 'Not set up: run Initialize-EpsLogAnalytics.ps1 (it makes the table, the endpoint, the rule and the two rights Entra Policy Suite needs in your workspace), then switch on Settings > Identity report > Send the report to Log Analytics.' : 'Off: switch on Settings > Identity report > Send the report to Log Analytics (a SuperAdmin). The lists are read after the next report run.' }));
            if (!x.run) return;
          }
          if (!x.run) { box.appendChild(el('div', { class: 'empty', text: 'Not read yet - the lists come after the next report run.' })); return; }
          var r = x.run;
          box.appendChild(el('p', null, 'Read ', timeEl(r.checkedAtUtc), ' · upload: ', el('span', { class: r.uploadOk ? 'c-good' : 'c-danger', text: r.uploadText || '-' })));
          if (r.note) box.appendChild(el('div', { class: 'bar bar-info', text: r.note }));
          box.appendChild(el('div', { class: 'toolbar' }, el('a', { href: '/api/identity/exposure/export?' + qs({ set: set }), text: 'Excel (these four lists)' })));
          x.lists.filter(function (l) { return l.set === set; }).forEach(function (l) {
            box.appendChild(el('h4', { text: l.title + (l.count === null ? '' : ' (' + fmtNum(l.count) + (l.truncated ? ', the first 5,000' : '') + ')') }));
            if (l.error) { box.appendChild(el('div', { class: 'errors', text: l.error })); return; }
            if (l.count === null) { box.appendChild(el('div', { class: 'smeta', text: 'Not read in this run.' })); return; }
            var cols = (l.columns || []).map(function (c) { return { key: c, label: c, wrap: true }; });
            box.appendChild(table(l.rows || [], cols, { empty: 'None.' }));
            if (l.count > (l.rows || []).length) box.appendChild(el('div', { class: 'smeta', text: 'The page shows the first ' + fmtNum((l.rows || []).length) + '; the Excel file has all ' + fmtNum(l.count) + '.' }));
          });
        }).catch(function (e) { box.appendChild(el('div', { class: 'errors', text: 'Could not read the exposure lists: ' + e.message })); });
      }

      function pivotTable(pv, onCell) {
        var cols = pv.columns || pv.Columns || [], rows = pv.rows || pv.Rows || [];
        var t = el('table', { class: 'grid pivot' }), hr = el('tr', null, el('th', { text: idColLabel(pv.rowKey || pv.RowKey || '') + (pv.columnKey || pv.ColumnKey ? ' by ' + idColLabel(pv.columnKey || pv.ColumnKey) : '') }));
        cols.forEach(function (c) { hr.appendChild(el('th', { class: 'num', text: c })); }); hr.appendChild(el('th', { class: 'num', text: 'Total' }));
        var tb = el('tbody');
        rows.forEach(function (r) {
          var tr = el('tr', null, el('td', { text: r.Value }));
          cols.forEach(function (c) {
            var n = (r.Counts || {})[c] || 0;
            tr.appendChild(el('td', { class: 'num' }, n ? el('button', { type: 'button', class: 'link', text: fmtNum(n), title: 'show these ' + n, onclick: function () { onCell(r.Value, c); } }) : el('span', { class: 'smeta', text: '0' })));
          });
          tr.appendChild(el('td', { class: 'num' }, el('button', { type: 'button', class: 'link', text: fmtNum(r.Total), onclick: function () { onCell(r.Value, null); } })));
          tb.appendChild(tr);
        });
        t.appendChild(el('thead', null, hr)); t.appendChild(tb);
        return el('div', { class: 'twrap' }, t);
      }
      function cellFilters(rowKey, colKey, rv, cv) {
        var f = [{ col: rowKey, op: 'equals', value: rv === '(empty)' ? '' : rv }];
        if (colKey && cv !== null && cv !== 'Count') f.push({ col: colKey, op: 'equals', value: cv === '(empty)' ? '' : cv });
        return f;
      }
      function openPivot(pv) {
        clear(pane);
        pane.appendChild(el('h3', { text: pv.Title }));
        pane.appendChild(el('div', { class: 'guide', text: 'Counts of ' + idColLabel(pv.Rows) + (pv.Columns ? ' by ' + idColLabel(pv.Columns) : '') + ' over ' + (byName[pv.View] ? byName[pv.View].title : pv.View) + '. Click a number to see those objects.' }));
        pane.appendChild(pivotTable(pv.Pivot, function (rv, cv) { openView(pv.View, { v: 1, base: pv.View, filters: cellFilters(pv.Rows, pv.Columns, rv, cv), pivot: null }, null); }));
      }

      // one view: filters (LIST-1), columns, pivot, grid, export, save
      function openView(name, def, savedRow) {
        var v = byName[name]; if (!v) { clear(pane).appendChild(el('div', { class: 'empty', text: 'This view does not exist any more.' })); return; }
        def = def || {};
        var allCols = Object.keys((j.columns || {})[v.kind] || {}), types = (j.columns || {})[v.kind] || {};
        var st = { filters: (def.filters || []).slice(), q: def.search || '', sort: def.sort ? def.sort.col : null, dir: def.sort ? def.sort.dir : 1,
          columns: (def.columns && def.columns.length ? def.columns : v.columns).filter(function (c) { return allCols.indexOf(c) >= 0; }), page: 1, pageSize: def.pageSize || 100, pivot: def.pivot || null, sel: {} };
        var canAct = admin && v.kind === 'User';
        if (v.kind === 'User' && !(def.columns && def.columns.length)) ['Action', 'ActionStatus', 'ActionWho', 'Notes'].forEach(function (c) { if (allCols.indexOf(c) >= 0 && st.columns.indexOf(c) < 0) st.columns.push(c); });
        if (!st.columns.length) st.columns = allCols.slice(0, 8);
        clear(pane);
        pane.appendChild(el('h3', null, savedRow ? savedRow.Name + ' ' : v.title + ' ', v.severity ? el('span', { class: 'badge' + (v.severity === 'High' ? ' danger' : ''), text: v.severity }) : null, savedRow ? el('span', { class: 'smeta', text: ' (based on ' + v.title + ')' }) : null));
        if (v.what) pane.appendChild(el('p', { text: v.what }));
        if (v.fix) pane.appendChild(el('div', { class: 'guide' }, el('b', { text: 'How to close it: ' }), v.fix));
        // IDREPORT-VALIDATE (owner 2026-11-09 "maybe add assumptions"): what this view's answer rests on - derived by the
        // engine from the fields its filter reads; folded to one line until opened
        // TRUST-1 gap 7: one honest marker when this report could not read some role groups (never row by row)
        if (v.incomplete) pane.appendChild(el('div', { class: 'guide id-incomplete', role: 'status' }, el('b', { text: 'Note: ' }), v.incomplete));
        if (v.assumes && v.assumes.length) pane.appendChild(el('details', { class: 'id-assumes' }, el('summary', { text: 'What this view assumes (' + v.assumes.length + ')' }),
          el('ul', null, v.assumes.map(function (a) { return el('li', { text: a }); }))));
        // the filter bar
        var chips = el('div', { class: 'idchips' });
        var search = el('input', { type: 'search', placeholder: 'Search every column', 'aria-label': 'Search' }); search.value = st.q;
        search.addEventListener('change', function () { st.q = search.value; st.page = 1; reload(); });
        var fcol = el('select', { 'aria-label': 'Column' }, allCols.map(function (c) { return el('option', { value: c, text: idColLabel(c) }); }));
        if (allCols.indexOf('DisplayName') >= 0) fcol.value = 'DisplayName';   // ADMIN-WALK: the filter starts on the name, not the id
        var fop = el('select', { 'aria-label': 'Condition' });
        // ADMIN-WALK-2: the value is picked from the column's values (a list); typing stays for "contains" and patterns
        var fvList = el('datalist', { id: 'idfv-' + Math.random().toString(36).substring(2) });
        var fval = el('input', { type: 'text', placeholder: 'pick or type a value (is one of: a, b, c)', 'aria-label': 'Value', list: fvList.id });
        var fillVals = function () {
          clear(fvList); var seen = {};
          if (types[fcol.value] === 'boolean') { ['true', 'false'].forEach(function (x) { fvList.appendChild(el('option', { value: x, label: x === 'true' ? 'yes' : 'no' })); }); return; }
          ((last && last.rows) || []).forEach(function (r) { var x = r[fcol.value]; if (x === null || x === undefined || x === '' || typeof x === 'object') return; x = String(x); if (!seen[x] && Object.keys(seen).length < 200) { seen[x] = 1; } });
          Object.keys(seen).sort().forEach(function (x) { fvList.appendChild(el('option', { value: x, label: idValText(fcol.value, x) })); });
        };
        var syncOps = function () { var num = types[fcol.value] === 'number'; clear(fop); ID_OPS.forEach(function (o) { if (!num && (o[0] === 'atLeast' || o[0] === 'atMost')) return; fop.appendChild(el('option', { value: o[0], text: o[1] })); }); fillVals(); };
        fcol.addEventListener('change', syncOps); syncOps();
        fval.addEventListener('focus', fillVals);
        var addF = el('button', { type: 'button', class: 'secondary', text: 'Add filter', onclick: function () {
          var f = { col: fcol.value, op: fop.value };
          if (f.op === 'anyOf') f.values = fval.value.split(',').map(function (x) { return x.trim(); }); else f.value = fval.value.trim();
          st.filters.push(f); fval.value = ''; st.page = 1; reload(); } });
        pane.appendChild(el('div', { class: 'toolbar' }, search, fcol, fop, fval, fvList, addF));
        pane.appendChild(chips);
        // columns + pivot + export + save
        var colBox = el('details', { class: 'idcols' }, el('summary', { text: 'Columns' }));
        var colList = el('div', { class: 'idcol-list' });
        allCols.forEach(function (c) { var cb = el('input', { type: 'checkbox' }); cb.checked = st.columns.indexOf(c) >= 0; cb.addEventListener('change', function () { if (cb.checked) st.columns.push(c); else st.columns = st.columns.filter(function (x) { return x !== c; }); drawGrid(); }); colList.appendChild(el('label', null, cb, ' ' + idColLabel(c))); });
        colBox.appendChild(colList);
        var pr = el('select', { 'aria-label': 'Pivot rows' }, [el('option', { value: '', text: 'Pivot: rows by ...' })].concat(allCols.map(function (c) { return el('option', { value: c, text: idColLabel(c) }); })));
        var pc = el('select', { 'aria-label': 'Pivot columns' }, [el('option', { value: '', text: '... and columns by (optional)' })].concat(allCols.map(function (c) { return el('option', { value: c, text: idColLabel(c) }); })));
        if (st.pivot) { pr.value = st.pivot.rows || ''; pc.value = st.pivot.columns || ''; }
        var pivotOn = function () { st.pivot = pr.value ? { rows: pr.value, columns: pc.value || null } : null; reload(); };
        pr.addEventListener('change', pivotOn); pc.addEventListener('change', pivotOn);
        var qsNow = function (extra) { return qs(Object.assign({ view: v.name, q: st.q, filters: st.filters.length ? JSON.stringify(st.filters) : '', sort: st.sort || '', dir: st.dir }, extra || {})); };
        var exp = function (fmt) { return el('a', { href: '#', text: fmt === 'xlsx' ? 'Excel' : 'CSV', onclick: function (ev) { ev.preventDefault(); window.location.href = '/api/identity/export?' + qsNow({ format: fmt, columns: st.columns.join(',') }); } }); };
        var layoutOf = function () { return { v: 1, base: v.name, columns: st.columns, hidden: [], sort: st.sort ? { col: st.sort, dir: st.dir } : null, search: st.q, filters: st.filters, pageSize: st.pageSize, pivot: st.pivot }; };
        var saveAs = function (row) {
          var nm = el('input', { type: 'text', maxlength: 100, 'aria-label': 'View name', placeholder: 'e.g. Admins in Sales without a passkey' }); nm.value = row ? row.Name : '';
          var sh = el('input', { type: 'checkbox' }); sh.checked = !!(row && row.Shared); var df = el('input', { type: 'checkbox' }); df.checked = !!(row && row.IsDefault);
          var box = el('div', { class: 'editor' }, el('div', { class: 'form' }, el('label', null, 'Name ', nm), superAdmin ? el('label', null, sh, ' shared with everyone') : null, superAdmin ? el('label', null, df, ' the default view') : null),
            el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: function () { box.remove(); } }),
              el('button', { type: 'button', text: 'Save', onclick: function () {
                api('PUT', '/api/identity/saved/' + (row ? row.ViewId : newUuid()), { name: nm.value, shared: sh.checked, isDefault: df.checked, definition: layoutOf() })
                  .then(function (r) { notice(r.text); render(); }).catch(function (e) { notice(friendlyError(e), 'warn'); }); } })));
          tools.parentNode.insertBefore(box, tools.nextSibling); nm.focus();
        };
        var tools = el('div', { class: 'toolbar' }, colBox, pr, pc, el('span', { class: 'count', text: 'Export:' }), exp('csv'), exp('xlsx'),
          el('button', { type: 'button', class: 'secondary', text: savedRow ? 'Save as new view' : 'Save as view', onclick: function () { saveAs(null); } }),
          savedRow && (savedRow.Mine || superAdmin) ? el('button', { type: 'button', class: 'secondary', text: 'Save changes', onclick: function () { saveAs(savedRow); } }) : null,
          savedRow && ((!savedRow.Shared && savedRow.Mine) || superAdmin) ? el('button', { type: 'button', class: 'link', text: 'Delete view', onclick: function () { withReason('Delete the view ' + savedRow.Name, savedRow.Shared ? 'A shared view: it goes for everyone.' : 'Your own view goes; the report itself is not touched.', function () { return api('DELETE', '/api/identity/saved/' + savedRow.ViewId, {}).then(function (r) { render(); return r; }); }); } }) : null);
        pane.appendChild(tools);
        var pivotHost = el('div'), gridHost = el('div');
        pane.appendChild(pivotHost); pane.appendChild(gridHost);
        var last = null;
        function drawChips() {
          clear(chips);
          st.filters.forEach(function (f, i) {
            var lab = ID_OPS.filter(function (o) { return o[0] === f.op; })[0];
            chips.appendChild(el('span', { class: 'rx-chip' }, el('strong', { text: idColLabel(f.col) }), ' ' + (lab ? lab[1] : f.op) + ' ' + (f.op === 'anyOf' ? (f.values || []).join(', ') : (f.value === '' ? '(empty)' : f.value)) + ' ',
              el('button', { type: 'button', class: 'link', 'aria-label': 'Remove filter', text: '×', onclick: function () { st.filters.splice(i, 1); st.page = 1; reload(); } })));
          });
          if (st.filters.length) chips.appendChild(el('button', { type: 'button', class: 'link', text: 'Clear filters', onclick: function () { st.filters = []; st.page = 1; reload(); } }));
        }
        function drawGrid() {
          if (!last) return;
          var cols = st.columns.map(function (c) { var t = types[c]; return { key: c, label: idColLabel(c) + (c === 'IsAdmin' && j.adminIncomplete ? ' (may be incomplete)' : ''), type: t === 'number' ? 'num' : (t === 'date' ? 'date' : null) }; });
          var t = el('table', { class: 'grid' }), hr = el('tr'), tb = el('tbody');
          var selIds = function () { return Object.keys(st.sel).filter(function (k) { return st.sel[k]; }); };
          if (canAct) {
            var all = el('input', { type: 'checkbox', 'aria-label': 'Select every user on this page' });
            all.checked = last.rows.length > 0 && last.rows.every(function (r) { return st.sel[r.Id]; });
            all.addEventListener('change', function () { last.rows.forEach(function (r) { st.sel[r.Id] = all.checked; }); drawGrid(); });
            hr.appendChild(el('th', { class: 'sel' }, all));
          }
          cols.forEach(function (c) {
            var th = el('th', { class: c.type === 'num' ? 'num' : null, scope: 'col', text: c.label + (st.sort === c.key ? (st.dir > 0 ? ' ▲' : ' ▼') : '') });
            th.addEventListener('click', function () { if (st.sort === c.key) st.dir = -st.dir; else { st.sort = c.key; st.dir = 1; } st.page = 1; reload(); });
            hr.appendChild(th);
          });
          last.rows.forEach(function (r) {
            var tr = el('tr');
            if (canAct) { var cb = el('input', { type: 'checkbox', 'aria-label': 'Select ' + (r.UserPrincipalName || r.DisplayName || r.Id) }); cb.checked = !!st.sel[r.Id]; cb.addEventListener('change', function () { st.sel[r.Id] = cb.checked; drawGrid(); }); tr.appendChild(el('td', { class: 'sel' }, cb)); }
            cols.forEach(function (c) {
              var val = r[c.key], td = el('td', { class: c.type === 'num' ? 'num' : '' });
              if (c.type === 'date') td.appendChild(timeEl(val)); else if (c.type === 'num') td.textContent = fmtNum(val);
              else if (val === true || val === false) { td.textContent = val ? 'yes' : 'no'; if (!val) td.className = 'smeta'; }
              else td.textContent = val === null || val === undefined ? '' : idValText(c.key, val);
              tr.appendChild(td);
            });
            // ADMIN-WALK: a row opens the person / device - every value, and a test run on just them
            tr.classList.add('idrow'); tr.title = 'Open ' + (r.DisplayName || r.UserPrincipalName || '');
            tr.addEventListener('click', function (ev) { if (ev.target && /^(INPUT|BUTTON|A|LABEL)$/.test(ev.target.tagName)) return; idObjectDialog(r, v.kind, types); });
            tb.appendChild(tr);
          });
          t.appendChild(el('thead', null, hr)); t.appendChild(tb);
          var from = (st.page - 1) * st.pageSize + 1, to = from + last.rows.length - 1;
          var prevB = el('button', { type: 'button', class: 'secondary', text: 'Previous', disabled: st.page <= 1, onclick: function () { st.page--; reload(); } });
          var nextB = el('button', { type: 'button', class: 'secondary', text: 'Next', disabled: to >= last.total, onclick: function () { st.page++; reload(); } });
          var size = el('select', { 'aria-label': 'Rows per page' }, [25, 50, 100, 200].map(function (n) { return el('option', { value: n, text: n + ' per page' }); })); size.value = String(st.pageSize);
          size.addEventListener('change', function () { st.pageSize = Number(size.value); st.page = 1; reload(); });
          clear(gridHost).appendChild(el('div', { class: 'toolbar' }, el('span', { class: 'count', text: last.total ? fmtNum(from) + '-' + fmtNum(to) + ' of ' + fmtNum(last.total) : '0 rows - nothing open here' }), size));
          if (canAct && last.total) {
            var n = selIds().length;
            gridHost.appendChild(el('div', { class: 'toolbar' },
              el('span', { class: 'count', text: n ? n + ' selected' : 'Tick users to set an action, or:' }),
              n ? el('button', { type: 'button', text: 'Set action on ' + n + '...', onclick: function () { idActionDialog(j.actionLists || {}, n + ' user(s)', { ids: selIds() }); } }) : null,
              el('button', { type: 'button', class: 'secondary', text: 'Set action on all ' + fmtNum(last.total) + ' shown by this view...', disabled: last.total > 5000, title: last.total > 5000 ? 'at most 5,000 - narrow the filter' : 'every user that matches the view, its filters and the search', onclick: function () { idActionDialog(j.actionLists || {}, 'all ' + fmtNum(last.total) + ' user(s) of this view', { selection: { view: v.name, filters: st.filters, q: st.q } }); } }),
              n ? el('button', { type: 'button', class: 'link', text: 'Clear selection', onclick: function () { st.sel = {}; drawGrid(); } }) : null));
          }
          gridHost.appendChild(el('div', { class: 'twrap' }, t));
          gridHost.appendChild(el('div', { class: 'pager' }, prevB, nextB));
        }
        function reload() {
          drawChips();
          if (st.pivot) {
            api('GET', '/api/identity/pivot?' + qsNow({ rows: st.pivot.rows, cols: st.pivot.columns || '' })).then(function (pv) {
              clear(pivotHost).appendChild(el('h4', { text: 'Pivot: ' + idColLabel(pv.rowKey) + (pv.columnKey ? ' by ' + idColLabel(pv.columnKey) : '') + (pv.truncated ? ' (first 5,000 cells)' : '') }));
              pivotHost.appendChild(pivotTable(pv, function (rv, cv) { st.filters = st.filters.concat(cellFilters(pv.rowKey, pv.columnKey, rv, cv)); st.page = 1; reload(); }));
            }).catch(function (e) { clear(pivotHost).appendChild(el('div', { class: 'empty', text: e.message })); });
          } else clear(pivotHost);
          api('GET', '/api/identity/rows?' + qsNow({ page: st.page, pageSize: st.pageSize })).then(function (r) { last = r; drawGrid(); })
            .catch(function (e) { clear(gridHost).appendChild(el('div', { class: 'empty', text: e.message })); });
        }
        reload();
      }
      // open: the hash's view, else the shared default view, else the first open High gap, else all users
      var a = arg || '', def = shared.filter(function (s) { return s.IsDefault; })[0];
      var firstHigh = views.filter(function (v) { return v.severity === 'High' && v.count > 0; })[0];
      var start = a && byName[a] ? 'view:' + a : (a.indexOf('saved:') === 0 ? a : (def ? 'saved:' + def.ViewId : 'view:' + (firstHigh ? firstHigh.name : 'Users_ALL')));
      var btn = nav.querySelector('[data-key="' + start + '"]') || nav.querySelector('[data-key="view:Users_ALL"]');
      if (btn) btn.click();
    });
  }

  // ---- Conditional Access (DESIGN §5.1): the engine's last read of the tenant's policies, each compared with its
  // template. Adopt and Release only RECORD what the operator decided (owner 2026-10-30: "dont touch any ca policy stuff
  // ... otherwise i can be locked out of my tenant"). The one change in the tenant is a SuperAdmin's stage move
  // (CA-LIFECYCLE, owner 2026-11-03: "Write on approval"), applied by the engine after he saw it.
  var CAP_BG_CLS = { MISSING: 'c-danger', unknown: 'smeta' };
  function capSubnav(p, on) {
    var seg = el('div', { class: 'rx-seg' });
    [['', 'Policies'], ['groups', 'Groups'], ['doc', 'Documentation'], ['templates', 'Templates'], ['updates', 'Template updates']].forEach(function (x) {
      seg.appendChild(el('button', { type: 'button', class: on === x[0] ? 'on' : null, text: x[1], onclick: function () { location.hash = '#capolicies' + (x[0] ? '/' + x[0] : ''); } }));
    });
    p.appendChild(seg);
  }
  function capReadButton() {
    return el('button', { type: 'button', class: 'secondary', text: 'Read the policy list', onclick: function () { withReason('Read the Conditional Access policies again', 'Read only: every policy is read and compared with its template. Nothing in the tenant is changed.', function (reason) { return api('POST', '/api/ca/analyze', { listOnly: true, reason: reason }); }, { readOnly: true }); } });
  }
  function capAdopt(r) {
    withReason('Adopt ' + r.DisplayName, 'Entra Policy Suite RECORDS that you adopt this policy as it is now: its body becomes the baseline the monitor compares with. Nothing in the tenant changes - not now, not later.', function (reason) {
      return api('POST', '/api/capolicies/policies/' + encodeURIComponent(r.PolicyId) + '/adopt', { expected: r.Hash, reason: reason }); });
  }
  function capRelease(r) {
    withReason('Release ' + r.DisplayName, 'Entra Policy Suite stops managing this policy (the record says so, its findings are cleared). Nothing in the tenant changes.', function (reason) {
      return api('POST', '/api/capolicies/policies/' + encodeURIComponent(r.PolicyId) + '/release', { reason: reason }); });
  }
  // CA-LIFECYCLE (owner 2026-11-03: "in ca policy i need buttons to easily controll and movevto another lufecycle phase
  // like pilot1, pilot2"; "Write on approval", "SuperAdmin only"): ONE adopted policy moves to ANY stage (owner 2026-11-03). The dialog shows
  // what changes (from the last read); the engine reads the policy again, refuses when it changed since or when the
  // break-glass accounts would not stay excluded, makes the one change and reads it back.
  var CAP_STAGES = ['Initial', 'Pilot1', 'Pilot2', 'Pilot3', 'Prod'];
  var CAP_STAGE_TEXT = { Initial: 'off', Pilot1: 'report-only, pilot group', Pilot2: 'on, pilot group', Pilot3: 'on, wider pilot', Prod: 'on, its targets' };
  function capMoves(stage) {
    // owner 2026-11-03: "the move should allow me to move to any lifecycle phase" / "not just one back"
    var i = CAP_STAGES.indexOf(stage), m = [];
    if (i >= 0) CAP_STAGES.forEach(function (s) { if (s !== 'Initial' && s !== stage) m.push(s); });
    if (stage && stage !== 'Initial') m.push('Disabled');
    return m;
  }
  function capMoveLabel(from, to) {
    if (to === 'Disabled') return 'Disable';
    return CAP_STAGES.indexOf(to) < CAP_STAGES.indexOf(from) ? 'Back to ' + to : 'Move to ' + to;
  }
  function capStage(r, to) {
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': 'Move ' + r.DisplayName });
    var closed = false;
    var close = function () { if (closed) return; closed = true; try { d.close(); } catch (e) { /* already closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    var body = el('div', null, el('p', { class: 'smeta', text: 'Working out what changes ...' }));
    d.appendChild(el('h3', { text: capMoveLabel(r.Stage, to) + ': ' + r.DisplayName }));
    d.appendChild(body);
    document.body.appendChild(d); d.showModal();
    api('GET', '/api/capolicies/policies/' + encodeURIComponent(r.PolicyId) + '/stage-plan?' + qs({ to: to })).then(function (pl) {
      clear(body);
      body.appendChild(el('div', { class: 'guide', text: 'This CHANGES the policy in your tenant: ' + textOf(pl.from) + ' -> ' + (to === 'Disabled' ? 'off' : to) + '. It takes effect within 5 minutes: the policy is read again first and refuses if it changed since this view, or if the break-glass accounts would not stay excluded. Nothing else in the policy changes.' }));
      if (!pl.ok) {
        body.appendChild(el('p', { class: 'c-danger', text: 'Cannot move: ' + textOf(pl.reason) }));
        body.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close })));
        return;
      }
      body.appendChild(table(pl.changes || [], [{ key: 'field', label: 'Setting', type: 'cat' }, { key: 'before', label: 'Now', wrap: true }, { key: 'after', label: 'After the move', wrap: true }]));
      var bg = pl.breakGlass || {};
      body.appendChild(el('p', { class: bg.ok === false ? 'c-danger' : null, text: 'Break-glass: ' + textOf(bg.text) + (to === 'Disabled' ? '' : ' (checked again on the result before the change)') }));
      if ((pl.notes || []).length) body.appendChild(el('ul', { class: 'hints' }, pl.notes.map(function (n) { return el('li', { text: n }); })));
      var enforce = to === 'Pilot2' || to === 'Pilot3' || to === 'Prod';
      var ack = el('input', { type: 'checkbox' });
      var reason = el('input', { type: 'text', placeholder: 'Reason (optional) - e.g. pilot ran 2 weeks, no blocked sign-ins', style: 'width:100%' });
      var go = el('button', { type: 'button', text: capMoveLabel(pl.from, to) });
      go.disabled = enforce;
      ack.addEventListener('change', function () { go.disabled = enforce && !ack.checked; });
      go.addEventListener('click', function () {
        go.disabled = true; close();
        var title = capMoveLabel(pl.from, to) + ': ' + r.DisplayName;
        notice('Sending: ' + title + ' ...');
        api('POST', '/api/capolicies/policies/' + encodeURIComponent(r.PolicyId) + '/stage', { to: to, expected: pl.expected, reason: reason.value.trim() })
          .then(function (x) { afterAction(x, title); }).catch(function (e) { notice(friendlyError(e), 'warn'); });
      });
      if (enforce) {
        // ADMIN-WALK (H): the analysis is right here - its last result, Analyze now, and the Analyzer with this policy ticked
        // ADMIN-WALK-2 N4: say exactly what the analysis covered and what it did not
        var widen = (pl.changes || []).filter(function (c) { return /users\.include/i.test(textOf(c.field)); }).map(function (c) { return textOf(c.after); }).filter(Boolean).join('; ');
        body.appendChild(el('div', { class: 'gs-fix' }, el('strong', { text: 'Before you enforce it: ' }), caAnalyseBar(r.PolicyId, r.DisplayName, pl.from)));
        var ackText = pl.from === 'Pilot1'
          ? ' I checked the pilot group\'s report-only results above. ' + to + ' enforces the policy' + (widen ? ' for ' + widen : '') + (to === 'Prod' || widen ? ' - users outside the pilot group were NOT in that analysis.' : '.')
          : ' I checked the analysis above (' + caWhoText(pl.from) + ').' + (to === 'Prod' ? ' Prod widens the policy' + (widen ? ' to ' + widen : ' to its targets') + ', whose sign-ins were NOT analyzed.' : '');
        body.appendChild(el('label', null, ack, ackText));
        if (to === 'Prod') body.appendChild(el('p', { class: 'smeta', text: 'The Analyzer reads only sign-ins where this policy already applied, so it cannot show what Prod will do to users outside its current stage. Widen step by step (Pilot2, Pilot3) to see more users before Prod.' }));
      }
      body.appendChild(el('p', null, reason));
      body.appendChild(el('div', { class: 'toolbar' }, go, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close })));
    }).catch(function (e) { clear(body).appendChild(el('p', { class: 'c-danger', text: e.message })); body.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close })); });
  }
  // ADMIN-WALK (H): analyze ONE policy before it is enforced - from its page and from the Move dialog. Analyze now = the
  // sign-ins of the last 7 days for this policy (a read); "Pick more in the Analyzer" opens it with the policy ticked.
  var CA_STATE_TEXT = { enabled: 'On', enabledForReportingButNotEnforced: 'Report-only', disabled: 'Off' };
  function caStateText(s) { return CA_STATE_TEXT[s] || textOf(s); }
  // ADMIN-WALK-2 N4 (honest analysis): the window starts at the policy's last stage move (else its adoption) - not 7 days
  // blind - and every line says WHOSE sign-ins it covers. The Analyzer reads the sign-in logs' applied policies, so it
  // only sees users the policy APPLIED to at its stage (Pilot1: the pilot group, report-only); it cannot tell what a wider
  // stage would do to users it never applied to (that is What-If, parked by the owner).
  function caWindowSince(detail) {
    var mv = ((detail && detail.moves) || []).filter(function (m) { return /^applied/i.test(textOf(m.Result)); })
      .map(function (m) { return m.MovedAtUtc; }).filter(Boolean).sort();
    // ADMIN-WALK-3 H1 (2026-11-05): never from the ADOPTION - adopting changes nothing in the tenant, and a v1 policy
    // adopted today has often run in its stage for weeks. With no applied EPS stage move, the window starts at the
    // policy's last change in the tenant (modifiedDateTime as read), capped at the 30 days the sign-in log keeps.
    var byEps = mv.length ? mv[mv.length - 1] : null;
    var since = byEps || (detail && detail.policy && detail.policy.ModifiedAtUtc) || null;
    if (!since) return { since: null, hours: 168, text: 'the last 7 days (the policy\'s last change is not known)' };
    var h = Math.ceil((Date.now() - new Date(since).getTime()) / 3600000);
    if (isNaN(h) || h < 1) h = 1;
    var from = byEps ? 'the policy\'s last stage move by Entra Policy Suite' : 'the policy\'s last change in the tenant';
    if (h > 720) return { since: since, hours: 720, text: 'the last 30 days (the sign-in log keeps 30; ' + from + ' was ' + fmtTime(since) + ')' };
    return { since: since, hours: h, text: 'since ' + fmtTime(since) + ' (' + (h < 48 ? h + (h === 1 ? ' hour' : ' hours') : Math.round(h / 24) + ' days') + ') - from ' + from };
  }
  function caWhoText(stage) {
    var s = textOf(stage);
    if (s === 'Pilot1') return 'the pilot group\'s report-only sign-ins';
    if (s === 'Pilot2' || s === 'Pilot3') return 'the ' + s + ' pilot group\'s sign-ins';
    if (s === 'Prod') return 'the sign-ins of every user it targets';
    if (s === 'Initial') return 'nobody\'s sign-ins (the policy is off)';
    return 'the sign-ins of the users it applied to';
  }
  function caAnalyseNow(policyId, name, win, onSent) {
    withReason('Analyze ' + name, 'Read only: reads the sign-ins of ' + win.text + ' where this policy applied - who it blocked or challenged (or would have, in report-only) - and changes nothing. The answer is on the CA Policy Analyzer page and on this page in a few minutes.', function (reason) {
      return api('POST', '/api/ca/analyze', { personas: [], policyIds: [String(policyId).toLowerCase()], excludePolicyIds: [], policyNames: [], policyPrefixes: [], policyPatterns: [], mode: 'SignInLogs', lookbackHours: String(win.hours), sliceHours: '0',
        includeNonInteractive: false, includeGuests: false, includeDisabled: false, policyNumbers: '', policyStates: [], maxSignIns: '', reason: reason })
        .then(function (r) { if (onSent) onSent(); return r; });
    }, { readOnly: true });
  }
  function caAnalyseFor(policyId, name, onSent) {
    // from a list row: the window read from the policy's record first (its last change), then the same read-only request
    api('GET', '/api/capolicies/policies/' + encodeURIComponent(policyId)).then(function (d) { caAnalyseNow(policyId, name, caWindowSince(d), onSent); })
      .catch(function () { caAnalyseNow(policyId, name, { since: null, hours: 168, text: 'the last 7 days' }, onSent); });
  }
  // ADMIN-WALK-2: one row menu - a button that opens a list of actions; click, Enter / Space or ArrowDown opens it,
  // Escape or a click elsewhere closes it, arrow keys move inside it. Nothing runs until an item is chosen.
  function rowMenu(label, items, text) {
    var wrap = el('span', { class: 'rowmenu' });
    var btn = el('button', { type: 'button', class: 'secondary rowmenu-btn', 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-label': label, text: (text || 'Actions') + ' ▾' });
    var list = el('div', { class: 'rowmenu-list', role: 'menu', hidden: true });
    var close = function () { list.hidden = true; btn.setAttribute('aria-expanded', 'false'); document.removeEventListener('click', outside, true); };
    var outside = function (e) { if (!wrap.contains(e.target)) close(); };
    var open = function () { list.hidden = false; btn.setAttribute('aria-expanded', 'true'); document.addEventListener('click', outside, true); var f = list.querySelector('button'); if (f) f.focus(); };
    items.forEach(function (it) {
      var b = el('button', { type: 'button', role: 'menuitem', class: 'rowmenu-item', text: it[0] });
      b.addEventListener('click', function (e) { e.stopPropagation(); close(); btn.focus(); it[1](); });
      list.appendChild(b);
    });
    btn.addEventListener('click', function (e) { e.stopPropagation(); if (list.hidden) open(); else close(); });
    btn.addEventListener('keydown', function (e) { if (e.key === 'ArrowDown') { e.preventDefault(); open(); } });
    list.addEventListener('keydown', function (e) {
      var bs = Array.prototype.slice.call(list.querySelectorAll('button')), i = bs.indexOf(document.activeElement);
      if (e.key === 'Escape') { e.preventDefault(); close(); btn.focus(); }
      else if (e.key === 'ArrowDown') { e.preventDefault(); (bs[i + 1] || bs[0]).focus(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); (bs[i - 1] || bs[bs.length - 1]).focus(); }
    });
    wrap.appendChild(btn); wrap.appendChild(list);
    return wrap;
  }
  function caLastAnalysisNode(policyId, stage) {
    // the policy's last analysis: when, the window, whose sign-ins, how many in scope / IMPACTED - with a link to it.
    // .refresh(sentAt) polls until an analysis newer than sentAt is there (the answer comes from the engine)
    var box = el('span', { class: 'smeta', text: 'Last analysis: reading ...' });
    var draw = function (a) {
      clear(box);
      if (!a) { box.appendChild(document.createTextNode('Not analyzed yet.')); return; }
      box.appendChild(document.createTextNode('Last analysis ')); box.appendChild(timeEl(a.CreatedAtUtc));
      if (a.WindowStartUtc) { box.appendChild(document.createTextNode(' (sign-ins from ')); box.appendChild(timeEl(a.WindowStartUtc)); box.appendChild(document.createTextNode(')')); }
      box.appendChild(document.createTextNode(': ' + caWhoText(stage) + ' - ' + fmtNum(a.InScope) + ' user(s) in scope, '));
      box.appendChild(el('strong', { class: a.Impacted ? 'c-danger' : 'c-good', text: fmtNum(a.Impacted) + ' impacted' }));
      box.appendChild(document.createTextNode(' (' + caStateText(a.PolicyState) + ') - '));
      box.appendChild(el('a', { href: '#ca/' + a.AnalysisId, text: 'open it' }));
    };
    var read = function () { return api('GET', '/api/ca/analyses?' + qs({ policy: policyId, pageSize: 1 })).then(function (d) { return (d.rows || [])[0]; }); };
    read().then(draw).catch(function () { box.textContent = 'Last analysis: could not be read.'; });
    box.refresh = function (sentAt) {
      box.textContent = 'Analyzing ... the answer shows here when it is done (within a few minutes).';
      var n = 0;
      var tick = function () {
        if (!box.isConnected || n++ > 40) return;
        read().then(function (a) { if (a && a.CreatedAtUtc && new Date(a.CreatedAtUtc) >= sentAt) draw(a); else setTimeout(tick, 15000); }).catch(function () { setTimeout(tick, 15000); });
      };
      setTimeout(tick, 15000);
    };
    return box;
  }
  function caAnalyseBar(policyId, name, stage) {
    // the window is read from the policy's own record (its last applied stage move, else its adoption)
    var last = caLastAnalysisNode(policyId, stage);
    var winNote = el('span', { class: 'smeta', text: '' });
    var win = { since: null, hours: 168, text: 'the last 7 days' };
    var btn = isRole('Admin') ? el('button', { type: 'button', class: 'secondary', text: 'Analyze this policy', disabled: true, onclick: function () {
      var sentAt = new Date(Date.now() - 60000);
      caAnalyseNow(policyId, name, win, function () { last.refresh(sentAt); }); } }) : null;
    api('GET', '/api/capolicies/policies/' + encodeURIComponent(policyId)).then(function (d) {
      win = caWindowSince(d); winNote.textContent = 'Window: ' + win.text + '. Covers ' + caWhoText(stage || (d.review && d.review.stage)) + '.';
      if (btn) btn.disabled = false;
    }).catch(function () { winNote.textContent = 'Window: the last 7 days (the policy record could not be read).'; if (btn) btn.disabled = false; });
    return el('div', null, el('div', { class: 'toolbar' }, btn, el('a', { href: '#ca/policy:' + String(policyId).toLowerCase(), text: 'Pick more in the Analyzer' }), ' ', last), winNote);
  }
  function capStageBar(r) {
    // the stages as a strip (the current one marked) and a button per move from here
    var strip = el('div', { class: 'rx-seg' });
    // GUI-WALK (owner 2026-11-09 "impossible to read"): the strip is a "you are here" marker, not greyed-out buttons; each
    // move changes the LIVE policy, so none is a loud primary - the moves are secondary and Disable is the red danger one
    CAP_STAGES.forEach(function (s) { strip.appendChild(el('span', { class: 'seg' + (s === r.Stage ? ' on' : ''), title: CAP_STAGE_TEXT[s], 'aria-current': s === r.Stage ? 'step' : null, text: s })); });
    var bar = el('div', { class: 'toolbar' }, strip);
    capMoves(r.Stage).forEach(function (to) { bar.appendChild(el('button', { type: 'button', class: to === 'Disabled' ? 'danger' : 'secondary', text: capMoveLabel(r.Stage, to), onclick: function () { capStage(r, to); } })); });
    if (!capMoves(r.Stage).length) bar.appendChild(el('span', { class: 'count', text: r.Stage === 'Custom' ? 'Not one of the template\'s stages: look at it in the tenant first (Disable is the only move).' : '' }));
    return bar;
  }
  // CA-EDIT (owner 2026-11-05: "where is the option to modify or/and clone a policy" -> "Edit + clone, any field"; "again
  // once a policy is imported into from the templates, then it should be fuly manageable in the gui"; "but it is always
  // 100% opeator controlled"): a wide form with every part of the policy and an Advanced (JSON) box. Check shows what
  // changes (from the last read, nothing written); Apply sends the operator's request - the engine reads the policy
  // again, refuses when it changed since or when the break-glass accounts would not stay excluded, writes once and reads
  // it back. A copy is always created OFF and adopted.
  // CA-EDIT-PICKERS (owner 2026-11-05: "where are the add buttn" / "make dropdown for fx block" / "too shaky for a text
  // field" / "talk with graph to understand the optins per field"): NO field with a known set of values is free text. A
  // list of objects (users, groups, roles, applications, named locations) = chips + Add (a search picker); a set of
  // values Graph defines = check boxes / a dropdown, its options from Graph (GET /api/capolicies/edit-options: the
  // CaOptions job's monthly read of Graph v1.0, the shipped engine/ca/graph-enums.json until then); the tenant's lists
  // (authentication strengths) a dropdown. Free text only in Advanced (JSON) and as the picker's search.
  var CAP_OBJ_LISTS = {
    'Users': [['conditions.users.includeUsers', 'Include users', 'user'], ['conditions.users.excludeUsers', 'Exclude users', 'user'],
      ['conditions.users.includeGroups', 'Include groups', 'group'], ['conditions.users.excludeGroups', 'Exclude groups', 'group'],
      ['conditions.users.includeRoles', 'Include roles', 'role'], ['conditions.users.excludeRoles', 'Exclude roles', 'role']],
    'Applications': [['conditions.applications.includeApplications', 'Include applications', 'application'], ['conditions.applications.excludeApplications', 'Exclude applications', 'application']],
    'Locations': [['conditions.locations.includeLocations', 'Include locations', 'location'], ['conditions.locations.excludeLocations', 'Exclude locations', 'location']] };
  // the check-box sets (each a field of engine/ca/graph-enums.json), under the heading they belong to
  var CAP_SET_LISTS = {
    'Applications': ['conditions.applications.includeUserActions'],
    'Conditions': ['conditions.clientAppTypes', 'conditions.platforms.includePlatforms', 'conditions.platforms.excludePlatforms',
      'conditions.signInRiskLevels', 'conditions.userRiskLevels', 'conditions.servicePrincipalRiskLevels'] };
  var CAP_KIND_TEXT = { user: 'user', group: 'group', role: 'directory role', location: 'named location', application: 'application', authStrength: 'authentication strength' };
  var CAP_VALUE_TEXT = {   // Graph's value -> what the Entra admin center calls it
    block: 'Block access', mfa: 'Require multifactor authentication', compliantDevice: 'Require device to be marked as compliant', domainJoinedDevice: 'Require Microsoft Entra hybrid joined device',
    approvedApplication: 'Require approved client app', compliantApplication: 'Require app protection policy', passwordChange: 'Require password change',
    all: 'Any', browser: 'Browser', mobileAppsAndDesktopClients: 'Mobile apps and desktop clients', exchangeActiveSync: 'Exchange ActiveSync clients', easSupported: 'Exchange ActiveSync (supported platforms)', other: 'Other clients (legacy authentication)',
    android: 'Android', iOS: 'iOS', windows: 'Windows', windowsPhone: 'Windows Phone', macOS: 'macOS', linux: 'Linux',
    high: 'High', medium: 'Medium', low: 'Low', none: 'No risk', 'urn:user:registersecurityinfo': 'Register security information', 'urn:user:registerdevice': 'Register or join devices',
    deviceCodeFlow: 'Device code flow', authenticationTransfer: 'Authentication transfer', hours: 'hours', days: 'days', timeBased: 'periodic', everyTime: 'every time',
    primaryAndSecondaryAuthentication: 'primary and secondary authentication', secondaryAuthentication: 'secondary authentication only',
    always: 'always persistent', never: 'never persistent', mcasConfigured: 'Use custom policy', monitorOnly: 'Monitor only', blockDownloads: 'Block downloads',
    enabled: 'On', enabledForReportingButNotEnforced: 'Report-only', disabled: 'Off', OR: 'one of the selected controls', AND: 'all the selected controls',
    All: 'All', None: 'None', GuestsOrExternalUsers: 'All guest and external users', Office365: 'Office 365', MicrosoftAdminPortals: 'Microsoft Admin Portals', AllTrusted: 'All trusted locations' };
  function capValText(v) { return CAP_VALUE_TEXT[v] || v; }

  // CAP-BODY-BEGIN - the form's state -> the policy body (PURE: tests/Test-EpsCaEdit.ps1 runs it in node). The parts the
  // form does not show stay exactly as they are in the base; a list or set left as it was stays as it was.
  function capGet(o, path) { return path.split('.').reduce(function (a, k) { return a === null || a === undefined ? undefined : a[k]; }, o); }
  function capSet(o, path, v) { var ks = path.split('.'), a = o; for (var i = 0; i < ks.length - 1; i++) { if (a[ks[i]] === null || a[ks[i]] === undefined || typeof a[ks[i]] !== 'object') a[ks[i]] = {}; a = a[ks[i]]; } a[ks[ks.length - 1]] = v; }
  function capEditable(body) {
    var o = {}; ['displayName', 'state', 'conditions', 'grantControls', 'sessionControls'].forEach(function (k) { o[k] = body && body[k] !== undefined ? JSON.parse(JSON.stringify(body[k])) : null; });
    if (o.grantControls && o.grantControls.authenticationStrength) o.grantControls.authenticationStrength = o.grantControls.authenticationStrength.id ? { id: o.grantControls.authenticationStrength.id } : null;
    return o;
  }
  // a check-box set keeps the base's order for what stays ticked, new ticks follow in the offered order
  function capOrdered(baseVals, ticked) { var b = (baseVals || []).filter(function (v) { return ticked.indexOf(v) >= 0; }); return b.concat(ticked.filter(function (v) { return b.indexOf(v) < 0; })); }
  function capBodyFrom(base, st, mode) {
    var b = JSON.parse(JSON.stringify(base));
    b.displayName = st.displayName; b.state = mode === 'Clone' ? 'disabled' : st.state;
    if (!b.conditions) b.conditions = {};
    Object.keys(st.lists).forEach(function (path) {
      var v = st.lists[path], had = capGet(base, path);
      if (v.length || (had !== null && had !== undefined)) capSet(b, path, v);
    });
    ['platforms', 'locations'].forEach(function (k) { var c = b.conditions[k]; if (c && !Object.keys(c).some(function (x) { return Array.isArray(c[x]) ? c[x].length : c[x] !== null && c[x] !== undefined; })) b.conditions[k] = null; });
    if (st.flows) {   // Graph keeps the transfer methods as ONE comma separated value
      var hadF = capGet(base, 'conditions.authenticationFlows.transferMethods') || '', fv = st.flows.join(',');
      if (fv !== hadF.split(',').map(function (x) { return x.trim(); }).filter(function (x) { return x; }).join(',')) b.conditions.authenticationFlows = fv ? { transferMethods: fv } : null;
    }
    var g = st.grant, tou = capGet(b, 'grantControls.termsOfUse') || [];
    var bic = g.mode === 'block' ? ['block'] : (g.mode === 'grant' ? g.controls.filter(function (x) { return x !== 'block'; }) : []);
    var asId = g.mode === 'grant' ? (g.strength || '') : '';
    if (!bic.length && !asId && !tou.length) b.grantControls = null;
    else { if (!b.grantControls) b.grantControls = {}; b.grantControls.operator = g.operator; b.grantControls.builtInControls = bic; b.grantControls.authenticationStrength = asId ? { id: asId } : null; }
    var s = st.session, bs = base.sessionControls || {}, sc = b.sessionControls ? b.sessionControls : {};
    sc.signInFrequency = s.sifOn ? (s.sifEvery ? { isEnabled: true, frequencyInterval: 'everyTime', authenticationType: s.sifAuth } : { isEnabled: true, value: parseInt(s.sifValue, 10) || 1, type: s.sifType, frequencyInterval: 'timeBased', authenticationType: s.sifAuth }) : null;
    sc.persistentBrowser = s.pbOn ? { isEnabled: true, mode: s.pbMode } : null;
    var aerWas = !!(bs.applicationEnforcedRestrictions && bs.applicationEnforcedRestrictions.isEnabled);
    if (s.aer !== aerWas) sc.applicationEnforcedRestrictions = s.aer ? { isEnabled: true } : null;
    var casB = bs.cloudAppSecurity || {}, casWas = !!casB.isEnabled;
    if (s.casOn !== casWas || (s.casOn && s.casType !== casB.cloudAppSecurityType)) sc.cloudAppSecurity = s.casOn ? { isEnabled: true, cloudAppSecurityType: s.casType } : null;
    if (s.drd !== !!bs.disableResilienceDefaults) sc.disableResilienceDefaults = s.drd;
    b.sessionControls = Object.keys(sc).some(function (k) { return sc[k] !== null && sc[k] !== undefined && sc[k] !== false; }) ? sc : null;
    return b;
  }
  // CAP-BODY-END

  // chips + Add: one list of objects. known: id -> name (the policy page's names, then what the picker found)
  function capChipList(path, label, kind, init, cx) {
    var vals = (init || []).slice(), armed = {};
    var kw = (cx.opts.keywords || {})[path] || [];
    var box = el('div', { class: 'chips', 'data-field': path, 'aria-label': label });
    var isBg = function (v) {
      var lv = String(v).toLowerCase(), bg = cx.opts.breakGlass || {};
      if (kind === 'user') return (bg.users || []).some(function (a) { return (a.id && a.id.toLowerCase() === lv) || (a.upn && a.upn.toLowerCase() === lv); });
      if (kind === 'group') return (bg.groups || []).some(function (g) { return (g.id && g.id.toLowerCase() === lv) || (g.name && g.name.toLowerCase() === lv); });
      return false;
    };
    var draw = function () {
      clear(box);
      if (!vals.length) box.appendChild(el('span', { class: 'smeta', text: 'none' }));
      vals.forEach(function (v) {
        var bg = isBg(v), kwd = kw.indexOf(v) >= 0, nm = kwd ? capValText(v) : (cx.known[v] || cx.known[String(v).toLowerCase()] || v);
        var x = el('button', { type: 'button', class: 'chip-x', 'aria-label': 'Remove ' + nm, text: '×' });
        x.addEventListener('click', function () {
          if (bg && !armed[v]) { armed[v] = true; draw(); return; }   // a break-glass entry: a second click removes it
          vals = vals.filter(function (y) { return y !== v; }); delete armed[v]; draw();
        });
        box.appendChild(el('span', { class: 'chip' + (bg ? ' chip-bg' : '') + (armed[v] ? ' chip-armed' : ''), title: (nm !== v ? v : '') + (bg ? ' - break-glass' : '') },
          el('span', { text: nm }), el('span', { class: 'chip-kind', text: kwd ? 'keyword' : (bg ? 'break-glass' : CAP_KIND_TEXT[kind]) }),
          armed[v] ? el('span', { class: 'c-danger', text: ' remove it? An ON policy without the break-glass exclusion is refused - click × again' }) : null, x));
      });
    };
    var pick = el('div', { class: 'cap-pick', hidden: true });
    var add = el('button', { type: 'button', class: 'secondary', text: 'Add', 'aria-label': 'Add to ' + label });
    add.addEventListener('click', function () { pick.hidden = !pick.hidden; if (!pick.hidden) { if (!pick.firstChild) capPicker(pick, kind, kw, cx, function (v, name) { if (vals.indexOf(v) < 0) { vals.push(v); if (name) cx.known[v] = name; draw(); } }, function () { return vals; }); pick.querySelector('input').focus(); } });
    draw();
    return { node: el('div', { class: 'chip-field' }, box, el('div', { class: 'toolbar' }, add), pick), get: function () { return vals.slice(); } };
  }
  // the search picker: the names EPS stores at once (GET /api/capolicies/pick), the tenant on request (an Admin: the
  // engine searches, reads only, and stores what it finds - then the list shows it)
  function capPicker(host, kind, keywords, cx, onAdd, current) {
    var q = el('input', { type: 'search', 'aria-label': 'Search ' + CAP_KIND_TEXT[kind], placeholder: 'type part of the ' + CAP_KIND_TEXT[kind] + '\'s name' + (kind === 'user' ? ' or UPN' : '') });
    var list = el('div', { class: 'cap-pick-list' }), msg = el('div', { class: 'smeta' });
    var timer = null, seq = 0;
    var show = function (rows) {
      clear(list);
      var have = current();
      if (!rows.length) list.appendChild(el('div', { class: 'smeta', text: q.value.trim() ? 'Nothing stored matches - Search the tenant finds the rest.' : 'Type to search.' }));
      rows.forEach(function (r) {
        var inIt = have.indexOf(r.value) >= 0;
        list.appendChild(el('div', { class: 'cap-pick-row' }, el('button', { type: 'button', class: 'link', text: inIt ? 'added' : 'Add', disabled: inIt, onclick: function () { onAdd(r.value, r.name, r.detail); show(rows); } }),
          el('span', { text: r.name }), r.detail ? el('span', { class: 'smeta', text: ' ' + r.detail }) : null));
      });
    };
    var find = function () {
      var my = ++seq;
      api('GET', '/api/capolicies/pick?' + qs({ kind: kind, q: q.value.trim() })).then(function (d) { if (my === seq) show(d.rows || []); }).catch(function (e) { msg.textContent = 'Could not search: ' + e.message; });
    };
    q.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(find, 250); });
    host.appendChild(q);
    if (keywords.length) host.appendChild(el('div', { class: 'toolbar' }, el('span', { class: 'smeta', text: 'Add: ' }), keywords.map(function (k) { return el('button', { type: 'button', class: 'secondary', text: capValText(k), onclick: function () { onAdd(k, capValText(k)); } }); })));
    if (isRole('Admin')) {
      var ten = el('button', { type: 'button', class: 'secondary', text: 'Search the tenant' });
      ten.addEventListener('click', function () {
        var t = q.value.trim(); if (t.length < 2) { msg.textContent = 'Type at least 2 characters of the name first.'; q.focus(); return; }
        ten.disabled = true; msg.textContent = 'Searching the tenant for names starting with "' + t + '" (reads only; within 5 minutes) ...';
        var since = new Date(Date.now() - 60000).toISOString();
        api('POST', '/api/directory/search', { kind: kind, q: t, reason: '' }).then(function (r) {
          var id = String(r.requestId || '').toLowerCase(), n = 0;
          var poll = function () {
            api('GET', '/api/requests/mine?since=' + encodeURIComponent(since)).then(function (d) {
              var row = (d.rows || []).filter(function (x) { return String(x.RequestId).toLowerCase() === id; })[0];
              if (row && row.Status === 'Done') { ten.disabled = false; msg.textContent = row.StatusText || 'Done.'; find(); return; }
              if (row && (row.Status === 'Failed' || row.Status === 'Refused')) { ten.disabled = false; msg.textContent = row.Status + ': ' + (row.StatusText || ''); return; }
              if (++n < 90) setTimeout(poll, 4000); else { ten.disabled = false; msg.textContent = 'No answer yet - search again in a minute.'; }
            }).catch(function () { if (++n < 90) setTimeout(poll, 4000); });
          };
          if (!id) { ten.disabled = false; msg.textContent = r && r.text ? r.text : 'Done.'; find(); return; }
          setTimeout(poll, 4000);
        }).catch(function (e) { ten.disabled = false; msg.textContent = friendlyError(e); });
      });
      host.appendChild(el('div', { class: 'toolbar' }, ten, el('span', { class: 'smeta', text: 'not found above? It is looked up in the tenant' })));
    }
    host.appendChild(msg); host.appendChild(list);
    find();
  }
  // check boxes for a set of values Graph defines (a value the monthly read found that this release did not ship: marked)
  function capCheckSet(field, opt, init) {
    var vals = (opt && opt.values) || [], box = el('div', { class: 'cap-set', 'data-field': field, role: 'group', 'aria-label': opt ? opt.label : field }), cbs = [];
    vals.forEach(function (o) {
      var cb = el('input', { type: 'checkbox', value: o.value }); cb.checked = (init || []).indexOf(o.value) >= 0; cbs.push(cb);
      box.appendChild(el('label', { class: 'rf-check' }, cb, ' ' + capValText(o.value), o.isNew ? el('span', { class: 'badge', text: 'new from Graph' }) : null));
    });
    // a value the policy has that is not offered (an older or newer Graph value): kept, shown, can be untaken
    (init || []).filter(function (v) { return !vals.some(function (o) { return o.value === v; }); }).forEach(function (v) {
      var cb = el('input', { type: 'checkbox', value: v }); cb.checked = true; cbs.push(cb);
      box.appendChild(el('label', { class: 'rf-check' }, cb, ' ' + v, el('span', { class: 'badge', text: 'not offered by Graph' })));
    });
    return { node: box, get: function () { return capOrdered(init, cbs.filter(function (c) { return c.checked; }).map(function (c) { return c.value; })); } };
  }
  function capSelect(label, values, cur) {
    var s = el('select', { 'aria-label': label }, values.map(function (v) { return el('option', { value: v, text: capValText(v) }); }));
    if (cur && values.indexOf(cur) < 0) s.appendChild(el('option', { value: cur, text: cur + ' (not offered by Graph)' }));
    s.value = cur || values[0]; return s;
  }
  function capOptVals(opts, field, fallback) { var f = (opts.fields || {})[field]; return f && f.values && f.values.length ? f.values.map(function (o) { return o.value; }) : fallback; }
  function caPolicyEditor(j, mode) {
    notice('Opening the ' + (mode === 'Clone' ? 'copy' : 'editor') + ' ...');
    api('GET', '/api/capolicies/edit-options').then(function (opts) { notice(''); caPolicyEditorOpen(j, mode, opts); })
      .catch(function (e) { notice('Could not read the options: ' + e.message, 'warn'); });
  }
  function caPolicyEditorOpen(j, mode, opts) {
    // mode: 'Edit' or 'Clone'. j = the policy page's answer (body, names, review); opts = what each field offers
    var pol = j.policy, names = j.names || {}, base = capEditable(j.body || {});
    if (mode === 'Clone') base.displayName = 'Copy of ' + textOf(pol.DisplayName);
    var title = (mode === 'Clone' ? 'Clone ' : 'Edit ') + pol.DisplayName;
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': title });
    var closed = false;
    var close = function () { if (closed) return; closed = true; try { d.close(); } catch (e) { /* already closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    d.appendChild(el('h3', { text: title }));
    d.appendChild(el('div', { class: 'guide', text: (mode === 'Clone'
      ? 'A NEW policy, copied from this one with your changes. It is created OFF whatever this one\'s state is, and adopted - move it through the stages when it is ready.'
      : 'Change any part of this policy. Check shows what changes before anything is sent; Apply CHANGES the policy in your tenant (it is read again first; the change is refused if the policy changed since, or if the break-glass accounts would not stay excluded).')
      + ' Add picks users, groups, roles, applications and locations by name; the options of every other field come from Microsoft Graph' + (opts.discoveredAtUtc ? ' (read ' + fmtTime(opts.discoveredAtUtc) + ')' : ' (the list shipped with this release - the monthly read has not run yet)') + '.' }));
    var cx = { opts: opts, known: {} };
    Object.keys(names).forEach(function (k) { cx.known[k] = names[k]; cx.known[String(k).toLowerCase()] = names[k]; });
    var form = el('div', { class: 'rf-grid' });
    var row = function (label, node) { form.appendChild(el('div', { class: 'rf-l', text: label })); form.appendChild(el('div', { class: 'rf-c' }, node)); return node; };
    var head = function (t) { form.appendChild(el('h4', { class: 'rf-sub', text: t, style: 'grid-column:1 / -1' })); };
    var name = row('Name', el('input', { type: 'text', 'aria-label': 'Name', maxlength: 256 })); name.value = textOf(base.displayName);
    var state = row('State', capSelect('State', capOptVals(opts, 'state', ['enabled', 'enabledForReportingButNotEnforced', 'disabled']), mode === 'Clone' ? 'disabled' : textOf(base.state)));
    if (mode === 'Clone') state.disabled = true;
    var lists = {}, sets = {};
    var objs = function (grp) { (CAP_OBJ_LISTS[grp] || []).forEach(function (f) { var c = capChipList(f[0], f[1], f[2], capGet(base, f[0]) || [], cx); lists[f[0]] = c; row(f[1], c.node); }); };
    var cbs = function (grp) { (CAP_SET_LISTS[grp] || []).forEach(function (f) { var o = (opts.fields || {})[f]; var c = capCheckSet(f, o, capGet(base, f) || []); sets[f] = c; row(o ? o.label : f, c.node); }); };
    head('Users'); objs('Users');
    head('Applications'); objs('Applications'); cbs('Applications');
    head('Conditions'); cbs('Conditions'); objs('Locations');
    var flowsInit = String(capGet(base, 'conditions.authenticationFlows.transferMethods') || '').split(',').map(function (x) { return x.trim(); }).filter(function (x) { return x; });
    var flows = capCheckSet('conditions.authenticationFlows.transferMethods', (opts.fields || {})['conditions.authenticationFlows.transferMethods'], flowsInit);
    row('Authentication flows', flows.node);
    var df = capGet(base, 'conditions.devices.deviceFilter');
    row('Filter for devices', el('span', { class: 'smeta', text: df && df.rule ? (df.mode === 'exclude' ? 'exclude' : 'include') + ' devices where: ' + df.rule + ' - an expression: edit it in Advanced (JSON).' : 'none - a device filter is an expression: set it in Advanced (JSON).' }));
    // grant: Block access / Grant access (the controls as check boxes) / none (session controls only)
    head('Grant');
    var gc = base.grantControls || {}, bic0 = gc.builtInControls || [], tou0 = gc.termsOfUse || [], as0 = gc.authenticationStrength && gc.authenticationStrength.id ? gc.authenticationStrength.id : '';
    var gm0 = bic0.indexOf('block') >= 0 ? 'block' : ((bic0.length || as0 || tou0.length) ? 'grant' : 'none');
    var radios = {}, gName = 'capgrant' + Math.random().toString(36).substring(2);
    var gBox = el('div', { class: 'cap-set', role: 'radiogroup', 'aria-label': 'Grant' });
    [['block', 'Block access'], ['grant', 'Grant access'], ['none', 'No grant control (session controls only)']].forEach(function (x) {
      var r = el('input', { type: 'radio', name: gName, value: x[0] }); r.checked = x[0] === gm0; radios[x[0]] = r; gBox.appendChild(el('label', { class: 'rf-check' }, r, ' ' + x[1]));
    });
    row('Access', gBox);
    var ctlOpt = (opts.fields || {})['grantControls.builtInControls'];
    var ctl = capCheckSet('grantControls.builtInControls', ctlOpt ? { label: ctlOpt.label, values: ctlOpt.values.filter(function (o) { return o.value !== 'block'; }) } : null, bic0.filter(function (x) { return x !== 'block'; }));
    var ctlRow = row('Grant controls', ctl.node);
    var op = row('Require', capSelect('Grant operator', capOptVals(opts, 'grantControls.operator', ['OR', 'AND']), textOf(gc.operator) || 'OR'));
    var strengths = (opts.tenant || {}).authStrength || [];
    var as = el('select', { 'aria-label': 'Authentication strength' }, [el('option', { value: '', text: '(none)' })].concat(strengths.map(function (s) { return el('option', { value: s.id, text: s.name + (s.detail ? ' (' + s.detail + ')' : '') }); })));
    if (as0 && !strengths.some(function (s) { return s.id === as0; })) as.appendChild(el('option', { value: as0, text: (cx.known[as0] || as0) + ' (not in the last read)' }));
    as.value = as0; row('Require authentication strength', as);
    if (tou0.length) row('Terms of use', el('span', { class: 'smeta', text: tou0.map(function (t) { return cx.known[t] || t; }).join(', ') + ' - kept as they are (terms of use cannot be read here; change them in Advanced (JSON)).' }));
    var syncGrant = function () { var on = radios.grant.checked; ctlRow.querySelectorAll('input').forEach(function (i) { i.disabled = !on; }); op.disabled = !on; as.disabled = !on; };
    Object.keys(radios).forEach(function (k) { radios[k].addEventListener('change', syncGrant); }); syncGrant();
    // session
    head('Session');
    var sif = capGet(base, 'sessionControls.signInFrequency') || {};
    var sifOn = el('input', { type: 'checkbox', 'aria-label': 'signInFrequency' }); sifOn.checked = !!sif.isEnabled;
    var sifVal = el('input', { type: 'number', min: 1, max: 365, step: 1, 'aria-label': 'Sign-in frequency value', style: 'width:6em' }); sifVal.value = textOf(sif.value);
    var sifType = capSelect('Sign-in frequency unit', capOptVals(opts, 'sessionControls.signInFrequency.type', ['hours', 'days']), sif.type || 'hours');
    var sifEvery = el('input', { type: 'checkbox', 'aria-label': 'Every time' }); sifEvery.checked = sif.frequencyInterval === 'everyTime';
    var sifAuth = capSelect('Sign-in frequency applies to', capOptVals(opts, 'sessionControls.signInFrequency.authenticationType', ['primaryAndSecondaryAuthentication', 'secondaryAuthentication']), sif.authenticationType || 'primaryAndSecondaryAuthentication');
    row('Sign-in frequency', el('span', { class: 'rf-check' }, sifOn, ' on, every ', sifVal, ' ', sifType, ' ', el('label', { class: 'rf-check' }, sifEvery, ' or every time'), ' for ', sifAuth));
    var pb = capGet(base, 'sessionControls.persistentBrowser') || {};
    var pbOn = el('input', { type: 'checkbox', 'aria-label': 'persistentBrowser' }); pbOn.checked = !!pb.isEnabled;
    var pbMode = capSelect('Persistent browser mode', capOptVals(opts, 'sessionControls.persistentBrowser.mode', ['never', 'always']), pb.mode || 'never');
    row('Persistent browser', el('span', { class: 'rf-check' }, pbOn, ' on: ', pbMode));
    var aer = el('input', { type: 'checkbox', 'aria-label': 'applicationEnforcedRestrictions' }); aer.checked = !!(capGet(base, 'sessionControls.applicationEnforcedRestrictions') || {}).isEnabled;
    row('App enforced restrictions', el('label', { class: 'rf-check' }, aer, ' use app enforced restrictions (Exchange Online, SharePoint Online)'));
    var cas = capGet(base, 'sessionControls.cloudAppSecurity') || {};
    var casOn = el('input', { type: 'checkbox', 'aria-label': 'cloudAppSecurity' }); casOn.checked = !!cas.isEnabled;
    var casType = capSelect('Conditional Access App Control', capOptVals(opts, 'sessionControls.cloudAppSecurity.cloudAppSecurityType', ['monitorOnly', 'blockDownloads', 'mcasConfigured']), cas.cloudAppSecurityType || 'monitorOnly');
    row('Conditional Access App Control', el('span', { class: 'rf-check' }, casOn, ' on: ', casType));
    var drd = el('input', { type: 'checkbox', 'aria-label': 'disableResilienceDefaults' }); drd.checked = !!capGet(base, 'sessionControls.disableResilienceDefaults');
    row('Resilience defaults', el('label', { class: 'rf-check' }, drd, ' disable resilience defaults'));
    d.appendChild(form);
    // the form -> the policy body (capBodyFrom: the parts it does not show stay as they are in the base)
    var fromForm = function () {
      var st = { displayName: name.value.trim(), state: state.value, lists: {}, flows: flows.get(),
        grant: { mode: radios.block.checked ? 'block' : (radios.grant.checked ? 'grant' : 'none'), controls: ctl.get(), operator: op.value, strength: as.value },
        session: { sifOn: sifOn.checked, sifEvery: sifEvery.checked, sifValue: sifVal.value, sifType: sifType.value, sifAuth: sifAuth.value, pbOn: pbOn.checked, pbMode: pbMode.value, aer: aer.checked, casOn: casOn.checked, casType: casType.value, drd: drd.checked } };
      Object.keys(lists).forEach(function (p) { st.lists[p] = lists[p].get(); });
      Object.keys(sets).forEach(function (p) { st.lists[p] = sets[p].get(); });
      return capBodyFrom(base, st, mode);
    };
    // Advanced (JSON): the whole body as it will be sent - for any part the form does not show
    var adv = el('textarea', { rows: 14, 'aria-label': 'Advanced (JSON)', style: 'width:100%;font-family:ui-monospace,Consolas,monospace;font-size:11.5px' });
    var useAdv = el('input', { type: 'checkbox', 'aria-label': 'Send the JSON instead of the form' });
    var advBox = el('details', null, el('summary', { text: 'Advanced (JSON) - every part, for what the form does not show' }),
      el('p', { class: 'smeta', text: 'The policy as it will be sent: displayName, state, conditions, grantControls, sessionControls. Ids, times and other read-only parts are refused.' }),
      el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Fill from the form', onclick: function () { adv.value = JSON.stringify(fromForm(), null, 2); } }),
        el('label', { class: 'rf-check' }, useAdv, ' send this JSON instead of the form')), adv);
    adv.value = JSON.stringify(base, null, 2);
    d.appendChild(advBox);
    var out = el('div');
    d.appendChild(out);
    var pending = null;
    var check = el('button', { type: 'button', text: 'Check' });
    var buttons = el('div', { class: 'toolbar' }, check, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close }));
    d.appendChild(buttons);
    check.addEventListener('click', function () {
      var b;
      if (useAdv.checked) { try { b = JSON.parse(adv.value); } catch (e) { clear(out).appendChild(el('p', { class: 'c-danger', text: 'The JSON does not parse: ' + e.message })); return; } }
      else b = fromForm();
      pending = b; clear(out).appendChild(el('p', { class: 'smeta', text: 'Checking ...' }));
      api('POST', '/api/capolicies/policies/' + encodeURIComponent(pol.PolicyId) + '/edit-plan', { mode: mode, policy: b }).then(function (pl) {
        clear(out);
        if (!pl.ok) { out.appendChild(el('p', { class: 'c-danger', text: 'Cannot ' + (mode === 'Clone' ? 'copy' : 'change') + ': ' + textOf(pl.reason) })); return; }
        out.appendChild(el('h4', { text: mode === 'Clone' ? 'The copy differs from this policy in' : 'What changes' }));
        out.appendChild(table(pl.changes || [], [{ key: 'path', label: 'Setting', type: 'cat' }, { key: 'before', label: mode === 'Clone' ? 'This policy' : 'Now', wrap: true }, { key: 'after', label: mode === 'Clone' ? 'The copy' : 'After', wrap: true }], { empty: 'Only the name and the state.' }));
        var bg = pl.breakGlass || {};
        out.appendChild(el('p', { class: bg.ok === false ? 'c-danger' : null, text: 'Break-glass: ' + textOf(bg.text) + ' (checked again on the result before the change)' }));
        if ((pl.unresolved || []).length) out.appendChild(el('ul', { class: 'hints' }, pl.unresolved.map(function (n) { return el('li', { text: 'looked up in the tenant when it is applied: ' + n }); })));
        var reason = el('input', { type: 'text', placeholder: 'Reason (optional) - why this change', style: 'width:100%' });
        var ack = el('input', { type: 'checkbox' });
        var on = mode === 'Edit' && pl.stateAfter !== 'disabled';
        var go = el('button', { type: 'button', text: mode === 'Clone' ? 'Create the copy (off)' : 'Apply the change' });
        go.disabled = on;
        ack.addEventListener('change', function () { go.disabled = on && !ack.checked; });
        go.addEventListener('click', function () {
          go.disabled = true; close();
          var t = (mode === 'Clone' ? 'Clone ' : 'Edit ') + pol.DisplayName;
          notice('Sending: ' + t + ' ...');
          var payload = { policy: pending, expected: pl.expected, reason: reason.value.trim() };
          (mode === 'Clone' ? api('POST', '/api/capolicies/policies/' + encodeURIComponent(pol.PolicyId) + '/clone', payload) : api('POST', '/api/capolicies/policies/' + encodeURIComponent(pol.PolicyId) + '/edit', payload))
            .then(function (x) { afterAction(x, t); }).catch(function (e) { notice(friendlyError(e), 'warn'); });
        });
        if (on) out.appendChild(el('label', null, ack, ' I have checked who this policy is ON for after the change (the CA Policy Analyzer shows the sign-ins it would have blocked).'));
        out.appendChild(el('p', null, reason));
        out.appendChild(el('div', { class: 'toolbar' }, go));
      }).catch(function (e) { clear(out).appendChild(el('p', { class: 'c-danger', text: e.message })); });
    });
    document.body.appendChild(d); d.showModal();
  }
  // CA-TEMPLATES (owner 2026-11-05: Templates "Side-by-side only"; "fully manageable in the gui"; "always 100% operator
  // controlled"; V1-PARITY P5 / P6): deploy a template as a new policy, test a newer version NEXT TO the policy it
  // replaces, then promote it / roll it back / remove the old one. Each shows the plan (from the last read, nothing
  // written) before the SuperAdmin approves; the engine reads the tenant again before it writes.
  function capPlanDialog(o) {
    // o: { title; guide; stages ([value, label] or none); load(stage) -> plan; show(plan, box); go (the button);
    //      send(plan, reason, stage, typed) -> request; enforce(plan) -> a tick box first; confirmName(plan) -> a name to type }
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': o.title });
    var closed = false;
    var close = function () { if (closed) return; closed = true; try { d.close(); } catch (e) { /* already closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    d.appendChild(el('h3', { text: o.title }));
    d.appendChild(el('div', { class: 'guide', text: o.guide }));
    var stageSel = null;
    if (o.stages) { stageSel = el('select', { 'aria-label': 'Start it as' }, o.stages.map(function (s) { return el('option', { value: s[0], text: s[1] }); })); d.appendChild(el('div', { class: 'toolbar' }, el('label', null, 'Start it as: ', stageSel))); }
    var body = el('div');
    d.appendChild(body);
    var load = function () {
      clear(body).appendChild(el('p', { class: 'smeta', text: 'Working out what it does ...' }));
      o.load(stageSel ? stageSel.value : null).then(function (pl) {
        clear(body);
        if (!pl.ok) { body.appendChild(el('p', { class: 'c-danger', text: 'Cannot: ' + textOf(pl.reason) })); body.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close }))); return; }
        o.show(pl, body);
        if ((pl.notes || []).length) body.appendChild(el('ul', { class: 'hints' }, pl.notes.map(function (n) { return el('li', { text: n }); })));
        var reason = el('input', { type: 'text', placeholder: 'Reason (optional)', style: 'width:100%' });
        var go = el('button', { type: 'button', text: o.go });
        var need = o.confirmName ? o.confirmName(pl) : null, typed = null, ack = null, enforce = o.enforce ? o.enforce(pl) : false;
        var upd = function () { go.disabled = !!((need && typed.value.trim() !== need) || (enforce && !ack.checked)); };
        if (need) { typed = el('input', { type: 'text', 'aria-label': 'Type the name to confirm', placeholder: need, style: 'width:100%' }); typed.addEventListener('input', upd); body.appendChild(el('p', null, 'Type ', el('b', { text: need }), ' to confirm: ', typed)); }
        if (enforce) { ack = el('input', { type: 'checkbox' }); ack.addEventListener('change', upd); body.appendChild(el('label', null, ack, ' I have checked who this ENFORCES the policy for (the CA Policy Analyzer shows the sign-ins it would have blocked).')); }
        upd();
        go.addEventListener('click', function () {
          go.disabled = true; close();
          notice('Sending: ' + o.title + ' ...');
          o.send(pl, reason.value.trim(), stageSel ? stageSel.value : null, typed ? typed.value.trim() : null).then(function (x) { afterAction(x, o.title); }).catch(function (e) { notice(friendlyError(e), 'warn'); });
        });
        body.appendChild(el('p', null, reason));
        body.appendChild(el('div', { class: 'toolbar' }, go, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close })));
      }).catch(function (e) { clear(body).appendChild(el('p', { class: 'c-danger', text: e.message })); });
    };
    if (stageSel) stageSel.addEventListener('change', load);
    document.body.appendChild(d); d.showModal();
    load();
  }
  function capDeployShow(pl, box) {
    box.appendChild(el('p', null, el('b', { text: pl.displayName }), ' - ' + (pl.state === 'disabled' ? 'off' : pl.state === 'enabledForReportingButNotEnforced' ? 'report-only for the pilot group' : textOf(pl.state)) + ' · ' + textOf(pl.templateId) + ' ' + textOf(pl.version)));
    box.appendChild(el('h4', { text: 'The groups it uses' }));
    box.appendChild(table(pl.groups || [], [{ key: 'name', label: 'Group' }, { key: 'use', label: 'Used to', type: 'cat' }, { key: 'inTenant', label: 'In the tenant', type: 'cat', cls: function (g) { return g.inTenant === 'missing' ? 'c-warning' : ''; } }], { empty: 'No group.' }));
    box.appendChild(el('h4', { text: 'The new policy' }));
    box.appendChild(table(pl.rows || [], [{ key: 'path', label: 'Setting', type: 'cat' }, { key: 'value', label: 'Value', wrap: true }], { empty: 'Nothing.' }));
    var bg = pl.breakGlass || {};
    box.appendChild(el('p', { class: bg.ok === false ? 'c-danger' : null, text: 'Break-glass: ' + textOf(bg.text) + ' (checked again on the result before anything is written)' }));
  }
  function capDeploy(t) {
    capPlanDialog({ title: 'Deploy ' + t.id + ' ' + t.version + ' as a new policy',
      guide: 'Creates a NEW policy in your tenant from the template, as v1\'s Initial_Setup does: the groups it needs are created first when they are missing, then the policy - OFF, or report-only for the pilot group. It is adopted at once; move it through the stages from its page. The tenant is read again first; it is refused if the template is already there, a name or group cannot be found, or the break-glass accounts would not be excluded.',
      stages: [['Initial', 'Initial - off'], ['Pilot1', 'Pilot1 - report-only for the pilot group']],
      load: function (stage) { return api('GET', '/api/catemplates/' + encodeURIComponent(t.id) + '/deploy-plan?' + qs({ stage: stage })); },
      show: capDeployShow, go: 'Create the policy',
      send: function (pl, reason, stage) { return api('POST', '/api/catemplates/' + encodeURIComponent(t.id) + '/deploy', { stage: stage, reason: reason }); } });
  }
  function capNewVersion(j) {
    var pol = j.policy, vi = j.versionInfo || {};
    capPlanDialog({ title: 'Test ' + textOf(vi.library) + ' next to ' + pol.DisplayName,
      guide: 'Creates a SECOND policy from the newer template version (v1\'s Install_Latest_Policy_Disabled), named with its version. This policy (' + textOf(vi.current || 'its version') + ') is NOT touched. Compare the two; then Promote turns the new one on in Prod and this one off (kept), and Roll back undoes that.',
      stages: [['Pilot1', 'Pilot1 - report-only for the pilot group'], ['Initial', 'Initial - off']],
      load: function (stage) { return api('GET', '/api/capolicies/policies/' + encodeURIComponent(pol.PolicyId) + '/version-plan?' + qs({ action: 'test', stage: stage })); },
      show: capDeployShow, go: 'Create the test policy',
      send: function (pl, reason, stage) { return api('POST', '/api/capolicies/policies/' + encodeURIComponent(pol.PolicyId) + '/newversion', { stage: stage, expected: pl.expected, reason: reason }); } });
  }
  function capPairShow(pl, box) {
    box.appendChild(table(pl.changes || [], [{ key: 'policy', label: 'Policy', type: 'cat' }, { key: 'field', label: 'Setting', type: 'cat' }, { key: 'before', label: 'Now', wrap: true }, { key: 'after', label: 'After', wrap: true }], { empty: 'Nothing changes.' }));
  }
  var CAP_PAIR = {
    promote: ['Promote', 'promote', 'The new version is turned ON in Prod first, then the old one OFF - it is kept, so Roll back can put it back as it is now. Both CHANGE in your tenant; both are read again first; it is refused if one changed since this view, or if the break-glass accounts would not stay excluded.'],
    rollback: ['Roll back', 'rollback', 'The old version is turned back on as it was before the promote first, then the new one OFF (kept - promote it again when it is ready). Both CHANGE in your tenant; both are read again first.'],
    removeold: ['Remove the old version', 'remove', 'DELETES the old version from your tenant. It must be off (after a promote). This cannot be rolled back from here: type its name to confirm.'] };
  function capPair(j, what) {
    var pol = j.policy, x = CAP_PAIR[what];
    capPlanDialog({ title: x[0] + ': ' + j.pair.TemplateId + ' ' + textOf(j.pair.OldVersion) + ' / ' + textOf(j.pair.NewVersion), guide: x[2],
      load: function () { return api('GET', '/api/capolicies/policies/' + encodeURIComponent(pol.PolicyId) + '/version-plan?' + qs({ action: x[1] })); },
      show: capPairShow, go: x[0],
      enforce: function () { return what === 'promote'; },
      confirmName: what === 'removeold' ? function (pl) { return pl.old ? pl.old.displayNameBefore : ''; } : null,
      send: function (pl, reason, stage, typed) {
        var b = { expectedOld: pl.expectedOld, expectedNew: pl.expectedNew, reason: reason };
        if (what === 'removeold') return api('POST', '/api/capolicies/policies/' + encodeURIComponent(pol.PolicyId) + '/removeold', { confirm: typed, expectedOld: pl.expectedOld, reason: reason });
        if (what === 'promote') return api('POST', '/api/capolicies/policies/' + encodeURIComponent(pol.PolicyId) + '/promote', b);
        return api('POST', '/api/capolicies/policies/' + encodeURIComponent(pol.PolicyId) + '/rollback', b); } });
  }
  function capVersionSection(p, j) {
    // the version pair this policy is in, and its buttons (SuperAdmin); or a newer version of its template to test
    var pr = j.pair, vi = j.versionInfo || {}, owner = isRole('SuperAdmin');
    p.appendChild(el('h3', { text: 'Template version' }));
    if (pr && pr.Status !== 'Removed') {
      var isNew = String(pr.NewPolicyId).toLowerCase() === String(j.policy.PolicyId).toLowerCase();
      var other = isNew ? pr.OldPolicyId : pr.NewPolicyId;
      var what = { Testing: 'the new version is under test next to the old one', Promoted: 'the new version is promoted; the old one is off and kept', RolledBack: 'rolled back: the old version is on, the new one off' }[pr.Status] || pr.Status;
      p.appendChild(el('p', null, pr.TemplateId + ': ' + textOf(pr.OldVersion || 'the adopted version') + ' (old) and ' + textOf(pr.NewVersion) + ' (new) - ' + what + '. This is the ' + (isNew ? 'new' : 'old') + ' one; ', el('a', { href: '#capolicies/' + other, text: 'the ' + (isNew ? 'old' : 'new') + ' one' }), '.'));
      if (owner) {
        var bar = el('div', { class: 'toolbar' });
        if (pr.Status === 'Testing' || pr.Status === 'RolledBack') bar.appendChild(el('button', { type: 'button', text: 'Promote ' + textOf(pr.NewVersion), onclick: function () { capPair(j, 'promote'); } }));
        if (pr.Status === 'Promoted') {
          bar.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Roll back to ' + textOf(pr.OldVersion || 'the old version'), onclick: function () { capPair(j, 'rollback'); } }));
          bar.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Remove the old version', onclick: function () { capPair(j, 'removeold'); } }));
        }
        p.appendChild(bar);
      }
    } else if (vi.available) {
      p.appendChild(el('p', null, 'The library has ' + textOf(vi.library) + ' of this template; this policy is ' + textOf(vi.current || 'from an earlier version') + '. ' + (owner ? 'Test the new version next to it - this policy is not touched.' : 'A SuperAdmin can test it next to this policy.')));
      if (owner) p.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', text: 'Test a new version (' + textOf(vi.library) + ')', onclick: function () { capNewVersion(j); } })));
    } else p.appendChild(el('p', { class: 'smeta', text: 'No newer version to test' + (vi.reason ? ': ' + vi.reason : '') + '.' + (pr && pr.Status === 'Removed' ? ' The old version (' + textOf(pr.OldVersion) + ') was removed.' : '') }));
  }
  // UNDO-BACKUP (owner 2026-11-05: "i need to have both a new feature Undo + another new feature backup/restore. look at
  // how PIM does it"; "it must work for both ca policies + tagging so i can recover"; "ok go with daily keep 30"): the
  // Backups / Undo page, the undo of one change of a policy, of a tagging run and of a commit. Every restore and undo is
  // shown first as a plan (nothing written) and sent with a reason; the engine applies it through the same checks as the
  // change it puts back.
  function sendRequests(title, reqs, reason) {
    // the requests of a configuration restore, one after the other through their own routes (the commit queue stages
    // those it stages); then the usual follow-up of what the engine did
    if (bulkBusy) { notice('Still sending the previous changes - wait for them to finish.', 'warn'); return; }
    var ids = [], errs = [], i = 0;
    bulkBusy = true;
    notice('Sending ' + fmtNum(reqs.length) + ' change(s) ...');
    var next = function () {
      if (i >= reqs.length) { bulkBusy = false; afterAction({ requestIds: ids, errors: errs, count: reqs.length }, title); return; }
      var q = reqs[i++], body = JSON.parse(JSON.stringify(q.body || {}));
      body.reason = title + (reason ? ': ' + reason : '');
      api(q.method, q.path, body).then(function (res) { if (res && res.queued && res.requestId) ids.push(res.requestId); }, function (e) { errs.push(q.summary + ' - ' + e.message); }).then(next);
    };
    next();
  }
  function configRestoreDialog(title, guide, load) {
    // a configuration restore / the undo of a commit: the plan as the requests the pages make, each ticked; the operator
    // unticks what he does not want, gives a reason, sends
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': title });
    var close = function () { try { d.close(); } catch (e) { /* closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    d.appendChild(el('h3', { text: title }));
    d.appendChild(el('div', { class: 'guide', text: guide }));
    var body = el('div', null, el('p', { class: 'smeta', text: 'Working out what it changes ...' }));
    d.appendChild(body);
    document.body.appendChild(d); d.showModal();
    load().then(function (pl) {
      clear(body);
      if (!pl.ok && !(pl.requests || []).length) { body.appendChild(el('p', { class: 'c-danger', text: 'Cannot: ' + textOf(pl.reason) })); body.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close }))); return; }
      body.appendChild(el('p', { text: textOf(pl.summary) }));
      var picks = (pl.requests || []).map(function (q) { var cb = el('input', { type: 'checkbox', 'aria-label': q.summary }); cb.checked = true; return { q: q, cb: cb }; });
      body.appendChild(el('div', { class: 'plist' }, picks.map(function (x) { return el('label', { class: 'pitem' }, x.cb, ' ' + x.q.summary + ' ', el('span', { class: 'smeta', text: '(' + x.q.method + ' ' + x.q.path + ')' })); })));
      if ((pl.notes || []).length) body.appendChild(el('ul', { class: 'hints' }, pl.notes.map(function (n) { return el('li', { text: n }); })));
      var reason = el('input', { type: 'text', placeholder: 'Reason (optional)', style: 'width:100%' });
      var go = el('button', { type: 'button', text: 'Send the ticked changes' });
      go.addEventListener('click', function () {
        var reqs = picks.filter(function (x) { return x.cb.checked; }).map(function (x) { return x.q; });
        if (!reqs.length) { notice('Nothing ticked.', 'warn'); return; }
        close(); sendRequests(title, reqs, reason.value.trim());
      });
      body.appendChild(el('p', null, reason));
      body.appendChild(el('div', { class: 'toolbar' }, go, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close })));
    }).catch(function (e) { clear(body).appendChild(el('p', { class: 'c-danger', text: e.message })); });
  }
  function caRestoreShow(pl, box) {
    var s = pl.summary || {};
    box.appendChild(el('p', { text: fmtNum(s.patch) + ' changed back, ' + fmtNum(s.create) + ' created again (OFF), ' + fmtNum(s.same) + ' as in the backup already, ' + fmtNum(s.refused) + ' refused.' }));
    box.appendChild(table(pl.items || [], [{ key: 'displayName', label: 'Policy', wrap: true }, { key: 'action', label: 'Does', type: 'cat', render: function (r) { return !r.ok ? 'refused' : { patch: 'changed back', create: 'created again, OFF', none: 'nothing (as in the backup)' }[r.action] || r.action; } },
      { key: 'stateAfter', label: 'State after', type: 'cat' }, { key: 'changes', label: 'What changes', wrap: true, render: function (r) { return (r.changes || []).map(function (c) { return c.path + ': ' + textOf(c.before) + ' -> ' + textOf(c.after); }).join('\n') || textOf(r.reason); } },
      { key: 'breakGlass', label: 'Break-glass', wrap: true, render: function (r) { return r.breakGlass ? textOf(r.breakGlass.text) : ''; } }], { empty: 'No policy picked.' }));
  }
  function caRestoreDialog(backupId, ids) {
    capPlanDialog({ title: 'Put back from Conditional Access backup ' + backupId,
      guide: 'Each policy is put back as it is in the backup: only the parts that differ are changed, and a policy that is no longer in your tenant is created again - always OFF, adopted, ready to move through the stages. Each policy is read again first and backed up as it is now; one is refused that changed since this view or that would no longer exclude the break-glass accounts. This CHANGES your tenant.',
      load: function () { return api('POST', '/api/backups/ca/' + backupId + '/restore-plan', { policyIds: ids }).then(function (pl) { pl.ok = (pl.items || []).some(function (r) { return r.ok && r.action !== 'none'; }); if (!pl.ok) pl.reason = 'nothing to put back: ' + ((pl.items || []).map(function (r) { return r.displayName + ' (' + textOf(r.reason || 'as in the backup already') + ')'; }).join('; ') || 'no policy'); return pl; }); },
      show: caRestoreShow, go: 'Put them back',
      send: function (pl, reason) { var todo = (pl.items || []).filter(function (r) { return r.ok && r.action !== 'none'; }), exp = {}; todo.forEach(function (r) { exp[r.policyId] = r.expected; });
        return api('POST', '/api/backups/ca/' + backupId + '/restore', { policyIds: todo.map(function (r) { return r.policyId; }), expected: exp, reason: reason }); } });
  }
  function configImport() {
    // CONFIG-IO-1: pick an exported file; the server checks it and answers the plan; the operator unticks what to keep
    var f = el('input', { type: 'file', accept: '.json,application/json', 'aria-label': 'Configuration file' });
    f.addEventListener('change', function () {
      var file = f.files && f.files[0]; if (!file) return;
      if (file.size > 900 * 1024) { notice('The file is larger than 900 KB.', 'warn'); return; }
      var rd = new FileReader();
      rd.onload = function () {
        var text = String(rd.result || '');
        configRestoreDialog('Import the configuration from ' + file.name,
          'Each change goes through its own page\'s checks, journal and audit - with the commit queue on, the rules and tag types are STAGED for a commit. Rules not in the file are deleted; tag types, personas and monitors not in the file stay. Secrets, approvals and records are never imported. Untick what you want to keep as it is.',
          function () { return api('POST', '/api/config/import-plan', { text: text }).then(function (pl) { if (pl.from) pl.summary = textOf(pl.summary) + ' (exported ' + textOf(pl.from.exportedAtUtc) + ' by ' + textOf(pl.from.exportedBy) + ', version ' + textOf(pl.from.productVersion) + ')'; return pl; }); });
      };
      rd.readAsText(file);
    });
    f.click();
  }
  function caObjectRestoreDialog(backupId, ids) {
    // UNDO-BACKUP left-over: named locations and authentication strengths put back (made again / their definition back)
    capPlanDialog({ title: 'Put back named locations and strengths from backup ' + backupId,
      guide: 'Each one goes back as it is in the backup: one that is no longer in your tenant is made again, one that changed gets the backup\'s definition back. Nothing is deleted - one made after the backup stays. A built-in strength (Microsoft\'s) is never changed. The tenant is read again first and what changes is backed up. This CHANGES your tenant.',
      load: function () { return api('POST', '/api/backups/ca/' + backupId + '/restore-other-plan', { objectIds: ids }).then(function (pl) { if (!pl.ok) pl.reason = 'nothing to put back: ' + ((pl.items || []).map(function (r) { return r.displayName + ' (' + textOf(r.reason || 'as in the backup already') + ')'; }).join('; ') || 'none picked'); return pl; }); },
      show: function (pl, box) {
        var s = pl.summary || {};
        box.appendChild(el('p', { text: fmtNum(s.create) + ' made again, ' + fmtNum(s.patch) + ' put back as in the backup, ' + fmtNum(s.same) + ' as in the backup already, ' + fmtNum(s.refused) + ' refused. Compared with ' + textOf(pl.comparedWith) + '.' }));
        box.appendChild(table(pl.items || [], [{ key: 'kind', label: 'Kind', type: 'cat' }, { key: 'displayName', label: 'Name', wrap: true }, { key: 'action', label: 'Does', type: 'cat', render: function (r) { return !r.ok ? 'refused' : { create: 'made again', patch: 'put back', none: 'nothing' }[r.action] || r.action; } },
          { key: 'changes', label: 'What changes', wrap: true, render: function (r) { return (r.changes || []).map(authMethodWords).join('\n') || textOf(r.reason); } }], { empty: 'None picked.' }));
      },
      go: 'Put them back',
      send: function (pl, reason) { return api('POST', '/api/backups/ca/' + backupId + '/restore-other', { objectIds: (pl.items || []).filter(function (r) { return r.ok && r.action !== 'none'; }).map(function (r) { return r.objectId; }), reason: reason }); } });
  }
  function caUndoDialog(policyId, m) {
    capPlanDialog({ title: 'Undo: ' + textOf(m.DisplayName) + ' (' + textOf(m.FromStage) + ' -> ' + textOf(m.ToStage) + ', ' + fmtTime(m.MovedAtUtc) + ')',
      guide: 'Puts the policy back as it was before this change - a NEW change, made like any other (a copy or a deploy is turned OFF, never deleted). The policy is read again first and backed up as it is now; it is refused if it changed since this view or if the result would no longer exclude the break-glass accounts. This CHANGES your tenant.',
      load: function () { return api('GET', '/api/capolicies/policies/' + encodeURIComponent(policyId) + '/undo-plan?' + qs({ move: m.MoveId })).then(function (pl) { if (pl.ok && pl.action === 'none') { pl.ok = false; pl.reason = 'nothing to undo: ' + textOf(pl.reason); } return pl; }); },
      show: function (pl, box) { box.appendChild(el('p', { text: textOf(pl.label) })); caRestoreShow({ items: [pl], summary: { patch: pl.action === 'patch' ? 1 : 0, create: pl.action === 'create' ? 1 : 0, same: 0, refused: 0 } }, box); },
      go: 'Undo this change',
      send: function (pl, reason) { return api('POST', '/api/capolicies/policies/' + encodeURIComponent(policyId) + '/undo', { move: m.MoveId, expected: pl.expected, reason: reason }); } });
  }
  function runUndoDialog(runId) {
    capPlanDialog({ title: 'Undo this tagging run',
      guide: 'To undo a RULE change: Undo this commit first and commit it - that commit\'s run puts the tags back on everyone. Use Undo this run only when these tags must be back NOW. ' +
        'A NEW run writes every tag this run applied back to the value it had before - only where the object still has the value this run wrote (a later change is never overwritten). The mass-change guard measures it like a run; AD-synced users are written by the hybrid worker. This CHANGES your directory. It puts the TAGS back only - the rules that made them stay; to put the rules back too, use Undo this commit (Backups / Undo > Commits of the tagging rules), or the next run writes the same tags again.',
      load: function () { return api('GET', '/api/runs/' + encodeURIComponent(runId) + '/undo-plan'); },
      show: function (pl, box) {
        box.appendChild(el('p', { text: fmtNum(pl.applied) + ' tag(s) this run applied' + (pl.applied > (pl.changes || []).length ? ' (the first ' + fmtNum((pl.changes || []).length) + ' shown)' : '') + '.' }));
        box.appendChild(table(pl.changes || [], [{ key: 'object', label: 'Object' }, { key: 'tagType', label: 'Tag type', type: 'cat' }, { key: 'directory', label: 'Directory', type: 'cat' }, { key: 'now', label: 'Now (as the run wrote it)', wrap: true }, { key: 'back', label: 'Put back', wrap: true }], { empty: 'Nothing.' }));
        var ap = el('input', { type: 'checkbox' }); ap.addEventListener('change', function () { pl.approve = ap.checked; });
        box.appendChild(el('label', null, ap, ' Approve it if the mass-change guard holds it (I have checked the numbers).'));
        box.appendChild(el('p', { class: 'smeta' }, 'The rules stay as they are. ', el('a', { href: '#backups', text: 'Undo the commit of the rules too (Backups / Undo)' })));
      },
      go: 'Undo this run',
      send: function (pl, reason) { return api('POST', '/api/runs/' + encodeURIComponent(runId) + '/undo', { approve: !!pl.approve, reason: reason }); } });
  }
  function backNow() {
    withReason('Back up now', 'The Backup job stores every Conditional Access policy, named location and authentication strength, and the tagging configuration, now (it only reads the tenant). Kept 30 days.', function (reason) { return api('POST', '/api/jobs/Backup/run', { mode: 'Apply', reason: reason }); }, { readOnly: true });
  }
  function drawBackupCa(p, id) {
    var owner = isRole('SuperAdmin');
    p.appendChild(el('p', null, el('a', { href: '#backups', text: '< Backups / Undo' })));
    return api('GET', '/api/backups/ca/' + encodeURIComponent(id)).then(function (j) {
      var b = j.backup;
      p.appendChild(el('h2', { text: 'Conditional Access backup ' + b.BackupId + ' - ' + fmtTime(b.TakenAtUtc) }));
      p.appendChild(el('p', { text: b.Kind + ' · ' + fmtNum(b.Policies) + ' policies, ' + fmtNum(b.NamedLocations) + ' named locations, ' + fmtNum(b.AuthStrengths) + ' authentication strengths · ' + textOf(b.TakenBy) + (b.Cause ? ' · ' + b.Cause : '') }));
      if (isRole('Admin')) p.appendChild(el('div', { class: 'toolbar' }, el('a', { href: '/api/backups/ca/' + b.BackupId + '/export', text: 'Download as JSON files (v1\'s export)' })));
      p.appendChild(guideMore('Pick the policies to put back' + (owner ? '' : ' (a SuperAdmin puts them back)') + '. Each one is shown first with what changes.',
        'A policy that is no longer in your tenant is created again, OFF. Named locations and authentication strengths (below) are put back the same way: made again when gone, their definition back when changed - nothing is ever deleted.'));
      var pol = (j.items || []).filter(function (r) { return r.ItemType === 'policy'; });
      p.appendChild(table(pol, [{ key: 'DisplayName', label: 'Policy', wrap: true }, { key: 'State', label: 'State in the backup', type: 'cat' }, { key: 'Now', label: 'Now', type: 'cat', cls: function (r) { return r.Now === 'not in the tenant' ? 'c-warning' : ''; } }, { key: 'ObjectId', label: 'Id' }],
        { sort: 'DisplayName', dir: 1, empty: 'No policy in this backup.', bulk: owner ? [{ label: 'Put back...', run: function (sel) { caRestoreDialog(b.BackupId, sel.map(function (r) { return r.ObjectId; })); } }] : [] }));
      var other = (j.items || []).filter(function (r) { return r.ItemType !== 'policy'; });
      if (other.length) { p.appendChild(el('h3', { text: 'Named locations and authentication strengths' })); p.appendChild(table(other, [{ key: 'ItemType', label: 'Kind', type: 'cat' }, { key: 'DisplayName', label: 'Name', wrap: true }, { key: 'ObjectId', label: 'Id' }],
        { sort: 'DisplayName', dir: 1, bulk: owner ? [{ label: 'Put back...', run: function (sel) { caObjectRestoreDialog(b.BackupId, sel.map(function (r) { return r.ObjectId; })); } }] : [] })); }
    });
  }
  function drawBackups(p, arg) {
    if (/^ca-\d+$/.test(arg || '')) return drawBackupCa(p, arg.substring(3));
    var admin = isRole('Admin'), owner = isRole('SuperAdmin');
    p.appendChild(guideMore('Every night your Conditional Access policies, named locations, authentication strengths and the tagging configuration are backed up - the newest 30 are kept. Putting something back always shows the change first.',
        'A backup is also taken BEFORE every change Entra Policy Suite makes to a policy and before every commit of the tagging rules; a change whose backup cannot be written is refused. Every policy is backed up, adopted or not. Putting something back is a new change: you see it first, and it goes through the same checks. Nothing is restored by itself.'));
    return api('GET', '/api/backups').then(function (j) {
      if (admin) p.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', text: 'Back up now', onclick: backNow }), el('span', { class: 'count', text: 'Daily sets kept: ' + j.keepDaily + '; backups before a change and manual ones: ' + j.keepDays + ' days.' })));
      p.appendChild(el('h3', { text: 'Conditional Access backups' }));
      p.appendChild(table(j.ca || [], [{ key: 'TakenAtUtc', label: 'Taken', type: 'date' }, { key: 'Kind', label: 'Kind', type: 'cat' }, { key: 'Policies', label: 'Policies', type: 'num' }, { key: 'NamedLocations', label: 'Named locations', type: 'num' }, { key: 'AuthStrengths', label: 'Strengths', type: 'num' },
        { key: 'Cause', label: 'Why', wrap: true }, { key: 'TakenBy', label: 'By', type: 'cat' }, { key: '_o', label: '', render: function (r) { return el('a', { href: '#backups/ca-' + r.BackupId, text: 'Open' }); } }], { sort: 'TakenAtUtc', dir: -1, empty: 'No backup yet - the first one is taken tonight, or now with Back up now.' }));
      p.appendChild(el('h3', { text: 'Tagging configuration backups' }));
      p.appendChild(table(j.config || [], [{ key: 'TakenAtUtc', label: 'Taken', type: 'date' }, { key: 'Kind', label: 'Kind', type: 'cat' }, { key: 'CountsJson', label: 'Holds', wrap: true, render: function (r) { try { var o = JSON.parse(r.CountsJson || '{}'); return Object.keys(o).map(function (k) { return o[k] + ' ' + k; }).join(', '); } catch (e) { return textOf(r.CountsJson); } } },
        { key: 'Cause', label: 'Why', wrap: true }, { key: 'TakenBy', label: 'By', type: 'cat' },
        { key: '_r', label: '', render: function (r) { return admin ? el('button', { type: 'button', class: 'secondary', text: 'Restore...', onclick: function () { configRestoreDialog('Restore the tagging configuration from backup ' + r.BackupId, 'The rules, tag types, values, condition types and settings go back as they are in this backup (' + fmtTime(r.TakenAtUtc) + '): each as the change the pages make, through its own checks - with the commit queue on, the rules and tag types are STAGED for a commit. Untick what you want to keep as it is. Secrets are never in a backup.', function () { return api('GET', '/api/backups/config/' + r.BackupId + '/restore-plan'); }); } }) : null; } }],
        { sort: 'TakenAtUtc', dir: -1, empty: 'No backup yet.' }));
      p.appendChild(el('h3', { text: 'Undo a recent change' }));
      p.appendChild(el('h4', { text: 'Conditional Access' }));
      p.appendChild(table(j.moves || [], [{ key: 'MovedAtUtc', label: 'When', type: 'date' }, { key: 'DisplayName', label: 'Policy', render: function (m) { return el('a', { href: '#capolicies/' + m.PolicyId, text: m.DisplayName }); } }, { key: 'FromStage', label: 'From', type: 'cat' }, { key: 'ToStage', label: 'To', type: 'cat' }, { key: 'RequestedBy', label: 'By', type: 'cat' }, { key: 'Reason', label: 'Reason', wrap: true },
        { key: '_u', label: '', render: function (m) { return owner ? el('button', { type: 'button', class: 'secondary', text: 'Undo...', onclick: function () { caUndoDialog(m.PolicyId, m); } }) : null; } }], { sort: 'MovedAtUtc', dir: -1, empty: 'No change made from here yet.' }));
      p.appendChild(el('h4', { text: 'Tagging runs' }));
      p.appendChild(table(j.runs || [], [{ key: 'StartedAtUtc', label: 'Run', type: 'date', render: function (r) { return el('a', { href: '#run/' + r.RunId, text: fmtTime(r.StartedAtUtc) }); } }, { key: 'Job', label: 'Job', type: 'cat' }, { key: 'Status', label: 'Status', type: 'cat' }, { key: 'Applied', label: 'Tags written', type: 'num' },
        { key: 'UndoneBy', label: 'Undone', render: function (r) { return r.UndoneBy ? el('a', { href: '#run/' + r.UndoneBy, text: 'yes' }) : ''; } },
        { key: '_u', label: '', render: function (r) { return admin && !r.UndoneBy ? el('button', { type: 'button', class: 'secondary', text: 'Undo this run...', onclick: function () { runUndoDialog(r.RunId); } }) : null; } }], { sort: 'StartedAtUtc', dir: -1, empty: 'No tagging run wrote anything yet.' }));
      p.appendChild(el('h4', { text: 'Commits of the tagging rules' }));
      p.appendChild(table(j.commits || [], [{ key: 'CommittedAtUtc', label: 'Committed', type: 'date' }, { key: 'CommittedBy', label: 'By', type: 'cat' }, { key: 'Changes', label: 'Changes', type: 'num' }, { key: 'FirstChange', label: 'First change', wrap: true },
        { key: '_u', label: '', render: function (c) { return admin && c.BackupId ? el('button', { type: 'button', class: 'secondary', text: 'Undo this commit...', onclick: function () { configRestoreDialog('Undo the commit of ' + fmtTime(c.CommittedAtUtc), 'What this commit changed goes back as it was just before it (the backup taken before the commit), as the changes the pages make - with the commit queue on, they are STAGED for a commit. A later change to the same rules is undone with it: check the list. This puts the RULES back only - the tags the runs after this commit already wrote stay until the next run, or undo those runs with Undo this run (Backups / Undo > Tagging runs).', function () { return api('GET', '/api/commits/' + c.CommitId + '/undo-plan'); }); } }) : (c.BackupId ? null : el('span', { class: 'smeta', text: 'no backup before it' })); } }], { sort: 'CommittedAtUtc', dir: -1, empty: 'No commit yet.' }));
    });
  }
  function drawCaPolicies(p) {
    var admin = isRole('Admin'), owner = isRole('SuperAdmin');   // Adopt / Release: SuperAdmin only (owner 2026-11-01)
    p.appendChild(guideMore('Your Conditional Access policies, each compared with its template (by the CA number in its name): the stage it is really in, what differs, and whether it excludes the break-glass accounts. Start with Adopt: it RECORDS that you manage a policy from here (nothing in the tenant changes).',
      'An adopted policy is then managed from its row or its page (a SuperAdmin): move it to another stage, Edit or Clone it, analyze who it hits, undo a change; Templates deploys a new one and tests a new version next to the old one (Promote / Roll back); Remove deletes policies that are off. Every change shows what changes first and is your own action - nothing changes a policy by itself.'));
    capSubnav(p, '');
    return api('GET', '/api/capolicies').then(function (j) {
      var rows = j.rows || [];
      rows.forEach(function (r) { r.StateShown = caStateText(r.State); r.Compared = r.InLibrary ? (r.Matches ? 'as the template' : 'differs (' + fmtNum(r.DiffCount) + ')') : (r.TemplateId ? 'not in the library' : 'no CA number'); r.StageShown = r.Stage + (r.StageMismatch ? ' (name says ' + r.NameStage + ')' : ''); });
      // ADMIN-WALK: a card is a filter of the table below (click it; click again or "show all" to clear)
      var QUICK = { all: ['policies', function () { return true; }], library: ['matched to a template', function (r) { return r.InLibrary; }],
        differ: ['differ from their template', function (r) { return r.InLibrary && !r.Matches; }], nobg: ['without the break-glass exclusion', function (r) { return r.BreakGlass === 'MISSING'; }],
        adopted: ['adopted', function (r) { return r.Adoption === 'Adopted'; }], notadopted: ['not adopted', function (r) { return r.Adoption !== 'Adopted'; }] };
      // ADMIN-WALK-2: the "open monitor findings" card filters too - the policies with an open finding
      var openFind = {}; (j.findings || []).forEach(function (f) { if (f.Status === 'Open') openFind[String(f.PolicyId).toLowerCase()] = 1; });
      QUICK.findings = ['with an open monitor finding', function (r) { return !!openFind[String(r.PolicyId).toLowerCase()]; }];
      var quick = 'all', tblHost = el('div'), quickLine = el('div', { class: 'smeta' });
      var cardsBox = el('div', { class: 'cards' });
      Object.keys(QUICK).forEach(function (k) {
        var n = rows.filter(QUICK[k][1]).length, c = card(n, QUICK[k][0], (k === 'nobg' || k === 'findings') && n > 0);
        c.classList.add('card-link'); c.setAttribute('role', 'button'); c.tabIndex = 0; c.title = 'Show only these in the table';
        var pickIt = function () { quick = quick === k ? 'all' : k; drawTbl(); };
        c.addEventListener('click', pickIt); c.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pickIt(); } });
        cardsBox.appendChild(c);
      });
      p.appendChild(cardsBox);
      p.appendChild(el('div', { class: 'toolbar' }, admin ? capReadButton() : null,
        el('span', { class: 'count', text: j.readAtUtc ? 'Read ' : 'Not read yet - the CA Policy Analyzer reads the list on every run.' }), j.readAtUtc ? timeEl(j.readAtUtc) : null,
        el('span', { class: 'count', text: ' · monitor ' + (j.monitoring ? 'ON (adopted policies: drift, break-glass)' : 'off (switch it on: Settings > Conditional Access)') + ' · ' + fmtNum(j.templates) + ' templates (' + textOf(j.library) + ')' + (j.method ? ' · targeting ' + j.method : '') })));
      if ((j.findings || []).length) {
        p.appendChild(el('h3', { text: 'Monitor findings' }));
        p.appendChild(el('div', { class: 'guide', text: 'Shown and alerted only: Entra Policy Suite never acts on a finding. What happens next is your decision and your own action in the tenant. A change you made yourself: adopt the policy again.' }));
        p.appendChild(table(j.findings, [{ key: 'LastSeenUtc', label: 'Seen', type: 'date' }, { key: 'Status', label: 'Status', type: 'cat' }, { key: 'Kind', label: 'Finding', type: 'cat', cls: function (r) { return r.Kind !== 'Drift' && r.Status === 'Open' ? 'c-danger' : ''; } },
          { key: 'DisplayName', label: 'Policy', render: function (r) { return el('a', { href: '#capolicies/' + r.PolicyId, text: r.DisplayName }); } }, { key: 'Detail', label: 'What', wrap: true }, { key: 'AlertedAtUtc', label: 'Alerted', type: 'date' }], { sort: 'LastSeenUtc', dir: -1 }));
      }
      p.appendChild(el('h3', { text: 'Policies' }));
      if (owner) p.appendChild(el('div', { class: 'toolbar' }, el('a', { href: '#capolicies/templates', class: 'btn-link', text: 'Deploy a new policy from a template' }),
        el('span', { class: 'smeta', text: ' - or Clone an adopted one from its row.' })));
      // ADMIN-WALK: the row's actions come FIRST (visible at 1366 px): one menu - Open, Edit, Clone, Analyze, Move to, Adopt / Release
      var cols = [{ key: '_act', label: 'Actions', render: function (r) {
          var ad = r.Adoption === 'Adopted', opts = [['', 'Actions ...'], ['open', 'Open']];
          if (owner && ad) opts.push(['edit', 'Edit ...'], ['clone', 'Clone ...']);
          if (admin) opts.push(['analyze', 'Analyze who it hits ...']);
          if (owner && ad) capMoves(r.Stage).forEach(function (to) { opts.push(['move:' + to, to === 'Disabled' ? 'Disable (off) ...' : capMoveLabel(r.Stage, to) + ' (' + CAP_STAGE_TEXT[to] + ') ...']); });
          if (owner) opts.push(ad ? ['release', 'Release (stop managing it here) ...'] : ['adopt', 'Adopt as it is ...']);
          // ADMIN-WALK-2: a real menu button (a <select> fired on keyboard arrows and had a width per row)
          return rowMenu('Actions for ' + r.DisplayName, opts.slice(1).map(function (o) { return [o[1], function () {
            var v = o[0];
            if (v === 'open') location.hash = '#capolicies/' + r.PolicyId;
            else if (v === 'edit' || v === 'clone') { capAutoOpen = { id: String(r.PolicyId).toLowerCase(), what: v === 'edit' ? 'Edit' : 'Clone' }; location.hash = '#capolicies/' + r.PolicyId; }
            else if (v === 'analyze') caAnalyseFor(r.PolicyId, r.DisplayName, render);
            else if (v.indexOf('move:') === 0) capStage(r, v.substring(5));
            else if (v === 'release') capRelease(r);
            else if (v === 'adopt') capAdopt(r);
          }]; })); } },
        { key: 'DisplayName', label: 'Policy', render: function (r) { return el('a', { href: '#capolicies/' + r.PolicyId, text: r.DisplayName }); } },
        { key: 'TemplateId', label: 'Template', type: 'cat' }, { key: 'Persona', label: 'Persona', type: 'cat', multi: ', ' }, { key: 'StageShown', label: 'Stage', type: 'cat', cls: function (r) { return r.StageMismatch ? 'c-danger' : ''; } },
        { key: 'StateShown', label: 'State', type: 'cat' },
        // owner 2026-11-09 ("the prio here is wrong fx lots of template focus but nothin about that i just chose to analyze
        // or monitoring in progress"): what is happening to the policy comes right after its stage - the analysis it waits
        // for (requested / running) or had last (impacted of in scope, opens it), the monitors that cover it, open findings;
        // the template comparison follows
        { key: 'Analysis', label: 'Analysis', wrap: true, cls: function (r) { return r.AnalysisState === 'requested' || r.AnalysisState === 'running' ? 'c-warning' : (r.AnalysisState === 'failed' ? 'c-danger' : ''); },
          render: function (r) { return r.AnalysisId && (r.AnalysisState === 'done' || r.AnalysisState === 'failed') ? el('a', { href: '#ca/' + r.AnalysisId, text: r.Analysis }) : textOf(r.Analysis); } },
        { key: 'Monitors', label: 'Monitored by', type: 'cat', multi: ', ', render: function (r) { return r.Monitors || '-'; } },
        { key: 'Findings', label: 'Findings', type: 'cat' },
        { key: 'Compared', label: 'Against its template', type: 'cat', cls: function (r) { return r.InLibrary && !r.Matches ? 'c-danger' : ''; } },
        { key: 'BreakGlass', label: 'Break-glass', type: 'cat', cls: function (r) { return CAP_BG_CLS[r.BreakGlass] || ''; } }, { key: 'Adoption', label: 'Adopted', type: 'cat' },
        { key: 'ModifiedAtUtc', label: 'Changed in the tenant', type: 'date' }];
      // owner 2026-11-03 ("move to any lifecycle phase"): every stage it can go to is in the row's Actions menu; picking
      // one only opens the move dialog (what changes, the confirmation)
      var capBulk = owner ? [
        { label: 'Adopt', run: function (sel) { var todo = sel.filter(function (r) { return r.Adoption !== 'Adopted'; }); if (!todo.length) { notice('All selected policies are adopted already.'); return; }
          bulkAction('Adopt policies', 'Entra Policy Suite RECORDS that you adopt these policies as they are now: each body becomes the baseline the monitor compares with. Nothing in the tenant changes.', todo, function (r, reason) { return api('POST', '/api/capolicies/policies/' + encodeURIComponent(r.PolicyId) + '/adopt', { expected: r.Hash, reason: reason }); }); } },
        { label: 'Release', run: function (sel) { var todo = sel.filter(function (r) { return r.Adoption === 'Adopted'; }); if (!todo.length) { notice('None of the selected policies is adopted.'); return; }
          bulkAction('Release policies', 'Entra Policy Suite stops recording these policies as managed here. Nothing in the tenant changes.', todo, function (r, reason) { return api('POST', '/api/capolicies/policies/' + encodeURIComponent(r.PolicyId) + '/release', { reason: reason }); }); } }] : [];
      // CA-MONADD (owner 2026-11-02: "need an easy way to add/remove ca policy to existing/new monitor"): an analyzer monitor
      // is Admin - it only reads the tenant
      if (admin) capBulk = capBulk.concat([{ label: 'Add to monitor...', run: function (sel) { caMonitorPick('add', sel); } }, { label: 'Remove from monitor...', run: function (sel) { caMonitorPick('remove', sel); } }]);
      // CA-TEMPLATES left-over = v1's "REMOVE CA POLICIES": delete policies that are OFF - picked here, or by a name pattern
      if (owner) {
        capBulk = capBulk.concat([{ label: 'Remove from the tenant (off only)...', run: function (sel) { capRemove({ policyIds: sel.map(function (r) { return r.PolicyId; }) }); } }]);
        p.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Remove policies by name...', onclick: function () { capRemoveByName(); } })));
      }
      p.appendChild(quickLine); p.appendChild(tblHost);
      function drawTbl() {
        Array.prototype.forEach.call(cardsBox.children, function (c, i) { c.classList.toggle('on', Object.keys(QUICK)[i] === quick && quick !== 'all'); });
        clear(quickLine);
        if (quick !== 'all') { quickLine.appendChild(document.createTextNode('Showing only: ' + QUICK[quick][0] + ' - ')); quickLine.appendChild(el('button', { type: 'button', class: 'link', text: 'show all', onclick: function () { quick = 'all'; drawTbl(); } })); }
        clear(tblHost).appendChild(table(rows.filter(QUICK[quick][1]), cols, { sort: 'DisplayName', dir: 1, empty: rows.length ? 'No policy of this kind.' : 'No policy read yet. Read the policy list (read only).', bulk: capBulk }));
      }
      drawTbl();
    });
  }
  // a row's Edit / Clone opens the policy's page, which then opens the editor at once
  var capAutoOpen = null;
  function capRemove(pick) {
    // the plan (which policies, each OFF only), the count typed to confirm, a reason - the engine takes a backup and deletes
    capPlanDialog({ title: 'Remove policies from the tenant' + (pick.pattern ? ': name like ' + pick.pattern : ''),
      guide: 'DELETES the policies below from your tenant - only policies that are OFF (a policy that is on or report-only is refused: Disable it first). Each is read again first and every one is backed up before the first delete (Backups / Undo can create one again, OFF); one is refused that changed since this view. This CHANGES your tenant.',
      load: function () { return api('POST', '/api/capolicies/remove-plan', pick); },
      show: function (pl, box) {
        box.appendChild(el('p', { text: fmtNum(pl.count) + ' polic' + (pl.count === 1 ? 'y' : 'ies') + ' will be deleted' + ((pl.items || []).length > pl.count ? '; ' + fmtNum(pl.items.length - pl.count) + ' refused (below)' : '') + '.' }));
        box.appendChild(table(pl.items || [], [{ key: 'displayName', label: 'Policy', wrap: true }, { key: 'state', label: 'State', type: 'cat' }, { key: 'adopted', label: 'Adopted', render: function (r) { return r.adopted ? 'yes (released)' : ''; } },
          { key: 'ok', label: 'Does', render: function (r) { return r.ok ? 'DELETED' : 'refused: ' + textOf(r.reason); } }], { sort: 'displayName', dir: 1, empty: 'No policy.' }));
      },
      go: 'Delete them',
      confirmName: function (pl) { return pl.confirm; },
      send: function (pl, reason, stage, typed) { var exp = {}; (pl.items || []).forEach(function (r) { if (r.ok) exp[r.policyId] = r.expected; });
        var b = { expected: exp, confirm: typed, reason: reason }; if (pl.pattern) b.pattern = pl.pattern; else b.policyIds = (pl.items || []).filter(function (r) { return r.ok; }).map(function (r) { return r.policyId; });
        return api('POST', '/api/capolicies/remove', b); } });
  }
  function capRemoveByName() {
    var inp = el('input', { type: 'text', placeholder: '*-Initial-*', 'aria-label': 'Name pattern', style: 'width:100%' });
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': 'Remove policies by name' });
    var close = function () { try { d.close(); } catch (e) { /* closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.appendChild(el('h3', { text: 'Remove policies by name' }));
    d.appendChild(el('div', { class: 'guide', text: 'v1\'s "remove CA policies": every policy whose name is like the pattern (* = anything, ? = one character), e.g. *-Initial-* for the policies deployed off. Only policies that are OFF are deleted. The next step shows the exact list first.' }));
    d.appendChild(el('p', null, inp));
    d.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', text: 'Show the list', onclick: function () { var v = inp.value.trim(); if (!v) { inp.focus(); return; } close(); capRemove({ pattern: v }); } }), el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close })));
    document.body.appendChild(d); d.showModal(); inp.focus();
  }
  function drawCaPolicy(p, id) {
    var owner = isRole('SuperAdmin');
    capSubnav(p, '');
    return api('GET', '/api/capolicies/policies/' + encodeURIComponent(id)).then(function (j) {
      var pol = j.policy, rv = j.review || {}, ad = j.adoption, bg = rv.breakGlass || {};
      p.appendChild(el('h2', { text: pol.DisplayName }));
      var row = { PolicyId: pol.PolicyId, DisplayName: pol.DisplayName, Hash: rv.hash, Stage: rv.stage };
      p.appendChild(el('dl', { class: 'info' },
        el('dt', { text: 'State' }), el('dd', { text: caStateText(pol.State) }),
        el('dt', { text: 'Stage (from the real state)' }), el('dd', { text: textOf(rv.stage) + (rv.stageNote ? ' - ' + rv.stageNote : '') + (rv.stageMismatch ? ' - its name says ' + rv.nameStage : '') }),
        el('dt', { text: 'Template' }), el('dd', { text: rv.templateId ? (rv.templateId + ' ' + textOf(rv.templateVersion) + ' ' + textOf(rv.templateName) + (rv.inLibrary ? '' : ' (not in the library)')) : 'none (no CA number in the name)' }),
        el('dt', { text: 'Break-glass' }), el('dd', { class: bg.ok === false ? 'c-danger' : null, text: textOf(bg.text) }),
        el('dt', { text: 'Adopted' }), el('dd', { text: ad ? (ad.Status === 'Adopted' ? 'yes, by ' + ad.AdoptedBy + ' (' + fmtTime(ad.AdoptedAtUtc) + '): ' + textOf(ad.AdoptReason) : 'released by ' + ad.ReleasedBy + ' (' + fmtTime(ad.ReleasedAtUtc) + '): ' + textOf(ad.ReleaseReason)) : 'no' }),
        el('dt', { text: 'Read' }), el('dd', null, timeEl(pol.SeenAtUtc), ' · changed in the tenant ', timeEl(pol.ModifiedAtUtc))));
      if (owner) p.appendChild(el('div', { class: 'toolbar' }, ad && ad.Status === 'Adopted' ? el('button', { type: 'button', class: 'secondary', text: 'Release', onclick: function () { capRelease(row); } }) : el('button', { type: 'button', text: 'Adopt as it is', onclick: function () { capAdopt(row); } }),
        el('span', { class: 'count', text: 'Recorded in Entra Policy Suite only - nothing in the tenant changes.' })));
      // CA-EDIT: Edit and Clone - any adopted policy, template-matched or not (SuperAdmin; each after a check and approval)
      if (isRole('SuperAdmin') && ad && ad.Status === 'Adopted') p.appendChild(el('div', { class: 'toolbar' },
        el('button', { type: 'button', text: 'Edit', onclick: function () { caPolicyEditor(j, 'Edit'); } }),
        el('button', { type: 'button', class: 'secondary', text: 'Clone', onclick: function () { caPolicyEditor(j, 'Clone'); } }),
        el('span', { class: 'count', text: 'Edit changes this policy in your tenant; Clone creates a new one, off. Each shows what changes before you approve it.' })));
      else if (owner) p.appendChild(el('p', { class: 'smeta', text: 'Adopt it first to edit or clone it from here.' }));
      if (capAutoOpen && capAutoOpen.id === String(pol.PolicyId).toLowerCase()) { var ao = capAutoOpen.what; capAutoOpen = null; if (isRole('SuperAdmin') && ad && ad.Status === 'Adopted') setTimeout(function () { if (ao === 'newversion') capNewVersion(j); else caPolicyEditor(j, ao); }, 0); }
      // ADMIN-WALK (H): who this policy hits - analyze it from here, before any move
      p.appendChild(el('h3', { text: 'Who it hits' }));
      p.appendChild(caAnalyseBar(pol.PolicyId, pol.DisplayName, rv.stage));
      // CA-LIFECYCLE: the stage buttons (SuperAdmin, an adopted policy) and the moves made from here
      p.appendChild(el('h3', { text: 'Stage' }));
      if (owner && ad && ad.Status === 'Adopted') {
        p.appendChild(el('div', { class: 'guide', text: 'Move this policy to any stage: Pilot1 (report-only for the pilot group), Pilot2 / Pilot3 (on for the pilot group), Prod (on for its targets), or Disable (off, as Initial). Each move shows what changes before you approve it, and CHANGES the policy in your tenant.' }));
        p.appendChild(capStageBar(row));
      } else p.appendChild(el('p', { class: 'smeta', text: 'Now ' + textOf(rv.stage) + '. ' + (ad && ad.Status === 'Adopted' ? 'A SuperAdmin moves it between stages.' : 'Adopt it first to move it between stages from here.') }));
      // UNDO-BACKUP: each applied change can be undone (SuperAdmin) - its body before it put back, after a plan
      if ((j.moves || []).length) p.appendChild(table(j.moves, [{ key: 'MovedAtUtc', label: 'When', type: 'date' }, { key: 'FromStage', label: 'From', type: 'cat' }, { key: 'ToStage', label: 'To', type: 'cat' },
        { key: 'RequestedBy', label: 'By', type: 'cat' }, { key: 'Reason', label: 'Reason', wrap: true }, { key: 'Result', label: 'Result', type: 'cat', cls: function (m) { return m.Result !== 'applied' ? 'c-danger' : ''; } }, { key: 'ResultText', label: 'Note', wrap: true },
        { key: '_undo', label: '', render: function (m) { return owner && /^applied/.test(m.Result || '') ? el('button', { type: 'button', class: 'link', text: 'Undo...', onclick: function () { m.DisplayName = m.DisplayName || pol.DisplayName; caUndoDialog(pol.PolicyId, m); } }) : null; } }], { sort: 'MovedAtUtc', dir: -1 }));
      if (owner) p.appendChild(el('p', { class: 'smeta' }, 'Every change made from here can be undone (a new change, shown first). A whole earlier state: ', el('a', { href: '#backups', text: 'Backups / Undo' }), '.'));
      // CA-TEMPLATES: a newer version of its template - tested next to it, then promoted / rolled back / the old one removed
      if (ad && ad.Status === 'Adopted' || j.pair) capVersionSection(p, j);
      if ((rv.notes || []).length) p.appendChild(el('ul', { class: 'hints' }, rv.notes.map(function (n) { return el('li', { text: n }); })));
      p.appendChild(el('h3', { text: rv.inLibrary ? (rv.matches ? 'As the template (' + textOf(rv.stage) + ')' : 'What differs from the template at ' + textOf(rv.stage)) : 'No template to compare with' }));
      if (rv.inLibrary && (rv.diff || []).length) p.appendChild(table(rv.diff, [{ key: 'path', label: 'Setting', type: 'cat' }, { key: 'expected', label: 'Template wants', wrap: true }, { key: 'actual', label: 'Tenant has', wrap: true },
        { key: 'missing', label: 'Missing', wrap: true, render: function (d) { return (d.missing || []).join(', '); } }, { key: 'extra', label: 'Extra', wrap: true, render: function (d) { return (d.extra || []).join(', '); } }], { empty: 'No difference.' }));
      if ((j.findings || []).length) {
        p.appendChild(el('h3', { text: 'Monitor findings' }));
        p.appendChild(table(j.findings, [{ key: 'LastSeenUtc', label: 'Seen', type: 'date' }, { key: 'Status', label: 'Status', type: 'cat' }, { key: 'Kind', label: 'Finding', type: 'cat' }, { key: 'Detail', label: 'What', wrap: true },
          { key: 'DetailJson', label: 'Details', wrap: true, render: function (f) { return f.DetailJson ? el('pre', { class: 'log', text: prettyJson(f.DetailJson) }) : null; } }], { sort: 'LastSeenUtc', dir: -1 }));
      }
      if (j.documentation) {
        p.appendChild(el('h3', { text: 'Documentation (names resolved)' }));
        var dl = el('dl', { class: 'info' });
        Object.keys(j.documentation).forEach(function (k) { var v = j.documentation[k]; if (v === '' || v === null || v === undefined) return; dl.appendChild(el('dt', { text: k })); dl.appendChild(el('dd', { text: String(v) })); });
        p.appendChild(dl);
      }
      p.appendChild(el('h3', { text: 'The policy as read (JSON)' }));
      p.appendChild(el('pre', { class: 'log', text: JSON.stringify(j.body, null, 2) }));
    });
  }
  function drawCaDoc(p) {
    capSubnav(p, 'doc');
    var ids = store.get('eps.capDocIds', '') === '1';
    p.appendChild(el('div', { class: 'guide', text: 'The Conditional Access documentation (v1: Entra-CA-Policies-Documentation): one row per policy, every id resolved to a name where it could be read with read-only rights; an id it could not read stays an id.' }));
    var tg = el('input', { type: 'checkbox' }); tg.checked = ids;
    tg.addEventListener('change', function () { store.set('eps.capDocIds', tg.checked ? '1' : ''); render(); });
    // ADMIN-WALK-2: readable labels and states, the main columns by default (fits 1366), every column on a toggle
    var all = store.get('eps.capDocAll', '') === '1';
    var ta = el('input', { type: 'checkbox' }); ta.checked = all;
    ta.addEventListener('change', function () { store.set('eps.capDocAll', ta.checked ? '1' : ''); render(); });
    p.appendChild(el('div', { class: 'toolbar' }, el('label', null, tg, ' keep the ids next to the names'), el('label', null, ta, ' all columns'),
      el('a', { href: '/api/capolicies/documentation/export?format=xlsx' + (ids ? '&ids=1' : ''), text: 'Export Excel' }), ' ',
      el('a', { href: '/api/capolicies/documentation/export?format=csv' + (ids ? '&ids=1' : ''), text: 'Export CSV' }),
      el('span', { class: 'smeta', text: ' (the exports always hold every column)' })));
    var MAIN = ['Template', 'Stage', 'DisplayName', 'State', 'IncludeUsers', 'ExcludeUsers', 'IncludeGroups', 'ExcludeGroups', 'IncludeApplications', 'GrantControls', 'AuthenticationStrength'];
    var LABEL = { DisplayName: 'Policy', GrantOperator: 'Grant: require', GrantControls: 'Grant', ClientAppTypes: 'Client apps', SignInRiskLevels: 'Sign-in risk', UserRiskLevels: 'User risk', InsiderRiskLevels: 'Insider risk', PolicyId: 'Policy id', AuthenticationContexts: 'Authentication contexts', IncludeServicePrincipals: 'Include workload identities', ExcludeServicePrincipals: 'Exclude workload identities' };
    var words = function (c) { return LABEL[c] || c.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/^(\w)(.*)$/, function (m, a, b) { return a + b.toLowerCase(); }); };
    return api('GET', '/api/capolicies/documentation?' + qs({ ids: ids ? '1' : '' })).then(function (j) {
      var rows = (j.rows || []).map(function (r) { var x = Object.assign({}, r); if (x.State) x.State = caStateText(x.State); return x; });
      var cols = (j.columns || []).filter(function (c) { return all || MAIN.indexOf(c) >= 0; })
        .map(function (c) { return { key: c, label: words(c), type: c === 'Template' || c === 'Stage' || c === 'State' ? 'cat' : null, wrap: c === 'DisplayName' || /Users|Groups|Roles|Applications|Locations|Controls|Session|Grant|Strength/.test(c) }; });
      p.appendChild(table(rows, cols, { sort: 'DisplayName', dir: 1, empty: 'No policy read yet.' }));
    });
  }
  // ADMIN-WALK: a template in words - who, which apps, the conditions, what it grants or blocks; the JSON stays behind a
  // toggle. A {placeholder} is a role your settings fill in (shown as words).
  var TPL_ROLE = { '{policyPilotGroup}': 'the pilot group', '{policyExcludeGroup}': 'its exclude group', '{breakGlassGroup}': 'the break-glass group', '{breakGlassAccounts}': 'the break-glass accounts' };
  function tplWords(v) {
    return (Array.isArray(v) ? v : [v]).filter(function (x) { return x !== null && x !== undefined && x !== ''; }).map(function (x) {
      x = String(x); if (TPL_ROLE[x]) return TPL_ROLE[x];
      var g = /^\{group:([^}]+)\}$/.exec(x); if (g) return 'the group ' + g[1];
      // ADMIN-WALK-2: a strength by its name, never an id / placeholder; Graph's values in the admin center's words
      var s = /^\{authStrength:([^}]+)\}$/.exec(x); if (s) return TPL_STRENGTH[s[1]] || ('your ' + s[1] + ' strength');
      if (TPL_BUILTIN_STRENGTH[x.toLowerCase()]) return TPL_BUILTIN_STRENGTH[x.toLowerCase()];
      return x === 'All' ? 'everyone / all' : capValText(x); }).join(', ');
  }
  var TPL_STRENGTH = { FIDO: 'your FIDO2 security key + TAP strength (Settings > Conditional Access)', WHfB: 'your Windows Hello for Business + TAP strength (Settings > Conditional Access)' };
  var TPL_BUILTIN_STRENGTH = { '00000000-0000-0000-0000-000000000002': 'Multifactor authentication (built in)', '00000000-0000-0000-0000-000000000003': 'Passwordless MFA (built in)', '00000000-0000-0000-0000-000000000004': 'Phishing-resistant MFA (built in)' };
  function tplSummary(t) {
    var b = t.body || {}, c = b.conditions || {}, u = c.users || {}, a = c.applications || {}, g = b.grantControls || {}, s = b.sessionControls || {};
    var rows = [];
    var add = function (k, v) { if (v) rows.push(el('dt', { text: k }), el('dd', { text: v })); };
    add('Applies to', [tplWords(u.includeUsers), tplWords(u.includeGroups), tplWords(u.includeRoles)].filter(function (x) { return x; }).join('; ') || 'nobody yet');
    add('Except', [tplWords(u.excludeUsers), tplWords(u.excludeGroups), tplWords(u.excludeRoles)].filter(function (x) { return x; }).join('; '));
    add('Apps', [tplWords(a.includeApplications), tplWords(a.includeUserActions)].filter(function (x) { return x; }).join('; ') + (a.excludeApplications && a.excludeApplications.length ? ' (not: ' + tplWords(a.excludeApplications) + ')' : ''));
    add('Client apps', tplWords(c.clientAppTypes));
    add('Platforms', c.platforms ? tplWords(c.platforms.includePlatforms) + (c.platforms.excludePlatforms && c.platforms.excludePlatforms.length ? ' (not: ' + tplWords(c.platforms.excludePlatforms) + ')' : '') : '');
    add('Locations', c.locations ? tplWords(c.locations.includeLocations) + (c.locations.excludeLocations && c.locations.excludeLocations.length ? ' (not: ' + tplWords(c.locations.excludeLocations) + ')' : '') : '');
    add('Sign-in risk', tplWords(c.signInRiskLevels)); add('User risk', tplWords(c.userRiskLevels));
    add('Authentication flows', c.authenticationFlows ? tplWords(c.authenticationFlows.transferMethods) : '');
    var ctl = (g.builtInControls || []);
    add('Then', ctl.indexOf('block') >= 0 ? 'BLOCK access' : (ctl.length || g.authenticationStrength ? 'grant access, requiring ' + [tplWords(ctl), g.authenticationStrength ? 'the authentication strength ' + tplWords(g.authenticationStrength.displayName || g.authenticationStrength.id || g.authenticationStrength) : ''].filter(function (x) { return x; }).join(g.operator === 'AND' ? ' AND ' : ' OR ') : ''));
    var SESS = { signInFrequency: 'sign-in frequency', persistentBrowser: 'persistent browser session', cloudAppSecurity: 'Conditional Access App Control', applicationEnforcedRestrictions: 'app enforced restrictions', disableResilienceDefaults: 'resilience defaults off', continuousAccessEvaluation: 'continuous access evaluation' };
    add('Session', Object.keys(s).filter(function (k) { return s[k] && s[k].isEnabled !== false; }).map(function (k) { return SESS[k] || k; }).join(', '));
    if (t.prod) add('At Prod', Object.keys(t.prod).map(function (k) { return k.split('.').pop() + ' = ' + (tplWords(t.prod[k]) || 'none'); }).join('; '));
    if ((t.gaps || []).length) add('Needs from you', t.gaps.join('; '));
    return el('dl', { class: 'info' }, rows);
  }
  function capDeployStagePick(n, cb) {
    var d = el('dialog', { 'aria-label': 'Deploy at which stage' });
    var close = function () { try { d.close(); } catch (e) { /* closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    var st = el('select', { 'aria-label': 'Stage' }, el('option', { value: 'Initial', text: 'Initial - off' }), el('option', { value: 'Pilot1', text: 'Pilot1 - report-only for the pilot group' }));
    d.appendChild(el('h3', { text: 'Deploy ' + n + ' template' + (n === 1 ? '' : 's') }));
    d.appendChild(el('p', null, 'Create them at the stage ', st));
    d.appendChild(el('div', { class: 'dlg-buttons' }, el('button', { type: 'button', class: 'link', text: 'Cancel', onclick: close }), el('button', { type: 'button', text: 'Next', onclick: function () { var v = st.value; close(); cb(v); } })));
    document.body.appendChild(d); d.showModal();
  }
  function drawCaTemplates(p) {
    capSubnav(p, 'templates');
    var owner = isRole('SuperAdmin');
    p.appendChild(guideMore('The template library of this release (v1\'s CA000-CA800, converted to data). Open a template to see it; a SuperAdmin deploys one with its Deploy button.',
      'A template names groups, accounts and names by their role ({breakGlassGroup}, {group:Admins_All}, ...): the values are your settings, never part of the template. A SuperAdmin deploys a template as a NEW policy (Deploy: off or report-only, the groups it needs created first, adopted at once - v1\'s Initial_Setup). A template already in your tenant is not deployed again: a newer version is TESTED next to its policy (Test a new version, on the policy\'s page), then promoted. Nothing is deployed by itself.'));
    var slot = el('div');
    return api('GET', '/api/capolicies/templates').then(function (j) {
      if (owner && !j.method) p.appendChild(el('p', { class: 'c-warning' }, 'The group targeting method is not set: set it before you deploy - ', el('a', { href: '#start', text: 'Get started, step 4' }), ' (or ', el('a', { href: '#settings/CA', text: 'Settings > Conditional Access' }), ').'));
      var cols = [{ key: 'id', label: 'Template', render: function (t) { return el('button', { type: 'button', class: 'link', text: t.id, onclick: function () {
          api('GET', '/api/capolicies/templates?' + qs({ id: t.id })).then(function (x) { clear(slot).appendChild(el('h3', { text: x.template.id + ' ' + x.template.version + ' ' + x.template.name })); slot.appendChild(tplSummary(x.template)); var raw = el('details', null, el('summary', { text: 'The template as data (JSON)' }), el('pre', { class: 'log', text: JSON.stringify(x.template, null, 2) })); slot.appendChild(raw); slot.scrollIntoView(); }).catch(function (e) { notice(e.message, 'warn'); }); } }); } },
        { key: 'version', label: 'Version', type: 'cat' }, { key: 'name', label: 'Name' }, { key: 'persona', label: 'Persona', type: 'cat' },
        { key: 'inTenant', label: 'In the tenant', wrap: true, render: function (t) { var ps = t.inTenantPolicies || []; if (!ps.length) return el('span', { class: 'smeta', text: 'not yet' }); return el('span', null, ps.map(function (x, i) { return el('span', null, i ? ', ' : '', el('a', { href: '#capolicies/' + x.id, text: x.name })); })); } },
        { key: 'BreakGlassShown', label: 'Break-glass policy', type: 'cat' }, { key: 'IncompleteShown', label: 'Needs an input', type: 'cat' }, { key: 'notes', label: 'Notes', wrap: true }];
      (j.rows || []).forEach(function (t) { t.BreakGlassShown = t.breakGlassPolicy ? 'Yes' : 'No'; t.IncompleteShown = t.incomplete ? 'Yes' : 'No'; });
      if (owner) cols.push({ key: '_d', label: '', render: function (t) { if (t.inTenant || t.incomplete) return null; return el('button', { type: 'button', class: 'secondary', text: 'Deploy', onclick: function (e) { e.stopPropagation(); capDeploy(t); } }); } });
      var bulk = owner ? [{ label: 'Deploy (pick the stage) ...', run: function (sel) {
        var todo = sel.filter(function (t) { return !t.inTenant && !t.incomplete; });
        if (!todo.length) { notice('Every selected template is in the tenant already (or incomplete in v1).'); return; }
        // ADMIN-WALK: the stage for the whole selection - Initial (off) or Pilot1 (report-only for the pilot group)
        capDeployStagePick(todo.length, function (stage) {
          bulkAction('Deploy templates (' + (stage === 'Pilot1' ? 'Pilot1, report-only' : 'off') + ')', 'Each template becomes a NEW policy in your tenant, ' + (stage === 'Pilot1' ? 'REPORT-ONLY for its pilot group (Pilot1)' : 'OFF (v1\'s Initial_Setup)') + ', adopted at once; the groups each needs are created first when missing. Each is checked again first; one is refused that is already there or would not exclude the break-glass accounts. Open one with its Deploy button first to see what it creates.', todo,
            function (t, reason) { return api('POST', '/api/catemplates/' + encodeURIComponent(t.id) + '/deploy', { stage: stage, reason: reason }); }); }); } }] : [];
      p.appendChild(table(j.rows || [], cols, { sort: 'id', dir: 1, bulk: bulk }));
      p.appendChild(slot);
    });
  }
  // TEMPLATE-UPDATES (owner 2026-11-02: "templates can be used for updates if new features are added but always operator
  // controlled. easy to see chg is importantant"): what a newer library brings, against what this install has taken. A
  // persona change is applied to the persona (or skipped); a template change is only marked as seen - nothing here writes
  // a Conditional Access policy.
  var TU_KIND = { 'new': 'new template', changed: 'changed', removed: 'removed from the library' };
  function tuTake(title, text, body) {
    withReason(title, text, function (reason) { body.reason = reason; return api('POST', '/api/ca/template-updates/take', body); });
  }
  function tuPersonaTake(rows, apply) {
    var names = rows.map(function (r) { return r.name; });
    tuTake((apply ? 'Apply to the persona' : 'Skip the persona change') + (rows.length > 1 ? 's (' + rows.length + ')' : ': ' + names[0]),
      apply ? 'The CA numbers are added to / taken out of ' + names.join(', ') + ' as name rules (a persona that does not exist is created). The monitors that name it take the change at their next run. No Conditional Access policy is changed.'
        : 'Recorded as taken without changing ' + names.join(', ') + ' - it will not be offered again.',
      { personas: names.map(function (n) { return { name: n, apply: apply }; }) });
  }
  function tuSeen(rows) {
    var ids = rows.map(function (r) { return r.id; });
    tuTake('Mark as seen' + (ids.length > 1 ? ' (' + ids.length + ')' : ': ' + ids[0]),
      'Records that you have seen the change to ' + (ids.length > 5 ? ids.slice(0, 5).join(', ') + ' ...' : ids.join(', ')) + ': the next update compares from this version. Nothing else changes - your policies stay as they are; to try the new template, use "Test the new version next to it" on a policy.',
      { templates: ids });
  }
  function tuDetail(slot, t) {
    clear(slot);
    slot.appendChild(el('h3', { text: t.id + ' - ' + (TU_KIND[t.kind] || t.kind) + (t.versionBefore || t.versionAfter ? ' (' + textOf(t.versionBefore || 'not taken') + ' -> ' + textOf(t.versionAfter || 'gone') + ')' : '') }));
    if (t.nameBefore !== t.nameAfter) slot.appendChild(el('p', { text: 'Name: ' + textOf(t.nameBefore || '(none)') + ' -> ' + textOf(t.nameAfter || '(none)') }));
    slot.appendChild(el('div', { class: 'toolbar' },
      t.versionAfter ? el('a', { href: '/api/ca/template-updates/export?' + qs({ id: t.id }), text: 'Export the new template (JSON)' }) : null, ' ',
      t.versionBefore ? el('a', { href: '/api/ca/template-updates/export?' + qs({ id: t.id, which: 'before' }), text: 'Export as taken before (JSON)' }) : null));
    if (t.kind === 'changed') {
      slot.appendChild(el('h3', { text: 'What changed in the template' }));
      slot.appendChild(table(t.changes || [], [{ key: 'field', label: 'Setting', type: 'cat' }, { key: 'before', label: 'Before', wrap: true }, { key: 'after', label: 'After', wrap: true }], { empty: 'No field differs (only the order of a list).' }));
    } else if (t.kind === 'new') slot.appendChild(el('p', { text: 'A template this install has not taken before' + (t.persona ? ' (persona ' + t.persona + ')' : '') + '. Its body: export it, or open it under Templates.' }));
    else slot.appendChild(el('p', { text: 'The library no longer has this template. Your policies with this number are not touched.' }));
    var pols = t.policies || [];
    slot.appendChild(el('h3', { text: 'Your policies with ' + t.id + ' against the ' + (t.kind === 'removed' ? 'old' : 'new') + ' template' }));
    if (!pols.length) { slot.appendChild(el('p', { text: 'None of your policies carries ' + t.id + ' in its name.' })); return; }
    var rows = [];
    pols.forEach(function (x) {
      if (!x.diff || !x.diff.length) rows.push({ policyId: x.policyId, displayName: x.displayName, stage: x.stage, setting: t.kind === 'removed' ? '' : 'as the template', template: '', tenant: '' });
      else x.diff.forEach(function (d) { rows.push({ policyId: x.policyId, displayName: x.displayName, stage: x.stage, setting: d.setting, template: d.template, tenant: d.tenant }); });
    });
    slot.appendChild(guideMore('Marking a change as seen never changes a Conditional Access policy. To get what the new template does, use "Test the new version next to it" on a policy below.',
      '"Test the new version next to it" (a SuperAdmin) creates the new version as a SECOND policy (report-only for the pilot group) next to the one you have - then Promote or Roll back on that policy\'s page. Or change your policy yourself with Edit.'));
    slot.appendChild(table(rows, [{ key: '_nv', label: '', render: function (r) { return isRole('SuperAdmin') && t.kind === 'changed' ? el('button', { type: 'button', class: 'secondary', text: 'Test the new version next to it', onclick: function () { capAutoOpen = { id: String(r.policyId).toLowerCase(), what: 'newversion' }; location.hash = '#capolicies/' + r.policyId; } }) : null; } },
      { key: 'displayName', label: 'Policy', render: function (r) { return el('a', { href: '#capolicies/' + r.policyId, text: r.displayName }); } }, { key: 'stage', label: 'Stage', type: 'cat' },
      { key: 'setting', label: 'Setting', type: 'cat' }, { key: 'template', label: 'Template wants', wrap: true }, { key: 'tenant', label: 'Your policy has', wrap: true }], { sort: 'displayName', dir: 1 }));
    slot.scrollIntoView();
  }
  function drawCaTemplateUpdates(p) {
    capSubnav(p, 'updates');
    var admin = isRole('Admin');
    p.appendChild(guideMore('A new release can bring a newer template library: this page shows what is new or changed since the library this install took. Nothing changes by itself - open a change and decide.',
      'A persona change is applied to your persona (or skipped). A template change is shown - with your policies against the new template and an export - and marked as seen; open it and press "Test the new version next to it" on a policy to try the new version as a second policy (report-only), then Promote or Roll back on the policy\'s page. Nothing here changes a policy by itself.'));
    var slot = el('div');
    return api('GET', '/api/ca/template-updates').then(function (j) {
      var tpl = j.templates || [], per = j.personas || [];
      p.appendChild(el('div', { class: 'toolbar' }, el('span', { class: 'count', text: 'This release: library ' + textOf(j.library) + ' · this install took: ' + ((j.taken || []).length ? j.taken.join(', ') : 'not recorded yet') })));
      if (!j.recorded) {
        p.appendChild(el('p', { text: 'Not recorded yet: the library this install imported is recorded at the next read of the policy list.' }));
        if (admin) p.appendChild(el('div', { class: 'toolbar' }, capReadButton()));
        return;
      }
      if (!tpl.length && !per.length) { p.appendChild(el('p', { text: 'Nothing new: this install has taken everything in library ' + textOf(j.library) + '.' })); return; }
      p.appendChild(el('div', { class: 'cards' }, card(tpl.filter(function (t) { return t.kind === 'new'; }).length, 'new templates'), card(tpl.filter(function (t) { return t.kind === 'changed'; }).length, 'changed templates'),
        card(tpl.filter(function (t) { return t.kind === 'removed'; }).length, 'removed templates'), card(per.length, 'persona changes')));
      if (per.length) {
        p.appendChild(el('h3', { text: 'Persona changes' }));
        per.forEach(function (x) { x.adds = (x.add || []).join(', '); x.removes = (x.remove || []).join(', '); x.now = x.exists ? 'rules: ' + ((x.rules || []).join(', ') || '(none)') : 'no such persona - Apply creates it'; });
        var pcols = [{ key: 'name', label: 'Persona', type: 'cat' }, { key: 'adds', label: 'The library adds', wrap: true }, { key: 'removes', label: 'The library takes out', wrap: true }, { key: 'now', label: 'Your persona now', wrap: true }];
        if (admin) pcols.push({ key: '_a', label: '', render: function (r) { return el('span', null, el('button', { type: 'button', class: 'secondary', text: 'Apply', onclick: function () { tuPersonaTake([r], true); } }), ' ',
          el('button', { type: 'button', class: 'link', text: 'Skip', onclick: function () { tuPersonaTake([r], false); } })); } });
        p.appendChild(table(per, pcols, { sort: 'name', dir: 1, bulk: admin ? [{ label: 'Apply to the personas', run: function (sel) { tuPersonaTake(sel, true); } }, { label: 'Skip', run: function (sel) { tuPersonaTake(sel, false); } }] : [] }));
      }
      if (tpl.length) {
        p.appendChild(el('h3', { text: 'Templates' }));
        tpl.forEach(function (t) { t.kindText = TU_KIND[t.kind] || t.kind; t.versions = textOf(t.versionBefore || '-') + ' -> ' + textOf(t.versionAfter || '-'); t.name = t.nameAfter || t.nameBefore; t.changeCount = (t.changes || []).length;
          var ps = t.policies || []; t.yours = ps.length ? fmtNum(ps.length) + ' (' + fmtNum(ps.filter(function (x) { return !x.matches; }).length) + ' differ)' : 'none'; });
        var tcols = [{ key: 'id', label: 'Template', render: function (t) { return el('button', { type: 'button', class: 'link', text: t.id, onclick: function () { tuDetail(slot, t); } }); } },
          { key: 'kindText', label: 'What', type: 'cat' }, { key: 'versions', label: 'Version' }, { key: 'name', label: 'Name', wrap: true }, { key: 'persona', label: 'Persona', type: 'cat' },
          { key: 'changeCount', label: 'Changed settings', type: 'num' }, { key: 'yours', label: 'Your policies' }];
        if (admin) tcols.push({ key: '_a', label: '', render: function (t) { return el('button', { type: 'button', class: 'link', text: 'Mark as seen', onclick: function () { tuSeen([t]); } }); } });
        p.appendChild(table(tpl, tcols, { sort: 'id', dir: 1, bulk: admin ? [{ label: 'Mark as seen', run: function (sel) { tuSeen(sel); } }] : [] }));
      }
      p.appendChild(slot);
    });
  }

  // GET-STARTED (owner 2026-11-03: "i also need a get started wizard to onboard fxbreak glass, auth methods, naming conv
  // for groups etc. see all req in v1 scripts"; DESIGN §5.10): each step with what the engine found in the tenant. The
  // check only reads; what is missing is created step by step in later releases ("Check + create on approval").
  var GS_STATE = { ok: 'ready', missing: 'missing', check: 'check', info: 'info', unknown: 'not checked' };
  // 2.1.90 (owner 2026-12-05 "where is the reen if it is ok"): ready is green, as missing is red and check is amber
  // 2.1.90 UX-B (owner 2026-12-05): info has its colour too
  var GS_CLS = { ok: 'c-good', missing: 'c-danger', check: 'c-warning', unknown: 'smeta', info: 'c-info' };
  // 2.1.90 UX-B: inside a step the findings come worst first - missing, check, unknown, ready, info
  var GS_RANK = { missing: 0, check: 1, unknown: 2, ok: 3, info: 4 };
  // 2.1.90 (owner 2026-12-05 "yes name the missing item in the heading"): the step's heading names what is missing
  // (at most 3, then "+n more"); 2.1.90 UX-B: the items to check the same way (gsStateNames)
  function gsStateNames(s, state) {
    var m = (s.items || []).filter(function (r) { return gsRowState(r) === state; }).map(function (r) { return textOf(r.title || r.item); });
    if (!m.length) return '';
    return ': ' + m.slice(0, 3).join('; ') + (m.length > 3 ? ' +' + (m.length - 3) + ' more' : '');
  }
  function gsMissingNames(s) { return gsStateNames(s, 'missing'); }
  // 2.1.90 UX-B (owner 2026-12-05): breakglass:fido2 cannot be checked yet - "Comes in a later release" (info), also on a
  // row stored by an older check as 'unknown'
  function gsRowState(r) { return r.item === 'fido2' && r.state === 'unknown' ? 'info' : r.state; }
  // 2.1.90 UX-B (owner 2026-12-05): the heading drops the state word when there are counts - "2. Break-glass - 1 missing:
  // X · 4 to check: A; B; C +1 more"; without counts it says the state word (GS_STATE)
  function gsHeadText(s) {
    var c = s.counts || {}, parts = [];
    if (c.missing) parts.push(c.missing + ' missing' + gsMissingNames(s));
    if (c.check) parts.push(c.check + ' to check' + gsStateNames(s, 'check'));
    return '- ' + (parts.length ? parts.join(' · ') : (GS_STATE[s.state] || s.state));
  }
  function gsHeadCls(s) { var c = s.counts || {}; return c.missing ? 'c-danger' : (c.check ? 'c-warning' : (GS_CLS[s.state] || null)); }
  // 2.1.90 UX-B (owner 2026-12-05): a fix button. A SuperAdmin presses it; anyone else sees it DISABLED with who presses it
  // (until now they saw nothing)
  var GS_SUPER_ONLY = 'A SuperAdmin presses this';
  function gsBtn(text, fn, cls) {
    var owner = isRole('SuperAdmin');
    var b = el('button', { type: 'button', class: cls || null, text: text, onclick: owner ? fn : null });
    if (owner) return b;
    b.disabled = true; b.title = GS_SUPER_ONLY;
    return el('span', { class: 'gs-super' }, b, el('span', { class: 'smeta', text: ' ' + GS_SUPER_ONLY }));
  }
  // a command to run outside the app: the exact line with this install's values, a Copy button and who runs it
  function gsCopy(text, what) {
    return el('button', { type: 'button', class: 'link', 'data-copy': '1', text: 'Copy', onclick: function () {
      try { navigator.clipboard.writeText(text).then(function () { notice('Copied: ' + what); }); } catch (e) { notice(what + ': ' + text); } } });
  }
  function gsCmd(fc, perm) {
    if (!fc || !fc.command) return null;
    var cmd = perm ? fc.command.replace('<permission>', perm) : fc.command;
    return el('div', { class: 'gs-cmd' }, el('code', { text: cmd }), ' ', gsCopy(cmd, fc.script + '.ps1 with this install\'s values'), scriptDocLink(fc.script),
      el('div', { class: 'smeta', text: 'Run as: ' + textOf(fc.who) + '. A <value> in angle brackets is yours to fill in.' }));
  }
  // a place in a Microsoft admin center (the page names no other origin - tests/Test-EpsWeb.ps1 - so the path is said in
  // words, with the value to search for to copy)
  function gsWhere(text, who, copy) {
    return el('div', null, el('span', { text: text }), copy ? el('span', null, ' ', gsCopy(copy, copy)) : null, who ? el('div', { class: 'smeta', text: 'Run as: ' + who + '.' }) : null);
  }
  function gsLinks(links) {
    var x = el('span');
    links.forEach(function (l, i) { if (i) x.appendChild(document.createTextNode(' · ')); x.appendChild(el('a', { href: l[0], text: l[1] })); });
    return x;
  }
  // 2.1.90 UX-B (owner 2026-12-05 "have you thought about what i as admin needs, like a button to create or info about that
  // is missing or cmdlets on how t fix"): the "How to fix" of ONE finding, by the prefix of its item id. Each gives ONE of:
  // a button that creates / fixes it (the create actions already wired: grpDialog, onbDialog, onbTrusted,
  // gsBreakGlassEdit - each the plan first, then the engine), the exact command with this install's values (from
  // Get-EpsOnboardFixCommands), or a link to the page in the app / the place in the admin center. A ready row shows nothing.
  // x = { s: the step, j: the page's data, fc: j.fixCommands }
  var GS_ROW_FIX = {
    'graph': function (r, x) { return gsCmd(r.item === 'graph' ? x.fc.rights : x.fc.graph, r.item.substring(6)); },
    'exchange': function (r, x) { return gsCmd(x.fc.exchange); },
    'licence': function (r) { return gsWhere('A licence: bought and assigned in the Microsoft 365 admin center (Billing > Purchase services) - or leave the templates that need it out.', 'a Billing administrator'); },
    'licences': function (r, x) { return gsCmd(x.fc.rights); },
    'accounts': function (r) { return gsBtn('Add a break-glass account', function () { gsBreakGlassEdit(null); }); },
    'account': function (r) {
      var upn = r.item.substring(8);
      if (r.state === 'missing') return gsBtn('Create ' + upn, function () { onbDialog('breakglass', { names: [upn] }, 'Create the break-glass account ' + upn); });
      return gsWhere('Microsoft Entra admin center > Users > ' + upn + ': fix what is listed. The Global Administrator role is given under Roles & admins.', 'a Privileged Role Administrator (the role) / a User Administrator (the account)', upn);
    },
    'group': function (r, x) {
      var n = r.item.substring(6);
      if (r.state === 'missing') return gsBtn('Create', function () { grpDialog('create', { names: [n] }, 'Create ' + n); });
      return el('span', null, el('span', { text: r.state === 'check' ? 'Add members or check its rule on ' : 'Read it again on ' }), gsLinks([['#capolicies/groups', 'Conditional Access > Groups']]));
    },
    'excluded': function (r, x) {
      // item 9: each policy links to its own page (Edit there adds the exclusion - a SuperAdmin, the engine checks the
      // break-glass exclusion before it writes). No bulk write: a new Conditional Access write path is not invented here.
      var ps = x.j.breakGlassPolicies || [];
      var box = el('div', null, el('span', { text: 'Open each policy and Edit it: add the break-glass group or accounts under Exclude (a SuperAdmin).' }));
      if (ps.length) { var l = el('div'); ps.forEach(function (p, i) { if (i) l.appendChild(document.createTextNode(' · ')); l.appendChild(el('a', { href: '#capolicies/' + p.PolicyId, text: p.DisplayName })); }); box.appendChild(l); }
      else box.appendChild(gsLinks([['#capolicies', 'Conditional Access policies']]));
      return box;
    },
    'fido2': function () { return el('span', { class: 'smeta', text: 'Comes in a later release.' }); },
    'strength': function (r) {
      var k = r.item.substring(9);
      if (r.state === 'missing') return gsBtn('Create', function () { onbDialog('strengths', { names: [k] }, 'Create the authentication strength'); });
      return gsWhere('Microsoft Entra admin center > Protection > Authentication methods > Authentication strengths: compare it with what is listed.', 'an Authentication Policy Administrator');
    },
    'method': function (r, x) {
      if (x.s.key === 'method') return el('span', { text: 'Choose it in the field above and save the step (an Admin).' });
      if (x.s.key !== 'auth') return gsLinks([['#start/method', 'Set step "Group targeting method" first']]);
      return gsWhere('Microsoft Entra admin center > Protection > Authentication methods > Policies > ' + r.item.substring(7) + ': switch it on.', 'an Authentication Policy Administrator');
    },
    'methods': function (r, x) { return gsCmd(x.fc.rights); },
    'au': function (r, x) {
      if (r.state === 'unknown') return gsCmd(x.fc.aus);
      return gsBtn('Create and place', function () { grpDialog('au', {}, 'Administrative units: create and place'); });
    },
    'none': function (r, x) { return x.s.key === 'pilots' ? gsLinks([['#capolicies', 'Adopt your policies']]) : gsLinks([['#capolicies/groups', 'Conditional Access > Groups']]); },
    'denied': function (r) { return gsBtn(r.state === 'missing' ? 'Create the denied-countries location' : 'Add v1\'s missing countries', function () { onbDialog('deniedcountries', {}, r.state === 'missing' ? 'Create the denied-countries location' : 'Add v1\'s countries to the denied-countries location'); }); },
    'trusted': function () { return gsBtn('Add a trusted location', onbTrusted); },
    'read': function (r, x) { return gsCmd(x.fc.rights); },
    'tagtype': function () { return gsLinks([['#tagtypes', 'Tag types & conditions']]); },
    'rules': function () { return gsLinks([['#rules', 'Tagging rules'], ['#v1import', 'Import v1']]); },
    'syncaccount': function () { return el('span', null, el('span', { text: 'Add it to "Never tag these users" in ' }), gsLinks([['#settings/UserTagging', 'Settings > User tagging']])); },
    'sender': function (r, x) { return el('div', null, el('div', { text: 'An Exchange admin creates the shared mailbox and its right with this script, then it shows in ' }, gsLinks([['#settings/Mail', 'Settings > Alert mail']])), gsCmd(x.fc.mail)); },
    'recipients': function () { return gsLinks([['#settings/Mail', 'Settings > Alert mail: add who receives the alerts']]); },
    'worker': function (r, x) {
      if (r.item !== 'worker' || r.state !== 'missing') return gsLinks([['#worker', 'Hybrid worker']]);
      var h = x.fc.hybrid || {}, box = el('div', null, el('span', { text: 'Three commands, in order (also on ' }), gsLinks([['#worker', 'Hybrid worker']]), el('span', { text: '):' }));
      (h.steps || []).forEach(function (st) { box.appendChild(el('div', { class: 'smeta', text: st.step + '. ' + textOf(st.where) })); box.appendChild(gsCmd({ script: st.script, command: st.command, who: st.where })); });
      return box;
    },
    'adou': function () { return gsLinks([['#settings/IdentityReport', 'Settings > Identity report']]); },
    'template': function () { return gsLinks([['#capolicies/templates', 'Templates']]); }
  };
  function gsRowFix(r, x) {
    var st = gsRowState(r);
    // info rows show a fix only where there is something to do (an OU to set, a template's input, a policy to adopt)
    if (st === 'ok' || (st === 'info' && r.item !== 'fido2' && !/^(adou:|template:|none$)/.test(r.item || ''))) return null;
    var id = String(r.item || ''), k = id.indexOf(':') < 0 ? id : id.substring(0, id.indexOf(':'));
    var f = GS_ROW_FIX[k];
    return f ? f(r, x) : null;
  }
  function gsBreakGlassEdit(a) {
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': 'Break-glass account' });
    var closed = false;
    var close = function () { if (closed) return; closed = true; try { d.close(); } catch (e) { /* closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    var upn = el('input', { type: 'text', value: a ? a.UserPrincipalName : '', placeholder: 'bga-1@contoso.onmicrosoft.com', style: 'width:100%' }); if (a) upn.readOnly = true;
    var dn = el('input', { type: 'text', value: a && a.DisplayName ? a.DisplayName : '', style: 'width:100%' });
    var mth = el('select', null, ['', 'FIDO', 'MFA'].map(function (v) { var o = el('option', { value: v, text: v || '(not set)' }); if (a && a.AuthenticationMethod === v) o.selected = true; return o; }));
    var pl = el('input', { type: 'text', value: a && a.Placement ? a.Placement : '', placeholder: 'e.g. the safe at the head office - never a password', style: 'width:100%' });
    var en = el('input', { type: 'checkbox' }); en.checked = a ? !!a.Enabled : true;
    d.appendChild(el('h3', { text: a ? 'Break-glass account ' + a.UserPrincipalName : 'Add a break-glass account' }));
    d.appendChild(el('div', { class: 'guide', text: 'Entra Policy Suite\'s list of the emergency accounts every Conditional Access policy must exclude. Saving changes the list only - nothing in the tenant. Never write a password here.' }));
    [['User principal name', upn], ['Display name', dn], ['Sign-in method', mth], ['Where it is kept', pl]].forEach(function (x) { d.appendChild(el('label', { class: 'fld' }, el('span', { text: x[0] }), x[1])); });
    d.appendChild(el('label', null, en, ' in use (unticked = kept in the list, not checked)'));
    var go = el('button', { type: 'button', text: 'Save' });
    go.addEventListener('click', function () {
      close();
      withReason('Save break-glass account ' + upn.value.trim(), 'Changes Entra Policy Suite\'s break-glass list only - nothing in the tenant.', function (reason) {
        return api('POST', '/api/breakglass', { upn: upn.value.trim(), displayName: dn.value.trim(), method: mth.value, placement: pl.value.trim(), enabled: en.checked, reason: reason }); });
    });
    d.appendChild(el('div', { class: 'toolbar' }, go, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close })));
    document.body.appendChild(d); d.showModal(); (a ? dn : upn).focus();
  }
  // ADMIN-WALK-2: v1's three group targeting methods, said in words (the stored value stays v1's name)
  var GS_METHOD_TEXT = {
    Dynamic_Using_Tags: 'Dynamic groups from the tags - one pilot group per policy whose rule follows the stage (v1\'s default)',
    Manual_Assignment_Advanced: 'Assigned groups per policy - Pilot1 / Pilot2 / Pilot3 groups for every policy, members added by hand',
    Manual_Assignment_Simple: 'Assigned groups per persona - one set of Pilot1 / Pilot2 / Pilot3 groups shared by a persona\'s policies'
  };
  // IMPORT v1 (SEC-08 row 8, 2.0.69: no person needs database rights to import v1): upload the v1 files, the server
  // reads them and shows the plan (POST /api/v1import/check - nothing saved), a SuperAdmin approves (POST /api/v1import)
  // and the engine writes it from the signed request
  function drawV1Import(p) {
    p.appendChild(guideMore('Brings a v1 install over in one go: the tagging rules, the tag types and their values, the settings, the break-glass accounts, the administrative units, the target groups and the service tags. Choose the files from v1\'s DATA folder - reading them saves nothing; you see what is added and what changes first.',
      'Also choose Entra-Policy-Suite\\Entra-ID-User-Tagging.ps1 for the attribute per tag type, and FUNCTIONS\\Automation-DefaultVariables.psm1 for the identity report\'s mail and OUs and the mail relay - only those values are read from it. A new import replaces the rules an earlier v1 import made; rules made in this app are never touched. v1\'s files are only read.'));
    var file = el('input', { type: 'file', multiple: true, accept: '.csv,.config,.ps1,.psm1', 'aria-label': 'v1 files' });
    var errs = el('div', { class: 'errors', hidden: true });
    var out = el('div');
    // V1-ORDER-1 (2.1.88): v1 on PowerShell 7 evaluates its rule groups SORTED (Group-Object sorts there), on Windows
    // PowerShell 5.1 in the CSV order - the import takes the order of the PowerShell v1 runs on
    var order = el('select', { 'aria-label': 'Which PowerShell v1 runs on' }, el('option', { value: 'Pwsh7Sorted', text: 'v1 runs on PowerShell 7 (default)' }), el('option', { value: 'InputOrder', text: 'v1 runs on Windows PowerShell 5.1' }));
    // review A: PowerShell 7 sorts in the v1 server's CURRENT culture (da-DK puts 'Aarhus' after 'Zeta'); empty = invariant
    var culture = el('input', { type: 'text', 'aria-label': 'The v1 server\'s language/culture', placeholder: 'e.g. da-DK (empty = invariant)', maxlength: 32 });
    var read = el('button', { type: 'button', text: 'Read the files', onclick: function () {
      errs.hidden = true; clear(out);
      var fs = Array.prototype.slice.call(file.files || []);
      if (!fs.length) { errs.hidden = false; errs.textContent = 'Choose the v1 files.'; return; }
      var demo = fs.filter(function (f) { return /demo/i.test(f.name); })[0];
      if (demo) { errs.hidden = false; errs.textContent = demo.name + ' is demo material - it is never read.'; return; }
      status('Reading the files ...');
      Promise.all(fs.map(function (f) { return f.text().then(function (t) { return { name: f.name, text: t }; }); })).then(function (arr) {
        var v1Order = order.value, v1Culture = culture.value.trim();
        return api('POST', '/api/v1import/check', { files: arr, v1Order: v1Order, v1Culture: v1Culture }).then(function (r) { status(''); v1ImportPlan(out, r, arr, v1Order, v1Culture); });
      }).catch(function (e) { status(''); errs.hidden = false; errs.textContent = e.message; });
    } });
    p.appendChild(el('div', { class: 'toolbar' }, file, order, el('label', null, 'v1 server\'s language/culture ', culture), read));
    p.appendChild(errs); p.appendChild(out);
    return Promise.resolve();
  }
  function v1ImportPlan(out, r, files, v1Order, v1Culture) {
    var pl = r.plan || {};
    out.appendChild(el('h3', { text: 'The plan' }));
    out.appendChild(el('div', { class: 'smeta', text: 'Read: ' + (r.files || []).join(', ') }));
    if (pl.orderText) out.appendChild(el('div', { class: 'smeta', text: 'Rule order: ' + pl.orderText + '.' }));
    // V1-PARITY-1 (2.1.88): what is switched off by the import, named before it is written
    if (pl.taggingOff) out.appendChild(el('div', { class: 'bar bar-warn', text: pl.taggingOff }));
    if ((pl.tagTypesOff || []).length) out.appendChild(el('div', { class: 'smeta', text: 'Shipped tag types v1 did not use - imported OFF: ' + pl.tagTypesOff.join(', ') + '.' }));
    out.appendChild(table((pl.areas || []).map(function (a) { return { area: a.area, add: a.add, change: a.change, same: a.same, refused: a.refused || 0, note: a.replaces !== undefined ? 'replaces ' + fmtNum(a.replaces) + ' rule(s) from an earlier v1 import; keeps ' + fmtNum(a.keeps) + ' made in this app' : '' }; }),
      [{ key: 'area', label: 'Area' }, { key: 'add', label: 'New', type: 'num' }, { key: 'change', label: 'Changed', type: 'num' }, { key: 'same', label: 'Already so', type: 'num' }, { key: 'refused', label: 'Not imported', type: 'num' }, { key: 'note', label: '', wrap: true }]));
    (pl.areas || []).forEach(function (a) {
      if (!a.items || !a.items.length) return;
      var d = el('details'); d.appendChild(el('summary', { text: a.area + ': ' + fmtNum(a.add) + ' new, ' + fmtNum(a.change) + ' changed' + (a.refused ? ', ' + fmtNum(a.refused) + ' NOT imported (a condition type that does not exist)' : '') }));
      a.items.forEach(function (x) { d.appendChild(el('div', { class: 'smeta', text: (x.state === 'add' ? 'new: ' : x.state === 'refused' ? 'NOT imported: ' : 'changed: ') + x.key + (x.text ? ' - ' + x.text : '') })); });
      out.appendChild(d);
    });
    if (pl.hints && pl.hints.length) { var h = el('details'); h.appendChild(el('summary', { text: 'Hints on the rules (' + fmtNum(pl.hints.length) + ') - never blocking' })); pl.hints.forEach(function (x) { h.appendChild(el('div', { class: 'smeta', text: x })); }); out.appendChild(h); }
    (pl.notMoved || []).forEach(function (x) { out.appendChild(el('div', { class: 'smeta', text: 'Not moved: ' + x })); });
    out.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', text: 'Import', onclick: function () {
      withReason('Import from v1', 'Entra Policy Suite writes this plan: ' + (pl.summary || '') + '. Nothing in the tenant changes. User and device tagging are switched off until you check a Preview.', function (reason) {
        return api('POST', '/api/v1import', { files: files, v1Order: v1Order || 'Pwsh7Sorted', v1Culture: v1Culture || '', reason: reason }); },
        // V1-PARITY-1: after the import the page says what to do next, with the links
        { onResult: function (q) {
          if (q.Status !== 'Done') return;
          // after the follow-up's own "Done" line (the page is redrawn then; the bar stays)
          setTimeout(function () {
            noticeClosed = false;
            notice('Imported from v1. Tagging is off until you check it: run a Preview of User tagging and Device tagging - it should show 0 changes against your v1 tags. Switch tagging on when it does (Settings > User tagging / Device tagging).', 'warn', ['#jobs', 'Open Jobs to run a Preview']);
          }, 0);
        } });
    } })));
  }
  // ---- CA-GROUPS (owner 2026-11-05: "make sure to also include the underlying groups that must be provisioned and
  // managed"; "Yes, Group.ReadWrite.All"; V1-PARITY): the groups the policies use, made and kept as v1 does. Every change
  // is shown first (the plan), needs a SuperAdmin, and is applied by the engine - read back, journaled, audited.
  var GRP_KIND = { breakglass: 'break-glass', sspr: 'registration', target: 'target', pilot: 'pilot', exclude: 'exclude' };
  // the five change routes, written out (tests/Test-EpsApiReference.ps1 matches every page call to a route)
  var GRP_PATH = { create: '/api/groups/create', rule: '/api/groups/rule', editrule: '/api/groups/editrule', members: '/api/groups/members', forceupdate: '/api/groups/forceupdate', au: '/api/groups/au' };
  var GRP_DO = { create: 'create', rule: 'set the rule', editrule: 'set the rule', update: 'update', add: 'add member', remove: 'remove member', place: 'place in unit', skip: 'no change', refused: 'refused' };
  function grpQuery(payload) {
    var q = {}; Object.keys(payload).forEach(function (k) { var v = payload[k]; q[k] = Array.isArray(v) ? v.join(',') : v; }); return q;
  }
  function grpDialog(action, payload, title) {
    // the plan from the last read, then the reason, then the engine request (it plans again from the tenant)
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': title });
    var closed = false;
    var close = function () { if (closed) return; closed = true; try { d.close(); } catch (e) { /* already closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    var body = el('div', null, el('p', { class: 'smeta', text: 'Working out what changes ...' }));
    d.appendChild(el('h3', { text: title }));
    d.appendChild(body);
    document.body.appendChild(d); d.showModal();
    api('GET', '/api/groups/plan?' + qs(grpQuery(Object.assign({ action: action }, payload)))).then(function (pl) {
      clear(body);
      body.appendChild(el('div', { class: 'guide', text: 'This CHANGES groups in your tenant, as v1 does. It takes effect within 5 minutes: the groups are read again first and the plan is made again from what is found; each change is read back. Only the groups Entra Policy Suite manages are ever touched.' }));
      body.appendChild(table(pl.items || [], [{ key: 'name', label: 'Group', wrap: true }, { key: 'do', label: 'Change', type: 'cat', render: function (r) { return el('span', { class: r.do === 'refused' ? 'c-danger' : null, text: GRP_DO[r.do] || r.do }); } }, { key: 'detail', label: 'What', wrap: true }], { sort: null, empty: 'Nothing.' }));
      if (!pl.ok) {
        body.appendChild(el('p', { class: 'c-danger', text: 'Nothing to send: ' + textOf(pl.reason) }));
        body.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close })));
        return;
      }
      var reason = el('input', { type: 'text', placeholder: 'Reason (optional) - e.g. onboarding the pilot', style: 'width:100%' });
      var go = el('button', { type: 'button', text: 'Change the groups (' + pl.summary + ')' });
      go.addEventListener('click', function () {
        go.disabled = true; close();
        notice('Sending: ' + title + ' ...');
        api('POST', GRP_PATH[action], Object.assign({}, payload, { reason: reason.value.trim() }))
          .then(function (x) { afterAction(x, title); }).catch(function (e) { notice(friendlyError(e), 'warn'); });
      });
      body.appendChild(el('p', null, reason));
      body.appendChild(el('div', { class: 'toolbar' }, go, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close })));
    }).catch(function (e) { clear(body).appendChild(el('p', { class: 'c-danger', text: e.message })); body.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close })); });
  }
  // ADMIN-WALK (2026-11-05): people are PICKED, never typed - chips of user principal names + "Add a person" (the CA
  // editor's search picker over the stored names, and the tenant on request). opts.single: one person only.
  function peoplePicker(label, opts) {
    opts = opts || {};
    var vals = [], cx = { known: {} };
    var box = el('div', { class: 'chips' }), pick = el('div', { class: 'cap-pick', hidden: true });
    var draw = function () {
      clear(box);
      // ADMIN-WALK-2: no floating "nobody picked" next to an empty one-person picker - its button says what to do
      if (!vals.length && !opts.single) box.appendChild(el('span', { class: 'smeta', text: 'nobody picked yet' }));
      box.hidden = !vals.length && !!opts.single;
      vals.forEach(function (v) {
        var x = el('button', { type: 'button', class: 'chip-x', 'aria-label': 'Remove ' + v, text: '×' });
        x.addEventListener('click', function () { vals = vals.filter(function (y) { return y !== v; }); draw(); if (opts.onChange) opts.onChange(vals); });
        box.appendChild(el('span', { class: 'chip' }, el('span', { text: v }), el('span', { class: 'chip-kind', text: 'user' }), x));
      });
    };
    var add = el('button', { type: 'button', class: 'secondary', text: opts.single ? 'Pick a person' : 'Add a person', 'aria-label': 'Add to ' + label });
    add.addEventListener('click', function () {
      pick.hidden = !pick.hidden;
      if (!pick.hidden) {
        if (!pick.firstChild) capPicker(pick, 'user', [], cx, function (v, name, detail) {
          // the user principal name (the routes want it): the detail of a found user, else the stored name
          var u = String([detail, name, v].filter(function (x) { return x && String(x).indexOf('@') > 0; })[0] || name || v).toLowerCase();
          if (vals.indexOf(u) < 0) { if (opts.single) vals = []; vals.push(u); draw(); if (opts.onChange) opts.onChange(vals); }
          if (opts.single) pick.hidden = true;
        }, function () { return vals; });
        pick.querySelector('input').focus();
      }
    });
    draw();
    return { node: el('div', { class: 'chip-field' }, box, el('div', { class: 'toolbar' }, add), pick), get: function () { return vals.slice(); } };
  }
  function grpMembers(r) {
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': 'Members of ' + r.name });
    var close = function () { try { d.close(); } catch (e) { /* closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    var addP = peoplePicker('Add'), remP = peoplePicker('Remove');
    var add = addP.node, rem = remP.node;
    var lines = function (t) { return t === add ? addP.get() : remP.get(); };
    d.appendChild(el('h3', { text: 'Members of ' + r.name }));
    d.appendChild(el('p', { class: 'smeta', text: r.members === null || r.members === undefined ? 'Members: not read yet.' : 'Members now: ' + r.members + (r.kind === 'pilot' ? '. v1\'s advice: Pilot1 1-2 users, Pilot2 5-10, Pilot3 30-50.' : '.') }));
    d.appendChild(el('div', { class: 'rf-grid' }, el('div', { class: 'rf-l', text: 'Add' }), el('div', { class: 'rf-c' }, add), el('div', { class: 'rf-l', text: 'Remove' }), el('div', { class: 'rf-c' }, rem)));
    d.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', text: 'Show the change', onclick: function () {
      var a = lines(add), x = lines(rem); close();
      grpDialog('members', { name: r.name, add: a, remove: x }, 'Members of ' + r.name);
    } }), el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close })));
    document.body.appendChild(d); d.showModal();
  }
  // GROUPS-ACTIONS (owner 2026-11-05: "should i see buttn here like edit so i can modify a group dynamic membership or
  // create or validate etc"): Edit rule - the tenant's rule and v1's side by side, your own rule in an editor, Validate
  // (Microsoft Entra checks it before anything is saved), then Save (SuperAdmin, a reason, the engine writes it and reads
  // it back; it is kept as this install's rule for the group) - or back to v1's rule
  function grpRule(r) {
    var owner = isRole('SuperAdmin'), admin = isRole('Admin');
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': 'Membership rule of ' + r.name });
    var closed = false, vreq = null;
    var close = function () { if (closed) return; closed = true; vreq = null; try { d.close(); } catch (e) { /* closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    var mono = 'width:100%;box-sizing:border-box;font-family:ui-monospace,Consolas,monospace;font-size:12px';
    var ed = el('textarea', { rows: 6, style: mono, maxlength: 3072, 'aria-label': 'Your rule' });
    ed.value = textOf(r.customBase || r.ruleInTenant || r.v1Rule);
    var user = el('input', { type: 'text', placeholder: 'test user (optional) - user@contoso.com', style: 'width:100%' });
    var vout = el('div', { class: 'smeta', text: 'Validate asks Microsoft Entra whether it can read the rule (and whether the test user would be a member). Nothing is created or changed.' });
    d.appendChild(el('h3', { text: 'Membership rule of ' + r.name }));
    var grid = el('div', { class: 'rf-grid' });
    var row = function (label, node) { grid.appendChild(el('div', { class: 'rf-l', text: label })); grid.appendChild(el('div', { class: 'rf-c' }, node)); };
    row('In the tenant', el('code', { class: 'rconds', text: r.ruleInTenant === null || r.ruleInTenant === undefined ? 'not read yet' : (textOf(r.ruleInTenant) || '(empty)') + (r.processingInTenant ? '  (' + r.processingInTenant + ')' : '') }));
    row('v1\'s rule', el('code', { class: 'rconds', text: textOf(r.v1Rule) || 'v1 has no rule for this group' }));
    if (r.custom) row('Your rule', el('div', null, el('code', { class: 'rconds', text: textOf(r.customBase) }), el('div', { class: 'smeta', text: 'set by ' + textOf(r.customBy) + (r.customAt ? ' ' + fmtTime(r.customAt) : '') + ' - kept by "Set rule", force update and stage moves' })));
    if (r.kind === 'pilot') row('Pilot group', el('div', { class: 'smeta', text: 'Your rule is the Pilot1 base. A stage widens every (user.<attribute> -contains "_pilot1") in it to _pilot2 / _pilot3, as v1 does, and Prod pauses it. Without a "_pilot1" clause the rule stays as it is at every stage. The policy is at ' + textOf(r.stage || 'Initial') + '.' }));
    row('Edit', ed);
    row('Test user', user);
    d.appendChild(grid);
    d.appendChild(vout);
    var showV = function (q) {
      if (closed) return;
      if (!q || ['Done', 'Failed', 'Refused'].indexOf(q.Status) < 0) { vout.className = 'smeta'; vout.textContent = 'Checking (within 5 minutes) - nothing is changed.'; return false; }
      var t = textOf(q.StatusText);
      vout.className = /refuses|NOT valid|could not/i.test(t) || q.Status !== 'Done' ? 'errors' : 'guide';
      vout.textContent = (q.Status !== 'Done' ? q.Status + ': ' : '') + t; return true;
    };
    var poll = function (id, n) { if (closed || vreq !== id) return; api('GET', '/api/requests/' + encodeURIComponent(id)).then(function (q) { if (!showV(q) && n < 60) setTimeout(function () { poll(id, n + 1); }, 5000); }).catch(function (e) { vout.className = 'errors'; vout.textContent = 'Could not read the answer: ' + e.message; }); };
    var btns = el('div', { class: 'toolbar' });
    if (admin) btns.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Validate', onclick: function () {
      if (!ed.value.trim()) { ed.focus(); return; }
      vout.className = 'smeta'; vout.textContent = 'Sending the rule to be checked ...';
      api('POST', '/api/groups/validate', { rule: ed.value.trim(), user: user.value.trim(), reason: 'validate a membership rule for ' + r.name + ' (nothing changes)' })
        .then(function (x) { if (x && x.requestId) { vreq = x.requestId; showV(null); setTimeout(function () { poll(x.requestId, 0); }, 4000); } else { vout.textContent = textOf(x && x.text); } })
        .catch(function (e) { vout.className = 'errors'; vout.textContent = friendlyError(e); });
    } }));
    if (owner) {
      btns.appendChild(el('button', { type: 'button', text: 'Save this rule', onclick: function () {
        if (!ed.value.trim()) { ed.focus(); return; }
        var rule = ed.value.trim(); close(); grpDialog('editrule', { name: r.name, rule: rule }, 'Your rule for ' + r.name);
      } }));
      if (r.custom && r.v1Rule) btns.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Back to v1\'s rule', onclick: function () { close(); grpDialog('editrule', { name: r.name, back: true }, 'v1\'s rule again for ' + r.name); } }));
    }
    btns.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close }));
    d.appendChild(btns);
    if (!owner) d.appendChild(el('p', { class: 'smeta', text: 'Saving a rule needs a SuperAdmin.' }));
    document.body.appendChild(d); d.showModal(); ed.focus();
  }
  function grpCheck(names, label) {
    // GROUPS-ACTIONS "Check": the engine reads these groups now (reads only); the page redraws when it is done
    notice('Sending: ' + label + ' ...');
    api('POST', '/api/groups/check', { names: names, reason: label + ' (read only)' }).then(function (x) { afterAction(x, label); }).catch(function (e) { notice(friendlyError(e), 'warn'); });
  }
  function drawCaGroups(p) {
    var admin = isRole('Admin'), owner = isRole('SuperAdmin');
    p.appendChild(guideMore('The groups your Conditional Access policies use, as v1 makes them. Each row has its actions first - start with Check: it reads that group now and changes nothing.',
      'The list: the target groups of your group targeting method, the break-glass group, the registration group, and for each adopted policy its exclude group and pilot group(s). A SuperAdmin can Create a missing group, Edit a dynamic group\'s rule (validated by Microsoft Entra first), change the Members of an assigned pilot, exclude or break-glass group, and run v1\'s group force update - always after seeing the change. A stage move sets the dynamic pilot group\'s rule for the stage, as v1 does.'));
    capSubnav(p, 'groups');
    return api('GET', '/api/groups').then(function (j) {
      var rows = j.rows || [];
      var missing = rows.filter(function (r) { return r.inTenant === 'missing' && r.canCreate; }), ruleOff = rows.filter(function (r) { return r.canRule; });
      var readAll = function () { withReason('Read the groups', 'Reads the managed groups and administrative units in the tenant. Read only: nothing changes. The page shows the result within 5 minutes.', function (reason) { return api('POST', '/api/groups/check', { reason: reason }); }, { readOnly: true }); };
      p.appendChild(el('div', { class: 'cards' }, card(rows.length, 'groups managed'), (j.checkedAtUtc ? card(missing.length, 'missing', missing.length > 0) : card('-', 'missing: not read yet')),
        (j.checkedAtUtc ? card(ruleOff.length, 'dynamic rule differs', ruleOff.length > 0) : card('-', 'rules: not read yet')), card(rows.filter(function (r) { return r.inAdminUnit === false; }).length, 'not in their administrative unit')));
      // not read yet: every row is 'unknown' - say so where it is seen, with the button next to it
      if (!j.checkedAtUtc && rows.length) p.appendChild(el('div', { class: 'bar bar-warn' }, el('span', { text: 'The groups have not been read from the tenant yet, so their state, members and rules show as unknown. ' }), admin ? el('button', { type: 'button', text: 'Read the groups now', onclick: readAll }) : el('span', { text: 'An Admin can read them.' })));
      p.appendChild(el('div', { class: 'toolbar' },
        admin ? el('button', { type: 'button', class: 'secondary', text: 'Read the groups', onclick: readAll }) : null,
        owner && missing.length ? el('button', { type: 'button', text: 'Create all missing (' + missing.length + ')', onclick: function () { grpDialog('create', { names: missing.map(function (r) { return r.name; }) }, 'Create the missing groups'); } }) : null,
        owner && ruleOff.length ? el('button', { type: 'button', class: 'secondary', text: 'Set every rule (' + ruleOff.length + ')', onclick: function () { grpDialog('rule', { names: ruleOff.map(function (r) { return r.name; }) }, 'Set the dynamic rules'); } }) : null,
        owner ? el('button', { type: 'button', class: 'secondary', text: 'Administrative units', onclick: function () { grpDialog('au', {}, 'Administrative units: create and place'); } }) : null,
        el('span', { class: 'count', text: 'Targeting method: ' + (j.method || 'not set (Get started, step 4)') + '. ' + (j.checkedAtUtc ? 'Last read ' : 'Not read yet.') }), j.checkedAtUtc ? timeEl(j.checkedAtUtc) : null));
      p.appendChild(el('h3', { text: 'Administrative units' }));
      p.appendChild(table(j.adminUnits || [], [{ key: 'purpose', label: 'For', type: 'cat' }, { key: 'name', label: 'Administrative unit' }, { key: 'inTenant', label: 'In the tenant', type: 'cat', cls: function (r) { return r.inTenant === 'missing' ? 'c-danger' : (r.inTenant === 'unknown' ? 'smeta' : ''); } }, { key: 'error', label: 'Note', wrap: true }], { sort: null }));
      // GROUPS-ACTIONS: the actions are the FIRST column and on every row (owner: "should i see buttn here like edit ...");
      // on a laptop the administrative unit and "Used by" columns are behind "More columns" (remembered per browser)
      var more = store.get('eps.groups.morecols') === '1';
      p.appendChild(el('div', { class: 'toolbar' }, el('h3', { text: 'Groups', style: 'margin:0' }),
        el('label', { class: 'rf-check' }, (function () { var cb = el('input', { type: 'checkbox' }); cb.checked = more; cb.addEventListener('change', function () { store.set('eps.groups.morecols', cb.checked ? '1' : '0'); render(); }); return cb; })(), ' More columns (administrative unit, used by)')));
      var cols = [{ key: '_act', label: 'Actions', render: function (r) {
          var b = [];
          if (admin) b.push(el('button', { type: 'button', class: 'link', text: 'Check', title: 'Read this group in the tenant now (changes nothing)', onclick: function () { grpCheck([r.name], 'Check ' + r.name); } }));
          if (owner && r.canCreate && r.inTenant !== 'present') b.push(el('button', { type: 'button', class: r.inTenant === 'missing' ? null : 'secondary', text: 'Create', title: r.inTenant === 'unknown' ? 'Not read yet: it is checked first and skipped when it is there' : 'Create it as v1 does', onclick: function () { grpDialog('create', { names: [r.name] }, 'Create ' + r.name); } }));
          if (r.canEditRule) b.push(el('button', { type: 'button', class: 'secondary', text: owner ? 'Edit rule' : 'Rule', onclick: function () { grpRule(r); } }));
          if (owner && r.canRule) b.push(el('button', { type: 'button', class: 'secondary', text: 'Set rule', title: 'Set it back to Entra Policy Suite\'s rule' + (r.custom ? ' (yours)' : ' (v1\'s)'), onclick: function () { grpDialog('rule', { names: [r.name] }, 'Set the rule of ' + r.name); } }));
          if (owner && r.canMembers) b.push(el('button', { type: 'button', class: 'secondary', text: 'Members', onclick: function () { grpMembers(r); } }));
          if (owner && r.kind === 'exclude' && (r.templates || []).length) b.push(el('button', { type: 'button', class: 'link', text: 'Force update ' + r.templates[0], onclick: function () { grpDialog('forceupdate', { template: r.templates[0] }, 'Group force update for ' + r.templates[0]); } }));
          // the page names no other origin (the front's CSP, tests/Test-EpsWeb.ps1): the group's object id to copy instead of
          // a link - paste it into the Microsoft Entra admin center (Groups > All groups)
          if (r.objectId) b.push(el('button', { type: 'button', class: 'link', text: 'Copy id', title: 'Object id ' + r.objectId + ' - paste it into the Microsoft Entra admin center (Groups > All groups)', onclick: function () { try { navigator.clipboard.writeText(r.objectId).then(function () { notice('Copied the object id of ' + r.name + ': ' + r.objectId); }); } catch (e) { notice(r.name + ': ' + r.objectId); } } }));
          return el('span', { class: 'grp-acts' }, b);
        } },
        { key: 'name', label: 'Group', wrap: true, render: function (r) { return el('span', null, el('span', { text: r.name }), r.custom ? el('span', { class: 'badge', title: 'a rule you set', text: 'your rule' }) : null, r.error ? el('div', { class: 'smeta c-warning', text: r.error }) : null); } },
        { key: 'kind', label: 'Kind', type: 'cat', render: function (r) { return GRP_KIND[r.kind] || r.kind; } }, { key: 'assignment', label: 'Type', type: 'cat' },
        { key: 'inTenant', label: 'In the tenant', type: 'cat', cls: function (r) { return r.inTenant === 'missing' ? 'c-danger' : (r.inTenant === 'unknown' ? 'smeta' : ''); }, render: function (r) { return r.inTenant === 'unknown' ? 'not read yet' : r.inTenant; } },
        { key: 'members', label: 'Members', type: 'num' },
        { key: 'ruleOk', label: 'Rule', type: 'cat', render: function (r) { return el('span', { class: r.ruleOk === false ? 'c-warning' : null, title: r.ruleOk === false ? 'now: ' + textOf(r.ruleInTenant) + ' (' + textOf(r.processingInTenant) + ')\nshould be: ' + textOf(r.rule) + ' (' + textOf(r.processing) + ')' : textOf(r.rule), text: r.assignment !== 'Dynamic' ? '-' : (r.ruleOk === null ? 'not read' : (r.ruleOk ? 'as it should be' + (r.processing === 'Paused' ? ' (paused)' : '') : 'differs')) }); } }];
      if (more) cols.push({ key: 'adminUnit', label: 'Administrative unit', wrap: true, render: function (r) { return el('span', { class: r.inAdminUnit === false ? 'c-warning' : null, text: r.adminUnit + (r.inAdminUnit === false ? ' (not in it)' : (r.inAdminUnit === null ? ' (not read)' : '')) }); } },
        { key: 'templates', label: 'Used by', wrap: true, render: function (r) { return (r.templates || []).join(', '); } });
      p.appendChild(table(rows, cols, { empty: 'No group to manage yet: set the group targeting method (Get started) and adopt your policies.' }));
    });
  }
  // ---- GET-STARTED phase 2, the rest (V1-PARITY P7 / P8 / P9; owner 2026-11-03 "Check + create on approval"): the
  // authentication strengths, the denied-countries and trusted locations, the break-glass accounts - as v1 makes them.
  // The plan first (from the last check), then a reason; the engine reads the tenant again, writes and reads it back.
  // the four create routes, written out (tests/Test-EpsApiReference.ps1 matches every page call to a route)
  var ONB_PATH = { strengths: '/api/onboarding/strengths', deniedcountries: '/api/onboarding/deniedcountries', trusted: '/api/onboarding/trusted', breakglass: '/api/onboarding/breakglass' };
  var ONB_DO = { create: 'create', update: 'update', skip: 'no change', refused: 'cannot yet' };
  function onbDialog(action, payload, title) {
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': title });
    var closed = false;
    var close = function () { if (closed) return; closed = true; try { d.close(); } catch (e) { /* already closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    d.addEventListener('close', close);
    var body = el('div', null, el('p', { class: 'smeta', text: 'Working out what changes ...' }));
    d.appendChild(el('h3', { text: title }));
    d.appendChild(body);
    document.body.appendChild(d); d.showModal();
    api('GET', '/api/onboarding/plan?' + qs(grpQuery(Object.assign({ action: action }, payload)))).then(function (pl) {
      clear(body);
      body.appendChild(el('div', { class: 'guide', text: 'This CHANGES your tenant, as v1 does. The engine applies it at its next check (within 5 minutes): it reads the tenant again first and plans again from what it finds; each change is read back. Nothing that is there already is changed, unless it says so below.' }));
      body.appendChild(table(pl.items || [], [{ key: 'name', label: 'What', wrap: true }, { key: 'do', label: 'Change', type: 'cat', render: function (r) { return el('span', { class: r.do === 'refused' ? 'c-danger' : null, text: ONB_DO[r.do] || r.do }); } }, { key: 'detail', label: 'How', wrap: true }], { sort: null, empty: 'Nothing.' }));
      if (!pl.ok) {
        body.appendChild(el('p', { class: 'c-danger', text: 'Nothing to send: ' + textOf(pl.reason) }));
        body.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close })));
        return;
      }
      var reason = el('input', { type: 'text', placeholder: 'Reason (optional) - e.g. onboarding as v1', style: 'width:100%' });
      var go = el('button', { type: 'button', text: 'Make the change (' + pl.summary + ')' });
      go.addEventListener('click', function () {
        go.disabled = true; close();
        notice('Sending: ' + title + ' ...');
        api('POST', ONB_PATH[action], Object.assign({}, payload, { reason: reason.value.trim() }))
          .then(function (x) { afterAction(x, title); }).catch(function (e) { notice('Refused: ' + e.message, 'warn'); });
      });
      body.appendChild(el('p', null, reason));
      body.appendChild(el('div', { class: 'toolbar' }, go, el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close })));
    }).catch(function (e) { clear(body).appendChild(el('p', { class: 'c-danger', text: e.message })); body.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Close', onclick: close })); });
  }
  function onbTrusted() {
    // a trusted (IP) named location: your office / NAT addresses - v1 never made one, about 90 template conditions use one
    var d = el('dialog', { class: 'dlg-wide', 'aria-label': 'A trusted location' });
    var close = function () { try { d.close(); } catch (e) { /* closed */ } if (d.parentNode) d.parentNode.removeChild(d); };
    var name = el('input', { type: 'text', maxlength: 256, placeholder: 'e.g. Office Copenhagen', style: 'width:100%' });
    var ranges = el('textarea', { rows: 5, style: 'width:100%', placeholder: '203.0.113.10/32 - one IP range (CIDR) per line' });
    var trusted = el('input', { type: 'checkbox', 'aria-label': 'Trusted' }); trusted.checked = true;
    d.appendChild(el('h3', { text: 'A trusted location (IP ranges)' }));
    d.appendChild(el('p', { class: 'smeta', text: 'Made in the tenant as an IP named location; when one by this name is there, its ranges and trust are set. The service-tag locations (Azure.Network.ServiceTag.*) are kept by their own job.' }));
    d.appendChild(el('div', { class: 'rf-grid' }, el('div', { class: 'rf-l', text: 'Name' }), el('div', { class: 'rf-c' }, name), el('div', { class: 'rf-l', text: 'IP ranges' }), el('div', { class: 'rf-c' }, ranges),
      el('div', { class: 'rf-l', text: 'Trusted' }), el('div', { class: 'rf-c' }, el('label', { class: 'rf-check' }, trusted, ' mark it as a trusted location'))));
    d.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', text: 'Show the change', onclick: function () {
      var r = ranges.value.split(/[\n,;\s]+/).map(function (x) { return x.trim(); }).filter(function (x) { return x; });
      var n = name.value.trim(); close();
      onbDialog('trusted', { name: n, ranges: r, trusted: trusted.checked }, 'Trusted location ' + n);
    } }), el('button', { type: 'button', class: 'secondary', text: 'Cancel', onclick: close })));
    document.body.appendChild(d); d.showModal();
  }
  function onbButtons(s) {
    // the create buttons of a step, from what the last check found - 2.1.90 UX-B (owner 2026-12-05): shown to everyone,
    // pressed by a SuperAdmin (gsBtn: disabled for anyone else, "A SuperAdmin presses this")
    var it = s.items || [];
    var st = function (k) { var x = it.filter(function (r) { return r.item === k; })[0]; return x ? x.state : null; };
    var b = [];
    if (s.key === 'auth') {
      var miss = ['FIDO', 'WHfB'].filter(function (k) { return st('strength:' + k) === 'missing'; });
      if (miss.length) b.push(gsBtn('Create the missing strengths (' + miss.length + ')', function () { onbDialog('strengths', { names: miss }, 'Create the authentication strengths'); }));
    }
    if (s.key === 'locations') {
      // (the denied-countries create / add is on its own row now - GS_ROW_FIX 'denied'; a trusted location can always be added)
      b.push(gsBtn('Add or set a trusted location', onbTrusted, 'secondary'));
    }
    if (s.key === 'breakglass') {
      var acc = it.filter(function (r) { return /^account:/.test(r.item || '') && r.state === 'missing'; }).map(function (r) { return r.item.substring(8); });
      if (acc.length) b.push(gsBtn('Create the missing accounts (' + acc.length + ')', function () { onbDialog('breakglass', { names: acc }, 'Create the break-glass accounts'); }));
    }
    // CA-GROUPS (Get started phase 2): a missing group is created from here - the plan first, then the engine
    var gsMissing = it.filter(function (r) { return /^group:/.test(r.item || '') && r.state === 'missing'; }).map(function (r) { return r.item.substring(6); });
    if (gsMissing.length) b.push(gsBtn('Create the missing groups (' + gsMissing.length + ')', function () { grpDialog('create', { names: gsMissing }, 'Create the missing groups: ' + s.title); }));
    return b.length ? el('div', { class: 'toolbar' }, b) : null;
  }
  // ADMIN-WALK (2026-11-05): every step has a way to fix what it found, and a step waits (greyed, with why) while the
  // step it needs is not ready. The steps come in their dependency order from the engine.
  var GS_NEEDS = { targets: ['method'], pilots: ['method', 'breakglass'], aus: ['targets'], templates: ['method', 'breakglass'] };
  var GS_FIX = {
    rights: { cmd: 'Grant-EpsEnginePermissions', text: 'Grant the missing rights: run this once as a Global Administrator (or run the install again).' },
    tags: { links: [['#tagtypes', 'Tag types & conditions'], ['#rules', 'Tagging rules'], ['#v1import', 'Import v1']] },
    mail: { links: [['#settings/Mail', 'Settings > Alert mail']], cmd: 'Initialize-EpsMailSender', text: 'The sender mailbox and its right are set by this script:' },
    hybrid: { links: [['#worker', 'Hybrid worker - add a worker, test it']] },
    reports: { links: [['#settings/IdentityReport', 'Settings > Identity report']] },
    templates: { links: [['#capolicies/templates', 'Templates']] },
    aus: { links: [['#capolicies/groups', 'Groups > Administrative units']] },
    targets: { links: [['#capolicies/groups', 'All groups']] },
    pilots: { links: [['#capolicies/groups', 'All groups'], ['#capolicies', 'Adopt your policies']] }
  };
  // ADMIN-WALK-2 N6: the steps only a SuperAdmin creates here - what an Admin asks for
  var GS_OWNER_ONLY = { auth: 'the missing authentication strengths', locations: 'the denied-countries and trusted locations', breakglass: 'the missing break-glass accounts' };
  function gsFix(s, j) {
    var f = GS_FIX[s.key];
    // 2.1.90 UX-B (owner 2026-12-05): shown also before the first check - the links and the command do not depend on it;
    // only the "ask a SuperAdmin for the missing ..." line does (it names what the check found)
    var ownerOnly = GS_OWNER_ONLY[s.key] && j && j.checkedAtUtc && s.state !== 'ok' && !isRole('SuperAdmin');
    if ((!f && !ownerOnly) || s.state === 'ok') return null;
    var box = el('div', { class: 'gs-fix' }, el('strong', { text: 'Fix it: ' }));
    ((f && f.links) || []).forEach(function (l, i) { if (i) box.appendChild(document.createTextNode(' · ')); box.appendChild(el('a', { href: l[0], text: l[1] })); });
    // the command is RUNNABLE, with this install's values (from the server, as the Hybrid worker page) - never "-?"
    var fc = f && f.cmd ? ((j && j.fixCommands) || {})[s.key] : null;
    if (fc && fc.command) {
      var cmd = fc.command;
      box.appendChild(el('div', null, el('span', { class: 'smeta', text: (f.text || '') + ' Run as ' + textOf(fc.who) + '; a <value> in angle brackets is yours to fill in. ' }), el('code', { text: cmd }), ' ',
        el('button', { type: 'button', class: 'link', 'data-copy': '1', text: 'Copy', onclick: function () { if (navigator.clipboard) navigator.clipboard.writeText(cmd).then(function () { notice('Copied: ' + fc.script + '.ps1 with this install\'s values.'); }); } }), scriptDocLink(fc.script)));
    }
    if (ownerOnly) box.appendChild(el('div', { class: 'smeta', text: 'A SuperAdmin creates ' + GS_OWNER_ONLY[s.key] + ' from this step (each after a plan and an OK). Ask one of them - they find it here, step "' + s.title + '".' }));
    return box;
  }
  // ---- the tenant check (GET-STARTED, 2.0.28): what the engine found per check step - shown INSIDE the Get Started step it
  // belongs to (2.1.89), with its "Fix it" and create buttons. The steps come in their dependency order from the engine.
  function gsCheckHeader(p, j) {
    var admin = isRole('Admin');
    var steps = j.steps || [];
    var done = steps.filter(function (s) { return s.state === 'ok' || s.state === 'info'; }).length;   // the tenant check's own count
    p.appendChild(el('div', { class: 'toolbar' },
      admin ? el('button', { type: 'button', class: 'secondary', text: 'Check the tenant', onclick: function () { withReason('Check the tenant', 'The engine reads the tenant and compares it with what Entra Policy Suite needs. Read only: nothing in the tenant changes.', function (reason) { return api('POST', '/api/onboarding/check', { reason: reason }); }, { readOnly: true }); } }) : null,
      el('span', { class: 'count', text: j.checkedAtUtc ? 'Tenant checked ' : 'Not checked yet.' }), j.checkedAtUtc ? timeEl(j.checkedAtUtc) : null, j.checkedBy ? el('span', { class: 'count', text: ' by ' + j.checkedBy }) : null,
      j.checkedAtUtc ? el('span', { class: 'count', text: ' - ' + fmtNum(done) + ' of ' + fmtNum(steps.length) + ' checks ready' }) : null));
    // ONE banner before the first check (not a line per step)
    if (!j.checkedAtUtc) p.appendChild(el('div', { class: 'bar bar-info', text: 'Not checked yet: ' + (admin ? 'press Check the tenant - it only reads the tenant; each step then shows what is ready and how to fix the rest.' : 'an Admin presses Check the tenant (it only reads the tenant).') }));
  }
  // 2.1.92: 2.1.90's per-check behaviour (owner 2026-12-05 "messages is not customer fiendly") inside the wizard's step card -
  // the heading names what is missing / to check (ready in green), the findings worst first with their "How to fix", the
  // fix buttons shown to everyone and pressed by a SuperAdmin (gsBtn), the box anchored as #start/<check key> (gs-<key>)
  function gsCheckBox(s, i, j, byKey, arg) {
    var box = el('details', { class: 'gs-step', id: 'gs-' + s.key });
    var waits = (GS_NEEDS[s.key] || []).filter(function (k) { return byKey[k] && byKey[k].s.state !== 'ok' && byKey[k].s.state !== 'info'; }).map(function (k) { return byKey[k].s.title; });
    if (j.checkedAtUtc && waits.length) box.classList.add('gs-waits');
    if (s.state !== 'ok' || arg === s.key) box.open = true;
    // 2.1.90 UX-B (owner 2026-12-05 "yes name the missing item in the heading"): no state word when there are counts -
    // the missing items AND the items to check are named (gsHeadText)
    box.appendChild(el('summary', null, el('strong', { text: 'In the tenant: ' + s.title }), ' ', el('span', { class: gsHeadCls(s), text: gsHeadText(s) })));
    box.appendChild(el('p', { class: 'smeta', text: s.what }));
    if (j.checkedAtUtc && waits.length) box.appendChild(el('p', { class: 'c-warning', text: 'Do this first: ' + waits.join(', ') + ' - this step needs it.' }));
    // 2.1.90 UX-B (owner 2026-12-05): the step's "Fix it" box also before the first check (gsFix itself leaves out what
    // depends on the check)
    var fx = gsFix(s, j); if (fx) box.appendChild(fx);
    // GET-STARTED phase 2 + CA-GROUPS: the strengths, the locations, the break-glass accounts, the missing groups (the plan
    // first, then the engine) - 2.1.90 UX-B: shown to everyone, a SuperAdmin presses them
    var ob = onbButtons(s); if (ob) box.appendChild(ob);
    // 2.1.90 UX-B (owner 2026-12-05): the findings worst first (missing, check, unknown, ready, info), each with its
    // "How to fix" (GS_ROW_FIX: a button, the exact command, or where to go); a ready row shows nothing
    var items = (s.items || []).slice().sort(function (a, b) { return (GS_RANK[gsRowState(a)] - GS_RANK[gsRowState(b)]) || 0; });
    var x = { s: s, j: j, fc: j.fixCommands || {} };
    if (items.length) box.appendChild(table(items, [{ key: 'title', label: 'Item', wrap: true }, { key: 'state', label: 'State', type: 'cat', cls: function (r) { return GS_CLS[gsRowState(r)] || ''; }, render: function (r) { return el('span', { text: GS_STATE[gsRowState(r)] || r.state }); } },
      { key: 'detail', label: 'What was found', wrap: true },
      { key: '_fix', label: 'How to fix', wrap: true, render: function (r) { return gsRowFix(r, x); } }], { sort: null }));
    else if (!j.checkedAtUtc) box.appendChild(el('p', { class: 'smeta', text: 'Nothing read yet - Check the tenant reads this step.' }));
    // ADMIN-WALK-2: a waiting step's actions are DISABLED (not only greyed) until the step it needs is ready (a Copy stays)
    if (j.checkedAtUtc && waits.length) Array.prototype.forEach.call(box.querySelectorAll('button:not([data-copy])'), function (b) { b.disabled = true; b.title = 'Do this first: ' + waits.join(', '); });
    return box;
  }

  // ---- WIZARD-1 (framework §12.4; owner on a customer screenshot 2026-12-04: "where is the get started in eps. it doesnt
  // follow framework"; Invardia's plan for 2.1.89): Get Started is ONE page - "N of M steps done", a progress bar and a
  // chip per step (✓ done, ! required and open, plain = optional); ONE card per step (#start/<step>) with "STEP X OF N",
  // the title, one sentence and the step's REAL fields: each setting is the Settings page's own control, saved through the
  // SAME route (PUT /api/settings/{key}: checked, applied by the engine, read back, audited); Previous / Save & exit /
  // Save & next. A refused save stays on the step with the reason under its field (NO-SILENT-ACTION-1). "Done" comes from
  // the server, computed from the data - never a stored tick. The setting keys come from the server (GET /api/getstarted).
  var WIZ = { sent: {} };   // setting key -> the last save from this page: { status: sent | refused | failed, text }
  function wizHref(k) { return '#start/' + encodeURIComponent(k); }
  // a refusal shown until the setting is saved again (here or on the Settings page: a newer change in the store clears it)
  function wizSent(r) { var st = WIZ.sent[r.key]; if (st && st.at && r.updatedAtUtc && Date.parse(r.updatedAtUtc) > st.at) { delete WIZ.sent[r.key]; return null; } return st || null; }
  function wizField(r, s) {
    var canEdit = r.editable && isRole(r.role);
    var c = canEdit ? settingControl(r) : null;
    var info = el('div', { class: 'spanel', hidden: true });
    var err = el('div', { class: 'errors wiz-err', hidden: true });
    var st = wizSent(r);
    if (st && st.status === 'sent') { err.className = 'smeta wiz-err'; err.hidden = false; err.textContent = 'Saving - it takes effect within 5 minutes.'; }
    else if (st && (st.status === 'refused' || st.status === 'failed')) { err.hidden = false; err.textContent = 'Not saved - ' + st.text; }
    var node = el('div', { class: 'wiz-field' },
      el('div', { class: 'wiz-label' }, el('span', { class: 'slabel', text: r.label, title: r.key }), s.decide && !r.isSet ? el('span', { class: 'badge', text: 'not chosen yet' }) : null),
      c ? c.node : el('div', { class: 'sctl sval', text: showValue(r, r.isSet ? r.value : r.default) }),
      el('div', { class: 'sacts' }, el('button', { type: 'button', class: 'link', text: 'More info', onclick: function () { info.hidden = !info.hidden; if (!info.firstChild) info.appendChild(infoPanel(r)); } })),
      settingMeta(r, canEdit), err, info);
    return { node: node, r: r, err: err, read: c ? c.read : null, changed: function () { return !!c && (c.changed() || (!!s.decide && !r.isSet)); } };
  }
  // TAGMODE: the two settings of a feature (Enabled + Mode) as ONE choice - Off / Preview / Live - saved as those two settings
  function wizModeField(rEn, rMode, s) {
    var canEdit = rEn.editable && rMode.editable && isRole(rEn.role) && isRole(rMode.role);
    var enNow = String(rEn.isSet ? rEn.value : rEn.default), modeNow = String(rMode.isSet ? rMode.value : rMode.default);
    var now = enNow !== 'true' ? 'off' : (modeNow === 'Apply' ? 'live' : 'preview');
    var sel = el('select', { 'aria-label': rEn.label, disabled: !canEdit }, el('option', { value: 'off', text: 'Off - nothing runs' }), el('option', { value: 'preview', text: 'Preview - computes the changes, writes nothing' }), el('option', { value: 'live', text: 'Live - writes the tags' }));
    sel.value = now;
    var err = el('div', { class: 'errors wiz-err', hidden: true });
    [rEn, rMode].forEach(function (r) { var st = wizSent(r); if (st && (st.status === 'refused' || st.status === 'failed')) { err.hidden = false; err.textContent = 'Not saved - ' + r.label + ': ' + st.text; } else if (st && st.status === 'sent' && err.hidden) { err.className = 'smeta wiz-err'; err.hidden = false; err.textContent = 'Saving - it takes effect within 5 minutes.'; } });
    var info = el('div', { class: 'spanel', hidden: true });
    var node = el('div', { class: 'wiz-field' },
      el('div', { class: 'wiz-label' }, el('span', { class: 'slabel', text: rEn.label, title: rEn.key + ' + ' + rMode.key }), !rEn.isSet ? el('span', { class: 'badge', text: 'not chosen yet' }) : null),
      el('div', { class: 'sctl' }, sel),
      el('div', { class: 'sacts' }, el('button', { type: 'button', class: 'link', text: 'More info', onclick: function () { info.hidden = !info.hidden; if (!info.firstChild) { info.appendChild(infoPanel(rEn)); info.appendChild(infoPanel(rMode)); } } })),
      err, info);
    // the Mode first (a feature switched on runs in the mode chosen), then Enabled
    var fMode = { r: rMode, err: err, read: function () { return sel.value === 'live' ? 'Apply' : 'Preview'; }, changed: function () { return canEdit && sel.value !== 'off' && (sel.value === 'live' ? 'Apply' : 'Preview') !== modeNow; } };
    var fEn = { r: rEn, err: err, read: function () { return sel.value === 'off' ? 'false' : 'true'; }, changed: function () { return canEdit && ((sel.value === 'off' ? 'false' : 'true') !== enNow || (!!s.decide && !rEn.isSet)); } };
    return { node: node, fields: [fMode, fEn] };
  }
  function wizFields(s, rows, body) {
    var fields = [], pairOf = {}, inPair = {};
    (s.pairs || []).forEach(function (p) { var k = String(p).split('|'); pairOf[k[0]] = k[1]; inPair[k[1]] = true; });
    var missing = 0;
    (s.settings || []).forEach(function (key) {
      if (inPair[key]) return;   // a Mode is shown with its Enabled
      var r = rows[key];
      if (!r) { missing++; return; }
      if (pairOf[key]) { var m = rows[pairOf[key]]; if (m) { var mf = wizModeField(r, m, s); body.appendChild(mf.node); fields = fields.concat(mf.fields); return; } }
      var f = wizField(r, s); body.appendChild(f.node); fields.push(f);
    });
    if (missing) body.appendChild(el('div', { class: 'smeta', text: missing === 1 ? 'One field of this step comes with an update of Entra Policy Suite.' : fmtNum(missing) + ' fields of this step come with an update of Entra Policy Suite.' }));
    return fields;
  }
  // Save: ONE confirmation for the step's changes, then one PUT /api/settings/{key} per change (the Settings page's route);
  // each request is followed to its outcome, the values are READ BACK from the store once all are done, a refusal is shown
  // under its field (and in the bar, with a link back to the step). A save the server refuses at once stays on the step.
  function wizSave(s, fields, errs, then) {
    fields.forEach(function (f) { if (f.err && !WIZ.sent[f.r.key]) { f.err.hidden = true; f.err.textContent = ''; } });
    errs.hidden = true;
    var ch = fields.filter(function (f) { return f.changed && f.changed(); });
    if (!ch.length) { then(); return; }
    var nowOf = function (f) { return f.r.isSet ? f.r.value : f.r.default; };
    var lines = ch.map(function (f) { return f.r.label + ': ' + showValue(f.r, nowOf(f)) + ' -> ' + showValue(f.r, f.read()); });
    var conf = ch.map(function (f) { return confirmFor(f.r, nowOf(f), f.read()); }).filter(Boolean);
    var text = (conf.length ? conf.map(function (c) { return c.title + ' ' + c.body; }).join(' ') + ' ' : '') + lines.join('; ') + '. The engine applies it within 5 minutes and the page reads it back.';
    var byReq = {}, finished = 0;
    withReason('Save step ' + s.n + ': ' + s.title, text, function (reason) {
      var ids = [], bad = [], i = 0;
      var next = function () {
        if (i >= ch.length) return Promise.resolve({ requestIds: ids, errors: bad, count: ch.length });
        var f = ch[i++], v = f.read();
        return api('PUT', '/api/settings/' + encodeURIComponent(f.r.key), { value: v, expected: f.r.isSet ? f.r.value : null, reason: reason }).then(function (res) {
          if (res && res.requestId) { ids.push(res.requestId); byReq[String(res.requestId).toLowerCase()] = { f: f, v: v }; WIZ.sent[f.r.key] = { status: 'sent' }; }
          else finished++;
        }, function (e) {
          finished++;
          var t = friendlyError(e);
          bad.push(f.r.label + ': ' + t);
          if (f.err) { f.err.className = 'errors wiz-err'; f.err.hidden = false; f.err.textContent = 'Not saved: ' + t; }
        }).then(next);
      };
      return next().then(function (res) {
        if (res.errors.length) { errs.hidden = false; errs.textContent = 'Not saved: ' + res.errors.join('; ') + '. The step stays open - correct it and save again.'; }
        else setTimeout(then, 0);
        return res;
      });
    }, { onResult: function (q) {
      var hit = byReq[String(q.RequestId).toLowerCase()]; if (!hit) return;
      hit.q = q;
      if (q.Status !== 'Done') WIZ.sent[hit.f.r.key] = { status: 'refused', at: Date.now(), text: String(q.Status).toLowerCase() + (q.StatusText ? ': ' + q.StatusText : '') };
      if (++finished >= ch.length) wizReadBack(s, byReq);
    } });
  }
  // NO-SILENT-ACTION-1 point 3: what the store holds after the step's save, said once for the step
  function wizReadBack(s, byReq) {
    api('GET', '/api/settings').then(function (j) {
      featCache = null;
      var by = {}; (j.rows || []).forEach(function (x) { by[x.key] = x; });
      var ok = [], off = [];
      Object.keys(byReq).forEach(function (id) {
        var h = byReq[id], r = h.f.r, row = by[r.key];
        if (h.q && h.q.Status !== 'Done') { off.push(r.label + ' - ' + WIZ.sent[r.key].text); return; }
        var got = row ? (row.isSet ? row.value : row.default) : null;
        if (row && settingNorm(r, got) === settingNorm(r, h.v)) { ok.push(r.label + ' = ' + showValue(row, got)); delete WIZ.sent[r.key]; }
        else { WIZ.sent[r.key] = { status: 'failed', at: Date.now(), text: 'it was applied, but the setting now reads ' + (row ? showValue(row, got) : 'no such setting') }; off.push(r.label + ' - ' + WIZ.sent[r.key].text); }
      });
      if (off.length) { noticeClosed = false; notice('Step ' + s.n + ' (' + s.title + '): not everything was saved - ' + off.join('; ') + '.', 'warn', [wizHref(s.key), 'Open step ' + s.n]); }
      else resultNotice('Step ' + s.n + ' (' + s.title + ') saved: ' + ok.join('; ') + ' (read back from the store).');
      if (current().id === 'start') render();
    }).catch(function (e) { noticeClosed = false; notice('Step ' + s.n + ': applied, but it could not be read back: ' + friendlyError(e), 'warn', [wizHref(s.key), 'Open step ' + s.n]); });
  }
  // the parts of a step that are not plain settings - each with its REAL action in the card (never only a link)
  var WIZ_STEP = {
    access: function (body, s, g) {
      var a = g.access || {};
      body.appendChild(el('p', { text: fmtNum(a.superAdmins) + ' SuperAdmin' + (a.superAdmins === 1 ? '' : 's') + ' and ' + fmtNum(a.admins) + ' Admin' + (a.admins === 1 ? '' : 's') + ' named. Name at least ' + fmtNum(a.needed || 2) + ' SuperAdmins, so one can stand in for the other. Anyone else in your tenant who signs in is a Reader: they see everything except the audit trail and this list, and change nothing.' }));
      if (!isRole('Admin')) { body.appendChild(el('p', { class: 'smeta', text: 'An Admin sees who is named; a SuperAdmin names people here.' })); return; }
      var host = el('div'); body.appendChild(host);
      api('GET', '/api/access').then(function (j) {
        if (isRole('SuperAdmin')) {
          var who = peoplePicker('Name a person', { single: true });
          var role = el('select', { 'aria-label': 'Role' }, ['SuperAdmin', 'Admin', 'Reader'].map(function (x) { return el('option', { value: x, text: x }); }));
          host.appendChild(el('div', { class: 'toolbar access-grant' }, el('span', { text: 'Give ' }), who.node, el('span', { text: ' the role ' }), role, el('button', { type: 'button', text: 'Give the role', onclick: function () {
            var p0 = who.get()[0]; if (!p0) { notice('Pick a person first.', 'warn'); return; }
            withReason('Grant ' + role.value, p0 + ' becomes ' + role.value + '.', function (reason) { return api('PUT', '/api/access', { principal: p0, role: role.value, reason: reason }); },
              { onResult: function (q) { if (q.Status === 'Done' && current().id === 'start') render(); } });
          } })));
        }
        host.appendChild(table(j.rows || [], [{ key: 'Principal', label: 'Person' }, { key: 'Role', label: 'Role', type: 'cat' }, { key: 'GrantedBy', label: 'Named by' }, { key: 'GrantedAtUtc', label: 'Since', type: 'date' }], { sort: 'Role', dir: -1, empty: 'Nobody is named yet.' }));
      }).catch(function (e) { host.appendChild(el('p', { class: 'c-danger', text: 'Could not read the access list: ' + friendlyError(e) })); });
    },
    breakglass: function (body, s, g, o) {
      // 2.1.90 UX-B: the account list comes AFTER the findings (WIZ_AFTER_CHECKS), under its own heading
      var owner = isRole('SuperAdmin');
      body.appendChild(el('h4', { text: 'Your break-glass accounts' }));
      body.appendChild(table(o.breakGlass || [], [{ key: 'UserPrincipalName', label: 'Account' }, { key: 'DisplayName', label: 'Name' }, { key: 'AuthenticationMethod', label: 'Method', type: 'cat' },
        // V1-PARITY P15: v1's tag values per account (Entra_Policy_Suite_custom.config), imported and SHOWN - tagging does not use them (the owner confirms first)
        { key: 'ClassificationTagValue', label: 'v1 Classification tag', type: 'cat' }, { key: 'AuthenticationTagValue', label: 'v1 Authentication tag', type: 'cat' },
        { key: 'Placement', label: 'Kept', wrap: true }, { key: 'Enabled', label: 'In use', type: 'cat' }, owner ? { key: '_e', label: '', render: function (a) { return el('button', { type: 'button', class: 'link', text: 'Edit', onclick: function () { gsBreakGlassEdit(a); } }); } } : null].filter(Boolean),
        { empty: 'No break-glass account in the list yet - add the two (at least) every policy must exclude.' }));
      // 2.1.90 UX-B: shown to everyone, pressed by a SuperAdmin (gsBtn: disabled for anyone else, with who presses it)
      body.appendChild(el('div', { class: 'toolbar' }, gsBtn('Add a break-glass account', function () { gsBreakGlassEdit(null); }, 'secondary')));
    },
    mail: function (body) {
      // the Settings page's own test mail (review C there: a TamperMonitor request - said at the click while that is off)
      if (isRole('Admin')) body.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Send a test mail', onclick: function () {
        withReason('Send a test mail', 'One mail goes from the sender mailbox to the alert recipients, sent the way every alert goes.', function (reason) { return api('POST', '/api/mail/test', { reason: reason }); }, { feature: 'TamperMonitor' }); } }),
        el('span', { class: 'smeta', text: 'after the fields above are saved' })));
    },
    method: function (body) {
      body.appendChild(el('ul', { class: 'smeta' }, Object.keys(GS_METHOD_TEXT).map(function (k) { return el('li', null, el('code', { text: k }), ': ' + GS_METHOD_TEXT[k]); })));
    },
    v1import: function (body) {
      if (isRole('SuperAdmin')) { drawV1Import(body); return; }
      body.appendChild(el('p', { class: 'smeta' }, 'A SuperAdmin uploads the v1 files and approves the import in this step (also on ', el('a', { href: '#v1import', text: 'Overview > Import v1' }), ').'));
    },
    tags: function (body) {
      var host = el('div'), slot = el('div'); body.appendChild(host); body.appendChild(slot);
      api('GET', '/api/tagtypes').then(function (j) {
        TT_ALL = j.rows || [];
        [['User', 'Users'], ['Device', 'Devices']].forEach(function (sec) {
          var list = TT_ALL.filter(function (t) { return t.ObjectType === sec[0]; });
          host.appendChild(el('h4', { text: sec[1] + ': ' + fmtNum(list.filter(function (t) { return t.Enabled; }).length) + ' active tag type(s), ' + fmtNum(list.reduce(function (n, t) { return n + (Number(t.Rules) || 0); }, 0)) + ' rule(s)' }));
          host.appendChild(tagAttrOverview(list));
        });
        if (isRole('Admin')) host.appendChild(el('div', { class: 'toolbar' },
          el('button', { type: 'button', class: 'secondary', text: 'New tag type', onclick: function () { clear(slot).appendChild(tagTypeEditor({}, function () { clear(slot); })); } }),
          el('button', { type: 'button', class: 'secondary', text: 'Open the user rules', onclick: function () { location.hash = '#rules/User'; } }),
          el('button', { type: 'button', class: 'secondary', text: 'Open the device rules', onclick: function () { location.hash = '#rules/Device'; } })));
      }).catch(function (e) { host.appendChild(el('p', { class: 'c-danger', text: 'Could not read the tag types: ' + friendlyError(e) })); });
    },
    tagmode: function (body) {
      body.appendChild(el('p', { class: 'smeta', text: 'Start with Preview: the scheduled runs compute every change and write nothing - look at a Preview run (Jobs) and switch to Live when it shows what you expect. After a v1 import, Live waits until a Preview shows 0 changes against v1.' }));
    },
    hybrid: function (body) {
      var host = el('div'); body.appendChild(host);
      api('GET', '/api/worker').then(function (j) {
        var ws = j.workers || [];
        host.appendChild(el('p', { class: ws.length ? null : 'c-warning', text: ws.length ? fmtNum(ws.length) + ' worker(s): ' + ws.map(function (w) { return workerLine(w, j.staleMinutes); }).join('; ') : workerLine(null) }));
        host.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Add a worker - the install commands', onclick: function () { location.hash = '#worker'; } })));
      }).catch(function (e) { host.appendChild(el('p', { class: 'c-danger', text: 'Could not read the workers: ' + friendlyError(e) })); });
    },
    templates: function (body) {
      body.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Open the templates', onclick: function () { location.hash = '#capolicies/templates'; } })));
    },
    support: function (body, s, g) {
      var su = g.support || {}, ses = su.session;
      var LEVEL = { none: 'None - Invardia support has no access', read: 'Read only', admin: 'Read, and admin access only during an open support session (at most 8 hours)' };
      var dl = el('dl', { class: 'info' });
      [['Support level', su.level ? (LEVEL[su.level] || su.level) + (su.levelAtUtc ? ' (applied ' + fmtTime(su.levelAtUtc) + ')' : '') : 'not reported to this install yet'],
       ['Support session', ses ? (ses.active ? 'OPEN until ' + fmtTime(ses.untilUtc) + (ses.level ? ', level ' + ses.level : '') : 'none open') : 'none recorded'],
       ['Invardia support link', (su.uplinkOn ? 'on' : 'off') + (su.heartbeatUtc ? ', last report ' + fmtTime(su.heartbeatUtc) : ', not reported yet')]].forEach(function (x) { dl.appendChild(el('dt', { text: x[0] })); dl.appendChild(el('dd', { text: x[1] })); });
      body.appendChild(dl);
      body.appendChild(el('p', { class: 'guide', text: 'You set the support level in the Invardia customer portal (invardia.com), not here: none, read only, or extra access only during an open support session. Entra Policy Suite applies what you set there and records every change in the audit trail.' }));
    },
    webca: function (body) {
      body.appendChild(el('ol', { class: 'smeta' },
        el('li', { text: 'In the Microsoft Entra admin center, open Conditional Access and make (or pick) a policy that targets the enterprise application "Entra Policy Suite".' }),
        el('li', { text: 'Require multifactor authentication - ideally a phishing-resistant strength and a compliant device - for everyone who may sign in here.' }),
        el('li', { text: 'Switch the confirmation below on and save. Entra Policy Suite does not create this policy for you.' })));
    },
    alwayson: function (body) {
      body.appendChild(el('p', { class: 'smeta', text: 'The update job applies the choice at its next run (within a day); nothing changes for the people who use the pages, except how fast the first page opens.' }));
    }
  };
  // the steps whose own part (WIZ_STEP) comes AFTER the tenant check's findings (2.1.90 UX-B: the break-glass account list
  // after the findings)
  var WIZ_AFTER_CHECKS = { breakglass: true };
  // the tenant check's findings each step shows (its "checks" from the server); arg = #start/<check key> opens that box
  function wizChecks(body, s, o, arg) {
    if (!(s.checks || []).length) return;
    var steps = o.steps || [], byKey = {};
    steps.forEach(function (x, i) { byKey[x.key] = { s: x, n: i + 1 }; });
    var wrap = el('div', { class: 'wiz-checks' });
    gsCheckHeader(wrap, o);
    s.checks.forEach(function (k) { var b = byKey[k]; if (b) wrap.appendChild(gsCheckBox(b.s, b.n - 1, o, byKey, arg)); });
    body.appendChild(wrap);
  }
  function wizCard(s, steps, g, o, rows, arg) {
    var idx = steps.indexOf(s), prev = steps[idx - 1], next = steps[idx + 1];
    var card = el('section', { class: 'wiz-card', 'aria-labelledby': 'wiz-title' });
    card.appendChild(el('div', { class: 'wiz-stepno', text: 'STEP ' + s.n + ' OF ' + steps.length + (s.required ? ' · REQUIRED' : ' · OPTIONAL') }));
    card.appendChild(el('h3', { id: 'wiz-title', text: s.title }));
    card.appendChild(el('p', { text: s.what }));
    card.appendChild(el('div', { class: 'wiz-state wiz-' + s.state, text: s.state === 'done' ? '✓ Done.' : s.state === 'na' ? 'Not needed in this tenant.' : (s.required ? '! Open: ' : 'Open (optional): ') + s.why + '.' }));
    var body = el('div', { class: 'wiz-body' }); card.appendChild(body);
    var fields = wizFields(s, rows, body);
    if (WIZ_STEP[s.key] && !WIZ_AFTER_CHECKS[s.key]) WIZ_STEP[s.key](body, s, g, o, rows);
    wizChecks(body, s, o, arg);
    if (WIZ_STEP[s.key] && WIZ_AFTER_CHECKS[s.key]) WIZ_STEP[s.key](body, s, g, o, rows);
    var errs = el('div', { class: 'errors', hidden: true }); card.appendChild(errs);
    var go = function (st) { location.hash = st ? wizHref(st.key) : '#overview'; };
    var canSave = fields.some(function (f) { return !!f.read; });
    card.appendChild(el('div', { class: 'wiz-buttons' },
      prev ? el('button', { type: 'button', class: 'secondary', text: 'Previous', onclick: function () { go(prev); } }) : el('span'),
      el('span', { class: 'wiz-right' },
        el('button', { type: 'button', class: 'secondary', text: canSave ? 'Save & exit' : 'Exit', onclick: function () { wizSave(s, fields, errs, function () { go(null); }); } }),
        el('button', { type: 'button', text: next ? (canSave ? 'Save & next' : 'Next') : (canSave ? 'Save & finish' : 'Finish'), onclick: function () { wizSave(s, fields, errs, function () { go(next || null); }); } }))));
    return card;
  }
  function drawGetStarted(p, arg) {
    p.appendChild(el('div', { class: 'guide', text: 'Everything Entra Policy Suite needs before the templates, tagging and reports work, one step at a time - what v1\'s scripts set up first. Each step shows its real fields: Save & next saves them the same way as the Settings page (checked, applied by the engine, read back) and opens the next step. A step is done when the data says so - nothing is ticked by hand. Required steps carry a "!"; until they are done, the alert recipients get one reminder mail a day.' }));
    return Promise.all([api('GET', '/api/getstarted'), api('GET', '/api/settings'), api('GET', '/api/onboarding')]).then(function (all) {
      var g = all[0], sv = all[1], o = all[2];
      paintSetup(g.requiredOpen);
      var rows = {}; (sv.rows || []).forEach(function (r) { rows[r.key] = r; });
      var steps = g.steps || [];
      // #start/<step>, or #start/<check key> (2.1.90's anchors: the step that shows that tenant check)
      var byCheck = steps.filter(function (s) { return (s.checks || []).indexOf(arg) >= 0; })[0];
      var cur = steps.filter(function (s) { return s.key === arg; })[0] || byCheck || steps.filter(function (s) { return s.required && !s.done; })[0] || steps.filter(function (s) { return s.state === 'open'; })[0] || steps[0];
      var saving = function (s) { return (s.settings || []).some(function (k) { return WIZ.sent[k] && WIZ.sent[k].status === 'sent'; }); };
      var pct = g.total ? Math.round(100 * g.done / g.total) : 0;
      p.appendChild(el('div', { class: 'wiz-head' }, el('strong', { text: fmtNum(g.done) + ' of ' + fmtNum(g.total) + ' steps done' }),
        el('span', { class: g.requiredOpen ? 'c-danger' : 'smeta', text: g.requiredOpen ? ' - ' + fmtNum(g.requiredOpen) + ' required step' + (g.requiredOpen === 1 ? '' : 's') + ' still open' : ' - every required step is done' })));
      p.appendChild(el('div', { class: 'wiz-bar', role: 'progressbar', 'aria-label': 'Steps done', 'aria-valuemin': '0', 'aria-valuemax': String(g.total), 'aria-valuenow': String(g.done) }, el('div', { class: 'wiz-bar-fill', style: 'width:' + pct + '%' })));
      p.appendChild(el('nav', { class: 'wiz-chips', 'aria-label': 'Get Started steps' }, steps.map(function (s) {
        var cls = s.done ? 'wiz-done' : s.required ? 'wiz-req' : 'wiz-opt';
        return el('a', { href: wizHref(s.key), class: 'wiz-chip ' + cls + (s === cur ? ' wiz-cur' : ''), 'aria-current': s === cur ? 'step' : null,
          title: s.title + (saving(s) ? ' - saving' : s.done ? ' - done' : s.required ? ' - required, open: ' + s.why : ' - optional' + (s.why ? ': ' + s.why : '')) },
          el('span', { class: 'wiz-mark', 'aria-hidden': 'true', text: saving(s) ? '…' : s.done ? '✓' : s.required ? '!' : '·' }), ' ' + s.n + '. ' + s.title);
      })));
      // 2.1.90 UX-B (owner 2026-12-05): the tenant check's steps as anchor links, coloured by what it found (#start/<check
      // key> opens the Get Started step that shows that check and goes to it)
      var ck = o.steps || [];
      if (ck.length) {
        var nav = el('div', { class: 'gs-nav' }, el('strong', { text: 'In the tenant: ' }));
        ck.forEach(function (s, i) { if (i) nav.appendChild(document.createTextNode(' · ')); nav.appendChild(el('a', { href: '#start/' + s.key, class: gsHeadCls(s) || null, text: s.title })); });
        p.appendChild(nav);
      }
      if (cur) p.appendChild(wizCard(cur, steps, g, o, rows, arg));
      // #start/<check key>: go to that check's box in the step
      if (arg && cur && arg !== cur.key && byCheck === cur) setTimeout(function () { var t = document.getElementById('gs-' + arg); if (t && t.scrollIntoView) t.scrollIntoView({ block: 'start' }); }, 0);
    });
  }  // ---- WORKER-GUI (2.0.82, owner 2026-11-05: "i didnt see the ad hybrid worker anywhere in the gui or where to configure
  // it or see the services" / "is that not built"): Administration > Hybrid worker - each worker with its scheduled task,
  // AD domain, environment, version and last report; the AD work queue (waiting / failed, Try again); a connection test;
  // the three commands that add a worker to THIS install; the AD environments (V1-PARITY P14)
  function workerLine(w, stale) {
    // one worker in words: what to look at first
    if (!w) return 'No hybrid worker has reported yet - AD-synced users get their tags once one runs.';
    var bits = [w.name + ' on ' + w.machine];
    if (w.stale) bits.push('LATE: last report ' + fmtNum(w.minutesSinceSeen) + ' min ago (late after ' + fmtNum(stale) + ')');
    if (w.taskProblem) bits.push('its scheduled task is ' + (w.taskState || 'off'));
    if (w.behind) bits.push('version ' + w.version + ' is behind');
    return bits.join(' - ');
  }
  function workerTestFollow(sent, n) {
    // the newest test asked after `sent`: when a worker answered, say it and redraw the page (if it is open)
    setTimeout(function () {
      api('GET', '/api/worker').then(function (j) {
        var t = (j.tests || []).filter(function (x) { return x.queuedAtUtc && new Date(x.queuedAtUtc).toISOString() >= sent; })
          .sort(function (a, b) { return a.queuedAtUtc < b.queuedAtUtc ? 1 : -1; })[0];
        if (t && t.status !== 'Queued' && t.status !== 'Claimed') { notice('The hybrid worker answered: ' + (t.answer || t.status), t.status === 'Failed' ? 'warn' : null); if (current().id === 'worker') render(); return; }
        if (n < 60) workerTestFollow(sent, n + 1); else notice('No worker has answered the connection test yet - is a worker running? (Hybrid worker page)', 'warn');
      }).catch(function () { if (n < 60) workerTestFollow(sent, n + 1); });
    }, 15000);
  }
  // 2.0.117 admin walk: "None" only when every right was read and none is missing - never for a right this page cannot see
  function optionalMissingText(c) {
    if ((c.missing || []).length) return c.missing.join(', ');
    if (c.state === 'off') return 'Not needed while off';
    var unread = (c.rights || []).some(function (r) { return r.state === 'not read' || r.state === 'unknown'; });
    if (c.state === 'not readable' || unread) return c.script ? 'Not read here - its script reads it back' : 'Not read here';
    return 'None';
  }
  // RIGHTS-1.7 point 2: each optional component, its state, the rights it is missing and the script that adds exactly those
  function drawOptional(p) {
    p.appendChild(guideMore('Optional components hold no rights until you turn them on. Each one shows whether it is on, which of its rights are missing, and the script that adds exactly those rights.',
      'Turning a component off removes nothing. Rights come from the last check on the Get started page; "not read" means this page cannot see that right, and its script reads it back when you run it.'));
    return api('GET', '/api/optional-components').then(function (j) {
      var rows = j.components || [];
      var short = rows.filter(function (c) { return (c.missing || []).length; });
      if (short.length) p.appendChild(el('div', { class: 'bar bar-warn', text: short.length + ' optional component(s) are on but miss a right: ' + short.map(function (c) { return c.title; }).join('; ') + '.' }));
      if (j.checkedAtUtc) p.appendChild(el('p', { class: 'muted', text: 'Rights last checked: ' + fmtTime(j.checkedAtUtc) }));
      p.appendChild(table(rows, [
        { key: 'title', label: 'Component', wrap: true }, { key: 'state', label: 'State', type: 'cat' },
        { key: 'missing', label: 'Missing rights', wrap: true, cls: function (c) { return (c.missing || []).length ? 'c-danger' : ''; }, render: function (c) { return optionalMissingText(c); } },
        { key: 'script', label: 'How to add it', wrap: true, render: function (c) { return c.script || c.how; } }]));
      if (rows.length) p.appendChild(el('h3', { text: 'Each component: what it does, its rights and the command' }));
      rows.forEach(function (c) {
        p.appendChild(el('details', null, el('summary', { text: c.title + ': ' + c.state }),
          el('p', { text: c.what }),
          (c.switchedOnBy || []).length ? el('p', { text: 'Switched on by: ' + c.switchedOnBy.join(', ') }) : null,
          (c.rights || []).length ? table(c.rights, [{ key: 'right', label: 'Right', wrap: true }, { key: 'scope', label: 'Where', wrap: true }, { key: 'feature', label: 'What it is for', wrap: true }, { key: 'state', label: 'State', type: 'cat', cls: function (r) { return r.state === 'missing' ? 'c-danger' : ''; } }]) : null,
          c.command ? el('pre', { text: c.command }) : el('p', { text: c.how }), c.command ? scriptDocLink(c.script) : null));
      });
    });
  }

  function drawWorker(p) {
    p.appendChild(guideMore('The hybrid worker is a small program on a domain-joined Windows server in your network: it writes the tags of AD-synced users in Active Directory and reads AD group members for the rules. To add one, follow "Add a worker" below.',
      'It runs as the scheduled task \'EntraPolicySuite Hybrid Worker\' every 5 minutes, as its gMSA, and talks to Entra Policy Suite only through the database - nothing comes in to it. It needs no password.'));
    return api('GET', '/api/worker').then(function (j) {
      var admin = isRole('Admin');
      // the workers
      p.appendChild(el('h3', { text: 'Workers' }));
      var bad = (j.workers || []).filter(function (w) { return w.stale || w.taskProblem || w.behind; });
      if (!(j.workers || []).length) p.appendChild(el('div', { class: 'bar bar-warn', text: 'No hybrid worker has reported yet. Tags of AD-synced users wait in the queue below until one runs - add one with the steps further down.' }));
      bad.forEach(function (w) { p.appendChild(el('div', { class: 'bar bar-warn', text: workerLine(w, j.staleMinutes) })); });
      p.appendChild(table(j.workers || [], [
        { key: 'name', label: 'Worker' }, { key: 'machine', label: 'Machine' }, { key: 'environment', label: 'AD environment', type: 'cat', render: function (w) { return w.environment || 'default'; } },
        { key: 'adDomain', label: 'AD domain', render: function (w) { return (w.adDomain || 'not reported yet') + (w.adServer ? ' (' + w.adServer + ')' : ''); } },
        { key: 'runAs', label: 'Runs as' }, { key: 'hostType', label: 'Host', type: 'cat' },
        { key: 'taskState', label: 'Scheduled task', type: 'cat', cls: function (w) { return w.taskProblem ? 'c-danger' : ''; }, render: function (w) { return (w.taskState || 'not reported yet') + (w.taskEnabled === false ? ' (disabled)' : '') + (w.taskLastResult ? ' - last result ' + w.taskLastResult : ''); } },
        { key: 'taskNextRunUtc', label: 'Next run', type: 'date' },
        { key: 'version', label: 'Version', cls: function (w) { return w.behind ? 'c-warning' : ''; }, render: function (w) { return w.version + (w.behind ? ' (behind ' + j.release + ')' : ''); } },
        { key: 'lastSeenUtc', label: 'Last report', type: 'date', cls: function (w) { return w.stale ? 'c-danger' : 'c-good'; } },
        { key: 'lastResult', label: 'Last cycle', wrap: true },
        // WORKER-UPD (2.0.102): the worker's daily update (a task as SYSTEM; follows the version this install runs)
        { key: 'updateResult', label: 'Daily update', wrap: true, cls: function (w) { return /^(refused|switched back|failed)/.test(w.updateResult || '') ? 'c-danger' : ''; },
          render: function (w) { return w.updateResult ? w.updateResult + (w.updateAtUtc ? ' (' + fmtTime(w.updateAtUtc) + ')' : '') : 'Not set up yet - run Install-EpsHybridWorker.ps1 once on the worker to add its daily update'; } }], { empty: 'No hybrid worker has reported.' }));
      // the queue
      p.appendChild(el('h3', { text: 'AD changes for the worker' }));
      var by = {}; (j.counts || []).forEach(function (c) { by[c.status] = (by[c.status] || 0) + c.count; });
      p.appendChild(el('div', { class: 'cards' }, card(by.Queued || 0, 'waiting'), card(by.Claimed || 0, 'being written now'), card(by.Done || 0, 'written and read back'), card(by.Failed || 0, 'failed', (by.Failed || 0) > 0)));
      (j.environmentsWithoutWorker || []).forEach(function (e) { p.appendChild(el('div', { class: 'bar bar-warn', text: 'AD environment ' + e + ' has no worker that reports: its changes wait. Install one with -Environment ' + e + '.' })); });
      if ((j.perDay || []).length) p.appendChild(el('details', null, el('summary', { text: 'Per day (14 days)' }), table(j.perDay, [{ key: 'day', label: 'Day' }, { key: 'queued', label: 'Queued', type: 'num' }, { key: 'done', label: 'Written', type: 'num' }, { key: 'superseded', label: 'Not needed (a newer value came)', type: 'num' }, { key: 'failed', label: 'Failed', type: 'num' }], { sort: 'day', dir: -1 })));
      var pkgCols = [{ key: 'packageId', label: '#', type: 'num' }, { key: 'upn', label: 'User' }, { key: 'attribute', label: 'Attribute', type: 'cat' }, { key: 'value', label: 'Value', wrap: true },
        { key: 'environment', label: 'Environment', type: 'cat' }, { key: 'attempts', label: 'Tries', type: 'num' }, { key: 'queuedAtUtc', label: 'Queued', type: 'date' }];
      p.appendChild(el('h3', { text: 'Failed' }));
      var fcols = pkgCols.concat([{ key: 'error', label: 'Why', wrap: true }, { key: 'doneAtUtc', label: 'Failed at', type: 'date' }]);
      if (admin) fcols.push({ key: '_r', label: '', render: function (r) {
        if (r.retried) return el('span', { class: 'smeta', text: 'tried again' });
        if (!r.canRetry) return el('span', { class: 'smeta', text: 'not retried (it did not match what was recorded)' });
        return el('button', { type: 'button', class: 'secondary', text: 'Try again', onclick: function () {
          withReason('Try again: ' + r.upn + ' ' + r.attribute, 'A new change and a new work package for the same user, attribute and value; the failed ones stay in the history. A worker takes it on its next cycle.', function (reason) { return api('POST', '/api/worker/retry', { packageId: r.packageId, reason: reason }); }); } }); } });
      // ADMIN-WALK: several at once (only those that can be tried again)
      var retryBulk = admin ? [{ label: 'Try again', run: function (sel) {
        var todo = sel.filter(function (r) { return r.canRetry && !r.retried; });
        if (!todo.length) { notice('None of the selected can be tried again (tried already, or not matching what was recorded).', 'warn'); return; }
        bulkAction('Try again', 'A new change and a new work package for each: the same user, attribute and value; the failed ones stay in the history. A worker takes them on its next cycle.', todo,
          function (r, reason) { return api('POST', '/api/worker/retry', { packageId: r.packageId, reason: reason }); }); } }] : [];
      p.appendChild(table(j.failed || [], fcols, { sort: 'doneAtUtc', dir: -1, empty: 'No AD change failed.', bulk: retryBulk }));
      p.appendChild(el('h3', { text: 'Waiting' }));
      p.appendChild(table(j.waiting || [], pkgCols.concat([{ key: 'status', label: 'State', type: 'cat' }, { key: 'claimedBy', label: 'Taken by' }]), { sort: 'queuedAtUtc', dir: 1, empty: 'Nothing waits for the worker.' }));
      // the connection test
      p.appendChild(el('h3', { text: 'Connection test' }));
      p.appendChild(el('div', { class: 'guide', text: 'Asks a worker, on its next cycle, what it is connected to: the domain, the domain controller, the account it runs as, and whether it can read AD users. It reads AD only - nothing is written.' }));
      if (admin) {
        var envs = [''].concat((j.environments || []).map(function (e) { return e.environment; }).filter(function (v, i, a) { return a.indexOf(v) === i; }));
        var es = el('select', { 'aria-label': 'AD environment' }, envs.map(function (e) { return el('option', { value: e, text: e || 'any worker' }); }));
        p.appendChild(el('div', { class: 'toolbar' }, envs.length > 1 ? es : null, el('button', { type: 'button', text: 'Test connection', onclick: function () {
          // ADMIN-WALK: the page follows the test and shows the worker's answer when it comes (no reload needed)
          withReason('Test the hybrid worker connection', 'A read-only request; a worker' + (es.value ? ' of ' + es.value : '') + ' answers on its next cycle (every 5 minutes). This page shows the answer when it comes.', function (reason) {
            var sent = new Date(Date.now() - 60000).toISOString();
            return api('POST', '/api/worker/test', { environment: es.value, reason: reason }).then(function (x) { workerTestFollow(sent, 0); return x; }); }, { readOnly: true }); } })));
      }
      p.appendChild(table(j.tests || [], [{ key: 'queuedAtUtc', label: 'Asked', type: 'date' }, { key: 'requestedBy', label: 'By' }, { key: 'environment', label: 'Environment', type: 'cat' }, { key: 'status', label: 'State', type: 'cat', cls: stCell('status'), render: stateCol('status') },
        { key: 'worker', label: 'Answered by' }, { key: 'answer', label: 'Answer', wrap: true, render: function (t) { return t.answer || (t.status === 'Queued' ? 'waiting for the next worker cycle' : ''); } }], { sort: 'queuedAtUtc', dir: -1, empty: 'No test yet.' }));
      // add a worker
      p.appendChild(el('h3', { text: 'Add a worker' }));
      p.appendChild(el('div', { class: 'guide', text: 'Three steps, in this order. Each script is one self-contained file from invardia.com/support/eps/ - no module. The values of this install are filled in; replace what is in <angle brackets>. With several AD forests or domains, install one worker per environment (-Environment) and list the environments in Settings > Hybrid worker.' }));
      (j.setup || []).forEach(function (s) {
        var code = el('pre', { class: 'log', text: s.command });
        p.appendChild(el('div', { class: 'card' },
          el('div', { class: 'lbl', text: 'Step ' + s.step + ': ' + s.script + ' - ' + s.where }),
          el('p', { text: s.what }), el('p', { class: 'smeta', text: 'Needs: ' + s.needs }), code,
          el('button', { type: 'button', class: 'secondary', text: 'Copy', onclick: function () { if (navigator.clipboard) navigator.clipboard.writeText(s.command).then(function () { status('Copied step ' + s.step + '.'); }); } }), scriptDocLink(s.script)));
      });
      // the AD environments (P14)
      p.appendChild(el('h3', { text: 'AD environments' }));
      p.appendChild(el('p', null, (j.environments || []).length ? 'Changes go to the worker of their user\'s environment: ' : 'One AD: every worker takes every change. For several forests or domains, set ',
        (j.environments || []).length ? (j.environments || []).map(function (e) { return e.suffix + ' -> ' + e.environment; }).join(', ') + '. ' : null,
        el('a', { href: '#settings/HybridWorker', text: 'Settings > Hybrid worker' }), (j.environments || []).length ? ' changes it.' : '.'));
      if ((j.environmentErrors || []).length) p.appendChild(el('div', { class: 'bar bar-warn', text: 'Not read (not "<upn suffix>=<environment>"): ' + j.environmentErrors.join('; ') }));
    });
  }
  // INSTALL-PRO (2.0.86): Administration > License - READ ONLY, as SI's license page (framework §12.25: the update job asks
  // Invardia for the license, verifies and installs it; nobody pastes or uploads one) + "Claim again" (SuperAdmin)
  var LIC_STATE = { none: '', ok: 'within the license', warn: '90 % or more of the license', at: 'at the license', over: 'over the license' };
  function licenseBanner(l) {
    var u = l && l.usage;
    if (!u || ['warn', 'at', 'over'].indexOf(u.state) < 0) return null;
    return el('div', { class: 'bar bar-warn' }, el('strong', { text: 'License: ' }), u.message + ' ', el('a', { href: '#license', text: 'License' }));
  }
  // WHATS-NEW-1 (framework; owner 2026-11-13 "all must have same"): Invardia's shared renderer (whatsnew/whats-new.js +
  // .css, embedded UNCHANGED) draws every release's card from GET /api/whatsnew - the same words as invardia.com and GitHub.
  // The "New" badge on Help > What's new shows after an update until this page is opened once (the renderer keeps that).
  var WN_OPTS = { productName: 'Entra Policy Suite', product: 'entrapolicysuite' };
  var wnNew = false;
  function wnModule() {
    if (!document.querySelector('link[data-wn]')) document.head.appendChild(el('link', { rel: 'stylesheet', href: 'whatsnew/whats-new.css', 'data-wn': '1' }));
    return import('./whatsnew/whats-new.js');
  }
  function loadWhatsNewBadge() {
    Promise.all([api('GET', '/api/whatsnew'), wnModule()]).then(function (r) {
      var was = wnNew; wnNew = !!r[1].shouldShowNewBadge(r[0].files || [], WN_OPTS);
      if (wnNew !== was) drawTabs();
    }).catch(function () { });
  }
  function drawWhatsNew(p) {
    var box = el('div'); p.appendChild(box);
    Promise.all([api('GET', '/api/whatsnew'), wnModule()]).then(function (r) {
      // markSeen: only what the renderer could show is marked seen (a damaged newest file keeps the badge)
      r[1].renderWhatsNew(box, r[0].files || [], { productName: WN_OPTS.productName, product: WN_OPTS.product, markSeen: true });
      if (wnNew) { wnNew = false; drawTabs(); }
    }).catch(function (e) { box.appendChild(el('div', { class: 'empty', text: "What's new could not be loaded: " + e.message })); });
  }
  function drawLicense(p) {
    return api('GET', '/api/license').then(function (l) {
      var b = licenseBanner(l); if (b) p.appendChild(b);
      p.appendChild(el('div', { class: 'guide', text: l.howTo }));
      var rows = [['Edition', l.editionText], ['Status', (l.status === 'Missing' ? 'no license (Community)' : l.status) + (l.reason ? ' - ' + l.reason : '')]];
      if (l.customer) rows.push(['Licensed to', l.customer]);
      if (l.validTo) rows.push(['Valid', (l.validFrom || '') + ' to ' + l.validTo + (l.graceUntil ? ' (grace until ' + l.graceUntil + ')' : '')]);
      if (l.licenseId) rows.push(['License id', l.licenseId]);
      rows.push(['Tenant', (l.tenantId || '-') + (l.status === 'Valid' || l.status === 'Grace' ? (l.boundHere ? ' (the license names it)' : ' - NOT named by the license') : '')]);
      var u = l.usage || {};
      if (u.cap != null) rows.push(['Users in scope', (u.count == null ? 'not counted yet (after the next user tagging run)' : fmtNum(u.count)) + ' of ' + fmtNum(u.cap) + (u.percent != null ? ' (' + u.percent + ' %)' : '') + (LIC_STATE[u.state] ? ' - ' + LIC_STATE[u.state] : '')]);
      if (l.request) rows.push(['License request', l.request.status + (l.request.message ? ' - ' + l.request.message : '') + (l.request.atUtc ? ' (' + fmtTime(l.request.atUtc) + ')' : '')]);
      if (l.claim) rows.push(['Install key', l.claim.action + (l.claim.message ? ' - ' + l.claim.message : '') + (l.claim.atUtc ? ' (' + fmtTime(l.claim.atUtc) + ')' : '')]);
      // ADMIN-WALK Pro (2026-11-06): one flat list of dt / dd (el() appends one level of array - a list of PAIRS threw
      // "parameter 1 is not of type 'Node'" and the page showed only "Could not load")
      var kv = []; rows.forEach(function (r) { kv.push(el('dt', { text: r[0] }), el('dd', { text: r[1] })); });
      p.appendChild(el('dl', { class: 'kv' }, kv));
      var tb = el('div', { class: 'toolbar' }, el('a', { href: l.buyUrl, target: '_blank', rel: 'noopener', text: l.edition === 'community' ? 'Pro and the trial at invardia.com' : 'Upgrade or renew at invardia.com' }));
      if (isRole('SuperAdmin') && l.claimAgain) tb.appendChild(el('button', { type: 'button', class: 'secondary', text: 'Claim again', onclick: function () {
        withReason('Claim again', 'Forgets the refused claim or the rejected request; the next update run asks Invardia again. The license itself is not changed.', function (reason) { return api('POST', '/api/license/claim-again', { reason: reason }); }); } }));
      p.appendChild(tb);
      p.appendChild(el('h3', { text: 'Pro features' }));
      p.appendChild(el('p', { class: 'smeta', text: 'Everything Entra Policy Suite does today stays in Community. Pro adds these; they switch on with a valid Pro license or the trial for this tenant.' }));
      // ADMIN-WALK Pro (2026-11-06): the page names, and a licensed feature this release does not have yet says so
      p.appendChild(table(l.features || [], [{ key: 'label', label: 'Feature', render: function (f) { return f.label || f.name; } },
        { key: 'enabled', label: 'On here', type: 'cat', render: function (f) { return !f.enabled ? 'no' : (f.inRelease === false ? 'licensed - comes in a later release' : 'yes'); } },
        { key: 'why', label: 'Why', wrap: true }], { sort: 'label', dir: 1, empty: 'No Pro feature.' }));
    });
  }
  // the Pro code (pro/<feature>.js) is loaded ONLY for a feature the server says is on for this install - never otherwise
  var PRO_LOADED = {};
  function loadProFeatures(m) {
    (m.proFeatures || []).forEach(function (f) {
      if (!/^[a-z-]{2,40}$/.test(f) || PRO_LOADED[f]) return;
      PRO_LOADED[f] = true;
      var s = document.createElement('script'); s.src = 'pro/' + f + '.js'; s.defer = true; s.onerror = function () { /* this release ships no page for it */ };
      document.head.appendChild(s);
    });
  }
  // SECIMG-1 pure begin
  // SECIMG-1 (2.1.74, owner 2026-11-25: "it must also go into each solutions, so we have a Baseline Image Security Update
  // release log menu item"; his name for it "Security image release overview"): the words of the page for the values of the route.
  // PURE, and framework SAME-1 (the values as Invardia gives them): nothing is computed here - a value the route does not give is "not recorded", never a guess.
  var SECIMG_DAYS = [7, 30, 90, 365];
  var SECIMG_NONE = 'not recorded';
  function secImgDays(v) { var n = parseInt(v, 10); return SECIMG_DAYS.indexOf(n) >= 0 ? n : 90; }
  function secImgVersion(v) { return v === null || v === undefined || v === '' ? 'detected - no release yet' : String(v); }
  function secImgRingAt(r, n) { var g = ((r && r.rings) || []).filter(function (x) { return x && x.ring === n; })[0]; return g && g.at ? g.at : null; }
  function secImgTimeText(iso, fmt) { return iso ? fmt(iso) : SECIMG_NONE; }
  function secImgHours(v, fmt) { return v === null || v === undefined || v === '' || isNaN(Number(v)) ? SECIMG_NONE : fmt(v); }
  function secImgRing(v) { return v === null || v === undefined || v === '' ? SECIMG_NONE : 'Ring ' + v; }
  function secImgYesNo(v) { return v === true ? 'Yes' : v === false ? 'No' : SECIMG_NONE; }
  function secImgEmpty(d) { return 'No security image releases in the last ' + d + ' days'; }
  // SECIMG-1 pure end
  var PAGES = [
    { id: 'overview', label: 'Overview', role: 'Reader', draw: function (p) {
      // ADMIN-WALK: an install that is not set up yet says so first, with the way there (Get started)
      var setupBar = el('div'); p.appendChild(setupBar);
      // INSTALL-PRO: the Pro Business cap - a warning at 90 % and at / over the cap (nothing stops)
      var licBar = el('div'); p.appendChild(licBar);
      api('GET', '/api/license').then(function (l) { var b = licenseBanner(l); if (b) licBar.appendChild(b); }).catch(function () { });
      // WIZARD-1 (2.1.89): the Get Started counts - "done" computed by the server from the data, the same as the menu badge
      api('GET', '/api/getstarted').then(function (g) {
        if (g.requiredOpen) {
          // 2.1.90 UX-B (owner 2026-12-05), on the Get Started steps (2.1.92): the bar names the next open required step and
          // what is open in it - "Finish setup - next: 3. Mail sender and alert recipients - no alert recipient", a link to it
          var nx = (g.openRequired || [])[0] || (g.steps || []).filter(function (s) { return s.required && !s.done; })[0];
          var nxText = nx ? nx.n + '. ' + nx.title : '';
          setupBar.appendChild(el('div', { class: 'bar bar-warn' }, el('strong', { text: 'Finish setup - next: ' }), nx ? el('a', { href: '#start/' + nx.key, text: nxText }) : null,
            el('span', { text: (nx && nx.why ? ' - ' + nx.why : '') + '. ' + fmtNum(g.done) + ' of ' + fmtNum(g.total) + ' steps done, ' + fmtNum(g.requiredOpen) + ' required still open. ' }), el('a', { href: '#start', text: 'Open Get started' })));
        }
      }).catch(function () { /* the overview still shows */ });
      // framework §12.5 PENDING-1: one line per thing that waits for you, with its link (the same counts as the red menu marks)
      var waitBar = el('div'); p.appendChild(waitBar);
      api('GET', '/api/attention').then(function (a) {
        paintAttention(a);
        // 2.1.90 UX-A: the runs line opens the list of WHAT failed and why (#runs/attention), not the whole run history
        var go = { queue: ['#queue', 'Open the commit queue'], tamper: ['#tamper', 'Open Tamper'], runs: ['#runs/attention', 'See what failed and why'], worker: ['#worker', 'Open Hybrid worker'] };
        Object.keys(go).forEach(function (k) { var n = parseInt(a[k], 10) || 0; if (n) waitBar.appendChild(el('div', { class: 'bar bar-block' }, el('span', { class: 'nav-block-badge', text: String(n) }), ' ' + attWords(k, n) + '. ', el('a', { href: go[k][0], text: go[k][1] }))); });
      }).catch(function () { });
      return api('GET', '/api/overview').then(function (o) {
        p.appendChild(el('div', { class: 'cards' },
          card(o.tamperOpen, 'open tamper events (tag changes not made by the engine)', o.tamperOpen > 0, '#tamper'), card(o.tamperOpenHigh, 'of them HIGH', o.tamperOpenHigh > 0, '#tamper'),
          card(o.userRules, 'user tag rules enabled', false, '#rules/User'), card(o.deviceRules, 'device tag rules enabled', false, '#rules/Device'),
          card(o.requestsOpen, 'job requests waiting or running', false, '#jobs'), card(o.workPackagesQueued, 'AD changes queued for the worker', false, '#worker')));
        p.appendChild(el('h3', { text: 'The last run of each job' }));
        p.appendChild(table(o.lastRuns, [
          { key: 'Job', label: 'Job', type: 'cat', render: function (r) { return jobName(r.Job); } }, { key: 'Mode', label: 'Mode', type: 'cat', render: function (r) { return modeName(r.Mode); } }, { key: 'Status', label: 'Status', type: 'cat', cls: stCell('Status') },
          // ADMIN-WALK-2: each row opens its run (its log and counts)
          { key: 'StartedAtUtc', label: 'Started', type: 'date', render: function (r) { return r.RunId ? el('a', { href: '#run/' + r.RunId, title: 'Open this run', text: fmtTime(r.StartedAtUtc) }) : fmtTime(r.StartedAtUtc); } }, { key: 'Objects', label: 'Objects', type: 'num' }, { key: 'Planned', label: 'Planned', type: 'num' },
          { key: 'Applied', label: 'Applied', type: 'num' }, { key: 'Failed', label: 'Failed', type: 'num' }, { key: 'HeldReason', label: 'Held because', wrap: true }], { empty: 'No job has run yet.' }));
        // WORKER-GUI: one line per worker here; the details on Administration > Hybrid worker
        p.appendChild(el('h3', { text: 'Hybrid worker' }));
        var ws = o.workers || [], late = ws.filter(function (w) { return (Date.now() - new Date(w.LastSeenUtc).getTime()) / 60000 > (o.workerStaleMinutes || 15); });
        p.appendChild(el('p', { class: !ws.length || late.length || o.workPackagesFailed ? 'c-warning' : '' },
          !ws.length ? 'No hybrid worker has reported - AD-synced users wait for one. ' : fmtNum(ws.length) + ' worker(s), ' + (late.length ? fmtNum(late.length) + ' LATE (' + late.map(function (w) { return w.WorkerName; }).join(', ') + ')' : 'all reporting') + '; ',
          ws.length ? fmtNum(o.workPackagesQueued) + ' AD change(s) waiting, ' + fmtNum(o.workPackagesFailed) + ' failed in 7 days. ' : null,
          el('a', { href: '#worker', text: 'Hybrid worker page' })));
        // SQLADMIN-PERSON-1 (framework, 2026-11-24): persons with STANDING membership in the SQL server's admin group - a count only, never a name
        var sap = o.sqlAdminPersons;
        if (sap && sap.checked && sap.count > 0) {
          p.appendChild(el('h3', { text: 'Database admin group' }));
          p.appendChild(el('p', { class: 'c-warning', text: fmtNum(sap.count) + ' person account(s) are permanent members of the database admin group, with full database rights. Entra Policy Suite needs none. Give people database access just in time with Privileged Identity Management for Groups instead.' }));
        }
        // UPLINK-1 / SUPPORT-LINK-1 (owner 2026-11-10): the Invardia support link and the support state Invardia reported (shown only - no access is granted from it)
        p.appendChild(el('h3', { text: 'Invardia support link' }));
        p.appendChild(el('p', { class: 'muted', text: 'Sends Entra Policy Suite\'s health and run results to Invardia support, so support can see problems and updates can roll out.' }));
        var ul = o.uplink || {}, su = o.support;
        p.appendChild(el('p', { text: 'Last cycle: ' + (ul.last || 'the Invardia support link has not run yet') + (ul.heartbeatUtc ? ' - last heartbeat ' + fmtTime(ul.heartbeatUtc) : '') }));
        p.appendChild(el('p', { class: su && su.Active ? 'c-danger' : null, text: 'Invardia support: ' + (!su ? 'none reported' :
          (su.Active ? 'OPEN until ' + fmtTime(su.MaxUntilUtc) + (su.TicketNumber ? ', ticket ' + su.TicketNumber : '') + (su.AccessLevel ? ', level ' + su.AccessLevel : '') + (su.OpenedBy ? ', opened by ' + su.OpenedBy : '') + (su.Reason ? ' (' + su.Reason + ')' : '')
            : (su.State === 'open' ? 'ended ' + fmtTime(su.MaxUntilUtc) : 'closed') + ' - as reported ' + fmtTime(su.LastSeenUtc)) +
          '. Recorded only: Entra Policy Suite grants no access from it.') }));
        // MAIL-RETRY (2.1.74, Invardia 2026-11-26): a fix by Invardia Support whose mail to you did not go out - sent again for 7 days, then given up
        var sn = o.supportNotices;
        if (sn && (sn.pending > 0 || sn.givenUp > 0)) {
          p.appendChild(el('p', { class: sn.givenUp > 0 ? 'c-warning' : null, text: (sn.pending > 0 ? fmtNum(sn.pending) + ' mail(s) about a fix by Invardia Support could not be sent yet - sent again every hour. ' : '') +
            (sn.givenUp > 0 ? fmtNum(sn.givenUp) + ' mail(s) about a fix by Invardia Support were never sent (given up after 7 days; the oldest fix ' + fmtTime(sn.givenUpOldestUtc) + '). ' : '') }, el('a', { href: '#audit', text: 'See the audit trail' })));
        }
        document.getElementById('statusCounts').textContent = '';
        var sc = document.getElementById('statusCounts');
        if (o.tamperOpen) sc.appendChild(el('span', { class: 'c-danger', text: fmtNum(o.tamperOpen) + ' open tamper event(s)' }));
      });
    } },
    { id: 'start', label: 'Get Started', role: 'Reader', draw: function (p, arg) { return drawGetStarted(p, arg); } },
    { id: 'v1import', label: 'Import v1', role: 'SuperAdmin', draw: function (p) { return drawV1Import(p); } },
    { id: 'tamper', label: 'Tamper', role: 'Reader', draw: function (p) {
      p.appendChild(el('div', { class: 'guide', text: 'Changes to watched tags that Entra Policy Suite did not make. Accept one that was legitimate, or Restore: its value is written back at the next run. Both need a reason and are audited.' }));
      // SEC-08 row 10: the external Azure Monitor alarm's inputs as a file for Deploy-EpsAzureMonitorAlerts.ps1 -InputFile (no database right)
      if (isRole('Admin')) p.appendChild(el('p', null, el('button', { type: 'button', class: 'secondary', text: 'Download the alarm inputs', onclick: function () {
        api('GET', '/api/tamper/alarm-inputs').then(function (j) {
          var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(j, null, 2)], { type: 'application/json' })); a.download = 'eps-alarm-inputs.json';
          document.body.appendChild(a); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
        });
      } }), ' The break-glass accounts, the watched tag attributes and the known writers, as one file for the external Azure Monitor alarm (Deploy-EpsAzureMonitorAlerts.ps1 -InputFile). Download it again after any of them change.'));
      return api('GET', '/api/tamper').then(function (j) {
        var cols = [{ key: 'FoundAtUtc', label: 'Found', type: 'date' }, { key: 'Severity', label: 'Severity', type: 'cat', cls: function (r) { return 'sev-' + r.Severity; } },
          { key: 'Status', label: 'Status', type: 'cat' }, { key: 'ObjectType', label: 'Type', type: 'cat' },
          { key: 'ObjectName', label: 'Object', render: function (r) { return el('a', { href: '#changes/q:' + encodeURIComponent(textOf(r.ObjectName)), title: 'its tag changes', text: textOf(r.ObjectName) }); } },
          // GUI-WALK round 2: the TAG (Classification) first; the attribute (extensionAttribute6) is its tooltip
          { key: 'TagType', label: 'Tag', type: 'cat', render: function (r) { return el('span', { title: textOf(r.Attribute), text: textOf(r.TagType) || textOf(r.Attribute) }); } }, { key: 'OldValue', label: 'Was' }, { key: 'NewValue', label: 'Now' },
          { key: 'Initiator', label: 'Changed by' }, { key: 'Detail', label: 'What it means', wrap: true }, { key: 'ResolvedBy', label: 'Resolved by' }];
        // ADMIN-WALK-2 (1366 px): Accept / Restore FIRST, so they are never cut off at the right edge
        if (isRole('Admin')) cols.unshift({ key: '_act', label: 'Action', nowrap: true, render: function (r) {
          if (r.Status !== 'Open') return null;
          return el('span', null,
            el('button', { type: 'button', class: 'secondary', text: 'Accept', onclick: function () { withReason('Accept this change', r.ObjectName + ': ' + r.Attribute + ' = ' + r.NewValue + '. It stays as it is; the event closes at the next monitor run.', function (reason) { return api('POST', '/api/tamper/' + r.EventId + '/accept', { reason: reason }); }); } }), ' ',
            el('button', { type: 'button', text: 'Restore', onclick: function () { withReason('Restore the value', r.ObjectName + ': ' + r.Attribute + ' goes back to the tagged value at the next monitor run.', function (reason) { return api('POST', '/api/tamper/' + r.EventId + '/restore', { reason: reason }); }); } }));
        } });
        var openOnly = function (sel) { return sel.filter(function (r) { return r.Status === 'Open'; }); };
        p.appendChild(table(j.rows, cols, { sort: 'FoundAtUtc', dir: -1, empty: 'No foreign change found.', bulk: isRole('Admin') ? [
          { label: 'Accept', run: function (sel) { var t = openOnly(sel); if (!t.length) { notice('None of the selected changes is open.'); return; } bulkAction('Accept changes', 'They stay as they are; the events close at the next monitor run.', t, function (r, reason) { return api('POST', '/api/tamper/' + r.EventId + '/accept', { reason: reason }); }); } },
          { label: 'Restore', run: function (sel) { var t = openOnly(sel); if (!t.length) { notice('None of the selected changes is open.'); return; } bulkAction('Restore values', 'Its value is written back at the next monitor run.', t, function (r, reason) { return api('POST', '/api/tamper/' + r.EventId + '/restore', { reason: reason }); }); } }] : [] }));
      });
    } },
    { id: 'runs', label: 'Runs', role: 'Reader', draw: function (p, arg) {
      // 2.1.90 UX-A (owner 2026-12-05 "here it is red, but what is the problem"): #runs/attention (where the red count
      // links) - and #runs when something needs attention - starts with "Needs your attention (n)": one line per run,
      // what failed, why, and the way out. #runs/<Job> opens the list filtered as before.
      var att = arg === 'attention', jobArg = att ? '' : (arg || '');
      var attHost = el('div'); p.appendChild(attHost);
      var attP = drawAttentionBox(attHost, att);
      // ADMIN-WALK: the job filter lists EVERY job (from /api/jobs), not four; #runs/<Job> opens it filtered
      return api('GET', '/api/jobs').then(function (j) { return ['Tick'].concat(j.rows.map(function (r) { return r.Job; })); }).catch(function () { return Object.keys(JOB_NAMES); }).then(function (jobs) {
        // the background checks (the engine check every 5 minutes, configuration changes, support access, sign-in methods,
        // the tamper monitor) fill the list - hidden unless ticked (a job picked in the filter is always shown)
        var showBg = store.get('eps.runs.background', '0') === '1';
        var bg = el('input', { type: 'checkbox', id: 'runsShowBg' }); bg.checked = showBg;
        var listHost = el('div');
        var drawList = function () {
          clear(listHost).appendChild(pagedTable('/api/runs', [{ key: 'job', label: 'Job', options: [''].concat(jobs), value: jobArg }, { key: 'status', label: 'Status', options: ['', 'Running', 'Succeeded', 'Failed', 'Held', 'PartlyFailed', 'Cancelled'], optionText: stateOptionText(['Running', 'Succeeded', 'Failed', 'Held', 'PartlyFailed', 'Cancelled']) }, { key: 'background', hidden: true, value: bg.checked ? '1' : '0' }], [
            { key: 'StartedAtUtc', label: 'Started', type: 'date', render: function (r) { return el('a', { href: '#run/' + r.RunId, title: 'Open this run (its log and what went wrong)', text: fmtTime(r.StartedAtUtc) }); } }, { key: 'Job', label: 'Job', type: 'cat', render: function (r) { return jobName(r.Job); } }, { key: 'Mode', label: 'Mode', type: 'cat', render: function (r) { return modeName(r.Mode); } },
            { key: 'Status', label: 'Status', type: 'cat', cls: stCell('Status'), render: function (r) { return stateName(r.Status) + (r.AckedAtUtc ? ' (seen)' : ''); } }, { key: 'Objects', label: 'Objects', type: 'num' }, { key: 'Planned', label: 'Planned', type: 'num' },
            { key: 'Overwrites', label: 'Overwrites', type: 'num' }, { key: 'Applied', label: 'Applied', type: 'num' }, { key: 'Failed', label: 'Failed', type: 'num' },
            { key: 'HeldReason', label: 'Held / failed because', wrap: true }, { key: '_RunId', label: '', render: function (r) { return el('a', { href: '#run/' + r.RunId, text: 'details' }); } }]));
        };
        bg.addEventListener('change', function () { store.set('eps.runs.background', bg.checked ? '1' : '0'); drawList(); });
        p.appendChild(el('div', { class: 'toolbar' }, el('label', { for: 'runsShowBg' }, bg, ' Show background checks (the engine check, configuration changes, support access, sign-in methods, the tamper monitor)')));
        p.appendChild(listHost); drawList();
        return attP;
      });
    } },
    { id: 'changes', label: 'Tag changes', role: 'Reader', draw: function (p, arg) {
      // ADMIN-WALK: no free-text run id box - a run's page links here (#changes/<runId>), the Tamper page per object
      // (#changes/q:<name>); with a run picked it says so and offers all changes
      // 2.1.90 UX-A: #changes/<runId>/<Status> opens one run's changes with that status picked ("Show the n failed tag writes")
      var a0 = arg || '', a1 = a0.split('/'), runPick = /^[0-9a-fA-F-]{36}$/.test(a1[0]) ? a1[0] : '', qPick = a0.indexOf('q:') === 0 ? a0.substring(2) : '';
      var CHANGE_STATUSES = ['', 'Planned', 'Applied', 'Failed', 'Skipped', 'Queued'], stPick = runPick && CHANGE_STATUSES.indexOf(a1[1] || '') > 0 ? a1[1] : '';
      if (runPick) p.appendChild(el('div', { class: 'bar bar-info' }, 'The changes of one run' + (stPick ? ' with status ' + stPick : '') + '. ', el('a', { href: '#run/' + runPick, text: 'The run' }), ' · ', stPick ? el('a', { href: '#changes/' + runPick, text: 'All its changes' }) : null, stPick ? ' · ' : null, el('a', { href: '#changes', text: 'All changes' })));
      p.appendChild(pagedTable('/api/changes', [{ key: 'q', label: 'Search object, value, persona', value: qPick }, { key: 'status', label: 'Status', options: CHANGE_STATUSES, value: stPick, optionText: stateOptionText(['Planned', 'Applied', 'Failed', 'Skipped', 'Queued']) }].concat(runPick ? [{ key: 'runId', hidden: true, value: runPick }] : []), [
        // ADMIN-WALK-2: the date on one line and linked to its run; a device row shows no "persona" (personas are users')
        { key: 'AtUtc', label: 'When', type: 'date', render: function (r) { return r.RunId ? el('a', { href: '#run/' + r.RunId, title: 'Open the run that made this change', text: fmtTime(r.AtUtc) }) : fmtTime(r.AtUtc); } }, { key: 'ObjectType', label: 'Type', type: 'cat' }, { key: 'ObjectName', label: 'Object' }, { key: 'Directory', label: 'Written to', type: 'cat' },
        { key: 'TagType', label: 'Tag type', type: 'cat', render: function (r) { return el('span', { title: textOf(r.Attribute), text: textOf(r.TagType) || textOf(r.Attribute) }); } }, { key: 'OldValue', label: 'Was' }, { key: 'NewValue', label: 'Now' },
        { key: 'Reason', label: 'Why', type: 'cat' }, { key: 'Persona', label: 'Persona (users)', render: function (r) { return r.ObjectType === 'Device' ? '' : textOf(r.Persona); } }, { key: 'Status', label: 'Status', type: 'cat', cls: stCell('Status'), render: stateCol('Status') }, { key: 'Via', label: 'Via', type: 'cat' }, { key: 'Error', label: 'Error', wrap: true }],
        { exportPath: '/api/changes/export' }));
      return Promise.resolve();
    } },
    { id: 'rules', label: 'Tagging Rules', role: 'Reader', draw: function (p, arg) {
      // ADMIN-WALK-2: #rules/<User|Device>/<ruleId> opens that rule (the "set by rule #n" links)
      var parts = String(arg || '').split('/'), ot = parts[0] === 'Device' ? 'Device' : 'User';
      if (/^\d+$/.test(parts[1] || '')) RULES.sel = { id: Number(parts[1]) };
      return api('GET', '/api/rules?objectType=' + ot).then(function (j) { drawRules(p, ot, j); });
    } },
    { id: 'identity', label: 'Identity', role: 'Reader', draw: function (p, arg) { return drawIdentity(p, arg); } },
    { id: 'tagtypes', label: 'Tag types', role: 'Reader', draw: function (p) {
      p.appendChild(guideMore('A tag type is one tag Entra Policy Suite writes, each in its own extension attribute. Each card lists the values a rule may set - add a missing one with "Add value" at the end of its list.',
        'A value a rule sets cannot be removed, and two tag types cannot share an attribute. Moving a tag type that rules use to another attribute is a planned move, not a save. Dynamic groups and Conditional Access policies that read a value are not checked here: look before you remove one. A new or removed value waits in the Commit queue when it is on; once committed, the rule editors offer it at once.'));
      queueBanner(p);
      return api('GET', '/api/tagtypes').then(function (j) { drawTagTypes(p, j.rows); });
    } },
    { id: 'queue', label: 'Commit queue', role: 'Reader', draw: function (p) { return drawQueue(p); } },
    { id: 'conditions', label: null, role: 'Reader', draw: function (p) {
      p.appendChild(el('h2', { text: 'Condition types' }));
      p.appendChild(el('div', { class: 'guide', text: 'What a rule can test. Shipped ones come with the product (some are code: group membership, mailbox type, Teams Rooms). Your own are property conditions: any user or device property by its Graph name, compared with the rule\'s target. The next run reads a change; a condition type a rule uses cannot be deleted (switch it off instead).' }));
      queueBanner(p);
      return api('GET', '/api/conditions').then(function (j) { drawConditions(p, j.rows); });
    } },
    { id: 'capolicies', label: 'Conditional Access', role: 'Reader', draw: function (p, arg) {
      if (arg === 'doc') return drawCaDoc(p);
      if (arg === 'templates') return drawCaTemplates(p);
      if (arg === 'updates') return drawCaTemplateUpdates(p);
      if (arg === 'groups') return drawCaGroups(p);
      if (arg) { p.removeChild(p.lastChild); return drawCaPolicy(p, arg); }
      return drawCaPolicies(p); } },
    { id: 'ca', label: 'CA Policy Analyzer', role: 'Reader', draw: function (p, arg) { if (arg && /^policy:/.test(arg)) return drawCa(p, arg.substring(7)); if (arg) { p.removeChild(p.lastChild); return drawCaAnalysis(p, arg); } return drawCa(p); } },
    // SECIMG-1: the Security image release overview - this install's own security image releases as the engine last read
    // them from Invardia. The page calls ONLY this app's own API (GET /api/security-image-releases): never Invardia, never a
    // key (the engine holds it). A read that did not give a list shows its plain words WITH the last good list and its time.
    // MENU-2 (owner 2026-12-04): under Security, named "Release timeline"; the address #secimg stays (old links work)
    { id: 'secimg', label: 'Release timeline', role: 'Reader', draw: function (p, arg) {
      var days = secImgDays(arg);
      p.appendChild(el('div', { class: 'guide', text: 'Each security image release of Entra Policy Suite for this install: when the new base image was detected, when the work started, and when each update ring got it. This list is read from Invardia with every heartbeat (every hour) and once after a security image update.' }));
      var pick = el('select', { 'aria-label': 'Show the releases of the last' }, SECIMG_DAYS.map(function (d) { return el('option', { value: String(d), text: d + ' days' }); }));
      pick.value = String(days);
      pick.addEventListener('change', function () { location.hash = '#secimg/' + pick.value; });
      p.appendChild(el('div', { class: 'toolbar' }, el('label', null, 'Show the last ', pick)));
      return api('GET', '/api/security-image-releases?' + qs({ days: days })).then(function (j) {
        if (j.message) p.appendChild(el('div', { class: 'bar bar-warn', role: 'status', text: j.message }));
        p.appendChild(el('p', { class: 'smeta' }, 'As of ', j.asOf ? timeEl(j.asOf) : SECIMG_NONE));
        var rows = j.rows || [];
        if (!rows.length) { p.appendChild(el('div', { class: 'empty', text: secImgEmpty(j.days || days) })); return; }
        var at = function (iso) { return iso ? timeEl(iso) : SECIMG_NONE; };
        var cols = [{ key: 'version', label: 'Version', render: function (r) { return secImgVersion(r.version); } },
          { key: 'detectedAt', label: 'Detected', render: function (r) { return at(r.detectedAt); } },
          { key: 'startedAt', label: 'Work started', render: function (r) { return at(r.startedAt); } }];
        [0, 1, 2, 3].forEach(function (n) { cols.push({ key: '_ring' + n, label: 'Ring ' + n, render: function (r) { return at(secImgRingAt(r, n)); } }); });
        cols.push({ key: 'hoursToNewestRing', label: 'Hours to the newest ring', render: function (r) { return secImgHours(r.hoursToNewestRing, fmtNum); } },
          { key: 'newestRing', label: 'Newest ring', render: function (r) { return secImgRing(r.newestRing); } },
          { key: 'inProgress', label: 'In progress', render: function (r) { return secImgYesNo(r.inProgress); } },
          { key: 'replaced', label: 'Replaced', render: function (r) { return secImgYesNo(r.replaced); } });
        p.appendChild(table(rows, cols));
      });
    } },
    { id: 'jobs', label: 'Jobs', role: 'Reader', draw: function (p) {
      p.appendChild(el('div', { class: 'guide', text: 'When each job runs, in the install\'s time zone, and Run now. Run now writes a request; the engine starts the job within 5 minutes. For tagging, Preview shows what would change and writes nothing; Apply writes tags (recorded with your name; the engine checks your role first). To try new rules on a few people first, use Tagging > Test runs.' }));
      return Promise.all([api('GET', '/api/jobs'), api('GET', '/api/scopes')]).then(function (both) {
        var j = both[0], scopes = both[1].rows;
        var otOf = { UserTagging: 'User', DeviceTagging: 'Device' };
        // ADMIN-WALK: internal jobs are not offered here (Config applies the web app's saves; PolicyDeploy is not built)
        var rows = j.rows.filter(function (r) { return r.Job !== 'Config' && r.Job !== 'PolicyDeploy'; });
        // ADMIN-WALK-2 N3: the schedule and the next run in ONE zone - the install's (Platform.TimeZone), named in the headers
        var tz = j.timeZone || 'UTC';
        // the schedule and on / off per job (owner 2026-10-31: "i must be able to configure this in the patform") - a picker,
        // never free text (owner 2026-11-05 "too shaky for a text field"). 2.1.90 UX-A (owner 2026-12-05 "where is the run
        // now button"): the wide picker column is gone - "Change..." opens the picker IN PLACE in the Schedule cell
        var schedEditor = function (r, close) {
          var sp = schedPicker(r.Schedule, r.Job);
          var on = el('select', { 'aria-label': jobName(r.Job) + ' on or off' }, el('option', { value: 'true', text: 'On' }), el('option', { value: 'false', text: 'Off' })); on.value = r.Enabled ? 'true' : 'false';
          return el('span', { class: 'schedpick' }, sp.node, ' ', on, ' ', el('button', { type: 'button', class: 'secondary', text: 'Save', onclick: function () {
            var s = sp.read(), en = on.value === 'true';
            withReason(jobName(r.Job) + ': ' + schedText(s) + (en ? '' : ' (off)'), en ? 'The engine starts it on this schedule from its next check (within 5 minutes).' : 'The schedule no longer starts it. Run now still works.', function (reason) {
              return api('PUT', '/api/jobs/' + r.Job + '/schedule', { schedule: s, enabled: en, reason: reason }); },
              // SCHEDULE-SAVE-1: the PUT is a signed Config request (202); once the engine applied it the schedule is READ BACK
              // from the store and the row redrawn with the new value - or the bar says what the store holds instead
              { onResult: function (q) {
                if (q.Status !== 'Done') return;
                api('GET', '/api/jobs').then(function (jj) {
                  var row = (jj.rows || []).filter(function (x) { return x.Job === r.Job; })[0];
                  if (row && textOf(row.Schedule).trim().toLowerCase() === textOf(s).trim().toLowerCase() && !!row.Enabled === en) resultNotice(jobName(r.Job) + ' saved: ' + schedText(row.Schedule) + (row.Enabled ? '' : ' (off)') + (row.NextRunLocal ? ' - next run ' + row.NextRunLocal + ' (' + (jj.timeZone || 'UTC') + ')' : '') + '.');
                  else { noticeClosed = false; notice(jobName(r.Job) + ': the engine reported it applied, but the schedule reads ' + (row ? schedText(row.Schedule) + (row.Enabled ? '' : ' (off)') : 'nothing') + ' - not ' + schedText(s) + '.', 'warn'); }
                  if (current().id === 'jobs') render();
                }).catch(function (e) { noticeClosed = false; notice(jobName(r.Job) + ': saved, but the schedule could not be read back - ' + friendlyError(e), 'warn'); });
              } }); } }), ' ', el('button', { type: 'button', class: 'link', text: 'Cancel', onclick: close }));
        };
        var schedCell = function (r) {
          var txt = el('span', { text: schedText(r.Schedule) });
          if (!isRole('Admin') || !r.Implemented || r.Job === 'CAPolicyAnalyzer') return txt;
          var host = el('span', { class: 'schedcell' }, txt, ' ');
          var link = el('button', { type: 'button', class: 'link', text: 'Change...', title: 'Change when ' + jobName(r.Job) + ' runs, or switch it off' });
          link.addEventListener('click', function () {
            link.hidden = true; txt.hidden = true;
            var ed = schedEditor(r, function () { host.removeChild(ed); link.hidden = false; txt.hidden = false; });
            host.appendChild(ed);
          });
          host.appendChild(link);
          return host;
        };
        // Run now (shared RUN_ONLY / runOnlyNow): every button reads "Run now", the job's own explanation is its tooltip and
        // its confirm text; tagging keeps the scope + Preview / Apply; a job nobody starts by hand says when it runs by itself
        var runCell = function (r) {
          if (!r.Implemented) return null;
          if (r.Job === 'CAPolicyAnalyzer') return el('a', { href: '#ca', title: 'The CA Policy Analyzer runs from its own page (Analyse now / a monitor)', text: 'Run now' });
          var self = el('span', { class: 'smeta', text: selfRunText(r.Schedule) });
          if (!isRole('Admin')) return self;
          var ro = RUN_ONLY[r.Job];
          if (ro) return el('button', { type: 'button', class: 'secondary', title: ro.text + ': ' + ro.what, text: 'Run now', onclick: function () { runOnlyNow(r); } });
          if (!otOf[r.Job]) return self;
          var pick = el('select', { 'aria-label': 'Scope for ' + r.Job }, el('option', { value: '', text: 'everyone' }),
            scopes.filter(function (s) { return s.ObjectType === otOf[r.Job]; }).map(function (s) { return el('option', { value: 'saved:' + s.Name, text: 'scope ' + s.Name }); }), el('option', { value: 'adhoc', text: 'named now ...' }));
          var adhoc = scopeFields(); adhoc.node.hidden = true;
          pick.addEventListener('change', function () { adhoc.node.hidden = pick.value !== 'adhoc'; });
          var run = function (mode) { return function () {
            var body = { mode: mode };
            if (pick.value.indexOf('saved:') === 0) body.scopeName = pick.value.substring(6); else if (pick.value === 'adhoc') body.scope = adhoc.read();
            var who = pick.value ? 'the objects in the scope' : 'EVERYONE';
            withReason((mode === 'Apply' ? 'Apply' : 'Preview') + ': ' + jobName(r.Job) + (pick.value ? ' (scoped)' : ''), mode === 'Apply' ? 'The job CHANGES the directory for ' + who + ' (the mass-change guard still applies).' : 'The job computes every change for ' + who + ' and writes none.', function (reason) { body.reason = reason; return api('POST', '/api/jobs/' + r.Job + '/run', body); }, { readOnly: mode !== 'Apply', feature: mode === 'Apply' ? r.Job : null }); }; };
          return el('span', null, pick, ' ', el('button', { type: 'button', text: 'Preview', title: 'Computes every change and writes none', onclick: run('Preview') }), ' ', el('button', { type: 'button', class: 'danger', text: 'Apply (writes tags)...', title: 'Writes the tags in the directory for the chosen scope', onclick: run('Apply') }), ' ', el('a', { href: '#tagtest/' + otOf[r.Job], text: 'Test runs' }), adhoc.node);
        };
        // 2.1.90 UX-A (owner "here it is red, but what is the problem"): the last REAL run's status (the rule of the red
        // count); a failed one says why and offers the way out - Open the run, Run again (failLine)
        var lastCell = function (r) {
          if (!r.LastStatus) return '';
          var failed = ['Failed', 'PartlyFailed', 'Held'].indexOf(r.LastStatus) >= 0;
          var open = r.LastRunId ? { text: 'Open the run', href: '#run/' + r.LastRunId } : null;
          if (failed && !r.LastAckedAtUtc) {
            var acts = [open, runAgainAction(r.Job, r.LastMode, r.Schedule)];
            if (r.LastStatus === 'PartlyFailed' && r.LastRunId) acts.push({ text: 'Show the failed tag writes', href: '#changes/' + r.LastRunId + '/Failed' });
            return failLine({ Failed: 'Failed', PartlyFailed: 'Partly failed', Held: 'Held' }[r.LastStatus], r.LastError || r.LastHeldReason, acts);
          }
          if (r.LastUnread && !r.LastAckedAtUtc) return failLine('Succeeded, but ' + sourceGapWords(r.LastUnread) + ' could not be read', fmtNum(r.LastUnread.UnknownTags) + ' tag(s) were left as they are, so the Matched counts are too low', [open, { text: 'Tagging Rules', href: '#rules/' + (r.Job === 'DeviceTagging' ? 'Device' : 'User') }]);
          var t = { Succeeded: 'Succeeded', PartlyFailed: 'Partly failed', Running: 'Running', Cancelled: 'Cancelled' }[r.LastStatus] || r.LastStatus;
          return el('span', null, r.LastRunId ? el('a', { href: '#run/' + r.LastRunId, title: 'Open the run', text: t }) : t, r.LastAckedAtUtc ? el('span', { class: 'smeta', text: ' (marked as seen)' }) : null);
        };
        // 2.1.90 UX-A: Run now is the SECOND column (right after the job), never cut off at the right edge
        var cols = [{ key: 'Job', label: 'Job', render: function (r) { return jobName(r.Job); } },
          { key: '_run', label: 'Run now', render: runCell },
          { key: 'Schedule', label: 'Schedule (' + tz + ')', render: schedCell },
          { key: 'Enabled', label: 'On', type: 'cat', render: function (r) { return r.Enabled ? 'On' : 'Off'; } },
          { key: 'NextRunLocal', label: 'Next run (' + tz + ')', render: function (r) { return r.NextRunLocal ? el('span', { title: 'UTC ' + textOf(r.NextRunUtc), text: r.NextRunLocal }) : (r.Enabled ? '-' : 'off'); } },
          { key: 'LastRunUtc', label: 'Last run', type: 'date', render: function (r) { return r.LastRunId ? el('a', { href: '#run/' + r.LastRunId, title: 'Open the run' + (r.LastAnyRunUtc && r.LastAnyRunUtc !== r.LastRunUtc ? ' (a Preview or a test run ran ' + fmtTime(r.LastAnyRunUtc) + ')' : ''), text: fmtTime(r.LastRunUtc) }) : fmtTime(r.LastAnyRunUtc); } },
          { key: 'LastStatus', label: 'Last status', wrap: true, cls: stCell('LastStatus'), render: lastCell }, { key: 'LastStartResult', label: 'Last start', wrap: true, render: function (r) { return lastStartText(r.LastStartResult); } }];
        p.appendChild(el('p', { class: 'smeta', text: 'Times in the schedule and Next run are in the install\'s time zone, ' + tz + ' (Settings > General). Last run is shown in your browser\'s time; it is the last run on everyone that counts (a Preview or a test run on a few people does not).' }));
        // JOBS-GROUPED (owner 2026-12-05 "structure the jobs into usage, ike tagging, conditional access, identity
        // reporting"): one table per area, in this order; a job not named here lands under Platform, never left out
        var JOB_AREAS = [['Tagging', ['UserTagging', 'DeviceTagging', 'TamperMonitor']],
          ['Conditional Access', ['CAPolicyAnalyzer', 'CaOptions', 'NamedLocations']],
          ['Identity reporting', ['IdentityReport', 'SignInMethods']],
          ['Platform', null]];
        var placed = {};
        JOB_AREAS.forEach(function (a) { (a[1] || []).forEach(function (n) { placed[n] = true; }); });
        JOB_AREAS.forEach(function (a) {
          var mine = rows.filter(function (r) { return a[1] ? a[1].indexOf(r.Job) >= 0 : !placed[r.Job]; })
            .sort(function (x, y) { return a[1] ? a[1].indexOf(x.Job) - a[1].indexOf(y.Job) : jobName(x.Job).localeCompare(jobName(y.Job)); });
          if (!mine.length) return;
          p.appendChild(el('h3', { class: 'jobs-area', text: a[0] }));
          p.appendChild(table(mine, cols));
        });
        p.appendChild(el('h3', { text: 'Saved scopes' }));
        var sp = el('div');
        if (isRole('Admin')) {
          var nm = el('input', { type: 'text', 'aria-label': 'Scope name', placeholder: 'name, e.g. pilot-users', maxlength: 100 });
          var sot = el('select', { 'aria-label': 'For' }, el('option', { value: 'User', text: 'users' }), el('option', { value: 'Device', text: 'devices' }));
          var f = scopeFields();
          sp.appendChild(el('div', { class: 'toolbar' }, nm, sot, f.node, el('button', { type: 'button', text: 'Save scope', onclick: function () {
            withReason('Save scope ' + nm.value, 'A saved scope can be picked for Preview / Apply.', function (reason) { return api('PUT', '/api/scopes/' + encodeURIComponent(nm.value.trim()), { objectType: sot.value, scope: f.read(), reason: reason }); }); } })));
        }
        var scols = [{ key: 'Name', label: 'Scope' }, { key: 'ObjectType', label: 'For', type: 'cat' }, { key: 'Definition', label: 'Who', wrap: true, render: function (s) { return describeScope(s.Definition); } }, { key: 'UpdatedAtUtc', label: 'Changed', type: 'date' }];
        if (isRole('Admin')) scols.push({ key: '_d', label: '', render: function (s) { return el('button', { type: 'button', class: 'link', text: 'Delete', onclick: function () { withReason('Delete scope ' + s.Name, 'Requests already made with it keep their copy.', function (reason) { return api('DELETE', '/api/scopes/' + encodeURIComponent(s.Name), { reason: reason }); }); } }); } });
        sp.appendChild(table(scopes, scols, { sort: 'Name', dir: 1, empty: 'No saved scope yet.', bulk: isRole('Admin') ? [{ label: 'Delete', run: function (sel) { bulkAction('Delete scopes', 'Requests already made with them keep their copy.', sel, function (s, reason) { return api('DELETE', '/api/scopes/' + encodeURIComponent(s.Name), { reason: reason }); }); } }] : [] }));
        p.appendChild(sp);
        p.appendChild(el('h3', { text: 'Requests' }));
        p.appendChild(table(j.requests, [{ key: 'RequestedAtUtc', label: 'Requested', type: 'date' }, { key: 'Job', label: 'Job', type: 'cat', render: function (r) { return jobName(r.Job); } }, { key: 'Mode', label: 'Mode', type: 'cat', render: function (r) { return modeName(r.Mode); } },
          { key: 'RequestedBy', label: 'By' }, { key: 'Reason', label: 'Reason', wrap: true }, { key: 'Status', label: 'Status', type: 'cat', cls: stCell('Status') }, { key: 'StatusText', label: 'Result', wrap: true },
          { key: 'RunId', label: '', render: function (r) { return r.RunId ? el('a', { href: '#run/' + r.RunId, text: 'run' }) : null; } }], { sort: 'RequestedAtUtc', dir: -1, empty: 'No requests yet.' }));
      });
    } },
    { id: 'worker', label: 'Hybrid worker', role: 'Reader', draw: drawWorker },
    { id: 'optional', label: 'Optional components', role: 'Reader', draw: drawOptional },
    { id: 'license', label: 'License', role: 'Reader', draw: drawLicense },
    { id: 'whatsnew', label: "What's new", role: 'Reader', draw: drawWhatsNew },
    { id: 'settings', label: 'Settings', role: 'Reader', draw: function (p, arg) {
      p.appendChild(el('div', { class: 'guide', text: 'Every behaviour of Entra Policy Suite is a setting. "More info" explains each one: what it does, what happens when it is on or off, the risk, and what it needs. A save needs a reason, is checked before it is stored, and goes into the audit trail and the setting\'s history (where an earlier value can be put back).' }));
      // CONFIG-IO-1: the whole configuration as one file, and an import of one (SuperAdmin) - the import shows every change
      // first (new / changed / the same / refused) and sends each through its own page's route, as a restore does
      if (isRole('SuperAdmin')) p.appendChild(el('div', { class: 'toolbar' },
        el('a', { href: '/api/config/export', text: 'Export the configuration (JSON)' }), ' ',
        el('button', { type: 'button', class: 'secondary', text: 'Import a configuration...', onclick: configImport }),
        el('span', { class: 'smeta', text: 'Rules, tag types and values, condition types, saved scopes, settings (never a secret), the CA Policy Analyzer\'s personas and monitors.' })));
      return api('GET', '/api/settings').then(function (j) {
        // ADMIN-WALK: 70+ settings - a search box and an index of the groups; each group has its own address
        // (#settings/<group>), so a "Settings > X" link elsewhere lands on its group
        var shown = j.groups.filter(function (g) { return j.rows.some(function (r) { return r.group === g.id; }); });
        var search = el('input', { type: 'search', placeholder: 'Find a setting - its name, key or what it does', 'aria-label': 'Find a setting', style: 'flex:1 1 360px' });
        var nores = el('p', { class: 'smeta', hidden: true, text: 'No setting matches.' });
        p.appendChild(el('div', { class: 'toolbar settings-find' }, search));
        // SETTINGS-PAGE-1 (framework §12.4c; owner via Invardia 2026-12-04: "it would also be nice that the settings page in
        // eps would look similar as si and pim with quicklinks"): PIM's category bar - one quick link per area, in the
        // catalog's order, with its count, and "Show all"; ONE area at a time (2.1.92, as PIM's settingsCatBar), remembered
        // per browser; #settings/<area> (and #settings/<setting key>) opens that area. A search looks in every area.
        var ALL_AREAS = 'all';
        var keyRow = j.rows.filter(function (r) { return r.key === arg; })[0];
        var area = keyRow ? keyRow.group : arg;
        if (area !== ALL_AREAS && !shown.some(function (g) { return g.id === area; })) area = store.get('eps.settings.area', '');
        if (area !== ALL_AREAS && !shown.some(function (g) { return g.id === area; })) area = shown.length ? shown[0].id : ALL_AREAS;
        var catLinks = shown.map(function (g) {
          var n = j.rows.filter(function (r) { return r.group === g.id; }).length;
          return el('a', { href: '#settings/' + g.id, class: 'set-catbtn', 'data-cat': g.id, 'aria-current': 'false' }, g.label, el('span', { class: 'badge', text: fmtNum(n) }));
        }).concat([el('a', { href: '#settings/' + ALL_AREAS, class: 'set-catbtn', 'data-cat': ALL_AREAS, 'aria-current': 'false', text: 'Show all' })]);
        var catBar = el('nav', { class: 'set-catbar settings-index', 'aria-label': 'Settings areas' }, catLinks);
        p.appendChild(catBar);
        p.appendChild(nores);
        var blocks = [];
        // which areas show: the chosen one (or all); while the search has text, every area with a match
        var showArea = function () {
          var q = search.value.trim().toLowerCase(), any = false;
          blocks.forEach(function (b) {
            var n = 0, inArea = q || area === ALL_AREAS || b.id === area;
            Array.prototype.forEach.call(b.list.children, function (row) { var hit = inArea && (!q || (row.getAttribute('data-find') || '').indexOf(q) >= 0); row.hidden = !hit; if (hit) n++; });
            b.h.hidden = b.list.hidden = !n; if (b.extra) b.extra.hidden = !n; if (n) any = true;
          });
          nores.hidden = any || !q;
          catLinks.forEach(function (a) {
            var id = a.getAttribute('data-cat'), b = blocks.filter(function (x) { return x.id === id; })[0];
            a.hidden = !!(q && b && b.h.hidden) || !!(q && id === ALL_AREAS);
            a.setAttribute('aria-current', !q && id === area ? 'true' : 'false');
          });
        };
        catLinks.forEach(function (a) {
          a.addEventListener('click', function (ev) {
            // shown here, without a reload (an edit in another area stays in its field); the address follows
            ev.preventDefault();
            area = a.getAttribute('data-cat'); store.set('eps.settings.area', area);
            if (search.value) search.value = '';
            try { history.replaceState(null, '', '#settings/' + area); } catch (e) { /* the area still shows */ }
            showArea();
            if (catBar.scrollIntoView) catBar.scrollIntoView({ block: 'start' });
          });
        });
        j.groups.forEach(function (g) {
          var rows = j.rows.filter(function (r) { return r.group === g.id; });
          if (!rows.length) return;
          var h = el('h3', { id: 'set-' + g.id, class: 'set-cat-h', text: g.label });
          p.appendChild(h);
          var list = el('div', { class: 'settings' });
          rows.forEach(function (r) {
            var row = settingRow(r);
            row.setAttribute('data-find', [r.label, r.key, g.label, r.info ? [r.info.what, r.info.enabled, r.info.disabled].join(' ') : ''].join(' ').toLowerCase());
            list.appendChild(row);
          });
          p.appendChild(list);
          blocks.push({ h: h, list: list, id: g.id });
          if (g.id === 'Mail' && isRole('Admin')) {
            // 2.1.76 (Invardia 2026-11-27, item 1 B): while an SMTP relay still sends from the address it accepted before,
            // one line beside the test mail button (GET /api/mail/status, read only); nothing shows otherwise or on an error
            // (review X L3: the line and the button sit in one box that the settings search hides with the Mail list)
            var mailBox = el('div'), mailDrift = el('div', { class: 'bar bar-warn', hidden: true });
            mailBox.appendChild(mailDrift); p.appendChild(mailBox); blocks[blocks.length - 1].extra = mailBox;
            api('GET', '/api/mail/status').then(function (s) {
              if (s && s.drift && s.drift.provenFrom && s.drift.sender) { mailDrift.textContent = 'Mail still comes from ' + s.drift.provenFrom + '. ' + s.drift.sender + ' takes over when its test mail passes.'; mailDrift.hidden = false; }
            }).catch(function () { /* the settings still work; the status report shows the drift */ });
            mailBox.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Send a test mail', onclick: function () {
              withReason('Send a test mail', 'One mail goes from the sender mailbox to the alert recipients, sent the way every alert goes.', function (reason) { return api('POST', '/api/mail/test', { reason: reason }); }, { feature: 'TamperMonitor' }); } })));   // review C: the test mail is a TamperMonitor request - refused while the tamper monitor is off
          }
        });
        if (j.unknown.length) {
          p.appendChild(el('h3', { text: 'Other stored settings' }));
          p.appendChild(el('div', { class: 'guide', text: 'Stored in the database but not in this version\'s settings catalog: nothing reads them. Shown so that nothing is hidden.' }));
          p.appendChild(table(j.unknown, [{ key: 'key', label: 'Setting' }, { key: 'value', label: 'Value', wrap: true }, { key: 'updatedAtUtc', label: 'Changed', type: 'date' }, { key: 'updatedBy', label: 'By' }], { sort: 'key', dir: 1 }));
        }
        search.addEventListener('input', showArea);
        if (area !== ALL_AREAS) store.set('eps.settings.area', area);
        showArea();
        // #settings/<setting key>: go to that setting's card in its area
        if (keyRow) { var tgt = document.getElementById('s-' + String(keyRow.key).replace(/[^A-Za-z0-9]/g, '-')); if (tgt) setTimeout(function () { tgt.scrollIntoView({ block: 'start' }); }, 0); }
      });
    } },
    { id: 'access', label: 'Access', role: 'Admin', draw: function (p) {
      p.appendChild(el('div', { class: 'guide', text: 'Who may use this app. Reader sees everything except the audit trail and this list; Admin runs jobs and resolves tamper events; SuperAdmin manages this list. Anyone else who signs in is a Reader. The last SuperAdmin cannot be removed.' }));
      return api('GET', '/api/access').then(function (j) {
        var ROLES = ['Reader', 'Admin', 'SuperAdmin'];
        if (isRole('SuperAdmin')) {
          // ADMIN-WALK: the person is picked (the search picker), never typed
          var whoP = peoplePicker('Grant access', { single: true });
          var role = el('select', { 'aria-label': 'Role' }, ROLES.map(function (r) { return el('option', { value: r, text: r }); }));
          p.appendChild(el('div', { class: 'toolbar access-grant' }, el('span', { text: 'Give ' }), whoP.node, el('span', { text: ' the role ' }), role, el('button', { type: 'button', text: 'Grant', onclick: function () {
            var who = whoP.get()[0]; if (!who) { notice('Pick a person first.', 'warn'); return; }
            withReason('Grant ' + role.value, who + ' becomes ' + role.value + '.', function (reason) { return api('PUT', '/api/access', { principal: who, role: role.value, reason: reason }); }); } })));
        }
        // ADMIN-WALK-2: the LAST SuperAdmin is not offered Remove or a lower role (the server refuses both anyway)
        var supers = (j.rows || []).filter(function (r) { return r.Role === 'SuperAdmin'; }).length;
        var isLast = function (r) { return r.Role === 'SuperAdmin' && supers <= 1; };
        var cols = [{ key: 'Principal', label: 'Person' },
          // ADMIN-WALK: the role changes in place (a dropdown per row; the same audited grant route)
          { key: 'Role', label: 'Role', type: 'cat', render: function (r) {
            if (!isRole('SuperAdmin') || isLast(r)) return el('span', { text: r.Role + (isLast(r) ? ' (the last one - make someone else SuperAdmin first)' : ''), title: isLast(r) ? 'The last SuperAdmin keeps the role' : null });
            var s = el('select', { 'aria-label': 'Role of ' + r.Principal }, ROLES.map(function (x) { return el('option', { value: x, text: x }); })); s.value = r.Role;
            s.addEventListener('change', function () {
              var to = s.value; s.value = r.Role;   // shown as changed only once the server took it
              withReason('Change the role of ' + r.Principal, r.Principal + ': ' + r.Role + ' -> ' + to + '.', function (reason) { return api('PUT', '/api/access', { principal: r.Principal, role: to, reason: reason }); });
            });
            return s; } },
          { key: 'GrantedBy', label: 'Granted by' }, { key: 'GrantedAtUtc', label: 'When', type: 'date' }];
        if (isRole('SuperAdmin')) cols.push({ key: '_rm', label: '', render: function (r) { if (isLast(r)) return null; return el('button', { type: 'button', class: 'secondary', text: 'Remove', onclick: function () { withReason('Remove access', r.Principal + ' becomes a Reader (as anyone who is not named).', function (reason) { return api('DELETE', '/api/access/' + encodeURIComponent(r.Principal), { reason: reason }); }); } }); } });
        p.appendChild(table(j.rows, cols, { bulk: isRole('SuperAdmin') ? [{ label: 'Remove access', run: function (sel) { bulkAction('Remove access', 'They become Readers (as anyone who is not named).', sel, function (r, reason) { return api('DELETE', '/api/access/' + encodeURIComponent(r.Principal), { reason: reason }); }); } }] : [] }));
      });
    } },
    { id: 'audit', label: 'Audit', role: 'Admin', draw: function (p) {
      // ADMIN-WALK-2: readable actions, the changes by default (reads - views, exports, checks, sign-ins - one choice
      // away), the change as before -> after per field, a what-if said in words
      p.appendChild(pagedTable('/api/audit', [{ key: 'kind', label: 'Show', options: ['changes', 'reads', ''], optionText: { changes: 'Changes only', reads: 'Reads only (views, exports, checks, sign-ins)', '': 'Changes and reads' }, value: 'changes' },
        { key: 'q', label: 'Search actor, action, target, change' },
        { key: 'category', label: 'Area', options: ['', 'access', 'setting', 'rule', 'tagtype', 'tagvalue', 'condition', 'scope', 'queue', 'job', 'tamper', 'mail', 'audit', 'changes', 'auth', 'web', 'guard', 'identity', 'ca', 'setup', 'update', 'support', 'backup', 'v1import', 'worker', 'onboarding', 'config', 'view', 'breakglass', 'directory'], optionText: AUDIT_AREA }, { key: 'outcome', label: 'Outcome', options: ['', 'ok', 'error', 'refused', 'held'] },
        { key: 'from', label: 'From', type: 'date' }, { key: 'to', label: 'To', type: 'date' }], [
        { key: 'TsUtc', label: 'When', type: 'date' }, { key: 'Action', label: 'Action', type: 'cat', render: function (r) { return el('span', { title: textOf(r.Action), text: auditActionText(r.Action) + (r.WhatIf ? ' (a plan only)' : '') }); } }, { key: 'Actor', label: 'Who' }, { key: 'ActorSource', label: 'From', type: 'cat' },
        { key: 'Target', label: 'Target', wrap: true, render: function (r) { return auditTargetText(r.Target); } }, { key: 'Reason', label: 'Reason', wrap: true }, { key: 'Outcome', label: 'Outcome', type: 'cat', cls: stCell('Outcome') }, { key: 'OutcomeText', label: 'Detail', wrap: true },
        { key: 'AfterJson', label: 'Change', wrap: true, render: auditChange }],
        { exportPath: '/api/audit/export' }));
      return Promise.resolve();
    } },
    // the API reference (framework APIDOC-1): generated from the route table of the version that runs, filtered to the role
    { id: 'apiref', label: 'API reference', role: 'Reader', draw: function (p) {
      // owner 2026-11-01: "api mcp is pro" - the routes are this app's own backend; API access for scripts is Pro (coming)
      p.appendChild(el('div', { class: 'guide', text: 'API access for scripts is part of Entra Policy Suite Pro (coming). In this edition the routes below are the backend of this app\'s own pages, used by a signed-in person through the app.' }));
      p.appendChild(el('div', { class: 'guide', text: 'The web API of this version, generated from its code: every route your role (' + me.role + ') may call, with its parameters, its answer, its errors and its audit action. The pages of this app use the same routes.' }));
      return api('GET', '/api/reference').then(function (j) {
        var search = el('input', { type: 'search', placeholder: 'Search method, path, text, parameters, audit action', 'aria-label': 'Search the API reference', size: 48 });
        var count = el('span', { class: 'count' }), host = el('div', { class: 'apiref' });
        p.appendChild(el('div', { class: 'toolbar' }, search, count));
        p.appendChild(el('p', { class: 'apiref-codes', text: Object.keys(j.errorCodes || {}).map(function (k) { return k + ' ' + j.errorCodes[k]; }).join(' · ') }));
        p.appendChild(host);
        var areas = [];
        j.routes.forEach(function (r) { if (areas.indexOf(r.area) < 0) areas.push(r.area); });
        var words = function (r) { return [r.area, r.method, r.path, r.role, r.summary, r.parameters, r.answer, r.applied, (r.audit || []).join(' ')].join(' ').toLowerCase(); };
        var params = function (r) { return (r.parameters ? r.in + ': ' + r.parameters : '') + (/^optional/.test(r.reason || '') ? (r.parameters ? '; ' : '') + 'reason (optional, a note kept in the audit trail)' : ''); };
        var draw = function () {
          var q = search.value.trim().toLowerCase(), n = 0;
          clear(host);
          areas.forEach(function (a) {
            var rows = j.routes.filter(function (r) { return r.area === a && (!q || words(r).indexOf(q) >= 0); });
            if (!rows.length) return;
            n += rows.length;
            var tb = el('tbody');
            rows.forEach(function (r) {
              tb.appendChild(el('tr', null,
                el('td', null, el('code', { text: r.method })),
                el('td', { class: 'wrap' }, el('code', { text: r.path }), (r.pathParams || []).length ? el('div', { class: 'apiref-sub', text: r.pathParams.map(function (x) { return '{' + x.name + '}: ' + x.value; }).join('; ') }) : null),
                el('td', { text: r.role }),
                el('td', { class: 'wrap', text: r.summary }),
                el('td', { class: 'wrap', text: params(r) }),
                el('td', { class: 'wrap', text: r.answer + ' - ' + r.applied }),
                el('td', { text: (r.errors || []).join(', ') }),
                el('td', { class: 'wrap', text: (r.audit || []).join(', ') })));
            });
            host.appendChild(el('h3', { text: a }));
            host.appendChild(el('div', { class: 'twrap' }, el('table', { class: 'grid' }, el('thead', null, el('tr', null, ['Method', 'Path', 'Role', 'What it does', 'Parameters', 'Answer', 'Errors', 'Audit'].map(function (h) { return el('th', { text: h }); }))), tb)));
          });
          count.textContent = fmtNum(n) + ' of ' + fmtNum(j.routes.length) + ' routes';
          if (!n) host.appendChild(el('div', { class: 'empty', text: 'No route matches the search.' }));
        };
        search.addEventListener('input', draw);
        draw();
      });
    } },
    { id: 'tagtest', label: 'Test runs', role: 'Reader', draw: function (p, arg) { return drawTagTests(p, arg); } },
    { id: 'backups', label: 'Backups / Undo', role: 'Reader', draw: function (p, arg) { return Promise.resolve(drawBackups(p, arg)).then(function () { if (!arg) drawProBackups(p); }); } },
    { id: 'run', label: null, role: 'Reader', draw: function (p, id) {
      return api('GET', '/api/runs/' + encodeURIComponent(id || '')).then(function (j) {
        var r = j.run;
        p.appendChild(el('h2', { text: jobName(r.Job) + ' - ' + r.Mode + ' - ' + r.Status }));
        // TICK-LOG-1 (owner 2026-12-04: "why are logs empty"): the engine check (Tick) writes no log lines - its decisions are
        // its SummaryJson ([{ Job, Action, Reason, Execution? }]); they are shown as a table, and its counts as what they are
        if (r.Job === 'Tick') {
          var dec = tickDecisions(r.SummaryJson);
          p.appendChild(el('div', { class: 'cards' }, card(r.Applied, 'jobs started'), card(r.Failed, 'failed to start', r.Failed > 0)));
          var wwT = whatWentWrong(r, j.log, j.changes); if (wwT) p.appendChild(wwT);   // 2.1.90 UX-A
          p.appendChild(el('p', null, 'Started ', timeEl(r.StartedAtUtc), r.EndedAtUtc ? ', ended ' : '', r.EndedAtUtc ? timeEl(r.EndedAtUtc) : null, '.'));
          if (r.HeldReason) p.appendChild(el('div', { class: 'guide', text: r.HeldReason }));
          p.appendChild(el('h3', { text: 'What the engine check decided' }));
          p.appendChild(table(dec, [{ key: 'Job', label: 'Job', type: 'cat', render: function (d) { return jobName(d.Job); } }, { key: 'What', label: 'What it did', type: 'cat' },
            { key: 'Reason', label: 'Why', wrap: true }, { key: 'Execution', label: 'Execution', render: function (d) { return d.Execution ? el('span', { title: d.Execution, text: d.Execution }) : ''; } }], { empty: 'This check recorded no decisions.' }));
          if (j.log && j.log.length) { p.appendChild(el('h3', { text: 'Log' })); p.appendChild(el('pre', { class: 'log', text: j.log.map(function (l) { return fmtTime(l.AtUtc) + '  ' + l.Level + '  ' + l.Message; }).join('\n') })); }
          return;
        }
        // 2.1.90 UX-A (owner 2026-12-05 "here it is red, but what is the problem"): a failed / held / partly failed run - or
        // one that could not read a source - says what went wrong and the way out FIRST, before the counts and the raw log
        var ww = whatWentWrong(r, j.log, j.changes); if (ww) p.appendChild(ww);
        p.appendChild(el('div', { class: 'cards' }, card(r.Objects, 'objects'), card(r.Planned, 'planned'), card(r.Overwrites, 'overwrites'), card(r.Applied, 'applied'), card(r.Failed, 'failed', r.Failed > 0)));
        p.appendChild(el('p', null, 'Started ', timeEl(r.StartedAtUtc), r.EndedAtUtc ? ', ended ' : '', r.EndedAtUtc ? timeEl(r.EndedAtUtc) : null, '. ', el('a', { href: '#changes/' + r.RunId, text: 'Its tag changes' })));
        if (r.HeldReason) p.appendChild(el('div', { class: 'guide', text: (r.Status === 'Succeeded' ? '' : r.Status === 'Cancelled' ? (/^cancelled\b/i.test(r.HeldReason) ? '' : 'Cancelled: ') : 'HELD: ') + r.HeldReason }));
        // UNDO-BACKUP: a tagging run that wrote tags can be undone (a new run puts the old values back)
        if (isRole('Admin') && /^(User|Device)Tagging$/.test(r.Job) && r.Mode === 'Apply' && (r.Applied > 0 || (r.Status === 'Cancelled' && (j.changes || []).some(function (c) { return c.Status === 'Applied' && c.Count > 0; }))) && !r.UndoneBy) p.appendChild(el('div', { class: 'toolbar' }, el('button', { type: 'button', class: 'secondary', text: 'Undo this run...', onclick: function () { runUndoDialog(r.RunId); } })));
        if (r.UndoOfRunId) p.appendChild(el('p', null, 'The undo of ', el('a', { href: '#run/' + r.UndoOfRunId, text: 'this run' }), '.'));
        p.appendChild(el('h3', { text: 'Log' }));
        p.appendChild(el('pre', { class: 'log', text: j.log.map(function (l) { return fmtTime(l.AtUtc) + '  ' + l.Level + '  ' + l.Message; }).join('\n') || '(no log lines)' }));
      });
    } }
  ];
  // the tab order (owner 2026-10-31: "rules is core so it must be left in view. tamper is less importantant")
  var NAV_ORDER = ['overview', 'rules', 'tagtest', 'identity', 'queue', 'tagtypes', 'jobs', 'runs', 'secimg', 'changes', 'capolicies', 'ca', 'backups', 'settings', 'worker', 'access', 'audit', 'tamper', 'apiref'];
  PAGES.sort(function (a, b) { var x = NAV_ORDER.indexOf(a.id), y = NAV_ORDER.indexOf(b.id); return (x < 0 ? 99 : x) - (y < 0 ? 99 : y); });

  // ---- navigation ------------------------------------------------------------------------------------------------
  function current() { var h = (location.hash || '#overview').substring(1); var i = h.indexOf('/'); return { id: i < 0 ? h : h.substring(0, i), arg: i < 0 ? '' : decodeURIComponent(h.substring(i + 1)) }; }
  // MENU-1 (owner 2026-11-03: "we need to restructure the menus similar to fx PIM as we have too many now"; his choice
  // "6 groups by area"): a few top menus, each a list of pages with a one-line description, as PIM Manager's.
  // MENU-2 (owner 2026-12-04): "Get Started" is the FIRST main-menu entry - a direct link (direct: its page), carrying the
  // number of setup steps still open (the Overview's "Finish setup: n of m" count, the PENDING-1 red style); it stays when
  // everything is done, without a number. "Security" is its own area; the security image releases are its "Release timeline".
  var NAV_GROUPS = [
    { label: 'Get Started', direct: 'start', items: [
      { hash: 'start', label: 'Get Started', desc: 'What Entra Policy Suite needs before it works - step by step, with the real fields.' }] },
    { label: 'Overview', items: [
      { hash: 'overview', label: 'Overview', desc: 'What needs attention: open tag changes, runs, findings.' },
      { hash: 'v1import', label: 'Import v1', desc: 'Bring a v1 install over: upload its files, see the plan, approve.' }] },
    { label: 'Tagging', items: [
      { hash: 'rules', label: 'Tagging Rules', desc: 'The rules that set the tags on users and devices.' },
      { hash: 'tagtest', label: 'Test runs', desc: 'Test the rules on the people you pick, see per person why, then go live.' },
      { hash: 'tagtypes', label: 'Tag types', desc: 'The tags Entra Policy Suite writes and the values each tag can have - add or remove values here.' },   // 2.1.90 UX-C (owner 2026-12-05 "where ae the menu item to manage the tag values")
      { hash: 'conditions', label: 'Condition types', desc: 'What a rule can test.' },
      { hash: 'queue', label: 'Commit queue', desc: 'Rule changes waiting for an admin to commit them.' },
      { hash: 'changes', label: 'Tag changes', desc: 'Every tag Entra Policy Suite wrote, when and why.' },
      { hash: 'tamper', label: 'Tamper', desc: 'Changes to watched tags that Entra Policy Suite did not make.' }] },
    { label: 'Conditional Access', items: [
      { hash: 'capolicies', label: 'Policies', desc: 'Your policies against their templates; adopt, stage moves.' },
      { hash: 'capolicies/groups', label: 'Groups', desc: 'The groups the policies use: create, rules, members, administrative units.' },
      { hash: 'capolicies/doc', label: 'Documentation', desc: 'Every policy with its ids resolved, as Excel or CSV.' },
      { hash: 'capolicies/templates', label: 'Templates', desc: 'The template library of this release.' },
      { hash: 'capolicies/updates', label: 'Template updates', desc: 'What a newer template library brings - you decide.' },
      { hash: 'ca', label: 'CA Policy Analyzer', desc: 'Who a policy blocked or challenged in the sign-ins, and why.' }] },
    { label: 'Identity report', items: [
      { hash: 'identity', label: 'Identity report', desc: 'Users and devices, the gaps by severity, follow-up actions.' }] },
    { label: 'Jobs & runs', items: [
      { hash: 'jobs', label: 'Jobs & schedule', desc: 'Each job, its schedule, its last run; run one now.' },
      { hash: 'runs', label: 'Runs', desc: 'Every run with its log.' }] },
    { label: 'Security', items: [
      { hash: 'secimg', label: 'Release timeline', desc: 'Each security image release for this install: detected, work started, and when each update ring got it.' }] },
    { label: 'Administration', items: [
      { hash: 'settings', label: 'Settings', desc: 'Every setting with what it does.' },
      { hash: 'worker', label: 'Hybrid worker', desc: 'The AD worker: its scheduled task, AD domain, queue, connection test, how to add one.' },
      { hash: 'optional', label: 'Optional components', desc: 'What is optional, whether it is on, which rights are missing and the script that adds them.' },
      { hash: 'access', label: 'Access', desc: 'Who may sign in, and their role.' },
      { hash: 'backups', label: 'Backups / Undo', desc: 'The daily backups of your policies and tagging; put something back, undo a change.' },
      { hash: 'audit', label: 'Audit', desc: 'Every change and who made it.' },
      { hash: 'license', label: 'License', desc: 'Community or Pro: the edition, validity, users against the license, the Pro features.' },
      { hash: 'apiref', label: 'API reference', desc: 'The API, route by route.' }] },
    // WHATS-NEW-1: the Help area
    { label: 'Help', items: [
      { hash: 'whatsnew', label: "What's new", desc: 'What each release brings: new features and fixes, newest first.' }] }
  ];
  // framework §12.5 PENDING-1 (owner 2026-10-08; 2026-11-09 "where is the red marker when things are in the queue o not
  // completed"): what waits for a person or did not complete = a red count on the menu ITEM and the SUM on its GROUP, read
  // on every page load (GET /api/attention); nothing to show = nothing shown (no 0). The look is PIM's (.nav-block-*).
  var ATT_OF = { queue: 'queue', tamper: 'tamper', runs: 'runs', worker: 'worker' };
  var ATT_TEXT = { queue: ['change waits in the commit queue (or failed there)', 'changes wait in the commit queue (or failed there)'],
    tamper: ['tamper event is open', 'tamper events are open'], runs: ['job did not complete (failed, held or stuck)', 'jobs did not complete (failed, held or stuck)'],
    worker: ['hybrid worker problem (late, or an AD write failed)', 'hybrid worker problems (late, or AD writes failed)'] };
  var attLast = null;
  function attWords(k, n) { return n + ' ' + ATT_TEXT[k][n === 1 ? 0 : 1]; }
  function paintAttention(a) {
    attLast = a || attLast; a = attLast || {};
    Array.prototype.forEach.call(document.querySelectorAll('#tabs .nav-grp'), function (g) {
      var sum = 0, tips = [];
      Array.prototype.forEach.call(g.querySelectorAll('.nav-item[data-att]'), function (it) {
        var k = it.getAttribute('data-att'), n = Math.max(0, parseInt(a[k], 10) || 0), b = it.querySelector('.nav-block-badge');
        it.classList.toggle('has-block', n > 0);
        if (b) { b.hidden = !n; b.textContent = n ? String(n) : ''; if (n) { b.title = attWords(k, n); b.setAttribute('aria-label', attWords(k, n)); } }
        // 2.1.90 UX-A: a red Runs item opens what needs attention (#runs/attention); without a count, the run list
        if (k === 'runs') it.setAttribute('href', n ? '#runs/attention' : '#runs');
        if (n) { sum += n; tips.push(attWords(k, n)); }
      });
      var c = g.querySelector('.nav-block-count');
      g.classList.toggle('has-block', sum > 0);
      if (c) { c.hidden = !sum; c.textContent = sum ? String(sum) : ''; if (sum) { c.title = tips.join('; '); c.setAttribute('aria-label', tips.join('; ')); } }
    });
  }
  // 2.1.90 review W: many results in one poll round (a bulk action) = ONE read, not one per result
  var attTimer = null;
  function loadAttention() { if (!isRole('Reader')) return; if (attTimer) return; attTimer = setTimeout(function () { attTimer = null; api('GET', '/api/attention').then(paintAttention).catch(function () { }); }, 300); }
  // 2.1.90 UX-A (owner 2026-12-05 "if a job has cleared, then it must clear the red"): the counts are read again every
  // 60 s while the tab is visible, when it becomes visible again, and after every action's result (requestResult)
  setInterval(function () { if (document.visibilityState === 'visible' && me) loadAttention(); }, 60000);
  document.addEventListener('visibilitychange', function () { if (document.visibilityState === 'visible' && me) loadAttention(); });
  // MENU-2 + WIZARD-1 (2.1.89): the open REQUIRED Get Started steps on "Get Started" (PENDING-1) - the server's count
  // (GET /api/getstarted, done computed from the data), the same as the Overview's "Finish setup" bar; none open = no
  // number (the entry stays)
  var setupOpen = null;
  function setupOpenOf(g) { return Math.max(0, parseInt(g && g.requiredOpen, 10) || 0); }
  function paintSetup(n) {
    if (n !== undefined) setupOpen = n;
    var b = document.querySelector('#tabs .nav-setup-count'); if (!b) return;
    var k = Math.max(0, parseInt(setupOpen, 10) || 0);
    b.hidden = !k; b.textContent = k ? String(k) : '';
    if (k) { var w = k + ' setup step' + (k === 1 ? ' is' : 's are') + ' not ready yet'; b.title = w; b.setAttribute('aria-label', w); }
  }
  // (review C: read at most once a minute - render() runs on every page change)
  var setupAt = 0;
  function loadSetup() {
    if (!isRole('Reader') || Date.now() - setupAt < 60000) return;
    setupAt = Date.now();
    api('GET', '/api/getstarted').then(function (g) { paintSetup(setupOpenOf(g)); }).catch(function () { setupAt = 0; });
  }
  function pageOf(id) { return PAGES.filter(function (x) { return x.id === id; })[0]; }
  function closeMenus() { Array.prototype.forEach.call(document.querySelectorAll('.nav-grp.open'), function (g) { g.classList.remove('open'); g.firstChild.setAttribute('aria-expanded', 'false'); }); }
  function drawTabs() {
    var nav = clear(document.getElementById('tabs')), c = current(), cur = c.id === 'run' ? 'runs' : c.id, full = cur + (c.arg && cur === 'capolicies' && /^(doc|templates|updates)$/.test(c.arg) ? '/' + c.arg : '');
    NAV_GROUPS.forEach(function (g) {
      var items = g.items.filter(function (it) { var pg = pageOf(it.hash.split('/')[0]); return pg && isRole(pg.role); });
      if (!items.length) return;
      // MENU-2: a direct entry is ONE link in the main menu (no dropdown), marked active like a group
      if (g.direct) {
        var onD = cur === g.direct;
        nav.appendChild(el('div', { class: 'nav-grp nav-direct' + (onD ? ' active' : '') },
          el('a', { href: '#' + g.direct, class: 'tab nav-grp-btn', 'aria-selected': onD ? 'true' : 'false', 'aria-current': onD ? 'page' : null, title: items[0].desc, onclick: closeMenus },
            g.label, g.direct === 'start' ? el('span', { class: 'nav-setup-count', hidden: true }) : null)));
        return;
      }
      var active = items.some(function (it) { return it.hash.split('/')[0] === cur; });
      var box = el('div', { class: 'nav-grp' + (active ? ' active' : '') });
      var wnHere = wnNew && items.some(function (it) { return it.hash === 'whatsnew'; });
      var btn = el('button', { type: 'button', class: 'tab nav-grp-btn', 'aria-haspopup': 'true', 'aria-expanded': 'false', 'aria-selected': active ? 'true' : 'false' }, g.label + ' ', wnHere ? el('span', { class: 'wn-nav-new', text: 'New' }) : null, el('span', { class: 'nav-block-count', hidden: true }), el('span', { class: 'nav-caret', text: '▾' }));
      var menu = el('div', { class: 'nav-grp-menu', role: 'menu' });
      items.forEach(function (it) {
        var on = it.hash === full || (it.hash === cur && !(cur === 'capolicies' && full !== 'capolicies'));
        menu.appendChild(el('a', { href: '#' + it.hash, role: 'menuitem', class: 'nav-item' + (on ? ' on' : ''), 'data-att': ATT_OF[it.hash] || null, onclick: closeMenus }, el('span', { class: 'nav-item-l' }, it.label, (wnNew && it.hash === 'whatsnew') ? el('span', { class: 'wn-nav-new', text: 'New' }) : null,ATT_OF[it.hash] ? el('span', { class: 'nav-block-badge', hidden: true }) : null), el('span', { class: 'nav-item-d', text: it.desc })));
      });
      btn.addEventListener('click', function (ev) { ev.stopPropagation(); var open = box.classList.contains('open'); closeMenus(); if (!open) { box.classList.add('open'); btn.setAttribute('aria-expanded', 'true'); } });
      box.appendChild(btn); box.appendChild(menu); nav.appendChild(box);
    });
  }
  document.addEventListener('click', closeMenus);
  // a clamped page explanation opens on a click anywhere in it (a link inside it still works as a link)
  document.addEventListener('click', function (ev) { var g = ev.target && ev.target.closest ? ev.target.closest('.guide.clamp') : null; if (g && !g.classList.contains('open') && !ev.target.closest('a,button')) g.classList.add('open'); });
  document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') closeMenus(); });
  function render() {
    drawTabs(); paintAttention(); loadAttention(); paintSetup(); loadSetup();
    var c = current(), pg = PAGES.filter(function (x) { return x.id === c.id; })[0] || PAGES[0];
    // ADMIN-WALK Pro (2026-11-06): each render draws into its OWN container. A draw still loading from an earlier render
    // (on a Pro install every pro/*.js addPage renders again) then lands in a box no longer on the page - it appended
    // into the shared #page before and the License page came out twice.
    var main = el('div'); clear(document.getElementById('page')).appendChild(main);
    if (!isRole(pg.role)) { main.appendChild(el('div', { class: 'empty', text: 'This page needs the ' + pg.role + ' role.' })); return; }
    if (pg.label) main.appendChild(el('h2', { text: pg.label }));
    pg.draw(main, c.arg).catch(function (e) { main.appendChild(el('div', { class: 'empty', text: 'Could not load: ' + e.message })); });
  }

  // ---- version (BRAND-2.11) --------------------------------------------------------------------------------------
  var dismissed = null;
  function checkVersion(v) {
    if (!v || v === LOADED_VERSION || v === dismissed) return;
    document.getElementById('versionBarText').textContent = 'A new version of Entra Policy Suite is available (v' + v + '; this page v' + LOADED_VERSION + '). Reload when you are ready.';
    document.getElementById('versionBar').hidden = false;
  }
  function pollVersion() { api('GET', '/api/version').then(function (j) { checkVersion(j.version); }).catch(function () { }); }

  // ---- start -----------------------------------------------------------------------------------------------------
  document.addEventListener('DOMContentLoaded', function () {
    var tp = document.getElementById('themePick'); tp.value = store.get('eps.theme', 'auto');
    tp.addEventListener('change', function () { store.set('eps.theme', tp.value); if (tp.value === 'auto') document.documentElement.removeAttribute('data-theme'); else document.documentElement.setAttribute('data-theme', tp.value); });
    var np = document.getElementById('numPick'); np.value = store.get('eps.numbers', 'auto');
    np.addEventListener('change', function () { store.set('eps.numbers', np.value); render(); });
    document.getElementById('versionReload').addEventListener('click', function () { location.reload(); });
    document.getElementById('versionLater').addEventListener('click', function () { dismissed = document.getElementById('versionBarText').textContent.match(/v([^;]+);/)[1]; document.getElementById('versionBar').hidden = true; });
    // which sign-in serves this page: Microsoft's built-in sign-in answers /.auth/me; the older front does not (404)
    fetch('/.auth/me', { credentials: 'same-origin', headers: { 'Accept': 'application/json' } }).then(function (r) {
      if (r.status === 404) { authMode = 'front'; return; }
      authMode = 'builtin';
      var so = document.getElementById('signout'); if (so) so.href = '/.auth/logout?post_logout_redirect_uri=' + encodeURIComponent('/');
      var oa = document.getElementById('otherAccount'); if (oa) oa.hidden = false;   // owner 2026-11-14: an admin account, not the office user
      // 2.1.41 (owner 2026-11-15 "is token signin problem fixed ... discuss and validate"): the access token lives about 1 h,
      // the session 8 h - it is renewed BEFORE it ends (the app never accepts an expired one): every 4 minutes the
      // platform's /.auth/me says when it ends; under 6 minutes left = /.auth/refresh (offline_access at sign-in)
      setInterval(function () {
        fetch('/.auth/me', { credentials: 'same-origin', headers: { 'Accept': 'application/json' } }).then(function (m) { return m.ok ? m.json() : null; }).then(function (j) {
          var e = j && j[0] && j[0].expires_on ? Date.parse(j[0].expires_on) : NaN;
          if (!isNaN(e) && e - Date.now() < 6 * 60 * 1000) refreshToken();
        }, function () { });
      }, 4 * 60 * 1000);
    }, function () { });
    document.getElementById('sessionReload').addEventListener('click', function () {
      if (authMode === 'builtin') { location.href = '/.auth/login/aad?post_login_redirect_uri=' + encodeURIComponent(location.pathname + location.search + location.hash); return; }
      location.reload();
    });
    // ADMIN-WALK: unstaged edits in the rules grid are not dropped by leaving the page without a question
    var gridDirty = function () { var G = GRID; return !!(G.ot && (Object.keys(G.edits).length || G.added.length || Object.keys(G.dels).some(function (k) { return G.dels[k]; }))); };
    var lastHash = location.hash, skipGuard = false;
    window.addEventListener('hashchange', function () {
      if (skipGuard) { skipGuard = false; return; }
      var to = location.hash || '';
      if (gridDirty() && to.indexOf('#rules/' + GRID.ot) !== 0 && !(GRID.ot === 'User' && to === '#rules') && !window.confirm('The rules grid has edits that are not staged yet. Leave and drop them?')) {
        skipGuard = true; location.hash = lastHash; return;
      }
      if (gridDirty() && to.indexOf('#rules/' + GRID.ot) !== 0) { GRID.edits = {}; GRID.added = []; GRID.dels = {}; GRID.undo = []; GRID.redo = []; }
      lastHash = to; render();
    });
    window.addEventListener('beforeunload', function (ev) { if (gridDirty()) { ev.preventDefault(); ev.returnValue = ''; } });
    loadWhatsNewBadge();   // WHATS-NEW-1: the "New" badge after an update
    window.addEventListener('focus', pollVersion);
    setInterval(pollVersion, 5 * 60 * 1000);
    api('GET', '/api/me').then(function (m) {
      me = m;
      document.getElementById('whoName').textContent = m.name || m.identity;
      document.getElementById('whoRole').textContent = m.role;
      document.getElementById('envName').textContent = m.environment || '-';
      document.getElementById('tenantName').textContent = m.tenantName || '-';
      document.getElementById('tenantId').textContent = m.tenantId || '';
      document.getElementById('noSuperAdmin').hidden = !m.noSuperAdmin;
      // ADMIN-WALK Pro (2026-11-06): the header names the edition the verified license gives (it said "Community" always)
      if (m.edition) document.getElementById('edition').textContent = m.edition;
      // BRAND-3: the logo of the edition the verified licence gives (Pro for every Pro edition and the trial)
      (function () {
        var h = document.getElementById('brandTitle'); if (!h) return;
        var ed = !m.edition ? 'plain' : (/^Pro\b/.test(String(m.edition)) ? 'pro' : 'community');
        h.setAttribute('data-edition', ed);
        Array.prototype.forEach.call(h.querySelectorAll('.brand-logo'), function (x) { x.hidden = x.getAttribute('data-ed') !== ed; });
      })();
      addProMenu(m);
      loadProFeatures(m);
      render();
      resumeRequests();
    }).catch(function (e) { status('Could not load: ' + e.message); });
  });

  // ---- EPS PRO (2026-11-05): the API a Pro page uses ----------------------------------------------------------------
  // pro/<feature>.js (loaded by loadProFeatures only for the features /api/me lists) registers its page through
  // window.EpsPro.addPage and may add a Backups / Undo section; a feature that is off has only its menu entry (addProMenu).
  var PRO_BACKUPS = [];
  window.EpsPro = { api: api, el: el, clear: clear, table: table, card: card, withReason: withReason, notice: notice, isRole: isRole,
    fmtNum: fmtNum, fmtTime: fmtTime, timeEl: timeEl, status: status, qs: qs, textOf: textOf, watchRequest: watchRequest,
    // the Backups page's restore dialog (plan, break-glass, a backup first, the engine applies) - policy as code applies through it
    caRestoreDialog: caRestoreDialog,
    addPage: function (pg) { var old = pageOf(pg.id); if (old) PAGES.splice(PAGES.indexOf(old), 1, pg); else PAGES.push(pg); render(); },
    addBackupsSection: function (fn) { PRO_BACKUPS.push(fn); } };
  function drawProBackups(p) { PRO_BACKUPS.forEach(function (f) { try { f(p); } catch (e) { /* a Pro section never breaks the page */ } }); }
  // the Pro pages' menu entries (names only - no Pro code here). The page itself comes from pro/<feature>.js, which
  // loadProFeatures loads ONLY when /api/me lists the feature (INSTALL-PRO); otherwise the entry opens a page that says so.
  var PRO_PAGES = [
    { feature: 'passkey-tracker', hash: 'passkey', label: 'Passkey rollout', menu: 'Identity report', desc: 'Per persona: who has a passkey or another phishing-resistant method, the target date, who to chase.' },
    { feature: 'stale-identities', hash: 'stale', label: 'Stale identities', menu: 'Identity report', desc: 'Inactive users and guests: review them and approve - they are disabled (and can be put back).' },
    { feature: 'licence-optimisation', hash: 'license-optimization', label: 'License optimization', menu: 'Identity report', desc: 'Licenses to review - unused, held twice, plans off for everyone - priced with your own prices. Read only.' },
    { feature: 'policy-as-code', hash: 'policy-as-code', label: 'Policy as code', menu: 'Conditional Access', desc: 'Your policies as JSON in Git: push them, read a reviewed commit back, apply what you pick.' },
    { feature: 'mcp', hash: 'api-mcp', label: 'API and MCP', menu: 'Administration', desc: 'Your own scripts (API) and AI assistants (MCP) use Entra Policy Suite with your own sign-in and your own role.' }];
  function addProMenu(m) {
    var on = m.proFeatures || [];
    PRO_PAGES.forEach(function (x) {
      var grp = NAV_GROUPS.filter(function (g) { return g.label === x.menu; })[0] || NAV_GROUPS[NAV_GROUPS.length - 1];
      // owner 2026-11-09 (screenshot: "Pro Enterprise" in the header and "Policy as code (Pro)" in the menu): "(Pro)" only
      // where the feature is NOT on - it tells a Community install what needs Pro; a Pro install just has the page
      if (!grp.items.some(function (it) { return it.hash === x.hash; })) grp.items.push({ hash: x.hash, label: x.label + (on.indexOf(x.feature) < 0 ? ' (Pro)' : ''), desc: x.desc });
      if (on.indexOf(x.feature) < 0 && !pageOf(x.hash)) PAGES.push({ id: x.hash, label: x.label, role: 'Reader', draw: function (p) {
        p.appendChild(el('div', { class: 'bar bar-info' }, 'A Pro feature - see ', el('a', { href: '#license', text: 'License' }), '. ' + x.desc)); return Promise.resolve(); } });
    });
  }
})();
