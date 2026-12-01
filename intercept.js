// Intercept view (Burp-style): one queue for held HTTP requests, HTTP responses and page WebSocket frames.
// Edit / forward / drop each item; match & replace rules for HTTP and WebSocket in either direction.
// HTTP holding is done by the background with CDP Fetch; WebSocket holding by wshook.js inside the page.

import { $, h, toast, makeResizer } from './dom.js';
import { buildRawRequest, parseRawRequest, highlightHtml, prettify, detectKind, b64ToBytes, formatSize } from './formatters.js';

const Q = {
  http: { req: false, resp: false, filter: '', rules: [] },
  ws: { out: false, in: false, filter: '', rules: [] },
  held: new Map(),   // key -> {src:'http'|'ws', rec}
  selected: null,
  tab: 'queue',
};
let ctx;
let queued = false;
const drafts = { http: null, ws: null };

const keyOf = (src, rec) => src + ':' + rec.id;

export async function initIntercept(context) {
  ctx = context;
  const root = $('#view-intercept');
  root.innerHTML = '';
  const tabs = h('div', { class: 'vtabs', id: 'icTabs' },
    ...[['queue', 'Queue'], ['rules', 'Match & replace']].map(([id, label]) =>
      h('button', { 'data-tab': id, text: label, onclick: () => { Q.tab = id; queue(); } })));
  const sw = (id, label, title) => h('label', { class: 'wsi-switch', title }, h('input', { type: 'checkbox', id }), ' ' + label);
  const filter = h('input', { id: 'icFilter', placeholder: 'only URLs containing…', spellcheck: 'false', style: { width: '200px' } });
  root.append(
    h('div', { class: 'toolbar' },
      tabs,
      h('span', { class: 'ic-group', text: 'HTTP' }),
      sw('icReq', 'Requests', 'Hold requests from tracked tabs before they are sent'),
      sw('icResp', 'Responses', 'Hold responses before the page receives them'),
      h('span', { class: 'ic-group', text: 'WebSocket' }),
      sw('icWsOut', '↑', 'Hold frames the page sends'),
      sw('icWsIn', '↓', 'Hold frames the server sends (the page’s keep-alive may time out while you edit)'),
      filter,
      h('div', { class: 'spacer' }),
      h('span', { id: 'icInfo', class: 'muted' }),
      h('button', { class: 'btn', text: 'Forward all', onclick: () => releaseAll('forward') }),
      h('button', { class: 'btn danger', text: 'Drop all', onclick: () => releaseAll('drop') })),
    h('div', { id: 'icQueue', class: 'split-h' },
      h('div', { class: 'pane', id: 'icListPane' }, h('div', { class: 'pane-body', id: 'icList' })),
      h('div', { class: 'gutter-v', 'data-resize': 'ic' }),
      h('div', { class: 'pane', id: 'icEditPane' }, h('div', { class: 'pane-body', id: 'icEdit' }))),
    h('div', { id: 'icRules', class: 'wsi-rules', hidden: true }));
  makeResizer($('[data-resize="ic"]'), '--icW', 'x', () => $('#icQueue'), { min: 260, storeKey: 'icW' });

  const pushHttp = async () => {
    const r = await chrome.runtime.sendMessage({ type: 'httpSetCfg', cfg: { req: $('#icReq').checked, resp: $('#icResp').checked, filter: filter.value.trim() } });
    if (r?.ok && ($('#icReq').checked || $('#icResp').checked) && !r.sessions) toast('No tracked tab yet — click the extension icon on a page first.', 3500);
  };
  const pushWs = () => chrome.runtime.sendMessage({ type: 'wsSetCfg', cfg: { out: $('#icWsOut').checked, in: $('#icWsIn').checked, filter: filter.value.trim() } });
  $('#icReq').addEventListener('change', pushHttp);
  $('#icResp').addEventListener('change', pushHttp);
  $('#icWsOut').addEventListener('change', pushWs);
  $('#icWsIn').addEventListener('change', pushWs);
  let ft; filter.addEventListener('input', () => { clearTimeout(ft); ft = setTimeout(() => { pushHttp(); pushWs(); }, 400); });

  const [hs, ws] = await Promise.all([chrome.runtime.sendMessage({ type: 'httpState' }), chrome.runtime.sendMessage({ type: 'wsState' })]);
  Q.http = hs.cfg; Q.ws = ws.cfg;
  for (const r of hs.held) Q.held.set(keyOf('http', r), { src: 'http', rec: r });
  for (const r of ws.held) Q.held.set(keyOf('ws', r), { src: 'ws', rec: r });
  syncSwitches();
  queue();
}

function syncSwitches() {
  $('#icReq').checked = !!Q.http.req; $('#icResp').checked = !!Q.http.resp;
  $('#icWsOut').checked = !!Q.ws.out; $('#icWsIn').checked = !!Q.ws.in;
  if (document.activeElement !== $('#icFilter')) $('#icFilter').value = Q.http.filter || Q.ws.filter || '';
}

export function interceptOnMessage(m) {
  const add = (src, list) => {
    const wasEmpty = !Q.held.size;
    for (const r of list) Q.held.set(keyOf(src, r), { src, rec: r });
    if (wasEmpty && !Q.selected && list[0]) Q.selected = keyOf(src, list[0]);
  };
  const remove = (src, ids) => {
    for (const id of ids) Q.held.delete(src + ':' + id);
    if (Q.selected && !Q.held.has(Q.selected)) Q.selected = sorted()[0]?.key || null;
  };
  switch (m.type) {
    case 'httpHeld': add('http', m.held); break;
    case 'httpReleased': remove('http', m.ids); break;
    case 'httpCfg': Q.http = m.cfg; syncSwitches(); break;
    case 'wsHeld': add('ws', m.held); break;
    case 'wsReleased': remove('ws', m.ids); break;
    case 'wsCfg': Q.ws = m.cfg; syncSwitches(); break;
    default: return;
  }
  queue();
}

function queue() {
  if (queued) return;
  queued = true;
  requestAnimationFrame(() => { queued = false; render(); });
}

function sorted() {
  return [...Q.held.entries()].map(([key, v]) => ({ key, ...v })).sort((a, b) => a.rec.time - b.rec.time);
}

function render() {
  ctx.setBadge(Q.held.size);
  for (const b of document.querySelectorAll('#icTabs button')) b.classList.toggle('active', b.dataset.tab === Q.tab);
  $('#icQueue').hidden = Q.tab !== 'queue';
  $('#icRules').hidden = Q.tab !== 'rules';
  const nRules = (Q.http.rules || []).filter(r => r.enabled && r.find).length + (Q.ws.rules || []).filter(r => r.enabled && r.find).length;
  $('#icInfo').textContent = `${Q.held.size} held · ${nRules} active rule${nRules === 1 ? '' : 's'}`;
  if (Q.tab === 'queue') renderQueue(); else renderRules();
}

// ------------------------------------------------------------------ queue list

function label(item) {
  const r = item.rec;
  if (item.src === 'ws') return { badge: r.dir === 'out' ? 'WS ↑' : 'WS ↓', cls: 'ws', main: (wsText(r) ?? '[binary] ' + r.b64).slice(0, 200), sub: shortUrl(r.url) + ' · ' + formatSize(r.size || 0) };
  if (r.stage === 'request') return { badge: 'REQ', cls: 'req', main: `${r.method} ${r.url}`, sub: `${r.resourceType || ''} · tab ${r.tabId}${r.body ? ' · body ' + formatSize(r.body.length) : ''}` };
  return { badge: 'RESP', cls: 'resp', main: `${r.status} ${r.method} ${r.url}`, sub: `${r.resourceType || ''} · ${(r.headers.find(([k]) => k.toLowerCase() === 'content-type') || [])[1] || ''}` };
}

function renderQueue() {
  const list = $('#icList');
  list.innerHTML = '';
  const items = sorted();
  if (!items.length) {
    const any = Q.http.req || Q.http.resp || Q.ws.out || Q.ws.in;
    list.append(h('div', { class: 'placeholder', html: (any ? 'Waiting for traffic from tracked tabs…' :
      'Interception is off. Tick <b>Requests</b> / <b>Responses</b> (HTTP) or <b>↑</b> / <b>↓</b> (WebSocket).') +
      '<br><br>Only traffic that would be captured is held: excluded types/domains and out-of-scope URLs pass straight through. ' +
      'Turning a switch off forwards everything it was holding, unchanged.' }));
  }
  for (const it of items) {
    const l = label(it);
    const row = h('div', { class: 'pm-row' + (it.key === Q.selected ? ' sel' : '') },
      h('span', { class: 'ic-badge ' + l.cls, text: l.badge }),
      h('div', { class: 'pm-t' }, h('div', { class: 'mono', text: l.main }), h('div', { class: 'muted small', text: l.sub })),
      h('span', { class: 'pm-time', text: new Date(it.rec.time).toLocaleTimeString() }));
    row.addEventListener('click', () => { Q.selected = it.key; queue(); });
    list.append(row);
  }
  renderEditor();
}

function shortUrl(u) {
  try { const x = new URL(u); return x.host + x.pathname; } catch { return u || ''; }
}

// ------------------------------------------------------------------ editors

let editorFor = null;
function renderEditor() {
  const el = $('#icEdit');
  const it = Q.held.get(Q.selected);
  if (!it) { editorFor = null; el.innerHTML = ''; el.append(h('div', { class: 'placeholder', text: Q.held.size ? 'Select a held item.' : '' })); return; }
  if (editorFor === Q.selected) return; // keep the user's edits
  editorFor = Q.selected;
  el.innerHTML = '';
  if (it.src === 'ws') wsEditor(el, it.rec);
  else if (it.rec.stage === 'request') reqEditor(el, it.rec);
  else respEditor(el, it.rec);
}

const BIN_MARK = (n) => `[binary body, ${n} bytes — forwarded unchanged unless you replace this line]`;

const put = (el, ...nodes) => el.append(...nodes.filter(Boolean));

function actionBar(...btns) { return h('div', { class: 'ws-comp-bar' }, ...btns); }

async function sendRelease(msg) {
  const r = await chrome.runtime.sendMessage(msg);
  if (!r.ok) toast(r.error, 4000);
  return r;
}

function reqEditor(el, r) {
  const binLen = r.bodyB64 != null ? Math.floor(r.bodyB64.length * 3 / 4) : 0;
  const original = buildRawRequest({ method: r.method, url: r.url, protocol: '', headers: r.headers, body: r.bodyB64 != null ? BIN_MARK(binLen) : (r.body || '') });
  const ta = h('textarea', { class: 'ws-compose ic-ta', spellcheck: 'false', wrap: 'off' });
  ta.value = original;
  const respToo = h('input', { type: 'checkbox' });
  const scheme = (() => { try { return new URL(r.url).protocol.replace(':', ''); } catch { return 'https'; } })();
  const forward = async (edited) => {
    if (!edited || ta.value === original) { await sendRelease({ type: 'httpRelease', id: r.id, action: 'forward', interceptResponse: respToo.checked }); return; }
    let p;
    try { p = parseRawRequest(ta.value, scheme); } catch (err) { toast(err.message, 3500); return; }
    const keepBody = r.bodyB64 != null && p.body === BIN_MARK(binLen);
    await sendRelease({ type: 'httpRelease', id: r.id, action: 'forward', interceptResponse: respToo.checked, keepBody, edit: { method: p.method, url: p.url, headers: p.headers, body: keepBody ? null : p.body } });
  };
  ta.addEventListener('keydown', (e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); forward(true); } });
  put(el,
    h('table', { class: 'kv' },
      h('tr', {}, h('td', { text: 'Request' }), h('td', { text: `${r.method} ${r.url}` })),
      h('tr', {}, h('td', { text: 'Type / tab' }), h('td', { text: `${r.resourceType || '?'} · tab ${r.tabId}` }))),
    r.ruleChanged ? h('div', { class: 'ws-note', text: 'Already changed by a match & replace rule (shown with the replacement applied).' }) : null,
    h('div', { class: 'muted small', text: 'Chrome attaches cookies after this point: they are not shown here, but a Cookie header you add is sent instead. The Host line is informational — change the request line URL or Host to retarget.' }),
    actionBar(
      h('label', { class: 'small', title: 'Hold the response to this request as well' }, respToo, ' Intercept the response'),
      h('div', { class: 'spacer' }),
      h('button', { class: 'btn', text: '→ Repeater', title: 'Copy into a new Repeater tab (the held request stays held)', onclick: () => ctx.toRepeater(ta.value, scheme, `${r.method} ${shortUrl(r.url).slice(0, 24)}`) }),
      h('button', { class: 'btn', text: 'Forward original', onclick: () => forward(false) }),
      h('button', { class: 'btn danger', text: 'Drop', onclick: () => sendRelease({ type: 'httpRelease', id: r.id, action: 'drop' }) }),
      h('button', { class: 'btn primary', text: 'Forward ▶', title: 'Forward with your edits (Ctrl/⌘ + Enter)', onclick: () => forward(true) })),
    ta);
  ta.focus();
}

function respEditor(el, r) {
  const binLen = r.bodyB64 != null ? Math.floor(r.bodyB64.length * 3 / 4) : 0;
  const head = [`HTTP/1.1 ${r.status} ${r.statusText || ''}`.trimEnd(), ...r.headers.map(([k, v]) => `${k}: ${v}`)].join('\n');
  const original = head + '\n\n' + (r.bodyB64 != null ? BIN_MARK(binLen) : (r.body || ''));
  const ta = h('textarea', { class: 'ws-compose ic-ta', spellcheck: 'false', wrap: 'off' });
  ta.value = original;
  const forward = async (edited) => {
    if (!edited || ta.value === original) { await sendRelease({ type: 'httpRelease', id: r.id, action: 'forward' }); return; }
    let p;
    try { p = parseRawResponse(ta.value); } catch (err) { toast(err.message, 3500); return; }
    const keepBody = r.bodyB64 != null && p.body === BIN_MARK(binLen);
    await sendRelease({ type: 'httpRelease', id: r.id, action: 'forward', keepBody, edit: { ...p, body: keepBody ? null : p.body } });
  };
  ta.addEventListener('keydown', (e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); forward(true); } });
  const prettyBtn = h('button', { class: 'mini', text: 'Pretty body', title: 'Reformat a JSON body for editing', onclick: () => {
    try { const p = parseRawResponse(ta.value); const v = JSON.parse(p.body); const i = ta.value.indexOf('\n\n'); ta.value = ta.value.slice(0, i + 2) + JSON.stringify(v, null, 2); } catch { toast('Body is not JSON'); }
  } });
  put(el,
    h('table', { class: 'kv' },
      h('tr', {}, h('td', { text: 'Response to' }), h('td', { text: `${r.method} ${r.url}` })),
      h('tr', {}, h('td', { text: 'Type / tab' }), h('td', { text: `${r.resourceType || '?'} · tab ${r.tabId}` }))),
    r.bodyErr ? h('div', { class: 'ws-note', text: 'Body not editable: ' + r.bodyErr }) : null,
    r.ruleChanged ? h('div', { class: 'ws-note', text: 'Already changed by a match & replace rule (shown with the replacement applied).' }) : null,
    h('div', { class: 'muted small', text: 'The body is shown decoded (gzip/br already removed); Content-Encoding and Content-Length are dropped and recomputed when you forward an edited response.' }),
    actionBar(
      prettyBtn,
      h('div', { class: 'spacer' }),
      h('button', { class: 'btn', text: 'Forward original', onclick: () => forward(false) }),
      h('button', { class: 'btn danger', text: 'Drop', onclick: () => sendRelease({ type: 'httpRelease', id: r.id, action: 'drop' }) }),
      h('button', { class: 'btn primary', text: 'Forward ▶', title: 'Forward with your edits (Ctrl/⌘ + Enter)', onclick: () => forward(true) })),
    ta);
  ta.focus();
}

function parseRawResponse(raw) {
  raw = raw.replace(/\r\n/g, '\n');
  const sep = raw.indexOf('\n\n');
  const head = sep >= 0 ? raw.slice(0, sep) : raw;
  const body = sep >= 0 ? raw.slice(sep + 2) : '';
  const lines = head.split('\n').filter(l => l.trim());
  const m = (lines.shift() || '').match(/^HTTP\/[\d.]+\s+(\d{3})(?:\s+(.*))?$/i);
  if (!m) throw new Error('First line must be a status line, e.g. HTTP/1.1 200 OK');
  const headers = lines.map(l => { const i = l.indexOf(':'); if (i <= 0) throw new Error('Bad header line: ' + l); return [l.slice(0, i).trim(), l.slice(i + 1).trim()]; });
  return { status: +m[1], statusText: (m[2] || '').trim(), headers, body };
}

// ---- WebSocket frame editor

function wsText(r) {
  if (r.b64 == null) return r.text ?? '';
  try { return new TextDecoder('utf-8', { fatal: true }).decode(b64ToBytes(r.b64)); } catch { return null; }
}
function bytesToB64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}

function wsEditor(el, r) {
  const t = wsText(r);
  const kind = h('select', {}, h('option', { value: 'text', text: 'Text' }), h('option', { value: 'b64', text: 'Binary (base64)' }));
  kind.value = t == null ? 'b64' : 'text';
  const ta = h('textarea', { class: 'ws-compose ic-ta', spellcheck: 'false' });
  ta.value = t == null ? r.b64 : t;
  kind.addEventListener('change', () => {
    try {
      if (kind.value === 'b64') ta.value = bytesToB64(new TextEncoder().encode(ta.value));
      else ta.value = new TextDecoder('utf-8', { fatal: true }).decode(b64ToBytes(ta.value));
    } catch { toast('Not valid UTF-8 — keeping base64'); kind.value = 'b64'; }
  });
  const forward = async (edited) => {
    let data = ta.value;
    if (kind.value === 'b64') { data = data.replace(/\s+/g, ''); try { atob(data); } catch { toast('Invalid base64'); return; } }
    await sendRelease(edited ? { type: 'wsRelease', id: r.id, action: 'forward', kind: kind.value, data } : { type: 'wsRelease', id: r.id, action: 'forward' });
  };
  ta.addEventListener('keydown', (e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); forward(true); } });
  const entry = r.entryId != null ? ctx.getEntry(r.entryId) : null;
  put(el,
    h('table', { class: 'kv' },
      h('tr', {}, h('td', { text: 'Direction' }), h('td', { text: r.dir === 'out' ? '↑ page → server' : '↓ server → page' })),
      h('tr', {}, h('td', { text: 'Socket' }), h('td', { text: r.url || '' })),
      h('tr', {}, h('td', { text: 'History' }), h('td', {}, entry
        ? h('a', { href: '#', text: `#${entry.id}`, onclick: (ev) => { ev.preventDefault(); ctx.selectEntry(entry.id); } })
        : h('span', { class: 'muted', text: 'not in history' })))),
    r.clipped ? h('div', { class: 'ws-note', text: 'Frame larger than 256 KB: only the beginning is shown. Forward original to send it complete.' }) : null,
    actionBar(kind,
      h('button', { class: 'mini', text: '{ }', title: 'Pretty-print / minify JSON', onclick: () => {
        try { const v = JSON.parse(ta.value); ta.value = /\n/.test(ta.value) ? JSON.stringify(v) : JSON.stringify(v, null, 2); } catch { toast('Not JSON'); }
      } }),
      h('div', { class: 'spacer' }),
      h('button', { class: 'btn', text: 'Forward original', onclick: () => forward(false) }),
      h('button', { class: 'btn danger', text: 'Drop', onclick: () => sendRelease({ type: 'wsRelease', id: r.id, action: 'drop' }) }),
      h('button', { class: 'btn primary', text: 'Forward ▶', onclick: () => forward(true) })),
    ta);
  if (t != null && t.length < 200000) {
    const p = prettify(t, detectKind('', t));
    if (p.text !== t) el.append(h('div', { class: 'pm-sub', text: 'Original (formatted)' }), h('pre', { class: 'code', html: highlightHtml(p.text, p.lang) }));
  }
  ta.focus();
}

async function releaseAll(action) {
  if (!Q.held.size) return;
  const r = await chrome.runtime.sendMessage({ type: 'interceptReleaseAll', action });
  toast(`${action === 'drop' ? 'Dropped' : 'Forwarded'} ${r.n} item${r.n === 1 ? '' : 's'}`);
}

// ------------------------------------------------------------------ match & replace

const HTTP_DIRS = [['both', '⇅ both'], ['request', '→ requests'], ['response', '← responses']];
const WS_DIRS = [['both', '↑↓ both'], ['out', '↑ outgoing'], ['in', '↓ incoming']];

function renderRules() {
  const el = $('#icRules');
  if (el.contains(document.activeElement) && drafts.http) return; // don't clobber typing
  drafts.http = (Q.http.rules || []).map(r => ({ ...r }));
  drafts.ws = (Q.ws.rules || []).map(r => ({ ...r }));
  el.innerHTML = '';
  put(el,
    rulesCard('HTTP match & replace', 'http', HTTP_DIRS,
      'Plain text (or regex) replacement in traffic of tracked tabs. <b>Requests</b>: URL, header lines (<code>Name: value</code>) and text body. ' +
      '<b>Responses</b>: header lines and decoded text body. Applied before interception, so held items already show the result. ' +
      'Excluded / out-of-scope traffic is not touched. Replays from Repeater are not rewritten.',
      'httpSetRules'),
    rulesCard('WebSocket match & replace', 'ws', WS_DIRS,
      'Applied inside the page to every <b>text</b> frame of instrumented sockets. History keeps the bytes from the wire, tagged <i>match &amp; replace</i>. ' +
        '<b>The page\u2019s own scripts can read these rules</b> (they run in its JavaScript world) — don\u2019t put secrets in them.',
      'wsSetRules'));
}

function rulesCard(title, key, dirs, help, msgType) {
  const card = h('div', { class: 'card wide' });
  const draw = () => {
    card.innerHTML = '';
    const list = drafts[key];
    const table = h('table', { class: 'kv wsi-rtable' },
      h('tr', {}, ...['On', 'Direction', 'Find', 'Regex', 'Replace with', 'Note', ''].map(x => h('th', { text: x }))));
    list.forEach((r, i) => {
      const on = h('input', { type: 'checkbox' }); on.checked = r.enabled;
      const dir = h('select', {}, ...dirs.map(([v, l]) => h('option', { value: v, text: l })));
      dir.value = r.dir;
      const find = h('input', { type: 'text', value: r.find, spellcheck: 'false', placeholder: 'text to find' });
      const rx = h('input', { type: 'checkbox' }); rx.checked = r.regex;
      const rep = h('input', { type: 'text', value: r.replace, spellcheck: 'false', placeholder: 'replacement (empty = delete; $1 with regex)' });
      const note = h('input', { type: 'text', value: r.note || '', spellcheck: 'false', placeholder: 'optional' });
      on.addEventListener('change', () => { r.enabled = on.checked; });
      dir.addEventListener('change', () => { r.dir = dir.value; });
      find.addEventListener('input', () => { r.find = find.value; });
      rx.addEventListener('change', () => { r.regex = rx.checked; });
      rep.addEventListener('input', () => { r.replace = rep.value; });
      note.addEventListener('input', () => { r.note = note.value; });
      table.append(h('tr', {},
        h('td', {}, on), h('td', {}, dir), h('td', {}, find), h('td', {}, rx), h('td', {}, rep), h('td', {}, note),
        h('td', {}, h('button', { class: 'mini', text: '✕', title: 'Delete rule', onclick: () => { list.splice(i, 1); draw(); } }))));
    });
    const save = async () => {
      for (const r of list) if (r.regex && r.find) { try { new RegExp(r.find, 'g'); } catch (err) { toast('Bad regex: ' + err.message, 3500); return; } }
      const res = await chrome.runtime.sendMessage({ type: msgType, rules: list });
      if (res.ok) toast('Rules applied');
      document.activeElement?.blur();
    };
    card.append(h('h2', { text: title }), h('p', { class: 'muted', html: help }), table,
      h('div', { class: 'actions' },
        h('button', { class: 'btn', text: '+ Add rule', onclick: () => { list.push({ enabled: true, dir: 'both', find: '', replace: '', regex: false, note: '' }); draw(); } }),
        h('button', { class: 'btn primary', text: 'Save & apply', onclick: save }),
        h('span', { class: 'muted small', text: 'Rules persist across browser restarts.' })));
  };
  draw();
  return card;
}
