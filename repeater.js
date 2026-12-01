// Repeater: edit any raw request and re-send it (via the background service worker).

import { $, h, toast, copyText, showMenu, makeResizer } from './dom.js';
import { Viewer, responseViews } from './viewer.js';
import { parseRawRequest, toCurl, toFetch, toPython, formatSize, escapeHtml } from './formatters.js';
import { headerJwts, decodeJwt, expiryText } from './jwt.js';
import { loadSettings, saveSettings } from './common.js';
import { openJar, initJarCount } from './jarview.js';
import { setupWsRepeater, renderWsTab, restoreWsTab, wsTabForPersist, wsrDetach } from './wsrepeater.js';

const MAX_PERSIST_BODY = 256 * 1024;
let state = { tabs: [], activeId: null, nextNum: 1 };
let viewer;
let persistTimer;
let onCount = () => {};
let renderedWs = null;

export function initRepeater({ onCountChange }) {
  onCount = onCountChange || onCount;
  viewer = new Viewer($('#repRespPane'), { title: 'Response', storeKey: 'rep-resp' });
  makeResizer($('[data-resize="rep"]'), '--repW', 'x', () => $('#repSplit'), { min: 200, storeKey: 'repW' });

  $('#repNewBlank').addEventListener('click', () => newTab({ raw: 'GET / HTTP/1.1\nHost: example.com\nUser-Agent: ChromeProxy\nAccept: */*\n\n', name: 'blank' }));
  $('#repSend').addEventListener('click', () => send());
  $('#repCancel').addEventListener('click', cancel);
  $('#repPrev').addEventListener('click', () => histStep(-1));
  $('#repNext').addEventListener('click', () => histStep(1));
  $('#repEditor').addEventListener('input', () => { const t = activeHttp(); if (t) { t.raw = $('#repEditor').value; updateTarget(); persist(); } });
  $('#repEditor').addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); send(); }
    if (e.key === 'Tab' && !e.metaKey && !e.ctrlKey) {
      e.preventDefault();
      const ta = e.target, s = ta.selectionStart;
      ta.setRangeText('\t', s, ta.selectionEnd, 'end');
      ta.dispatchEvent(new Event('input'));
    }
  });
  $('#repScheme').addEventListener('change', (e) => { const t = activeHttp(); if (t) { t.scheme = e.target.value; updateTarget(); persist(); } });
  $('#repFollow').addEventListener('change', (e) => { const t = activeHttp(); if (t) { t.follow = e.target.checked; persist(); } });
  $('#repTimeout').addEventListener('change', (e) => { const t = activeHttp(); if (t) { t.timeout = +e.target.value || 60; persist(); } });
  $('#repCopyBtn').addEventListener('click', (e) => {
    const t = activeHttp(); if (!t) return;
    let req;
    try { req = parseRawRequest(t.raw, t.scheme); } catch (err) { toast(err.message); return; }
    const r = e.target.getBoundingClientRect();
    showMenu(r.left, r.bottom + 2, [
      { label: 'cURL', action: () => copyText(toCurl(req), 'Copied cURL') },
      { label: 'JavaScript fetch()', action: () => copyText(toFetch(req), 'Copied fetch()') },
      { label: 'Python requests', action: () => copyText(toPython(req), 'Copied Python') },
      { label: 'Raw request', action: () => copyText(t.raw, 'Copied raw request') },
      { label: 'Response (raw)', action: () => copyText(viewer.currentText(), 'Copied') },
    ]);
  });

  loadSettings().then(s => { $('#repJwt').checked = s.jwtRefresh; });
  chrome.storage.onChanged.addListener((ch, area) => { if (area === 'local' && ch.settings) $('#repJwt').checked = ch.settings.newValue?.jwtRefresh !== false; });
  $('#repJwt').addEventListener('change', async (e) => { const s = await loadSettings(); saveSettings({ ...s, jwtRefresh: e.target.checked }); });
  $('#repJarBtn').addEventListener('click', () => openJar({ onUse: useToken }));
  initJarCount();

  setupWsRepeater({ getTab: id => state.tabs.find(t => t.id === id && t.kind === 'ws'), persist, rerender: () => render() });

  chrome.storage.session.get('repeater').then(({ repeater }) => {
    if (repeater?.tabs) {
      state = repeater;
      for (const t of state.tabs) { t.sending = false; if (t.kind === 'ws') restoreWsTab(t); }
    }
    render();
  }).catch(render);
}

function active() { return state.tabs.find(t => t.id === state.activeId); }
function activeHttp() { const t = active(); return t && t.kind !== 'ws' ? t : null; }

function persist() {
  clearTimeout(persistTimer);
  persistTimer = setTimeout(() => {
    const trim = r => (r && r.body && r.body.length > MAX_PERSIST_BODY ? { ...r, body: r.body.slice(0, MAX_PERSIST_BODY), truncatedForStorage: true } : r);
    const copy = {
      ...state,
      tabs: state.tabs.map(t => t.kind === 'ws' ? wsTabForPersist(t)
        : ({ ...t, sending: false, resp: trim(t.resp), history: t.history.slice(-20).map(x => ({ ...x, resp: trim(x.resp) })) })),
    };
    chrome.storage.session.set({ repeater: copy }).catch(() => {
      // Quota: drop history responses and retry.
      copy.tabs.forEach(t => { (t.history || []).forEach(x => { x.resp = null; }); if (t.log) t.log = t.log.slice(-50); });
      chrome.storage.session.set({ repeater: copy }).catch(() => {});
    });
  }, 400);
}

export function newTab({ raw, scheme = 'https', name, send: autoSend = false, kind, frames }) {
  const id = 'r' + Date.now().toString(36) + Math.random().toString(36).slice(2, 5);
  const t = kind === 'ws'
    ? { id, kind: 'ws', name: name || 'WS ' + state.nextNum, num: state.nextNum++, raw, scheme, frames: frames || [], log: [], logN: 0, status: 'closed', history: [] }
    : { id, name: name || String(state.nextNum), num: state.nextNum++, raw, scheme, follow: false, timeout: 60, history: [], histIdx: -1, resp: null, sending: false };
  state.tabs.push(t);
  state.activeId = id;
  render();
  persist();
  if (autoSend) send();
  return t;
}

function closeTab(id) {
  const i = state.tabs.findIndex(t => t.id === id);
  if (i < 0) return;
  if (state.tabs[i].kind === 'ws') chrome.runtime.sendMessage({ type: 'wsrClose', cid: id }).catch(() => {});
  state.tabs.splice(i, 1);
  if (state.activeId === id) state.activeId = state.tabs[Math.min(i, state.tabs.length - 1)]?.id || null;
  render();
  persist();
}

function updateTarget() {
  const t = activeHttp();
  if (!t) return;
  try { $('#repTarget').textContent = '→ ' + parseRawRequest(t.raw, t.scheme).url; $('#repTarget').style.color = ''; }
  catch (err) { $('#repTarget').textContent = err.message; $('#repTarget').style.color = 'var(--err)'; }
}

function render() {
  onCount(state.tabs.length);
  const strip = $('#repTabs');
  strip.innerHTML = '';
  for (const t of state.tabs) {
    const label = h('span', { text: t.name });
    if (t.kind === 'ws') label.prepend(h('span', { class: 'ws-badge' + (t.status === 'open' ? ' on' : ''), text: 'WS' }));
    const tab = h('div', { class: 'subtab' + (t.id === state.activeId ? ' active' : ''), title: 'Double-click to rename' },
      label, h('button', { class: 'x', text: '×', title: 'Close', onclick: (e) => { e.stopPropagation(); closeTab(t.id); } }));
    tab.addEventListener('click', () => { state.activeId = t.id; render(); });
    tab.addEventListener('dblclick', () => {
      const inp = h('input', { value: t.name });
      label.replaceWith(inp); inp.focus(); inp.select();
      const done = () => { t.name = inp.value.trim() || t.name; render(); persist(); };
      inp.addEventListener('blur', done);
      inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') inp.blur(); if (e.key === 'Escape') { inp.value = t.name; inp.blur(); } });
    });
    strip.append(tab);
  }
  strip.append(h('button', { class: 'subtab add', text: '+', title: 'New blank request', onclick: () => $('#repNewBlank').click() }));
  strip.append(h('button', { class: 'subtab add', text: '+ WS', title: 'New blank WebSocket connection', onclick: () => newTab({
    kind: 'ws', scheme: 'wss', name: 'WS blank',
    raw: 'GET / HTTP/1.1\nHost: example.com\nOrigin: https://example.com\nUser-Agent: ChromeProxy\n\n',
  }) }));

  const t = active();
  $('#repEmpty').hidden = !!t;
  $('#repMain').hidden = !t || t.kind === 'ws';
  $('#wsrMain').hidden = !t || t.kind !== 'ws';
  if (t?.kind === 'ws') {
    if (renderedWs !== t.id) {
      renderedWs = t.id;
      renderWsTab(t, $('#wsrMain'));
      makeResizer($('[data-resize="wsr"]'), '--wsrW', 'x', () => $('#wsrSplit'), { min: 240, storeKey: 'wsrW' });
    }
    return;
  }
  if (renderedWs) { renderedWs = null; wsrDetach(); $('#wsrMain').innerHTML = ''; }
  if (!t) return;
  const ed = $('#repEditor');
  if (ed.value !== t.raw) ed.value = t.raw;
  $('#repScheme').value = t.scheme;
  $('#repFollow').checked = !!t.follow;
  $('#repTimeout').value = t.timeout || 60;
  $('#repSend').disabled = t.sending;
  $('#repCancel').disabled = !t.sending;
  $('#repPrev').disabled = t.histIdx <= 0;
  $('#repNext').disabled = t.histIdx < 0 || t.histIdx >= t.history.length - 1;
  $('#repHistPos').textContent = t.history.length ? `${t.histIdx + 1}/${t.history.length}` : '';
  updateTarget();
  renderResponse(t);
}

function renderResponse(t) {
  if (t.sending) { viewer.setPlaceholder('Sending…'); return; }
  const r = t.resp;
  if (!r) { viewer.setPlaceholder('Press Send (Ctrl/⌘ + Enter) to issue the request.'); return; }
  if (!r.ok) {
    viewer.set({ views: [{ id: 'raw', label: 'Error', render: el => { el.append(h('pre', { class: 'code', text: r.error })); return r.error; } }], meta: '', note: notes(r) });
    return;
  }
  const ct = (r.headers.find(([k]) => k.toLowerCase() === 'content-type') || [])[1] || '';
  const views = responseViews({
    status: r.status, statusText: r.statusText, protocol: 'http/1.1', headers: r.headers,
    body: r.body, base64: r.base64, mimeType: ct, url: r.url,
  });
  const cls = r.status >= 500 ? 's-5' : r.status >= 400 ? 's-4' : r.status >= 300 ? 's-3' : 's-2';
  viewer.set({
    views,
    meta: `<span class="${cls}">${r.status || r.type}</span> · ${formatSize(r.size)} · ${Math.round(r.time)} ms` +
      (r.redirected ? ` · redirected → ${escapeHtml(r.url)}` : ''),
    note: notes(r),
  });
}

function notes(r) {
  const n = [...(r.warnings || [])];
  if (r.truncatedForStorage) n.push('Body truncated when restored from session storage.');
  n.push('Set-Cookie headers are hidden from fetch() responses by the browser.');
  return n.map(escapeHtml).join('<br>');
}

function histStep(d) {
  const t = activeHttp();
  if (!t || !t.history.length) return;
  t.histIdx = Math.max(0, Math.min(t.history.length - 1, t.histIdx + d));
  const x = t.history[t.histIdx];
  t.raw = x.raw; t.scheme = x.scheme; t.resp = x.resp;
  render();
  persist();
}

/** Put `token` into the active HTTP tab's Authorization header (adds the header when missing). */
function useToken(token) {
  const t = activeHttp();
  if (!t) { toast('Open an HTTP Repeater tab first'); return false; }
  const nl = t.raw.indexOf('\n\n') >= 0 ? t.raw.indexOf('\n\n') : t.raw.length;
  const head = t.raw.slice(0, nl), rest = t.raw.slice(nl);
  const lines = head.split('\n');
  const i = lines.findIndex((l, k) => k > 0 && /^authorization\s*:/i.test(l));
  if (i > 0) lines[i] = lines[i].replace(/^([^:]*:\s*).*$/, `$1Bearer ${token}`);
  else lines.push(`Authorization: Bearer ${token}`);
  t.raw = lines.join('\n') + rest;
  render(); persist();
  return true;
}

/**
 * JWT jar refresh: for every JWT in the raw request's headers (Authorization: Bearer, X-*-Token, Cookie, …), ask the background for a newer token with
 * the same issuer + sub (same audience preferred) and replace every occurrence of the old token in the raw text.
 * Returns {raw, notes}.
 */
export async function refreshJwts(raw, scheme) {
  const s = await loadSettings();
  if (!s.jwtRefresh) return { raw, notes: [] };
  let req;
  try { req = parseRawRequest(raw, scheme); } catch { return { raw, notes: [] }; }
  const tokens = headerJwts(req.headers);
  if (!tokens.length) return { raw, notes: [] };
  let host = '';
  try { host = new URL(req.url).host; } catch {}
  const r = await chrome.runtime.sendMessage({ type: 'jwtLookup', tokens, host }).catch(() => null);
  const notes = [];
  for (const { old, repl } of r?.results || []) {
    if (repl?.none) {
      notes.push(`The jar has a newer token for sub ${repl.sub}, but it was seen on ${repl.elsewhere}, not on this request's site — not substituted (tokens never cross sites; use 🔑 JWT jar → Use in tab to do it deliberately).`);
      continue;
    }
    if (!repl) {
      const exp = +decodeJwt(old)?.payload?.exp || 0;
      if (exp && exp * 1000 < Date.now()) notes.push(`Bearer JWT ${expiryText(exp)} and the jar has no newer token for the same issuer + sub — sent as is.`);
      continue;
    }
    raw = raw.split(old).join(repl.token);
    notes.push(`JWT refreshed from the jar (sub ${repl.sub}${repl.sameAud ? '' : ', different aud'}, ${repl.source === 'response' ? 'issued in a response' : 'sent by the app'} on ${repl.site}): old token ${expiryText(repl.oldExp)}, new token ${expiryText(repl.newExp)}.`);
  }
  return { raw, notes };
}

/** Programmatic replay used by the AI assistant (does not touch repeater tabs). */
export async function replayRaw(raw, { scheme = 'https', followRedirects = false, timeoutSec = 60 } = {}) {
  const { raw: fresh, notes } = await refreshJwts(raw, scheme);
  const req = parseRawRequest(fresh, scheme);
  const rid = 'ai' + Math.random().toString(36).slice(2);
  const resp = await chrome.runtime.sendMessage({ type: 'replay', rid, req: { ...req, followRedirects, timeoutSec } });
  if (notes.length && resp) resp.warnings = [...notes, ...(resp.warnings || [])];
  return { req, resp };
}

async function send() {
  const t = activeHttp();
  if (!t || t.sending) return;
  let req;
  try { req = parseRawRequest(t.raw, t.scheme); }
  catch (err) { toast(err.message, 3000); return; }
  t.sending = true;
  render();
  let jwtNotes = [];
  try {
    const r = await refreshJwts(t.raw, t.scheme);
    jwtNotes = r.notes;
    if (r.raw !== t.raw) {
      req = parseRawRequest(r.raw, t.scheme);
      t.raw = r.raw;
      toast('JWT refreshed from the jar', 2500);
    }
  } catch (err) { jwtNotes = ['JWT refresh skipped: ' + (err.message || err)]; }
  t.rid = 'rep' + Date.now() + Math.random().toString(36).slice(2, 6);
  render();
  let resp;
  try {
    resp = await chrome.runtime.sendMessage({ type: 'replay', rid: t.rid, req: { ...req, followRedirects: t.follow, timeoutSec: t.timeout || 60 } });
  } catch (err) {
    resp = { ok: false, error: String(err.message || err) };
  }
  t.sending = false;
  if (jwtNotes.length && resp) resp.warnings = [...jwtNotes, ...(resp.warnings || [])];
  t.resp = resp;
  t.history.push({ raw: t.raw, scheme: t.scheme, resp, at: Date.now() });
  if (t.history.length > 50) t.history.shift();
  t.histIdx = t.history.length - 1;
  render();
  persist();
}

function cancel() {
  const t = activeHttp();
  if (t?.sending) chrome.runtime.sendMessage({ type: 'cancelReplay', rid: t.rid });
}

export function getActiveRepeaterRaw() {
  const t = activeHttp();
  return t ? { name: t.name, raw: t.raw, scheme: t.scheme } : null;
}

/** Remove every repeater tab (used by "Clear everything"). */
export function clearRepeater() {
  for (const t of state.tabs) if (t.kind === 'ws') chrome.runtime.sendMessage({ type: 'wsrClose', cid: t.id }).catch(() => {});
  state = { tabs: [], activeId: null, nextNum: 1 };
  chrome.storage.session.remove('repeater').catch(() => {});
  render();
}
