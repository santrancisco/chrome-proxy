// Chrome Proxy — main UI controller.

import { $, $$, h, toast, copyText, showMenu, makeResizer, lsGet, lsSet } from './dom.js';
import { RESOURCE_TYPES, DEFAULT_SETTINGS, loadSettings, saveSettings, fileExtension, getHeader } from './common.js';
import * as db from './db.js';
import { compileQuery, scanBodyIndex } from './search.js';
import { Viewer, requestViews, responseViews } from './viewer.js';
import { buildRawRequest, toCurl, toFetch, toPython, formatSize, escapeHtml, decodeBody } from './formatters.js';
import { initRepeater, newTab as newRepeaterTab, getActiveRepeaterRaw, clearRepeater } from './repeater.js';
import { initAI, askAbout, resetChat } from './ai.js';
import { initPostMessage, pmOnMessage, pmSummaryForAI } from './postmessage.js';
import { initIntercept, interceptOnMessage } from './intercept.js';
import { wsrOnMessage } from './wsrepeater.js';
import { jarOnMessage } from './jarview.js';

const ROW_H = 24;
const COLS = [
  { key: 'id', label: '#' }, { key: 'tabId', label: 'Tab' }, { key: 'method', label: 'Method' },
  { key: 'host', label: 'Host' }, { key: 'path', label: 'Path' }, { key: 'status', label: 'Status' },
  { key: 'type', label: 'Type' }, { key: 'mimeType', label: 'MIME' }, { key: 'size', label: 'Size', r: true },
  { key: 'duration', label: 'ms', r: true }, { key: 'startTime', label: 'Time' },
];
const TYPE_CHIPS = [
  { id: 'doc', label: 'Doc', types: ['Document'] },
  { id: 'xhr', label: 'XHR/Fetch', types: ['XHR', 'Fetch', 'EventSource'] },
  { id: 'js', label: 'JS', types: ['Script'] },
  { id: 'css', label: 'CSS', types: ['Stylesheet'] },
  { id: 'img', label: 'Img', types: ['Image'] },
  { id: 'font', label: 'Font', types: ['Font'] },
  { id: 'media', label: 'Media', types: ['Media'] },
  { id: 'ws', label: 'WS', types: ['WebSocket'] },
  { id: 'other', label: 'Other', types: null },
];
const KNOWN_CHIP_TYPES = new Set(TYPE_CHIPS.flatMap(c => c.types || []));
const COLORS = [
  { name: 'red', css: '#d9534f' }, { name: 'orange', css: '#f0883e' }, { name: 'yellow', css: '#e3c341' },
  { name: 'green', css: '#4cae6c' }, { name: 'blue', css: '#4a7fd6' }, { name: 'purple', css: '#9b59d6' }, { name: '', css: 'transparent' },
];

const S = {
  entries: new Map(),
  list: [],
  selectedId: null,
  sort: lsGet('sort', { key: 'id', asc: true }),
  query: '',
  // v2 key: bodies search became the default; ignore older saved toggles.
  opts: lsGet('searchOpts.v2', { caseSensitive: false, regex: false, bodies: true }),
  chips: new Set(lsGet('chips', [])),
  tabFilter: null,       // {kind: 'root'|'tab', id}
  hostFilter: null,
  tabs: [],
  paused: false,
  settings: { ...DEFAULT_SETTINGS },
  bodyIndex: null,
  compiled: null,
  follow: true,
};

let reqViewer, respViewer;
let renderQueued = false;
let detailSig = '';

// ================================================================ init

init();

async function init() {
  reqViewer = new Viewer($('#reqPane'), { title: 'Request', storeKey: 'req' });
  respViewer = new Viewer($('#respPane'), { title: 'Response', storeKey: 'resp' });
  reqViewer.setPlaceholder('Select a request');
  respViewer.setPlaceholder('');

  makeResizer($('[data-resize="table"]'), '--tableH', 'y', () => $('#split-v'), { min: 80, storeKey: 'tableH' });
  makeResizer($('[data-resize="detail"]'), '--reqW', 'x', () => $('#detail'), { min: 160, storeKey: 'reqW' });

  setupMainTabs();
  setupToolbar();
  setupTable();
  setupSidebar();
  setupSettings();
  setupMemory();
  setupKeys();
  initRepeater({ onCountChange: n => { $('#repCount').textContent = n; } });
  initAI({
    getEntries: () => [...S.entries.values()],
    getEntry: id => S.entries.get(id),
    getSelectedId: () => S.selectedId,
    selectEntry: id => { showView('history'); select(id, { scroll: true }); },
    getTabs: () => S.tabs,
    getRepeater: getActiveRepeaterRaw,
    getPostMessage: () => pmSummaryForAI(),
  });
  initPostMessage({
    getEntries: () => [...S.entries.values()],
    selectEntry: id => { showView('history'); select(id, { scroll: true }); },
    reloadTab: () => $('#reloadBtn').click(),
    setBadge: n => { $('#pmCount').textContent = n; $('#pmCount').classList.toggle('hot', n > 0); },
  });
  initIntercept({
    getEntry: id => S.entries.get(id),
    selectEntry: id => { showView('history'); select(id, { scroll: true }); },
    setBadge: n => { $('#icCount').textContent = n; $('#icCount').classList.toggle('hot', n > 0); },
    toRepeater: (raw, scheme, name) => { newRepeaterTab({ raw, scheme: scheme === 'http' ? 'http' : 'https', name }); toast('Copied to Repeater'); },
  });

  // Live updates: connect first and buffer until the snapshot is loaded.
  const buffer = [];
  let loaded = false;
  const port = chrome.runtime.connect({ name: 'ui' });
  port.onMessage.addListener((m) => { if (loaded) onMessage(m); else buffer.push(m); });
  port.onDisconnect.addListener(() => showNotice('Lost connection to the background worker. Reload this window.'));

  S.settings = await loadSettings();
  fillSettingsForm();
  chrome.storage.onChanged.addListener((ch, area) => {
    if (area === 'local' && ch.settings) { S.settings = { ...DEFAULT_SETTINGS, ...ch.settings.newValue }; fillSettingsForm(); }
  });

  const st = await chrome.runtime.sendMessage({ type: 'getState' });
  S.tabs = st.tabs; S.paused = st.paused;
  await chrome.runtime.sendMessage({ type: 'flush' });
  const all = await db.getAllEntries();
  all.sort((a, b) => a.id - b.id);
  for (const e of all) S.entries.set(e.id, e);
  loaded = true;
  for (const m of buffer) onMessage(m);

  const tabParam = +new URLSearchParams(location.search).get('tab');
  if (tabParam) focusTabFilter(tabParam);
  renderPause();
  renderSidebar();
  recompute();
  if (S.opts.bodies) refreshBodyIndex();
  $('#tableBody').focus();
}

function onMessage(m) {
  switch (m.type) {
    case 'upsert': {
      let bodyArrived = false;
      for (const e of m.entries) {
        const old = S.entries.get(e.id);
        if (old && old.bodyState !== 'stored' && e.bodyState === 'stored') bodyArrived = true;
        S.entries.set(e.id, e);
      }
      if (bodyArrived && S.opts.bodies && S.query) refreshBodyIndex(1500);
      queueRender(true);
      if (S.selectedId != null && m.entries.some(e => e.id === S.selectedId)) renderDetail();
      break;
    }
    case 'removed':
      for (const id of m.ids) S.entries.delete(id);
      if (S.selectedId != null && !S.entries.has(S.selectedId)) { S.selectedId = null; renderDetail(); }
      queueRender(true);
      break;
    case 'cleared':
      S.entries.clear(); S.selectedId = null; renderDetail(); queueRender(true);
      break;
    case 'tabs':
      S.tabs = m.tabs; renderSidebar(); break;
    case 'paused':
      S.paused = m.paused; renderPause(); break;
    case 'notice':
      showNotice(m.text); break;
    case 'pm':
    case 'pmCleared':
      pmOnMessage(m); break;
    case 'wsHeld':
    case 'wsReleased':
    case 'wsCfg':
    case 'httpHeld':
    case 'httpReleased':
    case 'httpCfg':
      interceptOnMessage(m); break;
    case 'wsr':
      wsrOnMessage(m); break;
    case 'jwtJar':
      jarOnMessage(m); break;
    case 'focusTab':
      showView('history'); focusTabFilter(m.tabId); recompute(); break;
  }
}

function focusTabFilter(tabId) {
  const t = S.tabs.find(x => x.tabId === tabId);
  S.tabFilter = { kind: 'root', id: t ? t.rootTabId : tabId };
  renderSidebar();
}

// ================================================================ views / tabs

function setupMainTabs() {
  $$('#mainTabs button').forEach(b => b.addEventListener('click', () => showView(b.dataset.view)));
}

function showView(v) {
  $$('#mainTabs button').forEach(b => b.classList.toggle('active', b.dataset.view === v));
  $$('.view').forEach(el => el.classList.toggle('active', el.id === 'view-' + v));
  if (v === 'history') queueRender();
  if (v === 'settings') { updateStats(); startMemPolling(); } else stopMemPolling();
}

function showNotice(text) {
  const n = $('#notice');
  n.innerHTML = '';
  n.append(h('span', { text }), h('div', { class: 'spacer' }), h('button', { class: 'mini', text: 'Dismiss', onclick: () => { n.hidden = true; } }));
  n.hidden = false;
}

function renderPause() {
  $('#pauseBtn').textContent = S.paused ? '▶ Resume' : '⏸ Pause';
  const s = $('#captureState');
  const attached = S.tabs.filter(t => t.attached).length;
  s.className = 'state ' + (S.paused || !attached ? 'off' : 'on');
  s.textContent = S.paused ? '❚❚ Paused' : attached ? `● Capturing ${attached} tab${attached > 1 ? 's' : ''}` : '○ No tabs tracked';
}

// ================================================================ toolbar / filtering

function setupToolbar() {
  const search = $('#search');
  search.value = lsGet('query', '');
  S.query = search.value;
  let t;
  search.addEventListener('input', () => {
    clearTimeout(t);
    t = setTimeout(() => { S.query = search.value; lsSet('query', S.query); recompute(); if (S.opts.bodies) refreshBodyIndex(); }, 120);
  });
  const toggles = { optCase: 'caseSensitive', optRegex: 'regex', optBodies: 'bodies' };
  for (const [id, key] of Object.entries(toggles)) {
    const b = $('#' + id);
    b.classList.toggle('on', !!S.opts[key]);
    b.addEventListener('click', () => {
      S.opts[key] = !S.opts[key];
      b.classList.toggle('on', S.opts[key]);
      lsSet('searchOpts.v2', S.opts);
      if (key !== 'bodies' || S.opts.bodies) refreshBodyIndex(0);
      else S.bodyIndex = null;
      recompute();
    });
  }
  const chips = $('#typeChips');
  for (const c of TYPE_CHIPS) {
    const el = h('span', { class: 'chip' + (S.chips.has(c.id) ? ' on' : ''), text: c.label, title: 'Show only these types (click several to combine)' });
    el.addEventListener('click', () => {
      S.chips.has(c.id) ? S.chips.delete(c.id) : S.chips.add(c.id);
      el.classList.toggle('on');
      lsSet('chips', [...S.chips]);
      recompute();
    });
    chips.append(el);
  }
  $('#pauseBtn').addEventListener('click', () => chrome.runtime.sendMessage({ type: 'setPaused', paused: !S.paused }));
  $('#clearBtn').addEventListener('click', async () => {
    if (!confirm('Delete all captured history?')) return;
    await chrome.runtime.sendMessage({ type: 'clear' });
  });
  $('#reloadBtn').addEventListener('click', () => {
    let tabId = S.tabFilter?.id;
    if (tabId == null) tabId = S.tabs.find(t => t.rootTabId === t.tabId)?.tabId ?? S.tabs[0]?.tabId;
    if (tabId == null) { toast('No tracked tab'); return; }
    chrome.runtime.sendMessage({ type: 'reloadTab', tabId, bypassCache: true });
    toast('Reloading tab ' + tabId);
  });
}

let bodyTimer;
function refreshBodyIndex(delay = 300) {
  clearTimeout(bodyTimer);
  if (!S.opts.bodies || !S.query.trim()) { S.bodyIndex = null; return; }
  bodyTimer = setTimeout(async () => {
    const q = S.query;
    $('#filterInfo').textContent = 'searching bodies…';
    const idx = await scanBodyIndex(q, S.opts);
    if (q !== S.query) return;
    S.bodyIndex = idx;
    recompute();
  }, delay);
}

function chipPred() {
  if (!S.chips.size) return () => true;
  const types = new Set();
  let other = false;
  for (const c of TYPE_CHIPS) if (S.chips.has(c.id)) { if (c.types) c.types.forEach(t => types.add(t)); else other = true; }
  return e => types.has(e.type) || (other && !KNOWN_CHIP_TYPES.has(e.type));
}

function tabPred() {
  const f = S.tabFilter;
  if (!f) return () => true;
  return f.kind === 'tab' ? e => e.tabId === f.id : e => e.rootTabId === f.id || e.tabId === f.id;
}

function recompute() {
  S.compiled = compileQuery(S.query, S.opts, S.opts.bodies ? S.bodyIndex : null);
  $('#search').classList.toggle('bad', !!S.compiled.error);
  $('#search').title = S.compiled.error || '';
  queueRender(true);
  const term = S.compiled.freeTerms?.[0] || '';
  reqViewer.setFind(term);
  respViewer.setFind(term);
}

function filterSort() {
  const q = S.compiled?.pred || (() => true);
  const c = chipPred(), t = tabPred();
  const host = S.hostFilter;
  const list = [];
  for (const e of S.entries.values()) if (c(e) && t(e) && (!host || e.host === host) && q(e)) list.push(e);
  const { key, asc } = S.sort;
  if (key !== 'id' || !asc) {
    const dir = asc ? 1 : -1;
    list.sort((a, b) => {
      const x = a[key], y = b[key];
      if (x == null && y == null) return 0;
      if (x == null) return 1;
      if (y == null) return -1;
      return (x < y ? -1 : x > y ? 1 : 0) * dir || (a.id - b.id);
    });
  }
  S.list = list;
}

function queueRender(refilter = false) {
  if (refilter) S.needFilter = true;
  if (renderQueued) return;
  renderQueued = true;
  requestAnimationFrame(() => {
    renderQueued = false;
    if (S.needFilter) { filterSort(); S.needFilter = false; }
    renderTable();
    renderHostsThrottled();
    $('#histCount').textContent = S.entries.size;
    $('#filterInfo').textContent = S.list.length === S.entries.size ? `${S.entries.size} requests` : `${S.list.length} / ${S.entries.size} shown`;
  });
}

// ================================================================ table

function setupTable() {
  const head = $('#tableHead');
  for (const c of COLS) {
    const d = h('div', { text: c.label, class: c.r ? 'r' : '' });
    d.addEventListener('click', () => {
      S.sort = S.sort.key === c.key ? { key: c.key, asc: !S.sort.asc } : { key: c.key, asc: true };
      lsSet('sort', S.sort);
      renderHead();
      queueRender(true);
    });
    head.append(d);
  }
  renderHead();
  const body = $('#tableBody');
  body.addEventListener('scroll', () => {
    S.follow = body.scrollTop + body.clientHeight >= body.scrollHeight - ROW_H * 2;
    renderTable();
  });
  new ResizeObserver(() => renderTable()).observe(body);
  body.addEventListener('mousedown', (e) => {
    const row = e.target.closest('.trow');
    if (row) select(+row.dataset.id);
  });
  body.addEventListener('contextmenu', (e) => {
    const row = e.target.closest('.trow');
    if (!row) return;
    e.preventDefault();
    select(+row.dataset.id);
    rowMenu(S.entries.get(+row.dataset.id), e.clientX, e.clientY);
  });
  body.addEventListener('dblclick', (e) => {
    const row = e.target.closest('.trow');
    if (row) sendToRepeater(S.entries.get(+row.dataset.id));
  });
  body.addEventListener('keydown', (e) => {
    const i = S.list.findIndex(x => x.id === S.selectedId);
    const page = Math.max(1, Math.floor(body.clientHeight / ROW_H) - 1);
    let n = null;
    if (e.key === 'ArrowDown') n = i + 1;
    else if (e.key === 'ArrowUp') n = i - 1;
    else if (e.key === 'PageDown') n = i + page;
    else if (e.key === 'PageUp') n = i - page;
    else if (e.key === 'Home') n = 0;
    else if (e.key === 'End') n = S.list.length - 1;
    else if ((e.key === 'Delete' || e.key === 'Backspace') && S.selectedId != null) {
      e.preventDefault();
      const next = S.list[i + 1] || S.list[i - 1];
      chrome.runtime.sendMessage({ type: 'deleteEntries', ids: [S.selectedId] });
      if (next) select(next.id, { scroll: true });
      return;
    } else if (e.key === 'ContextMenu' && S.selectedId != null) {
      const r = body.getBoundingClientRect();
      rowMenu(S.entries.get(S.selectedId), r.left + 100, r.top + 40);
    }
    if (n != null && S.list.length) {
      e.preventDefault();
      n = Math.max(0, Math.min(S.list.length - 1, n));
      select(S.list[n].id, { scroll: true });
    }
  });
}

function renderHead() {
  [...$('#tableHead').children].forEach((d, i) => {
    const on = COLS[i].key === S.sort.key;
    d.classList.toggle('sorted', on);
    d.classList.toggle('asc', on && S.sort.asc);
  });
}

function statusClass(e) {
  if (e.state === 'failed') return 's-err';
  if (e.status == null) return 's-pend';
  return 's-' + Math.floor(e.status / 100);
}

function statusText(e) {
  if (e.state === 'failed') return e.error?.includes('canceled') ? 'cancel' : 'ERR';
  if (e.status == null) return e.state === 'lost' ? '?' : '…';
  return String(e.status);
}

function fmtTime(ts) {
  const d = new Date(ts);
  return d.toTimeString().slice(0, 8) + '.' + String(d.getMilliseconds()).padStart(3, '0');
}

function renderTable() {
  const body = $('#tableBody');
  const spacer = $('#tableSpacer');
  const n = S.list.length;
  spacer.style.height = n * ROW_H + 'px';
  const shouldFollow = S.follow && S.sort.key === 'id' && S.sort.asc;
  if (shouldFollow) body.scrollTop = Math.max(0, n * ROW_H - body.clientHeight);
  const first = Math.max(0, Math.floor(body.scrollTop / ROW_H) - 8);
  const last = Math.min(n, Math.ceil((body.scrollTop + body.clientHeight) / ROW_H) + 8);
  [...body.querySelectorAll('.trow, .empty-table')].forEach(r => r.remove());
  if (!n) {
    body.append(h('div', {
      class: 'empty-table',
      html: S.entries.size ? 'No requests match the current filters.' :
        S.tabs.length ? 'Waiting for traffic… interact with the tracked page, or press <b>⟳ Reload tab</b> to capture the initial load.' :
          'No tabs are being tracked.<br>Open any web page and click the <b>Chrome Proxy</b> toolbar icon, or use <b>+ Track another tab</b> on the left.',
    }));
    return;
  }
  const frag = document.createDocumentFragment();
  for (let i = first; i < last; i++) {
    const e = S.list[i];
    const row = document.createElement('div');
    row.className = 'row trow' + (e.id === S.selectedId ? ' sel' : '') + (e.color ? ' c-' + e.color : '');
    row.style.top = i * ROW_H + 'px';
    row.dataset.id = e.id;
    row.innerHTML =
      `<div class="num">${e.id}</div><div class="tabc">${e.tabId}${e.oopif ? '<sup title="cross-origin iframe/worker">⧉</sup>' : ''}</div>` +
      `<div class="m-${escapeHtml(e.method)}">${escapeHtml(e.method)}</div>` +
      `<div class="host" title="${escapeHtml(e.scheme + '://' + e.host)}">${escapeHtml(e.host)}</div>` +
      `<div class="path" title="${escapeHtml(e.url)}">${escapeHtml(e.path)}</div>` +
      `<div class="${statusClass(e)}" title="${escapeHtml(e.error || e.statusText || '')}">${statusText(e)}</div>` +
      `<div class="type">${escapeHtml(e.type)}</div>` +
      `<div class="mime" title="${escapeHtml(e.mimeType || '')}">${escapeHtml(e.mimeType || '')}</div>` +
      `<div class="size">${e.fromCache ? '<span title="from cache">⚡</span>' : ''}${formatSize(e.size)}</div>` +
      `<div class="dur">${e.duration != null ? Math.round(e.duration) : ''}</div>` +
      `<div class="when">${fmtTime(e.startTime)}</div>`;
    frag.append(row);
  }
  body.append(frag);
}

function select(id, { scroll = false } = {}) {
  if (!S.entries.has(id)) return;
  S.selectedId = id;
  if (scroll) {
    const i = S.list.findIndex(x => x.id === id);
    const body = $('#tableBody');
    if (i >= 0) {
      const top = i * ROW_H;
      if (top < body.scrollTop) body.scrollTop = top;
      else if (top + ROW_H > body.scrollTop + body.clientHeight) body.scrollTop = top + ROW_H - body.clientHeight;
    }
    S.follow = false;
  }
  renderTable();
  detailSig = '';
  renderDetail();
}

// ================================================================ detail panes

function entryReqModel(e) {
  return {
    method: e.method, url: e.url, protocol: e.protocol, headers: e.rawRequestHeaders || e.requestHeaders, body: e.postData,
    bodyB64: e.postDataB64, bodySize: e.postDataSize, bodyTruncated: e.postDataTruncated,
  };
}

function rawForEntry(e) {
  return buildRawRequest(entryReqModel(e));
}

let detailTimer;
let wsCtrl = null;

function wsOptionsFor(e) {
  return {
    key: 'entry:' + e.id,
    composer: {
      allowSimulate: true,
      send: (dir, kind, data) => chrome.runtime.sendMessage({ type: 'wsSend', entryId: e.id, dir, kind, data }),
      status: async () => {
        if (!e.wsLink) return { text: S.settings.wsControl ? 'Not controllable: opened before the tab was instrumented (or in a worker) — reload the tab.' : 'WebSocket control is off in Settings.', ok: false };
        const r = await chrome.runtime.sendMessage({ type: 'wsLinkStatus', entryId: e.id });
        if (!r.ok) return { text: r.error, ok: false };
        return { text: r.live ? `Live — frames go out on the page's own socket (binaryType ${r.binaryType})` : `Socket not open (readyState ${r.readyState})`, ok: r.live };
      },
      hint: '↑ goes to the server on the page\u2019s authenticated connection; ↓ is delivered only to the page (tests client-side handling). Neither passes through intercept or match &amp; replace.',
    },
    toolbarExtra: [
      h('button', { class: 'mini', text: '⇄ WS Repeater', title: 'Open a fresh connection with this handshake in Repeater', onclick: () => openWsRepeater(e) }),
      e.wsLink && e.state !== 'closed' ? h('button', { class: 'mini', text: '✕ Close socket', title: 'Close the page\u2019s socket (code 1000)', onclick: async () => {
        const r = await chrome.runtime.sendMessage({ type: 'wsClosePage', entryId: e.id }); toast(r.ok ? 'Closing socket' : r.error, 3000);
      } }) : null,
    ].filter(Boolean),
    onRegister: (ctrl) => { ctrl.entryId = e.id; wsCtrl = ctrl; },
  };
}

function openWsRepeater(e) {
  if (!e) return;
  const frames = (e.wsFrames || []).filter(f => f.dir === 'out' && f.tag !== 'dropped').slice(-200)
    .map(f => ({ kind: f.opcode === 2 ? 'b64' : 'text', data: f.data, on: false }));
  newRepeaterTab({
    kind: 'ws', raw: rawForEntry(e), scheme: e.scheme === 'ws' || e.scheme === 'http' ? 'ws' : 'wss',
    name: `WS ${e.path.split('?')[0].slice(0, 26)}`, frames,
  });
  showView('repeater');
}

async function renderDetail() {
  clearTimeout(detailTimer);
  const e = S.entries.get(S.selectedId);
  if (!e) { reqViewer.setPlaceholder('Select a request'); respViewer.setPlaceholder(''); detailSig = ''; return; }
  const baseSig = [e.id, e.state, e.status, e.bodyState, e.rawRequestHeaders?.length, e.rawResponseHeaders?.length, e.postData?.length, e.postDataB64?.length, !!e.wsLink].join('|');
  const sig = baseSig + '#' + [e.wsFrames?.length, e.wsN, e.wsRev].join('|');
  if (sig === detailSig) return;
  const sameEntry = detailSig.split('|')[0] === String(e.id);
  // WebSocket entries update constantly: throttle, and only append new frames when nothing else changed
  // (so the composer keeps its text and focus).
  if (sameEntry && e.wsFrames && Date.now() - (renderDetail.last || 0) < 300) { detailTimer = setTimeout(renderDetail, 300); return; }
  renderDetail.last = Date.now();
  if (sameEntry && e.wsFrames && detailSig.split('#')[0] === baseSig && wsCtrl?.entryId === e.id && wsCtrl.el.isConnected) {
    detailSig = sig;
    wsCtrl.update(e.wsFrames);
    return;
  }
  detailSig = sig;
  wsCtrl = null;

  const provisional = !e.rawRequestHeaders && e.state !== 'pending';
  reqViewer.set({
    views: requestViews(entryReqModel(e)),
    meta: `${escapeHtml(e.type)}${e.initiator ? ' · ' + escapeHtml(e.initiator) : ''}${e.oopif ? ' · iframe/worker' : ''}`,
    note: provisional ? 'Only provisional request headers were reported (e.g. served from cache / service worker) — cookies and some headers may be missing.' : '',
    keepScroll: sameEntry,
  });

  const respBase = {
    status: e.status, statusText: e.statusText, protocol: e.protocol,
    headers: e.rawResponseHeaders || e.responseHeaders, headersText: e.responseHeadersText,
    mimeType: e.mimeType, url: e.url, wsFrames: e.wsFrames, wsOptions: e.type === 'WebSocket' ? wsOptionsFor(e) : null,
  };
  const meta = `<span class="${statusClass(e)}">${statusText(e)}</span>` +
    (e.size ? ' · ' + formatSize(e.size) : '') + (e.duration != null ? ` · ${Math.round(e.duration)} ms` : '') +
    (e.protocol ? ' · ' + escapeHtml(e.protocol) : '') + (e.remoteAddr ? ' · ' + escapeHtml(e.remoteAddr) : '') +
    (e.fromCache ? ' · cache' : '') + (e.fromServiceWorker ? ' · SW' : '');

  if (e.status == null && e.type !== 'WebSocket') {
    respViewer.setPlaceholder(e.state === 'failed' ? 'Request failed: ' + (e.error || 'unknown error') : e.state === 'lost' ? 'Response was not captured (worker restarted).' : 'Waiting for response…');
    return;
  }
  let body, base64, note = '';
  const bodyNote = {
    none: e.state === 'pending' ? 'Loading…' : '(no body captured)', error: 'Body unavailable: ' + (e.bodyError || ''),
    evicted: '(body evicted — total body storage limit reached)', skipped: '(body not captured)',
  }[e.bodyState] || '';
  if (e.bodyState === 'stored') {
    const rec = await db.getBody(e.id).catch(() => null);
    if (S.selectedId !== e.id) return;
    if (rec) { body = rec.body; base64 = rec.base64; if (rec.truncated) note = `Body truncated at capture limit (${S.settings.maxBodyKB} KB).`; }
  }
  respViewer.set({
    views: responseViews({ ...respBase, body, base64, bodyNote: e.status >= 300 && e.status < 400 ? '(redirect — no body)' : bodyNote }),
    meta, note: e.error ? escapeHtml(e.error) + (note ? '<br>' + note : '') : note, keepScroll: sameEntry,
  });
}

// ================================================================ context menu / actions

function parentDomain(host) {
  const hn = host.replace(/:\d+$/, '');
  if (/^[\d.]+$/.test(hn) || hn.includes(':')) return null;
  const parts = hn.split('.');
  if (parts.length <= 2) return null;
  const sld = parts.slice(-2).join('.');
  // naive public-suffix handling for common 2-level suffixes
  return /^(co|com|net|org|gov|edu|ac)\.[a-z]{2}$/.test(sld) && parts.length > 3 ? parts.slice(-3).join('.') : (/^(co|com|net|org|gov|edu|ac)\.[a-z]{2}$/.test(sld) ? null : sld);
}

async function addPattern(listKey, pattern, msg) {
  const s = await loadSettings();
  if (!s[listKey].includes(pattern)) s[listKey].push(pattern);
  await saveSettings(s);
  toast(msg);
}

async function excludeType(type) {
  const s = await loadSettings();
  if (!s.excludedTypes.includes(type)) s.excludedTypes.push(type);
  await saveSettings(s);
  toast(`Excluded type ${type}`);
}

async function excludeExt(ext) {
  const s = await loadSettings();
  if (!s.excludedExtensions.includes(ext)) s.excludedExtensions.push(ext);
  await saveSettings(s);
  toast(`Excluded .${ext}`);
}

function sendToRepeater(e, { autoSend = false } = {}) {
  if (!e) return;
  newRepeaterTab({ raw: rawForEntry(e), scheme: e.scheme === 'http' || e.scheme === 'ws' ? 'http' : 'https', name: `${e.method} ${e.path.split('?')[0].slice(0, 28)}`, send: autoSend });
  toast('Sent to Repeater');
  if (autoSend) showView('repeater');
}

async function copyResponseBody(e) {
  const rec = await db.getBody(e.id);
  if (!rec) { toast('No body stored'); return; }
  const d = decodeBody(rec.body, rec.base64);
  copyText(d.binary ? rec.body : d.text, d.binary ? 'Copied body (base64)' : 'Copied body');
}

function rowMenu(e, x, y) {
  if (!e) return;
  let u; try { u = new URL(e.url); } catch { return; }
  const host = u.host;
  const pd = parentDomain(host);
  const ext = fileExtension(u);
  const pathPattern = host + u.pathname + '*';
  const code = s => `<code>${escapeHtml(s)}</code>`;
  showMenu(x, y, [
    e.type === 'WebSocket' && { label: 'Open in WS Repeater', action: () => openWsRepeater(e) },
    { label: 'Send to Repeater', key: 'Ctrl/⌘ R', action: () => sendToRepeater(e) },
    { label: 'Send to Repeater & send', action: () => sendToRepeater(e, { autoSend: true }) },
    { label: 'Ask AI about this request', action: () => { showView('ai'); askAbout(`Explain request #${e.id} and check it for security issues.`); } },
    'sep',
    { header: 'Copy' },
    { label: 'Copy URL', action: () => copyText(e.url) },
    { label: 'Copy as cURL', action: () => copyText(toCurl(entryReqModel(e)), 'Copied cURL') },
    { label: 'Copy as fetch()', action: () => copyText(toFetch(entryReqModel(e)), 'Copied fetch()') },
    { label: 'Copy as Python requests', action: () => copyText(toPython(entryReqModel(e)), 'Copied Python') },
    { label: 'Copy raw request', action: () => copyText(rawForEntry(e), 'Copied raw request') },
    { label: 'Copy response body', action: () => copyResponseBody(e) },
    'sep',
    { header: 'Highlight' },
    { colors: COLORS, action: (c) => { e.color = c; chrome.runtime.sendMessage({ type: 'annotate', id: e.id, patch: { color: c } }); renderTable(); } },
    'sep',
    { header: 'Filter view' },
    { html: `Show only host ${code(host)}`, action: () => { S.hostFilter = host; renderSidebar(); queueRender(true); } },
    { html: `Hide host ${code(host)} from view`, action: () => { const s = $('#search'); s.value = (s.value + ` -host:${host}`).trim(); s.dispatchEvent(new Event('input')); } },
    'sep',
    { header: 'Exclude from capture (removes existing too)' },
    { html: `Exclude host ${code(host)}`, danger: true, action: () => addPattern('excludedDomains', host, `Excluded ${host}`) },
    pd && { html: `Exclude domain ${code(pd)} + subdomains`, danger: true, action: () => addPattern('excludedDomains', pd, `Excluded ${pd}`) },
    { html: `Exclude URL path ${code(pathPattern.length > 60 ? pathPattern.slice(0, 57) + '…' : pathPattern)}`, danger: true, action: () => addPattern('excludedDomains', pathPattern, 'Excluded path') },
    ext && { html: `Exclude extension ${code('.' + ext)}`, danger: true, action: () => excludeExt(ext) },
    { html: `Exclude type ${code(e.type)}`, danger: true, action: () => excludeType(e.type) },
    'sep',
    { header: 'Scope' },
    { html: `Add host ${code(host)} to scope`, action: () => addPattern('scope', host, `Scope: ${host}`) },
    pd && { html: `Add ${code(pd)} + subdomains to scope`, action: () => addPattern('scope', pd, `Scope: ${pd}`) },
    'sep',
    { label: 'Delete entry', key: 'Del', danger: true, action: () => chrome.runtime.sendMessage({ type: 'deleteEntries', ids: [e.id] }) },
    { label: `Delete all from ${host}`, danger: true, action: () => chrome.runtime.sendMessage({ type: 'deleteEntries', ids: [...S.entries.values()].filter(x => x.host === host).map(x => x.id) }) },
  ]);
}

// ================================================================ sidebar

function setupSidebar() {
  $('#stopAllBtn').addEventListener('click', () => chrome.runtime.sendMessage({ type: 'untrackAll' }));
  const sel = $('#addTabSelect');
  sel.addEventListener('focus', populateAddTab);
  sel.addEventListener('mousedown', populateAddTab);
  sel.addEventListener('change', async () => {
    const id = +sel.value;
    sel.value = '';
    if (!id) return;
    await chrome.runtime.sendMessage({ type: 'track', tabId: id });
    toast('Tracking tab ' + id);
  });
  $('#hostFilter').addEventListener('input', () => renderHosts());
}

async function populateAddTab() {
  const sel = $('#addTabSelect');
  const tabs = await chrome.tabs.query({});
  const tracked = new Set(S.tabs.map(t => t.tabId));
  sel.innerHTML = '';
  sel.append(h('option', { value: '', text: '+ Track another tab…' }));
  for (const t of tabs) {
    if (tracked.has(t.id) || !/^https?:/.test(t.url || '')) continue;
    sel.append(h('option', { value: t.id, text: `${t.title || t.url}`.slice(0, 70) }));
  }
}

function renderSidebar() {
  renderPause();
  const tree = $('#tabTree');
  tree.innerHTML = '';
  const counts = new Map();
  for (const e of S.entries.values()) counts.set(e.tabId, (counts.get(e.tabId) || 0) + 1);
  const all = h('div', { class: 'tabitem' + (!S.tabFilter ? ' active' : '') },
    h('span', { class: 't', text: 'All tracked tabs' }), h('span', { class: 'n', text: S.entries.size }));
  all.addEventListener('click', () => { S.tabFilter = null; renderSidebar(); queueRender(true); });
  tree.append(all);

  const byId = new Map(S.tabs.map(t => [t.tabId, t]));
  const children = new Map();
  const roots = [];
  for (const t of S.tabs) {
    const parent = t.openerTabId != null && byId.has(t.openerTabId) && t.tabId !== t.rootTabId ? t.openerTabId : null;
    if (parent == null) roots.push(t);
    else { if (!children.has(parent)) children.set(parent, []); children.get(parent).push(t); }
  }
  const add = (t, depth) => {
    const isRoot = depth === 0;
    const active = S.tabFilter && S.tabFilter.id === t.tabId;
    const item = h('div', { class: 'tabitem' + (active ? ' active' : '') + (depth === 1 ? ' child' : depth > 1 ? ' child2' : ''), title: `${t.title}\n${t.url}\nTab ${t.tabId}${isRoot ? ' (root — click to include child tabs)' : ''}` },
      h('span', { class: 'dot' + (t.error ? ' err' : t.attached ? '' : ' off') }),
      h('span', { class: 't', text: (depth ? '↳ ' : '') + (t.title || t.url || 'Tab ' + t.tabId) }),
      h('span', { class: 'n', text: counts.get(t.tabId) || 0 }),
      h('span', { class: 'acts' },
        h('button', { title: 'Focus tab', text: '↗', onclick: (ev) => { ev.stopPropagation(); chrome.runtime.sendMessage({ type: 'focusTab', tabId: t.tabId }); } }),
        h('button', { title: 'Reload tab (capture page load)', text: '⟳', onclick: (ev) => { ev.stopPropagation(); chrome.runtime.sendMessage({ type: 'reloadTab', tabId: t.tabId, bypassCache: true }); } }),
        h('button', { title: 'Stop tracking', text: '✕', onclick: (ev) => { ev.stopPropagation(); chrome.runtime.sendMessage({ type: 'untrack', tabId: t.tabId }); } })));
    item.addEventListener('click', () => {
      S.tabFilter = { kind: isRoot ? 'root' : 'tab', id: t.tabId };
      renderSidebar(); queueRender(true);
    });
    tree.append(item);
    if (t.error) tree.append(h('div', { class: 'taberr', text: t.error }));
    for (const c of children.get(t.tabId) || []) add(c, depth + 1);
  };
  roots.forEach(r => add(r, 0));
  if (!S.tabs.length) tree.append(h('div', { class: 'muted small', style: { padding: '4px 6px' }, text: 'Click the extension icon on any page to start.' }));
  renderHosts();
}

let hostsTimer = 0;
function renderHostsThrottled() {
  // Sidebar (tab counts + hosts) refreshes at most once a second during heavy traffic.
  if (Date.now() - hostsTimer < 1000) { clearTimeout(renderHostsThrottled.t); renderHostsThrottled.t = setTimeout(renderHostsThrottled, 1000); return; }
  hostsTimer = Date.now();
  renderSidebar();
}

function renderHosts() {
  const list = $('#hostList');
  const f = $('#hostFilter').value.trim().toLowerCase();
  const counts = new Map();
  const tp = tabPred();
  for (const e of S.entries.values()) if (tp(e)) counts.set(e.host, (counts.get(e.host) || 0) + 1);
  const rows = [...counts.entries()].filter(([hst]) => !f || hst.toLowerCase().includes(f)).sort((a, b) => b[1] - a[1]);
  list.innerHTML = '';
  for (const [hst, n] of rows) {
    const item = h('div', { class: 'hostitem' + (S.hostFilter === hst ? ' active' : ''), title: hst },
      h('span', { class: 'h', text: hst }), h('span', { class: 'c', text: n }));
    item.addEventListener('click', () => { S.hostFilter = S.hostFilter === hst ? null : hst; renderHosts(); queueRender(true); });
    item.addEventListener('contextmenu', (ev) => {
      ev.preventDefault();
      const pd = parentDomain(hst);
      showMenu(ev.clientX, ev.clientY, [
        { label: S.hostFilter === hst ? 'Clear host filter' : 'Show only this host', action: () => { S.hostFilter = S.hostFilter === hst ? null : hst; renderHosts(); queueRender(true); } },
        { label: 'Copy host', action: () => copyText(hst) },
        'sep',
        { html: `Exclude <code>${escapeHtml(hst)}</code>`, danger: true, action: () => addPattern('excludedDomains', hst, `Excluded ${hst}`) },
        pd && { html: `Exclude <code>${escapeHtml(pd)}</code> + subdomains`, danger: true, action: () => addPattern('excludedDomains', pd, `Excluded ${pd}`) },
        { html: `Add <code>${escapeHtml(hst)}</code> to scope`, action: () => addPattern('scope', hst, `Scope: ${hst}`) },
        pd && { html: `Add <code>${escapeHtml(pd)}</code> + subdomains to scope`, action: () => addPattern('scope', pd, `Scope: ${pd}`) },
      ]);
    });
    list.append(item);
  }
}

// ================================================================ settings

function setupSettings() {
  const box = $('#setTypes');
  for (const t of RESOURCE_TYPES) {
    box.append(h('label', {}, h('input', { type: 'checkbox', value: t }), t));
  }
  $$('.presets [data-ext]').forEach(b => b.addEventListener('click', () => {
    const cur = new Set(splitList($('#setExt').value));
    b.dataset.ext.split(' ').forEach(x => cur.add(x));
    $('#setExt').value = [...cur].join(' ');
  }));
  $('#saveSettings').addEventListener('click', async () => {
    const s = {
      ...S.settings,
      scope: lines($('#setScope').value),
      excludedDomains: lines($('#setExcluded').value),
      excludedTypes: $$('#setTypes input:checked').map(i => i.value),
      excludedExtensions: splitList($('#setExt').value).map(x => x.replace(/^\./, '').toLowerCase()),
      maxEntries: clampInt($('#setMaxEntries').value, 100, 100000, DEFAULT_SETTINGS.maxEntries),
      maxBodyKB: clampInt($('#setMaxBody').value, 1, 102400, DEFAULT_SETTINGS.maxBodyKB),
      maxTotalBodyMB: clampInt($('#setMaxTotal').value, 10, 10000, DEFAULT_SETTINGS.maxTotalBodyMB),
      captureBodies: $('#setCaptureBodies').checked,
      trackChildTabs: $('#setTrackChildren').checked,
      pmCapture: $('#setPmCapture').checked,
      pmSinks: $('#setPmSinks').checked,
      wsControl: $('#setWsControl').checked,
    };
    await saveSettings(s);
    $('#saveMsg').textContent = 'Saved. Excluded / out-of-scope entries were removed.';
    setTimeout(() => { $('#saveMsg').textContent = ''; }, 3000);
  });
}

const lines = v => v.split('\n').map(x => x.trim()).filter(Boolean);
const splitList = v => v.split(/[\s,]+/).map(x => x.trim()).filter(Boolean);
const clampInt = (v, lo, hi, d) => { const n = parseInt(v, 10); return isNaN(n) ? d : Math.max(lo, Math.min(hi, n)); };

function fillSettingsForm() {
  const s = S.settings;
  $('#setScope').value = s.scope.join('\n');
  $('#setExcluded').value = s.excludedDomains.join('\n');
  $$('#setTypes input').forEach(i => { i.checked = s.excludedTypes.includes(i.value); });
  $('#setExt').value = s.excludedExtensions.join(' ');
  $('#setMaxEntries').value = s.maxEntries;
  $('#setMaxBody').value = s.maxBodyKB;
  $('#setMaxTotal').value = s.maxTotalBodyMB;
  $('#setCaptureBodies').checked = s.captureBodies;
  $('#setTrackChildren').checked = s.trackChildTabs;
  $('#setPmCapture').checked = s.pmCapture;
  $('#setPmSinks').checked = s.pmSinks;
  $('#setWsControl').checked = s.wsControl;
  updateStats();
}

function updateStats() {
  let bytes = 0;
  for (const e of S.entries.values()) if (e.bodyState === 'stored') bytes += e.bodySize || 0;
  $('#statsLine').textContent = `Currently holding ${S.entries.size} entries and ~${formatSize(bytes)} of response bodies.`;
}

// ================================================================ memory & storage

let memTimer = null;
function startMemPolling() { stopMemPolling(); renderMemory(); memTimer = setInterval(renderMemory, 2000); }
function stopMemPolling() { clearInterval(memTimer); memTimer = null; }

function setupMemory() {
  $('#memRefresh').addEventListener('click', renderMemory);
  $('#memRelease').addEventListener('click', async () => {
    const r = await chrome.runtime.sendMessage({ type: 'releaseBuffers' });
    toast(`Released Chrome network buffers (${r.released} session${r.released === 1 ? '' : 's'})`);
    renderMemory();
  });
  $('#memClearHistory').addEventListener('click', async () => {
    if (!confirm(`Delete all ${S.entries.size} captured requests from every tab?`)) return;
    await chrome.runtime.sendMessage({ type: 'clear' });
    toast('History cleared');
    renderMemory();
  });
  $('#memClearAll').addEventListener('click', async () => {
    if (!confirm('Clear everything?\n\n• History and response bodies for all tabs\n• All Repeater tabs\n• The AI chat\n• Chrome network buffers of tracked tabs\n\nSettings and API keys are kept. Tracking continues.')) return;
    const r = await chrome.runtime.sendMessage({ type: 'clear', releaseBuffers: true });
    clearRepeater();
    resetChat();
    S.bodyIndex = null;
    toast(`Everything cleared (${r.released} buffer session${r.released === 1 ? '' : 's'} released)`);
    renderMemory();
  });
}

function memTile(label, value, sub, frac) {
  const t = h('div', { class: 'memstat' }, h('div', { class: 'v', text: value }), h('div', { class: 'l', text: label }));
  if (sub) t.append(h('div', { class: 's', text: sub }));
  if (frac != null) {
    const f = Math.max(0, Math.min(1, frac));
    t.append(h('div', { class: 'bar' }, h('div', { class: f > 0.85 ? 'hot' : '', style: { width: (f * 100).toFixed(1) + '%' } })));
  }
  return t;
}

async function renderMemory() {
  if (!$('#view-settings').classList.contains('active')) return;
  const [st, est, sessBytes, localBytes] = await Promise.all([
    chrome.runtime.sendMessage({ type: 'stats' }),
    navigator.storage?.estimate?.().catch(() => null),
    chrome.storage.session.getBytesInUse(null).catch(() => null),
    chrome.storage.local.getBytesInUse(null).catch(() => null),
  ]);
  const ui = performance.memory;
  const maxBody = st.settings.maxTotalBodyMB * 1024 * 1024;
  const idb = est?.usageDetails?.indexedDB ?? est?.usage;
  const childCount = st.sessions.reduce((a, x) => a + x.children, 0);
  const bufferCap = st.sessions.length * st.bufferCaps.top + childCount * st.bufferCaps.child;
  const extRam = st.indexBytes * 2; // worker copy + UI copy of the history index
  const grid = $('#memStats');
  grid.innerHTML = '';
  grid.append(
    memTile('Captured requests', st.entries.toLocaleString(), `limit ${st.settings.maxEntries.toLocaleString()}`, st.entries / st.settings.maxEntries),
    memTile('Response bodies stored', formatSize(st.bodyBytes), `limit ${formatSize(maxBody)} (on disk, IndexedDB)`, st.bodyBytes / maxBody),
    memTile('History index in RAM', '~' + formatSize(extRam), `worker ~${formatSize(st.indexBytes)} + this window ~${formatSize(st.indexBytes)}`),
    memTile('This window JS heap', ui ? formatSize(ui.usedJSHeapSize) : 'n/a', ui ? `allocated ${formatSize(ui.totalJSHeapSize)} · limit ${formatSize(ui.jsHeapSizeLimit)}` : 'performance.memory unavailable', ui ? ui.usedJSHeapSize / ui.jsHeapSizeLimit : null),
    memTile('Worker JS heap', st.workerHeap ? formatSize(st.workerHeap.used) : 'n/a', st.workerHeap ? `allocated ${formatSize(st.workerHeap.total)}` : 'not exposed to service workers; see index estimate'),
    memTile('IndexedDB on disk', idb != null ? formatSize(idb) : 'n/a', est?.quota ? `quota ${formatSize(est.quota)} · wiped at browser start` : 'wiped at browser start'),
    memTile('Chrome network buffers', st.sessions.length ? '≤ ' + formatSize(bufferCap) : '0 B', `${st.sessions.length} tab session${st.sessions.length === 1 ? '' : 's'} + ${childCount} iframe/worker · inside tab processes`),
    memTile('Extension storage', formatSize((sessBytes || 0) + (localBytes || 0)), `session ${formatSize(sessBytes || 0)} (Repeater, state) · local ${formatSize(localBytes || 0)} (settings)`),
    memTile('postMessage capture', `${st.pm.messages} msgs`, `${st.pm.listeners} listeners · ${st.pm.flows} sink flows · ~${formatSize(st.pm.bytes)} in worker`),
    memTile('In-flight requests', String(st.inflight), st.pendingExtra ? `${st.pendingExtra} header events queued` : 'none queued'),
  );

  const table = $('#memTabs');
  table.innerHTML = '';
  table.append(h('tr', {}, ...['Tab', 'Requests', 'Index (RAM)', 'Bodies (disk)', ''].map(x => h('th', { text: x }))));
  const ids = Object.keys(st.perTab).map(Number).sort((a, b) => st.perTab[b].entries - st.perTab[a].entries);
  if (!ids.length) table.append(h('tr', {}, h('td', { colspan: 5, class: 'muted', text: 'No captured requests.' })));
  for (const id of ids) {
    const p = st.perTab[id];
    const t = S.tabs.find(x => x.tabId === id);
    const name = t ? (t.title || t.url || 'Tab ' + id) : '(no longer tracked)';
    const btn = h('button', { class: 'mini', text: 'Clear', title: 'Delete this tab\'s captured requests' });
    btn.addEventListener('click', async () => {
      const del = [...S.entries.values()].filter(e => e.tabId === id).map(e => e.id);
      await chrome.runtime.sendMessage({ type: 'deleteEntries', ids: del });
      toast(`Cleared ${del.length} requests from tab ${id}`);
      renderMemory();
    });
    table.append(h('tr', {},
      h('td', { text: `${name}  ·  tab ${id}${t ? (t.attached ? '' : ' (detached)') : ''}` }),
      h('td', { class: 'num', text: p.entries.toLocaleString() }),
      h('td', { class: 'num', text: formatSize(p.indexBytes) }),
      h('td', { class: 'num', text: formatSize(p.bodyBytes) }),
      h('td', { class: 'num' }, btn)));
  }
  $('#memUpdated').textContent = 'updated ' + new Date().toLocaleTimeString();
}

// ================================================================ keyboard

function setupKeys() {
  document.addEventListener('keydown', (e) => {
    const mod = e.metaKey || e.ctrlKey;
    const view = $('.view.active')?.id;
    if (mod && e.key.toLowerCase() === 'r' && !e.shiftKey) {
      e.preventDefault(); // never reload the UI window by accident
      if (view === 'view-history' && S.selectedId != null) sendToRepeater(S.entries.get(S.selectedId));
      return;
    }
    if (mod && e.key.toLowerCase() === 'f' && view === 'view-history') {
      e.preventDefault();
      const inPane = document.activeElement?.closest('#respPane, #reqPane');
      (inPane ? (inPane.id === 'respPane' ? respViewer : reqViewer).findInput : $('#search')).focus();
      return;
    }
    if (mod && e.key.toLowerCase() === 'i' && view === 'view-history' && S.selectedId != null) {
      e.preventDefault();
      showView('ai');
      askAbout(`Explain request #${S.selectedId} and check it for security issues.`);
    }
  });
}
