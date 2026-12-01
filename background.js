// Chrome Proxy — background service worker.
// Captures traffic of tracked tabs via chrome.debugger (CDP Network domain),
// stores it in IndexedDB (wiped every browser session), and performs replays.

import { loadSettings, exclusionReason, headersToArray, DEFAULT_SETTINGS } from './common.js';
import * as db from './db.js';
import { pmHookSource } from './pmhook.js';
import { wsHookSource } from './wshook.js';
import { decodeJwt, findJwts, headerJwts, jwtIdentity, jwtNewer } from './jwt.js';

const PROTOCOL = '1.3';
const UI_PATH = 'ui.html';
const MAX_WS_FRAMES = 1000;
const MAX_WS_PAYLOAD = 64 * 1024;
const MAX_BINDING_PAYLOAD = 2 * 1024 * 1024; // page-side hook records (pm/ws); larger ones are dropped
const MAX_FAMILY_TABS = 30;                   // auto-tracked child tabs per root (a page can window.open in a loop)

let settings = { ...DEFAULT_SETTINGS };
const tracked = new Map();     // tabId -> {tabId, rootTabId, openerTabId, title, url, attached, error}
const entries = new Map();     // id -> entry (insertion order == chronological)
const live = new Map();        // reqKey -> {entryId, prevEntryId}
const pendingReqExtra = new Map();  // reqKey -> [params]
const pendingRespExtra = new Map(); // reqKey -> [params]
const ports = new Set();
const dirty = new Set();
let flushTimer = null;
let nextId = 1;
let totalBodyBytes = 0;
let paused = false;
let uiWindowId = null;
// Chrome keeps captured resources in a renderer-side buffer per debug session (counts toward the tab's RAM).
const NET_ENABLE_TOP = { maxTotalBufferSize: 200 * 1024 * 1024, maxResourceBufferSize: 50 * 1024 * 1024, maxPostDataSize: 10 * 1024 * 1024 };
const NET_ENABLE_CHILD = { maxTotalBufferSize: 100 * 1024 * 1024, maxResourceBufferSize: 50 * 1024 * 1024, maxPostDataSize: 10 * 1024 * 1024 };
const childSessions = new Map(); // tabId -> Set(sessionId)

// ---------------------------------------------------------------- init

const ready = (async () => {
  settings = await loadSettings();
  const sess = await chrome.storage.session.get(['sessionStarted', 'tracked', 'paused', 'uiWindowId']);
  if (!sess.sessionStarted) {
    // Fresh browser session (or extension reload): blow away all captured data.
    await db.clearAll();
    await chrome.storage.session.set({ sessionStarted: Date.now() });
  } else {
    paused = !!sess.paused;
    uiWindowId = sess.uiWindowId ?? null;
    for (const t of sess.tracked || []) tracked.set(t.tabId, { ...t, attached: false });
    const all = await db.getAllEntries();
    all.sort((a, b) => a.id - b.id);
    for (const e of all) {
      if (e.state === 'pending') e.state = 'lost';
      entries.set(e.id, e);
      nextId = Math.max(nextId, e.id + 1);
      if (e.bodyState === 'stored') totalBodyBytes += e.bodySize || 0;
    }
    // Re-attach to tracked tabs (service worker may have been restarted).
    for (const t of [...tracked.values()]) {
      try { await chrome.tabs.get(t.tabId); await attach(t.tabId); }
      catch { tracked.delete(t.tabId); }
    }
    persistTracked();
  }
})();

chrome.storage.onChanged.addListener(async (changes, area) => {
  if (area !== 'local' || !changes.settings) return;
  await ready;
  settings = { ...DEFAULT_SETTINGS, ...(changes.settings.newValue || {}) };
  pruneExcluded();
  enforceLimits();
});

// ---------------------------------------------------------------- helpers

function broadcast(msg) {
  for (const p of ports) { try { p.postMessage(msg); } catch { ports.delete(p); } }
}

function trackedList() {
  return [...tracked.values()];
}

function persistTracked() {
  chrome.storage.session.set({ tracked: trackedList().map(({ attached, ...t }) => t) }).catch(() => {});
  broadcast({ type: 'tabs', tabs: trackedList() });
}

function markDirty(e) {
  dirty.add(e.id);
  if (!flushTimer) flushTimer = setTimeout(flush, 200);
}

async function flush() {
  clearTimeout(flushTimer);
  flushTimer = null;
  if (!dirty.size) return;
  const batch = [];
  for (const id of dirty) { const e = entries.get(id); if (e) batch.push(e); }
  dirty.clear();
  try { await db.putEntries(batch); } catch (err) { console.warn('putEntries failed', err); }
  broadcast({ type: 'upsert', entries: batch });
}

async function removeEntries(ids) {
  if (!ids.length) return;
  for (const id of ids) {
    const e = entries.get(id);
    if (!e) continue;
    if (e.bodyState === 'stored') totalBodyBytes -= e.bodySize || 0;
    entries.delete(id);
    dirty.delete(id);
  }
  await db.deleteIds(ids).catch(() => {});
  broadcast({ type: 'removed', ids });
}

function pruneExcluded() {
  const ids = [];
  for (const e of entries.values()) if (exclusionReason(settings, e.url, e.type)) ids.push(e.id);
  removeEntries(ids);
}

function enforceLimits() {
  const over = entries.size - settings.maxEntries;
  if (over > 0) {
    const ids = [];
    for (const id of entries.keys()) { if (ids.length >= over) break; ids.push(id); }
    removeEntries(ids);
  }
  const maxBytes = settings.maxTotalBodyMB * 1024 * 1024;
  if (totalBodyBytes > maxBytes) {
    const evict = [];
    for (const e of entries.values()) {
      if (totalBodyBytes <= maxBytes * 0.9) break;
      if (e.bodyState !== 'stored') continue;
      totalBodyBytes -= e.bodySize || 0;
      e.bodyState = 'evicted';
      evict.push(e.id);
      markDirty(e);
    }
    db.deleteIds(evict, { bodiesOnly: true }).catch(() => {});
  }
}

function send(target, method, params = {}) {
  return chrome.debugger.sendCommand(target, method, params);
}

function setBadge(tabId, on) {
  chrome.action.setBadgeBackgroundColor({ tabId, color: '#e85d04' }).catch(() => {});
  chrome.action.setBadgeText({ tabId, text: on ? 'REC' : '' }).catch(() => {});
}

function isUiUrl(url) {
  return !!url && url.startsWith(chrome.runtime.getURL(''));
}

function unattachable(url) {
  return !!url && /^(chrome|chrome-extension|devtools|edge|about:(?!blank))/.test(url) ||
    /^https:\/\/chrome(webstore)?\.google\.com\/webstore/.test(url || '');
}

// ---------------------------------------------------------------- tracking

async function attach(tabId) {
  const t = tracked.get(tabId);
  try {
    await chrome.debugger.attach({ tabId }, PROTOCOL);
  } catch (err) {
    if (!/already attached/i.test(err.message)) {
      if (t) { t.attached = false; t.error = err.message; }
      throw err;
    }
  }
  const target = { tabId };
  await send(target, 'Network.enable', NET_ENABLE_TOP);
  await setupPM(target);
  await applyFetch(target);
  // Out-of-process iframes and workers have their own sessions; auto-attach so we see their traffic.
  try { await send(target, 'Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }); }
  catch (err) { console.warn('setAutoAttach failed', err); }
  if (t) { t.attached = true; t.error = ''; }
  setBadge(tabId, true);
}

async function trackTab(tabId, rootTabId, openerTabId) {
  let tab;
  try { tab = await chrome.tabs.get(tabId); } catch { return; }
  const url = tab.pendingUrl || tab.url || '';
  if (isUiUrl(url)) return;
  const existing = tracked.get(tabId);
  if (existing && existing.attached) return;
  const t = existing || { tabId, rootTabId, openerTabId, title: tab.title || '', url, attached: false, error: '' };
  tracked.set(tabId, t);
  if (unattachable(url)) {
    t.error = 'Chrome does not allow extensions to inspect this page (' + url.split('/')[0] + '//…). Navigate to a normal web page and click the icon again.';
    persistTracked();
    return;
  }
  try { await attach(tabId); } catch (err) { t.error = err.message; }
  persistTracked();
}

async function untrack(tabId, { detach = true } = {}) {
  if (!tracked.has(tabId)) return;
  tracked.delete(tabId);
  httpDropSession(tabId);
  childSessions.delete(tabId);
  setBadge(tabId, false);
  if (detach) { try { await chrome.debugger.detach({ tabId }); } catch {} }
  persistTracked();
}

chrome.action.onClicked.addListener(async (tab) => {
  await ready;
  if (!isUiUrl(tab.url)) await trackTab(tab.id, tab.id, null);
  await openUI(tab.id);
});

async function openUI(focusTabId) {
  if (uiWindowId != null) {
    try {
      await chrome.windows.update(uiWindowId, { focused: true });
      broadcast({ type: 'focusTab', tabId: focusTabId });
      return;
    } catch { uiWindowId = null; }
  }
  const w = await chrome.windows.create({
    url: chrome.runtime.getURL(UI_PATH) + (focusTabId ? '?tab=' + focusTabId : ''),
    type: 'popup', width: 1500, height: 950, focused: true,
  });
  uiWindowId = w.id;
  chrome.storage.session.set({ uiWindowId });
}

chrome.windows.onRemoved.addListener((wid) => {
  if (wid === uiWindowId) { uiWindowId = null; chrome.storage.session.set({ uiWindowId: null }); }
});

function maybeTrackChild(tabId, openerTabId, url) {
  if (!settings.trackChildTabs || openerTabId == null) return;
  const parent = tracked.get(openerTabId);
  if (!parent || tracked.has(tabId)) return;
  if (url && /^chrome:\/\/newtab/.test(url)) return;
  const family = [...tracked.values()].filter(t => t.rootTabId === parent.rootTabId).length;
  if (family >= MAX_FAMILY_TABS) {
    broadcast({ type: 'notice', text: `Not auto-tracking more tabs opened by tab ${parent.rootTabId}: limit of ${MAX_FAMILY_TABS} tabs per tracked family reached. Use “+ Track another tab” to add one manually.` });
    return;
  }
  trackTab(tabId, parent.rootTabId, openerTabId);
}

chrome.tabs.onCreated.addListener(async (tab) => {
  await ready;
  maybeTrackChild(tab.id, tab.openerTabId, tab.pendingUrl || tab.url);
});

chrome.webNavigation.onCreatedNavigationTarget.addListener(async (d) => {
  await ready;
  maybeTrackChild(d.tabId, d.sourceTabId, d.url);
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  await ready;
  untrack(tabId, { detach: false });
});

chrome.tabs.onReplaced.addListener(async (added, removed) => {
  await ready;
  const t = tracked.get(removed);
  if (!t) return;
  tracked.delete(removed);
  await trackTab(added, t.rootTabId === removed ? added : t.rootTabId, t.openerTabId);
  for (const o of tracked.values()) if (o.rootTabId === removed) o.rootTabId = added;
  persistTracked();
});

let tabUpdateTimer = null;
chrome.tabs.onUpdated.addListener(async (tabId, info, tab) => {
  const t = tracked.get(tabId);
  if (!t || (!info.title && !info.url)) return;
  t.title = tab.title || t.title;
  t.url = tab.url || t.url;
  if (t.error && !t.attached && info.url && !unattachable(info.url)) {
    try { await attach(tabId); } catch (err) { t.error = err.message; }
  }
  clearTimeout(tabUpdateTimer);
  tabUpdateTimer = setTimeout(persistTracked, 300);
});

chrome.debugger.onDetach.addListener(async (source, reason) => {
  await ready;
  const t = tracked.get(source.tabId);
  if (!t) return;
  t.attached = false;
  setBadge(source.tabId, false);
  if (reason === 'canceled_by_user') {
    // User dismissed the "is debugging this browser" bar: stop tracking everything.
    for (const id of [...tracked.keys()]) await untrack(id, { detach: true });
    broadcast({ type: 'notice', text: 'Debugging was cancelled from the Chrome banner — capture stopped for all tabs.' });
  } else if (reason === 'target_closed') {
    untrack(source.tabId, { detach: false });
  } else {
    t.error = 'Detached: ' + reason;
    persistTracked();
  }
});

// ---------------------------------------------------------------- CDP events

chrome.debugger.onEvent.addListener((source, method, params) => {
  if (!tracked.has(source.tabId)) return;
  try { handleEvent(source, method, params); } catch (err) { console.error('handleEvent', method, err); }
});

function keyOf(source, requestId) {
  return source.tabId + '|' + (source.sessionId || '') + '|' + requestId;
}

async function onChildAttached(source, params) {
  const child = { tabId: source.tabId, sessionId: params.sessionId };
  try {
    if (['iframe', 'worker', 'shared_worker', 'service_worker', 'page'].includes(params.targetInfo.type)) {
      await send(child, 'Network.enable', NET_ENABLE_CHILD);
      if (!childSessions.has(source.tabId)) childSessions.set(source.tabId, new Set());
      childSessions.get(source.tabId).add(params.sessionId);
      if (params.targetInfo.type === 'iframe' || params.targetInfo.type === 'page') await setupPM(child);
      await applyFetch(child);
      await send(child, 'Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }).catch(() => {});
    }
  } catch (err) {
    console.warn('child attach failed', params.targetInfo?.type, err);
  } finally {
    if (params.waitingForDebugger) send(child, 'Runtime.runIfWaitingForDebugger').catch(() => {});
  }
}

function handleEvent(source, method, p) {
  switch (method) {
    case 'Target.attachedToTarget': onChildAttached(source, p); return;
    case 'Target.detachedFromTarget': childSessions.get(source.tabId)?.delete(p.sessionId); httpDropSession(source.tabId, p.sessionId); return;
    case 'Fetch.requestPaused': onRequestPaused(source, p).catch(err => console.warn('requestPaused', err)); return;
    case 'Runtime.bindingCalled':
      if (typeof p.payload !== 'string' || p.payload.length > MAX_BINDING_PAYLOAD) return;
      if (p.name === PM_BINDING) onPMRecord(source, p);
      else if (p.name === WS_BINDING) onWSRecord(source, p);
      return;
    case 'Runtime.executionContextDestroyed': wsContextGone(source, p.executionContextId); return;
    case 'Runtime.executionContextsCleared': wsContextGone(source, null); return;
    case 'Network.requestWillBeSent': return onRequest(source, p);
    case 'Network.requestWillBeSentExtraInfo': return onRequestExtra(source, p);
    case 'Network.responseReceived': return onResponse(source, p);
    case 'Network.responseReceivedExtraInfo': return onResponseExtra(source, p);
    case 'Network.requestServedFromCache': {
      const e = current(source, p.requestId); if (e) { e.fromCache = true; markDirty(e); } return;
    }
    case 'Network.loadingFinished': return onFinished(source, p);
    case 'Network.loadingFailed': return onFailed(source, p);
    case 'Network.webSocketCreated': return onWsCreated(source, p);
    case 'Network.webSocketWillSendHandshakeRequest': {
      const e = current(source, p.requestId); if (!e) return;
      e.requestHeaders = headersToArray(p.request.headers);
      if (p.wallTime) e.startTime = p.wallTime * 1000;
      markDirty(e); return;
    }
    case 'Network.webSocketHandshakeResponseReceived': {
      const e = current(source, p.requestId); if (!e) return;
      const r = p.response;
      e.status = r.status; e.statusText = r.statusText || '';
      e.responseHeaders = headersToArray(r.headers);
      if (r.headersText) e.responseHeadersText = r.headersText;
      if (r.requestHeaders) e.rawRequestHeaders = headersToArray(r.requestHeaders);
      e.state = 'open';
      markDirty(e); return;
    }
    case 'Network.webSocketFrameSent':
    case 'Network.webSocketFrameReceived': {
      const e = current(source, p.requestId); if (!e) return;
      const data = p.response.payloadData || '';
      const f = {
        dir: method.endsWith('Sent') ? 'out' : 'in',
        t: Date.now(), opcode: p.response.opcode,
        len: data.length,
        data: data.length > MAX_WS_PAYLOAD ? data.slice(0, MAX_WS_PAYLOAD) : data,
      };
      wsClaimExpectation(e, f);
      pushFrame(e, f);
      e.size += data.length;
      return;
    }
    case 'Network.webSocketFrameError': {
      const e = current(source, p.requestId); if (!e) return;
      e.error = p.errorMessage; markDirty(e); return;
    }
    case 'Network.webSocketClosed': {
      const e = current(source, p.requestId); if (!e) return;
      e.state = 'closed'; live.delete(keyOf(source, p.requestId)); markDirty(e); return;
    }
  }
}

function current(source, requestId) {
  const l = live.get(keyOf(source, requestId));
  return l && l.entryId != null ? entries.get(l.entryId) : null;
}

function makeEntry(source, requestId, url, type, method) {
  let u; try { u = new URL(url); } catch { return null; }
  const t = tracked.get(source.tabId);
  return {
    id: nextId++,
    tabId: source.tabId,
    rootTabId: t ? t.rootTabId : source.tabId,
    oopif: !!source.sessionId,
    sessionId: source.sessionId || null,
    requestId,
    type, method, url,
    scheme: u.protocol.replace(':', ''),
    host: u.host,
    path: u.pathname + u.search,
    requestHeaders: [], rawRequestHeaders: null, postData: '', hasPostData: false,
    startTime: Date.now(), ts: 0,
    status: null, statusText: '', protocol: '',
    responseHeaders: [], rawResponseHeaders: null, responseHeadersText: '',
    mimeType: '', remoteAddr: '', size: 0, duration: null,
    state: 'pending', error: '', fromCache: false, initiator: '',
    bodyState: 'none', bodySize: 0, truncated: false, color: '',
  };
}

function addEntry(e) {
  entries.set(e.id, e);
  markDirty(e);
  enforceLimits();
}

function onRequest(source, p) {
  const key = keyOf(source, p.requestId);
  const l = live.get(key);
  // Redirect: finalize previous hop with the redirect response.
  if (p.redirectResponse && l && l.entryId != null) {
    const prev = entries.get(l.entryId);
    if (prev) {
      applyResponse(source, prev, p.redirectResponse, key);
      prev.state = 'redirect';
      prev.duration = (p.timestamp - prev.ts) * 1000;
      markDirty(prev);
    }
  }
  if (paused) { live.set(key, { entryId: null, prevEntryId: l?.entryId ?? null }); return; }
  const r = p.request;
  const url = r.url + (r.urlFragment || '');
  const type = p.type || 'Other';
  if (exclusionReason(settings, url, type)) { live.set(key, { entryId: null, prevEntryId: l?.entryId ?? null }); return; }
  const e = makeEntry(source, p.requestId, url, type, r.method);
  if (!e) return;
  e.requestHeaders = headersToArray(r.headers);
  e.startTime = p.wallTime ? p.wallTime * 1000 : Date.now();
  e.ts = p.timestamp;
  e.initiator = p.initiator?.type || '';
  e.hasPostData = !!r.hasPostData;
  if (r.postData != null) e.postData = r.postData;
  if (r.postDataEntries?.length) applyPostBytes(e, concatPostEntries(r.postDataEntries));
  live.set(key, { entryId: e.id, prevEntryId: l?.entryId ?? null });
  const q = pendingReqExtra.get(key);
  if (q?.length) applyReqExtra(e, q.shift());
  addEntry(e);
  jarFromRequest(e, e.requestHeaders);
  if (e.hasPostData && !e.postData) {
    send(source, 'Network.getRequestPostData', { requestId: p.requestId })
      .then(res => {
        if (!entries.has(e.id)) return;
        if (res.base64Encoded) applyPostBytes(e, b64ToBytes(res.postData || ''));
        else e.postData = res.postData || '';
        markDirty(e);
      })
      .catch(() => {});
  }
}

function b64ToBytes(b64) {
  try { return Uint8Array.from(atob(b64), c => c.charCodeAt(0)); } catch { return new Uint8Array(); }
}

function concatPostEntries(list) {
  const parts = list.filter(x => x.bytes).map(x => b64ToBytes(x.bytes));
  const all = new Uint8Array(parts.reduce((a, b) => a + b.length, 0));
  let o = 0;
  for (const p of parts) { all.set(p, o); o += p.length; }
  return all;
}

/**
 * CDP's postData string is a lossy UTF-8 decode, which destroys binary bodies (gzip/deflate/br/zstd beacons,
 * protobuf, uploads). When the bytes are not valid UTF-8, keep them as base64 in postDataB64 for the
 * Decompressed / Hex views; postData stays as the lossy text so search still works.
 */
function applyPostBytes(e, bytes) {
  if (!bytes.length) return;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    if (!/[\x00-\x08\x0E-\x1A]/.test(text.slice(0, 4096))) { e.postData = text; return; }
  } catch {}
  const max = settings.maxBodyKB * 1024;
  const keep = bytes.length > max ? bytes.subarray(0, max) : bytes;
  e.postDataB64 = bufToBase64(keep);
  e.postDataSize = bytes.length;
  e.postDataTruncated = bytes.length > max;
  if (!e.postData) e.postData = new TextDecoder().decode(keep);
}

function applyReqExtra(e, p) {
  e.rawRequestHeaders = headersToArray(p.headers);
  jarFromRequest(e, e.rawRequestHeaders);
  markDirty(e);
}

function onRequestExtra(source, p) {
  const key = keyOf(source, p.requestId);
  const e = current(source, p.requestId);
  if (e && !e.rawRequestHeaders) return applyReqExtra(e, p);
  const l = live.get(key);
  if (l && l.entryId == null && !pendingReqExtra.has(key)) return; // excluded request
  const q = pendingReqExtra.get(key) || [];
  q.push(p);
  pendingReqExtra.set(key, q);
  if (pendingReqExtra.size > 5000) pendingReqExtra.clear();
}

function applyRespExtra(e, p) {
  e.rawResponseHeaders = headersToArray(p.headers);
  if (p.headersText) e.responseHeadersText = p.headersText;
  if (e.status == null && p.statusCode) e.status = p.statusCode;
  markDirty(e);
}

function onResponseExtra(source, p) {
  const key = keyOf(source, p.requestId);
  const l = live.get(key);
  if (l) {
    const prev = l.prevEntryId != null ? entries.get(l.prevEntryId) : null;
    if (prev && !prev.rawResponseHeaders && prev.status === p.statusCode && p.statusCode >= 300 && p.statusCode < 400) return applyRespExtra(prev, p);
    const e = l.entryId != null ? entries.get(l.entryId) : null;
    if (e && !e.rawResponseHeaders) return applyRespExtra(e, p);
    if (l.entryId == null) return;
  }
  const q = pendingRespExtra.get(key) || [];
  q.push(p);
  pendingRespExtra.set(key, q);
  if (pendingRespExtra.size > 5000) pendingRespExtra.clear();
}

function applyResponse(source, e, r, key) {
  e.status = r.status;
  e.statusText = r.statusText || '';
  e.responseHeaders = headersToArray(r.headers);
  e.mimeType = r.mimeType || '';
  e.protocol = r.protocol || '';
  e.remoteAddr = r.remoteIPAddress ? (r.remoteIPAddress.includes(':') ? `[${r.remoteIPAddress}]` : r.remoteIPAddress) + ':' + r.remotePort : '';
  if (r.fromDiskCache || r.fromPrefetchCache) e.fromCache = true;
  if (r.fromServiceWorker) e.fromServiceWorker = true;
  if (!e.rawRequestHeaders && r.requestHeaders) e.rawRequestHeaders = headersToArray(r.requestHeaders);
  if (r.headersText && !e.responseHeadersText) e.responseHeadersText = r.headersText;
  const q = pendingRespExtra.get(key);
  if (q?.length && !e.rawResponseHeaders) applyRespExtra(e, q.shift());
  markDirty(e);
}

function onResponse(source, p) {
  const e = current(source, p.requestId);
  if (!e) return;
  if (p.type && e.type !== p.type) e.type = p.type;
  applyResponse(source, e, p.response, keyOf(source, p.requestId));
}

async function onFinished(source, p) {
  const key = keyOf(source, p.requestId);
  const e = current(source, p.requestId);
  live.delete(key);
  pendingReqExtra.delete(key);
  pendingRespExtra.delete(key);
  if (!e) return;
  e.size = p.encodedDataLength || e.size;
  e.duration = (p.timestamp - e.ts) * 1000;
  e.state = 'done';
  markDirty(e);
  jarFromResponseHeaders(e);
  if (!settings.captureBodies || e.method === 'HEAD' || e.status === 204 || e.status === 304 ||
      (e.status >= 300 && e.status < 400) || e.type === 'Preflight') return;
  try {
    const res = await send(source, 'Network.getResponseBody', { requestId: p.requestId });
    if (!entries.has(e.id)) return;
    const max = settings.maxBodyKB * 1024;
    let body = res.body || '';
    let truncated = false;
    if (res.base64Encoded) {
      const maxChars = Math.floor(max / 3) * 4;
      if (body.length > maxChars) { body = body.slice(0, maxChars); truncated = true; }
    } else if (body.length > max) { body = body.slice(0, max); truncated = true; }
    if (!res.base64Encoded) jarFromResponseBody(e, body);
    await db.putBody({ id: e.id, body, base64: !!res.base64Encoded, truncated });
    if (!entries.has(e.id)) { db.deleteIds([e.id], { bodiesOnly: true }); return; }
    e.bodyState = 'stored';
    e.bodySize = body.length;
    e.bodyBase64 = !!res.base64Encoded;
    e.truncated = truncated;
    totalBodyBytes += body.length;
    markDirty(e);
    enforceLimits();
  } catch (err) {
    if (!entries.has(e.id)) return;
    e.bodyState = 'error';
    e.bodyError = err.message;
    markDirty(e);
  }
}

function onFailed(source, p) {
  const key = keyOf(source, p.requestId);
  const e = current(source, p.requestId);
  live.delete(key);
  pendingReqExtra.delete(key);
  pendingRespExtra.delete(key);
  if (!e) return;
  e.state = 'failed';
  e.error = [p.errorText, p.canceled ? 'canceled' : '', p.blockedReason, p.corsErrorStatus?.corsError].filter(Boolean).join(' · ');
  e.duration = (p.timestamp - e.ts) * 1000;
  markDirty(e);
}

function onWsCreated(source, p) {
  if (paused || exclusionReason(settings, p.url, 'WebSocket')) {
    live.set(keyOf(source, p.requestId), { entryId: null, prevEntryId: null }); return;
  }
  const e = makeEntry(source, p.requestId, p.url, 'WebSocket', 'GET');
  if (!e) return;
  e.wsFrames = [];
  e.state = 'connecting';
  e.initiator = p.initiator?.type || '';
  live.set(keyOf(source, p.requestId), { entryId: e.id, prevEntryId: null });
  addEntry(e);
  wsLinkFromEntry(e);
}

// ---------------------------------------------------------------- replay

const FETCH_SKIP = new Set(['host', 'content-length', 'connection', 'keep-alive', 'transfer-encoding', 'te',
  'trailer', 'upgrade', 'expect', 'proxy-connection', 'http2-settings']);
const FORBIDDEN = /^(cookie|cookie2|origin|referer|user-agent|accept-charset|accept-encoding|access-control-request-.*|date|dnt|via|sec-.*|proxy-.*)$/i;
// Headers Chrome adds to an extension fetch on its own; strip them unless the user wrote them.
// (pragma/cache-control come from cache:'no-store', which we need so replays never hit the HTTP cache.)
const AUTO_HEADERS = ['origin', 'referer', 'user-agent', 'accept', 'accept-language', 'pragma', 'cache-control',
  'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest', 'sec-fetch-user', 'sec-ch-ua', 'sec-ch-ua-mobile',
  'sec-ch-ua-platform', 'priority'];
const RULE_ID = 4242;
let replayChain = Promise.resolve();
const replayAborts = new Map();

function bufToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

async function doReplay(req, rid) {
  const url = new URL(req.url);
  const fetchHeaders = new Headers();
  const dnrOps = [];
  const present = new Set();
  for (const [n, v] of req.headers) {
    const ln = n.toLowerCase();
    if (!n || ln.startsWith(':') || FETCH_SKIP.has(ln)) continue;
    present.add(ln);
    if (FORBIDDEN.test(ln)) { dnrOps.push({ header: n, operation: 'set', value: v }); continue; }
    try { fetchHeaders.append(n, v); } catch { dnrOps.push({ header: n, operation: 'set', value: v }); }
  }
  const removeOps = AUTO_HEADERS.filter(h => !present.has(h)).map(h => ({ header: h, operation: 'remove' }));
  const warnings = [];
  const condition = { tabIds: [chrome.tabs.TAB_ID_NONE], requestDomains: [url.hostname.replace(/^\[|\]$/g, '')] };
  const tryRules = async (ops) => {
    if (!ops.length) return true;
    try {
      await chrome.declarativeNetRequest.updateSessionRules({
        removeRuleIds: [RULE_ID],
        addRules: [{ id: RULE_ID, priority: 1, action: { type: 'modifyHeaders', requestHeaders: ops }, condition }],
      });
      return true;
    } catch (err) { warnings.push('Header rule rejected: ' + err.message); return false; }
  };
  if (!(await tryRules([...dnrOps, ...removeOps]))) {
    if (!(await tryRules(dnrOps))) warnings.push('Forbidden headers (Cookie, Origin, Referer, User-Agent, Sec-*) could not be applied.');
  }

  const ac = new AbortController();
  replayAborts.set(rid, ac);
  const timeout = setTimeout(() => ac.abort('timeout'), (req.timeoutSec || 60) * 1000);
  const t0 = performance.now();
  try {
    const method = req.method.toUpperCase();
    let body = req.body;
    if ((method === 'GET' || method === 'HEAD') && body) { warnings.push('Body dropped: fetch() cannot send a body with ' + method + '.'); body = undefined; }
    const resp = await fetch(url.href, {
      method, headers: fetchHeaders, body: body || undefined,
      credentials: 'omit', cache: 'no-store',
      redirect: req.followRedirects ? 'follow' : 'manual',
      signal: ac.signal,
    });
    const ttfb = performance.now() - t0;
    const buf = await resp.arrayBuffer();
    const time = performance.now() - t0;
    let text = null;
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch {}
    if (resp.type === 'opaqueredirect') warnings.push('Redirect not followed. Browsers hide the Location header of unfollowed redirects from fetch(); enable "Follow redirects" to see the destination.');
    return {
      ok: true,
      status: resp.status, statusText: resp.statusText, type: resp.type,
      url: resp.url, redirected: resp.redirected,
      headers: [...resp.headers.entries()],
      body: text != null ? text : bufToBase64(buf), base64: text == null,
      size: buf.byteLength, ttfb, time, warnings,
    };
  } catch (err) {
    return { ok: false, error: String(err?.message || err), time: performance.now() - t0, warnings };
  } finally {
    clearTimeout(timeout);
    replayAborts.delete(rid);
    chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [RULE_ID] }).catch(() => {});
  }
}

function replay(req, rid) {
  // Serialize so the per-request header rule can only ever apply to one in-flight replay.
  const p = replayChain.then(() => doReplay(req, rid));
  replayChain = p.catch(() => {});
  return p;
}


// ---------------------------------------------------------------- postMessage capture

const PM_BINDING = '__cpPM';
const PM_MAX_MESSAGES = 3000, PM_MAX_FLOWS = 1000, PM_MAX_LISTENERS = 1500;
const pmMessages = [];            // newest last
const pmMessageById = new Map();
const pmListeners = new Map();    // key -> listener record
const pmFlows = [];
let pmSeq = 0;
const pmDirty = { messages: [], listeners: new Set(), flows: [] };
let pmTimer = null;

async function setupPM(target) {
  if (!settings.pmCapture && !settings.wsControl) return;
  try {
    // Bindings are only installed (and bindingCalled only fires) with the Runtime domain enabled.
    await send(target, 'Runtime.enable');
    // addScriptToEvaluateOnNewDocument is silently ignored unless the Page domain is enabled.
    await send(target, 'Page.enable');
    // WebSocket hook first: it must capture the native addEventListener before the postMessage hook wraps it.
    if (settings.wsControl) {
      await send(target, 'Runtime.addBinding', { name: WS_BINDING });
      await send(target, 'Page.addScriptToEvaluateOnNewDocument', { source: wsHookSource(), runImmediately: true });
    }
    if (settings.pmCapture) {
      await send(target, 'Runtime.addBinding', { name: PM_BINDING });
      await send(target, 'Page.addScriptToEvaluateOnNewDocument', { source: pmHookSource({ sinks: !!settings.pmSinks }), runImmediately: true });
    }
  } catch (err) { console.warn('page instrumentation failed', err); }
}

function pmQueue() {
  if (!pmTimer) pmTimer = setTimeout(pmFlush, 250);
}

function pmFlush() {
  clearTimeout(pmTimer); pmTimer = null;
  const batch = {
    messages: pmDirty.messages.splice(0),
    listeners: [...pmDirty.listeners].map(k => pmListeners.get(k)).filter(Boolean),
    flows: pmDirty.flows.splice(0),
  };
  pmDirty.listeners.clear();
  if (batch.messages.length || batch.listeners.length || batch.flows.length) broadcast({ type: 'pm', ...batch });
}

function pmHash(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
  return (h >>> 0).toString(36);
}

function onPMRecord(source, p) {
  if (paused) return;
  let r;
  try { r = JSON.parse(p.payload); } catch { return; }
  const ctx = { tabId: source.tabId, sessionId: source.sessionId || null, contextId: p.executionContextId };
  const t = tracked.get(source.tabId);
  const rootTabId = t ? t.rootTabId : source.tabId;
  if (r.t === 'listener') {
    const key = [source.tabId, r.frame?.origin, r.target, r.via, (r.site || '').split('\n')[0], pmHash(r.src || '')].join('|');
    const ex = pmListeners.get(key);
    if (ex) { ex.count++; ex.lastSeen = r.time; Object.assign(ex, ctx); ex.frame = r.frame; }
    else {
      if (pmListeners.size >= PM_MAX_LISTENERS) pmListeners.delete(pmListeners.keys().next().value);
      pmListeners.set(key, { ...r, ...ctx, rootTabId, key, id: 'L' + (++pmSeq), count: 1, firstSeen: r.time, lastSeen: r.time });
    }
    pmDirty.listeners.add(key);
  } else if (r.t === 'msg') {
    const m = { ...r, ...ctx, rootTabId, seq: ++pmSeq, flows: [] };
    pmMessages.push(m);
    pmMessageById.set(m.id, m);
    if (pmMessages.length > PM_MAX_MESSAGES) pmMessageById.delete(pmMessages.shift().id);
    pmDirty.messages.push(m);
  } else if (r.t === 'flow') {
    const f = { ...r, ...ctx, rootTabId, seq: ++pmSeq };
    pmFlows.push(f);
    if (pmFlows.length > PM_MAX_FLOWS) pmFlows.shift();
    const m = pmMessageById.get(r.msgId);
    if (m && m.flows.length < 20) m.flows.push({ sink: r.sink, match: r.match });
    pmDirty.flows.push(f);
  }
  pmQueue();
}

function pmClear() {
  pmMessages.length = 0; pmMessageById.clear(); pmListeners.clear(); pmFlows.length = 0;
  pmDirty.messages.length = 0; pmDirty.listeners.clear(); pmDirty.flows.length = 0;
}

/** Dispatch a message event inside a frame's own main world (event.origin will be that frame's origin). */
async function pmReplay({ tabId, sessionId, contextId, data, asString }) {
  const target = sessionId ? { tabId, sessionId } : { tabId };
  let payload;
  if (asString) payload = JSON.stringify(String(data));
  else { JSON.parse(data); payload = data; } // validated JSON literal
  const expression = `window.postMessage(${payload}, '*'); 'sent to ' + location.href`;
  const r = await send(target, 'Runtime.evaluate', { expression, contextId, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result.value;
}

// ---------------------------------------------------------------- WebSocket control (page sockets)

const WS_BINDING = '__cpWS';
const WS_EXPECT_MS = 15000;
const wsContexts = new Map();     // ctxKey -> {tabId, sessionId, contextId, ctl, frame}
const wsSidToEntry = new Map();   // ctxKey|sid -> entryId
const wsOpenPending = [];         // hook sockets not matched to a CDP entry yet: {link, url, time}
const wsHeld = new Map();         // hold id -> held frame record (insertion order = arrival order)
const wsExpectations = new Map(); // entryId -> [{dir, data, tag, at}]
let wsCfg = { out: false, in: false, filter: '', rules: [] };

const wsCtxKey = (tabId, sessionId, contextId) => `${tabId}|${sessionId || ''}|${contextId}`;
const normUrl = (u) => { try { return new URL(u).href; } catch { return String(u || ''); } };
const clipWs = (d) => (d != null && d.length > MAX_WS_PAYLOAD ? d.slice(0, MAX_WS_PAYLOAD) : d);

function pushFrame(e, f) {
  e.wsFrames = e.wsFrames || [];
  f.n = e.wsN = (e.wsN || 0) + 1;
  e.wsFrames.push(f);
  if (e.wsFrames.length > MAX_WS_FRAMES) { e.wsFrames.shift(); e.wsDropped = (e.wsDropped || 0) + 1; }
  markDirty(e);
}

/** Tag a frame that is already in the log (searching backwards), else remember to tag it when it arrives. */
function wsTagFrame(e, dir, data, tag) {
  if (data == null) return;
  const want = clipWs(data);
  const frames = e.wsFrames || [];
  for (let i = frames.length - 1, n = 0; i >= 0 && n < 50; i--, n++) {
    const f = frames[i];
    if (f.dir === dir && !f.tag && f.data === want) { Object.assign(f, tag); e.wsRev = (e.wsRev || 0) + 1; markDirty(e); return; }
  }
  wsExpect(e, dir, data, tag, false);
}

function wsExpect(e, dir, data, tag, retro = true) {
  if (retro) return wsTagFrame(e, dir, data, tag);
  const list = wsExpectations.get(e.id) || [];
  const now = Date.now();
  list.push({ dir, data: clipWs(data), tag, at: now });
  wsExpectations.set(e.id, list.filter(x => now - x.at < WS_EXPECT_MS).slice(-50));
}

function wsClaimExpectation(e, f) {
  const list = wsExpectations.get(e.id);
  if (!list?.length) return;
  const now = Date.now();
  const i = list.findIndex(x => x.dir === f.dir && x.data === f.data && now - x.at < WS_EXPECT_MS);
  if (i >= 0) { Object.assign(f, list[i].tag); list.splice(i, 1); }
}

function wsLink(e, link) {
  e.wsLink = link;
  wsSidToEntry.set(wsCtxKey(link.tabId, link.sessionId, link.contextId) + '|' + link.sid, e.id);
  markDirty(e);
}

function wsEntryForSid(base, sid) {
  const k = wsCtxKey(base.tabId, base.sessionId, base.contextId) + '|' + sid;
  const id = wsSidToEntry.get(k);
  if (id != null && entries.has(id)) return entries.get(id);
  for (const e of entries.values()) {
    const l = e.wsLink;
    if (l && l.sid === sid && l.tabId === base.tabId && (l.sessionId || null) === (base.sessionId || null) && l.contextId === base.contextId) {
      wsSidToEntry.set(k, e.id); return e;
    }
  }
  return null;
}

function wsCandidate(e, link, url) {
  return e.type === 'WebSocket' && !e.wsLink && e.tabId === link.tabId && (e.sessionId || null) === (link.sessionId || null) && normUrl(e.url) === url;
}

/** Hook announced a socket: pair it with the CDP entry for the same tab/session/URL (both are created at the same moment). */
function wsMatchOpen(link, url, time, lazy) {
  const all = [...entries.values()];
  for (let i = all.length - 1; i >= 0 && i >= all.length - 3000; i--) {
    const e = all[i];
    if (!wsCandidate(e, link, url)) continue;
    if (lazy ? e.state === 'closed' : Math.abs((e.startTime || 0) - time) > 15000) continue;
    wsLink(e, link);
    return;
  }
  const now = Date.now();
  wsOpenPending.push({ link, url, time: now });
  while (wsOpenPending.length && (wsOpenPending.length > 200 || now - wsOpenPending[0].time > 30000)) wsOpenPending.shift();
}

/** CDP announced a socket: pair it with a hook socket that was announced first. */
function wsLinkFromEntry(e) {
  const url = normUrl(e.url);
  const now = Date.now();
  for (let i = wsOpenPending.length - 1; i >= 0; i--) {
    const p = wsOpenPending[i];
    if (now - p.time > 30000) continue;
    if (!wsCandidate(e, p.link, url)) continue;
    wsOpenPending.splice(i, 1);
    wsLink(e, p.link);
    return;
  }
}

let wsCtxTimer = null;
function persistWsContexts() {
  clearTimeout(wsCtxTimer);
  wsCtxTimer = setTimeout(() => chrome.storage.session.set({ wsContexts: [...wsContexts.values()] }).catch(() => {}), 300);
}

function wsCfgActive() {
  return wsCfg.out || wsCfg.in || (wsCfg.rules || []).some(r => r.enabled && r.find);
}

function onWSRecord(source, p) {
  let r;
  try { r = JSON.parse(p.payload); } catch { return; }
  const base = { tabId: source.tabId, sessionId: source.sessionId || null, contextId: p.executionContextId };
  const ck = wsCtxKey(base.tabId, base.sessionId, base.contextId);
  const c = wsContexts.get(ck);
  switch (r.t) {
    case 'ready': {
      const ctx = { ...base, ctl: r.ctl, frame: r.frame };
      wsContexts.set(ck, ctx);
      persistWsContexts();
      if (wsCfgActive()) wsCall(ctx, 'cfg', wsCfg).catch(() => {});
      return;
    }
    case 'open':
      if (c) wsMatchOpen({ ...base, ctl: c.ctl, sid: r.sid }, normUrl(r.url), r.time, r.lazy);
      return;
    case 'hold': {
      if (!c) return;
      const e = wsEntryForSid(base, r.sid);
      const rec = {
        id: r.id, dir: r.dir, url: r.url, time: r.time, text: r.text, b64: r.b64, size: r.size, clipped: r.clipped,
        link: { ...base, ctl: c.ctl, sid: r.sid }, entryId: e ? e.id : null, frameUrl: c.frame?.url || '',
      };
      wsHeld.set(r.id, rec);
      broadcast({ type: 'wsHeld', held: [rec] });
      return;
    }
    case 'released': {
      const rec = wsHeld.get(r.id);
      wsHeld.delete(r.id);
      broadcast({ type: 'wsReleased', ids: [r.id] });
      const e = (rec && entries.get(rec.entryId)) || wsEntryForSid(base, r.sid);
      if (!e) return;
      const before = r.before ?? rec?.text ?? rec?.b64;
      const binary = rec ? rec.b64 != null : false;
      if (r.action === 'drop') {
        if (r.dir === 'out') pushFrame(e, { dir: 'out', t: Date.now(), opcode: binary ? 2 : 1, len: (before || '').length, data: clipWs(before || ''), tag: 'dropped', note: 'Dropped in intercept — never sent to the server.', synthetic: true });
        else wsTagFrame(e, 'in', before, { tag: 'dropped', note: 'Dropped in intercept — the page never saw this frame.' });
      } else if (r.edited) {
        const after = r.text ?? r.b64;
        if (r.dir === 'out') wsExpect(e, 'out', after, { tag: 'edited', note: 'Edited in intercept. Original: ' + String(before ?? '').slice(0, 2000) });
        else wsTagFrame(e, 'in', before, { tag: 'edited', note: 'Edited in intercept — the page received the edited version.', delivered: clipWs(after) });
      }
      return;
    }
    case 'edited': {
      const e = wsEntryForSid(base, r.sid);
      if (!e) return;
      if (r.dir === 'out') wsExpect(e, 'out', r.after, { tag: 'rule', note: 'Changed by a match & replace rule. Original: ' + String(r.before).slice(0, 2000) });
      else wsTagFrame(e, 'in', r.before, { tag: 'rule', note: 'Changed by a match & replace rule — the page received the replaced text.', delivered: clipWs(r.after) });
      return;
    }
    case 'error':
      broadcast({ type: 'notice', text: 'WebSocket hook: ' + r.error });
      return;
    case 'gone':
      for (let i = wsOpenPending.length - 1; i >= 0; i--) if (wsOpenPending[i].link.sid === r.sid) wsOpenPending.splice(i, 1);
      return;
  }
}

function wsContextGone(source, contextId) {
  const sess = source.sessionId || null;
  const gone = [];
  for (const [k, c] of wsContexts) {
    if (c.tabId === source.tabId && (c.sessionId || null) === sess && (contextId == null || c.contextId === contextId)) { wsContexts.delete(k); gone.push(c); }
  }
  if (!gone.length) return;
  const ids = [];
  for (const [id, h] of wsHeld) {
    if (gone.some(c => c.contextId === h.link.contextId && c.tabId === h.link.tabId && (c.sessionId || null) === (h.link.sessionId || null))) { wsHeld.delete(id); ids.push(id); }
  }
  if (ids.length) broadcast({ type: 'wsReleased', ids });
  persistWsContexts();
}

/** Call a method of the in-page control object (fixed method names only; all arguments JSON-encoded). */
async function wsCall(link, method, ...args) {
  const target = link.sessionId ? { tabId: link.tabId, sessionId: link.sessionId } : { tabId: link.tabId };
  const expression = `(() => { const c = window[${JSON.stringify(link.ctl)}]; if (!c) throw new Error('control hook missing'); ` +
    `return c.${method}(${args.map(a => JSON.stringify(a ?? null)).join(', ')}); })()`;
  let r;
  try { r = await send(target, 'Runtime.evaluate', { expression, contextId: link.contextId, returnByValue: true, silent: true }); }
  catch (err) {
    if (/context|target|session|not attached/i.test(String(err.message))) throw new Error('That page/frame has navigated or closed — this socket no longer exists. Use a newer WebSocket entry.');
    throw err;
  }
  if (r.exceptionDetails) throw new Error(String(r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'error').split('\n')[0].replace(/^Error: /, ''));
  return r.result.value;
}

async function wsPushCfgAll() {
  await Promise.allSettled([...wsContexts.values()].map(c => wsCall(c, 'cfg', wsCfg)));
}

function wsLinkOf(entryId) {
  const e = entries.get(entryId);
  if (!e || e.type !== 'WebSocket') throw new Error('Not a WebSocket entry.');
  if (!e.wsLink) {
    throw new Error(settings.wsControl
      ? 'This socket is not under control: it was opened before the tab was instrumented (or in a worker). Reload the tab and use the new entry.'
      : 'WebSocket control is off (Settings → Limits & behaviour).');
  }
  return { e, link: e.wsLink };
}

async function wsSendFrame({ entryId, dir, kind, data }) {
  const { e, link } = wsLinkOf(entryId);
  kind = kind === 'b64' ? 'b64' : 'text';
  data = String(data ?? '');
  if (dir === 'in') {
    await wsCall(link, 'recv', link.sid, kind, data);
    pushFrame(e, { dir: 'in', t: Date.now(), opcode: kind === 'b64' ? 2 : 1, len: data.length, data: clipWs(data), tag: 'simulated', note: 'Simulated server frame — delivered to the page only, never on the wire.', synthetic: true });
    return 'delivered to the page';
  }
  wsExpect(e, 'out', data, { tag: 'injected', note: 'Sent from Chrome Proxy on the page’s socket.' }, false);
  return wsCall(link, 'send', link.sid, kind, data);
}

async function wsRelease({ id, action, kind, data }) {
  const rec = wsHeld.get(id);
  if (!rec) return 'gone';
  try {
    return await wsCall(rec.link, 'release', id, action === 'drop' ? 'drop' : 'forward', kind || null, kind ? String(data ?? '') : null);
  } catch (err) {
    wsHeld.delete(id);
    broadcast({ type: 'wsReleased', ids: [id] });
    throw err;
  }
}

// ---------------------------------------------------------------- WebSocket Repeater (fresh connections)

const WS_HANDSHAKE_SKIP = new Set(['host', 'upgrade', 'connection', 'sec-websocket-key', 'sec-websocket-version',
  'sec-websocket-extensions', 'sec-websocket-protocol', 'content-length']);
const wsrConns = new Map(); // cid -> {ws, url}
let wsrChain = Promise.resolve();

function wsrOpen(req) {
  const p = wsrChain.then(() => doWsrOpen(req));
  wsrChain = p.catch(() => {});
  return p;
}

async function doWsrOpen({ cid, url, headers = [], protocols = [], timeoutSec = 20 }) {
  wsrConns.get(cid)?.ws.close(1000);
  const u = new URL(url);
  if (u.protocol === 'http:') u.protocol = 'ws:';
  if (u.protocol === 'https:') u.protocol = 'wss:';
  if (!/^wss?:$/.test(u.protocol)) throw new Error('URL must be ws:// or wss://');
  // Chrome applies neither DNR nor webRequest to an extension's own WebSocket handshake, so edited headers cannot be
  // applied: the server sees the extension's Origin, Chrome's User-Agent and no page cookies.
  const warnings = [];
  const hs = { ignored: headers.filter(([n]) => n && !WS_HANDSHAKE_SKIP.has(String(n).toLowerCase())).map(([n]) => n) };
  const protoList = (protocols || []).map(String).filter(Boolean);
  const t0 = performance.now();
  let ws;
  try {
    ws = protoList.length ? new WebSocket(u.href, protoList) : new WebSocket(u.href);
    ws.binaryType = 'arraybuffer';
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => { reject(new Error('timeout')); try { ws.close(); } catch {} }, timeoutSec * 1000);
      ws.onopen = () => { clearTimeout(timer); resolve(); };
      ws.onclose = (ev) => { clearTimeout(timer); reject(new Error(`connection closed before open (code ${ev.code}${ev.reason ? ', ' + ev.reason : ''})`)); };
    });
  } catch (err) {
    return { ok: false, error: String(err.message || err), handshake: hs, warnings, time: performance.now() - t0 };
  }
  wsrConns.set(cid, { ws, url: u.href });
  ws.onmessage = (ev) => {
    const binary = typeof ev.data !== 'string';
    broadcast({ type: 'wsr', cid, ev: 'frame', frame: { dir: 'in', t: Date.now(), opcode: binary ? 2 : 1, data: binary ? bufToBase64(ev.data) : ev.data } });
  };
  ws.onclose = (ev) => {
    if (wsrConns.get(cid)?.ws === ws) wsrConns.delete(cid);
    broadcast({ type: 'wsr', cid, ev: 'close', code: ev.code, reason: ev.reason, wasClean: ev.wasClean });
  };
  ws.onerror = () => broadcast({ type: 'wsr', cid, ev: 'error' });
  return { ok: true, protocol: ws.protocol, extensions: ws.extensions, handshake: hs, warnings, time: performance.now() - t0 };
}

function wsrSend({ cid, kind, data }) {
  const c = wsrConns.get(cid);
  if (!c || c.ws.readyState !== WebSocket.OPEN) throw new Error('Not connected.');
  c.ws.send(kind === 'b64' ? b64ToBytes(String(data)) : String(data));
  return 'sent';
}

// Restore WebSocket control state after a service-worker restart.
ready.then(async () => {
  const [{ wsContexts: saved, wsIntercept }, { wsRules }] = await Promise.all([
    chrome.storage.session.get(['wsContexts', 'wsIntercept']), chrome.storage.local.get('wsRules')]);
  for (const c of saved || []) if (tracked.has(c.tabId)) wsContexts.set(wsCtxKey(c.tabId, c.sessionId, c.contextId), c);
  wsCfg = { ...wsCfg, ...(wsIntercept || {}), rules: wsRules || [] };
  if (wsCfgActive()) wsPushCfgAll();
}).catch(() => {});

// ---------------------------------------------------------------- JWT jar
// Newest JWT per identity (iss|sub|aud) **per site** (registrable-ish domain of the host it was seen on).
// Two slots per jar entry:
//   used   — newest token the app actually sent in a request (Authorization / any request header);
//   issued — newest token seen in a response header/body (refresh endpoints).
// The effective token is `issued` only while it is newer than `used` and was seen after it; the next real request wins
// again. This bounds jar poisoning by tokens reflected in response content.
// Repeater/AI only substitute a token seen on the SAME site as the request's target, so a token captured on one site can
// never be inserted into a request to another (exfiltration via a crafted request/forged iss+sub on an attacker host).
// Stored in storage.session (wiped with the browser session).

const jwtJar = new Map();   // key -> {key, sub, iss, aud, site, used, issued, firstSeen, renewals, ...flattened effective token}
const MAX_JAR = 300;
let jarTimer = null;

function siteOf(host) {
  const hn = String(host || '').replace(/:\d+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
  if (!hn.includes('.') || /^[\d.]+$/.test(hn) || hn.includes(':')) return hn;
  const l = hn.split('.');
  const n = l.length >= 3 && l[l.length - 1].length === 2 && l[l.length - 2].length <= 3 ? 3 : 2;   // example.co.uk
  return l.slice(-n).join('.');
}

function jarSave() {
  clearTimeout(jarTimer);
  jarTimer = setTimeout(() => {
    chrome.storage.session.set({ jwtJar: [...jwtJar.values()] }).catch(() => {});
    broadcast({ type: 'jwtJar', count: jwtJar.size });
  }, 300);
}

// Why the jar may stay empty: counts of Authorization headers seen on captured requests and what happened to them.
const jarScanned = new WeakMap(); // entry -> header array already scanned (not stored on the entry: entries are persisted)
const jarDiag = { requests: 0, authHeaders: 0, opaque: 0, noSub: 0, collected: 0, samples: [] };
function jarSkip(reason, e, detail) {
  jarDiag.samples.unshift({ reason, host: e?.host || '', path: (e?.path || '').slice(0, 120), detail, t: Date.now() });
  jarDiag.samples.length = Math.min(jarDiag.samples.length, 8);
}

function jarEffective(j) {
  const u = j.used, i = j.issued;
  if (i && (!u || (i.lastSeen > u.lastSeen && jwtNewer(i, u)))) return { ...i, source: 'response' };
  return u ? { ...u, source: 'request' } : null;
}

function jarFlatten(j) {
  const eff = jarEffective(j);
  Object.assign(j, { token: eff?.token || '', exp: eff?.exp || 0, iat: eff?.iat || 0, alg: eff?.alg || '', source: eff?.source || '',
    host: eff?.host || '', url: eff?.url || '', entryId: eff?.entryId ?? null, lastSeen: Math.max(j.used?.lastSeen || 0, j.issued?.lastSeen || 0),
    seen: (j.used?.seen || 0) + (j.issued?.seen || 0) });
}

function jarObserve(token, { e, source }) {
  if (!settings.jwtJar) return;
  const d = decodeJwt(token);
  const id = d && jwtIdentity(d.payload);
  if (!id) {
    if (d) { jarDiag.noSub++; jarSkip('JWT without a sub claim', e, Object.keys(d.payload).join(', ').slice(0, 200)); }
    return;
  }
  jarDiag.collected++;
  const site = siteOf(e?.host);
  const key = id.key + '|' + site;
  const now = Date.now();
  let j = jwtJar.get(key);
  if (!j) j = { ...id, key, site, used: null, issued: null, firstSeen: now, renewals: 0 };
  const slot = source === 'request' ? 'used' : 'issued';
  const s = j[slot];
  if (s && s.token === token) {
    s.lastSeen = now;
    if (s.entryId !== (e?.id ?? null)) { s.seen++; s.entryId = e?.id ?? null; s.host = e?.host || s.host; s.url = e?.url || s.url; }
  } else if (!s || jwtNewer(d.payload, s)) {   // an older token showing up again (stale tab) never replaces a newer one
    if (s) j.renewals++;
    j[slot] = { token, exp: +d.payload.exp || 0, iat: +d.payload.iat || 0, alg: d.header.alg || '', host: e?.host || '', url: e?.url || '',
      entryId: e?.id ?? null, lastSeen: now, seen: 1 };
  } else return;
  if (slot === 'used' && j.issued?.token === token) j.issued = null;   // the issued token is now in use
  jarFlatten(j);
  jwtJar.delete(key);
  jwtJar.set(key, j);
  while (jwtJar.size > MAX_JAR) jwtJar.delete(jwtJar.keys().next().value);
  jarSave();
}

function jarFromRequest(e, headers) {
  if (!settings.jwtJar || !headers?.length) return;
  if (jarScanned.get(e) === headers) return;
  jarScanned.set(e, headers);
  jarDiag.requests++;
  for (const [k, v] of headers) {
    if (String(k).toLowerCase() !== 'authorization') continue;
    jarDiag.authHeaders++;
    if (!findJwts(String(v)).length) { jarDiag.opaque++; jarSkip('Authorization value is not a decodable JWT', e, String(v).replace(/^(\S+\s+)?(.{0,12}).*$/, '$1$2…')); }
  }
  for (const t of headerJwts(headers)) jarObserve(t, { e, source: 'request' });
}

function jarFromResponseHeaders(e) {
  if (!settings.jwtJar) return;
  const hs = [...(e.responseHeaders || []), ...(e.rawResponseHeaders || [])];
  for (const [, v] of hs) for (const t of findJwts(v)) jarObserve(t, { e, source: 'response' });
}

function jarFromResponseBody(e, body) {
  if (!settings.jwtJar || !body || body.length > 512 * 1024 || !/json|text|javascript|x-www-form/i.test(e.mimeType || '')) return;
  for (const t of findJwts(body)) jarObserve(t, { e, source: 'response' });
}

/** Replacement for `token` in a request to `host`: same iss + sub, same site, strictly newer (same aud preferred). */
function jarLookup(token, host) {
  const d = decodeJwt(token);
  const id = d && jwtIdentity(d.payload);
  if (!id) return null;
  const site = siteOf(host);
  let best = null, elsewhere = null;
  for (const j of jwtJar.values()) {
    if (j.sub !== id.sub || j.iss !== id.iss || !j.token || j.token === token || !jwtNewer(j, d.payload)) continue;
    if (j.site !== site) { elsewhere = elsewhere || j.site; continue; }
    const score = j.aud === id.aud ? 2 : 0;
    if (!best || score > best.score || (score === best.score && jwtNewer(j, best.j))) best = { j, score };
  }
  if (!best) return elsewhere ? { none: true, elsewhere, sub: id.sub, oldExp: +d.payload.exp || 0 } : null;
  return { token: best.j.token, sub: id.sub, iss: id.iss, oldExp: +d.payload.exp || 0, newExp: best.j.exp, sameAud: best.score === 2,
    source: best.j.source, key: best.j.key, site };
}

ready.then(async () => {
  const { jwtJar: saved } = await chrome.storage.session.get('jwtJar');
  for (const j of saved || []) if (j.site != null && (j.used || j.issued)) jwtJar.set(j.key, j);   // drop pre-site-partition entries
  for (const e of entries.values()) jarFromRequest(e, e.rawRequestHeaders || e.requestHeaders);
}).catch(() => {});

// ---------------------------------------------------------------- HTTP intercept + match & replace (CDP Fetch)
// Fetch is only enabled on a session while something needs it (interception on, or active rules). Requests are paused
// by Chrome until we continue / fulfill / fail them. Excluded / out-of-scope requests are never held.

const httpHeld = new Map();     // id -> held record (arrival order)
const respWanted = new Set();   // sessionKey|fetchRequestId whose response should be held too
const fetchSig = new Map();     // sessionKey -> enabled patterns signature
let httpCfg = { req: false, resp: false, filter: '', rules: [] };
let httpSeq = 0;
const MAX_HOLD_BODY = 20 * 1024 * 1024; // base64 chars; larger bodies pass through untouched

const sessKey = (target) => target.tabId + '|' + (target.sessionId || '');
const httpRulesFor = (stage) => (httpCfg.rules || []).filter(r => r.enabled && r.find && (r.dir === 'both' || r.dir === stage));
const httpMatches = (url) => !httpCfg.filter || url.toLowerCase().includes(httpCfg.filter.toLowerCase());

function fetchPatterns() {
  const p = [];
  if (httpCfg.req || httpRulesFor('request').length) p.push({ urlPattern: '*', requestStage: 'Request' });
  // Request interception also needs the response stage for "intercept the response to this request".
  if (httpCfg.resp || httpCfg.req || httpRulesFor('response').length) p.push({ urlPattern: '*', requestStage: 'Response' });
  return p;
}

async function applyFetch(target) {
  const p = fetchPatterns();
  const sig = JSON.stringify(p);
  const k = sessKey(target);
  if (fetchSig.get(k) === sig) return;
  try {
    // An unknown session (e.g. after a worker restart) may still have requests paused by us: disable releases them.
    if (!fetchSig.has(k) || !p.length) await send(target, 'Fetch.disable').catch(() => {});
    if (p.length) await send(target, 'Fetch.enable', { patterns: p });
    fetchSig.set(k, sig);
  } catch (err) { console.warn('Fetch.enable failed', err); }
}

function allTargets() {
  const out = [];
  for (const t of tracked.values()) {
    if (!t.attached) continue;
    out.push({ tabId: t.tabId });
    for (const sessionId of childSessions.get(t.tabId) || []) out.push({ tabId: t.tabId, sessionId });
  }
  return out;
}

async function applyFetchAll() { await Promise.allSettled(allTargets().map(applyFetch)); }

function replaceAll(text, rules) {
  let out = text;
  for (const r of rules) {
    try {
      out = r.regex ? out.replace(new RegExp(r.find, 'g'), r.replace || '') : out.split(r.find).join(r.replace || '');
    } catch { /* bad regex */ }
  }
  return out;
}

/** Apply rules to "Name: value" header lines; returns null when nothing changed. */
function rewriteHeaders(headers, rules) {
  const before = headers.map(([k, v]) => `${k}: ${v}`).join('\n');
  const after = replaceAll(before, rules);
  if (after === before) return null;
  return after.split('\n').filter(l => l.trim()).map(l => { const i = l.indexOf(':'); return i > 0 ? [l.slice(0, i).trim(), l.slice(i + 1).trim()] : [l.trim(), '']; });
}

const utf8 = (bytes) => { try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { return null; } };
const toB64 = (text) => bufToBase64(new TextEncoder().encode(text));
const hdrObjToArr = (o) => Object.entries(o || {}).map(([k, v]) => [k, String(v)]);
const toCdpHeaders = (arr) => arr.filter(([k]) => k && !k.startsWith(':')).map(([name, value]) => ({ name, value: String(value) }));

function holdHttp(rec) {
  rec.id = 'H' + (++httpSeq);
  rec.kind = 'http';
  rec.time = Date.now();
  httpHeld.set(rec.id, rec);
  broadcast({ type: 'httpHeld', held: [rec] });
}

async function onRequestPaused(source, p) {
  const target = source.sessionId ? { tabId: source.tabId, sessionId: source.sessionId } : { tabId: source.tabId };
  const fid = p.requestId;
  const cont = () => send(target, 'Fetch.continueRequest', { requestId: fid }).catch(() => {});
  const url = p.request.url;
  const isResp = p.responseStatusCode != null || p.responseErrorReason != null;
  if (!/^https?:/i.test(url) || exclusionReason(settings, url, p.resourceType)) return cont();
  const base = { target, fetchId: fid, tabId: source.tabId, resourceType: p.resourceType, method: p.request.method, url };

  if (!isResp) {
    let headers = hdrObjToArr(p.request.headers);
    let body = null, bodyB64 = null;
    if (p.request.postDataEntries?.length) {
      const bytes = concatPostEntries(p.request.postDataEntries);
      body = utf8(bytes);
      if (body == null) bodyB64 = bufToBase64(bytes);
    } else if (p.request.postData != null) body = p.request.postData;
    const rules = httpRulesFor('request');
    let newUrl = url, changed = false;
    if (rules.length) {
      newUrl = replaceAll(url, rules);
      const nh = rewriteHeaders(headers, rules);
      if (nh) { headers = nh; changed = true; }
      if (body != null) { const nb = replaceAll(body, rules); if (nb !== body) { body = nb; changed = true; } }
      if (newUrl !== url) changed = true;
    }
    if (httpCfg.req && httpMatches(url)) {
      holdHttp({ ...base, stage: 'request', url: newUrl, origUrl: url, headers, body, bodyB64, ruleChanged: changed });
      return;
    }
    if (!changed) return cont();
    return send(target, 'Fetch.continueRequest', {
      requestId: fid, url: newUrl !== url ? newUrl : undefined,
      headers: toCdpHeaders(headers.filter(([k]) => k.toLowerCase() !== 'content-length')),
      postData: body != null && bodyB64 == null ? toB64(body) : undefined,
    }).catch(() => cont());
  }

  // ---- response stage
  const k = sessKey(target) + '|' + fid;
  const wanted = respWanted.delete(k);
  const hold = wanted || (httpCfg.resp && httpMatches(url));
  const rules = httpRulesFor('response');
  if ((!hold && !rules.length) || p.responseErrorReason) return cont();
  let headers = (p.responseHeaders || []).map(x => [x.name, x.value]);
  const status = p.responseStatusCode;
  let body = null, bodyB64 = null, bodyErr = '';
  if (!(status >= 300 && status < 400)) {
    try {
      const r = await send(target, 'Fetch.getResponseBody', { requestId: fid });
      if (r.body.length > MAX_HOLD_BODY) { if (!hold) return cont(); bodyErr = 'body too large to edit'; }
      else if (r.base64Encoded) { const bytes = b64ToBytes(r.body); body = utf8(bytes); if (body == null) bodyB64 = r.body; }
      else body = r.body;
    } catch (err) { bodyErr = String(err.message || err); }
  }
  let changed = false;
  if (rules.length) {
    const nh = rewriteHeaders(headers, rules);
    if (nh) { headers = nh; changed = true; }
    if (body != null) { const nb = replaceAll(body, rules); if (nb !== body) { body = nb; changed = true; } }
  }
  if (hold) {
    holdHttp({ ...base, stage: 'response', status, statusText: p.responseStatusText || '', headers, body, bodyB64, bodyErr, ruleChanged: changed });
    return;
  }
  if (!changed) return cont();
  return fulfill(target, fid, { status, statusText: p.responseStatusText, headers, body }).catch(() => cont());
}

function fulfill(target, fid, { status, statusText, headers, body, bodyB64 }) {
  // The body we hand back is already decoded, so encoding/length headers must go.
  const hs = headers.filter(([k]) => !/^(content-encoding|content-length|transfer-encoding)$/i.test(k));
  return send(target, 'Fetch.fulfillRequest', {
    requestId: fid, responseCode: status || 200,
    responsePhrase: statusText && /^[\x20-\x7e]+$/.test(statusText) ? statusText : undefined,
    responseHeaders: toCdpHeaders(hs),
    body: bodyB64 != null ? bodyB64 : toB64(body || ''),
  });
}

/** msg: {id, action:'forward'|'drop', edit?: {method,url,headers,body} | {status,statusText,headers,body}, keepBody, interceptResponse} */
async function httpRelease({ id, action, edit, keepBody, interceptResponse }) {
  const rec = httpHeld.get(id);
  if (!rec) return 'gone';
  httpHeld.delete(id);
  broadcast({ type: 'httpReleased', ids: [id] });
  const { target, fetchId } = rec;
  try {
    if (action === 'drop') { await send(target, 'Fetch.failRequest', { requestId: fetchId, errorReason: 'BlockedByClient' }); return 'dropped'; }
    if (rec.stage === 'request') {
      if (interceptResponse) respWanted.add(sessKey(target) + '|' + fetchId);
      const e = edit || { method: rec.method, url: rec.url, headers: rec.headers, body: rec.body };
      const unchanged = !edit && !rec.ruleChanged && rec.url === rec.origUrl;
      if (unchanged) { await send(target, 'Fetch.continueRequest', { requestId: fetchId }); return 'forwarded'; }
      const body = keepBody || rec.bodyB64 != null && e.body === rec.body ? null : e.body;
      await send(target, 'Fetch.continueRequest', {
        requestId: fetchId,
        url: e.url !== rec.origUrl ? e.url : undefined,
        method: e.method !== rec.method ? e.method : undefined,
        headers: toCdpHeaders(e.headers.filter(([k]) => !/^(content-length|host)$/i.test(k))),
        postData: body != null && (body !== '' || rec.body) ? toB64(body) : undefined,
      });
      return 'forwarded';
    }
    if (!edit && !rec.ruleChanged) { await send(target, 'Fetch.continueRequest', { requestId: fetchId }); return 'forwarded'; }
    const e = edit || rec;
    await fulfill(target, fetchId, {
      status: e.status, statusText: e.statusText, headers: e.headers,
      body: keepBody && rec.bodyB64 == null ? rec.body : e.body,
      bodyB64: keepBody && rec.bodyB64 != null ? rec.bodyB64 : undefined,
    });
    return 'forwarded';
  } catch (err) {
    throw new Error(/Invalid InterceptionId|not found/i.test(String(err.message))
      ? 'Chrome already gave up on this request (the page navigated or cancelled it).' : String(err.message || err));
  }
}

async function httpReleaseAllUnchanged() {
  for (const id of [...httpHeld.keys()]) { try { await httpRelease({ id, action: 'forward' }); } catch {} }
}

function httpDropSession(tabId, sessionId) {
  const ids = [];
  for (const [id, r] of httpHeld) if (r.tabId === tabId && (sessionId === undefined || (r.target.sessionId || null) === (sessionId || null))) { httpHeld.delete(id); ids.push(id); }
  if (ids.length) broadcast({ type: 'httpReleased', ids });
  for (const k of [...fetchSig.keys()]) if (k.startsWith(tabId + '|') && (sessionId === undefined || k === tabId + '|' + (sessionId || ''))) fetchSig.delete(k);
}

ready.then(async () => {
  const [{ httpIntercept }, { httpRules }] = await Promise.all([chrome.storage.session.get('httpIntercept'), chrome.storage.local.get('httpRules')]);
  httpCfg = { ...httpCfg, ...(httpIntercept || {}), rules: httpRules || [] };
  await applyFetchAll();
}).catch(() => {});

// ---------------------------------------------------------------- memory / stats

/** Drop Chrome's renderer-side network buffers by cycling Network.disable/enable on every session. */
async function releaseBuffers() {
  let n = 0;
  for (const t of tracked.values()) {
    if (!t.attached) continue;
    const targets = [[{ tabId: t.tabId }, NET_ENABLE_TOP],
      ...[...(childSessions.get(t.tabId) || [])].map(sessionId => [{ tabId: t.tabId, sessionId }, NET_ENABLE_CHILD])];
    for (const [target, params] of targets) {
      try { await send(target, 'Network.disable'); await send(target, 'Network.enable', params); n++; } catch {}
    }
  }
  live.clear(); pendingReqExtra.clear(); pendingRespExtra.clear();
  return n;
}

let statsCache = null;
function computeStats() {
  if (statsCache && Date.now() - statsCache.at < 1500) return statsCache;
  const perTab = {};
  let indexBytes = 0;
  for (const e of entries.values()) {
    // JSON length * 2 ≈ bytes held by JS strings (UTF-16); a rough but consistent estimate.
    const b = JSON.stringify(e).length * 2;
    indexBytes += b;
    const t = perTab[e.tabId] || (perTab[e.tabId] = { entries: 0, indexBytes: 0, bodyBytes: 0 });
    t.entries++; t.indexBytes += b;
    if (e.bodyState === 'stored') t.bodyBytes += e.bodySize || 0;
  }
  const mem = globalThis.performance?.memory;
  statsCache = {
    at: Date.now(),
    entries: entries.size,
    indexBytes,
    bodyBytes: totalBodyBytes,
    inflight: live.size,
    pendingExtra: pendingReqExtra.size + pendingRespExtra.size,
    workerHeap: mem ? { used: mem.usedJSHeapSize, total: mem.totalJSHeapSize, limit: mem.jsHeapSizeLimit } : null,
    perTab,
    sessions: trackedList().filter(t => t.attached).map(t => ({ tabId: t.tabId, children: childSessions.get(t.tabId)?.size || 0 })),
    bufferCaps: { top: NET_ENABLE_TOP.maxTotalBufferSize, child: NET_ENABLE_CHILD.maxTotalBufferSize },
    settings: { maxEntries: settings.maxEntries, maxTotalBodyMB: settings.maxTotalBodyMB },
    ws: { contexts: wsContexts.size, held: wsHeld.size, repeaterConnections: wsrConns.size },
    pm: {
      messages: pmMessages.length, listeners: pmListeners.size, flows: pmFlows.length,
      bytes: (JSON.stringify(pmMessages).length + JSON.stringify([...pmListeners.values()]).length + JSON.stringify(pmFlows).length) * 2,
    },
  };
  return statsCache;
}

// ---------------------------------------------------------------- UI messaging

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== 'ui') return;
  ports.add(port);
  port.onDisconnect.addListener(() => ports.delete(port));
  ready.then(() => port.postMessage({ type: 'tabs', tabs: trackedList() }));
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return;
  (async () => {
    await ready;
    switch (msg.type) {
      case 'getState':
        return { tabs: trackedList(), paused };
      case 'flush':
        await flush(); return { ok: true };
      case 'clear': {
        entries.clear(); dirty.clear(); totalBodyBytes = 0; statsCache = null;
        pmClear(); broadcast({ type: 'pmCleared' });
        await db.clearAll();
        const released = msg.releaseBuffers ? await releaseBuffers() : 0;
        broadcast({ type: 'cleared' });
        return { ok: true, released };
      }
      case 'pmSnapshot':
        pmFlush();
        return { messages: pmMessages, listeners: [...pmListeners.values()], flows: pmFlows };
      case 'pmClear':
        pmClear(); statsCache = null; broadcast({ type: 'pmCleared' }); return { ok: true };
      case 'pmReplay':
        try { return { ok: true, result: await pmReplay(msg) }; }
        catch (err) { return { ok: false, error: String(err.message || err) + (/context/i.test(String(err.message)) ? ' — that frame has navigated or closed; use a newer message/listener from it.' : '') }; }
      case 'releaseBuffers':
        return { ok: true, released: await releaseBuffers() };
      case 'stats':
        return computeStats();
      case 'deleteEntries':
        await removeEntries(msg.ids); statsCache = null; return { ok: true };
      case 'setPaused':
        paused = !!msg.paused;
        chrome.storage.session.set({ paused });
        broadcast({ type: 'paused', paused });
        return { ok: true };
      case 'track': {
        await trackTab(msg.tabId, msg.tabId, null);
        return { ok: true, tabs: trackedList() };
      }
      case 'untrack':
        await untrack(msg.tabId); return { ok: true };
      case 'untrackAll':
        for (const id of [...tracked.keys()]) await untrack(id);
        return { ok: true };
      case 'reloadTab':
        await chrome.tabs.reload(msg.tabId, { bypassCache: !!msg.bypassCache }); return { ok: true };
      case 'focusTab': {
        const tab = await chrome.tabs.get(msg.tabId);
        await chrome.windows.update(tab.windowId, { focused: true });
        await chrome.tabs.update(msg.tabId, { active: true });
        return { ok: true };
      }
      case 'annotate': {
        const e = entries.get(msg.id);
        if (e) { Object.assign(e, msg.patch); markDirty(e); }
        return { ok: true };
      }
      case 'replay':
        return replay(msg.req, msg.rid);
      case 'httpState':
        return { cfg: httpCfg, held: [...httpHeld.values()] };
      case 'httpSetCfg': {
        const c = msg.cfg || {};
        const wasOn = httpCfg.req || httpCfg.resp;
        httpCfg = { ...httpCfg, req: !!c.req, resp: !!c.resp, filter: String(c.filter || '') };
        chrome.storage.session.set({ httpIntercept: { req: httpCfg.req, resp: httpCfg.resp, filter: httpCfg.filter } });
        if (wasOn && !httpCfg.req && !httpCfg.resp) await httpReleaseAllUnchanged();
        else {
          // Release held items that no longer qualify (stage switched off).
          for (const r of [...httpHeld.values()]) if ((r.stage === 'request' && !httpCfg.req) || (r.stage === 'response' && !httpCfg.resp)) { try { await httpRelease({ id: r.id, action: 'forward' }); } catch {} }
        }
        await applyFetchAll();
        broadcast({ type: 'httpCfg', cfg: httpCfg });
        return { ok: true, sessions: allTargets().length };
      }
      case 'httpSetRules': {
        httpCfg = { ...httpCfg, rules: (msg.rules || []).map(r => ({ enabled: !!r.enabled, dir: ['request', 'response', 'both'].includes(r.dir) ? r.dir : 'both', find: String(r.find || ''), replace: String(r.replace || ''), regex: !!r.regex, note: String(r.note || '') })) };
        await chrome.storage.local.set({ httpRules: httpCfg.rules });
        await applyFetchAll();
        broadcast({ type: 'httpCfg', cfg: httpCfg });
        return { ok: true };
      }
      case 'httpRelease':
        try { return { ok: true, result: await httpRelease(msg) }; }
        catch (err) { return { ok: false, error: String(err.message || err) }; }
      case 'wsState':
        return { cfg: wsCfg, held: [...wsHeld.values()], contexts: wsContexts.size };
      case 'wsSetCfg': {
        const c = msg.cfg || {};
        wsCfg = { ...wsCfg, out: !!c.out, in: !!c.in, filter: String(c.filter || '') };
        chrome.storage.session.set({ wsIntercept: { out: wsCfg.out, in: wsCfg.in, filter: wsCfg.filter } });
        await wsPushCfgAll();
        broadcast({ type: 'wsCfg', cfg: wsCfg });
        return { ok: true, contexts: wsContexts.size };
      }
      case 'wsSetRules': {
        wsCfg = { ...wsCfg, rules: (msg.rules || []).map(r => ({ enabled: !!r.enabled, dir: ['in', 'out', 'both'].includes(r.dir) ? r.dir : 'both', find: String(r.find || ''), replace: String(r.replace || ''), regex: !!r.regex, note: String(r.note || '') })) };
        await chrome.storage.local.set({ wsRules: wsCfg.rules });
        await wsPushCfgAll();
        broadcast({ type: 'wsCfg', cfg: wsCfg });
        return { ok: true };
      }
      case 'wsRelease':
        try { return { ok: true, result: await wsRelease(msg) }; }
        catch (err) { return { ok: false, error: String(err.message || err) }; }
      case 'wsReleaseAll': {
        let n = 0;
        for (const id of [...wsHeld.keys()]) { try { await wsRelease({ id, action: msg.action }); n++; } catch {} }
        return { ok: true, n };
      }
      case 'interceptReleaseAll': {
        let n = 0;
        const all = [...[...httpHeld.values()].map(r => ['http', r]), ...[...wsHeld.values()].map(r => ['ws', r])].sort((a, b) => a[1].time - b[1].time);
        for (const [kind, r] of all) {
          try { if (kind === 'http') await httpRelease({ id: r.id, action: msg.action }); else await wsRelease({ id: r.id, action: msg.action }); n++; } catch {}
        }
        return { ok: true, n };
      }
      case 'wsSend':
        try { return { ok: true, result: await wsSendFrame(msg) }; }
        catch (err) { return { ok: false, error: String(err.message || err) }; }
      case 'wsClosePage':
        try { const { link } = wsLinkOf(msg.entryId); return { ok: true, result: await wsCall(link, 'close', link.sid, 1000, '') }; }
        catch (err) { return { ok: false, error: String(err.message || err) }; }
      case 'wsLinkStatus':
        try {
          const { link } = wsLinkOf(msg.entryId);
          const list = await wsCall(link, 'list');
          const s = (list || []).find(x => x.sid === link.sid);
          return s ? { ok: true, live: s.readyState === 1, readyState: s.readyState, binaryType: s.binaryType } : { ok: false, error: 'The page has closed this socket.' };
        } catch (err) { return { ok: false, error: String(err.message || err) }; }
      case 'wsrOpen':
        try { return await wsrOpen(msg); }
        catch (err) { return { ok: false, error: String(err.message || err) }; }
      case 'wsrSend':
        try { return { ok: true, result: wsrSend(msg) }; }
        catch (err) { return { ok: false, error: String(err.message || err) }; }
      case 'wsrClose': {
        const c = wsrConns.get(msg.cid);
        if (c) c.ws.close(1000);
        return { ok: true };
      }
      case 'jwtJar':
        return { ok: true, jar: [...jwtJar.values()].reverse(), diag: jarDiag, enabled: !!settings.jwtJar };
      case 'jwtLookup':
        return { ok: true, results: (msg.tokens || []).map(t => ({ old: t, repl: jarLookup(t, msg.host) })) };
      case 'jwtDelete':
        jwtJar.delete(msg.key); jarSave(); return { ok: true };
      case 'jwtClear':
        jwtJar.clear(); jarSave(); return { ok: true };
      case 'cancelReplay':
        replayAborts.get(msg.rid)?.abort('cancelled');
        return { ok: true };
    }
    return { ok: false, error: 'unknown message' };
  })().then(sendResponse, err => sendResponse({ ok: false, error: String(err?.message || err) }));
  return true;
});
