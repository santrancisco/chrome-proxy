// WS Repeater: a fresh WebSocket connection opened by the extension's service worker with an editable handshake
// (Cookie / Origin / User-Agent / custom headers applied through a temporary DNR rule), a saved-frame list that
// can be replayed in order, and a live frame log with composer.

import { h, toast, copyText } from './dom.js';
import { parseRawRequest, escapeHtml, b64ToBytes } from './formatters.js';
import { getHeader } from './common.js';
import { renderWs } from './wsview.js';

const MAX_LOG = 1000;
let deps = { getTab: () => null, persist: () => {}, rerender: () => {} };
let shown = null;     // {tabId, logCtrl, statusEl, connectBtn, hsEl}

export function setupWsRepeater(d) { deps = { ...deps, ...d }; }

/** Normalise a tab restored from storage (connections never survive a reload). */
export function restoreWsTab(t) {
  t.frames = t.frames || [];
  t.log = t.log || [];
  t.status = 'closed';
  t.logN = t.log.reduce((m, f) => Math.max(m, f.n || 0), 0);
}

export function wsTabForPersist(t) {
  return { ...t, log: (t.log || []).slice(-300), status: 'closed' };
}

function pushLog(t, f) {
  f.n = t.logN = (t.logN || 0) + 1;
  t.log.push(f);
  if (t.log.length > MAX_LOG) t.log.splice(0, t.log.length - MAX_LOG);
  if (shown?.tabId === t.id) shown.logCtrl?.update(t.log);
  deps.persist();
}

export function wsrOnMessage(m) {
  const t = deps.getTab(m.cid);
  if (!t) return;
  if (m.ev === 'frame') pushLog(t, { ...m.frame, len: (m.frame.data || '').length });
  else if (m.ev === 'close') {
    t.status = 'closed';
    t.info = `Closed · code ${m.code}${m.reason ? ' · ' + m.reason : ''}${m.wasClean ? '' : ' · not clean'}`;
    pushLog(t, { dir: 'in', t: Date.now(), opcode: 1, data: `[connection closed: code ${m.code}${m.reason ? ', ' + m.reason : ''}]`, len: 0, tag: 'repeater', note: 'Connection event (not a frame).', synthetic: true });
    paintStatus(t);
  }
}

function target(t) {
  const req = parseRawRequest(t.raw, t.scheme || 'wss');
  return req;
}

async function connect(t) {
  let req;
  try { req = target(t); } catch (err) { toast(err.message, 3000); return; }
  const protocols = (getHeader(req.headers, 'sec-websocket-protocol') || '').split(',').map(s => s.trim()).filter(Boolean);
  t.status = 'connecting'; t.info = 'Connecting…'; t.handshake = null;
  paintStatus(t);
  const r = await chrome.runtime.sendMessage({ type: 'wsrOpen', cid: t.id, url: req.url, headers: req.headers, protocols });
  t.handshake = r.handshake || null;
  t.warnings = r.warnings || [];
  if (r.ok) {
    t.status = 'open';
    t.info = `Open · ${Math.round(r.time)} ms${r.protocol ? ' · protocol ' + r.protocol : ''}${r.extensions ? ' · ' + r.extensions : ''}`;
    pushLog(t, { dir: 'in', t: Date.now(), opcode: 1, data: '[connected]', len: 0, tag: 'repeater', note: 'Connection event (not a frame).', synthetic: true });
  } else {
    t.status = 'closed';
    t.info = 'Failed: ' + r.error + (/1006/.test(r.error) ? ' — the server refused the handshake or is unreachable' : '');
  }
  deps.persist();
  paintStatus(t);
  if (shown?.tabId === t.id) paintHandshake(t);
}

function disconnect(t) {
  chrome.runtime.sendMessage({ type: 'wsrClose', cid: t.id });
}

async function sendFrame(t, kind, data) {
  const r = await chrome.runtime.sendMessage({ type: 'wsrSend', cid: t.id, kind, data });
  if (r.ok) pushLog(t, { dir: 'out', t: Date.now(), opcode: kind === 'b64' ? 2 : 1, data, len: data.length });
  return r;
}

async function sendChecked(t, delayMs) {
  const list = t.frames.filter(f => f.on);
  if (!list.length) { toast('Tick the frames to send'); return; }
  if (t.status !== 'open') { toast('Connect first'); return; }
  for (const f of list) {
    const r = await sendFrame(t, f.kind, f.data);
    if (!r.ok) { toast(r.error, 3000); return; }
    if (delayMs > 0) await new Promise(res => setTimeout(res, delayMs));
  }
  toast(`Sent ${list.length} frame${list.length === 1 ? '' : 's'}`);
}

function paintStatus(t) {
  if (t.lastPainted !== t.status) { t.lastPainted = t.status; deps.rerender(); }
  if (!shown || shown.tabId !== t.id) return;
  shown.statusEl.textContent = t.info || (t.status === 'open' ? 'Open' : 'Not connected');
  shown.statusEl.className = 'small ' + (t.status === 'open' ? 'ok' : /^Failed/.test(t.info || '') ? 'err' : 'muted');
  shown.connectBtn.textContent = t.status === 'open' ? 'Disconnect' : t.status === 'connecting' ? 'Connecting…' : 'Connect ▶';
  shown.connectBtn.disabled = t.status === 'connecting';
  shown.connectBtn.className = 'btn' + (t.status === 'open' ? ' danger' : ' primary');
  try { shown.targetEl.textContent = '→ ' + target(t).url; shown.targetEl.style.color = ''; }
  catch (err) { shown.targetEl.textContent = err.message; shown.targetEl.style.color = 'var(--err)'; }
}

function paintHandshake(t) {
  const el = shown?.hsEl;
  if (!el) return;
  el.innerHTML = '';
  const warn = (t.warnings || []).map(escapeHtml).join('<br>');
  el.append(h('div', { class: 'muted small', html: (warn ? warn + '<br>' : '') +
    'Fresh connection opened by the extension. Only the URL and <code>Sec-WebSocket-Protocol</code> from the handshake are used: ' +
    'Chrome does not let extensions change their own WebSocket handshake, so the server sees the extension\u2019s Origin, ' +
    'Chrome\u2019s User-Agent and no page cookies. To replay on the logged-in session, use the composer on the captured socket in HTTP History.' }));
}

export function renderWsTab(t, el) {
  el.innerHTML = '';
  const statusEl = h('span', { class: 'small muted' });
  const targetEl = h('span', { class: 'muted mono' });
  const connectBtn = h('button', { class: 'btn primary', text: 'Connect ▶' });
  connectBtn.addEventListener('click', () => (t.status === 'open' ? disconnect(t) : connect(t)));
  const scheme = h('select', {}, h('option', { text: 'wss' }), h('option', { text: 'ws' }));
  scheme.value = t.scheme === 'ws' ? 'ws' : 'wss';
  scheme.addEventListener('change', () => { t.scheme = scheme.value; deps.persist(); paintStatus(t); });
  const editor = h('textarea', { class: 'wsr-hs', spellcheck: 'false', wrap: 'off' });
  editor.value = t.raw;
  editor.addEventListener('input', () => { t.raw = editor.value; deps.persist(); paintStatus(t); });
  editor.addEventListener('keydown', (e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); if (t.status !== 'open') connect(t); } });

  const delay = h('input', { type: 'number', min: 0, max: 60000, value: t.delay ?? 100, style: { width: '64px' }, title: 'Delay between frames (ms)' });
  delay.addEventListener('change', () => { t.delay = +delay.value || 0; deps.persist(); });
  const framesEl = h('div', { class: 'wsr-frames' });
  const drawFrames = () => {
    framesEl.innerHTML = '';
    if (!t.frames.length) framesEl.append(h('div', { class: 'placeholder', text: 'No saved frames. Use “+ Save composer frame”, or open a captured socket in WS Repeater to import its sent frames.' }));
    t.frames.forEach((f, i) => {
      const on = h('input', { type: 'checkbox' }); on.checked = !!f.on;
      on.addEventListener('change', () => { f.on = on.checked; deps.persist(); });
      let preview = f.data;
      if (f.kind === 'b64') { try { preview = new TextDecoder('utf-8', { fatal: true }).decode(b64ToBytes(f.data)); } catch { preview = '[binary] ' + f.data; } }
      framesEl.append(h('div', { class: 'wsr-frame' },
        on,
        h('span', { class: 'mono data', text: preview.slice(0, 240), title: preview.slice(0, 2000) }),
        h('button', { class: 'mini', text: '▶', title: 'Send now', onclick: async () => { const r = await sendFrame(t, f.kind, f.data); if (!r.ok) toast(r.error, 3000); } }),
        h('button', { class: 'mini', text: '✎', title: 'Load into composer', onclick: () => shown?.logCtrl?.load(f.kind, f.data) }),
        h('button', { class: 'mini', text: '↑', title: 'Move up', onclick: () => { if (i) { t.frames.splice(i - 1, 0, t.frames.splice(i, 1)[0]); deps.persist(); drawFrames(); } } }),
        h('button', { class: 'mini', text: '✕', title: 'Remove', onclick: () => { t.frames.splice(i, 1); deps.persist(); drawFrames(); } })));
    });
  };
  drawFrames();

  const hsEl = h('div', { class: 'wsr-hsres' });
  const logEl = h('div', { class: 'wsr-log' });
  el.append(
    h('div', { class: 'toolbar' },
      connectBtn,
      h('label', { title: 'Scheme used when the request line is a path' }, 'Scheme ', scheme),
      statusEl,
      h('div', { class: 'spacer' }),
      targetEl,
      h('button', { class: 'btn', text: 'Clear log', onclick: () => { t.log = []; deps.persist(); shown?.logCtrl?.update(t.log); } }),
      h('button', { class: 'btn', text: 'Copy log', onclick: () => copyText(t.log.map(f => `${f.dir === 'out' ? '>>' : '<<'} ${f.data}`).join('\n'), 'Copied log') })),
    h('div', { class: 'split-h', id: 'wsrSplit' },
      h('div', { class: 'pane', id: 'wsrLeft' },
        h('div', { class: 'pane-head' }, h('span', { class: 'pane-title', text: 'Handshake' }),
          h('span', { class: 'muted small', text: 'Host + request line decide the target; Sec-WebSocket-Protocol is honoured. Other headers are not applied (see right).' })),
        editor,
        h('div', { class: 'pane-head' }, h('span', { class: 'pane-title', text: 'Saved frames' }), h('div', { class: 'spacer' }),
          h('button', { class: 'mini', text: '+ Save composer frame', onclick: () => {
            const d = shown?.logCtrl?.draft();
            if (!d || !d.data) { toast('Composer is empty'); return; }
            t.frames.push({ kind: d.kind, data: d.data, on: true }); deps.persist(); drawFrames();
          } }),
          h('button', { class: 'mini', text: 'All', onclick: () => { t.frames.forEach(f => { f.on = true; }); deps.persist(); drawFrames(); } }),
          h('button', { class: 'mini', text: 'None', onclick: () => { t.frames.forEach(f => { f.on = false; }); deps.persist(); drawFrames(); } }),
          h('label', { class: 'small muted' }, 'delay ', delay, ' ms'),
          h('button', { class: 'btn', text: 'Send ticked ▶', onclick: () => sendChecked(t, +delay.value || 0) })),
        framesEl),
      h('div', { class: 'gutter-v', 'data-resize': 'wsr' }),
      h('div', { class: 'pane', id: 'wsrRight' }, hsEl, logEl)));

  shown = { tabId: t.id, statusEl, connectBtn, targetEl, hsEl, logCtrl: null };
  renderWs(logEl, t.log, {
    key: 'wsr:' + t.id,
    composer: {
      allowSimulate: false,
      send: async (dir, kind, data) => {
        if (t.status !== 'open') return { ok: false, error: 'Connect first.' };
        return sendFrame(t, kind, data);
      },
      hint: 'Frames go out on this fresh connection (not the page’s socket).',
    },
    onRegister: (ctrl) => { shown.logCtrl = ctrl; },
  });
  paintStatus(t);
  paintHandshake(t);
}

export function wsrDetach() { shown = null; }
