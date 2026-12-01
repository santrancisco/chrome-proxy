// postMessage view: findings, listeners, message log and captured-script scan, with remediation advice.

import { $, h, toast, copyText, makeResizer } from './dom.js';
import { escapeHtml, highlightHtml, prettify, detectKind } from './formatters.js';
import { analyzeHandler, scanScript, looksSensitive, SEVERITY_RANK } from './pmanalysis.js';
import { getBody } from './db.js';
import { bodyText } from './search.js';

const P = {
  messages: [], listeners: new Map(), flows: [],
  scan: null,              // [{url, entryId, receivers, wildcardSends}]
  tab: 'findings',
  selected: null,          // {kind, key}
  query: '',
};
const analysisCache = new Map(); // listener key -> {display, analysis}
let ctx;
let renderQueued = false;

export async function initPostMessage(context) {
  ctx = context;
  const root = $('#view-pm');
  root.innerHTML = '';
  const search = h('input', { id: 'pmSearch', placeholder: 'Filter by origin, URL, data, sink…', spellcheck: 'false' });
  search.addEventListener('input', () => { P.query = search.value.trim().toLowerCase(); queue(); });
  const tabs = h('div', { class: 'vtabs', id: 'pmTabs' },
    ...[['findings', 'Findings'], ['listeners', 'Listeners'], ['messages', 'Messages'], ['scan', 'Script scan']].map(([id, label]) =>
      h('button', { 'data-tab': id, text: label, onclick: () => { P.tab = id; P.selected = null; queue(); } })));
  root.append(
    h('div', { class: 'toolbar' },
      tabs,
      h('div', { class: 'search', style: { maxWidth: '420px' } }, search),
      h('div', { class: 'spacer' }),
      h('span', { id: 'pmInfo', class: 'muted' }),
      h('button', { class: 'btn', text: '🔍 Scan captured scripts', title: 'Statically scan captured JS and HTML bodies for message listeners and postMessage(…, "*") sends', onclick: runScan }),
      h('button', { class: 'btn', text: '⟳ Reload tab', title: 'Listeners registered before tracking started are only seen after a reload', onclick: () => ctx.reloadTab() }),
      h('button', { class: 'btn danger', text: '🗑 Clear', onclick: async () => { await chrome.runtime.sendMessage({ type: 'pmClear' }); P.scan = null; queue(); } })),
    h('div', { class: 'split-h', id: 'pmSplit' },
      h('div', { class: 'pane', id: 'pmListPane' }, h('div', { class: 'pane-body', id: 'pmList' })),
      h('div', { class: 'gutter-v', 'data-resize': 'pm' }),
      h('div', { class: 'pane', id: 'pmDetailPane' }, h('div', { class: 'pane-body', id: 'pmDetail' }))));
  makeResizer($('[data-resize="pm"]'), '--pmW', 'x', () => $('#pmSplit'), { min: 260, storeKey: 'pmW' });
  const snap = await chrome.runtime.sendMessage({ type: 'pmSnapshot' });
  applyBatch(snap);
}

export function pmOnMessage(m) {
  if (m.type === 'pm') applyBatch(m);
  else if (m.type === 'pmCleared') { P.messages = []; P.listeners.clear(); P.flows = []; analysisCache.clear(); P.selected = null; queue(); }
}

function applyBatch({ messages = [], listeners = [], flows = [] }) {
  for (const l of listeners) { if (P.listeners.get(l.key)?.src !== l.src) analysisCache.delete(l.key); P.listeners.set(l.key, l); }
  if (messages.length) { P.messages.push(...messages); if (P.messages.length > 3000) P.messages.splice(0, P.messages.length - 3000); }
  for (const f of flows) {
    P.flows.push(f);
    const msg = P.messages.find(x => x.id === f.msgId);
    if (msg && !msg.flows.some(x => x.sink === f.sink && x.match === f.match)) msg.flows.push({ sink: f.sink, match: f.match });
  }
  if (P.flows.length > 1000) P.flows.splice(0, P.flows.length - 1000);
  queue();
}

function queue() {
  if (renderQueued) return;
  renderQueued = true;
  requestAnimationFrame(() => { renderQueued = false; render(); });
}

// ------------------------------------------------------------------ analysis / findings

function beautify(src) {
  const lines = src.split('\n').length;
  if (lines > 3 || src.length < 200 || !globalThis.js_beautify) return src;
  try { return globalThis.js_beautify(src, { indent_size: 2 }); } catch { return src; }
}

export function listenerAnalysis(l) {
  let a = analysisCache.get(l.key);
  if (!a) {
    const display = beautify(l.src || '');
    a = { display, analysis: analyzeHandler(display) };
    analysisCache.set(l.key, a);
  }
  return a;
}

const SINK_FIX = {
  xss: 'Do not build HTML from message data. Use textContent / createElement, or sanitize with DOMPurify (or Trusted Types) before assigning HTML.',
  js: 'Never execute message data as code. Replace eval / new Function / string timers with an explicit command map, e.g. const handlers = {resize: fn}; handlers[data.type]?.(…).',
  redirect: 'Validate URLs from messages: parse with new URL(), allow only https: and an allowlist of hosts; reject javascript:, data: and relative tricks.',
  request: 'Do not let messages choose request URLs, methods or bodies. Map message types to fixed endpoints and validate parameters.',
  state: 'Validate type and shape of message data before persisting it to storage or cookies.',
  proto: 'Avoid writing message-controlled keys into objects; reject "__proto__", "constructor", "prototype" or use Object.create(null)/Map.',
  leak: 'Reply with an explicit targetOrigin (event.origin after you validated it), never "*".',
};

function remediation(a) {
  const out = [];
  if (['none', 'weak', 'unknown', 'source-only'].includes(a.origin.level)) {
    out.push('Check the sender first, with an exact match: <code>const ALLOWED = new Set(["https://app.example.com"]); if (!ALLOWED.has(event.origin)) return;</code> — never indexOf/includes/startsWith, unanchored regex, or "null". Where possible also check <code>event.source === expectedFrame.contentWindow</code>.');
  }
  const cats = [...new Set(a.sinks.filter(s => s.tainted || s.category !== 'leak').map(s => s.category))];
  for (const c of cats) if (SINK_FIX[c]) out.push(SINK_FIX[c]);
  if (a.leaks.length && !cats.includes('leak')) out.push(SINK_FIX.leak);
  out.push('Validate the message schema (type, required fields, value types) before acting on it, even from trusted origins.');
  return out;
}

function flowFinding(f) {
  return {
    kind: 'flow', key: 'F' + f.seq, severity: /innerHTML|outerHTML|insertAdjacentHTML|document\.write|srcdoc|createContextualFragment|script\.|setAttribute\(on|setTimeout|setInterval/.test(f.sink) ? 'high' : 'medium',
    title: `Observed: message data from ${f.msgOrigin} reached ${f.sink}`,
    where: (f.site || '').split('\n')[0].replace(/^at\s+/, ''), frame: f.frame?.origin, item: f,
  };
}

function findings() {
  const out = [];
  for (const l of P.listeners.values()) {
    const { analysis: a } = listenerAnalysis(l);
    if (a.severity === 'info') continue;
    out.push({
      kind: 'listener', key: l.key, severity: a.severity,
      title: `${l.target} message listener — origin check: ${a.origin.level}${a.sinks.some(s => s.tainted) ? ' · data → ' + [...new Set(a.sinks.filter(s => s.tainted).map(s => s.id))].join(', ') : ''}`,
      where: (l.site || '').split('\n')[0].replace(/^at\s+/, ''), frame: l.frame?.origin, item: l,
    });
  }
  // de-duplicate observed flows by (frame, sink, site)
  const seen = new Set();
  for (const f of P.flows) {
    const k = [f.frame?.origin, f.sink, (f.site || '').split('\n')[0]].join('|');
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(flowFinding(f));
  }
  for (const s of P.scan || []) {
    s.receivers.forEach((r, i) => {
      if (!r.analysis || r.analysis.severity === 'info') return;
      out.push({ kind: 'scanReceiver', key: `S${s.entryId}:${i}`, severity: r.analysis.severity, title: `Static: message listener — origin check: ${r.analysis.origin.level}`, where: `${s.url}:${r.line}`, frame: hostOf(s.url), item: { ...r, url: s.url, entryId: s.entryId } });
    });
    s.wildcardSends.forEach((w, i) => {
      const sensitive = looksSensitive(w.payload);
      out.push({ kind: 'scanSend', key: `W${s.entryId}:${i}`, severity: sensitive ? 'medium' : 'low', title: `Static: postMessage(…, "*")${sensitive ? ' with sensitive-looking data' : ''}`, where: `${s.url}:${w.line}`, frame: hostOf(s.url), item: { ...w, url: s.url, entryId: s.entryId } });
    });
  }
  return out.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
}

function hostOf(u) { try { return new URL(u).origin; } catch { return ''; } }

function match(...parts) {
  if (!P.query) return true;
  return parts.some(p => String(p ?? '').toLowerCase().includes(P.query));
}

// ------------------------------------------------------------------ script scan

async function runScan() {
  const targets = ctx.getEntries().filter(e => (e.type === 'Script' || e.type === 'Document' || /javascript|html/.test(e.mimeType || '')) && e.bodyState === 'stored');
  if (!targets.length) { toast('No captured script/HTML bodies. Remove "Script" from excluded types and reload the tab.', 4000); return; }
  $('#pmInfo').textContent = `scanning ${targets.length} bodies…`;
  const results = [];
  for (const e of targets) {
    const rec = await getBody(e.id).catch(() => null);
    const text = bodyText(rec);
    if (!text) continue;
    const r = scanScript(text);
    if (r.receivers.length || r.wildcardSends.length) results.push({ url: e.url, entryId: e.id, ...r });
  }
  P.scan = results;
  P.tab = 'scan';
  toast(`Scanned ${targets.length} bodies: ${results.reduce((a, r) => a + r.receivers.length, 0)} listeners, ${results.reduce((a, r) => a + r.wildcardSends.length, 0)} wildcard sends`, 3000);
  queue();
}

// ------------------------------------------------------------------ rendering

function sevBadge(s) { return h('span', { class: 'sev sev-' + s, text: s }); }

function render() {
  if (!$('#pmList')) return;
  $$tabs();
  const list = $('#pmList');
  list.innerHTML = '';
  const fs = findings();
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of fs) if (counts[f.severity] != null) counts[f.severity]++;
  $('#pmInfo').textContent = `${P.listeners.size} listeners · ${P.messages.length} messages · ${P.flows.length} sink flows · findings: ${counts.high} high, ${counts.medium} medium, ${counts.low} low`;
  ctx.setBadge(counts.high + counts.medium);

  if (P.tab === 'findings') {
    const rows = fs.filter(f => match(f.title, f.where, f.frame));
    if (!rows.length) list.append(empty(P.listeners.size || P.messages.length ? 'No findings for the current filter.' : null));
    for (const f of rows) list.append(row(f.kind, f.key, [sevBadge(f.severity), h('div', { class: 'pm-t' }, h('div', { text: f.title }), h('div', { class: 'muted small mono', text: `${f.frame || ''}  ${f.where || ''}` }))]));
  } else if (P.tab === 'listeners') {
    const ls = [...P.listeners.values()].filter(l => match(l.frame?.url, l.site, l.src, l.target));
    if (!ls.length) list.append(empty());
    for (const l of ls.sort((a, b) => SEVERITY_RANK[listenerAnalysis(b).analysis.severity] - SEVERITY_RANK[listenerAnalysis(a).analysis.severity])) {
      const a = listenerAnalysis(l).analysis;
      list.append(row('listener', l.key, [sevBadge(a.severity), h('div', { class: 'pm-t' },
        h('div', { text: `${l.frame?.origin || '?'} · ${l.target}.${l.via}${l.count > 1 ? ` ×${l.count}` : ''}` }),
        h('div', { class: 'muted small mono', text: (l.site || '').split('\n')[0].replace(/^at\s+/, '') || '(registration site unknown)' }))]));
    }
  } else if (P.tab === 'messages') {
    const ms = P.messages.filter(m => match(m.origin, m.frame?.url, m.relation, JSON.stringify(m.data), m.flows.map(f => f.sink).join(' ')));
    if (!ms.length) list.append(empty());
    for (const m of ms.slice(-1500).reverse()) {
      list.append(row('message', m.id, [
        h('span', { class: 'pm-time mono', text: new Date(m.time).toLocaleTimeString() }),
        h('div', { class: 'pm-t' },
          h('div', {}, h('span', { class: 'mono', text: m.origin || '(no origin)' }), h('span', { class: 'muted', text: `  →  ${m.frame?.origin}  (${m.relation})` }),
            m.flows.length ? h('span', { class: 'sev sev-high', text: '→ ' + [...new Set(m.flows.map(f => f.sink))].join(', ') }) : null),
          h('div', { class: 'muted small mono pm-data', text: preview(m.data) }))]));
    }
  } else if (P.tab === 'scan') {
    if (!P.scan) list.append(h('div', { class: 'placeholder', html: 'Click <b>🔍 Scan captured scripts</b> to statically scan captured JS/HTML for message listeners and <code>postMessage(…, "*")</code> sends.<br>Note: Script bodies are only available if "Script" is not an excluded resource type.' }));
    else if (!P.scan.length) list.append(empty('No listeners or wildcard sends found in captured scripts.'));
    for (const s of P.scan || []) {
      if (!match(s.url, ...s.receivers.map(r => r.snippet), ...s.wildcardSends.map(w => w.snippet))) continue;
      list.append(h('div', { class: 'pm-group mono small', text: s.url }));
      s.receivers.forEach((r, i) => list.append(row('scanReceiver', `S${s.entryId}:${i}`, [sevBadge(r.analysis?.severity || 'info'), h('div', { class: 'pm-t' }, h('div', { text: `listener, line ${r.line}` }), h('div', { class: 'muted small mono', text: r.snippet }))])));
      s.wildcardSends.forEach((w, i) => list.append(row('scanSend', `W${s.entryId}:${i}`, [sevBadge(looksSensitive(w.payload) ? 'medium' : 'low'), h('div', { class: 'pm-t' }, h('div', { text: `postMessage(…, "*"), line ${w.line}` }), h('div', { class: 'muted small mono', text: w.snippet }))])));
    }
  }
  renderDetail();
}

function $$tabs() {
  for (const b of $('#pmTabs').children) b.classList.toggle('active', b.dataset.tab === P.tab);
}

function empty(text) {
  return h('div', { class: 'placeholder', html: text || 'Nothing captured yet. postMessage capture covers tabs tracked <b>after</b> it was enabled; press <b>⟳ Reload tab</b> so listeners registered at page load are recorded.' });
}

function row(kind, key, children) {
  const sel = P.selected && P.selected.kind === kind && P.selected.key === key;
  const r = h('div', { class: 'pm-row' + (sel ? ' sel' : '') }, ...children);
  r.addEventListener('click', () => { P.selected = { kind, key }; queue(); });
  return r;
}

function preview(data) {
  const s = typeof data === 'string' ? data : JSON.stringify(data);
  return (s || '').slice(0, 220);
}

function codeBlock(src, marks) {
  // marks: Map(line -> class)
  const html = highlightHtml(src, 'javascript').split('\n');
  const pre = h('pre', { class: 'code pm-code' });
  pre.innerHTML = html.map((l, i) => `<span class="ln${marks.get(i + 1) ? ' ' + marks.get(i + 1) : ''}"><span class="lno">${i + 1}</span>${l || ' '}</span>`).join('');
  return pre;
}

function analysisBlock(a, display) {
  const box = h('div', { class: 'pm-analysis' });
  box.append(h('div', { class: 'pm-h' }, sevBadge(a.severity), h('b', { text: ' ' + (a.reasons[0] || 'No issues found by the heuristic') })));
  for (const r of a.reasons.slice(1)) box.append(h('div', { class: 'muted', text: '• ' + r }));
  box.append(h('div', { class: 'pm-sub', text: `Origin check: ${a.origin.level}` }));
  for (const d of a.origin.details) box.append(h('div', { class: 'small', text: '• ' + d }));
  box.append(h('div', { class: 'pm-sub', text: `Sinks (${a.sinks.length})${a.param ? ` · event parameter: ${a.param}` : ''}` }));
  if (!a.sinks.length) box.append(h('div', { class: 'small muted', text: 'none found' }));
  for (const s of a.sinks) box.append(h('div', { class: 'small mono' }, h('span', { class: s.tainted ? 's-5' : 'muted', text: `${s.tainted ? '● data → ' : '○ '}${s.label}` }), h('span', { class: 'muted', text: `  line ${s.line}: ${s.snippet}` })));
  for (const l of a.leaks) box.append(h('div', { class: 'small mono s-4', text: `postMessage(…, "*") line ${l.line}: ${l.snippet}` }));
  box.append(h('div', { class: 'pm-sub', text: 'How to fix' }));
  const ul = h('ul', { class: 'pm-fix' });
  for (const f of remediation(a)) ul.append(h('li', { html: f }));
  box.append(ul);
  const marks = new Map();
  for (const s of a.sinks) marks.set(s.line, s.tainted ? 'mk-sink' : 'mk-sink2');
  display.split('\n').forEach((l, i) => { if (/\borigin\b/.test(l) && !marks.has(i + 1)) marks.set(i + 1, 'mk-origin'); });
  return { box, marks };
}

function kv(rows) {
  const t = h('table', { class: 'kv' });
  for (const [k, v] of rows) if (v != null && v !== '') t.append(h('tr', {}, h('td', { text: k }), h('td', { text: String(v) })));
  return t;
}

function renderDetail() {
  const d = $('#pmDetail');
  d.innerHTML = '';
  const s = P.selected;
  if (!s) { d.append(h('div', { class: 'placeholder', text: 'Select a finding, listener or message.' })); return; }

  if (s.kind === 'listener') {
    const l = P.listeners.get(s.key);
    if (!l) return;
    const { display, analysis } = listenerAnalysis(l);
    const { box, marks } = analysisBlock(analysis, display);
    d.append(kv([['Frame', l.frame?.url], ['Frame origin', l.frame?.origin + (l.frame?.top ? ' (top window)' : ' (iframe)')], ['Registered via', `${l.target}.${l.via}`], ['Registered at', l.site], ['Times registered', l.count], ['Tab', l.tabId]]));
    d.append(box);
    if (/jQuery|\.event\.dispatch|triggered/.test(l.src) && l.src.length < 600) d.append(h('div', { class: 'note', text: 'This looks like a framework dispatcher (e.g. jQuery). The real handler is registered through the framework — use "Script scan" to find .on("message") handlers.' }));
    d.append(h('div', { class: 'pm-sub', text: `Handler source${l.srcLength > (l.src || '').length ? ` (truncated, ${l.srcLength} chars)` : ''}` }), codeBlock(display, marks));
    const related = P.messages.filter(m => m.tabId === l.tabId && m.frame?.origin === l.frame?.origin).slice(-20).reverse();
    d.append(h('div', { class: 'pm-sub', text: `Recent messages received by this frame (${related.length})` }));
    for (const m of related) d.append(h('div', { class: 'pm-mini mono small', text: `${new Date(m.time).toLocaleTimeString()}  ${m.origin}  ${preview(m.data)}`, onclick: () => { P.tab = 'messages'; P.selected = { kind: 'message', key: m.id }; queue(); } }));
  } else if (s.kind === 'message') {
    const m = P.messages.find(x => x.id === s.key);
    if (!m) return;
    d.append(kv([['Time', new Date(m.time).toLocaleString()], ['Sender origin (event.origin)', m.origin], ['Sender relation', m.relation], ['Received by', m.frame?.url], ['Receiver origin', m.frame?.origin + (m.frame?.top ? ' (top window)' : ' (iframe)')], ['Data type', m.dataType], ['Transferred ports', m.ports || ''], ['Tab', m.tabId]]));
    if (m.origin === 'null') d.append(h('div', { class: 'note', text: 'Sender origin is "null" (sandboxed iframe, data: or file: document). Listeners must never trust "null".' }));
    if (m.flows.length) {
      d.append(h('div', { class: 'pm-sub', text: 'Reached sinks (runtime)' }));
      for (const f of m.flows) d.append(h('div', { class: 'small mono s-5', text: `${f.sink}  ← "${f.match}"` }));
    }
    const text = typeof m.data === 'string' ? m.data : JSON.stringify(m.data, null, 2);
    const p = prettify(text, detectKind('', text));
    d.append(h('div', { class: 'pm-sub', text: 'Data' }), h('pre', { class: 'code', html: highlightHtml(p.text, p.lang) }));
    const listeners = [...P.listeners.values()].filter(l => l.tabId === m.tabId && l.frame?.origin === m.frame?.origin);
    if (listeners.length) {
      d.append(h('div', { class: 'pm-sub', text: 'Listeners in the receiving frame' }));
      for (const l of listeners) {
        const a = listenerAnalysis(l).analysis;
        const el = h('div', { class: 'pm-mini small' }, sevBadge(a.severity),
          h('span', { class: 'mono', text: ' ' + (l.site || '').split('\n')[0].replace(/^at\s+/, '') }),
          h('span', { class: 'muted', text: ` · origin check: ${a.origin.level}` }));
        el.addEventListener('click', () => { P.tab = 'listeners'; P.selected = { kind: 'listener', key: l.key }; queue(); });
        d.append(el);
      }
    }
    d.append(resendBox(m, text));
  } else if (s.kind === 'flow') {
    const f = P.flows.find(x => 'F' + x.seq === s.key);
    if (!f) return;
    d.append(kv([['Sink', f.sink], ['Message sender origin', f.msgOrigin], ['Frame', f.frame?.url], ['Matched message text', f.match], ['Time', new Date(f.time).toLocaleString()]]));
    d.append(h('div', { class: 'note', text: 'Runtime observation: text taken from a received message was passed to this sink. Check whether the sender origin is validated before this code runs and whether the value is sanitized.' }));
    d.append(h('div', { class: 'pm-sub', text: 'Value written to the sink' }), h('pre', { class: 'code', text: f.value }));
    d.append(h('div', { class: 'pm-sub', text: 'Call stack' }), h('pre', { class: 'code small', text: f.site }));
    d.append(h('div', { class: 'pm-sub', text: 'How to fix' }), h('ul', { class: 'pm-fix' }, ...[SINK_FIX[/href|open|action/.test(f.sink) ? 'redirect' : /fetch|XMLHttp/.test(f.sink) ? 'request' : /Storage|cookie/.test(f.sink) ? 'state' : 'xss'], 'Validate event.origin with an exact allowlist before processing the message.'].map(x => h('li', { text: x }))));
    const m = P.messages.find(x => x.id === f.msgId);
    if (m) d.append(h('button', { class: 'btn', text: 'Show the message', onclick: () => { P.tab = 'messages'; P.selected = { kind: 'message', key: m.id }; queue(); } }));
  } else if (s.kind === 'scanReceiver' || s.kind === 'scanSend') {
    const [, eid, idx] = s.key.match(/^[SW](\d+):(\d+)$/) || [];
    const sc = (P.scan || []).find(x => String(x.entryId) === eid);
    if (!sc) return;
    const item = s.kind === 'scanReceiver' ? sc.receivers[+idx] : sc.wildcardSends[+idx];
    d.append(kv([['Script', sc.url], ['Line', item.line], ['History entry', '#' + sc.entryId]]));
    d.append(h('button', { class: 'btn', text: 'Open in HTTP History', onclick: () => ctx.selectEntry(sc.entryId) }));
    if (s.kind === 'scanSend') {
      d.append(h('div', { class: 'pm-sub', text: 'postMessage with targetOrigin "*"' }), h('pre', { class: 'code', text: item.snippet }));
      d.append(h('div', { class: 'note', text: looksSensitive(item.payload) ? 'The payload looks sensitive (token/session/auth…). Any window that can obtain a reference to the receiver (opener, framing) can read it.' : 'Any window holding a reference to the receiver can read this message.' }));
      d.append(h('div', { class: 'pm-sub', text: 'How to fix' }), h('ul', { class: 'pm-fix' }, h('li', { text: 'Pass the exact receiver origin as targetOrigin, e.g. target.postMessage(data, "https://app.example.com").' }), h('li', { text: 'Do not send secrets via postMessage when an alternative (same-origin storage, server round-trip) exists.' })));
    } else if (item.analysis) {
      const { box, marks } = analysisBlock(item.analysis, item.handler);
      d.append(box, h('div', { class: 'pm-sub', text: 'Extracted handler' }), codeBlock(item.handler, marks));
    } else {
      d.append(h('div', { class: 'note', text: 'Listener registration found, but the handler body could not be extracted statically. Reload the tab with capture on to get the exact runtime source.' }), h('pre', { class: 'code', text: item.snippet }));
    }
  }
}

function resendBox(m, text) {
  const box = h('div', { class: 'pm-resend' });
  const ta = h('textarea', { class: 'ai-approve-edit', spellcheck: 'false', rows: Math.min(14, text.split('\n').length + 1) });
  ta.value = typeof m.data === 'string' ? m.data : text;
  const asString = h('input', { type: 'checkbox' });
  asString.checked = typeof m.data === 'string';
  const out = h('span', { class: 'muted small' });
  box.append(
    h('div', { class: 'pm-sub', text: 'Re-send to this frame (verify a fix)' }),
    h('div', { class: 'muted small', text: 'Dispatches the edited message inside the receiving frame itself, so event.origin will be that frame\'s own origin. Use it to confirm your data validation/sanitization; origin checks are exercised by real cross-origin traffic.' }),
    ta,
    h('div', { class: 'ai-btns' },
      h('label', { class: 'small' }, asString, ' send as string'),
      h('button', {
        class: 'btn primary', text: 'Re-send', onclick: async () => {
          if (!asString.checked) { try { JSON.parse(ta.value); } catch (e) { out.textContent = 'Not valid JSON: ' + e.message; return; } }
          const r = await chrome.runtime.sendMessage({ type: 'pmReplay', tabId: m.tabId, sessionId: m.sessionId, contextId: m.contextId, data: ta.value, asString: asString.checked });
          out.textContent = r.ok ? '✓ ' + r.result : '✗ ' + r.error;
        },
      }),
      h('button', { class: 'btn', text: 'Copy data', onclick: () => copyText(ta.value) }),
      out));
  return box;
}

/** Plain-data summary for the AI assistant. */
export function pmSummaryForAI() {
  return {
    listeners: [...P.listeners.values()].map(l => ({ l, a: listenerAnalysis(l).analysis })),
    messages: P.messages,
    flows: P.flows,
    findings: findings(),
  };
}
