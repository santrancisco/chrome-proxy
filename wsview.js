// WebSocket frame log (used by HTTP History "Messages" and the WS Repeater) with an optional composer.
// Renders incrementally: the returned controller's update(frames) appends new rows and refreshes re-tagged ones,
// so typing in the composer survives live traffic.

import { h, toast, copyText } from './dom.js';
import { highlightHtml, prettify, detectKind, formatSize, b64ToBytes, hexDump } from './formatters.js';

const TAG_LABEL = {
  injected: 'sent by you', simulated: 'simulated', edited: 'edited', rule: 'match & replace', dropped: 'dropped',
  repeater: 'repeater',
};
const drafts = new Map(); // key -> {dir, kind, text}

const frameKey = (f) => f.n ?? `${f.t}:${f.dir}:${f.len}:${(f.data || '').length}`;
const isBin = (f) => f.opcode === 2;

function textOf(f) {
  if (!isBin(f)) return f.data || '';
  try {
    const bytes = b64ToBytes(f.data || '');
    const t = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return /[\x00-\x08\x0e-\x1f]/.test(t) ? null : t;
  } catch { return null; }
}

/**
 * opts: {
 *   key,                       draft key (entry id / repeater tab id)
 *   composer: {
 *     send(dir, kind, data) -> Promise<{ok, error, result}>,
 *     allowSimulate: bool,      offer "↓ Simulate from server" (page sockets only)
 *     status() -> Promise<string|{text, ok}>   optional
 *     hint: string,
 *   } | null
 *   onRegister(ctrl)
 *   toolbarExtra: [Node]
 * }
 */
export function renderWs(el, frames, opts = {}) {
  const wrap = h('div', { class: 'ws-split' });
  const rows = new Map();   // key -> {row, tag}
  let sel = null, selKey = null;
  let filter = '';
  let dirFilter = 'all';
  const list = h('div', { class: 'ws-frames' });
  const detail = h('div', { class: 'ws-detail' }, h('div', { class: 'placeholder', text: 'Select a frame.' }));
  const countEl = h('span', { class: 'muted small' });
  const filt = h('input', { class: 'ws-filter', placeholder: 'filter frames…', spellcheck: 'false' });
  const dirSel = h('select', { title: 'Direction' },
    h('option', { value: 'all', text: '↑↓ all' }), h('option', { value: 'out', text: '↑ sent' }), h('option', { value: 'in', text: '↓ received' }));
  let current = frames;

  const visible = (f) => (dirFilter === 'all' || f.dir === dirFilter) &&
    (!filter || (f.data || '').toLowerCase().includes(filter) || (f.tag || '').includes(filter));

  function rowFor(f) {
    const bin = isBin(f);
    const preview = bin ? (textOf(f) ?? '[binary] ' + (f.data || '').slice(0, 120)) : (f.data || '');
    const row = h('div', { class: 'ws-frame' + (f.tag ? ' tagged t-' + f.tag : ''), title: f.note || '' },
      h('span', { class: f.dir === 'out' ? 'd-out' : 'd-in', text: f.dir === 'out' ? '↑' : '↓' }),
      h('span', { class: 'tm', text: new Date(f.t).toLocaleTimeString() }),
      h('span', { class: 'ln', text: formatSize(bin ? Math.floor((f.data || '').length * 3 / 4) : f.len ?? (f.data || '').length) + (bin ? ' bin' : '') }),
      h('span', { class: 'data' }, f.tag ? h('span', { class: 'ws-tag t-' + f.tag, text: TAG_LABEL[f.tag] || f.tag }) : null, preview.slice(0, 300)));
    row.addEventListener('click', () => select(f, row));
    row.addEventListener('dblclick', () => composer && loadIntoComposer(f));
    return row;
  }

  function select(f, row) {
    sel?.classList.remove('sel');
    sel = row; selKey = frameKey(f);
    row.classList.add('sel');
    detail.innerHTML = '';
    const text = textOf(f);
    const acts = h('div', { class: 'ws-acts' },
      f.tag ? h('span', { class: 'ws-tag t-' + f.tag, text: TAG_LABEL[f.tag] || f.tag }) : null,
      h('span', { class: 'muted small', text: `${f.dir === 'out' ? 'Sent' : 'Received'} ${new Date(f.t).toLocaleString()} · ${isBin(f) ? 'binary' : 'text'}` }),
      h('div', { class: 'spacer' }),
      composer ? h('button', { class: 'mini', text: '✎ Edit in composer', title: 'Double-click a frame does the same', onclick: () => loadIntoComposer(f) }) : null,
      composer ? h('button', { class: 'mini', text: '↑ Resend', title: 'Send this frame to the server again, unchanged', onclick: () => doSend('out', isBin(f) ? 'b64' : 'text', f.data) }) : null,
      composer?.allowSimulate ? h('button', { class: 'mini', text: '↓ Simulate', title: 'Deliver this frame to the page as if the server sent it', onclick: () => doSend('in', isBin(f) ? 'b64' : 'text', f.data) }) : null,
      h('button', { class: 'mini', text: '⧉ Copy', onclick: () => copyText(f.data || '') }));
    detail.append(acts);
    if (f.note) detail.append(h('div', { class: 'ws-note', text: f.note }));
    const show = (label, data, bin) => {
      if (label) detail.append(h('div', { class: 'pm-sub', text: label }));
      const t = bin ? (() => { try { const b = b64ToBytes(data); const s = new TextDecoder('utf-8', { fatal: true }).decode(b); return s; } catch { return null; } })() : data;
      if (t == null) { detail.append(h('pre', { class: 'code', text: hexDump(b64ToBytes(data || '')) })); return; }
      const p = prettify(t, detectKind('', t));
      detail.append(h('pre', { class: 'code', html: highlightHtml(p.text, p.lang) }));
    };
    show('', isBin(f) ? f.data : (text ?? ''), isBin(f));
    if (f.delivered != null) show('What the page received', f.delivered, isBin(f));
  }

  function rebuild() {
    list.innerHTML = '';
    rows.clear();
    sel = null;
    let shown = 0;
    for (const f of current) {
      if (!visible(f)) continue;
      const row = rowFor(f);
      rows.set(frameKey(f), { row, tag: f.tag });
      list.append(row);
      shown++;
      if (frameKey(f) === selKey) { row.classList.add('sel'); sel = row; }
    }
    if (!current.length) list.append(h('div', { class: 'placeholder', text: 'No frames yet.' }));
    countEl.textContent = shown === current.length ? `${current.length} frames` : `${shown} / ${current.length} frames`;
  }

  function update(frames2) {
    current = frames2;
    const atBottom = list.scrollTop + list.clientHeight >= list.scrollHeight - 4;
    const keys = new Set();
    let appended = false;
    if (!rows.size && list.firstChild?.classList?.contains('placeholder')) list.innerHTML = '';
    for (const f of frames2) {
      const k = frameKey(f);
      keys.add(k);
      const r = rows.get(k);
      if (!r) {
        if (!visible(f)) continue;
        const row = rowFor(f);
        rows.set(k, { row, tag: f.tag });
        list.append(row);
        appended = true;
      } else if (r.tag !== f.tag) {
        const row = rowFor(f);
        r.row.replaceWith(row);
        if (sel === r.row) { sel = row; row.classList.add('sel'); select(f, row); }
        r.row = row; r.tag = f.tag;
      }
    }
    for (const [k, r] of rows) if (!keys.has(k)) { r.row.remove(); rows.delete(k); }
    if (appended && atBottom) list.scrollTop = list.scrollHeight;
    const shown = rows.size;
    countEl.textContent = shown === frames2.length ? `${frames2.length} frames` : `${shown} / ${frames2.length} frames`;
  }

  filt.addEventListener('input', () => { filter = filt.value.toLowerCase(); rebuild(); });
  dirSel.addEventListener('change', () => { dirFilter = dirSel.value; rebuild(); });

  // ---- composer
  const composer = opts.composer || null;
  let comp = null;
  function loadIntoComposer(f) {
    if (!comp) return;
    const bin = isBin(f);
    const t = bin ? textOf(f) : f.data;
    comp.kind.value = bin && t == null ? 'b64' : 'text';
    comp.ta.value = bin && t == null ? f.data : (t ?? '');
    if (f.dir === 'in' && composer.allowSimulate) comp.dir.value = 'in';
    else comp.dir.value = 'out';
    saveDraft();
    comp.ta.focus();
  }
  function saveDraft() {
    if (comp && opts.key != null) drafts.set(opts.key, { dir: comp.dir.value, kind: comp.kind.value, text: comp.ta.value });
  }
  async function doSend(dir, kind, data) {
    if (!composer) return;
    comp && (comp.btn.disabled = true);
    try {
      const r = await composer.send(dir, kind, data);
      if (!r || !r.ok) { setStatus(r?.error || 'failed', false); toast(r?.error || 'Send failed', 3500); }
      else setStatus((dir === 'in' ? 'Delivered to the page' : 'Sent') + ' · ' + new Date().toLocaleTimeString(), true);
    } catch (err) { setStatus(String(err.message || err), false); }
    finally { comp && (comp.btn.disabled = false); }
  }
  function setStatus(text, ok) {
    if (!comp) return;
    comp.status.textContent = text;
    comp.status.className = 'small ' + (ok === false ? 'err' : ok ? 'ok' : 'muted');
    comp.status.title = text;
  }
  if (composer) {
    const d = drafts.get(opts.key) || { dir: 'out', kind: 'text', text: '' };
    const dir = h('select', { title: 'Direction' },
      h('option', { value: 'out', text: '↑ Send to server' }),
      composer.allowSimulate ? h('option', { value: 'in', text: '↓ Simulate from server (to page)' }) : null);
    const kind = h('select', { title: 'Payload encoding' }, h('option', { value: 'text', text: 'Text' }), h('option', { value: 'b64', text: 'Binary (base64)' }));
    const ta = h('textarea', { class: 'ws-compose', spellcheck: 'false', placeholder: composer.placeholder || 'Frame payload — e.g. {"type":"subscribe","channel":"…"}   (Ctrl/⌘ + Enter to send)' });
    const status = h('span', { class: 'small muted' });
    const btn = h('button', { class: 'btn primary', text: 'Send ▶' });
    const prettyBtn = h('button', { class: 'mini', text: '{ }', title: 'Pretty-print / minify JSON', onclick: () => {
      try { const v = JSON.parse(ta.value); ta.value = /\n/.test(ta.value) ? JSON.stringify(v) : JSON.stringify(v, null, 2); saveDraft(); } catch { toast('Not JSON'); }
    } });
    dir.value = composer.allowSimulate ? d.dir : 'out'; kind.value = d.kind; ta.value = d.text;
    comp = { dir, kind, ta, status, btn };
    for (const x of [dir, kind]) x.addEventListener('change', saveDraft);
    ta.addEventListener('input', saveDraft);
    const go = () => {
      let v = ta.value;
      if (kind.value === 'b64') { v = v.replace(/\s+/g, ''); try { atob(v); } catch { toast('Invalid base64'); return; } }
      doSend(dir.value, kind.value, v);
    };
    ta.addEventListener('keydown', (e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); go(); } });
    btn.addEventListener('click', go);
    const compEl = h('div', { class: 'ws-composer' },
      h('div', { class: 'ws-comp-bar' }, dir, kind, prettyBtn, status, h('div', { class: 'spacer' }), btn),
      ta,
      composer.hint ? h('div', { class: 'muted small', html: composer.hint }) : null);
    wrap.append(h('div', { class: 'ws-bar' }, filt, dirSel, countEl, h('div', { class: 'spacer' }), ...(opts.toolbarExtra || [])), list, detail, compEl);
    if (composer.status) {
      setStatus('checking socket…');
      composer.status().then(s => { if (typeof s === 'string') setStatus(s); else if (s) setStatus(s.text, s.ok); }).catch(() => {});
    }
  } else {
    wrap.append(h('div', { class: 'ws-bar' }, filt, dirSel, countEl, h('div', { class: 'spacer' }), ...(opts.toolbarExtra || [])), list, detail);
  }

  rebuild();
  el.style.height = '100%';
  el.append(wrap);
  requestAnimationFrame(() => { list.scrollTop = list.scrollHeight; });
  const ctrl = {
    update, setStatus, el: wrap,
    /** Put a payload into the composer. */
    load(kind, data, dir = 'out') {
      if (!comp) return;
      comp.kind.value = kind === 'b64' ? 'b64' : 'text'; comp.ta.value = data ?? '';
      comp.dir.value = dir === 'in' && composer.allowSimulate ? 'in' : 'out';
      saveDraft(); comp.ta.focus();
    },
    draft: () => (comp ? { kind: comp.kind.value, data: comp.ta.value } : null),
  };
  opts.onRegister?.(ctrl);
  return current.map(f => `${f.dir === 'out' ? '>>' : '<<'} ${f.tag ? '[' + (TAG_LABEL[f.tag] || f.tag) + '] ' : ''}${f.data}`).join('\n');
}

