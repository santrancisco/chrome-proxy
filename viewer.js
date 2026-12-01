// Request/response viewer pane with Raw / Pretty / Headers / Params / Preview / Hex / Messages views,
// per-pane find (with highlighting) and copy.

import { h, copyText, lsGet, lsSet } from './dom.js';
import {
  escapeHtml, buildRawRequest, buildRawResponseHead, highlightHead, highlightHtml, prettify, detectKind,
  decodeBody, hexDump, formatSize, parseCookies, parseQuery, parseBodyParams, cleanHeaders,
  b64ToBytes, detectCompression, decompressBytes,
} from './formatters.js';
import { getHeader } from './common.js';
import { renderWs } from './wsview.js';

const MAX_MARKS = 3000;

export class Viewer {
  constructor(container, { title, storeKey }) {
    this.container = container;
    this.storeKey = storeKey;
    this.view = lsGet('view:' + storeKey, null);
    this.wrap = lsGet('wrap:' + storeKey, false);
    this.findTerm = '';
    this.marks = [];
    this.cur = -1;
    container.innerHTML = '';
    this.titleEl = h('span', { class: 'pane-title', text: title });
    this.tabsEl = h('div', { class: 'vtabs' });
    this.metaEl = h('span', { class: 'meta' });
    this.findInput = h('input', { placeholder: 'find…', spellcheck: 'false' });
    this.findCount = h('span');
    const find = h('div', { class: 'find' }, this.findInput, this.findCount,
      h('button', { title: 'Previous (Shift+Enter)', text: '↑', onclick: () => this.step(-1) }),
      h('button', { title: 'Next (Enter)', text: '↓', onclick: () => this.step(1) }));
    this.findInput.addEventListener('input', () => { this.findTerm = this.findInput.value; this.applyFind(); });
    this.findInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); this.step(e.shiftKey ? -1 : 1); } });
    const wrapBtn = h('button', { class: 'mini', title: 'Toggle line wrap', text: '↩' });
    wrapBtn.addEventListener('click', () => { this.wrap = !this.wrap; lsSet('wrap:' + storeKey, this.wrap); this.body.classList.toggle('wrap', this.wrap); });
    const copyBtn = h('button', { class: 'mini', title: 'Copy current view text', text: '⧉' });
    copyBtn.addEventListener('click', () => copyText(this.currentText()));
    this.head = h('div', { class: 'pane-head' }, this.titleEl, this.tabsEl, h('div', { class: 'spacer' }), this.metaEl, find, wrapBtn, copyBtn);
    this.body = h('div', { class: 'pane-body' + (this.wrap ? ' wrap' : '') });
    container.append(this.head, this.body);
    this.views = [];
  }

  setPlaceholder(text) {
    this.views = [];
    this.tabsEl.innerHTML = '';
    this.metaEl.innerHTML = '';
    this.body.innerHTML = '';
    this.body.append(h('div', { class: 'placeholder', text }));
  }

  /** views: [{id, label, render(el) -> textForCopy}] */
  set({ views, meta, note, keepScroll = false }) {
    const scroll = keepScroll ? [this.body.scrollTop, this.body.scrollLeft] : null;
    this.views = views;
    this.note = note;
    this.metaEl.innerHTML = meta || '';
    this.metaEl.title = this.metaEl.textContent;
    this.tabsEl.innerHTML = '';
    if (!views.find(v => v.id === this.view)) this.view = views[0]?.id;
    for (const v of views) {
      const b = h('button', { text: v.label, class: v.id === this.view ? 'active' : '' });
      b.addEventListener('click', () => { this.view = v.id; lsSet('view:' + this.storeKey, v.id); this.render(); });
      this.tabsEl.append(b);
    }
    this.render();
    if (scroll) [this.body.scrollTop, this.body.scrollLeft] = scroll;
  }

  render() {
    [...this.tabsEl.children].forEach((b, i) => b.classList.toggle('active', this.views[i]?.id === this.view));
    this.body.innerHTML = '';
    if (this.note) this.body.append(h('div', { class: 'note', html: this.note }));
    const v = this.views.find(x => x.id === this.view);
    if (!v) return;
    const el = h('div');
    this.body.append(el);
    const r = v.render(el);
    const token = this._renderToken = {};
    if (r && typeof r.then === 'function') {
      // Async views (e.g. decompression): re-apply find once the content is in.
      this._text = '';
      r.then(t => { if (this._renderToken !== token) return; this._text = t || el.textContent; this.applyFind(false); });
    } else {
      this._text = r || el.textContent;
      this.applyFind(false);
    }
  }

  currentText() { return this._text || this.body.textContent; }

  setFind(term) {
    if (term === this.findTerm) return;
    this.findTerm = term || '';
    this.findInput.value = this.findTerm;
    this.applyFind();
  }

  applyFind(scroll = true) {
    for (const m of this.marks) {
      if (!m.parentNode) continue;
      m.replaceWith(document.createTextNode(m.textContent));
    }
    this.marks = [];
    this.cur = -1;
    this.body.normalize();
    const term = this.findTerm;
    if (!term) { this.findCount.textContent = ''; return; }
    const needle = term.toLowerCase();
    const walker = document.createTreeWalker(this.body, NodeFilter.SHOW_TEXT);
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    outer: for (const node of nodes) {
      const text = node.nodeValue;
      const lower = text.toLowerCase();
      let i = lower.indexOf(needle);
      if (i < 0) continue;
      const frag = document.createDocumentFragment();
      let last = 0;
      while (i >= 0) {
        frag.append(text.slice(last, i));
        const mk = document.createElement('mark');
        mk.textContent = text.slice(i, i + term.length);
        frag.append(mk);
        this.marks.push(mk);
        last = i + term.length;
        if (this.marks.length >= MAX_MARKS) { frag.append(text.slice(last)); node.replaceWith(frag); break outer; }
        i = lower.indexOf(needle, last);
      }
      frag.append(text.slice(last));
      node.replaceWith(frag);
    }
    this.findCount.textContent = this.marks.length ? `${this.marks.length >= MAX_MARKS ? MAX_MARKS + '+' : this.marks.length}` : '0';
    if (this.marks.length && scroll) this.step(1);
  }

  step(dir) {
    if (!this.marks.length) return;
    this.marks[this.cur]?.classList.remove('cur');
    this.cur = (this.cur + dir + this.marks.length) % this.marks.length;
    const m = this.marks[this.cur];
    m.classList.add('cur');
    m.scrollIntoView({ block: 'center', inline: 'nearest' });
    this.findCount.textContent = `${this.cur + 1}/${this.marks.length}`;
  }
}

// ------------------------------------------------------------- view builders

function pre(el, html) {
  const p = h('pre', { class: 'code', html });
  el.append(p);
  return p;
}

function kvTable(el, sections) {
  const t = h('table', { class: 'kv' });
  for (const [title, rows] of sections) {
    if (title) t.append(h('tr', { class: 'section' }, h('td', { colspan: 2, text: title })));
    if (!rows.length) t.append(h('tr', {}, h('td', { colspan: 2, class: 'muted', text: '(none)' })));
    for (const [k, v] of rows) t.append(h('tr', {}, h('td', { text: k }), h('td', { text: v })));
  }
  el.append(t);
  return sections.map(([title, rows]) => (title ? `# ${title}\n` : '') + rows.map(([k, v]) => `${k}: ${v}`).join('\n')).join('\n\n');
}

function bodyHtml(text, kind, pretty) {
  if (!pretty) return escapeHtml(text);
  const p = prettify(text, kind);
  return highlightHtml(p.text, p.lang);
}

/** Decompressed view shared by request and response panes. */
function decompressedView(bytes, comp, label) {
  return {
    id: 'decomp', label: 'Decompressed', render: async (el) => {
      el.append(h('div', { class: 'placeholder', text: `Decompressing ${comp.alg}…` }));
      try {
        const { bytes: out, format } = await decompressBytes(bytes, comp.alg);
        el.innerHTML = '';
        let text = null;
        try { text = new TextDecoder('utf-8', { fatal: true }).decode(out); } catch {}
        const info = `${label}: ${format} (detected by ${comp.how}) · ${formatSize(bytes.length)} → ${formatSize(out.length)}` +
          (text == null ? ' · result is binary' : '');
        el.append(h('div', { class: 'note ok', text: info }));
        if (text == null) { const t = hexDump(out); pre(el, escapeHtml(t)); return t; }
        const kind = detectKind('', text);
        const p = prettify(text, kind);
        pre(el, highlightHtml(p.text, p.lang));
        return p.text;
      } catch (err) {
        el.innerHTML = '';
        el.append(h('div', { class: 'placeholder', text: err.message }));
        return err.message;
      }
    },
  };
}

/** model: {method, url, protocol, headers, body, bodyB64, bodySize, bodyTruncated} */
export function requestViews(m) {
  const ct = getHeader(m.headers, 'content-type') || '';
  const bytes = m.bodyB64 ? b64ToBytes(m.bodyB64) : null;
  // Magic-byte sniffing only on real binary bytes; text bodies never carry a compressed payload.
  const comp = bytes ? detectCompression(bytes, getHeader(m.headers, 'content-encoding')) : null;
  const binNote = bytes ? `[binary body, ${formatSize(m.bodySize || bytes.length)}${comp ? ` — ${comp.alg} compressed, see Decompressed` : ' — see Hex'}${m.bodyTruncated ? ', truncated at capture limit' : ''}]` : '';
  const shownBody = bytes ? binNote : m.body;
  const raw = buildRawRequest({ ...m, body: shownBody });
  const kind = detectKind(ct, m.body);
  const views = [
    {
      id: 'raw', label: 'Raw', render: el => {
        const i = raw.indexOf('\n\n');
        const body = raw.slice(i + 2);
        pre(el, highlightHead(raw.slice(0, i)) + '\n\n' + (bytes ? `<span class="muted">${escapeHtml(body)}</span>` : escapeHtml(body)));
        return raw;
      },
    },
    {
      id: 'pretty', label: 'Pretty', render: el => {
        const i = raw.indexOf('\n\n');
        const head = raw.slice(0, i);
        const body = !m.body ? '' : bytes ? `<span class="muted">${escapeHtml(binNote)}</span>` : bodyHtml(m.body, kind, true);
        pre(el, highlightHead(head) + (m.body || bytes ? '\n<span class="sep"></span>' + body : ''));
        return head + '\n\n' + (bytes ? binNote : m.body ? prettify(m.body, kind).text : '');
      },
    },
  ];
  if (comp) views.push(decompressedView(bytes, comp, 'Request body'));
  views.push(
    {
      id: 'headers', label: 'Headers', render: el => kvTable(el, [['Request headers', cleanHeaders(m.headers, m.url)]]),
    },
    {
      id: 'params', label: 'Params', render: el => kvTable(el, [
        ['Query string', parseQuery(m.url)],
        ['Body' + (ct ? ` (${ct.split(';')[0]})` : ''), bytes ? [] : parseBodyParams(m.body, ct)],
        ['Cookies', parseCookies(getHeader(m.headers, 'cookie'))],
      ]),
    },
  );
  if (bytes) views.push({ id: 'hex', label: 'Hex', render: el => { const t = hexDump(bytes); pre(el, escapeHtml(t)); return t; } });
  return views;
}

/**
 * model: {status, statusText, protocol, headers, headersText, body, base64, mimeType, url, bodyNote, wsFrames, wsOptions}
 * body === undefined means "not loaded / not available"; bodyNote explains why.
 */
export function responseViews(m) {
  const head = buildRawResponseHead(m);
  const hasBody = m.body != null;
  const dec = hasBody ? decodeBody(m.body, m.base64) : { text: '', binary: false, bytes: null };
  const ct = m.mimeType || getHeader(m.headers, 'content-type') || '';
  const kind = detectKind(ct, dec.text);
  const bodyNote = !hasBody ? (m.bodyNote || '') : dec.binary ? `[binary body, ${formatSize(dec.bytes.length)} — see Hex / Preview]` : '';
  const views = [];

  if (m.wsFrames) views.push({ id: 'ws', label: `Messages (${m.wsFrames.length})`, render: el => renderWs(el, m.wsFrames, m.wsOptions || {}) });

  views.push({
    id: 'raw', label: 'Raw', render: el => {
      pre(el, highlightHead(head) + '\n\n' + (bodyNote ? `<span class="muted">${escapeHtml(bodyNote)}</span>` : escapeHtml(dec.text)));
      return head + '\n\n' + (bodyNote || dec.text);
    },
  });
  views.push({
    id: 'pretty', label: 'Pretty', render: el => {
      if (bodyNote || !dec.text) { el.append(h('div', { class: 'placeholder', text: bodyNote || '(empty body)' })); return ''; }
      const p = prettify(dec.text, kind);
      pre(el, highlightHtml(p.text, p.lang));
      return p.text;
    },
  });
  const isImg = /^image\//.test(ct);
  const isHtml = kind === 'html' || /svg/.test(ct);
  if (hasBody && (isImg || isHtml)) {
    views.push({
      id: 'preview', label: 'Preview', render: el => {
        if (isImg && !/svg/.test(ct)) {
          const src = `data:${ct.split(';')[0]};base64,${m.base64 ? m.body : btoa(unescape(encodeURIComponent(m.body)))}`;
          el.append(h('div', { class: 'imgprev' }, h('img', { src })));
        } else {
          // Sandboxed (no scripts) and no network: remote images/CSS/fonts would leak that the response was viewed (tracking pixels).
          const html = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data: blob:; style-src 'unsafe-inline' data:; font-src data:">` +
            (m.url ? `<base href="${escapeHtml(m.url)}">` : '') + dec.text;
          el.style.height = '100%';
          el.append(h('iframe', { class: 'preview', sandbox: '', srcdoc: html, referrerpolicy: 'no-referrer' }));
        }
        return '';
      },
    });
  }
  views.push({
    id: 'headers', label: 'Headers', render: el => {
      const hs = (m.headers || []).filter(([k]) => !k.startsWith(':'));
      const cookies = hs.filter(([k]) => k.toLowerCase() === 'set-cookie').map(([, v]) => {
        const [nv, ...attrs] = v.split(/;\s*/);
        const i = nv.indexOf('=');
        return [nv.slice(0, i), nv.slice(i + 1) + (attrs.length ? '   ⟨' + attrs.join('; ') + '⟩' : '')];
      });
      return kvTable(el, [['Response headers', hs], ...(cookies.length ? [['Set-Cookie', cookies]] : [])]);
    },
  });
  const respComp = hasBody && dec.binary && dec.bytes ? detectCompression(dec.bytes, null) : null;
  if (respComp) views.splice(views.findIndex(v => v.id === 'pretty') + 1, 0, decompressedView(dec.bytes, respComp, 'Response body'));
  if (hasBody && dec.bytes) {
    views.push({ id: 'hex', label: 'Hex', render: el => { const t = hexDump(dec.bytes); pre(el, escapeHtml(t)); return t; } });
  }
  return views;
}
