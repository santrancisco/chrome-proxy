// Raw HTTP building/parsing, prettifying and code-export helpers for the UI.
// Uses classic-script globals loaded from vendor/: js_beautify, css_beautify, html_beautify, hljs.

import { getHeader } from './common.js';

export const PRETTY_LIMIT = 3 * 1024 * 1024;     // don't beautify beyond this
export const HIGHLIGHT_LIMIT = 400 * 1024;       // don't syntax-highlight beyond this

export function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

export function httpVersion(protocol) {
  const p = (protocol || '').toLowerCase();
  if (p === 'h2' || p.startsWith('http/2')) return 'HTTP/2';
  if (p === 'h3' || p.startsWith('http/3') || p === 'quic') return 'HTTP/3';
  if (p === 'http/1.0') return 'HTTP/1.0';
  return 'HTTP/1.1';
}

export function cleanHeaders(headers, url) {
  const out = [];
  let host = null;
  for (const [k, v] of headers || []) {
    if (k === ':authority') { host = v; continue; }
    if (k.startsWith(':')) continue;
    if (k.toLowerCase() === 'host') { host = v; continue; }
    out.push([k, v]);
  }
  if (!host && url) { try { host = new URL(url).host; } catch {} }
  if (host) out.unshift(['Host', host]);
  return out;
}

export function buildRawRequest({ method, url, protocol, headers, body }) {
  let path = url;
  try { const u = new URL(url); path = u.pathname + u.search; } catch {}
  const lines = [`${method} ${path} ${httpVersion(protocol)}`];
  for (const [k, v] of cleanHeaders(headers, url)) lines.push(`${k}: ${v}`);
  return lines.join('\n') + '\n\n' + (body || '');
}

export function buildRawResponseHead({ status, statusText, protocol, headers, headersText }) {
  if (headersText && headersText.trim()) return headersText.replace(/\r\n/g, '\n').trimEnd();
  const lines = [`${httpVersion(protocol)} ${status ?? ''} ${statusText || ''}`.trimEnd()];
  for (const [k, v] of headers || []) if (!k.startsWith(':')) lines.push(`${k}: ${v}`);
  return lines.join('\n');
}

/** Parse an edited raw request back into {method, url, headers, body}. */
export function parseRawRequest(raw, scheme = 'https') {
  raw = raw.replace(/\r\n/g, '\n');
  const sep = raw.indexOf('\n\n');
  const head = sep >= 0 ? raw.slice(0, sep) : raw;
  let body = sep >= 0 ? raw.slice(sep + 2) : '';
  const lines = head.split('\n').filter((l, i) => i === 0 || l.trim() !== '');
  while (lines.length && !lines[0].trim()) lines.shift();
  if (!lines.length) throw new Error('Empty request');
  const m = lines[0].trim().match(/^([A-Za-z-]+)\s+(\S+)(?:\s+(\S+))?$/);
  if (!m) throw new Error('Bad request line: ' + lines[0]);
  const [, method, target] = m;
  const headers = [];
  for (const l of lines.slice(1)) {
    const i = l.indexOf(':', l.startsWith(':') ? 1 : 0);
    if (i <= 0) throw new Error('Bad header line: ' + l);
    headers.push([l.slice(0, i).trim(), l.slice(i + 1).trim()]);
  }
  let url;
  if (/^[a-z]+:\/\//i.test(target)) url = target;
  else {
    const host = getHeader(headers, 'host') || getHeader(headers, ':authority');
    if (!host) throw new Error('No Host header and request target is not an absolute URL');
    url = `${scheme}://${host}${target.startsWith('/') ? '' : '/'}${target}`;
  }
  new URL(url); // validate
  return { method: method.toUpperCase(), url, headers, body };
}

const shq = s => "'" + String(s).replace(/'/g, `'\\''`) + "'";

export function toCurl({ method, url, headers, body }) {
  const parts = ['curl -i -s -k' + (method !== 'GET' || body ? ' -X ' + shq(method) : '') + ' ' + shq(url)];
  let compressed = false;
  for (const [k, v] of headers) {
    const lk = k.toLowerCase();
    if (lk.startsWith(':') || lk === 'host' || lk === 'content-length') continue;
    if (lk === 'accept-encoding') compressed = true;
    parts.push('-H ' + shq(`${k}: ${v}`));
  }
  if (body) parts.push('--data-raw ' + shq(body));
  if (compressed) parts.push('--compressed');
  return parts.join(' \\\n  ');
}

export function toFetch({ method, url, headers, body }) {
  const h = {};
  for (const [k, v] of headers) {
    const lk = k.toLowerCase();
    if (lk.startsWith(':') || lk === 'host' || lk === 'content-length') continue;
    h[k] = v;
  }
  const opts = { method, headers: h };
  if (body) opts.body = body;
  opts.credentials = 'include';
  return `await fetch(${JSON.stringify(url)}, ${JSON.stringify(opts, null, 2)});`;
}

export function toPython({ method, url, headers, body }) {
  const h = {};
  for (const [k, v] of headers) {
    const lk = k.toLowerCase();
    if (lk.startsWith(':') || lk === 'host' || lk === 'content-length') continue;
    h[k] = v;
  }
  return `import requests\n\nresp = requests.request(\n    ${JSON.stringify(method)},\n    ${JSON.stringify(url)},\n    headers=${JSON.stringify(h, null, 4).replace(/\n/g, '\n    ')},\n` +
    (body ? `    data=${JSON.stringify(body)},\n` : '') + `)\nprint(resp.status_code)\nprint(resp.text)`;
}

// ------------------------------------------------------------- bodies

export function decodeBody(body, base64) {
  if (!base64) return { text: body || '', binary: false, bytes: null };
  let bin;
  try { bin = atob(body || ''); } catch { return { text: '', binary: true, bytes: new Uint8Array() }; }
  const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    // Treat as text only if it has no control junk.
    if (!/[\x00-\x08\x0E-\x1F]/.test(text.slice(0, 4096))) return { text, binary: false, bytes };
  } catch {}
  return { text: '', binary: true, bytes };
}

export function detectKind(mime, text) {
  const m = (mime || '').toLowerCase();
  const t = (text || '').trimStart();
  if (/json|\+json|javascript-json/.test(m)) return 'json';
  if (/x-www-form-urlencoded/.test(m)) return 'form';
  if (/html/.test(m)) return 'html';
  if (/svg|xml/.test(m)) return 'xml';
  if (/javascript|ecmascript|jscript/.test(m)) return 'js';
  if (/css/.test(m)) return 'css';
  if (/^[{[]/.test(t)) { try { JSON.parse(t); return 'json'; } catch {} }
  if (/^<!doctype html|^<html/i.test(t)) return 'html';
  if (/^<\?xml|^<[a-z]/i.test(t)) return 'xml';
  if (/^\)\]\}'/.test(t)) return 'json'; // XSSI-prefixed JSON
  return 'text';
}

const HLJS_LANG = { json: 'json', html: 'xml', xml: 'xml', js: 'javascript', css: 'css', form: null, text: null };

/** Returns {text, lang} prettified. */
export function prettify(text, kind) {
  if (!text || text.length > PRETTY_LIMIT) return { text, lang: HLJS_LANG[kind] };
  try {
    switch (kind) {
      case 'json': {
        const m = text.match(/^\s*(\)\]\}'[^\n]*\n)?/);
        const prefix = m?.[1] || '';
        return { text: prefix + JSON.stringify(JSON.parse(text.slice(m[0].length)), null, 2), lang: 'json' };
      }
      case 'form':
        return {
          text: text.split('&').map(p => {
            const [k, ...v] = p.split('=');
            return `${safeDecode(k)} = ${safeDecode(v.join('='))}`;
          }).join('\n'), lang: null,
        };
      case 'html':
        return { text: globalThis.html_beautify(text, { indent_size: 2, wrap_line_length: 0, max_preserve_newlines: 1, extra_liners: [] }), lang: 'xml' };
      case 'xml':
        return { text: globalThis.html_beautify(text, { indent_size: 2, wrap_line_length: 0, max_preserve_newlines: 1, unformatted: [], extra_liners: [] }), lang: 'xml' };
      case 'js':
        return { text: globalThis.js_beautify(text, { indent_size: 2 }), lang: 'javascript' };
      case 'css':
        return { text: globalThis.css_beautify(text, { indent_size: 2 }), lang: 'css' };
    }
  } catch {}
  return { text, lang: HLJS_LANG[kind] };
}

function safeDecode(s) {
  try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; }
}

export function highlightHtml(text, lang) {
  if (lang && globalThis.hljs && text.length <= HIGHLIGHT_LIMIT) {
    try { return globalThis.hljs.highlight(text, { language: lang, ignoreIllegals: true }).value; } catch {}
  }
  return escapeHtml(text);
}

/** Highlight HTTP head (request line + headers). */
export function highlightHead(head) {
  return head.split('\n').map((l, i) => {
    if (i === 0) return `<span class="h-line">${escapeHtml(l)}</span>`;
    const c = l.indexOf(':', l.startsWith(':') ? 1 : 0);
    if (c <= 0) return escapeHtml(l);
    return `<span class="h-name">${escapeHtml(l.slice(0, c))}</span>:<span class="h-val">${escapeHtml(l.slice(c + 1))}</span>`;
  }).join('\n');
}

export function hexDump(bytes, limit = 64 * 1024) {
  const n = Math.min(bytes.length, limit);
  const lines = [];
  for (let o = 0; o < n; o += 16) {
    const chunk = bytes.subarray(o, Math.min(o + 16, n));
    const hex = [...chunk].map(b => b.toString(16).padStart(2, '0')).join(' ');
    const asc = [...chunk].map(b => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('');
    lines.push(o.toString(16).padStart(8, '0') + '  ' + hex.padEnd(48) + '  ' + asc);
  }
  if (bytes.length > limit) lines.push(`… ${bytes.length - limit} more bytes`);
  return lines.join('\n');
}

export function formatSize(n) {
  if (n == null || isNaN(n)) return '';
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  return (n / 1024 / 1024).toFixed(2) + ' MB';
}

export function parseCookies(str) {
  return (str || '').split(/;\s*/).filter(Boolean).map(p => {
    const i = p.indexOf('=');
    return i < 0 ? [p, ''] : [p.slice(0, i), p.slice(i + 1)];
  });
}

export function parseQuery(url) {
  try { return [...new URL(url).searchParams.entries()]; } catch { return []; }
}

export function parseBodyParams(body, contentType) {
  const ct = (contentType || '').toLowerCase();
  if (!body) return [];
  if (ct.includes('x-www-form-urlencoded')) return [...new URLSearchParams(body).entries()];
  if (ct.includes('json') || /^\s*[{[]/.test(body)) {
    try {
      const out = [];
      const walk = (v, p) => {
        if (v && typeof v === 'object') {
          const ks = Object.keys(v);
          if (!ks.length) out.push([p || '(root)', Array.isArray(v) ? '[]' : '{}']);
          for (const k of ks) walk(v[k], p ? (Array.isArray(v) ? `${p}[${k}]` : `${p}.${k}`) : k);
        } else out.push([p || '(root)', JSON.stringify(v)]);
      };
      walk(JSON.parse(body), '');
      return out.slice(0, 2000);
    } catch {}
  }
  if (ct.includes('multipart/form-data')) {
    const b = (ct.match(/boundary=([^;]+)/) || [])[1];
    if (b) {
      return body.split('--' + b.replace(/"/g, '')).slice(1, -1).map(part => {
        const [h, ...rest] = part.replace(/^\r?\n/, '').split(/\r?\n\r?\n/);
        const name = (h.match(/name="([^"]*)"/) || [])[1] || '?';
        const file = (h.match(/filename="([^"]*)"/) || [])[1];
        const val = rest.join('\n\n').replace(/\r?\n$/, '');
        return [name + (file != null ? ` (file: ${file})` : ''), val.length > 500 ? val.slice(0, 500) + '…' : val];
      });
    }
  }
  return [];
}

// ------------------------------------------------------------- compression

export function b64ToBytes(b64) {
  try { return Uint8Array.from(atob(b64 || ''), c => c.charCodeAt(0)); } catch { return new Uint8Array(); }
}

const CE_ALG = { gzip: 'gzip', 'x-gzip': 'gzip', deflate: 'deflate', br: 'brotli', zstd: 'zstd' };

/**
 * Detect a compressed body. Checks magic bytes first (works even when Content-Type says text/plain and
 * there is no Content-Encoding), then falls back to the Content-Encoding header (needed for brotli,
 * which has no magic number). Returns {alg, how} or null.
 */
export function detectCompression(bytes, contentEncoding) {
  if (bytes && bytes.length >= 2) {
    const [a, b, c, d] = bytes;
    if (a === 0x1f && b === 0x8b) return { alg: 'gzip', how: 'magic bytes 1f 8b' };
    if (a === 0x28 && b === 0xb5 && c === 0x2f && d === 0xfd) return { alg: 'zstd', how: 'magic bytes 28 b5 2f fd' };
    if ((a & 0x0f) === 8 && (a >> 4) <= 7 && ((a << 8) | b) % 31 === 0) return { alg: 'deflate', how: `zlib header ${a.toString(16)} ${b.toString(16).padStart(2, '0')}` };
  }
  const ce = (contentEncoding || '').toLowerCase().split(',').map(x => x.trim()).filter(Boolean).pop();
  if (ce && CE_ALG[ce]) return { alg: CE_ALG[ce], how: `Content-Encoding: ${ce}` };
  return null;
}

async function inflate(bytes, format) {
  const ds = new DecompressionStream(format);
  const out = await new Response(new Blob([bytes]).stream().pipeThrough(ds)).arrayBuffer();
  return new Uint8Array(out);
}

/** Decompress with the browser's DecompressionStream. Throws with a readable message on failure. */
export async function decompressBytes(bytes, alg) {
  const tries = alg === 'deflate' ? ['deflate', 'deflate-raw'] : [alg];
  let lastErr;
  for (const f of tries) {
    try { return { bytes: await inflate(bytes, f), format: f }; }
    catch (err) { lastErr = err; }
  }
  if (lastErr instanceof TypeError && /format|unsupported|invalid/i.test(lastErr.message)) {
    throw new Error(`This Chrome version can't decode "${alg}" with DecompressionStream (${lastErr.message}).`);
  }
  throw new Error(`Not valid ${alg} data: ${lastErr?.message || lastErr}`);
}
