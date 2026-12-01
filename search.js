// Query language for the history search box (also used by the AI tools).
//
//   free text            matches method/url/status/headers/request body (and response bodies if enabled)
//   "exact phrase"       quoted
//   -term                negate any token
//   host:api.*.com       method:POST,PUT   status:4xx | 404 | >=400 | failed | pending
//   type:xhr,fetch       mime:json         url:/api/     path:login    header:authorization
//   req:token            resp:set-cookie   tab:123       id:10-20      size:>10k    dur:>500

import { decodeBody } from './formatters.js';
import { scanBodies } from './db.js';

const hayCache = new WeakMap();

function headerLines(arr) {
  return (arr || []).map(([k, v]) => k + ': ' + v).join('\n');
}

export function reqText(e) {
  return headerLines(e.rawRequestHeaders || e.requestHeaders) + '\n' + (e.postData || '');
}
export function respText(e) {
  return (e.responseHeadersText || headerLines(e.rawResponseHeaders || e.responseHeaders));
}

export function haystack(e) {
  let s = hayCache.get(e);
  if (s == null) {
    s = `${e.method} ${e.url} ${e.status ?? ''} ${e.statusText || ''} ${e.mimeType || ''} ${e.type} ${e.error || ''}\n` +
      reqText(e) + '\n' + respText(e);
    if (e.wsFrames) s += '\n' + e.wsFrames.map(f => f.data).join('\n');
    hayCache.set(e, s);
  }
  return s;
}

export function tokenize(q) {
  const out = [];
  const re = /(-?)(?:([a-z]+):)?("([^"]*)"|\S+)/gi;
  let m;
  while ((m = re.exec(q))) {
    const neg = m[1] === '-';
    let key = (m[2] || '').toLowerCase();
    let val = m[4] != null ? m[4] : m[3];
    if (m[4] == null && /^".*"$/.test(val)) val = val.slice(1, -1);
    if (key && !KEYS.has(key)) { val = key + ':' + val; key = ''; }
    if (!val && !key) continue;
    out.push({ neg, key, val });
  }
  return out;
}

const KEYS = new Set(['host', 'method', 'status', 'type', 'mime', 'url', 'path', 'header', 'req', 'resp', 'tab', 'id', 'size', 'dur', 'time']);

function numCmp(spec, n) {
  const m = String(spec).trim().match(/^(>=|<=|>|<|=)?\s*([\d.]+)\s*([kmg]?b?)?$/i);
  if (!m) {
    const r = String(spec).match(/^([\d.]+)-([\d.]+)$/);
    if (r) return n >= +r[1] && n <= +r[2];
    return false;
  }
  let v = parseFloat(m[2]);
  const u = (m[3] || '').toLowerCase()[0];
  if (u === 'k') v *= 1024; else if (u === 'm') v *= 1024 * 1024; else if (u === 'g') v *= 1024 ** 3;
  if (n == null) return false;
  switch (m[1]) {
    case '>': return n > v; case '<': return n < v; case '>=': return n >= v; case '<=': return n <= v;
    default: return n === v;
  }
}

function wild(val, s, cs) {
  if (!val.includes('*')) return cs ? s.includes(val) : s.toLowerCase().includes(val.toLowerCase());
  const re = new RegExp(val.split('*').map(x => x.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*'), cs ? '' : 'i');
  return re.test(s);
}

function statusMatch(spec, e) {
  spec = spec.toLowerCase();
  if (spec === 'failed' || spec === 'error') return e.state === 'failed';
  if (spec === 'pending') return e.state === 'pending';
  if (e.status == null) return false;
  return spec.split(',').some(p => {
    if (/^\dxx$/.test(p)) return Math.floor(e.status / 100) === +p[0];
    if (/^\d$/.test(p)) return Math.floor(e.status / 100) === +p;
    return numCmp(p, e.status);
  });
}

function fieldMatch(key, val, e, cs) {
  const list = val.split(',').filter(Boolean);
  switch (key) {
    case 'host': return list.some(v => wild(v, e.host, false));
    case 'method': return list.some(v => e.method.toLowerCase() === v.toLowerCase());
    case 'status': return statusMatch(val, e);
    case 'type': return list.some(v => e.type.toLowerCase().includes(v.toLowerCase()));
    case 'mime': return list.some(v => (e.mimeType || '').toLowerCase().includes(v.toLowerCase()));
    case 'url': return wild(val, e.url, cs);
    case 'path': return wild(val, e.path, cs);
    case 'header': return wild(val, headerLines(e.rawRequestHeaders || e.requestHeaders) + '\n' + respText(e), cs);
    case 'req': return wild(val, reqText(e), cs);
    case 'resp': return wild(val, respText(e), cs);
    case 'tab': return list.some(v => String(e.tabId) === v || String(e.rootTabId) === v);
    case 'id': return numCmp(val, e.id) || (/^\d+-\d+$/.test(val) && numCmp(val, e.id));
    case 'size': return numCmp(val, e.size);
    case 'dur': case 'time': return numCmp(val, e.duration);
  }
  return true;
}

/**
 * Build a predicate. bodyIndex: optional Map<term, Set<id>> (or Set<id> in regex mode) from scanBodyIndex().
 * Returns {pred, error, freeTerms, regex}
 */
export function compileQuery(q, { caseSensitive = false, regex = false } = {}, bodyIndex = null) {
  q = (q || '').trim();
  if (!q) return { pred: () => true, freeTerms: [], regex: null };
  if (regex) {
    let re;
    try { re = new RegExp(q, caseSensitive ? '' : 'i'); }
    catch (err) { return { pred: () => true, error: err.message, freeTerms: [], regex: null }; }
    return { pred: e => re.test(haystack(e)) || !!bodyIndex?.has?.(e.id), freeTerms: [], regex: re };
  }
  const toks = tokenize(q);
  const freeTerms = toks.filter(t => !t.key && !t.neg).map(t => t.val);
  const pred = (e) => {
    for (const t of toks) {
      let ok;
      if (t.key) ok = fieldMatch(t.key, t.val, e, caseSensitive);
      else {
        const hay = haystack(e);
        ok = caseSensitive ? hay.includes(t.val) : hay.toLowerCase().includes(t.val.toLowerCase());
        if (!ok && bodyIndex instanceof Map) ok = !!bodyIndex.get(t.val)?.has(e.id);
      }
      if (ok === t.neg) return false;
    }
    return true;
  };
  return { pred, freeTerms, regex: null };
}

/** Scan stored response bodies for free terms (or regex). */
export async function scanBodyIndex(q, { caseSensitive = false, regex = false } = {}) {
  q = (q || '').trim();
  if (!q) return null;
  if (regex) {
    let re; try { re = new RegExp(q, caseSensitive ? '' : 'i'); } catch { return null; }
    const ids = new Set();
    await scanBodies(rec => { const t = bodyText(rec); if (t && re.test(t)) ids.add(rec.id); });
    return ids;
  }
  const terms = tokenize(q).filter(t => !t.key).map(t => t.val);
  if (!terms.length) return null;
  const idx = new Map(terms.map(t => [t, new Set()]));
  const needles = terms.map(t => caseSensitive ? t : t.toLowerCase());
  await scanBodies(rec => {
    let t = bodyText(rec);
    if (!t) return;
    if (!caseSensitive) t = t.toLowerCase();
    needles.forEach((n, i) => { if (t.includes(n)) idx.get(terms[i]).add(rec.id); });
  });
  return idx;
}

export function bodyText(rec) {
  if (!rec) return '';
  if (!rec.base64) return rec.body || '';
  const d = decodeBody(rec.body, true);
  return d.binary ? '' : d.text;
}
