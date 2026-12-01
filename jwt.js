// JWT helpers shared by the background (jar collection) and the UI (Repeater refresh, jar view).
// Only decodes — signatures are never verified.

const JWT_RE = /\bey[A-Za-z0-9_-]{8,}\.ey[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g;

function b64urlJson(part) {
  const b64 = part.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((part.length + 3) % 4);
  const bin = atob(b64);
  const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
  const v = JSON.parse(new TextDecoder().decode(bytes));
  return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
}

/** {header, payload} or null when the string is not a decodable JWS-compact JWT. */
export function decodeJwt(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  try {
    const header = b64urlJson(parts[0]);
    const payload = b64urlJson(parts[1]);
    return header && payload ? { header, payload } : null;
  } catch { return null; }
}

/** All decodable JWTs found in a string (deduplicated). */
export function findJwts(text) {
  if (!text || text.length > 4 * 1024 * 1024) return [];
  const out = new Set();
  for (const m of String(text).matchAll(JWT_RE)) if (decodeJwt(m[0])) out.add(m[0]);
  return [...out];
}

/** Tokens from `Authorization: Bearer <jwt>` headers ([[name, value]] array). */
export function bearerJwts(headers) {
  const out = [];
  for (const [k, v] of headers || []) {
    if (String(k).toLowerCase() !== 'authorization') continue;
    const m = /^\s*bearer\s+(\S+)/i.exec(String(v));
    if (m && decodeJwt(m[1])) out.push(m[1]);
  }
  return out;
}

/** JWTs in any request header value (Authorization with any scheme, X-*-Token, Cookie, …). */
export function headerJwts(headers) {
  const out = new Set();
  for (const [, v] of headers || []) for (const t of findJwts(String(v))) out.add(t);
  return [...out];
}

const audOf = p => (Array.isArray(p.aud) ? [...p.aud].sort().join(' ') : p.aud || '');

/** Identity used to group tokens in the jar: issuer + subject + audience. Null without `sub`. */
export function jwtIdentity(payload) {
  if (!payload || payload.sub == null || payload.sub === '') return null;
  const sub = String(payload.sub), iss = String(payload.iss || ''), aud = audOf(payload);
  return { key: `${iss}|${sub}|${aud}`, sub, iss, aud };
}

/** True when `a` (payload) is a later token than `b` (payload). */
export function jwtNewer(a, b) {
  const ae = +a.exp || 0, be = +b.exp || 0;
  if (ae !== be) return ae > be;
  return (+a.iat || 0) > (+b.iat || 0);
}

export function expiryText(exp, now = Date.now()) {
  if (!exp) return 'no exp';
  const d = Math.round(exp - now / 1000);
  const f = s => (s < 90 ? s + 's' : s < 5400 ? Math.round(s / 60) + 'm' : s < 172800 ? Math.round(s / 3600) + 'h' : Math.round(s / 86400) + 'd');
  return d >= 0 ? 'expires in ' + f(d) : 'expired ' + f(-d) + ' ago';
}
