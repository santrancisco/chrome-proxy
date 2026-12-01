// Shared between background service worker and UI page.

export const RESOURCE_TYPES = [
  'Document', 'XHR', 'Fetch', 'Script', 'Stylesheet', 'Image', 'Font', 'Media',
  'WebSocket', 'EventSource', 'Manifest', 'Ping', 'Preflight', 'Prefetch',
  'TextTrack', 'SignedExchange', 'CSPViolationReport', 'Other'
];

export const DEFAULT_SETTINGS = {
  maxEntries: 5000,            // history cap (oldest dropped first)
  maxBodyKB: 2048,             // per-response body capture cap
  maxTotalBodyMB: 300,         // total body bytes kept; oldest bodies evicted beyond this
  captureBodies: true,
  trackChildTabs: true,
  excludedTypes: ['Image', 'Font', 'Media'],
  excludedExtensions: [],      // e.g. ["png","woff2","map"]
  excludedDomains: [],         // patterns, see matchPattern()
  scope: [],                   // patterns; empty = everything in tracked tabs is in scope
  pmCapture: true,             // instrument frames to capture postMessage traffic + message listeners
  pmSinks: true,               // runtime taint: flag message data reaching DOM/JS sinks
  wsControl: true,             // hook page WebSockets: send / simulate / intercept / match & replace
  jwtJar: true,                // collect Bearer JWTs (requests) and issued JWTs (responses) into the JWT jar
  jwtRefresh: true,            // Repeater / AI replays swap an outdated Bearer JWT for the jar's latest one (same iss+sub)
};

export async function loadSettings() {
  const { settings } = await chrome.storage.local.get('settings');
  return { ...DEFAULT_SETTINGS, ...(settings || {}) };
}

export async function saveSettings(s) {
  await chrome.storage.local.set({ settings: s });
}

function wildcardToRegex(p) {
  return new RegExp('^' + p.split('*').map(s => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$', 'i');
}

const patCache = new Map();

/**
 * Pattern syntax:
 *   example.com          -> example.com and any subdomain
 *   *.example.com        -> subdomains only
 *   api.*.example.com    -> wildcard host
 *   example.com/api/*    -> host + path prefix (anything containing "/" matches host+path)
 *   ~regex               -> JS regex against full URL
 */
export function matchPattern(pattern, urlObj) {
  pattern = (pattern || '').trim();
  if (!pattern) return false;
  let m = patCache.get(pattern);
  if (!m) {
    if (pattern.startsWith('~')) {
      let re; try { re = new RegExp(pattern.slice(1), 'i'); } catch { re = /$^/; }
      m = u => re.test(u.href);
    } else if (pattern.includes('/')) {
      const p = pattern.replace(/^[a-z]+:\/\//i, '');
      const re = wildcardToRegex(p.endsWith('*') ? p : p + '*');
      m = u => re.test(u.host + u.pathname + u.search) || re.test(u.hostname + u.pathname + u.search);
    } else if (pattern.includes('*')) {
      const re = wildcardToRegex(pattern);
      m = u => re.test(u.hostname) || re.test(u.host);
    } else {
      const p = pattern.toLowerCase();
      m = u => { const h = u.hostname.toLowerCase(); return h === p || h.endsWith('.' + p) || u.host.toLowerCase() === p; };
    }
    patCache.set(pattern, m);
  }
  return m(urlObj);
}

export function fileExtension(urlObj) {
  const last = urlObj.pathname.split('/').pop() || '';
  const i = last.lastIndexOf('.');
  return i > 0 ? last.slice(i + 1).toLowerCase() : '';
}

/** Returns null if captured, otherwise a reason string. */
export function exclusionReason(settings, url, type) {
  let u;
  try { u = new URL(url); } catch { return 'bad-url'; }
  if (!/^(https?|wss?):$/.test(u.protocol)) return 'scheme';
  if (type && settings.excludedTypes.includes(type)) return 'type';
  const ext = fileExtension(u);
  if (ext && settings.excludedExtensions.includes(ext)) return 'extension';
  if (settings.excludedDomains.some(p => matchPattern(p, u))) return 'domain';
  if (settings.scope.length && !settings.scope.some(p => matchPattern(p, u))) return 'scope';
  return null;
}

export function headersToArray(h) {
  if (!h) return [];
  if (Array.isArray(h)) return h;
  const out = [];
  for (const [k, v] of Object.entries(h)) {
    // CDP joins repeated headers with "\n"
    for (const part of String(v).split('\n')) out.push([k, part]);
  }
  return out;
}

export function getHeader(arr, name) {
  name = name.toLowerCase();
  const f = (arr || []).find(([k]) => k.toLowerCase() === name);
  return f ? f[1] : undefined;
}
