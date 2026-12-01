// Heuristic static analysis of postMessage receivers and senders (no full JS parser: works on listener source
// captured at runtime, which is exact even for minified bundles, and on captured script bodies).
//
// For each listener: how (and whether) event.origin is validated, which sinks event.data can reach
// (lightweight intra-function taint), and a severity. Results are leads for manual review, not proof.

const ORIGIN_WORD = /\borigin\b/;

/** Sinks: [id, label, category, regex]. Group 1 (when present) is the value/argument expression. */
const SINKS = [
  ['innerHTML', 'innerHTML / outerHTML assignment', 'xss', /\.(?:inner|outer)HTML\s*\+?=\s*([^;\n]+)/g],
  ['insertAdjacentHTML', 'insertAdjacentHTML()', 'xss', /\.insertAdjacentHTML\s*\(([^;\n]+)/g],
  ['document.write', 'document.write()', 'xss', /\bdocument\s*\.\s*write(?:ln)?\s*\(([^;\n]+)/g],
  ['createContextualFragment', 'Range.createContextualFragment()', 'xss', /\.createContextualFragment\s*\(([^;\n]+)/g],
  ['srcdoc', 'iframe srcdoc', 'xss', /\.srcdoc\s*=\s*([^;\n]+)/g],
  ['jquery-html', 'jQuery .html()/.append()/$(html)', 'xss', /(?:\.(?:html|append|prepend|after|before|replaceWith|wrap(?:All|Inner)?)\s*\(|(?:^|[^\w$.])(?:\$|jQuery)\s*\()([^;\n]+)/g],
  ['eval', 'eval()', 'js', /(?:^|[^\w$.])eval\s*\(([^;\n]+)/g],
  ['Function', 'new Function() / Function()', 'js', /(?:^|[^\w$.])(?:new\s+)?Function\s*\(([^;\n]+)/g],
  ['setTimeout-string', 'setTimeout/setInterval with string', 'js', /\bset(?:Timeout|Interval)\s*\(\s*([^,;\n)]+)/g],
  ['script-src', 'script.src / dynamic script', 'js', /\.(?:src|text|textContent)\s*=\s*([^;\n]+)/g],
  ['location', 'location / location.href assignment', 'redirect', /(?:^|[^\w$])(?:(?:window|document|top|self|parent)\s*\.\s*)?location(?:\s*\.\s*href)?\s*=(?!=)\s*([^;\n]+)/g],
  ['location-call', 'location.assign()/replace()', 'redirect', /\blocation\s*\.\s*(?:assign|replace)\s*\(([^;\n]+)/g],
  ['window.open', 'window.open()', 'redirect', /\b(?:window\s*\.\s*)?open\s*\(([^;\n]+)/g],
  ['href', '.href / .action / setAttribute(src|href)', 'redirect', /(?:(?<!location\s*)\.(?:href|action|formAction)\s*=(?!=)\s*([^;\n]+)|\.setAttribute\s*\(\s*["'](?:src|href|action|formaction|srcdoc)["']\s*,([^;\n]+))/g],
  ['postMessage-reply', 'postMessage() reply', 'leak', /\.postMessage\s*\(([^;\n]+)/g],
  ['storage', 'localStorage/sessionStorage/cookie write', 'state', /(?:(?:local|session)Storage\s*\.\s*setItem\s*\(|(?:local|session)Storage\s*\[[^\]]+\]\s*=|document\s*\.\s*cookie\s*=)([^;\n]+)/g],
  ['request', 'fetch / XHR / $.ajax with message data', 'request', /(?:\bfetch\s*\(|\.open\s*\(\s*["'][A-Z]+["']\s*,|\$\s*\.\s*(?:ajax|get|post|getJSON)\s*\()([^;\n]+)/g],
  ['proto', 'dynamic property write / deep merge (prototype pollution)', 'proto', /(?:\[[^\]\n]*\]\s*=(?!=)|\b(?:Object\.assign|\$\.extend|_\.merge|merge|deepMerge|extend)\s*\()([^;\n]*)/g],
];

/**
 * Blank out comments (same length, newlines kept) so commented-out code is not reported and line numbers stay
 * valid. String literals are skipped so "//" inside URLs survives.
 */
export function stripComments(src) {
  let out = '';
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '"' || c === "'" || c === '`') {
      let j = i + 1;
      while (j < src.length && src[j] !== c && !(c !== '`' && src[j] === '\n')) { if (src[j] === '\\') j++; j++; }
      out += src.slice(i, j + 1); i = j; continue;
    }
    if (c === '/' && src[i + 1] === '/') {
      let j = src.indexOf('\n', i); if (j < 0) j = src.length;
      out += ' '.repeat(j - i); i = j - 1; continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      let j = src.indexOf('*/', i + 2); j = j < 0 ? src.length : j + 2;
      out += src.slice(i, j).replace(/[^\n]/g, ' '); i = j - 1; continue;
    }
    out += c;
  }
  return out;
}

const CATEGORY_WEIGHT = { xss: 3, js: 3, redirect: 2.5, request: 1.5, state: 1.5, proto: 1.5, leak: 1 };

function lineOf(src, idx) {
  let n = 1;
  for (let i = 0; i < idx && i < src.length; i++) if (src.charCodeAt(i) === 10) n++;
  return n;
}

function snippetAt(src, idx, len = 160) {
  const s = Math.max(0, src.lastIndexOf('\n', idx) + 1);
  const e = src.indexOf('\n', idx);
  let line = src.slice(s, e < 0 ? src.length : e);
  if (line.length > len) {
    const off = idx - s;
    line = (off > 60 ? '…' : '') + line.slice(Math.max(0, off - 60), off + len - 60) + '…';
  }
  return line.trim();
}

/** First parameter name of a function source, or null. */
export function eventParamName(src) {
  const s = src.trim();
  let m = s.match(/^(?:async\s+)?function\s*[\w$]*\s*\(\s*([\w$]+)/) || s.match(/^(?:async\s*)?\(\s*([\w$]+)[^)]*\)\s*=>/) ||
    s.match(/^(?:async\s+)?([\w$]+)\s*=>/) || s.match(/^[\w$]+\s*\(\s*([\w$]+)[^)]*\)\s*\{/); // method shorthand
  if (m) return m[1];
  m = s.match(/^(?:async\s+)?function\s*[\w$]*\s*\(\s*\{\s*([^}]*)\}/) || s.match(/^\(\s*\{\s*([^}]*)\}\s*\)\s*=>/);
  if (m) return { destructured: m[1] };
  return null;
}

function escRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

/**
 * Taint propagation: seeds are `<param>.data` (or destructured `data`), propagated through simple assignments,
 * destructuring and JSON.parse. Returns {regex, names}.
 */
function taintSet(src, param) {
  const names = new Set();
  const exprs = [];
  if (param && typeof param === 'object') {
    for (const part of param.destructured.split(',')) {
      const [k, alias] = part.split(':').map(x => x && x.trim());
      if (k === 'data') names.add(alias || 'data');
      if (k === 'origin') { /* origin destructured — handled in origin analysis */ }
    }
  } else {
    const p = param || 'event';
    exprs.push(`${escRe(p)}\\s*\\.\\s*(?:originalEvent\\s*\\.\\s*)?data\\b`, `${escRe(p)}\\s*\\[\\s*["']data["']\\s*\\]`);
    // const {data} = e  /  const {data: d} = e
    const dm = src.match(new RegExp(`\\{([^{}]{0,400})\\}\\s*=\\s*${escRe(p)}\\b(?!\\s*\\.)`));
    if (dm) for (const part of dm[1].split(',')) { const [k, a] = part.split(':').map(x => x && x.trim()); if (k === 'data') names.add(a || 'data'); }
  }
  if (!param) names.add('data'); // unknown param: assume a `data` local is the message data
  for (let pass = 0; pass < 4; pass++) {
    const tainted = new RegExp(`(?:${[...exprs, ...[...names].map(n => `(?:^|[^\\w$.])${escRe(n)}\\b`)].join('|') || '$^'})`);
    let grew = false;
    // a = <expr with tainted>   |  var/let/const a = ...
    for (const m of src.matchAll(/(?:^|[^\w$.\s])\s*(?:(?:var|let|const)\s+)?([\w$]+)\s*=(?!=)\s*([^;\n]+)/g)) {
      if (!names.has(m[1]) && tainted.test(m[2])) { names.add(m[1]); grew = true; }
    }
    // {a, b: c} = <tainted>
    for (const m of src.matchAll(/(?:^|[^\s{])\s*(?:(?:var|let|const)\s*)?\{([^{}]{0,400})\}\s*=\s*([^;\n]+)/g)) {
      if (!tainted.test(m[2])) continue;
      for (const part of m[1].split(',')) {
        const n = (part.split(':')[1] || part.split(':')[0] || '').replace(/=.*/, '').trim();
        if (n && /^[\w$]+$/.test(n) && !names.has(n)) { names.add(n); grew = true; }
      }
    }
    if (!grew) break;
  }
  const regex = new RegExp(`(?:${[...exprs, ...[...names].map(n => `(?:^|[^\\w$.])${escRe(n)}\\b`)].join('|') || '$^'})`);
  return { regex, names: [...names] };
}

/** Classify origin validation. */
export function analyzeOrigin(src, param) {
  const details = [];
  if (!ORIGIN_WORD.test(src.replace(/targetOrigin/g, ''))) {
    return { level: 'none', details: ['event.origin is never read — any window can send this listener messages.'] };
  }
  let strict = false, weak = false, sourceCheck = false;
  const add = (lvl, text) => { details.push(text); if (lvl === 'weak') weak = true; if (lvl === 'strict') strict = true; };
  for (const m of src.matchAll(/origin\s*\.\s*(indexOf|includes|startsWith|endsWith|search|match|lastIndexOf)\s*\(([^)]*)\)/g)) {
    add('weak', `origin.${m[1]}(${m[2].trim().slice(0, 60)}) — substring/prefix checks can be bypassed (e.g. https://trusted.com.attacker.io or https://attacker-trusted.com).`);
  }
  for (const m of src.matchAll(/\/((?:\\\/|[^/\n])+)\/[gimsuy]*\s*\.\s*test\s*\(\s*[\w$.]*origin/g)) {
    const re = m[1];
    const problems = [];
    if (!re.startsWith('^')) problems.push('not anchored with ^');
    if (!re.endsWith('$')) problems.push('not anchored with $ (suffix like .attacker.io matches)');
    if (/(^|[^\\])\.(?!\*)/.test(re.replace(/^\^?https?:\\?\/\\?\//, ''))) problems.push('unescaped "." matches any character');
    add(problems.length ? 'weak' : 'strict', `regex /${re}/ on origin${problems.length ? ' — ' + problems.join('; ') : ' looks anchored'}.`);
  }
  for (const m of src.matchAll(/origin\s*\.\s*match\s*\(\s*\/((?:\\\/|[^/\n])+)\//g)) {
    if (!m[1].endsWith('$')) add('weak', `origin.match(/${m[1]}/) is not anchored at the end.`);
  }
  for (const m of src.matchAll(/origin\s*(===?|!==?)\s*(["'`][^"'`]*["'`]|[\w$.]+)|(["'`][^"'`]*["'`])\s*(===?|!==?)\s*[\w$.]*origin\b/g)) {
    const val = (m[2] || m[3] || '').trim();
    if (/^["'`]null["'`]$/.test(val)) add('weak', 'origin compared with "null" — sandboxed iframes and data: URLs send origin "null", so anyone can match it.');
    else if (/^["'`]\*["'`]$/.test(val)) add('weak', 'origin compared with "*".');
    else if (/^["'`]/.test(val)) add('strict', `exact comparison with ${val.slice(0, 80)}.`);
    else if (/location\.origin|window\.origin|self\.origin/.test(val)) add('strict', `exact comparison with ${val} (same-origin only).`);
    else add('strict', `comparison with ${val.slice(0, 60)} — verify that value is a fixed trusted origin.`);
  }
  for (const m of src.matchAll(/\[\s*(["'`][^\]]{0,2000})\]\s*\.\s*(?:includes|indexOf)\s*\(\s*[\w$.]*origin\s*\)|(?<![\w$.])([\w$.]+)\s*\.\s*(?:includes|indexOf|has)\s*\(\s*[\w$.]*\borigin\s*\)/g)) {
    add('strict', `allowlist lookup ${(m[1] ? '[' + m[1].slice(0, 60) + ']' : m[2])}.includes(origin) — exact match.`);
  }
  if (/\.source\s*(?:===?|!==?)|(?:===?|!==?)\s*[\w$.]*\.source\b/.test(src)) { sourceCheck = true; details.push('event.source is compared with a known window (good, in addition to origin).'); }
  if (/(?:==|!=)\s*["'`]https?:\/\//.test(src) && !/===|!==/.test(src)) details.push('Uses loose == comparison.');
  let level = weak ? 'weak' : strict ? 'strict' : sourceCheck ? 'source-only' : 'unknown';
  if (level === 'unknown') details.push('event.origin is referenced but no recognisable check was found — review manually (it may be checked in a called function or only logged).');
  if (weak && strict) details.push('Mixes strict and weak checks — make sure every branch that uses data is behind the strict one.');
  return { level, details };
}

/** Analyze one message handler's source. */
export function analyzeHandler(rawSrc) {
  rawSrc = String(rawSrc || '');
  const src = stripComments(rawSrc);
  const param = eventParamName(src);
  const origin = analyzeOrigin(src, typeof param === 'string' ? param : null);
  const taint = taintSet(src, param);
  const usesData = taint.regex.test(src) || /\.data\b/.test(src);
  const sinks = [];
  for (const [id, label, category, re] of SINKS) {
    re.lastIndex = 0;
    let m, n = 0;
    while ((m = re.exec(src)) && n < 6) {
      const arg = (m[1] || m[2] || '').slice(0, 400);
      const tainted = taint.regex.test(arg);
      // Skip noisy sinks unless message data reaches them.
      if (!tainted && ['jquery-html', 'proto', 'request', 'href', 'script-src', 'window.open', 'storage', 'Function', 'setTimeout-string', 'postMessage-reply'].includes(id)) { if (!m[0].length) re.lastIndex++; continue; }
      if (id === 'setTimeout-string' && /^\s*(?:function|\(|[\w$]+\s*=>|async)/.test(arg)) continue;
      const idx = m.index + (m[0].length - m[0].trimStart().length);
      sinks.push({ id, label, category, tainted, line: lineOf(src, idx), snippet: snippetAt(rawSrc, idx) });
      n++;
      if (!m[0].length) re.lastIndex++;
    }
  }
  // wildcard reply leaks
  const leaks = [];
  for (const m of src.matchAll(/\.postMessage\s*\(([^;\n]*?),\s*["'`]\*["'`]\s*\)/g)) {
    leaks.push({ line: lineOf(src, m.index), snippet: snippetAt(rawSrc, m.index) });
  }
  const score = scoreOf(origin.level, sinks, leaks);
  return {
    param: typeof param === 'string' ? param : param ? `{${param.destructured}}` : null,
    origin, sinks, leaks, usesData, taintedNames: taint.names.slice(0, 30), ...score,
  };
}

function scoreOf(originLevel, sinks, leaks) {
  const unsafeOrigin = originLevel === 'none' || originLevel === 'weak' || originLevel === 'unknown' || originLevel === 'source-only';
  const tainted = sinks.filter(s => s.tainted);
  const worst = Math.max(0, ...tainted.map(s => CATEGORY_WEIGHT[s.category] || 1));
  const untaintedDanger = sinks.some(s => !s.tainted && (s.category === 'xss' || s.category === 'js' || s.category === 'redirect'));
  let severity = 'info';
  const reasons = [];
  if (unsafeOrigin && worst >= 2.5) { severity = 'high'; reasons.push(`message data reaches a ${tainted.find(s => (CATEGORY_WEIGHT[s.category] || 1) >= 2.5).label} sink without a strict origin check`); }
  else if (unsafeOrigin && worst > 0) { severity = 'medium'; reasons.push('message data reaches a sensitive operation without a strict origin check'); }
  else if (unsafeOrigin && untaintedDanger) { severity = 'medium'; reasons.push('dangerous sink in a listener without a strict origin check (data flow not proven by the heuristic)'); }
  else if (!unsafeOrigin && worst >= 2.5) { severity = 'low'; reasons.push('origin is checked, but message data still reaches an XSS/redirect sink — any XSS on the allowed origin becomes XSS here; sanitize/validate the data'); }
  else if (unsafeOrigin) { severity = 'low'; reasons.push(originLevel === 'none' ? 'no origin check (no dangerous sink found by the heuristic — review the logic it triggers)' : 'origin check is weak or unclear'); }
  if (leaks.length) {
    reasons.push('replies with postMessage(..., "*") — the response can be read by any window');
    if (severity === 'info') severity = 'low';
  }
  return { severity, reasons };
}

export const SEVERITY_RANK = { high: 3, medium: 2, low: 1, info: 0 };

// ------------------------------------------------------------------ whole-script scan

function extractBalanced(src, openIdx) {
  // openIdx points at "{"; returns substring through the matching "}" (skips strings and comments roughly).
  let depth = 0;
  for (let i = openIdx; i < src.length && i < openIdx + 60000; i++) {
    const c = src[i];
    if (c === '"' || c === "'" || c === '`') {
      const q = c; i++;
      while (i < src.length && src[i] !== q) { if (src[i] === '\\') i++; i++; }
      continue;
    }
    if (c === '/' && src[i + 1] === '/') { const e = src.indexOf('\n', i); i = e < 0 ? src.length : e; continue; }
    if (c === '/' && src[i + 1] === '*') { const e = src.indexOf('*/', i + 2); i = e < 0 ? src.length : e + 1; continue; }
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return src.slice(openIdx, i + 1); }
  }
  return src.slice(openIdx, openIdx + 4000);
}

function handlerFrom(src, start) {
  // start: index right after `addEventListener("message",` / `onmessage =`
  const rest = src.slice(start, start + 400);
  const fn = rest.match(/^\s*((?:async\s+)?function\s*[\w$]*\s*\([^)]*\)\s*)\{/) || rest.match(/^\s*((?:async\s*)?(?:\([^)]*\)|[\w$]+)\s*=>\s*)\{/);
  if (fn) return fn[1] + extractBalanced(src, start + rest.indexOf('{', fn[0].length - 1));
  const arrowExpr = rest.match(/^\s*((?:async\s*)?(?:\([^)]*\)|[\w$]+)\s*=>\s*[^,;)]+)/);
  if (arrowExpr) return arrowExpr[1];
  const ref = rest.match(/^\s*([\w$.]+)\s*[,)]/);
  if (ref) {
    const name = ref[1].split('.').pop().replace(/[^\w$]/g, '');
    const def = src.match(new RegExp(`function\\s+${escRe(name)}\\s*\\(([^)]*)\\)\\s*\\{`)) ||
      src.match(new RegExp(`(?:^|[^\\w$])${escRe(name)}\\s*[=:]\\s*(?:async\\s+)?function\\s*[\\w$]*\\s*\\(([^)]*)\\)\\s*\\{`)) ||
      src.match(new RegExp(`(?:^|[^\\w$])${escRe(name)}\\s*[=:]\\s*(?:async\\s*)?\\(([^)]*)\\)\\s*=>\\s*\\{`));
    if (def) return `function (${def[1]}) ` + extractBalanced(src, def.index + def[0].length - 1);
    return null;
  }
  return null;
}

/**
 * Scan a whole script/HTML body. Returns {receivers:[{line, snippet, handler, analysis}], wildcardSends:[{line, snippet}]}.
 */
export function scanScript(text) {
  const raw = String(text || '');
  const src = stripComments(raw);
  const receivers = [];
  const seen = new Set();
  const patterns = [
    /addEventListener\s*\(\s*["'`]message["'`]\s*,/g,
    /\bonmessage\s*=(?!=)/g,
    /\.on\s*\(\s*["'`]message["'`]\s*,/g,                       // jQuery
    /attachEvent\s*\(\s*["'`]onmessage["'`]\s*,/g,
  ];
  for (const re of patterns) {
    for (const m of src.matchAll(re)) {
      const line = lineOf(src, m.index);
      if (seen.has(line + ':' + m.index)) continue;
      seen.add(line + ':' + m.index);
      const handler = handlerFrom(raw, m.index + m[0].length);
      receivers.push({ line, snippet: snippetAt(raw, m.index), handler: handler ? handler.slice(0, 30000) : null, analysis: handler ? analyzeHandler(handler) : null });
      if (receivers.length > 200) break;
    }
  }
  const wildcardSends = [];
  for (const m of src.matchAll(/\.postMessage\s*\(([^;]{0,400}?),\s*["'`]\*["'`]\s*[,)]/g)) {
    wildcardSends.push({ line: lineOf(src, m.index), snippet: snippetAt(raw, m.index), payload: m[1].trim().slice(0, 200) });
    if (wildcardSends.length > 200) break;
  }
  return { receivers, wildcardSends };
}

/** A sensitive-looking payload (for wildcard sends observed at runtime or statically). */
export function looksSensitive(text) {
  return /token|secret|password|passwd|session|auth|jwt|bearer|api[_-]?key|code=|access_|refresh_|csrf|otp|ssn|credit/i.test(String(text || ''));
}
