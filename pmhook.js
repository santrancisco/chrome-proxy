// In-page postMessage instrumentation. Injected through CDP (Page.addScriptToEvaluateOnNewDocument) into the main
// world of every frame of a tracked tab, including out-of-process iframes. Reports back through a CDP binding
// (Runtime.addBinding '__cpPM'), so nothing is exposed to the page beyond a short-lived global.
//
// Records:
//   {t:'listener'} every 'message' listener registered (addEventListener / onmessage) with its source + registration site
//   {t:'msg'}      every message event received by the frame (captured first, before page listeners)
//   {t:'flow'}     (sink monitoring) a string from a recent message reached a DOM/JS sink
//
// Keep this function self-contained: it is serialized with Function.prototype.toString().

function chromeProxyPostMessageHook(opts) {
  const KEY = Symbol.for('chromeProxy.pm');
  if (window[KEY]) return;
  const bind = window.__cpPM;
  if (typeof bind !== 'function') return;
  try { delete window.__cpPM; } catch (e) { /* ignore */ }
  Object.defineProperty(window, KEY, { value: true });

  const MAX_STR = 4096, MAX_KEYS = 60, MAX_DEPTH = 6, MAX_SRC = 30000;
  const stringify = JSON.stringify;
  const report = (o) => { try { bind(stringify(o)); } catch (e) { /* ignore */ } };
  const frameInfo = () => {
    let top = false;
    try { top = window === window.top; } catch (e) { /* ignore */ }
    return { url: String(location.href).slice(0, 2000), origin: location.origin, top };
  };

  // Structured-clone-safe preview of message data (cycles, DOM-ish and binary objects handled).
  function ser(v, depth, seen) {
    const t = typeof v;
    if (v === null || t === 'number' || t === 'boolean') return v;
    if (t === 'string') return v.length > MAX_STR ? v.slice(0, MAX_STR) + `…[+${v.length - MAX_STR}]` : v;
    if (t === 'undefined') return { __type: 'undefined' };
    if (t === 'bigint') return { __type: 'bigint', value: String(v) };
    if (t !== 'object') return { __type: t };
    if (seen.has(v)) return { __type: 'cycle' };
    if (depth >= MAX_DEPTH) return { __type: 'depth-limit' };
    seen.add(v);
    const tag = Object.prototype.toString.call(v).slice(8, -1);
    if (tag === 'ArrayBuffer') return { __type: 'ArrayBuffer', byteLength: v.byteLength };
    if (ArrayBuffer.isView(v)) return { __type: tag, length: v.length };
    if (tag === 'Blob' || tag === 'File') return { __type: tag, size: v.size, mime: v.type };
    if (tag === 'MessagePort') return { __type: 'MessagePort' };
    if (tag === 'Date') return { __type: 'Date', value: String(v) };
    if (tag === 'Map') return { __type: 'Map', entries: [...v].slice(0, MAX_KEYS).map(([k, x]) => [ser(k, depth + 1, seen), ser(x, depth + 1, seen)]) };
    if (tag === 'Set') return { __type: 'Set', values: [...v].slice(0, MAX_KEYS).map(x => ser(x, depth + 1, seen)) };
    if (Array.isArray(v)) return v.slice(0, MAX_KEYS * 4).map(x => ser(x, depth + 1, seen));
    const out = {};
    let n = 0;
    for (const k of Object.keys(v)) {
      if (n++ >= MAX_KEYS) { out.__truncatedKeys = true; break; }
      try { out[k] = ser(v[k], depth + 1, seen); } catch (e) { out[k] = { __type: 'unreadable' }; }
    }
    return out;
  }

  function relation(src) {
    try {
      if (!src) return 'null';
      if (src === window) return 'self';
      if (src === window.parent && window.parent !== window) return 'parent';
      if (src === window.top) return 'top';
      if (src === window.opener) return 'opener';
      for (let i = 0; i < window.frames.length; i++) if (window.frames[i] === src) return 'child';
      return 'other';
    } catch (e) { return 'other'; }
  }

  function site() {
    const lines = String(new Error().stack || '').split('\n').slice(1).map(s => s.trim());
    // drop our own frames (they come from the injected script, which has no URL / VM-ish location)
    const ext = lines.filter(l => !/chromeProxyPostMessageHook|<anonymous>|\(:\d+:\d+\)$/.test(l));
    return ext.slice(0, 6).join('\n');
  }

  // ---- listener registry
  const seenListeners = new Set();
  function recordListener(fn, target, via) {
    try {
      let src = '';
      try { src = Function.prototype.toString.call(fn); } catch (e) { src = '[unreadable]'; }
      if (typeof fn === 'object' && fn && typeof fn.handleEvent === 'function') src = Function.prototype.toString.call(fn.handleEvent);
      const where = site();
      const key = target + '|' + via + '|' + where.split('\n')[0] + '|' + src.length + '|' + src.slice(0, 200);
      if (seenListeners.has(key)) return;
      seenListeners.add(key);
      report({ t: 'listener', target, via, src: src.length > MAX_SRC ? src.slice(0, MAX_SRC) : src, srcLength: src.length, site: where, frame: frameInfo(), time: Date.now() });
    } catch (e) { /* ignore */ }
  }

  const targetName = (o) => {
    if (o === window) return 'window';
    try {
      if (typeof MessagePort !== 'undefined' && o instanceof MessagePort) return 'MessagePort';
      if (typeof BroadcastChannel !== 'undefined' && o instanceof BroadcastChannel) return 'BroadcastChannel';
      if (typeof Worker !== 'undefined' && o instanceof Worker) return 'Worker';
    } catch (e) { /* ignore */ }
    return null;
  };

  const origAdd = EventTarget.prototype.addEventListener;
  const hookedAdd = function addEventListener(type, fn) {
    if (type === 'message' && fn) { const tn = targetName(this); if (tn) recordListener(fn, tn, 'addEventListener'); }
    return origAdd.apply(this, arguments);
  };
  try {
    Object.defineProperty(EventTarget.prototype, 'addEventListener', { value: hookedAdd, writable: true, configurable: true });
    const nativeToString = Function.prototype.toString;
    const fakeSrc = nativeToString.call(origAdd);
    const toStr = function toString() { return this === hookedAdd ? fakeSrc : nativeToString.call(this); };
    Object.defineProperty(Function.prototype, 'toString', { value: toStr, writable: true, configurable: true });
  } catch (e) { /* ignore */ }

  // onmessage = fn (window and ports)
  for (const [holderName, holder] of [['window', window], ['MessagePort', typeof MessagePort !== 'undefined' && MessagePort.prototype]]) {
    if (!holder) continue;
    let obj = holder, desc;
    while (obj && !(desc = Object.getOwnPropertyDescriptor(obj, 'onmessage'))) obj = Object.getPrototypeOf(obj);
    if (!desc || !desc.set || !desc.configurable) continue;
    try {
      Object.defineProperty(obj, 'onmessage', {
        configurable: true, enumerable: desc.enumerable,
        get: desc.get,
        set(fn) { if (fn) recordListener(fn, holderName, 'onmessage'); return desc.set.call(this, fn); },
      });
    } catch (e) { /* ignore */ }
  }

  // ---- received messages (capture phase on window, installed before any page script)
  let seq = 0;
  const recent = []; // [{id, time, needles:[...]}] for sink monitoring
  function needlesOf(data) {
    const out = new Set();
    const walk = (v, d) => {
      if (out.size > 40 || d > 6) return;
      if (typeof v === 'string') {
        if (v.length >= 6) out.add(v.length > 300 ? v.slice(0, 300) : v);
        if (/^[\[{]/.test(v)) { try { walk(JSON.parse(v), d + 1); } catch (e) { /* ignore */ } }
        // also tokens inside query-like strings
        if (v.length < 5000) for (const part of v.split(/[&=?#;,\s"'<>]+/)) if (part.length >= 8) out.add(part);
      } else if (v && typeof v === 'object') {
        try { for (const k of Object.keys(v).slice(0, 60)) walk(v[k], d + 1); } catch (e) { /* ignore */ }
      }
    };
    walk(data, 0);
    return [...out].slice(0, 60);
  }

  origAdd.call(window, 'message', (ev) => {
    try {
      const id = Date.now().toString(36) + '-' + (++seq);
      let data;
      try { data = ser(ev.data, 0, new WeakSet()); } catch (e) { data = { __type: 'unserializable' }; }
      report({
        t: 'msg', id, time: Date.now(), origin: ev.origin, relation: relation(ev.source),
        dataType: ev.data === null ? 'null' : Array.isArray(ev.data) ? 'array' : typeof ev.data,
        data, ports: ev.ports ? ev.ports.length : 0, frame: frameInfo(),
      });
      if (opts.sinks) {
        const needles = needlesOf(ev.data);
        if (needles.length) { recent.push({ id, time: Date.now(), origin: ev.origin, needles }); if (recent.length > 25) recent.shift(); }
      }
    } catch (e) { /* ignore */ }
  }, true);

  if (!opts.sinks) return;

  // ---- sink monitoring (lightweight runtime taint: substring match against recent message data)
  const WINDOW_MS = 15000;
  let inSink = false;
  function check(sink, value) {
    if (!sink || inSink || !recent.length) return;
    // Only string (or URL) values can carry attacker text into these sinks; functions passed to setTimeout etc. are ignored.
    const s = typeof value === 'string' ? value : (typeof URL !== 'undefined' && value instanceof URL ? value.href : null);
    if (!s || s.length < 6) return;
    const now = Date.now();
    for (let i = recent.length - 1; i >= 0; i--) {
      const m = recent[i];
      if (now - m.time > WINDOW_MS) continue;
      const hit = m.needles.find(n => s.includes(n));
      if (hit) {
        inSink = true;
        try {
          report({ t: 'flow', msgId: m.id, msgOrigin: m.origin, sink, match: hit.slice(0, 200), value: s.slice(0, 1500), site: site(), frame: frameInfo(), time: now });
        } finally { inSink = false; }
        return;
      }
    }
  }
  function wrapSetter(proto, prop, sink) {
    try {
      const d = Object.getOwnPropertyDescriptor(proto, prop);
      if (!d || !d.set || !d.configurable) return;
      Object.defineProperty(proto, prop, { ...d, set(v) { check(sink, v); return d.set.call(this, v); } });
    } catch (e) { /* ignore */ }
  }
  function wrapMethod(proto, name, sink, argIndex) {
    try {
      const orig = proto[name];
      if (typeof orig !== 'function') return;
      const w = function () { check(typeof sink === 'function' ? sink.apply(this, arguments) : sink, arguments[argIndex]); return orig.apply(this, arguments); };
      Object.defineProperty(proto, name, { value: w, writable: true, configurable: true });
    } catch (e) { /* ignore */ }
  }
  wrapSetter(Element.prototype, 'innerHTML', 'Element.innerHTML');
  wrapSetter(Element.prototype, 'outerHTML', 'Element.outerHTML');
  if (window.ShadowRoot) wrapSetter(ShadowRoot.prototype, 'innerHTML', 'ShadowRoot.innerHTML');
  wrapMethod(Element.prototype, 'insertAdjacentHTML', 'Element.insertAdjacentHTML', 1);
  wrapMethod(Document.prototype, 'write', 'document.write', 0);
  wrapMethod(Document.prototype, 'writeln', 'document.writeln', 0);
  wrapMethod(Range.prototype, 'createContextualFragment', 'Range.createContextualFragment', 0);
  wrapSetter(HTMLIFrameElement.prototype, 'srcdoc', 'iframe.srcdoc');
  wrapSetter(HTMLIFrameElement.prototype, 'src', 'iframe.src');
  wrapSetter(HTMLScriptElement.prototype, 'src', 'script.src');
  wrapSetter(HTMLScriptElement.prototype, 'text', 'script.text');
  wrapSetter(HTMLAnchorElement.prototype, 'href', 'a.href');
  wrapSetter(HTMLFormElement.prototype, 'action', 'form.action');
  wrapSetter(HTMLBaseElement.prototype, 'href', 'base.href');
  wrapMethod(Element.prototype, 'setAttribute', function (name) {
    return /^(src|href|srcdoc|action|formaction|xlink:href|on\w+)$/i.test(String(name)) ? 'setAttribute(' + name + ')' : null;
  }, 1);
  wrapMethod(window, 'setTimeout', 'setTimeout(string)', 0);
  wrapMethod(window, 'setInterval', 'setInterval(string)', 0);
  wrapMethod(window, 'open', 'window.open', 0);
  try {
    const desc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
    if (desc && desc.set) Object.defineProperty(Document.prototype, 'cookie', { ...desc, set(v) { check('document.cookie', v); return desc.set.call(this, v); } });
  } catch (e) { /* ignore */ }
  wrapMethod(Storage.prototype, 'setItem', 'Storage.setItem', 1);
  wrapMethod(window, 'fetch', 'fetch(url)', 0);
  wrapMethod(XMLHttpRequest.prototype, 'open', 'XMLHttpRequest.open', 1);
  // eval / Function / location.* are not wrapped: wrapping eval breaks direct-eval scoping and Location is unforgeable.
  // Those sinks are covered by the static listener analysis instead.
}

export function pmHookSource(opts) {
  return `(${chromeProxyPostMessageHook.toString()})(${JSON.stringify(opts)});`;
}
