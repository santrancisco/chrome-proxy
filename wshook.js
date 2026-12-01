// In-page WebSocket control. Injected through CDP (Page.addScriptToEvaluateOnNewDocument) into the main world of every
// frame of a tracked tab, BEFORE the postMessage hook (so the natives captured here are the real ones).
// CDP can observe WebSocket frames but cannot hold or rewrite them, so this hook wraps the page's sockets:
//   - outgoing: WebSocket.prototype.send
//   - incoming: a 'message' listener registered in the constructor (runs before any page listener / onmessage);
//               held/edited frames are swallowed with stopImmediatePropagation and re-dispatched later.
// Reports through the CDP binding '__cpWS'; the background drives it with Runtime.evaluate on a randomly named,
// non-enumerable control object (window[ctl]) whose name is reported in the 'ready' record.
//
// Records: ready · open · hold · released · edited · gone
// Keep this function self-contained: it is serialized with Function.prototype.toString().

function chromeProxyWsHook() {
  const KEY = Symbol.for('chromeProxy.ws');
  if (window[KEY]) return;
  const bind = window.__cpWS;
  if (typeof bind !== 'function') return;
  try { delete window.__cpWS; } catch (e) { /* ignore */ }
  Object.defineProperty(window, KEY, { value: true });
  const NativeWS = window.WebSocket;
  if (typeof NativeWS !== 'function') return;

  const MAX_REPORT = 256 * 1024;
  const stringify = JSON.stringify;
  const report = (o) => { try { bind(stringify(o)); } catch (e) { /* ignore */ } };
  const origSend = NativeWS.prototype.send;
  const origAdd = EventTarget.prototype.addEventListener;
  const origDispatch = EventTarget.prototype.dispatchEvent;
  const prefix = Math.random().toString(36).slice(2, 8);
  const ctlName = '__cpWsCtl_' + Math.random().toString(36).slice(2, 12);
  const ids = new WeakMap();        // ws -> sock record
  const socks = new Map();          // sid -> {sid, ws, url, outQ, inQ}
  const held = new Map();           // hold id -> queue item
  const passthrough = new WeakSet(); // events we re-dispatched ourselves
  let cfg = { out: false, in: false, filter: '', rules: [] };
  let sidSeq = 0, holdSeq = 0;

  // ---- encoding helpers
  function bytesToB64(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function b64ToBytes(b64) {
    const bin = atob(String(b64).replace(/\s+/g, ''));
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return u8;
  }
  /** -> Promise<{text}|{b64}> */
  function encode(data) {
    if (typeof data === 'string') return Promise.resolve({ text: data });
    if (data instanceof ArrayBuffer) return Promise.resolve({ b64: bytesToB64(new Uint8Array(data)) });
    if (ArrayBuffer.isView(data)) return Promise.resolve({ b64: bytesToB64(new Uint8Array(data.buffer, data.byteOffset, data.byteLength)) });
    if (typeof Blob !== 'undefined' && data instanceof Blob) return data.arrayBuffer().then(b => ({ b64: bytesToB64(new Uint8Array(b)) }));
    return Promise.resolve({ text: String(data) });
  }
  function decodeFor(ws, kind, payload, dir) {
    if (kind !== 'b64') return String(payload);
    const u8 = b64ToBytes(payload);
    if (dir === 'in' && ws.binaryType === 'blob') return new Blob([u8]);
    return u8.buffer;
  }
  const clip = (enc) => (enc.text != null
    ? { text: enc.text.length > MAX_REPORT ? enc.text.slice(0, MAX_REPORT) : enc.text, clipped: enc.text.length > MAX_REPORT, size: enc.text.length }
    : { b64: enc.b64.length > MAX_REPORT ? enc.b64.slice(0, MAX_REPORT) : enc.b64, clipped: enc.b64.length > MAX_REPORT, size: Math.floor(enc.b64.length * 3 / 4) });

  // ---- match & replace (text frames only)
  const reCache = new Map();
  function applyRules(text, dir) {
    let out = text;
    for (const r of cfg.rules || []) {
      if (!r || !r.enabled || !r.find || (r.dir !== 'both' && r.dir !== dir)) continue;
      try {
        if (r.regex) {
          let re = reCache.get(r.find);
          if (!re) { re = new RegExp(r.find, 'g'); reCache.set(r.find, re); }
          re.lastIndex = 0;
          out = out.replace(re, r.replace || '');
        } else out = out.split(r.find).join(r.replace || '');
      } catch (e) { /* bad rule: skip */ }
    }
    return out;
  }
  const matches = (s) => !cfg.filter || String(s.url).toLowerCase().includes(String(cfg.filter).toLowerCase());

  // ---- socket registry
  function register(ws, protocols, lazy) {
    let s = ids.get(ws);
    if (s) return s;
    s = { sid: prefix + '-' + (++sidSeq), ws, url: ws.url, outQ: [], inQ: [] };
    ids.set(ws, s);
    socks.set(s.sid, s);
    report({ t: 'open', sid: s.sid, url: ws.url, protocols: protocols == null ? [] : [].concat(protocols).map(String), lazy: !!lazy, time: Date.now() });
    try {
      origAdd.call(ws, 'close', () => {
        for (const q of [s.outQ, s.inQ]) for (const it of q.splice(0)) { held.delete(it.id); if (it.reported) report({ t: 'released', id: it.id, sid: s.sid, dir: it.dir, action: 'closed' }); }
        socks.delete(s.sid);
        report({ t: 'gone', sid: s.sid });
      });
    } catch (e) { /* ignore */ }
    return s;
  }

  // ---- hold queue: frames leave in order; an item waits until everything before it is decided
  function enqueue(s, dir, raw, extra, intercept) {
    const it = { id: prefix + '.' + (++holdSeq), sid: s.sid, dir, raw, extra, decision: intercept ? null : { action: 'forward' }, reported: false };
    (dir === 'out' ? s.outQ : s.inQ).push(it);
    held.set(it.id, it);
    if (intercept) {
      encode(raw).then((enc) => {
        if (!held.has(it.id)) return;
        it.enc = enc;
        it.reported = true;
        report(Object.assign({ t: 'hold', id: it.id, sid: s.sid, dir, url: s.url, time: Date.now() }, clip(enc)));
      });
    } else drain(s, dir);
  }
  function drain(s, dir) {
    const q = dir === 'out' ? s.outQ : s.inQ;
    while (q.length && q[0].decision) {
      const it = q.shift();
      held.delete(it.id);
      const d = it.decision;
      if (d.action !== 'forward') continue;
      let payload = it.raw;
      if (d.kind) { try { payload = decodeFor(s.ws, d.kind, d.payload, dir); } catch (e) { report({ t: 'error', id: it.id, error: 'bad base64: ' + e.message }); continue; } }
      if (dir === 'out') {
        try { origSend.call(s.ws, payload); } catch (e) { report({ t: 'error', id: it.id, sid: s.sid, error: String(e && e.message || e) }); }
      } else deliver(s, payload, it.extra);
    }
  }
  function deliver(s, data, extra) {
    const ev = new MessageEvent('message', { data, origin: (extra && extra.origin) || '', lastEventId: (extra && extra.lastEventId) || '' });
    passthrough.add(ev);
    try { origDispatch.call(s.ws, ev); } catch (e) { /* ignore */ }
  }

  function onIncoming(ev) {
    if (passthrough.has(ev)) return;
    const s = ids.get(this);
    if (!s) return;
    let data = ev.data;
    if (typeof data === 'string' && cfg.rules && cfg.rules.length) {
      const r = applyRules(data, 'in');
      if (r !== data) { report({ t: 'edited', sid: s.sid, dir: 'in', how: 'rule', before: data.slice(0, MAX_REPORT), after: r.slice(0, MAX_REPORT) }); data = r; }
    }
    const intercept = cfg.in && matches(s);
    if (!intercept && !s.inQ.length && data === ev.data) return; // untouched: let the page see the original event
    ev.stopImmediatePropagation();
    enqueue(s, 'in', data, { origin: ev.origin, lastEventId: ev.lastEventId, before: data !== ev.data ? ev.data : undefined }, intercept);
  }

  // ---- constructor + send hooks
  const WrappedWS = function WebSocket(url, protocols) {
    if (!new.target) throw new TypeError("Failed to construct 'WebSocket': Please use the 'new' operator, this DOM object constructor cannot be called as a function.");
    const ws = arguments.length > 1 ? Reflect.construct(NativeWS, [url, protocols], new.target) : Reflect.construct(NativeWS, [url], new.target);
    try { origAdd.call(ws, 'message', onIncoming); } catch (e) { /* ignore */ }
    register(ws, arguments.length > 1 ? protocols : null, false);
    return ws;
  };
  WrappedWS.prototype = NativeWS.prototype;
  Object.setPrototypeOf(WrappedWS, NativeWS); // statics: CONNECTING, OPEN, …
  const hookedSend = function send(data) {
    if (!(this instanceof NativeWS)) return origSend.apply(this, arguments);
    const s = register(this, null, true);
    let d = data;
    if (typeof d === 'string' && cfg.rules && cfg.rules.length) {
      const r = applyRules(d, 'out');
      if (r !== d) { report({ t: 'edited', sid: s.sid, dir: 'out', how: 'rule', before: d.slice(0, MAX_REPORT), after: r.slice(0, MAX_REPORT) }); d = r; }
    }
    const intercept = cfg.out && matches(s);
    if (!intercept && !s.outQ.length) return origSend.call(this, d);
    if (this.readyState !== 1) return origSend.call(this, d); // keep native InvalidStateError semantics
    enqueue(s, 'out', d, null, intercept);
  };
  try {
    Object.defineProperty(window, 'WebSocket', { value: WrappedWS, writable: true, configurable: true, enumerable: false });
    Object.defineProperty(NativeWS.prototype, 'constructor', { value: WrappedWS, writable: true, configurable: true, enumerable: false });
    Object.defineProperty(NativeWS.prototype, 'send', { value: hookedSend, writable: true, configurable: true, enumerable: true });
  } catch (e) { return; }

  // ---- control surface (driven by the extension via Runtime.evaluate)
  function sock(sid) {
    const s = socks.get(sid);
    if (!s) throw new Error('socket ' + sid + ' is gone (closed, or the page navigated)');
    return s;
  }
  const ctl = {
    cfg(c) {
      cfg = { out: !!c.out, in: !!c.in, filter: String(c.filter || ''), rules: Array.isArray(c.rules) ? c.rules : [] };
      reCache.clear();
      // Turning interception off releases everything still waiting, unchanged.
      for (const s of socks.values()) {
        for (const [dir, on] of [['out', cfg.out], ['in', cfg.in]]) {
          const q = dir === 'out' ? s.outQ : s.inQ;
          let any = false;
          for (const it of q) if (!it.decision && (!on || !matches(s))) { it.decision = { action: 'forward' }; any = true; if (it.reported) report({ t: 'released', id: it.id, sid: s.sid, dir, action: 'forward' }); }
          if (any) drain(s, dir);
        }
      }
      // Re-announce frames still held (e.g. after the extension's worker restarted).
      for (const it of held.values()) if (!it.decision && it.enc) report(Object.assign({ t: 'hold', id: it.id, sid: it.sid, dir: it.dir, url: socks.get(it.sid)?.url, time: Date.now(), again: true }, clip(it.enc)));
      return held.size;
    },
    list() {
      return [...socks.values()].map(s => ({ sid: s.sid, url: s.url, readyState: s.ws.readyState, protocol: s.ws.protocol, binaryType: s.ws.binaryType }));
    },
    /** Send a frame to the server on the page's socket (bypasses rules and interception). */
    send(sid, kind, payload) {
      const s = sock(sid);
      if (s.ws.readyState !== 1) throw new Error('socket is not open (readyState ' + s.ws.readyState + ')');
      origSend.call(s.ws, decodeFor(s.ws, kind, payload, 'out'));
      return 'sent';
    },
    /** Deliver a frame to the page as if the server had sent it. */
    recv(sid, kind, payload) {
      const s = sock(sid);
      deliver(s, decodeFor(s.ws, kind, payload, 'in'), { origin: (() => { try { return new URL(s.url).origin; } catch (e) { return ''; } })() });
      return 'delivered';
    },
    /** Forward (optionally edited) or drop a held frame. */
    release(id, action, kind, payload) {
      const it = held.get(id);
      if (!it) return 'gone';
      it.decision = action === 'drop' ? { action: 'drop' } : (kind ? { action: 'forward', kind, payload } : { action: 'forward' });
      const s = socks.get(it.sid);
      if (s) drain(s, it.dir);
      const edited = !!kind && (kind === 'b64' ? it.enc?.b64 !== payload : it.enc?.text !== payload);
      report(Object.assign({ t: 'released', id, sid: it.sid, dir: it.dir, action: action === 'drop' ? 'drop' : 'forward', edited },
        edited ? (kind === 'b64' ? { b64: payload } : { text: payload }) : {},
        it.enc ? { before: it.enc.text != null ? it.enc.text : it.enc.b64 } : {}));
      return it.decision.action;
    },
    close(sid, code, reason) { sock(sid).ws.close(code || 1000, reason || ''); return 'closing'; },
  };
  Object.defineProperty(window, ctlName, { value: ctl, enumerable: false, configurable: false, writable: false });
  let top = false;
  try { top = window === window.top; } catch (e) { /* ignore */ }
  report({ t: 'ready', ctl: ctlName, frame: { url: String(location.href).slice(0, 2000), origin: location.origin, top } });
}

export function wsHookSource() {
  return `(${chromeProxyWsHook.toString()})();`;
}
