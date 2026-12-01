// JWT jar view: a modal listing the latest JWT per identity (iss | sub | aud) collected by the background.

import { h, toast, copyText } from './dom.js';
import { decodeJwt, expiryText } from './jwt.js';
import { loadSettings, saveSettings } from './common.js';

let modal = null;
let opts = {};

export function jarOnMessage(m) {
  const c = document.getElementById('jarCount');
  if (c) c.textContent = m.count;
  if (modal) refresh();
}

export async function initJarCount() {
  const r = await chrome.runtime.sendMessage({ type: 'jwtJar' }).catch(() => null);
  const c = document.getElementById('jarCount');
  if (!c) return;
  if (r?.ok) c.textContent = r.jar.length;
  else { c.textContent = '!'; c.title = 'The background worker does not know the JWT jar yet — reload the extension at chrome://extensions'; }
}

/** opts.onUse(token) — "Use in tab" puts the token into the active Repeater request. */
export function openJar(o = {}) {
  opts = o;
  if (modal) return;
  const list = h('div', { class: 'jar-list' });
  const collect = h('input', { type: 'checkbox' });
  const refreshCb = h('input', { type: 'checkbox' });
  loadSettings().then(s => { collect.checked = s.jwtJar; refreshCb.checked = s.jwtRefresh; });
  const setSetting = (k, v) => loadSettings().then(s => saveSettings({ ...s, [k]: v }));
  collect.addEventListener('change', () => setSetting('jwtJar', collect.checked));
  refreshCb.addEventListener('change', () => setSetting('jwtRefresh', refreshCb.checked));
  const close = () => { modal?.remove(); modal = null; document.removeEventListener('keydown', onKey); };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  document.addEventListener('keydown', onKey);
  modal = h('div', { class: 'modal-bg', onclick: (e) => { if (e.target === modal) close(); } },
    h('div', { class: 'modal jar' },
      h('div', { class: 'toolbar' },
        h('b', { text: '🔑 JWT jar' }),
        h('label', { title: 'Collect Bearer JWTs from captured requests and JWTs issued in responses' }, collect, ' Collect'),
        h('label', { title: 'Before a Repeater / AI replay, swap an older Bearer JWT for the newest one in the jar with the same issuer + sub' }, refreshCb, ' Auto-refresh in Repeater'),
        h('div', { class: 'spacer' }),
        h('button', { class: 'btn danger', text: 'Clear jar', onclick: async () => { await chrome.runtime.sendMessage({ type: 'jwtClear' }); refresh(); } }),
        h('button', { class: 'btn', text: '✕', title: 'Close (Esc)', onclick: close })),
      h('p', { class: 'muted small', text: 'Latest token per issuer + subject + audience and site, from JWTs the app sends in request headers and JWTs issued in response headers/bodies of tracked tabs. Auto-refresh only substitutes a token seen on the same site as the request. Signatures are not verified. Wiped when the browser restarts.' }),
      list));
  document.body.append(modal);
  refresh();
}

async function refresh() {
  if (!modal) return;
  const list = modal.querySelector('.jar-list');
  const r = await chrome.runtime.sendMessage({ type: 'jwtJar' }).catch(() => null);
  if (!modal) return;
  list.innerHTML = '';
  if (!r?.ok) {
    list.append(h('div', { class: 'placeholder err', text: 'The background worker is running an older version of the extension (it does not know the JWT jar). ' +
      'Reload the extension at chrome://extensions (↻ on the Chrome Proxy card), then re-track the tab — refreshing this window alone only updates the UI.' }));
    return;
  }
  const jar = r.jar || [];
  if (!jar.length) {
    const d = r.diag || {};
    const why = !r.enabled ? 'Collection is switched off (tick “Collect”).'
      : !d.requests ? 'No requests have been captured since the background worker started. Make sure the tab is tracked (and in scope), then reload it.'
      : !d.authHeaders ? `${d.requests} captured requests, none with an Authorization header and no JWT in any request header or response.`
      : `${d.authHeaders} Authorization headers seen: ${d.opaque} not a decodable JWT (opaque / encrypted token), ${d.noSub} JWTs without a sub claim (the jar groups tokens by sub).`;
    list.append(h('div', { class: 'placeholder' }, h('div', { text: 'No JWTs yet. ' + why }),
      ...(d.samples || []).map(x => h('div', { class: 'muted small mono', text: `${x.reason} — ${x.host}${x.path}  ${x.detail || ''}` }))));
    return;
  }
  const now = Date.now();
  const tbl = h('table', { class: 'kv jar-tbl' },
    h('tr', {}, ...['sub', 'site', 'issuer / audience', 'expiry', 'seen', 'from', ''].map(t => h('th', { text: t }))));
  for (const j of jar) {
    const expired = j.exp && j.exp * 1000 < now;
    const d = decodeJwt(j.token);
    tbl.append(h('tr', {},
      h('td', { text: j.sub, title: JSON.stringify(d?.payload || {}, null, 2) }),
      h('td', { text: j.site, title: 'Only substituted into requests to this site' }),
      h('td', {}, h('div', { text: j.iss || '(no iss)' }), j.aud ? h('div', { class: 'muted', text: 'aud ' + j.aud }) : null),
      h('td', { class: expired ? 'err' : 'ok', text: expiryText(j.exp, now), title: j.exp ? new Date(j.exp * 1000).toLocaleString() : '' }),
      h('td', { class: 'muted', text: `${j.seen}× · ${j.renewals || 0} renewal${j.renewals === 1 ? '' : 's'} · ${new Date(j.lastSeen).toLocaleTimeString()}` }),
      h('td', { class: 'muted', text: `${j.source === 'response' ? 'issued in response' : 'sent by app'} · ${j.host}`, title: j.url }),
      h('td', { class: 'jar-act' },
        h('button', { class: 'mini', text: 'Copy', onclick: () => copyText(j.token, 'Copied JWT') }),
        h('button', { class: 'mini', text: 'Claims', onclick: () => copyText(JSON.stringify(d, null, 2), 'Copied decoded header + claims') }),
        opts.onUse ? h('button', { class: 'mini', text: 'Use in tab', title: 'Set Authorization: Bearer <this token> in the active Repeater request', onclick: () => { if (opts.onUse(j.token)) toast('Token set in the Repeater tab'); } }) : null,
        h('button', { class: 'mini', text: '✕', title: 'Remove', onclick: async () => { await chrome.runtime.sendMessage({ type: 'jwtDelete', key: j.key }); refresh(); } }))));
  }
  list.append(tbl);
}
