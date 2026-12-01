// Small DOM helpers shared by UI modules.

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'html') el.innerHTML = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

let toastTimer;
export function toast(msg, ms = 1800) {
  const t = $('#toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, ms);
}

export async function copyText(text, label = 'Copied') {
  try { await navigator.clipboard.writeText(text); toast(label); }
  catch {
    const ta = h('textarea', { style: { position: 'fixed', opacity: 0 } });
    ta.value = text; document.body.append(ta); ta.select();
    document.execCommand('copy'); ta.remove(); toast(label);
  }
}

/**
 * items: [{label, key, action, danger, html}] | 'sep' | {header: 'text'} | {colors: [...], action(color)}
 */
export function showMenu(x, y, items) {
  const m = $('#ctxMenu');
  m.innerHTML = '';
  for (const it of items) {
    if (!it) continue;
    if (it === 'sep') { m.append(h('div', { class: 'sep' })); continue; }
    if (it.header) { m.append(h('div', { class: 'label', text: it.header })); continue; }
    if (it.colors) {
      const row = h('div', { class: 'colors' });
      for (const c of it.colors) {
        row.append(h('span', {
          title: c.name, style: { background: c.css },
          onclick: () => { hideMenu(); it.action(c.name); },
        }));
      }
      m.append(row);
      continue;
    }
    const item = h('div', { class: 'item' + (it.danger ? ' danger' : '') },
      h('span', it.html ? { html: it.html } : { text: it.label }),
      it.key ? h('span', { class: 'k', text: it.key }) : null);
    item.addEventListener('click', () => { hideMenu(); it.action(); });
    m.append(item);
  }
  m.hidden = false;
  const r = m.getBoundingClientRect();
  m.style.left = Math.max(4, Math.min(x, innerWidth - r.width - 4)) + 'px';
  m.style.top = Math.max(4, Math.min(y, innerHeight - r.height - 4)) + 'px';
}

export function hideMenu() { $('#ctxMenu').hidden = true; }

document.addEventListener('mousedown', (e) => { if (!e.target.closest('#ctxMenu')) hideMenu(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') hideMenu(); });
window.addEventListener('blur', hideMenu);

export function lsGet(k, d) { try { const v = localStorage.getItem(k); return v == null ? d : JSON.parse(v); } catch { return d; } }
export function lsSet(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} }

/** Make a gutter resize a CSS variable (px) on :root. */
export function makeResizer(gutter, cssVar, axis, container, { min = 80, storeKey } = {}) {
  const saved = storeKey && lsGet(storeKey);
  if (saved) document.documentElement.style.setProperty(cssVar, saved + 'px');
  gutter.addEventListener('mousedown', (e) => {
    e.preventDefault();
    const rect = container().getBoundingClientRect();
    gutter.classList.add('dragging');
    document.body.style.cursor = axis === 'y' ? 'row-resize' : 'col-resize';
    const move = (ev) => {
      let v = axis === 'y' ? ev.clientY - rect.top : ev.clientX - rect.left;
      const max = (axis === 'y' ? rect.height : rect.width) - min;
      v = Math.max(min, Math.min(max, v));
      document.documentElement.style.setProperty(cssVar, v + 'px');
      if (storeKey) lsSet(storeKey, v);
    };
    const up = () => {
      gutter.classList.remove('dragging');
      document.body.style.cursor = '';
      removeEventListener('mousemove', move);
      removeEventListener('mouseup', up);
    };
    addEventListener('mousemove', move);
    addEventListener('mouseup', up);
  });
}
