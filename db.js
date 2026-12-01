// Thin IndexedDB wrapper. Shared by background (writer) and UI (reader).
// The DB is wiped on every browser start (see background.js onStartup), so it
// behaves like a session-scoped store that can still hold large bodies.

const DB_NAME = 'chrome-proxy';
const DB_VERSION = 1;
let dbPromise = null;

export function openDB() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('entries')) db.createObjectStore('entries', { keyPath: 'id' });
      if (!db.objectStoreNames.contains('bodies')) db.createObjectStore('bodies', { keyPath: 'id' });
    };
    req.onsuccess = () => {
      const db = req.result;
      db.onversionchange = () => { db.close(); dbPromise = null; };
      resolve(db);
    };
    req.onerror = () => { dbPromise = null; reject(req.error); };
  });
  return dbPromise;
}

function done(tx) {
  return new Promise((res, rej) => {
    tx.oncomplete = () => res();
    tx.onerror = () => rej(tx.error);
    tx.onabort = () => rej(tx.error);
  });
}

function reqP(r) {
  return new Promise((res, rej) => { r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}

export async function putEntries(entries) {
  if (!entries.length) return;
  const db = await openDB();
  const tx = db.transaction('entries', 'readwrite');
  const s = tx.objectStore('entries');
  for (const e of entries) s.put(e);
  await done(tx);
}

export async function putBody(rec) {
  const db = await openDB();
  const tx = db.transaction('bodies', 'readwrite');
  tx.objectStore('bodies').put(rec);
  await done(tx);
}

export async function getBody(id) {
  const db = await openDB();
  return reqP(db.transaction('bodies').objectStore('bodies').get(id));
}

export async function getAllEntries() {
  const db = await openDB();
  return reqP(db.transaction('entries').objectStore('entries').getAll());
}

export async function deleteIds(ids, { bodiesOnly = false } = {}) {
  if (!ids.length) return;
  const db = await openDB();
  const tx = db.transaction(['entries', 'bodies'], 'readwrite');
  for (const id of ids) {
    if (!bodiesOnly) tx.objectStore('entries').delete(id);
    tx.objectStore('bodies').delete(id);
  }
  await done(tx);
}

export async function clearAll() {
  const db = await openDB();
  const tx = db.transaction(['entries', 'bodies'], 'readwrite');
  tx.objectStore('entries').clear();
  tx.objectStore('bodies').clear();
  await done(tx);
}

/** Iterate all bodies; cb(record) -> return false to stop. */
export async function scanBodies(cb) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const r = db.transaction('bodies').objectStore('bodies').openCursor();
    r.onsuccess = () => {
      const c = r.result;
      if (!c) return resolve();
      if (cb(c.value) === false) return resolve();
      c.continue();
    };
    r.onerror = () => reject(r.error);
  });
}
