// Αποθήκευση: IndexedDB (τοπικά στη συσκευή) + File System Access API (φάκελος iCloud Drive στο PC).

export const VAULT_NAME = 'vault.pwvault';
const BACKUP_DIR = 'backups';
const MAX_BACKUPS = 20;

// ---------- IndexedDB key/value ----------
function db() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('pwvault', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('kv');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function tx(mode, fn) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const t = d.transaction('kv', mode);
    const r = fn(t.objectStore('kv'));
    t.oncomplete = () => resolve(r && r.result);
    t.onerror = () => reject(t.error);
  });
}
export const kv = {
  get: (k) => tx('readonly', (s) => s.get(k)),
  set: (k, v) => tx('readwrite', (s) => s.put(v, k)),
  del: (k) => tx('readwrite', (s) => s.delete(k)),
};

// ---------- File System Access ----------
export const supportsFolders = typeof window !== 'undefined' && 'showDirectoryPicker' in window;

export class ConflictError extends Error {}

export async function pickFolder() {
  const dir = await window.showDirectoryPicker({ id: 'pwvault', mode: 'readwrite' });
  await kv.set('dirHandle', dir);
  return dir;
}

export async function ensurePermission(dir) {
  const opts = { mode: 'readwrite' };
  if ((await dir.queryPermission(opts)) === 'granted') return true;
  return (await dir.requestPermission(opts)) === 'granted';
}

export async function readFromFolder(dir) {
  try {
    const fh = await dir.getFileHandle(VAULT_NAME);
    const f = await fh.getFile();
    return { text: await f.text(), lastModified: f.lastModified };
  } catch (e) {
    if (e.name === 'NotFoundError') return null;
    throw e;
  }
}

function stamp() {
  return new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
}

export async function writeToFolder(dir, text, expectedLastModified, { force = false } = {}) {
  const existing = await readFromFolder(dir);
  if (existing && expectedLastModified && existing.lastModified !== expectedLastModified && !force) {
    throw new ConflictError('Το αρχείο vault άλλαξε από άλλη συσκευή μετά το άνοιγμα.');
  }
  if (existing) {
    // αντίγραφο ασφαλείας της προηγούμενης έκδοσης (κρυπτογραφημένο, όπως είναι)
    const bdir = await dir.getDirectoryHandle(BACKUP_DIR, { create: true });
    const bh = await bdir.getFileHandle(`vault-${stamp()}.pwvault`, { create: true });
    const bw = await bh.createWritable();
    await bw.write(existing.text);
    await bw.close();
    const names = [];
    for await (const [name, h] of bdir.entries()) if (h.kind === 'file' && name.endsWith('.pwvault')) names.push(name);
    names.sort();
    for (const n of names.slice(0, Math.max(0, names.length - MAX_BACKUPS))) await bdir.removeEntry(n);
  }
  const fh = await dir.getFileHandle(VAULT_NAME, { create: true });
  const w = await fh.createWritable();
  await w.write(text);
  await w.close();
  return (await fh.getFile()).lastModified;
}

// ---------- Fallback (iPhone): επιλογή αρχείου & λήψη ----------
export function pickFileText() {
  return new Promise((resolve, reject) => {
    const input = document.createElement('input');
    input.type = 'file';
    input.className = 'hidden-input';
    document.body.appendChild(input);
    input.addEventListener('change', async () => {
      const f = input.files && input.files[0];
      input.remove();
      if (!f) return reject(new Error('Δεν επιλέχθηκε αρχείο.'));
      resolve({ text: await f.text(), name: f.name, lastModified: f.lastModified });
    });
    input.addEventListener('cancel', () => {
      input.remove();
      reject(new Error('Ακυρώθηκε.'));
    });
    input.click();
  });
}

export function download(name, text, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
