import * as V from './vault.js';
import * as S from './storage.js';
import { csvToEntries, dedupe, hostFromUrl } from './csv.js';
import { generatePassword, poolEntropyBits } from './generator.js';
import { strength, analyze, checkPwned } from './security.js';
import { webauthnAvailable, platformAuthenticatorAvailable, enrollPasskey, evaluatePrf } from './webauthn.js';

const APP_VERSION = '1.0.0';
const $app = document.getElementById('app');
const $toast = document.getElementById('toast');

const st = {
  file: null, // αποκρυπτογραφημένη επικεφαλίδα vault (το payload μένει κρυπτογραφημένο εδώ)
  dataKey: null,
  payload: null,
  writable: false,
  dir: null,
  lastModified: null,
  cached: null, // { text, loadedAt, name }
  passkeySlot: null,
  tab: 'list',
  query: '',
  folder: '',
  pwned: null,
  lastActivity: Date.now(),
  hiddenAt: null,
  clipTimer: null,
};

// ---------- ρυθμίσεις συσκευής (μη ευαίσθητες) ----------
const prefs = {
  get(k, d) {
    try {
      const v = localStorage.getItem('pv.' + k);
      return v === null ? d : JSON.parse(v);
    } catch {
      return d;
    }
  },
  set(k, v) {
    try {
      localStorage.setItem('pv.' + k, JSON.stringify(v));
    } catch {}
  },
};

// ---------- utils ----------
const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const norm = (s) =>
  String(s || '')
    .normalize('NFD')
    .replace(/\p{Diacritic}/gu, '')
    .toLowerCase()
    .replace(/ς/g, 'σ');
const fmtDate = (iso) =>
  iso ? new Date(iso).toLocaleString('el-GR', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—';
const isStandaloneIOS = /iPhone|iPad/.test(navigator.userAgent);

function toast(msg, ms = 2200) {
  $toast.textContent = msg;
  $toast.hidden = false;
  clearTimeout(toast.t);
  toast.t = setTimeout(() => ($toast.hidden = true), ms);
}

function h(html) {
  const t = document.createElement('template');
  t.innerHTML = html.trim();
  return t.content.firstElementChild;
}

function busy(btn, on, label) {
  if (!btn) return;
  if (on) {
    btn.dataset.label = btn.textContent;
    btn.textContent = label || '…';
    btn.disabled = true;
  } else {
    btn.textContent = btn.dataset.label || btn.textContent;
    btn.disabled = false;
  }
}

async function waitArgon() {
  for (let i = 0; i < 100 && !(window.hashwasm && window.hashwasm.argon2id); i++) await new Promise((r) => setTimeout(r, 50));
}

// ---------- modal / confirm ----------
function modal(inner, { onClose } = {}) {
  $toast.hidden = true;
  const el = h(`<div class="modal-backdrop"><div class="modal" role="dialog" aria-modal="true">${inner}</div></div>`);
  const close = () => {
    el.remove();
    document.removeEventListener('keydown', onKey);
    onClose && onClose();
  };
  const onKey = (e) => e.key === 'Escape' && close();
  el.addEventListener('click', (e) => {
    if (e.target === el || e.target.closest('[data-close]')) close();
  });
  document.addEventListener('keydown', onKey);
  document.body.appendChild(el);
  el.close = close;
  return el;
}

function confirmDialog(message, { ok = 'OK', cancel = 'Άκυρο', danger = false } = {}) {
  return new Promise((resolve) => {
    let answered = false;
    const m = modal(
      `<p class="confirm-msg">${esc(message)}</p>
       <div class="row end"><button class="btn" data-close>${esc(cancel)}</button>
       <button class="btn ${danger ? 'danger' : 'primary'}" data-ok>${esc(ok)}</button></div>`,
      { onClose: () => !answered && resolve(false) }
    );
    m.querySelector('[data-ok]').addEventListener('click', () => {
      answered = true;
      m.close();
      resolve(true);
    });
  });
}

// ---------- clipboard ----------
async function copy(value, what = 'Αντιγράφηκε') {
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    toast('Η αντιγραφή απέτυχε');
    return;
  }
  const secs = prefs.get('clipSeconds', 30);
  toast(secs ? `${what} · καθαρίζει σε ${secs}″` : what);
  clearTimeout(st.clipTimer);
  if (secs)
    st.clipTimer = setTimeout(() => {
      if (document.hasFocus()) navigator.clipboard.writeText('').catch(() => {});
    }, secs * 1000);
}

// ---------- auto-lock ----------
['pointerdown', 'keydown', 'touchstart', 'scroll'].forEach((ev) =>
  window.addEventListener(ev, () => (st.lastActivity = Date.now()), { passive: true, capture: true })
);
setInterval(() => {
  if (!st.dataKey) return;
  const mins = prefs.get('autoLockMinutes', 5);
  if (mins && Date.now() - st.lastActivity > mins * 60000) lock('Κλείδωσε λόγω αδράνειας');
}, 10000);
document.addEventListener('visibilitychange', () => {
  if (!st.dataKey) return;
  if (document.hidden) {
    st.hiddenAt = Date.now();
    if (!st.writable) lock(); // στο κινητό: άμεσο κλείδωμα όταν φεύγεις από την εφαρμογή
  } else if (st.hiddenAt && Date.now() - st.hiddenAt > 60000) {
    lock('Κλείδωσε όσο ήταν στο παρασκήνιο');
  }
});

function lock(msg) {
  V.wipe(st.dataKey);
  st.dataKey = null;
  st.payload = null;
  st.pwned = null;
  st.query = '';
  document.querySelectorAll('.modal-backdrop').forEach((m) => m.remove());
  if (navigator.clipboard && document.hasFocus()) navigator.clipboard.writeText('').catch(() => {});
  renderLock();
  if (msg) toast(msg);
}

// ---------- boot ----------
async function boot() {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  // ζητάμε μόνιμη αποθήκευση ώστε το iOS να μη σβήσει το τοπικό αντίγραφο / Face ID
  navigator.storage?.persist?.().catch(() => {});
  try {
    if (S.supportsFolders) st.dir = (await S.kv.get('dirHandle')) || null;
    st.cached = (await S.kv.get('cachedVault')) || null;
    st.passkeySlot = (await S.kv.get('passkeySlot')) || null;
  } catch (e) {
    console.warn(e);
  }
  if (st.dir || st.cached) renderLock();
  else renderWelcome();
}

// ---------- welcome ----------
function renderWelcome() {
  $app.innerHTML = '';
  const el = h(`<section class="card narrow">
    <div class="logo">🔐</div>
    <h1>Vault</h1>
    <p class="muted">Προσωπικός διαχειριστής κωδικών. Όλα κρυπτογραφούνται στη συσκευή σου (Argon2id + AES-256-GCM) και αποθηκεύονται σε ένα αρχείο <code>vault.pwvault</code> στο iCloud Drive.</p>
    ${
      S.supportsFolders
        ? `<button class="btn primary block" id="pick-folder">Επιλογή φακέλου στο iCloud Drive</button>
           <p class="hint">Για νέο vault διάλεξε έναν άδειο φάκελο, π.χ. <code>iCloudDrive\\Vault</code>. Αν ο φάκελος έχει ήδη vault, θα ανοίξει αυτό.</p>`
        : ''
    }
    <button class="btn ${S.supportsFolders ? '' : 'primary'} block" id="pick-file">Άνοιγμα αρχείου vault (μόνο ανάγνωση)</button>
    <p class="hint">${
      isStandaloneIOS
        ? 'Στο iPhone: πάτα το κουμπί και διάλεξε Αρχεία → iCloud Drive → Vault → vault.pwvault.'
        : 'Χρήσιμο σε συσκευές όπου ο browser δεν επιτρέπει εγγραφή σε φάκελο (iPhone, Firefox, Safari).'
    }</p>
  </section>`);
  $app.appendChild(el);
  el.querySelector('#pick-folder')?.addEventListener('click', onPickFolder);
  el.querySelector('#pick-file').addEventListener('click', onPickFile);
}

async function onPickFolder() {
  try {
    st.dir = await S.pickFolder();
    if (!(await S.ensurePermission(st.dir))) return toast('Δεν δόθηκε άδεια εγγραφής');
    const existing = await S.readFromFolder(st.dir);
    if (existing) renderLock();
    else renderCreate();
  } catch (e) {
    if (e.name !== 'AbortError') toast(e.message);
  }
}

async function onPickFile() {
  try {
    const f = await S.pickFileText();
    const parsed = V.parseVaultFile(f.text);
    if (st.cached) {
      const old = V.parseVaultFile(st.cached.text);
      if (old.id !== parsed.id && st.passkeySlot) {
        await S.kv.del('passkeySlot');
        st.passkeySlot = null;
        toast('Διαφορετικό vault: το Face ID απενεργοποιήθηκε');
      }
    }
    st.cached = { text: f.text, loadedAt: new Date().toISOString(), name: f.name, updatedAt: parsed.updatedAt };
    await S.kv.set('cachedVault', st.cached);
    renderLock();
    toast('Φορτώθηκε η έκδοση: ' + fmtDate(parsed.updatedAt));
  } catch (e) {
    if (e.message !== 'Ακυρώθηκε.') toast(e.message);
  }
}

// ---------- create ----------
function renderCreate() {
  $app.innerHTML = '';
  const el = h(`<section class="card narrow">
    <h1>Νέο vault</h1>
    <p class="muted">Φάκελος: <strong>${esc(st.dir.name)}</strong></p>
    <div class="warn">⚠️ Το master password <strong>δεν ανακτάται</strong> αν το ξεχάσεις. Δεν υπάρχει «ξέχασα τον κωδικό». Γράψ' το σε χαρτί και φύλαξέ το.</div>
    <label>Master password<input type="password" id="p1" autocomplete="new-password" minlength="12"></label>
    <div class="meter"><span></span></div><div class="hint" id="p1s">Τουλάχιστον 12 χαρακτήρες. Ιδανικά μια φράση 4–5 λέξεων.</div>
    <label>Επιβεβαίωση<input type="password" id="p2" autocomplete="new-password"></label>
    <button class="btn primary block" id="create">Δημιουργία</button>
    <button class="btn link block" id="back">Πίσω</button>
  </section>`);
  $app.appendChild(el);
  const p1 = el.querySelector('#p1');
  p1.addEventListener('input', () => setMeter(el.querySelector('.meter'), el.querySelector('#p1s'), p1.value));
  el.querySelector('#back').addEventListener('click', forgetDevice);
  el.querySelector('#create').addEventListener('click', async (ev) => {
    const a = p1.value;
    const b = el.querySelector('#p2').value;
    if (a.length < 12) return toast('Τουλάχιστον 12 χαρακτήρες');
    if (a !== b) return toast('Οι κωδικοί δεν ταιριάζουν');
    if (strength(a).score < 2 && !(await confirmDialog('Ο κωδικός είναι αδύναμος. Συνέχεια;', { ok: 'Συνέχεια' }))) return;
    busy(ev.target, true, 'Δημιουργία…');
    try {
      await waitArgon();
      const { file, dataKey, payload } = await V.createVault(a);
      st.lastModified = await S.writeToFolder(st.dir, V.serialize(file), null);
      Object.assign(st, { file, dataKey, payload, writable: true, tab: 'list' });
      renderMain();
      toast('Το vault δημιουργήθηκε');
    } catch (e) {
      toast(e.message);
      busy(ev.target, false);
    }
  });
  p1.focus();
}

function setMeter(meterEl, labelEl, pw) {
  const s = strength(pw);
  const bar = meterEl.querySelector('span');
  bar.style.width = pw ? `${(s.score + 1) * 20}%` : '0';
  bar.className = `s${s.score}`;
  if (labelEl) labelEl.textContent = pw ? `${s.label} · ~${s.bits} bits` : labelEl.textContent;
}

// ---------- lock screen ----------
async function renderLock() {
  $app.innerHTML = '';
  const mode = st.dir ? 'folder' : 'cache';
  let cachedFile = null;
  if (mode === 'cache' && st.cached) {
    try {
      cachedFile = V.parseVaultFile(st.cached.text);
    } catch {}
  }
  const passkeyOk = mode === 'cache' && st.passkeySlot && cachedFile && st.passkeySlot.vaultId === cachedFile.id;
  const el = h(`<section class="card narrow">
    <div class="logo">🔒</div>
    <h1>Vault</h1>
    <p class="muted small">${
      mode === 'folder'
        ? `Φάκελος: <strong>${esc(st.dir.name)}</strong> · επεξεργασία`
        : `Αντίγραφο από ${esc(fmtDate(st.cached?.updatedAt))} · μόνο ανάγνωση`
    }</p>
    ${passkeyOk ? `<button class="btn primary block" id="bio">Ξεκλείδωμα με Face ID</button><div class="or">ή</div>` : ''}
    <form id="f" class="stack">
      <input type="text" name="username" autocomplete="username" value="vault" class="hidden-input" tabindex="-1" aria-hidden="true">
      <input type="password" id="pw" placeholder="Master password" autocomplete="current-password" aria-label="Master password">
      <button class="btn ${passkeyOk ? '' : 'primary'} block" id="go" type="submit">Ξεκλείδωμα</button>
    </form>
    <div class="links">
      ${
        mode === 'cache'
          ? `<button class="btn link" id="reload">Φόρτωση νεότερης έκδοσης από iCloud</button>`
          : `<button class="btn link" id="chdir">Άλλος φάκελος</button>`
      }
      <button class="btn link danger-text" id="forget">Αποσύνδεση συσκευής</button>
    </div>
  </section>`);
  $app.appendChild(el);
  const pw = el.querySelector('#pw');
  el.querySelector('#f').addEventListener('submit', (e) => {
    e.preventDefault();
    unlockPassword(pw.value, el.querySelector('#go'));
  });
  el.querySelector('#bio')?.addEventListener('click', (e) => unlockBiometric(cachedFile, e.target));
  el.querySelector('#reload')?.addEventListener('click', onPickFile);
  el.querySelector('#chdir')?.addEventListener('click', onPickFolder);
  el.querySelector('#forget').addEventListener('click', forgetDevice);
  if (!passkeyOk && !isStandaloneIOS) pw.focus();
}

async function loadFileForUnlock() {
  if (st.dir) {
    if (!(await S.ensurePermission(st.dir))) throw new Error('Χρειάζεται άδεια πρόσβασης στον φάκελο');
    const r = await S.readFromFolder(st.dir);
    if (!r) throw new Error('Δεν βρέθηκε vault.pwvault στον φάκελο');
    st.lastModified = r.lastModified;
    return { file: V.parseVaultFile(r.text), writable: true };
  }
  return { file: V.parseVaultFile(st.cached.text), writable: false };
}

async function unlockPassword(password, btn) {
  if (!password) return;
  busy(btn, true, 'Ξεκλείδωμα…');
  try {
    await waitArgon();
    const { file, writable } = await loadFileForUnlock();
    const { dataKey, payload } = await V.unlockWithPassword(file, password);
    Object.assign(st, { file, dataKey, payload, writable, tab: 'list', lastActivity: Date.now() });
    renderMain();
  } catch (e) {
    busy(btn, false);
    toast(e.message);
    const pw = document.getElementById('pw');
    if (pw) {
      pw.value = '';
      pw.classList.add('shake');
      setTimeout(() => pw.classList.remove('shake'), 400);
    }
  }
}

async function unlockBiometric(file, btn) {
  busy(btn, true, 'Face ID…');
  try {
    const slot = st.passkeySlot;
    const prf = await evaluatePrf(slot.credId, slot.prfSalt);
    const kek = await V.deriveFromPrf(prf);
    V.wipe(prf);
    const dataKey = await V.unwrapKey(kek, slot.box, 'passkey');
    V.wipe(kek);
    const { payload } = await V.unlockWithDataKey(file, dataKey);
    Object.assign(st, { file, dataKey, payload, writable: false, tab: 'list', lastActivity: Date.now() });
    renderMain();
  } catch (e) {
    busy(btn, false);
    toast(e.name === 'NotAllowedError' ? 'Ακυρώθηκε' : 'Αποτυχία Face ID — χρησιμοποίησε το master password');
  }
}

async function forgetDevice() {
  if (!(await confirmDialog('Θα διαγραφούν από αυτή τη συσκευή η σύνδεση φακέλου, το αποθηκευμένο αντίγραφο και το Face ID. Το αρχείο στο iCloud δεν αγγίζεται.', { ok: 'Αποσύνδεση', danger: true })))
    return;
  await Promise.all(['dirHandle', 'cachedVault', 'passkeySlot'].map((k) => S.kv.del(k)));
  Object.assign(st, { dir: null, cached: null, passkeySlot: null });
  lock();
  renderWelcome();
}

// ---------- persistence ----------
async function persist(msg = 'Αποθηκεύτηκε') {
  if (!st.writable) return toast('Μόνο ανάγνωση σε αυτή τη συσκευή');
  const newFile = await V.sealVault(st.file, st.dataKey, st.payload);
  const text = V.serialize(newFile);
  try {
    if (!(await S.ensurePermission(st.dir))) throw new Error('Χάθηκε η άδεια πρόσβασης στον φάκελο');
    st.lastModified = await S.writeToFolder(st.dir, text, st.lastModified);
  } catch (e) {
    if (e instanceof S.ConflictError) {
      const force = await confirmDialog(
        'Το αρχείο άλλαξε από άλλη συσκευή αφότου το άνοιξες. Αντικατάσταση με τη δική σου έκδοση; (η άλλη κρατιέται στο backups/)',
        { ok: 'Αντικατάσταση', cancel: 'Κλείδωμα & επαναφόρτωση', danger: true }
      );
      if (!force) return lock('Ξεκλείδωσε ξανά για να φορτωθεί η νεότερη έκδοση');
      st.lastModified = await S.writeToFolder(st.dir, text, st.lastModified, { force: true });
    } else {
      toast('Σφάλμα αποθήκευσης: ' + e.message, 4000);
      throw e;
    }
  }
  st.file = newFile;
  toast(msg);
}

// ---------- main ----------
const TABS = [
  ['list', '🔑', 'Κωδικοί'],
  ['gen', '🎲', 'Γεννήτρια'],
  ['sec', '🛡️', 'Ασφάλεια'],
  ['set', '⚙️', 'Ρυθμίσεις'],
];

function renderMain() {
  $app.innerHTML = '';
  const shell = h(`<div class="shell">
    <header class="topbar"><h1>Vault</h1>
      <button class="btn icon" id="lock" title="Κλείδωμα" aria-label="Κλείδωμα">🔒</button></header>
    <div id="view" class="view"></div>
    <nav class="tabbar">${TABS.map(
      ([id, ic, label]) => `<button data-tab="${id}" class="${st.tab === id ? 'active' : ''}"><span>${ic}</span>${label}</button>`
    ).join('')}</nav>
  </div>`);
  $app.appendChild(shell);
  shell.querySelector('#lock').addEventListener('click', () => lock());
  shell.querySelectorAll('[data-tab]').forEach((b) =>
    b.addEventListener('click', () => {
      st.tab = b.dataset.tab;
      renderMain();
    })
  );
  const view = shell.querySelector('#view');
  ({ list: viewList, gen: viewGenerator, sec: viewSecurity, set: viewSettings })[st.tab](view);
}

// ---------- list ----------
function matches(e, q) {
  if (!q) return true;
  const hay = norm([e.title, e.username, e.url, e.folder, e.notes].join(' '));
  return norm(q)
    .split(/\s+/)
    .filter(Boolean)
    .every((t) => hay.includes(t));
}

function viewList(view) {
  const entries = st.payload.entries;
  const folders = [...new Set(entries.map((e) => e.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b, 'el'));
  view.innerHTML = `
    ${
      st.writable
        ? ''
        : `<div class="banner">Μόνο ανάγνωση · έκδοση ${esc(fmtDate(st.file.updatedAt))}</div>`
    }
    <div class="searchbar">
      <input type="search" id="q" placeholder="Αναζήτηση (${entries.length})" value="${esc(st.query)}" autocomplete="off" autocapitalize="off" spellcheck="false">
      ${st.writable ? `<button class="btn primary" id="add">+ Νέος</button>` : ''}
    </div>
    ${
      folders.length
        ? `<div class="chips"><button class="chip ${st.folder ? '' : 'active'}" data-f="">Όλα</button>${folders
            .map((f) => `<button class="chip ${st.folder === f ? 'active' : ''}" data-f="${esc(f)}">${esc(f)}</button>`)
            .join('')}</div>`
        : ''
    }
    <ul class="list" id="list"></ul>`;
  const q = view.querySelector('#q');
  const draw = () => {
    const list = view.querySelector('#list');
    const items = entries
      .filter((e) => (!st.folder || e.folder === st.folder) && matches(e, st.query))
      .sort((a, b) => a.title.localeCompare(b.title, 'el'));
    list.innerHTML = items.length
      ? items
          .map(
            (e) => `<li data-id="${esc(e.id)}">
        <div class="avatar">${esc((e.title || '?').trim().charAt(0).toUpperCase())}</div>
        <div class="grow"><div class="title">${esc(e.title)}</div><div class="sub">${esc(e.username || hostFromUrl(e.url) || '')}</div></div>
        ${e.username ? `<button class="btn icon" data-cu="${esc(e.id)}" title="Αντιγραφή username" aria-label="Αντιγραφή username">👤</button>` : ''}
        <button class="btn icon" data-cp="${esc(e.id)}" title="Αντιγραφή κωδικού" aria-label="Αντιγραφή κωδικού">📋</button>
      </li>`
          )
          .join('')
      : `<li class="empty">${entries.length ? 'Δεν βρέθηκε τίποτα' : st.writable ? 'Κανένας κωδικός ακόμα. Πάτα «+ Νέος» ή κάνε import από Ρυθμίσεις.' : 'Το vault είναι άδειο'}</li>`;
  };
  draw();
  q.addEventListener('input', () => {
    st.query = q.value;
    draw();
  });
  if (!isStandaloneIOS) q.focus();
  view.querySelectorAll('[data-f]').forEach((b) =>
    b.addEventListener('click', () => {
      st.folder = b.dataset.f;
      viewList(view);
    })
  );
  view.querySelector('#add')?.addEventListener('click', () => openEdit(null));
  view.querySelector('#list').addEventListener('click', (ev) => {
    const cp = ev.target.closest('[data-cp]');
    const cu = ev.target.closest('[data-cu]');
    const li = ev.target.closest('li[data-id]');
    const find = (id) => st.payload.entries.find((e) => e.id === id);
    if (cp) return copy(find(cp.dataset.cp).password, 'Κωδικός αντιγράφηκε');
    if (cu) return copy(find(cu.dataset.cu).username, 'Username αντιγράφηκε');
    if (li) openDetail(find(li.dataset.id));
  });
}

// ---------- detail ----------
function safeUrl(u) {
  if (!u) return null;
  try {
    const url = new URL(u.includes('://') ? u : `https://${u}`);
    return ['http:', 'https:'].includes(url.protocol) ? url.href : null;
  } catch {
    return null;
  }
}

function openDetail(e) {
  const s = strength(e.password);
  const href = safeUrl(e.url);
  const m = modal(`
    <div class="modal-head"><h2>${esc(e.title)}</h2><button class="btn icon" data-close aria-label="Κλείσιμο">✕</button></div>
    ${field('Username', e.username, 'u')}
    <div class="field"><label>Κωδικός <span class="badge s${s.score}">${esc(s.label)}</span></label>
      <div class="row"><code class="pw grow" id="pwv">••••••••••</code>
      <button class="btn icon" id="eye" aria-label="Εμφάνιση">👁️</button>
      <button class="btn icon" data-copy="p" aria-label="Αντιγραφή">📋</button></div></div>
    ${e.url ? `<div class="field"><label>Ιστοσελίδα</label><div class="row"><span class="grow break">${href ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(e.url)}</a>` : esc(e.url)}</span><button class="btn icon" data-copy="url" aria-label="Αντιγραφή">📋</button></div></div>` : ''}
    ${e.folder ? `<div class="field"><label>Φάκελος</label><div>${esc(e.folder)}</div></div>` : ''}
    ${e.notes ? `<div class="field"><label>Σημειώσεις</label><div class="notes">${esc(e.notes)}</div></div>` : ''}
    <p class="hint">Τελευταία αλλαγή κωδικού: ${esc(fmtDate(e.passwordChangedAt || e.createdAt))}</p>
    ${
      e.history?.length
        ? `<details><summary>Παλιοί κωδικοί (${e.history.length})</summary><ul class="hist">${e.history
            .map((x) => `<li><code>${esc(x.password)}</code><span class="hint">${esc(fmtDate(x.changedAt))}</span></li>`)
            .join('')}</ul></details>`
        : ''
    }
    ${
      st.writable
        ? `<div class="row end"><button class="btn danger" id="del">Διαγραφή</button><button class="btn primary" id="edit">Επεξεργασία</button></div>`
        : ''
    }`);
  let shown = false;
  m.querySelector('#eye').addEventListener('click', () => {
    shown = !shown;
    m.querySelector('#pwv').textContent = shown ? e.password : '••••••••••';
  });
  m.querySelectorAll('[data-copy]').forEach((b) =>
    b.addEventListener('click', () => {
      const k = b.dataset.copy;
      if (k === 'p') copy(e.password, 'Κωδικός αντιγράφηκε');
      else if (k === 'u') copy(e.username, 'Username αντιγράφηκε');
      else copy(e.url, 'URL αντιγράφηκε');
    })
  );
  m.querySelector('#edit')?.addEventListener('click', () => {
    m.close();
    openEdit(e);
  });
  m.querySelector('#del')?.addEventListener('click', async () => {
    if (!(await confirmDialog(`Διαγραφή «${e.title}»;`, { ok: 'Διαγραφή', danger: true }))) return;
    st.payload.entries = st.payload.entries.filter((x) => x.id !== e.id);
    m.close();
    await persist('Διαγράφηκε');
    renderMain();
  });
}

function field(label, value, key) {
  if (!value) return '';
  return `<div class="field"><label>${label}</label><div class="row"><span class="grow break">${esc(value)}</span>
    <button class="btn icon" data-copy="${key}" aria-label="Αντιγραφή">📋</button></div></div>`;
}

// ---------- edit ----------
function openEdit(e) {
  const isNew = !e;
  const d = e || { title: '', url: '', username: '', password: generatePassword(genOpts()), folder: '', notes: '' };
  const folders = [...new Set(st.payload.entries.map((x) => x.folder).filter(Boolean))];
  const m = modal(`
    <div class="modal-head"><h2>${isNew ? 'Νέος κωδικός' : 'Επεξεργασία'}</h2><button class="btn icon" data-close aria-label="Κλείσιμο">✕</button></div>
    <form id="ef" class="stack" autocomplete="off">
      <label>Τίτλος *<input name="title" required value="${esc(d.title)}" placeholder="π.χ. Gmail"></label>
      <label>Ιστοσελίδα<input name="url" value="${esc(d.url)}" placeholder="https://..." inputmode="url" autocapitalize="off"></label>
      <label>Username / email<input name="username" value="${esc(d.username)}" autocapitalize="off" autocomplete="off"></label>
      <label>Κωδικός<div class="row"><input name="password" id="epw" type="text" class="mono grow" value="${esc(d.password)}" autocomplete="new-password" autocapitalize="off" spellcheck="false">
        <button type="button" class="btn icon" id="regen" title="Νέος τυχαίος" aria-label="Νέος τυχαίος">🎲</button></div></label>
      <div class="meter"><span></span></div><div class="hint" id="es"></div>
      <label>Φάκελος<input name="folder" list="folders" value="${esc(d.folder)}" placeholder="π.χ. Τράπεζες, Δουλειά"></label>
      <datalist id="folders">${folders.map((f) => `<option value="${esc(f)}">`).join('')}</datalist>
      <label>Σημειώσεις<textarea name="notes" rows="3">${esc(d.notes)}</textarea></label>
      <div class="row end"><button type="button" class="btn" data-close>Άκυρο</button><button class="btn primary" type="submit">Αποθήκευση</button></div>
    </form>`);
  const pw = m.querySelector('#epw');
  const upd = () => setMeter(m.querySelector('.meter'), m.querySelector('#es'), pw.value);
  upd();
  pw.addEventListener('input', upd);
  m.querySelector('#regen').addEventListener('click', () => {
    pw.value = generatePassword(genOpts());
    upd();
  });
  m.querySelector('#ef').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = Object.fromEntries(new FormData(ev.target));
    const now = new Date().toISOString();
    const vals = {
      title: fd.title.trim(),
      url: fd.url.trim(),
      username: fd.username.trim(),
      password: fd.password,
      folder: fd.folder.trim(),
      notes: fd.notes,
    };
    if (!vals.title) return toast('Χρειάζεται τίτλος');
    if (isNew) {
      st.payload.entries.push({ id: crypto.randomUUID(), ...vals, createdAt: now, updatedAt: now, passwordChangedAt: now, history: [] });
    } else {
      if (vals.password !== e.password && e.password) {
        e.history = [{ password: e.password, changedAt: e.passwordChangedAt || e.createdAt }, ...(e.history || [])].slice(0, 5);
        e.passwordChangedAt = now;
      }
      Object.assign(e, vals, { updatedAt: now });
    }
    m.close();
    await persist();
    renderMain();
  });
}

// ---------- generator ----------
function genOpts() {
  return prefs.get('gen', { length: 20, lower: true, upper: true, digits: true, symbols: true, avoidAmbiguous: true });
}

function viewGenerator(view) {
  const o = genOpts();
  view.innerHTML = `<section class="card">
    <div class="genout"><code id="out" class="mono"></code></div>
    <p class="hint center" id="bits"></p>
    <div class="row"><button class="btn block" id="again">🎲 Νέος</button><button class="btn primary block" id="cp">📋 Αντιγραφή</button></div>
    <label class="slider">Μήκος: <strong id="lv">${o.length}</strong><input type="range" id="len" min="8" max="64" value="${o.length}"></label>
    ${[
      ['upper', 'Κεφαλαία A–Z'],
      ['lower', 'Πεζά a–z'],
      ['digits', 'Αριθμοί 0–9'],
      ['symbols', 'Σύμβολα !@#…'],
      ['avoidAmbiguous', 'Χωρίς μπερδεμένους (l, 1, O, 0)'],
    ]
      .map(([k, l]) => `<label class="check"><input type="checkbox" data-k="${k}" ${o[k] ? 'checked' : ''}> ${l}</label>`)
      .join('')}
  </section>`;
  const gen = () => {
    const opts = genOpts();
    view.querySelector('#out').textContent = generatePassword(opts);
    view.querySelector('#bits').textContent = `~${poolEntropyBits(opts)} bits εντροπίας`;
  };
  gen();
  view.querySelector('#again').addEventListener('click', gen);
  view.querySelector('#cp').addEventListener('click', () => copy(view.querySelector('#out').textContent));
  view.querySelector('#len').addEventListener('input', (e) => {
    prefs.set('gen', { ...genOpts(), length: +e.target.value });
    view.querySelector('#lv').textContent = e.target.value;
    gen();
  });
  view.querySelectorAll('[data-k]').forEach((c) =>
    c.addEventListener('change', () => {
      prefs.set('gen', { ...genOpts(), [c.dataset.k]: c.checked });
      gen();
    })
  );
}

// ---------- security ----------
function viewSecurity(view) {
  const { weak, reused, old } = analyze(st.payload.entries);
  const reusedEntries = reused.flat();
  const total = st.payload.entries.length;
  const issues = new Set([...weak, ...reusedEntries, ...old, ...(st.pwned || []).map((x) => x.entry)]);
  const score = total ? Math.round(((total - issues.size) / total) * 100) : 100;
  view.innerHTML = `
    <section class="card center"><div class="score ${score >= 80 ? 'good' : score >= 50 ? 'mid' : 'bad'}">${score}%</div>
      <p class="muted">${total - issues.size} από ${total} κωδικούς χωρίς πρόβλημα</p></section>
    <div class="grid4">
      ${statCard('weak', 'Αδύναμοι', weak.length)}
      ${statCard('reused', 'Επαναλαμβάνονται', reusedEntries.length)}
      ${statCard('old', 'Παλιοί (>1 έτος)', old.length)}
      ${statCard('pwned', 'Σε διαρροές', st.pwned ? st.pwned.length : '?')}
    </div>
    <section class="card">
      <h3>Έλεγχος διαρροών</h3>
      <p class="hint">Ελέγχει στο Have I Been Pwned αν κάποιος κωδικός σου έχει εμφανιστεί σε διαρροή. Στέλνονται μόνο οι 5 πρώτοι χαρακτήρες του SHA-1 hash (k-anonymity), ποτέ ο κωδικός.</p>
      <button class="btn primary" id="hibp">Έλεγχος τώρα</button> <span class="hint" id="prog"></span>
    </section>
    <div id="details"></div>`;
  const details = view.querySelector('#details');
  const section = (title, items, extra = () => '') =>
    items.length
      ? `<section class="card"><h3>${title}</h3><ul class="list compact">${items
          .map(
            (e) =>
              `<li data-id="${esc(e.id)}"><div class="grow"><div class="title">${esc(e.title)}</div><div class="sub">${esc(e.username || '')} ${extra(e)}</div></div><span>›</span></li>`
          )
          .join('')}</ul></section>`
      : '';
  const pwnedMap = new Map((st.pwned || []).map((x) => [x.entry, x.count]));
  details.innerHTML =
    section('Σε διαρροές', st.pwned ? st.pwned.map((x) => x.entry) : [], (e) => `· ${pwnedMap.get(e).toLocaleString('el-GR')} φορές`) +
    reused
      .map((g, i) => section(`Ίδιος κωδικός — ομάδα ${i + 1}`, g))
      .join('') +
    section('Αδύναμοι', weak, (e) => `· ${strength(e.password).label}`) +
    section('Παλιοί', old, (e) => `· ${fmtDate(e.passwordChangedAt || e.createdAt)}`);
  details.addEventListener('click', (ev) => {
    const li = ev.target.closest('li[data-id]');
    if (li) openDetail(st.payload.entries.find((e) => e.id === li.dataset.id));
  });
  view.querySelector('#hibp').addEventListener('click', async (ev) => {
    busy(ev.target, true, 'Έλεγχος…');
    try {
      st.pwned = await checkPwned(st.payload.entries, (d, t) => (view.querySelector('#prog').textContent = `${d}/${t}`));
      viewSecurity(view);
      toast(st.pwned.length ? `⚠️ ${st.pwned.length} κωδικοί σε διαρροές` : 'Κανένας κωδικός σε γνωστή διαρροή');
    } catch (e) {
      busy(ev.target, false);
      toast('Αποτυχία ελέγχου: ' + e.message);
    }
  });
}

function statCard(k, label, n) {
  return `<div class="stat ${n && n !== '?' ? 'bad' : ''}"><div class="n">${n}</div><div class="l">${label}</div></div>`;
}

// ---------- settings ----------
async function viewSettings(view) {
  const bioPossible = !st.writable && webauthnAvailable() && (await platformAuthenticatorAvailable());
  const bioOn = st.passkeySlot && st.passkeySlot.vaultId === st.file.id;
  view.innerHTML = `
    <section class="card"><h3>Vault</h3>
      <p class="small">${st.payload.entries.length} κωδικοί · τελευταία αποθήκευση ${esc(fmtDate(st.file.updatedAt))}<br>
      ${st.writable ? `Φάκελος: <strong>${esc(st.dir.name)}</strong> (επεξεργασία, με αυτόματα backups)` : 'Αυτή η συσκευή: μόνο ανάγνωση'}</p>
    </section>
    <section class="card"><h3>Κλείδωμα</h3>
      <label>Αυτόματο κλείδωμα μετά από αδράνεια
        <select id="al">${[1, 2, 5, 10, 15, 30].map((n) => `<option value="${n}" ${prefs.get('autoLockMinutes', 5) === n ? 'selected' : ''}>${n} λεπτά</option>`).join('')}</select></label>
      <label>Καθαρισμός πρόχειρου μετά από
        <select id="cs">${[15, 30, 60, 0].map((n) => `<option value="${n}" ${prefs.get('clipSeconds', 30) === n ? 'selected' : ''}>${n ? n + ' δευτ.' : 'ποτέ'}</option>`).join('')}</select></label>
      ${!st.writable ? '<p class="hint">Στο κινητό κλειδώνει αμέσως μόλις βγεις από την εφαρμογή.</p>' : ''}
    </section>
    ${
      bioPossible
        ? `<section class="card"><h3>Face ID</h3>
            <p class="hint">${bioOn ? 'Ενεργό σε αυτή τη συσκευή.' : 'Ξεκλείδωμα με Face ID αντί για master password σε αυτή τη συσκευή.'}</p>
            <button class="btn ${bioOn ? 'danger' : 'primary'}" id="bio">${bioOn ? 'Απενεργοποίηση' : 'Ενεργοποίηση Face ID'}</button></section>`
        : ''
    }
    ${
      st.writable
        ? `<section class="card"><h3>Import κωδικών</h3>
            <p class="hint">CSV από Chrome, Edge, Safari, Firefox ή Bitwarden. Τα διπλότυπα παραλείπονται. Μετά το import σβήσε το CSV, γιατί δεν είναι κρυπτογραφημένο.</p>
            <button class="btn" id="imp">Επιλογή CSV</button></section>
          <section class="card"><h3>Αλλαγή master password</h3>
            <form id="cpf" class="stack">
              <input type="password" name="cur" placeholder="Τρέχων" autocomplete="current-password">
              <input type="password" name="n1" placeholder="Νέος (12+ χαρακτήρες)" autocomplete="new-password">
              <input type="password" name="n2" placeholder="Επιβεβαίωση" autocomplete="new-password">
              <button class="btn" type="submit">Αλλαγή</button></form>
            <p class="hint">Στο iPhone το Face ID συνεχίζει να δουλεύει. Για τον νέο κωδικό φόρτωσε τη νέα έκδοση του αρχείου.</p></section>`
        : ''
    }
    <section class="card"><h3>Αντίγραφα</h3>
      <button class="btn" id="bk">Λήψη κρυπτογραφημένου αντιγράφου</button>
      <button class="btn danger" id="csv">Εξαγωγή CSV (μη κρυπτογραφημένο)</button></section>
    <section class="card"><h3>Συσκευή</h3>
      ${st.writable ? '<button class="btn" id="chdir">Αλλαγή φακέλου</button>' : '<button class="btn" id="reload">Φόρτωση νεότερης έκδοσης</button>'}
      <button class="btn danger" id="forget">Αποσύνδεση συσκευής</button>
      <p class="hint">Vault v${APP_VERSION}</p></section>`;

  view.querySelector('#al').addEventListener('change', (e) => prefs.set('autoLockMinutes', +e.target.value));
  view.querySelector('#cs').addEventListener('change', (e) => prefs.set('clipSeconds', +e.target.value));
  view.querySelector('#bio')?.addEventListener('click', async (ev) => {
    if (bioOn) {
      await S.kv.del('passkeySlot');
      st.passkeySlot = null;
      toast('Το Face ID απενεργοποιήθηκε');
      return viewSettings(view);
    }
    busy(ev.target, true, 'Face ID…');
    try {
      const { credId, prfSalt, prfOutput } = await enrollPasskey('iPhone');
      const kek = await V.deriveFromPrf(prfOutput);
      V.wipe(prfOutput);
      const box = await V.wrapKey(kek, st.dataKey, 'passkey');
      V.wipe(kek);
      st.passkeySlot = { credId, prfSalt, box, vaultId: st.file.id, createdAt: new Date().toISOString() };
      await S.kv.set('passkeySlot', st.passkeySlot);
      toast('Το Face ID ενεργοποιήθηκε');
      viewSettings(view);
    } catch (e) {
      busy(ev.target, false);
      toast(e.name === 'NotAllowedError' ? 'Ακυρώθηκε' : e.message, 4000);
    }
  });
  view.querySelector('#imp')?.addEventListener('click', async () => {
    try {
      const f = await S.pickFileText();
      const incoming = csvToEntries(f.text);
      const { fresh, dupes } = dedupe(st.payload.entries, incoming);
      if (!fresh.length) return toast(`Τίποτα νέο (${dupes} διπλότυπα)`);
      if (!(await confirmDialog(`Θα προστεθούν ${fresh.length} κωδικοί${dupes ? ` (${dupes} διπλότυπα παραλείπονται)` : ''}.`, { ok: 'Import' }))) return;
      const now = new Date().toISOString();
      for (const e of fresh) st.payload.entries.push({ id: crypto.randomUUID(), ...e, createdAt: now, updatedAt: now, passwordChangedAt: now, history: [] });
      await persist(`Προστέθηκαν ${fresh.length} κωδικοί`);
      await confirmDialog('Θυμήσου να διαγράψεις το αρχείο CSV (και από τον Κάδο), γιατί περιέχει τους κωδικούς χωρίς κρυπτογράφηση.', { ok: 'Εντάξει', cancel: 'Κλείσιμο' });
      viewSettings(view);
    } catch (e) {
      if (e.message !== 'Ακυρώθηκε.') toast(e.message, 4000);
    }
  });
  view.querySelector('#cpf')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = Object.fromEntries(new FormData(ev.target));
    if (fd.n1.length < 12) return toast('Τουλάχιστον 12 χαρακτήρες');
    if (fd.n1 !== fd.n2) return toast('Οι νέοι κωδικοί δεν ταιριάζουν');
    const btn = ev.target.querySelector('button');
    busy(btn, true, 'Αλλαγή…');
    try {
      await V.unlockWithPassword(st.file, fd.cur);
      st.file = await V.changePassword(st.file, st.dataKey, fd.n1);
      await persist('Το master password άλλαξε');
      ev.target.reset();
    } catch (e) {
      toast(e.message);
    }
    busy(btn, false);
  });
  view.querySelector('#bk').addEventListener('click', () =>
    S.download(`vault-backup-${new Date().toISOString().slice(0, 10)}.pwvault`, V.serialize(st.file))
  );
  view.querySelector('#csv').addEventListener('click', async () => {
    if (!(await confirmDialog('Το CSV θα περιέχει ΟΛΟΥΣ τους κωδικούς σε απλό κείμενο. Συνέχεια;', { ok: 'Εξαγωγή', danger: true }))) return;
    const q = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = [['name', 'url', 'username', 'password', 'note', 'folder'].join(',')].concat(
      st.payload.entries.map((e) => [e.title, e.url, e.username, e.password, e.notes, e.folder].map(q).join(','))
    );
    S.download('vault-export.csv', rows.join('\n'), 'text/csv');
  });
  view.querySelector('#chdir')?.addEventListener('click', async () => {
    lock();
    await onPickFolder();
  });
  view.querySelector('#reload')?.addEventListener('click', async () => {
    lock();
    await onPickFile();
  });
  view.querySelector('#forget').addEventListener('click', forgetDevice);
}

boot();
