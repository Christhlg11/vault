// Vault: μορφή αρχείου & κρυπτογράφηση.
//
// Σχήμα κλειδιών:
//   dataKey (τυχαίο 256-bit) κρυπτογραφεί τα δεδομένα με AES-256-GCM.
//   Το dataKey "τυλίγεται" (wrap) από ένα ή περισσότερα key slots:
//     - password slot: KEK = Argon2id(master password, salt)
//     - passkey slot (Face ID): KEK = HKDF(WebAuthn PRF output) – αποθηκεύεται τοπικά στη συσκευή
//   Έτσι η αλλαγή master password δεν ξανακρυπτογραφεί τα δεδομένα και δεν ακυρώνει το Face ID.

const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = globalThis.crypto.subtle;

export const FORMAT = 'pwvault';
export const VERSION = 1;
export const DEFAULT_KDF = { alg: 'argon2id', memKiB: 65536, iterations: 3, parallelism: 1 };

// ---------- helpers ----------
export function randomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}
export function b64(bytes) {
  let s = '';
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i += 0x8000) s += String.fromCharCode(...arr.subarray(i, i + 0x8000));
  return btoa(s);
}
export function unb64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
export function wipe(bytes) {
  if (bytes && bytes.fill) bytes.fill(0);
}

async function importAes(raw) {
  return subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}
async function aesEncrypt(rawKey, plain, aad) {
  const iv = randomBytes(12);
  const key = await importAes(rawKey);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, plain));
  return { iv: b64(iv), ct: b64(ct) };
}
async function aesDecrypt(rawKey, box, aad) {
  const key = await importAes(rawKey);
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv: unb64(box.iv), additionalData: enc.encode(aad) },
    key,
    unb64(box.ct)
  );
  return new Uint8Array(pt);
}

// ---------- KDF ----------
export async function deriveFromPassword(password, kdf) {
  const argon2id = globalThis.hashwasm && globalThis.hashwasm.argon2id;
  if (!argon2id) throw new Error('Argon2 library not loaded');
  const out = await argon2id({
    password: password.normalize('NFC'),
    salt: unb64(kdf.salt),
    parallelism: kdf.parallelism,
    iterations: kdf.iterations,
    memorySize: kdf.memKiB,
    hashLength: 32,
    outputType: 'binary',
  });
  return new Uint8Array(out);
}

export async function deriveFromPrf(prfOutput, info = 'pwvault-passkey-kek') {
  const base = await subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(info) },
    base,
    256
  );
  return new Uint8Array(bits);
}

// ---------- key slots ----------
export async function wrapKey(kek, dataKey, slotType) {
  return aesEncrypt(kek, dataKey, `pwvault-slot:${slotType}`);
}
export async function unwrapKey(kek, box, slotType) {
  return aesDecrypt(kek, box, `pwvault-slot:${slotType}`);
}

// ---------- payload ----------
export function emptyPayload() {
  return {
    entries: [],
    settings: { autoLockMinutes: 5, clipboardClearSeconds: 30 },
    createdAt: new Date().toISOString(),
  };
}

export async function encryptPayload(dataKey, payload) {
  return aesEncrypt(dataKey, enc.encode(JSON.stringify(payload)), `pwvault-v${VERSION}-payload`);
}
export async function decryptPayload(dataKey, box) {
  const pt = await aesDecrypt(dataKey, box, `pwvault-v${VERSION}-payload`);
  const obj = JSON.parse(dec.decode(pt));
  wipe(pt);
  return obj;
}

// ---------- vault lifecycle ----------
export async function createVault(password, kdfParams = DEFAULT_KDF) {
  const kdf = { ...kdfParams, salt: b64(randomBytes(16)) };
  const dataKey = randomBytes(32);
  const kek = await deriveFromPassword(password, kdf);
  const slot = await wrapKey(kek, dataKey, 'password');
  wipe(kek);
  const payload = emptyPayload();
  const file = {
    format: FORMAT,
    version: VERSION,
    id: b64(randomBytes(12)),
    kdf,
    passwordSlot: slot,
    payload: await encryptPayload(dataKey, payload),
    updatedAt: new Date().toISOString(),
  };
  return { file, dataKey, payload };
}

export function parseVaultFile(text) {
  let obj;
  try {
    obj = JSON.parse(text);
  } catch {
    throw new Error('Το αρχείο δεν είναι έγκυρο vault.');
  }
  if (obj.format !== FORMAT) throw new Error('Το αρχείο δεν είναι vault αυτής της εφαρμογής.');
  if (obj.version > VERSION) throw new Error('Το vault είναι από νεότερη έκδοση της εφαρμογής.');
  return obj;
}

export async function unlockWithPassword(file, password) {
  const kek = await deriveFromPassword(password, file.kdf);
  let dataKey;
  try {
    dataKey = await unwrapKey(kek, file.passwordSlot, 'password');
  } catch {
    throw new Error('Λάθος master password.');
  } finally {
    wipe(kek);
  }
  const payload = await decryptPayload(dataKey, file.payload);
  return { dataKey, payload };
}

export async function unlockWithDataKey(file, dataKey) {
  const payload = await decryptPayload(dataKey, file.payload);
  return { dataKey, payload };
}

export async function sealVault(file, dataKey, payload) {
  return {
    ...file,
    payload: await encryptPayload(dataKey, payload),
    updatedAt: new Date().toISOString(),
  };
}

export async function changePassword(file, dataKey, newPassword, kdfParams = DEFAULT_KDF) {
  const kdf = { ...kdfParams, salt: b64(randomBytes(16)) };
  const kek = await deriveFromPassword(newPassword, kdf);
  const passwordSlot = await wrapKey(kek, dataKey, 'password');
  wipe(kek);
  return { ...file, kdf, passwordSlot, updatedAt: new Date().toISOString() };
}

export function serialize(file) {
  return JSON.stringify(file, null, 1);
}
