// Έλεγχος ασφαλείας: δύναμη, επαναχρησιμοποίηση, παλαιότητα, διαρροές (HIBP k-anonymity).

const COMMON = new Set(
  `123456 password 123456789 12345678 12345 qwerty 1234567 111111 1234567890 123123 abc123 1234 password1
iloveyou 1q2w3e4r 000000 qwerty123 zaq12wsx dragon sunshine princess letmein 654321 monkey 27653 1qaz2wsx
123321 qwertyuiop superman asdfghjkl football baseball welcome admin login master hello freedom whatever
trustno1 starwars passw0rd 123qwe michael shadow charlie 7777777 666666 121212 987654321 aa123456 secret
asdf1234 q1w2e3r4 qazwsx 112233 lovely 123abc password123 changeme olympiakos panathinaikos paok aek
kalimera agapi 69696969 ellada hellas`.split(/\s+/)
);

const SEQS = ['abcdefghijklmnopqrstuvwxyz', '01234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];

function hasSequence(pw, n = 4) {
  const s = pw.toLowerCase();
  for (const seq of SEQS) {
    const both = seq + ' ' + [...seq].reverse().join('');
    for (let i = 0; i + n <= s.length; i++) if (both.includes(s.slice(i, i + n))) return true;
  }
  return false;
}

// Βαθμολογία 0–4 και εκτίμηση εντροπίας.
export function strength(pw) {
  if (!pw) return { score: 0, bits: 0, label: 'Κενός' };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  const unique = new Set(pw).size;
  let bits = Math.log2(pool || 1) * Math.min(pw.length, unique * 2);
  const base = pw.toLowerCase().replace(/[^a-z]/g, '');
  if (COMMON.has(pw.toLowerCase()) || COMMON.has(base)) bits = Math.min(bits, 10);
  if (hasSequence(pw)) bits -= 12;
  if (/(.)\1{2,}/.test(pw)) bits -= 8;
  if (/^[A-Za-z]+\d{1,4}[!.?]?$/.test(pw)) bits -= 10; // "Λέξη2024!"
  bits = Math.max(0, Math.round(bits));
  const score = bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  const label = ['Πολύ αδύναμος', 'Αδύναμος', 'Μέτριος', 'Ισχυρός', 'Πολύ ισχυρός'][score];
  return { score, bits, label };
}

export function analyze(entries, now = Date.now()) {
  const byPw = new Map();
  for (const e of entries) {
    if (!e.password) continue;
    if (!byPw.has(e.password)) byPw.set(e.password, []);
    byPw.get(e.password).push(e);
  }
  const reused = [...byPw.values()].filter((g) => g.length > 1);
  const weak = entries.filter((e) => e.password && strength(e.password).score <= 1);
  const YEAR = 365 * 24 * 3600 * 1000;
  const old = entries.filter((e) => e.password && now - new Date(e.passwordChangedAt || e.createdAt).getTime() > YEAR);
  return { weak, reused, old };
}

async function sha1Hex(str) {
  const h = await globalThis.crypto.subtle.digest('SHA-1', new TextEncoder().encode(str));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

// Have I Been Pwned: στέλνονται μόνο οι 5 πρώτοι χαρακτήρες του SHA-1. Ο κωδικός δεν φεύγει ποτέ.
export async function checkPwned(entries, onProgress) {
  const results = new Map();
  const unique = [...new Set(entries.map((e) => e.password).filter(Boolean))];
  let done = 0;
  for (const pw of unique) {
    const hash = await sha1Hex(pw);
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);
    const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { 'Add-Padding': 'true' } });
    if (!res.ok) throw new Error(`HIBP: ${res.status}`);
    const text = await res.text();
    let count = 0;
    for (const line of text.split('\n')) {
      const [suf, c] = line.trim().split(':');
      if (suf === suffix) {
        count = parseInt(c, 10);
        break;
      }
    }
    results.set(pw, count);
    onProgress && onProgress(++done, unique.length);
  }
  return entries.filter((e) => results.get(e.password) > 0).map((e) => ({ entry: e, count: results.get(e.password) }));
}
