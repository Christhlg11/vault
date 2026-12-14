// Γεννήτρια κωδικών με κρυπτογραφικά ασφαλή τυχαιότητα (χωρίς modulo bias).

const SETS = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?/~',
};
const AMBIGUOUS = /[Il1O0o|`'"]/g;

function randInt(max) {
  // ομοιόμορφος ακέραιος στο [0, max)
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  do globalThis.crypto.getRandomValues(buf);
  while (buf[0] >= limit);
  return buf[0] % max;
}

export function generatePassword(opts = {}) {
  const o = { length: 20, lower: true, upper: true, digits: true, symbols: true, avoidAmbiguous: true, ...opts };
  const pools = [];
  for (const k of ['lower', 'upper', 'digits', 'symbols']) {
    if (o[k]) pools.push(o.avoidAmbiguous ? SETS[k].replace(AMBIGUOUS, '') : SETS[k]);
  }
  if (!pools.length) pools.push(SETS.lower);
  const all = pools.join('');
  const len = Math.max(o.length, pools.length);
  const chars = pools.map((p) => p[randInt(p.length)]); // τουλάχιστον ένας από κάθε κατηγορία
  while (chars.length < len) chars.push(all[randInt(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

export function poolEntropyBits(opts) {
  let size = 0;
  for (const k of ['lower', 'upper', 'digits', 'symbols']) {
    if (opts[k]) size += (opts.avoidAmbiguous ? SETS[k].replace(AMBIGUOUS, '') : SETS[k]).length;
  }
  return Math.round(opts.length * Math.log2(size || 26));
}
