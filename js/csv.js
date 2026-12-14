// Import κωδικών από CSV (Chrome, Edge, Safari, Firefox, Bitwarden, 1Password, γενικό).

export function parseCsv(text) {
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else inQuotes = false;
      } else field += c;
    } else if (c === '"') inQuotes = true;
    else if (c === ',') {
      row.push(field);
      field = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else field += c;
  }
  if (field !== '' || row.length) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((v) => v.trim() !== ''));
}

const COLS = {
  title: ['name', 'title', 'login_name', 'account'],
  url: ['url', 'login_uri', 'website', 'uri', 'web site', 'hostname'],
  username: ['username', 'login_username', 'user', 'login', 'email', 'user name'],
  password: ['password', 'login_password', 'pass'],
  notes: ['note', 'notes', 'comments', 'extra'],
  folder: ['folder', 'group', 'category', 'grouping'],
};

function findCol(headers, keys) {
  for (const k of keys) {
    const i = headers.indexOf(k);
    if (i !== -1) return i;
  }
  return -1;
}

export function hostFromUrl(url) {
  if (!url) return '';
  try {
    const u = new URL(url.includes('://') ? url : `https://${url}`);
    return u.hostname.replace(/^www\./, '');
  } catch {
    return url;
  }
}

export function csvToEntries(text) {
  const rows = parseCsv(text);
  if (rows.length < 2) throw new Error('Το CSV δεν έχει εγγραφές.');
  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const idx = {};
  for (const [k, keys] of Object.entries(COLS)) idx[k] = findCol(headers, keys);
  if (idx.password === -1) throw new Error('Δεν βρέθηκε στήλη "password" στο CSV.');
  const typeCol = headers.indexOf('type');
  const out = [];
  for (const r of rows.slice(1)) {
    if (typeCol !== -1 && r[typeCol] && r[typeCol] !== 'login') continue; // Bitwarden: μόνο logins
    const get = (k) => (idx[k] === -1 ? '' : (r[idx[k]] || '').trim());
    const password = idx.password === -1 ? '' : r[idx.password] || '';
    const url = get('url');
    const username = get('username');
    if (!password && !username) continue;
    out.push({
      title: get('title') || hostFromUrl(url) || username || 'Χωρίς τίτλο',
      url,
      username,
      password,
      notes: get('notes'),
      folder: get('folder'),
    });
  }
  return out;
}

// Αφαιρεί διπλότυπα σε σχέση με τις υπάρχουσες εγγραφές (ίδιο site + username + password).
export function dedupe(existing, incoming) {
  const key = (e) => `${hostFromUrl(e.url) || e.title.toLowerCase()}|${e.username}|${e.password}`;
  const seen = new Set(existing.map(key));
  const fresh = [];
  let dupes = 0;
  for (const e of incoming) {
    const k = key(e);
    if (seen.has(k)) dupes++;
    else {
      seen.add(k);
      fresh.push(e);
    }
  }
  return { fresh, dupes };
}
