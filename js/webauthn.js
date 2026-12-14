// Face ID / Touch ID / Windows Hello μέσω passkey με την επέκταση WebAuthn PRF.
// Το PRF δίνει ένα μυστικό 32 bytes που παράγεται μέσα στο Secure Enclave μόνο μετά από βιομετρικό έλεγχο.
// Από αυτό παράγεται κλειδί που ξεκλειδώνει το dataKey. Τίποτα βιομετρικό δεν φεύγει από τη συσκευή.

import { b64, unb64, randomBytes } from './vault.js';

export function webauthnAvailable() {
  return typeof window !== 'undefined' && !!window.PublicKeyCredential && window.isSecureContext;
}

export async function platformAuthenticatorAvailable() {
  if (!webauthnAvailable()) return false;
  try {
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

function prfFirst(cred) {
  const ext = cred.getClientExtensionResults ? cred.getClientExtensionResults() : {};
  const r = ext.prf && ext.prf.results && ext.prf.results.first;
  return { enabled: ext.prf ? ext.prf.enabled : undefined, first: r ? new Uint8Array(r) : null };
}

export async function evaluatePrf(credId, prfSalt) {
  const cred = await navigator.credentials.get({
    publicKey: {
      challenge: randomBytes(32),
      rpId: location.hostname,
      allowCredentials: [{ type: 'public-key', id: unb64(credId) }],
      userVerification: 'required',
      timeout: 60000,
      extensions: { prf: { eval: { first: unb64(prfSalt) } } },
    },
  });
  const { first } = prfFirst(cred);
  if (!first) throw new Error('Η συσκευή δεν επέστρεψε PRF. Το Face ID δεν υποστηρίζεται εδώ.');
  return first;
}

// Δημιουργεί passkey και επιστρέφει { credId, prfSalt, prfOutput }.
export async function enrollPasskey(label) {
  const prfSalt = b64(randomBytes(32));
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { name: 'Password Vault', id: location.hostname },
      user: { id: randomBytes(16), name: `vault-${label}`, displayName: `Password Vault (${label})` },
      challenge: randomBytes(32),
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' },
      timeout: 60000,
      extensions: { prf: { eval: { first: unb64(prfSalt) } } },
    },
  });
  const credId = b64(new Uint8Array(cred.rawId));
  const res = prfFirst(cred);
  if (res.enabled === false) throw new Error('Αυτή η συσκευή/browser δεν υποστηρίζει PRF για passkeys.');
  // Κάποιοι browsers δίνουν το PRF μόνο σε get(): κάνουμε δεύτερο έλεγχο αν χρειάζεται.
  const prfOutput = res.first || (await evaluatePrf(credId, prfSalt));
  return { credId, prfSalt, prfOutput };
}
