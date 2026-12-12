// Browser side of passkeys (WebAuthn), without a library: base64url <-> ArrayBuffer and JSON shapes.
const b2a = (b64) => { const s = atob(b64.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(b64.length / 4) * 4, '=')); const u = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i); return u.buffer; };
const a2b = (buf) => { const u = new Uint8Array(buf); let s = ''; for (const x of u) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };

export const passkeysSupported = () => !!(window.PublicKeyCredential && navigator.credentials?.create);

export async function createPasskey(o) {
  const cred = await navigator.credentials.create({ publicKey: { ...o, challenge: b2a(o.challenge), user: { ...o.user, id: b2a(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: b2a(c.id) })) } });
  return { id: cred.id, rawId: a2b(cred.rawId), type: cred.type, clientExtensionResults: cred.getClientExtensionResults?.() || {},
    response: { clientDataJSON: a2b(cred.response.clientDataJSON), attestationObject: a2b(cred.response.attestationObject), transports: cred.response.getTransports?.() || [] } };
}

export async function usePasskey(o) {
  const cred = await navigator.credentials.get({ publicKey: { ...o, challenge: b2a(o.challenge), allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: b2a(c.id) })) } });
  return { id: cred.id, rawId: a2b(cred.rawId), type: cred.type, clientExtensionResults: cred.getClientExtensionResults?.() || {},
    response: { authenticatorData: a2b(cred.response.authenticatorData), clientDataJSON: a2b(cred.response.clientDataJSON), signature: a2b(cred.response.signature), userHandle: cred.response.userHandle ? a2b(cred.response.userHandle) : undefined } };
}
