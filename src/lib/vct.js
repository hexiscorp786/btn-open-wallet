// Credential type <-> SD-JWT VC "vct" mapping.
// BTN types use urn:btn:vct:<Type>. Types borrowed from another ecosystem (for example WE BUILD) keep that
// ecosystem's own vct (eu.we-build:einvoice:1, uri:eu.ebw.oid.1 ...) so their wallets and verifiers recognise them.
// The map is filled from the credential_types table at start-up and whenever a type changes.
const byType = new Map();
const byVct = new Map();

export const defaultVct = (type) => `urn:btn:vct:${type}`;
const lastSeg = (s) => String(s).split(/[:/#]/).pop();

export function setVct(type, vct) {
  const old = byType.get(type);
  if (old) byVct.delete(old);
  if (vct) { byType.set(type, vct); byVct.set(vct, type); } else byType.delete(type);
}
export function loadVctMap(rows) {
  byType.clear(); byVct.clear();
  for (const r of rows) if (r.vct) setVct(r.type, r.vct);
}
export const vctFor = (type) => byType.get(type) || defaultVct(type);
export function typeForVct(vct) {
  if (!vct) return null;
  const s = String(vct);
  if (byVct.has(s)) return byVct.get(s);
  // "<vct>#integrity" style suffixes and BTN urns
  return lastSeg(s);
}
export const vctEntries = () => [...byType.entries()].map(([type, vct]) => ({ type, vct }));

// Per-vct claim renames on the dc+sd-jwt wire (internal name -> wire name). Example: EBWOID keeps the EUID in
// "euid" inside the wallet (because "id" is the holder DID in W3C VCs) but sends it as "id", as WE BUILD expects.
const RESERVED = ['iss', 'sub', 'iat', 'nbf', 'exp', 'cnf', 'status', 'vct', 'jti', 'credential_registry'];
const outAlias = new Map();
const inAlias = new Map();
export function setDcAliases(vct, map) {
  if (!vct || !map) return;
  outAlias.set(vct, { ...map });
  inAlias.set(vct, Object.fromEntries(Object.entries(map).map(([a, b]) => [b, a])));
}
export const dcOut = (vct, n) => outAlias.get(vct)?.[n] ?? (RESERVED.includes(n) ? `x_${n}` : n);
export const dcIn = (vct, n) => inAlias.get(vct)?.[n] ?? (n.startsWith('x_') && RESERVED.includes(n.slice(2)) ? n.slice(2) : n);
