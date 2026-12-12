import { db } from '../db.js';
import { config } from '../config.js';
import { getJson } from '../lib/safefetch.js';
import { uuid } from '../lib/util.js';

const cache = new Map();

// Is this issuer authorised to issue this credential type?
// Local registry by default; set TRUST_REGISTRY_URL to ask an external registry instead
// (it must answer GET {url}/issuers?did=...&type=... with {"trusted": true|false, "name": "..."}).
export async function isTrusted(issuerDid, type) {
  if (config.trustRegistryUrl) {
    const key = `${issuerDid}|${type}`;
    const hit = cache.get(key);
    if (hit && Date.now() - hit.at < 60000) return hit.v;
    try {
      const r = await getJson(`${config.trustRegistryUrl}/issuers?did=${encodeURIComponent(issuerDid)}&type=${encodeURIComponent(type)}`);
      const v = { trusted: !!r.trusted, via: 'external', name: r.name || null };
      cache.set(key, { at: Date.now(), v });
      return v;
    } catch (e) {
      return { trusted: false, via: 'external', error: e.message };
    }
  }
  const row = await db.one('select issuer_name, status from trust_registry where issuer_did=$1 and credential_type=$2', [issuerDid, type]);
  return { trusted: !!row && row.status === 'active', via: 'local', name: row?.issuer_name || null, status: row?.status || 'not listed' };
}

export const listTrust = () => db.query('select * from trust_registry order by issuer_name, credential_type');

export async function addTrust({ issuerDid, issuerName, credentialType, note }) {
  const id = uuid();
  await db.query(
    `insert into trust_registry(id, issuer_did, issuer_name, credential_type, note) values($1,$2,$3,$4,$5)
     on conflict (issuer_did, credential_type) do update set status='active', issuer_name=excluded.issuer_name, note=excluded.note`,
    [id, issuerDid, issuerName, credentialType, note || null],
  );
}
export const setTrustStatus = (id, status) => db.query('update trust_registry set status=$2 where id=$1', [id, status]);
export const removeTrust = (id) => db.query('delete from trust_registry where id=$1', [id]);
