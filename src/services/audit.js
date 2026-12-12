import { db, j } from '../db.js';
import { sha256b64u, stableStringify } from '../lib/util.js';

// Append-only, hash-chained log. Editing or deleting any row breaks every hash after it.
export async function audit({ walletId = null, actor = 'system', action, target = null, detail: raw = {} }) {
  const ts = new Date().toISOString();
  const detail = JSON.parse(JSON.stringify(raw ?? {})); // hash exactly what is stored (dates become strings)
  try {
    await db.tx(async (t) => {
      await t.query('select pg_advisory_xact_lock(7001)');
      const prev = await t.one('select hash from audit_log order by id desc limit 1');
      const prevHash = prev?.hash || 'genesis';
      const hash = sha256b64u(prevHash + stableStringify({ ts, walletId, actor, action, target, detail }));
      await t.query(
        'insert into audit_log(ts, wallet_id, actor, action, target, detail, prev_hash, hash) values($1,$2,$3,$4,$5,$6::jsonb,$7,$8)',
        [ts, walletId, actor, action, target, j(detail), prevHash, hash],
      );
    });
  } catch (e) {
    console.error('audit write failed', e.message);
  }
}

export async function verifyAuditChain() {
  const rows = await db.query('select ts, wallet_id, actor, action, target, detail, prev_hash, hash from audit_log order by id asc');
  let prev = 'genesis';
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const ts = new Date(r.ts).toISOString();
    const want = sha256b64u(prev + stableStringify({ ts, walletId: r.wallet_id, actor: r.actor, action: r.action, target: r.target, detail: r.detail }));
    if (r.prev_hash !== prev || r.hash !== want) return { ok: false, brokenAtRow: i + 1, rows: rows.length };
    prev = r.hash;
  }
  return { ok: true, rows: rows.length };
}
