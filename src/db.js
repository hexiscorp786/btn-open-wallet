import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config } from './config.js';

const here = path.dirname(fileURLToPath(import.meta.url));

// One small interface over two engines:
//  - PostgreSQL (DATABASE_URL set)  -> production
//  - PGlite (embedded Postgres)     -> local trial and automated tests
class Db {
  async init() {
    if (config.databaseUrl) {
      const pg = (await import('pg')).default;
      this.kind = 'postgres';
      this.pool = new pg.Pool({
        connectionString: config.databaseUrl,
        ssl: config.databaseSsl ? { rejectUnauthorized: false } : undefined,
        max: Number(process.env.DB_POOL_MAX || 10),
      });
      await this.pool.query('select 1');
    } else {
      const { PGlite } = await import('@electric-sql/pglite');
      this.kind = 'pglite';
      const dir = process.env.PGLITE_MEMORY === '1' ? undefined : path.join(config.dataDir, 'pglite');
      if (dir) fs.mkdirSync(dir, { recursive: true });
      this.lite = new PGlite(dir);
      await this.lite.waitReady;
    }
    await this.migrate();
    return this;
  }

  async query(text, params = []) {
    const r = this.kind === 'postgres' ? await this.pool.query(text, params) : await this.lite.query(text, params);
    return r.rows;
  }
  async one(text, params = []) {
    const rows = await this.query(text, params);
    return rows[0] || null;
  }
  async exec(text) {
    if (this.kind === 'postgres') await this.pool.query(text);
    else await this.lite.exec(text);
  }
  // run several statements atomically; fn receives {query, one}
  async tx(fn) {
    if (this.kind === 'postgres') {
      const client = await this.pool.connect();
      try {
        await client.query('begin');
        const api = {
          query: async (t, p = []) => (await client.query(t, p)).rows,
          one: async (t, p = []) => (await client.query(t, p)).rows[0] || null,
        };
        const out = await fn(api);
        await client.query('commit');
        return out;
      } catch (e) {
        await client.query('rollback').catch(() => {});
        throw e;
      } finally {
        client.release();
      }
    }
    return this.lite.transaction(async (t) => {
      const api = {
        query: async (q, p = []) => (await t.query(q, p)).rows,
        one: async (q, p = []) => (await t.query(q, p)).rows[0] || null,
      };
      return fn(api);
    });
  }

  async migrate() {
    await this.exec('create table if not exists schema_migrations (name text primary key, applied_at timestamptz not null default now())');
    const dir = path.join(here, '..', 'migrations');
    const files = fs.readdirSync(dir).filter((f) => f.endsWith('.sql')).sort();
    for (const f of files) {
      const done = await this.one('select 1 as x from schema_migrations where name=$1', [f]);
      if (done) continue;
      await this.exec(fs.readFileSync(path.join(dir, f), 'utf8'));
      await this.query('insert into schema_migrations(name) values($1)', [f]);
      console.log(`migration applied: ${f}`);
    }
  }
  async close() {
    if (this.pool) await this.pool.end();
    if (this.lite) await this.lite.close();
  }
}

export const db = new Db();
export const j = (o) => JSON.stringify(o ?? null); // helper for jsonb params
