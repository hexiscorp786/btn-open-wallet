import { test } from 'node:test';
import assert from 'node:assert/strict';
import process from 'node:process';
process.env.MASTER_KEY = 'test-master-key-test-master-key-123';
process.env.PUBLIC_URL = 'https://wallet.example';
process.env.BLOCK_PRIVATE_NETWORKS = 'true';
process.env.ALLOW_HTTP_OUTBOUND = 'false';

const { request } = await import('../src/lib/safefetch.js');

// Every URL a wallet fetches comes from someone else (an offer, a request, a DID). None may reach internal addresses.
for (const url of ['https://127.0.0.1/x', 'https://[::1]/x', 'https://10.0.0.5/x', 'https://192.168.1.1/x', 'https://169.254.169.254/latest/meta-data', 'http://example.com/plain-http']) {
  test(`outbound request refused: ${url}`, async () => {
    await assert.rejects(() => request(url), (e) => { assert.ok(e instanceof Error); return true; });
  });
}
