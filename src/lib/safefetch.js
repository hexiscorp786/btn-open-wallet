import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import { config } from '../config.js';
import { PROFILES, pickTlsGroups } from './pqSuites.js';

// Quantum-safe transport: offer the hybrid ML-KEM key exchange groups of the active profile first on every outbound TLS 1.3
// connection (balanced: X25519MLKEM768, SecP256r1MLKEM768; high: SecP384r1MLKEM1024 first), then the classical groups, for servers
// that do not have them. Needs OpenSSL 3.5+ (Node 22.20+); on an older runtime the list is empty and TLS stays classical.
export const TLS_GROUP_LIST = pickTlsGroups(PROFILES[config.pqProfile].tls, (g) => tls.createSecureContext({ ecdhCurve: g }));
export const TLS_GROUPS = TLS_GROUP_LIST.length ? [...TLS_GROUP_LIST, 'X25519', 'P-256', 'P-384'].join(':') : null;
import dns from 'node:dns';
import net from 'node:net';

// All outbound calls (DID resolution, status lists, issuer/verifier endpoints) go through here.
// Calls to our own public URL are routed over loopback. Anything else must be https (unless
// ALLOW_HTTP_OUTBOUND) and must not resolve to a private or internal address (unless BLOCK_PRIVATE_NETWORKS=false).

const MAX_BYTES = 2 * 1024 * 1024;

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  const x = ip.toLowerCase();
  return x === '::1' || x === '::' || x.startsWith('fc') || x.startsWith('fd') || x.startsWith('fe80') || x.startsWith('::ffff:127.') || x.startsWith('::ffff:10.') || x.startsWith('::ffff:192.168.');
}

function guardedLookup(hostname, options, cb) {
  dns.lookup(hostname, { ...options, all: true }, (err, addrs) => {
    if (err) return cb(err);
    const list = Array.isArray(addrs) ? addrs : [{ address: addrs, family: 4 }];
    const ok = list.filter((a) => !isPrivateIp(a.address));
    if (!ok.length) return cb(new Error('Blocked: address is on a private or internal network'));
    if (options && options.all) return cb(null, ok);
    return cb(null, ok[0].address, ok[0].family);
  });
}

export async function request(urlStr, { method = 'GET', body, headers = {}, timeoutMs = 8000, form = false } = {}) {
  let u = new URL(urlStr);
  let local = false;
  if (u.origin === config.origin) {
    u = new URL(`http://127.0.0.1:${config.port}${u.pathname}${u.search}`);
    local = true;
  }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Only http(s) URLs are allowed');
  if (u.protocol === 'http:' && !local && !config.allowHttp) throw new Error('Plain http is not allowed for outbound calls');
  const lib = u.protocol === 'https:' ? https : http;
  const payload = body === undefined ? undefined : form ? new URLSearchParams(body).toString() : JSON.stringify(body);
  const h = { accept: 'application/json', ...headers };
  if (payload !== undefined) {
    h['content-type'] = form ? 'application/x-www-form-urlencoded' : 'application/json';
    h['content-length'] = Buffer.byteLength(payload);
  }
  const opts = { method, headers: h, timeout: timeoutMs, ...(u.protocol === 'https:' && TLS_GROUPS ? { ecdhCurve: TLS_GROUPS } : {}) };
  if (!local && config.blockPrivateNetworks) {
    const bare = u.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(bare) && isPrivateIp(bare)) throw new Error('Blocked: private address');
    opts.lookup = guardedLookup;
  }
  return new Promise((resolve, reject) => {
    const req = lib.request(u, opts, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (size > MAX_BYTES) {
          req.destroy(new Error('Response too large'));
          return;
        }
        chunks.push(c);
      });
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = text ? JSON.parse(text) : null; } catch { /* not json */ }
        resolve({ status: res.statusCode, json, text, headers: res.headers });
      });
    });
    req.on('timeout', () => req.destroy(new Error('Request timed out')));
    req.on('error', reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

export async function getJson(url, opts) {
  const r = await request(url, opts);
  if (r.status < 200 || r.status >= 300) throw new Error(`GET ${url} returned ${r.status}`);
  if (r.json === null) throw new Error(`GET ${url} did not return JSON`);
  return r.json;
}
