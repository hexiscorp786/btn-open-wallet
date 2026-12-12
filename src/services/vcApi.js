import crypto from 'node:crypto';
import { config } from '../config.js';
import { bad, forbidden, notFound, unauthorized } from '../lib/util.js';
import { verifyCredential } from './verify.js';
import * as issuer from './issuer.js';

// ----------------------------------------------------------------------------
// W3C Verifiable Credentials API (W3C CCG "VC API"): plain REST for web apps and back-office systems
// that do not speak OpenID4VC.
//   POST /vc-api/credentials/verify     anyone   any format BTN understands (JSON-LD, JWT, SD-JWT, mdoc)
//   POST /vc-api/presentations/verify   anyone   VP with challenge (nonce) and domain (audience)
//   POST /vc-api/credentials/issue      bearer   ldp_vc or jwt_vc_json, signed by a BTN test issuer
//   POST /vc-api/credentials/status     bearer   revoke / suspend / reinstate an issued credential
// ----------------------------------------------------------------------------

export function discovery() {
  const b = `${config.origin}/vc-api`;
  return {
    name: 'BTN Open Wallet VC API', specification: 'https://w3c-ccg.github.io/vc-api/',
    endpoints: { verifyCredential: `${b}/credentials/verify`, verifyPresentation: `${b}/presentations/verify`, issueCredential: `${b}/credentials/issue`, updateStatus: `${b}/credentials/status` },
    formats: ['ldp_vc', 'jwt_vc_json', 'vc+sd-jwt', 'dc+sd-jwt', 'mso_mdoc'], issueFormats: ['ldp_vc', 'jwt_vc_json'], cryptosuites: ['eddsa-jcs-2022', 'eddsa-rdfc-2022', 'Ed25519Signature2020'], issueEnabled: !!config.vcApiToken,
  };
}

export function requireToken(req) {
  if (!config.vcApiToken) throw forbidden('Issuing through the VC API is switched off on this server (set VC_API_TOKEN)');
  const h = String(req.headers.authorization || '');
  const tok = h.startsWith('Bearer ') ? h.slice(7) : '';
  const a = Buffer.from(tok); const b = Buffer.from(config.vcApiToken);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw unauthorized('A valid Bearer token is required');
}

// VC API result shape: { verified, checks, warnings, errors } plus BTN detail
const shape = (r) => ({
  verified: !!r.ok, status: r.status, format: r.format, type: r.type, issuer: r.issuer, holder: r.holderDid || null,
  checks: r.checks.filter((c) => c.ok && !c.warn).map((c) => c.id),
  warnings: r.checks.filter((c) => c.warn).map((c) => ({ id: c.id, message: c.detail })),
  errors: r.checks.filter((c) => !c.ok).map((c) => ({ id: c.id, message: c.detail })),
  credentialSubject: r.subject || null, results: r.checks,
});

export async function verifyCredentialApi(body = {}) {
  const vc = body.verifiableCredential ?? body.credential;
  if (!vc) throw bad('verifiableCredential is required', 'bad_request');
  const opts = body.options || {};
  return shape(await verifyCredential(vc, { allowUntrusted: !!opts.allowUntrusted, doStatus: opts.checkStatus !== false, partial: true }));
}

export async function verifyPresentationApi(body = {}) {
  const vp = body.verifiablePresentation ?? body.presentation;
  if (!vp) throw bad('verifiablePresentation is required', 'bad_request');
  const { challenge, domain } = body.options || {};
  if (!challenge || !domain) throw bad('options.challenge (nonce) and options.domain (audience) are required to check holder binding', 'bad_request');
  return shape(await verifyCredential(vp, { expectKb: { aud: domain, nonce: challenge, responseUri: body.options?.responseUri }, partial: true }));
}

export async function issueApi(body = {}) {
  const c = body.credential || {};
  const o = body.options || {};
  const types = [].concat(c.type || []).filter((t) => t !== 'VerifiableCredential');
  if (types.length !== 1) throw bad('credential.type must name one BTN credential type besides VerifiableCredential', 'bad_request');
  const issuerDid = typeof c.issuer === 'string' ? c.issuer : c.issuer?.id;
  const iss = o.issuer ? await issuer.getIssuerBySlug(String(o.issuer)) : issuerDid ? await issuer.getIssuerByDid(issuerDid) : null;
  if (!iss) throw notFound('Issuer not found: give credential.issuer (a BTN issuer DID) or options.issuer (its short name)');
  const out = await issuer.issueDirect(iss, { type: types[0], subject: c.credentialSubject, format: o.format || 'ldp_vc', validityDays: o.validityDays, ldpSuite: o.cryptosuite });
  return { verifiableCredential: out.credential, id: out.jti, format: o.format || 'ldp_vc' };
}

export async function statusApi(body = {}) {
  const jti = String(body.credentialId || '');
  const r = await issuer.issuedByJti(jti);
  if (!r) throw notFound('No credential with that id was issued here');
  const want = body.status || body.credentialStatus?.[0]?.status;
  if (want === 'revoked') await issuer.revokeIssued(r.issuer_id, r.id, body.reason || 'revoked via VC API', 'vc-api');
  else if (want === 'suspended') await issuer.suspendIssued(r.issuer_id, r.id, true, 'vc-api');
  else if (want === 'active') await issuer.suspendIssued(r.issuer_id, r.id, false, 'vc-api');
  else throw bad('status must be revoked, suspended or active', 'bad_request');
  return { credentialId: jti, status: want };
}
