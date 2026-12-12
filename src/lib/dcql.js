import { vctFor, typeForVct, dcOut, dcIn } from './vct.js';
import { MDOC_NS, doctypeFor, typeFromDoctype } from './mdoc.js';
// ----------------------------------------------------------------------------
// DCQL (Digital Credentials Query Language, OpenID4VP 1.0 section 6) and the older
// DIF Presentation Exchange 2.0, both turned into one internal shape:
//
//   groups: [{ group, required, purpose, alternatives: [{ id, format|null, type, claims: [{ name, path, values, required }] }] }]
//
// A group is "one thing the verifier wants" (e.g. the invoice). Its alternatives are the
// acceptable ways to send it (e.g. as SD-JWT VC, or as a JSON-LD credential).
// ----------------------------------------------------------------------------

// SD-JWT VC keeps its own claims (status, iss, exp, ...) at the top level. A business claim with the same name
// (e.g. the IEC "status") is carried as "x_status" and read back as "status".
export const DC_RESERVED = ['iss', 'sub', 'iat', 'nbf', 'exp', 'cnf', 'status', 'vct', 'jti', 'credential_registry'];
export const dcName = (n) => (DC_RESERVED.includes(n) ? `x_${n}` : n);
export const undcName = (n) => (n.startsWith('x_') && DC_RESERVED.includes(n.slice(2)) ? n.slice(2) : n);

export const FORMAT_SHORT = { 'vc+sd-jwt': '', 'dc+sd-jwt': 'dc', jwt_vc_json: 'jwt', ldp_vc: 'ldp', mso_mdoc: 'mdoc' };
export const VCT = (type) => vctFor(type);
const lastSeg = (s) => String(s).split(/[:/#]/).pop();

/** Build a standard DCQL query from a simple list [{id, type, required, claims:[{name, required}]}]. */
export function buildDcql(simple, formats = ['vc+sd-jwt']) {
  const credentials = [];
  const sets = [];
  for (const c of simple) {
    const ids = [];
    for (const f of formats) {
      const id = FORMAT_SHORT[f] ? `${c.id}.${FORMAT_SHORT[f]}` : c.id;
      ids.push(id);
      const claims = (c.claims || []).map((x) => ({ id: x.name, path: f === 'dc+sd-jwt' ? [dcOut(vctFor(c.type), x.name)] : f === 'mso_mdoc' ? [MDOC_NS, x.name] : ['credentialSubject', x.name] }));
      const req = (c.claims || []).filter((x) => x.required !== false).map((x) => x.name);
      const all = (c.claims || []).map((x) => x.name);
      credentials.push({
        id, format: f,
        meta: f === 'dc+sd-jwt' ? { vct_values: [VCT(c.type)] } : f === 'mso_mdoc' ? { doctype_value: doctypeFor(c.type) } : { type_values: [['VerifiableCredential', c.type]] },
        claims, ...(req.length !== all.length ? { claim_sets: [all, req] } : {}),
      });
    }
    sets.push({ options: ids.map((i) => [i]), required: c.required !== false, purpose: c.purpose || undefined });
  }
  return { credentials, credential_sets: sets };
}

function typeOf(cq) {
  if (cq.type) return cq.type; // BTN legacy queries
  if (cq.meta?.vct_values?.[0]) return typeForVct(cq.meta.vct_values[0]);
  const tv = cq.meta?.type_values?.[0];
  if (tv) return [].concat(tv).filter((t) => t !== 'VerifiableCredential').pop();
  if (cq.meta?.doctype_value) return typeFromDoctype(cq.meta.doctype_value);
  return null;
}
function claimsOf(cq) {
  const list = cq.claims || [];
  const sets = cq.claim_sets;
  const required = sets?.length ? new Set(sets.reduce((acc, s) => acc.filter((x) => s.includes(x)), sets[0])) : null;
  return list.map((c) => {
    const path = c.path || [c.name];
    const name = c.name || (cq.format === 'dc+sd-jwt' || cq.meta?.vct_values ? dcIn(cq.meta?.vct_values?.[0], String(path[path.length - 1])) : undcName(lastSeg(path[path.length - 1])));
    const id = c.id || name;
    return { name, path, values: c.values || null, required: required ? required.has(id) : c.required !== false };
  });
}

/** Parse a DCQL query into groups. */
export function parseDcql(dcql) {
  const creds = dcql?.credentials || [];
  if (!creds.length) throw new Error('DCQL query has no credentials');
  const byId = Object.fromEntries(creds.map((c) => [c.id, c]));
  const alt = (c) => ({ id: c.id, format: c.format || null, type: typeOf(c), claims: claimsOf(c), multiple: !!c.multiple, trustedAuthorities: c.trusted_authorities || null });
  if (!dcql.credential_sets?.length) {
    return creds.map((c) => ({ group: c.id, required: c.required !== false, purpose: null, alternatives: [alt(c)] }));
  }
  const used = new Set();
  const groups = dcql.credential_sets.map((s, i) => {
    const ids = s.options.map((o) => [].concat(o)[0]); // this wallet supports single-credential options
    ids.forEach((x) => used.add(x));
    return { group: String(ids[0]).split('.')[0] || `set${i}`, required: s.required !== false, purpose: s.purpose || null, alternatives: ids.filter((x) => byId[x]).map((x) => alt(byId[x])) };
  });
  // queries not mentioned in any set are required on their own (DCQL rule)
  for (const c of creds) if (!used.has(c.id)) groups.push({ group: c.id, required: true, purpose: null, alternatives: [alt(c)] });
  return groups;
}

/** DIF Presentation Exchange 2.0 presentation_definition -> groups (common subset). */
export function parsePresentationDefinition(pd) {
  if (!pd?.input_descriptors?.length) throw new Error('presentation_definition has no input descriptors');
  return pd.input_descriptors.map((d) => {
    let type = null;
    const claims = [];
    for (const f of d.constraints?.fields || []) {
      const p = [].concat(f.path || [])[0] || '';
      if (/\$\.(vc\.)?type$/.test(p) || p === '$.vct') {
        type = f.filter?.contains?.const || f.filter?.const || f.filter?.pattern || type;
        if (type) type = typeForVct(type);
      } else {
        const name = p.split('.').pop().replace(/[[\]'"]/g, '');
        if (name) claims.push({ name, path: [name], values: null, required: !f.optional });
      }
    }
    const fmts = Object.keys(d.format || {});
    const map = (f) => (f === 'jwt_vp_json' || f === 'jwt_vp' ? 'jwt_vc_json' : f === 'ldp_vp' ? 'ldp_vc' : f);
    return { group: d.id, required: true, purpose: d.purpose || null, alternatives: [{ id: d.id, format: fmts.length === 1 ? map(fmts[0]) : null, type, claims }] };
  });
}

/** Does this stored credential satisfy this alternative? Returns [] if yes, or reasons. */
export function mismatch(alt, row, claims) {
  const r = [];
  if (alt.type && alt.type !== row.type) r.push(`Is not a ${alt.type}`);
  if (alt.format && alt.format !== (row.format || 'vc+sd-jwt')) r.push(`Held as ${row.format}, asked as ${alt.format}`);
  for (const c of alt.claims) {
    if (c.required && !(c.name in claims)) r.push(`Does not contain ${c.name}`);
    if (c.values && c.name in claims && !c.values.includes(claims[c.name])) r.push(`${c.name} is not one of the accepted values`);
  }
  return r;
}

export const logicalId = (queryId) => String(queryId).split('.')[0];
