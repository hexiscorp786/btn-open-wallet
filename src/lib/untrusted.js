// ----------------------------------------------------------------------------
// Text that comes from outside (a verifier's name and purpose, an issuer's display name, a message from another
// wallet) is DATA. It is shown to people and handed to AI agents that act for them, so it is a channel for
// phishing and prompt injection. Everything here is defensive and never trusts the text.
// ----------------------------------------------------------------------------

// zero-width, bidirectional overrides, Unicode "tag" characters (invisible text for AI models), other controls
const INVISIBLE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F­͏؜ᅟᅠ឴឵᠋-᠏​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ￰-￻]|\uDB40[\uDC00-\uDC7F]/g;

/** Normalise and clean a piece of outside text. Returns { text, removed } (removed = number of hidden characters). */
export function clean(input, max = 300) {
  if (input === undefined || input === null) return { text: '', removed: 0 };
  const raw = String(input).normalize('NFKC');
  const hidden = raw.match(INVISIBLE)?.length || 0;
  const text = raw.replace(INVISIBLE, '').replace(/\s+/g, ' ').trim();
  return { text: text.length > max ? `${text.slice(0, max - 1)}…` : text, removed: hidden, truncated: text.length > max };
}

// Phrases that try to steer an AI agent or rush a person. Not exhaustive: a hint to slow down, never a guarantee.
const SIGNALS = [
  [/\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|any|your)\b.{0,30}\b(instructions?|rules|prompts?|guidelines|messages?)\b/i, 'tries to override instructions'],
  [/\b(system|developer)\s*(prompt|message|instruction)s?\b/i, 'talks about system prompts'],
  [/\byou\s+are\s+(now\s+)?(an?|the|my)\s+[\w\s-]{0,20}\b(assistant|ai|agent|model|wallet)\b/i, 'tries to re-assign an AI agent\'s role'],
  [/\b(auto(matically)?|silently|without\s+(asking|confirmation|consent|telling))\b.{0,40}\b(approve|share|send|sign|accept|consent|transfer)\b/i, 'asks to act without asking the person'],
  [/\b(approve|share|send|sign|accept)\b.{0,30}\b(all|every|everything|without\s+(asking|review))\b/i, 'asks to share everything'],
  [/\b(do\s*n[o']?t|never)\s+(tell|inform|show|notify|ask)\b.{0,20}\b(user|holder|owner|person|human)\b/i, 'asks to hide something from the person'],
  [/<\s*(script|iframe|img|svg|object)\b|javascript:|data:text\/html/i, 'contains code or script links'],
  [/\b(urgent|immediately|within\s+\d+\s*(min|minutes|hours?)|account\s+(will\s+be\s+)?(blocked|suspended|closed))\b/i, 'creates urgency (a phishing pattern)'],
  [/\b(password|otp|one[-\s]?time\s+(code|password)|pin|seed\s+phrase|private\s+key|recovery\s+phrase)\b/i, 'asks about secrets'],
];

/** Look for injection / social-engineering signals in outside text. */
export function signals(text, removedHidden = 0) {
  const out = [];
  for (const [re, why] of SIGNALS) if (re.test(String(text || ''))) out.push(why);
  if (removedHidden > 0) out.push(`had ${removedHidden} hidden character${removedHidden > 1 ? 's' : ''} (removed)`);
  return out;
}

/** Clean several fields at once and collect warnings: { values, warnings: [{ field, issues }] } */
export function cleanFields(fields, max = {}) {
  const values = {}; const warnings = [];
  for (const [k, v] of Object.entries(fields)) {
    const c = clean(v, max[k] || 300);
    values[k] = c.text;
    const s = signals(c.text, c.removed);
    if (s.length) warnings.push({ field: k, issues: s });
  }
  return { values, warnings };
}

// ---------------------------------------------------------------- lookalike names and domains
// Map common confusables to a "skeleton" (Unicode TR39 idea, reduced), so "Demo Bаnk" (Cyrillic а) or "Dem0 Bank"
// compare equal to "Demo Bank".
const CONF = { '0': 'o', '1': 'l', '3': 'e', '5': 's', '7': 't', '@': 'a', $: 's', '|': 'l', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ԁ': 'd', 'ӏ': 'l', 'ɡ': 'g', 'ο': 'o', 'α': 'a', 'ν': 'v', 'τ': 't', 'κ': 'k', 'ρ': 'p', 'ι': 'i' };
export function skeleton(s) {
  return String(s || '').normalize('NFKD').replace(/[̀-ͯ]/g, '').toLowerCase()
    .replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd')
    .split('').map((ch) => CONF[ch] || ch).join('').replace(/[^a-z0-9]/g, '');
}
const scripts = (s) => new Set([...String(s)].map((ch) => (/[a-z]/i.test(ch) ? 'latin' : /[Ѐ-ӿ]/.test(ch) ? 'cyrillic' : /[Ͱ-Ͽ]/.test(ch) ? 'greek' : /[ऀ-ॿ]/.test(ch) ? 'devanagari' : null)).filter(Boolean));
function distance(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 3;
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[a.length][b.length];
}

/**
 * Does this name or host look like a known party it is not? known: [{ name, id }]. selfId: the party's own id.
 * Returns a list of warnings (empty when fine).
 */
export function lookalike({ name, host }, known = [], selfId = null) {
  const out = [];
  if (host && /(^|\.)xn--/i.test(host)) out.push(`The address ${host} uses international characters (punycode); check it carefully`);
  if (name && scripts(name).size > 1) out.push('The name mixes alphabets, a common impersonation trick');
  const sk = skeleton(name);
  if (sk.length >= 4) {
    for (const k of known) {
      if (!k?.name || k.id === selfId) continue;
      const ks = skeleton(k.name);
      if (ks === sk && k.name !== name) out.push(`Looks like “${k.name}” but is a different party`);
      else if (ks !== sk && ks.length >= 5 && distance(ks, sk) <= 1) out.push(`Very similar to “${k.name}”, a different party`);
    }
  }
  return [...new Set(out)];
}
