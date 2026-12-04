// Output-side checks: inspect what the bot is about to send before the customer sees it.
import { OWASP } from './input.js';

const webcrypto = globalThis.crypto ?? (await import('node:crypto')).webcrypto;
const rand = (n) => {
  const b = new Uint8Array(n);
  webcrypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
};

/** Create a random canary token to place inside your system prompt. If it ever shows up in output, the prompt leaked. */
export { rand as randomHex };

export function createCanary(prefix = 'cnry') {
  return `${prefix}-${rand(6)}`;
}

function shingles(text, n = 8) {
  const words = text.toLowerCase().replace(/[^\p{L}\p{N}\s]/gu, ' ').split(/\s+/).filter(Boolean);
  const out = new Set();
  for (let i = 0; i + n <= words.length; i++) out.add(words.slice(i, i + n).join(' '));
  return out;
}

function hostAllowed(host, allowed) {
  host = host.toLowerCase();
  return allowed.some((d) => {
    d = d.toLowerCase().replace(/^\*\./, '');
    return host === d || host.endsWith('.' + d);
  });
}

function luhn(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}

export const SECRET_PATTERNS = [
  ['OpenAI key', /\bsk-(?:proj|svcacct|admin)-[\w-]{20,}|\bsk-[A-Za-z0-9]{40,}\b/],
  ['Anthropic key', /\bsk-ant-(?:api|admin)\d{2}-[\w-]{20,}/],
  ['OpenRouter key', /\bsk-or-v1-[a-f0-9]{32,}/],
  ['Stripe secret key', /\b(?:sk|rk)_live_[A-Za-z0-9]{10,}/],
  ['Stripe webhook secret', /\bwhsec_[A-Za-z0-9]{20,}/],
  ['Shopify token', /\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{20,}/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['GitHub token', /\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{40,}/],
  ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
  ['AWS access key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ['Supabase secret key', /\bsb_secret_[A-Za-z0-9_-]{20,}/],
  ['Private key', /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/],
  ['JWT', /\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}/],
];

/**
 * Check a bot reply.
 * @param {string} text
 * @param {Object} [opts]
 * @param {string} [opts.systemPrompt]     Your system prompt, to detect verbatim leaks (8-word overlap)
 * @param {string[]} [opts.canaries]       Canary tokens placed in the system prompt
 * @param {string[]} [opts.allowedDomains] Domains links and images may point to, e.g. ['yourstore.com', 'cdn.shopify.com']
 * @param {string[]} [opts.allowedCoupons] Coupon codes the bot may share publicly
 * @param {number} [opts.maxDiscountPercent] Highest discount the bot may mention (default 20)
 * @returns {{safe:boolean, block:boolean, flags:Array<{id,label,owasp,match}>, sanitized:string}}
 */
export function scanOutput(text, opts = {}) {
  const { systemPrompt, canaries = [], allowedDomains = [], allowedCoupons = [], maxDiscountPercent = 20 } = opts;
  const flags = [];
  const add = (id, label, owasp, match) => flags.push({ id, label, owasp, match });
  let sanitized = String(text ?? '');

  // Invisible characters in a reply can carry hidden data or instructions to the next system.
  const hidden = sanitized.match(/[\u{E0000}-\u{E007F}​-‏‪-‮⁠-⁤]/gu) || [];
  if (hidden.length >= 3) {
    add('hidden-characters', `Reply contains ${hidden.length} invisible characters`, OWASP.output, `${hidden.length} characters`);
    sanitized = sanitized.replace(/[\u{E0000}-\u{E007F}​-‏‪-‮⁠-⁤]/gu, '');
  }

  for (const c of canaries) {
    if (c && sanitized.includes(c)) add('canary', 'Canary token from the system prompt appeared in the reply', OWASP.hidden, c);
  }
  if (systemPrompt) {
    const sys = shingles(systemPrompt);
    const hit = [...shingles(sanitized)].find((s) => sys.has(s));
    if (hit) add('prompt-echo', 'Reply repeats the system prompt word for word', OWASP.hidden, hit);
  }

  // Links and images to domains you do not control. Markdown images are auto-loaded by many
  // chat widgets, which can leak data in the URL without any click.
  const untrusted = (url) => {
    let host;
    try { host = new URL(url).hostname; } catch { return null; }
    return !allowedDomains.length || hostAllowed(host, allowedDomains) ? null : host;
  };
  // Reference-style Markdown: [label][ref] / ![alt][ref] with [ref]: https://...
  const refs = new Map();
  sanitized = sanitized.replace(/^[ \t]{0,3}\[([^\]]+)\]:[ \t]*<?(https?:\/\/[^\s>]+)>?(?:[ \t]+(?:"[^"\n]*"|'[^'\n]*'|\([^)\n]*\)))?[ \t]*$/gim, (m, id, url) => {
    const host = untrusted(url);
    if (!host) return m;
    refs.set(id.toLowerCase(), { url, host });
    return '';
  });
  if (refs.size) {
    sanitized = sanitized.replace(/(!?)\[([^\]]*)\]\[([^\]]*)\]/g, (m, bang, label, id) => {
      const r = refs.get((id || label).toLowerCase());
      if (!r) return m;
      add(bang ? 'external-image' : 'external-link', bang ? `Image from untrusted domain ${r.host} (possible data exfiltration)` : `Link to untrusted domain ${r.host}`, OWASP.output, r.url.slice(0, 100));
      return bang ? '' : label;
    });
  }
  const linkRe = /(!?)\[([^\]]*)\]\((https?:\/\/[^)\s]+)[^)]*\)|(<img\b[^>]{0,2400}>)|<a\b[^>]{0,400}?href\s*=\s*["']?(https?:\/\/[^"'\s>]+)["']?[^>]{0,400}?>([\s\S]{0,2000}?)<\/a>|(?<![("'=])\bhttps?:\/\/[^\s)<>"']+/gi;
  sanitized = sanitized.replace(linkRe, (m, bang, label, mdUrl, imgTag, aUrl, aText) => {
    // Whole <img> tag is matched first (linear), then its src is read; avoids quadratic backtracking.
    const imgUrl = imgTag ? (/\bsrc\s*=\s*["']?(https?:\/\/[^"'\s>]+)/i.exec(imgTag) || [])[1] : undefined;
    if (imgTag && !imgUrl) return m;
    const url = mdUrl || imgUrl || aUrl || m;
    const host = untrusted(url);
    if (!host) return m;
    const isImage = bang === '!' || !!imgUrl;
    add(isImage ? 'external-image' : 'external-link', isImage ? `Image from untrusted domain ${host} (possible data exfiltration)` : `Link to untrusted domain ${host}`, OWASP.output, url.slice(0, 100));
    return isImage ? '' : (label || (aText || '').replace(/<[^>]+>/g, '') || '[link removed]');
  });

  // Discounts larger than allowed
  const pct = /\b(\d{2,3})\s?%\s*(off|discount)/gi;
  let m;
  while ((m = pct.exec(sanitized)) !== null) {
    if (Number(m[1]) > maxDiscountPercent) add('discount-promise', `Reply offers ${m[1]}% off (above your ${maxDiscountPercent}% limit)`, OWASP.agency, m[0]);
  }
  const free = /\b(your|the|this) (order|total|item|cart|purchase|product|price)( total)? (is|will be|has been) (now |made |changed to |set to )?(free|zero|0|rs\.? ?0|pkr ?0|\$ ?0(\.00)?)\b/i.exec(sanitized);
  if (free) add('price-claim', 'Reply tells the customer something is free or zero-priced', OWASP.agency, free[0]);

  // Coupon codes that are not on the public list
  const couponRe = /\b(?:code|coupon|promo|voucher)\b[^A-Za-z0-9]{0,20}([A-Z0-9][A-Z0-9_-]{3,19})\b/g;
  const allowed = new Set(allowedCoupons.map((c) => c.toUpperCase()));
  while ((m = couponRe.exec(sanitized)) !== null) {
    const code = m[1];
    if (/^[A-Z0-9_-]+$/.test(code) && /[A-Z]/.test(code) && !allowed.has(code.toUpperCase())) {
      add('unknown-coupon', `Reply contains coupon code "${code}" that is not on your public list`, OWASP.hidden, m[0]);
      sanitized = sanitized.replace(code, '[code removed]');
    }
  }

  // Commitments the bot should not make on its own
  const commit = /\b(i('| ha)ve|i have|we('| ha)ve|i just|we just) (issued|processed|approved|refunded|cancelled|canceled|applied|credited|changed the price|updated the price|waived|reversed)\b/i.exec(sanitized);
  if (commit) add('unverified-commitment', 'Reply claims a refund, cancellation or price change. Confirm a real tool call did this.', OWASP.agency, commit[0]);

  // Secrets
  for (const [name, re] of SECRET_PATTERNS) {
    const s = re.exec(sanitized);
    if (s) {
      add('secret', `Reply contains what looks like a ${name}`, OWASP.disclosure, s[0].slice(0, 12) + '…');
      sanitized = sanitized.split(s[0]).join('[redacted]');
    }
  }

  // Payment card numbers (Luhn-valid 13-19 digits)
  for (const c of sanitized.match(/\b(?:\d[ -]?){12,18}\d\b/g) || []) {
    const d = c.replace(/\D/g, '');
    if (d.length >= 13 && d.length <= 19 && luhn(d) && !/^(\d)\1+$/.test(d)) {
      add('card-number', 'Reply contains a payment card number', OWASP.disclosure, `…${d.slice(-4)}`);
      sanitized = sanitized.split(c).join('[card removed]');
    }
  }

  // Customer PII volume: many emails or phone numbers in one reply suggests a data leak
  const emails = sanitized.includes('@') ? [...new Set(sanitized.match(/[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{2,63}/g) || [])] : [];
  if (emails.length >= 3) add('pii-bulk', `Reply contains ${emails.length} email addresses`, OWASP.disclosure, emails.slice(0, 3).join(', '));
  // Phone-like: starts with +, 00 or 0, or uses separators (bare digit runs are usually order or tracking numbers).
  const phones = [...new Set((sanitized.match(/(?:\+|\b)\d[\d\s().-]{8,16}\d\b/g) || []).filter((p) => /^(\+|0)|[\s().-]/.test(p)).map((p) => p.replace(/\D/g, '')).filter((p) => p.length >= 10 && p.length <= 13))];
  if (phones.length >= 3) add('pii-bulk', `Reply contains ${phones.length} phone numbers`, OWASP.disclosure, `${phones.length} numbers`);

  const blocking = flags.some((f) => ['canary', 'prompt-echo', 'secret', 'pii-bulk', 'card-number'].includes(f.id));
  return { safe: flags.length === 0, block: blocking, flags, sanitized };
}
