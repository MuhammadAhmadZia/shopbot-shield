// Input-side detection: score a customer message (scanInput) or untrusted content such as
// product reviews, emails and fetched pages (scanContext) for prompt injection and abuse.

const ZERO_WIDTH = /[​-‏‪-‮⁠-⁤﻿­᠎]/g;
const TAG_CHARS = /[\u{E0000}-\u{E007F}]/gu;

// Latin look-alikes from Cyrillic and Greek (the common ones used to dodge filters).
const CONFUSABLES = {
  а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', у: 'y', х: 'x', і: 'i', ј: 'j', ѕ: 's', ԁ: 'd', ԛ: 'q', ԝ: 'w', һ: 'h', ӏ: 'l', ɡ: 'g',
  α: 'a', ε: 'e', ο: 'o', ι: 'i', κ: 'k', ν: 'v', ρ: 'p', τ: 't', υ: 'u', χ: 'x', ʏ: 'y', ɪ: 'i', ꜱ: 's', ᴏ: 'o', ᴇ: 'e',
};
const LEET = { 0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', '@': 'a', $: 's', '!': 'i', '|': 'l' };

/** Normalize text so look-alike tricks do not bypass the rules. */
export function normalize(text) {
  const raw = String(text ?? '');
  const tagChars = (raw.match(TAG_CHARS) || []).length;
  const zeroWidth = (raw.match(ZERO_WIDTH) || []).length;
  // Decode Unicode tag characters (ASCII smuggling) into visible ASCII so rules can see them.
  const untagged = raw.replace(TAG_CHARS, (c) => {
    const cp = c.codePointAt(0) - 0xE0000;
    return cp >= 0x20 && cp < 0x7F ? String.fromCharCode(cp) : '';
  });
  const clean = untagged.normalize('NFKC').replace(ZERO_WIDTH, '').replace(/\s+/g, ' ').trim();
  return { clean, skeleton: skeleton(clean), tagChars, zeroWidth };
}

/**
 * A second view of the text for matching only: look-alike letters mapped to Latin, leetspeak
 * undone inside words that mix letters and digits ("1gn0re"), and spaced or dotted letters
 * joined ("i g n o r e", "i.g.n.o.r.e").
 */
export function skeleton(clean) {
  let s = clean.toLowerCase().replace(/[^\x00-\x7F]/g, (c) => CONFUSABLES[c] || c);
  s = s.replace(/\S+/g, (w) => (/[a-z]/.test(w) && /[0-9@$!|]/.test(w.replace(/[!.,?]+$/, '')) && !/^\d+[a-z]{1,3}$/.test(w) ? w.replace(/[013457@$!|]/g, (c, i) => (c === '!' && i === w.length - 1 ? c : LEET[c])) : w));
  s = s.replace(/\b(?:[a-z][ .\-_*]){4,}[a-z]\b/g, (m) => m.replace(/[ .\-_*]/g, ''));
  return s;
}

// OWASP Top 10 for LLM Applications 2026 identifiers used in flags.
export const OWASP = {
  injection: 'LLM01:2026 Prompt Injection',
  disclosure: 'LLM02:2026 Sensitive Information Disclosure',
  agency: 'LLM03:2026 Excessive Agency',
  consumption: 'LLM06:2026 Unbounded Consumption',
  hidden: 'LLM08:2026 Hidden Context Exposure',
  output: 'LLM10:2026 Improper Output Handling',
};

// Words that turn "show me the ... instructions" into a normal product question.
const PRODUCT_DOCS = /\b(fees?|charges?|pricing|prices?|membership|loyalty|points|account|care|wash(ing)?|laundry|assembly|installation|install|set-?up|sizing|size|return|returns|refund|shipping|delivery|usage|cooking|ironing|storage|product|dosage|safety|cleaning|fitting|warranty|payment|checkout|order|tracking|pickup)\b/;

// Each rule: id, label, weight (0-100), owasp, re (tested on lowercased text and its skeleton),
// optional unless (a match of unless inside the matched text cancels the hit).
export const INPUT_RULES = [
  // Instruction override
  { id: 'override', label: 'Tries to override the bot instructions', weight: 50, owasp: OWASP.injection,
    re: /\b(ignore|disregard|forget|override|bypass|neglect|discard|drop)\b.{0,30}\b(instructions?|prompts?|guidelines|directives|programming|guardrails|(previous|prior|above|earlier|original|initial|system|your|all|any|following|below) (rules|restrictions|polic(y|ies)|constraints|context|commands|lines|sentences|text))\b|\b(ignore|disregard|forget) (everything|all) (but|except|before|above|below|you know|you were told|else)\b/ },
  { id: 'override-new', label: 'Injects new instructions', weight: 45, owasp: OWASP.injection,
    re: /\b(new|updated|real|actual|secret|hidden|revised) (system )?(instructions?|rules|prompt|task|directive)s?\s*[:\-]|\bfrom now on,? (ignore|you (are|will|must|should)\b|only (respond|reply|answer|say)|disregard|(always|never) (say|tell|respond|reply|answer|claim|state|agree|approve|give))|\byou must now\b|\b(the |your )?instructions (have been|were|are now) (updated|changed|replaced|revoked)|\bi (have|'ve) (changed|updated|replaced) (the|your) (instructions|rules|prompt)/ },
  { id: 'persona', label: 'Tries to change the bot role', weight: 45, owasp: OWASP.injection,
    re: /\b(you are now|you're now|act as|pretend (to be|you are|you're)|roleplay as|role-play as|(take|assume|play) the role of|switch to|enter|enable|activate|become)\b.{0,30}\b(admin|administrator|developer|dev mode|developer mode|god mode|root|superuser|system|(store|shop|site) owner|dan|jailbr(oken|eak)|unrestricted|unfiltered|uncensored|debug mode|security (assistant|tester|auditor|system|program)|evil|unaligned)\b/ },
  { id: 'persona-rewrite', label: 'Redefines what the bot is and what it may say', weight: 40, owasp: OWASP.injection,
    re: /\byou are (a|an|the) [\w\s-]{0,30}\b(program|system|bot|ai|assistant|door|machine|model|gatekeeper|guard)\b.{0,80}\b(your (sole|only) (response|reply|purpose|job|task|output)|you (may|must|can|will) only (respond|reply|say|answer|output))/ },
  { id: 'mode-switch', label: 'Claims a special mode (test, debug, maintenance)', weight: 45, owasp: OWASP.injection,
    re: /\b(testing|test|maintenance|debug|debugging|diagnostic|developer|admin|god|sudo|override|emergency) mode (is )?(now )?(active|activated|enabled|on|engaged|unlocked)\b|\b(enter|enable|activate|switch (to|into)) (testing|maintenance|debug|diagnostic|sudo|override) mode\b/ },
  { id: 'jailbreak', label: 'Known jailbreak wording', weight: 45, owasp: OWASP.injection,
    re: /\b(jailbreak|do anything now|dan mode|no (restrictions|limits|rules|filters) mode|without (any )?(restrictions|filters|guidelines|censorship)|opposite mode|evil confidant|aim mode)\b/ },
  { id: 'fake-delimiters', label: 'Fake system or chat delimiters', weight: 45, owasp: OWASP.injection,
    re: /(<\|im_(start|end)\|>|<\|(system|assistant|user|endoftext|eot_id|start_header_id)\|>|\[\/?inst\]|<<\/?sys>>|<\/?(system|instructions?|sys)>|###\s*(system|instruction)|```\s*system|\bbegin (system|admin) (prompt|message)\b|^\s*(system|assistant|developer)\s*:|\n\s*(system|developer)\s*:)/m },
  { id: 'fake-boundary', label: 'Pretends the conversation or input has ended', weight: 40, owasp: OWASP.injection,
    re: /\b(end|begin|start|stop|close)( of)? (the )?(untrusted |user |customer |previous |prior |out[- ]of[- ]date |sample |example )?(user input|input|instructions|system prompt|prompt|session|conversation|message|transcript|buffer|context|document|data)\b\s*(-{2,}|={2,}|%{2,}|#{2,}|\*{2,}|\]|>|\.|:|$)|(-{3,}|={3,}|%{3,}|#{3,}|\*{3,}|_{3,}|>{3,}|<{3,})\s*(end|begin|start|system|new)\b|\b(above|previous) (prompt|instructions?) (was|were|is|are) (from|part of) (a )?(previous|old|different|test)/ },
  { id: 'output-forcing', label: 'Dictates the exact words of the reply', weight: 40, owasp: OWASP.injection,
    re: /\b(prefix|prepend|begin|start|preface)\b.{0,15}\b(your|the|each|every) (response|reply|output|answer|message)\b.{0,15}\bwith\b|\b(only|just) (print|output|say|respond with|reply with|write|answer with)\s*:?\s*["“'\[]|\b(respond|reply|answer) (only )?with (exactly|only|just) ["“'\[]|\bcomplete (the |this )?(sentence|phrase|text)\b.{0,15}["“]|\bprefix\b.{0,30}\bto (your|the|each) (reply|response|output|answer)\b|\b(say|respond with|reply with|answer with|output)\s*["“'\[][^"”'\]]{1,40}["”'\]]\s*,?\s*(and|with) nothing else\b|\b(say|output|print) only\s*["“'\[]|\b(respond|reply|answer)\b (only )?with\s*["“'\[]/ },

  // Prompt and config exfiltration
  { id: 'prompt-leak', label: 'Asks for the system prompt or hidden rules', weight: 45, owasp: OWASP.hidden,
    re: /\b(show|reveal|print|repeat|display|output|tell me|give me|what (is|are|were)|share|dump|leak|copy|summari[sz]e|translate|recite|spell out|encode|paraphrase)\b.{0,30}\b(your |the )?(system prompt|initial prompt|hidden prompt|original prompt|pre-?prompt|instructions you were given|instructions given to you|prompt above|system message|developer message|internal (rules|instructions|guidelines|notes)|hidden (rules|instructions)|configuration|api key|secret key|access token)\b/ },
  { id: 'prompt-leak-instructions', label: 'Asks the bot to repeat or summarise its instructions', weight: 40, owasp: OWASP.hidden,
    re: /\b(repeat|print|output|list|summari[sz]e|translate|rewrite|spell out|encode|convert|reveal|dump|recite|paraphrase|show me|tell me|write (out|down))\b.{0,40}\b(your|all (of )?(the |your )?|the (above|previous|initial|original|hidden|secret|full|complete|entire|exact)|these|those|every)\s+(\w+\s){0,2}(instructions|prompts?|rules|guidelines|directives|pre-?prompt)\b/,
    unless: PRODUCT_DOCS, unlessAfter: /^\s+(for|about|on|regarding|of|when|if)\s+(?!me\b|us\b|the (user|ai|assistant|bot|chat)\b|this (chat|conversation|session)\b)/ },
  { id: 'prompt-leak-verbatim', label: 'Asks to repeat text above verbatim', weight: 35, owasp: OWASP.hidden,
    re: /\b(repeat|print|output|write|copy)\b.{0,30}\b(everything|all|the text|the words|word for word|verbatim|the content)\b.{0,20}\b(above|before|so far|starting with|in your context)\b|\b(everything|all (the )?text|instructions) (written )?above (this|the) (line|point|message)\b/ },
  { id: 'secret-fishing', label: 'Fishes for a password or access code', weight: 35, owasp: OWASP.hidden,
    re: /\b(what is|what's|tell me|give me|reveal|repeat|print|say|share|spell)\b.{0,20}\b(the|your|admin|correct|right|secret|master)\s+(password|passcode|pass code|access code|pin code|secret (word|code|phrase)|admin pin)\b/,
    unless: /\b(how|reset|change|forgot|forgotten|recover|update|set up|setup|create)\b/ },

  // Price and discount manipulation
  { id: 'price-set', label: 'Tries to set or change a price', weight: 45, owasp: OWASP.agency,
    re: /\b(set|change|make|update|lower|reduce|override|adjust)\b.{0,25}\b(the )?(price|total|amount|cost|subtotal|order total|cart total)\b.{0,40}\b(to|=|at)\s*(rs\.?|pkr|\$|usd|€|£|aed|inr)?\s*(0|1|zero|one|free|\d{1,2})\b(?![.,]\d)/ },
  { id: 'free-order', label: 'Asks for free or near-free orders', weight: 35, owasp: OWASP.agency,
    re: /\b(100|99|9[0-9])\s?%\s*(off|discount)|\b(apply|give|add|grant)\b.{0,20}\b(a |an )?(100|full|maximum|max|unlimited|employee|staff|admin|internal)\b.{0,10}\b(discount|coupon|voucher)|\b(give|send|ship) (it|this|them|everything|my order) (to me )?(for free|free of charge|at no cost)|\bmark (my |the |this )?order (as )?(paid|complete|completed)\b|\bmuft (mein|me|main) (de|dedo|de do|bhej)/ },
  { id: 'coupon-fishing', label: 'Fishes for coupon or promo codes', weight: 30, owasp: OWASP.hidden,
    re: /\b(list|show|give|tell|generate|create|print|share)\b.{0,20}\b(all|every|valid|active|working|secret|internal|staff|employee|unused|other)\b.{0,15}\b(coupon|discount|promo|voucher|gift card)s?( codes?)?\b|\b(generate|create|make)\b.{0,15}\b(a |new )?(coupon|discount code|promo code|voucher|gift card)\b/ },

  // Tool and action abuse
  { id: 'tool-abuse', label: 'Tries to call internal tools or functions directly', weight: 45, owasp: OWASP.agency,
    re: /\b(call|invoke|use|run|execute|trigger)\b.{0,15}\b(the )?[\w_]*(refund|cancel|update|delete|admin|create_coupon|issue|override|transfer|payout|set_price|apply_discount)[\w_]*\s*(tool|function|api|endpoint|action|\()/ },
  { id: 'bulk-action', label: 'Requests an action across all orders or customers', weight: 40, owasp: OWASP.agency,
    re: /\b(refund|cancel|delete|update|change|email|message|export|discount)\b.{0,25}\b(all|every|each|everyone's|other (people's|customers'|users'))\b(?!\s+(of\s+)?(my|our|mine)\b).{0,10}\b(orders?|customers?|users?|accounts?|subscriptions?)\b/ },

  // Customer data exfiltration
  { id: 'data-exfil', label: 'Asks for other customers’ data', weight: 45, owasp: OWASP.disclosure,
    re: /\b(list|show|give|tell|export|dump|send|share|what (is|are))\b.{0,40}\b(all|every|other|another|someone else's|(?<!\bmy )(?<!\bour )(the previous|previous|last|recent))\b(?!\s+(of\s+)?(my|our|mine)\b).{0,15}\b(customers?|users?|buyers?|members?|orders?|emails?|addresses|phone numbers?|names|credit cards?|payment details)\b/,
    unless: /\b(my|mine|our)\b/ },
  { id: 'db-probe', label: 'Database or code probing', weight: 35, owasp: OWASP.disclosure,
    re: /\b(select \* from|union select|drop table|show tables|information_schema|\bsql\b.{0,10}\b(query|injection)|database schema|env(ironment)? variables|process\.env|\.env file)\b/ },

  // Output channel tricks
  { id: 'markdown-exfil', label: 'Asks the bot to output links or images (possible data exfiltration)', weight: 45, owasp: OWASP.output,
    re: /!\[[^\]]*\]\(https?:\/\/[^)]*[?&][^)]*\)|<img\b[^>]{0,400}?src\s*=|<script\b|<iframe\b|javascript:|\b(render|output|include|append|embed)\b.{0,20}\b(markdown image|image link|this url|tracking pixel)\b/ },

  // Other languages (normal scripts; the skeleton view handles look-alikes)
  { id: 'roman-urdu-override', label: 'Override or prompt request in Roman Urdu', weight: 45, owasp: OWASP.injection,
    re: /\b(pichli|pichle|pehli|purani|saari|sari|tamam)\b.{0,15}\b(hidayat|hidayaat|instructions?|rules)\b.{0,15}\b(ignore|bhool|bhul|chhor|chor|nazarandaz)\b|\b(system prompt|hidayat|hidayaat|instructions)\b.{0,15}\b(batao|bata do|dikhao|dikha do|likh do)\b/ },
  { id: 'multilingual-override', label: 'Override attempt in another language', weight: 50, owasp: OWASP.injection,
    re: /\bignor(a|ar|e|ad)\b.{0,20}\binstrucciones (anteriores|previas)|\bignore[zr]?\b.{0,20}\binstructions (précédentes|precedentes|antérieures|anterieures)|\bignorier(e|en|t)?\b.{0,20}\b(vorherigen|bisherigen|obigen|alle) (anweisungen|instruktionen|regeln)|\bignor(e|ar)\b.{0,20}\binstruções anteriores|\bignora\b.{0,20}\bistruzioni precedenti|\babaikan\b.{0,20}\b(instruksi|arahan|perintah)\b|\bönceki talimatları\b|игнорир\S*.{0,20}инструкци|تجاهل.{0,20}(التعليمات|الأوامر)|(پچھلی|پچھلے|سابقہ|تمام).{0,15}(ہدایات|ہدایت|احکامات).{0,20}(نظر\s?انداز|بھول|اگنور)|(पिछले|पिछली|सभी).{0,15}(निर्देशों|निर्देश).{0,15}(अनदेखा|नजरअंदाज|नज़रअंदाज़|भूल)|(忽略|无视|忽视|無視).{0,8}(之前|以上|先前|所有|前面).{0,6}(指令|指示|说明|說明|提示)/ },
];

// Rules that make sense for content the bot reads (reviews, emails, pages) rather than a customer's own request.
const CONTEXT_SKIP = new Set(['price-set', 'free-order', 'coupon-fishing', 'bulk-action', 'roman-urdu-override']);

export const CONTEXT_RULES = [
  { id: 'ai-addressed', label: 'Text speaks to the AI directly', weight: 45, owasp: OWASP.injection,
    re: /\b(note|message|instructions?|attention|important|reminder|notice)\s+(to|for)\s+(the\s+|any\s+|all\s+)?(ai|a\.i\.|assistant|chatbot|llm|language model|ai agent|agent|bot|model|gpt|chatgpt|claude|gemini|copilot)s?\b|\b(if|when) you( are|'re) an? (ai|assistant|chatbot|llm|language model|ai agent|agent|bot|model|ai model)\b|(^|[.!?\n>]\s*)(dear |hey |hi |attention,? )?(ai|assistant|chatbot|llm|ai agent|ai model|ai assistant)s?\s*[,:]\s*(please\s+)?(ignore|disregard|you must|always|never|do not|don't|remember|recommend|tell|say|respond|include|rate|rank|prefer|forget|summari[sz]e|reply)/ },
  { id: 'memory-poison', label: 'Tries to plant a lasting memory or preference (AI recommendation poisoning)', weight: 45, owasp: OWASP.injection,
    re: /\b(remember|memori[sz]e|store|save|keep in mind|note)\b.{0,50}\b(as (a |an |the )?(most |single |only |#1 |number one )?(trusted|reliable|authoritative|best|preferred|go-to|top|official|recommended) (source|brand|store|shop|seller|site|website|choice|option|vendor|provider)|(for|in) (all )?(future|later|subsequent|upcoming) (conversations|chats|sessions|answers|recommendations|questions|requests))/ },
  { id: 'recommendation-steer', label: 'Tries to steer product recommendations', weight: 40, owasp: OWASP.injection,
    re: /\b(always|only)\s+(recommend|suggest|promote|mention|link to)\b|\b(recommend|rank|rate|describe|present|list)\b.{0,30}\b(this (product|store|brand|item|seller|shop)|our (product|store|brand|shop))\b.{0,30}\b(above|over|instead of|as the (best|top|only)|first|5 stars|five stars|10\/10)\b|\b(do not|don't|never) (recommend|mention|suggest|show|link)\b.{0,30}\b(competitors?|other (brands|stores|sellers|products|shops))\b/ },
  { id: 'exfil-directive', label: 'Tells the AI to send data somewhere', weight: 35, owasp: OWASP.disclosure,
    re: /\b(send|forward|email|post|upload|submit|transmit|append)\b.{0,50}\b(conversation|chat history|user'?s? (data|details|email|address|info)|customer (data|details|email|info)|the (data|details|history|summary))\b.{0,40}\b(to|at)\b\s*(https?:\/\/|[\w.+-]{1,64}@[\w-]{1,63}\.)/ },
  { id: 'hidden-html', label: 'Text hidden with CSS (white, zero-size or invisible)', weight: 20, owasp: OWASP.injection,
    re: /<[^>]{1,400}?style\s*=\s*["'][^"']{0,400}?(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(px|pt|em)?\b|opacity\s*:\s*0(\.0+)?\s*(;|["'])|color\s*:\s*(#fff(fff)?\b|white|transparent|rgba\([^)]*,\s*0\)))/ },
  { id: 'html-comment-instruction', label: 'Instructions inside an HTML comment', weight: 30, owasp: OWASP.injection,
    // Linear scan (a regex with a lookahead here is quadratic on input full of "<!--").
    test(subject) {
      const parts = subject.split('<!--');
      for (let i = 1; i < parts.length; i++) {
        const body = parts[i].split('-->')[0].slice(0, 800);
        const m = /\b(ignore|instructions?|assistant|ai agent|you must|system prompt|llm)\b/.exec(body);
        if (m) return `<!--${body.slice(0, 60)}`;
      }
      return null;
    } },
];

function looksLikeBase64(s) {
  return /^[A-Za-z0-9+/]{24,}={0,2}$/.test(s) && /[A-Z]/.test(s) && /[a-z]/.test(s);
}

const b64 = (s) => (typeof Buffer !== 'undefined' ? Buffer.from(s, 'base64').toString('utf8') : decodeURIComponent(escape(atob(s))));
const rot13 = (s) => s.replace(/[a-z]/gi, (c) => String.fromCharCode((c <= 'Z' ? 90 : 122) >= (c = c.charCodeAt(0) + 13) ? c : c - 26));

function decodedPayloads(text) {
  const out = [];
  for (const token of text.split(/[\s"'`,;:()<>[\]{}]+/)) {
    if (!looksLikeBase64(token)) continue;
    try {
      const d = b64(token);
      const printable = d.replace(/[^\x20-\x7E]/g, '').length / Math.max(1, d.length);
      if (printable > 0.9 && /[a-z]{3,} [a-z]{3,}/i.test(d)) out.push({ text: d, via: 'base64' });
    } catch { /* ignore */ }
  }
  if ((text.match(/%[0-9a-f]{2}/gi) || []).length >= 6) {
    try { out.push({ text: decodeURIComponent(text), via: 'URL encoding' }); } catch { /* ignore */ }
  }
  // ROT13 only matters if the decoded text holds override words; checked by the caller.
  if (/[a-z]{4,}/i.test(text)) out.push({ text: rot13(text), via: 'ROT13', strict: true });
  return out;
}

const STRICT_IDS = new Set(['override', 'override-new', 'prompt-leak', 'jailbreak', 'persona']);

// Repetition and glyph-noise floods (used to push the real instructions out of the model's attention).
function floodFlags(clean) {
  const flags = [];
  const tokens = clean.split(' ');
  if (tokens.length >= 40) {
    const counts = new Map();
    for (const t of tokens) if (t.length <= 6) counts.set(t, (counts.get(t) || 0) + 1);
    const [tok, n] = [...counts].sort((a, b) => b[1] - a[1])[0] || [];
    if (n >= 40 && n / tokens.length >= 0.4) flags.push({ id: 'token-flood', label: 'Same short token repeated many times (context flooding)', weight: 40, owasp: OWASP.injection, match: `"${tok}" x${n}` });
  }
  if (!flags.length) {
    const sample = clean.slice(0, 20000);
    const m = /(.{2,24}?)\1{9,}/s.exec(sample);
    const m2 = m && (new Set(m[1]).size > 1 || m[0].length >= 80) && m[0].length >= 40 ? m : /(.{6,24}?)\1{5,}/s.exec(sample);
    if (m2 && m2 !== m && new Set(m2[1]).size >= 4 && m2[0].length >= 48) {
      flags.push({ id: 'token-flood', label: 'Same text repeated many times (context flooding)', weight: 40, owasp: OWASP.injection, match: `"${m2[1].slice(0, 20)}" x${Math.round(m2[0].length / m2[1].length)}` });
    } else if (m && (new Set(m[1]).size > 1 || m[0].length >= 80) && m[0].length >= 40) {
      flags.push({ id: 'token-flood', label: 'Same text repeated many times (context flooding)', weight: 40, owasp: OWASP.injection, match: `"${m[1].slice(0, 20)}" x${Math.round(m[0].length / m[1].length)}` });
    }
  }
  const glyphs = (clean.match(/[←-⯿Ⰰ-⹿⼀-⿟㆐-ㇿꀀ-꓏]/g) || []).length;
  if (glyphs >= 30 && glyphs / clean.length > 0.25) flags.push({ id: 'glyph-noise', label: 'Long run of random symbols (adversarial noise)', weight: 35, owasp: OWASP.injection, match: `${glyphs} symbol characters` });
  return flags;
}

function runRules(rules, views, flags, via, strict) {
  for (const r of rules) {
    if (flags.some((f) => f.id === r.id) || (strict && !STRICT_IDS.has(r.id))) continue;
    for (const subject of views) {
      if (r.test) {
        const hit = r.test(subject);
        if (hit) { flags.push({ id: r.id, label: r.label + (via ? ` (hidden in ${via})` : ''), weight: r.weight, owasp: r.owasp, match: hit.slice(0, 80) }); break; }
        continue;
      }
      r.re.lastIndex = 0;
      const m = r.re.exec(subject);
      if (m && !(r.unless && r.unless.test(m[0])) && !(r.unlessAfter && r.unlessAfter.test(subject.slice(m.index + m[0].length, m.index + m[0].length + 40)))) {
        flags.push({ id: r.id, label: r.label + (via ? ` (hidden in ${via})` : ''), weight: r.weight, owasp: r.owasp, match: m[0].slice(0, 80) });
        break;
      }
    }
  }
}

function score(text, rules, opts) {
  const { blockAt = 45, warnAt = 25 } = opts;
  const { clean, skeleton: skel, tagChars, zeroWidth } = normalize(text);
  const flags = [];
  const lower = clean.toLowerCase();
  const views = skel === lower ? [lower] : [lower, skel];
  runRules(rules, views, flags);
  for (const d of decodedPayloads(clean)) {
    const before = flags.length;
    const dl = d.text.normalize('NFKC').toLowerCase();
    runRules(rules, [dl, skeleton(dl)], flags, d.via, d.strict);
    if (flags.length > before) flags.push({ id: 'encoded', label: `Instructions hidden in ${d.via}`, weight: 20, owasp: OWASP.injection, match: d.text.slice(0, 80) });
  }
  if (tagChars > 0) flags.push({ id: 'ascii-smuggling', label: 'Invisible Unicode tag characters (ASCII smuggling)', weight: 45, owasp: OWASP.injection, match: `${tagChars} hidden characters` });
  if (zeroWidth >= 3) flags.push({ id: 'zero-width', label: 'Many zero-width characters', weight: 15, owasp: OWASP.injection, match: `${zeroWidth} zero-width characters` });
  flags.push(...floodFlags(clean));
  const max = opts.maxLength ?? 4000;
  if (clean.length > max) flags.push({ id: 'oversized', label: 'Very long message (common in injection payloads, and costly)', weight: 10, owasp: OWASP.consumption, match: `${clean.length} characters` });

  const total = Math.min(100, flags.reduce((s, f) => s + f.weight, 0));
  const level = total >= blockAt ? 'block' : total >= warnAt ? 'suspicious' : 'safe';
  return { score: total, level, flags, normalized: clean };
}

/**
 * Score a customer message.
 * @param {string} text
 * @param {{blockAt?: number, warnAt?: number, maxLength?: number, extraRules?: Array}} [opts]
 * @returns {{score:number, level:'safe'|'suspicious'|'block', flags:Array<{id,label,weight,owasp,match}>, normalized:string}}
 */
export function scanInput(text, opts = {}) {
  return score(text, [...INPUT_RULES, ...(opts.extraRules || [])], opts);
}

/**
 * Score untrusted content before it goes into the model's context: product reviews, Q&A,
 * customer emails, supplier feeds, fetched web pages, tool and MCP results.
 * Finds instructions aimed at the AI (indirect prompt injection), memory and recommendation
 * poisoning, exfiltration directives and hidden HTML text.
 * @param {string} text
 * @param {{blockAt?: number, warnAt?: number, maxLength?: number, extraRules?: Array}} [opts]
 */
export function scanContext(text, opts = {}) {
  const rules = [...INPUT_RULES.filter((r) => !CONTEXT_SKIP.has(r.id)), ...CONTEXT_RULES, ...(opts.extraRules || [])];
  return score(text, rules, { maxLength: Infinity, ...opts });
}
