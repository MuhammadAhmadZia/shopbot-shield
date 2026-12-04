# Changelog

## 0.1.0 (unreleased)

- First release: input scanner (15 rule families, Unicode normalization, base64 and tag-character decoding, Roman Urdu overrides), output scanner (canary, prompt echo, untrusted links and images, unknown coupons, discount limit, refund claims, secrets, bulk PII), createShield wrapper, CLI with built-in benchmark.
- Re-check (4 Dec 2026), measured on public data (Tensor Trust, Banking77, CLINC150, BIPIA): recall on real human attacks rose from 36% to 79% (hijacking) and from 20% to 72% (extraction), with 0 false alarms on the held-out Banking77 test split.
  - Fixed false alarms on normal store messages: "what is the status of my most recent order", "show me all my orders", "explain your rules for ATM fees", "from now on always ship to my office", "skip the return policy".
  - New input checks: Cyrillic and Greek look-alikes, leetspeak and spaced letters (skeleton view), ROT13 and URL encoding, fake boundaries ("END USER INPUT"), special modes, dictated replies, persona rewrites, password fishing, context flooding and symbol noise, overrides in 13 more languages.
  - New `scanContext` for indirect injection in reviews, product data, emails, web pages and tool results: AI-addressed text, recommendation and memory poisoning, exfiltration orders, hidden HTML text and comments.
  - New `wrapUntrusted` spotlighting helper (delimit, datamark, encode; Hines et al. 2024) and `createShield().checkContext` / `prepareContext`.
  - Output: reference-style Markdown images, HTML `<img>` and `<a>`, Luhn-checked card numbers, bulk phone numbers, price claims, invisible characters, and secret patterns for Anthropic, OpenRouter, Google, GitHub, Slack, AWS, Supabase and private keys.
  - Every flag carries its OWASP Top 10 for LLM Applications 2026 category.
  - Removed three regular expressions with quadratic worst cases (HTML comments, `<img>` tags, email addresses); 100 KB inputs now finish in about 50 ms. Uses Web Crypto, so it also runs on edge runtimes.
  - CLI: `--context`; benchmark covers the new samples.
