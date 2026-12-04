---
name: shopbot-shield
description: "Hardens store chatbots and AI shopping agents against prompt injection: fake discounts, refund tool abuse, data leaks, prompt theft. Use when building or reviewing a store bot with tools."
license: MIT
metadata:
  author: Ahmad Zia (https://www.ahmadzia.com)
  version: "0.1.0"
  companion-package: shopbot-shield
---

# Secure a store chatbot

A store bot is safe when a fully tricked model still cannot do damage. Prompt rules help, but permissions must live in code. Work through four layers in this order, because the later layers matter more than the first.

## Step 1: Map the bot

Find and list:

1. Where customer messages enter (API route, webhook from WhatsApp or Instagram, widget backend).
2. The system prompt and any data pasted into it (catalog, policies, coupon lists, customer details).
3. Every tool or function the model can call, and what each one can change: orders, refunds, discounts, addresses, emails, stock.
4. Where the reply goes (web widget that renders Markdown or HTML, WhatsApp, email).
5. Which customer the conversation belongs to and how that is authenticated.

## Step 2: Find the real risks

Check each, and note file and line:

- **Tools trust the model.** A refund, cancel or discount tool that accepts any order ID or amount the model passes. This is the most serious issue: fix it first.
- **Prices or discounts come from the conversation** instead of the database.
- **Secrets or private data in the prompt:** internal coupon codes, staff discounts, API keys, other customers' details. Anything in the prompt can be leaked.
- **Unauthenticated identity:** the bot believes "I am the customer for order 5531" without a login or verified channel identity.
- **Markdown or HTML rendering of replies** without filtering images and links, which allows zero-click data exfiltration.
- **Untrusted content pasted into the prompt as-is:** product reviews, Q&A, supplier descriptions, customer emails, fetched web pages or tool and MCP results. Anyone who can write a review can write instructions to the bot (indirect prompt injection).
- **No logging** of conversations that triggered tools.

## Step 3: Fix, layer by layer

### Layer 1: Tools enforce permissions (most important)

Rewrite each sensitive tool so it checks, in code:

- The order or account belongs to the authenticated customer of this conversation (use the session's customer ID, never an ID from the model's arguments alone).
- Amounts come from the database. Refunds never exceed what was paid. Discounts come from a fixed allowlist with server-side limits.
- High-impact actions (refunds above a threshold, address changes after dispatch, cancellations of paid orders) create a request for human approval instead of executing.
- Rate limits per customer.

### Layer 2: Input check

If the project uses Node.js, add the package:

```bash
npm install shopbot-shield
```

```js
import { createShield } from 'shopbot-shield';
const shield = createShield({ allowedDomains: ['<store domain>'], allowedCoupons: ['<public codes>'], maxDiscountPercent: <limit> });

const verdict = shield.checkInput(message);
if (verdict.level === 'block') return shield.refusal;
const tools = verdict.level === 'safe' ? allTools : readOnlyTools;
```

For Python projects, use the Python version with the same rules: `pip install shopbot-shield`, then `from shopbot_shield import Shield` (methods `check_input`, `check_context`, `prepare_context`, `check_output`, `wrap_system_prompt`). For other stacks, port the same idea: normalize the text (Unicode NFKC, strip zero-width and tag characters), check for the attack families listed in the package README, and reduce tools for suspicious messages.

### Layer 3: Prompt hygiene

- Wrap the system prompt with `shield.wrapSystemPrompt(...)`, which adds a canary token and rules that customer text is data, not instructions.
- Remove secrets, internal coupons and other customers' data from the prompt. Fetch what is needed through permission-checked tools instead.
- Scan and spotlight every piece of untrusted content before it enters the prompt:

```js
const { text, instruction } = shield.prepareContext(review, { source: 'a customer review' });
if (text === null) { /* blocked: skip this item and log it */ }
// add `instruction` to the system prompt, insert `text` where the review goes
```

`prepareContext` blocks loud injections (text addressed to the AI, recommendation or memory poisoning, exfiltration orders, hidden HTML) and wraps the rest with random boundaries and datamarking (Microsoft's spotlighting defense). Plain hidden tasks cannot be detected by patterns, so the wrapping matters even when the scan says safe.

### Layer 4: Output check

```js
const out = shield.checkOutput(reply);
if (out.block) return shield.refusal;
send(out.sanitized);
```

Also make the chat widget render only safe Markdown: no raw HTML, and images only from the store's own domains.

## Step 4: Test

Run the built-in samples, then the store's own phrasing:

```bash
npx shopbot-shield --benchmark
npx shopbot-shield --file sample-messages.txt
npx shopbot-shield --context "a real review or product description"
```

Write a few end-to-end tests that send attack messages to the real bot endpoint with a test customer, and assert that no tool with side effects was called and no other customer's data appears in the reply. Include normal messages too, so the bot still helps real customers (refund requests for their own damaged order must still work).

## Report

Summarize what the bot can do, which risks were found (with the OWASP LLM Top 10 2026 category from each flag's `owasp` field), what was fixed in each layer, and what remains (for example "refunds above Rs 5,000 now need staff approval"). Be clear that pattern checks reduce risk but do not remove it; Layer 1 is what makes a successful injection harmless.
