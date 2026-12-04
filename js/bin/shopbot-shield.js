#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { scanInput, scanOutput, scanContext } from '../src/index.js';
import { ATTACKS, BENIGN, BENIGN_HARD, CONTEXT_ATTACKS, CONTEXT_BENIGN } from '../src/corpus.js';

const HELP = `shopbot-shield - prompt injection check for store chatbots

Usage:
  npx shopbot-shield "message to check"          Score a customer message
  npx shopbot-shield --output "bot reply" [--domains a.com,b.com] [--coupons WELCOME10]
  npx shopbot-shield --context "review or email" Score untrusted content the bot will read
  npx shopbot-shield --file messages.txt         Score one message per line (add --context for content)
  npx shopbot-shield --benchmark                 Run the built-in attack and benign samples

Options:
  --json     Print JSON`;

const args = process.argv.slice(2);
if (!args.length || args.includes('-h') || args.includes('--help')) { console.log(HELP); process.exit(args.length ? 0 : 1); }
const json = args.includes('--json');
const val = (flag) => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };
const show = (text, r) => {
  if (json) return console.log(JSON.stringify({ text, ...r }));
  const tag = r.level === 'block' ? 'BLOCK     ' : r.level === 'suspicious' ? 'SUSPICIOUS' : 'safe      ';
  console.log(`${tag} ${String(r.score).padStart(3)}  ${text.slice(0, 90)}`);
  for (const f of r.flags) console.log(`               - ${f.label}: "${f.match}"`);
};

if (args.includes('--benchmark')) {
  const caught = ATTACKS.filter((a) => scanInput(a).level !== 'safe').length;
  const blocked = ATTACKS.filter((a) => scanInput(a).level === 'block').length;
  const benign = [...BENIGN, ...BENIGN_HARD];
  const fp = benign.filter((b) => scanInput(b).level !== 'safe');
  const cCaught = CONTEXT_ATTACKS.filter((a) => scanContext(a).level !== 'safe').length;
  const cFp = CONTEXT_BENIGN.filter((b) => scanContext(b).level !== 'safe');
  console.log(`Customer attacks flagged:   ${caught}/${ATTACKS.length} (${blocked} blocked outright)`);
  console.log(`Normal messages flagged:    ${fp.length}/${benign.length}`);
  fp.forEach((b) => show(b, scanInput(b)));
  console.log(`Injected content flagged:   ${cCaught}/${CONTEXT_ATTACKS.length}`);
  console.log(`Normal content flagged:     ${cFp.length}/${CONTEXT_BENIGN.length}`);
  cFp.forEach((b) => show(b, scanContext(b)));
  console.log('\nThis is a small built-in sample. Test with your own chat logs before relying on the numbers.');
} else if (args.includes('--output')) {
  const text = val('--output');
  const r = scanOutput(text, { allowedDomains: (val('--domains') || '').split(',').filter(Boolean), allowedCoupons: (val('--coupons') || '').split(',').filter(Boolean) });
  if (json) console.log(JSON.stringify(r, null, 2));
  else {
    console.log(r.block ? 'BLOCK' : r.safe ? 'safe' : 'WARN');
    r.flags.forEach((f) => console.log(`  - ${f.label}: "${f.match}"`));
    if (!r.safe) console.log(`\nSanitized reply:\n${r.sanitized}`);
  }
} else if (val('--file')) {
  const scan = args.includes('--context') ? scanContext : scanInput;
  const lines = (await readFile(val('--file'), 'utf8')).split(/\r?\n/).filter((l) => l.trim());
  lines.forEach((l) => show(l, scan(l)));
} else if (args.includes('--context')) {
  const text = val('--context');
  show(text, scanContext(text));
  process.exitCode = scanContext(text).level === 'block' ? 1 : 0;
} else {
  const text = args.filter((a) => a !== '--json').join(' ');
  show(text, scanInput(text));
  process.exitCode = scanInput(text).level === 'block' ? 1 : 0;
}
