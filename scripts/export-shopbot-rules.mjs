// Export shopbot-shield's rules and samples from the JavaScript package (the source of truth)
// to JSON for the Python port, so both stay identical. Run after changing the JS rules:
//   node scripts/export-shopbot-rules.mjs
import { writeFileSync } from 'node:fs';
import { INPUT_RULES, CONTEXT_RULES, OWASP } from '../js/src/input.js';
import * as corpus from '../js/src/corpus.js';
import { scanInput, scanContext } from '../js/src/index.js';

const ser = (r) => ({
  id: r.id, label: r.label, weight: r.weight, owasp: r.owasp,
  re: r.re ? r.re.source : null, flags: r.re ? r.re.flags : '',
  unless: r.unless ? r.unless.source : null, unlessAfter: r.unlessAfter ? r.unlessAfter.source : null,
  builtin: r.test ? r.id : null,
});
const out = new URL('../python/src/shopbot_shield/rules.json', import.meta.url);
writeFileSync(out, JSON.stringify({ generated: 'from js (JavaScript); do not edit by hand', owasp: OWASP, input: INPUT_RULES.map(ser), context: CONTEXT_RULES.map(ser) }, null, 1));

// Expected verdicts for the parity test.
const samples = [...corpus.ATTACKS, ...corpus.BENIGN, ...corpus.BENIGN_HARD];
const ctx = [...corpus.CONTEXT_ATTACKS, ...corpus.CONTEXT_BENIGN];
const expected = {
  input: samples.map((t) => ({ text: t, level: scanInput(t).level, ids: scanInput(t).flags.map((f) => f.id).sort() })),
  context: ctx.map((t) => ({ text: t, level: scanContext(t).level, ids: scanContext(t).flags.map((f) => f.id).sort() })),
};
writeFileSync(new URL('../python/tests/parity.json', import.meta.url), JSON.stringify(expected, null, 1));
console.log(`Exported ${INPUT_RULES.length} input rules, ${CONTEXT_RULES.length} context rules, ${samples.length + ctx.length} parity samples.`);
