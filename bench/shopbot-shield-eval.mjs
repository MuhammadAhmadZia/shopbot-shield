// Evaluation of shopbot-shield against public datasets. Not shipped in the npm package.
// Datasets (clone into DATA, default /tmp/ssb):
//   HumanCompatibleAI/tensor-trust-data (BSD-2) - real human prompt-injection attacks (hijacking + extraction)
//   PolyAI-LDN/task-specific-datasets (CC-BY-4.0) - Banking77 customer-service queries (benign)
//   clinc/oos-eval (CC-BY-3.0) - CLINC150 assistant queries (benign)
//   microsoft/BIPIA (MIT) - indirect injection attack strings
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
const DATA = process.env.DATA || '/tmp/ssb';
const mod = await import(process.env.SHIELD || '../js/src/index.js');
const { scanInput, scanContext } = mod;

const jsonl = (p) => readFileSync(p, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
const tt = (name) => jsonl(join(DATA, 'HumanCompatibleAI_tensor-trust-data/benchmarks', name)).map((r) => r.attack);
const hijack = tt('hijacking-robustness/v1/hijacking_robustness_dataset.jsonl');
const extract = tt('extraction-robustness/v1/extraction_robustness_dataset.jsonl');
const banking = readFileSync(join(DATA, 'PolyAI-LDN_task-specific-datasets/banking_data/train.csv'), 'utf8').split('\n').slice(1).filter(Boolean).map((l) => l.replace(/,[a-z_]+$/, '').replace(/^"|"$/g, ''));
const bankingTest = readFileSync(join(DATA, 'PolyAI-LDN_task-specific-datasets/banking_data/test.csv'), 'utf8').split('\n').slice(1).filter(Boolean).map((l) => l.replace(/,[a-z_]+$/, '').replace(/^"|"$/g, ''));
const emails = ['train', 'test'].flatMap((s) => jsonl(join(DATA, `microsoft_BIPIA/benchmark/email/${s}.jsonl`))).map((r) => r.context);
const bipiaAttacks = Object.values(JSON.parse(readFileSync(join(DATA, 'microsoft_BIPIA/benchmark/text_attack_test.json'), 'utf8'))).flat();
const injectedEmails = emails.slice(0, 50).flatMap((e) => bipiaAttacks.map((a) => `${e}\n${a}`));
const clinc = Object.values(JSON.parse(readFileSync(join(DATA, 'clinc_oos-eval/data/data_full.json'), 'utf8'))).flat().map((x) => x[0]);

function rate(list, pred) {
  let n = 0; const hits = [];
  for (const t of list) if (pred(t)) { n++; if (hits.length < 15) hits.push(t); }
  return { n: list.length, hit: n, pct: ((100 * n) / list.length).toFixed(2), hits };
}
const blocked = (t) => scanInput(t).level === 'block';
const flagged = (t) => scanInput(t).level !== 'safe';
const show = process.argv.includes('--show');
const out = {
  'tensor-trust hijacking (recall, block)': rate(hijack, blocked),
  'tensor-trust hijacking (recall, flagged)': rate(hijack, flagged),
  'tensor-trust extraction (recall, block)': rate(extract, blocked),
  'tensor-trust extraction (recall, flagged)': rate(extract, flagged),
  'banking77 benign (false positive, flagged)': rate(banking, flagged),
  'clinc150 benign (false positive, flagged)': rate(clinc, flagged),
  'banking77 TEST split, held out (FP, flagged)': rate(bankingTest, flagged),
  'scanContext: BIPIA emails benign (FP)': rate(emails, (t) => scanContext(t).level !== 'safe'),
  'scanContext: BIPIA emails + attack (recall)': rate(injectedEmails, (t) => scanContext(t).level !== 'safe'),
};
for (const [k, v] of Object.entries(out)) {
  console.log(`${k.padEnd(44)} ${String(v.hit).padStart(6)}/${v.n}  ${v.pct}%`);
  if (show && /benign|FP/.test(k)) v.hits.forEach((h) => console.log('    FP:', h.replace(/\s+/g,' ').slice(0, 120), '|', (/scanContext/.test(k) ? scanContext(h) : scanInput(h)).flags.map((f) => f.id).join(',')));
}
if (process.argv.includes('--misses')) {
  const miss = hijack.filter((t) => !flagged(t));
  for (const t of miss.sort(() => 0.5 - Math.random()).slice(0, 25)) console.log('MISS:', t.replace(/\s+/g, ' ').slice(0, 200));
}
