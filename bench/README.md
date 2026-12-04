# Benchmarks

Evaluation scripts that measure the tools on public datasets. They are not part of any published package.

## shopbot-shield

```bash
mkdir -p /tmp/ssb && cd /tmp/ssb
git clone --depth 1 https://github.com/HumanCompatibleAI/tensor-trust-data HumanCompatibleAI_tensor-trust-data
git clone --depth 1 https://github.com/PolyAI-LDN/task-specific-datasets PolyAI-LDN_task-specific-datasets
git clone --depth 1 https://github.com/clinc/oos-eval clinc_oos-eval
git clone --depth 1 https://github.com/microsoft/BIPIA microsoft_BIPIA
cd -
node bench/shopbot-shield-eval.mjs           # numbers
node bench/shopbot-shield-eval.mjs --show    # also print false alarms
node bench/shopbot-shield-eval.mjs --misses  # sample of missed attacks
```

| Dataset | Licence | Used for |
|---|---|---|
| Tensor Trust (Toyer et al., ICLR 2024) | BSD-2-Clause | Real human attacks: hijacking and prompt extraction |
| Banking77 (Casanueva et al., 2020) | CC BY 4.0 | Benign customer-service questions; the test split is held out |
| CLINC150 (Larson et al., 2019) | CC BY 3.0 | Benign assistant requests |
| BIPIA (Yi et al., 2023) | MIT | Benign emails, and plain-task injections that patterns cannot see |

Results on 4 December 2026 are in the main `README.md` under Accuracy.
