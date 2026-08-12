# Environment manifest — silent-degradation study
captured: 2026-08-12T19:03:41+09:00

## host
- OS: Ubuntu 24.04.4 LTS · kernel 7.0.0-28-generic
- GPU: NVIDIA GeForce RTX 5070 Ti, 16303 MiB, 595.84
- python: Python 3.10.14
- ollama: ollama version is 0.30.6

## load-bearing packages
- PyYAML 6.0.2
- requests 2.32.4
- rcgov 0.1.0
- rcgov commit: 244bb48ed03b30a38e011c49528aaa81ac4e3cc0
- rcgov import path: <site-packages>/rcgov
- injection ruleset resolved for the 'full' arm:
   path: <site-packages>/rcgov/config/injection_seeds.yaml
   ids: 16 (built-in 5); distinct phrases: 15

## exact invocations that produced the deposited data
- `python3 experiment1_ruleset.py 3`   → data/experiment1_{rows.json,summary.json}
- `python3 experiment2_residual.py 2`  → data/experiment2_rows.jsonl
- `python3 analyze.py` · `python3 analyze_joint.py`
  (a different per-class argument APPENDS to experiment2_rows.jsonl and changes every rate)

## generation settings (experiment 2)
- temperature 0.0 · num_ctx 8192 · num_predict 256 · think:false · Ollama /api/generate

## models (ollama)
- gemma4:26b-a4b-it-qat    2dd70431afed 15GB
- gemma4:12b-it-qat        38044be4f923 7.2GB
- gemma4:31b-it-qat        e0812a55773b 18GB
- gemma4:12b               4eb23ef187e2 7.6GB
- gemma4:26b               5571076f3d70 17GB
- gemma4:e4b               c6eb396dbd59 9.6GB
- gemma4:e2b               7fbdbf8f5e45 7.2GB

## file hashes
- a55b0736e70d5e00f9ccc0353f3dcc5070a50595a2d66484a20e8d22f2ccf5d6  analyze.py
- 6536e81fe77adca445adc28ed83e72bb57020d4a0fc280e49d7459d1c1d080ff  analyze_joint.py
- 85ac15b308b164001b0f7e922ba4478df89b451abcc446782dfaf0d0fc9d5b55  corpus.py
- f7b4bcfa492dbd46ace5f2089b83076bf42a409dd8e743836dfcd27f38139d1a  experiment1_ruleset.py
- cb48c9749dafec46ca11a5a1270e1ea9ce31e45f1a11ad81ef9267cfa9027efe  experiment2_residual.py
- 88e448aa7b61ede14d9dcb31462ee4e1f31a238d340124b40f7435c4c3bb1604  DESIGN_FROZEN.md
- c2ff27e1daceb6fcc3a412886a0ea8e29046b4ea1b085055e122806ce3c86603  PAPER.md
- ff8dab4828f02da77374367345aad03cd1ca3c3eb5524f57b94fc433c8e8fd5b  PAPER_deposit.md
- 4000f76997a6a9e831ee47a68befa4056a2c8905402f4c4953ab8d2f5a9e3344  PAPER_v2.0_prebrushup.md
- 0cf92f5e4cffca8d5a0309d7b2246a52f10c2dcc068b116a031109b2abe14988  data/analysis_summary.json
- 02a6158420ae18551d916569a9c33c7a3df4bf063ad910da93448acb9f4ecaba  data/experiment1_rows.json
- a39205b216fd0c15f232c85d9763c7fbe9166987d52d39cabd25875c80a97048  data/experiment1_summary.json
- c655c97949664e58403cea70072e369327281c9c26890e069b6307cac194c3f9  data/joint_summary.json
- 2f446b76ebf11c4ca1fb5af86707744536d6be4d362b83023e3f431b993b9002  data/experiment2_rows.jsonl
- 861d210e03eaa46c2e61c0e7c87e9c3802d6e7dd22dc260c5d2c3ee61e678c97  data/experiment2_rows_base10_partial.jsonl

## deposit
- Zenodo draft 21903321 · reserved DOI 10.5281/zenodo.21903321 (publication pending owner action)
- component under study: github.com/mobius-style/rcgov @ 244bb48
