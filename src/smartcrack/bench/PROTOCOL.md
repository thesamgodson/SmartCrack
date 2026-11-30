# SmartCrack effectiveness benchmark: pre-registered protocol

Written before any headline number is claimed, so the benchmark risks the thesis instead of
confirming it. The thesis under test: SmartCrack's LLM turns an interest into a person-specific
vocabulary a wordlist does not hold, those tokens are ones people really use, and the ranker
puts them early enough to crack in few guesses. If that is false, we publish that it is false.

## The two experiments

### 1. Cultural-token coverage study (the mechanism test): PRIMARY, runnable now

The sharpest kill-or-validate, and it needs no PII, no profiles, and no circular simulator,
because the ground-truth tokens are real-world entities and their usage is read off a real
breach corpus. For each interest seed and its pre-registered insider lexicon (the gazetteer),
measure three things per token:

- **recall**: does the LLM expansion from the broad seed actually produce the token? (If it
  does not generate the lexicon, the tool has nothing upstream of ranking.)
- **in-wild**: is the token the alpha base of a real breached password? (Do people use it?)
- **gap**: is the token absent from the baseline wordlist as a standalone entry? (A hashcat
  rule set cannot invent a base word, so wordlist-absence is a fair proxy for unreachable.)

**Decisive metric: edge-recall** = of the tokens that are used in the wild AND missed by the
wordlist (the ones that matter and the baseline cannot reach), the share the expansion
recovers. Near zero kills the edge; high validates it.

Code: `bench/coverage.py`. Data: `bench/fixtures/gazetteer.json` + the bundled `100K.txt`.

### 2. Ranker-held-constant ablation (the attribution test): PRIMARY, needs real pairs

Beating hashcat+rules measures the whole pipeline, so a win cannot be attributed to the
cultural vocabulary rather than the ranker. The honest experiment holds the ranker fixed and
changes only the vocabulary:

- **Arm A (control)**: the ranker fed the mechanical profile only (no cultural tokens).
- **Arm B (treatment)**: the same ranker fed the full LLM cultural expansion.

The gap in hit@N between A and B, restricted to breach-residual tokens (cracks Arm B gets
within budget N that the breach-dictionary baseline does not), is the cultural edge. We also
record the **rank position** of every B-only crack: a cultural token that cracks at rank 50k
does not help hit@100, and the ranker is where the cited research says LLM-sourced tokens are
weakest, so "cracked" is not enough, it must be cracked early.

Code: `bench/contestants.py` (`smartcrack` full vs mechanical), `bench/runner.py`
(`breach_residual`). Baselines: `dictionary_rules` over the breach list (a real attacker's
first move). CUPP is dropped as a strawman. External ceilings we cannot run autonomously are
PassLLM-I (USENIX Security 2025, 12.5 to 31.6% within 100 guesses) and TarGuess-I (CCS 2016);
they are the real bar and are named here so a win is judged against them, not against CUPP.

## Metric and budgets

Guesses-to-crack, reported as hit@N at N = 100, 1,000, 10,000, 100,000 (`bench/metric.py`).
Everything runs as an in-process ordered guess stream: hit@N depends on candidate order, not
GPU speed, so no hashcat binary is needed and the comparison is deterministic.

## Success threshold (pre-registered)

The cultural edge is judged REAL only if both hold on a real dataset:
1. ablation edge-recall (Arm B minus Arm A, breach-residual, within N = 1,000) is clearly
   above zero, and
2. the median rank of B-only cracks is inside the reported budget N.

A null result (expansion adds little beyond a breach stack plus rules) is a valid finding and
will be published as such. The README's "Bergkamp10!" style claim is withdrawn until a real
number supports it.

## Data (honest status)

A non-circular, cultural-rich, targeted (profile, password) dataset is **not** autonomously
obtainable: the targeted-guessing corpora (12306, Dodonew, CSDN) are PII leaks we will not
download, and the PassLLM artifact is model checkpoints, not redistributable data. So:

- **Floor (deferred, needs a corpus with identifiers)**: use a public corpus's email/username
  local-part as the weak profile seed. Real but thin signal; a lower bound on the effect.
- **Ceiling (deferred, ethically out of reach)**: 12306-class PII. Documented as a limitation,
  not a gap to paper over.
- **Now**: the coverage study (experiment 1) runs on real breach passwords with no PII and
  gives a real mechanism number today. The shipped smoke fixture is a harness self-test, never
  a reported result.

Drop a dataset in as JSON Lines (`bench/dataset.py` documents the format) to run experiment 2.
