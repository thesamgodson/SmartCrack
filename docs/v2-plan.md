# SmartCrack v2 build sheet

v2 goal: the best open hashcat attack-planner for authorised work. SmartCrack plans the optimal
hashcat attack and gets out of the way: it prunes a dict+rules attack to the target's enforced
policy (`prune`, the proven edge), ranks a target profile into a top-N wordlist (`rank`), and
compiles an engagement's cracks into a report and org-vocabulary helper (`compile`). It rides
hashcat for all the speed and does not re-implement cracking. This sheet records the build order
and the journey (an LLM-ranked Python cracker that pivoted to the planner once the benchmark and a
destroyer showed the Python cracker was dominated by hashcat on every axis). The direction and the
honest risks are in `direction-2026-11.md`.

Note: the published git tag `v2.0.0` points at the OLD product (the 42-hash-type Python cracker
this rebuild deleted). This rebuild is the real v2; reconcile the tag when the branch is pushed.

## v2 pivot (29 Nov 2026)

A destroyer and an ideator (both run on Sam's instruction, "is this even useful, it must be an
offensive thing") converged: as a Python *cracker* SmartCrack is dominated on every axis by
hashcat, and its one correct instinct (spend guesses most-likely-first, learn from each crack) was
built at the wrong layer (Python strings). v2 rebuilds it at the right layer.

**v2 = an org-policy compiler for hashcat.** The offensive unit is the hashcat *rule* (the
transform), not another wordlist. `smartcrack compile` reads the passwords an engagement has
already cracked, infers how this org mangles base words (reusing the dictionary-free
`infer_shape`), and writes a frequency-ranked hashcat `.rule` file (plus a `.hcmask` and an org
base-token list). Hashcat then expands the org's own habit over every base word at GPU speed, for
the hashes still open. New code: `rulegen.py` (shape to rule), the `compile` command, and the
`bench policy` proof. Everything else stays hashcat's job.

- [x] `rulegen.py`: `shape_to_rule` compiles a decomposed crack to one hashcat rule
  (`Summer2024!` to `c$2$0$2$4$!`); `synthesise_rules` ranks rules by how many cracks each
  reproduces; round-trip verified (a synthesised rule applied by hashcat's own engine rebuilds the
  crack). `synthesise_masks` for the digit tails.
- [x] `compile` command: potfile/cracked in, `org.rule` + `org.hcmask` + `org_tokens.txt` out,
  plus a yield-ordered hashcat command block. Auth-gated and run-logged like `rank`.
- [x] `bench policy` proof (`bench/policy.py`, `bench/RESULTS.md`): non-circular, no GPU, real
  rockyou data. Org-trained rules crack 5.4x what a committed best64-style stock set
  (`fixtures/stock.rule`) cracks of the held-out org, 141 of them out of the stock set's reach,
  stable across seeds.

### v2 corrected (30 Nov 2026): rule synthesis fails the engagement split; the edge is policy pruning

A second round (three ideators plus a destroyer, on Sam's "scrap things, ideate, do it right")
re-measured the rule-synthesis thesis under the split a real engagement actually uses, and it
collapses. The 5.4x came from a RANDOM train/test split, which shares the org's shape distribution
between train and test. Under a DIFFICULTY split (train on the easy passwords a stock set cracks for
free, test on the hard remainder it missed, which is how the already-cracked and still-open sets
really divide) org rules crack 0.0% of the hard remainder on full rockyou, at 200, 1000 and 2000
rules alike, with ~18% of that remainder reachable in principle: a transfer failure, not a coverage
gap. Both numbers are reproducible: `smartcrack bench policy --split difficulty` vs `--split random`.
So rule synthesis from cracks is demoted; `compile` stays only as a report and org-vocabulary helper.

**The replacement, the real v2:** `smartcrack prune` (`policyprune.py`, `bench/prune.py`). It prunes
a dict+rules attack to the target's enforced policy, dropping only the candidates it can PROVE the
policy makes impossible (too short, or missing a required class). Zero-loss by construction, and
because it removes logically-impossible candidates rather than unlikely ones, the guarantee holds on
the hard remainder where learned habits do not. Measured on rockyou: 76.4% of a dict+rules keyspace
pruned at an 8-char upper+lower+digit policy (96.8% at +special), zero in-policy cracks lost, which
on a slow or salted hash is that much less GPU time for the same cracks. Three of the four agents
converged on policy pruning; it is the one idea that survives the difficulty-split kill.

- [x] `policyprune.py`: `parse_policy`, `prune_attack` (per-word compliance via the real rule engine,
  grouped into policy-compliant sub-attacks, unresolvable rules kept so no crack is lost),
  `write_plan`. `prune` command (auth-gated, run-logged). `bench prune` proof.
- [x] `bench policy --split difficulty|random` makes the collapse permanently auditable in-repo.

### Faithful pruner + GPU-time proof (1 Dec 2026)

A destroyer stress-test (prior art, methodology) and a real hashcat run (hashcat 8.1.0 installed)
turned the candidate-count claim into a measured hardware result and fixed a real bug.

- [x] `prune-filter`: a streaming constant-memory stage for the hashcat pipeline
  (`hashcat --stdout wl -r dive.rule | smartcrack prune-filter --policy 8:3of4 | hashcat -m 3200 h`).
  hashcat's own engine expands the FULL rule language (kills the old "under-prunes OneRule/dive"
  caveat), `filter_stream`/`Policy.predicate` drop the impossible ones. `$HEX[...]` is decoded before
  the policy check.
- [x] Correctness fix (was a zero-loss bug): Windows complexity is 3 of FIVE categories; the fifth is
  caseless-alphabetic (CJK etc.). `char_classes` now has an `other` category and length is counted in
  UTF-16 code units, so a candidate a real DC accepts via the fifth category is never pruned. Pinned by
  `test_caseless_category_...` and the fuzzed `test_predicate_matches_satisfied_by`.
- [x] Measured: real bcrypt (M4 Max, 6269 H/s cost5), native on-GPU rules vs pruned pipe, both
  exhausting: 359s -> 52s (~7x) at the same GPU rate (amplifier objection empirically refuted on slow
  hashes); dive.rule prunes 91-97%; length 44% vs class-marginal 47% at 8:3of4. In `bench/RESULTS.md`.
- [x] Prior art owned: `pw-inspector` (THC-Hydra, ~2010) does the length+class filter shape;
  `prune-filter`'s daylight is `$HEX` decode, Unicode/UTF-16, and the fifth Windows category.
- [x] Static ruleset analysis (the genuinely novel planner edge): `rulestatic.py`, `prune-rules`.
  Drop the rules whose output provably cannot satisfy the policy BEFORE expansion, then run hashcat
  natively on the survivors (`-a 0 wordlist -r pruned.rule`) with the GPU amplifier and `--restore`
  intact, which `prune-filter` gives up. See the dated subsection below.

### Static ruleset analysis (3 Dec 2026)

`reachable_classes` folds a rule's operators over a character-CLASS set (not concrete strings),
computing an over-approximation of the classes the output can hold; a rule is dropped only when a
required class is unreachable for every base-word profile. With `--wordlist` the universe of base
words is the set of class profiles that list actually contains (one O(words) pass, no per-rule
expansion); with none it is every base word. Unresolvable rules are always kept. Soundness is pinned
by a brute-force cross-check (`tests/test_rulestatic.py`): across 10 policies and ~2,000 rules, no
dropped rule satisfies for any base word in its universe.

- [x] `rulestatic.py`: `reachable_classes`, `wordlist_profiles`, `analyze_ruleset`, `StaticPlan`,
  `write_kept_rules`. `prune-rules` command (auth-gated, run-logged). `bench rules` proof
  (`bench/rulestatic.py`) with a held-out zero-loss check.
- [x] Measured (GPU-free, bundled 100K list, `smartcrack bench rules --policy 8:ul`): on a
  lowercase base wordlist (1 class profile) the policy makes **64.4% of the 59-rule stock set**
  (38 rules) provably useless; the kept rules still reach all 709 held-out in-policy cracks, **0
  lost**. In `bench/RESULTS.md`.
- Honest scope, surfaced by the CLI: this drops on CLASS requirements only, so a length-only or
  `NofM` policy drops nothing, and a class-HETEROGENEOUS breach list (rockyou, the bundled 100K
  raw) drops little, because some word already carries every class. The win is a class-specific
  policy over a class-homogeneous base list (a dictionary or names list); `prune-filter` covers the
  `NofM` and heterogeneous cases per-candidate, and the two compose.

**Deprecated and DELETED in the v2 rebuild (30 Nov 2026):** the Python crack loop as the product (`cracker`,
`orchestrator`, the `smart`/`crack`/`batch` commands, `session`, `telemetry`), the 42 Python hashers
(`hashers`; hash ID in `hash_id` is kept), the Python candidate generators that fed the crack loop
(`combo`, `profiler`, the `batch` helpers), the `learning.py` batch loopback (`ShapeLearner`; it is
hashcat `--loopback`, and `infer_shape` is kept and reused by `rulegen` and `explain`), rainbow
tables (`rainbow`), HIBP (`hibp`), the dashboards and reports (`report`, `result_card`, the `export`
command), the fantasy-ETA estimator (`estimator`, the `estimate` command), the TUI (`tui/`), and the
Python-crack `quickstart`. Rule synthesis from cracks is demoted (`compile` stays as a report and
org-vocabulary helper). `pyproject` drops `textual`, `bcrypt`, `argon2-cffi`, `passlib` and
`pycryptodome` (only the Python hashers needed them). Version set to 2.0.0 (this rebuild is the real v2; the branch's earlier 4.0.0 and 5.0.0 numbers were inflated).

## The pillars

1. Reliable intelligence. The LLM expansion actually runs and never degrades silently.
2. Probability-first output. Candidates come out most-likely-first, with the LLM's own
   confidence feeding the ranker.
3. Speed through hashcat. Cap to a ranked top-N and emit a hashcat rule file and masks, so the
   cultural candidates run on the GPU, not a Python loop.
4. Learning inside a run. When one hash in a batch cracks, learn its shape (separator, suffix,
   case, number style) and re-weight the ranker for the hashes still open. This is the smart
   differentiator and is new for this tool.
5. Proof. A repeatable benchmark: guesses-to-crack against hashcat with rules and CUPP.
6. Report. A cracked-password explainer with token provenance for the engagement writeup.
7. Correct and safe. NTLM auto-detect, adaptive batch sizing for slow hashes, one MD4, honest
   ETAs, an authorisation acknowledgement and a run log.

## Build order

Phase 1, foundation (the smart part reliable and the tool correct):
- [x] Order generated numbers most-likely-first, drop the digit-fragment flood (`expanded_combo.py`).
- [x] Rank candidates most-likely-first for the expanded phase (`ranking.py`, wired in).
- [x] Reliable LLM call: JSON mode, a completion cap so long replies do not truncate into the
  fallback, and a retry for providers that reject JSON mode (`knowledge_expander.py`).
- [x] Adaptive batch and worker sizing by hash type, so bcrypt and Argon2 stop thrashing
  (`cracker.py` `recommended_batch_size` / `recommended_max_workers`, wired into `orchestrator.py`).
- [x] NTLM auto-detect: populate `possible_types` and try them (`hash_id.py`, `cli.py`, `cracker.py`).
- [x] Authorisation acknowledgement and a local run log (`authorization.py`, `run_log.py`, wired into `smart`; `crack` and `batch` next).

Phase 2, the edge:
- [x] Confidence weights from the LLM feed the ranker: the expansion returns `category_confidence`
  (0-1 per token category), the expander clamps and scales it onto the ranker's weight band and
  carries it as `ExpandedProfile.category_weights`, and `ranking.py` uses that instead of the
  hand-set token-class priors; a missing or non-numeric value keeps the prior default
  (`knowledge_expander.py`, `models.CategoryWeights`, `ranking.py`).
- [x] Cap output to a ranked top-N and run it on hashcat. `rank` writes the ranked top-N
  wordlist (`ranking.write_ranked_wordlist`, `ranked_candidates(include_tail=False)`) and
  prints `hashcat -m <mode> -a 0`, with `mode_for_hash_type` reversing the mode table. With
  `--masks` it also writes a `.hcmask` of `<Token>?d?d?d?d` / `<Token>?d?d` masks
  (`mask.masks_from_profile`) and prints the `-a 3` command, so hashcat brute-forces the
  numeric tails a curated wordlist cannot enumerate (`ranking.py`, `hashcat_compat.py`,
  `mask.py`, `cli.py`). No `.rule` file: `rank` already bakes the mutations into the final
  candidates, so a rule set on top would double-apply. A base-tokens-plus-rules export is a
  separate future mode if the benchmark shows it helps.
- [x] Upgrade the ranker from generate-score-sort: dedup each candidate to its best score while
  generating, then select the top `limit` through a limit-sized heap (`heapq.nlargest`), so the
  full scored set is never sorted and duplicates never cost a top-N slot (`ranking.py`). Ties break
  on the candidate string, so a smaller `limit` yields an exact prefix of a larger one. Retention
  is the distinct candidate set the grammar builds (deduped, never the exhaustive tail). (Shapes
  are still enumerated to be scored; this bounds the sort, not generation. True lazy best-first
  PCFG enumeration is a later option if the benchmark asks for it.)

Phase 3, the differentiator:
- [x] Learn inside a run (`learning.py`): `infer_shape` reads a crack's structural habit (case,
  separator, trailing number, special-char suffix) into a `PasswordShape`; `ShapeLearner`
  accumulates shapes across a run and both replays them over the wordlist for the hashes still open
  (`learned_candidates`, wired into the `batch` command as an adaptive pass behind `--learn/--no-learn`)
  and re-weights the probability ranker for a profile-driven run (`adjust`, folding the learned
  case, separators, suffixes and numbers into the mutation profile). This is hashcat's loopback idea
  as a structured, inspectable object. A shared composition habit cracked once (`Summer2024!`)
  re-mangles every base word the same way, so it cracks `Winter2024!` that a lowercase wordlist
  misses (proven end to end in `tests/test_learning.py`). Validated as a MECHANISM: it helps when a
  batch shares a habit, which real organisational dumps do; it is not a claim about any population.

Phase 4, proof and report:
- [~] Effectiveness benchmark harness built (`src/smartcrack/bench/`), reframed by an adversarial
  review (`destroyer`, 26 Nov): the primary test is a ranker-held-constant ablation (cultural
  vocabulary on vs off), not a three-way hit@N, because beating hashcat+rules cannot attribute a
  win to vocabulary rather than the ranker. CUPP dropped as a strawman; PassLLM-I and TarGuess-I
  named as the real external ceilings (not autonomously runnable). A cultural-token coverage study
  that needs no PII and no simulator was built and run three ways (`bench/RESULTS.md`):
  mid-tier model (gpt-oss-120b) recall 0.50, edge-recall 0.00; frontier-family model
  (gemini-3.5-flash) recall 0.82, edge-recall 1.00 (it recovers the gap tokens the mid-tier
  missed), so model capability was a real confound. BUT the recoverable band (tokens used in real
  passwords yet absent from the wordlist, mined with no LLM: `coverage.recoverable_band`,
  `bench band`) is ~2 famous tokens at 100k AND ~2 at rockyou 14M (93% of gazetteer tokens are
  already standalone entries there). The famous-cultural edge is refuted at both scales: a bigger
  corpus closes the gap, it does not open it. One hypothesis survives: deep person-specific context
  no breach list can hold, testable only by the ablation on a real targeted (profile, password)
  set (CTF/HTB; the 12306/Dodonew/CSDN corpora are PII leaks and are out). The headline crack-rate
  number stays deferred and pre-registered (`bench/PROTOCOL.md`).
- [x] Cracked-password explainer with token provenance (`explain.py`): `explain_crack` decomposes
  a crack into its base token and mangle (reusing `learning.infer_shape`), attributes the base to a
  profile category (target name, stated interest, cultural reference) or the breach wordlist, and
  renders a WHY IT CRACKED panel (`result_card.py`). Wired into `smart` (profile-aware, via a
  cache-hit expansion so no extra LLM call) and `batch` (wordlist-attributed; the mangle shows the
  learned habit for an adaptive crack).

Done in the v2 cut (30 Nov 2026):
- [x] "82M candidates in seconds" and "stay ahead of the scene" gone from every pitch surface.
- [x] The README's "no wordlist contains" / "Cracks Bergkamp10!" claim is rewritten honestly (deep,
  person-specific context, not famous-club trivia), per `bench/RESULTS.md`.
- [x] The unbounded dump path, the unbounded `seen` set, `ai_ranked_combos`, and the extra MD4
  implementations are gone with the Python crack loop and hashers they lived in.
- [x] Fantasy `HASH_SPEEDS` ETAs dropped (the `estimator` module and `estimate` command deleted).
- [x] Rainbow tables deleted (`rainbow`), not just unfeatured: they help only unsalted fast hashes,
  where a plain breach list on the GPU wins.
- [x] Version set to 2.0.0; README rewritten around the hashcat-riding planner (prune, rank,
  compile, identify, analyze). hashcat is now a documented prerequisite and a `doctor` check.

## The one number that decides scope

Everything past Phase 2 is justified only if the Phase 4 benchmark shows the cultural expansion
cracks passwords hashcat with rules and CUPP do not, sooner. Build Phase 1 and 2, run the
benchmark, and let the number decide how far Phase 3 is worth taking.

Update (27 Nov): the benchmark refutes the FAMOUS-cultural edge at two corpus scales (breach lists
already hold ~93-95% of the famous tokens people use; `bench/RESULTS.md`). The only surviving claim
for cultural expansion is deep person-specific context, which needs a real targeted (profile,
password) set to test. This is a strategic fork for Sam: either source that targeted set and run
the ablation to settle the person-specific claim, or accept the tool's edge is the ranker plus the
OSINT-plus-hashcat pipeline (not "cultural tokens no wordlist holds") and rewrite the pitch around
that. Note Phase 3 (learning inside a run) is a RANKER mechanism and is independent of the cultural
question, so its value does not depend on this fork.
