# v2 proof: policy keyspace pruning (GPU time saved, zero cracks lost, real data)

Reproduce the headline with `smartcrack bench prune --corpus <rockyou.txt>`, and the correction
below with `smartcrack bench policy --corpus <rockyou.txt> --split difficulty`.

## First, the correction: rule synthesis from cracks is not the edge

An earlier v2 claimed rules synthesised from an org's own cracks beat a stock rule set 5.4x on the
held-out org. That number came from a RANDOM train/test split, which shares the org's shape
distribution between the half you train on and the half you test on. A real engagement never splits
that way: the already-cracked passwords are the EASY ones, the still-open hashes are the HARD
remainder, and they differ in shape precisely because the easy ones were easy. Under the honest
difficulty split (train on what a stock set cracks for free, test on the remainder it missed) the
edge collapses, on full rockyou:

| split | org rules crack of the held-out org | note |
|---|---|---|
| random (the old headline) | 5.4x the stock set, 141 unique | shares the shape distribution, inflated |
| difficulty (the real engagement) | 0.0% of the hard remainder (0 of ~12,000) | 0% at 200, 1000 and 2000 rules alike |

About 18% of that hard remainder is reachable in principle (readable shape, base word present in the
list), so the zero is a transfer failure, not a coverage gap: the habits learned from the easy
cracks are exactly the habits that already failed on the hard ones. So `smartcrack compile` survives
only as a report and org-vocabulary helper, not as a cracking claim.

## The replacement: prune the keyspace the policy makes impossible

The offensive unit is not a learned transform (it does not transfer); it is a logical constraint that
DOES hold on the hard remainder. On an authorised AD engagement you know the enforced password policy
(from `net accounts` or the GPO). A `hashcat -a 0` dict+rules attack cannot refuse the candidates
that policy makes impossible, so on a slow or salted hash (bcrypt, NetNTLMv2, Kerberos, WPA, KeePass,
Office), where every candidate costs real GPU time, it burns most of the budget on guaranteed misses.

**Setup (GPU-free, real data):** 20,000 frequency-ordered rockyou base words times the committed
59-rule stock set = 1,180,000 candidates. Prune to the target policy, then check that every real
in-policy rockyou password from a later, disjoint slice that the full attack reaches is still reached.

| policy | candidates kept | pruned | in-policy cracks lost |
|---|---|---|---|
| len>=8, upper+lower+digit | 278,059 / 1,180,000 | 76.4% | 0 of 456 |
| len>=8, upper+lower+digit+special | 37,975 / 1,180,000 | 96.8% | 0 |

Pruning is zero-loss by construction: a candidate is dropped only when the rule is one the engine
executes exactly AND the candidate it produces provably violates the policy; a rule with an operator
the engine cannot resolve is kept in every sub-attack. 76.4% fewer candidates is 76.4% less GPU time
on a slow hash, for the same cracks. But the cracks at risk are every password set under a policy
other than the one you supply: a domain does not enforce complexity retroactively, so anything set
before a policy change, plus PSO, service and machine accounts, can be below the current policy and
is often the fastest win. So treat pruning as ordering (run the compliant sub-attacks first) and run
an unpruned pass for anything that may predate the policy, rather than discarding it. Note too that
the `uld`/`ulds` rows model a policy that requires those exact classes (Linux pwquality style); a
Windows target enforces N of 5 categories (`3of5`), accepts more, and so prunes less.

## Now measured on real hardware: full rule language, real bcrypt, real wall-clock

The proof above is GPU-free and uses the simple stock rule set (the Python engine resolves it
exactly). With hashcat installed, the pruner runs faithfully against the FULL rule language by letting
hashcat's own engine expand the candidates, and drops into the pipeline at any scale:

    hashcat --stdout rockyou.txt -r dive.rule | smartcrack prune-filter --policy 8:3of4 | hashcat -m 3200 hashes.txt

hashcat generates every candidate (every operator resolved by hashcat, nothing re-implemented),
`prune-filter` drops the policy-impossible ones in constant memory (decoding hashcat's `$HEX[...]`
wrapper first, and counting the Windows five complexity categories and UTF-16 length as a domain
controller does), and the survivors hash on the GPU.

**Faithful pruned fraction** (hashcat `dive.rule`, 98,676 rules; 5,000 frequency-ordered rockyou
lowercase alpha base words = 493,350,000 candidates; counts from hashcat's own engine). These are
single-class base forms (`base_wordlist`: lowercase, alphabetic), the way a dictionary attack seeds
rules; the rules then add case, digits and symbols, and the policy prunes the ones that still fall
short:

| policy | candidates kept | pruned |
|---|---|---|
| len>=8, upper+lower+digit (`8:uld`) | 30,534,255 | 93.8% |
| len>=8, 3 of the complexity categories (`8:3of4`) | 43,152,664 | 91.3% |
| len>=8, upper+lower+digit+special (`8:ulds`) | 13,419,693 | 97.3% |

This single-class base-word figure is the best case for pruning, and also the usual dictionary-attack
seed, not a number an operator always sees. A raw wordlist piped straight in
(`hashcat --stdout rockyou.txt -r dive.rule`, mixed-case lines, many already carrying two or three
classes like `Password1` or `Summer2024`) prunes a smaller fraction, because more of the stream
already complies. The saving is largest exactly where it is most wanted: a big dictionary of plain
lowercase words against a strict policy on a slow hash.

**Length versus class (what is genuinely the filter's contribution).** A fair challenge is that much
of the prune is just length, which looks cheap. Decomposing the `8:3of4` cut on the same 493M
candidates: length alone (minlen 8) prunes 44.2%, and the class requirement prunes a further 47.1% on
top, for the 91.3% total. So the class-aware half is the larger half, not a sliver. And the length
half is not replicable by pre-filtering the base wordlist (`awk 'length>=8'`): `dive.rule` both
lengthens (append) and shortens (truncate) words, so a length-5 base can become a valid length-10
candidate and a length-10 base can truncate below 8. Only a POST-rule filter gets length right, which
is exactly what runs here.

**Measured wall-clock on real bcrypt** (hashcat `-m 3200`, cost 5, Apple M4 Max GPU, 6269 H/s),
native `hashcat -a 0 base -r dive.rule` (rules amplified on the GPU) versus the pruned pipe, both run
to exhaustion on a hash that never cracks (the real slow-hash grind), 20 base words x `dive.rule` =
1,973,400 candidates:

| run | candidates hashed | wall-clock | GPU rate |
|---|---|---|---|
| native, rules on GPU | 1,973,400 | 359s | 6139 H/s |
| pruned pipe | 81,520 | 52s | 5882 H/s |

The pruned pipe is about 7x faster wall-clock (hashing time alone 321s to 14s, 96% less), at the same
GPU rate. That last column matters: hashcat applies rules on the GPU as an amplifier, so a reasonable
fear is that piping a pre-expanded dict loses that and runs slower. It does not, on a slow hash: the
GPU is the bottleneck (6269 H/s consumes candidates far slower than the filter emits them, ~2.6M/s),
so fewer candidates is simply less time. At a realistic bcrypt cost of 10-12 the GPU is 32 to 128x
slower still, so the ~20 GPU-hours saved per 5,000-word slice at cost 5 becomes hundreds to thousands.

Zero-loss holds here too: the end-to-end run cracked 3 of 3 seeded in-policy passwords through the
pruned pipe, and the filter is proven against a reference (`test_predicate_matches_satisfied_by`,
fuzzed with caseless and astral characters) to drop a candidate only when its decoded form provably
violates the policy.

**Prior art, honestly.** The composition is not new: `pw-inspector` (THC-Hydra, ~2010) already filters
a candidate stream by length and class (`pw-inspector -m 8 -c 3 -l -u -n`), and the hashcat-utils
`len` + `req-include` pair piped from `hashcat --stdout` does the same in C, already in every
operator's kit, so `hashcat --stdout ... | pw-inspector ...` (or `| len 8 32 | req-include ...`) is
the same shape. What `prune-filter` adds is correctness
that matters on a real engagement: it decodes hashcat's `$HEX[...]` wrapper (pw-inspector judges the
literal `$HEX[...]` text and so mis-rates every hex-wrapped candidate), it counts the fifth Windows
complexity category (caseless-alphabetic scripts) so it never prunes a candidate a real DC would
accept, and it counts length in UTF-16 code units. It also does what hashcat cannot natively: reject
rules run CPU-side only with `-j/-k` in attack modes 1/6/7, never with `-r`, and cannot express "k of
n classes"; there is no post-rule length filter in `-a 0`. So a correct policy filter for the
dict+rules keyspace has a real, if narrow, place.

**Honest bounds.** On a FAST hash (NTLM, raw MD5) the saving is rarely the bottleneck, and piping a
pre-expanded dict there IS much slower than on-GPU rules (the amplifier matters once the GPU outpaces
host feeding), so keep native `-a 0 -r` there; pruning is for slow or salted hashes. For a production
run prefer materialising the survivors to a file (`... | prune-filter ... > survivors.txt`, then
`hashcat -a 0 survivors.txt`) to keep `--restore`, progress and hash-removal. Run one unpruned pass
for legacy, service and pre-policy accounts the policy does not govern. The upstream step (statically
dropping rules before expansion, GPU amplifier intact) is built and measured next. The edge is a
logical guarantee, now measured on real hardware, not a learned-habit estimate.

## Static ruleset analysis: drop provably-useless rules, keep hashcat native (3 Dec 2026)

`prune-filter` pipes candidates into hashcat from stdin, which gives up `--restore`, Markov ordering
and the on-GPU rule amplifier. `prune-rules` instead shrinks the RULE FILE, so hashcat still runs
`-a 0 wordlist -r pruned.rule` natively. It folds each rule's operators over a character-CLASS set
(not concrete candidates) to over-approximate the classes the output can hold, and drops a rule only
when a required class is unreachable for every base-word profile the wordlist contains (one pass over
the list, no per-rule expansion). Sound by construction, and pinned by a brute-force cross-check
(`tests/test_rulestatic.py`): over 10 policies and ~2,000 rules, no dropped rule satisfies for any
base word in its universe.

**Measured (GPU-free, bundled `data/100K.txt`, `smartcrack bench rules --policy 8:ul`).** Over a
20,000-word lowercase base list (one class profile) under a policy that requires both an upper and a
lowercase letter, the policy makes **64.4% of the 59-rule stock set (38 rules) provably useless** (an
all-lowercase word can only gain an uppercase from a capitalizing rule, so every non-capitalizing
rule is dead). The kept 21 rules still reach all **709** held-out in-policy cracks: **0 lost**. That
is 64% of the rule-amplified keyspace never generated, with hashcat's native pipeline intact.

**Honest scope (the CLI says this too).** It drops on CLASS requirements only. A length-only or
`NofM` policy drops nothing, because an arbitrary base word already meets it. A class-HETEROGENEOUS
base list drops little: the raw 100K list holds 15 class profiles, so some word already carries every
class and almost every rule can satisfy `8:ul` for one of them (only `u` drops). The win is a
class-specific policy over a class-homogeneous base list (a dictionary, a names list, a lowercased
corpus); `prune-filter` covers the `NofM` and heterogeneous cases per-candidate, and the two compose:
drop the dead rules here, run the survivors natively, add the stream filter on top if the policy is
`NofM`. No GPU claim is made for this yet; the number is rules dropped and cracks preserved, both on
real data.

---

# Coverage study: two real runs (model capability matters)

Corpus and baseline wordlist for both runs: the bundled `100K.txt` (a real frequency-ordered
breach list). Gazetteer: `fixtures/gazetteer.json` (6 famous interests, 61 insider tokens). This
is real breach data, so the numbers are reportable; the caveats that bound them are in full below.
Expansion temperature is 0.7, so per-seed counts vary a little run to run (recall is approximate).

## The two runs

| metric | gpt-oss-120b (Groq, mid-tier) | gemini-3.5-flash (frontier family) | meaning |
|---|---|---|---|
| recall | 0.50 (26/52, 5 seeds) | 0.82 (50/61, 6 seeds) | fraction of insider tokens the LLM produced |
| in-wild rate | 0.77 | 0.79 (48/61) | fraction that are the alpha base of a real breached password |
| recoverable | 2 | 2 | in-wild tokens the wordlist does NOT already hold |
| edge-recall | 0.00 (0/2) | 1.00 (2/2) | of those recoverable tokens, the share expansion recovered |

Run 1 (26 Nov 2026) was gpt-oss-120b; metallica was rate-limited out, so it covered 5 of 6 seeds.
Run 2 (27 Nov 2026) was gemini-3.5-flash over all 6 seeds. In run 2 the only two recoverable
tokens stayed `giggs` and `keane` (both Man Utd): the frontier-family model recovered BOTH, where
the mid-tier model recovered neither.

Per seed in run 2 (produced / in-wild / recoverable / recovered): arsenal-fc 13/8/0/0,
liverpool-fc 8/7/0/0, manchester-united 10/9/2/2, metallica 6/8/0/0, pokemon 6/7/0/0,
star-wars 7/9/0/0.

## What it says (and what it does NOT)

The earlier mid-tier run looked like a kill: edge-recall 0, "the edge is a story". The frontier
run shows most of that zero was a MODEL weakness, not a truth about breach lists. gpt-oss knew
only half the lexicon and missed the two gap tokens outright; gemini knew 82% and recovered both.
So caveat 2 from the first run (one mid-tier model) was real and material: model capability moves
recall from 0.50 to 0.82 and edge-recall from 0.00 to 1.00.

But this does NOT prove a crack-rate edge, for one blunt reason: recoverable is still only 2 of 61.
For famous entities, 46 of the 48 in-wild tokens (95.8%) are ALREADY standalone entries in the
100k breach list, so there are only two tokens in the whole gazetteer where an edge can even
exist. A capable model clears both, but two tokens is not a basis for a headline number. What the
frontier run removes is the interpretation "even a good model finds nothing a wordlist misses";
what stays open is whether a larger, non-famous token set has more than a sliver of headroom.

## Caveats (these still bound the finding)

1. **Famous-entity gazetteer.** Famous tokens are exactly the ones most likely already breached and
   in a wordlist, so this measures the weakest case for the edge: recoverable is a lower bound. The
   real claim lives in deep cuts (chants, stadiums, local and relational context) that a breach
   list may lack. edge-recall over n=2 is a capability check, not a verdict.
2. **Small baseline wordlist.** 100k is tiny next to a real attacker's list (rockyou is ~14M). A
   bigger baseline holds even more cultural tokens, which pushes recoverable toward zero and
   strengthens the kill direction for FAMOUS tokens; it also, separately, has room for far more
   deep-cut tokens in its tail, which is where the edge, if any, lives.
3. **gemini-3.5-flash is frontier family, not the top.** The frontier PRO model (gemini-3.1-pro)
   is paywalled on this key (free-tier limit 0). Flash is a current-generation model and a real
   step up from gpt-oss, but a PRO model would likely recall still more.
4. **Small sample.** 6 seeds, 61 tokens. Directional, not definitive. Temperature-0.7 sampling
   varies run to run.

## The recoverable band: the 100k corpus ceiling (run 27 Nov 2026)

The decisive structural question is how much headroom even exists: the recoverable band is the set
of alpha bases that are used in real passwords yet are NOT standalone wordlist entries (a cultural
token can only win if it is in this band). It is mined from the corpus alone, with no LLM and no
hand-picking (`smartcrack bench band`, `coverage.recoverable_band`). On the bundled 100k:

- 2547 recoverable bases (5.8% of all bases), but the strong slice (length >= 5, used in >= 3
  distinct passwords) is only 38 tokens.
- Those 38 are overwhelmingly noise, not culture: password-phrase fragments (`motherof`, `classof`,
  `familyof`), brand-plus-model alpha merges (`ferrarif`, `yamahar`, `mazdamx`, `hummerh`),
  transliterated foreign names and places (`vuonggialong`, `haohan`, `zheng`, `dhaka`), and
  keyboard walks (`qazse`, `edcvfr`, `qwertyasdfgzxcvb`). Almost none are cultural-interest tokens.

So the 100k corpus structurally cannot show a cultural edge: the band where an edge could live is
nearly empty of culture at this corpus size. This is the real ceiling on the coverage study here,
independent of the model or the gazetteer.

## Confirmed at scale: rockyou 14M (run 27 Nov 2026, data only, no LLM)

Caveat 2 predicted a bigger baseline would push the famous edge toward zero. It does. Against
rockyou (14,344,390 lines), each of the 61 gazetteer tokens was checked for standalone presence
and in-wild use (`gazetteer_vs_rockyou`, data only):

- standalone in rockyou: 57 of 61 (93%), reachable by a plain wordlist with no cultural expansion.
- used in the wild: 59 of 61 (97%).
- recoverable at scale (used but not standalone): just 2, `invincibles` (Arsenal 2003-04) and `kop`
  (Liverpool's stand). Only `coyg` and `ozil` are unused even across 14M passwords.

So the famous-cultural edge is structurally about two tokens at ANY corpus scale: a small corpus
barely contains the tokens, and a big corpus contains them as standalone entries. Either way there
is almost nothing for cultural expansion to add. Note the two survivors are fan-culture terms, not
player names, the faint hint that any real edge lives in deeper, person-specific ground, not in
famous trivia. The high-frequency rockyou recoverable band is itself noise (Flash/MySpace embed
fragments like `flashvars`/`pluginspage`, Spanish date merges like `dejulio`/`deabril`), not
culture, so there is no broad cultural seam hiding in the tail either.

## What this changes and the next test

The famous-entity version of the thesis is now refuted, and robustly: at 100k the famous
recoverable set is 2 tokens, at 14M it is 2 tokens, and the capable model already recalls the
standalone 93-95% that a plain wordlist reaches anyway. Breach lists hold famous-club trivia; a
good model recalls it; neither gives a crack-rate edge over a plain dictionary attack. The generic
corpus path is therefore exhausted: a bigger corpus does not open the edge, it closes it.

One hypothesis survives: deep, person-specific context (a child or pet name, a partner, a street, a
workplace, a private in-joke) that no breach list can contain because it is not public. That is the
only ground an LLM-plus-OSINT targeted expansion could win on, and it cannot be tested with any
generic corpus. It needs a real targeted (profile, password) set, and the ablation in `PROTOCOL.md`
(cultural vocabulary on vs off, same ranker) is the test. The ethical fast path is a CTF/HTB set
with themed, persona-tied passwords; the targeted-guessing research corpora (12306, Dodonew, CSDN)
are PII leaks and are out. Until such a set shows the cultural arm cracking what the mechanical arm
does not, no crack-rate edge is claimed.
