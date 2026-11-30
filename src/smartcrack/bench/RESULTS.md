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
on a slow hash, for the same cracks. The only cracks at risk are legacy or service accounts the
policy does not govern, so `prune` emits the compliant sub-attacks and tells you to run one unpruned
pass for those.

**Honest bounds.** On a FAST hash (NTLM, raw MD5) the saving is real but rarely the bottleneck, a
stock run finishes in seconds anyway; the value is on slow or salted hashes. Against a rule file
whose operators this engine cannot fully resolve (much of OneRule), the pruner keeps those rules
unconditionally, so the cut is smaller than on the fully-resolved stock set but still lossless;
faithful OneRule-scale pruning wants `hashcat --stdout` to expand candidates first. The edge is a
logical guarantee, measured, not a learned-habit estimate.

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
