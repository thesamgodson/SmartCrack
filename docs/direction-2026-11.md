# SmartCrack direction, November 2026

Three Opus reviews ran on 26 Nov 2026 (they ran on Opus 4.8, not the 5.5 intended, because the session had dropped to 4.8): one read the code, one scanned the 2025-2026 password-guessing research and tools, one argued against the current pitch. They reached the same conclusions without seeing each other's work, so treat the agreement below as a strong signal, not one opinion.

## The call

Make SmartCrack a sharp offensive targeted-password cracker for authorised work: penetration tests, red-team engagements, CTFs and password research on systems the operator is allowed to test. Keep the differentiator, the LLM turning a target profile into a person-specific vocabulary a wordlist does not hold, and make it win on the one offensive metric that counts, guesses to crack, by ranking the candidates and trying breach lists first. The engine stays (42 hashers, hashcat compat, HIBP, OSINT); it gets ranked, capped and pointed at hashcat's speed.

This is a legitimate dual-use category, where hashcat, John the Ripper, Hydra and CUPP already live. What keeps an offensive tool on the right side is authorisation, not a weaker engine, so the tool makes the operator assert they are allowed to test the target and logs what it did, the way a serious offensive tool does. Build nothing whose only use is targeting people the operator has no permission to test.

Ship items 1 and 2 below this week (they need no model). Then build the ranker (item 3), because guesses to crack is the whole game offensively. The benchmark (item 7) proves the cultural edge is real by showing it cracks more in the first N guesses than hashcat with rules and than CUPP; if it does not, the differentiator is a story, not an edge, and the tool is a worse hashcat.

## What they agreed on

The tool's advantage is the LLM step that turns a profile into a rich, person-specific vocabulary (Arsenal into Bergkamp, #10, Highbury, COYG). That part is good and worth keeping. Everything the pitch claims around it is the wrong bet:

- The candidates are not ranked, so the tool is a brute-force enumerator with an LLM vocabulary, not a smart cracker.
- "82M candidates in seconds" is a liability, not a feature.
- The core idea is not novel, and a shipping PyPI tool already does the same pipeline.
- "Stay ahead of the scene" and the raw candidate count are the wrong bet for a 200-download tool. What wins offensively is ranked guesses that beat hashcat with rules and CUPP; the tool's legitimacy rests on an authorisation posture (see the fixes below), not on a weaker engine.

## The hard finding: ranking, not volume

The real metric is guesses to crack (reported in the field as hit@100 or hit@1000), because an attacker or auditor gets few guesses per account. The code review found SmartCrack decides candidate order only by a fixed phase sequence in `expanded_combo.py`, with no likelihood score anywhere. The order is partly backwards: numeric suffixes come out in `sorted()` order (`expanded_combo.py:276`), so `name0`, `name00`, `name01` are tried before `name2024` or the birth year, and the one-and-two-digit fragments from `_explode_numbers` dominate the early guesses. The LLM's own likelihood signals are captured in `MutationProfile` and then flattened away, and the only ranking-capable function, `ai_ranked_combos` in `combo.py:99`, is never called from `src/`.

The research backs this up. A study from October 2025 ("When Intelligence Fails", arXiv 2510.17884) measured off-the-shelf LLMs at under 1.5% hit@10 where PCFG and Markov models reach about 30% on the same profiles. So the LLM is strong at expanding vocabulary and weak at producing a final ranked list. The pitch should be LLM expansion plus statistical ranking, not a single LLM call.

"82M in seconds" is true only where it does not matter and false where it does. For fast unsalted hashes (NTLM, raw MD5) a single GPU does hundreds of billions of guesses a second, so 82M is nothing, but you would run the 10-billion-entry breach list instead, which is made of real passwords people actually chose. For slow salted hashes (bcrypt, Argon2, yescrypt), which is what real systems store, 82M collapses: bcrypt at cost 12 is roughly 15 hours for 82M on one RTX 4090, and Argon2id was measured at about 490 hashes a second on an eight-card rig (Specops, 2026), so 82M is days. For slow hashes the guess budget is tiny, so ranked quality in the first few thousand guesses is everything, which is the opposite of spraying 82M unranked.

## The idea is not novel

Two reviews independently found the nearest prior art, and it is close:

- **WordForge** (on PyPI) already does OSINT to LLM-generated contextual wordlist to HIBP check, with Anthropic and OpenAI backends, output made to feed hashcat and hydra. This is SmartCrack's tool-twin, already installable.
- **KAPG** (arXiv 2510.23036, Oct 2025) is a paper built on the exact thesis that cultural knowledge no wordlist contains helps guessing. Same idea, different engine (a knowledge base, not an LLM, and not per-person).
- **PassLLM** (USENIX Security 2025) is the measured baseline: an LLM tuned for PII-targeted guessing, 12.5% to 31.6% of users within 100 guesses.
- **TarGuess** (CCS 2016) and **CUPP** (around 2005) own targeted guessing and profile-to-wordlist generation. The LLM swap is an increment on a twenty-year-old idea.

What is genuinely SmartCrack's, as far as the reviews could find, is the individual-level cultural fan-out (one interest into its whole sub-culture lexicon) packaged end to end with 42 hashers and HIBP. That is a product and packaging edge, not a technical moat.

## The bet, and the one risk

The reviews first pushed a defensive pivot (an exposure auditor). Sam's call is to keep it offensive, which is a clean choice: the metric is unambiguous (guesses to crack), the category is well understood, and the tool stays what it already is. The honest consequence to hold onto: a pure offensive cracker competes head-on with hashcat plus a good rule set plus CUPP, so the LLM cultural expansion has to earn its place by cracking passwords those do not, sooner. That makes two things load-bearing, the ranking (item 3) and the benchmark that proves the edge (item 7). Everything else is table stakes a red-teamer already has.

## What to do, in order

Each item names the file to change and why it raises crack rate per guess or product quality.

1. **Rank candidates most-probable-first.** Use PCFG-style probability-ordered enumeration (Weir et al., IEEE S&P 2009; the priority-queue variant in `lakiw/pcfg_cracker`). SmartCrack's `generate_from_expanded` (`expanded_combo.py:31`) is already a probabilistic grammar in disguise: every candidate is a template of token class, separator, number or suffix, with case and leet transforms. Give each terminal choice a log-weight from signals already on `MutationProfile` and `ExpandedProfile` (`models.py:134-160`): token class (high-confidence seeds and names highest, then direct keywords, then cultural, generational and locale slang), separator from `separator_preference`, number and suffix weight (four-digit years and birth year high, bare short fragments low), case from `capitalization_style`, leet gated by `leet_likelihood`, a bonus for lengths inside `typical_length_range`. Score is the sum of the choices' log-weights; emit descending through a bounded top-K min-heap, so no 82M materialisation and no unbounded `seen` set. PCFG order is exact here because the grammar is small and known, and the weights double as the explainer in item 7. Week-one half-step: generate a few million, score, keep top-K, then move to heap enumeration. Files: `expanded_combo.py:31`, new `ranking.py`. This is the single biggest lever on guesses to crack. Size: large.

2. **Make breach lookup step one.** HIBP already exists in the tool but runs late. Run the Pwned Passwords k-anonymity range API before generating anything, because about 41% of real-world compromises use a known-breached password (Cloudflare, 2024). A cracker that skips the step that clears 40% of accounts is a demo, not an auditor. Size: small.

3. **Cap output and ride hashcat.** Replace the raw 82M candidate dump with a ranked top-N (a few thousand to about 100k) plus a generated hashcat `.rule` file and masks, so the expansion runs on hashcat's engine instead of a slower Python loop. Delete "82M in seconds" from the pitch. Size: medium.

4. **Fix the silent LLM fallback.** The `--expand` call (`knowledge_expander.py:243`) has no JSON mode and no `max_tokens`, so a long reply truncates, JSON parsing throws, and the run quietly drops to the weak mechanical fallback: you think you ran the smart attack, you did not. Add `response_format` json_object and a token cap, narrow the broad `except`, log loudly on fallback, and have the call return a confidence weight per token to feed step 1. Delete `ai_ranked_combos` (`combo.py:99`) rather than wire it in: asking the LLM for the ranked list is the weak approach the research rules out, and the statistical ranker in step 1 replaces it. Size: medium.

5. **Use the adaptive batch sizing that already exists.** `recommended_batch_size` and `recommended_max_workers` (`cracker.py:51`, `cracker.py:64`) are written and unit-tested but never called in a real run, so `run_orchestrated` cracks bcrypt and Argon2 with 10,000-candidate chunks across all cores, which thrashes memory-hard hashes. Default the batch and worker counts from these helpers by hash type. Size: small, high correctness payoff.

6. **Add a cracked-password explainer for the engagement report.** When a hash cracks, record why: the winning candidate, its guess rank, and the provenance of each token (read off the profile, inferred from it by the LLM, or a common mangle). A red-teamer writes this straight into the client report ("three admins' passwords derive from the company football sponsorship; here is the pattern to ban in policy"), which is the recommendation an engagement is paid for. This is a reporting feature for the operator, not a consumer card. Size: medium.

7. **Build the effectiveness benchmark (the proof the edge is real).** This is the real work (one to two focused weeks) and the writeup, and offensively it is the thing that justifies choosing SmartCrack over hashcat. Measure guesses to crack (hit@N at N = 100, 1,000, 10,000, 100,000) for SmartCrack ranked against two real baselines: hashcat with a breach wordlist and a standard rule set, and CUPP's profile-to-wordlist. The baselines must be real attackers, not strawmen: breach corpora already hold culture (footballer surnames are among the most-breached passwords), so the test is whether the cultural expansion cracks passwords the breach stack plus rules does not, sooner. Keep a breach-residual control: count a cultural win only when its token is both in the ingested profile and absent from the breach corpus, so the edge is not just breach-list overlap. Data: for a targeted-cracking benchmark you need password-with-profile pairs. The clean routes are a CTF or HackTheBox-style target set, the published research corpora others cite (RockYou and similar, for the untargeted baseline), and a small set of consented volunteers for the targeted arm (ask for a password built their normal way, not a real one). A null result (cultural adds little beyond breach lists plus rules) is still a true finding and saves the differentiator from being a claim nobody tested. Size: large.

## Smaller fixes the code review flagged

- NTLM auto-detection is dropped: `identify_hash` keeps only the top guess and `smart` never fills `possible_types`, so an NTLM hash read as MD5 fails silently. Populate `possible_types` from the ranked list (`hash_id.py:92`) and try them (`cli.py`, `cracker.py:180`).
- The `seen` dedup set in `generate_from_expanded` is unbounded, so at 82M it is gigabytes in the main process. Bound it once step 1 caps output.
- `combo_candidates` (`combo.py:29`) materialises the whole second wordlist into RAM and does a full cross product with no cap.
- Estimator speeds are fantasy: `HASH_SPEEDS` claims MD5 at 5M hashes a second (`estimator.py:17`) against a pure-Python loop, so ETAs mislead. Calibrate against a quick benchmark.
- MD4 is implemented three times (`cracker.py:126`, `cracker.py:183`, `hashers.py:74`). Fix the shared function once.
- OSINT presence check is status-code only (`osint/username_enum.py:46`), so soft-404 pages read as found and pollute the profile.
- No end-to-end test asserts a known profile cracks its password within N guesses. Add one, which also locks in step 1.
- No authorisation posture in code: no acknowledgement that the operator is allowed to test the target, no run log of what was cracked (the `--audit` flag only scores strength). Serious offensive tools carry both, and for an openly downloadable tool under Sam's name they are what keep its use, and him, on the authorised side. Add a one-time authorisation acknowledgement and a local run log. This does not weaken the engine; it is the same posture a pentest tool is expected to ship with.

## The honest line

The cultural insight is real and under-exploited: a target's public context lowers the entropy of their passwords, and breach corpora do not hold that specific person's local context. The mistake is spraying it as 82M unranked candidates for the hashes where volume is free and useless. Keep the LLM for expansion, feed a real ranker, try breach lists first, and prove with the benchmark that the cultural vocabulary turns into cracks sooner than hashcat with rules and CUPP. That is the offensive edge, or it is nothing.
