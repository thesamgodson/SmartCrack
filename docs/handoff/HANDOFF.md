# SmartCrack handoff (current)

Project root: `/Users/sam/Documents/Projects/smartcrack-ai-hash-platform`
Branch: `feat/number-ordering-and-breach-first` (local, not pushed). Version 2.0.0.

> The earlier content of this file described the v5 LLM-ranked **Python cracker**, which was
> DELETED in the 30 Nov v2 rebuild. SmartCrack is now a **hashcat attack-planner**; it does not
> re-implement cracking. Do not resurrect the Python crack loop. The build sheet is
> `docs/v2-plan.md`; the proofs are `src/smartcrack/bench/RESULTS.md`.

## What it is
A hashcat attack-planner for authorised work. The proven edge is policy pruning: drop the
candidates/rules the target's enforced password policy makes impossible, so a slow or salted hash
spends GPU time only on candidates that could be the password. It also ranks a target profile into
a top-N wordlist (`rank`) and compiles an engagement's cracks into a report (`compile`).

## Done and verified (3 Dec 2026)
- **Static ruleset analysis (the plan's last open item):** `src/smartcrack/rulestatic.py`,
  `prune-rules` command, `bench rules` proof (`src/smartcrack/bench/rulestatic.py`). Drops the rules
  that provably cannot satisfy the policy BEFORE expansion, then runs hashcat natively on the
  survivors (`-a 0 wordlist -r pruned.rule`) with the GPU amplifier and `--restore` intact, which
  `prune-filter` gives up. Sound by construction (over-approximates each rule's output classes;
  drops only when a required class is unreachable for every base-word profile), pinned by a
  brute-force cross-check over 10 policies x ~2,000 rules in `tests/test_rulestatic.py`.
  Measured: on the bundled 100K list under `8:ul`, 64.4% of the 59-rule stock set dropped, 0 of 709
  held-out in-policy cracks lost. Honest scope (CLI surfaces it): fires on class-specific policies
  over a class-homogeneous base list; length-only/`NofM`/class-mixed lists drop ~nothing there, use
  `prune-filter`. Docs updated: v2-plan.md (ticked + dated subsection), README, RESULTS.md.
- Tests: 432 -> 441 (45 new in test_rulestatic.py). `uv run python -m pytest -q` green.

## State of the branch
4 commits ahead of `main`, plus the static-analysis work (commit it). NOT pushed. The `v2.0.0` git
tag still points at the OLD Python cracker; reconcile the tag when the branch is pushed.
When Sam says, push the branch and open the PR.

## Lint note (unchanged from before)
CI runs `ruff check src/ tests/`. The tree has pre-existing B008/UP045/I001 etc. (Typer + baseline);
`cli.py`/`bench/cli.py` are not ruff-clean and are not mass-reformatted. New library modules
(`rulestatic.py`, `bench/rulestatic.py`) are clean. The 3 Dec work adds no new error-code type.

## Check
- `cd <root> && uv run python -m pytest -q` -> all green.
- `uv run smartcrack prune-rules -r src/smartcrack/bench/fixtures/stock.rule --policy 8:ul -w <lowercase-wordlist> --authorized -o pruned.rule`
- `uv run smartcrack bench rules --corpus src/smartcrack/data/100K.txt --policy 8:ul --target-start 50000 --target-count 50000`
