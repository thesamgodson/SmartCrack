"""SmartCrack effectiveness benchmark.

Measures guesses-to-crack (hit@N) for the ranked cultural engine against real attacker
baselines, so the one claim that justifies the tool, that cultural expansion cracks
passwords hashcat-with-rules and CUPP do not and does it sooner, is a number and not a story.

The whole benchmark runs as in-process guess *streams*: hit@N depends only on the order a
contestant emits candidates, not on GPU speed, so every contestant (the ranked engine, a
breach dictionary with a rule set, CUPP) is an ordered iterator and the metric is the index
at which the target password first appears. Deterministic, no hashcat binary, no GPU.

The headline number is only ever claimed against a real (profile, password) dataset; see
``bench/fixtures/DATA-SOURCING.md``. The shipped fixture is a harness smoke test, not a result.
"""

from __future__ import annotations
