# SmartCrack

A hashcat attack-planner for authorised work (pentest, red team, CTF). Its core move: prune a dict+rules attack to the target's enforced password policy, so on a slow or salted hash hashcat spends its GPU time only on candidates that could satisfy the policy, not the large majority it makes impossible. SmartCrack plans the attack; hashcat runs it. It does not re-implement cracking.

[![CI](https://github.com/thesamgodson/SmartCrack/actions/workflows/ci.yml/badge.svg)](https://github.com/thesamgodson/SmartCrack/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Built on hashcat](https://img.shields.io/badge/built_on-hashcat-green.svg)](https://hashcat.net/hashcat/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## The edge: prune the keyspace the policy makes impossible

On a slow or salted hash (bcrypt, NetNTLMv2, Kerberos, WPA, KeePass, Office) every candidate costs real GPU time, and a `hashcat -a 0` dict+rules attack has no way to skip the candidates the target's password policy makes impossible: too short, or missing a required character class. `smartcrack prune-filter` is a streaming stage you drop into the hashcat pipeline, so hashcat's own engine generates the candidates (the full rule language, nothing re-implemented), SmartCrack removes the policy-impossible ones in constant memory, and the survivors hash on the GPU:

```bash
# Prune a dict+rules attack to the enforced policy, for a bcrypt target
hashcat --stdout rockyou.txt -r dive.rule | smartcrack prune-filter --policy 8:3of4 | hashcat -m 3200 hashes.txt
```

**Measured on real hardware.** Native `hashcat -a 0 base -r dive.rule` versus the pruned pipe, both run to exhaustion on real bcrypt (Apple M4 Max GPU): the pruned pipe hashes 81,520 candidates instead of 1,973,400 and finishes in **52s instead of 359s (about 7x faster), at the same GPU rate** (5882 vs 6139 H/s), zero cracks lost among passwords set under that policy. Against hashcat's own `dive.rule` (98,676 rules) expanded over lowercase dictionary base words, **91 to 97% of the keyspace** cannot satisfy a typical policy and is pruned (a raw wordlist whose lines already mix case, digits and symbols, like `Password1`, prunes a smaller share, because more of it already complies). Because it drops only candidates it can PROVE violate the policy, the saving holds on the hard still-open remainder of an engagement, where learned-habit tricks collapse (`smartcrack bench policy --split difficulty` shows that collapse).

Zero-loss against the policy you supply: it decodes hashcat's `$HEX[...]` wrapper, counts the Windows five complexity categories and UTF-16 length, and drops a candidate only when that policy provably rejects it. Two honest limits follow. A domain does not enforce complexity retroactively, so a captured hash set holds passwords set under older or laxer policies (and PSO, service and machine accounts) that pruning to the current policy would discard: treat pruning as ordering (compliant first) and run an unpruned pass for anything that may predate the policy. And the Windows rule is always N of 5 categories, never specific classes, so give a Windows target an `NofM` policy, not `uld`/`ulds`. Honest prior art: `pw-inspector` (THC-Hydra, ~2010) and the hashcat-utils `len` + `req-include` pipe both do the length-and-class filter shape; `prune-filter` is the version that gets `$HEX`, Unicode and the fifth category right. Full method, numbers and bounds in `src/smartcrack/bench/RESULTS.md`.

`smartcrack prune` (the planner) prints this pipe for your rule file and policy, and also writes offline sub-attack files for environments without hashcat.

### Or drop dead rules up front and keep hashcat native

The streaming pipe reads candidates from stdin, so hashcat loses `--restore`, Markov ordering and its on-GPU rule amplifier. `smartcrack prune-rules` instead shrinks the rule file itself, so hashcat still runs a native `-a 0 wordlist -r pruned.rule` attack with the amplifier and restore intact. It reasons about each rule's output *classes* (not concrete candidates) and drops a rule only when no base word in your wordlist could make it satisfy the policy, so unlike the per-candidate filter it needs no expansion:

```bash
# Drop the rules that cannot satisfy an upper+lower policy for this (lowercase) wordlist, then run the rest
smartcrack prune-rules -r dive.rule --policy 8:ul -w names.txt -o pruned.rule -t netntlmv2
hashcat -m 5600 -a 0 hashes.txt names.txt -r pruned.rule
```

On a lowercase base list under `8:ul`, only capitalizing rules can ever add the required uppercase, so the rest are provably dead: on the bundled 100K list it drops **64% of a 59-rule stock set and loses zero in-policy cracks** (`smartcrack bench rules`, `src/smartcrack/bench/RESULTS.md`). Honest scope, which the command states: it drops on class requirements only, so a length-only or `NofM` policy drops nothing, and a class-mixed breach list (rockyou, the raw 100K) drops little because some word already carries every class. The big win is a class-specific policy over a class-homogeneous base list; `prune-filter` covers the rest, and the two compose.

## The profile side

SmartCrack also builds a ranked, person-specific candidate stream for one target and hands the top-N to hashcat, so the GPU spends its guesses most-likely-first. It:

- turns OSINT and a target profile into candidates, with an optional LLM call that adds cultural and person-specific tokens on top of the breach wordlist,
- ranks them with a probability model so the likeliest guesses go first, and
- caps to a top-N and emits the hashcat command (rule files, masks, mode mapping), so the cultural candidates run on the GPU, not a Python loop.

```bash
# Build a ranked, profile-specific stream for one target and print the hashcat command
smartcrack rank --profile-name Johnny --profile-keywords "arsenal,football" \
  --profile-birthdate 1990-01-15 --expand -o candidates.txt
```

Honest about the edge: for *famous* cultural tokens it is small, because breach lists already hold roughly 93 to 95% of the public-culture words people actually use (measured in `src/smartcrack/bench/RESULTS.md`). The cultural expansion earns its place on deep, person-specific context (a pet, a child, a street, an in-joke) that no breach list can contain, and on the ranking that puts it first. The headline crack-rate number stays deferred until it is measured on a real targeted dataset (`src/smartcrack/bench/PROTOCOL.md`).

## Features

- **Policy keyspace pruning**: prune a dict+rules attack to the target's enforced policy, zero-loss against that policy, so a slow or salted hash wastes no GPU time on policy-impossible candidates. Filter the candidate stream (`prune-filter`), or statically drop the rules that provably cannot satisfy the policy and keep hashcat's native pipeline (`prune-rules`).
- **Ranked candidate engine**: token, number, separator, suffix and case variants, scored most-likely-first and capped to a top-N for hashcat (guesses-to-crack, not raw volume).
- **Knowledge expansion**: one Gemini/OpenAI call extracts cultural and person-specific tokens, cached to disk, with a confidence weight per category that feeds the ranker.
- **Org-rule and report compiler**: turn an engagement's cracks into a ranked hashcat `.rule` file, a `.hcmask`, and an org base-token list for the writeup (`compile`).
- **Hash identification**: 42 hash types recognised, 38 mapped to their hashcat mode, so you know which `-m` to run; 24 structural prefix patterns for instant detection (`identify`).
- **Hashcat compatibility**: mode mappings, `.rule` files, `.hcmask` export, potfile parsing.
- **Potfile analysis**: strength, entropy and pattern distribution of a hashcat potfile, for the engagement report (`analyze`).
- **OSINT automation**: username enumeration feeds automatic profile building (`osint`).

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

SmartCrack plans the attack; [hashcat](https://hashcat.net/hashcat/) runs it, so install hashcat too (`brew install hashcat`, or your distro's package). Run `smartcrack doctor` to check it is on your PATH.

## Quick start

```bash
# Prune a dict+rules attack to the target's enforced policy (slow/salted hashes)
smartcrack prune --rules OneRule.rule --wordlist rockyou.txt --policy 8:3of4 -t bcrypt -o pruned/

# Rank a target profile into a top-N wordlist and print the hashcat command
smartcrack rank --profile-name John --profile-keywords "arsenal" --expand -o candidates.txt

# Identify a hash type (to pick the hashcat -m mode)
smartcrack identify -H '$P$B9xv18PXFDqXIrNOiRkHpNdyInuUbi1'

# Compile this engagement's cracks into a ranked rule set and org-token list for the report
smartcrack compile --potfile hashcat.potfile --org-tokens "acme,northstar" -o org.rule

# Analyse a hashcat potfile for the report
smartcrack analyze --potfile hashcat.potfile

# Check your setup (Python, hashcat, wordlists, LLM config)
smartcrack doctor
```

## Hash types recognised

SmartCrack identifies these types and maps them to the matching hashcat mode, so you run the right `-m`. The cracking itself is hashcat's job.

| Category | Types |
|----------|-------|
| **Fast** | MD5, SHA1, SHA224, SHA256, SHA384, SHA512, NTLM, LM |
| **Linux** | md5crypt ($1$), sha256crypt ($5$), sha512crypt ($6$), yescrypt ($y$) |
| **Web CMS** | WordPress/phpBB ($P$/$H$), Drupal7 ($S$) |
| **Windows AD** | NTLM, NetNTLMv1/v2, Kerberos TGS/ASREP, DCC1/DCC2, LM |
| **Databases** | MySQL 4.1, MSSQL 2012, Oracle 11g/12c, PostgreSQL md5/SCRAM |
| **Frameworks** | Django PBKDF2, bcrypt, Argon2, scrypt |
| **Files** | KeePass, MS Office, PDF, RAR5, 7-Zip |
| **Crypto** | Bitcoin, Ethereum |
| **Network** | WPA2 PMKID, Cisco type 8/9 |
| **Other** | macOS PBKDF2, LDAP SSHA |

## LLM configuration

```bash
# Gemini (free tier available)
export SMARTCRACK_API_KEY="AIza..."
export SMARTCRACK_PROVIDER="gemini"

# OpenAI
export SMARTCRACK_API_KEY="sk-..."
export SMARTCRACK_PROVIDER="openai"

# Auto-detect from key prefix (no --provider needed)
export SMARTCRACK_API_KEY="AIza..."  # auto-detects Gemini
```

Supported providers: `gemini`, `openai`, `groq`, `together`, `openrouter`. Any OpenAI-compatible endpoint works via `--llm-base-url`.

## Commands

| Command | Description |
|---------|-------------|
| `prune` | Prune a dict+rules attack to the target's enforced policy (slow/salted hashes) |
| `rank` | Rank a profile into a top-N wordlist and print the hashcat command |
| `compile` | Summarise an engagement's cracks for the report, and build an org-vocabulary token list |
| `identify` | Identify hash type(s) and the matching hashcat mode |
| `analyze` | Analyse passwords from a hashcat potfile |
| `osint` | OSINT username enumeration |
| `doctor` | Check system readiness (Python, hashcat, wordlists, LLM) |
| `bench` | Reproduce the pruning proof and the difficulty-split study |
| `plugins` | List installed plugins |
| `version` | Show version |

## Authorised use only

SmartCrack is for planning attacks on hashes you are authorised to crack: your own, a CTF, or a sanctioned engagement with written permission. `prune`, `rank` and `compile` record an authorisation acknowledgement and write a local run log. Do not point it at anything you do not have permission to test.

## Development

```bash
pytest                          # 387 tests
pytest --cov=src               # with coverage
ruff check src/ tests/         # lint
```

## License

MIT
