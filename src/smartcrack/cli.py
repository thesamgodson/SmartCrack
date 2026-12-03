"""CLI entry point using Typer.

SmartCrack plans the optimal hashcat attack and gets out of the way: it prunes a dict+rules
attack to the target's enforced policy (`prune`), ranks a target profile into a top-N wordlist
(`rank`), compiles an engagement's cracks into a ranked rule set (`compile`), identifies hash
types for the matching `-m` mode (`identify`), and analyses a hashcat potfile for the report
(`analyze`). It does not re-implement cracking; hashcat does that, on the GPU.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from smartcrack import __version__
from smartcrack.bench.cli import bench_app
from smartcrack.hash_id import identify_hash
from smartcrack.models import HashType, LLMConfig, TargetProfile

app = typer.Typer(
    name="smartcrack",
    help="Plan the optimal hashcat attack: prune by policy, rank by profile, compile org rules.",
    no_args_is_help=True,
)
console = Console()

app.add_typer(bench_app, name="bench")

BANNER = r"""
 ____                       _    ____                _
/ ___| _ __ ___   __ _ _ __| |_ / ___|_ __ __ _  ___| | __
\___ \| '_ ` _ \ / _` | '__| __| |   | '__/ _` |/ __| |/ /
 ___) | | | | | | (_| | |  | |_| |___| | | (_| | (__|   <
|____/|_| |_| |_|\__,_|_|   \__|\____|_|  \__,_|\___|_|\_\
"""


def _print_banner() -> None:
    console.print(BANNER, style="bold cyan")
    console.print(f"  v{__version__}  hashcat attack-planner for authorised work\n", style="dim")


def _profile_from_flags(
    name: str,
    lastname: str,
    birthdate: str,
    nickname: str,
    partner: str,
    partner_birthdate: str,
    pet: str,
    child: str,
    keywords: str,
    numbers: str,
) -> TargetProfile | None:
    """Build a TargetProfile from the CLI profile flags, or None when none were given."""
    if not any([
        name, lastname, birthdate, nickname, partner,
        partner_birthdate, pet, child, keywords, numbers,
    ]):
        return None
    return TargetProfile(
        first_name=name,
        last_name=lastname,
        nickname=nickname,
        birthdate=birthdate,
        partner_name=partner,
        partner_birthdate=partner_birthdate,
        pet_name=pet,
        child_name=child,
        keywords=tuple(k.strip() for k in keywords.split(",") if k.strip()),
        special_numbers=tuple(n.strip() for n in numbers.split(",") if n.strip()),
    )


@app.command()
def identify(
    hash_value: str = typer.Option(..., "--hash", "-H", help="Hash to identify"),
) -> None:
    """Identify the type(s) of a hash."""
    _print_banner()
    console.print(f"[bold]Hash:[/] {hash_value}\n")

    results = identify_hash(hash_value)
    for hash_type, confidence in results:
        pct = f"{confidence * 100:.0f}%"
        console.print(f"  [cyan]{hash_type.name:<12}[/]  confidence: [bold]{pct}[/]")


@app.command()
def version() -> None:
    """Show version."""
    console.print(f"smartcrack v{__version__}")


@app.command()
def plugins() -> None:
    """List installed plugins."""
    from smartcrack.plugins.discovery import list_plugins

    found = list_plugins()
    for group, names in found.items():
        if names:
            console.print(f"[bold]{group}:[/bold] {', '.join(names)}")
        else:
            console.print(f"[bold]{group}:[/bold] [dim]none[/dim]")


@app.command()
def osint(
    username: str = typer.Argument(..., help="Username to investigate"),
) -> None:
    """Run OSINT username enumeration."""
    _print_banner()
    from smartcrack.osint.username_enum import enumerate_username

    console.print(f"[bold]Enumerating username:[/] {username}\n")
    found_count = 0
    for result in enumerate_username(username):
        status = "[green]FOUND[/green]" if result.found else "[dim]not found[/dim]"
        console.print(f"  {result.platform:15s} {status}  {result.url}")
        if result.found:
            found_count += 1
    console.print(f"\n[bold]Found on {found_count} platforms[/]")


@app.command()
def rank(
    output: Path = typer.Option(..., "--output", "-o", help="Wordlist file to write (ranked, most-likely first)"),
    limit: int = typer.Option(100_000, "--limit", "-n", help="Maximum candidates to write", min=1),
    hash_type: str = typer.Option("", "--type", "-t", help="Hash type, to print the matching hashcat command"),
    hashcat_mode: Optional[int] = typer.Option(None, "--hashcat-mode", "-m", help="Hashcat mode number (overrides --type for the printed command)"),
    hash_file: str = typer.Option("hashes.txt", "--hash-file", help="Hash file name to show in the printed hashcat command"),
    masks_out: Optional[Path] = typer.Option(None, "--masks", help="Also write a .hcmask file of brute-force masks (run with -a 3)"),
    profile_name: str = typer.Option("", "--profile-name", help="Target first name"),
    profile_lastname: str = typer.Option("", "--profile-lastname", help="Target last name"),
    profile_birthdate: str = typer.Option("", "--profile-birthdate", help="Target birthdate (YYYY-MM-DD)"),
    profile_nickname: str = typer.Option("", "--profile-nickname", help="Target nickname"),
    profile_partner: str = typer.Option("", "--profile-partner", help="Partner name"),
    profile_partner_birthdate: str = typer.Option("", "--profile-partner-birthdate", help="Partner birthdate (YYYY-MM-DD)"),
    profile_pet: str = typer.Option("", "--profile-pet", help="Pet name"),
    profile_child: str = typer.Option("", "--profile-child", help="Child name"),
    profile_keywords: str = typer.Option("", "--profile-keywords", help="Comma-separated keywords"),
    profile_numbers: str = typer.Option("", "--profile-numbers", help="Comma-separated special numbers"),
    expand: bool = typer.Option(False, "--expand", help="Expand profile via LLM for cultural keywords"),
    provider: str = typer.Option("", "--provider", envvar="SMARTCRACK_PROVIDER", help="LLM provider: gemini, openai, groq, together, openrouter"),
    api_key: str = typer.Option("", "--api-key", envvar="SMARTCRACK_API_KEY", help="LLM API key"),
    llm_base_url: str = typer.Option("", "--llm-base-url", envvar="SMARTCRACK_LLM_BASE_URL", help="Custom LLM base URL"),
    llm_model: str = typer.Option("", "--llm-model", envvar="SMARTCRACK_LLM_MODEL", help="LLM model name"),
    authorized: bool = typer.Option(False, "--authorized", envvar="SMARTCRACK_AUTHORIZED", help="Confirm you are authorised to test this target"),
) -> None:
    """Rank a target profile into a top-N wordlist, then hand it to hashcat.

    The cultural, person-specific candidates come out most-likely-first and run on the GPU
    (hashcat -a 0), not a Python loop. Add --expand with an LLM provider for the cultural
    word map; without one, the profile is expanded mechanically.
    """
    _print_banner()

    from smartcrack.authorization import assert_authorized

    try:
        assert_authorized(assume_yes=authorized, notify=lambda m: console.print(f"[yellow]{m}[/]"))
    except PermissionError:
        console.print("[red]Authorisation not confirmed. Aborting.[/]")
        raise typer.Exit(code=1) from None

    profile = _profile_from_flags(
        profile_name, profile_lastname, profile_birthdate, profile_nickname,
        profile_partner, profile_partner_birthdate, profile_pet,
        profile_child, profile_keywords, profile_numbers,
    )
    if profile is None:
        console.print("[red]rank needs a target profile. Add at least --profile-name or --profile-keywords.[/]")
        raise typer.Exit(code=1)

    from smartcrack.knowledge_expander import _fallback_expand, expand_profile

    expanded = None
    if expand:
        from smartcrack.providers import resolve_provider

        resolved_url, resolved_key, resolved_model = resolve_provider(
            provider=provider or None, api_key=api_key, base_url=llm_base_url, model=llm_model,
        )
        if resolved_key and resolved_url:
            console.print(f"[bold]LLM:[/] {resolved_model} (expanding)")
            expanded = expand_profile(
                profile, LLMConfig(base_url=resolved_url, api_key=resolved_key, model=resolved_model)
            )
        else:
            console.print("[yellow][!] --expand set but no LLM provider resolved; expanding mechanically.[/]")
    if expanded is None:
        expanded = _fallback_expand(profile)

    from smartcrack.ranking import write_ranked_wordlist

    console.print(f"[yellow][*] Ranking candidates (top {limit:,})...[/]")
    count = write_ranked_wordlist(expanded, str(output), limit=limit)
    console.print(f"[green][+] Wrote {count:,} ranked candidates to[/] [bold]{output}[/]")

    mode = _resolve_hashcat_mode(hash_type, hashcat_mode)
    if mode is None and hash_type:
        console.print(f"[yellow][!] No hashcat mode known for type '{hash_type}'; fill -m yourself.[/]")

    mode_str = str(mode) if mode is not None else "<mode>"
    console.print("\n[bold]Run it on the GPU:[/]")
    console.print(f"  [cyan]hashcat -m {mode_str} -a 0 {hash_file} {output}[/]")

    mask_count = 0
    if masks_out is not None:
        from smartcrack.mask import masks_from_profile

        masks = masks_from_profile(expanded)
        masks_out.write_text("\n".join(masks) + ("\n" if masks else ""), encoding="utf-8")
        mask_count = len(masks)
        console.print(f"[green][+] Wrote {mask_count} masks to[/] [bold]{masks_out}[/]")
        console.print(f"  [cyan]hashcat -m {mode_str} -a 3 {hash_file} {masks_out}[/]")

    from smartcrack.run_log import log_run

    log_run({"event": "rank", "candidates": count, "masks": mask_count, "hashcat_mode": mode})


def _resolve_hashcat_mode(hash_type: str, hashcat_mode: Optional[int]) -> Optional[int]:
    """Resolve a hashcat mode from an explicit -m or a --type name, or None."""
    if hashcat_mode is not None:
        return hashcat_mode
    if not hash_type:
        return None
    from smartcrack.hashcat_compat import mode_for_hash_type

    type_map: dict[str, HashType] = {
        "md5": HashType.MD5, "sha1": HashType.SHA1, "sha256": HashType.SHA256,
        "sha512": HashType.SHA512, "ntlm": HashType.NTLM, "bcrypt": HashType.BCRYPT,
        "md5crypt": HashType.MD5CRYPT, "sha256crypt": HashType.SHA256CRYPT,
        "sha512crypt": HashType.SHA512CRYPT, "phpass": HashType.PHPASS,
        "wordpress": HashType.PHPASS, "mysql": HashType.MYSQL41,
        "netntlmv2": HashType.NETNTLMV2, "kerberos": HashType.KERBEROS_TGS,
    }
    mapped = type_map.get(hash_type.lower())
    return mode_for_hash_type(mapped) if mapped is not None else None


@app.command(name="compile")
def compile_rules(
    cracked: Optional[Path] = typer.Option(None, "--cracked", "-c", help="File of already-cracked plaintexts, one per line"),
    potfile: Optional[Path] = typer.Option(None, "--potfile", "-p", help="Hashcat potfile (hash:plain) of this engagement's cracks"),
    rules_out: Path = typer.Option(Path("org.rule"), "--rules-out", help="Hashcat rule file to write"),
    masks_out: Path = typer.Option(Path("org.hcmask"), "--masks-out", help="Hashcat mask file to write"),
    tokens_out: Path = typer.Option(Path("org_tokens.txt"), "--tokens-out", help="Org base-token wordlist to write"),
    org_tokens: str = typer.Option("", "--org-tokens", help="Comma-separated org vocabulary (company, product, team)"),
    base_wordlist: str = typer.Option("rockyou.txt", "--base-wordlist", help="Base wordlist name to show in the printed hashcat command"),
    hash_file: str = typer.Option("still_open.txt", "--hash-file", help="Remaining-hashes file name for the printed command"),
    hash_type: str = typer.Option("", "--type", "-t", help="Hash type, to print the matching hashcat mode"),
    hashcat_mode: Optional[int] = typer.Option(None, "--hashcat-mode", "-m", help="Hashcat mode number (overrides --type)"),
    top_rules: int = typer.Option(200, "--top-rules", help="Keep the top-N most productive rules", min=1),
    top_masks: int = typer.Option(16, "--top-masks", help="Keep the top-N digit-tail masks", min=1),
    authorized: bool = typer.Option(False, "--authorized", envvar="SMARTCRACK_AUTHORIZED", help="Confirm you are authorised to test this target"),
) -> None:
    """Summarise an engagement's cracks for the report, and build an org-vocabulary token list.

    Mid-engagement you crack the easy hashes with hashcat + rockyou + a stock rule set for free.
    Feed those cracks here: SmartCrack reads how this org mangles base words (case, separator,
    number, suffix), ranks the habits by how many cracks each explains, and writes a hashcat rule
    file, a mask file and an org base-token list for the writeup. Note the rule set is a REPORT
    summary of the habits seen, not a cracking edge on the hashes still open: `smartcrack bench
    policy --split difficulty` shows those learned habits do not transfer to the hard remainder.
    For GPU time on the still-open hashes, use `smartcrack prune`.
    """
    _print_banner()

    from smartcrack.authorization import assert_authorized

    try:
        assert_authorized(assume_yes=authorized, notify=lambda m: console.print(f"[yellow]{m}[/]"))
    except PermissionError:
        console.print("[red]Authorisation not confirmed. Aborting.[/]")
        raise typer.Exit(code=1) from None

    # Gather the cracked plaintexts and any usernames (potfile left side) for org tokens.
    plaintexts: list[str] = []
    usernames: list[str] = []
    if potfile is not None:
        from smartcrack.hashcat_compat import parse_potfile

        for left, plain in parse_potfile(potfile):
            plaintexts.append(plain)
            if left and left.isalpha():
                usernames.append(left.lower())
    if cracked is not None:
        plaintexts.extend(
            line.strip() for line in cracked.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()
        )
    if not plaintexts:
        console.print("[red]compile needs cracks. Add --cracked <file> or --potfile <file>.[/]")
        raise typer.Exit(code=1)

    from smartcrack.rulegen import synthesise_masks, synthesise_rules, write_rule_file

    ranked = synthesise_rules(plaintexts, top_k=top_rules)
    if not ranked:
        console.print("[red]No single-token shapes found in those cracks; nothing to compile.[/]")
        raise typer.Exit(code=1)
    n_rules = write_rule_file(rules_out, ranked, source=f"{len(plaintexts)} engagement cracks")

    masks = synthesise_masks(plaintexts, top_k=top_masks)
    masks_out.write_text("\n".join(m for m, _ in masks) + ("\n" if masks else ""), encoding="utf-8")

    tokens = list(dict.fromkeys(
        [t.strip().lower() for t in org_tokens.split(",") if t.strip()] + usernames
    ))
    tokens_out.write_text("\n".join(tokens) + ("\n" if tokens else ""), encoding="utf-8")

    console.print(f"\n[green][+][/] {n_rules} ranked rules -> [bold]{rules_out}[/]  (top: {ranked[0].rule}, seen {ranked[0].count}x)")
    console.print(f"[green][+][/] {len(masks)} digit-tail masks -> [bold]{masks_out}[/]")
    console.print(f"[green][+][/] {len(tokens)} org base tokens -> [bold]{tokens_out}[/]")

    mode = _resolve_hashcat_mode(hash_type, hashcat_mode)
    mode_str = str(mode) if mode is not None else "<mode>"
    console.print("\n[bold]For the report, the habit summary runs as:[/]")
    console.print(f"  [cyan]hashcat -m {mode_str} -a 0 {hash_file} {base_wordlist} -r {rules_out} --loopback[/]")
    if tokens:
        console.print(f"  [cyan]hashcat -m {mode_str} -a 0 {hash_file} {tokens_out} -r {rules_out}[/]")
    if masks:
        console.print(f"  [cyan]hashcat -m {mode_str} -a 6 {hash_file} {base_wordlist} {masks_out}[/]")

    from smartcrack.run_log import log_run

    log_run({"event": "compile", "cracks": len(plaintexts), "rules": n_rules, "masks": len(masks), "tokens": len(tokens)})


@app.command()
def prune(
    rules: Path = typer.Option(..., "--rules", "-r", help="Hashcat rule file you already run (OneRule, dive, best64, ...)"),
    policy: str = typer.Option(..., "--policy", help="Target's enforced policy: '<minlen>[:uld|:Nof4]', e.g. 8:3of4"),
    wordlist: Optional[Path] = typer.Option(None, "--wordlist", "-w", help="Base wordlist to prune (its head is used)"),
    corpus: Optional[Path] = typer.Option(None, "--corpus", help="Breach corpus to take lowercase base words from, if no --wordlist"),
    base_size: int = typer.Option(50_000, "--base-size", help="How many base words (from the head) to process", min=1),
    out_dir: Path = typer.Option(Path("pruned"), "--out-dir", "-o", help="Directory for the policy-compliant sub-attacks"),
    hash_file: str = typer.Option("still_open.txt", "--hash-file", help="Remaining-hashes file name for the printed command"),
    hash_type: str = typer.Option("", "--type", "-t", help="Hash type, to print the matching hashcat mode"),
    hashcat_mode: Optional[int] = typer.Option(None, "--hashcat-mode", "-m", help="Hashcat mode number (overrides --type)"),
    authorized: bool = typer.Option(False, "--authorized", envvar="SMARTCRACK_AUTHORIZED", help="Confirm you are authorised to test this target"),
) -> None:
    """Prune a dict+rules attack to the target's enforced policy, for slow or salted hashes.

    A `-a 0` attack hashes every `rule(base)` candidate, including the ones the target's policy
    makes impossible (too short, missing a required class). On bcrypt, NetNTLMv2, Kerberos, WPA,
    KeePass or Office, where each candidate costs real GPU time, those are pure waste. Give this the
    rule file you already run and the enforced policy (from `net accounts` or the GPO) and it splits
    the attack into policy-compliant sub-attacks, dropping only candidates it can PROVE violate the
    policy. A crack the policy allows is never lost. Keep one unpruned pass for legacy and service
    accounts the policy does not govern.
    """
    _print_banner()

    from smartcrack.authorization import assert_authorized

    try:
        assert_authorized(assume_yes=authorized, notify=lambda m: console.print(f"[yellow]{m}[/]"))
    except PermissionError:
        console.print("[red]Authorisation not confirmed. Aborting.[/]")
        raise typer.Exit(code=1) from None

    from smartcrack.plugins.rule_parser import parse_rule_file
    from smartcrack.policyprune import parse_policy, prune_attack, write_plan

    try:
        pol = parse_policy(policy)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(code=1) from None

    rule_list = parse_rule_file(rules)
    if not rule_list:
        console.print(f"[red]No rules found in {rules}.[/]")
        raise typer.Exit(code=1)

    if wordlist is not None:
        base = [
            w.strip()
            for w in wordlist.read_text(encoding="utf-8", errors="replace").splitlines()
            if w.strip()
        ][:base_size]
    elif corpus is not None:
        from smartcrack.bench.policy import base_wordlist

        head = corpus.read_text(encoding="latin-1").splitlines()[: base_size * 15]
        base = base_wordlist(head, size=base_size)
    else:
        console.print("[red]prune needs base words. Add --wordlist <file> or --corpus <file>.[/]")
        raise typer.Exit(code=1)
    if not base:
        console.print("[red]No base words to process.[/]")
        raise typer.Exit(code=1)

    plan = prune_attack(base, rule_list, pol)
    mode = _resolve_hashcat_mode(hash_type, hashcat_mode)
    commands = write_plan(plan, out_dir, hash_file=hash_file, mode=mode)

    console.print(f"\n[bold]Policy:[/] {pol.label}   [bold]base words:[/] {len(base):,}   [bold]rules:[/] {plan.rules_total}")
    if plan.rules_unresolvable:
        console.print(
            f"[dim]{plan.rules_unresolvable} rule(s) use operators this pruner cannot resolve; "
            f"they are kept in every sub-attack so no crack is lost.[/]"
        )
    console.print(
        f"[green][+][/] pruned [bold]{plan.pruned_fraction:.1%}[/] of the keyspace "
        f"({plan.pruned_candidates:,} of {plan.full_candidates:,} candidates cannot satisfy the policy), "
        f"zero cracks lost among passwords set under this policy"
    )
    console.print(f"[green][+][/] {len(plan.partitions)} policy-compliant sub-attack(s) -> [bold]{out_dir}[/]")
    console.print("\n[bold]Run these, in order (most candidates first):[/]")
    for cmd in commands:
        console.print(f"  [cyan]{cmd}[/]")
    console.print(
        "[yellow]![/] [bold]This prunes to the policy you supplied.[/] A domain does not enforce "
        "complexity retroactively, so passwords set under an older or laxer policy, and PSO, service "
        "and machine accounts, can be below it. Treat the sub-attacks as ordering (run them first) and "
        "run an unpruned pass for anything that may predate the policy, or you can silently miss its crack."
    )

    mode_str = str(mode) if mode is not None else "<mode>"
    base_src = str(wordlist) if wordlist is not None else "<wordlist>"
    console.print(
        "\n[bold]Or faithfully in one streaming pipe (hashcat resolves the full rule language, "
        "no partition files):[/]"
    )
    console.print(
        f"  [cyan]hashcat --stdout {base_src} -r {rules} | "
        f"smartcrack prune-filter --policy {policy} | "
        f"hashcat -m {mode_str} -a 0 {hash_file}[/]"
    )
    console.print(
        "[dim]use the pipe for real rule files (dive, d3ad0ne, OneRule): it prunes the full "
        "keyspace in constant memory, where the partition files above resolve only the simple rules.[/]"
    )

    from smartcrack.run_log import log_run

    log_run({
        "event": "prune",
        "policy": pol.label,
        "base": len(base),
        "rules": plan.rules_total,
        "pruned_fraction": round(plan.pruned_fraction, 4),
        "partitions": len(plan.partitions),
    })


@app.command(name="prune-filter")
def prune_filter(
    policy: str = typer.Option(..., "--policy", help="Enforced policy: '<minlen>[:uld|:Nof4]', e.g. 8:3of4"),
) -> None:
    """Streaming policy filter: keep only stdin candidates that could satisfy the policy.

    This is the faithful pruner. Put it between hashcat's own candidate engine and hashcat, so
    hashcat generates the dict+rules candidates (every operator resolved by hashcat, not
    re-implemented), SmartCrack drops the ones the policy makes impossible, and the survivors hash
    on the GPU:

      hashcat --stdout rockyou.txt -r dive.rule | smartcrack prune-filter --policy 8:3of4 | hashcat -m 3200 hashes.txt

    It runs in constant memory at any scale and is zero-loss: a candidate is dropped only when it
    provably violates the policy. On a slow or salted hash that is GPU time not spent on guaranteed
    misses.
    """
    import sys

    from smartcrack.policyprune import filter_stream, parse_policy

    try:
        pol = parse_policy(policy)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        raise typer.Exit(code=1) from None

    try:
        sys.stdout.writelines(filter_stream(sys.stdin, pol))
        sys.stdout.flush()
    except BrokenPipeError:
        # Downstream (hashcat) closed the pipe, e.g. it found every hash. Exit quietly.
        try:
            sys.stdout.close()
        except BrokenPipeError:
            pass


@app.command(name="prune-rules")
def prune_rules(
    rules: Path = typer.Option(..., "--rules", "-r", help="Hashcat rule file to analyse (OneRule, dive, best64, ...)"),
    policy: str = typer.Option(..., "--policy", help="Target's enforced policy: '<minlen>[:uld|:Nof4]', e.g. 8:ul"),
    wordlist: Optional[Path] = typer.Option(None, "--wordlist", "-w", help="The wordlist you will run with -a 0, scanned once for its character-class profile (drops far more rules)"),
    out_file: Path = typer.Option(Path("pruned.rule"), "--out-file", "-o", help="Where to write the surviving rule file"),
    hash_file: str = typer.Option("hashes.txt", "--hash-file", help="Hash file name for the printed command"),
    hash_type: str = typer.Option("", "--type", "-t", help="Hash type, to print the matching hashcat mode"),
    hashcat_mode: Optional[int] = typer.Option(None, "--hashcat-mode", "-m", help="Hashcat mode number (overrides --type)"),
    authorized: bool = typer.Option(False, "--authorized", envvar="SMARTCRACK_AUTHORIZED", help="Confirm you are authorised to test this target"),
) -> None:
    """Drop the rules that provably cannot satisfy the policy, then run hashcat natively on the rest.

    Unlike `prune-filter` (which filters hashcat's candidate stream and so gives up `--restore`,
    Markov ordering and the on-GPU rule amplifier), this shrinks the RULE FILE: hashcat still runs
    `-a 0 wordlist -r pruned.rule` natively, just with fewer rules. Pass `--wordlist` and it scans
    that list once for the character classes it holds, so for an all-lowercase list under a policy
    that requires an uppercase (`8:ul`), every rule that cannot add one is dropped. Sound by
    construction: a rule is removed only when no base word could make it satisfy the policy, and any
    rule using operators it cannot resolve is kept. It drops on class requirements only, so an
    `NofM` or length-only policy drops nothing here; use `prune-filter` for those.
    """
    _print_banner()

    from smartcrack.authorization import assert_authorized

    try:
        assert_authorized(assume_yes=authorized, notify=lambda m: console.print(f"[yellow]{m}[/]"))
    except PermissionError:
        console.print("[red]Authorisation not confirmed. Aborting.[/]")
        raise typer.Exit(code=1) from None

    from smartcrack.plugins.rule_parser import parse_rule_file
    from smartcrack.policyprune import parse_policy
    from smartcrack.rulestatic import analyze_ruleset, wordlist_profiles, write_kept_rules

    try:
        pol = parse_policy(policy)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(code=1) from None

    rule_list = parse_rule_file(rules)
    if not rule_list:
        console.print(f"[red]No rules found in {rules}.[/]")
        raise typer.Exit(code=1)

    profiles = None
    if wordlist is not None:
        profiles = wordlist_profiles(
            w.strip()
            for w in wordlist.read_text(encoding="utf-8", errors="replace").splitlines()
            if w.strip()
        )

    plan = analyze_ruleset(rule_list, pol, profiles=profiles)
    write_kept_rules(plan, out_file)

    console.print(f"\n[bold]Policy:[/] {pol.label}   [bold]rules:[/] {plan.rules_total}")
    if plan.wordlist_aware:
        console.print(f"[dim]wordlist-aware: {wordlist} holds {len(plan.profiles)} class profile(s).[/]")
    else:
        console.print(
            "[dim]base-word-independent (no --wordlist): only rules that foreclose a required class "
            "for every base word are dropped. Add --wordlist to drop the rules useless for your list.[/]"
        )
    if plan.unresolvable_kept:
        console.print(
            f"[dim]{plan.unresolvable_kept} rule(s) use operators this analyser cannot resolve; "
            f"they are kept, so no crack is lost.[/]"
        )

    if plan.dropped:
        console.print(
            f"[green][+][/] dropped [bold]{plan.dropped_fraction:.1%}[/] of the rules "
            f"({len(plan.dropped)} of {plan.rules_total}) as provably unable to satisfy the policy, "
            f"[bold]{len(plan.kept)}[/] kept -> [bold]{out_file}[/]"
        )
    else:
        reason = (
            "an NofM or length-only policy drops nothing here (an arbitrary base word already meets "
            "it); use prune-filter"
            if not pol.required
            else "no rule in this set is provably useless for this policy and wordlist"
        )
        console.print(f"[yellow]![/] no rules dropped: {reason}.")

    mode = _resolve_hashcat_mode(hash_type, hashcat_mode)
    mode_str = str(mode) if mode is not None else "<mode>"
    base_src = str(wordlist) if wordlist is not None else "<wordlist>"
    console.print("\n[bold]Run hashcat natively on the pruned rule file (amplifier and --restore intact):[/]")
    console.print(f"  [cyan]hashcat -m {mode_str} -a 0 {hash_file} {base_src} -r {out_file}[/]")
    console.print(
        "[yellow]![/] [bold]This prunes to the policy you supplied.[/] A domain does not enforce "
        "complexity retroactively, so run an unpruned pass for accounts that may predate the policy "
        "(legacy, PSO, service, machine), or you can silently miss their crack."
    )

    from smartcrack.run_log import log_run

    log_run({
        "event": "prune-rules",
        "policy": pol.label,
        "rules": plan.rules_total,
        "dropped": len(plan.dropped),
        "wordlist_aware": plan.wordlist_aware,
    })


@app.command()
def analyze(
    potfile: Path = typer.Option(..., "--potfile", "-p", help="Hashcat potfile path"),
) -> None:
    """Analyse the passwords in a hashcat potfile for the engagement report."""
    _print_banner()

    if not potfile.exists():
        console.print(f"[red]Potfile not found: {potfile}[/]")
        raise typer.Exit(code=1)

    from smartcrack.analysis import generate_audit_summary
    from smartcrack.hashcat_compat import parse_potfile

    entries = parse_potfile(potfile)
    if not entries:
        console.print("[yellow]No entries found in potfile.[/]")
        raise typer.Exit(code=0)

    passwords = [plaintext for _, plaintext in entries]
    summary = generate_audit_summary(passwords)

    console.print(f"[bold]Analyzed {summary.total} passwords[/]\n")
    console.print(f"  Average entropy: [bold]{summary.avg_entropy:.1f}[/] bits")
    console.print(f"  Policy failures: [bold]{summary.policy_failures}[/]/{summary.total}")

    if summary.strength_distribution:
        console.print("\n[bold]Strength Distribution:[/]")
        for strength, count in sorted(summary.strength_distribution.items()):
            pct = count / summary.total * 100
            bar = "#" * int(pct / 2)
            console.print(f"  {strength:12s} {count:4d} ({pct:5.1f}%) {bar}")

    if summary.pattern_distribution:
        console.print("\n[bold]Patterns:[/]")
        for pattern, count in sorted(summary.pattern_distribution.items(), key=lambda x: -x[1]):
            console.print(f"  {pattern}: {count}")

    if summary.recommendations:
        console.print("\n[bold]Recommendations:[/]")
        for rec in summary.recommendations:
            console.print(f"  [yellow]![/] {rec}")


@app.command()
def doctor() -> None:
    """Check system readiness: Python, the hashcat binary, wordlists and LLM config."""
    _print_banner()

    import os
    import shutil
    import sys

    from rich.table import Table

    table = Table(title="SmartCrack Doctor", show_lines=True)
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Details", style="dim")

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 10)
    table.add_row(
        "Python Version",
        "[green]PASS[/]" if py_ok else "[red]FAIL[/]",
        f"{py_ver} {'(>= 3.10 required)' if not py_ok else ''}",
    )

    hashcat_path = shutil.which("hashcat")
    table.add_row(
        "hashcat",
        "[green]PASS[/]" if hashcat_path else "[red]FAIL[/]",
        f"{hashcat_path}" if hashcat_path else "NOT FOUND: SmartCrack plans attacks, hashcat runs them (install it)",
    )

    try:
        import smartcrack
        bundled = Path(smartcrack.__file__).parent / "data" / "100K.txt"
    except Exception:
        bundled = Path(__file__).parent / "data" / "100K.txt"
    bundled_exists = bundled.exists()
    table.add_row(
        "Bundled Wordlist",
        "[green]PASS[/]" if bundled_exists else "[yellow]WARN[/]",
        f"100K.txt {'found' if bundled_exists else 'MISSING'}",
    )

    system_paths = [
        Path("/usr/share/wordlists/"),
        Path("/usr/share/dict/"),
        Path(os.path.expanduser("~/.local/share/wordlists/")),
    ]
    found_system = [p for p in system_paths if p.exists()]
    table.add_row(
        "System Wordlists",
        "[green]PASS[/]" if found_system else "[dim]NONE[/]",
        ", ".join(str(p) for p in found_system) if found_system else "No system wordlist paths found",
    )

    cpu_count = os.cpu_count() or 1
    table.add_row(
        "CPU Cores",
        "[green]PASS[/]",
        f"{cpu_count} cores available",
    )

    from smartcrack.providers import PROVIDERS, resolve_provider

    llm_key = os.environ.get("SMARTCRACK_API_KEY", "") or os.environ.get("SMARTCRACK_LLM_API_KEY", "")
    llm_base = os.environ.get("SMARTCRACK_LLM_BASE_URL", "")
    llm_provider = os.environ.get("SMARTCRACK_PROVIDER", "")
    resolved_url, _, resolved_model = resolve_provider(
        provider=llm_provider or None, api_key=llm_key, base_url=llm_base, model="",
    )
    if llm_key and resolved_url:
        pinfo = next((p for p in PROVIDERS.values() if p.base_url == resolved_url), None)
        label = pinfo.name if pinfo else resolved_url
        table.add_row("LLM Config", "[green]PASS[/]", f"{label} ({resolved_model})")
    elif llm_key:
        table.add_row("LLM Config", "[yellow]WARN[/]", "Key set but provider unknown: use SMARTCRACK_PROVIDER")
    else:
        table.add_row(
            "LLM Config", "[dim]SKIP[/]",
            "Not configured. Set SMARTCRACK_API_KEY + SMARTCRACK_PROVIDER (gemini, openai, groq)",
        )

    console.print(table)


if __name__ == "__main__":
    app()
