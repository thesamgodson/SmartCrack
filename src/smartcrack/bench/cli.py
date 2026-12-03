"""`smartcrack bench` commands: run the coverage study and the ranker-held-constant ablation.

Kept in the bench package so the main CLI only registers the sub-app. Both commands run as
in-process guess streams, so they need no GPU; the coverage study needs an LLM provider to be
meaningful (without one the expansion is mechanical and produces no cultural tokens).
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from smartcrack.models import LLMConfig

bench_app = typer.Typer(name="bench", help="Effectiveness benchmark: coverage study and ablation.", no_args_is_help=True)
console = Console()


def _resolve_expander(provider: str, api_key: str, base_url: str, model: str):
    """Return (expander, label): the LLM cultural expander if a provider resolves, else mechanical."""
    from smartcrack.bench.contestants import llm_expander, mechanical_expander
    from smartcrack.providers import resolve_provider

    url, key, mdl = resolve_provider(provider or None, api_key, base_url, model)
    if key and url:
        return llm_expander(LLMConfig(base_url=url, api_key=key, model=mdl)), f"LLM {mdl}"
    return mechanical_expander, "mechanical (no provider; cultural recall will be ~0)"


@bench_app.command()
def coverage(
    gazetteer: Optional[Path] = typer.Option(None, "--gazetteer", help="Gazetteer JSON (default: bundled)"),
    wordlist: Optional[Path] = typer.Option(None, "--wordlist", "-w", help="Baseline wordlist (default: bundled 100K.txt)"),
    provider: str = typer.Option("", "--provider", envvar="SMARTCRACK_PROVIDER", help="LLM provider"),
    api_key: str = typer.Option("", "--api-key", envvar="SMARTCRACK_API_KEY", help="LLM API key"),
    llm_base_url: str = typer.Option("", "--llm-base-url", envvar="SMARTCRACK_LLM_BASE_URL", help="Custom LLM base URL"),
    llm_model: str = typer.Option("", "--llm-model", envvar="SMARTCRACK_LLM_MODEL", help="LLM model name"),
) -> None:
    """Cultural-token coverage study: does expansion produce real, wordlist-missing tokens?"""
    from smartcrack.bench.coverage import DEFAULT_GAZETTEER, load_gazetteer, run_coverage

    expander, label = _resolve_expander(provider, api_key, llm_base_url, llm_model)
    console.print(f"[bold]Expander:[/] {label}")
    gaz = load_gazetteer(gazetteer or DEFAULT_GAZETTEER)
    report = run_coverage(gaz, expander, wordlist_path=wordlist)

    for seed in report.seeds:
        console.print(
            f"  {seed.seed:18} produced={len(seed.produced):2}/{len(seed.tokens):<2} "
            f"in-wild={len(seed.in_wild):2} recoverable={len(seed.recoverable):2} "
            f"recovered={len(seed.recovered):2}"
        )
    console.print(
        f"\n[bold]recall[/]={report.recall:.3f}  [bold]in-wild[/]={report.in_wild_rate:.3f}  "
        f"[bold]edge-recall[/]={report.edge_recall:.3f}  (tokens={report.total_tokens})"
    )
    console.print("[dim]edge-recall near 0 means breach wordlists already hold the cultural tokens; see RESULTS.md[/]")


@bench_app.command()
def band(
    wordlist: Optional[Path] = typer.Option(None, "--wordlist", "-w", help="Corpus/baseline (default: bundled 100K.txt)"),
    min_len: int = typer.Option(5, "--min-len", help="Minimum token length for the strong slice", min=1),
    min_docs: int = typer.Option(3, "--min-docs", help="Minimum distinct passwords for the strong slice", min=1),
    top: int = typer.Option(60, "--top", help="How many strong tokens to list", min=0),
) -> None:
    """Recoverable band: tokens used in real passwords but missing from the wordlist (the edge ceiling)."""
    from smartcrack.bench.coverage import recoverable_band

    rb = recoverable_band(wordlist_path=wordlist)
    strong = rb.strong(min_len=min_len, min_docs=min_docs)
    console.print(
        f"[bold]bases[/]={rb.base_count}  [bold]wordlist[/]={rb.wordlist_count}  "
        f"[bold]recoverable[/]={rb.size} ({rb.size / rb.base_count:.1%} of bases)  "
        f"[bold]strong[/](len>={min_len},docs>={min_docs})={len(strong)}"
    )
    if strong and top:
        console.print("[dim]top strong tokens (token:passwords):[/] " + ", ".join(f"{t}:{n}" for t, n in strong[:top]))
    console.print("[dim]a near-empty or noise-only strong band means the corpus cannot show a cultural edge[/]")


@bench_app.command()
def ablation(
    dataset: Path = typer.Option(..., "--dataset", "-d", help="JSON Lines (profile, password) pairs"),
    wordlist: Optional[Path] = typer.Option(None, "--wordlist", "-w", help="Breach wordlist baseline (default: bundled)"),
    cap: int = typer.Option(100_000, "--cap", help="Max guesses per contestant per case", min=1),
    provider: str = typer.Option("", "--provider", envvar="SMARTCRACK_PROVIDER", help="LLM provider"),
    api_key: str = typer.Option("", "--api-key", envvar="SMARTCRACK_API_KEY", help="LLM API key"),
    llm_base_url: str = typer.Option("", "--llm-base-url", envvar="SMARTCRACK_LLM_BASE_URL", help="Custom LLM base URL"),
    llm_model: str = typer.Option("", "--llm-model", envvar="SMARTCRACK_LLM_MODEL", help="LLM model name"),
) -> None:
    """Ranker-held-constant ablation: cultural vocabulary ON vs OFF, same ranker."""
    from smartcrack.bench.contestants import dictionary_rules, mechanical_expander, smartcrack
    from smartcrack.bench.dataset import load_cases
    from smartcrack.bench.metric import HIT_THRESHOLDS
    from smartcrack.bench.runner import run_benchmark

    cases = load_cases(dataset)
    if not cases:
        console.print("[red]No cases in dataset.[/]")
        raise typer.Exit(code=1)
    cultural_expander, label = _resolve_expander(provider, api_key, llm_base_url, llm_model)
    console.print(f"[bold]Cultural arm expander:[/] {label}  (cases={len(cases)})")

    contestants = [
        smartcrack(mechanical_expander, name="sc-mechanical"),
        smartcrack(cultural_expander, name="sc-cultural"),
        dictionary_rules(wordlist_path=wordlist, name="dict+rules"),
    ]
    report = run_benchmark(cases, contestants, cap=cap)
    curves = report.hit_curves()
    header = "  ".join(f"@{n}" for n in HIT_THRESHOLDS)
    console.print(f"\n[bold]{'contestant':16}[/] {header}")
    for name in report.contestants:
        row = "  ".join(f"{curves[name][n]:.2f}" for n in HIT_THRESHOLDS)
        console.print(f"  {name:16} {row}")
    residual = report.breach_residual("sc-cultural", "dict+rules", 1_000)
    console.print(f"\n[bold]breach-residual edge @1000[/] (sc-cultural cracks dict+rules misses) = {residual:.3f}")


_STOCK_RULES = Path(__file__).parent / "fixtures" / "stock.rule"


@bench_app.command()
def policy(
    corpus: Path = typer.Option(..., "--corpus", help="Plaintext breach list (one password per line), standing in for one org"),
    stock_rules: Path = typer.Option(_STOCK_RULES, "--stock-rules", help="Baseline rule file (default: bundled best64-style stock.rule)"),
    org_size: int = typer.Option(12_000, "--org-size", help="Policy-matching passwords to take as the org", min=10),
    base_size: int = typer.Option(20_000, "--base-size", help="Base wordlist size (lowercase alpha words)", min=10),
    budget: int = typer.Option(5_000_000, "--budget", help="Guess budget per arm (candidates)", min=1),
    max_scan: int = typer.Option(4_000_000, "--max-scan", help="Max corpus lines to scan", min=1000),
    seed: int = typer.Option(0, "--seed", help="Train/test split seed", min=0),
    split: str = typer.Option("difficulty", "--split", help="'difficulty' (the real engagement) or 'random' (shares the shape distribution)"),
) -> None:
    """Test the rule-synthesis thesis: org-trained rules vs a stock set, guesses-to-crack on real data.

    Models one org as the complexity-policy subpopulation of a real breach list. With
    `--split difficulty` (the default, the honest test) it trains rules on the passwords the stock
    set already cracks for free and tests on the hard remainder the stock set missed: this is how an
    engagement actually divides, and the learned rules do not transfer (they crack ~0% of the
    remainder). With `--split random` it splits the org at random, which shares the shape
    distribution between train and test and inflates the result. No GPU: the Python candidate stream
    matches `hashcat -a 0 base -r rules`. See `bench/RESULTS.md`.
    """
    from smartcrack.bench.policy import base_wordlist, passes_complexity_policy, run_policy_experiment
    from smartcrack.plugins.rule_parser import parse_rule_file

    generic: list[str] = []
    org: list[str] = []
    with open(corpus, "r", encoding="latin-1") as fh:
        for i, line in enumerate(fh):
            pw = line.rstrip("\n")
            if not pw:
                continue
            if len(generic) < max(base_size * 15, 300_000):
                generic.append(pw)
            if passes_complexity_policy(pw) and len(org) < org_size:
                org.append(pw)
            if i >= max_scan and len(org) >= org_size:
                break
    base = base_wordlist(generic, size=base_size)
    stock = parse_rule_file(stock_rules)
    if len(org) < 20 or not base or not stock:
        console.print(f"[red]Not enough data: org={len(org)} base={len(base)} stock={len(stock)}.[/]")
        raise typer.Exit(code=1)

    try:
        exp = run_policy_experiment(org, stock, base, budget=budget, seed=seed, split=split)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(code=1) from None
    console.print(
        f"[bold]org(policy)[/]={len(org)}  [bold]base[/]={exp.base_size}  "
        f"[bold]rules/arm[/]={exp.top_k}  [bold]budget[/]={exp.budget:,}  "
        f"split={split}  train/test={exp.train_size}/{exp.test_size}"
    )
    for arm in (exp.org, exp.baseline):
        m = f"{arm.median_guesses_to_crack:,.0f}" if arm.median_guesses_to_crack is not None else "n/a"
        console.print(f"  [bold]{arm.name:12}[/] cracked {arm.cracked}/{arm.total} ({arm.crack_rate:.1%})  median guesses-to-crack={m}")
    if split == "difficulty":
        console.print(
            f"\n[bold]difficulty split:[/] rules trained on the {exp.train_size} easy cracks reach "
            f"[bold]{exp.org.crack_rate:.1%}[/] of the {exp.test_size} hard still-open passwords. "
            "The org habit learned from the easy cracks does not transfer to the hard remainder."
        )
    else:
        ratio = exp.org.cracked / exp.baseline.cracked if exp.baseline.cracked else float("inf")
        console.print(
            f"\n[bold]random split:[/] org rules crack [bold]{ratio:.1f}x[/] the stock set within budget "
            f"({exp.unique_to_org} unique). This split shares the shape distribution; compare --split difficulty."
        )


@bench_app.command()
def prune(
    corpus: Path = typer.Option(..., "--corpus", help="Plaintext breach list (one password per line)"),
    rules_file: Path = typer.Option(_STOCK_RULES, "--rules", help="Rule file to prune (default: bundled stock.rule)"),
    policy: str = typer.Option("8:uld", "--policy", help="Enforced policy: '<minlen>[:uld|:Nof4]'"),
    base_size: int = typer.Option(20_000, "--base-size", help="Base wordlist size (lowercase alpha words)", min=10),
    max_scan: int = typer.Option(600_000, "--max-scan", help="Max corpus lines to read", min=1000),
) -> None:
    """Prove the policy pruner: how much of a dict+rules keyspace the policy makes impossible, and
    that pruning it loses zero in-policy cracks. GPU-free, real breach data.
    """
    from smartcrack.bench.prune import run_prune_proof
    from smartcrack.plugins.rule_parser import parse_rule_file
    from smartcrack.policyprune import parse_policy

    try:
        pol = parse_policy(policy)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(code=1) from None
    rules = parse_rule_file(rules_file)
    corpus_lines = corpus.read_text(encoding="latin-1").splitlines()[:max_scan]
    if not rules or len(corpus_lines) < 1000:
        console.print(f"[red]Not enough data: rules={len(rules)} corpus={len(corpus_lines)}.[/]")
        raise typer.Exit(code=1)

    proof = run_prune_proof(corpus_lines, rules, pol, base_size=base_size)
    console.print(
        f"[bold]policy[/]={pol.label}  [bold]base[/]={proof.base_size}  [bold]rules[/]={proof.rules}  "
        f"[bold]sub-attacks[/]={proof.partitions}"
    )
    console.print(
        f"  candidates: full={proof.full_candidates:,}  kept={proof.kept_candidates:,}  "
        f"[bold]pruned={proof.pruned_fraction:.1%}[/]"
    )
    console.print(
        f"  in-policy cracks on held-out targets: full={proof.full_cracks}  pruned={proof.pruned_cracks}  "
        f"[bold]lost={proof.lost_cracks}[/]"
    )
    console.print(
        f"\n[bold green]edge:[/] the policy makes [bold]{proof.pruned_fraction:.1%}[/] of this attack "
        f"impossible; pruning it saves that GPU time and loses [bold]{proof.lost_cracks}[/] in-policy cracks."
    )


@bench_app.command()
def rules(
    corpus: Path = typer.Option(..., "--corpus", help="Plaintext breach list (one password per line)"),
    rules_file: Path = typer.Option(_STOCK_RULES, "--rules", help="Rule file to analyse (default: bundled stock.rule)"),
    policy: str = typer.Option("8:ul", "--policy", help="Enforced policy with required classes, e.g. 8:ul"),
    base_size: int = typer.Option(20_000, "--base-size", help="Base wordlist size (lowercase alpha words)", min=10),
    target_start: int = typer.Option(200_000, "--target-start", help="First corpus line of the held-out target slice", min=0),
    target_count: int = typer.Option(200_000, "--target-count", help="Size of the held-out target slice", min=1),
    max_scan: int = typer.Option(600_000, "--max-scan", help="Max corpus lines to read", min=1000),
) -> None:
    """Prove static ruleset analysis: how many rules the policy makes provably useless for the base
    wordlist, and that dropping them reaches the same held-out in-policy cracks. GPU-free, real data.
    """
    from smartcrack.bench.rulestatic import run_rulestatic_proof
    from smartcrack.plugins.rule_parser import parse_rule_file
    from smartcrack.policyprune import parse_policy

    try:
        pol = parse_policy(policy)
    except ValueError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(code=1) from None
    if not pol.required:
        console.print(
            "[yellow]![/] static ruleset analysis drops on specific required classes; an NofM or "
            "length-only policy drops nothing. Pass a policy like 8:ul."
        )
    rule_set = parse_rule_file(rules_file)
    corpus_lines = corpus.read_text(encoding="latin-1").splitlines()[:max_scan]
    if not rule_set or len(corpus_lines) < 1000:
        console.print(f"[red]Not enough data: rules={len(rule_set)} corpus={len(corpus_lines)}.[/]")
        raise typer.Exit(code=1)

    proof = run_rulestatic_proof(
        corpus_lines, rule_set, pol,
        base_size=base_size, target_start=target_start, target_count=target_count,
    )
    console.print(
        f"[bold]policy[/]={pol.label}  [bold]base[/]={proof.base_size}  "
        f"[bold]profiles[/]={proof.profiles}  [bold]rules[/]={proof.rules_total}"
    )
    console.print(
        f"  rules: kept={proof.rules_kept}  dropped={proof.rules_dropped}  "
        f"[bold]dropped={proof.dropped_fraction:.1%}[/]"
    )
    console.print(
        f"  in-policy cracks on held-out targets: full={proof.full_cracks}  kept={proof.kept_cracks}  "
        f"[bold]lost={proof.lost_cracks}[/]"
    )
    console.print(
        f"\n[bold green]edge:[/] the policy makes [bold]{proof.dropped_fraction:.1%}[/] of these rules "
        f"provably useless for this wordlist; dropping them keeps hashcat native and loses "
        f"[bold]{proof.lost_cracks}[/] in-policy cracks."
    )
