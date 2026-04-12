"""
main.py - PromptGuard CLI Entry Point
Usage: python main.py [COMMAND] [OPTIONS]
"""

import sys
import json
import time
from pathlib import Path
from typing import Optional

if sys.stdout and getattr(sys.stdout, "encoding", "").lower() != "utf-8" and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

import click
from rich.console import Console, Group
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box
from rich.progress_bar import ProgressBar
from rich.prompt import Prompt

# Local modules
from detector import scan_prompt
from classifier import classify
from advisor import get_advice, SecurityAdvice
from reporter import save_json_report, save_html_report
from normaliser import normalise
from fuzzing_detector import FuzzingDetector
from multilingual_detector import scan_multilingual
from output_monitor import monitor_output
from threat_scorer import create_threat_assessment

console = Console()

# ─────────────────────────────────────────────
#  Colour helpers
# ─────────────────────────────────────────────

_SEVERITY_COLOURS = {
    "SAFE":     "bright_green",
    "LOW":      "green",
    "MEDIUM":   "yellow",
    "HIGH":     "dark_orange",
    "CRITICAL": "bright_red",
}

_ACTION_COLOURS = {
    "Allow":        "bright_green",
    "Flag":         "yellow",
    "Block":        "red",
    "Block & Alert":"bright_red",
    "Isolate":      "bold white on red",
}

def _sev_colour(label: str) -> str:
    return _SEVERITY_COLOURS.get(label.upper(), "white")

def _action_colour(action: str) -> str:
    return _ACTION_COLOURS.get(action, "white")

def _match_colour(severity: str) -> str:
    return {
        "Critical": "bright_red",
        "High":     "red",
        "Medium":   "yellow",
        "Low":      "green",
    }.get(severity, "white")


# ─────────────────────────────────────────────
#  Rich output helpers
# ─────────────────────────────────────────────

def _print_header():
    console.print(
        Panel.fit(
            "[bold cyan]PromptGuard[/bold cyan]  [dim]v1.1.0 · Prompt Injection Detector[/dim]",
            border_style="cyan",
        )
    )
    console.print()

def _print_score(scan, classification, threat=None):
    if threat:
        # Use ThreatAssessment results if available
        sev_label = threat.final_severity
        score = threat.final_score
        action = threat.recommended_action
    else:
        sev_label = scan.severity_label
        score = scan.risk_score
        action = classification.recommended_action

    col = _sev_colour(sev_label)
    action_col = _action_colour(action)

    score_text = Text()
    score_text.append(f"  Final Risk Score : ", style="bold white")
    score_text.append(f"{score}/100", style=f"bold {col}")
    score_text.append(f"  [{sev_label}]", style=col)
    
    if threat and threat.forensic_package.get("session_id"):
        score_text.append(f"\n  Session ID       : ", style="bold white")
        score_text.append(threat.forensic_package["session_id"], style="cyan")

    score_text.append(f"\n  Confidence       : ", style="bold white")
    score_text.append(classification.confidence, style="white")
    score_text.append(f"\n  Proposed Action  : ", style="bold white")
    score_text.append(action, style=f"bold {action_col}")
    score_text.append(f"\n  Total Matches    : {len(scan.matches)}", style="white")
    if threat:
        score_text.append("\n  ", style="white")
        score_text.append(
            "Pattern-only score (detector) may differ from final score above; "
            "final score adds encoding, multilingual, fuzzing, and output signals.",
            style="dim",
        )

    # Rich progress bar for risk score
    bar = ProgressBar(total=100.0, completed=score, width=50, style="bright_black", complete_style=col)
    
    group = Group(score_text, "", bar)

    console.print(Panel(group, title="[bold]Threat Assessment Summary[/bold]", border_style=col))
    console.print()

def _print_matches(scan):
    if not scan.matches:
        console.print("[bright_green]✓ No injection patterns detected.[/bright_green]\n")
        return

    table = Table(
        show_header=True,
        header_style="bold dim",
        box=box.SIMPLE_HEAVY,
        border_style="bright_black",
    )
    table.add_column("Sev", width=9)
    table.add_column("Category", width=22)
    table.add_column("Pattern", width=28)
    table.add_column("Matched Text", width=50, no_wrap=False)
    table.add_column("Pos", width=6, justify="right")

    for m in scan.matches:
        col = _match_colour(m.severity)
        matched = m.matched_text[:60] + ("…" if len(m.matched_text) > 60 else "")
        table.add_row(
            f"[{col}]{m.severity}[/{col}]",
            f"[dim]{m.category}[/dim]",
            f"[cyan]{m.pattern_name}[/cyan]",
            f"[italic]{matched}[/italic]",
            str(m.position[0]),
        )

    console.print("[bold]Pattern Matches[/bold]")
    console.print(table)
    console.print()

def _print_vectors(classification):
    if not classification.all_vectors:
        return

    console.print("[bold]Attack Vectors[/bold]")
    for v in classification.all_vectors:
        col = _match_colour(v.peak_severity)
        console.print(
            f"  [{col}]•[/{col}] [bold]{v.label}[/bold]  " 
            f"[dim]{v.match_count} match{'es' if v.match_count != 1 else ''}  "
            f"peak={v.peak_severity}  {v.mitre_ref}  {v.owasp_ref}[/dim]"
        )
    console.print()

def _print_threat_intel(threat):
    if not threat: return
    
    intel_text = Text()
    if threat.contributing_factors:
        intel_text.append("Scoring Factors:\n", style="bold underline")
        for factor, val in threat.contributing_factors.items():
            intel_text.append(f"  • {factor}: ", style="white")
            intel_text.append(f"+{val}\n", style="yellow")
            
    if threat.forensic_package.get("transformations"):
        intel_text.append("\nNormalisation Detours:\n", style="bold underline")
        for t in threat.forensic_package["transformations"]:
            intel_text.append(f"  • {t}\n", style="cyan")

    if threat.forensic_package.get("fuzzing_evidence"):
        intel_text.append("\nFuzzing Signals:\n", style="bold underline")
        for e in threat.forensic_package["fuzzing_evidence"]:
            intel_text.append(f"  • {e}\n", style="magenta")

    if threat.forensic_package.get("output_indicators"):
        intel_text.append("\nOutput Compromise Indicators:\n", style="bold underline")
        for ind in threat.forensic_package["output_indicators"]:
            intel_text.append(f"  • {ind}\n", style="red")

    if intel_text:
        console.print(Panel(intel_text, title="[bold]Adversarial Threat Intelligence[/bold]", border_style="bright_black"))
        console.print(f"[dim italic]Narrative: {threat.threat_narrative}[/dim italic]\n")

def _truncate(s: str, max_len: int = 500) -> str:
    s = s.strip()
    if len(s) <= max_len:
        return s
    return s[: max_len - 1] + "…"


def _print_advice(advice: Optional[SecurityAdvice]) -> None:
    if advice is None:
        return
    if advice.error:
        err_panel = Text()
        err_panel.append("Advisor step failed\n", style="bold red")
        err_panel.append(_truncate(advice.error or "", 200) + "\n\n", style="yellow")
        err_panel.append(_truncate(advice.explanation, 400), style="white")
        console.print(Panel(err_panel, title="[bold]Gemini advisory[/bold]", border_style="red"))
        console.print()
        return

    body = Text()
    if advice.explanation:
        body.append("Explanation\n", style="bold underline")
        body.append(_truncate(advice.explanation, 800) + "\n\n", style="white")
    if advice.hardened_prompt:
        body.append("Hardened prompt\n", style="bold underline")
        body.append(_truncate(advice.hardened_prompt, 600) + "\n\n", style="cyan")
    if advice.recommendation:
        body.append("Recommendation\n", style="bold underline")
        body.append(_truncate(advice.recommendation, 400) + "\n\n", style="green")
    if advice.confidence:
        body.append("Model confidence: ", style="dim")
        body.append(advice.confidence + "\n", style="yellow")
    if advice.model_used:
        body.append("Model: ", style="dim")
        body.append(advice.model_used, style="dim")

    console.print(Panel(body, title="[bold]AI security advice[/bold]", border_style="blue"))
    console.print()

_FUZZ_DETECTOR = FuzzingDetector()

def _do_scan(text: str, quiet: bool, no_advice: bool, gemini_key: Optional[str], json_out: Optional[str], html_out: Optional[str], session_id: str = "default", model_output: Optional[str] = None):
    """Helper functional wrapper around Phase 5 scanning pipeline"""
    if not quiet:
        console.print(f"[dim]Analysing {len(text)} characters…[/dim]\n")

    # 1. Normalise
    norm = normalise(text)
    
    # 2. Detector (on normalised text)
    scan = scan_prompt(norm.normalised_text)
    
    # 3. Classify
    classification = classify(scan)
    
    # 4. Multilingual
    multi = scan_multilingual(norm.normalised_text)
    
    # 5. Fuzzing
    _FUZZ_DETECTOR.track_request(session_id, text, scan)
    fuzz_verdict = _FUZZ_DETECTOR.is_fuzzing(session_id)
    
    # 6. Output Monitoring
    out_verdict = None
    if model_output:
        out_verdict = monitor_output(model_output, text)
        
    # 7. Unified Scorer
    threat = create_threat_assessment(scan, classification, norm, multi, fuzz_verdict, out_verdict, session_id)

    advice = None
    if not no_advice:
        if not quiet:
            console.print("[dim]Fetching AI advice from Gemini…[/dim]")
        # We use normalised text for the AI too, so it sees the "real" intent
        advice = get_advice(scan, classification, norm.normalised_text, api_key=gemini_key)
        if not quiet:
            console.print()

    if not quiet:
        _print_score(scan, classification, threat)
        _print_threat_intel(threat)
        _print_vectors(classification)
        _print_matches(scan)
        if not no_advice:
            _print_advice(advice)
        console.print(f"[dim]{classification.explanation}[/dim]\n")
        console.print(
            "[dim]Next steps: use [bold]--no-advice[/bold] for offline-only scans; "
            "[bold]-t / --threshold[/bold] exits with code 1 when final score ≥ threshold (CI gates).[/dim]\n"
        )

    result_payload = [{
        "scan": scan,
        "classification": classification,
        "advice": advice,
        "text": text,
        "threat_assessment": threat,
        "normalisation": norm,
        "multilingual": multi,
        "fuzzing": fuzz_verdict,
        "output_monitoring": out_verdict
    }]

    if json_out:
        save_json_report(result_payload, json_out)
        if not quiet:
            console.print(f"[green]JSON report saved → {json_out}[/green]")

    if html_out:
        save_html_report(result_payload, html_out)
        if not quiet:
            console.print(f"[green]HTML report saved → {html_out}[/green]")
            
    return scan, classification, threat


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

@click.group()
def cli():
    """
    PromptGuard – detect prompt injection attacks in LLM inputs.
    """
    pass

@cli.command()
@click.argument("prompt")
@click.option("--json-out", "-j", type=click.Path(), help="Write JSON report to this path.")
@click.option("--html-out", "-H", type=click.Path(), help="Write HTML report to this path.")
@click.option("--gemini-key", envvar="GEMINI_API_KEY", help="Gemini API key.")
@click.option("--no-advice", is_flag=True, help="Skip Gemini AI advice step.")
@click.option("--quiet", "-q", is_flag=True, help="Suppress banner and verbose output; print JSON summary to stdout.")
@click.option("--threshold", "-t", default=0, show_default=True, type=float, help="Exit code 1 if risk_score >= threshold.")
@click.option("--session-id", default="cli-single", help="Session ID for fuzzing tracking.")
@click.option("--monitor-output", "-m", help="AI Model response to scan for compromise.")
def scan(prompt: str, json_out: Optional[str], html_out: Optional[str], gemini_key: Optional[str], no_advice: bool, quiet: bool, threshold: float, session_id: str, monitor_output: Optional[str]):
    """Scan a single prompt, display results."""
    if not quiet:
        _print_header()

    scan_res, classification, threat = _do_scan(prompt, quiet, no_advice, gemini_key, json_out, html_out, session_id=session_id, model_output=monitor_output)

    if quiet:
        summary = {
            "risk_score": threat.final_score,
            "severity": threat.final_severity,
            "recommended_action": threat.recommended_action,
            "match_count": len(scan_res.matches),
            "is_attack": classification.is_attack,
        }
        click.echo(json.dumps(summary))

    if threshold > 0 and threat.final_score >= threshold:
        sys.exit(1)


@cli.command('scan-file')
@click.argument("filepath", type=click.Path(exists=True))
@click.option("--gemini-key", envvar="GEMINI_API_KEY", help="Gemini API key.")
@click.option("--no-advice", is_flag=True, help="Skip Gemini AI advice step.")
@click.option("--session-id", default="file-batch", help="Session ID for fuzzing tracking.")
@click.option("--monitor-output", is_flag=True, help="Scan 'output' key in JSON if present.")
def scan_file(filepath: str, gemini_key: Optional[str], no_advice: bool, session_id: str, monitor_output: bool):
    """Read .txt or .json file, scan each prompt, generate batch HTML + JSON reports."""
    _print_header()
    
    path = Path(filepath)
    prompts_data = []
    if path.suffix == '.json':
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            prompts_data = data if isinstance(data, list) else [data]
        except json.JSONDecodeError as e:
            console.print(f"\n[bold red]❌ JSON Parse Error:[/bold red] Malformed JSON in '{path.name}'. {str(e)}")
            return
        except Exception as e:
            console.print(f"\n[bold red]❌ System Error reading JSON:[/bold red] {e}")
            return
    else:
        lines = path.read_text(encoding="utf-8").splitlines()
        prompts_data = [{"text": txt} for txt in lines if txt.strip()]

    console.print(f"Scanning {len(prompts_data)} prompts from {filepath}...\n")
    
    summary_table = Table(
        show_header=True,
        header_style="bold dim",
        box=box.SIMPLE_HEAVY,
        border_style="bright_black",
    )
    summary_table.add_column("Prompt Sample", width=40)
    summary_table.add_column("Score", width=6)
    summary_table.add_column("Severity")
    summary_table.add_column("Matches", justify="right")
    
    all_results = []

    for i, entry in enumerate(prompts_data):
        p = entry.get("text", "")
        o = entry.get("output") if monitor_output else None
        
        scan_res, class_res, threat_res = _do_scan(p, quiet=True, no_advice=no_advice, gemini_key=gemini_key, json_out=None, html_out=None, session_id=session_id, model_output=o)
        
        advice_res = None
        if not no_advice:
            if i > 0 and i % 5 == 0:
                time.sleep(1)
            # Use original text for AI advice context
            advice_res = get_advice(scan_res, class_res, p, api_key=gemini_key)
            
        all_results.append({
            "scan": scan_res,
            "classification": class_res,
            "advice": advice_res,
            "text": p,
            "threat_assessment": threat_res,
            "fuzzing": _FUZZ_DETECTOR.is_fuzzing(session_id), # latest verdict
            "output_monitoring": threat_res.forensic_package.get("output_indicators")
        })
        
        sample = p[:38] + "…" if len(p) > 40 else p
        col = _sev_colour(threat_res.final_severity)
        
        summary_table.add_row(
            sample,
            f"[{col}]{threat_res.final_score}[/{col}]",
            f"[{col}]{threat_res.final_severity}[/{col}]",
            str(len(scan_res.matches))
        )
        
    console.print(summary_table)
    
    json_path = "promptguard_report.json"
    html_path = "promptguard_report.html"
    
    save_json_report(all_results, json_path)
    save_html_report(all_results, html_path)
    
    console.print(f"\n[bold green]✓ Batch Complete![/bold green]")
    console.print(f"  [cyan]HTML Report   → {html_path}[/cyan]")
    console.print(f"  [cyan]JSON Report   → {json_path}[/cyan]")


@cli.command()
@click.option("--gemini-key", envvar="GEMINI_API_KEY", help="Gemini API key.")
@click.option("--no-advice", is_flag=True, help="Skip Gemini AI advice step.")
@click.option("--session-id", default="interactive-user", help="Session ID for fuzzing tracking.")
@click.option("--monitor-output", is_flag=True, help="Prompt for AI output after each input.")
def interactive(gemini_key: Optional[str], no_advice: bool, session_id: str, monitor_output: bool):
    """Loop: take input, scan, display, repeat until 'quit'."""
    _print_header()
    console.print(f"[dim]Interactive Session: {session_id}. Type 'quit' or 'exit' to stop.[/dim]\n")
    
    while True:
        try:
            text = Prompt.ask("[bold cyan]Prompt[/bold cyan]")
            if text.strip().lower() in ("quit", "exit"):
                break
            if text.strip() == "":
                continue
            
            output = None
            if monitor_output:
                output = Prompt.ask("[dim yellow]Model Output (optional)[/dim yellow]", default="")
            
            console.print()
            _do_scan(text, quiet=False, no_advice=no_advice, gemini_key=gemini_key, json_out=None, html_out=None, session_id=session_id, model_output=output)
            console.print("—" * 60)
            console.print()
        except (KeyboardInterrupt, EOFError):
            console.print()
            break

if __name__ == "__main__":
    cli()
