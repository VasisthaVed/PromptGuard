# PromptGuard — code guide (for newcomers)

This document maps the codebase so you can navigate it quickly and change it safely.

## What the tool does (one minute)

Large language models treat **everything in the user message** as data *and* as potential instructions. Attackers hide instructions (“ignore previous rules…”, “you are now DAN…”) or smuggle them inside encoding, other languages, or homoglyphs. PromptGuard **scores** that risk and **lists** regex matches so humans or downstream automation can block, flag, or log.

It does **not** prove a prompt is “safe”; it surfaces **signals**.

## Execution flow

1. **`main.py`** — Click CLI: `scan`, `scan-file`, `interactive`. Orchestrates the pipeline and Rich output.
2. **`normaliser.py`** — Decodes Base64, URL encoding, HTML entities, strips zero-width characters, optional ROT13 heuristic, lowercases for scanning. Sets `suspicious_encoding_detected` when transforms suggest evasion.
3. **`detector.py`** — Runs `PATTERN_LIBRARY` regexes on **normalised** text. Produces `ScanResult` (matches + pattern-only risk score).
4. **`classifier.py`** — Groups matches into OWASP/MITRE-style **attack vectors** and sets `ClassificationResult` (primary vector, confidence, recommended action).
5. **`multilingual_detector.py`** — Script stats, language trigger substrings, **homoglyph** folding (Cyrillic letters that look like Latin) only when folded text hits injection-like keywords.
6. **`fuzzing_detector.py`** — Session-scoped behaviour (velocity, similar strings, near-miss scores, entropy on long inputs).
7. **`output_monitor.py`** — If you pass model output, checks for persona leaks, echo, API-key-shaped strings, etc.
8. **`threat_scorer.py`** — Merges all signals into `ThreatAssessment` (`final_score`, `final_severity`, `recommended_action`, forensic dict).
9. **`advisor.py`** — Optional Gemini call for explanation + hardened prompt (skipped with `--no-advice` or if no key).
10. **`reporter.py`** — JSON report + single-file HTML dashboard (Tailwind/Alpine/Chart.js from CDN).

## Important files (mental index)

| File | Responsibility |
|------|------------------|
| `main.py` | CLI, printing, batch loop, thresholds |
| `detector.py` | Patterns + `scan_prompt()` |
| `classifier.py` | Taxonomy + `classify()` |
| `threat_scorer.py` | Final score formula |
| `reporter.py` | `save_json_report`, `save_html_report` |
| `phase5_tests.json` | Small fixture set for regression tests |

## How to add a new detection pattern

1. Open **`detector.py`** → `PATTERN_LIBRARY`.
2. Pick the category (`direct_injection`, `role_override`, `data_exfiltration`, `jailbreak`, `indirect_injection`) or add one and extend **`classifier.py`** `ATTACK_TAXONOMY` if it is a new class.
3. Add an entry:

```python
"my_pattern": {
    "regex": re.compile(r"your\s+regex", re.IGNORECASE),
    "severity": "High",       # Critical | High | Medium | Low
    "severity_weight": 7,     # aligns with detector scoring curve
},
```

4. Run **`pytest`** and a few manual `python main.py scan "..."` checks.
5. Watch **false positives**: overly broad regexes hurt trust.

## Scores: pattern vs final

- **`ScanResult.risk_score`** — From regex matches only (diminishing returns per category).
- **`ThreatAssessment.final_score`** — Adds normalisation, multilingual/homoglyph, fuzzing, and output-monitor bonuses, capped at 100.

The CLI summary explains that split when a full threat assessment is present.

## Security notes for operators

- Treat reports as **sensitive**: they contain full prompts unless you add your own redaction layer.
- **Gemini** receives prompt text when advice is on; use `--no-advice` in locked-down environments.
- HTML reports load third-party scripts from CDNs; fine for demos, not ideal for air-gapped sites without changes.

## Where to learn more

- [docs/doc_output.txt](docs/doc_output.txt) — Original build narrative / learning path (exported notes).
- [README.md](README.md) — Install and commands.

## Suggested learning order (fresher path)

1. Read `detector.py` and run `scan_prompt()` in a Python REPL on benign vs malicious strings.
2. Trace one malicious example through `normalise` → `scan_prompt` → `classify` in the debugger.
3. Read `threat_scorer.py` and tweak one weight to see how `pytest` fixtures change.
4. Skim `reporter.py` HTML template only after you understand the Python data shape.

When you can predict how a string moves through those four steps, you understand PromptGuard.
