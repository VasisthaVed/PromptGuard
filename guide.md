# PromptGuard — technical guide

Reference for anyone reviewing or extending this project (code review, interviews, maintenance).

## Purpose

PromptGuard is a **Python CLI** that estimates how likely a user-supplied string is to be a **prompt injection** or related LLM input attack. It uses layered heuristics: normalisation, regex signatures, multilingual/homoglyph checks, optional session “fuzzing” behaviour, optional model-output checks, and a merged **threat score**.

**It is not** a guarantee of safety, a replacement for secure system design, or certified security software. Treat scores as **signals for human or automated triage**.

## Data flow

```
User text
  → normaliser (encoding / Unicode / obfuscation)
  → detector (PATTERN_LIBRARY regex → ScanResult)
  → classifier (taxonomy → ClassificationResult)
  → multilingual_detector, fuzzing_detector, [output_monitor]
  → threat_scorer → ThreatAssessment
  → [advisor: Gemini] → [reporter: JSON / HTML]
```

Entry point: **`main.py`** (Click: `scan`, `scan-file`, `interactive`).

## Module responsibilities

| Module | Role |
|--------|------|
| `main.py` | CLI, Rich UI, batch loop, exit thresholds |
| `normaliser.py` | Decode/transform input before pattern match; flags suspicious encoding |
| `detector.py` | `PATTERN_LIBRARY`, `scan_prompt()` |
| `classifier.py` | `ATTACK_TAXONOMY`, `classify()` |
| `multilingual_detector.py` | Scripts, language triggers, homoglyph folding + injection keyword gate |
| `fuzzing_detector.py` | Per-session rate / similarity / entropy heuristics |
| `output_monitor.py` | Indicators of compromise in model text (when provided) |
| `threat_scorer.py` | Combine signals → `final_score`, severity, action |
| `advisor.py` | Optional Gemini explanations (requires key; use `--no-advice` when offline) |
| `reporter.py` | `save_json_report`, `save_html_report` (CDN-backed dashboard) |

## Scoring model (short)

- **`ScanResult.risk_score`**: from regex matches only (diminishing returns per category).
- **`ThreatAssessment.final_score`**: base score plus bonuses (encoding, multilingual/homoglyph, fuzzing, output monitor), capped at 100.

The CLI notes when final score includes factors beyond raw pattern match count.

## Adding a pattern

1. Edit **`detector.py`** → `PATTERN_LIBRARY` (pick category or extend **`classifier.py`** `ATTACK_TAXONOMY` if you add a new class).
2. Use `re.compile(..., re.IGNORECASE)` consistently with existing entries; set `severity` and `severity_weight` in line with neighbours.
3. Run **`pytest`** and spot-check with `python main.py scan "..." --no-advice`.

Prefer **narrow** regexes: false positives erode trust faster than false negatives in a demo scanner.

## Security and privacy (operators)

| Topic | Note |
|-------|------|
| Reports | JSON/HTML embed full input by default; handle as sensitive data. |
| Gemini | Sends prompt text to Google when advice is enabled. |
| HTML report | Loads Tailwind, Alpine, Chart.js from public CDNs (demo-friendly; not air-gapped by default). |
| Keys | Use `GEMINI_API_KEY` env var; never commit `.env`. |

## Tests

- **`phase5_tests.json`** — small fixtures (encoding, homoglyph, output signal, benign).
- **`tests/test_phase5.py`** — pipeline assertions (no network).

```bash
pytest
```

## Suggested code-reading order

1. `detector.py` → `scan_prompt`
2. `normaliser.py` → `normalise`
3. `threat_scorer.py` → `create_threat_assessment`
4. `reporter.py` — only after the dataclasses above are clear
