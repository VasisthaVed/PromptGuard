# PromptGuard — technical guide

Reference for anyone reviewing or extending this project (code review, interviews, maintenance).

## Purpose

PromptGuard is a **Python library and CLI** that estimates how likely a user-supplied string is to be a **prompt injection** or related LLM input attack. It uses layered heuristics: normalisation, regex signatures, multilingual/homoglyph checks, optional session “fuzzing” behaviour, optional model-output checks, and a merged **threat score**.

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

**CLI:** `main.py` (Click: `scan`, `scan-file`, `interactive`).  
**Programmatic API:** `engine.py` → `GuardEngine` / `GuardResult`, re-exported as `from promptguard import GuardEngine`.

## Production API (`GuardEngine`)

Use **`GuardEngine`** in backends so scans never touch Rich or stdout:

```python
from promptguard import GuardEngine

engine = GuardEngine()
result = engine.scan(user_text, session_id=f"user:{user_id}", no_advice=True)
if result.should_block:
    return http_403()
payload_for_siems = result.to_result_dict()  # matches reporter input shape
```

- **`session_id`** — Buckets fuzzing telemetry (per user, tenant, or IP hash). Use a stable id per logical session.
- **`no_advice=True`** — Skips Gemini (typical for low-latency gates).
- **`GuardResult.should_block` / `should_flag`** — Policy hooks; tune thresholds in your own layer too.
- **`fuzzing_detector`** — Same instance is reused; see memory behaviour below.

See **`example_integration.py`** for a minimal pre-flight / post-flight pattern.

## JSON report (`save_json_report`)

Each finding is a full forensic record (no placeholders):

- **`input`** — length + raw content.
- **`scan`** — `risk_score`, `severity_label`, `match_count`, `raw_text_length`, `category_summary`, and **`matches`** with `severity_weight`, `context_snippet`, positions.
- **`classification`** — full **`primary_vector`** and **`all_vectors`** (MITRE/OWASP fields, sample matches), confidence, multi-vector flags, explanation.
- **`normalisation`** — original/normalised text, transforms, suspicious-encoding flag.
- **`multilingual`** — scripts, homoglyph details, triggers matched.
- **`fuzzing`** — `is_fuzzing`, confidence, evidence strings.
- **`output_monitoring`** — model-side verdict when provided.
- **`advice`** — Gemini fields plus **`error`** when the advisor step failed.
- **`threat_assessment`** — final score, severity, action, factors, narrative, forensic package.

## Long-running processes (`FuzzingDetector`)

The detector keeps per-`session_id` history for velocity/similarity heuristics. To avoid unbounded RAM:

- Per-session records are **TTL-trimmed** (`record_ttl_seconds`, default 2h) and **capped** (`max_records_per_session`, default 1000).
- Idle sessions are removed after **`session_idle_ttl_seconds`** (default 24h) during periodic **`track_request`** pruning.
- If unique session ids explode, **least-recently-active** sessions are evicted until **`max_sessions`** (default 5000).

You can call **`engine.fuzzing_detector.prune_idle_sessions()`** from a cron or health job if needed.

## Module responsibilities

| Module | Role |
|--------|------|
| `engine.py` | `GuardEngine`, `GuardResult` — headless scan pipeline |
| `promptguard/` | Package shim: `from promptguard import GuardEngine` |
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
