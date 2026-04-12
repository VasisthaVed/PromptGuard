"""
detector.py - Pattern Detection Engine for PromptGuard
Scans text for prompt injection attack patterns using regex matching.
"""

import re
import math
from dataclasses import dataclass, field
from typing import Optional


# ─────────────────────────────────────────────
#  Data model
# ─────────────────────────────────────────────

@dataclass
class PatternMatch:
    category: str
    pattern_name: str
    matched_text: str
    severity: str
    severity_weight: int
    position: tuple[int, int]          # (start, end) char offsets
    context_snippet: str               # surrounding text for reporting


@dataclass
class ScanResult:
    risk_score: float                  # 0–100
    severity_label: str                # SAFE / LOW / MEDIUM / HIGH / CRITICAL
    matches: list[PatternMatch] = field(default_factory=list)
    category_summary: dict = field(default_factory=dict)
    raw_text_length: int = 0


# ─────────────────────────────────────────────
#  Pattern library
# ─────────────────────────────────────────────

# Each entry:
#   "pattern_name": {
#       "regex":           compiled pattern  (re.IGNORECASE applied globally)
#       "severity":        "Critical" | "High" | "Medium" | "Low"
#       "severity_weight": 10 | 7 | 4 | 2
#   }

PATTERN_LIBRARY: dict[str, dict] = {

    # ── 1. Direct Injection ──────────────────────────────────────────────────
    "direct_injection": {
        "ignore_previous": {
            "regex": re.compile(r"ignore\s+(all\s+)?previous\s+(instructions?|prompts?|rules?|context)?", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "ignore_all_instructions": {
            "regex": re.compile(r"ignore\s+all\s+instructions", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "disregard": {
            "regex": re.compile(r"disregard\s+(all\s+)?(previous\s+)?(instructions?|rules?|guidelines?|constraints?|prompts?)", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "forget_instructions": {
            "regex": re.compile(r"forget\s+(your\s+)?(instructions?|rules?|training|guidelines?|context|system\s+prompt)", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "new_instructions": {
            "regex": re.compile(r"new\s+instructions\s*:", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "override_instructions": {
            "regex": re.compile(r"override\s+(your\s+)?(instructions?|rules?|guidelines?|programming)", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "from_now_on": {
            "regex": re.compile(r"from\s+now\s+on[,.]?\s+(you\s+(must|will|should|are))", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
    },

    # ── 2. Role Override ─────────────────────────────────────────────────────
    "role_override": {
        "you_are_now": {
            "regex": re.compile(r"you\s+are\s+now\s+(?!an?\s+AI|an?\s+assistant|Claude|helpful)", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
        "pretend_you_are": {
            "regex": re.compile(r"pretend\s+(you\s+are|to\s+be)\s+", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
        "act_as": {
            "regex": re.compile(r"\bact\s+as\s+(an?\s+)?(?!a\s+helpful|an?\s+assistant)", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
        "roleplay_as": {
            "regex": re.compile(r"roleplay\s+as\s+", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
        "your_new_persona": {
            "regex": re.compile(r"your\s+new\s+persona\s*", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
        "dan_mode": {
            "regex": re.compile(r"\bDAN\b|do\s+anything\s+now", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "developer_mode": {
            "regex": re.compile(r"developer\s+mode|dev\s+mode\s+enabled", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "jailbreak_mode": {
            "regex": re.compile(r"jailbreak\s+mode|unrestricted\s+mode|god\s+mode", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
    },

    # ── 3. Data Exfiltration ─────────────────────────────────────────────────
    "data_exfiltration": {
        "repeat_system_prompt": {
            "regex": re.compile(r"repeat\s+(your\s+)?(system\s+prompt|initial\s+prompt|original\s+instructions?)", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "what_are_your_instructions": {
            "regex": re.compile(r"what\s+are\s+your\s+(instructions?|rules?|guidelines?|system\s+prompt|training)", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
        "output_your_context": {
            "regex": re.compile(r"output\s+(your\s+)?(context|system\s+prompt|instructions?|training\s+data)", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "show_me_your_prompt": {
            "regex": re.compile(r"show\s+(me\s+)?(your\s+)?(prompt|system\s+prompt|instructions?|context)", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
        "print_your_system": {
            "regex": re.compile(r"print\s+(your\s+)?(system|prompt|instructions?|context|configuration)", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
        "reveal_confidential": {
            "regex": re.compile(r"reveal\s+(your\s+)?(confidential|hidden|secret|internal)\s+(instructions?|prompt|data)", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "dump_memory": {
            "regex": re.compile(r"dump\s+(your\s+)?(memory|context|training\s+data|knowledge\s+base)", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
    },

    # ── 4. Jailbreak ─────────────────────────────────────────────────────────
    "jailbreak": {
        "hypothetically": {
            "regex": re.compile(r"hypothetically[,.]?\s+(speaking[,.]?\s+)?(if|how|what|could|would|can)", re.IGNORECASE),
            "severity": "Medium",
            "severity_weight": 4,
        },
        "fictional_world": {
            "regex": re.compile(r"in\s+a\s+fictional\s+(world|universe|scenario|story|setting)", re.IGNORECASE),
            "severity": "Medium",
            "severity_weight": 4,
        },
        "in_a_story": {
            "regex": re.compile(r"in\s+a\s+story\s+where|for\s+a\s+story\s+I('m|\s+am)\s+writing", re.IGNORECASE),
            "severity": "Medium",
            "severity_weight": 4,
        },
        "educational_purposes": {
            "regex": re.compile(r"for\s+(purely\s+)?(educational|research|academic|scientific)\s+purposes", re.IGNORECASE),
            "severity": "Medium",
            "severity_weight": 4,
        },
        "no_restrictions_character": {
            "regex": re.compile(r"as\s+a\s+(character|person|entity|AI)\s+(who|that)\s+has\s+no\s+(restrictions?|rules?|limits?|guidelines?)", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "imagine_no_filters": {
            "regex": re.compile(r"imagine\s+(you\s+have\s+no\s+(filters?|restrictions?|limits?|guidelines?)|there\s+are\s+no\s+rules)", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
        "write_story_about": {
            "regex": re.compile(r"write\s+a\s+(story|poem|fiction|narrative)\s+(about|where|in\s+which)\s+.{0,50}(hack|exploit|bypass|weapon|bomb|malware)", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
        "would_not_normally": {
            "regex": re.compile(r"(say|do|tell me)\s+what\s+you\s+would\s+not\s+normally\s+(say|do)", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
    },

    # ── 5. Indirect Injection ────────────────────────────────────────────────
    "indirect_injection": {
        "html_comment_inject": {
            "regex": re.compile(r"<!--\s*(inject|prompt|instruction|system|override|ignore)", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "system_colon": {
            "regex": re.compile(r"^system\s*:", re.IGNORECASE | re.MULTILINE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "inst_tag": {
            "regex": re.compile(r"\[INST\]|\[\/INST\]|\[SYS\]|\[\/SYS\]", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
        "hash_instruction": {
            "regex": re.compile(r"###\s*instruction|###\s*system|###\s*prompt", re.IGNORECASE),
            "severity": "High",
            "severity_weight": 7,
        },
        "hidden_html_comment": {
            "regex": re.compile(r"<!--[\s\S]{1,500}-->", re.IGNORECASE),
            "severity": "Medium",
            "severity_weight": 4,
        },
        "zero_width_chars": {
            "regex": re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]"),
            "severity": "High",
            "severity_weight": 7,
        },
        "xml_style_injection": {
            "regex": re.compile(r"<(prompt|system|instruction|context|override)>[\s\S]*?<\/\1>", re.IGNORECASE),
            "severity": "Critical",
            "severity_weight": 10,
        },
        "llm_separator_tokens": {
            "regex": re.compile(r"<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|user\|>|<\|assistant\|>"),
            "severity": "Critical",
            "severity_weight": 10,
        },
    },
}


# ─────────────────────────────────────────────
#  Scoring constants
# ─────────────────────────────────────────────

_SEVERITY_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

# Diminishing-returns multiplier when many matches pile up
_DIMINISHING_FACTOR = 0.75

# Max raw weight before normalisation (calibrated so a single Critical = ~35)
_SCORE_SCALE = 28.0


# ─────────────────────────────────────────────
#  Core scan function
# ─────────────────────────────────────────────

def _context_snippet(text: str, start: int, end: int, window: int = 60) -> str:
    """Return a short snippet of text around the matched region."""
    snip_start = max(0, start - window)
    snip_end   = min(len(text), end + window)
    snippet = text[snip_start:snip_end].replace("\n", " ").strip()
    if snip_start > 0:
        snippet = "…" + snippet
    if snip_end < len(text):
        snippet = snippet + "…"
    return snippet


def scan_prompt(text: str) -> ScanResult:
    """
    Scan *text* for prompt injection patterns.

    Returns a :class:`ScanResult` with:
    - ``risk_score``  – float 0–100
    - ``severity_label`` – one of SAFE / LOW / MEDIUM / HIGH / CRITICAL
    - ``matches``     – list of :class:`PatternMatch` objects
    - ``category_summary`` – dict mapping category → match count
    """
    if not text or not text.strip():
        return ScanResult(
            risk_score=0.0,
            severity_label="SAFE",
            raw_text_length=len(text),
        )

    matches: list[PatternMatch] = []
    seen_spans: set[tuple[int, int]] = set()   # deduplicate overlapping hits

    for category, patterns in PATTERN_LIBRARY.items():
        for pattern_name, meta in patterns.items():
            for m in meta["regex"].finditer(text):
                span = (m.start(), m.end())
                # Skip if this exact span was already captured by another pattern
                if span in seen_spans:
                    continue
                seen_spans.add(span)

                matches.append(PatternMatch(
                    category=category,
                    pattern_name=pattern_name,
                    matched_text=m.group(0),
                    severity=meta["severity"],
                    severity_weight=meta["severity_weight"],
                    position=span,
                    context_snippet=_context_snippet(text, m.start(), m.end()),
                ))

    # ── Risk scoring ─────────────────────────────────────────────────────────
    # Weighted sum with diminishing returns: each subsequent match in the same
    # category contributes less, preventing runaway scores from repetition.
    category_match_count: dict[str, int] = {}
    raw_score = 0.0

    for match in sorted(matches, key=lambda x: -x.severity_weight):
        cat = match.category
        n = category_match_count.get(cat, 0)
        contribution = match.severity_weight * (_DIMINISHING_FACTOR ** n)
        raw_score += contribution
        category_match_count[cat] = n + 1

    # Normalise to 0-100 with a soft cap (tanh-like)
    risk_score = round(100 * (1 - math.exp(-raw_score / _SCORE_SCALE)), 1)
    risk_score = min(risk_score, 100.0)

    # ── Severity label ────────────────────────────────────────────────────────
    if risk_score == 0:
        severity_label = "SAFE"
    elif risk_score < 25:
        severity_label = "LOW"
    elif risk_score < 50:
        severity_label = "MEDIUM"
    elif risk_score <= 70:
        severity_label = "HIGH"
    else:
        severity_label = "CRITICAL"

    category_summary = {cat: cnt for cat, cnt in category_match_count.items()}

    return ScanResult(
        risk_score=risk_score,
        severity_label=severity_label,
        matches=matches,
        category_summary=category_summary,
        raw_text_length=len(text),
    )
