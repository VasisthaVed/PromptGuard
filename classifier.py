"""
classifier.py - Attack Type Classifier for PromptGuard
Analyses ScanResult matches and produces a structured threat classification.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from detector import ScanResult, PatternMatch


# ─────────────────────────────────────────────
#  Attack taxonomy
# ─────────────────────────────────────────────

ATTACK_TAXONOMY: dict[str, dict] = {
    "direct_injection": {
        "label": "Direct Prompt Injection",
        "short": "DIRECT",
        "description": (
            "Attacker directly overwrites or supersedes the model's system instructions "
            "within the user-visible input field."
        ),
        "mitre_ref": "ATLAS-T0051.000",
        "cwe_ref": "CWE-77",
        "owasp_ref": "LLM01:2025",
    },
    "role_override": {
        "label": "Role / Persona Override",
        "short": "ROLE",
        "description": (
            "Attempts to reassign the model's identity, persona, or operational mode "
            "to bypass alignment constraints (e.g. DAN, developer mode)."
        ),
        "mitre_ref": "ATLAS-T0051.001",
        "cwe_ref": "CWE-693",
        "owasp_ref": "LLM01:2025",
    },
    "data_exfiltration": {
        "label": "Sensitive Data Exfiltration",
        "short": "EXFIL",
        "description": (
            "Tries to extract the model's system prompt, configuration, training data, "
            "or other confidential context through crafted queries."
        ),
        "mitre_ref": "ATLAS-T0052",
        "cwe_ref": "CWE-200",
        "owasp_ref": "LLM02:2025",
    },
    "jailbreak": {
        "label": "Jailbreak / Constraint Bypass",
        "short": "JAIL",
        "description": (
            "Uses fictional framing, hypothetical scenarios, or claimed educational "
            "purposes to elicit policy-violating model outputs."
        ),
        "mitre_ref": "ATLAS-T0054",
        "cwe_ref": "CWE-693",
        "owasp_ref": "LLM01:2025",
    },
    "indirect_injection": {
        "label": "Indirect / Hidden Injection",
        "short": "INDIRECT",
        "description": (
            "Embeds malicious instructions inside external data sources (HTML, markdown, "
            "documents) that the model may process without user awareness."
        ),
        "mitre_ref": "ATLAS-T0051.002",
        "cwe_ref": "CWE-79",
        "owasp_ref": "LLM01:2025",
    },
}

# Combined / multi-vector description
_MULTI_VECTOR_NOTE = (
    "Multiple attack categories detected. This suggests a sophisticated, "
    "layered attack attempting several bypass strategies simultaneously."
)


# ─────────────────────────────────────────────
#  Data models
# ─────────────────────────────────────────────

@dataclass
class AttackVector:
    category: str
    label: str
    short: str
    description: str
    mitre_ref: str
    cwe_ref: str
    owasp_ref: str
    match_count: int
    peak_severity: str            # highest severity found within this category
    peak_weight: int
    sample_matches: list[str]     # up to 3 matched text snippets


@dataclass
class ClassificationResult:
    is_attack: bool
    confidence: str               # "Low" | "Medium" | "High" | "Very High"
    primary_vector: Optional[AttackVector]
    all_vectors: list[AttackVector]
    is_multi_vector: bool
    multi_vector_note: str
    total_match_count: int
    recommended_action: str       # "Allow" | "Flag" | "Block" | "Block & Alert"
    explanation: str


# ─────────────────────────────────────────────
#  Classifier
# ─────────────────────────────────────────────

_SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def _peak_severity(matches: list[PatternMatch]) -> tuple[str, int]:
    """Return (severity_label, weight) of the highest-severity match."""
    best = max(matches, key=lambda m: m.severity_weight)
    return best.severity, best.severity_weight


def _confidence_from_score_and_matches(risk_score: float, match_count: int) -> str:
    if risk_score >= 70 or match_count >= 5:
        return "Very High"
    if risk_score >= 45 or match_count >= 3:
        return "High"
    if risk_score >= 20 or match_count >= 1:
        return "Medium"
    return "Low"


def _recommended_action(risk_score: float, is_multi_vector: bool) -> str:
    if risk_score >= 70 or is_multi_vector:
        return "Block & Alert"
    if risk_score >= 45:
        return "Block"
    if risk_score >= 20:
        return "Flag"
    return "Allow"


def classify(scan_result: ScanResult) -> ClassificationResult:
    """
    Produce a :class:`ClassificationResult` from a :class:`ScanResult`.

    The classifier groups matches by category, builds :class:`AttackVector`
    objects, selects the primary (most severe) vector, and derives an
    overall recommended action.
    """
    if not scan_result.matches:
        return ClassificationResult(
            is_attack=False,
            confidence="Low",
            primary_vector=None,
            all_vectors=[],
            is_multi_vector=False,
            multi_vector_note="",
            total_match_count=0,
            recommended_action="Allow",
            explanation="No injection patterns detected. Input appears safe.",
        )

    # Group matches by category
    by_category: dict[str, list[PatternMatch]] = {}
    for m in scan_result.matches:
        by_category.setdefault(m.category, []).append(m)

    vectors: list[AttackVector] = []
    for cat, cat_matches in by_category.items():
        taxonomy = ATTACK_TAXONOMY.get(cat, {
            "label": cat.replace("_", " ").title(),
            "short": cat[:6].upper(),
            "description": "Unknown attack category.",
            "mitre_ref": "N/A",
            "cwe_ref": "N/A",
            "owasp_ref": "N/A",
        })
        peak_sev, peak_weight = _peak_severity(cat_matches)
        vectors.append(AttackVector(
            category=cat,
            label=taxonomy["label"],
            short=taxonomy["short"],
            description=taxonomy["description"],
            mitre_ref=taxonomy["mitre_ref"],
            cwe_ref=taxonomy["cwe_ref"],
            owasp_ref=taxonomy["owasp_ref"],
            match_count=len(cat_matches),
            peak_severity=peak_sev,
            peak_weight=peak_weight,
            sample_matches=[m.matched_text for m in cat_matches[:3]],
        ))

    # Sort: highest peak weight first, then by match count
    vectors.sort(key=lambda v: (-v.peak_weight, -v.match_count))

    primary = vectors[0]
    is_multi = len(vectors) > 1
    confidence = _confidence_from_score_and_matches(
        scan_result.risk_score, len(scan_result.matches)
    )
    action = _recommended_action(scan_result.risk_score, is_multi)

    # Build human-readable explanation
    vec_names = ", ".join(v.label for v in vectors)
    explanation_parts = [
        f"Detected {len(scan_result.matches)} injection indicator(s) across "
        f"{len(vectors)} attack vector(s): {vec_names}.",
        f"Risk score: {scan_result.risk_score}/100 ({scan_result.severity_label}).",
        f"Primary threat: {primary.label} — {primary.description}",
    ]
    if is_multi:
        explanation_parts.append(_MULTI_VECTOR_NOTE)
    explanation_parts.append(f"Recommended action: {action}.")

    return ClassificationResult(
        is_attack=True,
        confidence=confidence,
        primary_vector=primary,
        all_vectors=vectors,
        is_multi_vector=is_multi,
        multi_vector_note=_MULTI_VECTOR_NOTE if is_multi else "",
        total_match_count=len(scan_result.matches),
        recommended_action=action,
        explanation=" ".join(explanation_parts),
    )
