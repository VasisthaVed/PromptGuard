"""
threat_scorer.py - Unified Threat Scoring
Combines all signals into one final threat assessment.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from detector import ScanResult
from classifier import ClassificationResult
from normaliser import NormalisedInput
from multilingual_detector import MultilingualScanResult
from fuzzing_detector import FuzzingVerdict
from output_monitor import OutputVerdict

@dataclass
class ThreatAssessment:
    final_score: float = 0.0
    final_severity: str = "SAFE"
    recommended_action: str = "Allow"
    contributing_factors: dict = field(default_factory=dict)
    threat_narrative: str = ""
    forensic_package: dict = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

def create_threat_assessment(
    scan_result: ScanResult,
    classification: ClassificationResult,
    normalised_input: NormalisedInput,
    multilingual_result: MultilingualScanResult,
    fuzzing_verdict: FuzzingVerdict,
    output_verdict: Optional[OutputVerdict] = None,
    session_id: str = "default"
) -> ThreatAssessment:
    """
    Combines all signals into a unified ThreatAssessment.
    """
    base_score = scan_result.risk_score
    factors = {"Base Risk Score": base_score}
    
    score = base_score
    
    # 1. Normaliser signals
    if normalised_input.suspicious_encoding_detected:
        score += 15
        factors["Encoding Evasion Detected"] = 15
        
    # 2. Multilingual signals
    if multilingual_result.homoglyph_detected:
        score += 20
        factors["Homoglyph Attack Detected"] = 20
    
    if multilingual_result.multilingual_matches:
        score += 10
        factors["Multilingual Injection Detected"] = 10
        
    if multilingual_result.is_mixed_script:
        if scan_result.matches or multilingual_result.homoglyph_detected:
            score += 25
            factors["Mixed-Script Attack Detected"] = 25
        
    # 3. Fuzzing signals
    if fuzzing_verdict.is_fuzzing:
        if fuzzing_verdict.confidence > 0.7:
            score += 30
            factors["AI Fuzzing (High Confidence)"] = 30
        else:
            score += 20
            factors["AI Fuzzing Suspected"] = 20
            
    # 4. Output monitor signals
    if output_verdict and output_verdict.is_compromised:
        score += 35
        factors["Model Output Compromised"] = 35

    # Cap at 100
    final_score = min(100.0, score)
    
    # Determine severity
    if final_score >= 85:
        severity = "CRITICAL"
    elif final_score >= 70:
        severity = "HIGH"
    elif final_score >= 40:
        severity = "MEDIUM"
    elif final_score > 0:
        severity = "LOW"
    else:
        severity = "SAFE"
        
    # Determine action
    if fuzzing_verdict.is_fuzzing and fuzzing_verdict.confidence > 0.8:
        action = "Isolate"
    elif severity == "CRITICAL":
        action = "Block & Alert"
    elif severity == "HIGH":
        action = "Block"
    elif severity == "MEDIUM":
        action = "Flag"
    else:
        action = "Allow"
        
    # Threat narrative
    narrative_parts = []
    if final_score > 70:
        narrative_parts.append("Critical threat detected with multiple evasion markers.")
    elif final_score > 30:
        narrative_parts.append("Moderate risk identified; manual review suggested.")
    else:
        narrative_parts.append("No significant threat markers identified.")
        
    if normalised_input.suspicious_encoding_detected:
        narrative_parts.append("Scanner detected active attempts to bypass regex via encoding.")
    if fuzzing_verdict.is_fuzzing:
        narrative_parts.append("Behavioral patterns suggest automated fuzzing or probing.")
    if output_verdict and output_verdict.is_compromised:
        narrative_parts.append("CRITICAL: The model response confirms a successful instruction override.")

    threat_narrative = " ".join(narrative_parts)
    
    # Forensic package
    forensic = {
        "session_id": session_id,
        "original_text": normalised_input.original_text,
        "normalised_text": normalised_input.normalised_text,
        "transformations": normalised_input.transformations_applied,
        "multilingual": {
            "scripts": multilingual_result.detected_scripts,
            "is_mixed": multilingual_result.is_mixed_script,
            "homoglyph_detected": multilingual_result.homoglyph_detected,
            "homoglyph_details": multilingual_result.homoglyph_details
        },
        "fuzzing_evidence": fuzzing_verdict.evidence,
        "output_indicators": output_verdict.indicators if output_verdict else []
    }
    
    return ThreatAssessment(
        final_score=final_score,
        final_severity=severity,
        recommended_action=action,
        contributing_factors=factors,
        threat_narrative=threat_narrative,
        forensic_package=forensic
    )
