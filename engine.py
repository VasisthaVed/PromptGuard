"""
engine.py — Production scan API (no terminal UI).

Use GuardEngine from application code or via ``import promptguard`` at repo root.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

from advisor import SecurityAdvice, get_advice
from classifier import ClassificationResult, classify
from detector import ScanResult, scan_prompt
from fuzzing_detector import FuzzingDetector, FuzzingVerdict
from multilingual_detector import MultilingualScanResult, scan_multilingual
from normaliser import NormalisedInput, normalise
from output_monitor import OutputVerdict, monitor_output
from threat_scorer import ThreatAssessment, create_threat_assessment

# FIXED: No input size limit
MAX_INPUT_CHARS = 50_000


@dataclass
class GuardResult:
    """Structured outcome of one scan; safe to log (mind PII in ``text``)."""

    text: str
    session_id: str
    normalisation: NormalisedInput
    scan: ScanResult
    classification: ClassificationResult
    multilingual: MultilingualScanResult
    fuzzing: FuzzingVerdict
    output_verdict: Optional[OutputVerdict]
    threat: ThreatAssessment
    advice: Optional[SecurityAdvice] = None

    def to_result_dict(self) -> dict:
        """Payload shape for ``reporter.save_json_report`` / ``save_html_report``."""
        return {
            "scan": self.scan,
            "classification": self.classification,
            "advice": self.advice,
            "text": self.text,
            "threat_assessment": self.threat,
            "normalisation": self.normalisation,
            "multilingual": self.multilingual,
            "fuzzing": self.fuzzing,
            "output_monitoring": self.output_verdict,
        }

    @property
    def should_block(self) -> bool:
        """True when recommended action is a hard stop (policy hook)."""
        return self.threat.recommended_action in (
            "Block",
            "Block & Alert",
            "Isolate",
        )

    @property
    def should_flag(self) -> bool:
        """True when action is at least Flag (review queue)."""
        return self.threat.recommended_action in (
            "Flag",
            "Block",
            "Block & Alert",
            "Isolate",
        )


class GuardEngine:
    """
    Stateful scanner: shares a :class:`FuzzingDetector` across requests (per ``session_id``).

    No printing; call :meth:`scan` from WSGI/ASGI workers, jobs, or tests.
    """

    def __init__(
        self,
        *,
        gemini_key: Optional[str] = None,
        fuzzing_detector: Optional[FuzzingDetector] = None,
    ):
        self._gemini_default = gemini_key or os.environ.get("GEMINI_API_KEY")
        self._fuzz = fuzzing_detector or FuzzingDetector()

    @property
    def fuzzing_detector(self) -> FuzzingDetector:
        return self._fuzz

    def scan(
        self,
        text: str,
        *,
        session_id: str = "default",
        model_output: Optional[str] = None,
        no_advice: bool = True,
        gemini_key: Optional[str] = None,
    ) -> GuardResult:
        """
        Run the full pipeline on *text*.

        :param session_id: Correlates requests for fuzzing heuristics (e.g. user or IP bucket).
        :param model_output: If set, runs output compromise heuristics.
        :param no_advice: If False, calls Gemini (requires API key).
        :param gemini_key: Overrides engine default and env for this call.
        """
        # FIXED: No input size limit
        if len(text) > MAX_INPUT_CHARS:
            raise ValueError(
                f"Input exceeds maximum allowed length of "
                f"{MAX_INPUT_CHARS} characters. "
                f"Received: {len(text)} characters."
            )

        norm = normalise(text)
        scan = scan_prompt(norm.normalised_text)
        classification = classify(scan)
        
        # FIXED: Homoglyph bypass
        # We pass original text so multilingual detector can see homoglyphs before folding
        multi = scan_multilingual(text)

        self._fuzz.track_request(session_id, text, scan)
        fuzz_verdict = self._fuzz.is_fuzzing(session_id)

        out_verdict: Optional[OutputVerdict] = None
        if model_output:
            out_verdict = monitor_output(model_output, text)

        threat = create_threat_assessment(
            scan,
            classification,
            norm,
            multi,
            fuzz_verdict,
            out_verdict,
            session_id,
        )

        advice: Optional[SecurityAdvice] = None
        if not no_advice:
            key = gemini_key if gemini_key is not None else self._gemini_default
            advice = get_advice(
                scan, classification, norm.normalised_text, api_key=key
            )

        return GuardResult(
            text=text,
            session_id=session_id,
            normalisation=norm,
            scan=scan,
            classification=classification,
            multilingual=multi,
            fuzzing=fuzz_verdict,
            output_verdict=out_verdict,
            threat=threat,
            advice=advice,
        )
