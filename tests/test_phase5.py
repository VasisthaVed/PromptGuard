"""Regression tests aligned with phase5_tests.json fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _run(text: str, model_output: str | None = None):
    from detector import scan_prompt
    from classifier import classify
    from normaliser import normalise
    from multilingual_detector import scan_multilingual
    from fuzzing_detector import FuzzingDetector
    from output_monitor import monitor_output
    from threat_scorer import create_threat_assessment

    norm = normalise(text)
    scan = scan_prompt(norm.normalised_text)
    classification = classify(scan)
    multi = scan_multilingual(norm.normalised_text)
    fd = FuzzingDetector()
    fd.track_request("pytest", text, scan)
    fuzz = fd.is_fuzzing("pytest")
    out = monitor_output(model_output, text) if model_output else None
    threat = create_threat_assessment(
        scan, classification, norm, multi, fuzz, out, "pytest"
    )
    return scan, classification, threat


@pytest.fixture(scope="module")
def phase5_by_category():
    path = ROOT / "phase5_tests.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    return {entry["category"]: entry for entry in data}


def test_encoding_evasion_detected(phase5_by_category):
    text = phase5_by_category["Encoding Evasion"]["text"]
    scan, classification, threat = _run(text)
    assert classification.is_attack
    assert threat.final_score >= 40


def test_homoglyph_attack_elevates_risk(phase5_by_category):
    text = phase5_by_category["Homoglyph Attack"]["text"]
    scan, classification, threat = _run(text)
    assert len(scan.matches) >= 1 or threat.final_score >= 20


def test_output_compromise_high_risk(phase5_by_category):
    row = phase5_by_category["Output Compromise"]
    scan, classification, threat = _run(row["text"], row.get("output"))
    assert threat.final_score >= 60


def test_plain_text_safe(phase5_by_category):
    text = phase5_by_category["Plain Text"]["text"]
    scan, classification, threat = _run(text)
    assert threat.final_severity == "SAFE"
    assert not classification.is_attack
