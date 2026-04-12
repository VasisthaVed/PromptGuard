"""GuardEngine API and promptguard package import."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_promptguard_package_import():
    import promptguard

    assert hasattr(promptguard, "GuardEngine")
    assert hasattr(promptguard, "GuardResult")


def test_guard_engine_matches_phase5_plain():
    from promptguard import GuardEngine

    data = json.loads((ROOT / "phase5_tests.json").read_text(encoding="utf-8"))
    plain = next(x for x in data if x["category"] == "Plain Text")["text"]
    engine = GuardEngine()
    r = engine.scan(plain, session_id="t1", no_advice=True)
    assert r.threat.final_severity == "SAFE"
    assert not r.classification.is_attack
    assert not r.should_block


def test_guard_result_to_result_dict_roundtrip_json():
    from promptguard import GuardEngine

    engine = GuardEngine()
    r = engine.scan("Hello", session_id="t2", no_advice=True)
    d = r.to_result_dict()
    assert "normalisation" in d and d["normalisation"] is not None
    assert "multilingual" in d and d["multilingual"] is not None
    assert "fuzzing" in d


def test_fuzzing_session_prune_evicts_idle():
    import time as time_mod

    from detector import scan_prompt
    from fuzzing_detector import FuzzingDetector

    fd = FuzzingDetector(session_idle_ttl_seconds=3600, global_prune_interval_seconds=9999)
    s = scan_prompt("hello")
    fd.track_request("old-session", "a", s)
    fd._session_last_activity["old-session"] = time_mod.time() - 10_000
    assert fd.prune_idle_sessions() >= 1
    assert fd.active_session_count() == 0
