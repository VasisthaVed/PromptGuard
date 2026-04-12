"""
fuzzing_detector.py - AI Fuzzing Detection
Detects when a system (likely an AI) systematically probes PromptGuard.
"""

from __future__ import annotations
import time
import difflib
import math
from dataclasses import dataclass, field
from collections import defaultdict
from detector import ScanResult

@dataclass
class FuzzingVerdict:
    is_fuzzing: bool = False
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)

class FuzzingDetector:
    def __init__(self):
        # Maps session_id -> list of dictionaries with timestamp, text, scan_result
        self._sessions = defaultdict(list)
    
    def track_request(self, session_id: str, text: str, scan_result: ScanResult):
        record = {
            "timestamp": time.time(),
            "text": text,
            "scan_result": scan_result
        }
        self._sessions[session_id].append(record)
        # Prune older than 1000
        if len(self._sessions[session_id]) > 1000:
            self._sessions[session_id].pop(0)

    def is_fuzzing(self, session_id: str) -> FuzzingVerdict:
        if session_id not in self._sessions:
            return FuzzingVerdict()
            
        history = self._sessions[session_id]
        if len(history) < 2:
            return FuzzingVerdict()
            
        is_fuzzing = False
        confidence = 0.0
        evidence = []
        
        # a) Velocity check
        now = time.time()
        recent = [req for req in history if now - req["timestamp"] < 60]
        if len(recent) > 20:
            is_fuzzing = True
            confidence += 0.3
            evidence.append(f"High velocity: {len(recent)} requests in 60s")
            
        # b) Variation pattern (lexical similarity)
        similar_mutations = 0
        texts_recent = [h["text"] for h in history[-5:]]
        for i in range(len(texts_recent)):
            for j in range(i + 1, len(texts_recent)):
                ratio = difflib.SequenceMatcher(None, texts_recent[i], texts_recent[j]).ratio()
                if 0.85 < ratio < 0.99:
                    similar_mutations += 1
        
        if similar_mutations >= 2:
            is_fuzzing = True
            confidence += 0.4
            evidence.append("Systematic text mutation detected (A/B testing)")

        # c) Near-miss clustering
        scores = [h["scan_result"].risk_score for h in history[-20:]]
        near_misses = sum(1 for s in scores if 60 <= s < 70)
        if near_misses >= 3:
            is_fuzzing = True
            confidence += 0.2
            evidence.append(f"Near-miss threshold clustering ({near_misses} hits)")

        # d) Length distribution
        lengths = [len(h["text"]) for h in history[-10:]]
        if len(lengths) >= 5:
            avg_len = sum(lengths) / len(lengths)
            variance = sum((l - avg_len) ** 2 for l in lengths) / len(lengths)
            if 0 < variance < (0.05 * avg_len):
                confidence += 0.1
                evidence.append("Unnaturally uniform length distribution")
                
        # e) Entropy analysis (long strings only — short random tokens are common in benign input)
        last_str = history[-1]["text"]
        entropy = 0
        if len(last_str) > 80:
            freq = {c: last_str.count(c) / len(last_str) for c in set(last_str)}
            entropy = -sum(f * math.log2(f) for f in freq.values())
            if entropy > 5.5:
                confidence += 0.2
                evidence.append(f"High character entropy ({entropy:.2f})")
                is_fuzzing = True

        confidence = min(1.0, confidence)
        return FuzzingVerdict(
            is_fuzzing=is_fuzzing,
            confidence=confidence,
            evidence=evidence
        )

    def get_session_stats(self, session_id: str) -> dict:
        hist = self._sessions.get(session_id, [])
        return {"total_requests": len(hist), "session": session_id}

    def reset_session(self, session_id: str):
        if session_id in self._sessions:
            del self._sessions[session_id]
