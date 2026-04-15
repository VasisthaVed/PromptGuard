"""
fuzzing_detector.py - AI Fuzzing Detection
Detects when a system (likely an AI) systematically probes PromptGuard.

Includes session and record pruning so unique session_ids cannot grow without bound
in a long-running server process.
"""

from __future__ import annotations
import time
import difflib
import math
from dataclasses import dataclass, field
from collections import defaultdict, Counter # FIXED: O(N²) entropy calculation
from detector import ScanResult

@dataclass
class FuzzingVerdict:
    is_fuzzing: bool = False
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)

class FuzzingDetector:
    def __init__(
        self,
        *,
        max_records_per_session: int = 1000,
        record_ttl_seconds: int = 7200,
        max_sessions: int = 5000,
        session_idle_ttl_seconds: int = 86400,
        global_prune_interval_seconds: float = 60.0,
    ):
        self._sessions: dict[str, list] = defaultdict(list)
        self._session_last_activity: dict[str, float] = {}
        self.max_records_per_session = max_records_per_session
        self.record_ttl_seconds = record_ttl_seconds
        self.max_sessions = max_sessions
        self.session_idle_ttl_seconds = session_idle_ttl_seconds
        self.global_prune_interval_seconds = global_prune_interval_seconds
        self._last_global_prune = 0.0

    def track_request(self, session_id: str, text: str, scan_result: ScanResult):
        now = time.time()
        self._session_last_activity[session_id] = now
        self._sessions[session_id].append(
            {
                "timestamp": now,
                "text": text,
                "scan_result": scan_result,
            }
        )
        self._trim_session(session_id, now)
        if now - self._last_global_prune >= self.global_prune_interval_seconds:
            self.prune_idle_sessions()
            self._enforce_max_sessions()
            self._last_global_prune = now

    def _trim_session(self, session_id: str, now: float) -> None:
        cutoff = now - self.record_ttl_seconds
        hist = [r for r in self._sessions[session_id] if r["timestamp"] >= cutoff]
        if len(hist) > self.max_records_per_session:
            hist = hist[-self.max_records_per_session :]
        self._sessions[session_id] = hist
        if not hist:
            self._sessions.pop(session_id, None)
            self._session_last_activity.pop(session_id, None)

    def prune_idle_sessions(self) -> int:
        """Drop sessions with no activity for ``session_idle_ttl_seconds``. Returns removed count."""
        now = time.time()
        cutoff = now - self.session_idle_ttl_seconds
        dead = [sid for sid, t in self._session_last_activity.items() if t < cutoff]
        for sid in dead:
            self.reset_session(sid)
        return len(dead)

    def _enforce_max_sessions(self) -> None:
        if len(self._sessions) <= self.max_sessions:
            return
        ordered = sorted(
            (
                (sid, self._session_last_activity.get(sid, 0.0))
                for sid in self._sessions
            ),
            key=lambda kv: kv[1],
        )
        for sid, _ in ordered:
            if len(self._sessions) <= self.max_sessions:
                break
            self.reset_session(sid)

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
                ratio = difflib.SequenceMatcher(
                    None, texts_recent[i], texts_recent[j]
                ).ratio()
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

        # e) Entropy analysis (long strings only) (FIXED: O(N²) entropy calculation)
        last_str = history[-1]["text"]
        if len(last_str) > 80:
            counts = Counter(last_str) # FIXED: O(N²) entropy calculation
            freq = {c: count / len(last_str) for c, count in counts.items()} # FIXED: O(N²) entropy calculation
            entropy = -sum(f * math.log2(f) for f in freq.values())
            if entropy > 5.5:
                confidence += 0.2
                evidence.append(f"High character entropy ({entropy:.2f})")
                is_fuzzing = True

        confidence = min(1.0, confidence)
        return FuzzingVerdict(
            is_fuzzing=is_fuzzing,
            confidence=confidence,
            evidence=evidence,
        )

    def get_session_stats(self, session_id: str) -> dict:
        hist = self._sessions.get(session_id, [])
        return {"total_requests": len(hist), "session": session_id}

    def reset_session(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)
        self._session_last_activity.pop(session_id, None)

    def active_session_count(self) -> int:
        return len(self._sessions)
