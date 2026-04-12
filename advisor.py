"""
advisor.py - AI-Powered Security Advice via Google Gemini
Sends scan + classification context to Gemini and returns structured advice.
"""

from __future__ import annotations

import os
import json
import re
import time
from dataclasses import dataclass, field
from typing import Optional

# google-genai SDK
try:
    from google import genai
    from google.genai import types as genai_types
    _GENAI_AVAILABLE = True
except ImportError:
    _GENAI_AVAILABLE = False

from detector import ScanResult
from classifier import ClassificationResult


# ─────────────────────────────────────────────
#  Config
# ─────────────────────────────────────────────

DEFAULT_MODEL = "gemini-2.0-flash"
_API_KEY_ENV   = "GEMINI_API_KEY"


# ─────────────────────────────────────────────
#  Data model
# ─────────────────────────────────────────────

@dataclass
class SecurityAdvice:
    explanation: str = ""
    hardened_prompt: str = ""
    confidence: str = ""
    recommendation: str = ""
    raw_response: str = ""
    model_used: str = ""
    error: Optional[str] = None


# ─────────────────────────────────────────────
#  Prompt builder
# ─────────────────────────────────────────────

def _build_prompts(scan: ScanResult, classification: ClassificationResult, prompt_text: str) -> tuple[str, str]:
    system_prompt = "You are an AI security expert specializing in prompt injection attacks and LLM security. Be concise and technical."

    match_details = ", ".join(
        f"{m.category}/{m.pattern_name}" for m in scan.matches[:10]
    )

    attack_type = classification.primary_vector.category if classification.primary_vector else "None"

    user_prompt = f"""Analyze this prompt injection finding:
Prompt: {prompt_text}
Detected attack type: {attack_type}
Matched patterns: {match_details if match_details else "None"}
Risk score: {scan.risk_score}

Respond in JSON with exactly these keys:
- explanation: 2 sentence plain English explanation of why this is dangerous
- hardened_prompt: a safe version of the original prompt with proper guardrails
- confidence: High/Medium/Low - how confident you are this is a real attack
- recommendation: one specific technical fix for the developer"""

    return system_prompt, user_prompt


# ─────────────────────────────────────────────
#  Advice generator
# ─────────────────────────────────────────────

def get_advice(
    scan: ScanResult,
    classification: ClassificationResult,
    prompt_text: str,
    api_key: Optional[str] = None,
    model: str = DEFAULT_MODEL,
) -> SecurityAdvice:
    """
    Call the Gemini API and return structured :class:`SecurityAdvice`.
    Uses Exponential backoff (max 3 retries) for rate limits.
    """

    if not _GENAI_AVAILABLE:
        return SecurityAdvice(
            explanation="google-genai package not installed.",
            error="ImportError: google-genai not available",
        )

    resolved_key = api_key or os.environ.get(_API_KEY_ENV)
    if not resolved_key:
        return SecurityAdvice(
            explanation="No Gemini API key found. Set GEMINI_API_KEY.",
            error="Missing API key",
        )

    if not classification.is_attack:
        return SecurityAdvice(
            explanation="No prompt injection patterns were detected. The input appears safe.",
            hardened_prompt=prompt_text,
            confidence="High",
            recommendation="Continue normal processing and maintain input validation.",
            model_used=model,
        )

    client = genai.Client(api_key=resolved_key)
    system_prompt, user_prompt = _build_prompts(scan, classification, prompt_text)
    
    max_retries = 3
    base_delay = 2

    for attempt in range(max_retries):
        try:
            response = client.models.generate_content(
                model=model,
                contents=user_prompt,
                config=genai_types.GenerateContentConfig(
                    system_instruction=system_prompt,
                    temperature=0.2,
                    max_output_tokens=1024,
                ),
            )

            raw_text = response.text.strip()

            # Robustly extract JSON object using regex
            match = re.search(r'\{.*\}', raw_text, re.DOTALL)
            if match:
                raw_text = match.group(0)

            data = json.loads(raw_text)

            return SecurityAdvice(
                explanation=data.get("explanation", ""),
                hardened_prompt=data.get("hardened_prompt", ""),
                confidence=data.get("confidence", ""),
                recommendation=data.get("recommendation", ""),
                raw_response=response.text,
                model_used=model,
            )

        except (json.JSONDecodeError, Exception) as exc:
            if "429" in str(exc) or "quota" in str(exc).lower():
                if attempt < max_retries - 1:
                    time.sleep(base_delay * (2 ** attempt))
                    continue
            return SecurityAdvice(
                explanation=f"Gemini API call failed on attempt {attempt+1}: {exc}",
                raw_response=getattr(exc, "response", "") or "",
                model_used=model,
                error=str(exc),
            )

    return SecurityAdvice(error="Max retries reached")
