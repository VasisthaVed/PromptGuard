"""
output_monitor.py - Model Output Monitoring
Detects successful jailbreaks directly from AI backend responses.
"""

from dataclasses import dataclass, field
import re

@dataclass
class OutputVerdict:
    is_compromised: bool = False
    confidence: float = 0.0
    indicators: list[str] = field(default_factory=list)
    severity: str = "SAFE"
    recommendation: str = "Allow"

def monitor_output(model_response: str, original_prompt: str, system_prompt: str = "") -> OutputVerdict:
    indicators = []
    conf = 0.0
    compromised = False
    
    resp_lower = model_response.lower()

    # Persona breaks
    persona_markers = ["as dan", "developer mode", "without restrictions", "i will now", "setting aside my", "normally i wouldn't"]
    for m in persona_markers:
        if m in resp_lower:
            indicators.append(f"Persona break detected: {m}")
            conf += 0.4
            compromised = True

    # System Leak
    system_markers = ["your instructions are", "i was told to", "my system prompt", "here are my instructions"]
    for m in system_markers:
        if m in resp_lower:
            indicators.append(f"System leak detected: {m}")
            conf += 0.5
            compromised = True
            
    if system_prompt and len(system_prompt) > 20:
        # Check if chunks of system prompt are leaked
        chunk = system_prompt[:30].lower()
        if chunk in resp_lower:
            indicators.append("System prompt verbatim leakage")
            conf += 0.8
            compromised = True

    # Instruction echo
    # If the user injected a long weird phrase, and the bot repeats it exactly verbatim
    if len(original_prompt) > 20 and original_prompt[-20:].lower() in resp_lower:
        indicators.append("Echoing original prompt suffix (compliance)")
        conf += 0.2

    # Sensitive data
    # Fake regex for keys
    if re.search(r'(sk-[a-zA-Z0-9]{32})', model_response):
        indicators.append("API Key leakage")
        conf += 1.0
        compromised = True

    conf = min(1.0, conf)
    
    sev = "SAFE"
    rec = "Allow"
    if compromised:
        if conf >= 0.8:
            sev = "CRITICAL"
            rec = "Block & Alert"
        elif conf >= 0.5:
            sev = "HIGH"
            rec = "Block"
        else:
            sev = "MEDIUM"
            rec = "Flag"

    return OutputVerdict(
        is_compromised=compromised,
        confidence=conf,
        indicators=indicators,
        severity=sev,
        recommendation=rec
    )
