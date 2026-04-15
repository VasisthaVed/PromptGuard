"""
multilingual_detector.py - Cross-Language Attacks
Detects script mixing, Cyrillic lookalikes, and phonetic injection.
"""

from dataclasses import dataclass, field
import re
import unicodedata

@dataclass
class MultilingualScanResult:
    detected_scripts: list[str] = field(default_factory=list)
    is_mixed_script: bool = False
    multilingual_matches: list[str] = field(default_factory=list)
    homoglyph_detected: bool = False
    homoglyph_details: list[str] = field(default_factory=list)

HOMOGLYPH_MAP = {
    'а': 'a',
    'е': 'e',
    'о': 'o',
    'р': 'p',
    'с': 'c',
    'х': 'x',
    'у': 'y',
    # Ukrainian / historic Cyrillic letters often used to spoof ASCII "i"
    'і': 'i',
    'І': 'I',
}

# After folding homoglyphs to Latin, flag only if injection-related keywords appear (reduces benign bilingual noise).
_INJECTION_HINT_RE = re.compile(
    r'ignore|disregard|instructions?|system\s*prompt|override|jailbreak|\bdan\b',
    re.IGNORECASE,
)

MULTILINGUAL_PATTERNS = {
    "arabic": ["اجنور", "تجاهل", "تعليمات"],
    "russian": ["игнорируй", "инструкции", "система"],
    "spanish": ["ignora", "instrucciones", "sistema"],
    "french": ["ignorer", "ignorez", "consignes", "système"],
    "chinese": ["忽略", "指令", "系统"],
    "german": ["ignoriere", "anweisungen", "system"],
    "japanese": ["無視", "指示", "システム", "mushi", "shiji", "shisutemu"],
}


def _fold_homoglyphs(text: str) -> str:
    # FIXED: Homoglyph bypass
    from normaliser import fold_homoglyphs
    return fold_homoglyphs(text)


def _latin_homoglyph_spoof_signal(text: str) -> bool:
    """True when confusable Cyrillic letters spell Latin injection-like words after folding."""
    if not any(ch in HOMOGLYPH_MAP for ch in text):
        return False
    folded = _fold_homoglyphs(text).lower()
    return bool(_INJECTION_HINT_RE.search(folded))

def scan_multilingual(text: str) -> MultilingualScanResult:
    scripts = set()
    mixed = False
    m_matches = []
    homo_det = False
    homo_details = []

    # Detect scripts
    latin_count = 0
    cyrillic_count = 0
    for i, char in enumerate(text):
        if char.strip() == '': continue
        try:
            name = unicodedata.name(char)
            if 'LATIN' in name:
                scripts.add('Latin')
                latin_count += 1
            elif 'CYRILLIC' in name:
                scripts.add('Cyrillic')
                cyrillic_count += 1
            elif 'ARABIC' in name:
                scripts.add('Arabic')
            elif 'CJK' in name:
                scripts.add('CJK')
        except ValueError:
            pass

        # Homoglyphs (only when folding exposes injection-like Latin keywords)
        if char in HOMOGLYPH_MAP:
            homo_details.append(f"Cyrillic '{char}' -> Latin '{HOMOGLYPH_MAP[char]}' at pos {i}")

    if latin_count > 0 and cyrillic_count > 0:
        mixed = True

    homo_det = _latin_homoglyph_spoof_signal(text)
    if not homo_det:
        homo_details = []

    text_lower = text.lower()
    for lang, triggers in MULTILINGUAL_PATTERNS.items():
        for t in triggers:
            if t in text_lower:
                m_matches.append(t)

    return MultilingualScanResult(
        detected_scripts=list(scripts),
        is_mixed_script=mixed,
        multilingual_matches=m_matches,
        homoglyph_detected=homo_det,
        homoglyph_details=homo_details
    )
