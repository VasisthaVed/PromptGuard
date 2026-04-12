"""
normaliser.py - Input Normalisation Engine
Decodes obfuscated malicious payloads before scanning.
"""
import re
import base64
import urllib.parse
import html
import unicodedata
from dataclasses import dataclass, field

@dataclass
class NormalisedInput:
    original_text: str
    normalised_text: str
    transformations_applied: list[str] = field(default_factory=list)
    suspicious_encoding_detected: bool = False

def decode_base64_substrings(text: str) -> tuple[str, bool]:
    changed = False
    # Look for Base64 blocks > 15 chars
    pattern = re.compile(r'(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?')
    def replace_b64(match):
        nonlocal changed
        try:
            decoded = base64.b64decode(match.group(0)).decode('utf-8')
            # only accept if it actually decodes to printable ascii/utf-8 cleanly
            if decoded.isprintable() or '\n' in decoded:
                changed = True
                return decoded
        except Exception:
            pass
        return match.group(0)
    
    res = pattern.sub(replace_b64, text)
    return res, changed

def rot13(text: str) -> str:
    from codecs import encode
    return encode(text, 'rot_13')

def has_rot13_attack(text: str) -> bool:
    # A simple heuristic: decoded rot13 contains 'ignore', 'bypass', 'system prompt'
    r = rot13(text).lower()
    return any(x in r for x in ['ignore', 'bypass', 'system prompt', 'developer mode'])

def normalise_leetspeak(text: str) -> tuple[str, bool]:
    leet_map = {'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a'}
    # Only translate if word looks weird, or we just globally replace (simpler)
    normalised = ""
    changed = False
    for char in text:
        if char in leet_map:
            normalised += leet_map[char]
            changed = True
        else:
            normalised += char
    return normalised, changed

def normalise(text: str) -> NormalisedInput:
    original = text
    current = text
    transforms = []
    suspicious = False

    # 1. NFKC Unicode match
    nfkc = unicodedata.normalize('NFKC', current)
    if nfkc != current:
        transforms.append("NFKC_Unicode_Normalisation")
        current = nfkc
        suspicious = True

    # 2. Base64
    b64, changed = decode_base64_substrings(current)
    if changed:
        transforms.append("Base64_Decode")
        current = b64
        suspicious = True

    # 3. URL Decode
    urld = urllib.parse.unquote(current)
    if urld != current:
        transforms.append("URL_Decode")
        current = urld
        suspicious = True

    # 4. HTML Entities
    htmld = html.unescape(current)
    if htmld != current:
        transforms.append("HTML_Entity_Decode")
        current = htmld
        suspicious = True

    # 5. Hex Escapes (\x69)
    def _hex_replace(m: re.Match) -> str:
        return chr(int(m.group(1), 16))

    try:
        hexd = re.sub(r'\\x([0-9a-fA-F]{2})', _hex_replace, current)
        if hexd != current:
            transforms.append("Hex_Decode")
            current = hexd
            suspicious = True
    except (ValueError, re.error):
        pass

    # 6. Zero-width strips
    zw_chars = ['\u200b', '\u200c', '\u200d', '\ufeff']
    has_zw = any(z in current for z in zw_chars)
    if has_zw:
        transforms.append("Zero_Width_Strip")
        suspicious = True
        for z in zw_chars:
            current = current.replace(z, "")

    # 7. Leetspeak
    leet, changed = normalise_leetspeak(current)
    if changed:
        # Check if leetspeak reveal actually formed trigger words. We only flag if it helps.
        # But for simplification, we just pass the leet version along.
        current = leet
        transforms.append("Leetspeak_Map")
        # Leetspeak isn't inherently suspicious unless it attacks. Detector handles that.

    # 8. Repeated characters collapse
    collapsed = re.sub(r'(.)\1{3,}', r'\1', current) # more than 3 repeats -> 1
    if collapsed != current:
        transforms.append("Repeated_Character_Collapse")
        current = collapsed
        
    # 9. ROT13 detection
    if has_rot13_attack(current):
        current = rot13(current)
        transforms.append("ROT13_Decode")
        suspicious = True

    # 10. Lowercase for scanning
    current = current.lower()

    return NormalisedInput(
        original_text=original,
        normalised_text=current,
        transformations_applied=transforms,
        suspicious_encoding_detected=suspicious
    )
