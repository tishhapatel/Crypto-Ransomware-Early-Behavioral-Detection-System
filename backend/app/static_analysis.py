import re
from pathlib import Path
from typing import Dict, Any, List

SUSPICIOUS_KEYWORDS = [
    "AES", "RSA", "ChaCha20", "Encrypt", "Decrypt", "CryptEncrypt", "CryptAcquireContext",
    "CryptImportKey", "CryptExportKey", "CryptGenKey", "CryptDeriveKey", "BCrypt", "RtlGenRandom",
    "vssadmin", "wbadmin", "bcdedit", "shadow copy", "Volume Shadow", "DeleteFile", "MoveFile",
    "RegSetValue", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
]

RANSOM_EXTENSIONS = [
    ".locky", ".encrypted", ".wnry", ".krab", ".cry", ".paycrypt", ".cerber", ".thor", ".zepto",
    ".no_more_ransom", ".crypt"
]

RANSOM_NOTE_HINTS = [
    "readme", "decrypt", "recover", "ransom", "how_to", "restore files", "payment", "bitcoin"
]

def extract_printable_strings(data: bytes, min_len: int = 4) -> List[str]:
    pattern = re.compile(rb"[ -~]{%d,}" % min_len)
    return [s.decode("utf-8", errors="ignore") for s in pattern.findall(data)]

def score_strings(strings: List[str]) -> Dict[str, Any]:
    s = " ".join(strings).lower()
    keyword_hits = sum(1 for k in SUSPICIOUS_KEYWORDS if k.lower() in s)
    ransom_note_hits = sum(1 for k in RANSOM_NOTE_HINTS if k.lower() in s)
    ext_hits = sum(1 for e in RANSOM_EXTENSIONS if e in s)
    score = 0.0
    score += min(keyword_hits / 10.0, 1.0) * 0.5
    score += min(ransom_note_hits / 5.0, 1.0) * 0.3
    score += min(ext_hits / 5.0, 1.0) * 0.2
    return {
        "score": max(0.0, min(score, 1.0)),
        "keyword_hits": keyword_hits,
        "ransom_note_hits": ransom_note_hits,
        "extension_hits": ext_hits
    }

def analyze_file(path: str) -> Dict[str, Any]:
    p = Path(path)
    if not p.exists() or not p.is_file():
        return {"score": 0.0, "error": "file_not_found"}
    data = p.read_bytes()
    strings = extract_printable_strings(data)
    return score_strings(strings)

