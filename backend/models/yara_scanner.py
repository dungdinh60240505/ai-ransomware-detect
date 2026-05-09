"""
YARA Scanner - Signature-based ransomware detection using YARA rules.
Detects: Locky variants, WannaCry, Conti, REvil, BadRabbit, Ryuk,
         DarkSide, BlackCat, Petya, and generic ransomware patterns.

Uses yara-python if available; falls back to pure-Python pattern matching.
"""
import os
import re
import logging
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────────────
#  YARA Rules Database (embedded rules — no external files needed)
# ──────────────────────────────────────────────────────────────────────────────

YARA_RULES_SOURCE = r"""
/*
  AI Ransomware Detection - YARA Rule Set
  Covers: Locky, WannaCry, Conti, REvil, BadRabbit, Ryuk,
          DarkSide, BlackCat, Petya/NotPetya, and generic patterns
*/

rule ransomware_locky_classic {
    meta:
        author = "BTL MMHCS"
        description = "Locky ransomware (classic variant)"
        severity = "critical"
        family = "locky"
        variant = "locky-classic"
    strings:
        $s1 = "The_Locky" fullword ascii
        $s2 = "decrypt_service@india.com" ascii
        $s3 = "HELP_DECRYPT" ascii
        $s4 = ".locky" ascii
        $s5 = "LOCKY" ascii
        $s6 = "Your files are encrypted" ascii
        $s7 = "bitcoin" ascii
    condition:
        2 of them
}

rule ransomware_locky_odin {
    meta:
        author = "BTL MMHCS"
        description = "Locky Odin variant"
        severity = "critical"
        family = "locky"
        variant = "locky-odin"
    strings:
        $s1 = "_odin_file_" ascii
        $s2 = "odin_help@india.com" ascii
        $s3 = "HELP_ODIN" ascii
        $s4 = ".odin" ascii
        $s5 = "odin" ascii
    condition:
        2 of them
}

rule ransomware_locky_thor {
    meta:
        author = "BTL MMHCS"
        description = "Locky Thor variant"
        severity = "critical"
        family = "locky"
        variant = "locky-thor"
    strings:
        $s1 = "_thor_file_" ascii
        $s2 = "thor_help@india.com" ascii
        $s3 = "HELP_THOR" ascii
        $s4 = ".thor" ascii
    condition:
        2 of them
}

rule ransomware_locky_zepto {
    meta:
        author = "BTL MMHCS"
        description = "Locky Zepto variant"
        severity = "high"
        family = "locky"
        variant = "locky-zepto"
    strings:
        $s1 = "_zepto_file_" ascii
        $s2 = "HELP_ZEPTO" ascii
        $s3 = ".zepto" ascii
        $s4 = "zepto" ascii
    condition:
        2 of them
}

rule ransomware_locky_osiris {
    meta:
        author = "BTL MMHCS"
        description = "Locky Osiris variant"
        severity = "critical"
        family = "locky"
        variant = "locky-osiris"
    strings:
        $s1 = "_osiris_file_" ascii
        $s2 = "HELP_OSIRIS" ascii
        $s3 = "osiris@tutanota.com" ascii
        $s4 = ".osiris" ascii
    condition:
        2 of them
}

rule ransomware_locky_ermaid {
    meta:
        author = "BTL MMHCS"
        description = "Locky Ermaid variant"
        severity = "critical"
        family = "locky"
        variant = "locky-ermaid"
    strings:
        $s1 = "_ermaid_file_" ascii
        $s2 = "HELP_ERMAID" ascii
        $s3 = "ermaid@tuta.io" ascii
        $s4 = ".ermaid" ascii
    condition:
        2 of them
}

rule ransomware_wannacry {
    meta:
        author = "BTL MMHCS"
        description = "WannaCry / WannaDecryptor ransomware"
        severity = "critical"
        family = "wannacry"
        variant = "wannacry"
    strings:
        $s1 = "WannaDecryptor" ascii
        $s2 = "WANNACRY" ascii
        $s3 = "wnry" ascii
        $s4 = "m@ng1al70y3l@r@123!*" ascii
        $s5 = "p@铜.com" ascii
        $s6 = "BitCoin wallet" ascii
        $s7 = "wannadecryptor@firemail.de" ascii
        $s8 = ".wnry" ascii
        $s9 = ".wncry" ascii
        $s10 = "icacod" ascii
    condition:
        2 of them
}

rule ransomware_conti {
    meta:
        author = "BTL MMHCS"
        description = "Conti ransomware"
        severity = "critical"
        family = "conti"
        variant = "conti"
    strings:
        $s1 = "CONTI" ascii
        $s2 = "conti@onionmail.org" ascii
        $s3 = "CONTILOCKER" ascii
        $s4 = "your files are encrypted" ascii
        $s5 = ".CONTI" ascii
        $s6 = "restore_mail" ascii
        $s7 = "all_your_files" ascii
    condition:
        2 of them
}

rule ransomware_revil {
    meta:
        author = "BTL MMHCS"
        description = "REvil / Sodinokibi ransomware"
        severity = "critical"
        family = "revil"
        variant = "revil-sodinokibi"
    strings:
        $s1 = "REvil" ascii
        $s2 = "Sodinokibi" ascii
        $s3 = ".REvil" ascii
        $s4 = ".sodin" ascii
        $s5 = "rec0ver" ascii
        $s6 = "ECL0UD" ascii
        $s7 = "Your files are encrypted" ascii
        $s8 = "how_to_recover" ascii
    condition:
        2 of them
}

rule ransomware_badrabbit {
    meta:
        author = "BTL MMHCS"
        description = "BadRabbit ransomware"
        severity = "high"
        family = "badrabbit"
        variant = "badrabbit"
    strings:
        $s1 = "BadRabbit" ascii
        $s2 = "bad.rabbit@野鸡.com" ascii
        $s3 = "1HJ2wFuu34Yb2y8QnLvPs1w63zX" ascii
        $s4 = ". immortal" ascii
        $s5 = "BadRabbit" fullword ascii
        $s6 = "install_flash_player" ascii
    condition:
        2 of them
}

rule ransomware_ryuk {
    meta:
        author = "BTL MMHCS"
        description = "Ryuk ransomware"
        severity = "critical"
        family = "ryuk"
        variant = "ryuk"
    strings:
        $s1 = "RYUK" ascii
        $s2 = "ryuk@tg" ascii
        $s3 = "Ryuk" ascii
        $s4 = "RyukEncrypt" ascii
        $s5 = ".RYK" ascii
        $s6 = ".ryuk" ascii
    condition:
        2 of them
}

rule ransomware_darkside {
    meta:
        author = "BTL MMHCS"
        description = "DarkSide ransomware"
        severity = "critical"
        family = "darkside"
        variant = "darkside"
    strings:
        $s1 = "DarkSide" ascii
        $s2 = "darkside@onionmail.org" ascii
        $s3 = "DarkPower" ascii
        $s4 = ".darkside" ascii
        $s5 = "all_your_files_were_encrypted" ascii
    condition:
        2 of them
}

rule ransomware_blackcat {
    meta:
        author = "BTL MMHCS"
        description = "BlackCat / ALPHV ransomware"
        severity = "critical"
        family = "blackcat"
        variant = "blackcat-alphv"
    strings:
        $s1 = "BlackCat" ascii
        $s2 = "ALPHV" ascii
        $s3 = ".alphv" ascii
        $s4 = ".blackcat" ascii
        $s5 = "alphv@onionmail.org" ascii
        $s6 = "ransom_note" ascii
    condition:
        2 of them
}

rule ransomware_petya_notpetya {
    meta:
        author = "BTL MMHCS"
        description = "Petya / NotPetya ransomware"
        severity = "critical"
        family = "petya"
        variant = "petya-notpetya"
    strings:
        $s1 = "Petya" ascii
        $s2 = "NotPetya" ascii
        $s3 = "NSAKM" ascii
        $s4 = ".petya" ascii
        $s5 = ".exx" ascii
        $s6 = "petya@victim" ascii
        $s7 = "eqblfect" ascii
        $s8 = "misk_per" ascii
    condition:
        2 of them
}

rule ransomware_generic {
    meta:
        author = "BTL MMHCS"
        description = "Generic ransomware indicator strings"
        severity = "medium"
        family = "generic"
        variant = "generic-ransomware"
    strings:
        $s1 = "YOUR FILES HAVE BEEN ENCRYPTED" ascii nocase
        $s2 = "PAY TO DECRYPT" ascii nocase
        $s3 = "DECRYPT INSTRUCTIONS" ascii nocase
        $s4 = "RANSOMWARE" ascii nocase
        $s5 = "ENCRYPTED BY" ascii nocase
        $s6 = "RESTORE FILES" ascii nocase
        $s7 = "bitcoin" ascii nocase
        $s8 = "BTC ADDRESS" ascii nocase
        $s9 = "PAYMENT" ascii nocase
        $s10 = "DECRYPTION KEY" ascii nocase
        $s11 = "感染" ascii
        $s12 = "解密" ascii
        $s13 = "勒索" ascii
        $s14 = "勒索软件" ascii
    condition:
        2 of them
}

rule ransomware_note_file_pattern {
    meta:
        author = "BTL MMHCS"
        description = "Ransom note file name patterns"
        severity = "low"
        family = "generic"
        variant = "ransom-note"
    strings:
        $f1 = /HOW[_\s]TO[_\s]DECRYPT/ nocase
        $f2 = /DECRYPT[_\s]INSTRUCTIONS/ nocase
        $f3 = /README[_\s]FILES/ nocase
        $f4 = /RECOVERY[_\s]INSTRUCTIONS/ nocase
        $f5 = /YOUR[_\s]FILES[_\s]HAVE[_\s]BEEN/ nocase
    condition:
        any of them
}

rule ransomware_extension_locky_family {
    meta:
        author = "BTL MMHCS"
        description = "Locky family file extensions"
        severity = "high"
        family = "locky"
        variant = "locky-extension"
    strings:
        $ext1 = ".locky" ascii
        $ext2 = ".odin" ascii
        $ext3 = ".thor" ascii
        $ext4 = ".zepto" ascii
        $ext5 = ".osiris" ascii
        $ext6 = ".ermaid" ascii
        $ext7 = ".ermaid0" ascii
    condition:
        any of them
}

rule ransomware_extension_other {
    meta:
        author = "BTL MMHCS"
        description = "Common ransomware file extensions (non-Locky)"
        severity = "high"
        family = "generic"
        variant = "ransomware-extensions"
    strings:
        $ext1 = ".wncry" ascii
        $ext2 = ".wnry" ascii
        $ext3 = ".wannacry" ascii
        $ext4 = ".crypt" ascii
        $ext5 = ".encrypted" ascii
        $ext6 = ".locked" ascii
        $ext7 = ".RSA" ascii
        $ext8 = ".ECC" ascii
        $ext9 = ".crab" ascii
        $ext10 = ".petya" ascii
        $ext11 = ".exx" ascii
        $ext12 = ".Ryuk" ascii
        $ext13 = ".conti" ascii
        $ext14 = ".REvil" ascii
        $ext15 = ".sodin" ascii
        $ext16 = ".darkside" ascii
        $ext17 = ".blackcat" ascii
        $ext18 = ".bad" ascii
        $ext19 = ".mix" ascii
    condition:
        any of them
}
"""


# ──────────────────────────────────────────────────────────────────────────────
#  Pure-Python pattern matcher (fallback when yara-python unavailable)
# ──────────────────────────────────────────────────────────────────────────────

PATTERN_RULES: List[Dict[str, Any]] = [
    # ── Locky variants ────────────────────────────────────────────────────
    {
        "name": "ransomware_locky_classic",
        "family": "locky",
        "variant": "locky-classic",
        "severity": "critical",
        "patterns": [
            r"LOCKY", r"The_Locky", r"decrypt_service@india\.com",
            r"HELP_DECRYPT", r"\.locky", r"Your files are encrypted", r"bitcoin",
        ],
        "threshold": 2,
    },
    {
        "name": "ransomware_locky_odin",
        "family": "locky",
        "variant": "locky-odin",
        "severity": "critical",
        "patterns": [r"_odin_file_", r"odin_help@india\.com", r"HELP_ODIN", r"\.odin"],
        "threshold": 2,
    },
    {
        "name": "ransomware_locky_thor",
        "family": "locky",
        "variant": "locky-thor",
        "severity": "critical",
        "patterns": [r"_thor_file_", r"thor_help@india\.com", r"HELP_THOR", r"\.thor"],
        "threshold": 2,
    },
    {
        "name": "ransomware_locky_zepto",
        "family": "locky",
        "variant": "locky-zepto",
        "severity": "high",
        "patterns": [r"_zepto_file_", r"HELP_ZEPTO", r"\.zepto"],
        "threshold": 2,
    },
    {
        "name": "ransomware_locky_osiris",
        "family": "locky",
        "variant": "locky-osiris",
        "severity": "critical",
        "patterns": [r"_osiris_file_", r"HELP_OSIRIS", r"osiris@tutanota\.com", r"\.osiris"],
        "threshold": 2,
    },
    {
        "name": "ransomware_locky_ermaid",
        "family": "locky",
        "variant": "locky-ermaid",
        "severity": "critical",
        "patterns": [r"_ermaid_file_", r"HELP_ERMAID", r"ermaid@tuta\.io", r"\.ermaid"],
        "threshold": 2,
    },

    # ── WannaCry ──────────────────────────────────────────────────────────
    {
        "name": "ransomware_wannacry",
        "family": "wannacry",
        "variant": "wannacry",
        "severity": "critical",
        "patterns": [
            r"WannaDecryptor", r"WANNACRY", r"wnry",
            r"m@ng1al70y3l@r@123", r"p@铜\.com", r"BitCoin wallet",
            r"wannadecryptor@firemail\.de", r"\.wnry", r"\.wncry", r"icacod",
        ],
        "threshold": 2,
    },

    # ── Conti ─────────────────────────────────────────────────────────────
    {
        "name": "ransomware_conti",
        "family": "conti",
        "variant": "conti",
        "severity": "critical",
        "patterns": [
            r"\bCONTI\b", r"conti@onionmail\.org", r"CONTILOCKER",
            r"your files are encrypted", r"\.CONTI", r"restore_mail", r"all_your_files",
        ],
        "threshold": 2,
    },

    # ── REvil / Sodinokibi ────────────────────────────────────────────────
    {
        "name": "ransomware_revil",
        "family": "revil",
        "variant": "revil-sodinokibi",
        "severity": "critical",
        "patterns": [
            r"\bREvil\b", r"Sodinokibi", r"\.REvil", r"\.sodin",
            r"rec0ver", r"ECL0UD", r"Your files are encrypted", r"how_to_recover",
        ],
        "threshold": 2,
    },

    # ── BadRabbit ────────────────────────────────────────────────────────
    {
        "name": "ransomware_badrabbit",
        "family": "badrabbit",
        "variant": "badrabbit",
        "severity": "high",
        "patterns": [
            r"\bBadRabbit\b", r"bad\.rabbit@野鸡\.com",
            r"1HJ2wFuu34Yb2y8QnLvPs1w63zX", r"\.immortal",
            r"install_flash_player",
        ],
        "threshold": 2,
    },

    # ── Ryuk ─────────────────────────────────────────────────────────────
    {
        "name": "ransomware_ryuk",
        "family": "ryuk",
        "variant": "ryuk",
        "severity": "critical",
        "patterns": [
            r"\bRYUK\b", r"ryuk@tg", r"\bRyuk\b", r"RyukEncrypt",
            r"\.RYK", r"\.ryuk",
        ],
        "threshold": 2,
    },

    # ── DarkSide ─────────────────────────────────────────────────────────
    {
        "name": "ransomware_darkside",
        "family": "darkside",
        "variant": "darkside",
        "severity": "critical",
        "patterns": [
            r"\bDarkSide\b", r"darkside@onionmail\.org", r"DarkPower",
            r"\.darkside", r"all_your_files_were_encrypted",
        ],
        "threshold": 2,
    },

    # ── BlackCat / ALPHV ─────────────────────────────────────────────────
    {
        "name": "ransomware_blackcat",
        "family": "blackcat",
        "variant": "blackcat-alphv",
        "severity": "critical",
        "patterns": [
            r"\bBlackCat\b", r"\bALPHV\b", r"\.alphv", r"\.blackcat",
            r"alphv@onionmail\.org", r"ransom_note",
        ],
        "threshold": 2,
    },

    # ── Petya / NotPetya ─────────────────────────────────────────────────
    {
        "name": "ransomware_petya_notpetya",
        "family": "petya",
        "variant": "petya-notpetya",
        "severity": "critical",
        "patterns": [
            r"\bPetya\b", r"\bNotPetya\b", r"NSAKM",
            r"\.petya", r"\.exx", r"petya@victim", r"eqblfect", r"misk_per",
        ],
        "threshold": 2,
    },

    # ── Generic ransomware ───────────────────────────────────────────────
    {
        "name": "ransomware_generic",
        "family": "generic",
        "variant": "generic-ransomware",
        "severity": "medium",
        "patterns": [
            r"YOUR FILES HAVE BEEN ENCRYPTED", r"PAY TO DECRYPT",
            r"DECRYPT INSTRUCTIONS", r"\bRANSOMWARE\b",
            r"ENCRYPTED BY", r"RESTORE FILES", r"bitcoin",
            r"BTC ADDRESS", r"PAYMENT", r"DECRYPTION KEY",
            r"感染", r"解密", r"勒索", r"勒索软件",
        ],
        "threshold": 2,
    },

    # ── Extension patterns ───────────────────────────────────────────────
    {
        "name": "ransomware_extension_locky_family",
        "family": "locky",
        "variant": "locky-extension",
        "severity": "high",
        "patterns": [
            r"\.locky\b", r"\.odin\b", r"\.thor\b", r"\.zepto\b",
            r"\.osiris\b", r"\.ermaid\b", r"\.ermaid0\b",
        ],
        "threshold": 1,
        "match_in": "filename",
    },
    {
        "name": "ransomware_extension_other",
        "family": "generic",
        "variant": "ransomware-extensions",
        "severity": "high",
        "patterns": [
            r"\.wncry\b", r"\.wnry\b", r"\.wannacry\b",
            r"\.crypt\b", r"\.encrypted\b", r"\.locked\b",
            r"\.RSA\b", r"\.ECC\b", r"\.crab\b",
            r"\.petya\b", r"\.exx\b", r"\.Ryuk\b",
            r"\.conti\b", r"\.REvil\b", r"\.sodin\b",
            r"\.darkside\b", r"\.blackcat\b", r"\.bad\b", r"\.mix\b",
        ],
        "threshold": 1,
        "match_in": "filename",
    },
]


# ──────────────────────────────────────────────────────────────────────────────
#  Dataclasses
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class YaraMatch:
    """Kết quả match từ một YARA rule."""
    rule_name: str
    family: str
    variant: str
    severity: str
    matched_strings: List[str]
    score: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule": self.rule_name,
            "family": self.family,
            "variant": self.variant,
            "severity": self.severity,
            "matched_strings": self.matched_strings,
            "score": self.score,
        }


@dataclass
class YaraScanResult:
    """Kết quả scan toàn bộ file."""
    is_malicious: bool
    is_locky: bool
    ransomware_family: str
    variant: str
    severity: str
    confidence: float
    matches: List[YaraMatch]
    recommended_action: str
    indicators: List[str]
    yara_available: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_malicious": self.is_malicious,
            "is_locky": self.is_locky,
            "ransomware_family": self.ransomware_family,
            "variant": self.variant,
            "severity": self.severity,
            "confidence": self.confidence,
            "matches": [m.to_dict() for m in self.matches],
            "recommended_action": self.recommended_action,
            "indicators": self.indicators,
            "engine": "yara" if self.yara_available else "pattern_matcher",
        }


# ──────────────────────────────────────────────────────────────────────────────
#  Severity → score mapping
# ──────────────────────────────────────────────────────────────────────────────

SEVERITY_SCORE = {
    "critical": 1.0,
    "high": 0.75,
    "medium": 0.5,
    "low": 0.25,
}

RECOMMENDED_ACTIONS = {
    "locky-classic": "ISOLATE immediately. Do NOT pay ransom. Restore from backup. Report to authorities.",
    "locky-odin": "ISOLATE immediately. Do NOT pay ransom. Identify infection vector. Restore from backup.",
    "locky-thor": "CRITICAL: ISOLATE and power off affected systems. Contact incident response team.",
    "locky-zepto": "ISOLATE affected machines. Check for lateral movement. Restore from backup.",
    "locky-osiris": "CRITICAL: Isolate network segment. Preserve evidence. Contact law enforcement.",
    "locky-ermaid": "CRITICAL: Full network isolation recommended. Engage incident response.",
    "wannacry": "CRITICAL: Patch MS17-010 immediately. Isolate network. Disable SMBv1. Restore from backup.",
    "conti": "CRITICAL: Isolate entire network segment. Do NOT negotiate. Engage incident response team.",
    "revil-sodinokibi": "CRITICAL: Isolate affected systems. Check backups. Do NOT pay. Report to FBI/Interpol.",
    "badrabbit": "HIGH: Isolate affected machines. Do NOT run 'install_flash_player'. Restore from backup.",
    "ryuk": "CRITICAL: Full network isolation. Check for persistence. Engage third-party IR team.",
    "darkside": "CRITICAL: Isolate and preserve logs. Report to authorities. Do NOT negotiate publicly.",
    "blackcat-alphv": "CRITICAL: Immediate isolation. Preserve evidence. Engage law enforcement.",
    "petya-notpetya": "CRITICAL: Do NOT reboot! Boot from external media to preserve evidence. Isolate.",
    "generic-ransomware": "ISOLATE the file. Submit to threat intelligence platform. Do NOT pay ransom.",
    "ransomware-extensions": "ISOLATE the file. Check for associated ransom note. Scan full system.",
    "generic": "ISOLATE the file. Investigate source. Scan system with updated antivirus.",
}


# ──────────────────────────────────────────────────────────────────────────────
#  YaraScanner class
# ──────────────────────────────────────────────────────────────────────────────

class YaraScanner:
    """
    Scanner dùng YARA rules để phát hiện ransomware theo signature.
    Ưu tiên dùng yara-python, fallback sang pure-Python pattern matcher.
    """

    _yara_compiled: Optional[Any] = None
    _yara_available: bool = False

    def __init__(self, rules_source: str = YARA_RULES_SOURCE):
        self.rules_source = rules_source
        self._init_yara()

    # ─────────────────────────────────────────────────────────────────────
    #  YARA initialization
    # ─────────────────────────────────────────────────────────────────────
    def _init_yara(self):
        """Thử load yara-python; fallback sang pure-Python."""
        try:
            import yara
            YaraScanner._yara_compiled = yara.compile(source=self.rules_source)
            YaraScanner._yara_available = True
            logger.info("YARA engine initialized (yara-python)")
        except ImportError:
            YaraScanner._yara_available = False
            logger.info("yara-python not installed — using pure-Python pattern matcher")
        except Exception as e:
            YaraScanner._yara_available = False
            logger.warning(f"YARA compilation failed: {e} — using pure-Python pattern matcher")

    @property
    def is_yara_available(self) -> bool:
        return YaraScanner._yara_available

    # ─────────────────────────────────────────────────────────────────────
    #  Scan file
    # ─────────────────────────────────────────────────────────────────────
    def scan_file(self, file_path: str) -> YaraScanResult:
        """Scan một file và trả về kết quả chi tiết."""
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")

        with open(file_path, "rb") as f:
            raw = f.read()

        return self.scan_bytes(raw, filename=os.path.basename(file_path))

    def scan_bytes(self, data: bytes, filename: str = "") -> YaraScanResult:
        """Scan raw bytes và trả về kết quả."""
        if YaraScanner._yara_available:
            return self._scan_with_yara(data, filename)
        else:
            return self._scan_with_patterns(data, filename)

    # ─────────────────────────────────────────────────────────────────────
    #  YARA scan (requires yara-python)
    # ─────────────────────────────────────────────────────────────────────
    def _scan_with_yara(self, data: bytes, filename: str) -> YaraScanResult:
        try:
            import yara
            matches = YaraScanner._yara_compiled.match(data=data)
            yara_matches = []
            for m in matches:
                rule_name = m.rule
                meta = dict(m.meta)

                matched_strings = []
                for s in m.strings:
                    matched_strings.append(s.raw.decode("latin-1", errors="replace"))

                severity = meta.get("severity", "medium")
                family = meta.get("family", "unknown")
                variant = meta.get("variant", rule_name)

                yara_matches.append(YaraMatch(
                    rule_name=rule_name,
                    family=family,
                    variant=variant,
                    severity=severity,
                    matched_strings=matched_strings[:10],
                    score=SEVERITY_SCORE.get(severity, 0.5),
                ))
        except Exception as e:
            logger.warning(f"YARA scan error: {e}")
            return self._scan_with_patterns(data, filename)

        return self._build_result(yara_matches, filename)

    # ─────────────────────────────────────────────────────────────────────
    #  Pure-Python pattern scan (fallback)
    # ─────────────────────────────────────────────────────────────────────
    def _scan_with_patterns(self, data: bytes, filename: str) -> YaraScanResult:
        """Scan sử dụng regex patterns (pure-Python, no yara-python needed)."""
        try:
            text = data.decode("latin-1", errors="replace")
        except Exception:
            text = ""

        search_text = text + (" " + filename if filename else "")
        yara_matches: List[YaraMatch] = []

        for rule in PATTERN_RULES:
            matched_strings: List[str] = []
            for pattern in rule["patterns"]:
                try:
                    if re.search(pattern, search_text, re.IGNORECASE):
                        matched_strings.append(pattern)
                except re.error:
                    continue

            if len(matched_strings) >= rule["threshold"]:
                yara_matches.append(YaraMatch(
                    rule_name=rule["name"],
                    family=rule["family"],
                    variant=rule["variant"],
                    severity=rule["severity"],
                    matched_strings=matched_strings,
                    score=SEVERITY_SCORE.get(rule["severity"], 0.5),
                ))

        return self._build_result(yara_matches, filename)

    # ─────────────────────────────────────────────────────────────────────
    #  Build result
    # ─────────────────────────────────────────────────────────────────────
    def _build_result(self, matches: List[YaraMatch], filename: str) -> YaraScanResult:
        if not matches:
            return YaraScanResult(
                is_malicious=False,
                is_locky=False,
                ransomware_family="none",
                variant="clean",
                severity="none",
                confidence=1.0,
                matches=[],
                recommended_action="File does not appear to be ransomware.",
                indicators=[],
                yara_available=YaraScanner._yara_available,
            )

        # Sort by score descending
        matches.sort(key=lambda m: m.score, reverse=True)
        top = matches[0]

        # Confidence based on match quality
        confidence = min(top.score * 0.9 + 0.1, 1.0)
        if len(matches) > 1:
            confidence = min(confidence + 0.05 * (len(matches) - 1), 1.0)

        is_locky = top.family == "locky"
        is_malicious = top.severity in ("critical", "high") or len(matches) > 1

        # Build indicators
        indicators = []
        for m in matches[:5]:
            indicators.append(f"[{m.severity.upper()}] {m.rule_name}: "
                              f"{', '.join(m.matched_strings[:3])}")

        return YaraScanResult(
            is_malicious=is_malicious,
            is_locky=is_locky,
            ransomware_family=top.family,
            variant=top.variant,
            severity=top.severity,
            confidence=round(confidence, 4),
            matches=matches,
            recommended_action=RECOMMENDED_ACTIONS.get(
                top.variant,
                f"ISOLATE and investigate. Family: {top.family}, Variant: {top.variant}."
            ),
            indicators=indicators,
            yara_available=YaraScanner._yara_available,
        )
