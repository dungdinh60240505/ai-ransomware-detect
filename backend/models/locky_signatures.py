"""Module chứa signature database của các biến thể Locky và ransomware khác."""
from dataclasses import dataclass
from typing import List, Dict, Optional


@dataclass
class RansomwareVariant:
    """Mô tả một biến thể ransomware."""
    id: str
    name: str
    family: str  # locky, cerber, wannacry, conti, etc.
    extensions: List[str]
    encryption_algorithm: str
    severity: str
    ioc_strings: List[str]
    magic_bytes: List[bytes]
    description: str


# ── Signature database: extension → variant ID ─────────────────────────────────
# Key = lowercase extension (with dot), Value = variant id
EXTENSION_SIGNATURE_DB: Dict[str, str] = {
    # Locky family
    ".locky":    "locky-classic",
    ".lockyd":   "locky-classic",
    ".locked":   "locky-classic",
    ".odin":     "locky-odin",
    ".odind":    "locky-odin",
    ".shit":     "locky-odin",
    ".thor":     "locky-thor",
    ".thoritos": "locky-thor",
    ".zepto":    "locky-zepto",
    ".osiris":   "locky-osiris",
    ".ermaid":   "locky-ermaid",
    ".ermaid0":  "locky-ermaid",

    # Cerber family
    ".cerber":   "cerber",
    ".cerber1":  "cerber",
    ".cerber2":  "cerber",
    ".cerber3":  "cerber",

    # WannaCry / WannaCrypt
    ".wncry":    "wannacry",
    ".wncryt":   "wannacry",
    ".wcry":     "wannacry",
    ".wanna":    "wannacry",

    # Petya / NotPetya
    ".petya":    "petya",
    ".petrov":   "petya",
    ".exx":      "petya",
    ".vault":    "petya",

    # Ryuk
    ".ryuk":     "ryuk",
    ".hermes":   "ryuk",

    # Conti
    ".conti":    "conti",
    ". CONTI":   "conti",
    ".bani":     "conti",

    # REvil / Sodinokibi
    ".revil":    "revil",
    ".sodin":    "revil",
    ". encrypt": "revil",

    # DarkSide
    ".darkside": "darkside",
    ". locks":   "darkside",

    # BlackCat / ALPHV
    ".blackcat": "blackcat",
    ".alphv":    "blackcat",

    # BadRabbit
    ". badrabbit": "badrabbit",

    # Generic encrypted (common extension used by many ransomware)
    ".encrypted": "generic-ransomware",
    ".enc":       "generic-ransomware",
    ".locked":    "generic-ransomware",
    ".crypt":     "generic-ransomware",
    ".crinf":     "generic-ransomware",
    ".rscinf":    "generic-ransomware",
    ".clf":       "generic-ransomware",
    ".hnum":      "generic-ransomware",
    ".kumul":     "generic-ransomware",
    ".micro":     "generic-ransomware",
    ".mpgis":     "generic-ransomware",
    ".remk":      "generic-ransomware",
    ".hxcfe":     "generic-ransomware",
    ".SIS":       "generic-ransomware",
    ".p3kyw0rm":  "generic-ransomware",
    ".g支援":     "generic-ransomware",
    ".kyra":      "generic-ransomware",
    ".tmo":       "generic-ransomware",
    ".p5":        "generic-ransomware",
    ".hush":      "generic-ransomware",
    ".crinf":     "generic-ransomware",
    ".rdmbr":     "generic-ransomware",
    ".ytbl":      "generic-ransomware",
    ".brow":      "generic-ransomware",
    ".bfon":      "generic-ransomware",
    ".kvag":      "generic-ransomware",
    ".ggg":       "generic-ransomware",
    ".dead":      "generic-ransomware",
    ".odcodc":    "generic-ransomware",
    ".paradise":  "generic-ransomware",
    ".solemn":    "generic-ransomware",
    ".SPR":       "generic-ransomware",
    ".MAIL":      "generic-ransomware",
    ".btc":       "generic-ransomware",
}


# ── Full ransomware variant database ────────────────────────────────────────────
RANSOMWARE_VARIANTS: Dict[str, RansomwareVariant] = {
    # ── Locky family ────────────────────────────────────────────────────────────
    "locky-classic": RansomwareVariant(
        id="locky-classic", name="Locky Classic", family="locky",
        extensions=[".locky", ".lockyd", ".locked", ".encrypted"],
        encryption_algorithm="RSA-2048 + AES-256-CBC",
        severity="critical",
        ioc_strings=["LOCKY", "The_Locky", "decrypt_service@india.com",
                     "HELP_DECRYPT.png", "HELP_DECRYPT.url"],
        magic_bytes=[],
        description="Biến thể Locky gốc, xuất hiện 2016, lây lan qua email spam."
    ),
    "locky-odin": RansomwareVariant(
        id="locky-odin", name="Locky (Odin)", family="locky",
        extensions=[".odin", ".odind", ".shit"],
        encryption_algorithm="RSA-2048 + AES-256-CBC",
        severity="critical",
        ioc_strings=["LOCKY", "ODIN", "_odin_file_", "odin_help@india.com",
                     "HELP_ODIN.png", "_odin_"],
        magic_bytes=[],
        description="Biến thể đổi tên .odin/.shit, cùng thuật toán với classic."
    ),
    "locky-thor": RansomwareVariant(
        id="locky-thor", name="Locky (Thor)", family="locky",
        extensions=[".thor", ".thoritos"],
        encryption_algorithm="RSA-4096 + AES-256-CBC",
        severity="critical",
        ioc_strings=["LOCKY", "THOR", "_thor_file_", "thor_help@india.com",
                     "HELP_THOR.png", "thor@tuta.io", "_thor_"],
        magic_bytes=[],
        description="Biến thể .thor, dùng RSA-4096 mạnh hơn."
    ),
    "locky-zepto": RansomwareVariant(
        id="locky-zepto", name="Locky (Zepto)", family="locky",
        extensions=[".zepto"],
        encryption_algorithm="RSA-2048 + AES-128-CFB",
        severity="high",
        ioc_strings=["LOCKY", "ZEPTOCRYPTER", "zepto_help@india.com",
                     "zepto_decrypt@india.com", "HELP_ZEPTO.png"],
        magic_bytes=[],
        description="Biến thể .zepto, dùng CFB mode nhanh hơn."
    ),
    "locky-osiris": RansomwareVariant(
        id="locky-osiris", name="Locky (Osiris)", family="locky",
        extensions=[".osiris"],
        encryption_algorithm="RSA-3072 + AES-256-GCM",
        severity="critical",
        ioc_strings=["LOCKY", "OSIRIS", "_osiris_file_", "osiris_help@india.com",
                     "HELP_OSIRIS.png", "_osiris_", "osiris@tutanota.com"],
        magic_bytes=[],
        description="Biến thể .osiris, dùng GCM mode có xác thực."
    ),
    "locky-ermaid": RansomwareVariant(
        id="locky-ermaid", name="Locky (ermaid)", family="locky",
        extensions=[".ermaid", ".ermaid0"],
        encryption_algorithm="RSA-4096 + AES-256-CBC",
        severity="critical",
        ioc_strings=["LOCKY", "ERMAID", "_ermaid_file_", "ermaid_help@india.com",
                     "HELP_ERMAID.png", "_ermaid_", "ermaid@tuta.io"],
        magic_bytes=[],
        description="Biến thể .ermaid, dùng RSA-4096, mã hoá mạnh."
    ),

    # ── Cerber ──────────────────────────────────────────────────────────────────
    "cerber": RansomwareVariant(
        id="cerber", name="Cerber", family="cerber",
        extensions=[".cerber", ".cerber1", ".cerber2", ".cerber3"],
        encryption_algorithm="RSA-2048 + AES-256-CBC",
        severity="critical",
        ioc_strings=["CERBER", "HELP_DECRYPT.html", "cerber@email.com",
                     "_cerber_", "how_recover.txt"],
        magic_bytes=[],
        description="Cerber ransomware, đổi extension thành .cerber, lây lan qua malspam."
    ),

    # ── WannaCry ───────────────────────────────────────────────────────────────
    "wannacry": RansomwareVariant(
        id="wannacry", name="WannaCry", family="wannacry",
        extensions=[".wncry", ".wncryt", ".wcry", ".wanna"],
        encryption_algorithm="AES-128 + RSA-2048",
        severity="critical",
        ioc_strings=["WANACRY!", "WANNACRY", "@WanaDecryptor@",
                     "wannacry@email.com", "@please_open_w@"],
        magic_bytes=[],
        description="WannaCry — tấn công SMB exploit, worm propagation, 2017."
    ),

    # ── Petya ──────────────────────────────────────────────────────────────────
    "petya": RansomwareVariant(
        id="petya", name="Petya / NotPetya", family="petya",
        extensions=[".petya", ".petrov", ".exx", ".vault"],
        encryption_algorithm="Salsa20 + RSA-4096",
        severity="critical",
        ioc_strings=["PETYA", "_Dot ransom", "HELP_FILES",
                     "petya@email.com", "notpetya"],
        magic_bytes=[],
        description="Petya/NotPetya — mã hoá MBR, lây lan qua EternalBlue."
    ),

    # ── Ryuk ───────────────────────────────────────────────────────────────────
    "ryuk": RansomwareVariant(
        id="ryuk", name="Ryuk", family="ryuk",
        extensions=[".ryuk", ".hermes"],
        encryption_algorithm="AES-256 + RSA-4096",
        severity="critical",
        ioc_strings=["RYUK", "HELP_DECRYPT.txt", "Ryuk@email.com",
                     "@bytewolf_lab@"],
        magic_bytes=[],
        description="Ryuk — targeted attack vào doanh nghiệp, kết hợp TrickBot."
    ),

    # ── Conti ─────────────────────────────────────────────────────────────────
    "conti": RansomwareVariant(
        id="conti", name="Conti", family="conti",
        extensions=[".conti", ".CONTI", ".bani"],
        encryption_algorithm="AES-256 + RSA-4096",
        severity="critical",
        ioc_strings=["CONTI", "CONTI_PUBLIC", "@Conti@", "_conti_"],
        magic_bytes=[],
        description="Conti — double extortion, leak data nếu không trả tiền."
    ),

    # ── REvil ──────────────────────────────────────────────────────────────────
    "revil": RansomwareVariant(
        id="revil", name="REvil / Sodinokibi", family="revil",
        extensions=[".revil", ".sodin"],
        encryption_algorithm="ChaCha20 + RSA-4096",
        severity="critical",
        ioc_strings=["REvil", "Sodinokibi", "RECYCLE", "read_me.txt",
                     "@recil@", "LEAK_SITE"],
        magic_bytes=[],
        description="REvil/Sodinokibi — RaaS, khai thác ProxyLogon."
    ),

    # ── DarkSide ───────────────────────────────────────────────────────────────
    "darkside": RansomwareVariant(
        id="darkside", name="DarkSide", family="darkside",
        extensions=[".darkside"],
        encryption_algorithm="AES-256 + RSA-4096",
        severity="critical",
        ioc_strings=["DARKSDIE", "DARKSIDE", "@DarkSide@", "darkside@blog"],
        magic_bytes=[],
        description="DarkSide — tấn công Colonial Pipeline 2021."
    ),

    # ── BlackCat ───────────────────────────────────────────────────────────────
    "blackcat": RansomwareVariant(
        id="blackcat", name="BlackCat / ALPHV", family="blackcat",
        extensions=[".blackcat", ".alphv"],
        encryption_algorithm="AES-256 + RSA-4096",
        severity="critical",
        ioc_strings=["ALPHV", "BlackCat", "@BlackCat@"],
        magic_bytes=[],
        description="BlackCat — viết bằng Rust, cross-platform."
    ),

    # ── BadRabbit ──────────────────────────────────────────────────────────────
    "badrabbit": RansomwareVariant(
        id="badrabbit", name="BadRabbit", family="badrabbit",
        extensions=[". badrabbit"],
        encryption_algorithm="AES-256 + RSA-2048",
        severity="high",
        ioc_strings=["BAD_RABBIT", "imppcrypt", "HELP_DECRYPT.png"],
        magic_bytes=[],
        description="BadRabbit — fake Flash updater, tấn công media."
    ),

    # ── Generic ransomware ─────────────────────────────────────────────────────
    "generic-ransomware": RansomwareVariant(
        id="generic-ransomware", name="Ransomware (generic)", family="generic",
        extensions=[".encrypted", ".enc", ".locked", ".crypt"],
        encryption_algorithm="Unknown",
        severity="high",
        ioc_strings=[],
        magic_bytes=[],
        description="Ransomware không xác định được variant cụ thể."
    ),
}


# Legacy alias for backward compatibility
LOCKY_VARIANTS = RANSOMWARE_VARIANTS


def get_variant_by_extension(ext: str) -> Optional[RansomwareVariant]:
    """Tìm variant dựa trên extension. Trả về None nếu không tìm thấy."""
    ext_lower = ext.lower()
    variant_id = EXTENSION_SIGNATURE_DB.get(ext_lower)
    if variant_id:
        return RANSOMWARE_VARIANTS.get(variant_id)
    return None


def get_all_variants() -> List[RansomwareVariant]:
    return list(RANSOMWARE_VARIANTS.values())


def get_variant(variant_id: str) -> Optional[RansomwareVariant]:
    return RANSOMWARE_VARIANTS.get(variant_id)
