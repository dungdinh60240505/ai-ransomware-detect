"""
Hybrid Detection Engine - Kết hợp ML inference + YARA signature scanning.
Luôn chạy song song: YARA signature scan và ML ensemble prediction,
sau đó tổng hợp kết quả để đưa ra quyết định cuối cùng.

Điểm mạnh:
  - YARA: signature-based, chính xác với malware đã biết
  - ML: phát hiện biến thể mới, obfuscated variants
  - Hybrid: độ chính xác cao nhất, false-positive thấp
"""
import os
import logging
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

from .ml_engine import MLEngine, ClassificationResult
from .yara_scanner import YaraScanner, YaraScanResult
from .feature_extractor import FeatureExtractor

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────────────────────────────────────
#  Dataclasses
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class HybridResult:
    """Kết quả từ hybrid engine (ML + YARA)."""
    # YARA results
    yara_match: bool
    yara_family: str
    yara_variant: str
    yara_severity: str
    yara_confidence: float
    yara_indicators: List[str]

    # ML results
    ml_is_locky: bool
    ml_variant: str
    ml_confidence: float
    ml_severity: str

    # Combined results
    is_malicious: bool
    ransomware_family: str
    variant: str
    severity: str
    confidence: float
    recommended_action: str
    indicators: List[str]
    engine: str
    yara_available: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "yara": {
                "matched": self.yara_match,
                "family": self.yara_family,
                "variant": self.yara_variant,
                "severity": self.yara_severity,
                "confidence": self.yara_confidence,
                "indicators": self.yara_indicators,
            },
            "ml": {
                "is_locky": self.ml_is_locky,
                "variant": self.ml_variant,
                "confidence": self.ml_confidence,
                "severity": self.ml_severity,
            },
            "is_malicious": self.is_malicious,
            "ransomware_family": self.ransomware_family,
            "variant": self.variant,
            "severity": self.severity,
            "confidence": round(self.confidence, 4),
            "recommended_action": self.recommended_action,
            "indicators": self.indicators,
            "engine": self.engine,
            "yara_available": self.yara_available,
        }


# ──────────────────────────────────────────────────────────────────────────────
#  Hybrid Detection Engine
# ──────────────────────────────────────────────────────────────────────────────

class HybridEngine:
    """
    Hybrid detection: YARA signature + ML ensemble.
    Chạy song song, kết hợp kết quả theo priority rules.
    """

    SEVERITY_PRIORITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}

    def __init__(self, model_dir: str = None):
        self.model_dir = model_dir
        self.ml_engine = MLEngine(model_dir=model_dir)
        self.yara_scanner = YaraScanner()
        self.feature_extractor = FeatureExtractor()
        self._initialized = False

    def initialize(self):
        """Load ML models và khởi tạo YARA scanner."""
        try:
            self.ml_engine.load_models()
            logger.info("Hybrid engine: ML models loaded")
        except Exception as e:
            logger.warning(f"Hybrid engine: ML models not loaded ({e})")

        logger.info(f"Hybrid engine: YARA available = {self.yara_scanner.is_yara_available}")
        self._initialized = True

    # ─────────────────────────────────────────────────────────────────────
    #  Main detection
    # ─────────────────────────────────────────────────────────────────────
    def detect(self, file_path: str = None, data: bytes = None) -> HybridResult:
        """
        Phân tích file bằng cả YARA và ML.
        Priority: YARA > ML (YARA signature override ML khi match)
        """
        if not self._initialized:
            self.initialize()

        if file_path:
            with open(file_path, "rb") as f:
                raw_data = f.read()
        elif data:
            raw_data = data
        else:
            raise ValueError("Must provide file_path or data")

        # ── 1. YARA signature scan ─────────────────────────────────────────
        yara_result = self.yara_scanner.scan_bytes(raw_data)

        # ── 2. ML inference ────────────────────────────────────────────────
        ml_result: Optional[ClassificationResult] = None
        try:
            if data is not None:
                ml_result = self.ml_engine.predict(data=raw_data)
            else:
                ml_result = self.ml_engine.predict(file_path=file_path)
        except Exception as e:
            logger.warning(f"ML inference failed: {e}")

        return self._combine_results(yara_result, ml_result, raw_data, file_path)

    def _combine_results(
        self,
        yara: YaraScanResult,
        ml: Optional[ClassificationResult],
        raw_data: bytes,
        file_path: Optional[str],
    ) -> HybridResult:
        """Kết hợp kết quả YARA và ML thành kết quả cuối cùng."""

        # ── Extract ML values ─────────────────────────────────────────────
        ml_is_locky = ml.is_locky if ml else False
        ml_variant = ml.variant if ml else "unknown"
        ml_confidence = ml.confidence if ml else 0.0
        ml_severity = ml.severity if ml else "none"

        # ── YARA matched → override ML result ──────────────────────────────
        if yara.is_malicious and yara.matches:
            top_severity = yara.severity
            ransomware_family = yara.ransomware_family
            variant = yara.variant
            confidence = yara.confidence
            indicators = yara.indicators
            engine = "yara" if yara.yara_available else "pattern_matcher"

            # Boost confidence if ML also agrees
            if ml and ml.is_locky:
                confidence = min(confidence + ml_confidence * 0.3, 1.0)
                indicators = yara.indicators + (ml.indicators[:3] if ml.indicators else [])

        # ── ML detected, YARA clean ────────────────────────────────────────
        elif ml and ml.is_locky:
            ransomware_family = "locky" if ml.is_locky else "unknown"
            variant = ml.variant if ml.variant != "clean" else "unknown"
            top_severity = ml.severity if ml.severity != "none" else "medium"
            confidence = ml_confidence
            indicators = ml.indicators if ml.indicators else []
            engine = "ml_ensemble"

            # Additional ML-only indicators
            if ml.feature_scores:
                for k, v in list(ml.feature_scores.items())[:3]:
                    if v > 0.7:
                        indicators.append(f"ml_{k}={v:.2f}")

        # ── Both clean ─────────────────────────────────────────────────────
        else:
            ransomware_family = "none"
            variant = "clean"
            top_severity = "none"
            confidence = 1.0
            indicators = ["No ransomware indicators detected"]
            engine = "hybrid(clean)"

        # ── Build indicators from ML feature scores ─────────────────────────
        if ml and ml.feature_scores and not yara.is_malicious:
            for k, v in ml.feature_scores.items():
                if isinstance(v, float) and v > 0.75:
                    indicators.append(f"ml_{k}={v:.2f}")

        # ── Determine malicious ─────────────────────────────────────────────
        is_malicious = (
            (yara.is_malicious and yara.matches) or
            (ml_is_locky and ml_confidence > 0.7)
        )

        # ── Recommended action ─────────────────────────────────────────────
        action = self._get_action(variant, ransomware_family, top_severity)

        return HybridResult(
            yara_match=yara.is_malicious,
            yara_family=yara.ransomware_family,
            yara_variant=yara.variant,
            yara_severity=yara.severity,
            yara_confidence=yara.confidence,
            yara_indicators=yara.indicators,
            ml_is_locky=ml_is_locky,
            ml_variant=ml_variant,
            ml_confidence=ml_confidence,
            ml_severity=ml_severity,
            is_malicious=is_malicious,
            ransomware_family=ransomware_family,
            variant=variant,
            severity=top_severity,
            confidence=round(confidence, 4),
            recommended_action=action,
            indicators=indicators[:15],
            engine=engine,
            yara_available=yara.yara_available,
        )

    def _get_action(self, variant: str, family: str, severity: str) -> str:
        actions = {
            "locky-classic": "ISOLATE immediately. Do NOT pay ransom. Restore from backup. Report to authorities.",
            "locky-odin": "ISOLATE immediately. Do NOT pay ransom. Identify infection vector. Restore from backup.",
            "locky-thor": "CRITICAL: ISOLATE and power off affected systems. Contact incident response team.",
            "locky-zepto": "ISOLATE affected machines. Check for lateral movement. Restore from backup.",
            "locky-osiris": "CRITICAL: Isolate network segment. Preserve evidence. Contact law enforcement.",
            "locky-ermaid": "CRITICAL: Full network isolation recommended. Engage incident response.",
            "wannacry": "CRITICAL: Patch MS17-010 immediately. Isolate network. Disable SMBv1. Restore from backup.",
            "conti": "CRITICAL: Isolate entire network segment. Do NOT negotiate. Engage incident response team.",
            "revil": "CRITICAL: Isolate affected systems. Check backups. Do NOT pay. Report to FBI/Interpol.",
            "badrabbit": "HIGH: Isolate affected machines. Do NOT run 'install_flash_player'. Restore from backup.",
            "ryuk": "CRITICAL: Full network isolation. Check for persistence. Engage third-party IR team.",
            "darkside": "CRITICAL: Isolate and preserve logs. Report to authorities. Do NOT negotiate publicly.",
            "blackcat": "CRITICAL: Immediate isolation. Preserve evidence. Engage law enforcement.",
            "petya": "CRITICAL: Do NOT reboot! Boot from external media to preserve evidence. Isolate.",
            "generic-ransomware": "ISOLATE the file. Submit to threat intelligence platform. Do NOT pay ransom.",
        }

        # Check variant first, then family
        action = actions.get(variant)
        if not action and family != "none":
            action = actions.get(family)
        if not action:
            action = f"ISOLATE and investigate. Severity: {severity}. Restore from clean backup."

        return action

    def get_supported_families(self) -> List[Dict[str, Any]]:
        """Trả về danh sách tất cả ransomware families được hỗ trợ."""
        return [
            {"family": "locky", "variants": ["classic", "odin", "thor", "zepto", "osiris", "ermaid"]},
            {"family": "wannacry", "variants": ["wannacry"]},
            {"family": "conti", "variants": ["conti"]},
            {"family": "revil", "variants": ["sodinokibi"]},
            {"family": "badrabbit", "variants": ["badrabbit"]},
            {"family": "ryuk", "variants": ["ryuk"]},
            {"family": "darkside", "variants": ["darkside"]},
            {"family": "blackcat", "variants": ["alphv"]},
            {"family": "petya", "variants": ["notpetya"]},
            {"family": "generic", "variants": ["generic-ransomware"]},
        ]
