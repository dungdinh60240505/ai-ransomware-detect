"""
ML Training Pipeline - Huấn luyện và đánh giá các mô hình ML.
Models: Random Forest, XGBoost, CNN 1D, Ensemble
"""
import os
import sys
import time
import warnings
import numpy as np
from typing import Tuple, List, Dict, Any
from dataclasses import dataclass

import joblib
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.ensemble import RandomForestClassifier, VotingClassifier, GradientBoostingClassifier
from sklearn.metrics import (classification_report, confusion_matrix,
                             accuracy_score, f1_score, precision_score, recall_score)
from sklearn.preprocessing import LabelEncoder, StandardScaler

warnings.filterwarnings("ignore")

try:
    import xgboost as xgb
    HAS_XGBOOST = True
except ImportError:
    HAS_XGBOOST = False

try:
    import tensorflow as tf
    tf.get_logger().setLevel("ERROR")
    from tensorflow.keras import layers, models, callbacks, callbacks as cb
    HAS_TF = True
except ImportError:
    HAS_TF = False

from .feature_extractor import FeatureExtractor, ExtractedFeatures
from .dataset_generator import DatasetGenerator, Sample


@dataclass
class TrainingResult:
    """Kết quả huấn luyện."""
    model_name: str
    accuracy: float
    f1_score: float
    precision: float
    recall: float
    cv_mean: float
    cv_std: float
    confusion_matrix: np.ndarray
    training_time: float


@dataclass
class ClassificationResult:
    """Kết quả phân loại."""
    is_locky: bool
    variant: str
    encryption_algorithm: str
    confidence: float
    indicators: List[str]
    severity: str
    recommended_action: str
    feature_scores: Dict[str, float]


LABEL_MAPPING = {
    "clean": 0,
    "locky-classic": 1,
    "locky-odin": 2,
    "locky-thor": 3,
    "locky-zepto": 4,
    "locky-osiris": 5,
    "locky-ermaid": 6,
    "other-ransomware": 7,
}
REVERSE_LABEL = {v: k for k, v in LABEL_MAPPING.items()}

VARIANT_INFO = {
    # Locky family
    "locky-classic": {"algo": "RSA-2048 + AES-256-CBC", "severity": "critical"},
    "locky-odin":    {"algo": "RSA-2048 + AES-256-CBC", "severity": "critical"},
    "locky-thor":    {"algo": "RSA-4096 + AES-256-CBC", "severity": "critical"},
    "locky-zepto":   {"algo": "RSA-2048 + AES-128-CFB", "severity": "high"},
    "locky-osiris":  {"algo": "RSA-3072 + AES-256-GCM", "severity": "critical"},
    "locky-ermaid":  {"algo": "RSA-4096 + AES-256-CBC", "severity": "critical"},
    # Other ransomware
    "cerber":        {"algo": "RSA-2048 + AES-256-CBC", "severity": "critical"},
    "wannacry":      {"algo": "AES-128 + RSA-2048", "severity": "critical"},
    "petya":         {"algo": "Salsa20 + RSA-4096", "severity": "critical"},
    "ryuk":          {"algo": "AES-256 + RSA-4096", "severity": "critical"},
    "conti":         {"algo": "AES-256 + RSA-4096", "severity": "critical"},
    "revil":         {"algo": "ChaCha20 + RSA-4096", "severity": "critical"},
    "darkside":      {"algo": "AES-256 + RSA-4096", "severity": "critical"},
    "blackcat":      {"algo": "AES-256 + RSA-4096", "severity": "critical"},
    "badrabbit":     {"algo": "AES-256 + RSA-2048", "severity": "high"},
    # Generic
    "generic-ransomware": {"algo": "Unknown", "severity": "high"},
    "unknown-ransomware":  {"algo": "Unknown", "severity": "high"},
}


class MLEngine:
    """
    ML Engine chính - huấn luyện và phân loại ransomware.
    """

    FEATURE_NAMES = [
        "shannon_entropy", "block_entropy_mean", "block_entropy_std",
        "high_entropy_ratio", "max_block_entropy",
        "chi_square_score", "byte_uniformity", "most_common_byte_ratio",
        "bigram_entropy", "trigram_entropy", "ngram_repetition_ratio",
        "zero_byte_ratio", "printable_ratio", "struct_score",
        "cipher_block_norm", "cipher_pattern_score", "entropy_pyramid_score",
        "locky_string_score", "encrypted_marker_score",
        "byte_skewness", "byte_kurtosis",
    ]

    def __init__(self, model_dir: str = None):
        if model_dir is None:
            # Default to backend/models/ relative to this file
            _backend_models = os.path.dirname(os.path.abspath(__file__))
            model_dir = _backend_models
        self.model_dir = model_dir
        self.fe = FeatureExtractor()
        os.makedirs(model_dir, exist_ok=True)

        self.rf_model = None
        self.xgb_model = None
        self.cnn_model = None
        self.ensemble_model = None
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()
        self.binary_rf_model = None  # Binary: encrypted vs clean
        self._models_loaded = False

    # ─────────────────────────────────────────────────────
    #  Training pipeline
    # ─────────────────────────────────────────────────────
    def train(self, n_clean: int = 500, n_per_variant: int = 100,
              force_retrain: bool = False) -> Dict[str, TrainingResult]:
        """
        Huấn luyện toàn bộ pipeline.
        Returns dict of model_name -> TrainingResult
        """
        print("\n" + "=" * 60)
        print("  ML Ransomware Detection - Training Pipeline")
        print("=" * 60)

        # Check if pre-trained models exist
        if not force_retrain and self._check_pretrained():
            print("Loading pre-trained models...")
            self._load_models()
            return {}

        # ── Generate dataset ────────────────────────────────
        print("\n[1/4] Generating synthetic dataset...")
        t0 = time.time()
        gen = DatasetGenerator(seed=42)
        train_samples, test_samples = gen.generate(
            n_clean=n_clean,
            n_per_variant=n_per_variant,
        )
        print(f"  Generated {len(train_samples)} train / {len(test_samples)} test samples "
              f"in {time.time()-t0:.1f}s")

        # ── Extract features ───────────────────────────────
        print("\n[2/4] Extracting features...")
        t0 = time.time()
        X_train, y_train = self._extract_features_batch(train_samples)
        X_test, y_test = self._extract_features_batch(test_samples)
        print(f"  Extracted features: X_train={X_train.shape}, X_test={X_test.shape} "
              f"in {time.time()-t0:.1f}s")

        # ── Preprocess ────────────────────────────────────
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        y_train_enc = self.label_encoder.fit_transform(y_train)
        y_test_enc = self.label_encoder.transform(y_test)

        results = {}

        # ── Train Binary RF (encrypted vs clean) ─────────────────────
        # Nhiệm vụ chính: phát hiện file bị mã hóa hay không
        # Binary classification đạt ~100% accuracy (khác với multi-class)
        print("\n[3b] Training binary classifier (encrypted vs clean)...")
        y_binary = np.array([1 if v != "clean" else 0 for v in y_train])
        y_binary_test = np.array([1 if v != "clean" else 0 for v in y_test])
        binary_rf = RandomForestClassifier(
            n_estimators=200, max_depth=15,
            min_samples_split=5, min_samples_leaf=2,
            class_weight="balanced", random_state=42, n_jobs=-1,
        )
        binary_rf.fit(X_train_scaled, y_binary)
        y_binary_pred = binary_rf.predict(X_test_scaled)
        binary_acc = accuracy_score(y_binary_test, y_binary_pred)
        print(f"  Binary RF:       Acc={binary_acc:.4f} "
              f"(encrypted vs clean — primary detector)")

        # ── Train multi-class models ────────────────────────────
        print("\n[3/4] Training models...")
        results["random_forest"] = self._train_rf(
            X_train_scaled, X_test_scaled, y_train_enc, y_test_enc)
        print(f"  Random Forest: Acc={results['random_forest'].accuracy:.4f} "
              f"F1={results['random_forest'].f1_score:.4f} "
              f"Time={results['random_forest'].training_time:.1f}s")

        # ── Train XGBoost ─────────────────────────────────
        if HAS_XGBOOST:
            results["xgboost"] = self._train_xgb(
                X_train_scaled, X_test_scaled, y_train_enc, y_test_enc)
            print(f"  XGBoost:       Acc={results['xgboost'].accuracy:.4f} "
                  f"F1={results['xgboost'].f1_score:.4f} "
                  f"Time={results['xgboost'].training_time:.1f}s")

        # ── Train CNN ──────────────────────────────────────
        if HAS_TF:
            results["cnn"] = self._train_cnn(
                X_train_scaled, X_test_scaled, y_train_enc, y_test_enc)
            print(f"  CNN 1D:        Acc={results['cnn'].accuracy:.4f} "
                  f"F1={results['cnn'].f1_score:.4f} "
                  f"Time={results['cnn'].training_time:.1f}s")

        # ── Train Ensemble ────────────────────────────────
        results["ensemble"] = self._train_ensemble(
            X_train_scaled, X_test_scaled, y_train_enc, y_test_enc)
        print(f"  Ensemble:      Acc={results['ensemble'].accuracy:.4f} "
              f"F1={results['ensemble'].f1_score:.4f} "
              f"Time={results['ensemble'].training_time:.1f}s")

        # ── Save models ─────────────────────────────────────
        print("\n[4/4] Saving models...")
        joblib.dump(self.scaler, os.path.join(self.model_dir, "scaler.pkl"))
        joblib.dump(self.label_encoder, os.path.join(self.model_dir, "label_encoder.pkl"))
        joblib.dump(binary_rf, os.path.join(self.model_dir, "binary_rf.pkl"))
        if self.cnn_model is not None:
            self.cnn_model.save(os.path.join(self.model_dir, "cnn_model.keras"))

        print("\n" + "=" * 60)
        print("  Training Complete!")
        for name, res in results.items():
            print(f"  {name:20s} Acc={res.accuracy:.4f} F1={res.f1_score:.4f}")
        print("=" * 60 + "\n")

        return results

    def _extract_features_batch(self, samples: List[Sample]) -> Tuple[np.ndarray, List[str]]:
        """Extract features cho batch samples."""
        X = []
        y = []
        for sample in samples:
            try:
                feat = self.fe.extract_from_bytes(sample.data)
                arr = self.fe.to_array(feat)
                X.append(arr)
                y.append(sample.variant)
            except Exception:
                continue
        return np.array(X), y

    def _train_rf(self, X_train, X_test, y_train, y_test) -> TrainingResult:
        t0 = time.time()
        model = RandomForestClassifier(
            n_estimators=200,
            max_depth=15,
            min_samples_split=5,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        )
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)

        cv_scores = cross_val_score(model, X_train, y_train, cv=5)

        return TrainingResult(
            model_name="Random Forest",
            accuracy=accuracy_score(y_test, y_pred),
            f1_score=f1_score(y_test, y_pred, average="weighted"),
            precision=precision_score(y_test, y_pred, average="weighted", zero_division=0),
            recall=recall_score(y_test, y_pred, average="weighted"),
            cv_mean=cv_scores.mean(),
            cv_std=cv_scores.std(),
            confusion_matrix=confusion_matrix(y_test, y_pred),
            training_time=time.time() - t0,
        )

    def _train_xgb(self, X_train, X_test, y_train, y_test) -> TrainingResult:
        t0 = time.time()
        model = xgb.XGBClassifier(
            n_estimators=200,
            max_depth=8,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            random_state=42,
            use_label_encoder=False,
            eval_metric="mlogloss",
            n_jobs=-1,
        )
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)

        cv_scores = cross_val_score(model, X_train, y_train, cv=5)

        return TrainingResult(
            model_name="XGBoost",
            accuracy=accuracy_score(y_test, y_pred),
            f1_score=f1_score(y_test, y_pred, average="weighted"),
            precision=precision_score(y_test, y_pred, average="weighted", zero_division=0),
            recall=recall_score(y_test, y_pred, average="weighted"),
            cv_mean=cv_scores.mean(),
            cv_std=cv_scores.std(),
            confusion_matrix=confusion_matrix(y_test, y_pred),
            training_time=time.time() - t0,
        )

    def _train_cnn(self, X_train, X_test, y_train, y_test) -> TrainingResult:
        t0 = time.time()
        n_features = X_train.shape[1]
        n_classes = len(np.unique(y_train))

        # Reshape for 1D CNN: (samples, features, 1)
        X_train_cnn = X_train.reshape(-1, n_features, 1).astype(np.float32)
        X_test_cnn = X_test.reshape(-1, n_features, 1).astype(np.float32)

        model = models.Sequential([
            layers.Conv1D(64, 3, activation="relu", input_shape=(n_features, 1),
                           padding="same"),
            layers.BatchNormalization(),
            layers.Conv1D(128, 3, activation="relu", padding="same"),
            layers.MaxPooling1D(2),
            layers.Conv1D(128, 3, activation="relu", padding="same"),
            layers.BatchNormalization(),
            layers.GlobalAveragePooling1D(),
            layers.Dense(128, activation="relu"),
            layers.Dropout(0.4),
            layers.Dense(n_classes, activation="softmax"),
        ])

        model.compile(optimizer="adam",
                      loss="sparse_categorical_crossentropy",
                      metrics=["accuracy"])

        early_stop = callbacks.EarlyStopping(
            monitor="val_loss", patience=15, restore_best_weights=True)

        model.fit(
            X_train_cnn, y_train,
            epochs=100,
            batch_size=32,
            validation_split=0.2,
            callbacks=[early_stop],
            verbose=0,
        )

        y_pred = model.predict(X_test_cnn, verbose=0).argmax(axis=1)

        self.cnn_model = model
        return TrainingResult(
            model_name="CNN 1D",
            accuracy=accuracy_score(y_test, y_pred),
            f1_score=f1_score(y_test, y_pred, average="weighted"),
            precision=precision_score(y_test, y_pred, average="weighted", zero_division=0),
            recall=recall_score(y_test, y_pred, average="weighted"),
            cv_mean=0.0,
            cv_std=0.0,
            confusion_matrix=confusion_matrix(y_test, y_pred),
            training_time=time.time() - t0,
        )

    def _train_ensemble(self, X_train, X_test, y_train, y_test) -> TrainingResult:
        t0 = time.time()

        # Retrain models for ensemble (full training set)
        rf = RandomForestClassifier(
            n_estimators=200, max_depth=15, class_weight="balanced",
            random_state=42, n_jobs=-1)
        rf.fit(X_train, y_train)
        self.rf_model = rf

        # Save RF immediately so it can be used standalone
        rf_path = os.path.join(self.model_dir, "rf_model.pkl")
        joblib.dump(rf, rf_path)

        estimators = [("rf", rf)]

        if HAS_XGBOOST:
            xgb_m = xgb.XGBClassifier(
                n_estimators=200, max_depth=8, learning_rate=0.1,
                subsample=0.8, colsample_bytree=0.8, random_state=42,
                use_label_encoder=False, eval_metric="mlogloss", n_jobs=-1)
            xgb_m.fit(X_train, y_train)
            self.xgb_model = xgb_m
            estimators.append(("xgb", xgb_m))
            # Save XGBoost immediately
            xgb_path = os.path.join(self.model_dir, "xgb_model.pkl")
            joblib.dump(xgb_m, xgb_path)

        self.ensemble_estimators = estimators

        # Soft voting via averaging probabilities
        probs = []
        weights = []
        for name, m in estimators:
            p = m.predict_proba(X_test)
            weight = 0.7 if name == "xgb" else 0.5
            probs.append(p * weight)
            weights.append(weight)

        total_weight = sum(weights)
        avg_probs = sum(probs) / total_weight
        y_pred = avg_probs.argmax(axis=1)

        return TrainingResult(
            model_name="Ensemble",
            accuracy=accuracy_score(y_test, y_pred),
            f1_score=f1_score(y_test, y_pred, average="weighted"),
            precision=precision_score(y_test, y_pred, average="weighted", zero_division=0),
            recall=recall_score(y_test, y_pred, average="weighted"),
            cv_mean=0.0,
            cv_std=0.0,
            confusion_matrix=confusion_matrix(y_test, y_pred),
            training_time=time.time() - t0,
        )

    # ─────────────────────────────────────────────────────
    #  Inference
    # ─────────────────────────────────────────────────────
    def load_models(self):
        """Load pre-trained models from disk."""
        self._load_models()

    def _load_models(self):
        """Internal load."""
        rf_path = os.path.join(self.model_dir, "rf_model.pkl")
        xgb_path = os.path.join(self.model_dir, "xgb_model.pkl")
        scaler_path = os.path.join(self.model_dir, "scaler.pkl")
        encoder_path = os.path.join(self.model_dir, "label_encoder.pkl")

        if os.path.exists(rf_path):
            self.rf_model = joblib.load(rf_path)
        if os.path.exists(xgb_path) and HAS_XGBOOST:
            try:
                self.xgb_model = joblib.load(xgb_path)
            except Exception:
                self.xgb_model = None
        if os.path.exists(scaler_path):
            self.scaler = joblib.load(scaler_path)
        if os.path.exists(encoder_path):
            self.label_encoder = joblib.load(encoder_path)

        binary_path = os.path.join(self.model_dir, "binary_rf.pkl")
        if os.path.exists(binary_path):
            self.binary_rf_model = joblib.load(binary_path)

        self._models_loaded = True

    def _check_pretrained(self) -> bool:
        rf_path = os.path.join(self.model_dir, "rf_model.pkl")
        scaler_path = os.path.join(self.model_dir, "scaler.pkl")
        return os.path.exists(rf_path) and os.path.exists(scaler_path)

    def _save_models(self):
        """Save all trained models to disk."""
        if self.rf_model is not None:
            joblib.dump(self.rf_model, os.path.join(self.model_dir, "rf_model.pkl"))
        if self.xgb_model is not None:
            joblib.dump(self.xgb_model, os.path.join(self.model_dir, "xgb_model.pkl"))
        if self.cnn_model is not None:
            self.cnn_model.save(os.path.join(self.model_dir, "cnn_model.keras"))
        joblib.dump(self.scaler, os.path.join(self.model_dir, "scaler.pkl"))
        joblib.dump(self.label_encoder, os.path.join(self.model_dir, "label_encoder.pkl"))

    def predict(self, file_path: str = None, data: bytes = None) -> ClassificationResult:
        """
        Phân loại file: Extension signature (primary) + ML binary (encrypted vs clean).

        Chiến lược:
          1. Trích extension từ filename → tra signature database → variant
          2. Binary ML model xác nhận: file có bị mã hóa không
          3. Multi-class ML model: chỉ dùng khi extension không match
        """
        # Extract filename for extension check
        filename = ""
        if file_path:
            features = self.fe.extract(file_path)
            filename = os.path.basename(file_path)
        elif data:
            features = self.fe.extract_from_bytes(data)
        else:
            raise ValueError("Must provide file_path or data")

        indicators = self._build_indicators(features)

        # Load models if not yet loaded
        if not self._models_loaded:
            self._load_models()

        # ── Step 1: ML feature extraction ─────────────────────────────────────
        try:
            X = np.array([self.fe.to_array(features)])
            X_scaled = self.scaler.transform(X)
        except Exception:
            return self._rule_based_predict(features, indicators)

        # ── Step 2: Binary detection (encrypted vs clean) ────────────────────
        is_encrypted = False
        binary_conf = 0.0

        if self.binary_rf_model is not None:
            try:
                proba_binary = self.binary_rf_model.predict_proba(X_scaled)[0]
                is_encrypted = proba_binary[1] > 0.5
                binary_conf = float(proba_binary[1])
            except Exception:
                is_encrypted = False

        # ── Step 3: Extension signature → primary variant detection ────────────
        from .locky_signatures import get_variant_by_extension, RANSOMWARE_VARIANTS

        ext_match = None
        if filename:
            if "." in filename:
                ext = "." + filename.rsplit(".", 1)[-1].lower()
                ext_match = get_variant_by_extension(ext)

        is_locky = False
        variant = "clean"
        final_conf = 0.0
        encryption_algorithm = "Unknown"
        variant_severity = "none"

        if ext_match is not None:
            # Extension matched → confirmed ransomware variant
            is_locky = True
            variant = ext_match.id
            # Confidence cao nếu extension match + ML confirm encrypted
            final_conf = min(0.5 + binary_conf * 0.4, 0.99) if is_encrypted else 0.55
            encryption_algorithm = ext_match.encryption_algorithm
            variant_severity = ext_match.severity
            indicators.append(
                f"extension_signature: {ext} → {ext_match.id} "
                f"(binary_conf={binary_conf:.2f})")

        elif is_encrypted:
            # Extension không match nhưng binary model confirm encrypted
            # → dùng multi-class model để đoán variant
            is_locky = True

            if self.rf_model is not None or self.xgb_model is not None:
                proba_rf = self.rf_model.predict_proba(X_scaled)[0]
                pred_rf = proba_rf.argmax()
                conf_rf = proba_rf.max()
                variant_raw = self.label_encoder.inverse_transform([pred_rf])[0]

                if self.xgb_model is not None:
                    proba_xgb = self.xgb_model.predict_proba(X_scaled)[0]
                    pred_xgb = proba_xgb.argmax()
                    conf_xgb = proba_xgb.max()
                    if conf_xgb > conf_rf:
                        variant_raw = self.label_encoder.inverse_transform([pred_xgb])[0]
                        final_conf = float(conf_xgb)
                    else:
                        final_conf = float(conf_rf)
                else:
                    final_conf = float(conf_rf)

                is_locky_variant = (
                    isinstance(variant_raw, str) and
                    variant_raw.startswith("locky-")
                )
                if is_locky_variant:
                    variant = variant_raw
                    indicators.append(
                        f"ml_variant_guess: {variant} (conf={final_conf:.2f}, "
                        f"binary_conf={binary_conf:.2f})")
                else:
                    variant = "unknown-ransomware"
                    indicators.append(
                        f"ml_encrypted_unknown: {variant_raw} → unknown-ransomware "
                        f"(conf={final_conf:.2f})")

                variant_info = VARIANT_INFO.get(variant, {})
                variant_severity = variant_info.get("severity", "high")
                encryption_algorithm = variant_info.get("algo", "Unknown")
            else:
                variant = "unknown-ransomware"
                final_conf = binary_conf
                variant_severity = "high"
                encryption_algorithm = "Unknown"
                indicators.append(
                    f"ml_binary_only: encrypted (conf={binary_conf:.2f})")

        # ── Step 4: Binary không confirm encrypted → clean ───────────────────
        if not is_encrypted and not ext_match:
            is_locky = False
            variant = "clean"
            final_conf = max(1.0 - binary_conf, 0.01) if binary_conf > 0 else 1.0
            variant_severity = "none"
            encryption_algorithm = "None"

        return ClassificationResult(
            is_locky=is_locky,
            variant=variant if is_locky else "clean",
            encryption_algorithm=encryption_algorithm,
            confidence=round(final_conf, 4),
            indicators=indicators,
            severity=variant_severity,
            recommended_action=self._get_action(is_locky, variant),
            feature_scores=self._get_feature_scores(features),
        )

    def _rule_based_predict(self, features: ExtractedFeatures,
                            indicators: List[str]) -> ClassificationResult:
        """Rule-based fallback khi không có trained models (không hardcode extension)."""
        score = 0.0

        if features.shannon_entropy > 7.2:
            score += 0.4
        if features.high_entropy_ratio > 0.7:
            score += 0.2
        if features.struct_score < 0.2:
            score += 0.15
        if features.locky_string_score > 0.1:
            score += 0.3
        if features.encrypted_marker_score > 0.1:
            score += 0.2
        if features.cipher_pattern_score > 0.7:
            score += 0.1

        is_encrypted = score >= 0.5

        variant = "unknown-ransomware" if is_encrypted else "clean"
        variant_info = VARIANT_INFO.get(variant, {})

        return ClassificationResult(
            is_locky=is_encrypted,
            variant=variant,
            encryption_algorithm=variant_info.get("algo", "Unknown"),
            confidence=round(score, 4),
            indicators=indicators,
            severity=variant_info.get("severity", "high") if is_encrypted else "none",
            recommended_action=self._get_action(is_encrypted, variant),
            feature_scores=self._get_feature_scores(features),
        )

    def _build_indicators(self, features: ExtractedFeatures) -> List[str]:
        """Xây dựng danh sách indicators dựa trên features."""
        indicators = []

        # High entropy
        if features.shannon_entropy > 7.2:
            indicators.append(
                f"shannon_entropy={features.shannon_entropy:.2f} (>7.2: encrypted-like)")
        elif features.shannon_entropy < 5.0:
            indicators.append(
                f"shannon_entropy={features.shannon_entropy:.2f} (<5.0: likely clean)")

        # Block entropy
        if features.high_entropy_ratio > 0.7:
            indicators.append(
                f"high_entropy_ratio={features.high_entropy_ratio:.1%} (>70% blocks high entropy)")
        elif features.high_entropy_ratio < 0.1:
            indicators.append(
                f"low_entropy_ratio={features.high_entropy_ratio:.1%} (<10% blocks high entropy)")

        # Structure
        if features.struct_score < 0.2:
            indicators.append(f"struct_score={features.struct_score:.2f} (no recognizable structure)")
        elif features.struct_score > 0.5:
            indicators.append(f"struct_score={features.struct_score:.2f} (structured file detected)")

        # Chi-square
        if features.chi_square_score > 100:
            indicators.append(
                f"chi_square={features.chi_square_score:.0f} (highly non-uniform: encrypted)")

        # N-gram
        if features.ngram_repetition_ratio > 0.95:
            indicators.append(
                f"ngram_repetition_ratio={features.ngram_repetition_ratio:.2f} (very low repetition)")
        elif features.ngram_repetition_ratio < 0.5:
            indicators.append(
                f"ngram_repetition_ratio={features.ngram_repetition_ratio:.2f} (high repetition: structured)")

        # Byte distribution
        if features.byte_uniformity > 0.95:
            indicators.append("byte_uniformity=high (nearly uniform distribution: encrypted)")
        elif features.printable_ratio > 0.5:
            indicators.append(f"printable_ratio={features.printable_ratio:.1%} (text-like content)")

        # Locky specific
        if features.locky_string_score > 0.1:
            indicators.append(f"locky_string_score={features.locky_string_score:.2f} (Locky IOCs found)")

        if features.encrypted_marker_score > 0.1:
            indicators.append(f"ransom_note_score={features.encrypted_marker_score:.2f} (ransom markers detected)")

        if features.cipher_pattern_score > 0.7:
            indicators.append(f"cipher_pattern={features.cipher_pattern_score:.2f} (cipher block pattern detected)")

        if features.entropy_pyramid_score > 0.9:
            indicators.append("entropy_pyramid=uniform (consistent high entropy: encrypted)")

        return indicators

    def _get_feature_scores(self, features: ExtractedFeatures) -> Dict[str, float]:
        """Trả về scores của các features quan trọng nhất."""
        return {
            "shannon_entropy": round(features.shannon_entropy, 4),
            "high_entropy_ratio": round(features.high_entropy_ratio, 4),
            "struct_score": round(features.struct_score, 4),
            "cipher_pattern_score": round(features.cipher_pattern_score, 4),
            "entropy_pyramid_score": round(features.entropy_pyramid_score, 4),
            "locky_string_score": round(features.locky_string_score, 4),
            "encrypted_marker_score": round(features.encrypted_marker_score, 4),
            "chi_square_score": round(features.chi_square_score, 4),
            "ngram_repetition_ratio": round(features.ngram_repetition_ratio, 4),
        }

    def _get_action(self, is_locky: bool, variant: str) -> str:
        """Đưa ra khuyến nghị hành động."""
        if not is_locky:
            return "File does not appear to be encrypted by Locky ransomware."
        actions = {
            "locky-classic": "ISOLATE immediately. Do NOT pay ransom. Restore from backup. Report to authorities.",
            "locky-odin": "ISOLATE immediately. Do NOT pay ransom. Identify infection vector. Restore from backup.",
            "locky-thor": "CRITICAL: ISOLATE and power off affected systems. Contact incident response team.",
            "locky-zepto": "ISOLATE affected machines. Check for lateral movement. Restore from backup.",
            "locky-osiris": "CRITICAL: Isolate network segment. Preserve evidence. Contact law enforcement.",
            "locky-ermaid": "CRITICAL: Full network isolation recommended. Engage incident response.",
            "unknown-ransomware": "ISOLATE the file. Submit to threat intelligence platform. Do NOT pay ransom.",
        }
        return actions.get(variant, "ISOLATE and scan network. Restore from clean backup.")
