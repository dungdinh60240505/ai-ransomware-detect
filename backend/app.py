"""
Flask Backend - API chính của hệ thống AI Ransomware Detection.
Endpoints:
  Auth:     POST /api/auth/register, /login, /logout, /me
  History:  GET/DELETE /api/history
  Analysis: POST /api/analyze
  ML:       GET /api/variants, /api/health, /api/stats
"""
import os
import time
import uuid
import hashlib
import threading
import logging
import json
from datetime import datetime, timedelta

from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
from flask_jwt_extended import JWTManager, jwt_required, get_jwt_identity, create_access_token
import werkzeug.exceptions

# Resolve frontend path relative to backend dir
_FRONTEND_INDEX = os.path.join(os.path.dirname(__file__), "..", "frontend", "index.html")

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("app.log", encoding="utf-8"),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────
#  App factory
# ──────────────────────────────────────────────────────────
def create_app():
    app = Flask(__name__)
    CORS(app)

    app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024   # 50MB
    app.config["UPLOAD_FOLDER"] = "uploads"
    app.config["ALLOWED_EXTENSIONS"] = {"*"}

    # Database
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///ransomware.db"
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    # JWT
    app.config["JWT_SECRET_KEY"] = os.environ.get(
        "JWT_SECRET_KEY",
        "ai-ransomware-locky-secret-key-2026-change-in-production",
    )
    app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=24)
    app.config["JWT_REFRESH_TOKEN_EXPIRES"] = timedelta(days=30)
    app.config["JWT_BLOCKLIST_ENABLED"] = True
    app.config["JWT_BLOCKLIST_TOKEN_CHECKS"] = {"access": "in-blocklist", "refresh": "in-blocklist"}

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    # Initialize extensions
    from models import db, User, Analysis
    db.init_app(app)

    # JWT manager
    jwt = JWTManager(app)

    # Token blocklist
    _blocklist = set()

    @jwt.token_in_blocklist_loader
    def check_if_token_revoked(jwt_header, jwt_payload):
        return jwt_payload["jti"] in _blocklist

    @jwt.revoked_token_loader
    def revoked_token_response(jwt_header, jwt_payload):
        return jsonify({"status": "error", "code": "TOKEN_REVOKED",
                        "message": "Token đã bị thu hồi."}), 401

    @jwt.expired_token_loader
    def expired_token_response(jwt_header, jwt_payload):
        return jsonify({"status": "error", "code": "TOKEN_EXPIRED",
                        "message": "Token đã hết hạn. Vui lòng đăng nhập lại."}), 401

    @jwt.invalid_token_loader
    def invalid_token_response(error):
        return jsonify({"status": "error", "code": "INVALID_TOKEN",
                        "message": "Bạn chưa đăng nhập (Không tìm thấy token trong request)."}), 401

    @jwt.unauthorized_loader
    def unauthorized_response(error):
        return jsonify({"status": "error", "code": "TOKEN_REQUIRED",
                        "message": "Vui lòng đăng nhập để sử dụng chức năng này."}), 401

    # Create tables
    with app.app_context():
        db.create_all()
        logger.info("Database tables created/verified")

    # Initialize ML engine
    from models import MLEngine, HybridEngine
    ml_engine = MLEngine(model_dir="models")
    hybrid_engine = HybridEngine(model_dir="models")

    def _load_ml():
        try:
            ml_engine.load_models()
            hybrid_engine.initialize()
            logger.info("ML models loaded successfully")
        except Exception as e:
            logger.warning(f"ML models not loaded (will use rule-based): {e}")

    threading.Thread(target=_load_ml, daemon=True).start()

    # ──────────────────────────────────────────────────────
    #  Frontend route
    # ──────────────────────────────────────────────────────
    @app.route("/")
    def serve_frontend():
        return send_file(_FRONTEND_INDEX)

    # ──────────────────────────────────────────────────────
    #  Helpers
    # ──────────────────────────────────────────────────────
    def make_safe_path(filename: str) -> str:
        safe = "".join(c for c in filename if c.isalnum() or c in "._- ")
        if not safe:
            safe = "uploaded_file"
        uid = uuid.uuid4().hex[:8]
        name, ext = os.path.splitext(safe)
        return f"{name}_{uid}{ext}"

    def compute_file_hash(filepath: str) -> dict:
        sha256_hash = hashlib.sha256()
        md5_hash = hashlib.md5()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256_hash.update(chunk)
                md5_hash.update(chunk)
        return {
            "sha256": sha256_hash.hexdigest(),
            "md5": md5_hash.hexdigest(),
        }

    def format_response(result, filename: str, file_path: str, user_id: int = None):
        hashes = compute_file_hash(file_path)
        feat_scores = result.feature_scores
        is_locky = bool(result.is_locky)
        confidence = float(result.confidence)

        status = "INFECTED" if is_locky else "CLEAN"
        status_color = "red" if is_locky else "green"

        response = {
            "status": "success",
            "timestamp": datetime.now().isoformat(),
            "file": {
                "name": filename,
                "size_bytes": int(os.path.getsize(file_path)),
                "size_formatted": _format_size(os.path.getsize(file_path)),
                "sha256": hashes["sha256"],
                "md5": hashes["md5"],
            },
            "analysis": {
                "is_locky": is_locky,
                "variant": str(result.variant),
                "confidence": confidence,
                "encryption_algorithm": str(result.encryption_algorithm),
                "severity": str(result.severity),
                "recommended_action": result.recommended_action,
            },
            "indicators": [str(i) for i in result.indicators],
            "feature_scores": {str(k): float(v) for k, v in feat_scores.items()},
            "status_display": {
                "label": status,
                "color": status_color,
            },
        }

        # Save to history if user is authenticated
        if user_id is not None:
            try:
                from models import Analysis
                record = Analysis(
                    user_id=user_id,
                    file_name=filename,
                    file_size=int(os.path.getsize(file_path)),
                    sha256=hashes["sha256"],
                    md5=hashes["md5"],
                    is_locky=is_locky,
                    variant=str(result.variant) if is_locky else None,
                    encryption_algorithm=str(result.encryption_algorithm),
                    severity=str(result.severity),
                    confidence=confidence,
                    recommended_action=result.recommended_action,
                    indicators=json.dumps([str(i) for i in result.indicators]),
                )
                db.session.add(record)
                db.session.commit()
                response["analysis"]["saved_to_history"] = True
                response["analysis"]["history_id"] = record.id
            except Exception as e:
                db.session.rollback()
                logger.warning(f"Failed to save analysis to history: {e}")

        return response

    def _format_size(size: int) -> str:
        for unit in ["B", "KB", "MB", "GB"]:
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"

    # ──────────────────────────────────────────────────────
    #  Error handlers
    # ──────────────────────────────────────────────────────
    @app.errorhandler(werkzeug.exceptions.RequestEntityTooLarge)
    def handle_file_too_large(e):
        return jsonify({
            "status": "error",
            "code": "FILE_TOO_LARGE",
            "message": "File vượt quá giới hạn 50MB",
            "details": {"max_size_mb": 50},
        }), 413

    @app.errorhandler(Exception)
    def handle_exception(e):
        logger.exception("Unhandled exception")
        return jsonify({
            "status": "error",
            "code": "INTERNAL_ERROR",
            "message": str(e),
        }), 500

    # ──────────────────────────────────────────────────────
    #  Routes
    # ──────────────────────────────────────────────────────

    # ── Auth routes ──────────────────────────────────────────
    from routes.auth import auth_bp
    app.register_blueprint(auth_bp)

    # ── History routes ────────────────────────────────────────
    from routes.history import history_bp
    app.register_blueprint(history_bp)

    @app.route("/api/health", methods=["GET"])
    def health():
        models_ok = ml_engine._models_loaded or ml_engine._check_pretrained()
        return jsonify({
            "status": "ok",
            "timestamp": datetime.now().isoformat(),
            "models_loaded": models_ok,
            "max_file_size_mb": 50,
            "version": "1.1.0",
        })

    @app.route("/api/variants", methods=["GET"])
    def list_variants():
        from models import get_all_variants, RANSOMWARE_VARIANTS
        variants = []
        for v in get_all_variants():
            variants.append({
                "id": v.id,
                "name": v.name,
                "extensions": v.extensions,
                "encryption_algorithm": v.encryption_algorithm,
                "severity": v.severity,
                "description": v.description,
            })
        return jsonify({
            "status": "success",
            "count": len(variants),
            "variants": variants,
        })

    @app.route("/api/analyze", methods=["POST"])
    @jwt_required(optional=True)
    def analyze():
        """
        Upload và phân tích file (ML-based).
        Auth: optional — if logged in, saves to history.
        """
        t0 = time.time()
        user_id = None
        try:
            user_id = int(get_jwt_identity())
        except Exception:
            pass

        if "file" not in request.files:
            return jsonify({
                "status": "error",
                "code": "NO_FILE",
                "message": "Không tìm thấy file trong request.",
            }), 400

        file = request.files["file"]
        if file.filename == "":
            return jsonify({
                "status": "error",
                "code": "EMPTY_FILENAME",
                "message": "Tên file trống.",
            }), 400

        filename = file.filename
        logger.info(f"Analyzing file: {filename} (user={user_id})")

        safe_name = make_safe_path(filename)
        file_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)

        try:
            file.save(file_path)
            file_size = os.path.getsize(file_path)

            if file_size == 0:
                os.remove(file_path)
                return jsonify({
                    "status": "error",
                    "code": "EMPTY_FILE",
                    "message": "File rỗng.",
                }), 400

            if file_size > 50 * 1024 * 1024:
                os.remove(file_path)
                return jsonify({
                    "status": "error",
                    "code": "FILE_TOO_LARGE",
                    "message": "File vượt quá 50MB.",
                }), 413

            result = ml_engine.predict(file_path=file_path)
            response = format_response(result, filename, file_path, user_id=user_id)
            response["_meta"] = {
                "processing_time_ms": round((time.time() - t0) * 1000, 2),
                "engine": "ml_ensemble" if ml_engine._models_loaded else "rule_based",
            }

            try:
                os.remove(file_path)
            except Exception:
                pass

            logger.info(f"Analysis complete: '{filename}' "
                       f"→ locky={result.is_locky}, variant={result.variant}, "
                       f"confidence={result.confidence:.2f}, time={time.time()-t0:.2f}s")

            return jsonify(response)

        except Exception as e:
            logger.exception(f"Error analyzing {filename}")
            if os.path.exists(file_path):
                try:
                    os.remove(file_path)
                except Exception:
                    pass
            return jsonify({
                "status": "error",
                "code": "ANALYSIS_FAILED",
                "message": str(e),
            }), 500

    @app.route("/api/analyze-hybrid", methods=["POST"])
    @jwt_required(optional=True)
    def analyze_hybrid():
        """Hybrid analysis (YARA + ML). Optional auth."""
        t0 = time.time()
        user_id = None
        try:
            user_id = int(get_jwt_identity())
        except Exception:
            pass

        if "file" not in request.files:
            return jsonify({
                "status": "error",
                "code": "NO_FILE",
                "message": "Không tìm thấy file trong request.",
            }), 400

        file = request.files["file"]
        if file.filename == "":
            return jsonify({
                "status": "error",
                "code": "EMPTY_FILENAME",
                "message": "Tên file trống.",
            }), 400

        filename = file.filename
        logger.info(f"Hybrid analyzing: {filename}")

        safe_name = make_safe_path(filename)
        file_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)

        try:
            file.save(file_path)
            file_size = os.path.getsize(file_path)

            if file_size == 0:
                os.remove(file_path)
                return jsonify({
                    "status": "error",
                    "code": "EMPTY_FILE",
                    "message": "File rỗng.",
                }), 400

            if file_size > 50 * 1024 * 1024:
                os.remove(file_path)
                return jsonify({
                    "status": "error",
                    "code": "FILE_TOO_LARGE",
                    "message": "File vượt quá 50MB.",
                }), 413

            result = hybrid_engine.detect(file_path=file_path)

            try:
                os.remove(file_path)
            except Exception:
                pass

            response = {
                "status": "success",
                "timestamp": datetime.now().isoformat(),
                "file": {
                    "name": filename,
                    "size_bytes": file_size,
                    "size_formatted": _format_size(file_size),
                },
                "analysis": {
                    "is_malicious": result.is_malicious,
                    "is_locky": result.yara_family == "locky",
                    "ransomware_family": result.ransomware_family,
                    "variant": result.variant,
                    "severity": result.severity,
                    "confidence": result.confidence,
                    "recommended_action": result.recommended_action,
                },
                "indicators": result.indicators,
                "yara": {
                    "matched": result.yara_match,
                    "family": result.yara_family,
                    "variant": result.yara_variant,
                    "severity": result.yara_severity,
                    "confidence": result.yara_confidence,
                },
                "ml": {
                    "is_locky": result.ml_is_locky,
                    "variant": result.ml_variant,
                    "confidence": result.ml_confidence,
                    "severity": result.ml_severity,
                },
                "_meta": {
                    "processing_time_ms": round((time.time() - t0) * 1000, 2),
                    "engine": result.engine,
                    "yara_available": result.yara_available,
                },
            }

            # Save to history
            if user_id is not None:
                try:
                    from models import Analysis
                    record = Analysis(
                        user_id=user_id,
                        file_name=filename,
                        file_size=file_size,
                        is_locky=result.is_malicious,
                        variant=result.variant,
                        severity=result.severity,
                        confidence=result.confidence,
                        recommended_action=result.recommended_action,
                        indicators=json.dumps(result.indicators),
                    )
                    db.session.add(record)
                    db.session.commit()
                    response["analysis"]["saved_to_history"] = True
                except Exception as e:
                    db.session.rollback()
                    logger.warning(f"Failed to save hybrid analysis to history: {e}")

            return jsonify(response)

        except Exception as e:
            logger.exception(f"Hybrid analysis error for {filename}")
            if os.path.exists(file_path):
                try:
                    os.remove(file_path)
                except Exception:
                    pass
            return jsonify({
                "status": "error",
                "code": "ANALYSIS_FAILED",
                "message": str(e),
            }), 500

    @app.route("/api/stats", methods=["GET"])
    def stats():
        from models import get_all_variants
        variants = get_all_variants()

        model_files = []
        for fname in os.listdir("models"):
            fpath = os.path.join("models", fname)
            if os.path.isfile(fpath):
                model_files.append({
                    "file": fname,
                    "size_bytes": os.path.getsize(fpath),
                    "modified": datetime.fromtimestamp(
                        os.path.getmtime(fpath)).isoformat(),
                })

        return jsonify({
            "status": "success",
            "variants_supported": len(variants),
            "max_file_size_mb": 50,
            "models": model_files,
            "models_loaded": ml_engine._models_loaded,
        })

    return app


# ──────────────────────────────────────────────────────────
#  Run
# ──────────────────────────────────────────────────────────
if __name__ == "__main__":
    application = create_app()
    print("\n" + "=" * 55)
    print("  AI Ransomware Locky Detection System")
    print("  Flask Backend - Starting on http://0.0.0.0:5000")
    print("=" * 55)
    application.run(host="0.0.0.0", port=5000, debug=True, threaded=True)
