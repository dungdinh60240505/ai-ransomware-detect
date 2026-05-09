"""
Auth routes: register, login, logout, profile.
JWT-based authentication via Flask-JWT-Extended.
"""
import re
from flask import Blueprint, request, jsonify
from flask_jwt_extended import (
    create_access_token, create_refresh_token,
    jwt_required, get_jwt_identity, get_jwt,
)
from models import db, User

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")

# Token blocklist (in-memory for simplicity; use Redis in production)
_blocklist = set()


def is_token_revoked(jwt_header):
    jti = jwt_header.get("jti")
    return jti in _blocklist


def init_jwt(jwt):
    """Register token revocation callback."""
    @jwt.token_in_blocklist_loader
    def check_if_token_revoked(jwt_header, jwt_payload):
        return is_token_revoked(jwt_header)


def _validate_email(email: str) -> bool:
    pattern = r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$"
    return bool(re.match(pattern, email))


def _validate_username(username: str) -> tuple[bool, str]:
    if len(username) < 3:
        return False, "Username phải có ít nhất 3 ký tự."
    if len(username) > 80:
        return False, "Username không được quá 80 ký tự."
    if not re.match(r"^[a-zA-Z0-9_\-]+$", username):
        return False, "Username chỉ được chứa chữ cái, số, dấu gạch dưới và gạch ngang."
    return True, ""


def _validate_password(password: str) -> tuple[bool, str]:
    if len(password) < 6:
        return False, "Mật khẩu phải có ít nhất 6 ký tự."
    if len(password) > 128:
        return False, "Mật khẩu không được quá 128 ký tự."
    return True, ""


@auth_bp.route("/register", methods=["POST"])
def register():
    """
    Đăng ký tài khoản mới.

    Body: { username, email, password }
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"status": "error", "code": "INVALID_JSON",
                        "message": "Dữ liệu JSON không hợp lệ."}), 400

    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    # Validate username
    valid, msg = _validate_username(username)
    if not valid:
        return jsonify({"status": "error", "code": "INVALID_USERNAME", "message": msg}), 400

    # Validate email
    if not _validate_email(email):
        return jsonify({"status": "error", "code": "INVALID_EMAIL",
                        "message": "Email không hợp lệ."}), 400

    # Validate password
    valid, msg = _validate_password(password)
    if not valid:
        return jsonify({"status": "error", "code": "INVALID_PASSWORD", "message": msg}), 400

    # Check uniqueness
    if User.query.filter_by(username=username).first():
        return jsonify({"status": "error", "code": "USERNAME_EXISTS",
                        "message": f"Tài khoản '{username}' đã tồn tại."}), 409

    if User.query.filter_by(email=email).first():
        return jsonify({"status": "error", "code": "EMAIL_EXISTS",
                        "message": f"Email '{email}' đã được sử dụng."}), 409

    # Create user
    user = User(username=username, email=email)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()

    # Generate tokens
    access_token = create_access_token(identity=str(user.id))
    refresh_token = create_refresh_token(identity=str(user.id))

    return jsonify({
        "status": "success",
        "message": f"Đăng ký thành công! Chào mừng {username}!",
        "user": user.to_dict(),
        "access_token": access_token,
        "refresh_token": refresh_token,
    }), 201


@auth_bp.route("/login", methods=["POST"])
def login():
    """
    Đăng nhập.

    Body: { username_or_email, password }
    Returns: JWT tokens + user info
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"status": "error", "code": "INVALID_JSON",
                        "message": "Dữ liệu JSON không hợp lệ."}), 400

    identifier = (data.get("username_or_email") or "").strip()
    password = data.get("password") or ""

    if not identifier or not password:
        return jsonify({"status": "error", "code": "MISSING_CREDENTIALS",
                        "message": "Vui lòng nhập username/email và password."}), 400

    # Find user by username or email
    user = User.query.filter(
        (User.username == identifier) | (User.email == identifier.lower())
    ).first()

    if not user or not user.check_password(password):
        return jsonify({"status": "error", "code": "INVALID_CREDENTIALS",
                        "message": "Username/email hoặc mật khẩu không đúng."}), 401

    if not user.is_active:
        return jsonify({"status": "error", "code": "ACCOUNT_DISABLED",
                        "message": "Tài khoản đã bị vô hiệu hóa."}), 403

    access_token = create_access_token(identity=str(user.id))
    refresh_token = create_refresh_token(identity=str(user.id))

    return jsonify({
        "status": "success",
        "message": f"Đăng nhập thành công! Xin chào {user.username}!",
        "user": user.to_dict(),
        "access_token": access_token,
        "refresh_token": refresh_token,
    })


@auth_bp.route("/refresh", methods=["POST"])
@jwt_required(refresh=True)
def refresh():
    """Refresh access token."""
    identity = get_jwt_identity()
    access_token = create_access_token(identity=identity)
    return jsonify({
        "status": "success",
        "access_token": access_token,
    })


@auth_bp.route("/logout", methods=["POST"])
@jwt_required()
def logout():
    """Đăng xuất — revoke token hiện tại."""
    jti = get_jwt()["jti"]
    _blocklist.add(jti)
    return jsonify({
        "status": "success",
        "message": "Đăng xuất thành công.",
    })


@auth_bp.route("/me", methods=["GET"])
@jwt_required()
def me():
    """Lấy thông tin user hiện tại."""
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)
    if not user:
        return jsonify({"status": "error", "code": "USER_NOT_FOUND",
                        "message": "Không tìm thấy user."}), 404

    # Statistics
    from sqlalchemy import func
    from models import Analysis

    total = Analysis.query.filter_by(user_id=user_id).count()
    threats = Analysis.query.filter_by(user_id=user_id, is_locky=True).count()
    clean = total - threats

    stats = db.session.query(
        Analysis.variant,
        func.count(Analysis.id).label("count")
    ).filter_by(user_id=user_id, is_locky=True).group_by(Analysis.variant).all()

    return jsonify({
        "status": "success",
        "user": user.to_dict(),
        "stats": {
            "total_analyses": total,
            "threats_detected": threats,
            "clean_files": clean,
            "variant_breakdown": [{"variant": v, "count": c} for v, c in stats],
        },
    })


@auth_bp.route("/change-password", methods=["POST"])
@jwt_required()
def change_password():
    """Đổi mật khẩu."""
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)
    if not user:
        return jsonify({"status": "error", "code": "USER_NOT_FOUND",
                        "message": "Không tìm thấy user."}), 404

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"status": "error", "code": "INVALID_JSON",
                        "message": "Dữ liệu JSON không hợp lệ."}), 400

    current_password = data.get("current_password") or ""
    new_password = data.get("new_password") or ""

    if not user.check_password(current_password):
        return jsonify({"status": "error", "code": "WRONG_PASSWORD",
                        "message": "Mật khẩu hiện tại không đúng."}), 400

    valid, msg = _validate_password(new_password)
    if not valid:
        return jsonify({"status": "error", "code": "INVALID_PASSWORD", "message": msg}), 400

    user.set_password(new_password)
    db.session.commit()

    # Revoke all tokens for this user
    # (simplified — in production use token families or Redis)
    return jsonify({
        "status": "success",
        "message": "Đổi mật khẩu thành công.",
    })
