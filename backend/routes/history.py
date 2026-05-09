"""
History routes: lấy / xóa lịch sử phân tích.
"""
import json as _json
from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity
from models import db, Analysis

history_bp = Blueprint("history", __name__, url_prefix="/api/history")


@history_bp.route("", methods=["GET"])
@jwt_required()
def get_history():
    """
    Lấy lịch sử phân tích của user hiện tại.

    Query params:
      page: int (default 1)
      per_page: int (default 20, max 100)
      variant: str (filter by variant, optional)
      is_locky: bool (filter by threat status, optional)
      search: str (search by filename, optional)
    """
    user_id = int(get_jwt_identity())

    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 20, type=int), 100)
    variant_filter = request.args.get("variant", "", type=str).strip()
    is_locky_filter = request.args.get("is_locky", "", type=str).strip()
    search = request.args.get("search", "", type=str).strip()

    query = Analysis.query.filter_by(user_id=user_id)

    # Apply filters
    if is_locky_filter == "true":
        query = query.filter_by(is_locky=True)
    elif is_locky_filter == "false":
        query = query.filter_by(is_locky=False)

    if variant_filter:
        query = query.filter(Analysis.variant.ilike(f"%{variant_filter}%"))

    if search:
        query = query.filter(Analysis.file_name.ilike(f"%{search}%"))

    # Order by most recent first
    query = query.order_by(Analysis.analyzed_at.desc())

    # Paginate
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    items = pagination.items
    total = pagination.total
    pages = pagination.pages

    return jsonify({
        "status": "success",
        "history": [a.to_dict() for a in items],
        "pagination": {
            "page": page,
            "per_page": per_page,
            "total": total,
            "pages": pages,
            "has_next": pagination.has_next,
            "has_prev": pagination.has_prev,
        },
    })


@history_bp.route("/<int:analysis_id>", methods=["GET"])
@jwt_required()
def get_history_detail(analysis_id: int):
    """Lấy chi tiết một bản ghi phân tích."""
    user_id = int(get_jwt_identity())
    record = Analysis.query.filter_by(id=analysis_id, user_id=user_id).first()

    if not record:
        return jsonify({
            "status": "error",
            "code": "NOT_FOUND",
            "message": "Không tìm thấy bản ghi.",
        }), 404

    return jsonify({
        "status": "success",
        "record": record.to_dict(),
    })


@history_bp.route("/<int:analysis_id>", methods=["DELETE"])
@jwt_required()
def delete_history(analysis_id: int):
    """Xóa một bản ghi lịch sử."""
    user_id = int(get_jwt_identity())
    record = Analysis.query.filter_by(id=analysis_id, user_id=user_id).first()

    if not record:
        return jsonify({
            "status": "error",
            "code": "NOT_FOUND",
            "message": "Không tìm thấy bản ghi.",
        }), 404

    db.session.delete(record)
    db.session.commit()

    return jsonify({
        "status": "success",
        "message": f"Đã xóa bản ghi #{analysis_id}.",
    })


@history_bp.route("/clear", methods=["DELETE"])
@jwt_required()
def clear_history():
    """Xóa toàn bộ lịch sử của user."""
    user_id = int(get_jwt_identity())
    deleted = Analysis.query.filter_by(user_id=user_id).delete()
    db.session.commit()

    return jsonify({
        "status": "success",
        "message": f"Đã xóa {deleted} bản ghi.",
        "deleted_count": deleted,
    })


@history_bp.route("/stats", methods=["GET"])
@jwt_required()
def history_stats():
    """Thống kê lịch sử phân tích."""
    from sqlalchemy import func

    user_id = int(get_jwt_identity())

    total = Analysis.query.filter_by(user_id=user_id).count()
    threats = Analysis.query.filter_by(user_id=user_id, is_locky=True).count()
    clean = total - threats

    # Variant breakdown
    variant_counts = db.session.query(
        Analysis.variant,
        func.count(Analysis.id).label("count")
    ).filter(
        Analysis.user_id == user_id,
        Analysis.is_locky == True,
        Analysis.variant.isnot(None),
    ).group_by(Analysis.variant).all()

    # Recent activity (last 7 days)
    from datetime import datetime, timedelta
    week_ago = datetime.utcnow() - timedelta(days=7)
    recent = Analysis.query.filter(
        Analysis.user_id == user_id,
        Analysis.analyzed_at >= week_ago,
    ).count()

    return jsonify({
        "status": "success",
        "stats": {
            "total": total,
            "threats": threats,
            "clean": clean,
            "threat_rate": round(threats / total, 4) if total > 0 else 0,
            "recent_7d": recent,
            "variant_breakdown": [
                {"variant": v or "unknown", "count": c}
                for v, c in variant_counts
            ],
        },
    })
