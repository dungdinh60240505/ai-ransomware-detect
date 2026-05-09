"""
Database models: User + Analysis history.
SQLite database via SQLAlchemy.
"""
import os
from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


class User(db.Model):
    """Tài khoản người dùng."""
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)

    # Relationship
    analyses = db.relationship("Analysis", backref="user", lazy="dynamic",
                                cascade="all, delete-orphan")

    def set_password(self, password: str):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class Analysis(db.Model):
    """Lịch sử phân tích file của từng user."""
    __tablename__ = "analyses"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    file_name = db.Column(db.String(256), nullable=False)
    file_size = db.Column(db.Integer, default=0)
    sha256 = db.Column(db.String(64), nullable=True)
    md5 = db.Column(db.String(32), nullable=True)

    # Analysis result
    is_locky = db.Column(db.Boolean, nullable=False, default=False)
    variant = db.Column(db.String(64), nullable=True)
    encryption_algorithm = db.Column(db.String(128), nullable=True)
    severity = db.Column(db.String(32), nullable=True)
    confidence = db.Column(db.Float, default=0.0)
    recommended_action = db.Column(db.Text, nullable=True)

    # Indicators (stored as JSON string)
    indicators = db.Column(db.Text, nullable=True)  # JSON string

    # Timestamps
    analyzed_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    def to_dict(self) -> dict:
        import json
        return {
            "id": self.id,
            "file_name": self.file_name,
            "file_size": self.file_size,
            "sha256": self.sha256,
            "md5": self.md5,
            "is_locky": self.is_locky,
            "variant": self.variant,
            "encryption_algorithm": self.encryption_algorithm,
            "severity": self.severity,
            "confidence": round(self.confidence, 4) if self.confidence else 0.0,
            "recommended_action": self.recommended_action,
            "indicators": json.loads(self.indicators) if self.indicators else [],
            "analyzed_at": self.analyzed_at.isoformat() if self.analyzed_at else None,
        }
