"""Modèles de données (SQLite) — comptes, fichiers, clés enveloppées, ACL, audit."""

from datetime import datetime, timedelta

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import UniqueConstraint

from security.passwords import hash_password, needs_rehash, verify_password

db = SQLAlchemy()


class User(UserMixin, db.Model):
    __tablename__ = "user"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    # Clés RSA 3072 bits ; la clé privée est stockée chiffrée (AES-GCM + clé maître).
    rsa_private_key_path = db.Column(db.String(255))
    rsa_public_key_path = db.Column(db.String(255))

    # Certificat X.509 émis par l'AC locale.
    certificate_path = db.Column(db.String(255))
    certificate_serial = db.Column(db.String(64))
    certificate_expires_at = db.Column(db.DateTime)

    # Sel Argon2id (hexadécimal) servant à dériver la KEK qui chiffre la clé privée.
    kek_salt = db.Column(db.String(32))

    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)

    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    failed_login_attempts = db.Column(db.Integer, default=0, nullable=False)
    last_failed_login = db.Column(db.DateTime)
    locked_until = db.Column(db.DateTime)

    files_uploaded = db.relationship(
        "File", foreign_keys="File.owner_id", backref="owner", lazy=True
    )
    files_shared_with = db.relationship(
        "FileShare", foreign_keys="FileShare.shared_with_id", backref="shared_with_user", lazy=True
    )

    # ------------------------------------------------------------------
    # Mots de passe — Argon2id (voir security/passwords.py)
    # ------------------------------------------------------------------
    def set_password(self, password: str) -> None:
        self.password_hash = hash_password(password)

    def check_password(self, password: str) -> bool:
        valid = verify_password(self.password_hash, password)
        if valid and needs_rehash(self.password_hash):
            self.password_hash = hash_password(password)
        return valid

    # ------------------------------------------------------------------
    # Verrouillage temporaire après échecs répétés
    # ------------------------------------------------------------------
    @property
    def is_locked(self) -> bool:
        return bool(self.locked_until and self.locked_until > datetime.utcnow())

    def register_failure(self, limit: int, timeout_seconds: int) -> None:
        self.failed_login_attempts = (self.failed_login_attempts or 0) + 1
        self.last_failed_login = datetime.utcnow()
        if self.failed_login_attempts >= limit:
            self.locked_until = datetime.utcnow() + timedelta(seconds=timeout_seconds)

    def register_success(self) -> None:
        self.failed_login_attempts = 0
        self.last_failed_login = None
        self.locked_until = None

    @property
    def lock_remaining_seconds(self) -> int:
        if not self.locked_until:
            return 0
        remaining = (self.locked_until - datetime.utcnow()).total_seconds()
        return max(0, int(remaining))

    def __repr__(self) -> str:  # pragma: no cover - confort de débogage
        return f"<User {self.username}>"


class File(db.Model):
    """Fichier déposé : le contenu sur disque est toujours chiffré (AES-256-GCM)."""

    __tablename__ = "file"

    id = db.Column(db.Integer, primary_key=True)
    original_filename = db.Column(db.String(255), nullable=False)
    # Nom aléatoire côté serveur : le nom d'origine n'apparaît jamais sur le disque.
    storage_name = db.Column(db.String(64), unique=True, nullable=False, index=True)
    storage_path = db.Column(db.String(255), nullable=False)
    content_type = db.Column(db.String(100))
    file_size = db.Column(db.Integer, nullable=False, default=0)

    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)

    sha256_hash = db.Column(db.String(64), nullable=False)
    nonce = db.Column(db.String(24), nullable=False)      # 96 bits en hexadécimal
    signature = db.Column(db.Text, nullable=False)        # RSA-PSS sur l'empreinte, en hexadécimal

    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    shares = db.relationship("FileShare", backref="file", lazy=True, cascade="all, delete-orphan")
    keys = db.relationship("FileKey", backref="file", lazy=True, cascade="all, delete-orphan")

    @property
    def is_encrypted(self) -> bool:
        return True

    def __repr__(self) -> str:  # pragma: no cover
        return f"<File {self.original_filename} owner={self.owner_id}>"


class FileKey(db.Model):
    """Clé AES du fichier, enveloppée (RSA-OAEP) pour un utilisateur autorisé.

    Une ligne par (fichier, utilisateur) : le propriétaire et chaque destinataire
    possèdent leur propre copie chiffrée de la clé. Rien n'est partagé en clair.
    """

    __tablename__ = "file_key"
    __table_args__ = (UniqueConstraint("file_id", "user_id", name="uq_file_key_user"),)

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("file.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    wrapped_key = db.Column(db.Text, nullable=False)      # clé AES chiffrée par RSA-OAEP
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    user = db.relationship("User")


class FileShare(db.Model):
    """Autorisation de lecture accordée à un destinataire."""

    __tablename__ = "file_share"
    __table_args__ = (UniqueConstraint("file_id", "shared_with_id", name="uq_share_user"),)

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("file.id"), nullable=False, index=True)
    shared_with_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    shared_by_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    permissions = db.Column(db.String(20), default="read", nullable=False)
    shared_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    shared_by = db.relationship("User", foreign_keys=[shared_by_id])

    def __repr__(self) -> str:  # pragma: no cover
        return f"<FileShare file={self.file_id} user={self.shared_with_id}>"


class AuditLog(db.Model):
    """Journal d'audit chaîné : chaque entrée contient le hash de la précédente."""

    __tablename__ = "audit_log"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    action = db.Column(db.String(60), nullable=False, index=True)
    details = db.Column(db.Text)
    ip_address = db.Column(db.String(45))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    prev_hash = db.Column(db.String(64))
    entry_hash = db.Column(db.String(64), nullable=False)

    user = db.relationship("User", backref="audit_logs")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<AuditLog {self.action} {self.timestamp}>"
