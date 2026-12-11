"""Application Web de partage sécurisé de fichiers — version sécurisée.

Architecture : Flask (routes + contrôle d'accès) → services de sécurité
(AES-GCM, RSA-OAEP, RSA-PSS, PKI) → SQLite (métadonnées, ACL, audit) + stockage
privé (fichiers chiffrés uniquement).
"""

import io
import logging
import os
import re
import sys
from datetime import datetime

from cryptography.exceptions import InvalidTag
from flask import (
    Flask,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user
from cryptography.hazmat.primitives.serialization import Encoding
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import RequestEntityTooLarge

from config import Config
from extensions import csrf, login_manager, talisman
from models import AuditLog, File, FileKey, FileShare, User, db
from security import files as file_service
from security import pki
from security.audit import log_event, verify_chain
from security.crypto import (
    constant_time_equal,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_aes_key,
    generate_nonce,
    sha256_digest,
    sha256_hex,
    sign_digest,
    unwrap_key,
    verify_digest,
    wrap_key,
)
from security.keys import (
    derive_kek,
    generate_rsa_keypair,
    key_vault,
    load_private_key,
    load_public_key,
    new_kek_salt,
    save_private_key,
    save_public_key,
)
from security.passwords import validate_password_policy

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")

# Message volontairement neutre : identique pour une création réussie et pour un
# doublon, afin de ne pas révéler l'existence d'un compte (anti-énumération).
NEUTRAL_REGISTRATION_MESSAGE = (
    "Si les informations fournies sont valides, un compte a été créé. "
    "Vous pouvez maintenant vous connecter."
)


# ----------------------------------------------------------------------
# Fabrique d'application
# ----------------------------------------------------------------------
def create_app(config_object=Config, **overrides) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_object)
    app.config.update(overrides)

    os.makedirs(app.instance_path, exist_ok=True)
    for key in ("UPLOAD_FOLDER", "KEYS_FOLDER", "CERT_FOLDER", "SECRETS_FOLDER"):
        os.makedirs(app.config[key], exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    # Les KEK déverrouillées vivent uniquement en mémoire : un redémarrage
    # (ou une nouvelle instance) les efface et impose une reconnexion.
    key_vault.clear()

    login_manager.login_view = "login"
    login_manager.login_message = "Veuillez vous connecter pour accéder à cette page."
    login_manager.login_message_category = "warning"
    login_manager.session_protection = "strong"

    @login_manager.user_loader
    def load_user(user_id: str):
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    # En-têtes de sécurité (CSP, X-Frame-Options, nosniff, Referrer-Policy…).
    talisman.init_app(
        app,
        force_https=app.config["TALISMAN_FORCE_HTTPS"],
        strict_transport_security=app.config["TALISMAN_FORCE_HTTPS"],
        frame_options="DENY",
        referrer_policy="strict-origin-when-cross-origin",
        content_security_policy={
            "default-src": "'self'",
            "style-src": "'self'",
            "script-src": "'self'",
            "img-src": "'self' data:",
            "object-src": "'none'",
            "base-uri": "'self'",
            "form-action": "'self'",
            "frame-ancestors": "'none'",
        },
    )

    register_routes(app)
    register_errors(app)
    register_cli(app)

    with app.app_context():
        db.create_all()
        _ensure_ca(app)

    return app


def _ensure_ca(app: Flask) -> None:
    """Initialise l'AC locale au premier démarrage."""
    try:
        pki.ensure_ca(app.config["CERT_FOLDER"], app.config["MASTER_KEY"])
    except Exception as exc:  # pragma: no cover - dépend de l'environnement
        app.logger.error("Impossible d'initialiser l'AC locale : %s", exc)


# ----------------------------------------------------------------------
# Utilitaires
# ----------------------------------------------------------------------
def _get_file_or_404(file_id: int) -> File:
    record = db.session.get(File, file_id)
    if record is None:
        abort(404)
    return record


def _get_share(file_id: int, user_id: int) -> FileShare | None:
    return FileShare.query.filter_by(file_id=file_id, shared_with_id=user_id).first()


def _can_read(record: File, user: User) -> bool:
    return record.owner_id == user.id or _get_share(record.id, user.id) is not None


def _client_ip() -> str | None:
    return request.remote_addr


def _current_kek() -> bytes | None:
    """KEK déverrouillée de l'utilisateur connecté (None après redémarrage)."""
    return key_vault.get(current_user.id)


def _lock_session():
    """Force une reconnexion quand la clé privée n'est plus déverrouillée."""
    logout_user()
    session.clear()
    flash(
        "Votre clé privée est verrouillée : reconnectez-vous pour la déverrouiller.",
        "warning",
    )
    return redirect(url_for("login"))


def _current_ca():
    return pki.ensure_ca(current_app.config["CERT_FOLDER"], current_app.config["MASTER_KEY"])


def _decrypt_for_user(record: File, user: User) -> bytes:
    """Déchiffre le fichier pour un utilisateur autorisé (clé enveloppée RSA-OAEP)."""
    key_row = FileKey.query.filter_by(file_id=record.id, user_id=user.id).first()
    if key_row is None:
        raise PermissionError("Aucune clé de déchiffrement pour cet utilisateur.")

    kek = key_vault.get(user.id)
    if kek is None:
        raise PermissionError("Clé privée verrouillée : reconnexion nécessaire.")

    private_key = load_private_key(user.rsa_private_key_path, kek)
    aes_key = unwrap_key(private_key, bytes.fromhex(key_row.wrapped_key))
    nonce = bytes.fromhex(record.nonce)
    ciphertext = file_service.read_ciphertext(record.storage_path)
    return decrypt_aes_gcm(aes_key, nonce, ciphertext, aad=record.storage_name.encode())


def _verify_record(record: File) -> dict:
    """Contrôle complet : chiffré, empreinte, signature, certificat.

    Retourne un rapport lisible, utilisé à la fois par la page de vérification
    et par le téléchargement (le fichier n'est remis que si tout est valide).
    """
    report = {
        "file_exists": os.path.exists(record.storage_path),
        "gcm_ok": False,
        "hash_stored": record.sha256_hash,
        "hash_recomputed": None,
        "hash_match": False,
        "signature_present": bool(record.signature),
        "signature_valid": False,
        "certificate_ok": False,
        "certificate_reason": None,
        "certificate": None,
        "decrypt_error": None,
        "overall_ok": False,
        # Contenu déchiffré conservé pour que le téléchargement ne déchiffre
        # qu'une seule fois (jamais rendu dans un template).
        "plaintext": None,
    }

    if not report["file_exists"]:
        return report

    # 1) Déchiffrement authentifié : le tag GCM détecte toute altération du chiffré.
    try:
        plaintext = _decrypt_for_user(record, current_user)
        report["gcm_ok"] = True
        report["plaintext"] = plaintext
    except InvalidTag:
        report["decrypt_error"] = "Tag d'authentification GCM invalide : fichier chiffré altéré."
        return report
    except Exception as exc:
        report["decrypt_error"] = f"Déchiffrement impossible : {exc}"
        return report

    # 2) Empreinte SHA-256 recalculée sur le contenu réel.
    report["hash_recomputed"] = sha256_hex(plaintext)
    report["hash_match"] = constant_time_equal(report["hash_recomputed"], record.sha256_hash)
    if not report["hash_match"]:
        return report

    # 3) Certificat du signataire : chaîne, validité, identité.
    owner = record.owner
    if not owner.certificate_path or not os.path.exists(owner.certificate_path):
        report["certificate_reason"] = "Aucun certificat pour le signataire."
        return report

    _, ca_cert = _current_ca()
    cert = pki.load_certificate(owner.certificate_path)
    cert_ok, cert_reason = pki.verify_certificate(cert, ca_cert, expected_username=owner.username)
    report["certificate_ok"] = cert_ok
    report["certificate_reason"] = cert_reason
    report["certificate"] = {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "X"),
        "not_before": pki.cert_not_before(cert),
        "not_after": pki.cert_not_after(cert),
        "fingerprint": pki.certificate_fingerprint(cert),
    }
    if not cert_ok:
        return report

    # 4) Signature RSA-PSS sur l'empreinte de référence (non-répudiation).
    try:
        signature = bytes.fromhex(record.signature)
        digest = bytes.fromhex(record.sha256_hash)
        report["signature_valid"] = verify_digest(cert.public_key(), signature, digest)
    except (ValueError, TypeError):
        report["signature_valid"] = False

    report["overall_ok"] = bool(
        report["gcm_ok"] and report["hash_match"] and report["signature_valid"] and report["certificate_ok"]
    )
    return report


# ----------------------------------------------------------------------
# Routes
# ----------------------------------------------------------------------
def register_routes(app: Flask) -> None:
    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/health")
    def health():
        return jsonify({"status": "ok", "crypto": "AES-256-GCM / RSA-3072-PSS", "pki": "local"})

    # ------------------------------------------------------------------
    # Inscription
    # ------------------------------------------------------------------
    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            confirm = request.form.get("confirm") or ""

            errors = []
            if not USERNAME_RE.match(username):
                errors.append("Nom d'utilisateur : 3 à 32 caractères (lettres, chiffres, _ . -).")
            if not EMAIL_RE.match(email):
                errors.append("Adresse e-mail invalide.")
            errors.extend(validate_password_policy(password, username, email))
            if password != confirm:
                errors.append("Les deux mots de passe ne correspondent pas.")

            if errors:
                for message in errors:
                    flash(message, "danger")
                return render_template("register.html", username=username, email=email), 400

            # Doublon : la vérification est faite côté serveur mais la réponse
            # reste identique à une création réussie (anti-énumération).
            duplicate = User.query.filter(
                (User.username == username) | (User.email == email)
            ).first() is not None
            if duplicate:
                log_event(
                    "USER_REGISTER_REJECTED",
                    {"reason": "duplicate_username_or_email", "username": username},
                    None,
                    _client_ip(),
                )
                flash(NEUTRAL_REGISTRATION_MESSAGE, "info")
                return redirect(url_for("login"))

            user = User(
                username=username,
                email=email,
                is_admin=(User.query.count() == 0),  # premier compte = administrateur
            )
            user.set_password(password)
            db.session.add(user)
            db.session.flush()  # identifiant disponible pour nommer les fichiers

            # Clés RSA 3072 bits + certificat X.509 signé par l'AC locale.
            private_key, public_key = generate_rsa_keypair()
            key_dir = current_app.config["KEYS_FOLDER"]
            cert_dir = current_app.config["CERT_FOLDER"]

            private_path = os.path.join(key_dir, f"{user.id}_{username}.key.enc")
            public_path = os.path.join(key_dir, f"{user.id}_{username}.pub.pem")
            cert_path = os.path.join(cert_dir, f"{user.id}_{username}.cert.pem")

            # KEK dérivée du mot de passe (Argon2id) : la clé privée n'est
            # déchiffrable qu'avec le mot de passe de l'utilisateur.
            kek_salt = new_kek_salt()
            kek = derive_kek(password, kek_salt)
            user.kek_salt = kek_salt.hex()

            save_private_key(private_key, private_path, kek)
            save_public_key(public_key, public_path)

            ca_key, ca_cert = _current_ca()
            certificate = pki.issue_user_certificate(
                ca_key, ca_cert, public_key, username, email,
                days=current_app.config["CERT_VALIDITY_DAYS"],
            )
            pki.save_certificate(certificate, cert_path)

            user.rsa_private_key_path = private_path
            user.rsa_public_key_path = public_path
            user.certificate_path = cert_path
            user.certificate_serial = format(certificate.serial_number, "X")
            user.certificate_expires_at = pki.cert_not_after(certificate)

            try:
                db.session.commit()
            except IntegrityError:
                # Course entre deux inscriptions simultanées : même réponse
                # neutre, aucune fuite d'information.
                db.session.rollback()
                for path in (private_path, public_path, cert_path):
                    try:
                        os.remove(path)
                    except OSError:
                        pass
                log_event(
                    "USER_REGISTER_REJECTED",
                    {"reason": "duplicate_username_or_email", "username": username},
                    None,
                    _client_ip(),
                )
                flash(NEUTRAL_REGISTRATION_MESSAGE, "info")
                return redirect(url_for("login"))

            log_event("USER_REGISTER", {"username": username}, user.id, _client_ip())

            flash(NEUTRAL_REGISTRATION_MESSAGE, "info")
            return redirect(url_for("login"))

        return render_template("register.html")

    # ------------------------------------------------------------------
    # Connexion / déconnexion
    # ------------------------------------------------------------------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            identifier = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            generic_error = "Identifiants invalides."

            user = User.query.filter(
                (User.username == identifier) | (User.email == identifier.lower())
            ).first()

            if user is None or not user.is_active:
                log_event("LOGIN_FAILED", {"identifier": identifier}, None, _client_ip())
                flash(generic_error, "danger")
                return render_template("login.html"), 401

            if user.is_locked:
                log_event("LOGIN_BLOCKED", {"username": user.username}, user.id, _client_ip())
                flash(
                    "Compte temporairement verrouillé après plusieurs échecs. "
                    "Réessayez dans quelques minutes.",
                    "danger",
                )
                return render_template("login.html"), 429

            if not user.check_password(password):
                user.register_failure(
                    current_app.config["LOGIN_ATTEMPT_LIMIT"],
                    current_app.config["LOGIN_ATTEMPT_TIMEOUT"],
                )
                db.session.commit()
                log_event("LOGIN_FAILED", {"username": user.username}, user.id, _client_ip())
                flash(generic_error, "danger")
                return render_template("login.html"), 401

            # Déverrouille la clé privée : la KEK est dérivée du mot de passe
            # (Argon2id) puis validée en déchiffrant réellement la clé RSA.
            try:
                kek_salt = bytes.fromhex(user.kek_salt or "")
                kek = derive_kek(password, kek_salt)
                load_private_key(user.rsa_private_key_path, kek)
            except Exception:
                log_event("KEY_UNLOCK_FAILED", {"username": user.username}, user.id, _client_ip())
                flash(
                    "Impossible de déverrouiller votre clé privée. "
                    "Contactez l'administrateur (compte créé par une version antérieure ?).",
                    "danger",
                )
                return render_template("login.html"), 401

            # Succès : régénération complète de la session (anti-fixation).
            user.register_success()
            db.session.commit()
            session.clear()
            login_user(user, remember=False)
            session.permanent = True
            key_vault.set(user.id, kek)
            log_event("LOGIN_SUCCESS", {"username": user.username}, user.id, _client_ip())
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        user_id = current_user.id
        log_event("LOGOUT", {"username": current_user.username}, user_id, _client_ip())
        key_vault.pop(user_id)
        logout_user()
        session.clear()
        flash("Vous êtes déconnecté.", "info")
        return redirect(url_for("index"))

    # ------------------------------------------------------------------
    # Tableau de bord
    # ------------------------------------------------------------------
    @app.route("/dashboard")
    @login_required
    def dashboard():
        owned = File.query.filter_by(owner_id=current_user.id).order_by(File.uploaded_at.desc()).all()
        shares = (
            FileShare.query.filter_by(shared_with_id=current_user.id)
            .order_by(FileShare.shared_at.desc())
            .all()
        )
        return render_template("dashboard.html", user_files=owned, shared_files=shares)

    # ------------------------------------------------------------------
    # Dépôt
    # ------------------------------------------------------------------
    @app.route("/upload", methods=["GET", "POST"])
    @login_required
    def upload():
        if request.method == "POST":
            uploaded = request.files.get("file")
            if uploaded is None:
                flash("Aucun fichier sélectionné.", "danger")
                return redirect(url_for("upload"))

            raw = uploaded.read(current_app.config["MAX_CONTENT_LENGTH"] + 1)
            try:
                original_name, extension = file_service.validate_upload(
                    uploaded.filename, raw, uploaded.mimetype
                )
            except file_service.UploadError as exc:
                log_event("UPLOAD_REJECTED", {"reason": str(exc)}, current_user.id, _client_ip())
                flash(str(exc), "danger")
                return redirect(url_for("upload"))

            # --- Pipeline cryptographique (aucune écriture en clair) ---
            kek = _current_kek()
            if kek is None:
                return _lock_session()
            digest = sha256_digest(raw)                       # 1. empreinte du clair
            private_key = load_private_key(current_user.rsa_private_key_path, kek)
            signature = sign_digest(private_key, digest)      # 2. signature de l'empreinte
            aes_key = generate_aes_key()                      # 3. clé + nonce uniques
            nonce = generate_nonce()
            storage_name = file_service.new_storage_name()    # 4. nom aléatoire
            ciphertext = encrypt_aes_gcm(
                aes_key, nonce, raw, aad=storage_name.encode()
            )                                                 # 5. chiffrement authentifié
            storage_path = file_service.store_ciphertext(
                current_app.config["UPLOAD_FOLDER"], storage_name, ciphertext
            )                                                 # 6. écriture du chiffré seul

            record = File(
                original_filename=original_name,
                storage_name=storage_name,
                storage_path=storage_path,
                content_type=uploaded.mimetype,
                file_size=len(raw),
                owner_id=current_user.id,
                sha256_hash=digest.hex(),
                nonce=nonce.hex(),
                signature=signature.hex(),
            )
            db.session.add(record)
            db.session.flush()

            # 7. clé AES enveloppée pour le propriétaire (RSA-OAEP)
            owner_public = load_public_key(current_user.rsa_public_key_path)
            db.session.add(
                FileKey(
                    file_id=record.id,
                    user_id=current_user.id,
                    wrapped_key=wrap_key(owner_public, aes_key).hex(),
                )
            )
            db.session.commit()

            log_event(
                "FILE_UPLOAD",
                {"file_id": record.id, "filename": original_name, "size": len(raw)},
                current_user.id,
                _client_ip(),
            )
            flash("Fichier chiffré (AES-256-GCM), signé (RSA-PSS) et enregistré.", "success")
            return redirect(url_for("dashboard"))

        return render_template("upload.html")

    # ------------------------------------------------------------------
    # Partage / révocation
    # ------------------------------------------------------------------
    @app.route("/share/<int:file_id>", methods=["GET", "POST"])
    @login_required
    def share_file(file_id: int):
        record = _get_file_or_404(file_id)
        if record.owner_id != current_user.id:
            log_event("ACCESS_DENIED", {"file_id": file_id, "route": "share"}, current_user.id, _client_ip())
            abort(403)

        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            recipient = User.query.filter_by(username=username).first()

            if recipient is None or recipient.id == current_user.id:
                flash("Destinataire introuvable.", "danger")
                return redirect(url_for("share_file", file_id=file_id))

            if _get_share(file_id, recipient.id):
                flash("Ce fichier est déjà partagé avec cet utilisateur.", "warning")
                return redirect(url_for("share_file", file_id=file_id))

            # La clé AES est enveloppée pour la clé publique du destinataire :
            # le serveur ne stocke jamais de copie en clair.
            recipient_key_row = FileKey.query.filter_by(file_id=file_id, user_id=current_user.id).first()
            if recipient_key_row is None:
                abort(500)

            kek = _current_kek()
            if kek is None:
                return _lock_session()

            private_key = load_private_key(current_user.rsa_private_key_path, kek)
            aes_key = unwrap_key(private_key, bytes.fromhex(recipient_key_row.wrapped_key))

            recipient_public = load_public_key(recipient.rsa_public_key_path)
            db.session.add(
                FileKey(
                    file_id=file_id,
                    user_id=recipient.id,
                    wrapped_key=wrap_key(recipient_public, aes_key).hex(),
                )
            )
            db.session.add(
                FileShare(
                    file_id=file_id,
                    shared_with_id=recipient.id,
                    shared_by_id=current_user.id,
                    permissions="read",
                )
            )
            db.session.commit()
            log_event(
                "FILE_SHARE",
                {"file_id": file_id, "shared_with": recipient.username},
                current_user.id,
                _client_ip(),
            )
            flash(f"Fichier partagé avec {recipient.username} (lecture seule).", "success")
            return redirect(url_for("dashboard"))

        users = User.query.filter(User.id != current_user.id, User.is_active.is_(True)).all()
        shares = FileShare.query.filter_by(file_id=file_id).all()
        return render_template("share.html", file=record, users=users, shares=shares)

    @app.route("/share/<int:file_id>/revoke/<int:share_id>", methods=["POST"])
    @login_required
    def revoke_share(file_id: int, share_id: int):
        record = _get_file_or_404(file_id)
        if record.owner_id != current_user.id:
            abort(403)

        share = db.session.get(FileShare, share_id)
        if share is None or share.file_id != file_id:
            abort(404)

        recipient_id = share.shared_with_id
        db.session.delete(share)
        key_row = FileKey.query.filter_by(file_id=file_id, user_id=recipient_id).first()
        if key_row is not None:
            db.session.delete(key_row)
        db.session.commit()

        log_event(
            "SHARE_REVOKED",
            {"file_id": file_id, "user_id": recipient_id},
            current_user.id,
            _client_ip(),
        )
        flash("Partage révoqué et clé du destinataire supprimée.", "success")
        return redirect(url_for("share_file", file_id=file_id))

    # ------------------------------------------------------------------
    # Téléchargement (déchiffrement + vérifications)
    # ------------------------------------------------------------------
    @app.route("/download/<int:file_id>")
    @login_required
    def download_file(file_id: int):
        record = _get_file_or_404(file_id)
        if not _can_read(record, current_user):
            log_event("ACCESS_DENIED", {"file_id": file_id, "route": "download"}, current_user.id, _client_ip())
            abort(403)

        if _current_kek() is None:
            return _lock_session()

        report = _verify_record(record)

        if not report["gcm_ok"]:
            log_event("FILE_TAMPERED", {"file_id": file_id, "reason": report["decrypt_error"]},
                      current_user.id, _client_ip())
            flash(f"Téléchargement bloqué : {report['decrypt_error']}", "danger")
            return render_template("verify.html", file=record, results=report, blocked=True), 409

        if not report["hash_match"]:
            log_event("INTEGRITY_FAILED", {"file_id": file_id, "stored": report["hash_stored"],
                                           "recomputed": report["hash_recomputed"]},
                      current_user.id, _client_ip())
            flash("Téléchargement bloqué : l'empreinte SHA-256 ne correspond pas (fichier modifié).", "danger")
            return render_template("verify.html", file=record, results=report, blocked=True), 409

        if not report["certificate_ok"]:
            log_event("CERTIFICATE_REJECTED", {"file_id": file_id, "reason": report["certificate_reason"]},
                      current_user.id, _client_ip())
            flash(f"Téléchargement bloqué : {report['certificate_reason']}", "danger")
            return render_template("verify.html", file=record, results=report, blocked=True), 409

        if not report["signature_valid"]:
            log_event("SIGNATURE_INVALID", {"file_id": file_id}, current_user.id, _client_ip())
            flash("Téléchargement bloqué : signature numérique invalide.", "danger")
            return render_template("verify.html", file=record, results=report, blocked=True), 409

        plaintext = report.get("plaintext")
        if plaintext is None:
            log_event("FILE_TAMPERED", {"file_id": file_id, "reason": "contenu indisponible"},
                      current_user.id, _client_ip())
            flash("Téléchargement bloqué : contenu déchiffré indisponible.", "danger")
            return render_template("verify.html", file=record, results=report, blocked=True), 409

        log_event("FILE_DOWNLOAD", {"file_id": file_id, "filename": record.original_filename},
                  current_user.id, _client_ip())
        return send_file(
            io.BytesIO(plaintext),
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=record.original_filename,
            max_age=0,
        )

    # ------------------------------------------------------------------
    # Vérification
    # ------------------------------------------------------------------
    @app.route("/verify/<int:file_id>")
    @login_required
    def verify_file(file_id: int):
        record = _get_file_or_404(file_id)
        if not _can_read(record, current_user):
            log_event("ACCESS_DENIED", {"file_id": file_id, "route": "verify"}, current_user.id, _client_ip())
            abort(403)

        if _current_kek() is None:
            return _lock_session()

        report = _verify_record(record)
        log_event(
            "FILE_VERIFY",
            {"file_id": file_id, "result": "OK" if report["overall_ok"] else "FAILED"},
            current_user.id,
            _client_ip(),
        )
        return render_template("verify.html", file=record, results=report, blocked=False)

    @app.route("/verify/<int:file_id>/local", methods=["POST"])
    @login_required
    def verify_local(file_id: int):
        """Compare un fichier local à la référence de la plateforme (exigence 10)."""
        record = _get_file_or_404(file_id)
        if not _can_read(record, current_user):
            abort(403)

        uploaded = request.files.get("file")
        if uploaded is None or not uploaded.filename:
            flash("Sélectionnez le fichier local à comparer.", "danger")
            return redirect(url_for("verify_file", file_id=file_id))

        local_hash = sha256_hex(uploaded.read())
        matches = constant_time_equal(local_hash, record.sha256_hash)

        log_event(
            "LOCAL_VERIFY",
            {"file_id": file_id, "match": matches},
            current_user.id,
            _client_ip(),
        )
        return render_template(
            "verify_local.html",
            file=record,
            local_hash=local_hash,
            stored_hash=record.sha256_hash,
            matches=matches,
        )

    # ------------------------------------------------------------------
    # Journal d'audit
    # ------------------------------------------------------------------
    @app.route("/audit")
    @login_required
    def audit_logs():
        if current_user.is_admin:
            logs = AuditLog.query.order_by(AuditLog.id.desc()).limit(300).all()
            chain_ok, chain_count = verify_chain()
            return render_template(
                "audit_logs.html", logs=logs, chain_ok=chain_ok, chain_count=chain_count, scope="all"
            )

        logs = (
            AuditLog.query.filter_by(user_id=current_user.id)
            .order_by(AuditLog.id.desc())
            .limit(200)
            .all()
        )
        return render_template("audit_logs.html", logs=logs, chain_ok=None, chain_count=0, scope="own")

    # ------------------------------------------------------------------
    # PKI / certificats
    # ------------------------------------------------------------------
    @app.route("/ca")
    @login_required
    def ca_management():
        _, ca_cert = _current_ca()
        certificates = (
            User.query.filter(User.certificate_path.isnot(None)).order_by(User.username).all()
            if current_user.is_admin
            else [current_user]
        )
        details = []
        for user in certificates:
            if not user.certificate_path or not os.path.exists(user.certificate_path):
                continue
            cert = pki.load_certificate(user.certificate_path)
            details.append(
                {
                    "user": user,
                    "serial": format(cert.serial_number, "X"),
                    "not_before": pki.cert_not_before(cert),
                    "not_after": pki.cert_not_after(cert),
                    "fingerprint": pki.certificate_fingerprint(cert),
                    "expired": pki.cert_not_after(cert) < datetime.utcnow(),
                }
            )
        return render_template(
            "ca.html",
            ca=ca_cert,
            ca_info={
                "subject": ca_cert.subject.rfc4514_string(),
                "serial": format(ca_cert.serial_number, "X"),
                "not_before": pki.cert_not_before(ca_cert),
                "not_after": pki.cert_not_after(ca_cert),
                "fingerprint": pki.certificate_fingerprint(ca_cert),
            },
            certificates=details,
        )

    @app.route("/certificate/<int:user_id>")
    @login_required
    def download_certificate(user_id: int):
        if user_id != current_user.id and not current_user.is_admin:
            abort(403)
        user = db.session.get(User, user_id)
        if user is None or not user.certificate_path or not os.path.exists(user.certificate_path):
            abort(404)
        return send_file(
            user.certificate_path,
            mimetype="application/x-pem-file",
            as_attachment=True,
            download_name=f"{user.username}-cert.pem",
        )

    @app.route("/certificate/ca")
    @login_required
    def download_ca_certificate():
        _, ca_cert = _current_ca()
        return send_file(
            io.BytesIO(ca_cert.public_bytes(Encoding.PEM)),
            mimetype="application/x-pem-file",
            as_attachment=True,
            download_name="secure-share-ca.pem",
        )


# ----------------------------------------------------------------------
# Gestion des erreurs
# ----------------------------------------------------------------------
def register_errors(app: Flask) -> None:
    @app.errorhandler(403)
    def forbidden(_error):
        return render_template("error.html", code=403,
                               message="Accès refusé : vous n'êtes pas autorisé à consulter cette ressource."), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("error.html", code=404, message="Ressource introuvable."), 404

    @app.errorhandler(RequestEntityTooLarge)
    def too_large(_error):
        return render_template("error.html", code=413,
                               message="Fichier trop volumineux (limite : 16 Mo)."), 413

    @app.errorhandler(400)
    def bad_request(error):
        description = getattr(error, "description", "Requête invalide.")
        return render_template("error.html", code=400, message=description), 400

    @app.errorhandler(500)
    def server_error(_error):
        db.session.rollback()
        return render_template("error.html", code=500, message="Erreur interne du serveur."), 500


# ----------------------------------------------------------------------
# Commandes CLI
# ----------------------------------------------------------------------
def register_cli(app: Flask) -> None:
    @app.cli.command("init-db")
    def init_db_command():
        """Crée les tables et l'AC locale."""
        db.create_all()
        _ensure_ca(app)
        print("Base initialisée et AC locale prête.")

    @app.cli.command("ensure-ca")
    def ensure_ca_command():
        """Génère l'AC locale si elle n'existe pas."""
        _ensure_ca(app)
        print("AC locale prête.")


# ----------------------------------------------------------------------
# Point d'entrée
# ----------------------------------------------------------------------
# ``flask --app app run`` détecte automatiquement ``create_app``.
def run_development_server() -> None:
    """Point d'entrée HTTP de secours — refusé sauf ``ALLOW_HTTP=1`` explicite.

    Le mode nominal est HTTPS (``python run_https.py``, TLS 1.3 minimum). Ce
    serveur en clair n'existe que pour un dépannage local ; il désactive les
    cookies ``Secure`` et la redirection HTTPS, et l'annonce clairement.
    """
    if os.environ.get("ALLOW_HTTP", "0") != "1":
        raise SystemExit(
            "Démarrage refusé : HTTPS est obligatoire (TLS 1.3 minimum).\n"
            "  Lancement nominal : python run_https.py\n"
            "  Puis ouvrir       : https://127.0.0.1:5443\n"
            "Pour un test local en HTTP clair uniquement : définir ALLOW_HTTP=1."
        )

    message = (
        "AVERTISSEMENT : serveur HTTP en clair (ALLOW_HTTP=1). "
        "Trafic non chiffré et cookies de session non Secure : "
        "usage local éphémère uniquement, jamais en conditions réelles."
    )
    print(message, file=sys.stderr)
    logging.getLogger(__name__).warning(message)

    create_app(
        TALISMAN_FORCE_HTTPS=False,
        SESSION_COOKIE_SECURE=False,
    ).run(host="127.0.0.1", port=5000, debug=False)


if __name__ == "__main__":
    run_development_server()
