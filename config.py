"""Configuration de l'application — Sécurité Informatique (GLSI 3).

Aucun secret n'est écrit dans le code : la clé de session, la clé maître et les
clés privées sont générées au premier démarrage puis stockées hors du dépôt Git
(dossier ``secrets/``, exclu par ``.gitignore``).
"""

import os
import secrets
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _load_or_create_key(path: str, length: int = 32) -> bytes:
    """Charge une clé depuis ``path`` ou la génère (cryptographiquement) si absente."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        with open(path, "rb") as handle:
            data = handle.read()
        # Lecture binaire brute : aucune normalisation, sinon une clé contenant
        # un octet d'espacement serait tronquée puis régénérée à chaque démarrage.
        if len(data) >= length:
            return data[:length]
    data = secrets.token_bytes(length)
    # Écriture binaire, permissions restreintes au propriétaire.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    return data


def _env_flag(name: str, default: bool) -> bool:
    """Lit un booléen d'environnement.

    Le comportement par défaut est celui de la production (``True``) ; seule une
    valeur explicite de désactivation (``COOKIE_SECURE=0`` / ``FORCE_HTTPS=0``)
    permet de repasser en HTTP pour un test local.
    """
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off", "disabled"}


class Config:
    # ------------------------------------------------------------------
    # Flask / sessions
    # ------------------------------------------------------------------
    SECRET_KEY = os.environ.get("SECRET_KEY") or _load_or_create_key(
        os.path.join(BASE_DIR, "secrets", "secret_key")
    ).hex()

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "instance", "secure_share.db")
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    PERMANENT_SESSION_LIFETIME = timedelta(hours=1)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"
    # HTTPS est le mode par défaut : le cookie n'est envoyé qu'en TLS.
    # Désactivation explicite pour un test local : COOKIE_SECURE=0.
    SESSION_COOKIE_SECURE = _env_flag("COOKIE_SECURE", True)
    SESSION_COOKIE_NAME = "secureshare_session"
    SESSION_REFRESH_EACH_REQUEST = True

    # ------------------------------------------------------------------
    # CSRF (Flask-WTF)
    # ------------------------------------------------------------------
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
    # HTTPS est le mode nominal ; le client de test parle en HTTP local et
    # CSRF reste vérifié indépendamment du transport.
    WTF_CSRF_SSL_STRICT = False

    # ------------------------------------------------------------------
    # En-têtes de sécurité (Flask-Talisman) — voir app.py.
    # HTTPS obligatoire par défaut ; désactivation explicite : FORCE_HTTPS=0.
    TALISMAN_FORCE_HTTPS = _env_flag("FORCE_HTTPS", True)

    # ------------------------------------------------------------------
    # Stockage
    # ------------------------------------------------------------------
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")       # fichiers chiffrés uniquement
    KEYS_FOLDER = os.path.join(BASE_DIR, "keys")            # clés privées/publiques utilisateurs
    CERT_FOLDER = os.path.join(BASE_DIR, "certs")           # certificats X.509 + AC locale
    SECRETS_FOLDER = os.path.join(BASE_DIR, "secrets")      # clé maître, secret de session
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024                   # 16 Mo

    ALLOWED_EXTENSIONS = {"txt", "pdf", "png", "jpg", "jpeg", "gif", "docx", "xlsx"}

    # Signature binaire des types autorisés (contrôle du contenu, pas seulement
    # de l'extension fournie par le client).
    MAGIC_SIGNATURES = {
        "pdf": (b"%PDF-",),
        "png": (b"\x89PNG\r\n\x1a\n",),
        "jpg": (b"\xff\xd8\xff",),
        "jpeg": (b"\xff\xd8\xff",),
        "gif": (b"GIF87a", b"GIF89a"),
        "docx": (b"PK\x03\x04",),
        "xlsx": (b"PK\x03\x04",),
    }

    # ------------------------------------------------------------------
    # Cryptographie
    # ------------------------------------------------------------------
    RSA_KEY_SIZE = 3072                # RSA-PSS 3072 bits (≈128 bits de sécurité)
    AES_KEY_SIZE = 32                  # AES-256
    GCM_NONCE_SIZE = 12                # 96 bits, jamais réutilisé
    CERT_VALIDITY_DAYS = 90
    CA_VALIDITY_DAYS = 3650
    CERT_CLOCK_SKEW = timedelta(minutes=1)

    # Argon2id — paramètres OWASP (memory ≥ 64 MiB, time ≥ 3, parallelism 1)
    ARGON2_TIME_COST = 3
    ARGON2_MEMORY_COST = 64 * 1024     # 64 MiB
    ARGON2_PARALLELISM = 1
    ARGON2_HASH_LEN = 32
    ARGON2_SALT_LEN = 16

    # ------------------------------------------------------------------
    # Authentification
    # ------------------------------------------------------------------
    LOGIN_ATTEMPT_LIMIT = 5            # 5 échecs → verrouillage
    LOGIN_ATTEMPT_TIMEOUT = 5 * 60     # durée du verrouillage (secondes)
    PASSWORD_MIN_LENGTH = 12

    # ------------------------------------------------------------------
    # Clé maître : protège les clés privées RSA au repos (AES-256-GCM)
    # ------------------------------------------------------------------
    MASTER_KEY = _load_or_create_key(
        os.path.join(
            os.environ.get("SECRETS_DIR", os.path.join(BASE_DIR, "secrets")),
            "master.key",
        )
    )

    @classmethod
    def init_app(cls, app) -> None:
        """Crée les dossiers de travail au démarrage."""
        for folder in (cls.UPLOAD_FOLDER, cls.KEYS_FOLDER, cls.CERT_FOLDER, cls.SECRETS_FOLDER):
            os.makedirs(folder, exist_ok=True)


class TestConfig(Config):
    """Configuration utilisée par la suite de tests (répertoires temporaires).

    Les tests utilisent le client Flask en HTTP local : les contraintes HTTPS
    sont désactivées ici uniquement, jamais dans ``Config``.
    """

    TESTING = True
    WTF_CSRF_ENABLED = False
    SERVER_NAME = "localhost.localdomain"
    TALISMAN_FORCE_HTTPS = False
    SESSION_COOKIE_SECURE = False
