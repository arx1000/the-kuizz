"""Génération et protection des clés RSA.

Choix de conception (conforme au cahier des charges)
---------------------------------------------------
Les clés privées RSA ne sont **jamais** écrites en clair ni versionnées. Chaque
clé privée utilisateur est chiffrée avec AES-256-GCM sous une *clé de chiffrement
de clé* (KEK) de 32 octets **dérivée du mot de passe** de l'utilisateur avec
Argon2id (``argon2.low_level.hash_secret_raw``, sel aléatoire de 128 bits propre
à chaque compte, paramètres OWASP).

Conséquence : sans le mot de passe, la clé privée reste illisible, même si le
disque est volé. Pour signer au moment du dépôt sans redemander le mot de passe,
la KEK est conservée uniquement en mémoire du processus Flask (``key_vault``)
après authentification ; elle n'est jamais écrite sur disque, ni dans la session,
ni dans un journal. Un redémarrage du serveur efface ce cache et impose une
nouvelle connexion.

La clé privée de l'AC locale est, elle, chiffrée avec la clé maître
(``secrets/master.key``, permissions 0600, exclue de Git) : l'AC n'a pas de mot
de passe utilisateur et doit pouvoir signer les certificats au démarrage.
"""

import os
import threading

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from config import Config
from security.crypto import decrypt_aes_gcm, encrypt_aes_gcm, generate_nonce

_MAGIC = b"SSK2"                       # SecureShare Key v2 (KEK dérivée du mot de passe)
_AAD = b"secure-share-private-key-v2"


# ----------------------------------------------------------------------
# Dérivation de la KEK — Argon2id
# ----------------------------------------------------------------------
def new_kek_salt() -> bytes:
    """Sel aléatoire de 128 bits, stocké en base avec le compte."""
    return os.urandom(Config.ARGON2_SALT_LEN)


def derive_kek(password: str, salt: bytes) -> bytes:
    """Dérive une clé de 256 bits depuis le mot de passe (Argon2id, OWASP)."""
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=Config.ARGON2_TIME_COST,
        memory_cost=Config.ARGON2_MEMORY_COST,
        parallelism=Config.ARGON2_PARALLELISM,
        hash_len=Config.AES_KEY_SIZE,
        type=Type.ID,
    )


# ----------------------------------------------------------------------
# Cache process-local des KEK déverrouillées
# ----------------------------------------------------------------------
class KeyVault:
    """Conserve les KEK en mémoire après connexion (jamais persistées).

    Ce cache est vidé à l'arrêt du processus et à chaque redémarrage de
    l'application. Il n'est ni sérialisé, ni journalisé, ni exposé par une route.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._keys: dict[int, bytes] = {}

    def set(self, user_id: int, kek: bytes) -> None:
        with self._lock:
            self._keys[int(user_id)] = kek

    def get(self, user_id: int) -> bytes | None:
        with self._lock:
            return self._keys.get(int(user_id))

    def pop(self, user_id: int) -> None:
        with self._lock:
            self._keys.pop(int(user_id), None)

    def clear(self) -> None:
        with self._lock:
            self._keys.clear()


key_vault = KeyVault()


# ----------------------------------------------------------------------
# Clés RSA
# ----------------------------------------------------------------------
def generate_rsa_keypair(key_size: int | None = None):
    """Paire RSA (3072 bits par défaut)."""
    key_size = key_size or Config.RSA_KEY_SIZE
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return private_key, private_key.public_key()


def _private_pem(private_key) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def encrypt_private_key(private_key, wrapping_key: bytes) -> bytes:
    """Chiffre la clé privée (PKCS#8 PEM) avec AES-256-GCM sous ``wrapping_key``."""
    pem = _private_pem(private_key)
    nonce = generate_nonce()
    return _MAGIC + nonce + encrypt_aes_gcm(wrapping_key, nonce, pem, _AAD)


def save_private_key(private_key, path: str, wrapping_key: bytes) -> None:
    """Écrit la clé privée chiffrée, avec permissions restreintes (0600)."""
    blob = encrypt_private_key(private_key, wrapping_key)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(blob)


def load_private_key(path: str, wrapping_key: bytes):
    """Déchiffre et charge la clé privée RSA.

    Lève ``cryptography.exceptions.InvalidTag`` si la clé de déchiffrement est
    incorrecte (mot de passe erroné ou fichier altéré).
    """
    with open(path, "rb") as handle:
        blob = handle.read()

    if not blob.startswith(_MAGIC):
        raise ValueError("Format de clé privée non reconnu (fichier en clair ?).")

    body = blob[len(_MAGIC):]
    nonce, ciphertext = body[: Config.GCM_NONCE_SIZE], body[Config.GCM_NONCE_SIZE:]
    pem = decrypt_aes_gcm(wrapping_key, nonce, ciphertext, _AAD)
    return serialization.load_pem_private_key(pem, password=None)


def save_public_key(public_key, path: str) -> None:
    pem = public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(pem)


def load_public_key(path: str):
    with open(path, "rb") as handle:
        return serialization.load_pem_public_key(handle.read())
