"""Primitives cryptographiques — AES-256-GCM, RSA-OAEP, RSA-PSS, SHA-256.

Toutes les opérations passent par la bibliothèque PyCA/cryptography ; aucun
algorithme n'est réimplémenté à la main.
"""

import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from config import Config


# ----------------------------------------------------------------------
# Empreintes
# ----------------------------------------------------------------------
def sha256_digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def constant_time_equal(left: str, right: str) -> bool:
    """Comparaison en temps constant (évite les attaques temporelles)."""
    return hmac.compare_digest(left.encode(), right.encode())


# ----------------------------------------------------------------------
# AES-256-GCM
# ----------------------------------------------------------------------
def generate_aes_key() -> bytes:
    return AESGCM.generate_key(bit_length=Config.AES_KEY_SIZE * 8)


def generate_nonce() -> bytes:
    """Nonce aléatoire de 96 bits, unique pour chaque chiffrement."""
    return os.urandom(Config.GCM_NONCE_SIZE)


def encrypt_aes_gcm(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Retourne ``ciphertext || tag`` (le tag GCM fait 128 bits)."""
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt_aes_gcm(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """Lève ``InvalidTag`` si le contenu ou l'AAD a été modifié."""
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


# ----------------------------------------------------------------------
# Enveloppe de clé — RSA-OAEP/SHA-256
# ----------------------------------------------------------------------
def wrap_key(public_key, key: bytes) -> bytes:
    return public_key.encrypt(
        key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def unwrap_key(private_key, wrapped: bytes) -> bytes:
    return private_key.decrypt(
        wrapped,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


# ----------------------------------------------------------------------
# Signature — RSA-PSS sur l'empreinte SHA-256 (schéma « prehashed »)
# ----------------------------------------------------------------------
def sign_digest(private_key, digest: bytes) -> bytes:
    return private_key.sign(
        digest,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
        Prehashed(hashes.SHA256()),
    )


def verify_digest(public_key, signature: bytes, digest: bytes) -> bool:
    try:
        public_key.verify(
            signature,
            digest,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
            Prehashed(hashes.SHA256()),
        )
        return True
    except Exception:
        return False


# ----------------------------------------------------------------------
# Clés publiques
# ----------------------------------------------------------------------
def public_key_pem(public_key) -> bytes:
    return public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
