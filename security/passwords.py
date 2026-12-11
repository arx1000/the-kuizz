"""Hachage et politique de mots de passe — Argon2id (recommandations OWASP)."""

import re

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from config import Config

# Paramètres Argon2id : memory ≥ 64 MiB, time ≥ 3, parallelism = 1.
_hasher = PasswordHasher(
    time_cost=Config.ARGON2_TIME_COST,
    memory_cost=Config.ARGON2_MEMORY_COST,
    parallelism=Config.ARGON2_PARALLELISM,
    hash_len=Config.ARGON2_HASH_LEN,
    salt_len=Config.ARGON2_SALT_LEN,
)

_COMMON_PASSWORDS = {
    "password", "motdepasse", "123456789", "azertyuiop", "qwertyuiop",
    "password123", "admin12345", "iloveyou", "securite123",
}


def hash_password(password: str) -> str:
    """Retourne une chaîne PHC Argon2id (sel aléatoire de 128 bits inclus)."""
    return _hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    """Vérification en temps constant ; toute erreur renvoie False."""
    try:
        return _hasher.verify(stored_hash, password)
    except (VerifyMismatchError, InvalidHashError, ValueError, TypeError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    """True si le hash a été produit avec des paramètres plus faibles."""
    try:
        return _hasher.check_needs_rehash(stored_hash)
    except (InvalidHashError, ValueError):
        return True


def validate_password_policy(password: str, username: str = "", email: str = "") -> list[str]:
    """Politique de mot de passe. Retourne la liste des violations (vide si valide)."""
    errors: list[str] = []

    if len(password) < Config.PASSWORD_MIN_LENGTH:
        errors.append(f"Le mot de passe doit contenir au moins {Config.PASSWORD_MIN_LENGTH} caractères.")

    classes = sum(
        bool(pattern.search(password))
        for pattern in (re.compile(r"[a-z]"), re.compile(r"[A-Z]"), re.compile(r"\d"), re.compile(r"[^A-Za-z0-9]"))
    )
    if classes < 3:
        errors.append("Le mot de passe doit mélanger au moins 3 types : minuscules, majuscules, chiffres, symboles.")

    lowered = password.lower()
    if password.lower() in _COMMON_PASSWORDS:
        errors.append("Ce mot de passe est trop courant.")
    if username and username.lower() in lowered:
        errors.append("Le mot de passe ne doit pas contenir le nom d'utilisateur.")
    if email:
        local_part = email.split("@", 1)[0].lower()
        if len(local_part) >= 4 and local_part in lowered:
            errors.append("Le mot de passe ne doit pas contenir l'adresse e-mail.")

    return errors
