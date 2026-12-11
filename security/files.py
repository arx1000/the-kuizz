"""Validation et stockage des fichiers téléversés.

Règles appliquées :
  * liste blanche d'extensions ;
  * contrôle du contenu réel (signature binaire / encodage) et pas seulement du
    type MIME annoncé par le navigateur, qui est trivialement falsifiable ;
  * nom de stockage aléatoire (UUID4) : aucun chemin fourni par le client n'est
    utilisé, ce qui élimine les traversées ``../`` ;
  * écriture du chiffré uniquement, permissions 0600, hors racine web.
"""

import os
import uuid

from config import Config


class UploadError(Exception):
    """Erreur de validation d'un téléversement (message destiné à l'utilisateur)."""


def sanitize_original_filename(filename: str) -> str:
    """Nom d'affichage sûr : pas de chemin, pas de caractères de contrôle."""
    if not filename:
        raise UploadError("Aucun fichier sélectionné.")

    # Certains navigateurs envoient le chemin complet (anciens IE) : on ne garde
    # que le dernier composant, quel que soit le séparateur.
    base = filename.replace("\\", "/").split("/")[-1].strip()
    base = "".join(ch for ch in base if ch.isprintable() and ch != "\x00")

    if base in {"", ".", ".."}:
        raise UploadError("Nom de fichier invalide.")
    if len(base) > 120:
        stem, dot, ext = base.rpartition(".")
        base = (stem[: 120 - len(ext) - 1] + dot + ext) if dot else base[:120]
    return base


def extension_of(filename: str) -> str:
    if "." not in filename:
        raise UploadError("Le fichier doit avoir une extension.")
    return filename.rsplit(".", 1)[1].lower()


def _looks_like(extension: str, data: bytes) -> bool:
    signatures = Config.MAGIC_SIGNATURES.get(extension)
    if not signatures:
        # .txt : contenu texte UTF-8 exigé
        if extension == "txt":
            try:
                data.decode("utf-8-sig")
                return True
            except UnicodeDecodeError:
                return False
        return True
    return any(data.startswith(signature) for signature in signatures)


def validate_upload(filename: str, data: bytes, declared_mimetype: str | None = None) -> tuple[str, str]:
    """Valide un téléversement. Retourne ``(nom_sûr, extension)`` ou lève UploadError."""
    safe_name = sanitize_original_filename(filename)
    extension = extension_of(safe_name)

    if extension not in Config.ALLOWED_EXTENSIONS:
        allowed = ", ".join(sorted(Config.ALLOWED_EXTENSIONS))
        raise UploadError(f"Extension non autorisée. Types acceptés : {allowed}.")

    if not data:
        raise UploadError("Le fichier est vide.")

    if len(data) > Config.MAX_CONTENT_LENGTH:
        raise UploadError("Fichier trop volumineux (limite : 16 Mo).")

    if not _looks_like(extension, data):
        raise UploadError(
            "Le contenu du fichier ne correspond pas à son extension "
            "(type MIME falsifié ou fichier corrompu)."
        )

    # Le MIME annoncé ne sert qu'à détecter une incohérence flagrante.
    if declared_mimetype and declared_mimetype.startswith("application/x-") and extension == "txt":
        raise UploadError("Type MIME incohérent avec l'extension.")

    return safe_name, extension


def new_storage_name() -> str:
    """Identifiant de stockage aléatoire (UUID4 sans tirets)."""
    return uuid.uuid4().hex


def store_ciphertext(folder: str, storage_name: str, blob: bytes) -> str:
    """Écrit le chiffré avec des permissions restrictives et retourne son chemin."""
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, f"{storage_name}.bin")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(blob)
    return path


def read_ciphertext(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()
