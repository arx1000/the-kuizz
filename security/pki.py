"""PKI locale — autorité de certification, émission et vérification de certificats.

L'AC racine est auto-signée et créée au premier démarrage. Sa clé privée est
chiffrée avec la clé maître (voir ``security/keys.py``) et n'est jamais exposée
par l'application. Les certificats utilisateurs contiennent leur clé publique,
leur identité (CN + e-mail) et sont signés par l'AC.
"""

import os
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from config import Config
from security.keys import load_private_key, save_private_key

CA_KEY_FILENAME = "ca_private.pem"
CA_CERT_FILENAME = "ca_cert.pem"

_ORG = "SecureShare Local PKI"
_COUNTRY = "TN"


def _name(common_name: str, organization: str = _ORG) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, _COUNTRY),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


def ca_paths(cert_dir: str | None = None) -> tuple[str, str]:
    cert_dir = cert_dir or Config.CERT_FOLDER
    return (
        os.path.join(cert_dir, CA_KEY_FILENAME),
        os.path.join(cert_dir, CA_CERT_FILENAME),
    )


def _naive_utc(value: datetime) -> datetime:
    """Ramène un datetime (naïf ou UTC) à un datetime naïf comparable."""
    if value.tzinfo is not None:
        return value.replace(tzinfo=None)
    return value


def cert_not_before(cert: x509.Certificate) -> datetime:
    """Début de validité (UTC naïf), sans utiliser les propriétés dépréciées."""
    value = getattr(cert, "not_valid_before_utc", None)
    return _naive_utc(value) if value is not None else cert.not_valid_before


def cert_not_after(cert: x509.Certificate) -> datetime:
    """Fin de validité (UTC naïf)."""
    value = getattr(cert, "not_valid_after_utc", None)
    return _naive_utc(value) if value is not None else cert.not_valid_after


def ensure_ca(cert_dir: str | None = None, master_key: bytes | None = None):
    """Charge l'AC locale, ou la crée si absente. Retourne ``(clé privée, certificat)``."""
    from security.keys import generate_rsa_keypair

    master_key = master_key or Config.MASTER_KEY
    key_path, cert_path = ca_paths(cert_dir)
    os.makedirs(os.path.dirname(key_path), exist_ok=True)

    if os.path.exists(key_path) and os.path.exists(cert_path):
        return load_private_key(key_path, master_key), load_certificate(cert_path)

    private_key, public_key = generate_rsa_keypair()
    now = datetime.utcnow()

    subject = _name("SecureShare Local Root CA")
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=Config.CA_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )
    ca_cert = builder.sign(private_key, hashes.SHA256())

    save_private_key(private_key, key_path, master_key)
    save_certificate(ca_cert, cert_path)
    return private_key, ca_cert


def issue_user_certificate(ca_key, ca_cert, user_public_key, username: str, email: str,
                           days: int | None = None, not_before: datetime | None = None,
                           not_after: datetime | None = None) -> x509.Certificate:
    """Émet un certificat X.509 pour un utilisateur (signé par l'AC locale).

    ``not_before`` / ``not_after`` permettent de fabriquer un certificat expiré
    pour les tests de détection (aucune utilisation en production).
    """
    now = datetime.utcnow()
    start = not_before or (now - timedelta(minutes=1))
    end = not_after or (start + timedelta(days=days or Config.CERT_VALIDITY_DAYS))

    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(username))
        .issuer_name(ca_cert.subject)
        .public_key(user_public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,   # non-répudiation
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.EMAIL_PROTECTION]
            ),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(user_public_key), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
            critical=False,
        )
    )
    return builder.sign(ca_key, hashes.SHA256())


def verify_certificate(cert: x509.Certificate, ca_cert: x509.Certificate,
                       expected_username: str | None = None,
                       now: datetime | None = None) -> tuple[bool, str]:
    """Vérifie la chaîne, la validité temporelle et l'identité.

    Retourne ``(True, "Certificat valide")`` ou ``(False, raison_explicite)``.
    """
    now = now or datetime.utcnow()

    # 1) Signature par l'AC connue
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except Exception:
        return False, "Certificat non approuvé : signé par une AC inconnue ou falsifié."

    # 2) Période de validité
    starts, ends = cert_not_before(cert), cert_not_after(cert)
    if now < starts:
        return False, "Certificat pas encore valide."
    if now > ends:
        return False, f"Certificat expiré depuis le {ends:%d/%m/%Y}."

    # 3) Identité attendue
    if expected_username:
        common_names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        candidate = common_names[0].value if common_names else ""
        if candidate != expected_username:
            return False, "Identité du certificat incorrecte (CN inattendu)."

    # 4) Usage de la clé
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not usage.digital_signature:
            return False, "Certificat inutilisable : usage « signature numérique » absent."
    except x509.ExtensionNotFound:
        return False, "Certificat invalide : extension KeyUsage absente."

    return True, "Certificat valide"


def save_certificate(cert: x509.Certificate, path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(cert.public_bytes(serialization.Encoding.PEM))


def load_certificate(path: str) -> x509.Certificate:
    with open(path, "rb") as handle:
        return x509.load_pem_x509_certificate(handle.read())


def certificate_fingerprint(cert: x509.Certificate) -> str:
    digest = cert.fingerprint(hashes.SHA256())
    return ":".join(f"{byte:02X}" for byte in digest)
