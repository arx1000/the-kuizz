"""Journal d'audit chaîné.

Chaque entrée contient le hash de la précédente : toute suppression ou
modification d'une ligne intermédiaire casse la chaîne et devient détectable
(« journal infalsifiable » — piste bonus du cahier des charges).

Aucune donnée sensible (mot de passe, clé, contenu de fichier) n'est journalisée.
"""

import hashlib
import json
from datetime import datetime


def _digest(prev_hash: str, payload: dict) -> str:
    serialized = json.dumps(payload, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256((prev_hash + serialized).encode("utf-8")).hexdigest()


def log_event(action: str, details: dict | None = None, user_id: int | None = None,
              ip_address: str | None = None, commit: bool = True):
    """Ajoute une entrée au journal. Retourne l'entrée créée (ou None en cas d'échec)."""
    from models import AuditLog, db

    try:
        last = db.session.query(AuditLog).order_by(AuditLog.id.desc()).first()
        prev_hash = last.entry_hash if last else "0" * 64
        timestamp = datetime.utcnow()

        clean_details = None
        if details:
            # On ne journalise jamais de secret, même par erreur d'appel.
            forbidden = {"password", "mot_de_passe", "key", "wrapped_key", "token", "secret"}
            clean_details = {
                k: v for k, v in details.items() if k.lower() not in forbidden
            }

        entry_hash = _digest(
            prev_hash,
            {
                "user_id": user_id,
                "action": action,
                "details": clean_details,
                "timestamp": timestamp.isoformat(),
                "ip": ip_address,
            },
        )

        entry = AuditLog(
            user_id=user_id,
            action=action,
            details=json.dumps(clean_details, ensure_ascii=False) if clean_details else None,
            ip_address=ip_address,
            timestamp=timestamp,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        db.session.add(entry)
        if commit:
            db.session.commit()
        else:
            db.session.flush()
        return entry
    except Exception:
        db.session.rollback()
        return None


def verify_chain() -> tuple[bool, int]:
    """Vérifie l'intégrité de tout le journal. Retourne ``(valide, nb_entrées)``."""
    from models import AuditLog, db

    previous = "0" * 64
    count = 0
    for entry in db.session.query(AuditLog).order_by(AuditLog.id.asc()).all():
        details = json.loads(entry.details) if entry.details else None
        expected = _digest(
            previous,
            {
                "user_id": entry.user_id,
                "action": entry.action,
                "details": details,
                "timestamp": entry.timestamp.isoformat(),
                "ip": entry.ip_address,
            },
        )
        if entry.prev_hash != previous or entry.entry_hash != expected:
            return False, count
        previous = entry.entry_hash
        count += 1
    return True, count
