"""Point d'entrée Vercel pour l'application « Partage sécurisé ».

Vercel exécute le code dans une fonction serverless : seul ``/tmp`` est
inscriptible. Ce module adapte donc l'application, sans modifier ses sources :

* ``SECRETS_DIR`` / ``DATABASE_URL`` sont positionnés **avant** l'import de
  ``config`` (ces valeurs sont lues à la définition de la classe) ;
* les dossiers d'upload, de clés et de certificats sont redirigés vers ``/tmp``
  avant la création de l'application ;
* ``FORCE_HTTPS`` est désactivé car TLS est terminé par le proxy Vercel (sinon
  Talisman boucle en redirection, faute de ``ProxyFix`` dans l'application).

Conséquence assumée : les données (SQLite, fichiers chiffrés, clés, CA) sont
éphémères et propres à chaque instance. C'est un déploiement de démonstration,
pas la production décrite dans ``online/DEPLOY.md``.
"""

import logging
import os
import secrets
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# SURCHARGE_LOCALE permet de tester ce fichier hors de Vercel (Windows n'a pas /tmp).
TMP_ROOT = os.environ.get("SURCHARGE_LOCALE") or os.path.join("/tmp", "secureshare")
for _sub in ("instance", "uploads", "keys", "certs", "secrets"):
    os.makedirs(os.path.join(TMP_ROOT, _sub), exist_ok=True)

# --- Variables lues pendant la définition de config.Config -----------------
os.environ.setdefault("SECRETS_DIR", os.path.join(TMP_ROOT, "secrets"))
os.environ.setdefault(
    "DATABASE_URL",
    "sqlite:///" + os.path.join(TMP_ROOT, "instance", "secure_share.db"),
)
os.environ.setdefault("FORCE_HTTPS", "0")   # TLS terminé par Vercel
if not os.environ.get("SECRET_KEY"):
    # Repli uniquement pour que le déploiement démarre : une valeur aléatoire
    # change à chaque instance et invalide les sessions. En production, définir
    # SECRET_KEY dans les variables d'environnement du projet Vercel.
    os.environ["SECRET_KEY"] = secrets.token_hex(32)
    logging.getLogger(__name__).warning(
        "SECRET_KEY absente : clé aléatoire générée pour cette instance."
    )

import config  # noqa: E402  (doit venir après les variables d'environnement)

config.Config.UPLOAD_FOLDER = os.path.join(TMP_ROOT, "uploads")
config.Config.KEYS_FOLDER = os.path.join(TMP_ROOT, "keys")
config.Config.CERT_FOLDER = os.path.join(TMP_ROOT, "certs")
config.Config.SECRETS_FOLDER = os.path.join(TMP_ROOT, "secrets")

from app import create_app  # noqa: E402

app = create_app()

# Alias attendu par certains adaptateurs WSGI de Vercel.
application = app
