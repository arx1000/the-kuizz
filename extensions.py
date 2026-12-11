"""Extensions Flask partagées (initialisées dans la fabrique d'application)."""

from flask_login import LoginManager
from flask_talisman import Talisman
from flask_wtf.csrf import CSRFProtect

login_manager = LoginManager()
csrf = CSRFProtect()
talisman = Talisman()
