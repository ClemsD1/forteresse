import os
from pathlib import Path

from cryptography.fernet import Fernet
from flask import Flask
from flask_login import LoginManager
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_session import Session
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

from recipe_app.error_handlers import register_error_handlers
from recipe_app.request_security import _origin_key, register_request_security
from recipe_app.security import decode_data_key

db = SQLAlchemy()
csrf = CSRFProtect()
login_manager = LoginManager()
limiter = Limiter(key_func=get_remote_address, default_limits=[])
server_sessions = Session()
login_manager.login_view = "auth.login"
login_manager.login_message = "Connectez-vous pour continuer."
login_manager.login_message_category = "info"


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        FERNET_KEY=os.environ.get("FERNET_KEY"),
        DATA_ENCRYPTION_KEY=os.environ.get("DATA_ENCRYPTION_KEY"),
        DATA_ENCRYPTION_OLD_KEY=os.environ.get("DATA_ENCRYPTION_OLD_KEY") or None,
        PUBLIC_ORIGIN=os.environ.get("PUBLIC_ORIGIN") or None,
        TRUST_PROXY=os.environ.get("TRUST_PROXY", "false").lower() == "true",
        DEBUG=False,
        RATELIMIT_STORAGE_URI=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
        SESSION_TYPE="sqlalchemy",
        SESSION_SQLALCHEMY=db,
        SESSION_SQLALCHEMY_TABLE="server_sessions",
        SESSION_PERMANENT=True,
        SQLALCHEMY_DATABASE_URI=os.environ.get(
            "DATABASE_URL", "sqlite:///" + str(Path(app.instance_path) / "atelier.sqlite")
        ),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        MAX_CONTENT_LENGTH=4 * 1024 * 1024,
        UPLOAD_FOLDER=os.environ.get("UPLOAD_FOLDER", str(Path(app.root_path).parent / "uploads")),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true").lower() == "true",
        REMEMBER_COOKIE_HTTPONLY=True,
        REMEMBER_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 7,
    )
    if test_config:
        app.config.update(test_config)
    _validate_configuration(app)

    if app.config["TRUST_PROXY"]:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    limiter.init_app(app)
    server_sessions.init_app(app)

    from recipe_app import models
    from recipe_app.auth import admin_bp, auth_bp
    from recipe_app.docs import docs_bp, swagger_assets_bp
    from recipe_app.main import main_bp
    from recipe_app.recipes import recipes_bp
    from recipe_app.commands import register_cli_commands

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(admin_bp, url_prefix="/auth")
    app.register_blueprint(recipes_bp, url_prefix="/recettes")
    app.register_blueprint(docs_bp)
    app.register_blueprint(swagger_assets_bp)

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(models.User, int(user_id))

    register_request_security(app)
    register_error_handlers(app)
    register_cli_commands(app)

    @app.context_processor
    def inject_template_values():
        return {"recipe_categories": models.RECIPE_CATEGORIES}

    return app


def _validate_configuration(app):
    if app.config["PUBLIC_ORIGIN"] and _origin_key(app.config["PUBLIC_ORIGIN"]) is None:
        raise RuntimeError("PUBLIC_ORIGIN doit être une origine HTTP(S) valide.")
    if app.config["TESTING"]:
        from uuid import uuid4

        app.config["SESSION_SQLALCHEMY_TABLE"] = f"server_sessions_test_{uuid4().hex}"
    if (
        not app.config.get("SECRET_KEY")
        or not app.config.get("FERNET_KEY")
        or not app.config.get("DATA_ENCRYPTION_KEY")
    ):
        raise RuntimeError(
            "SECRET_KEY, FERNET_KEY et DATA_ENCRYPTION_KEY doivent être configurées."
        )
    try:
        Fernet(app.config["FERNET_KEY"].encode("ascii"))
    except (ValueError, UnicodeEncodeError) as error:
        raise RuntimeError("FERNET_KEY doit être une clé Fernet valide.") from error
    try:
        decode_data_key(app.config["DATA_ENCRYPTION_KEY"])
        if app.config["DATA_ENCRYPTION_OLD_KEY"]:
            decode_data_key(app.config["DATA_ENCRYPTION_OLD_KEY"])
    except ValueError as error:
        raise RuntimeError(str(error)) from error
