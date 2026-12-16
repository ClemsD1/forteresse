import os
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import click
from flask import Flask, abort, jsonify, render_template, request
from flask_login import LoginManager, current_user
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_session import Session
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFError, CSRFProtect
from cryptography.fernet import Fernet
from sqlalchemy.exc import IntegrityError
from werkzeug.middleware.proxy_fix import ProxyFix

from recipe_app.passwords import hash_password
from recipe_app.security import decode_data_key

db = SQLAlchemy()
csrf = CSRFProtect()
login_manager = LoginManager()
limiter = Limiter(key_func=get_remote_address, default_limits=[])
server_sessions = Session()
login_manager.login_view = "auth.login"
login_manager.login_message = "Connectez-vous pour continuer."
login_manager.login_message_category = "info"


def _origin_key(origin):
    try:
        parsed = urlsplit(origin)
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme not in {"http", "https"}
        or parsed.hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        return None
    effective_port = port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme.lower(), parsed.hostname.lower(), effective_port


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
    if app.config["PUBLIC_ORIGIN"] and _origin_key(app.config["PUBLIC_ORIGIN"]) is None:
        raise RuntimeError("PUBLIC_ORIGIN doit être une origine HTTP(S) valide.")
    if app.config["TESTING"]:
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
    from recipe_app.main import main_bp
    from recipe_app.recipes import recipes_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(admin_bp, url_prefix="/auth")
    app.register_blueprint(recipes_bp, url_prefix="/recettes")

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(models.User, int(user_id))

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; object-src 'none'; base-uri 'self'; "
            "frame-ancestors 'none'; form-action 'self'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000"
            )
        return response

    @app.before_request
    def verify_request_origin():
        if request.method not in app.config["WTF_CSRF_METHODS"]:
            return
        origin = request.headers.get("Origin")
        if origin is None:
            return
        expected_origin = app.config["PUBLIC_ORIGIN"] or request.host_url
        if _origin_key(origin) != _origin_key(expected_origin):
            abort(403)

    @app.errorhandler(CSRFError)
    def csrf_error(error):
        if request.path.startswith("/recettes/api/"):
            return jsonify(error="csrf_invalid", message="Jeton CSRF invalide ou expiré."), 400
        return render_template("error.html", title="Formulaire expiré", message=error.description), 400

    @app.errorhandler(400)
    def bad_request(error):
        message = getattr(error, "description", "La requête ne peut pas être traitée.")
        if request.path.startswith("/recettes/api/"):
            return jsonify(error="bad_request", message=message), 400
        return render_template("error.html", title="Requête invalide", message=message), 400

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template("403.html"), 403

    @app.errorhandler(413)
    def file_too_large(_error):
        message = "Le fichier est trop volumineux. La limite est de 4 Mo."
        if request.path.startswith("/recettes/api/"):
            return jsonify(error="file_too_large", message=message), 413
        return render_template("error.html", title="Fichier trop volumineux", message=message), 413

    @app.errorhandler(404)
    def not_found(_error):
        if request.path.startswith("/recettes/api/"):
            return jsonify(error="not_found", message="Ressource introuvable."), 404
        return render_template(
            "error.html", title="Page introuvable", message="Cette page n'existe pas (ou plus)."
        ), 404

    @app.errorhandler(500)
    def internal_server_error(_error):
        message = "Un problème inattendu est survenu. Veuillez réessayer plus tard."
        if request.path.startswith("/recettes/api/"):
            return jsonify(error="internal_server_error", message=message), 500
        return render_template("error.html", title="Erreur interne", message=message), 500

    @app.errorhandler(429)
    def too_many_requests(_error):
        message = "Trop de tentatives de connexion. Réessayez dans une minute."
        if request.path.startswith("/recettes/api/"):
            return jsonify(error="too_many_requests", message=message), 429
        return render_template("error.html", title="Trop de tentatives", message=message), 429

    @app.cli.command("init-db")
    def init_db_command():
        """Create the database tables."""
        db.create_all()
        click.echo("Base de données initialisée.")

    @app.cli.command("rotate-data-encryption")
    def rotate_data_encryption():
        """Re-encrypt all stored email and TOTP values with the current AES key."""
        from recipe_app.models import TotpFactor, User
        from recipe_app.security import (
            decrypt_totp_secret,
            encrypt_email,
            encrypt_totp_secret,
        )

        try:
            users = User.query.all()
            factors = TotpFactor.query.all()
            for user in users:
                user.email_encrypted = encrypt_email(user.email)
            for factor in factors:
                if factor.secret_encrypted:
                    factor.secret_encrypted = encrypt_totp_secret(
                        decrypt_totp_secret(factor.secret_encrypted)
                    )
                if factor.pending_secret_encrypted:
                    factor.pending_secret_encrypted = encrypt_totp_secret(
                        decrypt_totp_secret(factor.pending_secret_encrypted)
                    )
            db.session.commit()
        except Exception:
            db.session.rollback()
            raise
        click.echo(
            f"Chiffrement renouvelé : {len(users)} e-mail(s), "
            f"{sum(bool(f.secret_encrypted) + bool(f.pending_secret_encrypted) for f in factors)} "
            "secret(s) TOTP."
        )

    @app.cli.command("create-admin")
    @click.option("--email", prompt=True)
    @click.option("--username", prompt=True)
    @click.password_option()
    def create_admin(email, username, password):
        """Create the first administrator account."""
        from email_validator import EmailNotValidError, validate_email

        from recipe_app.auth import USERNAME_RE
        from recipe_app.security import email_fingerprint, encrypt_email, normalize_email

        try:
            normalized_email = validate_email(
                normalize_email(email), check_deliverability=False
            ).normalized.lower()
        except EmailNotValidError as error:
            raise click.ClickException("Saisissez une adresse e-mail valide.") from error
        if not USERNAME_RE.fullmatch(username.strip()):
            raise click.ClickException("Le pseudo doit respecter le format autorisé.")
        if not 12 <= len(password) <= 128:
            raise click.ClickException("Le mot de passe doit contenir entre 12 et 128 caractères.")
        admin = models.User(
            email_encrypted=encrypt_email(normalized_email),
            email_lookup=email_fingerprint(normalized_email),
            username=username.strip(),
            password_hash=hash_password(password),
            role="admin",
        )
        db.session.add(admin)
        try:
            db.session.commit()
        except IntegrityError as error:
            db.session.rollback()
            raise click.ClickException("Cet e-mail ou ce nom d'utilisateur est déjà utilisé.") from error
        click.echo(f"Compte administrateur créé pour {admin.username}.")

    @app.context_processor
    def inject_template_values():
        return {"recipe_categories": models.RECIPE_CATEGORIES}

    return app
