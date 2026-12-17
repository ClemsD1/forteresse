import base64
import io
import re
import secrets
import time
from pathlib import Path

import pyotp
import qrcode
from flask import Blueprint, abort, current_app, flash, make_response, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from flask_limiter.util import get_remote_address
from email_validator import EmailNotValidError, validate_email
from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError

from recipe_app import db, limiter, login_manager
from recipe_app.models import RecoveryCode, TotpFactor, User
from recipe_app.passwords import (
    DUMMY_PASSWORD_HASH,
    hash_password,
    password_needs_rehash,
    verify_password,
)
from recipe_app.security import (
    decrypt_totp_secret,
    email_fingerprint,
    encrypt_email,
    encrypt_totp_secret,
    is_safe_redirect_target,
    normalize_email,
)

auth_bp = Blueprint("auth", __name__)
admin_bp = Blueprint("admin", __name__)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,40}$")


@admin_bp.before_request
def require_admin():
    if not current_user.is_authenticated:
        return login_manager.unauthorized()
    if current_user.role != "admin":
        abort(403)


def _login_account_key():
    return email_fingerprint(request.form.get("email", ""))


def _failed_login(response):
    return response.status_code == 401


def _failed_second_factor(response):
    return response.status_code in {400, 401}


def _mfa_account_key():
    return email_fingerprint(f"mfa:{session.get('_mfa_user_id', '')}")


def _totp_account_key():
    return email_fingerprint(f"totp:{current_user.get_id() if current_user.is_authenticated else ''}")


def _regenerate_session():
    if not session:
        session["_session_rotation"] = True
    current_app.session_interface.regenerate(session)
    session.pop("_session_rotation", None)


@auth_bp.route("/inscription", methods=["GET", "POST"])
@limiter.limit(
    "20 per minute",
    key_func=get_remote_address,
    methods=["POST"],
)
@limiter.limit(
    "5 per minute",
    key_func=_login_account_key,
    methods=["POST"],
)
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = normalize_email(request.form.get("email", ""))
        password = request.form.get("password", "")
        confirmation = request.form.get("password_confirmation", "")
        errors = []
        if not USERNAME_RE.fullmatch(username):
            errors.append("Le pseudo doit contenir 3 à 40 lettres, chiffres, tirets ou underscores.")
        try:
            email = validate_email(email, check_deliverability=False).normalized.lower()
        except EmailNotValidError:
            errors.append("Saisissez une adresse e-mail valide.")
        if not 12 <= len(password) <= 128:
            errors.append("Le mot de passe doit contenir entre 12 et 128 caractères.")
        if password != confirmation:
            errors.append("Les mots de passe ne correspondent pas.")
        if errors:
            for error in errors:
                flash(error, "error")
            return render_template("auth/register.html"), 400

        user = User(
            username=username,
            email_encrypted=encrypt_email(email),
            email_lookup=email_fingerprint(email),
            password_hash=hash_password(password),
        )
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Cette adresse e-mail ou ce pseudo est déjà utilisé.", "error")
            return render_template("auth/register.html"), 409
        _regenerate_session()
        login_user(user)
        flash("Bienvenue à L'Atelier ! Votre compte est prêt.", "success")
        return redirect(url_for("main.index"))
    return render_template("auth/register.html")


@auth_bp.route("/connexion", methods=["GET", "POST"])
@limiter.limit(
    "20 per minute",
    key_func=get_remote_address,
    methods=["POST"],
    deduct_when=_failed_login,
)
@limiter.limit(
    "5 per minute",
    key_func=_login_account_key,
    methods=["POST"],
    deduct_when=_failed_login,
)
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    next_url = request.args.get("next") or request.form.get("next")
    if request.method == "POST":
        email = normalize_email(request.form.get("email", ""))
        password = request.form.get("password", "")
        user = User.query.filter_by(email_lookup=email_fingerprint(email)).first()
        if len(password) > 128:
            flash("Adresse e-mail ou mot de passe incorrect.", "error")
            return render_template("auth/login.html", next_url=next_url), 401

        if user is None:
            verify_password(DUMMY_PASSWORD_HASH, password)
            flash("Adresse e-mail ou mot de passe incorrect.", "error")
            return render_template("auth/login.html", next_url=next_url), 401

        if not verify_password(user.password_hash, password):
            flash("Adresse e-mail ou mot de passe incorrect.", "error")
            return render_template("auth/login.html", next_url=next_url), 401
        if password_needs_rehash(user.password_hash):
            user.password_hash = hash_password(password)
            db.session.commit()
        factor = db.session.get(TotpFactor, user.id)
        if factor and factor.enabled:
            _regenerate_session()
            session.clear()
            session.permanent = True
            session["_mfa_user_id"] = user.id
            session["_mfa_started_at"] = time.time()
            session["_mfa_next_url"] = next_url
            session["_mfa_remember"] = request.form.get("remember") == "on"
            return redirect(url_for("auth.verify_totp_login"))
        _regenerate_session()
        login_user(user, remember=request.form.get("remember") == "on", fresh=True)
        destination = next_url if is_safe_redirect_target(next_url) else url_for("main.index")
        return redirect(destination)
    return render_template("auth/login.html", next_url=next_url)


def _normalize_recovery_code(code):
    normalized = re.sub(r"[-\s]", "", code).upper()
    return normalized if re.fullmatch(r"[A-F0-9]{16}", normalized) else None


def _consume_recovery_code(user_id, submitted_code):
    normalized = _normalize_recovery_code(submitted_code)
    if normalized is None:
        return False
    records = RecoveryCode.query.filter_by(user_id=user_id).order_by(RecoveryCode.id).all()
    for record in records:
        if verify_password(record.code_hash, normalized):
            result = db.session.execute(
                delete(RecoveryCode).where(RecoveryCode.id == record.id)
            )
            db.session.commit()
            return result.rowcount == 1
    return False


def _verify_second_factor(user, submitted_code):
    factor = db.session.get(TotpFactor, user.id)
    if factor is None or not factor.enabled:
        return False
    if factor.secret_encrypted and re.fullmatch(r"\d{6}", submitted_code):
        secret = decrypt_totp_secret(factor.secret_encrypted)
        if pyotp.TOTP(secret).verify(submitted_code, valid_window=1):
            return True
    return _consume_recovery_code(user.id, submitted_code)


def _render_totp_setup(factor, status=200):
    qr_data_url = None
    pending_secret = None
    if (
        factor
        and not factor.enabled
        and factor.pending_secret_encrypted
        and factor.pending_expires_at
        and factor.pending_expires_at > int(time.time())
    ):
        pending_secret = decrypt_totp_secret(factor.pending_secret_encrypted)
        uri = pyotp.TOTP(pending_secret).provisioning_uri(
            name=current_user.email,
            issuer_name="L'Atelier",
        )
        image = qrcode.make(uri)
        image_buffer = io.BytesIO()
        image.save(image_buffer, format="PNG")
        qr_data_url = "data:image/png;base64," + base64.b64encode(
            image_buffer.getvalue()
        ).decode("ascii")
    response = make_response(
        render_template(
            "auth/totp_setup.html",
            factor=factor,
            qr_data_url=qr_data_url,
            pending_secret=pending_secret,
        ),
        status,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def _format_recovery_code(code):
    return "-".join(code[index:index + 4] for index in range(0, len(code), 4))


@auth_bp.route("/connexion/verification", methods=["GET", "POST"])
@limiter.limit(
    "20 per minute",
    key_func=get_remote_address,
    methods=["POST"],
    deduct_when=_failed_second_factor,
)
@limiter.limit(
    "5 per minute",
    key_func=_mfa_account_key,
    methods=["POST"],
    deduct_when=_failed_second_factor,
)
def verify_totp_login():
    user_id = session.get("_mfa_user_id")
    started_at = session.get("_mfa_started_at")
    age = time.time() - started_at if isinstance(started_at, (int, float)) else None
    if not isinstance(user_id, int) or age is None or age < 0 or age > 300:
        session.clear()
        session.permanent = True
        flash("La vérification a expiré. Reconnectez-vous.", "error")
        return redirect(url_for("auth.login"))
    user = db.session.get(User, user_id)
    factor = db.session.get(TotpFactor, user_id)
    if user is None or factor is None or not factor.enabled:
        session.clear()
        session.permanent = True
        flash("La vérification n'est plus disponible. Reconnectez-vous.", "error")
        return redirect(url_for("auth.login"))
    if request.method == "POST" and not _verify_second_factor(
        user, request.form.get("code", "").strip()
    ):
        flash("Code de vérification incorrect.", "error")
        return render_template("auth/totp_challenge.html"), 401
    if request.method == "POST":
        remember = bool(session.get("_mfa_remember"))
        next_url = session.get("_mfa_next_url")
        _regenerate_session()
        session.clear()
        session.permanent = True
        login_user(user, remember=remember, fresh=True)
        destination = next_url if is_safe_redirect_target(next_url) else url_for("main.index")
        return redirect(destination)
    return render_template("auth/totp_challenge.html")


@auth_bp.get("/totp")
@login_required
def totp_setup():
    factor = db.session.get(TotpFactor, current_user.id)
    return _render_totp_setup(factor)


@auth_bp.post("/totp/activer")
@login_required
@limiter.limit(
    "20 per minute",
    key_func=get_remote_address,
    methods=["POST"],
    deduct_when=_failed_second_factor,
)
@limiter.limit(
    "5 per minute",
    key_func=_totp_account_key,
    methods=["POST"],
    deduct_when=_failed_second_factor,
)
def start_totp_enrollment():
    factor = db.session.get(TotpFactor, current_user.id)
    password = request.form.get("password", "")
    if len(password) > 128 or not verify_password(
        current_user.password_hash, password
    ):
        flash("Mot de passe incorrect.", "error")
        return _render_totp_setup(factor, 401)
    if factor is None:
        factor = TotpFactor(user_id=current_user.id)
        db.session.add(factor)
    if factor.enabled:
        flash("La double authentification est déjà activée.", "info")
        return redirect(url_for("auth.totp_setup"))
    secret = pyotp.random_base32()
    factor.pending_secret_encrypted = encrypt_totp_secret(secret)
    factor.pending_expires_at = int(time.time()) + 600
    db.session.commit()
    return redirect(url_for("auth.totp_setup"))


@auth_bp.post("/totp/confirmer")
@login_required
@limiter.limit(
    "20 per minute",
    key_func=get_remote_address,
    methods=["POST"],
    deduct_when=_failed_second_factor,
)
@limiter.limit(
    "5 per minute",
    key_func=_totp_account_key,
    methods=["POST"],
    deduct_when=_failed_second_factor,
)
def confirm_totp_enrollment():
    factor = db.session.get(TotpFactor, current_user.id)
    if (
        factor is None
        or factor.enabled
        or not factor.pending_secret_encrypted
        or not factor.pending_expires_at
        or factor.pending_expires_at <= int(time.time())
    ):
        flash("La configuration a expiré. Recommencez l'activation.", "error")
        return redirect(url_for("auth.totp_setup"))
    secret = decrypt_totp_secret(factor.pending_secret_encrypted)
    code = request.form.get("code", "").strip()
    if not re.fullmatch(r"\d{6}", code) or not pyotp.TOTP(secret).verify(
        code, valid_window=1
    ):
        flash("Code invalide. Scannez le QR code puis réessayez.", "error")
        return _render_totp_setup(factor, 400)

    backup_codes = [secrets.token_hex(8).upper() for _ in range(10)]
    factor.secret_encrypted = factor.pending_secret_encrypted
    factor.pending_secret_encrypted = None
    factor.pending_expires_at = None
    factor.enabled = True
    db.session.add_all(
        RecoveryCode(user_id=current_user.id, code_hash=hash_password(code))
        for code in backup_codes
    )
    db.session.commit()
    response = make_response(
        render_template(
            "auth/totp_backup_codes.html",
            backup_codes=[_format_recovery_code(code) for code in backup_codes],
        )
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@auth_bp.post("/totp/desactiver")
@login_required
@limiter.limit(
    "20 per minute",
    key_func=get_remote_address,
    methods=["POST"],
    deduct_when=_failed_second_factor,
)
@limiter.limit(
    "5 per minute",
    key_func=_totp_account_key,
    methods=["POST"],
    deduct_when=_failed_second_factor,
)
def disable_totp():
    factor = db.session.get(TotpFactor, current_user.id)
    password = request.form.get("password", "")
    code = request.form.get("code", "").strip()
    valid_password = len(password) <= 128 and verify_password(
        current_user.password_hash, password
    )
    if (
        factor is None
        or not factor.enabled
        or not valid_password
        or not _verify_second_factor(current_user, code)
    ):
        flash("Mot de passe ou code de vérification incorrect.", "error")
        return _render_totp_setup(factor, 401)
    db.session.delete(factor)
    RecoveryCode.query.filter_by(user_id=current_user.id).delete(
        synchronize_session=False
    )
    db.session.commit()
    flash("La double authentification a été désactivée.", "success")
    return redirect(url_for("auth.totp_setup"))


@auth_bp.post("/deconnexion")
@login_required
def logout():
    logout_user()
    _regenerate_session()
    session.clear()
    session.permanent = True
    flash("Vous êtes déconnecté·e.", "info")
    return redirect(url_for("main.index"))


def _revoke_user_sessions(user_id):
    session_interface = current_app.session_interface
    session_model = session_interface.sql_session_model
    stored_sessions = db.session.query(
        session_model.session_id, session_model.data
    ).all()
    session_ids = []
    for session_id, serialized_data in stored_sessions:
        if not serialized_data:
            continue
        data = session_interface.serializer.decode(serialized_data)
        if str(user_id) in {
            str(data.get("_user_id", "")),
            str(data.get("_mfa_user_id", "")),
        }:
            session_ids.append(session_id)
    if session_ids:
        db.session.query(session_model).filter(
            session_model.session_id.in_(session_ids)
        ).delete(synchronize_session=False)


def _avatar_file_path(filename):
    if not filename:
        return None
    if not re.fullmatch(r"[a-f0-9]{32}\.webp", filename):
        raise RuntimeError("Le nom de fichier avatar en base est invalide.")
    return Path(current_app.config["UPLOAD_FOLDER"]) / filename


@auth_bp.route("/profil", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        image = request.files.get("avatar")
        if image and image.filename:
            from recipe_app.uploads import save_avatar

            try:
                new_filename = save_avatar(image)
            except ValueError as error:
                flash(str(error), "error")
                return render_template("auth/profile.html"), 400
            old_filename = current_user.avatar_filename
            current_user.avatar_filename = new_filename
            db.session.commit()
            if old_filename:
                old_path = Path(current_app.config["UPLOAD_FOLDER"]) / old_filename
                if old_path.is_file():
                    old_path.unlink()
            flash("Votre avatar a été mis à jour.", "success")
        else:
            flash("Choisissez une image à envoyer.", "error")
            return render_template("auth/profile.html"), 400
        return redirect(url_for("auth.profile"))
    return render_template("auth/profile.html")


@auth_bp.post("/supprimer-compte")
@login_required
def delete_account():
    user_id = current_user.id
    password = request.form.get("password", "")
    confirmation = request.form.get("confirmation", "")
    if (
        len(password) > 128
        or not verify_password(current_user.password_hash, password)
        or confirmation != "SUPPRIMER"
    ):
        flash("Mot de passe incorrect ou confirmation manquante.", "error")
        return render_template("auth/profile.html"), 401

    avatar_path = _avatar_file_path(current_user.avatar_filename)
    _revoke_user_sessions(user_id)
    db.session.execute(delete(TotpFactor).where(TotpFactor.user_id == user_id))
    db.session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))
    db.session.delete(current_user._get_current_object())
    db.session.commit()

    if avatar_path is not None:
        avatar_path.unlink(missing_ok=True)

    remember_cookie = current_app.config.get(
        "REMEMBER_COOKIE_NAME", "remember_token"
    ) in request.cookies
    logout_user()
    session.clear()
    if remember_cookie:
        session["_remember"] = "clear"
    _regenerate_session()
    flash(
        "Votre compte et les données associées ont été supprimés.",
        "success",
    )
    return redirect(url_for("main.index"))


def _send_avatar(filename, *, as_attachment):
    from flask import abort, current_app, send_from_directory

    if not re.fullmatch(r"[a-f0-9]{32}\.webp", filename):
        abort(404)
    return send_from_directory(
        current_app.config["UPLOAD_FOLDER"],
        filename,
        mimetype="image/webp",
        as_attachment=as_attachment,
    )


@auth_bp.get("/avatar/<filename>")
def avatar(filename):
    return _send_avatar(filename, as_attachment=False)


@auth_bp.get("/avatar/<filename>/download")
def download_avatar(filename):
    return _send_avatar(filename, as_attachment=True)


@admin_bp.get("/admin", endpoint="index")
def admin_dashboard():
    from recipe_app.models import Recipe

    users = User.query.order_by(User.created_at.desc()).limit(100).all()
    recipes = Recipe.query.order_by(Recipe.created_at.desc()).limit(100).all()
    return render_template("auth/admin.html", users=users, recipes=recipes)


@admin_bp.post("/admin/recettes/<int:recipe_id>/supprimer")
def delete_recipe(recipe_id):
    from recipe_app.models import Recipe

    recipe = db.session.get(Recipe, recipe_id)
    if recipe is None:
        abort(404)
    db.session.delete(recipe)
    db.session.commit()
    flash("La recette a été supprimée.", "success")
    return redirect(url_for("admin.index"))
