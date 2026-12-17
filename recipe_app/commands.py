import click
from email_validator import EmailNotValidError, validate_email
from sqlalchemy.exc import IntegrityError

from recipe_app import db
from recipe_app.passwords import hash_password


def register_cli_commands(app):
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
        from recipe_app.auth import USERNAME_RE
        from recipe_app.models import User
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
        admin = User(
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
