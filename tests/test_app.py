import base64
import os
import re
import tempfile
import time
import unittest
from io import BytesIO

import pyotp
from argon2 import PasswordHasher
from cryptography.fernet import Fernet
from PIL import Image
from werkzeug.security import generate_password_hash

os.environ.setdefault("SECRET_KEY", "test-secret-key-that-is-long-enough")
os.environ.setdefault("FERNET_KEY", Fernet.generate_key().decode())
os.environ.setdefault(
    "DATA_ENCRYPTION_KEY",
    base64.urlsafe_b64encode(os.urandom(32)).decode(),
)

from recipe_app import create_app, db
from recipe_app.models import Comment, Recipe, RecoveryCode, TotpFactor, User
from recipe_app.security import (
    decrypt_email,
    decrypt_totp_secret,
    email_fingerprint,
    encrypt_email,
    encrypt_totp_secret,
)


class AtelierAppTests(unittest.TestCase):
    def setUp(self):
        self.uploads = tempfile.TemporaryDirectory()
        self.app = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "SQLALCHEMY_DATABASE_URI": "sqlite://",
                "UPLOAD_FOLDER": self.uploads.name,
                "SECRET_KEY": "test-secret-key-that-is-long-enough",
                "FERNET_KEY": Fernet.generate_key().decode(),
                "SESSION_COOKIE_SECURE": False,
            }
        )
        self.client = self.app.test_client()
        with self.app.app_context():
            db.create_all()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()
        self.uploads.cleanup()

    def register(self, username, email):
        return self.client.post(
            "/auth/inscription",
            data={
                "username": username,
                "email": email,
                "password": "un-mot-de-passe-solide-123",
                "password_confirmation": "un-mot-de-passe-solide-123",
            },
            follow_redirects=True,
        )

    def create_recipe(self, title="Soupe du marché"):
        return self.client.post(
            "/recettes/nouvelle",
            data={
                "title": title,
                "description": "Une soupe simple et réconfortante pour le soir.",
                "ingredients": "2 carottes\n1 oignon\n1 litre de bouillon",
                "instructions": "Éplucher les légumes.\nLes cuire dans le bouillon.",
                "category": "Plat",
                "prep_minutes": "35",
                "servings": "4",
            },
            follow_redirects=False,
        )

    def enable_totp(self, username="camille", email="camille@example.fr"):
        self.register(username, email)
        self.client.post(
            "/auth/totp/activer",
            data={"password": "un-mot-de-passe-solide-123"},
        )
        with self.app.app_context():
            factor = TotpFactor.query.one()
            secret = decrypt_totp_secret(factor.pending_secret_encrypted)
        response = self.client.post(
            "/auth/totp/confirmer",
            data={"code": pyotp.TOTP(secret).now()},
        )
        self.assertEqual(response.status_code, 200)
        backup_codes = re.findall(rb"<code>([A-F0-9-]+)</code>", response.data)
        self.assertEqual(len(backup_codes), 10)
        return secret, [code.decode("ascii") for code in backup_codes]

    def test_registration_encrypts_email_and_recipe_is_public_json(self):
        response = self.register("camille", "Camille@exemple.fr")
        self.assertEqual(response.status_code, 200)
        with self.app.app_context():
            user = User.query.one()
            self.assertEqual(user.email, "camille@exemple.fr")
            self.assertNotIn(b"camille@exemple.fr", user.email_encrypted)
        created = self.create_recipe()
        self.assertEqual(created.status_code, 302)
        result = self.client.get("/recettes/api/recipes?q=Soupe")
        self.assertEqual(result.status_code, 200)
        payload = result.get_json()
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["data"][0]["author"], "camille")
        missing_recipe = self.client.get("/recettes/api/recipes/9999")
        self.assertEqual(missing_recipe.status_code, 404)
        self.assertEqual(missing_recipe.mimetype, "application/json")

    def test_openapi_documents_every_application_route_and_swagger_ui_is_available(self):
        response = self.client.get("/openapi.json")
        self.assertEqual(response.status_code, 200)
        specification = response.get_json()
        response.close()
        self.assertEqual(specification["openapi"], "3.0.3")

        documented_routes = {
            (path, method.upper())
            for path, operations in specification["paths"].items()
            for method in operations
        }
        registered_routes = set()
        for rule in self.app.url_map.iter_rules():
            if rule.endpoint in {"static", "swagger_ui.show"}:
                continue
            path = re.sub(r"<(?:[^:>]+:)?([^>]+)>", r"{\1}", rule.rule)
            registered_routes.update(
                (path, method)
                for method in rule.methods - {"HEAD", "OPTIONS"}
            )
        self.assertEqual(documented_routes, registered_routes)

        for operations in specification["paths"].values():
            for operation in operations.values():
                self.assertTrue(operation["summary"])
                self.assertTrue(operation["responses"])

        docs = self.client.get("/docs/")
        self.assertEqual(docs.status_code, 200)
        self.assertIn(b"swagger-ui-bundle.js", docs.data)
        docs_csp = docs.headers["Content-Security-Policy"]
        self.assertIn("style-src 'self' 'unsafe-inline'", docs_csp)
        self.assertIn("script-src 'self'", docs_csp)
        docs.close()
        home = self.client.get("/")
        self.assertNotIn(
            "unsafe-inline", home.headers["Content-Security-Policy"]
        )
        home.close()
        swagger_config = self.client.get("/static/js/swagger-ui-init.js")
        self.assertEqual(swagger_config.status_code, 200)
        self.assertIn(b"/openapi.json", swagger_config.data)
        swagger_config.close()
        swagger_bundle = self.client.get("/swagger-assets/swagger-ui-bundle.js")
        self.assertEqual(swagger_bundle.status_code, 200)
        swagger_bundle.close()

    def test_documented_demo_accounts_can_register(self):
        accounts = (
            ("alice", "alice@example.com"),
            ("bruno", "bruno@example.com"),
        )
        for username, email in accounts:
            response = self.app.test_client().post(
                "/auth/inscription",
                data={
                    "username": username,
                    "email": email,
                    "password": "un-mot-de-passe-solide-123",
                    "password_confirmation": "un-mot-de-passe-solide-123",
                },
                follow_redirects=True,
            )
            self.assertEqual(response.status_code, 200)
        with self.app.app_context():
            self.assertEqual(
                [user.username for user in User.query.order_by(User.username).all()],
                ["alice", "bruno"],
            )

    def test_aes_gcm_encrypts_email_and_totp_with_distinct_nonces(self):
        with self.app.app_context():
            first_email = encrypt_email("camille@example.fr")
            second_email = encrypt_email("camille@example.fr")
            encrypted_totp = encrypt_totp_secret("JBSWY3DPEHPK3PXP")

            self.assertTrue(first_email.startswith(b"AESGCM1:"))
            self.assertTrue(encrypted_totp.startswith(b"AESGCM1:"))
            self.assertNotEqual(first_email, second_email)
            self.assertNotIn(b"camille@example.fr", first_email)
            self.assertEqual(decrypt_email(first_email), "camille@example.fr")
            self.assertEqual(decrypt_totp_secret(encrypted_totp), "JBSWY3DPEHPK3PXP")
            self.assertEqual(
                email_fingerprint("Camille@example.fr"),
                email_fingerprint("camille@example.fr"),
            )

    def test_legacy_fernet_ciphertexts_remain_readable(self):
        with self.app.app_context():
            fernet = Fernet(self.app.config["FERNET_KEY"].encode("ascii"))
            legacy_email = fernet.encrypt(b"camille@example.fr")
            legacy_totp = fernet.encrypt(b"totp-v1:JBSWY3DPEHPK3PXP")

            self.assertEqual(decrypt_email(legacy_email), "camille@example.fr")
            self.assertEqual(decrypt_totp_secret(legacy_totp), "JBSWY3DPEHPK3PXP")

    def test_rotation_command_reencrypts_legacy_email_and_totp(self):
        self.register("camille", "camille@example.fr")
        with self.app.app_context():
            fernet = Fernet(self.app.config["FERNET_KEY"].encode("ascii"))
            user = User.query.one()
            user.email_encrypted = fernet.encrypt(b"camille@example.fr")
            db.session.add(
                TotpFactor(
                    user_id=user.id,
                    secret_encrypted=fernet.encrypt(b"totp-v1:JBSWY3DPEHPK3PXP"),
                    pending_secret_encrypted=fernet.encrypt(b"totp-v1:KRSXG5DSNFXGOIDB"),
                )
            )
            db.session.commit()

        result = self.app.test_cli_runner().invoke(args=["rotate-data-encryption"])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("1 e-mail(s)", result.output)
        self.assertIn("2 secret(s) TOTP", result.output)
        with self.app.app_context():
            user = User.query.one()
            factor = TotpFactor.query.one()
            self.assertTrue(user.email_encrypted.startswith(b"AESGCM1:"))
            self.assertEqual(user.email, "camille@example.fr")
            self.assertTrue(factor.secret_encrypted.startswith(b"AESGCM1:"))
            self.assertTrue(factor.pending_secret_encrypted.startswith(b"AESGCM1:"))

    def test_rotation_command_uses_old_aes_key_during_rotation(self):
        self.register("camille", "camille@example.fr")
        with self.app.app_context():
            old_key = self.app.config["DATA_ENCRYPTION_KEY"]
            user = User.query.one()
            user.email_encrypted = encrypt_email("camille@example.fr")
            db.session.commit()
        new_key = base64.urlsafe_b64encode(os.urandom(32)).decode()
        self.app.config["DATA_ENCRYPTION_KEY"] = new_key
        self.app.config["DATA_ENCRYPTION_OLD_KEY"] = old_key

        result = self.app.test_cli_runner().invoke(args=["rotate-data-encryption"])

        self.assertEqual(result.exit_code, 0, result.output)
        with self.app.app_context():
            encrypted_email = User.query.one().email_encrypted
            self.assertEqual(decrypt_email(encrypted_email), "camille@example.fr")
            self.assertTrue(encrypted_email.startswith(b"AESGCM1:"))
            self.app.config["DATA_ENCRYPTION_OLD_KEY"] = None
            self.assertEqual(decrypt_email(encrypted_email), "camille@example.fr")

    def test_privacy_page_explains_data_and_marks_missing_contact(self):
        response = self.client.get("/confidentialite")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"CONTACT", response.data)
        self.assertIn(b"sept jours", response.data)
        self.assertIn("jusqu'à", response.data.decode("utf-8"))

    def test_passwords_use_argon2id_and_authentication_works_without_logging_them(self):
        password = "un-mot-de-passe-solide-123"
        with self.assertNoLogs(level="DEBUG"):
            self.assertEqual(
                self.register("camille", "camille@example.fr").status_code, 200
            )
            with self.app.app_context():
                stored_hash = User.query.one().password_hash
            self.assertTrue(stored_hash.startswith("$argon2id$"))
            self.assertNotIn(password, stored_hash)
            self.assertTrue(PasswordHasher().verify(stored_hash, password))

            second_client = self.app.test_client()
            second_registration = second_client.post(
                "/auth/inscription",
                data={
                    "username": "bruno",
                    "email": "bruno@example.fr",
                    "password": password,
                    "password_confirmation": password,
                },
            )
            self.assertEqual(second_registration.status_code, 302)
            with self.app.app_context():
                hashes = [
                    user.password_hash for user in User.query.order_by(User.username).all()
                ]
            self.assertNotEqual(hashes[0], hashes[1])

            with self.client.session_transaction() as session:
                session.clear()
            rejected = self.client.post(
                "/auth/connexion",
                data={"email": "camille@example.fr", "password": "mauvais-mot-de-passe"},
            )
            self.assertEqual(rejected.status_code, 401)
            login = self.client.post(
                "/auth/connexion",
                data={"email": "camille@example.fr", "password": password},
            )
            self.assertEqual(login.status_code, 302)
            self.assertEqual(self.client.get("/auth/profil").status_code, 200)
            self.assertEqual(self.client.post("/auth/deconnexion").status_code, 302)
            self.assertEqual(self.client.get("/auth/profil").status_code, 302)

    def test_totp_enrollment_encrypts_secret_and_hashes_recovery_codes(self):
        self.register("camille", "camille@example.fr")
        self.assertEqual(self.client.get("/auth/totp").status_code, 200)
        with self.app.app_context():
            self.assertEqual(TotpFactor.query.count(), 0)

        refused_start = self.client.post("/auth/totp/activer")
        self.assertEqual(refused_start.status_code, 401)
        started = self.client.post(
            "/auth/totp/activer",
            data={"password": "un-mot-de-passe-solide-123"},
        )
        self.assertEqual(started.status_code, 302)
        setup_page = self.client.get("/auth/totp")
        self.assertEqual(setup_page.status_code, 200)
        self.assertIn(b"data:image/png;base64,", setup_page.data)
        self.assertEqual(setup_page.headers.get("Cache-Control"), "no-store")
        with self.app.app_context():
            factor = TotpFactor.query.one()
            encrypted_pending_secret = factor.pending_secret_encrypted
            secret = decrypt_totp_secret(encrypted_pending_secret)
            self.assertNotIn(secret.encode("ascii"), encrypted_pending_secret)

        invalid = self.client.post(
            "/auth/totp/confirmer", data={"code": "not-a-code"}
        )
        self.assertEqual(invalid.status_code, 400)
        with self.app.app_context():
            self.assertFalse(db.session.get(TotpFactor, 1).enabled)
            self.assertEqual(RecoveryCode.query.count(), 0)

        response = self.client.post(
            "/auth/totp/confirmer",
            data={"code": pyotp.TOTP(secret).now()},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        backup_codes = re.findall(rb"<code>([A-F0-9-]+)</code>", response.data)
        self.assertEqual(len(backup_codes), 10)
        with self.app.app_context():
            factor = db.session.get(TotpFactor, 1)
            self.assertTrue(factor.enabled)
            self.assertIsNone(factor.pending_secret_encrypted)
            self.assertNotIn(secret.encode("ascii"), factor.secret_encrypted)
            self.assertEqual(RecoveryCode.query.count(), 10)
            self.assertTrue(
                all(
                    code.code_hash.startswith("$argon2id$")
                    for code in RecoveryCode.query.all()
                )
            )
            for displayed_code in backup_codes:
                self.assertNotIn(
                    displayed_code.replace(b"-", b"").decode("ascii"),
                    [code.code_hash for code in RecoveryCode.query.all()],
                )

    def test_totp_login_accepts_clock_tolerance_and_single_use_recovery_codes(self):
        secret, backup_codes = self.enable_totp()
        self.client.post("/auth/deconnexion")
        password = "un-mot-de-passe-solide-123"

        first_step = self.client.post(
            "/auth/connexion",
            data={"email": "camille@example.fr", "password": password},
        )
        self.assertEqual(first_step.status_code, 302)
        self.assertTrue(first_step.headers["Location"].endswith("/auth/connexion/verification"))
        self.assertEqual(self.client.get("/auth/profil").status_code, 302)
        with self.client.session_transaction() as session:
            self.assertNotIn("_user_id", session)
            self.assertIn("_mfa_user_id", session)

        tolerated_code = pyotp.TOTP(secret).at(int(time.time()) - 30)
        completed = self.client.post(
            "/auth/connexion/verification",
            data={"code": tolerated_code},
        )
        self.assertEqual(completed.status_code, 302)
        self.assertEqual(self.client.get("/auth/profil").status_code, 200)

        self.client.post("/auth/deconnexion")
        self.client.post(
            "/auth/connexion",
            data={"email": "camille@example.fr", "password": password},
        )
        recovery_login = self.client.post(
            "/auth/connexion/verification",
            data={"code": backup_codes[0]},
        )
        self.assertEqual(recovery_login.status_code, 302)
        with self.app.app_context():
            self.assertEqual(RecoveryCode.query.count(), 9)

        self.client.post("/auth/deconnexion")
        self.client.post(
            "/auth/connexion",
            data={"email": "camille@example.fr", "password": password},
        )
        reused_code = self.client.post(
            "/auth/connexion/verification",
            data={"code": backup_codes[0]},
        )
        self.assertEqual(reused_code.status_code, 401)
        self.assertEqual(self.client.get("/auth/profil").status_code, 302)

        recovery_login = self.client.post(
            "/auth/connexion/verification",
            data={"code": backup_codes[1]},
        )
        self.assertEqual(recovery_login.status_code, 302)
        disabled = self.client.post(
            "/auth/totp/desactiver",
            data={
                "password": password,
                "code": backup_codes[2],
            },
        )
        self.assertEqual(disabled.status_code, 302)
        with self.app.app_context():
            self.assertIsNone(db.session.get(TotpFactor, 1))
            self.assertEqual(RecoveryCode.query.count(), 0)

        self.client.post("/auth/deconnexion")
        password_login = self.client.post(
            "/auth/connexion",
            data={"email": "camille@example.fr", "password": password},
        )
        self.assertEqual(password_login.status_code, 302)
        self.assertEqual(self.client.get("/auth/profil").status_code, 200)

    def test_session_cookie_is_hardened_and_session_id_is_rotated_and_revoked(self):
        registration = self.client.post(
            "/auth/inscription",
            data={
                "username": "camille",
                "email": "camille@example.fr",
                "password": "un-mot-de-passe-solide-123",
                "password_confirmation": "un-mot-de-passe-solide-123",
            },
        )
        self.assertEqual(registration.status_code, 302)
        cookie = registration.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertIn("Expires=", cookie)

        with self.client.session_transaction() as session:
            registered_sid = session.sid

        session_interface = self.app.session_interface
        session_model = session_interface.sql_session_model
        key_prefix = session_interface.key_prefix
        with self.app.app_context():
            self.assertIsNotNone(
                session_model.query.filter_by(
                    session_id=f"{key_prefix}{registered_sid}"
                ).first()
            )

        logout = self.client.post("/auth/deconnexion")
        self.assertEqual(logout.status_code, 302)
        with self.client.session_transaction() as session:
            anonymous_sid = session.sid
            self.assertNotIn("_user_id", session)
        self.assertNotEqual(registered_sid, anonymous_sid)

        with self.app.app_context():
            self.assertIsNone(
                session_model.query.filter_by(
                    session_id=f"{key_prefix}{registered_sid}"
                ).first()
            )
            self.assertIsNotNone(
                session_model.query.filter_by(
                    session_id=f"{key_prefix}{anonymous_sid}"
                ).first()
            )

        login = self.client.post(
            "/auth/connexion",
            data={
                "email": "camille@example.fr",
                "password": "un-mot-de-passe-solide-123",
            },
        )
        self.assertEqual(login.status_code, 302)
        with self.client.session_transaction() as session:
            login_sid = session.sid
        self.assertNotEqual(anonymous_sid, login_sid)
        logout = self.client.post("/auth/deconnexion")
        self.assertEqual(logout.status_code, 302)
        with self.app.app_context():
            self.assertIsNone(
                session_model.query.filter_by(
                    session_id=f"{key_prefix}{login_sid}"
                ).first()
            )

    def test_account_deletion_removes_user_data_avatar_and_all_user_sessions(self):
        password = "un-mot-de-passe-solide-123"
        self.register("camille", "camille@example.fr")
        self.assertEqual(self.create_recipe("Recette de Camille").status_code, 302)
        with self.app.app_context():
            camille_id = User.query.filter_by(username="camille").one().id
            camille_recipe_id = Recipe.query.filter_by(user_id=camille_id).one().id

        image_bytes = BytesIO()
        Image.new("RGB", (16, 16), color="orange").save(image_bytes, format="PNG")
        image_bytes.seek(0)
        avatar_response = self.client.post(
            "/auth/profil",
            data={"avatar": (image_bytes, "photo.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(avatar_response.status_code, 302)
        with self.app.app_context():
            avatar_filename = db.session.get(User, camille_id).avatar_filename
        avatar_path = os.path.join(self.uploads.name, avatar_filename)
        self.assertTrue(os.path.isfile(avatar_path))

        other_client = self.app.test_client()
        other_client.post(
            "/auth/inscription",
            data={
                "username": "bruno",
                "email": "bruno@example.fr",
                "password": password,
                "password_confirmation": password,
            },
        )
        other_recipe_response = other_client.post(
            "/recettes/nouvelle",
            data={
                "title": "Recette de Bruno",
                "description": "Un plat partagé.",
                "ingredients": "Farine\nEau",
                "instructions": "Mélanger et cuire.",
                "category": "Plat",
                "prep_minutes": "20",
                "servings": "2",
            },
        )
        self.assertEqual(other_recipe_response.status_code, 302)
        with self.app.app_context():
            bruno_id = User.query.filter_by(username="bruno").one().id
            bruno_recipe_id = Recipe.query.filter_by(user_id=bruno_id).one().id

        self.client.post(
            f"/recettes/{bruno_recipe_id}/commentaires",
            data={"body": "Commentaire de Camille"},
        )
        other_client.post(
            f"/recettes/{camille_recipe_id}/commentaires",
            data={"body": "Commentaire de Bruno"},
        )

        another_camille_session = self.app.test_client()
        second_login = another_camille_session.post(
            "/auth/connexion",
            data={"email": "camille@example.fr", "password": password},
        )
        self.assertEqual(second_login.status_code, 302)

        with self.client.session_transaction() as current_session:
            current_session_id = current_session.sid
        with another_camille_session.session_transaction() as second_session:
            second_session_id = second_session.sid
        with other_client.session_transaction() as other_session:
            other_session_id = other_session.sid

        with self.app.app_context():
            db.session.add(
                TotpFactor(
                    user_id=camille_id,
                    secret_encrypted=b"encrypted-secret",
                    enabled=True,
                )
            )
            db.session.add(
                RecoveryCode(user_id=camille_id, code_hash="test-hash")
            )
            db.session.commit()

        pending_mfa_client = self.app.test_client()
        pending_mfa_login = pending_mfa_client.post(
            "/auth/connexion",
            data={"email": "camille@example.fr", "password": password},
        )
        self.assertEqual(pending_mfa_login.status_code, 302)
        with pending_mfa_client.session_transaction() as pending_session:
            self.assertEqual(pending_session["_mfa_user_id"], camille_id)
            pending_mfa_session_id = pending_session.sid

        with self.app.app_context():
            session_model = self.app.session_interface.sql_session_model
            session_interface = self.app.session_interface
            current_store_id = session_interface._get_store_id(current_session_id)
            second_store_id = session_interface._get_store_id(second_session_id)
            pending_mfa_store_id = session_interface._get_store_id(
                pending_mfa_session_id
            )
            other_store_id = session_interface._get_store_id(other_session_id)
            self.assertIsNotNone(
                session_model.query.filter_by(
                    session_id=current_store_id
                ).first()
            )
            self.assertIsNotNone(
                session_model.query.filter_by(
                    session_id=second_store_id
                ).first()
            )
            self.assertIsNotNone(
                session_model.query.filter_by(
                    session_id=pending_mfa_store_id
                ).first()
            )
            self.assertIsNotNone(
                session_model.query.filter_by(
                    session_id=other_store_id
                ).first()
            )
            self.assertEqual(User.query.count(), 2)
            self.assertEqual(Recipe.query.count(), 2)
            self.assertEqual(Comment.query.count(), 2)
            self.assertEqual(TotpFactor.query.count(), 1)
            self.assertEqual(RecoveryCode.query.count(), 1)

        deleted = self.client.post(
            "/auth/supprimer-compte",
            data={"password": password, "confirmation": "SUPPRIMER"},
        )

        self.assertEqual(deleted.status_code, 302)
        with self.app.app_context():
            self.assertIsNone(db.session.get(User, camille_id))
            self.assertIsNotNone(db.session.get(User, bruno_id))
            self.assertIsNone(db.session.get(Recipe, camille_recipe_id))
            self.assertIsNotNone(db.session.get(Recipe, bruno_recipe_id))
            self.assertEqual(User.query.count(), 1)
            self.assertEqual(Recipe.query.count(), 1)
            self.assertEqual(Comment.query.count(), 0)
            self.assertIsNone(db.session.get(TotpFactor, camille_id))
            self.assertEqual(RecoveryCode.query.count(), 0)
            self.assertIsNone(
                session_model.query.filter_by(
                    session_id=current_store_id
                ).first()
            )
            self.assertIsNone(
                session_model.query.filter_by(
                    session_id=second_store_id
                ).first()
            )
            self.assertIsNone(
                session_model.query.filter_by(
                    session_id=pending_mfa_store_id
                ).first()
            )
            self.assertIsNotNone(
                session_model.query.filter_by(
                    session_id=other_store_id
                ).first()
            )
        self.assertFalse(os.path.exists(avatar_path))
        self.assertEqual(
            another_camille_session.get("/auth/profil").status_code, 302
        )
        self.assertEqual(other_client.get("/auth/profil").status_code, 200)

    def test_account_deletion_requires_password_and_explicit_confirmation(self):
        self.register("camille", "camille@example.fr")

        wrong_password = self.client.post(
            "/auth/supprimer-compte",
            data={"password": "mauvais-mot-de-passe", "confirmation": "SUPPRIMER"},
        )
        wrong_confirmation = self.client.post(
            "/auth/supprimer-compte",
            data={
                "password": "un-mot-de-passe-solide-123",
                "confirmation": "supprimer",
            },
        )

        self.assertEqual(wrong_password.status_code, 401)
        self.assertEqual(wrong_confirmation.status_code, 401)
        with self.app.app_context():
            self.assertEqual(User.query.count(), 1)
        self.assertEqual(self.client.get("/auth/profil").status_code, 200)

    def test_session_cookie_is_secure_by_default(self):
        secure_app = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "SQLALCHEMY_DATABASE_URI": "sqlite://",
                "UPLOAD_FOLDER": self.uploads.name,
                "SECRET_KEY": "test-secret-key-that-is-long-enough",
                "FERNET_KEY": Fernet.generate_key().decode(),
            }
        )
        self.assertTrue(secure_app.config["SESSION_COOKIE_SECURE"])
        response = secure_app.test_client().post(
            "/auth/inscription",
            data={},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Secure", response.headers.get("Set-Cookie", ""))

    def test_hsts_is_sent_only_for_https_requests_from_the_trusted_proxy(self):
        proxy_app = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "TRUST_PROXY": True,
                "SQLALCHEMY_DATABASE_URI": "sqlite://",
                "UPLOAD_FOLDER": self.uploads.name,
                "SECRET_KEY": "test-secret-key-that-is-long-enough",
                "FERNET_KEY": Fernet.generate_key().decode(),
            }
        )
        with proxy_app.app_context():
            db.create_all()
        client = proxy_app.test_client()

        http_response = client.get("/")
        https_response = client.get(
            "/", headers={"X-Forwarded-Proto": "https"}
        )

        self.assertEqual(http_response.status_code, 200)
        self.assertNotIn("Strict-Transport-Security", http_response.headers)
        self.assertEqual(https_response.status_code, 200)
        self.assertEqual(
            https_response.headers.get("Strict-Transport-Security"),
            "max-age=31536000",
        )
        with proxy_app.app_context():
            db.drop_all()

    def test_legacy_password_hash_is_upgraded_after_successful_login(self):
        password = "un-mot-de-passe-solide-123"
        self.register("camille", "camille@example.fr")
        with self.app.app_context():
            user = User.query.one()
            user.password_hash = generate_password_hash(password)
            db.session.commit()
        with self.client.session_transaction() as session:
            session.clear()

        response = self.client.post(
            "/auth/connexion",
            data={"email": "camille@example.fr", "password": password},
        )

        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            stored_hash = User.query.one().password_hash
        self.assertTrue(stored_hash.startswith("$argon2id$"))
        self.assertTrue(PasswordHasher().verify(stored_hash, password))

    def test_admin_creation_uses_argon2id_without_printing_password(self):
        password = "un-mot-de-passe-solide-123"
        result = self.app.test_cli_runner().invoke(
            args=[
                "create-admin",
                "--email",
                "admin@example.fr",
                "--username",
                "admin",
                "--password",
                password,
            ]
        )

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertNotIn(password, result.output)
        with self.app.app_context():
            admin = User.query.one()
            stored_hash = admin.password_hash
            self.assertEqual(admin.role, "admin")
        self.assertTrue(stored_hash.startswith("$argon2id$"))
        self.assertTrue(PasswordHasher().verify(stored_hash, password))

    def test_admin_blueprint_denies_by_default_and_allows_only_admins(self):
        anonymous = self.client.get("/auth/admin")
        self.assertEqual(anonymous.status_code, 302)
        self.assertIn("/auth/connexion", anonymous.headers["Location"])

        self.register("alice", "alice@example.fr")
        self.assertEqual(self.create_recipe().status_code, 302)
        with self.app.app_context():
            self.assertEqual(User.query.filter_by(username="alice").one().role, "user")
            recipe_id = Recipe.query.one().id

        self.assertEqual(self.client.get("/auth/admin").status_code, 403)
        denied_delete = self.client.post(
            f"/auth/admin/recettes/{recipe_id}/supprimer"
        )
        self.assertEqual(denied_delete.status_code, 403)
        with self.app.app_context():
            self.assertIsNotNone(db.session.get(Recipe, recipe_id))

        result = self.app.test_cli_runner().invoke(
            args=[
                "create-admin",
                "--email",
                "admin@example.fr",
                "--username",
                "admin",
                "--password",
                "un-mot-de-passe-admin-123",
            ]
        )
        self.assertEqual(result.exit_code, 0, result.output)

        admin_client = self.app.test_client()
        login = admin_client.post(
            "/auth/connexion",
            data={
                "email": "admin@example.fr",
                "password": "un-mot-de-passe-admin-123",
            },
        )
        self.assertEqual(login.status_code, 302)
        self.assertEqual(admin_client.get("/auth/admin").status_code, 200)
        deleted = admin_client.post(
            f"/auth/admin/recettes/{recipe_id}/supprimer"
        )
        self.assertEqual(deleted.status_code, 302)
        with self.app.app_context():
            self.assertIsNone(db.session.get(Recipe, recipe_id))

    def test_only_recipe_owner_or_admin_can_edit_or_delete(self):
        self.register("alice", "alice@example.fr")
        self.assertEqual(self.create_recipe().status_code, 302)
        with self.client.session_transaction() as session:
            session.clear()
        self.register("bruno", "bruno@example.fr")
        with self.app.app_context():
            recipe_id = Recipe.query.one().id
        self.assertEqual(self.client.get(f"/recettes/{recipe_id}").status_code, 200)
        self.assertEqual(self.client.get(f"/recettes/{recipe_id}/modifier").status_code, 403)
        denied_edit = self.client.post(
            f"/recettes/{recipe_id}/modifier",
            data={"title": "Tentative de modification"},
        )
        self.assertEqual(denied_edit.status_code, 403)
        self.assertEqual(
            self.client.post(f"/recettes/{recipe_id}/supprimer").status_code, 403
        )
        self.assertEqual(self.client.get("/auth/admin").status_code, 403)
        with self.app.app_context():
            recipe = db.session.get(Recipe, recipe_id)
            self.assertIsNotNone(recipe)
            self.assertEqual(recipe.title, "Soupe du marché")

    def test_recipe_forms_ignore_a_forged_owner_id(self):
        self.register("alice", "alice@example.fr")
        with self.app.app_context():
            alice_id = User.query.filter_by(username="alice").one().id
        with self.client.session_transaction() as session:
            session.clear()
        self.register("bruno", "bruno@example.fr")
        with self.app.app_context():
            bruno_id = User.query.filter_by(username="bruno").one().id

        data = {
            "title": "Soupe de Bruno",
            "description": "Une soupe préparée avec les légumes du marché.",
            "ingredients": "2 carottes\n1 oignon\n1 litre de bouillon",
            "instructions": "Éplucher les légumes.\nLes cuire dans le bouillon.",
            "category": "Plat",
            "prep_minutes": "35",
            "servings": "4",
            "user_id": str(alice_id),
            "role": "admin",
        }
        created = self.client.post("/recettes/nouvelle", data=data)
        self.assertEqual(created.status_code, 302)
        with self.app.app_context():
            recipe = Recipe.query.one()
            recipe_id = recipe.id
            self.assertEqual(recipe.user_id, bruno_id)

        data["title"] = "Soupe de Bruno modifiée"
        edited = self.client.post(f"/recettes/{recipe_id}/modifier", data=data)
        self.assertEqual(edited.status_code, 302)
        with self.app.app_context():
            recipe = db.session.get(Recipe, recipe_id)
            self.assertEqual(recipe.user_id, bruno_id)
            self.assertEqual(recipe.title, "Soupe de Bruno modifiée")

    def test_registration_rejects_short_password(self):
        response = self.client.post(
            "/auth/inscription",
            data={
                "username": "camille",
                "email": "camille@example.fr",
                "password": "short",
                "password_confirmation": "short",
            },
        )
        self.assertEqual(response.status_code, 400)
        with self.app.app_context():
            self.assertEqual(User.query.count(), 0)

    def test_registration_accepts_long_password_without_complexity_rules(self):
        password = "motdepasseassezlong"
        response = self.client.post(
            "/auth/inscription",
            data={
                "username": "camille",
                "email": "camille@example.fr",
                "password": password,
                "password_confirmation": password,
            },
        )

        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            stored_hash = User.query.one().password_hash
        self.assertTrue(stored_hash.startswith("$argon2id$"))

    def test_login_message_is_identical_for_unknown_email_and_bad_password(self):
        self.register("camille", "camille@example.fr")
        with self.client.session_transaction() as session:
            session.clear()

        unknown_email = self.client.post(
            "/auth/connexion",
            data={"email": "absente@example.fr", "password": "un-mauvais-secret"},
        )
        bad_password = self.client.post(
            "/auth/connexion",
            data={"email": "camille@example.fr", "password": "un-mauvais-secret"},
        )

        self.assertEqual(unknown_email.status_code, 401)
        self.assertEqual(bad_password.status_code, 401)
        generic_message = b"Adresse e-mail ou mot de passe incorrect."
        self.assertIn(generic_message, unknown_email.data)
        self.assertIn(generic_message, bad_password.data)
        self.assertNotIn(b"absente@example.fr", unknown_email.data)
        self.assertNotIn(b"camille@example.fr", bad_password.data)

    def test_login_attempts_are_limited_per_account_across_ip_addresses(self):
        data = {"email": "absente@example.fr", "password": "un-mauvais-secret"}
        for attempt in range(5):
            response = self.client.post(
                "/auth/connexion",
                data=data,
                environ_overrides={"REMOTE_ADDR": f"192.0.2.{attempt + 1}"},
            )
            self.assertEqual(response.status_code, 401)

        blocked = self.client.post(
            "/auth/connexion",
            data=data,
            environ_overrides={"REMOTE_ADDR": "192.0.2.6"},
        )

        self.assertEqual(blocked.status_code, 429)
        self.assertIn(b"Trop de tentatives de connexion.", blocked.data)

    def test_login_attempts_are_limited_per_ip_across_accounts(self):
        for attempt in range(20):
            response = self.client.post(
                "/auth/connexion",
                data={
                    "email": f"absente{attempt}@example.fr",
                    "password": "un-mauvais-secret",
                },
                environ_overrides={"REMOTE_ADDR": "192.0.2.1"},
            )
            self.assertEqual(response.status_code, 401)

        blocked = self.client.post(
            "/auth/connexion",
            data={"email": "absente21@example.fr", "password": "un-mauvais-secret"},
            environ_overrides={"REMOTE_ADDR": "192.0.2.1"},
        )

        self.assertEqual(blocked.status_code, 429)
        self.assertIn(b"Trop de tentatives de connexion.", blocked.data)

    def test_search_payload_is_treated_as_data_not_sql(self):
        self.register("camille", "camille@example.fr")
        self.assertEqual(self.create_recipe("Soupe normale").status_code, 302)

        response = self.client.get("/?q=' OR '1'='1")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"Soupe normale", response.data)

        api_response = self.client.get("/recettes/api/recipes?q=' OR '1'='1")
        self.assertEqual(api_response.status_code, 200)
        self.assertEqual(api_response.get_json()["count"], 0)

    def test_recipe_detail_comments_and_search_pages_render(self):
        self.register("camille", "camille@example.fr")
        self.assertEqual(self.create_recipe("Velouté de carottes").status_code, 302)
        with self.app.app_context():
            recipe_id = Recipe.query.one().id
        comment_response = self.client.post(
            f"/recettes/{recipe_id}/commentaires",
            data={"body": "Le petit plus : une pincée de cumin !"},
            follow_redirects=True,
        )
        self.assertEqual(comment_response.status_code, 200)
        self.assertIn(b"pinc", comment_response.data)
        self.assertEqual(self.client.get("/?q=carottes").status_code, 200)
        for path in ("/conseils", "/a-propos", f"/recettes/{recipe_id}"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_user_supplied_html_is_rendered_as_text(self):
        self.register("camille", "camille@example.fr")
        payload = "<img src=x onerror=alert(1)>"
        self.assertEqual(self.create_recipe(payload).status_code, 302)
        with self.app.app_context():
            recipe_id = Recipe.query.one().id

        comment_response = self.client.post(
            f"/recettes/{recipe_id}/commentaires",
            data={"body": payload},
        )
        response = self.client.get(f"/recettes/{recipe_id}")

        self.assertEqual(comment_response.status_code, 302)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"&lt;img src=x onerror=alert(1)&gt;", response.data)
        self.assertIn(b"<p>&lt;img src=x onerror=alert(1)&gt;</p>", response.data)
        self.assertNotIn(payload.encode(), response.data)

    def test_avatar_upload_is_reencoded_and_served_as_webp(self):
        self.register("camille", "camille@example.fr")
        image_bytes = BytesIO()
        Image.new("RGB", (16, 16), color="orange").save(image_bytes, format="PNG")
        image_bytes.seek(0)
        response = self.client.post(
            "/auth/profil",
            data={"avatar": (image_bytes, "photo.png")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        with self.app.app_context():
            filename = User.query.one().avatar_filename
        self.assertTrue(os.path.isfile(os.path.join(self.uploads.name, filename)))
        self.assertNotEqual(
            os.path.commonpath([self.app.static_folder, self.uploads.name]),
            self.app.static_folder,
        )
        self.assertRegex(filename, r"^[a-f0-9]{32}\.webp$")
        avatar_response = self.client.get(f"/auth/avatar/{filename}")
        self.assertEqual(avatar_response.mimetype, "image/webp")
        self.assertNotIn("attachment", avatar_response.headers.get("Content-Disposition", ""))
        self.assertEqual(avatar_response.headers["X-Content-Type-Options"], "nosniff")
        avatar_response.close()
        download_response = self.client.get(f"/auth/avatar/{filename}/download")
        self.assertEqual(download_response.mimetype, "image/webp")
        self.assertIn("attachment", download_response.headers["Content-Disposition"])
        self.assertEqual(download_response.headers["X-Content-Type-Options"], "nosniff")
        download_response.close()

    def test_avatar_rejects_non_image_upload(self):
        self.register("camille", "camille@example.fr")
        response = self.client.post(
            "/auth/profil",
            data={"avatar": (BytesIO(b"not an image"), "photo.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        with self.app.app_context():
            self.assertIsNone(User.query.one().avatar_filename)

    def test_avatar_rejects_php_and_svg_even_with_an_allowed_extension(self):
        self.register("camille", "camille@example.fr")
        for filename, contents in (
            ("script.php", b"<?php echo 'not an image'; ?>"),
            ("script.jpg", b"<?php echo 'not an image'; ?>"),
            ("vector.svg", b'<svg xmlns="http://www.w3.org/2000/svg"></svg>'),
        ):
            with self.subTest(filename=filename):
                response = self.client.post(
                    "/auth/profil",
                    data={"avatar": (BytesIO(contents), filename)},
                    content_type="multipart/form-data",
                )
                self.assertEqual(response.status_code, 400)
        with self.app.app_context():
            self.assertIsNone(User.query.one().avatar_filename)
        self.assertEqual(os.listdir(self.uploads.name), [])

    def test_avatar_upload_rejects_oversized_request(self):
        self.register("camille", "camille@example.fr")
        boundary = b"upload-test-boundary"
        body = (
            b"--" + boundary + b"\r\n"
            b'Content-Disposition: form-data; name="avatar"; filename="large.jpg"\r\n'
            b"Content-Type: image/jpeg\r\n\r\n"
            + b"x" * (4 * 1024 * 1024 + 1)
            + b"\r\n--" + boundary + b"--\r\n"
        )
        response = self.client.post(
            "/auth/profil",
            data=body,
            content_type=f"multipart/form-data; boundary={boundary.decode()}",
        )
        self.assertEqual(response.status_code, 413)
        response.close()

    def test_csrf_is_required_when_enabled(self):
        protected_app = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": True,
                "SQLALCHEMY_DATABASE_URI": "sqlite://",
                "UPLOAD_FOLDER": self.uploads.name,
                "SECRET_KEY": "test-secret-key-that-is-long-enough",
                "FERNET_KEY": Fernet.generate_key().decode(),
                "SESSION_COOKIE_SECURE": False,
            }
        )
        with protected_app.app_context():
            db.create_all()
        client = protected_app.test_client()
        registration_form = client.get("/auth/inscription")
        csrf_token = re.search(
            rb'name="csrf_token" value="([^"]+)"', registration_form.data
        ).group(1).decode()
        registration_data = {
            "username": "camille",
            "email": "camille@example.fr",
            "password": "un-mot-de-passe-solide-123",
            "password_confirmation": "un-mot-de-passe-solide-123",
        }

        rejected = client.post(
            "/auth/inscription",
            data=registration_data,
            headers={"Origin": "http://localhost"},
        )
        self.assertEqual(rejected.status_code, 400)
        with protected_app.app_context():
            self.assertEqual(User.query.count(), 0)

        accepted = client.post(
            "/auth/inscription",
            data={**registration_data, "csrf_token": csrf_token},
            headers={"Origin": "http://localhost"},
        )
        self.assertEqual(accepted.status_code, 302)
        with protected_app.app_context():
            self.assertEqual(User.query.count(), 1)

    def test_cross_origin_mutation_is_rejected(self):
        self.register("camille", "camille@example.fr")
        self.assertEqual(self.create_recipe().status_code, 302)
        with self.app.app_context():
            recipe_id = Recipe.query.one().id

        rejected = self.client.post(
            f"/recettes/{recipe_id}/commentaires",
            data={"body": "Commentaire intersite non autorisé"},
            headers={"Origin": "https://attacker.example"},
        )
        self.assertEqual(rejected.status_code, 403)
        with self.app.app_context():
            self.assertEqual(Comment.query.count(), 0)

        accepted = self.client.post(
            f"/recettes/{recipe_id}/commentaires",
            data={"body": "Commentaire same-origin"},
            headers={"Origin": "http://localhost"},
        )
        self.assertEqual(accepted.status_code, 302)
        with self.app.app_context():
            self.assertEqual(Comment.query.count(), 1)

    def test_get_requests_cannot_trigger_mutations(self):
        self.register("camille", "camille@example.fr")
        self.assertEqual(self.create_recipe().status_code, 302)
        with self.app.app_context():
            recipe_id = Recipe.query.one().id

        for path in (
            "/auth/deconnexion",
            f"/recettes/{recipe_id}/supprimer",
            f"/recettes/{recipe_id}/commentaires",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 405)

        with self.app.app_context():
            self.assertIsNotNone(db.session.get(Recipe, recipe_id))
            self.assertEqual(Comment.query.count(), 0)

    def test_internal_errors_are_generic_for_users_and_logged_server_side(self):
        self.assertFalse(self.app.debug)
        self.app.config["PROPAGATE_EXCEPTIONS"] = False

        def fail():
            raise RuntimeError("secret diagnostic detail")

        self.app.add_url_rule("/test-error", "test_error", fail)
        self.app.add_url_rule(
            "/recettes/api/test-error", "api_test_error", fail
        )
        with self.assertLogs(self.app.logger, level="ERROR") as captured:
            html_response = self.client.get("/test-error")
            api_response = self.client.get("/recettes/api/test-error")

        self.assertEqual(html_response.status_code, 500)
        self.assertIn(b"Erreur interne", html_response.data)
        self.assertIn(b"Un probl\xc3\xa8me inattendu est survenu.", html_response.data)
        self.assertNotIn(b"secret diagnostic detail", html_response.data)
        self.assertNotIn(b"Traceback", html_response.data)
        self.assertEqual(api_response.status_code, 500)
        self.assertEqual(
            api_response.get_json(),
            {
                "error": "internal_server_error",
                "message": "Un problème inattendu est survenu. Veuillez réessayer plus tard.",
            },
        )
        self.assertIn("secret diagnostic detail", "\n".join(captured.output))


if __name__ == "__main__":
    unittest.main()
