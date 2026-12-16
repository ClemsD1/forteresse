import base64
import hashlib
import hmac

from cryptography.fernet import Fernet
from flask import current_app
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from werkzeug.security import check_password_hash

_password_hasher = PasswordHasher()


def hash_password(password):
    return _password_hasher.hash(password)


def verify_password(password_hash, password):
    if password_hash.startswith("$argon2id$"):
        try:
            return _password_hasher.verify(password_hash, password), False
        except (InvalidHashError, VerificationError, VerifyMismatchError):
            return False, False
    try:
        return check_password_hash(password_hash, password), True
    except (TypeError, ValueError):
        return False, False


def normalize_email(email):
    return email.strip().lower()


def _fernet():
    return Fernet(current_app.config["FERNET_KEY"].encode("ascii"))


def encrypt_email(email):
    return _fernet().encrypt(email.encode("utf-8"))


def decrypt_email(encrypted_email):
    return _fernet().decrypt(encrypted_email).decode("utf-8")


def email_fingerprint(email):
    encryption_key = base64.urlsafe_b64decode(current_app.config["FERNET_KEY"].encode("ascii"))
    lookup_key = hashlib.sha256(encryption_key + b"email-lookup-v1").digest()
    return hmac.new(lookup_key, normalize_email(email).encode("utf-8"), hashlib.sha256).hexdigest()


def is_safe_redirect_target(target):
    if not target:
        return False
    from urllib.parse import urljoin, urlsplit

    host = urlsplit(urljoin("https://local.invalid", target)).netloc
    return host == "local.invalid"
