import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from werkzeug.security import check_password_hash

_password_hasher = PasswordHasher()


def hash_password(password):
    return _password_hasher.hash(password)


DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))


def verify_password(stored_hash, password):
    if stored_hash.startswith("$argon2"):
        try:
            return _password_hasher.verify(stored_hash, password)
        except VerifyMismatchError:
            return False
    return check_password_hash(stored_hash, password)


def password_needs_rehash(stored_hash):
    return (
        not stored_hash.startswith("$argon2")
        or _password_hasher.check_needs_rehash(stored_hash)
    )
