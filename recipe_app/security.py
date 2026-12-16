import base64
import binascii
import hashlib
import hmac
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

_AESGCM_PREFIX = b"AESGCM1:"
_AESGCM_NONCE_SIZE = 12
_EMAIL_AAD = b"recipe-app:email:v1"
_TOTP_AAD = b"recipe-app:totp:v1"


def normalize_email(email):
    return email.strip().lower()


def decode_data_key(value):
    try:
        key = base64.b64decode(value.encode("ascii"), altchars=b"-_", validate=True)
    except (AttributeError, UnicodeEncodeError, binascii.Error) as error:
        raise ValueError("DATA_ENCRYPTION_KEY doit être une clé Base64 valide.") from error
    if len(key) != 32:
        raise ValueError("DATA_ENCRYPTION_KEY doit encoder exactement 32 octets.")
    return key


def _fernet():
    return Fernet(current_app.config["FERNET_KEY"].encode("ascii"))


def _data_keys():
    keys = [decode_data_key(current_app.config["DATA_ENCRYPTION_KEY"])]
    old_key = current_app.config.get("DATA_ENCRYPTION_OLD_KEY")
    if old_key:
        decoded_old_key = decode_data_key(old_key)
        if decoded_old_key not in keys:
            keys.append(decoded_old_key)
    return keys


def _encrypt(plaintext, aad):
    key = _data_keys()[0]
    nonce = secrets.token_bytes(_AESGCM_NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return _AESGCM_PREFIX + nonce + ciphertext


def _decrypt(encrypted, aad):
    if not encrypted.startswith(_AESGCM_PREFIX):
        return _fernet().decrypt(encrypted)
    payload = encrypted[len(_AESGCM_PREFIX):]
    if len(payload) < _AESGCM_NONCE_SIZE + 16:
        raise ValueError("Valeur AES-GCM chiffrée invalide.")
    nonce, ciphertext = payload[:_AESGCM_NONCE_SIZE], payload[_AESGCM_NONCE_SIZE:]
    last_error = None
    for key in _data_keys():
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, aad)
        except InvalidTag as error:
            last_error = error
    raise last_error


def encrypt_email(email):
    return _encrypt(email.encode("utf-8"), _EMAIL_AAD)


def decrypt_email(encrypted_email):
    return _decrypt(encrypted_email, _EMAIL_AAD).decode("utf-8")


def encrypt_totp_secret(secret):
    return _encrypt(f"totp-v1:{secret}".encode("utf-8"), _TOTP_AAD)


def decrypt_totp_secret(encrypted_secret):
    plaintext = _decrypt(encrypted_secret, _TOTP_AAD).decode("utf-8")
    prefix = "totp-v1:"
    if not plaintext.startswith(prefix):
        raise ValueError("Format de secret TOTP chiffré invalide.")
    return plaintext[len(prefix):]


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
