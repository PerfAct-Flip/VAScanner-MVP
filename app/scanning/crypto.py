import json

from cryptography.fernet import Fernet

from app.config import settings

_fernet = Fernet(settings.credential_encryption_key.encode())
_CREDENTIAL_ENVELOPE_KEY = "__vascanner_cred__"


def encrypt_secret(plaintext: str) -> str:
    return _fernet.encrypt(plaintext.encode()).decode()


def decrypt_secret(ciphertext: str) -> str:
    return _fernet.decrypt(ciphertext.encode()).decode()


def encode_credential_secret(secret: str, key_phrase: str | None = None) -> str:
    """Packs secret + optional SSH key passphrase for encrypted storage while
    keeping plain password strings identical for backward compatibility."""
    if key_phrase:
        return json.dumps({_CREDENTIAL_ENVELOPE_KEY: 1, "secret": secret, "key_phrase": key_phrase})
    return secret


def decode_credential_secret(raw: str) -> tuple[str, str | None]:
    """Unpacks a decrypted credential secret into (secret, key_phrase)."""
    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return raw, None
        if isinstance(data, dict) and data.get(_CREDENTIAL_ENVELOPE_KEY) == 1 and "secret" in data:
            return str(data["secret"]), data.get("key_phrase")
    return raw, None
