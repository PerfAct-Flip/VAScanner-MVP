import json

from cryptography.fernet import Fernet

from app.config import settings

_fernet = Fernet(settings.credential_encryption_key.encode())
_CREDENTIAL_ENVELOPE_KEY = "__vascanner_cred__"


def encrypt_secret(plaintext: str) -> str:
    return _fernet.encrypt(plaintext.encode()).decode()


def decrypt_secret(ciphertext: str) -> str:
    return _fernet.decrypt(ciphertext.encode()).decode()


def encode_credential_secret(
    secret: str,
    key_phrase: str | None = None,
    privacy_password: str | None = None,
) -> str:
    """Packs secret + optional auxiliary secrets (SSH key passphrase or SNMPv3
    privacy passphrase) for encrypted storage while keeping plain secret
    strings identical for backward compatibility."""
    if key_phrase or privacy_password:
        payload: dict[str, object] = {_CREDENTIAL_ENVELOPE_KEY: 1, "secret": secret}
        if key_phrase:
            payload["key_phrase"] = key_phrase
        if privacy_password:
            payload["privacy_password"] = privacy_password
        return json.dumps(payload)
    return secret


def decode_credential_payload(raw: str) -> tuple[str, str | None, str | None]:
    """Unpacks a decrypted credential secret into (secret, key_phrase, privacy_password)."""
    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return raw, None, None
        if isinstance(data, dict) and data.get(_CREDENTIAL_ENVELOPE_KEY) == 1 and "secret" in data:
            return str(data["secret"]), data.get("key_phrase"), data.get("privacy_password")
    return raw, None, None


def decode_credential_secret(raw: str) -> tuple[str, str | None]:
    """Unpacks a decrypted credential secret into (secret, key_phrase)."""
    secret, key_phrase, _ = decode_credential_payload(raw)
    return secret, key_phrase
