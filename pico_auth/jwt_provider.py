"""JWT token creation and validation, ML-DSA by default."""

import hashlib
import logging
import os
import secrets
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import jwt
from pico_client_auth import load_keys
from pico_ioc import component

from pico_auth.config import AuthSettings

logger = logging.getLogger(__name__)

# Signing key files written by earlier versions.
_LEGACY_RSA = "private.pem"
_LEGACY_PQC = "pqc_secret.bin"


def _write_once(path: Path, data: bytes) -> None:
    """Atomic 0600 write; whoever creates the file first wins."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, temporary = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        os.link(temporary, path)
    except FileExistsError:
        pass
    finally:
        os.unlink(temporary)


def _initial_token_hash_key(data_dir: Path) -> bytes:
    """Stored refresh tokens are HMACs: an upgrade must keep the key they were made with."""
    legacy = [p for p in (data_dir / _LEGACY_RSA, data_dir / _LEGACY_PQC) if p.exists()]
    if not legacy:
        return secrets.token_bytes(32)
    material = max(legacy, key=lambda p: p.stat().st_mtime).read_bytes()
    return hashlib.sha256(b"pico-auth/token-hash-key/v1:" + material).digest()


@component
class JWTProvider:
    """Creates and validates JWT tokens with keys persisted under ``data_dir``."""

    def __init__(self, settings: AuthSettings):
        self._settings = settings
        data_dir = settings.data_path

        # The HMAC key is fixed first, while the legacy files are the only ones around.
        hash_key_path = data_dir / "token_hash.key"
        if not hash_key_path.exists():
            _write_once(hash_key_path, _initial_token_hash_key(data_dir))
        self._token_hash_key = hash_key_path.read_bytes()

        key_dir = data_dir / "keys"
        legacy_rsa = data_dir / _LEGACY_RSA
        if settings.algorithm == "RS256" and legacy_rsa.exists():
            _write_once(key_dir / "signing.pem", legacy_rsa.read_bytes())
        keys = load_keys(settings.algorithm, str(key_dir))
        self._signing_key = keys[0]
        self._keys = {key.kid: key for key in keys}
        logger.info("Signing tokens with %s", self._signing_key.algorithm)

    def create_access_token(
        self,
        user_id: str,
        email: str,
        role: str,
        org_id: str,
        groups: list[str] | None = None,
    ) -> str:
        now = datetime.now(UTC)
        exp = now + timedelta(minutes=self._settings.access_token_expire_minutes)
        claims = {
            "sub": user_id,
            "email": email,
            "role": role,
            "org_id": org_id,
            "groups": groups or [],
            "iss": self._settings.issuer,
            "aud": self._settings.audience,
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
            "jti": uuid4().hex[:12],
        }
        return self._signing_key.sign(claims)

    def create_refresh_token(self) -> str:
        return uuid4().hex

    def token_hash_key(self) -> bytes:
        """Server-side secret for keyed hashing of stored tokens (HMAC).

        Independent of the signing key, so rotating it does not end sessions.
        """
        return self._token_hash_key

    def decode_access_token(self, token: str) -> dict:
        """Claims of a token signed by one of our keys; raises ``jwt.PyJWTError``."""
        key = self._keys.get(jwt.get_unverified_header(token).get("kid"))
        if key is None:
            raise jwt.InvalidTokenError("unknown signing key")
        return key.verify(token, audience=self._settings.audience, issuer=self._settings.issuer)

    def jwks(self) -> dict:
        return {"keys": [dict(key.jwk) for key in self._keys.values()]}

    def openid_configuration(self) -> dict:
        iss = self._settings.issuer
        return {
            "issuer": iss,
            "token_endpoint": f"{iss}/api/v1/auth/login",
            "jwks_uri": f"{iss}/api/v1/auth/jwks",
            "response_types_supported": ["token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": [self._signing_key.algorithm],
        }
