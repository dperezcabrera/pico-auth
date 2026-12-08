"""JWTProvider: ML-DSA signing, persistence, rotation and upgrades from older key files."""

import hashlib

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pico_client_auth.config import AuthClientSettings
from pico_client_auth.token_validator import TokenValidator

from pico_auth.config import AuthSettings
from pico_auth.jwt_provider import JWTProvider


def _provider(data_dir, **overrides):
    settings = AuthSettings(
        data_dir=str(data_dir), issuer="http://localhost", audience="pico-bot", **overrides
    )
    return JWTProvider(settings=settings)


def _token(provider):
    return provider.create_access_token("u1", "u@test.com", "admin", "org-1")


def _legacy_rsa(data_dir):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (data_dir / "private.pem").write_bytes(pem)
    return pem


def _legacy_hash_key(material):
    return hashlib.sha256(b"pico-auth/token-hash-key/v1:" + material).digest()


def test_default_is_mldsa87(tmp_path):
    provider = _provider(tmp_path)
    key = provider.jwks()["keys"][0]
    assert (key["kty"], key["alg"]) == ("AKP", "ML-DSA-87")
    assert jwt.get_unverified_header(_token(provider))["alg"] == "ML-DSA-87"
    assert provider.openid_configuration()["id_token_signing_alg_values_supported"] == ["ML-DSA-87"]


@pytest.mark.asyncio
@pytest.mark.parametrize("algorithm", ["ML-DSA-65", "ML-DSA-87", "RS256"])
async def test_client_auth_accepts_issued_tokens(tmp_path, algorithm):
    provider = _provider(tmp_path, algorithm=algorithm)
    keys = {k["kid"]: k for k in provider.jwks()["keys"]}

    class Keys:
        async def get_key(self, kid):
            return keys[kid]

    class NoRevocations:
        async def is_revoked(self, jti):
            return False

    client = AuthClientSettings(issuer="http://localhost", audience="pico-bot")
    claims, _ = await TokenValidator(client, Keys(), NoRevocations()).validate(_token(provider))
    assert claims.sub == "u1"
    assert provider.decode_access_token(_token(provider))["sub"] == "u1"


def test_keys_survive_a_restart(tmp_path):
    first = _provider(tmp_path)
    token = _token(first)
    restarted = _provider(tmp_path)
    assert restarted.jwks() == first.jwks()
    assert restarted.token_hash_key() == first.token_hash_key()
    assert restarted.decode_access_token(token)["sub"] == "u1"
    for name in ("keys/signing.pem", "token_hash.key"):
        assert (tmp_path / name).stat().st_mode & 0o777 == 0o600


def test_rotation_keeps_sessions_and_old_tokens(tmp_path):
    old = _provider(tmp_path)
    token = _token(old)
    (tmp_path / "keys" / "signing.pem").rename(tmp_path / "keys" / "previous.pem")
    new = _provider(tmp_path)
    assert len(new.jwks()["keys"]) == 2
    assert new.token_hash_key() == old.token_hash_key()
    assert new.decode_access_token(token)["sub"] == "u1"


def test_foreign_token_is_rejected(tmp_path):
    with pytest.raises(jwt.InvalidTokenError, match="unknown signing key"):
        _provider(tmp_path / "a").decode_access_token(_token(_provider(tmp_path / "b")))


def test_upgrade_from_rsa_keeps_refresh_sessions(tmp_path):
    pem = _legacy_rsa(tmp_path)
    provider = _provider(tmp_path)
    assert provider.token_hash_key() == _legacy_hash_key(pem)
    assert provider.jwks()["keys"][0]["alg"] == "ML-DSA-87"


def test_upgrade_from_liboqs_keeps_refresh_sessions(tmp_path):
    (tmp_path / "pqc_secret.bin").write_bytes(b"expanded-liboqs-secret-key")
    provider = _provider(tmp_path)
    assert provider.token_hash_key() == _legacy_hash_key(b"expanded-liboqs-secret-key")


def test_upgrade_staying_on_rs256_keeps_the_rsa_key(tmp_path):
    pem = _legacy_rsa(tmp_path)
    _provider(tmp_path, algorithm="RS256")
    assert (tmp_path / "keys" / "signing.pem").read_bytes() == pem


def test_unsupported_algorithm(tmp_path):
    with pytest.raises(ValueError, match="unsupported token algorithm"):
        _provider(tmp_path, algorithm="HS256")
