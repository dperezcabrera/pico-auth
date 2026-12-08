"""Auth server configuration using pico-ioc @configured."""

from dataclasses import dataclass, field
from pathlib import Path

from pico_ioc import configured


@configured(target="self", prefix="auth", mapping="tree")
@dataclass
class AuthSettings:
    """Auth server settings from application.yaml / env vars."""

    data_dir: str = "~/.pico-auth"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    issuer: str = "http://localhost:8100"
    audience: str = "pico-bot"
    algorithm: str = "ML-DSA-87"
    # SECURITY: do not stand up a known-password admin on a fresh deploy.
    # Disabled by default; bootstrap fail-fasts if enabled without a real password.
    auto_create_admin: bool = False
    admin_email: str = "admin@pico.local"
    admin_password: str = ""
    registration_enabled: bool = True
    email_credentials_token: str = ""

    @property
    def data_path(self) -> Path:
        return Path(self.data_dir).expanduser()
