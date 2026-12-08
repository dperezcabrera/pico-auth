# Architecture

## Component Graph

```mermaid
graph TD
    A[AuthController] --> S[AuthService]
    A --> J[JWTProvider]
    O[OIDCController] --> J
    G[GroupController] --> GS[GroupService]
    S --> UR[UserRepository]
    S --> TR[RefreshTokenRepository]
    S --> GR[GroupRepository]
    S --> P[PasswordService]
    S --> J
    S --> C[AuthSettings]
    GS --> GR
    J --> C
    UR --> SM[SessionManager]
    TR --> SM
    GR --> SM
```

## Layer Separation

| Layer | Components | Responsibility |
|-------|-----------|----------------|
| **Config** | `AuthSettings` | Load settings from YAML/env |
| **Models** | `User`, `RefreshToken`, `Group`, `GroupMember` | SQLAlchemy entity definitions |
| **Repository** | `UserRepository`, `RefreshTokenRepository`, `GroupRepository` | Database access (CRUD) |
| **Service** | `AuthService`, `GroupService` | Business logic, validation |
| **Security** | `JWTProvider`, `PasswordService` | Token creation, password hashing |
| **Routes** | `AuthController`, `GroupController`, `OIDCController` | HTTP endpoints |
| **Bootstrap** | `main.py` | Container creation, server startup |

## Dependency Injection

All components are wired via pico-ioc decorators:

- `@component` - Auto-registered service/repository
- `@configured(prefix="auth", mapping="tree")` - Config from YAML
- `@controller(prefix="/api/v1/auth")` - FastAPI route class

The container is bootstrapped in `main.py`:

```python
container = init(modules=["pico_auth"], config=config)
```

## Database

- **ORM**: SQLAlchemy 2.0 async (via pico-sqlalchemy)
- **Default engine**: SQLite + aiosqlite
- **Tables**: `users`, `refresh_tokens`, `groups`, `group_members`
- **Schema creation**: `create_tables(session_manager)` on startup

## Key Storage

Under `auth.data_dir` (default `~/.pico-auth/`), created on first run:

- `keys/signing.pem` (PKCS8, mode 0600) signs. `auth.algorithm` must match it.
- Any other `keys/*.pem` is published in the JWKS and accepted, but never signs.
- `token_hash.key` (mode 0600) keys the HMAC of stored refresh tokens. It is independent of the signing key.

The `kid` is the RFC 7638 thumbprint of the public key. Keys are read at startup.

### Rotating

Add the new key as `keys/next.pem` and restart so it is published; once validators have refreshed their JWKS, rename `signing.pem` to `previous.pem` and `next.pem` to `signing.pem` and restart. Delete `previous.pem` after the access token lifetime. Sessions are not affected.

### Upgrading from 0.3

With the new default (`ML-DSA-87`) a new signing key is created. `token_hash.key` is derived from the old key file, so refresh tokens keep working; access tokens already issued are rejected and clients obtain new ones by refreshing. Validators need pico-client-auth 0.8.0 or later. If `auth.algorithm: RS256` is configured, the existing RSA key is kept. Old liboqs keys (`pqc_secret.bin`) cannot be imported and are not used for signing.
