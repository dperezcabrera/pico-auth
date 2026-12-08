# FAQ

## Why asymmetric signatures instead of HS256?

Other services can verify tokens with the public key from the JWKS endpoint without knowing the signing secret.

## Which algorithm signs the tokens?

ML-DSA-87 (post-quantum, FIPS 204, RFC 9964) by default. `auth.algorithm` also accepts `ML-DSA-65` and `RS256`. Nothing extra has to be installed: ML-DSA comes from `cryptography`. An ML-DSA-87 token is about 6.5 KB, so check header limits in your proxies.

## Where are the keys stored?

By default in `~/.pico-auth/`: `keys/signing.pem` and `token_hash.key`, both mode `0600`. Configure with `auth.data_dir`.

## Can I use PostgreSQL instead of SQLite?

Yes. Set the `DATABASE_URL` environment variable:

```bash
DATABASE_URL=postgresql+asyncpg://user:pass@localhost:5432/auth python -m pico_auth.main
```

## Why do errors return HTTP 200?

Pico-Auth returns errors in the JSON body (`{"error": "message"}`) rather than using HTTP status codes. This simplifies client-side handling and is consistent across all endpoints.

## How does refresh token rotation work?

Each refresh token can only be used once. When you call `/refresh`, the old token is deleted and a new one is issued. If someone steals a token and uses it first, your next refresh will fail -- this signals a potential compromise.

## How do I create the first admin user?

Set `auth.auto_create_admin: true` together with a real `auth.admin_password`; startup fails fast rather than stand up an account with a known password. In production, point those fields at `${ENV:AUTH_ADMIN_EMAIL}` and `${ENV:AUTH_ADMIN_PASSWORD}` in your `application.yaml`.

## What roles are available?

Four built-in roles: `superadmin`, `org_admin`, `operator`, `viewer`. Only `superadmin` and `org_admin` can access admin endpoints (list users, update roles).
