# SupplyChainX architecture

## Application and authentication

The browser loads the React application from Nginx. Nginx forwards `/api/` requests to FastAPI. The frontend keeps authenticated state in memory and authenticates requests with an HttpOnly cookie; no bearer token is exposed to JavaScript storage. FastAPI verifies HS256 JWT claims, expiration, issuer, and audience, then looks up the UUID user in PostgreSQL for every protected request. Passwords are stored only as Argon2id hashes.

```text
Browser → Nginx → FastAPI → SQLAlchemy → PostgreSQL
                                  └→ HttpOnly session cookie (JWT)
Redis (reserved for future background jobs)
```

Alembic migration `0001_projects` creates project metadata. Migration `0002_users` adds the unique-email users table without rewriting the earlier migration. Normal Compose deployment keeps the existing named PostgreSQL volume. The test profile uses a separate PostgreSQL service on tmpfs and does not mount the development volume.

## Security boundaries and limitations

- CORS allows only configured origins and credentialed requests; mutating auth requests reject disallowed `Origin` headers.
- Local development cookies are not `Secure` over HTTP. Production defaults them to `Secure`; TLS must be provided by the deployment.
- Logout clears the browser cookie. There is no token revocation list, refresh flow, MFA, email verification, password reset, rate limiting, or account lockout yet.
- Future archive processing and scanner workers must validate untrusted input, enforce resource/time limits, and never execute uploaded code or build scripts.
