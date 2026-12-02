# CertWatch Starter

Minimal but secure FastAPI + Postgres foundation for CertWatch:

- Safe SSL/TLS checker with SSRF / private-IP / DNS protections
- API key generation (shown once), hashing, scoping, revocation support
- Basic Free plan entitlement + monthly quota enforcement
- Usage tracking
- Ready to deploy on Oracle Cloud free-tier VM (or any Docker host)

This is **Phase 0–4 foundation**. It matches the architecture in the full specification without implementing the full product surface yet.

## Quick start (local or VM)

```bash
cp .env.example .env
# Edit .env if needed

docker compose up --build
```

On first start the logs will print an **initial API key** (shown only once). Save it.

Health check:
```bash
curl http://localhost:8000/health
```

### Example SSL check

```bash
curl -X POST http://localhost:8000/v1/ssl/check \
  -H "Authorization: Bearer cw_live_YOUR_KEY_HERE" \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com"}'
```

### Usage

```bash
curl http://localhost:8000/v1/usage \
  -H "Authorization: Bearer cw_live_YOUR_KEY_HERE"
```

### Create another key (requires keys:write scope)

```bash
curl -X POST http://localhost:8000/v1/keys \
  -H "Authorization: Bearer cw_live_YOUR_KEY_HERE" \
  -H "Content-Type: application/json" \
  -d '{"label": "VulnScope integration", "scopes": ["ssl:check", "usage:read"]}'
```

## Security notes

- Hostname is normalized (IDNA). Full URLs and userinfo are rejected.
- DNS is resolved; private, loopback, link-local, metadata and reserved ranges are blocked.
- Connection is made only to a validated public IP with SNI.
- Strict timeouts.
- API keys are hashed (SHA-256). Full secret is returned only on creation.
- Quota is enforced server-side before the check is performed and usage is recorded.
- Tables are created automatically on startup (for this starter). For production, switch to Alembic migrations.

## Next steps (aligned with full spec)

1. Add rate limiting (per-minute) using Redis.
2. Expand TLS version / cipher assessment.
3. Add domain registration + monitoring scheduler (Celery/Redis).
4. Implement full user registration + Academic application flow.
5. Add OpenAPI documentation polish and error envelope consistency.
6. Deploy behind Caddy/Nginx with automatic HTTPS on the Oracle VM.
7. Integrate the key into VulnScope backend.

## Oracle VM deployment tips

- Use the docker-compose file as-is.
- Point a domain at the public IP and put Caddy in front for HTTPS.
- Restrict the Postgres port (do not expose 5432 publicly).
- Set a strong `SECRET_KEY`.
- Monitor resource usage; the free tier is 2 OCPU / 12 GB.
- A real workload (API + occasional checks) helps with idle reclamation.

This starter is intentionally minimal so it can be extended without rewrite.
