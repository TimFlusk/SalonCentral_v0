# Salon Central

Butter Pop's live-service backend (Build 3 of the agentic build plan). A single
Axum service + Postgres serving the versioned content manifest, presigned
player uploads behind a validate/scan/quarantine gate, device identity with
rotatable signed tokens, and an admin surface with roles and an append-only
audit log.

Contracts: `butter_pop_agents/specs/openapi.yaml` (HTTP) and
`butter_pop_agents/specs/content-manifest.schema.json` (manifest). The schema
is compiled into the binary at build time; change the spec first, then the code.

## Run (dev)

```bash
# 1. Postgres (or: initdb a local cluster, or docker compose up -d db)
docker compose up -d db

# 2. Migrate + run
export DATABASE_URL=postgres://salon:pw@localhost:5432/salon_central
export TOKEN_SIGNING_KEY=$(openssl rand -hex 32)
export ADMIN_BOOTSTRAP_KEY=change-me-once   # exchange via POST /v1/admin/bootstrap, then unset
cargo run
```

Migrations run automatically on startup (`sqlx::migrate!`), expand/contract style.

## Test

```bash
docker compose up -d db
export TEST_DATABASE_ADMIN_URL=postgres://postgres@localhost:5432/postgres
cargo test        # each test creates its own salon_central_test_<uuid> database
cargo clippy --all-targets
```

## Configuration

| Env var | Required | Default | Notes |
| --- | --- | --- | --- |
| `DATABASE_URL` | yes | — | Postgres |
| `TOKEN_SIGNING_KEY` | yes | — | 64 hex chars; HMAC key for device + admin tokens |
| `ADMIN_BOOTSTRAP_KEY` | once | — | Exchanged at `POST /v1/admin/bootstrap` for the first `executive_admin` token |
| `BIND_ADDR` | no | `0.0.0.0:8080` | |
| `PUBLIC_BASE_URL` | no | `http://localhost:8080` | Used to build upload URLs |
| `DATA_DIR` | no | `./data` | Blob storage root (filesystem dev store) |
| `MAX_UPLOAD_BYTES` | no | 200 MB | Per-upload size cap |
| `UPLOAD_RATE_LIMIT_PER_MINUTE` | no | 10 | Per-device presign limit |
| `TOKEN_TTL_SECS` / `TOKEN_GRACE_SECS` | no | 30d / 300s | Rotation grace window |

## Architecture notes

- **Modules, one service** (Build 3 §3): `identity`, `manifest`, `uploads`,
  `entitlements`, `admin`, `auth`, `tokens`, `store`, `ops`. Split only when
  there is a reason.
- **Object store** is a trait (`store.rs`). v0 ships `FsStore` so the full
  pipeline runs on one VPS; the R2/S3 implementation (real presigned URLs,
  quarantine + clean buckets) replaces it without touching handlers.
  `/v1/dev/blobs/{*key}` is the dev stand-in for a presigned PUT.
- **Bundles are content-addressed; promotion is a manifest flip** (§8.1 rule 3):
  `manifests` stores immutable bodies; `environments` points staging/production
  at a manifest id; rollback restores the target of the latest `promote` audit entry.
- **Identity**: HMAC-signed bearer tokens (`bp1.` device, `bpa1.` admin),
  server-side `tokens` rows for revocation; rotation keeps the old token valid
  for `TOKEN_GRACE_SECS`.
- **Admin auth v0** is bootstrap-key + signed admin tokens with `admin` /
  `executive_admin` roles enforced per route. **OIDC SSO is the documented
  next step** — pick a provider and add the callback exchange in front of
  `mint_admin_token` (Build 3 §8.2).
- **Upload gate** (§8.3): allowlisted content type, size cap, per-device rate
  limit at presign; magic-byte sniffing, size + SHA-256 verification and a
  known-bad hash list at complete; clean objects move `quarantine/` →
  `clean/`. Nothing user-generated is CDN-visible. A content classifier and
  curation land in Build 6.
- **Audit**: `audit_log` is append-only (publish, promote, rollback,
  role_change), readable only by `executive_admin`.

## Deploy

`docker compose up -d api db` per `docker-compose.yml`. Prometheus metrics at
`/metrics`; alerts/dashboard per the OpsDashboard doc are a deploy-time concern.
Nightly `pg_dump` runs via the `backup` compose profile — **run a restore
drill before soft launch** (Build 3 exit criteria).

## Known v0 gaps (deliberate, per Build 3)

- Real S3-compatible presigned URLs (dev filesystem store stands in).
- OIDC SSO for admins (bootstrap tokens stand in).
- Content classifier scan (hash denylist stands in); moderation/curation is Build 6.
- Purchases/receipt validation (entitlements is a stub until Build 5).
- `sqlx::query!` compile-time SQL checking (queries are runtime-checked; add
  `SQLX_OFFLINE` metadata in CI per §8.7).
