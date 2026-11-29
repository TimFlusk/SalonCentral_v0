# Salon Central (server repo)

Butter Pop's live-service backend: single Axum service + Postgres. Build 3 scope
per `butter_pop_agents/04-Build-3-Backend-v0.md`; contracts in
`butter_pop_agents/specs/` are the source of truth — change the spec first.

## Commands

- Build: `cargo build`
- Test: `cargo test` (needs Postgres; set `TEST_DATABASE_ADMIN_URL`, each test creates its own database)
- Lint: `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`
- Run: `cargo run` with env per README.md

## Conventions

- Wire format is camelCase JSON, `deny_unknown_fields`, matching `specs/openapi.yaml`.
- Fail closed on auth, fail stale on content (tech spec §8.1 rule 7): no endpoint
  may block gameplay; content failures degrade to cache.
- Idempotent mutating handlers (§8.1 rule 6).
- Admin actions go through `auth::audit` — the audit log is append-only.
- SQL is runtime-checked `sqlx`; migrations in `migrations/` must be
  expand/contract and backwards compatible (§8.5).
- No secrets in the repo; everything configurable via env (§8.7).

## Do not touch

- `butter_pop_agents/` is a shared docs submodule — edit it only via the docs repo.
- Never weaken or delete failing tests to make the suite pass.
- Do not commit; the human reviews and merges (plan §5).
