CREATE TABLE devices (
    device_id   TEXT PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE tokens (
    jti         UUID PRIMARY KEY,
    device_id   TEXT NOT NULL REFERENCES devices(device_id),
    issued_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ
);

CREATE TABLE manifests (
    manifest_id   UUID PRIMARY KEY,
    body          JSONB NOT NULL,
    sha256        TEXT NOT NULL,
    published_by  TEXT,
    published_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Current manifest pointer per environment; promotion and rollback are flips here.
CREATE TABLE environments (
    name            TEXT PRIMARY KEY, -- 'staging' | 'production'
    current_manifest_id UUID REFERENCES manifests(manifest_id),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE uploads (
    upload_id       UUID PRIMARY KEY,
    device_id       TEXT NOT NULL REFERENCES devices(device_id),
    idempotency_key TEXT NOT NULL,
    kind            TEXT NOT NULL,
    content_type    TEXT NOT NULL,
    size_bytes      BIGINT NOT NULL,
    sha256          TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending', -- pending|quarantined|scanning|clean|rejected
    object_key      TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, idempotency_key)
);

CREATE TABLE known_bad_hashes (
    sha256 TEXT PRIMARY KEY
);

CREATE TABLE entitlements (
    device_id TEXT NOT NULL REFERENCES devices(device_id),
    grant_id  TEXT NOT NULL,
    PRIMARY KEY (device_id, grant_id)
);

CREATE TABLE admin_accounts (
    subject TEXT PRIMARY KEY, -- SSO subject (OIDC sub) or bootstrap key name
    role    TEXT NOT NULL CHECK (role IN ('admin', 'executive_admin'))
);

CREATE TABLE audit_log (
    id         BIGSERIAL PRIMARY KEY,
    actor      TEXT NOT NULL,
    role       TEXT NOT NULL,
    action     TEXT NOT NULL, -- publish | promote | rollback | role_change | quarantine_override | scan_override
    target     TEXT NOT NULL,
    before     JSONB,
    after      JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
