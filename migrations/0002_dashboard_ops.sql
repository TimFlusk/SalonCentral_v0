-- Ops dashboard slice (OpsDashboard.md §2–3.1): scoped designer role and
-- feature flags with staged rollout.

-- Designers publish to staging only; live promotion stays with admins.
ALTER TABLE admin_accounts DROP CONSTRAINT admin_accounts_role_check;
ALTER TABLE admin_accounts ADD CONSTRAINT admin_accounts_role_check
    CHECK (role IN ('designer', 'admin', 'executive_admin'));

-- Feature flags + staged rollout (percentage, country, device tier).
CREATE TABLE feature_flags (
    key        TEXT PRIMARY KEY,
    enabled    BOOLEAN NOT NULL DEFAULT FALSE,
    rollout    JSONB NOT NULL DEFAULT '{}'::jsonb, -- {"percentage":0-100,"countries":[],"deviceTiers":[]}
    updated_by TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
