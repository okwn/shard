-- ============================================================
-- SHARD MVP Schema
-- PostgreSQL 16+
-- ============================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Role enum for RBAC
CREATE TYPE shard_role AS ENUM ('owner', 'admin', 'developer', 'viewer');

-- ============================================================
-- USERS
-- ============================================================
CREATE TABLE users (
    id              UUID        NOT NULL DEFAULT gen_random_uuid(),
    email           TEXT        NOT NULL,
    password_hash   TEXT        NOT NULL,
    full_name       TEXT        NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id)
);

-- Case-insensitive unique email constraint
CREATE UNIQUE INDEX users_email_lower_idx ON users ((LOWER(email)));

COMMENT ON TABLE users IS 'Core identity table. Password hash is Argon2id.';

-- ============================================================
-- ORGANIZATIONS
-- ============================================================
CREATE TABLE organizations (
    id          UUID        NOT NULL DEFAULT gen_random_uuid(),
    slug        TEXT        NOT NULL UNIQUE,
    name        TEXT        NOT NULL,
    created_by  UUID        NOT NULL REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id)
);

COMMENT ON TABLE organizations IS 'Top-level tenant boundary. Slugs are globally unique.';

-- ============================================================
-- ORGANIZATION MEMBERS
-- ============================================================
CREATE TABLE organization_members (
    id              UUID        NOT NULL DEFAULT gen_random_uuid(),
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id         UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role            shard_role  NOT NULL,
    invited_by      UUID                    REFERENCES users(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id),
    UNIQUE (organization_id, user_id)
);

CREATE INDEX organization_members_org_idx ON organization_members (organization_id);
CREATE INDEX organization_members_user_idx ON organization_members (user_id);
CREATE INDEX organization_members_role_idx ON organization_members (role);

COMMENT ON TABLE organization_members IS 'Maps users to orgs with a specific RBAC role. The role is authoritative.';

-- ============================================================
-- INVITATIONS
-- Simplified MVP: invitations are not required for onboarding.
-- Future: add email-based invitation flow.
-- ============================================================
CREATE TABLE invitations (
    id              UUID        NOT NULL DEFAULT gen_random_uuid(),
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email           TEXT        NOT NULL,
    role            shard_role  NOT NULL,
    token_hash      TEXT        NOT NULL,
    invited_by      UUID        NOT NULL REFERENCES users(id),
    expires_at      TIMESTAMPTZ NOT NULL,
    accepted_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX invitations_token_idx ON invitations (token_hash) WHERE accepted_at IS NULL;
CREATE INDEX invitations_email_org_idx ON invitations (organization_id, (LOWER(email))) WHERE accepted_at IS NULL;

COMMENT ON TABLE invitations IS 'Tracks pending org invites. Token is hashed. accepted_at set on use.';

-- ============================================================
-- PROJECTS
-- ============================================================
CREATE TABLE projects (
    id              UUID        NOT NULL DEFAULT gen_random_uuid(),
    organization_id  UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    slug            TEXT        NOT NULL,
    name            TEXT        NOT NULL,
    description     TEXT        NOT NULL DEFAULT '',
    created_by      UUID        NOT NULL REFERENCES users(id),
    archived_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id),
    UNIQUE (organization_id, slug)
);

CREATE INDEX projects_org_idx ON projects (organization_id) WHERE archived_at IS NULL;
CREATE INDEX projects_created_by_idx ON projects (created_by);

COMMENT ON TABLE projects IS 'Second-level container. Slug is unique within an org.';

-- ============================================================
-- ENVIRONMENTS
-- ============================================================
CREATE TABLE environments (
    id          UUID        NOT NULL DEFAULT gen_random_uuid(),
    project_id  UUID        NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    slug        TEXT        NOT NULL,
    name        TEXT        NOT NULL,
    created_by  UUID        NOT NULL REFERENCES users(id),
    archived_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id),
    UNIQUE (project_id, slug)
);

CREATE INDEX environments_project_idx ON environments (project_id) WHERE archived_at IS NULL;
CREATE INDEX environments_created_by_idx ON environments (created_by);

COMMENT ON TABLE environments IS 'Third-level container for env-scoped secrets (dev/staging/prod).';

-- ============================================================
-- SECRETS
-- Metadata only. Encrypted values live in secret_versions.
-- ============================================================
CREATE TABLE secrets (
    id              UUID        NOT NULL DEFAULT gen_random_uuid(),
    project_id      UUID        NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id  UUID        NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    key             TEXT        NOT NULL,
    description     TEXT        NOT NULL DEFAULT '',
    latest_version  INTEGER     NOT NULL DEFAULT 0,
    created_by      UUID        NOT NULL REFERENCES users(id),
    archived_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id),
    UNIQUE (environment_id, key)
);

CREATE INDEX secrets_environment_idx ON secrets (environment_id) WHERE archived_at IS NULL;
CREATE INDEX secrets_project_idx ON secrets (project_id) WHERE archived_at IS NULL;
CREATE INDEX secrets_created_by_idx ON secrets (created_by);

COMMENT ON TABLE secrets IS 'Secret metadata. Key is unique per environment. Values never stored here.';

-- ============================================================
-- SECRET VERSIONS
-- Stores the actual encrypted secret data.
-- ============================================================
CREATE TABLE secret_versions (
    id              UUID        NOT NULL DEFAULT gen_random_uuid(),
    secret_id       UUID        NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    version         INTEGER     NOT NULL,
    ciphertext      BYTEA       NOT NULL,
    nonce           BYTEA       NOT NULL,
    key_version     INTEGER     NOT NULL DEFAULT 1,
    created_by      UUID        NOT NULL REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id),
    UNIQUE (secret_id, version)
);

CREATE INDEX secret_versions_secret_idx ON secret_versions (secret_id);
CREATE INDEX secret_versions_created_by_idx ON secret_versions (created_by);

COMMENT ON TABLE secret_versions IS 'Immutable encrypted values. Each version is a new row. Ciphertext is AES-256-GCM.';

-- ============================================================
-- REFRESH TOKENS
-- Opaque tokens with family-based rotation detection.
-- ============================================================
CREATE TABLE refresh_tokens (
    id              UUID        NOT NULL DEFAULT gen_random_uuid(),
    user_id         UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash      BYTEA       NOT NULL UNIQUE,
    family_id       UUID        NOT NULL,
    replaced_by_id  UUID                    REFERENCES refresh_tokens(id) ON DELETE SET NULL,
    user_agent      TEXT        NOT NULL DEFAULT '',
    ip_address      INET,
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id)
);

CREATE INDEX refresh_tokens_user_idx ON refresh_tokens (user_id);
CREATE INDEX refresh_tokens_family_idx ON refresh_tokens (family_id);
CREATE INDEX refresh_tokens_expires_idx ON refresh_tokens (expires_at) WHERE revoked_at IS NULL;

COMMENT ON TABLE refresh_tokens IS 'Rotating refresh tokens. family_id groups token families for rotation detection.';

-- ============================================================
-- API TOKENS
-- Machine credentials with optional project scope.
-- ============================================================
CREATE TABLE api_tokens (
    id              UUID        NOT NULL DEFAULT gen_random_uuid(),
    organization_id UUID        NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id      UUID                    REFERENCES projects(id) ON DELETE CASCADE,
    name            TEXT        NOT NULL,
    token_prefix    TEXT        NOT NULL,
    token_hash      BYTEA       NOT NULL UNIQUE,
    role            shard_role  NOT NULL,
    created_by      UUID        NOT NULL REFERENCES users(id),
    last_used_at    TIMESTAMPTZ,
    expires_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id)
);

CREATE INDEX api_tokens_org_idx ON api_tokens (organization_id) WHERE revoked_at IS NULL;
CREATE INDEX api_tokens_prefix_idx ON api_tokens (token_prefix);

COMMENT ON TABLE api_tokens IS 'Service tokens. Prefix is stored for identification; hash is stored for verification.';

-- ============================================================
-- AUDIT LOGS
-- Append-only event log for security-sensitive actions.
-- ============================================================
CREATE TABLE audit_logs (
    id              BIGSERIAL   PRIMARY KEY,
    organization_id UUID                    REFERENCES organizations(id) ON DELETE CASCADE,
    actor_user_id   UUID                    REFERENCES users(id) ON DELETE SET NULL,
    action          TEXT        NOT NULL,
    resource_type   TEXT        NOT NULL,
    resource_id     UUID,
    project_id      UUID                    REFERENCES projects(id) ON DELETE SET NULL,
    environment_id  UUID                    REFERENCES environments(id) ON DELETE SET NULL,
    request_id      TEXT        NOT NULL DEFAULT '',
    ip_address      INET,
    user_agent      TEXT        NOT NULL DEFAULT '',
    metadata        JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX audit_logs_org_created_idx ON audit_logs (organization_id, created_at DESC);
CREATE INDEX audit_logs_actor_idx ON audit_logs (actor_user_id, created_at DESC);
CREATE INDEX audit_logs_resource_idx ON audit_logs (resource_type, resource_id) WHERE resource_id IS NOT NULL;
CREATE INDEX audit_logs_action_idx ON audit_logs (action) WHERE organization_id IS NOT NULL;

COMMENT ON TABLE audit_logs IS 'Immutable audit trail. Secret plaintext values must never appear in metadata.';

-- ============================================================
-- SCHEMA MIGRATIONS
-- Managed by the embedded migration runner.
-- ============================================================
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     TEXT        PRIMARY KEY,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- SEED DATA
-- For local development only. Not run in production.
-- ============================================================

-- Test user: owner@example.com / ChangeThisPassword123!
-- Password hash is Argon2id. Using a pre-computed hash for the seed password.
-- Hash of "ChangeThisPassword123!" with pepper "dev-pepper-32-bytes-xxxx" (not for production)
INSERT INTO users (id, email, password_hash, full_name)
VALUES (
    'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
    'owner@example.com',
    '$argon2id$v=19$m=65536,t=3,p=4$YWJjZGVmZ2hpamtsbW5vcA$9VZXaJmJxMKPT1sQ7b0VvM3cN1xYzK0vL5pQ2bR4jTs',
    'Seed Owner'
) ON CONFLICT DO NOTHING;

-- Seed organization
INSERT INTO organizations (id, slug, name, created_by)
VALUES (
    'b1ffcd88-8d1c-5dg7-cc7e-7aa0ce491b22',
    'seed-organization',
    'Seed Organization',
    'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'
) ON CONFLICT DO NOTHING;

-- Owner membership
INSERT INTO organization_members (organization_id, user_id, role, invited_by)
VALUES (
    'b1ffcd88-8d1c-5dg7-cc7e-7aa0ce491b22',
    'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
    'owner',
    'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'
) ON CONFLICT DO NOTHING;

-- Seed project
INSERT INTO projects (id, organization_id, slug, name, description, created_by)
VALUES (
    'c2ggde99-9e2d-6eh8-dd8f-8bb1df502c33',
    'b1ffcd88-8d1c-5dg7-cc7e-7aa0ce491b22',
    'platform',
    'platform',
    'Seeded project for local development',
    'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'
) ON CONFLICT DO NOTHING;

-- Seed environments
INSERT INTO environments (id, project_id, slug, name, created_by)
VALUES
    (
        'd3hhefaa-9f3e-7fi9-ee9g-9cc2eg613d44',
        'c2ggde99-9e2d-6eh8-dd8f-8bb1df502c33',
        'development',
        'Development',
        'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'
    ),
    (
        'e4iifbBB-0g4f-8gj0-ff0h-0dd3fh724e55',
        'c2ggde99-9e2d-6eh8-dd8f-8bb1df502c33',
        'staging',
        'Staging',
        'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'
    ),
    (
        'f5jjgcCC-1h5g-9hk1-gg1i-1ee4gi835f66',
        'c2ggde99-9e2d-6eh8-dd8f-8bb1df502c33',
        'production',
        'Production',
        'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'
    )
ON CONFLICT DO NOTHING;

-- Seed secret metadata (value stored separately via secret_versions)
INSERT INTO secrets (id, project_id, environment_id, key, description, latest_version, created_by)
VALUES (
    'aabbcc11-2233-4455-6677-889900aabbcc',
    'c2ggde99-9e2d-6eh8-dd8f-8bb1df502c33',
    'd3hhefaa-9f3e-7fi9-ee9g-9cc2eg613d44',
    'DATABASE_URL',
    'PostgreSQL connection string for development',
    1,
    'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'
) ON CONFLICT DO NOTHING;

INSERT INTO secrets (id, project_id, environment_id, key, description, latest_version, created_by)
VALUES (
    'ddeeff22-3344-5566-7788-99aaBBccDDee',
    'c2ggde99-9e2d-6eh8-dd8f-8bb1df502c33',
    'f5jjgcCC-1h5g-9hk1-gg1i-1ee4gi835f66',
    'STRIPE_API_KEY',
    'Stripe secret key for production payments',
    1,
    'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'
) ON CONFLICT DO NOTHING;
