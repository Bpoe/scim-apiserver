CREATE TABLE tenants (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
    active boolean NOT NULL DEFAULT true,
    kind text NOT NULL DEFAULT 'ordinary' CHECK (kind IN ('ordinary', 'system')),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    UNIQUE (id, kind),
    CHECK (kind <> 'system' OR active)
);
CREATE UNIQUE INDEX tenants_one_system ON tenants (kind) WHERE kind = 'system';

CREATE TABLE domains (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    tenant_kind text NOT NULL DEFAULT 'ordinary',
    canonical_name text COLLATE "C" NOT NULL UNIQUE CHECK (length(canonical_name) BETWEEN 1 AND 253),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    FOREIGN KEY (tenant_id, tenant_kind) REFERENCES tenants (id, kind) ON DELETE CASCADE,
    UNIQUE (tenant_id, id, canonical_name),
    CHECK ((tenant_kind = 'system') = (canonical_name = 'identity.invalid'))
);

CREATE TABLE users (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    tenant_kind text NOT NULL DEFAULT 'ordinary',
    domain_id uuid NOT NULL,
    canonical_username text COLLATE "C" NOT NULL UNIQUE,
    login_domain text COLLATE "C" GENERATED ALWAYS AS (split_part(canonical_username, '@', 2)) STORED,
    user_name text NOT NULL,
    active boolean NOT NULL DEFAULT true,
    password_hash text,
    tenant_admin boolean NOT NULL DEFAULT false,
    platform_admin boolean NOT NULL DEFAULT false,
    external_id text,
    profile jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(profile) = 'object'),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, tenant_kind) REFERENCES tenants (id, kind) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, domain_id, login_domain) REFERENCES domains (tenant_id, id, canonical_name) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
    CHECK (length(canonical_username) BETWEEN 3 AND 508 AND canonical_username ~ '^[^@:]+@[^@:]+$'),
    CHECK (NOT active OR password_hash IS NOT NULL),
    CHECK ((tenant_kind = 'system') = platform_admin AND NOT (tenant_admin AND platform_admin))
);
CREATE INDEX users_domain ON users (tenant_id, domain_id);
CREATE INDEX users_active_admin ON users (tenant_id) WHERE active AND (tenant_admin OR platform_admin);

CREATE TABLE groups (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    display_name text NOT NULL CHECK (display_name <> ''),
    external_id text,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    UNIQUE (tenant_id, id)
);

CREATE TABLE group_members (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    user_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, group_id, user_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES groups (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX group_members_user ON group_members (tenant_id, user_id, group_id);

CREATE TABLE audit_events (
    id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    actor_user_id uuid,
    tenant_id uuid,
    action text NOT NULL,
    target_type text NOT NULL,
    target_id uuid,
    outcome text NOT NULL CHECK (outcome IN ('success', 'failure')),
    request_id uuid,
    metadata jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_events_retention ON audit_events (occurred_at);
