-- Admin API tokens (pza_…) for central consoles such as FullZit. They are
-- not sessions: they never open a vault and only the /api/v1/ routes take
-- them. Only the hash is stored; prefix is the start of the token shown in
-- the list so an administrator can tell tokens apart.
CREATE TABLE admin_tokens (
    id           bigserial PRIMARY KEY,
    name         text NOT NULL,
    token_hash   text NOT NULL UNIQUE,
    prefix       text NOT NULL,
    scopes       text[] NOT NULL,
    allowed_ips  text[] NOT NULL,
    created_by   bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    last_used_at timestamptz,
    last_used_ip text NOT NULL DEFAULT '',
    revoked_at   timestamptz
);
CREATE INDEX admin_tokens_user ON admin_tokens (created_by);
