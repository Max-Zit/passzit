-- FullZit connections (CONNECT v1): an administrator allows a central
-- console once, the servers exchange the tokens. The read token is an
-- ordinary admin API token (token_id).
CREATE TABLE connections (
    id          bigserial PRIMARY KEY,
    origin      text NOT NULL UNIQUE,
    host        text NOT NULL,
    token_id    bigint REFERENCES admin_tokens(id) ON DELETE SET NULL,
    approved_by text NOT NULL,
    created_at  timestamptz NOT NULL,
    updated_at  timestamptz NOT NULL
);

-- The service user of a connection: a key pair whose private key only the
-- console has. It is no user: it cannot sign in, has no role, group or
-- vault of its own, and reads only shared vaults a manager sealed to it.
-- Its token works only while the connection's read token does.
CREATE TABLE service_users (
    id            bigserial PRIMARY KEY,
    connection_id bigint NOT NULL UNIQUE REFERENCES connections(id) ON DELETE CASCADE,
    name          text NOT NULL,
    public_key    text NOT NULL UNIQUE,
    token_hash    text NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL,
    last_used_at  timestamptz,
    last_used_ip  text NOT NULL DEFAULT ''
);

-- Vaults a service user may read (always read only: there are no rights).
CREATE TABLE service_members (
    vault_id    uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    service_id  bigint NOT NULL REFERENCES service_users(id) ON DELETE CASCADE,
    wrapped_key text NOT NULL,
    expires_at  timestamptz,
    added_by    text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL,
    updated_at  timestamptz NOT NULL,
    PRIMARY KEY (vault_id, service_id)
);
CREATE INDEX service_members_service ON service_members (service_id);

-- One-time codes between "Allow" and the exchange; only the hash is stored.
CREATE TABLE connect_codes (
    code_hash     text PRIMARY KEY,
    approver      bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri  text NOT NULL,
    origin        text NOT NULL,
    host          text NOT NULL,
    challenge     text NOT NULL,
    public_key    text NOT NULL DEFAULT '',
    vaults        boolean NOT NULL DEFAULT false,
    days          int NOT NULL,
    created_at    timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL,
    used_at       timestamptz,
    connection_id bigint REFERENCES connections(id) ON DELETE CASCADE
);

-- Why a service read an item (its own statement), for the vault's managers.
ALTER TABLE item_access ADD COLUMN purpose text NOT NULL DEFAULT '';
