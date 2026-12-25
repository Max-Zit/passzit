-- A company directory may take the last manager of a shared vault out of
-- the group that made them one. Their sealed vault key is the only way
-- back to managing the vault, so it is held here until they are in a
-- group of the vault again. It gives no access: only vault_members does.
-- (It may be left from this version when somebody went back to 0.9.15 and
-- restored a backup there: that version does not know the table.)
DROP TABLE IF EXISTS held_members;
CREATE TABLE held_members (
    vault_id    uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    user_id     bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    wrapped_key text NOT NULL,
    key_version int NOT NULL,
    held_at     timestamptz NOT NULL,
    PRIMARY KEY (vault_id, user_id)
);
CREATE INDEX held_members_user ON held_members (user_id);

-- The secret of an authenticator that is being set up belongs to the
-- sign-in it was shown in: another sign-in with the same password gets
-- another one. (Secrets begun in an older version are not used any more.)
ALTER TABLE sessions ADD COLUMN totp_secret text NOT NULL DEFAULT '';
UPDATE users SET totp_secret = '' WHERE NOT totp_enabled;

-- Two tabs that confirm keys at the same time do not overwrite each other.
ALTER TABLE users ADD COLUMN known_keys_rev bigint NOT NULL DEFAULT 0;

-- What a held administrator action changes, for the one who approves it,
-- and the state it was asked in: when that changed meanwhile, it is asked
-- again instead of run.
ALTER TABLE approvals ADD COLUMN changes jsonb NOT NULL DEFAULT '[]';
ALTER TABLE approvals ADD COLUMN state text NOT NULL DEFAULT '';
