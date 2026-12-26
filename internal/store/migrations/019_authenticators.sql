-- Several authenticator apps for one account: each has a secret and a last
-- used time step (no replay) of its own, so a lost phone is removed without
-- touching the others. The app an account has already moves here with its
-- sealed secret; nobody sets anything up again.
CREATE TABLE authenticators (
    id           bigserial PRIMARY KEY,
    user_id      bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         text NOT NULL DEFAULT '',
    secret       text NOT NULL CHECK (secret <> ''),
    last_step    bigint NOT NULL DEFAULT 0,
    created_at   timestamptz,          -- NULL: moved here, the date is not known
    last_used_at timestamptz
);
CREATE INDEX authenticators_user ON authenticators (user_id);

INSERT INTO authenticators (user_id, secret, last_step, last_used_at)
SELECT id, totp_secret, totp_last_step, CASE WHEN totp_last_step > 0 THEN to_timestamp(totp_last_step * 30) END
FROM users WHERE totp_enabled AND totp_secret <> '' ORDER BY id;

-- An account that says it has a second factor but has no secret could never
-- sign in; it sets one up again.
UPDATE users SET totp_enabled = false WHERE totp_enabled AND totp_secret = '';

ALTER TABLE users DROP COLUMN totp_secret;
ALTER TABLE users DROP COLUMN totp_last_step;
