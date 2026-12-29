-- Whether an account ever signed in through the identity provider. One whose
-- provider sends no lasting name is never linked (sso_subject), but its
-- master password alone must not add an authenticator app either.
ALTER TABLE users ADD COLUMN sso_used boolean NOT NULL DEFAULT false;
UPDATE users SET sso_used=true WHERE sso_subject<>'' OR lower('user:'||email) IN (SELECT DISTINCT lower(target) FROM audit_log WHERE action='login.sso');
