-- The account of the identity provider (OIDC issuer and subject, or SAML
-- issuer and NameID) a user signed in with the first time. A later single
-- sign-on with another account of the provider is refused, even when it
-- carries the same e-mail address. An administrator can reset the link.
ALTER TABLE users ADD COLUMN sso_subject text NOT NULL DEFAULT '';
