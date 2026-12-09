-- Emergency access: what the sealed key is. Before 0.9.11 the grantor's
-- account key was sealed (it opens the shared vaults too); now only the
-- personal vault key is. Old grants stay "account" until the grantor's
-- browser seals them again as "vault".
ALTER TABLE emergency_contacts ADD COLUMN key_kind text NOT NULL DEFAULT 'account' CHECK (key_kind IN ('account', 'vault'));
