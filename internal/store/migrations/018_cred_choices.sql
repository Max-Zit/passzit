-- Which credentials a user takes for items that hold none of their own
-- ("Personal credentials", "Credentials from a vault"): one list for each
-- user, sealed in the browser with the account key, with a revision so that
-- two devices do not overwrite each other's choices.
ALTER TABLE users ADD COLUMN cred_choices text NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN cred_choices_rev bigint NOT NULL DEFAULT 0;
