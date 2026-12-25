-- A value made from the key in a secret link (SHA-256 of it): the server
-- checks it before an opening counts, so a link that was cut on its way
-- does not use the secret up. Empty for links made before 0.9.17.
ALTER TABLE sends ADD COLUMN link_hash text NOT NULL DEFAULT '';
