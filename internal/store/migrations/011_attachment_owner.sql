-- Deleting a user no longer deletes the files they attached: files of
-- items in shared vaults stay for the other members (they then count toward
-- nobody's storage). Files in the personal vault still go with it (the
-- vault, its items and their files are deleted with the user).
ALTER TABLE attachments DROP CONSTRAINT attachments_owner_id_fkey;
ALTER TABLE attachments ADD CONSTRAINT attachments_owner_id_fkey FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE SET NULL;
