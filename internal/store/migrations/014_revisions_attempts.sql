-- Revisions in commit order. A sequence is not transactional: a sync could
-- hand out a revision above rows that were numbered earlier but commit
-- later, and the device would never fetch them. Every writer now holds a
-- shared advisory lock from its first revision until it commits; a sync
-- takes the lock exclusively for a moment before it reads (SyncData), so
-- all lower revisions are committed. The number is store.revisionLock.
-- (OR REPLACE: the function stays when an update is rolled back.)
CREATE OR REPLACE FUNCTION pz_rev() RETURNS bigint LANGUAGE sql VOLATILE AS $$
    SELECT pg_advisory_xact_lock_shared(8821337910);
    SELECT nextval('public.revisions');
$$;
ALTER TABLE users ALTER COLUMN revision SET DEFAULT pz_rev();
ALTER TABLE vaults ALTER COLUMN revision SET DEFAULT pz_rev();
ALTER TABLE vault_members ALTER COLUMN revision SET DEFAULT pz_rev();

-- An item moved twice left one removal only, for the last vault: a member
-- of the first one who had not synced kept the item. One per vault now.
ALTER TABLE tombstones DROP CONSTRAINT tombstones_pkey;
CREATE UNIQUE INDEX tombstones_item ON tombstones (id, (COALESCE(vault_id, '00000000-0000-0000-0000-000000000000'::uuid)));

-- Second-factor attempts of one sign-in, counted before the code is
-- checked, so parallel guesses cannot pass the limit together.
ALTER TABLE sessions ADD COLUMN attempts int NOT NULL DEFAULT 0;
