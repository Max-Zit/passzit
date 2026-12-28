-- How much a shared vault held when its maker left it. That much goes on
-- counting for the maker's item limit (at most what is still there), or
-- making a vault, filling it and leaving it would go round the limit. What
-- the members who stay add later does not count for the maker.
ALTER TABLE vaults ADD COLUMN maker_left_bytes bigint NOT NULL DEFAULT 0;
