-- A missing handshake after a restart must not erase the last known contact.
-- Only a peer included in the latest accepted snapshot can be marked online.
ALTER TABLE awg_peers
    ADD COLUMN sample_epoch uuid,
    ADD COLUMN sample_sequence bigint,
    ADD COLUMN sample_generation integer,
    ADD COLUMN sample_handshake timestamptz;
INSERT INTO awg_schema_migrations(version) VALUES(7);
