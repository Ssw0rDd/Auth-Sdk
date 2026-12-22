-- v15: check values of the root key generations (ADR 0021). An older SDK
-- ignores the table, so it can still read and write this database.

CREATE TABLE crypto_key_checks (
    generation SMALLINT PRIMARY KEY CHECK (generation >= 1),
    kcv BYTEA NOT NULL CHECK (octet_length(kcv) = 16),
    activated_at TIMESTAMPTZ NOT NULL,
    backup_verified_at TIMESTAMPTZ
);

INSERT INTO sdk_schema_compatibility(singleton, schema_version, min_reader_version, min_writer_version)
VALUES(TRUE, 15, 14, 14)
ON CONFLICT(singleton) DO UPDATE SET
    schema_version=EXCLUDED.schema_version,
    min_reader_version=EXCLUDED.min_reader_version,
    min_writer_version=EXCLUDED.min_writer_version;
