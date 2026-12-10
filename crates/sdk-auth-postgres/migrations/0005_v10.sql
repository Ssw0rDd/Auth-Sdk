ALTER TABLE users ADD COLUMN password_revision BIGINT NOT NULL DEFAULT 0 CHECK(password_revision >= 0);
ALTER TABLE mfa_login_challenges ADD COLUMN password_revision BIGINT NOT NULL DEFAULT 0 CHECK(password_revision >= 0);

-- Older pending proofs have no trustworthy credential-version binding. Keep
-- challenge history, but require a fresh password proof after the upgrade.
UPDATE mfa_login_challenges SET consumed_at=CURRENT_TIMESTAMP WHERE consumed_at IS NULL;
UPDATE mfa_enrollments SET expires_at=LEAST(expires_at,CURRENT_TIMESTAMP);

INSERT INTO sdk_schema_compatibility(singleton, schema_version, min_reader_version, min_writer_version)
VALUES(TRUE, 10, 10, 10)
ON CONFLICT(singleton) DO UPDATE SET
    schema_version=EXCLUDED.schema_version,
    min_reader_version=EXCLUDED.min_reader_version,
    min_writer_version=EXCLUDED.min_writer_version;
