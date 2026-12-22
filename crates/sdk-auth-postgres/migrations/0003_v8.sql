CREATE TABLE email_otp_challenges (
    realm_id UUID NOT NULL,
    normalized_email TEXT NOT NULL,
    email TEXT NOT NULL,
    user_id UUID NOT NULL,
    creates_user BOOLEAN NOT NULL,
    digest BYTEA NOT NULL CHECK (octet_length(digest) = 32),
    attempts INTEGER NOT NULL CHECK (attempts >= 0),
    max_attempts INTEGER NOT NULL CHECK (max_attempts > 0),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    PRIMARY KEY (realm_id, normalized_email)
);
CREATE INDEX email_otp_expiry_idx
    ON email_otp_challenges (realm_id, expires_at, consumed_at);

INSERT INTO sdk_schema_compatibility(singleton, schema_version, min_reader_version, min_writer_version)
VALUES(TRUE, 8, 8, 8)
ON CONFLICT(singleton) DO UPDATE SET
    schema_version = EXCLUDED.schema_version,
    min_reader_version = EXCLUDED.min_reader_version,
    min_writer_version = EXCLUDED.min_writer_version;
