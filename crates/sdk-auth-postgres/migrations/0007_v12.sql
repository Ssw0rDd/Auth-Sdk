-- A sealed response is committed in the same transaction as its Flow grant.
-- Existing v11 rows are not rewritten; old Flow writers must be drained before
-- enabling the idempotent entrypoint.
CREATE TABLE auth_flow_receipts (
    realm_id UUID NOT NULL,
    flow_id UUID NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('password_primary', 'mfa_completion')),
    key_digest BYTEA NOT NULL CHECK (octet_length(key_digest) = 32),
    fingerprint_format_version SMALLINT NOT NULL CHECK (fingerprint_format_version = 1),
    fingerprint_key_id TEXT NOT NULL,
    fingerprint_digest BYTEA NOT NULL CHECK (octet_length(fingerprint_digest) = 32),
    sealed_format_version SMALLINT NOT NULL CHECK (sealed_format_version = 1),
    sealed_algorithm TEXT NOT NULL CHECK (sealed_algorithm = 'xchacha20_poly1305'),
    sealed_key_id TEXT NOT NULL,
    sealed_nonce BYTEA NOT NULL CHECK (octet_length(sealed_nonce) = 24),
    sealed_ciphertext BYTEA NOT NULL CHECK (octet_length(sealed_ciphertext) >= 16),
    result_kind TEXT NOT NULL CHECK (result_kind IN ('session', 'challenge')),
    session_id UUID,
    challenge_digest BYTEA,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > created_at),
    PRIMARY KEY (realm_id, flow_id, operation),
    FOREIGN KEY (realm_id, flow_id) REFERENCES auth_flows (realm_id, id),
    CHECK (
        (result_kind = 'session' AND session_id IS NOT NULL AND challenge_digest IS NULL)
        OR (result_kind = 'challenge' AND session_id IS NULL AND challenge_digest IS NOT NULL
            AND octet_length(challenge_digest) = 32)
    )
);

CREATE INDEX auth_flow_receipts_expiry_idx ON auth_flow_receipts (expires_at);

INSERT INTO sdk_schema_compatibility(singleton, schema_version, min_reader_version, min_writer_version)
VALUES(TRUE, 12, 12, 12)
ON CONFLICT(singleton) DO UPDATE SET
    schema_version=EXCLUDED.schema_version,
    min_reader_version=EXCLUDED.min_reader_version,
    min_writer_version=EXCLUDED.min_writer_version;
