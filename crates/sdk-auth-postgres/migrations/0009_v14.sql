-- v14: account state for disable and scheduled deletion, the refresh retry
-- chain, expiry indexes for purging, and passkey ids unique per realm.

ALTER TABLE users ADD COLUMN disabled_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN deletion_scheduled_at TIMESTAMPTZ;
CREATE INDEX users_deletion_idx ON users (deletion_scheduled_at)
    WHERE deletion_scheduled_at IS NOT NULL;

-- Digest of the token issued when this one was consumed. Lets a retry inside
-- the configured grace window find and retire an unused replacement.
ALTER TABLE refresh_tokens ADD COLUMN replaced_by BYTEA
    CHECK (replaced_by IS NULL OR octet_length(replaced_by) = 32);

CREATE INDEX access_tokens_expiry_idx ON access_tokens (expires_at);
CREATE INDEX refresh_tokens_expiry_idx ON refresh_tokens (expires_at);
CREATE INDEX sessions_expiry_idx ON sessions (expires_at);

-- A global UNIQUE let one realm learn that a credential id exists in another.
-- The global constraint implies the per-realm one, so no row can violate it.
ALTER TABLE passkey_credentials DROP CONSTRAINT IF EXISTS passkey_credentials_credential_id_key;
ALTER TABLE passkey_credentials
    ADD CONSTRAINT passkey_credentials_realm_credential_key UNIQUE (realm_id, credential_id);

-- Email change proofs. Only the digest of each token is stored.
CREATE TABLE email_change_challenges (
    realm_id UUID NOT NULL,
    digest BYTEA NOT NULL CHECK (octet_length(digest) = 32),
    user_id UUID NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('confirm', 'revert')),
    old_email TEXT NOT NULL,
    new_email TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    PRIMARY KEY (realm_id, digest),
    FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE
);
CREATE INDEX email_change_user_idx ON email_change_challenges (realm_id, user_id)
    WHERE consumed_at IS NULL;
CREATE INDEX email_change_expiry_idx ON email_change_challenges (expires_at);

-- The final deletion clears personal data in these rows; find them by user.
CREATE INDEX audit_log_subject_idx ON audit_log (realm_id, subject_user_id)
    WHERE subject_user_id IS NOT NULL;
CREATE INDEX audit_log_actor_idx ON audit_log (realm_id, actor_user_id)
    WHERE actor_user_id IS NOT NULL;
CREATE INDEX outbox_user_idx ON outbox (realm_id, user_id);

INSERT INTO sdk_schema_compatibility(singleton, schema_version, min_reader_version, min_writer_version)
VALUES(TRUE, 14, 14, 14)
ON CONFLICT(singleton) DO UPDATE SET
    schema_version=EXCLUDED.schema_version,
    min_reader_version=EXCLUDED.min_reader_version,
    min_writer_version=EXCLUDED.min_writer_version;
