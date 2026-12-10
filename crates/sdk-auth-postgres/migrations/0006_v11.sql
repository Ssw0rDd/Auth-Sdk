-- Add an optional owner Flow to password-verified MFA challenges. Existing
-- pending challenges remain legacy and can finish only through the old path.
ALTER TABLE mfa_login_challenges
    ADD COLUMN flow_id UUID,
    ADD COLUMN flow_revision BIGINT,
    ADD CONSTRAINT mfa_login_flow_pair CHECK (
        (flow_id IS NULL AND flow_revision IS NULL) OR
        (flow_id IS NOT NULL AND flow_revision IS NOT NULL AND flow_revision >= 1)
    ),
    ADD CONSTRAINT mfa_login_flow_owner FOREIGN KEY (realm_id, flow_id)
        REFERENCES auth_flows (realm_id, id);

CREATE UNIQUE INDEX mfa_login_flow_idx
    ON mfa_login_challenges (realm_id, flow_id) WHERE flow_id IS NOT NULL;

INSERT INTO sdk_schema_compatibility(singleton, schema_version, min_reader_version, min_writer_version)
VALUES(TRUE, 11, 11, 11)
ON CONFLICT(singleton) DO UPDATE SET
    schema_version=EXCLUDED.schema_version,
    min_reader_version=EXCLUDED.min_reader_version,
    min_writer_version=EXCLUDED.min_writer_version;
