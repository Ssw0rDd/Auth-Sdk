-- Expired result ciphertext can be removed without losing Flow replay fences.
-- Old receipt rows remain untouched until trusted maintenance selects them.
CREATE TABLE auth_flow_receipt_tombstones (
    realm_id UUID NOT NULL,
    flow_id UUID NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('password_primary', 'mfa_completion')),
    redacted_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (realm_id, flow_id, operation),
    FOREIGN KEY (realm_id, flow_id) REFERENCES auth_flows (realm_id, id)
);

INSERT INTO sdk_schema_compatibility(singleton, schema_version, min_reader_version, min_writer_version)
VALUES(TRUE, 13, 13, 13)
ON CONFLICT(singleton) DO UPDATE SET
    schema_version=EXCLUDED.schema_version,
    min_reader_version=EXCLUDED.min_reader_version,
    min_writer_version=EXCLUDED.min_writer_version;
