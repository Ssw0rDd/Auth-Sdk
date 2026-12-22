CREATE TABLE auth_flows (
    realm_id UUID NOT NULL,
    id UUID NOT NULL,
    intent TEXT NOT NULL CHECK(intent IN('sign_in','sign_up','recover','link_identity','reauthenticate','step_up')),
    steps JSONB NOT NULL CHECK(jsonb_typeof(steps)='array'),
    completed_steps INTEGER NOT NULL CHECK(completed_steps>=0),
    revision BIGINT NOT NULL CHECK(revision>=0),
    status TEXT NOT NULL CHECK(status IN('pending','completed','cancelled')),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY(realm_id,id),
    CHECK(updated_at>=created_at),
    CHECK(expires_at>created_at)
);

CREATE INDEX auth_flow_expiry_idx ON auth_flows(realm_id,status,expires_at);

INSERT INTO sdk_schema_compatibility(singleton, schema_version, min_reader_version, min_writer_version)
VALUES(TRUE, 9, 9, 9)
ON CONFLICT(singleton) DO UPDATE SET
    schema_version = EXCLUDED.schema_version,
    min_reader_version = EXCLUDED.min_reader_version,
    min_writer_version = EXCLUDED.min_writer_version;
