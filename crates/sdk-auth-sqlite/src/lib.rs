//! SQLite authentication adapter with transactional security transitions.
#![cfg_attr(docsrs, feature(doc_cfg))]

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::{
    Connection, OptionalExtension as _, Savepoint, Transaction, TransactionBehavior, params,
};
use sdk_auth_authorization::{
    ApiKey, MAX_PERMISSIONS_PER_ROLE, MAX_ROLES_PER_PRINCIPAL, PermissionDefinition, PermissionKey,
    PrincipalId, Role, RoleKey, ServiceAccount,
};
use sdk_auth_core::{
    AccessTokenRecord, AccessValidation, AccountStatus, ActivateTotp, ApiKeyAuthentication,
    AttemptDecision, AttemptKey, AuditStore, AuthFlow, AuthFlowIntent, AuthFlowMutation,
    AuthFlowSnapshot, AuthFlowStatus, AuthFlowStepKind, AuthFlowStore, BootstrapIam, ChallengeKind,
    ChallengeStore, ClaimEventsRequest, ClaimedEvent, CompleteEmailChange, CompleteEmailOtp,
    CompleteFederatedLink, CompleteMfaLogin, CompletePasskeyAuthentication,
    CompletePasskeyRegistration, CreateApiKey, CreatePermission, CreateRole, CreateServiceAccount,
    CreateSession, CreateTrustedDevice, CreateUser, DeleteAccount, DisableAccount,
    EmailChangeChallenge, EmailChangeKind, EmailChangeOutcome, EmailOtpCompletionOutcome,
    EmailOtpLookup, EmailOtpStore, EnableAccount, EventStore, FederatedIdentity,
    FederatedIdentityKey, FederatedLinkResolution, FederatedRegistrationResolution,
    FederatedResolution, FederationStore, FlowReceiptGrant, FlowReceiptOperation, IamStore,
    IdentityStore, KeyCheck, LeasedEventStore, LoginAttemptPolicy, MfaChallengeLookup,
    MfaCompletionOutcome, MfaEnrollmentOutcome, MfaFlowBinding, MfaStore, MutateAuthFlow,
    OneTimeChallenge, OneTimeOutcome, PasskeyAuthenticationOutcome, PasskeyCeremonyKind,
    PasskeyCeremonyLookup, PasskeyRegistrationOutcome, PasskeyStore, PendingFederatedLink,
    PendingPasskeyCeremony, PendingTotpEnrollment, PurgeExpired, PurgeReport, RateLimitStore,
    RefreshRotation, RegisterFederatedUser, RevokeCompromisedPasswordAccess, RevokedAccess,
    RootKeyStore, RotateApiKey, RotateRefresh, RotateTrustedLogin, SessionCheck, SessionStore,
    SetInitialPassword, StoredApiKey, StoredEmailOtpChallenge, StoredFlowReceipt,
    StoredMfaLoginChallenge, StoredPasskey, StoredTotpFactor, StoredUser, TrustedLoginOutcome,
    UnitOfWorkCapabilities, UnitOfWorkStore, UnlinkFederatedIdentity,
    UnlinkFederatedIdentityResolution, VerifiedManagementProof, VerifiedMfaProof,
    refreshed_last_seen_at, within_refresh_reuse_grace,
};
use sdk_auth_crypto::{AeadAlgorithm, Generation, KeyedFingerprint, SealedSecret, TokenDigest};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{
    ApiKeyId, AuditActor, AuditId, AuditOutcome, AuditRecord, AuthEvent, AuthEventKind, AuthFlowId,
    AuthenticationMethod, DeviceContext, EmailAddress, EventId, FederatedIdentityId,
    MfaEnrollmentId, MfaFactorId, OutboxClaimId, Passkey, PasskeyId, PermissionId, RealmId, RoleId,
    ServiceAccountId, Session, SessionId, TrustedDevice, TrustedDeviceId, User, UserId,
};

/// Current persistent schema understood by this adapter.
pub const LATEST_SCHEMA_VERSION: u32 = 15;

const MIGRATION_1: &str = r#"
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(
 realm_id TEXT NOT NULL,id TEXT NOT NULL,email TEXT NOT NULL,normalized_email TEXT NOT NULL,
 email_verified INTEGER NOT NULL CHECK(email_verified IN(0,1)),password_hash TEXT NOT NULL,
 created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
 PRIMARY KEY(realm_id,id),UNIQUE(realm_id,normalized_email));
CREATE TABLE IF NOT EXISTS sessions(
 realm_id TEXT NOT NULL,id TEXT NOT NULL,user_id TEXT NOT NULL,family_id TEXT NOT NULL,
 device_name TEXT,network_hash TEXT,user_agent TEXT,created_at TEXT NOT NULL,
 authentication_method TEXT NOT NULL DEFAULT 'password',second_factor_verified_at TEXT,
 last_seen_at TEXT NOT NULL,expires_at TEXT NOT NULL,revoked_at TEXT,
 PRIMARY KEY(realm_id,id),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(realm_id,user_id);
CREATE TABLE IF NOT EXISTS access_tokens(
 realm_id TEXT NOT NULL,digest BLOB NOT NULL CHECK(length(digest)=32),session_id TEXT NOT NULL,
 expires_at TEXT NOT NULL,PRIMARY KEY(realm_id,digest),
 FOREIGN KEY(realm_id,session_id) REFERENCES sessions(realm_id,id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS access_session_idx ON access_tokens(realm_id,session_id);
CREATE TABLE IF NOT EXISTS refresh_tokens(
 realm_id TEXT NOT NULL,digest BLOB NOT NULL CHECK(length(digest)=32),session_id TEXT NOT NULL,
 family_id TEXT NOT NULL,expires_at TEXT NOT NULL,consumed_at TEXT,
 PRIMARY KEY(realm_id,digest),
 FOREIGN KEY(realm_id,session_id) REFERENCES sessions(realm_id,id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS refresh_session_idx ON refresh_tokens(realm_id,session_id);
CREATE TABLE IF NOT EXISTS challenges(
 realm_id TEXT NOT NULL,digest BLOB NOT NULL CHECK(length(digest)=32),kind TEXT NOT NULL,
 user_id TEXT NOT NULL,expires_at TEXT NOT NULL,consumed_at TEXT,
 PRIMARY KEY(realm_id,digest,kind),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS challenge_user_idx ON challenges(realm_id,user_id,kind);
CREATE TABLE IF NOT EXISTS login_attempts(
 realm_id TEXT NOT NULL,subject TEXT NOT NULL,scope TEXT NOT NULL,failures INTEGER NOT NULL,
 window_started_at TEXT NOT NULL,blocked_until TEXT,PRIMARY KEY(realm_id,subject,scope));
CREATE TABLE IF NOT EXISTS outbox(
 id TEXT PRIMARY KEY,realm_id TEXT NOT NULL,user_id TEXT NOT NULL,kind TEXT NOT NULL,
 payload TEXT NOT NULL,created_at TEXT NOT NULL,delivered_at TEXT);
CREATE INDEX IF NOT EXISTS outbox_pending_idx ON outbox(delivered_at,created_at);
"#;

const MIGRATION_2: &str = r#"
CREATE TABLE IF NOT EXISTS mfa_totp_factors(
 realm_id TEXT NOT NULL,user_id TEXT NOT NULL,id TEXT NOT NULL,key_id TEXT NOT NULL,
 nonce BLOB NOT NULL CHECK(length(nonce)=24),ciphertext BLOB NOT NULL,
 last_accepted_counter INTEGER,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
 PRIMARY KEY(realm_id,user_id),UNIQUE(realm_id,id),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS mfa_enrollments(
 realm_id TEXT NOT NULL,user_id TEXT NOT NULL,id TEXT NOT NULL,key_id TEXT NOT NULL,
 nonce BLOB NOT NULL CHECK(length(nonce)=24),ciphertext BLOB NOT NULL,
 replacing INTEGER NOT NULL CHECK(replacing IN(0,1)),attempts INTEGER NOT NULL,
 max_attempts INTEGER NOT NULL,expires_at TEXT NOT NULL,created_at TEXT NOT NULL,
 PRIMARY KEY(realm_id,user_id),UNIQUE(realm_id,id),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS mfa_login_challenges(
 realm_id TEXT NOT NULL,digest BLOB NOT NULL CHECK(length(digest)=32),user_id TEXT NOT NULL,
 device_name TEXT,network_hash TEXT,user_agent TEXT,remember_me INTEGER NOT NULL CHECK(remember_me IN(0,1)),
 attempts INTEGER NOT NULL,max_attempts INTEGER NOT NULL,expires_at TEXT NOT NULL,
 created_at TEXT NOT NULL,consumed_at TEXT,PRIMARY KEY(realm_id,digest),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS mfa_login_user_idx ON mfa_login_challenges(realm_id,user_id,consumed_at);
CREATE TABLE IF NOT EXISTS mfa_recovery_codes(
 realm_id TEXT NOT NULL,user_id TEXT NOT NULL,digest BLOB NOT NULL CHECK(length(digest)=32),
 consumed_at TEXT,created_at TEXT NOT NULL,PRIMARY KEY(realm_id,user_id,digest),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS trusted_devices(
 realm_id TEXT NOT NULL,id TEXT NOT NULL,user_id TEXT NOT NULL,device_name TEXT,
 network_hash TEXT,user_agent TEXT,created_at TEXT NOT NULL,last_used_at TEXT NOT NULL,
 expires_at TEXT NOT NULL,revoked_at TEXT,PRIMARY KEY(realm_id,id),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS trusted_device_user_idx ON trusted_devices(realm_id,user_id,created_at);
CREATE TABLE IF NOT EXISTS trusted_device_tokens(
 realm_id TEXT NOT NULL,digest BLOB NOT NULL CHECK(length(digest)=32),device_id TEXT NOT NULL,
 expires_at TEXT NOT NULL,consumed_at TEXT,PRIMARY KEY(realm_id,digest),
 FOREIGN KEY(realm_id,device_id) REFERENCES trusted_devices(realm_id,id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS trusted_token_device_idx ON trusted_device_tokens(realm_id,device_id);
"#;

const MIGRATION_3: &str = r#"
CREATE TABLE IF NOT EXISTS iam_realms(
 realm_id TEXT PRIMARY KEY,initialized_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS iam_permissions(
 realm_id TEXT NOT NULL,id TEXT NOT NULL,key TEXT NOT NULL,description TEXT NOT NULL,
 enabled INTEGER NOT NULL CHECK(enabled IN(0,1)),created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
 PRIMARY KEY(realm_id,id),UNIQUE(realm_id,key));
CREATE TABLE IF NOT EXISTS iam_roles(
 realm_id TEXT NOT NULL,id TEXT NOT NULL,key TEXT NOT NULL,name TEXT NOT NULL,description TEXT NOT NULL,
 reserved INTEGER NOT NULL CHECK(reserved IN(0,1)),enabled INTEGER NOT NULL CHECK(enabled IN(0,1)),
 created_at TEXT NOT NULL,updated_at TEXT NOT NULL,PRIMARY KEY(realm_id,id),UNIQUE(realm_id,key));
CREATE TABLE IF NOT EXISTS iam_role_permissions(
 realm_id TEXT NOT NULL,role_id TEXT NOT NULL,permission_id TEXT NOT NULL,
 PRIMARY KEY(realm_id,role_id,permission_id),
 FOREIGN KEY(realm_id,role_id) REFERENCES iam_roles(realm_id,id) ON DELETE CASCADE,
 FOREIGN KEY(realm_id,permission_id) REFERENCES iam_permissions(realm_id,id) ON DELETE RESTRICT);
CREATE TABLE IF NOT EXISTS iam_service_accounts(
 realm_id TEXT NOT NULL,id TEXT NOT NULL,name TEXT NOT NULL,description TEXT NOT NULL,
 enabled INTEGER NOT NULL CHECK(enabled IN(0,1)),created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
 PRIMARY KEY(realm_id,id),UNIQUE(realm_id,name));
CREATE TABLE IF NOT EXISTS iam_principal_roles(
 realm_id TEXT NOT NULL,principal_kind TEXT NOT NULL CHECK(principal_kind IN('user','service_account')),
 principal_id TEXT NOT NULL,role_id TEXT NOT NULL,created_at TEXT NOT NULL,
 PRIMARY KEY(realm_id,principal_kind,principal_id,role_id),
 FOREIGN KEY(realm_id,role_id) REFERENCES iam_roles(realm_id,id) ON DELETE RESTRICT);
CREATE INDEX IF NOT EXISTS iam_principal_roles_lookup_idx ON iam_principal_roles(realm_id,principal_kind,principal_id);
CREATE TABLE IF NOT EXISTS iam_api_keys(
 realm_id TEXT NOT NULL,id TEXT NOT NULL,principal_kind TEXT NOT NULL CHECK(principal_kind IN('user','service_account')),
 principal_id TEXT NOT NULL,name TEXT NOT NULL,digest BLOB NOT NULL CHECK(length(digest)=32),
 created_at TEXT NOT NULL,expires_at TEXT NOT NULL,grace_expires_at TEXT,revoked_at TEXT,
 PRIMARY KEY(realm_id,id));
CREATE INDEX IF NOT EXISTS iam_api_keys_principal_idx ON iam_api_keys(realm_id,principal_kind,principal_id,created_at);
CREATE TABLE IF NOT EXISTS iam_api_key_scopes(
 realm_id TEXT NOT NULL,api_key_id TEXT NOT NULL,permission_id TEXT NOT NULL,
 PRIMARY KEY(realm_id,api_key_id,permission_id),
 FOREIGN KEY(realm_id,api_key_id) REFERENCES iam_api_keys(realm_id,id) ON DELETE CASCADE,
 FOREIGN KEY(realm_id,permission_id) REFERENCES iam_permissions(realm_id,id) ON DELETE RESTRICT);
"#;

const MIGRATION_4: &str = r#"
CREATE TABLE IF NOT EXISTS sdk_schema_compatibility(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),schema_version INTEGER NOT NULL,
 min_reader_version INTEGER NOT NULL,min_writer_version INTEGER NOT NULL);
INSERT INTO sdk_schema_compatibility(singleton,schema_version,min_reader_version,min_writer_version)
VALUES(1,4,4,4)
ON CONFLICT(singleton) DO UPDATE SET schema_version=excluded.schema_version,
 min_reader_version=excluded.min_reader_version,min_writer_version=excluded.min_writer_version;
CREATE TABLE IF NOT EXISTS audit_log(
 id TEXT PRIMARY KEY,realm_id TEXT NOT NULL,actor_kind TEXT NOT NULL,
 actor_user_id TEXT,subject_user_id TEXT,kind TEXT NOT NULL,outcome TEXT NOT NULL,
 metadata_json TEXT NOT NULL,occurred_at TEXT NOT NULL,outbox_event_id TEXT UNIQUE);
CREATE INDEX IF NOT EXISTS audit_log_realm_time_idx
 ON audit_log(realm_id,occurred_at DESC,id DESC);
INSERT OR IGNORE INTO audit_log(
 id,realm_id,actor_kind,actor_user_id,subject_user_id,kind,outcome,
 metadata_json,occurred_at,outbox_event_id)
SELECT id,realm_id,
 CASE WHEN kind IN('email_verification_requested','password_reset_requested','refresh_token_reuse_detected')
      THEN 'system' ELSE 'user' END,
 CASE WHEN kind IN('email_verification_requested','password_reset_requested','refresh_token_reuse_detected')
      THEN NULL ELSE user_id END,
 user_id,kind,
 CASE WHEN kind IN('refresh_token_reuse_detected','trusted_device_replay_detected')
      THEN 'denied' ELSE 'succeeded' END,
 payload,created_at,id
FROM outbox;
"#;

const MIGRATION_5: &str = r#"
CREATE TABLE IF NOT EXISTS passkey_credentials(
 realm_id TEXT NOT NULL,id TEXT NOT NULL,user_id TEXT NOT NULL,label TEXT NOT NULL,
 credential_id BLOB NOT NULL UNIQUE CHECK(length(credential_id) BETWEEN 1 AND 1023),
 provider_id TEXT NOT NULL,credential_format INTEGER NOT NULL,credential_blob BLOB NOT NULL,
 signature_counter INTEGER NOT NULL CHECK(signature_counter>=0),
 backup_eligible INTEGER NOT NULL CHECK(backup_eligible IN(0,1)),
 backed_up INTEGER NOT NULL CHECK(backed_up IN(0,1)),created_at TEXT NOT NULL,
 last_used_at TEXT,revoked_at TEXT,PRIMARY KEY(realm_id,id),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS passkey_user_idx
 ON passkey_credentials(realm_id,user_id,revoked_at,created_at DESC);
CREATE TABLE IF NOT EXISTS passkey_ceremonies(
 realm_id TEXT NOT NULL,digest BLOB NOT NULL CHECK(length(digest)=32),user_id TEXT NOT NULL,
 session_id TEXT,kind TEXT NOT NULL CHECK(kind IN('registration','authentication')),
 label TEXT,login_subject TEXT,device_name TEXT,network_hash TEXT,user_agent TEXT,
 remember_me INTEGER NOT NULL CHECK(remember_me IN(0,1)),provider_id TEXT NOT NULL,
 state_format INTEGER NOT NULL,state_blob BLOB NOT NULL,attempts INTEGER NOT NULL,
 max_attempts INTEGER NOT NULL,expires_at TEXT NOT NULL,created_at TEXT NOT NULL,consumed_at TEXT,
 PRIMARY KEY(realm_id,digest),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE,
 FOREIGN KEY(realm_id,session_id) REFERENCES sessions(realm_id,id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS passkey_ceremony_user_idx
 ON passkey_ceremonies(realm_id,user_id,kind,consumed_at);
INSERT INTO sdk_schema_compatibility(singleton,schema_version,min_reader_version,min_writer_version)
VALUES(1,5,5,5)
ON CONFLICT(singleton) DO UPDATE SET schema_version=excluded.schema_version,
 min_reader_version=excluded.min_reader_version,min_writer_version=excluded.min_writer_version;
"#;

const MIGRATION_6: &str = r#"
DROP TABLE login_attempts;
CREATE TABLE login_attempts(
 realm_id TEXT NOT NULL,subject TEXT NOT NULL,
 scope TEXT NOT NULL CHECK(scope IN('account','network')),
 attempts_json TEXT NOT NULL,blocked_until TEXT,
 PRIMARY KEY(realm_id,subject,scope));
ALTER TABLE outbox ADD COLUMN claim_id TEXT;
ALTER TABLE outbox ADD COLUMN consumer_id TEXT;
ALTER TABLE outbox ADD COLUMN lease_expires_at TEXT;
CREATE INDEX IF NOT EXISTS outbox_claimable_idx
 ON outbox(delivered_at,lease_expires_at,created_at,id);
CREATE INDEX IF NOT EXISTS outbox_claim_idx ON outbox(claim_id,delivered_at);
INSERT INTO sdk_schema_compatibility(singleton,schema_version,min_reader_version,min_writer_version)
VALUES(1,6,6,6)
ON CONFLICT(singleton) DO UPDATE SET schema_version=excluded.schema_version,
 min_reader_version=excluded.min_reader_version,min_writer_version=excluded.min_writer_version;
"#;

const MIGRATION_7: &str = r#"
ALTER TABLE users RENAME TO users_v6;
CREATE TABLE users(
 realm_id TEXT NOT NULL,id TEXT NOT NULL,email TEXT NOT NULL,normalized_email TEXT NOT NULL,
 email_verified INTEGER NOT NULL CHECK(email_verified IN(0,1)),password_hash TEXT,
 created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
 PRIMARY KEY(realm_id,id),UNIQUE(realm_id,normalized_email));
INSERT INTO users(
 realm_id,id,email,normalized_email,email_verified,password_hash,created_at,updated_at)
SELECT realm_id,id,email,normalized_email,email_verified,password_hash,created_at,updated_at
FROM users_v6;
DROP TABLE users_v6;
CREATE TABLE federated_identities(
 realm_id TEXT NOT NULL,id TEXT NOT NULL,user_id TEXT NOT NULL,provider_id TEXT NOT NULL,
 issuer TEXT NOT NULL,subject TEXT NOT NULL,verified_email TEXT NOT NULL,
 normalized_verified_email TEXT NOT NULL,created_at TEXT NOT NULL,last_used_at TEXT,revoked_at TEXT,
 PRIMARY KEY(realm_id,id),UNIQUE(realm_id,issuer,subject),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE);
CREATE INDEX federated_identity_user_idx
 ON federated_identities(realm_id,user_id,revoked_at,created_at DESC);
CREATE TABLE federated_link_challenges(
 realm_id TEXT NOT NULL,digest BLOB NOT NULL CHECK(length(digest)=32),user_id TEXT NOT NULL,
 identity_id TEXT NOT NULL,provider_id TEXT NOT NULL,issuer TEXT NOT NULL,subject TEXT NOT NULL,
 verified_email TEXT NOT NULL,normalized_verified_email TEXT NOT NULL,expires_at TEXT NOT NULL,
 created_at TEXT NOT NULL,consumed_at TEXT,PRIMARY KEY(realm_id,digest),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE);
CREATE INDEX federated_link_user_idx
 ON federated_link_challenges(realm_id,user_id,consumed_at,created_at DESC);
CREATE INDEX federated_link_identity_idx
 ON federated_link_challenges(realm_id,issuer,subject,consumed_at);
INSERT INTO sdk_schema_compatibility(singleton,schema_version,min_reader_version,min_writer_version)
VALUES(1,7,7,7)
ON CONFLICT(singleton) DO UPDATE SET schema_version=excluded.schema_version,
 min_reader_version=excluded.min_reader_version,min_writer_version=excluded.min_writer_version;
"#;

const MIGRATION_8: &str = r#"
CREATE TABLE email_otp_challenges(
 realm_id TEXT NOT NULL,normalized_email TEXT NOT NULL,email TEXT NOT NULL,user_id TEXT NOT NULL,
 creates_user INTEGER NOT NULL CHECK(creates_user IN(0,1)),
 digest BLOB NOT NULL CHECK(length(digest)=32),attempts INTEGER NOT NULL,max_attempts INTEGER NOT NULL,
 expires_at TEXT NOT NULL,created_at TEXT NOT NULL,consumed_at TEXT,
 PRIMARY KEY(realm_id,normalized_email));
CREATE INDEX email_otp_expiry_idx
 ON email_otp_challenges(realm_id,expires_at,consumed_at);
INSERT INTO sdk_schema_compatibility(singleton,schema_version,min_reader_version,min_writer_version)
VALUES(1,8,8,8)
ON CONFLICT(singleton) DO UPDATE SET schema_version=excluded.schema_version,
 min_reader_version=excluded.min_reader_version,min_writer_version=excluded.min_writer_version;
"#;

const MIGRATION_9: &str = r#"
CREATE TABLE auth_flows(
 realm_id TEXT NOT NULL,id TEXT NOT NULL,intent TEXT NOT NULL,steps_json TEXT NOT NULL,
 completed_steps INTEGER NOT NULL CHECK(completed_steps>=0),
 revision INTEGER NOT NULL CHECK(revision>=0),
 status TEXT NOT NULL CHECK(status IN('pending','completed','cancelled')),
 created_at TEXT NOT NULL,updated_at TEXT NOT NULL,expires_at TEXT NOT NULL,
 PRIMARY KEY(realm_id,id));
CREATE INDEX auth_flow_expiry_idx ON auth_flows(realm_id,status,expires_at);
INSERT INTO sdk_schema_compatibility(singleton,schema_version,min_reader_version,min_writer_version)
VALUES(1,9,9,9)
ON CONFLICT(singleton) DO UPDATE SET schema_version=excluded.schema_version,
 min_reader_version=excluded.min_reader_version,min_writer_version=excluded.min_writer_version;
"#;

const MIGRATION_10: &str = r#"
ALTER TABLE users ADD COLUMN password_revision INTEGER NOT NULL DEFAULT 0
 CHECK(typeof(password_revision)='integer' AND password_revision>=0);
ALTER TABLE mfa_login_challenges ADD COLUMN password_revision INTEGER NOT NULL DEFAULT 0
 CHECK(typeof(password_revision)='integer' AND password_revision>=0);
UPDATE mfa_login_challenges SET consumed_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE consumed_at IS NULL;
UPDATE mfa_enrollments SET expires_at='1970-01-01T00:00:00Z';
INSERT INTO sdk_schema_compatibility(singleton,schema_version,min_reader_version,min_writer_version)
VALUES(1,10,10,10)
ON CONFLICT(singleton) DO UPDATE SET schema_version=excluded.schema_version,
 min_reader_version=excluded.min_reader_version,min_writer_version=excluded.min_writer_version;
"#;

const MIGRATION_11: &str = r#"
ALTER TABLE mfa_login_challenges ADD COLUMN flow_id TEXT;
ALTER TABLE mfa_login_challenges ADD COLUMN flow_revision INTEGER
 CHECK((flow_id IS NULL AND flow_revision IS NULL) OR
       (flow_id IS NOT NULL AND flow_revision IS NOT NULL AND
        typeof(flow_revision)='integer' AND flow_revision>=1));
CREATE UNIQUE INDEX mfa_login_flow_idx ON mfa_login_challenges(realm_id,flow_id)
 WHERE flow_id IS NOT NULL;
CREATE TRIGGER mfa_login_flow_owner_insert BEFORE INSERT ON mfa_login_challenges
 WHEN NEW.flow_id IS NOT NULL AND NOT EXISTS(
  SELECT 1 FROM auth_flows WHERE realm_id=NEW.realm_id AND id=NEW.flow_id)
 BEGIN SELECT RAISE(ABORT,'MFA challenge Flow owner missing'); END;
CREATE TRIGGER mfa_login_flow_owner_update BEFORE UPDATE OF realm_id,flow_id ON mfa_login_challenges
 WHEN NEW.flow_id IS NOT NULL AND NOT EXISTS(
  SELECT 1 FROM auth_flows WHERE realm_id=NEW.realm_id AND id=NEW.flow_id)
 BEGIN SELECT RAISE(ABORT,'MFA challenge Flow owner missing'); END;
CREATE TRIGGER auth_flow_mfa_restrict_delete BEFORE DELETE ON auth_flows
 WHEN EXISTS(SELECT 1 FROM mfa_login_challenges
  WHERE realm_id=OLD.realm_id AND flow_id=OLD.id)
 BEGIN SELECT RAISE(ABORT,'MFA challenge still references Flow'); END;
INSERT INTO sdk_schema_compatibility(singleton,schema_version,min_reader_version,min_writer_version)
VALUES(1,11,11,11)
ON CONFLICT(singleton) DO UPDATE SET schema_version=excluded.schema_version,
 min_reader_version=excluded.min_reader_version,min_writer_version=excluded.min_writer_version;
"#;

const MIGRATION_12: &str = r#"
CREATE TABLE auth_flow_receipts(
 realm_id TEXT NOT NULL,flow_id TEXT NOT NULL,
 operation TEXT NOT NULL CHECK(operation IN('password_primary','mfa_completion')),
 key_digest BLOB NOT NULL CHECK(length(key_digest)=32),
 fingerprint_format_version INTEGER NOT NULL CHECK(fingerprint_format_version=1),
 fingerprint_key_id TEXT NOT NULL,fingerprint_digest BLOB NOT NULL CHECK(length(fingerprint_digest)=32),
 sealed_format_version INTEGER NOT NULL CHECK(sealed_format_version=1),
 sealed_algorithm TEXT NOT NULL CHECK(sealed_algorithm='xchacha20_poly1305'),
 sealed_key_id TEXT NOT NULL,sealed_nonce BLOB NOT NULL CHECK(length(sealed_nonce)=24),
 sealed_ciphertext BLOB NOT NULL CHECK(length(sealed_ciphertext)>=16),
 result_kind TEXT NOT NULL CHECK(result_kind IN('session','challenge')),
 session_id TEXT,challenge_digest BLOB,
 created_at TEXT NOT NULL,expires_at TEXT NOT NULL,
 PRIMARY KEY(realm_id,flow_id,operation),
 FOREIGN KEY(realm_id,flow_id) REFERENCES auth_flows(realm_id,id),
 CHECK((result_kind='session' AND session_id IS NOT NULL AND challenge_digest IS NULL) OR
       (result_kind='challenge' AND session_id IS NULL AND challenge_digest IS NOT NULL
        AND length(challenge_digest)=32)));
CREATE INDEX auth_flow_receipts_expiry_idx ON auth_flow_receipts(expires_at);
INSERT INTO sdk_schema_compatibility(singleton,schema_version,min_reader_version,min_writer_version)
VALUES(1,12,12,12)
ON CONFLICT(singleton) DO UPDATE SET schema_version=excluded.schema_version,
 min_reader_version=excluded.min_reader_version,min_writer_version=excluded.min_writer_version;
"#;

const MIGRATION_13: &str = r#"
CREATE TABLE auth_flow_receipt_tombstones(
 realm_id TEXT NOT NULL,flow_id TEXT NOT NULL,
 operation TEXT NOT NULL CHECK(operation IN('password_primary','mfa_completion')),
 redacted_at TEXT NOT NULL,
 PRIMARY KEY(realm_id,flow_id,operation),
 FOREIGN KEY(realm_id,flow_id) REFERENCES auth_flows(realm_id,id));
INSERT INTO sdk_schema_compatibility(singleton,schema_version,min_reader_version,min_writer_version)
VALUES(1,13,13,13)
ON CONFLICT(singleton) DO UPDATE SET schema_version=excluded.schema_version,
 min_reader_version=excluded.min_reader_version,min_writer_version=excluded.min_writer_version;
"#;

// v14: account state for disable and scheduled deletion, the refresh retry
// chain, expiry indexes for purging, and passkey ids unique per realm. SQLite
// cannot drop a column constraint, so the passkey table is rebuilt.
const MIGRATION_14: &str = r#"
ALTER TABLE users ADD COLUMN disabled_at TEXT;
ALTER TABLE users ADD COLUMN deletion_scheduled_at TEXT;
CREATE INDEX users_deletion_idx ON users(deletion_scheduled_at)
 WHERE deletion_scheduled_at IS NOT NULL;
ALTER TABLE refresh_tokens ADD COLUMN replaced_by BLOB
 CHECK(replaced_by IS NULL OR length(replaced_by)=32);
CREATE INDEX access_tokens_expiry_idx ON access_tokens(expires_at);
CREATE INDEX refresh_tokens_expiry_idx ON refresh_tokens(expires_at);
CREATE INDEX sessions_expiry_idx ON sessions(expires_at);
CREATE TABLE passkey_credentials_v14(
 realm_id TEXT NOT NULL,id TEXT NOT NULL,user_id TEXT NOT NULL,label TEXT NOT NULL,
 credential_id BLOB NOT NULL CHECK(length(credential_id) BETWEEN 1 AND 1023),
 provider_id TEXT NOT NULL,credential_format INTEGER NOT NULL,credential_blob BLOB NOT NULL,
 signature_counter INTEGER NOT NULL CHECK(signature_counter>=0),
 backup_eligible INTEGER NOT NULL CHECK(backup_eligible IN(0,1)),
 backed_up INTEGER NOT NULL CHECK(backed_up IN(0,1)),created_at TEXT NOT NULL,
 last_used_at TEXT,revoked_at TEXT,PRIMARY KEY(realm_id,id),UNIQUE(realm_id,credential_id),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE);
INSERT INTO passkey_credentials_v14(realm_id,id,user_id,label,credential_id,provider_id,
 credential_format,credential_blob,signature_counter,backup_eligible,backed_up,created_at,
 last_used_at,revoked_at)
SELECT realm_id,id,user_id,label,credential_id,provider_id,credential_format,credential_blob,
 signature_counter,backup_eligible,backed_up,created_at,last_used_at,revoked_at
FROM passkey_credentials;
DROP TABLE passkey_credentials;
ALTER TABLE passkey_credentials_v14 RENAME TO passkey_credentials;
CREATE INDEX passkey_user_idx
 ON passkey_credentials(realm_id,user_id,revoked_at,created_at DESC);
CREATE TABLE email_change_challenges(
 realm_id TEXT NOT NULL,digest BLOB NOT NULL CHECK(length(digest)=32),user_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN('confirm','revert')),old_email TEXT NOT NULL,new_email TEXT NOT NULL,
 expires_at TEXT NOT NULL,created_at TEXT NOT NULL,consumed_at TEXT,PRIMARY KEY(realm_id,digest),
 FOREIGN KEY(realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE);
CREATE INDEX email_change_user_idx ON email_change_challenges(realm_id,user_id) WHERE consumed_at IS NULL;
CREATE INDEX email_change_expiry_idx ON email_change_challenges(expires_at);
CREATE INDEX audit_log_subject_idx ON audit_log(realm_id,subject_user_id) WHERE subject_user_id IS NOT NULL;
CREATE INDEX audit_log_actor_idx ON audit_log(realm_id,actor_user_id) WHERE actor_user_id IS NOT NULL;
CREATE INDEX outbox_user_idx ON outbox(realm_id,user_id);
INSERT INTO sdk_schema_compatibility(singleton,schema_version,min_reader_version,min_writer_version)
VALUES(1,14,14,14)
ON CONFLICT(singleton) DO UPDATE SET schema_version=excluded.schema_version,
 min_reader_version=excluded.min_reader_version,min_writer_version=excluded.min_writer_version;
"#;

// v15: check values of the root key generations (ADR 0021). An older SDK
// ignores the table, so it can still read and write this database.
const MIGRATION_15: &str = r#"
CREATE TABLE crypto_key_checks(
 generation INTEGER PRIMARY KEY CHECK(generation BETWEEN 1 AND 32767),
 kcv BLOB NOT NULL CHECK(length(kcv)=16),
 activated_at TEXT NOT NULL,backup_verified_at TEXT);
INSERT INTO sdk_schema_compatibility(singleton,schema_version,min_reader_version,min_writer_version)
VALUES(1,15,14,14)
ON CONFLICT(singleton) DO UPDATE SET schema_version=excluded.schema_version,
 min_reader_version=excluded.min_reader_version,min_writer_version=excluded.min_writer_version;
"#;

/// Result returned by an explicit schema migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Version observed before migration.
    pub from: u32,
    /// Version after migration.
    pub to: u32,
    /// Ordered versions applied by this invocation.
    pub applied: Vec<u32>,
}

/// Explicit, host-controlled SQLite migrator.
pub struct SqliteMigrator;

impl SqliteMigrator {
    /// Migrates the database at `path` to [`LATEST_SCHEMA_VERSION`].
    pub fn migrate(path: impl AsRef<Path>) -> Result<MigrationReport, AuthError> {
        let mut connection = Connection::open(path).map_err(storage)?;
        configure(&connection)?;
        migrate_connection(&mut connection)
    }
}

/// How hard SQLite works to keep the last commits after a power loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SqliteDurability {
    /// `synchronous=FULL`: every commit reaches the disk before it returns.
    #[default]
    Full,
    /// `synchronous=NORMAL`: with WAL the file never corrupts, but commits
    /// made just before a power loss (not a crash of the process) can be lost.
    /// Commits are much faster.
    Normal,
}

/// Connection options for [`SqliteAuthStore::open_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqliteOptions {
    /// Read-only connections for lookups that write nothing. All writes go
    /// through one writer connection. `0` sends everything to the writer.
    pub readers: usize,
    /// Commit durability.
    pub durability: SqliteDurability,
}

impl Default for SqliteOptions {
    fn default() -> Self {
        Self {
            readers: 4,
            durability: SqliteDurability::Full,
        }
    }
}

/// SQLite-backed authentication store.
///
/// Blocking calls run on Tokio's blocking pool. One writer connection runs
/// every change; `IMMEDIATE` transactions make refresh and one-time-token
/// consumption atomic across processes. Lookups on the hot path use a small
/// pool of read-only connections, which WAL lets run beside the writer.
pub struct SqliteAuthStore {
    writer: Writer,
    readers: Arc<[Arc<Mutex<Connection>>]>,
    next_reader: Arc<std::sync::atomic::AtomicUsize>,
}

impl SqliteAuthStore {
    /// Opens an already-migrated database and refuses schema drift.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthError> {
        Self::open_with(path, SqliteOptions::default())
    }

    /// Like [`Self::open`], with explicit readers and durability.
    pub fn open_with(path: impl AsRef<Path>, options: SqliteOptions) -> Result<Self, AuthError> {
        if options.readers > 64 {
            return Err(AuthError::invalid_input());
        }
        let path = path.as_ref();
        let connection = Connection::open(path).map_err(storage)?;
        configure(&connection)?;
        set_durability(&connection, options.durability)?;
        require_current_schema(&connection)?;
        let mut readers = Vec::with_capacity(options.readers);
        for _ in 0..options.readers {
            let reader = Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(storage)?;
            reader
                .busy_timeout(std::time::Duration::from_secs(5))
                .map_err(storage)?;
            reader
                .pragma_update(None, "query_only", "ON")
                .map_err(storage)?;
            readers.push(Arc::new(Mutex::new(reader)));
        }
        Ok(Self {
            writer: Writer::spawn(connection)?,
            readers: readers.into(),
            next_reader: Arc::default(),
        })
    }

    /// Creates an isolated in-memory database with the production schema.
    /// It has no read pool: every connection would see its own database.
    pub fn in_memory() -> Result<Self, AuthError> {
        let mut connection = Connection::open_in_memory().map_err(storage)?;
        configure(&connection)?;
        migrate_connection(&mut connection)?;
        Ok(Self {
            writer: Writer::spawn(connection)?,
            readers: Arc::new([]),
            next_reader: Arc::default(),
        })
    }

    /// Runs a lookup on a read-only connection, or on the writer when the
    /// store has no read pool. The closure must not write.
    async fn read<T, F>(&self, operation: F) -> Result<T, AuthError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, AuthError> + Send + 'static,
    {
        if self.readers.is_empty() {
            return self.run(move |connection| operation(connection)).await;
        }
        let index = self
            .next_reader
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            % self.readers.len();
        let reader = Arc::clone(&self.readers[index]);
        tokio::task::spawn_blocking(move || {
            let guard = reader
                .lock()
                .map_err(|_| AuthError::storage_unavailable())?;
            operation(&guard)
        })
        .await
        .map_err(|_| AuthError::storage_unavailable())?
    }

    async fn run<T, F>(&self, operation: F) -> Result<T, AuthError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, AuthError> + Send + 'static,
    {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let job: WriteJob = Box::new(move |connection: &mut Connection| -> Completion {
            let result = operation(connection);
            Box::new(move |committed: Result<(), AuthError>| {
                let outcome = match (result, committed) {
                    (Err(error), _) | (Ok(_), Err(error)) => Err(error),
                    (Ok(value), Ok(())) => Ok(value),
                };
                // The caller may have stopped waiting; the write stands.
                drop(sender.send(outcome));
            })
        });
        self.writer
            .jobs
            .send(job)
            .map_err(|_| AuthError::storage_unavailable())?;
        receiver
            .await
            .map_err(|_| AuthError::storage_unavailable())?
    }
}

/// Delivers a write's result once its batch is committed (or not).
type Completion = Box<dyn FnOnce(Result<(), AuthError>) + Send>;
/// One queued write: runs on the writer connection, returns its completion.
type WriteJob = Box<dyn FnOnce(&mut Connection) -> Completion + Send>;

/// Most writes one commit, and so one fsync, carries.
const MAX_BATCH: usize = 64;

/// The single writer connection, owned by a dedicated thread (group commit).
///
/// Writes queue here. The thread takes every queued write (up to
/// [`MAX_BATCH`]), opens one `BEGIN IMMEDIATE`, runs each write in its own
/// savepoint ([`immediate`]) and commits once. A write that fails rolls back
/// only its savepoint, exactly as it rolled back its own transaction before.
/// Results are delivered only after the commit, so no write is acknowledged
/// before it is durable. Alone, a write costs what it did; under load many
/// writes share one fsync instead of queuing for one each.
struct Writer {
    jobs: std::sync::mpsc::Sender<WriteJob>,
}

impl Writer {
    fn spawn(connection: Connection) -> Result<Self, AuthError> {
        let (jobs, queue) = std::sync::mpsc::channel::<WriteJob>();
        std::thread::Builder::new()
            .name("sdk-auth-sqlite-writer".to_owned())
            .spawn(move || write_loop(connection, &queue))
            .map_err(|_| AuthError::storage_unavailable())?;
        Ok(Self { jobs })
    }
}

/// Ends when the store is dropped: the queue closes and the connection with it.
fn write_loop(mut connection: Connection, queue: &std::sync::mpsc::Receiver<WriteJob>) {
    while let Ok(first) = queue.recv() {
        let mut batch = vec![first];
        while batch.len() < MAX_BATCH {
            match queue.try_recv() {
                Ok(job) => batch.push(job),
                Err(_) => break,
            }
        }
        commit_batch(&mut connection, batch);
    }
}

fn commit_batch(connection: &mut Connection, batch: Vec<WriteJob>) {
    let mut jobs = batch.into_iter().peekable();
    while jobs.peek().is_some() {
        if connection.execute_batch("BEGIN IMMEDIATE").is_err() {
            // Dropping the rest refuses them: each caller sees
            // `StorageUnavailable`, as a failed BEGIN reported before.
            return;
        }
        let mut done: Vec<Completion> = Vec::new();
        let mut broken = false;
        for job in jobs.by_ref() {
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(connection)));
            match outcome {
                // SQLite ends the whole transaction on some errors (disk full,
                // I/O). Then nothing done so far in this batch is durable.
                Ok(completion) if !connection.is_autocommit() => done.push(completion),
                _ => {
                    broken = true;
                    break;
                }
            }
        }
        if broken {
            drop(connection.execute_batch("ROLLBACK"));
            // Dropped completions refuse their writes; the remaining jobs get
            // a fresh transaction.
            drop(done);
            continue;
        }
        if connection.execute_batch("COMMIT").is_err() {
            drop(connection.execute_batch("ROLLBACK"));
            drop(done);
            continue;
        }
        for completion in done {
            completion(Ok(()));
        }
    }
}

impl UnitOfWorkStore for SqliteAuthStore {
    fn unit_of_work_capabilities(&self) -> UnitOfWorkCapabilities {
        UnitOfWorkCapabilities::REQUIRED
    }
}

#[async_trait]
impl RootKeyStore for SqliteAuthStore {
    async fn key_checks(&self) -> Result<Vec<KeyCheck>, AuthError> {
        self.run(move |connection| {
            let mut statement = connection
                .prepare(
                    "SELECT generation,kcv,backup_verified_at FROM crypto_key_checks ORDER BY generation",
                )
                .map_err(storage)?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, u16>(0)?,
                        row.get::<_, [u8; 16]>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                })
                .map_err(storage)?;
            rows.map(|row| {
                let (generation, kcv, verified) = row.map_err(storage)?;
                Ok(KeyCheck {
                    generation: Generation::new(generation)
                        .ok_or_else(AuthError::storage_unavailable)?,
                    kcv,
                    backup_verified_at: verified.as_deref().map(parse_ts).transpose()?,
                })
            })
            .collect()
        })
        .await
    }

    async fn record_key_check(
        &self,
        generation: Generation,
        kcv: [u8; 16],
        now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        self.run(move |connection| {
            connection
                .execute(
                    "INSERT INTO crypto_key_checks(generation,kcv,activated_at) VALUES(?1,?2,?3) ON CONFLICT(generation) DO NOTHING",
                    params![generation.get(), kcv, ts(now)],
                )
                .map_err(storage)?;
            Ok(())
        })
        .await
    }

    async fn has_password_prefix(&self, prefix: &str) -> Result<bool, AuthError> {
        let prefix = prefix.to_owned();
        self.run(move |connection| {
            connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE substr(password_hash,1,length(?1))=?1)",
                    params![prefix],
                    |row| row.get(0),
                )
                .map_err(storage)
        })
        .await
    }

    async fn mark_key_backup(
        &self,
        generation: Generation,
        now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        self.run(move |connection| {
            let marked = connection
                .execute(
                    "UPDATE crypto_key_checks SET backup_verified_at=?1 WHERE generation=?2",
                    params![ts(now), generation.get()],
                )
                .map_err(storage)?;
            if marked == 1 {
                Ok(())
            } else {
                Err(AuthError::invalid_input())
            }
        })
        .await
    }
}

#[async_trait]
impl AuthFlowStore for SqliteAuthStore {
    async fn create_auth_flow(&self, flow: AuthFlow) -> Result<(), AuthError> {
        let snapshot = flow.snapshot();
        let steps_json =
            serde_json::to_string(&snapshot.steps).map_err(|_| AuthError::storage_unavailable())?;
        let intent = auth_flow_intent_name(snapshot.intent)?.to_owned();
        let status = auth_flow_status_name(snapshot.status)?.to_owned();
        self.run(move |connection| {
            let result = connection.execute(
                "INSERT INTO auth_flows(realm_id,id,intent,steps_json,completed_steps,revision,status,created_at,updated_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                params![
                    snapshot.realm_id.to_string(),
                    snapshot.id.to_string(),
                    intent,
                    steps_json,
                    i64::try_from(snapshot.completed_steps)
                        .map_err(|_| AuthError::storage_unavailable())?,
                    i64::try_from(snapshot.revision)
                        .map_err(|_| AuthError::storage_unavailable())?,
                    status,
                    ts(snapshot.created_at),
                    ts(snapshot.updated_at),
                    ts(snapshot.expires_at),
                ],
            );
            match result {
                Ok(1) => Ok(()),
                Ok(_) => Err(AuthError::storage_unavailable()),
                Err(error)
                    if error.sqlite_error_code()
                        == Some(rusqlite::ErrorCode::ConstraintViolation) =>
                {
                    Err(AuthError::new(
                        ErrorCode::Conflict,
                        "authentication flow already exists",
                        false,
                    ))
                }
                Err(error) => Err(storage(error)),
            }
        })
        .await
    }

    async fn find_auth_flow(
        &self,
        realm_id: RealmId,
        flow_id: AuthFlowId,
    ) -> Result<Option<AuthFlow>, AuthError> {
        self.run(move |connection| load_auth_flow(connection, realm_id, flow_id))
            .await
    }

    async fn mutate_auth_flow(&self, command: MutateAuthFlow) -> Result<AuthFlow, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let mut flow = load_auth_flow(&transaction, command.realm_id, command.flow_id)?
                .ok_or_else(invalid_auth_flow)?;
            #[allow(unreachable_patterns)]
            match command.mutation {
                AuthFlowMutation::Advance(step) => {
                    flow.advance(command.expected_revision, step, command.now)?;
                }
                AuthFlowMutation::Cancel => {
                    flow.cancel(command.expected_revision, command.now)?;
                }
                _ => return Err(AuthError::invalid_input()),
            }
            let snapshot = flow.snapshot();
            let status = auth_flow_status_name(snapshot.status)?;
            let changed = transaction
                .execute(
                    "UPDATE auth_flows SET completed_steps=?,revision=?,status=?,updated_at=? WHERE realm_id=? AND id=? AND revision=?",
                    params![
                        i64::try_from(snapshot.completed_steps)
                            .map_err(|_| AuthError::storage_unavailable())?,
                        i64::try_from(snapshot.revision)
                            .map_err(|_| AuthError::storage_unavailable())?,
                        status,
                        ts(snapshot.updated_at),
                        snapshot.realm_id.to_string(),
                        snapshot.id.to_string(),
                        i64::try_from(command.expected_revision)
                            .map_err(|_| AuthError::storage_unavailable())?,
                    ],
                )
                .map_err(storage)?;
            if changed != 1 {
                return Err(AuthError::new(
                    ErrorCode::Conflict,
                    "authentication flow changed",
                    true,
                ));
            }
            transaction.commit().map_err(storage)?;
            Ok(flow)
        })
        .await
    }
}

#[async_trait]
impl IdentityStore for SqliteAuthStore {
    async fn find_flow_receipt(
        &self,
        realm_id: RealmId,
        flow_id: AuthFlowId,
        operation: FlowReceiptOperation,
    ) -> Result<Option<StoredFlowReceipt>, AuthError> {
        self.run(move |connection| load_flow_receipt(connection, realm_id, flow_id, operation))
            .await
    }

    async fn redact_expired_flow_receipts(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<u32, AuthError> {
        if !(1..=1000).contains(&limit) {
            return Err(AuthError::invalid_input());
        }
        self.run(move |connection| {
            let tx = immediate(connection)?;
            let expired = {
                let mut statement = tx.prepare(
                    "SELECT realm_id,flow_id,operation FROM auth_flow_receipts WHERE expires_at<=? ORDER BY expires_at LIMIT ?",
                ).map_err(storage)?;
                let rows = statement.query_map(params![ts(now), i64::from(limit)], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?))
                }).map_err(storage)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(storage)?
            };
            let count = u32::try_from(expired.len()).map_err(|_| AuthError::storage_unavailable())?;
            for (realm_id, flow_id, operation) in expired {
                tx.execute(
                    "INSERT INTO auth_flow_receipt_tombstones(realm_id,flow_id,operation,redacted_at) VALUES(?,?,?,?) ON CONFLICT(realm_id,flow_id,operation) DO NOTHING",
                    params![realm_id, flow_id, operation, ts(now)],
                ).map_err(storage)?;
                tx.execute(
                    "DELETE FROM auth_flow_receipts WHERE realm_id=? AND flow_id=? AND operation=?",
                    params![realm_id, flow_id, operation],
                ).map_err(storage)?;
            }
            tx.commit().map_err(storage)?;
            Ok(count)
        }).await
    }

    async fn find_receipt_auth_flow(
        &self,
        realm_id: RealmId,
        flow_id: AuthFlowId,
    ) -> Result<Option<AuthFlow>, AuthError> {
        self.run(move |connection| load_auth_flow(connection, realm_id, flow_id))
            .await
    }

    async fn find_password_user_by_email(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
    ) -> Result<Option<sdk_auth_core::StoredPasswordUser>, AuthError> {
        let normalized = normalized_email.to_owned();
        self.read(move |connection| {
            let row = connection.query_row(
                "SELECT id,email,email_verified,password_hash,created_at,updated_at,password_revision FROM users WHERE realm_id=? AND normalized_email=?",
                params![realm_id.to_string(), normalized],
                |row| Ok((stored_user(row, realm_id)?, row.get::<_, i64>(6)?)),
            ).optional().map_err(storage)?;
            row.map(|(stored, revision)| Ok(sdk_auth_core::StoredPasswordUser {
                stored: stored?, revision: u64::try_from(revision).map_err(|_| AuthError::storage_unavailable())?,
            })).transpose()
        }).await
    }

    async fn commit_password_login(
        &self,
        guard: sdk_auth_core::PasswordLoginGuard,
        grant: sdk_auth_core::PasswordLoginGrant,
    ) -> Result<sdk_auth_core::PasswordLoginCommit, AuthError> {
        use sdk_auth_core::{PasswordLoginCommit, PasswordLoginGrant};
        guard.validate_grant(&grant)?;
        self.run(move |connection| {
            let tx = immediate(connection)?;
            if read_password_revision(&tx, guard.realm_id, guard.user_id)? != Some(guard.revision) {
                return Err(AuthError::invalid_credentials());
            }
            let factor = tx
                .query_row(
                    "SELECT id FROM mfa_totp_factors WHERE realm_id=? AND user_id=?",
                    params![guard.realm_id.to_string(), guard.user_id.to_string()],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(storage)?;
            if factor != guard.expected_factor_id.map(|id| id.to_string()) {
                return Err(AuthError::invalid_credentials());
            }
            let outcome = match grant {
                PasswordLoginGrant::Session(command) => {
                    insert_session(&tx, &command)?;
                    PasswordLoginCommit::Persisted
                }
                PasswordLoginGrant::Challenge(challenge) => {
                    replace_login_challenge(&tx, &challenge)?;
                    PasswordLoginCommit::Persisted
                }
                PasswordLoginGrant::Trusted(command) => {
                    PasswordLoginCommit::Trusted(rotate_trusted_login(&tx, *command)?)
                }
            };
            tx.commit().map_err(storage)?;
            Ok(outcome)
        })
        .await
    }

    async fn commit_flow_password_login(
        &self,
        command: sdk_auth_core::FlowBoundPasswordLogin,
    ) -> Result<AuthFlow, AuthError> {
        command.validate()?;
        self.run(move |connection| {
            let tx = immediate(connection)?;
            let guard = command.guard;
            if read_password_revision(&tx, guard.realm_id, guard.user_id)? != Some(guard.revision) {
                return Err(AuthError::invalid_credentials());
            }
            let factor = tx
                .query_row(
                    "SELECT id FROM mfa_totp_factors WHERE realm_id=? AND user_id=?",
                    params![guard.realm_id.to_string(), guard.user_id.to_string()],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(storage)?;
            if factor.is_some() {
                return Err(AuthError::invalid_credentials());
            }
            let mut flow = load_auth_flow(&tx, command.flow.realm_id, command.flow.flow_id)?
                .ok_or_else(invalid_auth_flow)?;
            command.validate_flow(&flow)?;
            flow.advance(
                command.flow.expected_revision,
                sdk_auth_core::AuthFlowStepKind::VerifyPrimary,
                command.flow.now,
            )?;
            insert_session(&tx, &command.session)?;
            let snapshot = flow.snapshot();
            let changed = tx.execute(
                "UPDATE auth_flows SET completed_steps=?,revision=?,status=?,updated_at=? WHERE realm_id=? AND id=? AND revision=?",
                params![
                    i64::try_from(snapshot.completed_steps).map_err(|_| AuthError::storage_unavailable())?,
                    i64::try_from(snapshot.revision).map_err(|_| AuthError::storage_unavailable())?,
                    auth_flow_status_name(snapshot.status)?,
                    ts(snapshot.updated_at),
                    snapshot.realm_id.to_string(),
                    snapshot.id.to_string(),
                    i64::try_from(command.flow.expected_revision).map_err(|_| AuthError::storage_unavailable())?,
                ],
            ).map_err(storage)?;
            if changed != 1 {
                return Err(AuthError::new(ErrorCode::Conflict, "authentication flow changed", true));
            }
            if let Some(receipt) = &command.receipt {
                insert_flow_receipt(&tx, receipt)?;
            }
            tx.commit().map_err(storage)?;
            Ok(flow)
        }).await
    }

    async fn commit_flow_password_challenge(
        &self,
        command: sdk_auth_core::FlowBoundPasswordChallenge,
    ) -> Result<AuthFlow, AuthError> {
        command.validate()?;
        self.run(move |connection| {
            let tx = immediate(connection)?;
            let guard = command.guard;
            if read_password_revision(&tx, guard.realm_id, guard.user_id)? != Some(guard.revision) {
                return Err(AuthError::invalid_credentials());
            }
            let factor = tx.query_row(
                "SELECT id FROM mfa_totp_factors WHERE realm_id=? AND user_id=?",
                params![guard.realm_id.to_string(), guard.user_id.to_string()],
                |row| row.get::<_, String>(0),
            ).optional().map_err(storage)?;
            if factor != guard.expected_factor_id.map(|id| id.to_string()) {
                return Err(AuthError::invalid_credentials());
            }
            let mut flow = load_auth_flow(&tx, command.flow.realm_id, command.flow.flow_id)?
                .ok_or_else(invalid_auth_flow)?;
            command.validate_flow(&flow)?;
            flow.complete_password_primary(
                command.flow.expected_revision,
                command.appended_second_factor.as_deref(),
                command.flow.now,
            )?;
            replace_login_challenge(&tx, &command.challenge)?;
            let snapshot = flow.snapshot();
            let steps_json = serde_json::to_string(&snapshot.steps)
                .map_err(|_| AuthError::storage_unavailable())?;
            let changed = tx.execute(
                "UPDATE auth_flows SET steps_json=?,completed_steps=?,revision=?,status=?,updated_at=? WHERE realm_id=? AND id=? AND revision=?",
                params![
                    steps_json,
                    i64::try_from(snapshot.completed_steps).map_err(|_| AuthError::storage_unavailable())?,
                    i64::try_from(snapshot.revision).map_err(|_| AuthError::storage_unavailable())?,
                    auth_flow_status_name(snapshot.status)?, ts(snapshot.updated_at),
                    snapshot.realm_id.to_string(), snapshot.id.to_string(),
                    i64::try_from(command.flow.expected_revision).map_err(|_| AuthError::storage_unavailable())?,
                ],
            ).map_err(storage)?;
            if changed != 1 {
                return Err(AuthError::new(ErrorCode::Conflict, "authentication flow changed", true));
            }
            if let Some(receipt) = &command.receipt {
                insert_flow_receipt(&tx, receipt)?;
            }
            tx.commit().map_err(storage)?;
            Ok(flow)
        }).await
    }

    async fn change_password(&self, c: sdk_auth_core::ChangePassword) -> Result<bool, AuthError> {
        let revision =
            i64::try_from(c.expected_revision).map_err(|_| AuthError::storage_unavailable())?;
        self.run(move |connection| {
            let tx = immediate(connection)?;
            let changed = tx.execute(
                "UPDATE users SET password_hash=?1,updated_at=?2,password_revision=password_revision+1 WHERE realm_id=?3 AND id=?4 AND password_hash IS NOT NULL AND password_revision=?5
                 AND EXISTS(SELECT 1 FROM sessions WHERE realm_id=?3 AND user_id=?4 AND id=?6 AND revoked_at IS NULL AND expires_at>?2)
                 AND (SELECT id FROM mfa_totp_factors WHERE realm_id=?3 AND user_id=?4) IS ?7",
                params![c.new_password_hash, ts(c.now), c.realm_id.to_string(), c.user_id.to_string(),
                    revision, c.session_id.to_string(), c.expected_factor_id.map(|id| id.to_string())],
            ).map_err(storage)?;
            if changed != 1 { return Ok(false); }
            tx.execute("UPDATE mfa_login_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
                params![ts(c.now), c.realm_id.to_string(), c.user_id.to_string()]).map_err(storage)?;
            tx.execute("DELETE FROM mfa_enrollments WHERE realm_id=?1 AND user_id=?2",
                params![c.realm_id.to_string(), c.user_id.to_string()]).map_err(storage)?;
            tx.execute("UPDATE sessions SET revoked_at=?1 WHERE realm_id=?2 AND user_id=?3 AND revoked_at IS NULL",
                params![ts(c.now), c.realm_id.to_string(), c.user_id.to_string()]).map_err(storage)?;
            tx.execute("UPDATE trusted_devices SET revoked_at=?1 WHERE realm_id=?2 AND user_id=?3 AND revoked_at IS NULL",
                params![ts(c.now), c.realm_id.to_string(), c.user_id.to_string()]).map_err(storage)?;
            tx.execute("UPDATE challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND kind=?4 AND consumed_at IS NULL",
                params![ts(c.now), c.realm_id.to_string(), c.user_id.to_string(), challenge_name(ChallengeKind::PasswordReset)]).map_err(storage)?;
            tx.execute("UPDATE email_otp_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
                params![ts(c.now), c.realm_id.to_string(), c.user_id.to_string()]).map_err(storage)?;
            close_email_change(&tx, &c.realm_id.to_string(), &c.user_id.to_string(), c.now)?;
            insert_event(&tx, &c.event)?;
            tx.commit().map_err(storage)?;
            Ok(true)
        }).await
    }

    async fn account_status(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<AccountStatus>, AuthError> {
        self.read(move |connection| {
            let row = connection
                .query_row(
                    "SELECT disabled_at,deletion_scheduled_at FROM users WHERE realm_id=? AND id=?",
                    params![realm_id.to_string(), user_id.to_string()],
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            row.get::<_, Option<String>>(1)?,
                        ))
                    },
                )
                .optional()
                .map_err(storage)?;
            row.map(|(disabled, deletion)| {
                Ok(AccountStatus {
                    disabled_at: disabled.as_deref().map(parse_ts).transpose()?,
                    deletion_scheduled_at: deletion.as_deref().map(parse_ts).transpose()?,
                })
            })
            .transpose()
        })
        .await
    }

    async fn disable_account(&self, command: DisableAccount) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let tx = immediate(connection)?;
            let DisableAccount { realm_id, user_id, session_id, at, delete_after, restore, event } = command;
            let realm = realm_id.to_string();
            let user = user_id.to_string();
            if let Some(session_id) = session_id
                && !session_is_live(&tx, realm_id, user_id, session_id, at)?
            {
                return Err(AuthError::invalid_credentials());
            }
            if delete_after.is_some() && is_last_owner(&tx, &realm, &user)? {
                return Err(conflict(LAST_OWNER));
            }
            let changed = tx.execute(
                "UPDATE users SET disabled_at=COALESCE(disabled_at,?1),deletion_scheduled_at=?2,updated_at=?1 WHERE realm_id=?3 AND id=?4",
                params![ts(at), delete_after.map(ts), realm, user],
            ).map_err(storage)?;
            if changed != 1 {
                return Ok(false);
            }
            end_account_access(&tx, &realm, &user, at)?;
            if let (Some(_), Some((digest, expires_at))) = (delete_after, restore) {
                insert_challenge(&tx, realm_id, &OneTimeChallenge {
                    digest,
                    kind: ChallengeKind::AccountRestore,
                    user_id,
                    expires_at,
                })?;
            }
            insert_event(&tx, &event)?;
            tx.commit().map_err(storage)?;
            Ok(true)
        }).await
    }

    async fn enable_account(&self, command: EnableAccount) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let tx = immediate(connection)?;
            let changed = tx.execute(
                "UPDATE users SET disabled_at=NULL,deletion_scheduled_at=NULL,updated_at=?1 WHERE realm_id=?2 AND id=?3 AND disabled_at IS NOT NULL",
                params![ts(command.at), command.realm_id.to_string(), command.user_id.to_string()],
            ).map_err(storage)?;
            if changed != 1 {
                return Ok(false);
            }
            insert_event(&tx, &command.event)?;
            tx.commit().map_err(storage)?;
            Ok(true)
        }).await
    }

    async fn restore_account(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
        mut event: AuthEvent,
    ) -> Result<OneTimeOutcome, AuthError> {
        self.run(move |connection| {
            let tx = immediate(connection)?;
            let realm = realm_id.to_string();
            let found = tx.query_row(
                "SELECT user_id,expires_at,consumed_at FROM challenges WHERE realm_id=? AND digest=? AND kind=?",
                params![realm, digest.as_bytes().as_slice(), challenge_name(ChallengeKind::AccountRestore)],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, Option<String>>(2)?)),
            ).optional().map_err(storage)?;
            let Some((user, expires_at, consumed_at)) = found else {
                return Ok(OneTimeOutcome::Invalid);
            };
            if consumed_at.is_some() {
                return Ok(OneTimeOutcome::Reused);
            }
            if parse_ts(&expires_at)? <= now {
                return Ok(OneTimeOutcome::Expired);
            }
            let restored = tx.execute(
                "UPDATE users SET disabled_at=NULL,deletion_scheduled_at=NULL,updated_at=?1 WHERE realm_id=?2 AND id=?3 AND disabled_at IS NOT NULL AND deletion_scheduled_at IS NOT NULL",
                params![ts(now), realm, user],
            ).map_err(storage)?;
            if restored != 1 {
                return Ok(OneTimeOutcome::Invalid);
            }
            tx.execute(
                "UPDATE challenges SET consumed_at=? WHERE realm_id=? AND digest=? AND kind=?",
                params![ts(now), realm, digest.as_bytes().as_slice(), challenge_name(ChallengeKind::AccountRestore)],
            ).map_err(storage)?;
            let user_id = UserId::parse(&user).map_err(|_| AuthError::storage_unavailable())?;
            event.user_id = user_id;
            insert_event(&tx, &event)?;
            tx.commit().map_err(storage)?;
            Ok(OneTimeOutcome::Consumed(user_id))
        }).await
    }

    async fn due_account_deletions(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<(RealmId, UserId)>, AuthError> {
        self.read(move |connection| {
            let mut statement = connection.prepare(
                "SELECT realm_id,id FROM users WHERE disabled_at IS NOT NULL AND deletion_scheduled_at IS NOT NULL AND deletion_scheduled_at<=? ORDER BY deletion_scheduled_at LIMIT ?",
            ).map_err(storage)?;
            let rows = statement
                .query_map(params![ts(now), i64::from(limit)], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(storage)?;
            let mut due = Vec::new();
            for row in rows {
                let (realm, user) = row.map_err(storage)?;
                due.push((
                    RealmId::parse(&realm).map_err(|_| AuthError::storage_unavailable())?,
                    UserId::parse(&user).map_err(|_| AuthError::storage_unavailable())?,
                ));
            }
            Ok(due)
        }).await
    }

    async fn delete_account(&self, command: DeleteAccount) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let tx = immediate(connection)?;
            let realm = command.realm_id.to_string();
            let user = command.user_id.to_string();
            let due: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE realm_id=?1 AND id=?2 AND disabled_at IS NOT NULL AND deletion_scheduled_at IS NOT NULL AND deletion_scheduled_at<=?3)",
                params![realm, user, ts(command.now)],
                |row| row.get(0),
            ).map_err(storage)?;
            if !due {
                return Ok(false);
            }
            for statement in [
                "UPDATE audit_log SET metadata_json='{}' WHERE realm_id=?1 AND (subject_user_id=?2 OR actor_user_id=?2)",
                "UPDATE outbox SET payload='{}' WHERE realm_id=?1 AND user_id=?2",
                "DELETE FROM iam_principal_roles WHERE realm_id=?1 AND principal_kind='user' AND principal_id=?2",
                "DELETE FROM email_otp_challenges WHERE realm_id=?1 AND user_id=?2",
                "DELETE FROM users WHERE realm_id=?1 AND id=?2",
            ] {
                tx.execute(statement, params![realm, user]).map_err(storage)?;
            }
            insert_event(&tx, &command.event)?;
            tx.commit().map_err(storage)?;
            Ok(true)
        }).await
    }

    async fn replace_email_change(
        &self,
        realm_id: RealmId,
        session_id: SessionId,
        challenge: EmailChangeChallenge,
        event: AuthEvent,
    ) -> Result<(), AuthError> {
        self.run(move |connection| {
            let tx = immediate(connection)?;
            let realm = realm_id.to_string();
            let user = challenge.user_id.to_string();
            let active: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE realm_id=? AND id=? AND disabled_at IS NULL)",
                params![realm, user],
                |row| row.get(0),
            ).map_err(storage)?;
            if !active {
                return Err(AuthError::account_disabled());
            }
            if !session_is_live(&tx, realm_id, challenge.user_id, session_id, event.created_at)? {
                return Err(AuthError::invalid_credentials());
            }
            close_email_change(&tx, &realm, &user, event.created_at)?;
            tx.execute(
                "INSERT INTO email_change_challenges(realm_id,digest,user_id,kind,old_email,new_email,expires_at,created_at,consumed_at) VALUES(?,?,?,?,?,?,?,?,NULL)",
                params![realm, challenge.digest.as_bytes().as_slice(), user, challenge.kind.as_str(), challenge.old_email.as_str(), challenge.new_email.as_str(), ts(challenge.expires_at), ts(event.created_at)],
            ).map_err(storage)?;
            insert_event(&tx, &event)?;
            tx.commit().map_err(storage)
        }).await
    }

    async fn complete_email_change(
        &self,
        command: CompleteEmailChange,
    ) -> Result<EmailChangeOutcome, AuthError> {
        self.run(move |connection| {
            let tx = immediate(connection)?;
            let CompleteEmailChange { realm_id, digest, kind, now, revert, mut event } = command;
            let realm = realm_id.to_string();
            let found = tx.query_row(
                "SELECT user_id,kind,old_email,new_email,expires_at,consumed_at FROM email_change_challenges WHERE realm_id=? AND digest=?",
                params![realm, digest.as_bytes().as_slice()],
                |row| Ok((
                    row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?, row.get::<_, String>(4)?, row.get::<_, Option<String>>(5)?,
                )),
            ).optional().map_err(storage)?;
            let Some((user, stored_kind, old_email, new_email, expires_at, consumed_at)) = found else {
                return Ok(EmailChangeOutcome::Invalid);
            };
            if EmailChangeKind::parse(&stored_kind)? != kind
                || consumed_at.is_some()
                || parse_ts(&expires_at)? <= now
            {
                return Ok(EmailChangeOutcome::Invalid);
            }
            let old_email = EmailAddress::parse(old_email)?;
            let new_email = EmailAddress::parse(new_email)?;
            let (from, to) = match kind {
                EmailChangeKind::Confirm => (old_email.clone(), new_email.clone()),
                EmailChangeKind::Revert => (new_email.clone(), old_email.clone()),
            };
            let current: Option<(String, bool)> = tx.query_row(
                "SELECT normalized_email,disabled_at IS NOT NULL FROM users WHERE realm_id=? AND id=?",
                params![realm, user],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional().map_err(storage)?;
            match current {
                Some((normalized, false)) if normalized == from.normalized() => {}
                _ => return Ok(EmailChangeOutcome::Invalid),
            }
            let taken: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE realm_id=? AND normalized_email=? AND id<>?)",
                params![realm, to.normalized(), user],
                |row| row.get(0),
            ).map_err(storage)?;
            if taken {
                return Ok(EmailChangeOutcome::AddressTaken);
            }
            tx.execute(
                "UPDATE users SET email=?1,normalized_email=?2,email_verified=1,updated_at=?3 WHERE realm_id=?4 AND id=?5",
                params![to.as_str(), to.normalized(), ts(now), realm, user],
            ).map_err(storage)?;
            for statement in [
                "UPDATE sessions SET revoked_at=?1 WHERE realm_id=?2 AND user_id=?3 AND revoked_at IS NULL",
                "UPDATE challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
                "UPDATE mfa_login_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
                "UPDATE email_otp_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
            ] {
                tx.execute(statement, params![ts(now), realm, user]).map_err(storage)?;
            }
            match kind {
                EmailChangeKind::Confirm => tx.execute(
                    "UPDATE email_change_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL AND (digest=?4 OR kind='confirm')",
                    params![ts(now), realm, user, digest.as_bytes().as_slice()],
                ),
                EmailChangeKind::Revert => tx.execute(
                    "UPDATE email_change_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
                    params![ts(now), realm, user],
                ),
            }.map_err(storage)?;
            if kind == EmailChangeKind::Revert {
                tx.execute(
                    "UPDATE trusted_devices SET revoked_at=?1 WHERE realm_id=?2 AND user_id=?3 AND revoked_at IS NULL",
                    params![ts(now), realm, user],
                ).map_err(storage)?;
            }
            if let (EmailChangeKind::Confirm, Some((revert_digest, revert_expires))) = (kind, revert) {
                tx.execute(
                    "INSERT INTO email_change_challenges(realm_id,digest,user_id,kind,old_email,new_email,expires_at,created_at,consumed_at) VALUES(?,?,?,'revert',?,?,?,?,NULL)",
                    params![realm, revert_digest.as_bytes().as_slice(), user, old_email.as_str(), new_email.as_str(), ts(revert_expires), ts(now)],
                ).map_err(storage)?;
            }
            let stored = tx.query_row(
                "SELECT id,email,email_verified,password_hash,created_at,updated_at FROM users WHERE realm_id=? AND id=?",
                params![realm, user],
                |row| stored_user(row, realm_id),
            ).map_err(storage)??;
            event.user_id = stored.user.id;
            insert_event(&tx, &event)?;
            tx.commit().map_err(storage)?;
            Ok(EmailChangeOutcome::Changed { user: stored.user, previous_email: from })
        }).await
    }

    async fn set_initial_password(&self, command: SetInitialPassword) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let tx = immediate(connection)?;
            if !session_is_live(&tx, command.realm_id, command.user_id, command.session_id, command.at)? {
                return Err(AuthError::invalid_credentials());
            }
            let changed = tx.execute(
                "UPDATE users SET password_hash=?1,updated_at=?2,password_revision=password_revision+1 WHERE realm_id=?3 AND id=?4 AND password_hash IS NULL AND disabled_at IS NULL",
                params![command.password_hash, ts(command.at), command.realm_id.to_string(), command.user_id.to_string()],
            ).map_err(storage)?;
            if changed != 1 {
                return Ok(false);
            }
            insert_event(&tx, &command.event)?;
            tx.commit().map_err(storage)?;
            Ok(true)
        }).await
    }

    async fn create_user(&self, command: CreateUser) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let inserted = transaction.execute(
                "INSERT INTO users(realm_id,id,email,normalized_email,email_verified,password_hash,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                params![command.user.realm_id.to_string(),command.user.id.to_string(),command.user.email.as_str(),command.user.email.normalized(),i64::from(command.user.email_verified),command.password_hash,ts(command.user.created_at),ts(command.user.updated_at)],
            );
            if let Err(error) = inserted {
                return if error.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) {
                    Err(AuthError::new(ErrorCode::Conflict,"an account with this identity already exists",false))
                } else {
                    Err(storage(error))
                };
            }
            insert_challenge(&transaction, command.user.realm_id, &command.challenge)?;
            insert_event(&transaction, &command.event)?;
            transaction.commit().map_err(storage)
        }).await
    }

    async fn find_user_by_email(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
    ) -> Result<Option<StoredUser>, AuthError> {
        let normalized = normalized_email.to_owned();
        self.run(move |connection| {
            let nested = connection.query_row(
                "SELECT id,email,email_verified,password_hash,created_at,updated_at FROM users WHERE realm_id=? AND normalized_email=?",
                params![realm_id.to_string(),normalized],
                |row| stored_user(row, realm_id),
            ).optional().map_err(storage)?;
            nested.transpose()
        }).await
    }

    async fn find_user_by_id(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<StoredUser>, AuthError> {
        self.read(move |connection| {
            let nested = connection.query_row(
                "SELECT id,email,email_verified,password_hash,created_at,updated_at FROM users WHERE realm_id=? AND id=?",
                params![realm_id.to_string(),user_id.to_string()],
                |row| stored_user(row, realm_id),
            ).optional().map_err(storage)?;
            nested.transpose()
        }).await
    }

    async fn update_password_hash(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        password_hash: String,
        updated_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        self.run(move |connection| {
            let changed = connection
                .execute(
                    "UPDATE users SET password_hash=?,updated_at=?,password_revision=password_revision+1 WHERE realm_id=? AND id=?",
                    params![
                        password_hash,
                        ts(updated_at),
                        realm_id.to_string(),
                        user_id.to_string()
                    ],
                )
                .map_err(storage)?;
            if changed == 1 {
                Ok(())
            } else {
                Err(AuthError::storage_unavailable())
            }
        })
        .await
    }

    async fn rehash_password(&self, c: sdk_auth_core::RehashPassword) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let changed = connection.execute(
                "UPDATE users SET password_hash=?,updated_at=? WHERE realm_id=? AND id=? AND password_hash=?",
                params![c.new_password_hash, ts(c.now), c.realm_id.to_string(),
                    c.user_id.to_string(), c.expected_password_hash],
            ).map_err(storage)?;
            Ok(changed == 1)
        }).await
    }

    async fn password_hashes(
        &self,
        realm_id: RealmId,
        after: Option<UserId>,
        limit: u32,
    ) -> Result<Vec<(UserId, String)>, AuthError> {
        // Every identifier sorts after the empty text.
        let after = after.map_or_else(String::new, |id| id.to_string());
        self.run(move |connection| {
            let mut statement = connection
                .prepare(
                    "SELECT id,password_hash FROM users WHERE realm_id=?1 AND id>?2 AND password_hash IS NOT NULL ORDER BY id LIMIT ?3",
                )
                .map_err(storage)?;
            let rows = statement
                .query_map(
                    params![realm_id.to_string(), after, i64::from(limit)],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                )
                .map_err(storage)?;
            rows.map(|row| {
                let (id, hash) = row.map_err(storage)?;
                Ok((UserId::parse(&id)?, hash))
            })
            .collect()
        })
        .await
    }
}

#[async_trait]
impl FederationStore for SqliteAuthStore {
    async fn resolve_federated_user(
        &self,
        realm_id: RealmId,
        identity: FederatedIdentityKey,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let user_id = transaction
                .query_row(
                    "UPDATE federated_identities SET last_used_at=CASE WHEN last_used_at IS NULL OR last_used_at < ? THEN ? ELSE last_used_at END WHERE realm_id=? AND issuer=? AND subject=? AND revoked_at IS NULL RETURNING user_id",
                    params![
                        ts(now),
                        ts(now),
                        realm_id.to_string(),
                        identity.issuer,
                        identity.subject
                    ],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(storage)?;
            transaction.commit().map_err(storage)?;
            user_id.map(|value| UserId::parse(&value)).transpose()
        })
        .await
    }

    async fn begin_federated_link(
        &self,
        pending: PendingFederatedLink,
    ) -> Result<FederatedResolution, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let linked_user = transaction
                .query_row(
                    "SELECT user_id FROM federated_identities WHERE realm_id=? AND issuer=? AND subject=? AND revoked_at IS NULL",
                    params![
                        pending.realm_id.to_string(),
                        pending.identity.issuer.as_str(),
                        pending.identity.subject.as_str()
                    ],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(storage)?;
            if let Some(user_id) = linked_user {
                return Ok(FederatedResolution::KnownIdentity(UserId::parse(&user_id)?));
            }
            let matched_user = transaction
                .query_row(
                    "SELECT id FROM users WHERE realm_id=? AND normalized_email=?",
                    params![
                        pending.realm_id.to_string(),
                        pending.verified_email.normalized()
                    ],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(storage)?;
            let Some(user_id) = matched_user else {
                return Ok(FederatedResolution::RegistrationRequired);
            };
            let user_id = UserId::parse(&user_id)?;
            transaction
                .execute(
                    "DELETE FROM federated_link_challenges WHERE realm_id=? AND user_id=? AND issuer=? AND subject=? AND consumed_at IS NULL",
                    params![
                        pending.realm_id.to_string(),
                        user_id.to_string(),
                        pending.identity.issuer.as_str(),
                        pending.identity.subject.as_str()
                    ],
                )
                .map_err(storage)?;
            transaction
                .execute(
                    "INSERT INTO federated_link_challenges(realm_id,digest,user_id,identity_id,provider_id,issuer,subject,verified_email,normalized_verified_email,expires_at,created_at,consumed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)",
                    params![
                        pending.realm_id.to_string(),
                        pending.digest.as_bytes().as_slice(),
                        user_id.to_string(),
                        pending.identity_id.to_string(),
                        pending.provider_id.as_str(),
                        pending.identity.issuer.as_str(),
                        pending.identity.subject.as_str(),
                        pending.verified_email.as_str(),
                        pending.verified_email.normalized(),
                        ts(pending.expires_at),
                        ts(pending.created_at)
                    ],
                )
                .map_err(storage)?;
            transaction.commit().map_err(storage)?;
            Ok(FederatedResolution::LinkRequired(user_id))
        })
        .await
    }

    async fn complete_federated_link(
        &self,
        command: CompleteFederatedLink,
    ) -> Result<FederatedLinkResolution, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let stored = transaction
                .query_row(
                    "SELECT user_id,identity_id,provider_id,issuer,subject,verified_email,expires_at,created_at,consumed_at FROM federated_link_challenges WHERE realm_id=? AND digest=?",
                    params![
                        command.realm_id.to_string(),
                        command.digest.as_bytes().as_slice()
                    ],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, String>(5)?,
                            row.get::<_, String>(6)?,
                            row.get::<_, String>(7)?,
                            row.get::<_, Option<String>>(8)?,
                        ))
                    },
                )
                .optional()
                .map_err(storage)?;
            let Some((
                user_text,
                identity_text,
                provider_id,
                issuer,
                subject,
                verified_email,
                expires_at,
                _created_at,
                consumed_at,
            )) = stored
            else {
                return Ok(FederatedLinkResolution::Invalid);
            };
            if consumed_at.is_some() {
                return Ok(FederatedLinkResolution::Reused);
            }
            if parse_ts(&expires_at)? <= command.now {
                return Ok(FederatedLinkResolution::Expired);
            }
            let user_id = UserId::parse(&user_text)?;
            if user_id != command.user_id {
                return Ok(FederatedLinkResolution::Invalid);
            }
            let existing = transaction
                .query_row(
                    "SELECT id,user_id,provider_id,verified_email,created_at,revoked_at FROM federated_identities WHERE realm_id=?1 AND issuer=?2 AND subject=?3",
                    params![command.realm_id.to_string(), issuer.as_str(), subject.as_str()],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, Option<String>>(5)?,
                        ))
                    },
                )
                .optional()
                .map_err(storage)?;
            if let Some((
                id_text,
                existing_user,
                existing_provider,
                existing_email,
                created_at,
                revoked_at,
            )) = existing
            {
                if UserId::parse(&existing_user)? != command.user_id {
                    return Ok(FederatedLinkResolution::Conflict);
                }
                if revoked_at.is_none() {
                    return Ok(FederatedLinkResolution::Reused);
                }
                let changed = transaction
                    .execute(
                        "UPDATE federated_identities SET revoked_at=NULL WHERE realm_id=?1 AND id=?2 AND user_id=?3 AND revoked_at IS NOT NULL",
                        params![
                            command.realm_id.to_string(),
                            id_text.as_str(),
                            command.user_id.to_string()
                        ],
                    )
                    .map_err(storage)?;
                if changed != 1 {
                    return Err(AuthError::storage_unavailable());
                }
                let consumed = transaction
                    .execute(
                        "UPDATE federated_link_challenges SET consumed_at=?1 WHERE realm_id=?2 AND digest=?3 AND consumed_at IS NULL",
                        params![
                            ts(command.now),
                            command.realm_id.to_string(),
                            command.digest.as_bytes().as_slice()
                        ],
                    )
                    .map_err(storage)?;
                if consumed != 1 {
                    return Err(AuthError::storage_unavailable());
                }
                let email = EmailAddress::parse(existing_email)
                    .map_err(|_| AuthError::storage_unavailable())?;
                insert_audit(&transaction, &command.audit)?;
                transaction.commit().map_err(storage)?;
                return Ok(FederatedLinkResolution::Linked(Box::new(FederatedIdentity {
                    id: FederatedIdentityId::parse(&id_text)?,
                    realm_id: command.realm_id,
                    user_id: command.user_id,
                    provider_id: existing_provider,
                    issuer,
                    subject,
                    verified_email: email,
                    created_at: parse_ts(&created_at)?,
                    last_used_at: None,
                    revoked_at: None,
                })));
            }
            let changed = transaction
                .execute(
                    "UPDATE federated_link_challenges SET consumed_at=? WHERE realm_id=? AND digest=? AND consumed_at IS NULL",
                    params![
                        ts(command.now),
                        command.realm_id.to_string(),
                        command.digest.as_bytes().as_slice()
                    ],
                )
                .map_err(storage)?;
            if changed != 1 {
                return Err(AuthError::storage_unavailable());
            }
            let email = EmailAddress::parse(verified_email)
                .map_err(|_| AuthError::storage_unavailable())?;
            let identity = FederatedIdentity {
                id: FederatedIdentityId::parse(&identity_text)?,
                realm_id: command.realm_id,
                user_id: command.user_id,
                provider_id,
                issuer,
                subject,
                verified_email: email.clone(),
                created_at: command.now,
                last_used_at: None,
                revoked_at: None,
            };
            transaction
                .execute(
                    "INSERT INTO federated_identities(realm_id,id,user_id,provider_id,issuer,subject,verified_email,normalized_verified_email,created_at,last_used_at,revoked_at) VALUES(?,?,?,?,?,?,?,?,?,NULL,NULL)",
                    params![
                        identity.realm_id.to_string(),
                        identity.id.to_string(),
                        identity.user_id.to_string(),
                        identity.provider_id.as_str(),
                        identity.issuer.as_str(),
                        identity.subject.as_str(),
                        identity.verified_email.as_str(),
                        identity.verified_email.normalized(),
                        ts(identity.created_at)
                    ],
                )
                .map_err(storage)?;
            insert_audit(&transaction, &command.audit)?;
            transaction.commit().map_err(storage)?;
            Ok(FederatedLinkResolution::Linked(Box::new(identity)))
        })
        .await
    }

    async fn register_federated_user(
        &self,
        command: RegisterFederatedUser,
    ) -> Result<FederatedRegistrationResolution, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let inserted_user = transaction.execute(
                "INSERT INTO users(realm_id,id,email,normalized_email,email_verified,password_hash,created_at,updated_at) VALUES(?,?,?,?,?,NULL,?,?)",
                params![command.user.realm_id.to_string(),command.user.id.to_string(),command.user.email.as_str(),command.user.email.normalized(),i64::from(command.user.email_verified),ts(command.user.created_at),ts(command.user.updated_at)],
            );
            match inserted_user {
                Ok(1) => {}
                Err(error)
                    if error.sqlite_error_code()
                        == Some(rusqlite::ErrorCode::ConstraintViolation) =>
                {
                    return Ok(FederatedRegistrationResolution::Retry);
                }
                Err(error) => return Err(storage(error)),
                Ok(_) => return Err(AuthError::storage_unavailable()),
            }
            let inserted_identity = transaction.execute(
                "INSERT INTO federated_identities(realm_id,id,user_id,provider_id,issuer,subject,verified_email,normalized_verified_email,created_at,last_used_at,revoked_at) VALUES(?,?,?,?,?,?,?,?,?,?,NULL)",
                params![command.identity.realm_id.to_string(),command.identity.id.to_string(),command.identity.user_id.to_string(),command.identity.provider_id.as_str(),command.identity.issuer.as_str(),command.identity.subject.as_str(),command.identity.verified_email.as_str(),command.identity.verified_email.normalized(),ts(command.identity.created_at),command.identity.last_used_at.map(ts)],
            );
            match inserted_identity {
                Ok(1) => {}
                Err(error)
                    if error.sqlite_error_code()
                        == Some(rusqlite::ErrorCode::ConstraintViolation) =>
                {
                    return Ok(FederatedRegistrationResolution::Retry);
                }
                Err(error) => return Err(storage(error)),
                Ok(_) => return Err(AuthError::storage_unavailable()),
            }
            insert_session(&transaction, &command.session)?;
            insert_event(&transaction, &command.event)?;
            transaction.commit().map_err(storage)?;
            Ok(FederatedRegistrationResolution::Registered)
        })
        .await
    }

    async fn unlink_federated_identity(
        &self,
        command: UnlinkFederatedIdentity,
    ) -> Result<UnlinkFederatedIdentityResolution, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let stored = transaction
                .query_row(
                    "SELECT id,user_id,provider_id,verified_email,created_at,revoked_at FROM federated_identities WHERE realm_id=?1 AND issuer=?2 AND subject=?3",
                    params![
                        command.realm_id.to_string(),
                        command.issuer.as_str(),
                        command.subject.as_str()
                    ],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, Option<String>>(5)?,
                        ))
                    },
                )
                .optional()
                .map_err(storage)?;
            let Some((id_text, user_text, provider_id, verified_email, created_at, revoked_at)) =
                stored
            else {
                return Ok(UnlinkFederatedIdentityResolution::Missing);
            };
            if UserId::parse(&user_text)? != command.user_id || revoked_at.is_some() {
                return Ok(UnlinkFederatedIdentityResolution::Missing);
            }
            let has_password: i64 = transaction
                .query_row(
                    "SELECT CASE WHEN password_hash IS NULL THEN 0 ELSE 1 END FROM users WHERE realm_id=?1 AND id=?2",
                    params![command.realm_id.to_string(), command.user_id.to_string()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage)?
                .unwrap_or(0);
            let other_identities: i64 = transaction
                .query_row(
                    "SELECT COUNT(*) FROM federated_identities WHERE realm_id=?1 AND user_id=?2 AND revoked_at IS NULL AND NOT (issuer=?3 AND subject=?4)",
                    params![
                        command.realm_id.to_string(),
                        command.user_id.to_string(),
                        command.issuer.as_str(),
                        command.subject.as_str()
                    ],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            let passkeys: i64 = transaction
                .query_row(
                    "SELECT COUNT(*) FROM passkey_credentials WHERE realm_id=?1 AND user_id=?2 AND revoked_at IS NULL",
                    params![command.realm_id.to_string(), command.user_id.to_string()],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if has_password == 0 && other_identities == 0 && passkeys == 0 {
                return Ok(UnlinkFederatedIdentityResolution::LastAccessMethod);
            }
            let changed = transaction
                .execute(
                    "UPDATE federated_identities SET revoked_at=?1 WHERE realm_id=?2 AND id=?3 AND user_id=?4 AND revoked_at IS NULL",
                    params![
                        ts(command.now),
                        command.realm_id.to_string(),
                        id_text.as_str(),
                        command.user_id.to_string()
                    ],
                )
                .map_err(storage)?;
            if changed != 1 {
                return Err(AuthError::storage_unavailable());
            }
            let email = EmailAddress::parse(verified_email)
                .map_err(|_| AuthError::storage_unavailable())?;
            insert_audit(&transaction, &command.audit)?;
            transaction.commit().map_err(storage)?;
            Ok(UnlinkFederatedIdentityResolution::Revoked(Box::new(
                FederatedIdentity {
                    id: FederatedIdentityId::parse(&id_text)?,
                    realm_id: command.realm_id,
                    user_id: command.user_id,
                    provider_id,
                    issuer: command.issuer,
                    subject: command.subject,
                    verified_email: email,
                    created_at: parse_ts(&created_at)?,
                    last_used_at: None,
                    revoked_at: Some(command.now),
                },
            )))
        })
        .await
    }

    async fn list_federated_identities(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<FederatedIdentity>, AuthError> {
        self.run(move |connection| {
            let mut statement = connection
                .prepare(
                    "SELECT id,provider_id,issuer,subject,verified_email,created_at,last_used_at FROM federated_identities WHERE realm_id=?1 AND user_id=?2 AND revoked_at IS NULL ORDER BY created_at DESC, id",
                )
                .map_err(storage)?;
            let rows = statement
                .query_map(params![realm_id.to_string(), user_id.to_string()], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, Option<String>>(6)?,
                    ))
                })
                .map_err(storage)?;
            let mut identities = Vec::new();
            for row in rows {
                let (id, provider_id, issuer, subject, verified_email, created_at, last_used_at) =
                    row.map_err(storage)?;
                identities.push(FederatedIdentity {
                    id: FederatedIdentityId::parse(&id)?,
                    realm_id,
                    user_id,
                    provider_id,
                    issuer,
                    subject,
                    verified_email: EmailAddress::parse(verified_email)
                        .map_err(|_| AuthError::storage_unavailable())?,
                    created_at: parse_ts(&created_at)?,
                    last_used_at: last_used_at.as_deref().map(parse_ts).transpose()?,
                    revoked_at: None,
                });
            }
            Ok(identities)
        })
        .await
    }
}

#[async_trait]
impl SessionStore for SqliteAuthStore {
    async fn create_session(&self, command: CreateSession) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            insert_session(&transaction, &command)?;
            transaction.commit().map_err(storage)
        })
        .await
    }

    async fn authenticate_access(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        check: SessionCheck,
    ) -> Result<Option<AccessValidation>, AuthError> {
        let found = self.read(move |connection| {
            // A plain read; the write happens only once per touch interval.
            let found = connection.query_row(
                "SELECT s.id,s.user_id,s.device_name,s.network_hash,s.user_agent,s.authentication_method,s.second_factor_verified_at,s.created_at,s.last_seen_at,s.expires_at,s.revoked_at,u.email,u.email_verified,u.created_at,u.updated_at FROM access_tokens a JOIN sessions s ON s.realm_id=a.realm_id AND s.id=a.session_id JOIN users u ON u.realm_id=s.realm_id AND u.id=s.user_id WHERE a.realm_id=?1 AND a.digest=?2 AND a.expires_at>?3 AND s.expires_at>?3 AND s.revoked_at IS NULL AND u.disabled_at IS NULL AND (?4 IS NULL OR s.last_seen_at>?4)",
                params![realm_id.to_string(), digest.as_bytes().as_slice(), ts(check.now), check.idle_cutoff.map(ts)],
                |row| Ok((stored_session(row, realm_id)?, joined_user(row, realm_id, 11)?)),
            ).optional().map_err(storage)?;
            let Some((session, user)) = found else {
                return Ok(None);
            };
            Ok(Some(AccessValidation { session: session?, user: user? }))
        }).await?;
        let Some(mut validation) = found else {
            return Ok(None);
        };
        if check.touches(validation.session.last_seen_at) {
            let session_id = validation.session.id;
            let touched = self.run(move |connection| {
                connection.execute(
                    "UPDATE sessions SET last_seen_at=? WHERE realm_id=? AND id=? AND (last_seen_at<? OR last_seen_at>?) AND revoked_at IS NULL",
                    params![ts(check.now), realm_id.to_string(), session_id.to_string(), ts(check.touch_before), ts(check.latest_trusted_last_seen_at())],
                ).map_err(storage)
            }).await?;
            if touched == 1 {
                validation.session.last_seen_at = check.now;
            }
        }
        Ok(Some(validation))
    }

    async fn find_access_session(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<Option<(UserId, SessionId)>, AuthError> {
        self.read(move |connection| {
            let found = connection.query_row(
                "SELECT s.user_id,s.id FROM access_tokens a JOIN sessions s ON s.realm_id=a.realm_id AND s.id=a.session_id WHERE a.realm_id=?1 AND a.digest=?2 AND s.revoked_at IS NULL AND s.expires_at>?3",
                params![realm_id.to_string(), digest.as_bytes().as_slice(), ts(now)],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            ).optional().map_err(storage)?;
            found
                .map(|(user_id, session_id)| Ok((UserId::parse(&user_id)?, SessionId::parse(&session_id)?)))
                .transpose()
        }).await
    }

    async fn is_flow_receipt_refresh_active(
        &self,
        realm_id: RealmId,
        session_id: SessionId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            connection.query_row(
                "SELECT 1 FROM refresh_tokens r JOIN sessions s ON s.realm_id=r.realm_id AND s.id=r.session_id AND s.family_id=r.family_id WHERE r.realm_id=? AND r.session_id=? AND r.digest=? AND r.consumed_at IS NULL AND r.expires_at>? AND s.expires_at>? AND s.revoked_at IS NULL",
                params![realm_id.to_string(), session_id.to_string(), digest.as_bytes().as_slice(), ts(now), ts(now)],
                |row| row.get::<_, i64>(0),
            ).optional().map(|value| value.is_some()).map_err(storage)
        }).await
    }

    async fn rotate_refresh(&self, command: RotateRefresh) -> Result<RefreshRotation, AuthError> {
        self.run(move |connection| {
            let RotateRefresh {
                realm_id,
                presented,
                replacement,
                access,
                check,
                reuse_grace,
                mut reuse_event,
            } = command;
            let now = check.now;
            let transaction = immediate(connection)?;
            let found = transaction.query_row(
                "SELECT s.id,s.user_id,s.device_name,s.network_hash,s.user_agent,s.authentication_method,s.second_factor_verified_at,s.created_at,s.last_seen_at,s.expires_at,s.revoked_at,u.email,u.email_verified,u.created_at,u.updated_at,s.family_id,r.expires_at,r.consumed_at,r.replaced_by,u.disabled_at FROM refresh_tokens r JOIN sessions s ON s.realm_id=r.realm_id AND s.id=r.session_id AND s.family_id=r.family_id JOIN users u ON u.realm_id=s.realm_id AND u.id=s.user_id WHERE r.realm_id=? AND r.digest=?",
                params![realm_id.to_string(), presented.as_bytes().as_slice()],
                |row| Ok((
                    stored_session(row, realm_id)?,
                    joined_user(row, realm_id, 11)?,
                    row.get::<_, String>(15)?,
                    row.get::<_, String>(16)?,
                    row.get::<_, Option<String>>(17)?,
                    row.get::<_, Option<Vec<u8>>>(18)?,
                    row.get::<_, Option<String>>(19)?,
                )),
            ).optional().map_err(storage)?;
            let Some((session, user, family_text, refresh_expiry, consumed_at, successor, disabled_at)) = found else {
                return Ok(RefreshRotation::Invalid);
            };
            let mut session = session?;
            let user = user?;
            let mut retired: Option<Vec<u8>> = None;
            if let Some(consumed_at) = consumed_at.as_deref().map(parse_ts).transpose()? {
                let retry = session.revoked_at.is_none()
                    && reuse_grace.is_some_and(|grace| within_refresh_reuse_grace(consumed_at, now, grace));
                if retry && let Some(successor) = successor {
                    let unused = transaction.query_row(
                        "SELECT 1 FROM refresh_tokens WHERE realm_id=? AND digest=? AND consumed_at IS NULL",
                        params![realm_id.to_string(), successor.as_slice()],
                        |row| row.get::<_, i64>(0),
                    ).optional().map_err(storage)?.is_some();
                    if unused {
                        retired = Some(successor);
                    }
                }
                if retired.is_none() {
                    transaction.execute(
                        "UPDATE sessions SET revoked_at=COALESCE(revoked_at,?) WHERE realm_id=? AND id=?",
                        params![ts(now), realm_id.to_string(), session.id.to_string()],
                    ).map_err(storage)?;
                    reuse_event.user_id = session.user_id;
                    insert_event(&transaction, &reuse_event)?;
                    transaction.commit().map_err(storage)?;
                    return Ok(RefreshRotation::Reused);
                }
            }
            if session.revoked_at.is_some() || disabled_at.is_some() {
                return Ok(RefreshRotation::Revoked);
            }
            if parse_ts(&refresh_expiry)? <= now
                || session.expires_at <= now
                || check.idle_cutoff.is_some_and(|cutoff| session.last_seen_at <= cutoff)
            {
                return Ok(RefreshRotation::Expired);
            }
            if let Some(retired) = retired {
                transaction.execute(
                    "UPDATE refresh_tokens SET consumed_at=? WHERE realm_id=? AND digest=? AND consumed_at IS NULL",
                    params![ts(now), realm_id.to_string(), retired.as_slice()],
                ).map_err(storage)?;
            }
            let changed = transaction.execute(
                "UPDATE refresh_tokens SET consumed_at=COALESCE(consumed_at,?),replaced_by=? WHERE realm_id=? AND digest=?",
                params![ts(now), replacement.as_bytes().as_slice(), realm_id.to_string(), presented.as_bytes().as_slice()],
            ).map_err(storage)?;
            if changed != 1 {
                return Err(AuthError::storage_unavailable());
            }
            transaction.execute(
                "INSERT INTO refresh_tokens(realm_id,digest,session_id,family_id,expires_at,consumed_at) VALUES(?,?,?,?,?,NULL)",
                params![realm_id.to_string(), replacement.as_bytes().as_slice(), session.id.to_string(), family_text, ts(session.expires_at)],
            ).map_err(storage)?;
            insert_access(&transaction, realm_id, session.id, &access)?;
            // Read under this write transaction, so no rotation runs between.
            let last_seen_at = refreshed_last_seen_at(session.last_seen_at, now);
            transaction.execute(
                "UPDATE sessions SET last_seen_at=? WHERE realm_id=? AND id=?",
                params![ts(last_seen_at), realm_id.to_string(), session.id.to_string()],
            ).map_err(storage)?;
            transaction.commit().map_err(storage)?;
            session.last_seen_at = last_seen_at;
            Ok(RefreshRotation::Rotated(Box::new(AccessValidation { session, user })))
        }).await
    }

    async fn revoke_session(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        session_id: SessionId,
        now: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let changed = transaction.execute(
                "UPDATE sessions SET revoked_at=COALESCE(revoked_at,?) WHERE realm_id=? AND id=? AND user_id=?",
                params![ts(now),realm_id.to_string(),session_id.to_string(),user_id.to_string()],
            ).map_err(storage)?;
            if changed == 1 {
                insert_audit(&transaction, &audit)?;
            }
            transaction.commit().map_err(storage)?;
            Ok(changed == 1)
        }).await
    }

    async fn revoke_all_sessions(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        keep: Option<SessionId>,
        now: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<u64, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let changed = transaction.execute(
                "UPDATE sessions SET revoked_at=? WHERE realm_id=? AND user_id=? AND revoked_at IS NULL AND (?4 IS NULL OR id<>?4)",
                params![ts(now),realm_id.to_string(),user_id.to_string(),keep.map(|id| id.to_string())],
            ).map_err(storage)?;
            if changed > 0 {
                insert_audit(&transaction, &audit)?;
            }
            transaction.commit().map_err(storage)?;
            u64::try_from(changed).map_err(|_| AuthError::storage_unavailable())
        }).await
    }

    async fn revoke_compromised_password_access(
        &self,
        command: RevokeCompromisedPasswordAccess,
    ) -> Result<RevokedAccess, AuthError> {
        self.run(move |connection| {
            let RevokeCompromisedPasswordAccess { realm_id, user_id, revision, now, audit } = command;
            let transaction = immediate(connection)?;
            if read_password_revision(&transaction, realm_id, user_id)? != Some(revision) {
                return Ok(RevokedAccess::default());
            }
            let realm = realm_id.to_string();
            let user = user_id.to_string();
            let sessions = transaction.execute(
                "UPDATE sessions SET revoked_at=?1 WHERE realm_id=?2 AND user_id=?3 AND revoked_at IS NULL",
                params![ts(now), realm, user],
            ).map_err(storage)?;
            let challenges = transaction.execute(
                "UPDATE mfa_login_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
                params![ts(now), realm, user],
            ).map_err(storage)?;
            close_email_change(&transaction, &realm, &user, now)?;
            if sessions > 0 {
                insert_audit(&transaction, &audit)?;
            }
            transaction.commit().map_err(storage)?;
            Ok(RevokedAccess {
                sessions: u64::try_from(sessions).map_err(|_| AuthError::storage_unavailable())?,
                challenges: u64::try_from(challenges)
                    .map_err(|_| AuthError::storage_unavailable())?,
            })
        }).await
    }

    async fn list_sessions(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<Session>, AuthError> {
        self.run(move |connection| {
            let mut statement = connection.prepare(
                "SELECT id,user_id,device_name,network_hash,user_agent,authentication_method,second_factor_verified_at,created_at,last_seen_at,expires_at,revoked_at FROM sessions WHERE realm_id=? AND user_id=? ORDER BY created_at DESC",
            ).map_err(storage)?;
            let rows = statement.query_map(params![realm_id.to_string(),user_id.to_string()], |row| stored_session(row,realm_id)).map_err(storage)?;
            let mut sessions = Vec::new();
            for row in rows {
                sessions.push(row.map_err(storage)??);
            }
            Ok(sessions)
        }).await
    }

    async fn purge_expired(&self, command: PurgeExpired) -> Result<PurgeReport, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let before = ts(command.before);
            let limit = i64::from(command.limit);
            let purge = |statement: &str, before: &str| -> Result<u64, AuthError> {
                let removed = transaction
                    .execute(statement, params![before, limit])
                    .map_err(storage)?;
                u64::try_from(removed).map_err(|_| AuthError::storage_unavailable())
            };
            let mut report = PurgeReport {
                sessions: purge("DELETE FROM sessions WHERE rowid IN (SELECT rowid FROM sessions WHERE expires_at<?1 OR revoked_at<?1 LIMIT ?2)", &before)?,
                ..PurgeReport::default()
            };
            for statement in [
                "DELETE FROM access_tokens WHERE rowid IN (SELECT rowid FROM access_tokens WHERE expires_at<?1 LIMIT ?2)",
                "DELETE FROM refresh_tokens WHERE rowid IN (SELECT rowid FROM refresh_tokens WHERE expires_at<?1 LIMIT ?2)",
            ] {
                report.tokens += purge(statement, &before)?;
            }
            for statement in [
                "DELETE FROM challenges WHERE rowid IN (SELECT rowid FROM challenges WHERE expires_at<?1 LIMIT ?2)",
                "DELETE FROM email_otp_challenges WHERE rowid IN (SELECT rowid FROM email_otp_challenges WHERE expires_at<?1 LIMIT ?2)",
                "DELETE FROM mfa_login_challenges WHERE rowid IN (SELECT rowid FROM mfa_login_challenges WHERE expires_at<?1 LIMIT ?2)",
                "DELETE FROM passkey_ceremonies WHERE rowid IN (SELECT rowid FROM passkey_ceremonies WHERE expires_at<?1 LIMIT ?2)",
                "DELETE FROM email_change_challenges WHERE rowid IN (SELECT rowid FROM email_change_challenges WHERE expires_at<?1 LIMIT ?2)",
            ] {
                report.challenges += purge(statement, &before)?;
            }
            // Attempt timestamps are serde JSON with a variable fraction, so
            // compare them as instants, not as text.
            report.attempts = purge("DELETE FROM login_attempts WHERE rowid IN (SELECT rowid FROM login_attempts WHERE (blocked_until IS NULL OR julianday(blocked_until)<julianday(?1)) AND NOT EXISTS (SELECT 1 FROM json_each(attempts_json) WHERE julianday(value)>=julianday(?1)) LIMIT ?2)", &ts(command.attempts_before))?;
            transaction.commit().map_err(storage)?;
            Ok(report)
        }).await
    }
}

#[async_trait]
impl ChallengeStore for SqliteAuthStore {
    async fn replace_challenge(
        &self,
        realm_id: RealmId,
        challenge: OneTimeChallenge,
        event: AuthEvent,
    ) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            transaction.execute(
                "DELETE FROM challenges WHERE realm_id=? AND user_id=? AND kind=? AND consumed_at IS NULL",
                params![realm_id.to_string(),challenge.user_id.to_string(),challenge_name(challenge.kind)],
            ).map_err(storage)?;
            insert_challenge(&transaction, realm_id, &challenge)?;
            insert_event(&transaction, &event)?;
            transaction.commit().map_err(storage)
        }).await
    }

    async fn consume_email_verification(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
        mut audit: AuditRecord,
    ) -> Result<OneTimeOutcome, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let outcome = challenge_outcome(&transaction,realm_id,digest,ChallengeKind::EmailVerification,now)?;
            let OneTimeOutcome::Consumed(user_id) = outcome else { return Ok(outcome); };
            let changed = transaction.execute(
                "UPDATE challenges SET consumed_at=? WHERE realm_id=? AND digest=? AND kind=? AND consumed_at IS NULL",
                params![ts(now),realm_id.to_string(),digest.as_bytes().as_slice(),challenge_name(ChallengeKind::EmailVerification)],
            ).map_err(storage)?;
            if changed != 1 { return Err(AuthError::storage_unavailable()); }
            transaction.execute(
                "UPDATE users SET email_verified=1,updated_at=? WHERE realm_id=? AND id=?",
                params![ts(now),realm_id.to_string(),user_id.to_string()],
            ).map_err(storage)?;
            audit.subject_user_id = Some(user_id);
            insert_audit(&transaction, &audit)?;
            transaction.commit().map_err(storage)?;
            Ok(OneTimeOutcome::Consumed(user_id))
        }).await
    }

    async fn reset_password(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        new_password_hash: String,
        now: DateTime<Utc>,
        mut event: AuthEvent,
    ) -> Result<OneTimeOutcome, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let outcome = challenge_outcome(&transaction,realm_id,digest,ChallengeKind::PasswordReset,now)?;
            let OneTimeOutcome::Consumed(user_id) = outcome else { return Ok(outcome); };
            let changed = transaction.execute(
                "UPDATE challenges SET consumed_at=? WHERE realm_id=? AND digest=? AND kind=? AND consumed_at IS NULL",
                params![ts(now),realm_id.to_string(),digest.as_bytes().as_slice(),challenge_name(ChallengeKind::PasswordReset)],
            ).map_err(storage)?;
            if changed != 1 { return Err(AuthError::storage_unavailable()); }
            transaction.execute(
                "UPDATE users SET password_hash=?,updated_at=?,password_revision=password_revision+1 WHERE realm_id=? AND id=?",
                params![new_password_hash,ts(now),realm_id.to_string(),user_id.to_string()],
            ).map_err(storage)?;
            transaction.execute(
                "UPDATE mfa_login_challenges SET consumed_at=? WHERE realm_id=? AND user_id=? AND consumed_at IS NULL",
                params![ts(now),realm_id.to_string(),user_id.to_string()],
            ).map_err(storage)?;
            transaction.execute(
                "DELETE FROM mfa_enrollments WHERE realm_id=? AND user_id=?",
                params![realm_id.to_string(),user_id.to_string()],
            ).map_err(storage)?;
            transaction.execute(
                "UPDATE sessions SET revoked_at=? WHERE realm_id=? AND user_id=? AND revoked_at IS NULL",
                params![ts(now),realm_id.to_string(),user_id.to_string()],
            ).map_err(storage)?;
            transaction.execute(
                "UPDATE trusted_devices SET revoked_at=? WHERE realm_id=? AND user_id=? AND revoked_at IS NULL",
                params![ts(now),realm_id.to_string(),user_id.to_string()],
            ).map_err(storage)?;
            transaction.execute(
                "UPDATE email_otp_challenges SET consumed_at=? WHERE realm_id=? AND user_id=? AND consumed_at IS NULL",
                params![ts(now),realm_id.to_string(),user_id.to_string()],
            ).map_err(storage)?;
            close_email_change(&transaction, &realm_id.to_string(), &user_id.to_string(), now)?;
            event.user_id = user_id;
            insert_event(&transaction,&event)?;
            transaction.commit().map_err(storage)?;
            Ok(OneTimeOutcome::Consumed(user_id))
        }).await
    }

    async fn find_password_reset_owner(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>, AuthError> {
        self.read(move |connection| {
            Ok(
                match challenge_outcome(
                    connection,
                    realm_id,
                    digest,
                    ChallengeKind::PasswordReset,
                    now,
                )? {
                    OneTimeOutcome::Consumed(user_id) => Some(user_id),
                    OneTimeOutcome::Invalid | OneTimeOutcome::Expired | OneTimeOutcome::Reused => {
                        None
                    }
                },
            )
        })
        .await
    }
}

#[async_trait]
impl EmailOtpStore for SqliteAuthStore {
    async fn replace_email_otp(
        &self,
        mut challenge: StoredEmailOtpChallenge,
        event: AuthEvent,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            transaction
                .execute(
                    "DELETE FROM email_otp_challenges WHERE realm_id=? AND expires_at<=?",
                    params![
                        challenge.realm_id.to_string(),
                        ts(now - chrono::Duration::days(1))
                    ],
                )
                .map_err(storage)?;
            let current = transaction
                .query_row(
                    "SELECT attempts,max_attempts,expires_at,created_at,consumed_at FROM email_otp_challenges WHERE realm_id=? AND normalized_email=?",
                    params![challenge.realm_id.to_string(), challenge.email.normalized()],
                    |row| Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?, row.get::<_, Option<String>>(4)?)),
                )
                .optional()
                .map_err(storage)?;
            if let Some((attempts, max_attempts, expires_at, created_at, consumed_at)) = current
                && consumed_at.is_none()
                && parse_ts(&expires_at)? > now
            {
                if attempts >= max_attempts {
                    return Ok(AttemptDecision::BlockedUntil(parse_ts(&expires_at)?));
                }
                challenge.attempts = attempts;
                challenge.created_at = parse_ts(&created_at)?;
            }
            transaction.execute(
                "INSERT INTO email_otp_challenges(realm_id,normalized_email,email,user_id,creates_user,digest,attempts,max_attempts,expires_at,created_at,consumed_at) VALUES(?,?,?,?,?,?,?,?,?,?,NULL) ON CONFLICT(realm_id,normalized_email) DO UPDATE SET email=excluded.email,user_id=excluded.user_id,creates_user=excluded.creates_user,digest=excluded.digest,attempts=excluded.attempts,max_attempts=excluded.max_attempts,expires_at=excluded.expires_at,created_at=excluded.created_at,consumed_at=NULL",
                params![challenge.realm_id.to_string(),challenge.email.normalized(),challenge.email.as_str(),challenge.user_id.to_string(),i64::from(challenge.creates_user),challenge.digest.as_bytes().as_slice(),challenge.attempts,challenge.max_attempts,ts(challenge.expires_at),ts(challenge.created_at)],
            ).map_err(storage)?;
            insert_event(&transaction, &event)?;
            transaction.commit().map_err(storage)?;
            Ok(AttemptDecision::Allowed)
        }).await
    }

    async fn load_email_otp(
        &self,
        realm_id: RealmId,
        normalized_email: &str,
        now: DateTime<Utc>,
    ) -> Result<EmailOtpLookup, AuthError> {
        let normalized_email = normalized_email.to_owned();
        self.run(move |connection| {
            let nested = connection.query_row(
                "SELECT email,user_id,creates_user,digest,attempts,max_attempts,expires_at,created_at,consumed_at FROM email_otp_challenges WHERE realm_id=? AND normalized_email=?",
                params![realm_id.to_string(), normalized_email],
                |row| stored_email_otp(row, realm_id),
            ).optional().map_err(storage)?;
            let Some((challenge, consumed_at)) = nested.transpose()? else {
                return Ok(EmailOtpLookup::Invalid);
            };
            if consumed_at.is_some() { return Ok(EmailOtpLookup::Reused); }
            if challenge.expires_at <= now { return Ok(EmailOtpLookup::Expired); }
            if challenge.attempts >= challenge.max_attempts { return Ok(EmailOtpLookup::RateLimited); }
            Ok(EmailOtpLookup::Active(challenge))
        }).await
    }

    async fn complete_email_otp(
        &self,
        command: CompleteEmailOtp,
    ) -> Result<EmailOtpCompletionOutcome, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let nested = transaction.query_row(
                "SELECT email,user_id,creates_user,digest,attempts,max_attempts,expires_at,created_at,consumed_at FROM email_otp_challenges WHERE realm_id=? AND normalized_email=?",
                params![command.realm_id.to_string(), command.normalized_email],
                |row| stored_email_otp(row, command.realm_id),
            ).optional().map_err(storage)?;
            let Some((challenge, consumed_at)) = nested.transpose()? else {
                return Ok(EmailOtpCompletionOutcome::Invalid);
            };
            if consumed_at.is_some() { return Ok(EmailOtpCompletionOutcome::Reused); }
            if challenge.expires_at <= command.now { return Ok(EmailOtpCompletionOutcome::Expired); }
            if challenge.attempts >= challenge.max_attempts { return Ok(EmailOtpCompletionOutcome::RateLimited); }
            if !challenge.digest.constant_time_eq(&command.presented_digest) {
                let attempts = challenge.attempts.saturating_add(1);
                transaction.execute(
                    "UPDATE email_otp_challenges SET attempts=? WHERE realm_id=? AND normalized_email=? AND consumed_at IS NULL",
                    params![attempts, command.realm_id.to_string(), command.normalized_email],
                ).map_err(storage)?;
                transaction.commit().map_err(storage)?;
                return Ok(if attempts >= challenge.max_attempts { EmailOtpCompletionOutcome::RateLimited } else { EmailOtpCompletionOutcome::Invalid });
            }
            if command.consume_without_session {
                if command.new_user.is_some() || challenge.creates_user {
                    return Err(AuthError::storage_unavailable());
                }
                let owner = transaction.query_row(
                    "SELECT id FROM users WHERE realm_id=? AND normalized_email=?",
                    params![command.realm_id.to_string(), command.normalized_email],
                    |row| row.get::<_, String>(0),
                ).optional().map_err(storage)?;
                if owner.as_deref() != Some(challenge.user_id.to_string().as_str()) {
                    return Ok(EmailOtpCompletionOutcome::Invalid);
                }
                transaction.execute(
                    "DELETE FROM email_otp_challenges WHERE realm_id=? AND normalized_email=? AND consumed_at IS NULL",
                    params![command.realm_id.to_string(), command.normalized_email],
                ).map_err(storage)?;
                transaction.commit().map_err(storage)?;
                return Ok(EmailOtpCompletionOutcome::Invalid);
            }
            if challenge.user_id != command.session.session.user_id
                || challenge.email.normalized() != command.normalized_email
                || challenge.creates_user != command.new_user.is_some()
            {
                return Err(AuthError::storage_unavailable());
            }
            let mut user = if let Some(new_user) = &command.new_user {
                if new_user.id != challenge.user_id || !new_user.email_verified {
                    return Err(AuthError::storage_unavailable());
                }
                let inserted = transaction.execute(
                    "INSERT INTO users(realm_id,id,email,normalized_email,email_verified,password_hash,created_at,updated_at) VALUES(?,?,?,?,1,NULL,?,?)",
                    params![new_user.realm_id.to_string(),new_user.id.to_string(),new_user.email.as_str(),new_user.email.normalized(),ts(new_user.created_at),ts(new_user.updated_at)],
                );
                if let Err(error) = inserted {
                    return if error.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) {
                        Err(conflict("an account with this identity already exists"))
                    } else { Err(storage(error)) };
                }
                new_user.clone()
            } else {
                let nested = transaction.query_row(
                    "SELECT id,email,email_verified,password_hash,created_at,updated_at FROM users WHERE realm_id=? AND normalized_email=?",
                    params![command.realm_id.to_string(), command.normalized_email],
                    |row| stored_user(row, command.realm_id),
                ).optional().map_err(storage)?;
                let Some(stored) = nested.transpose()? else { return Ok(EmailOtpCompletionOutcome::Invalid); };
                if stored.user.id != challenge.user_id { return Ok(EmailOtpCompletionOutcome::Invalid); }
                stored.user
            };
            if !user.email_verified {
                end_unproven_access(&transaction, &command.realm_id.to_string(), &user.id.to_string(), command.now)?;
            }
            user.email_verified = true;
            user.updated_at = command.now;
            transaction.execute(
                "UPDATE users SET email_verified=1,updated_at=? WHERE realm_id=? AND id=?",
                params![ts(command.now),command.realm_id.to_string(),user.id.to_string()],
            ).map_err(storage)?;
            let changed = transaction.execute(
                "UPDATE email_otp_challenges SET consumed_at=? WHERE realm_id=? AND normalized_email=? AND consumed_at IS NULL",
                params![ts(command.now),command.realm_id.to_string(),command.normalized_email],
            ).map_err(storage)?;
            if changed != 1 { return Err(AuthError::storage_unavailable()); }
            if let Some(event) = &command.registration_event { insert_event(&transaction, event)?; }
            let session = command.session.session.clone();
            insert_session(&transaction, &command.session)?;
            transaction.commit().map_err(storage)?;
            Ok(EmailOtpCompletionOutcome::Completed {
                user,
                session: Box::new(session),
            })
        }).await
    }
}

#[async_trait]
impl RateLimitStore for SqliteAuthStore {
    async fn record_login_attempt(
        &self,
        realm_id: RealmId,
        subject: &str,
        network_hash: Option<&str>,
        now: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<AttemptDecision, AuthError> {
        let subject = subject.to_owned();
        let network_hash = network_hash.map(str::to_owned);
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let account = update_attempt(&transaction, realm_id, &subject, "account", now, policy)?;
            let network = network_hash
                .as_deref()
                .map(|network_hash| {
                    update_attempt(&transaction, realm_id, network_hash, "network", now, policy)
                })
                .transpose()?;
            transaction.commit().map_err(storage)?;
            Ok(network.map_or(account, |network| later_block(account, network)))
        })
        .await
    }

    async fn clear_login_attempts(
        &self,
        realm_id: RealmId,
        subject: &str,
    ) -> Result<(), AuthError> {
        let subject = subject.to_owned();
        self.run(move |connection| {
            connection
                .execute(
                    "DELETE FROM login_attempts WHERE realm_id=? AND subject=? AND scope='account'",
                    params![realm_id.to_string(), subject],
                )
                .map(|_| ())
                .map_err(storage)
        })
        .await
    }

    async fn release_network_attempt(
        &self,
        realm_id: RealmId,
        network_hash: &str,
        attempted_at: DateTime<Utc>,
        policy: LoginAttemptPolicy,
    ) -> Result<(), AuthError> {
        let network_hash = network_hash.to_owned();
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            release_network(&transaction, realm_id, &network_hash, attempted_at, policy)?;
            transaction.commit().map_err(storage)
        })
        .await
    }

    async fn record_attempts(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        let keys: Vec<(String, LoginAttemptPolicy)> = keys
            .iter()
            .map(|key| (key.subject.to_owned(), key.policy))
            .collect();
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let mut blocked = None;
            for (subject, _) in &keys {
                blocked = blocked.max(active_block(&transaction, realm_id, subject, now)?);
            }
            if let Some(until) = blocked {
                return Ok(AttemptDecision::BlockedUntil(until));
            }
            let mut decision = AttemptDecision::Allowed;
            for (subject, policy) in &keys {
                let recorded =
                    update_attempt(&transaction, realm_id, subject, "account", now, *policy)?;
                decision = decision.later(recorded);
            }
            transaction.commit().map_err(storage)?;
            Ok(decision)
        })
        .await
    }

    async fn release_attempts(
        &self,
        realm_id: RealmId,
        keys: &[AttemptKey<'_>],
        attempted_at: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        let keys: Vec<(String, LoginAttemptPolicy)> = keys
            .iter()
            .map(|key| (key.subject.to_owned(), key.policy))
            .collect();
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            for (subject, policy) in &keys {
                release_attempt(
                    &transaction,
                    realm_id,
                    subject,
                    "account",
                    attempted_at,
                    *policy,
                )?;
            }
            transaction.commit().map_err(storage)
        })
        .await
    }
}

#[async_trait]
impl EventStore for SqliteAuthStore {
    async fn pending_events(&self, limit: u32) -> Result<Vec<AuthEvent>, AuthError> {
        self.run(move |connection| {
            let mut statement = connection.prepare(
                "SELECT id,realm_id,user_id,kind,payload,created_at FROM outbox WHERE delivered_at IS NULL AND claim_id IS NULL ORDER BY created_at,id LIMIT ?",
            ).map_err(storage)?;
            let rows = statement.query_map(params![i64::from(limit)], stored_event).map_err(storage)?;
            let mut events = Vec::new();
            for row in rows { events.push(row.map_err(storage)??); }
            Ok(events)
        }).await
    }

    async fn acknowledge_event(
        &self,
        event_id: EventId,
        delivered_at: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            connection
                .execute(
                    "UPDATE outbox SET delivered_at=?,claim_id=NULL,consumer_id=NULL,lease_expires_at=NULL WHERE id=? AND delivered_at IS NULL AND (claim_id IS NULL OR lease_expires_at<=?)",
                    params![ts(delivered_at), event_id.to_string(), ts(delivered_at)],
                )
                .map(|changed| changed == 1)
                .map_err(storage)
        })
        .await
    }
}

#[async_trait]
impl LeasedEventStore for SqliteAuthStore {
    async fn claim_events(
        &self,
        request: ClaimEventsRequest,
        claim_id: OutboxClaimId,
        now: DateTime<Utc>,
    ) -> Result<Vec<ClaimedEvent>, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let events = {
                let mut statement = transaction
                    .prepare(
                        "SELECT id,realm_id,user_id,kind,payload,created_at FROM outbox WHERE delivered_at IS NULL AND (claim_id IS NULL OR lease_expires_at<=?) ORDER BY created_at,id LIMIT ?",
                    )
                    .map_err(storage)?;
                let rows = statement
                    .query_map(params![ts(now), i64::from(request.limit)], stored_event)
                    .map_err(storage)?;
                let mut events = Vec::new();
                for row in rows {
                    events.push(row.map_err(storage)??);
                }
                events
            };
            let lease_expires_at = now + request.lease_duration;
            for event in &events {
                transaction
                    .execute(
                        "UPDATE outbox SET claim_id=?,consumer_id=?,lease_expires_at=? WHERE id=? AND delivered_at IS NULL AND (claim_id IS NULL OR lease_expires_at<=?)",
                        params![
                            claim_id.to_string(),
                            request.consumer_id,
                            ts(lease_expires_at),
                            event.id.to_string(),
                            ts(now),
                        ],
                    )
                    .map_err(storage)?;
            }
            transaction.commit().map_err(storage)?;
            Ok(events
                .into_iter()
                .map(|event| ClaimedEvent {
                    event,
                    claim_id,
                    lease_expires_at,
                })
                .collect())
        })
        .await
    }

    async fn acknowledge_claim(
        &self,
        event_id: EventId,
        claim_id: OutboxClaimId,
        delivered_at: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            connection
                .execute(
                    "UPDATE outbox SET delivered_at=?,claim_id=NULL,consumer_id=NULL,lease_expires_at=NULL WHERE id=? AND claim_id=? AND delivered_at IS NULL AND lease_expires_at>?",
                    params![
                        ts(delivered_at),
                        event_id.to_string(),
                        claim_id.to_string(),
                        ts(delivered_at),
                    ],
                )
                .map(|changed| changed == 1)
                .map_err(storage)
        })
        .await
    }

    async fn release_claim(&self, claim_id: OutboxClaimId) -> Result<u64, AuthError> {
        self.run(move |connection| {
            connection
                .execute(
                    "UPDATE outbox SET claim_id=NULL,consumer_id=NULL,lease_expires_at=NULL WHERE claim_id=? AND delivered_at IS NULL",
                    params![claim_id.to_string()],
                )
                .map(|changed| changed as u64)
                .map_err(storage)
        })
        .await
    }
}

#[async_trait]
impl AuditStore for SqliteAuthStore {
    async fn list_audit_records(
        &self,
        realm_id: RealmId,
        before: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, AuthError> {
        self.run(move |connection| {
            let mut records = Vec::new();
            if let Some(before) = before {
                let mut statement = connection.prepare(
                    "SELECT id,realm_id,actor_kind,actor_user_id,subject_user_id,kind,outcome,metadata_json,occurred_at,outbox_event_id FROM audit_log WHERE realm_id=? AND occurred_at<? ORDER BY occurred_at DESC,id DESC LIMIT ?",
                ).map_err(storage)?;
                let rows = statement
                    .query_map(
                        params![realm_id.to_string(), ts(before), i64::from(limit)],
                        stored_audit_record,
                    )
                    .map_err(storage)?;
                for row in rows {
                    records.push(row.map_err(storage)??);
                }
            } else {
                let mut statement = connection.prepare(
                    "SELECT id,realm_id,actor_kind,actor_user_id,subject_user_id,kind,outcome,metadata_json,occurred_at,outbox_event_id FROM audit_log WHERE realm_id=? ORDER BY occurred_at DESC,id DESC LIMIT ?",
                ).map_err(storage)?;
                let rows = statement
                    .query_map(
                        params![realm_id.to_string(), i64::from(limit)],
                        stored_audit_record,
                    )
                    .map_err(storage)?;
                for row in rows {
                    records.push(row.map_err(storage)??);
                }
            }
            Ok(records)
        })
        .await
    }

    async fn list_user_audit_records(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        before: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, AuthError> {
        if limit == 0 || limit > 1_000 {
            return Err(AuthError::invalid_input());
        }
        self.read(move |connection| {
            let mut statement = connection.prepare_cached(
                "SELECT id,realm_id,actor_kind,actor_user_id,subject_user_id,kind,outcome,metadata_json,occurred_at,outbox_event_id FROM audit_log WHERE realm_id=?1 AND (subject_user_id=?2 OR actor_user_id=?2) AND (?3 IS NULL OR occurred_at<?3) ORDER BY occurred_at DESC,id DESC LIMIT ?4",
            ).map_err(storage)?;
            let rows = statement
                .query_map(
                    params![realm_id.to_string(), user_id.to_string(), before.map(ts), i64::from(limit)],
                    stored_audit_record,
                )
                .map_err(storage)?;
            let mut records = Vec::new();
            for row in rows {
                records.push(row.map_err(storage)??);
            }
            Ok(records)
        })
        .await
    }

    async fn append_audit(&self, audit: AuditRecord) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            insert_audit(&transaction, &audit)?;
            transaction.commit().map_err(storage)
        })
        .await
    }
}

#[async_trait]
impl MfaStore for SqliteAuthStore {
    async fn find_totp_factor(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Option<StoredTotpFactor>, AuthError> {
        self.read(move |connection| {
            let nested = connection
                .query_row(
                    "SELECT id,format_version,algorithm,key_id,nonce,ciphertext,last_accepted_counter,created_at,updated_at FROM mfa_totp_factors WHERE realm_id=? AND user_id=?",
                    params![realm_id.to_string(), user_id.to_string()],
                    |row| stored_factor(row, realm_id, user_id),
                )
                .optional()
                .map_err(storage)?;
            nested.transpose()
        })
        .await
    }

    async fn replace_totp_enrollment(
        &self,
        enrollment: PendingTotpEnrollment,
    ) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let has_factor: bool = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM mfa_totp_factors WHERE realm_id=? AND user_id=?)",
                    params![
                        enrollment.realm_id.to_string(),
                        enrollment.user_id.to_string()
                    ],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if has_factor != enrollment.replacing {
                return Err(AuthError::new(
                    ErrorCode::Conflict,
                    "MFA enrollment conflicts with current factor state",
                    false,
                ));
            }
            transaction
                .execute(
                    "DELETE FROM mfa_enrollments WHERE realm_id=? AND user_id=?",
                    params![
                        enrollment.realm_id.to_string(),
                        enrollment.user_id.to_string()
                    ],
                )
                .map_err(storage)?;
            insert_enrollment(&transaction, &enrollment)?;
            transaction.commit().map_err(storage)
        })
        .await
    }

    async fn find_totp_enrollment(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        enrollment_id: MfaEnrollmentId,
    ) -> Result<Option<PendingTotpEnrollment>, AuthError> {
        self.run(move |connection| {
            let nested = connection
                .query_row(
                    "SELECT id,format_version,algorithm,key_id,nonce,ciphertext,replacing,attempts,max_attempts,expires_at,created_at FROM mfa_enrollments WHERE realm_id=? AND user_id=? AND id=?",
                    params![realm_id.to_string(), user_id.to_string(), enrollment_id.to_string()],
                    |row| stored_enrollment(row, realm_id, user_id),
                )
                .optional()
                .map_err(storage)?;
            nested.transpose()
        })
        .await
    }

    async fn record_totp_enrollment_failure(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        enrollment_id: MfaEnrollmentId,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let row = transaction
                .query_row(
                    "SELECT attempts,max_attempts,expires_at FROM mfa_enrollments WHERE realm_id=? AND user_id=? AND id=?",
                    params![realm_id.to_string(), user_id.to_string(), enrollment_id.to_string()],
                    |row| Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?, row.get::<_, String>(2)?)),
                )
                .optional()
                .map_err(storage)?;
            let Some((attempts, max_attempts, expires_at)) = row else {
                return Ok(AttemptDecision::BlockedUntil(now));
            };
            let expires_at = parse_ts(&expires_at)?;
            if expires_at <= now {
                return Ok(AttemptDecision::BlockedUntil(now));
            }
            let attempts = attempts.saturating_add(1);
            transaction
                .execute(
                    "UPDATE mfa_enrollments SET attempts=? WHERE realm_id=? AND user_id=? AND id=?",
                    params![attempts, realm_id.to_string(), user_id.to_string(), enrollment_id.to_string()],
                )
                .map_err(storage)?;
            transaction.commit().map_err(storage)?;
            if attempts >= max_attempts {
                Ok(AttemptDecision::BlockedUntil(expires_at))
            } else {
                Ok(AttemptDecision::Allowed)
            }
        })
        .await
    }

    async fn activate_totp(
        &self,
        command: ActivateTotp,
    ) -> Result<MfaEnrollmentOutcome, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let realm_id = command.factor.realm_id;
            let user_id = command.factor.user_id;
            let nested = transaction
                .query_row(
                    "SELECT id,format_version,algorithm,key_id,nonce,ciphertext,replacing,attempts,max_attempts,expires_at,created_at FROM mfa_enrollments WHERE realm_id=? AND user_id=?",
                    params![realm_id.to_string(), user_id.to_string()],
                    |row| stored_enrollment(row, realm_id, user_id),
                )
                .optional()
                .map_err(storage)?;
            let Some(enrollment) = nested.transpose()? else {
                return Ok(MfaEnrollmentOutcome::Invalid);
            };
            let has_factor: bool = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM mfa_totp_factors WHERE realm_id=? AND user_id=?)",
                    params![realm_id.to_string(), user_id.to_string()],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if enrollment.id != command.enrollment_id || enrollment.replacing != has_factor {
                return Ok(MfaEnrollmentOutcome::Invalid);
            }
            if enrollment.expires_at <= command.now {
                return Ok(MfaEnrollmentOutcome::Expired);
            }
            if enrollment.attempts >= enrollment.max_attempts {
                return Ok(MfaEnrollmentOutcome::RateLimited);
            }
            let current_session: bool = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sessions WHERE realm_id=? AND id=? AND user_id=? AND revoked_at IS NULL AND expires_at>?)",
                    params![realm_id.to_string(), command.current_session_id.to_string(), user_id.to_string(), ts(command.now)],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if !current_session {
                return Ok(MfaEnrollmentOutcome::Invalid);
            }
            transaction
                .execute(
                    "UPDATE sessions SET authentication_method='password_totp',second_factor_verified_at=? WHERE realm_id=? AND id=?",
                    params![ts(command.now), realm_id.to_string(), command.current_session_id.to_string()],
                )
                .map_err(storage)?;
            transaction
                .execute(
                    "UPDATE sessions SET revoked_at=? WHERE realm_id=? AND user_id=? AND id<>? AND revoked_at IS NULL",
                    params![ts(command.now), realm_id.to_string(), user_id.to_string(), command.current_session_id.to_string()],
                )
                .map_err(storage)?;
            revoke_trusted_devices(&transaction, realm_id, user_id, command.now)?;
            transaction
                .execute(
                    "DELETE FROM mfa_recovery_codes WHERE realm_id=? AND user_id=?",
                    params![realm_id.to_string(), user_id.to_string()],
                )
                .map_err(storage)?;
            for digest in &command.recovery_digests {
                insert_recovery_code(&transaction, realm_id, user_id, *digest, command.now)?;
            }
            transaction
                .execute(
                    "DELETE FROM mfa_totp_factors WHERE realm_id=? AND user_id=?",
                    params![realm_id.to_string(), user_id.to_string()],
                )
                .map_err(storage)?;
            insert_factor(&transaction, &command.factor)?;
            transaction
                .execute(
                    "DELETE FROM mfa_enrollments WHERE realm_id=? AND user_id=?",
                    params![realm_id.to_string(), user_id.to_string()],
                )
                .map_err(storage)?;
            if let Some(trusted) = &command.trusted_device {
                insert_trusted_device(&transaction, trusted)?;
            }
            insert_events(&transaction, &command.events)?;
            transaction.commit().map_err(storage)?;
            Ok(MfaEnrollmentOutcome::Activated)
        })
        .await
    }

    async fn create_mfa_login_challenge(
        &self,
        challenge: StoredMfaLoginChallenge,
    ) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            replace_login_challenge(&transaction, &challenge)?;
            transaction.commit().map_err(storage)
        })
        .await
    }

    async fn load_mfa_login_challenge(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<MfaChallengeLookup, AuthError> {
        self.run(move |connection| {
            let nested = connection
                .query_row(
                    "SELECT user_id,device_name,network_hash,user_agent,remember_me,attempts,max_attempts,expires_at,created_at,consumed_at,flow_id,flow_revision,password_revision FROM mfa_login_challenges c WHERE realm_id=? AND digest=? AND password_revision=(SELECT password_revision FROM users u WHERE u.realm_id=c.realm_id AND u.id=c.user_id)",
                    params![realm_id.to_string(), digest.as_bytes().as_slice()],
                    |row| {
                        let password_revision = row.get::<_, u64>(12)?;
                        Ok(stored_mfa_challenge(row, realm_id, digest)?
                            .map(|stored| (stored, password_revision)))
                    },
                )
                .optional()
                .map_err(storage)?;
            let Some((stored, password_revision)) = nested.transpose()? else {
                return Ok(MfaChallengeLookup::Invalid);
            };
            if stored.consumed_at.is_some() {
                return Ok(MfaChallengeLookup::Invalid);
            }
            let challenge = stored.challenge;
            if challenge.expires_at <= now {
                return Ok(MfaChallengeLookup::Expired);
            }
            if challenge.attempts >= challenge.max_attempts {
                return Ok(MfaChallengeLookup::RateLimited);
            }
            let nested = connection
                .query_row(
                    "SELECT id,format_version,algorithm,key_id,nonce,ciphertext,last_accepted_counter,created_at,updated_at FROM mfa_totp_factors WHERE realm_id=? AND user_id=?",
                    params![realm_id.to_string(), challenge.user_id.to_string()],
                    |row| stored_factor(row, realm_id, challenge.user_id),
                )
                .optional()
                .map_err(storage)?;
            let Some(factor) = nested.transpose()? else {
                return Ok(MfaChallengeLookup::Invalid);
            };
            Ok(MfaChallengeLookup::Active {
                challenge: Box::new(challenge),
                factor: Box::new(factor),
                password_revision,
            })
        })
        .await
    }

    async fn record_mfa_login_failure(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let row = transaction
                .query_row(
                    "SELECT attempts,max_attempts,expires_at,consumed_at FROM mfa_login_challenges WHERE realm_id=? AND digest=?",
                    params![realm_id.to_string(), digest.as_bytes().as_slice()],
                    |row| Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?, row.get::<_, String>(2)?, row.get::<_, Option<String>>(3)?)),
                )
                .optional()
                .map_err(storage)?;
            let Some((attempts, max_attempts, expires_at, consumed_at)) = row else {
                return Ok(AttemptDecision::BlockedUntil(now));
            };
            let expires_at = parse_ts(&expires_at)?;
            if consumed_at.is_some() || expires_at <= now {
                return Ok(AttemptDecision::BlockedUntil(now));
            }
            let attempts = attempts.saturating_add(1);
            transaction
                .execute(
                    "UPDATE mfa_login_challenges SET attempts=? WHERE realm_id=? AND digest=?",
                    params![attempts, realm_id.to_string(), digest.as_bytes().as_slice()],
                )
                .map_err(storage)?;
            transaction.commit().map_err(storage)?;
            if attempts >= max_attempts {
                Ok(AttemptDecision::BlockedUntil(expires_at))
            } else {
                Ok(AttemptDecision::Allowed)
            }
        })
        .await
    }

    async fn complete_mfa_login(
        &self,
        command: CompleteMfaLogin,
    ) -> Result<MfaCompletionOutcome, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let realm_id = command.session.session.realm_id;
            let user_id = command.session.session.user_id;
            let row = transaction
                .query_row(
                    "SELECT user_id,attempts,max_attempts,expires_at,consumed_at,password_revision,flow_id FROM mfa_login_challenges WHERE realm_id=? AND digest=?",
                    params![realm_id.to_string(), command.challenge_digest.as_bytes().as_slice()],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?, row.get::<_, u32>(2)?, row.get::<_, String>(3)?, row.get::<_, Option<String>>(4)?, row.get::<_, u64>(5)?, row.get::<_, Option<String>>(6)?)),
                )
                .optional()
                .map_err(storage)?;
            let Some((challenge_user, attempts, max_attempts, expires_at, consumed_at, password_revision, flow_id)) = row else {
                return Ok(MfaCompletionOutcome::Invalid);
            };
            if UserId::parse(&challenge_user)? != user_id {
                return Ok(MfaCompletionOutcome::Invalid);
            }
            if flow_id.is_some() {
                return Ok(MfaCompletionOutcome::Invalid);
            }
            if consumed_at.is_some() {
                return Ok(MfaCompletionOutcome::Reused);
            }
            if read_password_revision(&transaction, realm_id, user_id)? != Some(password_revision) {
                return Ok(MfaCompletionOutcome::Invalid);
            }
            if parse_ts(&expires_at)? <= command.now {
                return Ok(MfaCompletionOutcome::Expired);
            }
            if attempts >= max_attempts {
                return Ok(MfaCompletionOutcome::RateLimited);
            }
            match command.proof {
                VerifiedMfaProof::Totp { factor_id, counter } => {
                    let row = transaction
                        .query_row(
                            "SELECT id,last_accepted_counter FROM mfa_totp_factors WHERE realm_id=? AND user_id=?",
                            params![realm_id.to_string(), user_id.to_string()],
                            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?)),
                        )
                        .optional()
                        .map_err(storage)?;
                    let Some((stored_id, last_counter)) = row else {
                        return Ok(MfaCompletionOutcome::Invalid);
                    };
                    if MfaFactorId::parse(&stored_id)? != factor_id {
                        return Ok(MfaCompletionOutcome::Invalid);
                    }
                    let counter = counter_to_sql(counter)?;
                    if last_counter.is_some_and(|last| counter <= last) {
                        return Ok(MfaCompletionOutcome::Reused);
                    }
                    transaction
                        .execute(
                            "UPDATE mfa_totp_factors SET last_accepted_counter=?,updated_at=? WHERE realm_id=? AND user_id=? AND id=?",
                            params![counter, ts(command.now), realm_id.to_string(), user_id.to_string(), factor_id.to_string()],
                        )
                        .map_err(storage)?;
                }
                VerifiedMfaProof::RecoveryCode(digest) => {
                    let consumed_at = transaction
                        .query_row(
                            "SELECT consumed_at FROM mfa_recovery_codes WHERE realm_id=? AND user_id=? AND digest=?",
                            params![realm_id.to_string(), user_id.to_string(), digest.as_bytes().as_slice()],
                            |row| row.get::<_, Option<String>>(0),
                        )
                        .optional()
                        .map_err(storage)?;
                    let Some(consumed_at) = consumed_at else {
                        return Ok(MfaCompletionOutcome::Invalid);
                    };
                    if consumed_at.is_some() {
                        return Ok(MfaCompletionOutcome::Reused);
                    }
                    transaction
                        .execute(
                            "UPDATE mfa_recovery_codes SET consumed_at=? WHERE realm_id=? AND user_id=? AND digest=? AND consumed_at IS NULL",
                            params![ts(command.now), realm_id.to_string(), user_id.to_string(), digest.as_bytes().as_slice()],
                        )
                        .map_err(storage)?;
                }
            }
            let consumed = transaction
                .execute(
                    "UPDATE mfa_login_challenges SET consumed_at=? WHERE realm_id=? AND digest=? AND consumed_at IS NULL",
                    params![ts(command.now), realm_id.to_string(), command.challenge_digest.as_bytes().as_slice()],
                )
                .map_err(storage)?;
            if consumed != 1 {
                return Ok(MfaCompletionOutcome::Reused);
            }
            insert_session(&transaction, &command.session)?;
            let trusted_device = command.trusted_device.as_ref().map(|trusted| {
                insert_trusted_device(&transaction, trusted)?;
                Ok::<_, AuthError>(trusted.device.clone())
            }).transpose()?;
            insert_events(&transaction, &command.events)?;
            let session = command.session.session.clone();
            transaction.commit().map_err(storage)?;
            Ok(MfaCompletionOutcome::Completed {
                session: Box::new(session),
                trusted_device: trusted_device.map(Box::new),
            })
        })
        .await
    }

    async fn complete_flow_mfa_login(
        &self,
        command: sdk_auth_core::FlowBoundMfaCompletion,
    ) -> Result<MfaCompletionOutcome, AuthError> {
        command.validate()?;
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let completion = &command.completion;
            let realm_id = completion.session.session.realm_id;
            let user_id = completion.session.session.user_id;
            let nested = transaction.query_row(
                "SELECT user_id,device_name,network_hash,user_agent,remember_me,attempts,max_attempts,expires_at,created_at,consumed_at,flow_id,flow_revision FROM mfa_login_challenges c WHERE realm_id=? AND digest=? AND password_revision=(SELECT password_revision FROM users u WHERE u.realm_id=c.realm_id AND u.id=c.user_id)",
                params![realm_id.to_string(), completion.challenge_digest.as_bytes().as_slice()],
                |row| stored_mfa_challenge(row, realm_id, completion.challenge_digest),
            ).optional().map_err(storage)?;
            let Some(stored) = nested.transpose()? else {
                return Ok(MfaCompletionOutcome::Invalid);
            };
            if stored.consumed_at.is_some() {
                return Ok(MfaCompletionOutcome::Reused);
            }
            let challenge = stored.challenge;
            if challenge.expires_at <= completion.now {
                return Ok(MfaCompletionOutcome::Expired);
            }
            if challenge.attempts >= challenge.max_attempts {
                return Ok(MfaCompletionOutcome::RateLimited);
            }
            let mut flow = load_auth_flow(&transaction, command.flow.realm_id, command.flow.flow_id)?
                .ok_or_else(invalid_auth_flow)?;
            command.validate_flow(&challenge, &flow)?;
            flow.advance(command.flow.expected_revision, AuthFlowStepKind::VerifySecondFactor, completion.now)?;
            match completion.proof {
                VerifiedMfaProof::Totp { factor_id, counter } => {
                    let row = transaction.query_row(
                        "SELECT id,last_accepted_counter FROM mfa_totp_factors WHERE realm_id=? AND user_id=?",
                        params![realm_id.to_string(), user_id.to_string()],
                        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?)),
                    ).optional().map_err(storage)?;
                    let Some((stored_id, last_counter)) = row else {
                        return Ok(MfaCompletionOutcome::Invalid);
                    };
                    if MfaFactorId::parse(&stored_id)? != factor_id {
                        return Ok(MfaCompletionOutcome::Invalid);
                    }
                    let counter = counter_to_sql(counter)?;
                    if last_counter.is_some_and(|last| counter <= last) {
                        return Ok(MfaCompletionOutcome::Reused);
                    }
                    transaction.execute(
                        "UPDATE mfa_totp_factors SET last_accepted_counter=?,updated_at=? WHERE realm_id=? AND user_id=? AND id=?",
                        params![counter, ts(completion.now), realm_id.to_string(), user_id.to_string(), factor_id.to_string()],
                    ).map_err(storage)?;
                }
                VerifiedMfaProof::RecoveryCode(digest) => {
                    let consumed_at = transaction.query_row(
                        "SELECT consumed_at FROM mfa_recovery_codes WHERE realm_id=? AND user_id=? AND digest=?",
                        params![realm_id.to_string(), user_id.to_string(), digest.as_bytes().as_slice()],
                        |row| row.get::<_, Option<String>>(0),
                    ).optional().map_err(storage)?;
                    let Some(consumed_at) = consumed_at else {
                        return Ok(MfaCompletionOutcome::Invalid);
                    };
                    if consumed_at.is_some() {
                        return Ok(MfaCompletionOutcome::Reused);
                    }
                    let changed = transaction.execute(
                        "UPDATE mfa_recovery_codes SET consumed_at=? WHERE realm_id=? AND user_id=? AND digest=? AND consumed_at IS NULL",
                        params![ts(completion.now), realm_id.to_string(), user_id.to_string(), digest.as_bytes().as_slice()],
                    ).map_err(storage)?;
                    if changed != 1 {
                        return Ok(MfaCompletionOutcome::Reused);
                    }
                }
            }
            let consumed = transaction.execute(
                "UPDATE mfa_login_challenges SET consumed_at=? WHERE realm_id=? AND digest=? AND consumed_at IS NULL",
                params![ts(completion.now), realm_id.to_string(), completion.challenge_digest.as_bytes().as_slice()],
            ).map_err(storage)?;
            if consumed != 1 {
                return Ok(MfaCompletionOutcome::Reused);
            }
            insert_session(&transaction, &completion.session)?;
            let trusted_device = completion.trusted_device.as_ref().map(|trusted| {
                insert_trusted_device(&transaction, trusted)?;
                Ok::<_, AuthError>(trusted.device.clone())
            }).transpose()?;
            insert_events(&transaction, &completion.events)?;
            let snapshot = flow.snapshot();
            let changed = transaction.execute(
                "UPDATE auth_flows SET completed_steps=?,revision=?,status=?,updated_at=? WHERE realm_id=? AND id=? AND revision=?",
                params![
                    i64::try_from(snapshot.completed_steps).map_err(|_| AuthError::storage_unavailable())?,
                    i64::try_from(snapshot.revision).map_err(|_| AuthError::storage_unavailable())?,
                    auth_flow_status_name(snapshot.status)?, ts(snapshot.updated_at),
                    snapshot.realm_id.to_string(), snapshot.id.to_string(),
                    i64::try_from(command.flow.expected_revision).map_err(|_| AuthError::storage_unavailable())?,
                ],
            ).map_err(storage)?;
            if changed != 1 {
                return Err(AuthError::new(ErrorCode::Conflict, "authentication flow changed", true));
            }
            if let Some(receipt) = &command.receipt {
                insert_flow_receipt(&transaction, receipt)?;
            }
            let session = completion.session.session.clone();
            transaction.commit().map_err(storage)?;
            Ok(MfaCompletionOutcome::Completed {
                session: Box::new(session),
                trusted_device: trusted_device.map(Box::new),
            })
        }).await
    }

    async fn rotate_trusted_and_create_session(
        &self,
        command: RotateTrustedLogin,
    ) -> Result<TrustedLoginOutcome, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let outcome = rotate_trusted_login(&transaction, command)?;
            transaction.commit().map_err(storage)?;
            Ok(outcome)
        })
        .await
    }

    async fn accept_management_totp(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        factor_id: MfaFactorId,
        counter: u64,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            connection
                .execute(
                    "UPDATE mfa_totp_factors SET last_accepted_counter=? WHERE realm_id=? AND user_id=? AND id=? AND (last_accepted_counter IS NULL OR last_accepted_counter<?)",
                    params![counter_to_sql(counter)?, realm_id.to_string(), user_id.to_string(), factor_id.to_string(), counter_to_sql(counter)?],
                )
                .map(|changed| changed == 1)
                .map_err(storage)
        })
        .await
    }

    async fn consume_management_recovery(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        digest: TokenDigest,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let changed = transaction
                .execute(
                    "UPDATE mfa_recovery_codes SET consumed_at=? WHERE realm_id=? AND user_id=? AND digest=? AND consumed_at IS NULL",
                    params![ts(event.created_at), realm_id.to_string(), user_id.to_string(), digest.as_bytes().as_slice()],
                )
                .map_err(storage)?;
            if changed != 1 {
                return Ok(false);
            }
            insert_event(&transaction, &event)?;
            transaction.commit().map_err(storage)?;
            Ok(true)
        })
        .await
    }

    async fn replace_recovery_codes(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        session_id: SessionId,
        proof: VerifiedManagementProof,
        digests: Vec<TokenDigest>,
        event: AuthEvent,
    ) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let has_factor: bool = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM mfa_totp_factors WHERE realm_id=? AND user_id=?)",
                    params![realm_id.to_string(), user_id.to_string()],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if !has_factor {
                return Err(AuthError::new(
                    ErrorCode::MfaNotEnrolled,
                    "MFA is not enrolled",
                    false,
                ));
            }
            let session_active: bool = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sessions WHERE realm_id=? AND user_id=? AND id=? AND revoked_at IS NULL AND expires_at>?)",
                    params![realm_id.to_string(), user_id.to_string(), session_id.to_string(), ts(event.created_at)],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if !session_active {
                return Err(AuthError::invalid_credentials());
            }
            consume_management_proof(&transaction, realm_id, user_id, proof)?;
            transaction
                .execute(
                    "DELETE FROM mfa_recovery_codes WHERE realm_id=? AND user_id=?",
                    params![realm_id.to_string(), user_id.to_string()],
                )
                .map_err(storage)?;
            for digest in digests {
                insert_recovery_code(&transaction, realm_id, user_id, digest, event.created_at)?;
            }
            insert_event(&transaction, &event)?;
            transaction.commit().map_err(storage)
        })
        .await
    }

    async fn disable_mfa(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        session_id: SessionId,
        proof: VerifiedManagementProof,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let session_active: bool = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sessions WHERE realm_id=? AND user_id=? AND id=? AND revoked_at IS NULL AND expires_at>?)",
                    params![realm_id.to_string(), user_id.to_string(), session_id.to_string(), ts(now)],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if !session_active {
                return Err(AuthError::invalid_credentials());
            }
            consume_management_proof(&transaction, realm_id, user_id, proof)?;
            let changed = transaction
                .execute(
                    "DELETE FROM mfa_totp_factors WHERE realm_id=? AND user_id=?",
                    params![realm_id.to_string(), user_id.to_string()],
                )
                .map_err(storage)?;
            if changed != 1 {
                return Ok(false);
            }
            transaction
                .execute(
                    "DELETE FROM mfa_enrollments WHERE realm_id=? AND user_id=?",
                    params![realm_id.to_string(), user_id.to_string()],
                )
                .map_err(storage)?;
            transaction
                .execute(
                    "DELETE FROM mfa_recovery_codes WHERE realm_id=? AND user_id=?",
                    params![realm_id.to_string(), user_id.to_string()],
                )
                .map_err(storage)?;
            transaction
                .execute(
                    "DELETE FROM mfa_login_challenges WHERE realm_id=? AND user_id=?",
                    params![realm_id.to_string(), user_id.to_string()],
                )
                .map_err(storage)?;
            transaction
                .execute(
                    "UPDATE sessions SET revoked_at=? WHERE realm_id=? AND user_id=? AND revoked_at IS NULL",
                    params![ts(now), realm_id.to_string(), user_id.to_string()],
                )
                .map_err(storage)?;
            revoke_trusted_devices(&transaction, realm_id, user_id, now)?;
            insert_event(&transaction, &event)?;
            transaction.commit().map_err(storage)?;
            Ok(true)
        })
        .await
    }

    async fn trusted_device_owner(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>, AuthError> {
        self.run(move |connection| {
            let owner = connection
                .query_row(
                    "SELECT d.user_id FROM trusted_device_tokens t JOIN trusted_devices d ON d.realm_id=t.realm_id AND d.id=t.device_id WHERE t.realm_id=? AND t.digest=? AND t.consumed_at IS NULL AND d.revoked_at IS NULL AND d.expires_at>?",
                    params![realm_id.to_string(), digest.as_bytes().as_slice(), ts(now)],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(storage)?;
            owner.as_deref().map(UserId::parse).transpose()
        })
        .await
    }

    async fn list_trusted_devices(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<TrustedDevice>, AuthError> {
        self.run(move |connection| {
            let mut statement = connection
                .prepare(
                    "SELECT id,user_id,device_name,network_hash,user_agent,created_at,last_used_at,expires_at,revoked_at FROM trusted_devices WHERE realm_id=? AND user_id=? ORDER BY created_at DESC",
                )
                .map_err(storage)?;
            let rows = statement
                .query_map(params![realm_id.to_string(), user_id.to_string()], |row| {
                    stored_trusted_device(row, realm_id)
                })
                .map_err(storage)?;
            let mut devices = Vec::new();
            for row in rows {
                devices.push(row.map_err(storage)??);
            }
            Ok(devices)
        })
        .await
    }

    async fn revoke_trusted_device(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        trusted_device_id: TrustedDeviceId,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let row = transaction
                .query_row(
                    "SELECT user_id,revoked_at FROM trusted_devices WHERE realm_id=? AND id=?",
                    params![realm_id.to_string(), trusted_device_id.to_string()],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
                )
                .optional()
                .map_err(storage)?;
            let Some((stored_user, revoked_at)) = row else {
                return Ok(false);
            };
            if UserId::parse(&stored_user)? != user_id {
                return Ok(false);
            }
            if revoked_at.is_none() {
                transaction
                    .execute(
                        "UPDATE trusted_devices SET revoked_at=? WHERE realm_id=? AND id=? AND revoked_at IS NULL",
                        params![ts(now), realm_id.to_string(), trusted_device_id.to_string()],
                    )
                    .map_err(storage)?;
                insert_event(&transaction, &event)?;
            }
            transaction.commit().map_err(storage)?;
            Ok(true)
        })
        .await
    }

    async fn factors_needing_rewrap(
        &self,
        realm_id: RealmId,
        active_key_id: &str,
        after: Option<MfaFactorId>,
        limit: u32,
    ) -> Result<Vec<StoredTotpFactor>, AuthError> {
        let active_key_id = active_key_id.to_owned();
        // Every identifier sorts after the empty text.
        let after = after.map_or_else(String::new, |id| id.to_string());
        self.run(move |connection| {
            let mut statement = connection
                .prepare(
                    "SELECT id,user_id,format_version,algorithm,key_id,nonce,ciphertext,last_accepted_counter,created_at,updated_at FROM mfa_totp_factors WHERE realm_id=? AND key_id<>? AND id>? ORDER BY id LIMIT ?",
                )
                .map_err(storage)?;
            let rows = statement
                .query_map(
                    params![realm_id.to_string(), active_key_id, after, i64::from(limit)],
                    |row| stored_factor_with_user(row, realm_id),
                )
                .map_err(storage)?;
            let mut factors = Vec::new();
            for row in rows {
                factors.push(row.map_err(storage)??);
            }
            Ok(factors)
        })
        .await
    }

    async fn update_rewrapped_factor(
        &self,
        factor: StoredTotpFactor,
        expected_key_id: &str,
    ) -> Result<bool, AuthError> {
        let expected_key_id = expected_key_id.to_owned();
        self.run(move |connection| {
            connection
                .execute(
                    "UPDATE mfa_totp_factors SET format_version=?,algorithm=?,key_id=?,nonce=?,ciphertext=?,updated_at=? WHERE realm_id=? AND user_id=? AND id=? AND key_id=?",
                    params![factor.sealed_seed.format_version(), factor.sealed_seed.algorithm().as_str(), factor.sealed_seed.key_id(), factor.sealed_seed.nonce().as_slice(), factor.sealed_seed.ciphertext(), ts(factor.updated_at), factor.realm_id.to_string(), factor.user_id.to_string(), factor.id.to_string(), expected_key_id],
                )
                .map(|changed| changed == 1)
                .map_err(storage)
        })
        .await
    }
}

#[async_trait]
impl PasskeyStore for SqliteAuthStore {
    async fn replace_passkey_registration(
        &self,
        ceremony: PendingPasskeyCeremony,
    ) -> Result<(), AuthError> {
        self.run(move |connection| {
            if ceremony.kind != PasskeyCeremonyKind::Registration || ceremony.session_id.is_none() {
                return Err(AuthError::invalid_input());
            }
            let transaction = immediate(connection)?;
            transaction
                .execute(
                    "DELETE FROM passkey_ceremonies WHERE expires_at<=?",
                    params![ts(ceremony.created_at)],
                )
                .map_err(storage)?;
            transaction
                .execute(
                    "DELETE FROM passkey_ceremonies WHERE realm_id=? AND user_id=? AND session_id=? AND kind='registration' AND consumed_at IS NULL",
                    params![
                        ceremony.realm_id.to_string(),
                        ceremony.user_id.to_string(),
                        ceremony.session_id.map(|value| value.to_string()),
                    ],
                )
                .map_err(storage)?;
            insert_passkey_ceremony(&transaction, &ceremony)?;
            transaction.commit().map_err(storage)
        })
        .await
    }

    async fn create_passkey_authentication(
        &self,
        ceremony: PendingPasskeyCeremony,
    ) -> Result<(), AuthError> {
        self.run(move |connection| {
            if ceremony.kind != PasskeyCeremonyKind::Authentication || ceremony.session_id.is_some()
            {
                return Err(AuthError::invalid_input());
            }
            let transaction = immediate(connection)?;
            transaction
                .execute(
                    "DELETE FROM passkey_ceremonies WHERE expires_at<=?",
                    params![ts(ceremony.created_at)],
                )
                .map_err(storage)?;
            insert_passkey_ceremony(&transaction, &ceremony)?;
            transaction.commit().map_err(storage)
        })
        .await
    }

    async fn load_passkey_ceremony(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        kind: PasskeyCeremonyKind,
        now: DateTime<Utc>,
    ) -> Result<PasskeyCeremonyLookup, AuthError> {
        self.run(move |connection| {
            let nested = connection
                .query_row(
                    "SELECT user_id,session_id,kind,label,login_subject,device_name,network_hash,user_agent,remember_me,provider_id,state_format,state_blob,attempts,max_attempts,expires_at,created_at,consumed_at FROM passkey_ceremonies WHERE realm_id=? AND digest=?",
                    params![realm_id.to_string(), digest.as_bytes().as_slice()],
                    |row| stored_passkey_ceremony(row, realm_id, digest),
                )
                .optional()
                .map_err(storage)?;
            let Some(row) = nested.transpose()? else {
                return Ok(PasskeyCeremonyLookup::Invalid);
            };
            passkey_ceremony_lookup(row, kind, now)
        })
        .await
    }

    async fn record_passkey_failure(
        &self,
        realm_id: RealmId,
        digest: TokenDigest,
        now: DateTime<Utc>,
    ) -> Result<AttemptDecision, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            transaction
                .execute(
                    "UPDATE passkey_ceremonies SET attempts=attempts+1 WHERE realm_id=? AND digest=? AND consumed_at IS NULL AND expires_at>? AND attempts<max_attempts",
                    params![realm_id.to_string(), digest.as_bytes().as_slice(), ts(now)],
                )
                .map_err(storage)?;
            let value = transaction
                .query_row(
                    "SELECT attempts,max_attempts,expires_at FROM passkey_ceremonies WHERE realm_id=? AND digest=?",
                    params![realm_id.to_string(), digest.as_bytes().as_slice()],
                    |row| {
                        Ok((
                            row.get::<_, u32>(0)?,
                            row.get::<_, u32>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    },
                )
                .optional()
                .map_err(storage)?;
            transaction.commit().map_err(storage)?;
            let Some((attempts, max_attempts, expires_at)) = value else {
                return Ok(AttemptDecision::Allowed);
            };
            if attempts >= max_attempts {
                Ok(AttemptDecision::BlockedUntil(parse_ts(&expires_at)?))
            } else {
                Ok(AttemptDecision::Allowed)
            }
        })
        .await
    }

    async fn list_stored_passkeys(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<StoredPasskey>, AuthError> {
        self.run(move |connection| {
            let mut statement = connection
                .prepare(
                    "SELECT id,label,credential_id,provider_id,credential_format,credential_blob,signature_counter,backup_eligible,backed_up,created_at,last_used_at,revoked_at FROM passkey_credentials WHERE realm_id=? AND user_id=? AND revoked_at IS NULL ORDER BY created_at DESC",
                )
                .map_err(storage)?;
            collect_nested(
                statement
                    .query_map(params![realm_id.to_string(), user_id.to_string()], |row| {
                        stored_passkey(row, realm_id, user_id)
                    })
                    .map_err(storage)?,
            )
        })
        .await
    }

    async fn complete_passkey_registration(
        &self,
        command: CompletePasskeyRegistration,
    ) -> Result<PasskeyRegistrationOutcome, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let realm_id = command.credential.passkey.realm_id;
            let nested = transaction
                .query_row(
                    "SELECT user_id,session_id,kind,label,login_subject,device_name,network_hash,user_agent,remember_me,provider_id,state_format,state_blob,attempts,max_attempts,expires_at,created_at,consumed_at FROM passkey_ceremonies WHERE realm_id=? AND digest=?",
                    params![realm_id.to_string(), command.ceremony_digest.as_bytes().as_slice()],
                    |row| stored_passkey_ceremony(row, realm_id, command.ceremony_digest),
                )
                .optional()
                .map_err(storage)?;
            let Some(row) = nested.transpose()? else {
                return Ok(PasskeyRegistrationOutcome::Invalid);
            };
            if row.consumed_at.is_some() {
                return Ok(PasskeyRegistrationOutcome::Reused);
            }
            match passkey_ceremony_lookup(row.clone(), PasskeyCeremonyKind::Registration, command.now)? {
                PasskeyCeremonyLookup::Invalid => return Ok(PasskeyRegistrationOutcome::Invalid),
                PasskeyCeremonyLookup::Reused => return Ok(PasskeyRegistrationOutcome::Reused),
                PasskeyCeremonyLookup::Expired => return Ok(PasskeyRegistrationOutcome::Expired),
                PasskeyCeremonyLookup::RateLimited => return Ok(PasskeyRegistrationOutcome::RateLimited),
                PasskeyCeremonyLookup::Active(_) => {}
            }
            if row.ceremony.user_id != command.credential.passkey.user_id
                || row.ceremony.provider_id != command.credential.provider_id
            {
                return Ok(PasskeyRegistrationOutcome::Invalid);
            }
            let inserted = transaction.execute(
                "INSERT INTO passkey_credentials(realm_id,id,user_id,label,credential_id,provider_id,credential_format,credential_blob,signature_counter,backup_eligible,backed_up,created_at,last_used_at,revoked_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                params![
                    realm_id.to_string(),
                    command.credential.passkey.id.to_string(),
                    command.credential.passkey.user_id.to_string(),
                    command.credential.passkey.label,
                    command.credential.credential_id,
                    command.credential.provider_id,
                    i64::from(command.credential.credential_format),
                    command.credential.credential_blob,
                    i64::from(command.credential.signature_counter),
                    i64::from(command.credential.passkey.backup_eligible),
                    i64::from(command.credential.passkey.backed_up),
                    ts(command.credential.passkey.created_at),
                    command.credential.passkey.last_used_at.map(ts),
                    command.credential.passkey.revoked_at.map(ts),
                ],
            );
            if let Err(error) = inserted {
                if error.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) {
                    transaction.execute(
                        "UPDATE passkey_ceremonies SET consumed_at=? WHERE realm_id=? AND digest=? AND consumed_at IS NULL",
                        params![ts(command.now), realm_id.to_string(), command.ceremony_digest.as_bytes().as_slice()],
                    ).map_err(storage)?;
                    transaction.commit().map_err(storage)?;
                    return Ok(PasskeyRegistrationOutcome::Conflict);
                }
                return Err(storage(error));
            }
            transaction.execute(
                "UPDATE passkey_ceremonies SET consumed_at=? WHERE realm_id=? AND digest=? AND consumed_at IS NULL",
                params![ts(command.now), realm_id.to_string(), command.ceremony_digest.as_bytes().as_slice()],
            ).map_err(storage)?;
            insert_audit(&transaction, &command.audit)?;
            let public = command.credential.passkey;
            transaction.commit().map_err(storage)?;
            Ok(PasskeyRegistrationOutcome::Completed(Box::new(public)))
        })
        .await
    }

    async fn complete_passkey_authentication(
        &self,
        command: CompletePasskeyAuthentication,
    ) -> Result<PasskeyAuthenticationOutcome, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let realm_id = command.session.session.realm_id;
            let nested = transaction
                .query_row(
                    "SELECT user_id,session_id,kind,label,login_subject,device_name,network_hash,user_agent,remember_me,provider_id,state_format,state_blob,attempts,max_attempts,expires_at,created_at,consumed_at FROM passkey_ceremonies WHERE realm_id=? AND digest=?",
                    params![realm_id.to_string(), command.ceremony_digest.as_bytes().as_slice()],
                    |row| stored_passkey_ceremony(row, realm_id, command.ceremony_digest),
                )
                .optional()
                .map_err(storage)?;
            let Some(row) = nested.transpose()? else {
                return Ok(PasskeyAuthenticationOutcome::Invalid);
            };
            if row.consumed_at.is_some() {
                return Ok(PasskeyAuthenticationOutcome::Reused);
            }
            match passkey_ceremony_lookup(row.clone(), PasskeyCeremonyKind::Authentication, command.now)? {
                PasskeyCeremonyLookup::Invalid => return Ok(PasskeyAuthenticationOutcome::Invalid),
                PasskeyCeremonyLookup::Reused => return Ok(PasskeyAuthenticationOutcome::Reused),
                PasskeyCeremonyLookup::Expired => return Ok(PasskeyAuthenticationOutcome::Expired),
                PasskeyCeremonyLookup::RateLimited => return Ok(PasskeyAuthenticationOutcome::RateLimited),
                PasskeyCeremonyLookup::Active(_) => {}
            }
            if row.ceremony.user_id != command.session.session.user_id {
                return Ok(PasskeyAuthenticationOutcome::Invalid);
            }
            let credential = transaction
                .query_row(
                    "SELECT user_id,provider_id,credential_format,signature_counter,revoked_at FROM passkey_credentials WHERE realm_id=? AND id=?",
                    params![realm_id.to_string(), command.passkey_id.to_string()],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, Option<String>>(4)?,
                        ))
                    },
                )
                .optional()
                .map_err(storage)?;
            let Some((user_id, provider_id, credential_format, old_counter, revoked_at)) = credential else {
                return Ok(PasskeyAuthenticationOutcome::Invalid);
            };
            if UserId::parse(&user_id)? != row.ceremony.user_id
                || revoked_at.is_some()
                || provider_id != command.provider_id
                || u16::try_from(credential_format).map_err(|_| AuthError::storage_unavailable())?
                    != command.credential_format
            {
                return Ok(PasskeyAuthenticationOutcome::Invalid);
            }
            let old_counter = u32::try_from(old_counter).map_err(|_| AuthError::storage_unavailable())?;
            if old_counter > 0
                && command.signature_counter > 0
                && command.signature_counter <= old_counter
            {
                transaction.execute(
                    "UPDATE passkey_credentials SET revoked_at=? WHERE realm_id=? AND id=? AND revoked_at IS NULL",
                    params![ts(command.now), realm_id.to_string(), command.passkey_id.to_string()],
                ).map_err(storage)?;
                transaction.execute(
                    "UPDATE passkey_ceremonies SET consumed_at=? WHERE realm_id=? AND digest=? AND consumed_at IS NULL",
                    params![ts(command.now), realm_id.to_string(), command.ceremony_digest.as_bytes().as_slice()],
                ).map_err(storage)?;
                insert_audit(&transaction, &command.clone_audit)?;
                transaction.commit().map_err(storage)?;
                return Ok(PasskeyAuthenticationOutcome::CloneSuspected);
            }
            transaction.execute(
                "UPDATE passkey_credentials SET credential_blob=?,signature_counter=?,backup_eligible=CASE WHEN backup_eligible=1 THEN 1 ELSE ? END,backed_up=?,last_used_at=? WHERE realm_id=? AND id=? AND revoked_at IS NULL",
                params![
                    command.credential_blob,
                    i64::from(old_counter.max(command.signature_counter)),
                    i64::from(command.backup_eligible),
                    i64::from(command.backed_up),
                    ts(command.now),
                    realm_id.to_string(),
                    command.passkey_id.to_string(),
                ],
            ).map_err(storage)?;
            let consumed = transaction.execute(
                "UPDATE passkey_ceremonies SET consumed_at=? WHERE realm_id=? AND digest=? AND consumed_at IS NULL",
                params![ts(command.now), realm_id.to_string(), command.ceremony_digest.as_bytes().as_slice()],
            ).map_err(storage)?;
            if consumed != 1 {
                return Ok(PasskeyAuthenticationOutcome::Reused);
            }
            let session = command.session.session.clone();
            insert_session(&transaction, &command.session)?;
            transaction.commit().map_err(storage)?;
            Ok(PasskeyAuthenticationOutcome::Completed(Box::new(session)))
        })
        .await
    }

    async fn list_passkeys(
        &self,
        realm_id: RealmId,
        user_id: UserId,
    ) -> Result<Vec<Passkey>, AuthError> {
        self.run(move |connection| {
            let mut statement = connection
                .prepare(
                    "SELECT id,label,credential_id,provider_id,credential_format,credential_blob,signature_counter,backup_eligible,backed_up,created_at,last_used_at,revoked_at FROM passkey_credentials WHERE realm_id=? AND user_id=? ORDER BY created_at DESC",
                )
                .map_err(storage)?;
            let stored = collect_nested(
                statement
                    .query_map(params![realm_id.to_string(), user_id.to_string()], |row| {
                        stored_passkey(row, realm_id, user_id)
                    })
                    .map_err(storage)?,
            )?;
            Ok(stored.into_iter().map(|value| value.passkey).collect())
        })
        .await
    }

    async fn rename_passkey(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        passkey_id: PasskeyId,
        label: String,
        _updated_at: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let changed = transaction.execute(
                "UPDATE passkey_credentials SET label=? WHERE realm_id=? AND id=? AND user_id=? AND revoked_at IS NULL",
                params![label, realm_id.to_string(), passkey_id.to_string(), user_id.to_string()],
            ).map_err(storage)?;
            if changed == 1 {
                insert_audit(&transaction, &audit)?;
            }
            transaction.commit().map_err(storage)?;
            Ok(changed == 1)
        })
        .await
    }

    async fn revoke_passkey(
        &self,
        realm_id: RealmId,
        user_id: UserId,
        passkey_id: PasskeyId,
        revoked_at: DateTime<Utc>,
        audit: AuditRecord,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let changed = transaction.execute(
                "UPDATE passkey_credentials SET revoked_at=? WHERE realm_id=? AND id=? AND user_id=? AND revoked_at IS NULL",
                params![ts(revoked_at), realm_id.to_string(), passkey_id.to_string(), user_id.to_string()],
            ).map_err(storage)?;
            if changed == 1 {
                insert_audit(&transaction, &audit)?;
            }
            transaction.commit().map_err(storage)?;
            Ok(changed == 1)
        })
        .await
    }
}

#[async_trait]
impl IamStore for SqliteAuthStore {
    async fn iam_initialized(&self, realm_id: RealmId) -> Result<bool, AuthError> {
        self.run(move |connection| {
            connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM iam_realms WHERE realm_id=?)",
                    params![realm_id.to_string()],
                    |row| row.get::<_, i64>(0),
                )
                .map(|value| value == 1)
                .map_err(storage)
        })
        .await
    }

    async fn bootstrap_iam(&self, command: BootstrapIam) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let initialized: i64 = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM iam_realms WHERE realm_id=?)",
                params![command.realm_id.to_string()],
                |row| row.get(0),
            ).map_err(storage)?;
            if initialized == 1 { return Err(conflict("realm IAM is already initialized")); }
            let user_exists: i64 = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE realm_id=? AND id=?)",
                params![command.realm_id.to_string(), command.owner_user_id.to_string()],
                |row| row.get(0),
            ).map_err(storage)?;
            if user_exists != 1
                || command.owner_role.realm_id() != command.realm_id
                || !command.owner_role.reserved()
                || command.permissions.is_empty()
                || command.permissions.len() > MAX_PERMISSIONS_PER_ROLE
            { return Err(AuthError::invalid_input()); }
            transaction.execute(
                "INSERT INTO iam_realms(realm_id,initialized_at) VALUES(?,?)",
                params![command.realm_id.to_string(), ts(command.event.created_at)],
            ).map_err(storage)?;
            insert_role(&transaction, &command.owner_role)?;
            for permission in &command.permissions {
                if permission.realm_id() != command.realm_id || !permission.enabled() {
                    return Err(AuthError::invalid_input());
                }
                insert_permission(&transaction, permission)?;
                transaction.execute(
                    "INSERT INTO iam_role_permissions(realm_id,role_id,permission_id) VALUES(?,?,?)",
                    params![command.realm_id.to_string(), command.owner_role.id().to_string(), permission.id().to_string()],
                ).map_err(storage)?;
            }
            transaction.execute(
                "INSERT INTO iam_principal_roles(realm_id,principal_kind,principal_id,role_id,created_at) VALUES(?,'user',?,?,?)",
                params![command.realm_id.to_string(), command.owner_user_id.to_string(), command.owner_role.id().to_string(), ts(command.event.created_at)],
            ).map_err(storage)?;
            insert_event(&transaction, &command.event)?;
            transaction.commit().map_err(storage)
        }).await
    }

    async fn principal_permissions(
        &self,
        realm_id: RealmId,
        principal: PrincipalId,
    ) -> Result<Vec<PermissionKey>, AuthError> {
        self.run(move |connection| effective_permissions(connection, realm_id, principal))
            .await
    }

    async fn create_permission(&self, command: CreatePermission) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            ensure_actor(&transaction, command.permission.realm_id(), command.actor_user_id, &command.required_permission)?;
            let exists: i64 = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM iam_permissions WHERE realm_id=? AND (id=? OR key=?))",
                params![command.permission.realm_id().to_string(), command.permission.id().to_string(), command.permission.key().as_str()],
                |row| row.get(0),
            ).map_err(storage)?;
            if exists == 1 { return Err(conflict("permission already exists")); }
            insert_permission(&transaction, &command.permission)?;
            insert_event(&transaction, &command.event)?;
            transaction.commit().map_err(storage)
        }).await
    }

    async fn set_permission_enabled(
        &self,
        realm_id: RealmId,
        actor_user_id: UserId,
        required_permission: PermissionKey,
        permission_id: PermissionId,
        enabled: bool,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            ensure_actor(&transaction, realm_id, actor_user_id, &required_permission)?;
            if !enabled && permission_is_reserved(&transaction, realm_id, permission_id)? {
                return Err(conflict("reserved IAM permissions cannot be disabled"));
            }
            let changed = transaction.execute(
                "UPDATE iam_permissions SET enabled=?,updated_at=? WHERE realm_id=? AND id=? AND enabled<>?",
                params![i64::from(enabled), ts(now), realm_id.to_string(), permission_id.to_string(), i64::from(enabled)],
            ).map_err(storage)?;
            let exists: i64 = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM iam_permissions WHERE realm_id=? AND id=?)",
                params![realm_id.to_string(), permission_id.to_string()], |row| row.get(0),
            ).map_err(storage)?;
            if changed == 1 { insert_event(&transaction, &event)?; }
            transaction.commit().map_err(storage)?;
            Ok(exists == 1)
        }).await
    }

    async fn list_permissions(
        &self,
        realm_id: RealmId,
    ) -> Result<Vec<PermissionDefinition>, AuthError> {
        self.run(move |connection| {
            let mut statement = connection.prepare(
                "SELECT id,key,description,enabled,created_at,updated_at FROM iam_permissions WHERE realm_id=? ORDER BY key",
            ).map_err(storage)?;
            let rows = statement.query_map(params![realm_id.to_string()], |row| stored_permission(row, realm_id)).map_err(storage)?;
            collect_nested(rows)
        }).await
    }

    async fn create_role(&self, command: CreateRole) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            ensure_actor(
                &transaction,
                command.role.realm_id(),
                command.actor_user_id,
                &command.required_permission,
            )?;
            if command.role.reserved() {
                return Err(conflict("role key is reserved"));
            }
            let exists: i64 = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM iam_roles WHERE realm_id=? AND (id=? OR key=?))",
                    params![
                        command.role.realm_id().to_string(),
                        command.role.id().to_string(),
                        command.role.key().as_str()
                    ],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if exists == 1 {
                return Err(conflict("role already exists"));
            }
            insert_role(&transaction, &command.role)?;
            insert_event(&transaction, &command.event)?;
            transaction.commit().map_err(storage)
        })
        .await
    }

    async fn set_role_enabled(
        &self,
        realm_id: RealmId,
        actor_user_id: UserId,
        required_permission: PermissionKey,
        role_id: RoleId,
        enabled: bool,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            ensure_actor(&transaction, realm_id, actor_user_id, &required_permission)?;
            let reserved: Option<i64> = transaction.query_row(
                "SELECT reserved FROM iam_roles WHERE realm_id=? AND id=?",
                params![realm_id.to_string(), role_id.to_string()], |row| row.get(0),
            ).optional().map_err(storage)?;
            let Some(reserved) = reserved else { return Ok(false); };
            if reserved == 1 { return Err(conflict("reserved role cannot be changed")); }
            ensure_holds(&transaction, realm_id, actor_user_id, ROLE_KEYS, &role_id.to_string())?;
            let changed = transaction.execute(
                "UPDATE iam_roles SET enabled=?,updated_at=? WHERE realm_id=? AND id=? AND enabled<>?",
                params![i64::from(enabled), ts(now), realm_id.to_string(), role_id.to_string(), i64::from(enabled)],
            ).map_err(storage)?;
            if changed == 1 { insert_event(&transaction, &event)?; }
            transaction.commit().map_err(storage)?;
            Ok(true)
        }).await
    }

    async fn list_roles(&self, realm_id: RealmId) -> Result<Vec<Role>, AuthError> {
        self.run(move |connection| {
            let mut statement = connection.prepare(
                "SELECT id,key,name,description,reserved,enabled,created_at,updated_at FROM iam_roles WHERE realm_id=? ORDER BY key",
            ).map_err(storage)?;
            let rows = statement.query_map(params![realm_id.to_string()], |row| stored_role(row, realm_id)).map_err(storage)?;
            collect_nested(rows)
        }).await
    }

    async fn set_role_permission(
        &self,
        realm_id: RealmId,
        actor_user_id: UserId,
        required_permission: PermissionKey,
        role_id: RoleId,
        permission_id: PermissionId,
        granted: bool,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            ensure_actor(&transaction, realm_id, actor_user_id, &required_permission)?;
            let reserved: Option<i64> = transaction.query_row(
                "SELECT reserved FROM iam_roles WHERE realm_id=? AND id=?",
                params![realm_id.to_string(), role_id.to_string()], |row| row.get(0),
            ).optional().map_err(storage)?;
            let Some(reserved) = reserved else { return Ok(false); };
            if reserved == 1 { return Err(conflict("reserved role cannot be changed")); }
            let permission_exists: i64 = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM iam_permissions WHERE realm_id=? AND id=?)",
                params![realm_id.to_string(), permission_id.to_string()], |row| row.get(0),
            ).map_err(storage)?;
            if permission_exists != 1 { return Ok(false); }
            ensure_holds(&transaction, realm_id, actor_user_id, PERMISSION_KEY, &permission_id.to_string())?;
            let changed = if granted {
                let count: usize = transaction.query_row(
                    "SELECT COUNT(*) FROM iam_role_permissions WHERE realm_id=? AND role_id=?",
                    params![realm_id.to_string(), role_id.to_string()], |row| row.get(0),
                ).map_err(storage)?;
                if count >= MAX_PERMISSIONS_PER_ROLE {
                    let exists: i64 = transaction.query_row(
                        "SELECT EXISTS(SELECT 1 FROM iam_role_permissions WHERE realm_id=? AND role_id=? AND permission_id=?)",
                        params![realm_id.to_string(), role_id.to_string(), permission_id.to_string()], |row| row.get(0),
                    ).map_err(storage)?;
                    if exists != 1 { return Err(AuthError::invalid_input()); }
                }
                transaction.execute(
                    "INSERT OR IGNORE INTO iam_role_permissions(realm_id,role_id,permission_id) VALUES(?,?,?)",
                    params![realm_id.to_string(), role_id.to_string(), permission_id.to_string()],
                ).map_err(storage)?
            } else {
                transaction.execute(
                    "DELETE FROM iam_role_permissions WHERE realm_id=? AND role_id=? AND permission_id=?",
                    params![realm_id.to_string(), role_id.to_string(), permission_id.to_string()],
                ).map_err(storage)?
            };
            if changed == 1 { insert_event(&transaction, &event)?; }
            transaction.commit().map_err(storage)?;
            Ok(changed == 1)
        }).await
    }

    async fn set_principal_role(
        &self,
        realm_id: RealmId,
        actor_user_id: UserId,
        required_permission: PermissionKey,
        principal: PrincipalId,
        role_id: RoleId,
        granted: bool,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            ensure_actor(&transaction, realm_id, actor_user_id, &required_permission)?;
            let reserved: Option<i64> = transaction.query_row(
                "SELECT reserved FROM iam_roles WHERE realm_id=? AND id=?",
                params![realm_id.to_string(), role_id.to_string()], |row| row.get(0),
            ).optional().map_err(storage)?;
            let Some(reserved) = reserved else { return Ok(false); };
            if !principal_exists(&transaction, realm_id, principal)? { return Ok(false); }
            let (kind, id) = principal_parts(principal);
            if reserved == 1 && kind != "user" { return Err(permission_denied()); }
            ensure_holds(&transaction, realm_id, actor_user_id, ROLE_KEYS, &role_id.to_string())?;
            let changed = if granted {
                let count: usize = transaction.query_row(
                    "SELECT COUNT(*) FROM iam_principal_roles WHERE realm_id=? AND principal_kind=? AND principal_id=?",
                    params![realm_id.to_string(), kind, id], |row| row.get(0),
                ).map_err(storage)?;
                if count >= MAX_ROLES_PER_PRINCIPAL {
                    let exists: i64 = transaction.query_row(
                        "SELECT EXISTS(SELECT 1 FROM iam_principal_roles WHERE realm_id=? AND principal_kind=? AND principal_id=? AND role_id=?)",
                        params![realm_id.to_string(), kind, id, role_id.to_string()], |row| row.get(0),
                    ).map_err(storage)?;
                    if exists != 1 { return Err(AuthError::invalid_input()); }
                }
                transaction.execute(
                    "INSERT OR IGNORE INTO iam_principal_roles(realm_id,principal_kind,principal_id,role_id,created_at) VALUES(?,?,?,?,?)",
                    params![realm_id.to_string(), kind, id, role_id.to_string(), ts(event.created_at)],
                ).map_err(storage)?
            } else {
                if reserved == 1 && is_last_owner(&transaction, &realm_id.to_string(), &id)? {
                    return Err(conflict(LAST_OWNER));
                }
                transaction.execute(
                    "DELETE FROM iam_principal_roles WHERE realm_id=? AND principal_kind=? AND principal_id=? AND role_id=?",
                    params![realm_id.to_string(), kind, id, role_id.to_string()],
                ).map_err(storage)?
            };
            if changed == 1 { insert_event(&transaction, &event)?; }
            transaction.commit().map_err(storage)?;
            Ok(changed == 1)
        }).await
    }

    async fn create_service_account(&self, command: CreateServiceAccount) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let account = &command.service_account;
            ensure_actor(&transaction, account.realm_id(), command.actor_user_id, &command.required_permission)?;
            let exists: i64 = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM iam_service_accounts WHERE realm_id=? AND (id=? OR name=?))",
                params![account.realm_id().to_string(), account.id().to_string(), account.name()], |row| row.get(0),
            ).map_err(storage)?;
            if exists == 1 { return Err(conflict("service account already exists")); }
            transaction.execute(
                "INSERT INTO iam_service_accounts(realm_id,id,name,description,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                params![account.realm_id().to_string(), account.id().to_string(), account.name(), account.description(), i64::from(account.enabled()), ts(account.created_at()), ts(account.updated_at())],
            ).map_err(storage)?;
            insert_event(&transaction, &command.event)?;
            transaction.commit().map_err(storage)
        }).await
    }

    async fn set_service_account_enabled(
        &self,
        realm_id: RealmId,
        actor_user_id: UserId,
        required_permission: PermissionKey,
        service_account_id: ServiceAccountId,
        enabled: bool,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            ensure_actor(&transaction, realm_id, actor_user_id, &required_permission)?;
            let changed = transaction.execute(
                "UPDATE iam_service_accounts SET enabled=?,updated_at=? WHERE realm_id=? AND id=? AND enabled<>?",
                params![i64::from(enabled), ts(now), realm_id.to_string(), service_account_id.to_string(), i64::from(enabled)],
            ).map_err(storage)?;
            let exists: i64 = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM iam_service_accounts WHERE realm_id=? AND id=?)",
                params![realm_id.to_string(), service_account_id.to_string()], |row| row.get(0),
            ).map_err(storage)?;
            if changed == 1 { insert_event(&transaction, &event)?; }
            transaction.commit().map_err(storage)?;
            Ok(exists == 1)
        }).await
    }

    async fn list_service_accounts(
        &self,
        realm_id: RealmId,
    ) -> Result<Vec<ServiceAccount>, AuthError> {
        self.run(move |connection| {
            let mut statement = connection.prepare(
                "SELECT id,name,description,enabled,created_at,updated_at FROM iam_service_accounts WHERE realm_id=? ORDER BY created_at,id",
            ).map_err(storage)?;
            let rows = statement.query_map(params![realm_id.to_string()], |row| stored_service_account(row, realm_id)).map_err(storage)?;
            collect_nested(rows)
        }).await
    }

    async fn create_api_key(&self, command: CreateApiKey) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let realm_id = command.stored.key.realm_id();
            ensure_actor(
                &transaction,
                realm_id,
                command.actor_user_id,
                &command.required_permission,
            )?;
            validate_api_key_scope(&transaction, &command.stored.key)?;
            let exists: i64 = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM iam_api_keys WHERE realm_id=? AND id=?)",
                    params![realm_id.to_string(), command.stored.key.id().to_string()],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if exists == 1 {
                return Err(conflict("API key identifier already exists"));
            }
            insert_api_key(&transaction, &command.stored)?;
            insert_event(&transaction, &command.event)?;
            transaction.commit().map_err(storage)
        })
        .await
    }

    async fn find_api_key(
        &self,
        realm_id: RealmId,
        id: ApiKeyId,
    ) -> Result<Option<ApiKey>, AuthError> {
        self.run(move |connection| {
            Ok(load_api_key(connection, realm_id, id)?.map(|stored| stored.key))
        })
        .await
    }

    async fn list_api_keys(
        &self,
        realm_id: RealmId,
        principal: PrincipalId,
    ) -> Result<Vec<ApiKey>, AuthError> {
        self.run(move |connection| {
            let (kind, principal_id) = principal_parts(principal);
            let mut statement = connection.prepare(
                "SELECT k.id,k.principal_kind,k.principal_id,k.name,k.created_at,k.expires_at,k.grace_expires_at,k.revoked_at,p.key FROM iam_api_keys k JOIN iam_api_key_scopes s ON s.realm_id=k.realm_id AND s.api_key_id=k.id JOIN iam_permissions p ON p.realm_id=s.realm_id AND p.id=s.permission_id WHERE k.realm_id=? AND k.principal_kind=? AND k.principal_id=? ORDER BY k.created_at,k.id,p.key",
            ).map_err(storage)?;
            type ListedApiKeyRow = (String, String, String, String, String, String, Option<String>, Option<String>, String);
            let rows = statement.query_map(params![realm_id.to_string(), kind, principal_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?, row.get(8)?))
            }).map_err(storage)?;
            let mut listed: Vec<ListedApiKeyRow> = Vec::new();
            for row in rows { listed.push(row.map_err(storage)?); }
            drop(statement);
            let mut values = Vec::new();
            let mut index = 0;
            while index < listed.len() {
                let row = &listed[index];
                let id = row.0.clone();
                let mut scopes = Vec::new();
                while index < listed.len() && listed[index].0 == id {
                    scopes.push(PermissionKey::parse(&listed[index].8)?);
                    index += 1;
                }
                values.push(ApiKey::from_parts(
                    realm_id,
                    ApiKeyId::parse(&id)?,
                    parse_principal(&row.1, &row.2)?,
                    row.3.clone(),
                    scopes,
                    parse_ts(&row.4)?,
                    parse_ts(&row.5)?,
                    row.6.as_deref().map(parse_ts).transpose()?,
                    row.7.as_deref().map(parse_ts).transpose()?,
                )?);
            }
            Ok(values)
        }).await
    }

    async fn rotate_api_key(&self, command: RotateApiKey) -> Result<(), AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            let realm_id = command.replacement.key.realm_id();
            ensure_actor(&transaction, realm_id, command.actor_user_id, &command.required_permission)?;
            validate_api_key_scope(&transaction, &command.replacement.key)?;
            let previous = load_api_key(&transaction, realm_id, command.previous_id)?.ok_or_else(AuthError::invalid_credentials)?;
            if previous.key.principal() != command.replacement.key.principal()
                || previous.key.scopes() != command.replacement.key.scopes()
                || previous.key.revoked_at().is_some()
            { return Err(AuthError::invalid_credentials()); }
            let grace = command.previous_grace_expires_at.min(previous.key.expires_at());
            // A second rotation never gives a retired key more time.
            let grace = previous.key.grace_expires_at().map_or(grace, |earlier| grace.min(earlier));
            transaction.execute(
                "UPDATE iam_api_keys SET grace_expires_at=? WHERE realm_id=? AND id=? AND revoked_at IS NULL",
                params![ts(grace), realm_id.to_string(), command.previous_id.to_string()],
            ).map_err(storage)?;
            insert_api_key(&transaction, &command.replacement)?;
            insert_event(&transaction, &command.event)?;
            transaction.commit().map_err(storage)
        }).await
    }

    async fn revoke_api_key(
        &self,
        realm_id: RealmId,
        actor_user_id: UserId,
        required_permission: PermissionKey,
        api_key_id: ApiKeyId,
        now: DateTime<Utc>,
        event: AuthEvent,
    ) -> Result<bool, AuthError> {
        self.run(move |connection| {
            let transaction = immediate(connection)?;
            ensure_actor(&transaction, realm_id, actor_user_id, &required_permission)?;
            let changed = transaction.execute(
                "UPDATE iam_api_keys SET revoked_at=? WHERE realm_id=? AND id=? AND revoked_at IS NULL",
                params![ts(now), realm_id.to_string(), api_key_id.to_string()],
            ).map_err(storage)?;
            let exists: i64 = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM iam_api_keys WHERE realm_id=? AND id=?)",
                params![realm_id.to_string(), api_key_id.to_string()], |row| row.get(0),
            ).map_err(storage)?;
            if changed == 1 { insert_event(&transaction, &event)?; }
            transaction.commit().map_err(storage)?;
            Ok(exists == 1)
        }).await
    }

    async fn authenticate_api_key(
        &self,
        realm_id: RealmId,
        parsed: sdk_auth_crypto::ParsedApiKey,
        now: DateTime<Utc>,
    ) -> Result<Option<ApiKeyAuthentication>, AuthError> {
        self.run(move |connection| {
            let Some(stored) = load_api_key(connection, realm_id, parsed.id)? else {
                return Ok(None);
            };
            if !stored.digest.constant_time_eq(&parsed.digest)
                || stored.key.revoked_at().is_some()
                || stored.key.expires_at() <= now
                || stored
                    .key
                    .grace_expires_at()
                    .is_some_and(|value| value <= now)
                || !principal_active(connection, realm_id, stored.key.principal())?
            {
                return Ok(None);
            }
            Ok(Some(ApiKeyAuthentication {
                permissions: effective_permissions(connection, realm_id, stored.key.principal())?,
                key: stored.key,
            }))
        })
        .await
    }
}

fn effective_permissions(
    connection: &Connection,
    realm_id: RealmId,
    principal: PrincipalId,
) -> Result<Vec<PermissionKey>, AuthError> {
    if !principal_active(connection, realm_id, principal)? {
        return Ok(Vec::new());
    }
    let (kind, principal_id) = principal_parts(principal);
    let mut statement = connection.prepare(
        "SELECT DISTINCT p.key FROM iam_principal_roles pr JOIN iam_roles r ON r.realm_id=pr.realm_id AND r.id=pr.role_id JOIN iam_role_permissions rp ON rp.realm_id=r.realm_id AND rp.role_id=r.id JOIN iam_permissions p ON p.realm_id=rp.realm_id AND p.id=rp.permission_id WHERE pr.realm_id=? AND pr.principal_kind=? AND pr.principal_id=? AND r.enabled=1 AND p.enabled=1 ORDER BY p.key",
    ).map_err(storage)?;
    let rows = statement
        .query_map(params![realm_id.to_string(), kind, principal_id], |row| {
            row.get::<_, String>(0)
        })
        .map_err(storage)?;
    let mut values = Vec::new();
    for row in rows {
        values.push(PermissionKey::parse(row.map_err(storage)?)?);
    }
    Ok(values)
}

/// Permissions of the reserved role that a role carries.
const ROLE_KEYS: &str = "SELECT p.key FROM iam_role_permissions rp JOIN iam_permissions p ON p.realm_id=rp.realm_id AND p.id=rp.permission_id WHERE rp.realm_id=?1 AND rp.role_id=?2 AND EXISTS(SELECT 1 FROM iam_role_permissions o JOIN iam_roles r ON r.realm_id=o.realm_id AND r.id=o.role_id WHERE o.realm_id=rp.realm_id AND o.permission_id=rp.permission_id AND r.reserved=1)";
/// The key of one permission, when the reserved role has it.
const PERMISSION_KEY: &str = "SELECT p.key FROM iam_permissions p WHERE p.realm_id=?1 AND p.id=?2 AND EXISTS(SELECT 1 FROM iam_role_permissions o JOIN iam_roles r ON r.realm_id=o.realm_id AND r.id=o.role_id WHERE o.realm_id=p.realm_id AND o.permission_id=p.id AND r.reserved=1)";
const LAST_OWNER: &str = "the last realm owner cannot be removed";

/// Nobody hands out or takes away a permission of the reserved role that they
/// do not hold: managing roles or assignments alone must not be enough to own
/// the realm. Disabled roles count, because they can be enabled later.
fn ensure_holds(
    transaction: &Connection,
    realm_id: RealmId,
    actor: UserId,
    keys: &str,
    id: &str,
) -> Result<(), AuthError> {
    let mut statement = transaction.prepare(keys).map_err(storage)?;
    let needed = statement
        .query_map(params![realm_id.to_string(), id], |row| {
            row.get::<_, String>(0)
        })
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(storage)?;
    if needed.is_empty() {
        return Ok(());
    }
    let held = effective_permissions(transaction, realm_id, PrincipalId::User(actor))?;
    if needed
        .iter()
        .all(|key| held.iter().any(|permission| permission.as_str() == key))
    {
        Ok(())
    } else {
        Err(permission_denied())
    }
}

/// Whether the user holds the reserved role and no other enabled account does.
fn is_last_owner(connection: &Connection, realm: &str, user: &str) -> Result<bool, AuthError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM iam_principal_roles pr JOIN iam_roles r ON r.realm_id=pr.realm_id AND r.id=pr.role_id WHERE pr.realm_id=?1 AND pr.principal_kind='user' AND pr.principal_id=?2 AND r.reserved=1)
             AND NOT EXISTS(SELECT 1 FROM iam_principal_roles pr JOIN iam_roles r ON r.realm_id=pr.realm_id AND r.id=pr.role_id JOIN users u ON u.realm_id=pr.realm_id AND u.id=pr.principal_id WHERE pr.realm_id=?1 AND pr.principal_kind='user' AND pr.principal_id<>?2 AND r.reserved=1 AND u.disabled_at IS NULL)",
            params![realm, user],
            |row| row.get(0),
        )
        .map_err(storage)
}

fn ensure_actor(
    transaction: &Connection,
    realm_id: RealmId,
    actor: UserId,
    required: &PermissionKey,
) -> Result<(), AuthError> {
    if effective_permissions(transaction, realm_id, PrincipalId::User(actor))?
        .iter()
        .any(|value| value == required)
    {
        Ok(())
    } else {
        Err(permission_denied())
    }
}

fn principal_parts(principal: PrincipalId) -> (&'static str, String) {
    match principal {
        PrincipalId::User(id) => ("user", id.to_string()),
        PrincipalId::ServiceAccount(id) => ("service_account", id.to_string()),
        _ => ("unsupported", String::new()),
    }
}

fn principal_exists(
    connection: &Connection,
    realm_id: RealmId,
    principal: PrincipalId,
) -> Result<bool, AuthError> {
    let (kind, id) = principal_parts(principal);
    let query = match kind {
        "user" => "SELECT EXISTS(SELECT 1 FROM users WHERE realm_id=? AND id=?)",
        "service_account" => {
            "SELECT EXISTS(SELECT 1 FROM iam_service_accounts WHERE realm_id=? AND id=?)"
        }
        _ => return Ok(false),
    };
    connection
        .query_row(query, params![realm_id.to_string(), id], |row| {
            row.get::<_, i64>(0)
        })
        .map(|value| value == 1)
        .map_err(storage)
}

fn principal_active(
    connection: &Connection,
    realm_id: RealmId,
    principal: PrincipalId,
) -> Result<bool, AuthError> {
    let (kind, id) = principal_parts(principal);
    let query = match kind {
        "user" => {
            "SELECT EXISTS(SELECT 1 FROM users WHERE realm_id=? AND id=? AND disabled_at IS NULL)"
        }
        "service_account" => {
            "SELECT EXISTS(SELECT 1 FROM iam_service_accounts WHERE realm_id=? AND id=? AND enabled=1)"
        }
        _ => return Ok(false),
    };
    connection
        .query_row(query, params![realm_id.to_string(), id], |row| {
            row.get::<_, i64>(0)
        })
        .map(|value| value == 1)
        .map_err(storage)
}

fn permission_is_reserved(
    transaction: &Connection,
    realm_id: RealmId,
    permission_id: PermissionId,
) -> Result<bool, AuthError> {
    transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM iam_role_permissions rp JOIN iam_roles r ON r.realm_id=rp.realm_id AND r.id=rp.role_id WHERE rp.realm_id=? AND rp.permission_id=? AND r.reserved=1)",
        params![realm_id.to_string(), permission_id.to_string()],
        |row| row.get::<_, i64>(0),
    ).map(|value| value == 1).map_err(storage)
}

fn insert_permission(
    transaction: &Connection,
    permission: &PermissionDefinition,
) -> Result<(), AuthError> {
    transaction.execute(
        "INSERT INTO iam_permissions(realm_id,id,key,description,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        params![permission.realm_id().to_string(), permission.id().to_string(), permission.key().as_str(), permission.description(), i64::from(permission.enabled()), ts(permission.created_at()), ts(permission.updated_at())],
    ).map(|_| ()).map_err(storage)
}

fn insert_role(transaction: &Connection, role: &Role) -> Result<(), AuthError> {
    transaction.execute(
        "INSERT INTO iam_roles(realm_id,id,key,name,description,reserved,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
        params![role.realm_id().to_string(), role.id().to_string(), role.key().as_str(), role.name(), role.description(), i64::from(role.reserved()), i64::from(role.enabled()), ts(role.created_at()), ts(role.updated_at())],
    ).map(|_| ()).map_err(storage)
}

fn validate_api_key_scope(connection: &Connection, key: &ApiKey) -> Result<(), AuthError> {
    if !principal_active(connection, key.realm_id(), key.principal())? {
        return Err(permission_denied());
    }
    let granted = effective_permissions(connection, key.realm_id(), key.principal())?;
    if key
        .scopes()
        .iter()
        .all(|scope| granted.iter().any(|permission| permission == scope))
    {
        Ok(())
    } else {
        Err(permission_denied())
    }
}

fn insert_api_key(transaction: &Connection, stored: &StoredApiKey) -> Result<(), AuthError> {
    let key = &stored.key;
    let (kind, principal_id) = principal_parts(key.principal());
    transaction.execute(
        "INSERT INTO iam_api_keys(realm_id,id,principal_kind,principal_id,name,digest,created_at,expires_at,grace_expires_at,revoked_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        params![key.realm_id().to_string(), key.id().to_string(), kind, principal_id, key.name(), stored.digest.as_bytes().as_slice(), ts(key.created_at()), ts(key.expires_at()), key.grace_expires_at().map(ts), key.revoked_at().map(ts)],
    ).map_err(storage)?;
    for scope in key.scopes() {
        let permission_id: Option<String> = transaction
            .query_row(
                "SELECT id FROM iam_permissions WHERE realm_id=? AND key=? AND enabled=1",
                params![key.realm_id().to_string(), scope.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?;
        let Some(permission_id) = permission_id else {
            return Err(permission_denied());
        };
        transaction
            .execute(
                "INSERT INTO iam_api_key_scopes(realm_id,api_key_id,permission_id) VALUES(?,?,?)",
                params![
                    key.realm_id().to_string(),
                    key.id().to_string(),
                    permission_id
                ],
            )
            .map_err(storage)?;
    }
    Ok(())
}

fn load_api_key(
    connection: &Connection,
    realm_id: RealmId,
    id: ApiKeyId,
) -> Result<Option<StoredApiKey>, AuthError> {
    type ApiKeyRow = (
        String,
        String,
        String,
        Vec<u8>,
        String,
        String,
        Option<String>,
        Option<String>,
    );
    let row: Option<ApiKeyRow> = connection.query_row(
        "SELECT principal_kind,principal_id,name,digest,created_at,expires_at,grace_expires_at,revoked_at FROM iam_api_keys WHERE realm_id=? AND id=?",
        params![realm_id.to_string(), id.to_string()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?)),
    ).optional().map_err(storage)?;
    let Some((
        kind,
        principal_id,
        name,
        digest,
        created_at,
        expires_at,
        grace_expires_at,
        revoked_at,
    )) = row
    else {
        return Ok(None);
    };
    let principal = parse_principal(&kind, &principal_id)?;
    let mut statement = connection.prepare(
        "SELECT p.key FROM iam_api_key_scopes s JOIN iam_permissions p ON p.realm_id=s.realm_id AND p.id=s.permission_id WHERE s.realm_id=? AND s.api_key_id=? ORDER BY p.key",
    ).map_err(storage)?;
    let rows = statement
        .query_map(params![realm_id.to_string(), id.to_string()], |row| {
            row.get::<_, String>(0)
        })
        .map_err(storage)?;
    let mut scopes = Vec::new();
    for row in rows {
        scopes.push(PermissionKey::parse(row.map_err(storage)?)?);
    }
    Ok(Some(StoredApiKey {
        key: ApiKey::from_parts(
            realm_id,
            id,
            principal,
            name,
            scopes,
            parse_ts(&created_at)?,
            parse_ts(&expires_at)?,
            grace_expires_at.as_deref().map(parse_ts).transpose()?,
            revoked_at.as_deref().map(parse_ts).transpose()?,
        )?,
        digest: TokenDigest::from_slice(&digest)?,
    }))
}

fn parse_principal(kind: &str, id: &str) -> Result<PrincipalId, AuthError> {
    match kind {
        "user" => Ok(PrincipalId::User(UserId::parse(id)?)),
        "service_account" => Ok(PrincipalId::ServiceAccount(ServiceAccountId::parse(id)?)),
        _ => Err(AuthError::storage_unavailable()),
    }
}

fn stored_permission(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
) -> rusqlite::Result<Result<PermissionDefinition, AuthError>> {
    let id: String = row.get(0)?;
    let key: String = row.get(1)?;
    let description: String = row.get(2)?;
    let enabled: i64 = row.get(3)?;
    let created_at: String = row.get(4)?;
    let updated_at: String = row.get(5)?;
    Ok((|| {
        PermissionDefinition::from_parts(
            realm_id,
            PermissionId::parse(&id)?,
            PermissionKey::parse(key)?,
            description,
            parse_bool(enabled)?,
            parse_ts(&created_at)?,
            parse_ts(&updated_at)?,
        )
    })())
}

fn stored_role(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
) -> rusqlite::Result<Result<Role, AuthError>> {
    let id: String = row.get(0)?;
    let key: String = row.get(1)?;
    let name: String = row.get(2)?;
    let description: String = row.get(3)?;
    let reserved: i64 = row.get(4)?;
    let enabled: i64 = row.get(5)?;
    let created_at: String = row.get(6)?;
    let updated_at: String = row.get(7)?;
    Ok((|| {
        Role::from_parts(
            realm_id,
            RoleId::parse(&id)?,
            RoleKey::parse(key)?,
            name,
            description,
            parse_bool(reserved)?,
            parse_bool(enabled)?,
            parse_ts(&created_at)?,
            parse_ts(&updated_at)?,
        )
    })())
}

fn stored_service_account(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
) -> rusqlite::Result<Result<ServiceAccount, AuthError>> {
    let id: String = row.get(0)?;
    let name: String = row.get(1)?;
    let description: String = row.get(2)?;
    let enabled: i64 = row.get(3)?;
    let created_at: String = row.get(4)?;
    let updated_at: String = row.get(5)?;
    Ok((|| {
        ServiceAccount::from_parts(
            realm_id,
            ServiceAccountId::parse(&id)?,
            name,
            description,
            parse_bool(enabled)?,
            parse_ts(&created_at)?,
            parse_ts(&updated_at)?,
        )
    })())
}

fn collect_nested<T, I>(rows: I) -> Result<Vec<T>, AuthError>
where
    I: Iterator<Item = rusqlite::Result<Result<T, AuthError>>>,
{
    let mut values = Vec::new();
    for row in rows {
        values.push(row.map_err(storage)??);
    }
    Ok(values)
}

fn conflict(message: &'static str) -> AuthError {
    AuthError::new(ErrorCode::Conflict, message, false)
}

fn permission_denied() -> AuthError {
    AuthError::new(ErrorCode::PermissionDenied, "permission denied", false)
}

fn set_durability(connection: &Connection, durability: SqliteDurability) -> Result<(), AuthError> {
    let level = match durability {
        SqliteDurability::Full => "FULL",
        SqliteDurability::Normal => "NORMAL",
    };
    connection
        .pragma_update(None, "synchronous", level)
        .map_err(storage)
}

fn configure(connection: &Connection) -> Result<(), AuthError> {
    connection
        .pragma_update(None, "journal_mode", "WAL")
        .map_err(storage)?;
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(storage)?;
    connection
        .busy_timeout(std::time::Duration::from_secs(5))
        .map_err(storage)
}

fn migrate_connection(connection: &mut Connection) -> Result<MigrationReport, AuthError> {
    let from = schema_version(connection)?;
    if from > LATEST_SCHEMA_VERSION {
        return Err(AuthError::schema_incompatible());
    }
    let mut applied = Vec::new();
    if from < 1 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_1).map_err(storage)?;
        ensure_session_column(
            &transaction,
            "authentication_method",
            "TEXT NOT NULL DEFAULT 'password'",
        )?;
        ensure_session_column(&transaction, "second_factor_verified_at", "TEXT")?;
        transaction
            .pragma_update(None, "user_version", 1_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(1);
    }
    if from < 2 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_2).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 2_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(2);
    }
    if from < 3 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_3).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 3_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(3);
    }
    if from < 4 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_4).map_err(storage)?;
        ensure_table_column(
            &transaction,
            "mfa_totp_factors",
            "format_version",
            "INTEGER NOT NULL DEFAULT 1",
        )?;
        ensure_table_column(
            &transaction,
            "mfa_totp_factors",
            "algorithm",
            "TEXT NOT NULL DEFAULT 'xchacha20_poly1305'",
        )?;
        ensure_table_column(
            &transaction,
            "mfa_enrollments",
            "format_version",
            "INTEGER NOT NULL DEFAULT 1",
        )?;
        ensure_table_column(
            &transaction,
            "mfa_enrollments",
            "algorithm",
            "TEXT NOT NULL DEFAULT 'xchacha20_poly1305'",
        )?;
        transaction
            .pragma_update(None, "user_version", 4_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(4);
    }
    if from < 5 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_5).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 5_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(5);
    }
    if from < 6 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_6).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 6_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(6);
    }
    if from < 7 {
        migrate_seven(connection)?;
        applied.push(7);
    }
    if from < 8 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_8).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 8_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(8);
    }
    if from < 9 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_9).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 9_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(9);
    }
    if from < 10 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_10).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 10_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(10);
    }
    if from < 11 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_11).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 11_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(11);
    }
    if from < 12 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_12).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 12_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(12);
    }
    if from < 13 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_13).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 13_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(13);
    }
    if from < 14 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_14).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 14_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(14);
    }
    if from < 15 {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_15).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 15_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        applied.push(15);
    }
    Ok(MigrationReport {
        from,
        to: LATEST_SCHEMA_VERSION,
        applied,
    })
}

fn migrate_seven(connection: &mut Connection) -> Result<(), AuthError> {
    connection
        .pragma_update(None, "foreign_keys", "OFF")
        .map_err(storage)?;
    connection
        .pragma_update(None, "legacy_alter_table", "ON")
        .map_err(storage)?;
    let migration_result = (|| {
        let transaction = begin_immediate(connection)?;
        transaction.execute_batch(MIGRATION_7).map_err(storage)?;
        transaction
            .pragma_update(None, "user_version", 7_u32)
            .map_err(storage)?;
        transaction.commit().map_err(storage)
    })();
    let restore_result = connection
        .pragma_update(None, "legacy_alter_table", "OFF")
        .and_then(|()| connection.pragma_update(None, "foreign_keys", "ON"))
        .map_err(storage);
    migration_result?;
    restore_result?;
    let has_broken_reference = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
            [],
            |row| row.get::<_, bool>(0),
        )
        .map_err(storage)?;
    if has_broken_reference {
        return Err(AuthError::schema_incompatible());
    }
    Ok(())
}

fn ensure_session_column(
    connection: &Connection,
    column: &str,
    declaration: &str,
) -> Result<(), AuthError> {
    ensure_table_column(connection, "sessions", column, declaration)
}

fn ensure_table_column(
    connection: &Connection,
    table: &str,
    column: &str,
    declaration: &str,
) -> Result<(), AuthError> {
    let mut statement = connection
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(storage)?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(storage)?;
    for row in rows {
        if row.map_err(storage)? == column {
            return Ok(());
        }
    }
    let sql = format!("ALTER TABLE {table} ADD COLUMN {column} {declaration}");
    connection.execute(&sql, []).map_err(storage)?;
    Ok(())
}

fn require_current_schema(connection: &Connection) -> Result<(), AuthError> {
    let observed = schema_version(connection)?;
    if observed == LATEST_SCHEMA_VERSION {
        return Ok(());
    }
    if observed > LATEST_SCHEMA_VERSION {
        let compatibility = connection
            .query_row(
                "SELECT schema_version,min_reader_version,min_writer_version FROM sdk_schema_compatibility WHERE singleton=1",
                [],
                |row| Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?, row.get::<_, u32>(2)?)),
            )
            .optional()
            .map_err(storage)?;
        if compatibility.is_some_and(|(declared, min_reader, min_writer)| {
            declared == observed
                && min_reader <= LATEST_SCHEMA_VERSION
                && min_writer <= LATEST_SCHEMA_VERSION
        }) {
            return Ok(());
        }
    }
    Err(AuthError::schema_incompatible())
}

fn schema_version(connection: &Connection) -> Result<u32, AuthError> {
    connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(storage)
}

/// Whether the session that asked still stands.
fn session_is_live(
    tx: &Connection,
    realm_id: RealmId,
    user_id: UserId,
    session_id: SessionId,
    now: DateTime<Utc>,
) -> Result<bool, AuthError> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE realm_id=? AND user_id=? AND id=? AND revoked_at IS NULL AND expires_at>?)",
        params![realm_id.to_string(), user_id.to_string(), session_id.to_string(), ts(now)],
        |row| row.get(0),
    )
    .map_err(storage)
}

/// Closes the email change still waiting for its confirmation. Undo links stay.
fn close_email_change(
    tx: &Connection,
    realm: &str,
    user: &str,
    now: DateTime<Utc>,
) -> Result<(), AuthError> {
    tx.execute(
        "UPDATE email_change_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND kind='confirm' AND consumed_at IS NULL",
        params![ts(now), realm, user],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Ends what an account opened before anyone proved its address: the mailbox
/// owner is signing in, and the rest may belong to whoever registered it.
/// Password-reset links stay, because they go to the same mailbox.
fn end_unproven_access(
    tx: &Connection,
    realm: &str,
    user: &str,
    now: DateTime<Utc>,
) -> Result<(), AuthError> {
    for statement in [
        "UPDATE users SET password_hash=NULL,password_revision=password_revision+1,updated_at=?1 WHERE realm_id=?2 AND id=?3",
        "UPDATE sessions SET revoked_at=?1 WHERE realm_id=?2 AND user_id=?3 AND revoked_at IS NULL",
        "UPDATE trusted_devices SET revoked_at=?1 WHERE realm_id=?2 AND user_id=?3 AND revoked_at IS NULL",
        "UPDATE passkey_credentials SET revoked_at=?1 WHERE realm_id=?2 AND user_id=?3 AND revoked_at IS NULL",
        "UPDATE mfa_login_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
        "UPDATE passkey_ceremonies SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
        "UPDATE federated_link_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
    ] {
        tx.execute(statement, params![ts(now), realm, user])
            .map_err(storage)?;
    }
    // The core refuses an account with TOTP, but one may be confirmed since.
    for statement in [
        "DELETE FROM mfa_enrollments WHERE realm_id=?1 AND user_id=?2",
        "DELETE FROM mfa_totp_factors WHERE realm_id=?1 AND user_id=?2",
        "DELETE FROM mfa_recovery_codes WHERE realm_id=?1 AND user_id=?2",
    ] {
        tx.execute(statement, params![realm, user])
            .map_err(storage)?;
    }
    close_email_change(tx, realm, user, now)
}

/// Revokes sessions and trusted devices and closes every pending challenge of
/// an account, in the caller's transaction.
fn end_account_access(
    tx: &Connection,
    realm: &str,
    user: &str,
    now: DateTime<Utc>,
) -> Result<(), AuthError> {
    for statement in [
        "UPDATE sessions SET revoked_at=?1 WHERE realm_id=?2 AND user_id=?3 AND revoked_at IS NULL",
        "UPDATE trusted_devices SET revoked_at=?1 WHERE realm_id=?2 AND user_id=?3 AND revoked_at IS NULL",
        "UPDATE challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
        "UPDATE mfa_login_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
        "UPDATE passkey_ceremonies SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
        "UPDATE federated_link_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
        "UPDATE email_otp_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
        "UPDATE email_change_challenges SET consumed_at=?1 WHERE realm_id=?2 AND user_id=?3 AND consumed_at IS NULL",
    ] {
        tx.execute(statement, params![ts(now), realm, user])
            .map_err(storage)?;
    }
    tx.execute(
        "DELETE FROM mfa_enrollments WHERE realm_id=?1 AND user_id=?2",
        params![realm, user],
    )
    .map_err(storage)?;
    Ok(())
}

/// One write's scope inside the writer's batch transaction: committing it
/// keeps the write, dropping it undoes only this write. See [`Writer`].
fn immediate(connection: &mut Connection) -> Result<Savepoint<'_>, AuthError> {
    connection.savepoint().map_err(storage)
}

/// A real `BEGIN IMMEDIATE` transaction, for migrations, which run on their
/// own connection before any writer exists.
fn begin_immediate(connection: &mut Connection) -> Result<Transaction<'_>, AuthError> {
    connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)
}

fn read_password_revision(
    transaction: &Connection,
    realm: RealmId,
    user: UserId,
) -> Result<Option<u64>, AuthError> {
    transaction
        .query_row(
            "SELECT password_revision FROM users WHERE realm_id=? AND id=?",
            params![realm.to_string(), user.to_string()],
            |row| row.get::<_, u64>(0),
        )
        .optional()
        .map_err(storage)
}

fn replace_login_challenge(
    transaction: &Connection,
    challenge: &StoredMfaLoginChallenge,
) -> Result<(), AuthError> {
    transaction.execute("DELETE FROM mfa_login_challenges WHERE realm_id=? AND user_id=? AND consumed_at IS NULL AND flow_id IS NULL",
        params![challenge.realm_id.to_string(), challenge.user_id.to_string()]).map_err(storage)?;
    insert_mfa_challenge(transaction, challenge)
}

fn rotate_trusted_login(
    transaction: &Connection,
    command: RotateTrustedLogin,
) -> Result<TrustedLoginOutcome, AuthError> {
    let RotateTrustedLogin {
        realm_id,
        user_id,
        presented,
        replacement,
        session,
        now,
        mut replay_event,
    } = command;
    let nested = transaction.query_row(
        "SELECT d.id,d.user_id,d.device_name,d.network_hash,d.user_agent,d.created_at,d.last_used_at,d.expires_at,d.revoked_at,t.expires_at,t.consumed_at FROM trusted_device_tokens t JOIN trusted_devices d ON d.realm_id=t.realm_id AND d.id=t.device_id WHERE t.realm_id=? AND t.digest=? AND d.user_id=?",
        params![realm_id.to_string(), presented.as_bytes().as_slice(), user_id.to_string()],
        |row| stored_trusted_token(row, realm_id),
    ).optional().map_err(storage)?;
    let Some(stored) = nested.transpose()? else {
        return Ok(TrustedLoginOutcome::Invalid);
    };
    let mut device = stored.device;
    if stored.consumed_at.is_some() {
        transaction.execute("UPDATE trusted_devices SET revoked_at=COALESCE(revoked_at,?) WHERE realm_id=? AND id=?",
            params![ts(now), realm_id.to_string(), device.id.to_string()]).map_err(storage)?;
        replay_event.user_id = user_id;
        insert_event(transaction, &replay_event)?;
        return Ok(TrustedLoginOutcome::Reused);
    }
    if device.revoked_at.is_some() || device.expires_at <= now || stored.token_expires_at <= now {
        return Ok(TrustedLoginOutcome::Invalid);
    }
    let changed = transaction.execute("UPDATE trusted_device_tokens SET consumed_at=? WHERE realm_id=? AND digest=? AND consumed_at IS NULL",
        params![ts(now), realm_id.to_string(), presented.as_bytes().as_slice()]).map_err(storage)?;
    if changed != 1 {
        return Ok(TrustedLoginOutcome::Reused);
    }
    transaction.execute("INSERT INTO trusted_device_tokens(realm_id,digest,device_id,expires_at,consumed_at) VALUES(?,?,?,?,NULL)",
        params![realm_id.to_string(), replacement.as_bytes().as_slice(), device.id.to_string(), ts(device.expires_at)]).map_err(storage)?;
    transaction
        .execute(
            "UPDATE trusted_devices SET last_used_at=? WHERE realm_id=? AND id=?",
            params![ts(now), realm_id.to_string(), device.id.to_string()],
        )
        .map_err(storage)?;
    device.last_used_at = now;
    let created_session = session.session.clone();
    insert_session(transaction, &session)?;
    Ok(TrustedLoginOutcome::Authenticated {
        session: Box::new(created_session),
        trusted_device: Box::new(device),
    })
}

fn insert_session(transaction: &Connection, command: &CreateSession) -> Result<(), AuthError> {
    let disabled: bool = transaction
        .query_row(
            "SELECT disabled_at IS NOT NULL FROM users WHERE realm_id=? AND id=?",
            params![
                command.session.realm_id.to_string(),
                command.session.user_id.to_string()
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage)?
        .unwrap_or(false);
    if disabled {
        return Err(AuthError::account_disabled());
    }
    // Read before the new row exists: any earlier session, and one from this device.
    let new_device = match &command.new_device {
        Some(event) => {
            let (any, seen): (bool, bool) = transaction
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sessions WHERE realm_id=?1 AND user_id=?2),EXISTS(SELECT 1 FROM sessions WHERE realm_id=?1 AND user_id=?2 AND user_agent IS ?3 AND network_hash IS ?4)",
                    params![
                        command.session.realm_id.to_string(),
                        command.session.user_id.to_string(),
                        command.session.device.user_agent.as_deref(),
                        command.session.device.network_hash.as_deref()
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(storage)?;
            (any && !seen).then_some(event)
        }
        None => None,
    };
    transaction.execute(
        "INSERT INTO sessions(realm_id,id,user_id,family_id,device_name,network_hash,user_agent,authentication_method,second_factor_verified_at,created_at,last_seen_at,expires_at,revoked_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL)",
        params![command.session.realm_id.to_string(),command.session.id.to_string(),command.session.user_id.to_string(),command.family_id.to_string(),command.session.device.name.as_deref(),command.session.device.network_hash.as_deref(),command.session.device.user_agent.as_deref(),authentication_method_name(command.session.authentication_method)?,command.session.second_factor_verified_at.map(ts),ts(command.session.created_at),ts(command.session.last_seen_at),ts(command.session.expires_at)],
    ).map_err(storage)?;
    insert_access(
        transaction,
        command.session.realm_id,
        command.session.id,
        &command.access,
    )?;
    transaction.execute(
        "INSERT INTO refresh_tokens(realm_id,digest,session_id,family_id,expires_at,consumed_at) VALUES(?,?,?,?,?,NULL)",
        params![command.session.realm_id.to_string(),command.refresh_digest.as_bytes().as_slice(),command.session.id.to_string(),command.family_id.to_string(),ts(command.session.expires_at)],
    ).map_err(storage)?;
    insert_audit(transaction, &command.audit)?;
    if let Some(event) = new_device {
        insert_event(transaction, event)?;
    }
    Ok(())
}

fn insert_factor(transaction: &Connection, factor: &StoredTotpFactor) -> Result<(), AuthError> {
    transaction.execute(
        "INSERT INTO mfa_totp_factors(realm_id,user_id,id,format_version,algorithm,key_id,nonce,ciphertext,last_accepted_counter,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        params![factor.realm_id.to_string(),factor.user_id.to_string(),factor.id.to_string(),factor.sealed_seed.format_version(),factor.sealed_seed.algorithm().as_str(),factor.sealed_seed.key_id(),factor.sealed_seed.nonce().as_slice(),factor.sealed_seed.ciphertext(),factor.last_accepted_counter.map(counter_to_sql).transpose()?,ts(factor.created_at),ts(factor.updated_at)],
    ).map_err(storage)?;
    Ok(())
}

fn insert_enrollment(
    transaction: &Connection,
    enrollment: &PendingTotpEnrollment,
) -> Result<(), AuthError> {
    transaction.execute(
        "INSERT INTO mfa_enrollments(realm_id,user_id,id,format_version,algorithm,key_id,nonce,ciphertext,replacing,attempts,max_attempts,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![enrollment.realm_id.to_string(),enrollment.user_id.to_string(),enrollment.id.to_string(),enrollment.sealed_seed.format_version(),enrollment.sealed_seed.algorithm().as_str(),enrollment.sealed_seed.key_id(),enrollment.sealed_seed.nonce().as_slice(),enrollment.sealed_seed.ciphertext(),i64::from(enrollment.replacing),enrollment.attempts,enrollment.max_attempts,ts(enrollment.expires_at),ts(enrollment.created_at)],
    ).map_err(storage)?;
    Ok(())
}

fn insert_mfa_challenge(
    transaction: &Connection,
    challenge: &StoredMfaLoginChallenge,
) -> Result<(), AuthError> {
    transaction.execute(
        "INSERT INTO mfa_login_challenges(realm_id,digest,user_id,device_name,network_hash,user_agent,remember_me,attempts,max_attempts,expires_at,created_at,consumed_at,password_revision,flow_id,flow_revision) VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL,(SELECT password_revision FROM users WHERE realm_id=? AND id=?),?,?)",
        params![challenge.realm_id.to_string(),challenge.digest.as_bytes().as_slice(),challenge.user_id.to_string(),challenge.device.name.as_deref(),challenge.device.network_hash.as_deref(),challenge.device.user_agent.as_deref(),i64::from(challenge.remember_me),challenge.attempts,challenge.max_attempts,ts(challenge.expires_at),ts(challenge.created_at),challenge.realm_id.to_string(),challenge.user_id.to_string(),challenge.flow_binding.map(|binding| binding.flow_id.to_string()),challenge.flow_binding.map(|binding| i64::try_from(binding.expected_revision).map_err(|_| AuthError::invalid_input())).transpose()?],
    ).map_err(storage)?;
    Ok(())
}

fn insert_recovery_code(
    transaction: &Connection,
    realm_id: RealmId,
    user_id: UserId,
    digest: TokenDigest,
    created_at: DateTime<Utc>,
) -> Result<(), AuthError> {
    transaction.execute(
        "INSERT INTO mfa_recovery_codes(realm_id,user_id,digest,consumed_at,created_at) VALUES(?,?,?,NULL,?)",
        params![realm_id.to_string(),user_id.to_string(),digest.as_bytes().as_slice(),ts(created_at)],
    ).map_err(storage)?;
    Ok(())
}

fn insert_trusted_device(
    transaction: &Connection,
    trusted: &CreateTrustedDevice,
) -> Result<(), AuthError> {
    let device = &trusted.device;
    transaction.execute(
        "INSERT INTO trusted_devices(realm_id,id,user_id,device_name,network_hash,user_agent,created_at,last_used_at,expires_at,revoked_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        params![device.realm_id.to_string(),device.id.to_string(),device.user_id.to_string(),device.device.name.as_deref(),device.device.network_hash.as_deref(),device.device.user_agent.as_deref(),ts(device.created_at),ts(device.last_used_at),ts(device.expires_at),device.revoked_at.map(ts)],
    ).map_err(storage)?;
    transaction.execute(
        "INSERT INTO trusted_device_tokens(realm_id,digest,device_id,expires_at,consumed_at) VALUES(?,?,?,?,NULL)",
        params![device.realm_id.to_string(),trusted.token_digest.as_bytes().as_slice(),device.id.to_string(),ts(device.expires_at)],
    ).map_err(storage)?;
    Ok(())
}

fn insert_events(transaction: &Connection, events: &[AuthEvent]) -> Result<(), AuthError> {
    for event in events {
        insert_event(transaction, event)?;
    }
    Ok(())
}

fn revoke_trusted_devices(
    transaction: &Connection,
    realm_id: RealmId,
    user_id: UserId,
    now: DateTime<Utc>,
) -> Result<(), AuthError> {
    transaction.execute(
        "UPDATE trusted_devices SET revoked_at=? WHERE realm_id=? AND user_id=? AND revoked_at IS NULL",
        params![ts(now),realm_id.to_string(),user_id.to_string()],
    ).map_err(storage)?;
    Ok(())
}

fn counter_to_sql(counter: u64) -> Result<i64, AuthError> {
    i64::try_from(counter).map_err(|_| AuthError::storage_unavailable())
}

fn insert_access(
    transaction: &Connection,
    realm_id: RealmId,
    session_id: SessionId,
    access: &AccessTokenRecord,
) -> Result<(), AuthError> {
    transaction
        .execute(
            "INSERT INTO access_tokens(realm_id,digest,session_id,expires_at) VALUES(?,?,?,?)",
            params![
                realm_id.to_string(),
                access.digest.as_bytes().as_slice(),
                session_id.to_string(),
                ts(access.expires_at)
            ],
        )
        .map(|_| ())
        .map_err(storage)
}

fn insert_challenge(
    transaction: &Connection,
    realm_id: RealmId,
    challenge: &OneTimeChallenge,
) -> Result<(), AuthError> {
    transaction.execute(
        "INSERT INTO challenges(realm_id,digest,kind,user_id,expires_at,consumed_at) VALUES(?,?,?,?,?,NULL)",
        params![realm_id.to_string(),challenge.digest.as_bytes().as_slice(),challenge_name(challenge.kind),challenge.user_id.to_string(),ts(challenge.expires_at)],
    ).map(|_|()).map_err(storage)
}

fn consume_management_proof(
    transaction: &Connection,
    realm_id: RealmId,
    user_id: UserId,
    proof: VerifiedManagementProof,
) -> Result<(), AuthError> {
    let invalid = || {
        AuthError::new(
            ErrorCode::SecondFactorInvalid,
            "second-factor verification failed",
            false,
        )
    };
    let changed = match proof {
        VerifiedManagementProof::Totp { factor_id, counter } => transaction
            .execute(
                "UPDATE mfa_totp_factors SET last_accepted_counter=? WHERE realm_id=? AND user_id=? AND id=? AND (last_accepted_counter IS NULL OR last_accepted_counter<?)",
                params![counter_to_sql(counter)?, realm_id.to_string(), user_id.to_string(), factor_id.to_string(), counter_to_sql(counter)?],
            )
            .map_err(storage)?,
        VerifiedManagementProof::RecoveryCode { digest, used_event } => {
            let changed = transaction
                .execute(
                    "UPDATE mfa_recovery_codes SET consumed_at=? WHERE realm_id=? AND user_id=? AND digest=? AND consumed_at IS NULL",
                    params![ts(used_event.created_at), realm_id.to_string(), user_id.to_string(), digest.as_bytes().as_slice()],
                )
                .map_err(storage)?;
            if changed == 1 {
                insert_event(transaction, &used_event)?;
            }
            changed
        }
    };
    if changed != 1 {
        return Err(invalid());
    }
    Ok(())
}

fn insert_event(transaction: &Connection, event: &AuthEvent) -> Result<(), AuthError> {
    let audit = AuditRecord::from_outbox_event(event);
    insert_audit_row(transaction, &audit)?;
    insert_outbox_row(transaction, event)
}

/// Writes the audit row and, for a published record, its outbox event.
fn insert_audit(transaction: &Connection, audit: &AuditRecord) -> Result<(), AuthError> {
    insert_audit_row(transaction, audit)?;
    match audit.published_event() {
        Some(event) => insert_outbox_row(transaction, &event),
        None => Ok(()),
    }
}

fn insert_outbox_row(transaction: &Connection, event: &AuthEvent) -> Result<(), AuthError> {
    transaction.execute(
        "INSERT INTO outbox(id,realm_id,user_id,kind,payload,created_at,delivered_at) VALUES(?,?,?,?,?,?,NULL)",
        params![event.id.to_string(),event.realm_id.to_string(),event.user_id.to_string(),event_name(event.kind)?,event.payload,ts(event.created_at)],
    ).map(|_|()).map_err(storage)
}

fn insert_audit_row(transaction: &Connection, audit: &AuditRecord) -> Result<(), AuthError> {
    let (actor_kind, actor_user_id) = match audit.actor {
        AuditActor::User(user_id) => ("user", Some(user_id.to_string())),
        AuditActor::System => ("system", None),
        _ => return Err(AuthError::storage_unavailable()),
    };
    transaction.execute(
        "INSERT INTO audit_log(id,realm_id,actor_kind,actor_user_id,subject_user_id,kind,outcome,metadata_json,occurred_at,outbox_event_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
        params![
            audit.id.to_string(),
            audit.realm_id.to_string(),
            actor_kind,
            actor_user_id,
            audit.subject_user_id.map(|value| value.to_string()),
            event_name(audit.kind)?,
            audit_outcome_name(audit.outcome)?,
            audit.metadata_json,
            ts(audit.occurred_at),
            audit.outbox_event_id.map(|value| value.to_string()),
        ],
    ).map(|_|()).map_err(storage)
}

fn challenge_outcome(
    transaction: &Connection,
    realm_id: RealmId,
    digest: TokenDigest,
    kind: ChallengeKind,
    now: DateTime<Utc>,
) -> Result<OneTimeOutcome, AuthError> {
    let row = transaction.query_row(
        "SELECT user_id,expires_at,consumed_at FROM challenges WHERE realm_id=? AND digest=? AND kind=?",
        params![realm_id.to_string(),digest.as_bytes().as_slice(),challenge_name(kind)],
        |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,Option<String>>(2)?)),
    ).optional().map_err(storage)?;
    let Some((user_id, expires_at, consumed_at)) = row else {
        return Ok(OneTimeOutcome::Invalid);
    };
    if consumed_at.is_some() {
        return Ok(OneTimeOutcome::Reused);
    }
    if parse_ts(&expires_at)? <= now {
        return Ok(OneTimeOutcome::Expired);
    }
    Ok(OneTimeOutcome::Consumed(UserId::parse(&user_id)?))
}

fn update_attempt(
    transaction: &Connection,
    realm_id: RealmId,
    subject: &str,
    scope: &str,
    now: DateTime<Utc>,
    policy: LoginAttemptPolicy,
) -> Result<AttemptDecision, AuthError> {
    let existing = transaction.query_row(
        "SELECT attempts_json,blocked_until FROM login_attempts WHERE realm_id=? AND subject=? AND scope=?",
        params![realm_id.to_string(),subject,scope],
        |row| Ok((row.get::<_,String>(0)?,row.get::<_,Option<String>>(1)?)),
    ).optional().map_err(storage)?;
    let (mut attempts, mut blocked_until) = if let Some((attempts_json, blocked)) = existing {
        let attempts = serde_json::from_str::<Vec<DateTime<Utc>>>(&attempts_json)
            .map_err(|_| AuthError::storage_unavailable())?;
        (attempts, blocked.as_deref().map(parse_ts).transpose()?)
    } else {
        (Vec::new(), None)
    };
    if let Some(until) = blocked_until {
        if until > now {
            return Ok(AttemptDecision::BlockedUntil(until));
        }
        // A progressive key keeps counting across cooldowns.
        if !policy.progressive {
            attempts.clear();
        }
        blocked_until = None;
    }
    let cutoff = now - policy.window;
    attempts.retain(|timestamp| *timestamp >= cutoff);
    attempts.push(now);
    let limit = policy.max_failures as usize;
    let decision = if attempts.len() > limit {
        let until = now + policy.cooldown(attempts.len() - limit);
        blocked_until = Some(until);
        // A progressive key lets this attempt through and makes the next one
        // wait; a fixed lockout refuses the attempt that crosses the limit.
        if policy.progressive {
            AttemptDecision::Allowed
        } else {
            AttemptDecision::BlockedUntil(until)
        }
    } else {
        AttemptDecision::Allowed
    };
    let attempts_json =
        serde_json::to_string(&attempts).map_err(|_| AuthError::storage_unavailable())?;
    transaction.execute(
        "INSERT INTO login_attempts(realm_id,subject,scope,attempts_json,blocked_until) VALUES(?,?,?,?,?) ON CONFLICT(realm_id,subject,scope) DO UPDATE SET attempts_json=excluded.attempts_json,blocked_until=excluded.blocked_until",
        params![realm_id.to_string(),subject,scope,attempts_json,blocked_until.map(ts)],
    ).map_err(storage)?;
    Ok(decision)
}

fn release_network(
    transaction: &Connection,
    realm_id: RealmId,
    network_hash: &str,
    attempted_at: DateTime<Utc>,
    policy: LoginAttemptPolicy,
) -> Result<(), AuthError> {
    release_attempt(
        transaction,
        realm_id,
        network_hash,
        "network",
        attempted_at,
        policy,
    )
}

/// Returns the active block on one key without recording anything.
fn active_block(
    transaction: &Connection,
    realm_id: RealmId,
    subject: &str,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, AuthError> {
    let blocked = transaction
        .query_row(
            "SELECT blocked_until FROM login_attempts WHERE realm_id=? AND subject=? AND scope='account'",
            params![realm_id.to_string(), subject],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .map_err(storage)?
        .flatten();
    Ok(blocked
        .as_deref()
        .map(parse_ts)
        .transpose()?
        .filter(|until| *until > now))
}

/// Drops the observation made at `attempted_at` unless the key is blocked.
fn release_attempt(
    transaction: &Connection,
    realm_id: RealmId,
    subject: &str,
    scope: &str,
    attempted_at: DateTime<Utc>,
    policy: LoginAttemptPolicy,
) -> Result<(), AuthError> {
    let existing = transaction
        .query_row(
            "SELECT attempts_json,blocked_until FROM login_attempts WHERE realm_id=? AND subject=? AND scope=?",
            params![realm_id.to_string(), subject, scope],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        )
        .optional()
        .map_err(storage)?;
    let Some((attempts_json, blocked)) = existing else {
        return Ok(());
    };
    let blocked_until = blocked.as_deref().map(parse_ts).transpose()?;
    if blocked_until.is_some_and(|until| until > attempted_at) {
        return Ok(());
    }
    let mut attempts = serde_json::from_str::<Vec<DateTime<Utc>>>(&attempts_json)
        .map_err(|_| AuthError::storage_unavailable())?;
    let cutoff = attempted_at - policy.window;
    attempts.retain(|timestamp| *timestamp >= cutoff);
    if let Some(position) = attempts
        .iter()
        .rposition(|timestamp| timestamp.timestamp_micros() == attempted_at.timestamp_micros())
    {
        attempts.remove(position);
    }
    if attempts.is_empty() {
        transaction
            .execute(
                "DELETE FROM login_attempts WHERE realm_id=? AND subject=? AND scope=?",
                params![realm_id.to_string(), subject, scope],
            )
            .map_err(storage)?;
        return Ok(());
    }
    let attempts_json =
        serde_json::to_string(&attempts).map_err(|_| AuthError::storage_unavailable())?;
    transaction
        .execute(
            "UPDATE login_attempts SET attempts_json=?,blocked_until=NULL WHERE realm_id=? AND subject=? AND scope=?",
            params![attempts_json, realm_id.to_string(), subject, scope],
        )
        .map(|_| ())
        .map_err(storage)
}

fn later_block(first: AttemptDecision, second: AttemptDecision) -> AttemptDecision {
    match (first, second) {
        (AttemptDecision::BlockedUntil(left), AttemptDecision::BlockedUntil(right)) => {
            AttemptDecision::BlockedUntil(left.max(right))
        }
        (AttemptDecision::BlockedUntil(until), AttemptDecision::Allowed)
        | (AttemptDecision::Allowed, AttemptDecision::BlockedUntil(until)) => {
            AttemptDecision::BlockedUntil(until)
        }
        (AttemptDecision::Allowed, AttemptDecision::Allowed) => AttemptDecision::Allowed,
    }
}

fn insert_passkey_ceremony(
    transaction: &Connection,
    ceremony: &PendingPasskeyCeremony,
) -> Result<(), AuthError> {
    transaction
        .execute(
            "INSERT INTO passkey_ceremonies(realm_id,digest,user_id,session_id,kind,label,login_subject,device_name,network_hash,user_agent,remember_me,provider_id,state_format,state_blob,attempts,max_attempts,expires_at,created_at,consumed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)",
            params![
                ceremony.realm_id.to_string(),
                ceremony.digest.as_bytes().as_slice(),
                ceremony.user_id.to_string(),
                ceremony.session_id.map(|value| value.to_string()),
                passkey_ceremony_kind_name(ceremony.kind),
                ceremony.label,
                ceremony.login_subject,
                ceremony.device.name,
                ceremony.device.network_hash,
                ceremony.device.user_agent,
                i64::from(ceremony.remember_me),
                ceremony.provider_id,
                i64::from(ceremony.state_format),
                ceremony.state,
                ceremony.attempts,
                ceremony.max_attempts,
                ts(ceremony.expires_at),
                ts(ceremony.created_at),
            ],
        )
        .map(|_| ())
        .map_err(storage)
}

#[derive(Clone)]
struct StoredPasskeyCeremonyRow {
    ceremony: PendingPasskeyCeremony,
    consumed_at: Option<DateTime<Utc>>,
}

fn stored_passkey_ceremony(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
    digest: TokenDigest,
) -> rusqlite::Result<Result<StoredPasskeyCeremonyRow, AuthError>> {
    let user_id: String = row.get(0)?;
    let session_id: Option<String> = row.get(1)?;
    let kind: String = row.get(2)?;
    let label: Option<String> = row.get(3)?;
    let login_subject: Option<String> = row.get(4)?;
    let device_name: Option<String> = row.get(5)?;
    let network_hash: Option<String> = row.get(6)?;
    let user_agent: Option<String> = row.get(7)?;
    let remember_me: i64 = row.get(8)?;
    let provider_id: String = row.get(9)?;
    let state_format: i64 = row.get(10)?;
    let state: Vec<u8> = row.get(11)?;
    let attempts: u32 = row.get(12)?;
    let max_attempts: u32 = row.get(13)?;
    let expires_at: String = row.get(14)?;
    let created_at: String = row.get(15)?;
    let consumed_at: Option<String> = row.get(16)?;
    Ok((|| {
        Ok(StoredPasskeyCeremonyRow {
            ceremony: PendingPasskeyCeremony {
                digest,
                realm_id,
                user_id: UserId::parse(&user_id)?,
                session_id: session_id.as_deref().map(SessionId::parse).transpose()?,
                kind: parse_passkey_ceremony_kind(&kind)?,
                label,
                login_subject,
                device: DeviceContext {
                    name: device_name,
                    network_hash,
                    user_agent,
                },
                remember_me: parse_bool(remember_me)?,
                provider_id,
                state_format: u16::try_from(state_format)
                    .map_err(|_| AuthError::storage_unavailable())?,
                state,
                attempts,
                max_attempts,
                expires_at: parse_ts(&expires_at)?,
                created_at: parse_ts(&created_at)?,
            },
            consumed_at: consumed_at.as_deref().map(parse_ts).transpose()?,
        })
    })())
}

fn passkey_ceremony_lookup(
    row: StoredPasskeyCeremonyRow,
    expected_kind: PasskeyCeremonyKind,
    now: DateTime<Utc>,
) -> Result<PasskeyCeremonyLookup, AuthError> {
    if row.ceremony.kind != expected_kind {
        return Ok(PasskeyCeremonyLookup::Invalid);
    }
    if row.consumed_at.is_some() {
        return Ok(PasskeyCeremonyLookup::Reused);
    }
    if row.ceremony.expires_at <= now {
        return Ok(PasskeyCeremonyLookup::Expired);
    }
    if row.ceremony.attempts >= row.ceremony.max_attempts {
        return Ok(PasskeyCeremonyLookup::RateLimited);
    }
    Ok(PasskeyCeremonyLookup::Active(Box::new(row.ceremony)))
}

fn stored_passkey(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
    user_id: UserId,
) -> rusqlite::Result<Result<StoredPasskey, AuthError>> {
    let id: String = row.get(0)?;
    let label: String = row.get(1)?;
    let credential_id: Vec<u8> = row.get(2)?;
    let provider_id: String = row.get(3)?;
    let credential_format: i64 = row.get(4)?;
    let credential_blob: Vec<u8> = row.get(5)?;
    let signature_counter: i64 = row.get(6)?;
    let backup_eligible: i64 = row.get(7)?;
    let backed_up: i64 = row.get(8)?;
    let created_at: String = row.get(9)?;
    let last_used_at: Option<String> = row.get(10)?;
    let revoked_at: Option<String> = row.get(11)?;
    Ok((|| {
        Ok(StoredPasskey {
            passkey: Passkey {
                realm_id,
                id: PasskeyId::parse(&id)?,
                user_id,
                label,
                backup_eligible: parse_bool(backup_eligible)?,
                backed_up: parse_bool(backed_up)?,
                created_at: parse_ts(&created_at)?,
                last_used_at: last_used_at.as_deref().map(parse_ts).transpose()?,
                revoked_at: revoked_at.as_deref().map(parse_ts).transpose()?,
            },
            credential_id,
            provider_id,
            credential_format: u16::try_from(credential_format)
                .map_err(|_| AuthError::storage_unavailable())?,
            credential_blob,
            signature_counter: u32::try_from(signature_counter)
                .map_err(|_| AuthError::storage_unavailable())?,
        })
    })())
}

const fn passkey_ceremony_kind_name(kind: PasskeyCeremonyKind) -> &'static str {
    match kind {
        PasskeyCeremonyKind::Registration => "registration",
        PasskeyCeremonyKind::Authentication => "authentication",
    }
}

fn parse_passkey_ceremony_kind(value: &str) -> Result<PasskeyCeremonyKind, AuthError> {
    match value {
        "registration" => Ok(PasskeyCeremonyKind::Registration),
        "authentication" => Ok(PasskeyCeremonyKind::Authentication),
        _ => Err(AuthError::storage_unavailable()),
    }
}

fn stored_factor(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
    user_id: UserId,
) -> rusqlite::Result<Result<StoredTotpFactor, AuthError>> {
    let id: String = row.get(0)?;
    let format_version: i64 = row.get(1)?;
    let algorithm: String = row.get(2)?;
    let key_id: String = row.get(3)?;
    let nonce: Vec<u8> = row.get(4)?;
    let ciphertext: Vec<u8> = row.get(5)?;
    let last_counter: Option<i64> = row.get(6)?;
    let created_at: String = row.get(7)?;
    let updated_at: String = row.get(8)?;
    Ok((|| {
        Ok(StoredTotpFactor {
            id: MfaFactorId::parse(&id)?,
            realm_id,
            user_id,
            sealed_seed: SealedSecret::from_versioned_parts(
                u16::try_from(format_version).map_err(|_| AuthError::storage_unavailable())?,
                AeadAlgorithm::parse(&algorithm)?,
                key_id,
                &nonce,
                ciphertext,
            )?,
            last_accepted_counter: last_counter
                .map(|value| u64::try_from(value).map_err(|_| AuthError::storage_unavailable()))
                .transpose()?,
            created_at: parse_ts(&created_at)?,
            updated_at: parse_ts(&updated_at)?,
        })
    })())
}

fn stored_factor_with_user(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
) -> rusqlite::Result<Result<StoredTotpFactor, AuthError>> {
    let id: String = row.get(0)?;
    let user_id: String = row.get(1)?;
    let format_version: i64 = row.get(2)?;
    let algorithm: String = row.get(3)?;
    let key_id: String = row.get(4)?;
    let nonce: Vec<u8> = row.get(5)?;
    let ciphertext: Vec<u8> = row.get(6)?;
    let last_counter: Option<i64> = row.get(7)?;
    let created_at: String = row.get(8)?;
    let updated_at: String = row.get(9)?;
    Ok((|| {
        Ok(StoredTotpFactor {
            id: MfaFactorId::parse(&id)?,
            realm_id,
            user_id: UserId::parse(&user_id)?,
            sealed_seed: SealedSecret::from_versioned_parts(
                u16::try_from(format_version).map_err(|_| AuthError::storage_unavailable())?,
                AeadAlgorithm::parse(&algorithm)?,
                key_id,
                &nonce,
                ciphertext,
            )?,
            last_accepted_counter: last_counter
                .map(|value| u64::try_from(value).map_err(|_| AuthError::storage_unavailable()))
                .transpose()?,
            created_at: parse_ts(&created_at)?,
            updated_at: parse_ts(&updated_at)?,
        })
    })())
}

fn stored_enrollment(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
    user_id: UserId,
) -> rusqlite::Result<Result<PendingTotpEnrollment, AuthError>> {
    let id: String = row.get(0)?;
    let format_version: i64 = row.get(1)?;
    let algorithm: String = row.get(2)?;
    let key_id: String = row.get(3)?;
    let nonce: Vec<u8> = row.get(4)?;
    let ciphertext: Vec<u8> = row.get(5)?;
    let replacing: i64 = row.get(6)?;
    let attempts: u32 = row.get(7)?;
    let max_attempts: u32 = row.get(8)?;
    let expires_at: String = row.get(9)?;
    let created_at: String = row.get(10)?;
    Ok((|| {
        Ok(PendingTotpEnrollment {
            id: MfaEnrollmentId::parse(&id)?,
            realm_id,
            user_id,
            sealed_seed: SealedSecret::from_versioned_parts(
                u16::try_from(format_version).map_err(|_| AuthError::storage_unavailable())?,
                AeadAlgorithm::parse(&algorithm)?,
                key_id,
                &nonce,
                ciphertext,
            )?,
            replacing: parse_bool(replacing)?,
            attempts,
            max_attempts,
            expires_at: parse_ts(&expires_at)?,
            created_at: parse_ts(&created_at)?,
        })
    })())
}

struct StoredMfaChallengeRow {
    challenge: StoredMfaLoginChallenge,
    consumed_at: Option<DateTime<Utc>>,
}

fn stored_mfa_challenge(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
    digest: TokenDigest,
) -> rusqlite::Result<Result<StoredMfaChallengeRow, AuthError>> {
    let user_id: String = row.get(0)?;
    let device_name: Option<String> = row.get(1)?;
    let network_hash: Option<String> = row.get(2)?;
    let user_agent: Option<String> = row.get(3)?;
    let remember_me: i64 = row.get(4)?;
    let attempts: u32 = row.get(5)?;
    let max_attempts: u32 = row.get(6)?;
    let expires_at: String = row.get(7)?;
    let created_at: String = row.get(8)?;
    let consumed_at: Option<String> = row.get(9)?;
    let flow_id: Option<String> = row.get(10)?;
    let flow_revision: Option<i64> = row.get(11)?;
    Ok((|| {
        let flow_binding = match (flow_id, flow_revision) {
            (None, None) => None,
            (Some(id), Some(revision)) => Some(MfaFlowBinding {
                flow_id: AuthFlowId::parse(&id).map_err(|_| AuthError::schema_incompatible())?,
                expected_revision: u64::try_from(revision)
                    .map_err(|_| AuthError::schema_incompatible())?,
            }),
            _ => return Err(AuthError::schema_incompatible()),
        };
        Ok(StoredMfaChallengeRow {
            challenge: StoredMfaLoginChallenge {
                digest,
                realm_id,
                user_id: UserId::parse(&user_id)?,
                device: DeviceContext {
                    name: device_name,
                    network_hash,
                    user_agent,
                },
                remember_me: parse_bool(remember_me)?,
                attempts,
                max_attempts,
                expires_at: parse_ts(&expires_at)?,
                created_at: parse_ts(&created_at)?,
                flow_binding,
            },
            consumed_at: consumed_at.as_deref().map(parse_ts).transpose()?,
        })
    })())
}

fn stored_trusted_device(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
) -> rusqlite::Result<Result<TrustedDevice, AuthError>> {
    let id: String = row.get(0)?;
    let user_id: String = row.get(1)?;
    let name: Option<String> = row.get(2)?;
    let network_hash: Option<String> = row.get(3)?;
    let user_agent: Option<String> = row.get(4)?;
    let created_at: String = row.get(5)?;
    let last_used_at: String = row.get(6)?;
    let expires_at: String = row.get(7)?;
    let revoked_at: Option<String> = row.get(8)?;
    Ok((|| {
        Ok(TrustedDevice {
            realm_id,
            id: TrustedDeviceId::parse(&id)?,
            user_id: UserId::parse(&user_id)?,
            device: DeviceContext {
                name,
                network_hash,
                user_agent,
            },
            created_at: parse_ts(&created_at)?,
            last_used_at: parse_ts(&last_used_at)?,
            expires_at: parse_ts(&expires_at)?,
            revoked_at: revoked_at.as_deref().map(parse_ts).transpose()?,
        })
    })())
}

struct StoredTrustedTokenRow {
    device: TrustedDevice,
    token_expires_at: DateTime<Utc>,
    consumed_at: Option<DateTime<Utc>>,
}

fn stored_trusted_token(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
) -> rusqlite::Result<Result<StoredTrustedTokenRow, AuthError>> {
    let device = stored_trusted_device(row, realm_id)?;
    let token_expires_at: String = row.get(9)?;
    let consumed_at: Option<String> = row.get(10)?;
    Ok((|| {
        Ok(StoredTrustedTokenRow {
            device: device?,
            token_expires_at: parse_ts(&token_expires_at)?,
            consumed_at: consumed_at.as_deref().map(parse_ts).transpose()?,
        })
    })())
}

fn parse_bool(value: i64) -> Result<bool, AuthError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(AuthError::storage_unavailable()),
    }
}

fn stored_user(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
) -> rusqlite::Result<Result<StoredUser, AuthError>> {
    let id: String = row.get(0)?;
    let email: String = row.get(1)?;
    let verified: i64 = row.get(2)?;
    let password_hash: Option<String> = row.get(3)?;
    let created: String = row.get(4)?;
    let updated: String = row.get(5)?;
    Ok((|| {
        Ok(StoredUser {
            user: User {
                realm_id,
                id: UserId::parse(&id)?,
                email: EmailAddress::parse(email)?,
                email_verified: verified == 1,
                created_at: parse_ts(&created)?,
                updated_at: parse_ts(&updated)?,
            },
            password_hash,
        })
    })())
}

type StoredEmailOtpRow = Result<(StoredEmailOtpChallenge, Option<DateTime<Utc>>), AuthError>;

fn stored_email_otp(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
) -> rusqlite::Result<StoredEmailOtpRow> {
    let email: String = row.get(0)?;
    let user_id: String = row.get(1)?;
    let creates_user: i64 = row.get(2)?;
    let digest: Vec<u8> = row.get(3)?;
    let attempts: u32 = row.get(4)?;
    let max_attempts: u32 = row.get(5)?;
    let expires_at: String = row.get(6)?;
    let created_at: String = row.get(7)?;
    let consumed_at: Option<String> = row.get(8)?;
    Ok((|| {
        Ok((
            StoredEmailOtpChallenge {
                realm_id,
                email: EmailAddress::parse(email)?,
                user_id: UserId::parse(&user_id)?,
                creates_user: parse_bool(creates_user)?,
                digest: TokenDigest::from_slice(&digest)?,
                attempts,
                max_attempts,
                expires_at: parse_ts(&expires_at)?,
                created_at: parse_ts(&created_at)?,
            },
            consumed_at.as_deref().map(parse_ts).transpose()?,
        ))
    })())
}

/// Reads `email, email_verified, created_at, updated_at` of a user joined to a
/// session row, starting at column `first`; the id comes from the session.
fn joined_user(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
    first: usize,
) -> rusqlite::Result<Result<User, AuthError>> {
    let user_id: String = row.get(1)?;
    let email: String = row.get(first)?;
    let verified: i64 = row.get(first + 1)?;
    let created: String = row.get(first + 2)?;
    let updated: String = row.get(first + 3)?;
    Ok((|| {
        Ok(User {
            realm_id,
            id: UserId::parse(&user_id)?,
            email: EmailAddress::parse(email)?,
            email_verified: verified == 1,
            created_at: parse_ts(&created)?,
            updated_at: parse_ts(&updated)?,
        })
    })())
}

fn stored_session(
    row: &rusqlite::Row<'_>,
    realm_id: RealmId,
) -> rusqlite::Result<Result<Session, AuthError>> {
    let id: String = row.get(0)?;
    let user_id: String = row.get(1)?;
    let name: Option<String> = row.get(2)?;
    let network_hash: Option<String> = row.get(3)?;
    let user_agent: Option<String> = row.get(4)?;
    let authentication_method: String = row.get(5)?;
    let second_factor_verified_at: Option<String> = row.get(6)?;
    let created: String = row.get(7)?;
    let last_seen: String = row.get(8)?;
    let expires: String = row.get(9)?;
    let revoked: Option<String> = row.get(10)?;
    Ok((|| {
        Ok(Session {
            realm_id,
            id: SessionId::parse(&id)?,
            user_id: UserId::parse(&user_id)?,
            device: DeviceContext {
                name,
                network_hash,
                user_agent,
            },
            authentication_method: parse_authentication_method(&authentication_method)?,
            second_factor_verified_at: second_factor_verified_at
                .as_deref()
                .map(parse_ts)
                .transpose()?,
            created_at: parse_ts(&created)?,
            last_seen_at: parse_ts(&last_seen)?,
            expires_at: parse_ts(&expires)?,
            revoked_at: revoked.as_deref().map(parse_ts).transpose()?,
        })
    })())
}

fn stored_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<AuthEvent, AuthError>> {
    let id: String = row.get(0)?;
    let realm_id: String = row.get(1)?;
    let user_id: String = row.get(2)?;
    let kind: String = row.get(3)?;
    let payload: String = row.get(4)?;
    let created: String = row.get(5)?;
    Ok((|| {
        Ok(AuthEvent {
            id: EventId::parse(&id)?,
            realm_id: RealmId::parse(&realm_id)?,
            user_id: UserId::parse(&user_id)?,
            kind: parse_event_name(&kind)?,
            payload,
            created_at: parse_ts(&created)?,
        })
    })())
}

fn ts(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

fn parse_ts(value: &str) -> Result<DateTime<Utc>, AuthError> {
    DateTime::parse_from_rfc3339(value)
        .map(|parsed| parsed.with_timezone(&Utc))
        .map_err(|_| AuthError::storage_unavailable())
}

fn insert_flow_receipt(tx: &Connection, receipt: &StoredFlowReceipt) -> Result<(), AuthError> {
    receipt.validate()?;
    let (kind, session_id, challenge_digest): (&str, Option<String>, Option<Vec<u8>>) =
        match receipt.grant {
            FlowReceiptGrant::Session(id) => ("session", Some(id.to_string()), None),
            FlowReceiptGrant::Challenge(digest) => {
                ("challenge", None, Some(digest.as_bytes().to_vec()))
            }
            _ => return Err(AuthError::invalid_input()),
        };
    tx.execute(
        "INSERT INTO auth_flow_receipts(realm_id,flow_id,operation,key_digest,fingerprint_format_version,fingerprint_key_id,fingerprint_digest,sealed_format_version,sealed_algorithm,sealed_key_id,sealed_nonce,sealed_ciphertext,result_kind,session_id,challenge_digest,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            receipt.realm_id.to_string(), receipt.flow_id.to_string(), receipt.operation.as_str(),
            receipt.key_digest.as_bytes().as_slice(), i64::from(receipt.request_fingerprint.format_version()),
            receipt.request_fingerprint.key_id(), receipt.request_fingerprint.as_bytes().as_slice(),
            i64::from(receipt.sealed_result.format_version()), receipt.sealed_result.algorithm().as_str(),
            receipt.sealed_result.key_id(), receipt.sealed_result.nonce().as_slice(),
            receipt.sealed_result.ciphertext(), kind, session_id, challenge_digest,
            ts(receipt.created_at), ts(receipt.expires_at),
        ],
    ).map_err(storage)?;
    Ok(())
}

fn load_flow_receipt(
    connection: &Connection,
    realm_id: RealmId,
    flow_id: AuthFlowId,
    operation: FlowReceiptOperation,
) -> Result<Option<StoredFlowReceipt>, AuthError> {
    let active = connection.query_row(
        "SELECT key_digest,fingerprint_format_version,fingerprint_key_id,fingerprint_digest,sealed_format_version,sealed_algorithm,sealed_key_id,sealed_nonce,sealed_ciphertext,result_kind,session_id,challenge_digest,created_at,expires_at FROM auth_flow_receipts WHERE realm_id=? AND flow_id=? AND operation=?",
        params![realm_id.to_string(), flow_id.to_string(), operation.as_str()],
        |row| {
            let key_digest: Vec<u8> = row.get(0)?;
            let fingerprint_version: i64 = row.get(1)?;
            let fingerprint_key: String = row.get(2)?;
            let fingerprint_digest: Vec<u8> = row.get(3)?;
            let sealed_version: i64 = row.get(4)?;
            let sealed_algorithm: String = row.get(5)?;
            let sealed_key: String = row.get(6)?;
            let nonce: Vec<u8> = row.get(7)?;
            let ciphertext: Vec<u8> = row.get(8)?;
            let kind: String = row.get(9)?;
            let session_id: Option<String> = row.get(10)?;
            let challenge_digest: Option<Vec<u8>> = row.get(11)?;
            let created_at: String = row.get(12)?;
            let expires_at: String = row.get(13)?;
            Ok((|| {
                let grant = match (kind.as_str(), session_id, challenge_digest) {
                    ("session", Some(id), None) => FlowReceiptGrant::Session(SessionId::parse(&id)?),
                    ("challenge", None, Some(digest)) => {
                        FlowReceiptGrant::Challenge(TokenDigest::from_slice(&digest)?)
                    }
                    _ => return Err(AuthError::schema_incompatible()),
                };
                let receipt = StoredFlowReceipt {
                    realm_id, flow_id, operation,
                    key_digest: TokenDigest::from_slice(&key_digest)?,
                    request_fingerprint: KeyedFingerprint::from_parts(
                        u16::try_from(fingerprint_version).map_err(|_| AuthError::schema_incompatible())?,
                        fingerprint_key, &fingerprint_digest,
                    )?,
                    sealed_result: SealedSecret::from_versioned_parts(
                        u16::try_from(sealed_version).map_err(|_| AuthError::schema_incompatible())?,
                        AeadAlgorithm::parse(&sealed_algorithm)?, sealed_key, &nonce, ciphertext,
                    )?,
                    grant,
                    created_at: parse_ts(&created_at)?,
                    expires_at: parse_ts(&expires_at)?,
                };
                receipt.validate().map_err(|_| AuthError::schema_incompatible())?;
                Ok(receipt)
            })())
        },
    ).optional().map_err(storage)?.transpose()?;
    if active.is_some() {
        return Ok(active);
    }
    let tombstone = connection.query_row(
        "SELECT 1 FROM auth_flow_receipt_tombstones WHERE realm_id=? AND flow_id=? AND operation=?",
        params![realm_id.to_string(), flow_id.to_string(), operation.as_str()],
        |row| row.get::<_, i64>(0),
    ).optional().map_err(storage)?;
    if tombstone.is_some() {
        return Err(AuthError::new(
            ErrorCode::TokenReused,
            "authentication flow result is unavailable",
            false,
        ));
    }
    Ok(None)
}

fn load_auth_flow(
    connection: &Connection,
    realm_id: RealmId,
    flow_id: AuthFlowId,
) -> Result<Option<AuthFlow>, AuthError> {
    let stored = connection
        .query_row(
            "SELECT realm_id,id,intent,steps_json,completed_steps,revision,status,created_at,updated_at,expires_at FROM auth_flows WHERE realm_id=? AND id=?",
            params![realm_id.to_string(), flow_id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                ))
            },
        )
        .optional()
        .map_err(storage)?;
    let Some((
        stored_realm,
        stored_id,
        intent,
        steps_json,
        completed_steps,
        revision,
        status,
        created_at,
        updated_at,
        expires_at,
    )) = stored
    else {
        return Ok(None);
    };
    let snapshot = AuthFlowSnapshot {
        id: AuthFlowId::parse(&stored_id).map_err(|_| AuthError::schema_incompatible())?,
        realm_id: RealmId::parse(&stored_realm).map_err(|_| AuthError::schema_incompatible())?,
        intent: parse_auth_flow_intent(&intent)?,
        steps: serde_json::from_str(&steps_json).map_err(|_| AuthError::schema_incompatible())?,
        completed_steps: usize::try_from(completed_steps)
            .map_err(|_| AuthError::schema_incompatible())?,
        revision: u64::try_from(revision).map_err(|_| AuthError::schema_incompatible())?,
        status: parse_auth_flow_status(&status)?,
        created_at: parse_ts(&created_at).map_err(|_| AuthError::schema_incompatible())?,
        updated_at: parse_ts(&updated_at).map_err(|_| AuthError::schema_incompatible())?,
        expires_at: parse_ts(&expires_at).map_err(|_| AuthError::schema_incompatible())?,
    };
    AuthFlow::restore(snapshot)
        .map(Some)
        .map_err(|_| AuthError::schema_incompatible())
}

fn invalid_auth_flow() -> AuthError {
    AuthError::new(
        ErrorCode::TokenInvalid,
        "authentication flow is invalid",
        false,
    )
}

fn auth_flow_intent_name(value: AuthFlowIntent) -> Result<&'static str, AuthError> {
    #[allow(unreachable_patterns)]
    Ok(match value {
        AuthFlowIntent::SignIn => "sign_in",
        AuthFlowIntent::SignUp => "sign_up",
        AuthFlowIntent::Recover => "recover",
        AuthFlowIntent::LinkIdentity => "link_identity",
        AuthFlowIntent::Reauthenticate => "reauthenticate",
        AuthFlowIntent::StepUp => "step_up",
        _ => return Err(AuthError::schema_incompatible()),
    })
}

fn parse_auth_flow_intent(value: &str) -> Result<AuthFlowIntent, AuthError> {
    match value {
        "sign_in" => Ok(AuthFlowIntent::SignIn),
        "sign_up" => Ok(AuthFlowIntent::SignUp),
        "recover" => Ok(AuthFlowIntent::Recover),
        "link_identity" => Ok(AuthFlowIntent::LinkIdentity),
        "reauthenticate" => Ok(AuthFlowIntent::Reauthenticate),
        "step_up" => Ok(AuthFlowIntent::StepUp),
        _ => Err(AuthError::schema_incompatible()),
    }
}

fn auth_flow_status_name(value: AuthFlowStatus) -> Result<&'static str, AuthError> {
    #[allow(unreachable_patterns)]
    Ok(match value {
        AuthFlowStatus::Pending => "pending",
        AuthFlowStatus::Completed => "completed",
        AuthFlowStatus::Cancelled => "cancelled",
        _ => return Err(AuthError::schema_incompatible()),
    })
}

fn parse_auth_flow_status(value: &str) -> Result<AuthFlowStatus, AuthError> {
    match value {
        "pending" => Ok(AuthFlowStatus::Pending),
        "completed" => Ok(AuthFlowStatus::Completed),
        "cancelled" => Ok(AuthFlowStatus::Cancelled),
        _ => Err(AuthError::schema_incompatible()),
    }
}

const fn challenge_name(kind: ChallengeKind) -> &'static str {
    match kind {
        ChallengeKind::EmailVerification => "email_verification",
        ChallengeKind::PasswordReset => "password_reset",
        ChallengeKind::AccountRestore => "account_restore",
    }
}

fn stored_audit_record(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<AuditRecord, AuthError>> {
    let id: String = row.get(0)?;
    let realm_id: String = row.get(1)?;
    let actor_kind: String = row.get(2)?;
    let actor_user_id: Option<String> = row.get(3)?;
    let subject_user_id: Option<String> = row.get(4)?;
    let kind: String = row.get(5)?;
    let outcome: String = row.get(6)?;
    let metadata_json: String = row.get(7)?;
    let occurred_at: String = row.get(8)?;
    let outbox_event_id: Option<String> = row.get(9)?;
    Ok((|| {
        let actor = match (actor_kind.as_str(), actor_user_id) {
            ("system", None) => AuditActor::System,
            ("user", Some(value)) => AuditActor::User(UserId::parse(&value)?),
            _ => return Err(AuthError::storage_unavailable()),
        };
        let outcome = match outcome.as_str() {
            "succeeded" => AuditOutcome::Succeeded,
            "denied" => AuditOutcome::Denied,
            _ => return Err(AuthError::storage_unavailable()),
        };
        Ok(AuditRecord {
            id: AuditId::parse(&id)?,
            realm_id: RealmId::parse(&realm_id)?,
            actor,
            subject_user_id: subject_user_id
                .map(|value| UserId::parse(&value))
                .transpose()?,
            kind: parse_event_name(&kind)?,
            outcome,
            metadata_json,
            occurred_at: parse_ts(&occurred_at)?,
            outbox_event_id: outbox_event_id
                .map(|value| EventId::parse(&value))
                .transpose()?,
        })
    })())
}

fn audit_outcome_name(outcome: AuditOutcome) -> Result<&'static str, AuthError> {
    match outcome {
        AuditOutcome::Succeeded => Ok("succeeded"),
        AuditOutcome::Denied => Ok("denied"),
        _ => Err(AuthError::storage_unavailable()),
    }
}

fn event_name(kind: AuthEventKind) -> Result<&'static str, AuthError> {
    Ok(match kind {
        AuthEventKind::LoginSucceeded => "login_succeeded",
        AuthEventKind::SessionRevoked => "session_revoked",
        AuthEventKind::SessionsRevoked => "sessions_revoked",
        AuthEventKind::EmailVerified => "email_verified",
        AuthEventKind::EmailVerificationRequested => "email_verification_requested",
        AuthEventKind::EmailOtpRequested => "email_otp_requested",
        AuthEventKind::EmailOtpUserRegistered => "email_otp_user_registered",
        AuthEventKind::PasswordResetRequested => "password_reset_requested",
        AuthEventKind::RefreshTokenReuseDetected => "refresh_token_reuse_detected",
        AuthEventKind::PasswordChanged => "password_changed",
        AuthEventKind::MfaEnabled => "mfa_enabled",
        AuthEventKind::MfaReplaced => "mfa_replaced",
        AuthEventKind::MfaDisabled => "mfa_disabled",
        AuthEventKind::RecoveryCodesRegenerated => "recovery_codes_regenerated",
        AuthEventKind::RecoveryCodeUsed => "recovery_code_used",
        AuthEventKind::TrustedDeviceCreated => "trusted_device_created",
        AuthEventKind::TrustedDeviceRevoked => "trusted_device_revoked",
        AuthEventKind::TrustedDeviceReplayDetected => "trusted_device_replay_detected",
        AuthEventKind::PasskeyRegistered => "passkey_registered",
        AuthEventKind::PasskeyRenamed => "passkey_renamed",
        AuthEventKind::PasskeyRevoked => "passkey_revoked",
        AuthEventKind::PasskeyCloneSuspected => "passkey_clone_suspected",
        AuthEventKind::FederatedIdentityLinked => "federated_identity_linked",
        AuthEventKind::FederatedIdentityUnlinked => "federated_identity_unlinked",
        AuthEventKind::FederatedUserRegistered => "federated_user_registered",
        AuthEventKind::IamRealmBootstrapped => "iam_realm_bootstrapped",
        AuthEventKind::IamPermissionChanged => "iam_permission_changed",
        AuthEventKind::IamRoleChanged => "iam_role_changed",
        AuthEventKind::IamAssignmentChanged => "iam_assignment_changed",
        AuthEventKind::IamServiceAccountChanged => "iam_service_account_changed",
        AuthEventKind::IamApiKeyChanged => "iam_api_key_changed",
        AuthEventKind::AccountDisabled => "account_disabled",
        AuthEventKind::AccountEnabled => "account_enabled",
        AuthEventKind::AccountDeleted => "account_deleted",
        AuthEventKind::EmailChangeRequested => "email_change_requested",
        AuthEventKind::EmailChanged => "email_changed",
        AuthEventKind::EmailChangeReverted => "email_change_reverted",
        AuthEventKind::PasswordSet => "password_set",
        AuthEventKind::NewDeviceSignIn => "new_device_sign_in",
        AuthEventKind::PasswordCompromised => "password_compromised",
        _ => return Err(AuthError::storage_unavailable()),
    })
}

fn parse_event_name(value: &str) -> Result<AuthEventKind, AuthError> {
    match value {
        "login_succeeded" => Ok(AuthEventKind::LoginSucceeded),
        "session_revoked" => Ok(AuthEventKind::SessionRevoked),
        "sessions_revoked" => Ok(AuthEventKind::SessionsRevoked),
        "email_verified" => Ok(AuthEventKind::EmailVerified),
        "email_verification_requested" => Ok(AuthEventKind::EmailVerificationRequested),
        "email_otp_requested" => Ok(AuthEventKind::EmailOtpRequested),
        "email_otp_user_registered" => Ok(AuthEventKind::EmailOtpUserRegistered),
        "password_reset_requested" => Ok(AuthEventKind::PasswordResetRequested),
        "refresh_token_reuse_detected" => Ok(AuthEventKind::RefreshTokenReuseDetected),
        "password_changed" => Ok(AuthEventKind::PasswordChanged),
        "mfa_enabled" => Ok(AuthEventKind::MfaEnabled),
        "mfa_replaced" => Ok(AuthEventKind::MfaReplaced),
        "mfa_disabled" => Ok(AuthEventKind::MfaDisabled),
        "recovery_codes_regenerated" => Ok(AuthEventKind::RecoveryCodesRegenerated),
        "recovery_code_used" => Ok(AuthEventKind::RecoveryCodeUsed),
        "trusted_device_created" => Ok(AuthEventKind::TrustedDeviceCreated),
        "trusted_device_revoked" => Ok(AuthEventKind::TrustedDeviceRevoked),
        "trusted_device_replay_detected" => Ok(AuthEventKind::TrustedDeviceReplayDetected),
        "passkey_registered" => Ok(AuthEventKind::PasskeyRegistered),
        "passkey_renamed" => Ok(AuthEventKind::PasskeyRenamed),
        "passkey_revoked" => Ok(AuthEventKind::PasskeyRevoked),
        "passkey_clone_suspected" => Ok(AuthEventKind::PasskeyCloneSuspected),
        "federated_identity_linked" => Ok(AuthEventKind::FederatedIdentityLinked),
        "federated_identity_unlinked" => Ok(AuthEventKind::FederatedIdentityUnlinked),
        "federated_user_registered" => Ok(AuthEventKind::FederatedUserRegistered),
        "iam_realm_bootstrapped" => Ok(AuthEventKind::IamRealmBootstrapped),
        "iam_permission_changed" => Ok(AuthEventKind::IamPermissionChanged),
        "iam_role_changed" => Ok(AuthEventKind::IamRoleChanged),
        "iam_assignment_changed" => Ok(AuthEventKind::IamAssignmentChanged),
        "iam_service_account_changed" => Ok(AuthEventKind::IamServiceAccountChanged),
        "iam_api_key_changed" => Ok(AuthEventKind::IamApiKeyChanged),
        "account_disabled" => Ok(AuthEventKind::AccountDisabled),
        "account_enabled" => Ok(AuthEventKind::AccountEnabled),
        "account_deleted" => Ok(AuthEventKind::AccountDeleted),
        "email_change_requested" => Ok(AuthEventKind::EmailChangeRequested),
        "email_changed" => Ok(AuthEventKind::EmailChanged),
        "email_change_reverted" => Ok(AuthEventKind::EmailChangeReverted),
        "password_set" => Ok(AuthEventKind::PasswordSet),
        "new_device_sign_in" => Ok(AuthEventKind::NewDeviceSignIn),
        "password_compromised" => Ok(AuthEventKind::PasswordCompromised),
        _ => Err(AuthError::storage_unavailable()),
    }
}

fn authentication_method_name(value: AuthenticationMethod) -> Result<&'static str, AuthError> {
    #[allow(unreachable_patterns)]
    Ok(match value {
        AuthenticationMethod::EmailOtp => "email_otp",
        AuthenticationMethod::Password => "password",
        AuthenticationMethod::PasswordTotp => "password_totp",
        AuthenticationMethod::PasswordRecoveryCode => "password_recovery_code",
        AuthenticationMethod::PasswordTrustedDevice => "password_trusted_device",
        AuthenticationMethod::Passkey => "passkey",
        AuthenticationMethod::Federated => "federated",
        _ => return Err(AuthError::storage_unavailable()),
    })
}

fn parse_authentication_method(value: &str) -> Result<AuthenticationMethod, AuthError> {
    match value {
        "email_otp" => Ok(AuthenticationMethod::EmailOtp),
        "password" => Ok(AuthenticationMethod::Password),
        "password_totp" => Ok(AuthenticationMethod::PasswordTotp),
        "password_recovery_code" => Ok(AuthenticationMethod::PasswordRecoveryCode),
        "password_trusted_device" => Ok(AuthenticationMethod::PasswordTrustedDevice),
        "passkey" => Ok(AuthenticationMethod::Passkey),
        "federated" => Ok(AuthenticationMethod::Federated),
        _ => Err(AuthError::storage_unavailable()),
    }
}

fn storage(_error: rusqlite::Error) -> AuthError {
    AuthError::storage_unavailable()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn scratch_store() -> Result<Arc<SqliteAuthStore>, AuthError> {
        let store = Arc::new(SqliteAuthStore::in_memory()?);
        store
            .run(|connection| {
                connection
                    .execute_batch("CREATE TABLE scratch(n INTEGER PRIMARY KEY)")
                    .map_err(storage)
            })
            .await?;
        Ok(store)
    }

    async fn scratch_count(store: &SqliteAuthStore) -> Result<i64, AuthError> {
        store
            .run(|connection| {
                connection
                    .query_row("SELECT count(*) FROM scratch", [], |row| row.get(0))
                    .map_err(storage)
            })
            .await
    }

    /// Writes that share a batch stay independent: a failed write undoes
    /// only its own savepoint, and every caller gets its own result.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn group_commit_isolates_failed_writes() -> Result<(), AuthError> {
        let store = scratch_store().await?;
        let mut writes = Vec::new();
        for n in 0..300_i64 {
            let store = Arc::clone(&store);
            writes.push(tokio::spawn(async move {
                store
                    .run(move |connection| {
                        let scope = immediate(connection)?;
                        scope
                            .execute("INSERT INTO scratch(n) VALUES(?1)", [n])
                            .map_err(storage)?;
                        if n % 3 == 0 {
                            return Err(AuthError::invalid_input());
                        }
                        scope.commit().map_err(storage)
                    })
                    .await
            }));
        }
        for (n, write) in writes.into_iter().enumerate() {
            let result = write.await.map_err(|_| AuthError::storage_unavailable())?;
            assert_eq!(result.is_ok(), n % 3 != 0, "write {n}");
        }
        assert_eq!(scratch_count(&store).await?, 200);
        Ok(())
    }

    /// A write that panics is refused, and the writer keeps serving.
    #[tokio::test]
    #[allow(clippy::panic)]
    async fn group_commit_survives_a_panicking_write() -> Result<(), AuthError> {
        let store = scratch_store().await?;
        let panicked = store
            .run(|connection| -> Result<(), AuthError> {
                connection
                    .execute("INSERT INTO scratch(n) VALUES(1)", [])
                    .map_err(storage)?;
                panic!("simulated adapter bug");
            })
            .await;
        assert_eq!(
            panicked.err().map(|error| error.code()),
            Some(ErrorCode::StorageUnavailable)
        );
        store
            .run(|connection| {
                connection
                    .execute("INSERT INTO scratch(n) VALUES(2)", [])
                    .map(|_| ())
                    .map_err(storage)
            })
            .await?;
        assert_eq!(
            scratch_count(&store).await?,
            1,
            "the panicking write rolled back"
        );
        Ok(())
    }

    fn version_nine(connection: &mut Connection) -> Result<(), AuthError> {
        configure(connection)?;
        for migration in [MIGRATION_1, MIGRATION_2, MIGRATION_3, MIGRATION_4] {
            connection.execute_batch(migration).map_err(storage)?;
        }
        for table in ["mfa_totp_factors", "mfa_enrollments"] {
            ensure_table_column(
                connection,
                table,
                "format_version",
                "INTEGER NOT NULL DEFAULT 1",
            )?;
            ensure_table_column(
                connection,
                table,
                "algorithm",
                "TEXT NOT NULL DEFAULT 'xchacha20_poly1305'",
            )?;
        }
        for migration in [MIGRATION_5, MIGRATION_6] {
            connection.execute_batch(migration).map_err(storage)?;
        }
        migrate_seven(connection)?;
        for migration in [MIGRATION_8, MIGRATION_9] {
            connection.execute_batch(migration).map_err(storage)?;
        }
        connection
            .pragma_update(None, "user_version", 9_u32)
            .map_err(storage)?;
        let now = "2026-09-27T12:00:00Z";
        let later = "2030-01-01T00:00:00Z";
        connection.execute("INSERT INTO users VALUES('realm','user','test@example.test','test@example.test',1,'test-hash',?1,?1)", params![now]).map_err(storage)?;
        connection.execute("INSERT INTO mfa_login_challenges(realm_id,digest,user_id,remember_me,attempts,max_attempts,expires_at,created_at) VALUES('realm',?1,'user',0,0,5,?2,?3)", params![vec![1_u8;32],later,now]).map_err(storage)?;
        connection.execute("INSERT INTO mfa_enrollments(realm_id,user_id,id,key_id,nonce,ciphertext,replacing,attempts,max_attempts,expires_at,created_at) VALUES('realm','user','enrollment','key',?1,?2,0,0,5,?3,?4)", params![vec![2_u8;24],vec![3_u8;32],later,now]).map_err(storage)?;
        connection.execute("INSERT INTO mfa_totp_factors(realm_id,user_id,id,key_id,nonce,ciphertext,created_at,updated_at) VALUES('realm','user','factor','key',?1,?2,?3,?3)", params![vec![4_u8;24],vec![5_u8;32],now]).map_err(storage)?;
        connection.execute("INSERT INTO mfa_recovery_codes(realm_id,user_id,digest,created_at) VALUES('realm','user',?1,?2)", params![vec![6_u8;32],now]).map_err(storage)?;
        connection.execute("INSERT INTO sessions(realm_id,id,user_id,family_id,created_at,last_seen_at,expires_at) VALUES('realm','session','user','family',?1,?1,?2)", params![now,later]).map_err(storage)?;
        Ok(())
    }

    #[test]
    fn migration_ten_preserves_accounts_and_closes_unversioned_proofs() -> Result<(), AuthError> {
        let mut connection = Connection::open_in_memory().map_err(storage)?;
        version_nine(&mut connection)?;
        let report = migrate_connection(&mut connection)?;
        assert_eq!(report.from, 9);
        assert_eq!(report.applied, vec![10, 11, 12, 13, 14, 15]);
        let user: (String, i64) = connection
            .query_row(
                "SELECT password_hash,password_revision FROM users",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(storage)?;
        assert_eq!(user, ("test-hash".into(), 0));
        let challenge: (bool, i64) = connection
            .query_row(
                "SELECT consumed_at IS NOT NULL,password_revision FROM mfa_login_challenges",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(storage)?;
        assert_eq!(challenge, (true, 0));
        let enrollment: (String, Vec<u8>) = connection
            .query_row(
                "SELECT expires_at,ciphertext FROM mfa_enrollments",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(storage)?;
        assert_eq!(enrollment, ("1970-01-01T00:00:00Z".into(), vec![3_u8; 32]));
        let factor: Vec<u8> = connection
            .query_row("SELECT ciphertext FROM mfa_totp_factors", [], |r| r.get(0))
            .map_err(storage)?;
        assert_eq!(factor, vec![5_u8; 32]);
        for table in ["mfa_recovery_codes", "sessions"] {
            let live: i64 = connection
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .map_err(storage)?;
            assert_eq!(live, 1);
        }
        let compatibility: (u32, u32) = connection
            .query_row(
                "SELECT min_reader_version,min_writer_version FROM sdk_schema_compatibility",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(storage)?;
        assert_eq!(compatibility, (14, 14));
        assert!(migrate_connection(&mut connection)?.applied.is_empty());
        Ok(())
    }

    #[test]
    fn migration_ten_failure_rolls_back_and_retry_succeeds() -> Result<(), AuthError> {
        let mut connection = Connection::open_in_memory().map_err(storage)?;
        version_nine(&mut connection)?;
        connection.execute_batch("CREATE TRIGGER fail_v10 BEFORE UPDATE ON mfa_login_challenges BEGIN SELECT RAISE(ABORT,'test failure'); END;").map_err(storage)?;
        assert!(migrate_connection(&mut connection).is_err());
        assert_eq!(schema_version(&connection)?, 9);
        for table in ["users", "mfa_login_challenges"] {
            assert!(
                !table_columns(&connection, table)?
                    .iter()
                    .any(|c| c == "password_revision")
            );
        }
        let active: bool = connection
            .query_row(
                "SELECT consumed_at IS NULL FROM mfa_login_challenges",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        assert!(active);
        connection
            .execute_batch("DROP TRIGGER fail_v10")
            .map_err(storage)?;
        assert_eq!(
            migrate_connection(&mut connection)?.applied,
            vec![10, 11, 12, 13, 14, 15]
        );
        Ok(())
    }

    #[test]
    fn migration_eleven_preserves_legacy_pending_challenges() -> Result<(), AuthError> {
        let mut connection = Connection::open_in_memory().map_err(storage)?;
        version_nine(&mut connection)?;
        connection.execute_batch(MIGRATION_10).map_err(storage)?;
        connection
            .pragma_update(None, "user_version", 10_u32)
            .map_err(storage)?;
        connection.execute(
            "INSERT INTO mfa_login_challenges(realm_id,digest,user_id,remember_me,attempts,max_attempts,expires_at,created_at,password_revision) VALUES('realm',?1,'user',0,0,5,'2030-01-01T00:00:00Z','2026-09-27T12:00:00Z',0)",
            params![vec![7_u8; 32]],
        ).map_err(storage)?;
        assert_eq!(
            migrate_connection(&mut connection)?.applied,
            vec![11, 12, 13, 14, 15]
        );
        let row: (i64, Option<String>, Option<i64>) = connection.query_row(
            "SELECT consumed_at IS NULL,flow_id,flow_revision FROM mfa_login_challenges WHERE digest=?1",
            params![vec![7_u8; 32]],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).map_err(storage)?;
        assert_eq!(row, (1, None, None));
        assert!(
            connection
                .execute(
                    "UPDATE mfa_login_challenges SET flow_id='unpaired' WHERE digest=?1",
                    params![vec![7_u8; 32]],
                )
                .is_err()
        );
        assert!(
            connection
                .execute(
                    "UPDATE mfa_login_challenges SET flow_revision=1 WHERE digest=?1",
                    params![vec![7_u8; 32]],
                )
                .is_err()
        );
        assert!(connection.execute(
            "UPDATE mfa_login_challenges SET flow_id='missing',flow_revision=1 WHERE digest=?1",
            params![vec![7_u8; 32]],
        ).is_err());
        connection.execute(
            "INSERT INTO auth_flows(realm_id,id,intent,steps_json,completed_steps,revision,status,created_at,updated_at,expires_at) VALUES('realm','flow','sign_in','[]',0,0,'pending','2026-09-27T12:00:00Z','2026-09-27T12:00:00Z','2030-01-01T00:00:00Z')",
            [],
        ).map_err(storage)?;
        connection
            .execute(
                "UPDATE mfa_login_challenges SET flow_id='flow',flow_revision=1 WHERE digest=?1",
                params![vec![7_u8; 32]],
            )
            .map_err(storage)?;
        assert!(
            connection
                .execute(
                    "DELETE FROM auth_flows WHERE realm_id='realm' AND id='flow'",
                    []
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn migration_thirteen_preserves_live_receipts_and_adds_empty_tombstones()
    -> Result<(), AuthError> {
        let mut connection = Connection::open_in_memory().map_err(storage)?;
        version_nine(&mut connection)?;
        for migration in [MIGRATION_10, MIGRATION_11, MIGRATION_12] {
            connection.execute_batch(migration).map_err(storage)?;
        }
        connection
            .pragma_update(None, "user_version", 12_u32)
            .map_err(storage)?;
        connection.execute(
            "INSERT INTO auth_flows(realm_id,id,intent,steps_json,completed_steps,revision,status,created_at,updated_at,expires_at) VALUES('realm','flow','sign_in','[]',0,0,'pending','2026-10-14T00:00:00Z','2026-10-14T00:00:00Z','2030-01-01T00:00:00Z')",
            [],
        ).map_err(storage)?;
        let ciphertext = vec![0xA5_u8; 32];
        connection.execute(
            "INSERT INTO auth_flow_receipts(realm_id,flow_id,operation,key_digest,fingerprint_format_version,fingerprint_key_id,fingerprint_digest,sealed_format_version,sealed_algorithm,sealed_key_id,sealed_nonce,sealed_ciphertext,result_kind,session_id,created_at,expires_at) VALUES('realm','flow','password_primary',?1,1,'key',?2,1,'xchacha20_poly1305','key',?3,?4,'session','session','2026-10-14T00:00:00Z','2030-01-01T00:00:00Z')",
            params![vec![1_u8; 32], vec![2_u8; 32], vec![3_u8; 24], ciphertext],
        ).map_err(storage)?;
        let report = migrate_connection(&mut connection)?;
        assert_eq!(report.from, 12);
        assert_eq!(report.applied, vec![13, 14, 15]);
        let stored: Vec<u8> = connection.query_row(
            "SELECT sealed_ciphertext FROM auth_flow_receipts WHERE realm_id='realm' AND flow_id='flow'",
            [],
            |row| row.get(0),
        ).map_err(storage)?;
        assert_eq!(stored, ciphertext);
        let tombstones: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM auth_flow_receipt_tombstones",
                [],
                |row| row.get(0),
            )
            .map_err(storage)?;
        assert_eq!(tombstones, 0);
        Ok(())
    }

    #[test]
    fn password_revision_overflow_cannot_partially_replace_password() -> Result<(), AuthError> {
        let mut connection = Connection::open_in_memory().map_err(storage)?;
        version_nine(&mut connection)?;
        migrate_connection(&mut connection)?;
        connection
            .execute("UPDATE users SET password_revision=?", params![i64::MAX])
            .map_err(storage)?;
        assert!(connection.execute("UPDATE users SET password_hash='new-hash',password_revision=password_revision+1", []).is_err());
        let stored: (String, i64) = connection
            .query_row(
                "SELECT password_hash,password_revision FROM users",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(storage)?;
        assert_eq!(stored, ("test-hash".into(), i64::MAX));
        Ok(())
    }

    #[test]
    fn migration_is_explicit_versioned_and_idempotent() -> Result<(), AuthError> {
        let directory = tempfile::tempdir().map_err(|_| AuthError::storage_unavailable())?;
        let path = directory.path().join("auth.db");
        assert_eq!(
            SqliteAuthStore::open(&path).err().map(|error| error.code()),
            Some(ErrorCode::SchemaIncompatible)
        );
        let first = SqliteMigrator::migrate(&path)?;
        assert_eq!(first.from, 0);
        assert_eq!(first.to, LATEST_SCHEMA_VERSION);
        assert_eq!(
            first.applied,
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
        let _store = SqliteAuthStore::open(&path)?;
        let second = SqliteMigrator::migrate(&path)?;
        assert_eq!(second.from, LATEST_SCHEMA_VERSION);
        assert!(second.applied.is_empty());
        Ok(())
    }

    #[test]
    fn migration_seven_makes_password_optional_without_breaking_user_foreign_keys()
    -> Result<(), AuthError> {
        let directory = tempfile::tempdir().map_err(|_| AuthError::storage_unavailable())?;
        let path = directory.path().join("version-six.db");
        let connection = Connection::open(&path).map_err(storage)?;
        configure(&connection)?;
        connection.execute_batch(MIGRATION_1).map_err(storage)?;
        connection.execute_batch(MIGRATION_2).map_err(storage)?;
        connection.execute_batch(MIGRATION_3).map_err(storage)?;
        connection.execute_batch(MIGRATION_4).map_err(storage)?;
        ensure_table_column(
            &connection,
            "mfa_totp_factors",
            "format_version",
            "INTEGER NOT NULL DEFAULT 1",
        )?;
        ensure_table_column(
            &connection,
            "mfa_totp_factors",
            "algorithm",
            "TEXT NOT NULL DEFAULT 'xchacha20_poly1305'",
        )?;
        ensure_table_column(
            &connection,
            "mfa_enrollments",
            "format_version",
            "INTEGER NOT NULL DEFAULT 1",
        )?;
        ensure_table_column(
            &connection,
            "mfa_enrollments",
            "algorithm",
            "TEXT NOT NULL DEFAULT 'xchacha20_poly1305'",
        )?;
        connection.execute_batch(MIGRATION_5).map_err(storage)?;
        connection.execute_batch(MIGRATION_6).map_err(storage)?;
        connection
            .pragma_update(None, "user_version", 6_u32)
            .map_err(storage)?;

        let realm_id = RealmId::new();
        let user_id = UserId::new();
        let now = ts(Utc::now());
        connection.execute(
            "INSERT INTO users(realm_id,id,email,normalized_email,email_verified,password_hash,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
            params![realm_id.to_string(),user_id.to_string(),"owner@example.com","owner@example.com",1_i64,"$argon2id$legacy",now,now],
        ).map_err(storage)?;
        connection.execute(
            "INSERT INTO challenges(realm_id,digest,kind,user_id,expires_at,consumed_at) VALUES(?,?,?,?,?,NULL)",
            params![realm_id.to_string(),vec![9_u8;32],"email_verification",user_id.to_string(),now],
        ).map_err(storage)?;
        drop(connection);

        SqliteMigrator::migrate(&path)?;
        let connection = Connection::open(&path).map_err(storage)?;
        configure(&connection)?;
        let password_not_null: i64 = connection
            .query_row(
                "SELECT \"notnull\" FROM pragma_table_info('users') WHERE name='password_hash'",
                [],
                |row| row.get(0),
            )
            .map_err(storage)?;
        assert_eq!(password_not_null, 0);
        connection.execute(
            "INSERT INTO users(realm_id,id,email,normalized_email,email_verified,password_hash,created_at,updated_at) VALUES(?,?,?,?,?,NULL,?,?)",
            params![realm_id.to_string(),UserId::new().to_string(),"social@example.com","social@example.com",1_i64,now,now],
        ).map_err(storage)?;
        let foreign_key_errors: i64 = connection
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .map_err(storage)?;
        assert_eq!(foreign_key_errors, 0);
        connection
            .execute(
                "DELETE FROM users WHERE realm_id=? AND id=?",
                params![realm_id.to_string(), user_id.to_string()],
            )
            .map_err(storage)?;
        let challenges: i64 = connection
            .query_row("SELECT COUNT(*) FROM challenges", [], |row| row.get(0))
            .map_err(storage)?;
        assert_eq!(challenges, 0);
        Ok(())
    }

    #[test]
    fn legacy_unversioned_sessions_receive_mfa_columns() -> Result<(), AuthError> {
        let directory = tempfile::tempdir().map_err(|_| AuthError::storage_unavailable())?;
        let path = directory.path().join("legacy.db");
        let connection = Connection::open(&path).map_err(storage)?;
        connection
            .execute_batch(
                r#"
                CREATE TABLE users(
                  realm_id TEXT NOT NULL,id TEXT NOT NULL,email TEXT NOT NULL,
                  normalized_email TEXT NOT NULL,email_verified INTEGER NOT NULL,
                  password_hash TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
                  PRIMARY KEY(realm_id,id),UNIQUE(realm_id,normalized_email));
                CREATE TABLE sessions(
                  realm_id TEXT NOT NULL,id TEXT NOT NULL,user_id TEXT NOT NULL,family_id TEXT NOT NULL,
                  device_name TEXT,network_hash TEXT,user_agent TEXT,created_at TEXT NOT NULL,
                  last_seen_at TEXT NOT NULL,expires_at TEXT NOT NULL,revoked_at TEXT,
                  PRIMARY KEY(realm_id,id));
                "#,
            )
            .map_err(storage)?;
        drop(connection);
        SqliteMigrator::migrate(&path)?;
        let connection = Connection::open(&path).map_err(storage)?;
        let mut statement = connection
            .prepare("PRAGMA table_info(sessions)")
            .map_err(storage)?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(storage)?;
        let mut columns = Vec::new();
        for row in rows {
            columns.push(row.map_err(storage)?);
        }
        assert!(
            columns
                .iter()
                .any(|column| column == "authentication_method")
        );
        assert!(
            columns
                .iter()
                .any(|column| column == "second_factor_verified_at")
        );
        Ok(())
    }

    #[test]
    fn migration_four_backfills_audit_and_versions_ciphertext() -> Result<(), AuthError> {
        let directory = tempfile::tempdir().map_err(|_| AuthError::storage_unavailable())?;
        let path = directory.path().join("version-three.db");
        let connection = Connection::open(&path).map_err(storage)?;
        connection.execute_batch(MIGRATION_1).map_err(storage)?;
        connection.execute_batch(MIGRATION_2).map_err(storage)?;
        connection.execute_batch(MIGRATION_3).map_err(storage)?;
        let event_id = EventId::new();
        let realm_id = RealmId::new();
        let user_id = UserId::new();
        let created_at = Utc::now();
        connection.execute(
            "INSERT INTO outbox(id,realm_id,user_id,kind,payload,created_at,delivered_at) VALUES(?,?,?,?,?,?,NULL)",
            params![
                event_id.to_string(),
                realm_id.to_string(),
                user_id.to_string(),
                "mfa_enabled",
                "{}",
                ts(created_at),
            ],
        ).map_err(storage)?;
        connection
            .pragma_update(None, "user_version", 3_u32)
            .map_err(storage)?;
        drop(connection);

        let report = SqliteMigrator::migrate(&path)?;
        assert_eq!(
            report.applied,
            vec![4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
        let store = SqliteAuthStore::open(&path)?;
        let runtime =
            tokio::runtime::Runtime::new().map_err(|_| AuthError::storage_unavailable())?;
        let records = runtime.block_on(store.list_audit_records(realm_id, None, 10))?;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outbox_event_id, Some(event_id));
        assert_eq!(records[0].actor, AuditActor::User(user_id));

        let connection = Connection::open(&path).map_err(storage)?;
        let factor_columns = table_columns(&connection, "mfa_totp_factors")?;
        assert!(
            factor_columns
                .iter()
                .any(|column| column == "format_version")
        );
        assert!(factor_columns.iter().any(|column| column == "algorithm"));
        Ok(())
    }

    #[test]
    fn additive_future_schema_requires_explicit_reader_and_writer_compatibility()
    -> Result<(), AuthError> {
        let directory = tempfile::tempdir().map_err(|_| AuthError::storage_unavailable())?;
        let path = directory.path().join("rolling.db");
        SqliteMigrator::migrate(&path)?;
        let connection = Connection::open(&path).map_err(storage)?;
        connection
            .execute(
                "UPDATE sdk_schema_compatibility SET schema_version=?1,min_reader_version=?2,min_writer_version=?2 WHERE singleton=1",
                params![LATEST_SCHEMA_VERSION + 1, LATEST_SCHEMA_VERSION],
            )
            .map_err(storage)?;
        connection
            .pragma_update(None, "user_version", LATEST_SCHEMA_VERSION + 1)
            .map_err(storage)?;
        drop(connection);
        let _compatible = SqliteAuthStore::open(&path)?;

        let connection = Connection::open(&path).map_err(storage)?;
        connection
            .execute(
                "UPDATE sdk_schema_compatibility SET min_writer_version=? WHERE singleton=1",
                params![LATEST_SCHEMA_VERSION + 1],
            )
            .map_err(storage)?;
        drop(connection);
        assert_eq!(
            SqliteAuthStore::open(&path).err().map(|error| error.code()),
            Some(ErrorCode::SchemaIncompatible)
        );
        Ok(())
    }

    fn table_columns(connection: &Connection, table: &str) -> Result<Vec<String>, AuthError> {
        let mut statement = connection
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(storage)?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(storage)?;
        let mut columns = Vec::new();
        for row in rows {
            columns.push(row.map_err(storage)?);
        }
        Ok(columns)
    }
}
