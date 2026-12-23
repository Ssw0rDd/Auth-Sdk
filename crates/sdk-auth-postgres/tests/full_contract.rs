//! Full authentication, IAM and passkey contracts for PostgreSQL.
//!
//! Every exercise runs as its own test on its own disposable database (see
//! `support`), so they run in parallel and a failure names the exercise.

mod support;

use std::sync::Arc;

use sdk_auth_core::AuthStore;
use sdk_auth_error::AuthError;
use sdk_auth_postgres::PostgresAuthStore;
use sdk_auth_testing::contracts::{
    account as account_contract, auth as auth_contract, federation as federation_contract,
    flow as flow_contract, flow_clock_skew as flow_clock_skew_contract,
    flow_password as flow_password_contract, iam as iam_contract, key_check as key_check_contract,
    passkey as passkey_contract, password_seal as password_seal_contract,
    session as session_contract, throttle as throttle_contract, totp as totp_support,
};
use sdk_auth_types::SecretString;
use support::with_database;

fn shared(store: Arc<PostgresAuthStore>) -> Arc<dyn AuthStore> {
    store
}

/// One test per shared exercise: `name => |store, database| body`.
macro_rules! contract_tests {
    ($($name:ident => |$store:ident, $database:ident| $body:expr;)+) => {$(
        #[tokio::test]
        async fn $name() -> Result<(), AuthError> {
            with_database(async |$store: Arc<PostgresAuthStore>, $database: &support::TestDatabase| {
                let _ = &$database;
                $body.await
            })
            .await
        }
    )+};
}

contract_tests! {
    revoke_other_sessions => |store, database| account_contract::exercise_revoke_other_sessions(shared(store));
    account_block => |store, database| account_contract::exercise_account_block(shared(store));
    account_deletion => |store, database| account_contract::exercise_account_deletion(shared(store));
    email_change => |store, database| account_contract::exercise_email_change(shared(store));
    new_password_closes_email_change => |store, database| {
        account_contract::exercise_new_password_closes_email_change(shared(store))
    };
    security_events => |store, database| account_contract::exercise_security_events(shared(store));
    passwordless_account => |store, database| {
        account_contract::exercise_passwordless_account(store.clone(), store)
    };
    session_issued_after_floor => |store, database| auth_contract::restore_floor(store);
    trusted_device_floor => |store, database| auth_contract::trusted_device_floor(store);
    auth_contract_core => |store, database| async {
        auth_contract::exercise_contract(auth_contract::service(shared(store))?).await
    };
    mfa_contract => |store, database| auth_contract::exercise_mfa_contract(shared(store));
    vault_rewrap => |store, database| auth_contract::exercise_vault_rewrap(shared(store));
    mfa_management => |store, database| auth_contract::exercise_mfa_management(shared(store));
    email_otp => |store, database| auth_contract::exercise_email_otp(store.clone(), store);
    password_reset_retires_email_otp => |store, database| {
        auth_contract::exercise_password_reset_retires_email_otp(store.clone(), store)
    };
    email_otp_ends_unproven_access => |store, database| {
        auth_contract::exercise_email_otp_ends_unproven_access(store.clone(), store)
    };
    password_change_retires_email_otp => |store, database| {
        auth_contract::exercise_password_change_retires_email_otp(store.clone(), store)
    };
    password_rejected_order => |store, database| {
        auth_contract::exercise_password_rejected_order(shared(store))
    };
    password_reset_races_email_otp => |store, database| {
        auth_contract::exercise_password_reset_races_email_otp(store.clone(), store)
    };
    enrolled_totp_blocks_email_otp => |store, database| {
        auth_contract::exercise_enrolled_totp_blocks_email_otp(store.clone(), store)
    };
    reissue_keeps_stored_recipient => |store, database| {
        auth_contract::exercise_reissue_keeps_stored_recipient(store)
    };
    concurrent_reissue_keeps_one_secret => |store, database| {
        auth_contract::exercise_concurrent_reissue_keeps_one_secret(store)
    };
    session_revocation_race => |store, database| {
        auth_contract::exercise_session_revocation_race(shared(store))
    };
    revoking_a_compromised_password_ends_sessions_and_pending_challenges => |store, database| {
        auth_contract::exercise_revoke_compromised_password_access(shared(store))
    };
    a_stale_revision_revokes_nothing => |store, database| {
        auth_contract::exercise_compromised_access_with_a_stale_revision(shared(store))
    };
    root_keys_are_recognized => |store, database| {
        key_check_contract::exercise_root_keys_are_recognized(store)
    };
    one_key_wins_a_generation => |store, database| {
        key_check_contract::exercise_one_key_wins_a_generation(store)
    };
    key_backups_are_verified => |store, database| {
        key_check_contract::exercise_backups_are_verified(store)
    };
    a_hash_belongs_to_its_account => |store, database| {
        password_seal_contract::exercise_a_hash_belongs_to_its_account(store)
    };
    legacy_hashes_are_sealed_at_login => |store, database| {
        password_seal_contract::exercise_legacy_hashes_are_sealed_at_login(store)
    };
    sealed_passwords_follow_the_key => |store, database| {
        password_seal_contract::exercise_sealed_passwords_follow_the_key(store)
    };
    session_idle_timeout => |store, database| {
        session_contract::exercise_session_idle_timeout(shared(store))
    };
    refresh_reuse_grace => |store, database| {
        session_contract::exercise_refresh_reuse_grace(shared(store))
    };
    refresh_reuse_without_grace => |store, database| {
        session_contract::exercise_refresh_reuse_without_grace(shared(store))
    };
    refresh_last_seen_under_skew => |store, database| {
        session_contract::exercise_refresh_last_seen_under_skew(shared(store))
    };
    access_touch_under_skew => |store, database| {
        session_contract::exercise_access_touch_under_skew(shared(store))
    };
    refresh_reuse_grace_under_skew => |store, database| {
        session_contract::exercise_refresh_reuse_grace_under_skew(shared(store))
    };
    parallel_refresh_single_winner => |store, database| {
        session_contract::exercise_parallel_refresh_single_winner(shared(store))
    };
    purge_expired => |store, database| session_contract::exercise_purge_expired(shared(store));
    logout_with_expired_access => |store, database| {
        session_contract::exercise_logout_with_expired_access(shared(store))
    };
    federation => |store, database| federation_contract::federation_contract(store);
    flow => |store, database| flow_contract::exercise(store);
    flow_password => |store, database| async {
        let peer = database.connect().await?;
        let result = flow_password_contract::exercise(store, Arc::clone(&peer)).await;
        peer.close().await;
        result
    };
    flow_clock_skew => |store, database| async {
        let peer = database.connect().await?;
        let result = flow_clock_skew_contract::exercise(store, Arc::clone(&peer)).await;
        peer.close().await;
        result
    };
    iam => |store, database| iam_contract::exercise(store);
    iam_blocked_owner_key => |store, database| iam_contract::exercise_blocked_owner_key(store);
    iam_bootstrap_race => |store, database| iam_contract::bootstrap_race(store);
    iam_rotation_keeps_the_first_deadline => |store, database| {
        iam_contract::exercise_rotation_keeps_the_first_deadline(store)
    };
    iam_reserved_permissions_need_a_holder => |store, database| {
        iam_contract::exercise_reserved_permissions_need_a_holder(store)
    };
    iam_last_owner_stays => |store, database| iam_contract::exercise_last_owner_stays(store);
    passkey => |store, database| passkey_contract::exercise(store);
    email_otp_ends_unproven_totp => |store, database| {
        auth_contract::exercise_email_otp_ends_unproven_totp(store.clone(), store)
    };
    email_otp_ends_unproven_passkey => |store, database| {
        passkey_contract::exercise_email_otp_ends_unproven_passkey(store)
    };
    throttle_pair_lock_spares_other_networks => |store, database| {
        throttle_contract::exercise_pair_lock_spares_other_networks(shared(store))
    };
    throttle_account_key_is_progressive => |store, database| {
        throttle_contract::exercise_account_key_is_progressive(shared(store))
    };
    throttle_trusted_device_skips_account_key => |store, database| {
        throttle_contract::exercise_trusted_device_skips_account_key(shared(store))
    };
    throttle_second_factor_budget_spans_challenges => |store, database| {
        throttle_contract::exercise_second_factor_budget_spans_challenges(shared(store))
    };
    throttle_delivery_per_address => |store, database| {
        throttle_contract::exercise_delivery_is_throttled_per_address(shared(store))
    };
    throttle_signup_per_network => |store, database| {
        throttle_contract::exercise_signup_is_throttled_per_network(shared(store))
    };
    throttle_attempts_match_reference => |store, database| {
        throttle_contract::exercise_attempts_match_reference(store)
    };
    federated_link_takes_user_before_challenge => |store, database| federated_link_lock_order(store);
    session_commit_boundary => |store, database| commit_boundary_failure(store, database.url());
    mfa_commit_boundary => |store, database| mfa_commit_boundary_failure(store, database.url());
    email_otp_commit_boundary => |store, database| {
        email_otp_commit_boundary_failure(store, database.url())
    };
    federation_commit_boundary => |store, database| {
        federation_commit_boundary_failure(store, database.url())
    };
    passkey_commit_boundary => |store, database| {
        passkey_commit_boundary_failure(store, database.url())
    };
}

/// `begin_federated_link` and `complete_federated_link` for one account
/// both take the user row before the link challenge. Before that order was
/// shared, a begin holding the user waited for the challenge a concurrent
/// complete held, which waited for the user: PostgreSQL error 40P01.
async fn federated_link_lock_order(store: Arc<PostgresAuthStore>) -> Result<(), AuthError> {
    use chrono::{Duration, Utc};
    use sdk_auth_core::{
        CompleteFederatedLink, FederatedIdentityKey, FederationStore, PendingFederatedLink,
        RegisterRequest,
    };
    use sdk_auth_crypto::digest_token_text;
    use sdk_auth_types::{AuditRecord, AuthEventKind, EmailAddress, FederatedIdentityId, RealmId};

    let auth = auth_contract::service(store.clone())?;
    let realm_id = RealmId::new();
    let email = "link-race@example.com";
    let user_id = auth
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?
        .user
        .id;
    let verified_email = EmailAddress::parse(email)?;
    for round in 0..24 {
        let now = Utc::now();
        let pending = |token: &str| PendingFederatedLink {
            realm_id,
            digest: digest_token_text(&SecretString::new(token)),
            user_id,
            identity_id: FederatedIdentityId::new(),
            provider_id: "google".to_owned(),
            identity: FederatedIdentityKey {
                issuer: "https://accounts.google.com".to_owned(),
                subject: format!("link-race-{round}"),
            },
            verified_email: verified_email.clone(),
            expires_at: now + Duration::minutes(10),
            created_at: now,
        };
        let first = format!("link-race-first-{round}");
        store.begin_federated_link(pending(&first)).await?;
        let complete = store.complete_federated_link(CompleteFederatedLink {
            realm_id,
            digest: digest_token_text(&SecretString::new(first.as_str())),
            user_id,
            now,
            audit: AuditRecord::succeeded_user_action(
                realm_id,
                user_id,
                AuthEventKind::FederatedIdentityLinked,
                now,
            ),
        });
        // A second begin for the same subject replaces the unconsumed challenge.
        let again = store.begin_federated_link(pending(&format!("link-race-second-{round}")));
        let (completed, begun) = tokio::join!(complete, again);
        // Either side may win; neither may fail.
        completed?;
        begun?;
    }
    Ok(())
}

/// A failure raised at `COMMIT` time must undo the Flow transition and the
/// session together. A deferred constraint trigger fires only when the
/// transaction commits, after every statement has succeeded, so this is the
/// commit boundary rather than an earlier statement failure.
async fn commit_boundary_failure(
    store: Arc<PostgresAuthStore>,
    database_url: &str,
) -> Result<(), AuthError> {
    use chrono::{Duration, Utc};
    use sdk_auth_core::{
        AuthFlow, AuthFlowIntent, AuthFlowStatus, AuthFlowStep, AuthFlowStore, LoginRequest,
        PrimaryAuthMethod, RegisterRequest,
    };
    use sdk_auth_types::RealmId;

    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect(database_url)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    let remove_trigger = async |pool: &sqlx::PgPool| {
        sqlx::query("DROP TRIGGER IF EXISTS sdk_auth_fail_commit ON sessions")
            .execute(pool)
            .await
            .map_err(|_| AuthError::storage_unavailable())?;
        sqlx::query("DROP FUNCTION IF EXISTS sdk_auth_fail_commit()")
            .execute(pool)
            .await
            .map_err(|_| AuthError::storage_unavailable())
    };
    // Self-heal a trigger left behind by an earlier interrupted run.
    remove_trigger(&pool).await?;

    let auth = auth_contract::service(store.clone())?;
    let realm_id = RealmId::new();
    let registration = auth
        .register(RegisterRequest {
            realm_id,
            email: "commit-boundary@example.test".to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    auth.verify_email(
        realm_id,
        &SecretString::new(registration.verification.token.expose_secret()),
    )
    .await?;
    let now = Utc::now();
    let flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![AuthFlowStep::VerifyPrimary {
            methods: vec![PrimaryAuthMethod::Password],
        }],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(flow.clone()).await?;

    sqlx::query(
        "CREATE FUNCTION sdk_auth_fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected commit failure'; END $$",
    )
    .execute(&pool)
    .await
    .map_err(|_| AuthError::storage_unavailable())?;
    sqlx::query(
        "CREATE CONSTRAINT TRIGGER sdk_auth_fail_commit AFTER INSERT ON sessions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sdk_auth_fail_commit()",
    )
    .execute(&pool)
    .await
    .map_err(|_| AuthError::storage_unavailable())?;

    // The idempotent path is the one that writes the receipt inside the same
    // transaction as the session and the Flow transition.
    let retry_key = SecretString::new("commit-boundary-retry-key-with-32-plus-bytes");
    let login = LoginRequest {
        realm_id,
        email: "commit-boundary@example.test".to_owned(),
        password: SecretString::new("correct horse battery staple"),
        remember_me: false,
        trusted_device_token: None,
        device: sdk_auth_types::DeviceContext::default(),
        device_token: None,
    };
    let failed = auth
        .login_in_flow_idempotent(login, flow.id(), 0, &retry_key)
        .await;
    // Drop the trigger before asserting, so a failed assertion cannot leave it
    // installed for the next run.
    remove_trigger(&pool).await?;
    assert!(
        failed.is_err(),
        "a commit-time failure must not return a session"
    );

    let stored = store
        .find_auth_flow(realm_id, flow.id())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(stored.status(), AuthFlowStatus::Pending);
    assert_eq!(stored.revision(), 0);
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id=$1")
        .bind(registration.user.id.as_uuid())
        .fetch_one(&pool)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(
        sessions, 0,
        "the rolled-back commit must not leave a session"
    );
    let receipts: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_flow_receipts WHERE flow_id=$1")
            .bind(flow.id().as_uuid())
            .fetch_one(&pool)
            .await
            .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(
        receipts, 0,
        "the rolled-back commit must not leave a receipt"
    );

    // The same proof succeeds once nothing fails at commit time. The receipt
    // was rolled back, so this is a fresh commit, not a replay.
    let recovered = auth
        .login_in_flow_idempotent(
            LoginRequest {
                realm_id,
                email: "commit-boundary@example.test".to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                trusted_device_token: None,
                device: sdk_auth_types::DeviceContext::default(),
                device_token: None,
            },
            flow.id(),
            0,
            &retry_key,
        )
        .await?;
    assert!(matches!(
        recovered,
        sdk_auth_core::LoginOutcome::Authenticated(_)
    ));
    pool.close().await;
    Ok(())
}

/// The MFA password step commits a challenge, and the proof step commits the
/// session, the factor counter and the receipt. A deferred trigger on each
/// table fails that commit after every statement has succeeded.
async fn mfa_commit_boundary_failure(
    store: Arc<PostgresAuthStore>,
    database_url: &str,
) -> Result<(), AuthError> {
    use chrono::{Duration, Utc};
    use sdk_auth_core::{
        AuthFlow, AuthFlowIntent, AuthFlowStatus, AuthFlowStep, AuthFlowStore,
        BeginTotpEnrollmentRequest, CompleteLoginRequest, ConfirmTotpEnrollmentRequest,
        LoginOutcome, LoginRequest, MfaStore, PrimaryAuthMethod, RegisterRequest,
        SecondFactorMethod, SecondFactorProof,
    };
    use sdk_auth_types::RealmId;

    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect(database_url)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    disarm_commit_failure(&pool, "mfa_login_challenges").await?;
    disarm_commit_failure(&pool, "sessions").await?;

    let auth = auth_contract::service(store.clone())?;
    let realm_id = RealmId::new();
    let email = "mfa-commit-boundary@example.test";
    let registration = auth
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    auth.verify_email(
        realm_id,
        &SecretString::new(registration.verification.token.expose_secret()),
    )
    .await?;
    let login_request = || LoginRequest {
        realm_id,
        email: email.to_owned(),
        password: SecretString::new("correct horse battery staple"),
        remember_me: false,
        trusted_device_token: None,
        device: sdk_auth_types::DeviceContext::default(),
        device_token: None,
    };
    let enrolled = auth.login(login_request()).await?;
    let LoginOutcome::Authenticated(enrolled) = enrolled else {
        return Err(AuthError::storage_unavailable());
    };
    let access = enrolled.tokens.access_token.expose_secret().to_owned();
    let enrollment = auth
        .begin_totp_enrollment(BeginTotpEnrollmentRequest {
            realm_id,
            access_token: SecretString::new(access.clone()),
            password: SecretString::new("correct horse battery staple"),
            issuer: "SDK Auth Commit Boundary".to_owned(),
        })
        .await?;
    let enrollment_code = totp_support::test_totp(
        enrollment.base32_secret.expose_secret(),
        Utc::now().timestamp(),
    )?;
    auth.confirm_totp_enrollment(ConfirmTotpEnrollmentRequest {
        realm_id,
        access_token: SecretString::new(access),
        enrollment_id: enrollment.id,
        code: SecretString::new(enrollment_code),
        trust_current_device: false,
    })
    .await?;
    let factor = store
        .find_totp_factor(realm_id, registration.user.id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    let current_counter =
        u64::try_from(Utc::now().timestamp()).map_err(|_| AuthError::crypto_failure())? / 30;
    let fresh_counter =
        current_counter.max(factor.last_accepted_counter.unwrap_or(0).saturating_add(1));
    let login_code = totp_support::test_totp(
        enrollment.base32_secret.expose_secret(),
        i64::try_from(fresh_counter.saturating_mul(30)).map_err(|_| AuthError::crypto_failure())?,
    )?;

    let now = Utc::now();
    let flow = AuthFlow::new(
        realm_id,
        AuthFlowIntent::SignIn,
        vec![
            AuthFlowStep::VerifyPrimary {
                methods: vec![PrimaryAuthMethod::Password],
            },
            AuthFlowStep::VerifySecondFactor {
                methods: vec![SecondFactorMethod::Totp],
            },
        ],
        now,
        now + Duration::minutes(5),
    )?;
    store.create_auth_flow(flow.clone()).await?;
    let primary_key = SecretString::new("mfa-primary-boundary-retry-key-32-plus-bytes");

    arm_commit_failure(&pool, "mfa_login_challenges").await?;
    let failed_primary = auth
        .login_in_flow_idempotent(login_request(), flow.id(), 0, &primary_key)
        .await;
    disarm_commit_failure(&pool, "mfa_login_challenges").await?;
    assert!(
        failed_primary.is_err(),
        "a commit-time failure must not issue an MFA challenge"
    );
    let stored = store
        .find_auth_flow(realm_id, flow.id())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(stored.status(), AuthFlowStatus::Pending);
    assert_eq!(stored.revision(), 0);
    let challenges: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mfa_login_challenges WHERE user_id=$1")
            .bind(registration.user.id.as_uuid())
            .fetch_one(&pool)
            .await
            .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(
        challenges, 0,
        "the rolled-back commit must not leave a challenge"
    );
    let primary_receipts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_flow_receipts WHERE flow_id=$1 AND operation='password_primary'",
    )
    .bind(flow.id().as_uuid())
    .fetch_one(&pool)
    .await
    .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(primary_receipts, 0);

    let challenged = auth
        .login_in_flow_idempotent(login_request(), flow.id(), 0, &primary_key)
        .await?;
    let LoginOutcome::SecondFactorRequired(challenged) = challenged else {
        return Err(AuthError::storage_unavailable());
    };
    let challenge_token = challenged.token.expose_secret().to_owned();
    let sessions_before: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id=$1")
        .bind(registration.user.id.as_uuid())
        .fetch_one(&pool)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    let counter_before = store
        .find_totp_factor(realm_id, registration.user.id)
        .await?
        .ok_or_else(AuthError::storage_unavailable)?
        .last_accepted_counter;

    let completion = || CompleteLoginRequest {
        realm_id,
        challenge_token: SecretString::new(challenge_token.clone()),
        proof: SecondFactorProof::Totp(SecretString::new(login_code.clone())),
        trust_device: false,
    };
    let completion_key = SecretString::new("mfa-commit-boundary-retry-key-with-32-plus-bytes");
    arm_commit_failure(&pool, "sessions").await?;
    let failed_completion = auth
        .complete_login_in_flow_idempotent(completion(), flow.id(), 1, &completion_key)
        .await;
    disarm_commit_failure(&pool, "sessions").await?;
    assert!(
        failed_completion.is_err(),
        "a commit-time failure must not create the MFA session"
    );
    let stored = store
        .find_auth_flow(realm_id, flow.id())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(stored.status(), AuthFlowStatus::Pending);
    assert_eq!(stored.revision(), 1);
    let sessions_after: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id=$1")
        .bind(registration.user.id.as_uuid())
        .fetch_one(&pool)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(sessions_after, sessions_before);
    let completion_receipts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_flow_receipts WHERE flow_id=$1 AND operation='mfa_completion'",
    )
    .bind(flow.id().as_uuid())
    .fetch_one(&pool)
    .await
    .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(completion_receipts, 0);
    assert_eq!(
        store
            .find_totp_factor(realm_id, registration.user.id)
            .await?
            .ok_or_else(AuthError::storage_unavailable)?
            .last_accepted_counter,
        counter_before,
        "the rolled-back commit must not consume the TOTP counter"
    );

    auth.complete_login_in_flow_idempotent(completion(), flow.id(), 1, &completion_key)
        .await?;
    let stored = store
        .find_auth_flow(realm_id, flow.id())
        .await?
        .ok_or_else(AuthError::storage_unavailable)?;
    assert_eq!(stored.status(), AuthFlowStatus::Completed);
    pool.close().await;
    Ok(())
}

/// Completing an email code inserts the user, consumes the challenge and
/// creates the session in one commit. A deferred trigger on `sessions` must
/// undo all three, and the same code must then succeed.
async fn email_otp_commit_boundary_failure(
    store: Arc<PostgresAuthStore>,
    database_url: &str,
) -> Result<(), AuthError> {
    use sdk_auth_core::{
        AuthConfig, AuthService, AuthStore, CompleteEmailOtpRequest, EmailOtpMode, EmailOtpStore,
        RequestEmailOtpRequest,
    };
    use sdk_auth_crypto::{
        Argon2PasswordEngine, Blake3EmailOtpEngine, OsTokenGenerator, VaultKey, XChaCha20Vault,
    };
    use sdk_auth_types::{DeviceContext, RealmId, SecretBytes};

    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect(database_url)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    disarm_commit_failure(&pool, "sessions").await?;

    let auth_store: Arc<dyn AuthStore> = store.clone();
    let otp_store: Arc<dyn EmailOtpStore> = store.clone();
    let config = AuthConfig {
        email_otp_mode: EmailOtpMode::SignInOrSignUp,
        ..AuthConfig::default()
    };
    let auth = AuthService::builder()
        .store(auth_store)
        .email_otp_store(otp_store)
        .email_otp_engine(Arc::new(Blake3EmailOtpEngine::new(SecretBytes::new(
            vec![0x33; 32],
        ))?))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "test-v1",
            vec![VaultKey::new("test-v1", SecretBytes::new(vec![0x5A; 32]))?],
        )?))
        .config(config)
        .build()?;
    let realm_id = RealmId::new();
    let email = "otp-commit-boundary@example.test";
    let requested = auth
        .request_email_otp(RequestEmailOtpRequest {
            realm_id,
            email: email.to_owned(),
            network_hash: None,
            device_hash: None,
        })
        .await?;
    let code = requested
        .delivery
        .ok_or_else(AuthError::storage_unavailable)?
        .code
        .expose_secret()
        .to_owned();
    let complete = || CompleteEmailOtpRequest {
        realm_id,
        email: email.to_owned(),
        code: SecretString::new(code.clone()),
        remember_me: false,
        device: DeviceContext::default(),
    };

    arm_commit_failure(&pool, "sessions").await?;
    let failed = auth.complete_email_otp(complete()).await;
    disarm_commit_failure(&pool, "sessions").await?;
    assert!(
        failed.is_err(),
        "a commit-time failure must not create the email-otp session"
    );
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE normalized_email=$1")
        .bind(email)
        .fetch_one(&pool)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(
        users, 0,
        "the rolled-back commit must not leave the new user"
    );
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM email_otp_challenges WHERE normalized_email=$1 AND consumed_at IS NULL",
    )
    .bind(email)
    .fetch_one(&pool)
    .await
    .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(
        pending, 1,
        "the rolled-back commit must keep the code usable"
    );

    let authenticated = auth.complete_email_otp(complete()).await?;
    assert!(authenticated.user.email_verified);
    assert_eq!(
        authenticated.session.authentication_method,
        sdk_auth_types::AuthenticationMethod::EmailOtp
    );
    pool.close().await;
    Ok(())
}

/// Registering from an authoritative provider proof inserts the user, the
/// identity and the session in one commit.
async fn federation_commit_boundary_failure(
    store: Arc<PostgresAuthStore>,
    database_url: &str,
) -> Result<(), AuthError> {
    use sdk_auth_core::{
        AuthConfig, AuthService, AuthStore, BeginFederatedLoginRequest, EmailEvidenceGrade,
        FederatedLoginOutcome, FederationConfig, FederationService, FederationStore,
        VerifiedFederatedClaims,
    };
    use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
    use sdk_auth_types::{DeviceContext, RealmId, SecretBytes};

    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect(database_url)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    disarm_commit_failure(&pool, "sessions").await?;

    let auth = Arc::new(
        AuthService::builder()
            .store(store.clone() as Arc<dyn AuthStore>)
            .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
            .token_generator(Arc::new(OsTokenGenerator))
            .secret_vault(Arc::new(XChaCha20Vault::new(
                "test-v1",
                vec![VaultKey::new("test-v1", SecretBytes::new(vec![0x5A; 32]))?],
            )?))
            .config(AuthConfig::default())
            .build()?,
    );
    let federation = FederationService::new(
        Arc::clone(&auth),
        store.clone() as Arc<dyn FederationStore>,
        Arc::new(OsTokenGenerator),
        FederationConfig::default(),
    )?;
    let realm_id = RealmId::new();
    let email = "federation-commit-boundary@example.test";
    let subject = "federation-commit-boundary-subject";
    let request = || BeginFederatedLoginRequest {
        realm_id,
        device: DeviceContext::default(),
        remember_me: false,
        claims: VerifiedFederatedClaims {
            provider_id: "github".to_owned(),
            issuer: "https://github.com".to_owned(),
            subject: subject.to_owned(),
            email: Some(email.to_owned()),
            email_evidence: EmailEvidenceGrade::Authoritative,
        },
    };

    arm_commit_failure(&pool, "sessions").await?;
    let failed = federation.begin_verified_login(request()).await;
    disarm_commit_failure(&pool, "sessions").await?;
    assert!(
        failed.is_err(),
        "a commit-time failure must not create the federated session"
    );
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE normalized_email=$1")
        .bind(email)
        .fetch_one(&pool)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(users, 0, "the rolled-back commit must not leave the user");
    let identities: i64 =
        sqlx::query_scalar("SELECT count(*) FROM federated_identities WHERE subject=$1")
            .bind(subject)
            .fetch_one(&pool)
            .await
            .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(
        identities, 0,
        "the rolled-back commit must not leave the identity"
    );
    let outbox: i64 = sqlx::query_scalar("SELECT count(*) FROM outbox WHERE realm_id=$1")
        .bind(realm_id.as_uuid())
        .fetch_one(&pool)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(
        outbox, 0,
        "the rolled-back commit must not leave an outbox event"
    );

    let authenticated = federation.begin_verified_login(request()).await?;
    assert!(matches!(
        authenticated,
        FederatedLoginOutcome::Authenticated(_)
    ));
    pool.close().await;
    Ok(())
}

/// Runs `finish` while another transaction holds the account and then runs
/// `close` on `id`, as the first code sign-in of an unproven address does.
/// Returns how `finish` was refused: it must wait for the account and hold
/// nothing meanwhile, or PostgreSQL reports a deadlock instead.
async fn finish_while_closing<T>(
    pool: &sqlx::PgPool,
    user_id: sdk_auth_types::UserId,
    (close, id): (&'static str, uuid::Uuid),
    finish: impl Future<Output = Result<T, AuthError>>,
) -> Result<Option<sdk_auth_error::ErrorCode>, AuthError> {
    let storage = |_| AuthError::storage_unavailable();
    let mut closing = pool.begin().await.map_err(storage)?;
    sqlx::query("SELECT 1 FROM users WHERE id=$1 FOR NO KEY UPDATE")
        .bind(user_id.as_uuid())
        .execute(&mut *closing)
        .await
        .map_err(storage)?;
    let close = async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        sqlx::query(close)
            .bind(id)
            .execute(&mut *closing)
            .await
            .map_err(storage)?;
        closing.commit().await.map_err(storage)
    };
    let (finished, closed) = tokio::join!(finish, close);
    closed?;
    Ok(finished.err().map(|error| error.code()))
}

/// Finishing a passkey login updates the credential and inserts the session
/// in one commit. The credential id is outside the shared contract's ids.
async fn passkey_commit_boundary_failure(
    store: Arc<PostgresAuthStore>,
    database_url: &str,
) -> Result<(), AuthError> {
    use sdk_auth_core::{
        AuthConfig, Authentication, AuthenticatorManagementProof, BeginPasskeyLoginRequest,
        BeginPasskeyRegistrationRequest, FinishPasskeyLoginRequest,
        FinishPasskeyRegistrationRequest, LoginOutcome, LoginRequest, PasskeyStore,
        RegisterRequest, SdkAuth, VersionedPasskeyCredential, WebAuthnAuthenticationResult,
        WebAuthnCeremony, WebAuthnEngine, WebAuthnProviderMetadata, WebAuthnRegistrationResult,
    };
    use sdk_auth_crypto::{Argon2PasswordEngine, OsTokenGenerator, VaultKey, XChaCha20Vault};
    use sdk_auth_error::ErrorCode;
    use sdk_auth_types::{DeviceContext, RealmId, SecretBytes, UserId};

    struct BoundaryWebAuthn;
    impl WebAuthnEngine for BoundaryWebAuthn {
        fn metadata(&self) -> WebAuthnProviderMetadata {
            WebAuthnProviderMetadata {
                provider_id: "commit-boundary-passkey".to_owned(),
                state_format: 1,
                credential_format: 1,
            }
        }
        fn start_registration(
            &self,
            _realm_id: RealmId,
            _user_id: UserId,
            _user_name: &str,
            _display_name: &str,
            _existing: &[VersionedPasskeyCredential],
        ) -> Result<WebAuthnCeremony, AuthError> {
            Ok(WebAuthnCeremony {
                public_options_json: "{\"publicKey\":{}}".to_owned(),
                provider_id: "commit-boundary-passkey".to_owned(),
                state_format: 1,
                state: b"registration-state".to_vec(),
            })
        }
        fn finish_registration(
            &self,
            _realm_id: RealmId,
            _response_json: &str,
            state: &[u8],
            state_format: u16,
        ) -> Result<WebAuthnRegistrationResult, AuthError> {
            if state != b"registration-state" || state_format != 1 {
                return Err(AuthError::invalid_credentials());
            }
            Ok(WebAuthnRegistrationResult {
                credential_id: vec![0x5B; 32],
                provider_id: "commit-boundary-passkey".to_owned(),
                credential_format: 1,
                credential_blob: vec![0x5B, 0],
            })
        }
        fn start_authentication(
            &self,
            _realm_id: RealmId,
            credentials: &[VersionedPasskeyCredential],
        ) -> Result<WebAuthnCeremony, AuthError> {
            if credentials.is_empty() {
                return Err(AuthError::invalid_credentials());
            }
            Ok(WebAuthnCeremony {
                public_options_json: "{\"publicKey\":{}}".to_owned(),
                provider_id: "commit-boundary-passkey".to_owned(),
                state_format: 1,
                state: b"authentication-state".to_vec(),
            })
        }
        fn finish_authentication(
            &self,
            _realm_id: RealmId,
            _response_json: &str,
            state: &[u8],
            state_format: u16,
            credentials: &[VersionedPasskeyCredential],
        ) -> Result<WebAuthnAuthenticationResult, AuthError> {
            if state != b"authentication-state" || state_format != 1 {
                return Err(AuthError::invalid_credentials());
            }
            let credential = credentials
                .iter()
                .find(|value| value.credential_id == vec![0x5B; 32])
                .ok_or_else(AuthError::invalid_credentials)?;
            Ok(WebAuthnAuthenticationResult {
                credential_id: credential.credential_id.clone(),
                provider_id: "commit-boundary-passkey".to_owned(),
                credential_format: 1,
                credential_blob: vec![0x5B, 1],
                signature_counter: 1,
                user_verified: true,
                backup_eligible: true,
                backed_up: true,
            })
        }
    }

    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect(database_url)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    disarm_commit_failure(&pool, "sessions").await?;
    let sdk = SdkAuth::builder()
        .store(Arc::clone(&store))
        .passkey_store(store.clone() as Arc<dyn PasskeyStore>)
        .webauthn_engine(Arc::new(BoundaryWebAuthn))
        .password_engine(Arc::new(Argon2PasswordEngine::recommended()?))
        .token_generator(Arc::new(OsTokenGenerator))
        .secret_vault(Arc::new(XChaCha20Vault::new(
            "test-v1",
            vec![VaultKey::new("test-v1", SecretBytes::new(vec![0xA5; 32]))?],
        )?))
        .auth_config(AuthConfig::default())
        .build()?;
    let realm_id = RealmId::new();
    let email = "passkey-commit-boundary@example.test";
    let registration = sdk
        .identity()
        .register(RegisterRequest {
            realm_id,
            email: email.to_owned(),
            password: SecretString::new("correct horse battery staple"),
            device: Default::default(),
        })
        .await?;
    sdk.identity()
        .verify_email(
            realm_id,
            &SecretString::new(registration.verification.token.expose_secret()),
        )
        .await?;
    let sign_in = async || {
        let outcome = sdk
            .authentication()
            .login(LoginRequest {
                realm_id,
                email: email.to_owned(),
                password: SecretString::new("correct horse battery staple"),
                remember_me: false,
                trusted_device_token: None,
                device: DeviceContext::default(),
                device_token: None,
            })
            .await?;
        let LoginOutcome::Authenticated(authenticated) = outcome else {
            return Err(AuthError::storage_unavailable());
        };
        Ok(authenticated)
    };
    let logged_in = sign_in().await?;
    let ending = sign_in().await?;
    let user_id = logged_in.user.id;
    let passkeys = sdk.passkeys().ok_or_else(AuthError::storage_unavailable)?;
    let register = async |session: &Authentication, closing: Option<(&'static str, uuid::Uuid)>| {
        let access = session.tokens.access_token.expose_secret();
        let started = passkeys
            .begin_registration(BeginPasskeyRegistrationRequest {
                realm_id,
                access_token: SecretString::new(access),
                label: "Commit boundary".to_owned(),
                proof: AuthenticatorManagementProof::Password {
                    password: SecretString::new("correct horse battery staple"),
                    second_factor: None,
                },
            })
            .await?;
        let finish = passkeys.finish_registration(FinishPasskeyRegistrationRequest {
            realm_id,
            access_token: SecretString::new(access),
            ceremony_token: SecretString::new(started.ceremony_token.expose_secret()),
            response_json: "{\"id\":1}".to_owned(),
        });
        if let Some(closing) = closing {
            finish_while_closing(&pool, user_id, closing, finish).await
        } else {
            finish.await.map(|_| None)
        }
    };
    let ceremonies = (
        "UPDATE passkey_ceremonies SET consumed_at=now() WHERE user_id=$1 AND consumed_at IS NULL",
        user_id.as_uuid(),
    );
    // The clean-up may miss a ceremony started meanwhile, never the session.
    let session = (
        "UPDATE sessions SET revoked_at=now() WHERE id=$1",
        ending.session.id.as_uuid(),
    );
    assert_eq!(
        register(&ending, Some(ceremonies)).await?,
        Some(ErrorCode::TokenReused)
    );
    assert_eq!(
        register(&ending, Some(session)).await?,
        Some(ErrorCode::InvalidCredentials)
    );
    assert_eq!(register(&logged_in, None).await?, None);
    let late = passkeys
        .begin_login(BeginPasskeyLoginRequest {
            realm_id,
            email: email.to_owned(),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await?;
    let finish = passkeys.finish_login(FinishPasskeyLoginRequest {
        realm_id,
        ceremony_token: SecretString::new(late.ceremony_token.expose_secret()),
        response_json: "{\"credential\":1,\"counter\":1}".to_owned(),
    });
    assert_eq!(
        finish_while_closing(&pool, user_id, ceremonies, finish).await?,
        Some(ErrorCode::TokenReused)
    );
    let login = passkeys
        .begin_login(BeginPasskeyLoginRequest {
            realm_id,
            email: email.to_owned(),
            remember_me: false,
            device: DeviceContext::default(),
        })
        .await?;
    let ceremony = login.ceremony_token.expose_secret().to_owned();
    let sessions_before: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id=$1")
        .bind(logged_in.user.id.as_uuid())
        .fetch_one(&pool)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    let finish = || FinishPasskeyLoginRequest {
        realm_id,
        ceremony_token: SecretString::new(ceremony.clone()),
        response_json: "{\"credential\":1,\"counter\":1}".to_owned(),
    };

    arm_commit_failure(&pool, "sessions").await?;
    let failed = passkeys.finish_login(finish()).await;
    disarm_commit_failure(&pool, "sessions").await?;
    assert!(
        failed.is_err(),
        "a commit-time failure must not create the passkey session"
    );
    let sessions_after: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id=$1")
        .bind(logged_in.user.id.as_uuid())
        .fetch_one(&pool)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(sessions_after, sessions_before);
    let counter: i64 = sqlx::query_scalar(
        "SELECT signature_counter FROM passkey_credentials WHERE credential_id=$1",
    )
    .bind(vec![0x5B_u8; 32])
    .fetch_one(&pool)
    .await
    .map_err(|_| AuthError::storage_unavailable())?;
    assert_eq!(
        counter, 0,
        "the rolled-back commit must not advance the counter"
    );

    let authenticated = passkeys.finish_login(finish()).await?;
    assert!(authenticated.session.assurance().phishing_resistant);
    pool.close().await;
    Ok(())
}

async fn arm_commit_failure(pool: &sqlx::PgPool, table: &str) -> Result<(), AuthError> {
    let create_trigger = match table {
        "sessions" => {
            "CREATE CONSTRAINT TRIGGER sdk_auth_fail_commit AFTER INSERT ON sessions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sdk_auth_fail_commit()"
        }
        "mfa_login_challenges" => {
            "CREATE CONSTRAINT TRIGGER sdk_auth_fail_commit AFTER INSERT ON mfa_login_challenges DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sdk_auth_fail_commit()"
        }
        _ => return Err(AuthError::storage_unavailable()),
    };
    sqlx::query("CREATE FUNCTION sdk_auth_fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected commit failure'; END $$")
        .execute(pool)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    sqlx::query(create_trigger)
        .execute(pool)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    Ok(())
}

async fn disarm_commit_failure(pool: &sqlx::PgPool, table: &str) -> Result<(), AuthError> {
    let drop_trigger = match table {
        "sessions" => "DROP TRIGGER IF EXISTS sdk_auth_fail_commit ON sessions",
        "mfa_login_challenges" => {
            "DROP TRIGGER IF EXISTS sdk_auth_fail_commit ON mfa_login_challenges"
        }
        _ => return Err(AuthError::storage_unavailable()),
    };
    sqlx::query(drop_trigger)
        .execute(pool)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    sqlx::query("DROP FUNCTION IF EXISTS sdk_auth_fail_commit()")
        .execute(pool)
        .await
        .map_err(|_| AuthError::storage_unavailable())?;
    Ok(())
}
