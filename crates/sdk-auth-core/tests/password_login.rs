//! Additive adapter capabilities must fail closed, never emulate atomic grants.

use std::task::{Context, Poll, Waker};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sdk_auth_core::{
    CreateUser, IdentityStore, PasswordLoginGrant, PasswordLoginGuard, StoredMfaLoginChallenge,
    StoredUser,
};
use sdk_auth_crypto::digest_token_text;
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{DeviceContext, MfaFactorId, RealmId, SecretString, UserId};

struct LegacyIdentityStore;

#[async_trait]
impl IdentityStore for LegacyIdentityStore {
    async fn create_user(&self, _command: CreateUser) -> Result<(), AuthError> {
        Err(AuthError::invalid_input())
    }
    async fn find_user_by_email(
        &self,
        _realm: RealmId,
        _email: &str,
    ) -> Result<Option<StoredUser>, AuthError> {
        Err(AuthError::invalid_input())
    }
    async fn find_user_by_id(
        &self,
        _realm: RealmId,
        _user: UserId,
    ) -> Result<Option<StoredUser>, AuthError> {
        Err(AuthError::invalid_input())
    }
    async fn update_password_hash(
        &self,
        _realm: RealmId,
        _user: UserId,
        _hash: String,
        _now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        Err(AuthError::invalid_input())
    }
}

fn guarded_challenge() -> (PasswordLoginGuard, PasswordLoginGrant) {
    let realm_id = RealmId::new();
    let user_id = UserId::new();
    let now = Utc::now();
    (
        PasswordLoginGuard {
            realm_id,
            user_id,
            revision: 0,
            expected_factor_id: Some(MfaFactorId::new()),
        },
        PasswordLoginGrant::Challenge(Box::new(StoredMfaLoginChallenge {
            realm_id,
            user_id,
            digest: digest_token_text(&SecretString::new("test-only")),
            device: DeviceContext::default(),
            remember_me: false,
            attempts: 0,
            max_attempts: 5,
            expires_at: now + Duration::minutes(5),
            created_at: now,
            flow_binding: None,
        })),
    )
}

#[test]
fn legacy_adapter_cannot_fall_back_to_unguarded_password_operations() {
    let store = LegacyIdentityStore;
    let (guard, grant) = guarded_challenge();
    let mut context = Context::from_waker(Waker::noop());
    let mut lookup = store.find_password_user_by_email(guard.realm_id, "test@example.test");
    assert!(
        matches!(lookup.as_mut().poll(&mut context), Poll::Ready(Err(e)) if e.code() == ErrorCode::StorageUnavailable)
    );
    let mut commit = store.commit_password_login(guard, grant);
    assert!(
        matches!(commit.as_mut().poll(&mut context), Poll::Ready(Err(e)) if e.code() == ErrorCode::StorageUnavailable)
    );
}

#[test]
fn grant_validation_rejects_cross_owner_cross_realm_and_wrong_branch() -> Result<(), AuthError> {
    let (guard, grant) = guarded_challenge();
    guard.validate_grant(&grant)?;
    for invalid in [
        PasswordLoginGuard {
            realm_id: RealmId::new(),
            ..guard
        },
        PasswordLoginGuard {
            user_id: UserId::new(),
            ..guard
        },
        PasswordLoginGuard {
            expected_factor_id: None,
            ..guard
        },
    ] {
        assert_eq!(
            invalid.validate_grant(&grant).err().map(|e| e.code()),
            Some(ErrorCode::InvalidCredentials)
        );
    }
    Ok(())
}
