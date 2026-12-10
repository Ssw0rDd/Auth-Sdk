//! Flow-bound password commands check their own consistency before a store
//! commits them: the session or challenge must belong to the guarded user,
//! the Flow transition must be the password step, any receipt must describe
//! exactly that grant, and the loaded plan must match the command.

use chrono::{DateTime, Duration, Utc};
use sdk_auth_core::{
    AccessTokenRecord, AuthFlow, AuthFlowIntent, AuthFlowMutation, AuthFlowStep, AuthFlowStepKind,
    CreateSession, FlowBoundPasswordChallenge, FlowBoundPasswordLogin, FlowReceiptGrant,
    FlowReceiptOperation, MfaFlowBinding, MutateAuthFlow, PasswordLoginGuard, PrimaryAuthMethod,
    SecondFactorMethod, StoredFlowReceipt, StoredMfaLoginChallenge,
};
use sdk_auth_crypto::{KeyedFingerprint, SealedSecret, TokenDigest};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{
    AuditRecord, AuthEventKind, AuthFlowId, AuthenticationMethod, DeviceContext, MfaFactorId,
    RealmId, Session, SessionId, TokenFamilyId, UserId,
};

fn now() -> DateTime<Utc> {
    DateTime::<Utc>::UNIX_EPOCH + Duration::days(20_700)
}

fn digest(byte: u8) -> Result<TokenDigest, AuthError> {
    TokenDigest::from_slice(&[byte; 32])
}

fn password_step() -> AuthFlowStep {
    AuthFlowStep::VerifyPrimary {
        methods: vec![PrimaryAuthMethod::Password],
    }
}

fn totp_step() -> AuthFlowStep {
    AuthFlowStep::VerifySecondFactor {
        methods: vec![SecondFactorMethod::Totp],
    }
}

fn code(result: Result<(), AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

/// Realm, user and Flow shared by one command and the plan it advances.
struct Owner {
    realm_id: RealmId,
    user_id: UserId,
}

impl Owner {
    fn new() -> Self {
        Self {
            realm_id: RealmId::new(),
            user_id: UserId::new(),
        }
    }

    fn flow(&self, steps: Vec<AuthFlowStep>) -> Result<AuthFlow, AuthError> {
        AuthFlow::new(
            self.realm_id,
            AuthFlowIntent::SignIn,
            steps,
            now() - Duration::minutes(1),
            now() + Duration::minutes(10),
        )
    }

    fn primary_step(&self, flow_id: AuthFlowId) -> MutateAuthFlow {
        MutateAuthFlow {
            realm_id: self.realm_id,
            flow_id,
            expected_revision: 0,
            mutation: AuthFlowMutation::Advance(AuthFlowStepKind::VerifyPrimary),
            now: now(),
        }
    }

    fn receipt(
        &self,
        flow_id: AuthFlowId,
        grant: FlowReceiptGrant,
    ) -> Result<StoredFlowReceipt, AuthError> {
        Ok(StoredFlowReceipt {
            realm_id: self.realm_id,
            flow_id,
            operation: FlowReceiptOperation::PasswordPrimary,
            key_digest: digest(0x31)?,
            request_fingerprint: KeyedFingerprint::from_parts(
                1,
                "receipts-v1".to_owned(),
                &[0x32; 32],
            )?,
            sealed_result: SealedSecret::from_parts(
                "receipts-v1".to_owned(),
                &[0x33; 24],
                vec![0x34; 48],
            )?,
            grant,
            created_at: now(),
            expires_at: now() + Duration::minutes(5),
        })
    }

    fn session(&self) -> Result<CreateSession, AuthError> {
        Ok(CreateSession {
            session: Session {
                realm_id: self.realm_id,
                id: SessionId::new(),
                user_id: self.user_id,
                device: DeviceContext::default(),
                authentication_method: AuthenticationMethod::Password,
                second_factor_verified_at: None,
                created_at: now(),
                last_seen_at: now(),
                expires_at: now() + Duration::days(30),
                revoked_at: None,
            },
            family_id: TokenFamilyId::new(),
            access: AccessTokenRecord {
                digest: digest(0x41)?,
                expires_at: now() + Duration::minutes(10),
            },
            refresh_digest: digest(0x42)?,
            audit: AuditRecord::succeeded_user_action(
                self.realm_id,
                self.user_id,
                AuthEventKind::LoginSucceeded,
                now(),
            )
            .published(),
            new_device: None,
        })
    }

    fn login(&self, flow_id: AuthFlowId) -> Result<FlowBoundPasswordLogin, AuthError> {
        Ok(FlowBoundPasswordLogin {
            guard: PasswordLoginGuard {
                realm_id: self.realm_id,
                user_id: self.user_id,
                revision: 1,
                expected_factor_id: None,
            },
            session: self.session()?,
            flow: self.primary_step(flow_id),
            receipt: None,
        })
    }

    fn challenge(
        &self,
        flow_id: AuthFlowId,
        appended: Option<Vec<SecondFactorMethod>>,
    ) -> Result<FlowBoundPasswordChallenge, AuthError> {
        Ok(FlowBoundPasswordChallenge {
            guard: PasswordLoginGuard {
                realm_id: self.realm_id,
                user_id: self.user_id,
                revision: 1,
                expected_factor_id: Some(MfaFactorId::new()),
            },
            challenge: StoredMfaLoginChallenge {
                digest: digest(0x51)?,
                realm_id: self.realm_id,
                user_id: self.user_id,
                device: DeviceContext::default(),
                remember_me: false,
                attempts: 0,
                max_attempts: 5,
                expires_at: now() + Duration::minutes(5),
                created_at: now(),
                flow_binding: Some(MfaFlowBinding {
                    flow_id,
                    expected_revision: 1,
                }),
            },
            appended_second_factor: appended,
            flow: self.primary_step(flow_id),
            receipt: None,
        })
    }
}

#[test]
fn a_consistent_password_login_is_accepted_for_a_password_only_plan() -> Result<(), AuthError> {
    let owner = Owner::new();
    let flow = owner.flow(vec![password_step()])?;
    let mut command = owner.login(flow.id())?;
    command.validate_flow(&flow)?;

    command.receipt = Some(owner.receipt(
        flow.id(),
        FlowReceiptGrant::Session(command.session.session.id),
    )?);
    command.validate_flow(&flow)?;
    Ok(())
}

#[test]
fn a_password_login_must_advance_the_password_step_of_its_own_flow() -> Result<(), AuthError> {
    let owner = Owner::new();
    let flow = owner.flow(vec![password_step()])?;

    let mut cancel = owner.login(flow.id())?;
    cancel.flow.mutation = AuthFlowMutation::Cancel;
    assert_eq!(code(cancel.validate()), Some(ErrorCode::InvalidInput));

    let mut other_realm = owner.login(flow.id())?;
    other_realm.flow.realm_id = RealmId::new();
    assert_eq!(code(other_realm.validate()), Some(ErrorCode::InvalidInput));

    let two_steps = owner.flow(vec![password_step(), totp_step()])?;
    let login = owner.login(two_steps.id())?;
    assert_eq!(
        code(login.validate_flow(&two_steps)),
        Some(ErrorCode::InvalidInput),
        "a plan that still needs a second factor never ends in a session"
    );
    Ok(())
}

#[test]
fn a_password_login_receipt_must_describe_its_session() -> Result<(), AuthError> {
    let owner = Owner::new();
    let flow = owner.flow(vec![password_step()])?;
    let mut command = owner.login(flow.id())?;
    command.receipt = Some(owner.receipt(flow.id(), FlowReceiptGrant::Session(SessionId::new()))?);
    assert_eq!(code(command.validate()), Some(ErrorCode::InvalidInput));
    Ok(())
}

#[test]
fn a_password_login_session_must_match_the_guarded_password_proof() -> Result<(), AuthError> {
    let owner = Owner::new();
    let flow = owner.flow(vec![password_step()])?;

    let mut with_factor = owner.login(flow.id())?;
    with_factor.guard.expected_factor_id = Some(MfaFactorId::new());
    assert_eq!(
        code(with_factor.validate()),
        Some(ErrorCode::InvalidCredentials),
        "an account with a second factor cannot finish on the password alone"
    );

    let mut stronger = owner.login(flow.id())?;
    stronger.session.session.authentication_method = AuthenticationMethod::PasswordTotp;
    assert_eq!(
        code(stronger.validate()),
        Some(ErrorCode::InvalidCredentials)
    );

    let mut someone_else = owner.login(flow.id())?;
    someone_else.session.session.user_id = UserId::new();
    assert_eq!(
        code(someone_else.validate()),
        Some(ErrorCode::InvalidCredentials)
    );
    Ok(())
}

#[test]
fn a_password_challenge_appends_or_matches_the_second_factor_step() -> Result<(), AuthError> {
    let owner = Owner::new();

    let primary_only = owner.flow(vec![password_step()])?;
    owner
        .challenge(primary_only.id(), Some(vec![SecondFactorMethod::Totp]))?
        .validate_flow(&primary_only)?;

    let planned = owner.flow(vec![password_step(), totp_step()])?;
    owner
        .challenge(planned.id(), None)?
        .validate_flow(&planned)?;
    owner
        .challenge(planned.id(), Some(vec![SecondFactorMethod::Totp]))?
        .validate_flow(&planned)?;

    let conflicting =
        owner.challenge(planned.id(), Some(vec![SecondFactorMethod::RecoveryCode]))?;
    assert_eq!(
        code(conflicting.validate_flow(&planned)),
        Some(ErrorCode::InvalidInput),
        "a different second factor never replaces the planned one"
    );
    let nothing_to_append = owner.challenge(primary_only.id(), None)?;
    assert_eq!(
        code(nothing_to_append.validate_flow(&primary_only)),
        Some(ErrorCode::InvalidInput)
    );
    Ok(())
}

#[test]
fn a_password_challenge_refuses_malformed_methods_and_bindings() -> Result<(), AuthError> {
    let owner = Owner::new();
    let flow = owner.flow(vec![password_step()])?;

    for methods in [
        vec![],
        vec![SecondFactorMethod::Totp, SecondFactorMethod::Totp],
        vec![
            SecondFactorMethod::Totp,
            SecondFactorMethod::RecoveryCode,
            SecondFactorMethod::Totp,
        ],
    ] {
        let command = owner.challenge(flow.id(), Some(methods.clone()))?;
        assert_eq!(
            code(command.validate()),
            Some(ErrorCode::InvalidInput),
            "{methods:?}"
        );
    }

    let mut stale_binding = owner.challenge(flow.id(), Some(vec![SecondFactorMethod::Totp]))?;
    stale_binding.challenge.flow_binding = Some(MfaFlowBinding {
        flow_id: flow.id(),
        expected_revision: 2,
    });
    assert_eq!(
        code(stale_binding.validate()),
        Some(ErrorCode::InvalidInput)
    );

    let mut wrong_grant = owner.challenge(flow.id(), Some(vec![SecondFactorMethod::Totp]))?;
    wrong_grant.receipt =
        Some(owner.receipt(flow.id(), FlowReceiptGrant::Challenge(digest(0x61)?))?);
    assert_eq!(code(wrong_grant.validate()), Some(ErrorCode::InvalidInput));

    let mut right_grant = owner.challenge(flow.id(), Some(vec![SecondFactorMethod::Totp]))?;
    right_grant.receipt = Some(owner.receipt(
        flow.id(),
        FlowReceiptGrant::Challenge(right_grant.challenge.digest),
    )?);
    right_grant.validate()?;

    let mut without_factor = owner.challenge(flow.id(), Some(vec![SecondFactorMethod::Totp]))?;
    without_factor.guard.expected_factor_id = None;
    assert_eq!(
        code(without_factor.validate()),
        Some(ErrorCode::InvalidCredentials),
        "a challenge needs an enrolled factor"
    );
    Ok(())
}

#[test]
fn a_password_challenge_only_advances_a_password_sign_in_plan() -> Result<(), AuthError> {
    let owner = Owner::new();
    let passkey_only = owner.flow(vec![AuthFlowStep::VerifyPrimary {
        methods: vec![PrimaryAuthMethod::Passkey],
    }])?;
    let command = owner.challenge(passkey_only.id(), Some(vec![SecondFactorMethod::Totp]))?;
    assert_eq!(
        code(command.validate_flow(&passkey_only)),
        Some(ErrorCode::InvalidInput)
    );

    let other_owner = Owner::new();
    let foreign = other_owner.flow(vec![password_step()])?;
    let command = owner.challenge(foreign.id(), Some(vec![SecondFactorMethod::Totp]))?;
    assert_eq!(
        code(command.validate_flow(&foreign)),
        Some(ErrorCode::InvalidInput),
        "a plan from another realm is never advanced"
    );
    Ok(())
}
