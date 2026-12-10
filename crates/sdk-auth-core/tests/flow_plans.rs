//! Plan validation, password-step completion and snapshot revalidation of the
//! secret-free authentication flow.

use chrono::{DateTime, Duration, Utc};
use sdk_auth_core::{
    AuthFlow, AuthFlowIntent, AuthFlowStatus, AuthFlowStep, AuthFlowStepKind, PrimaryAuthMethod,
    SecondFactorMethod,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::RealmId;

fn now() -> DateTime<Utc> {
    DateTime::<Utc>::UNIX_EPOCH + Duration::days(20_500)
}

fn plan(steps: Vec<AuthFlowStep>) -> Result<AuthFlow, AuthError> {
    AuthFlow::new(
        RealmId::new(),
        AuthFlowIntent::SignIn,
        steps,
        now(),
        now() + Duration::minutes(10),
    )
}

fn rejected(steps: Vec<AuthFlowStep>) -> bool {
    matches!(plan(steps), Err(error) if error.code() == ErrorCode::InvalidInput)
}

fn password() -> AuthFlowStep {
    AuthFlowStep::VerifyPrimary {
        methods: vec![PrimaryAuthMethod::Password],
    }
}

fn second_factor(methods: Vec<SecondFactorMethod>) -> AuthFlowStep {
    AuthFlowStep::VerifySecondFactor { methods }
}

fn federated(provider_id: &str) -> AuthFlowStep {
    AuthFlowStep::VerifyPrimary {
        methods: vec![PrimaryAuthMethod::Federated {
            provider_id: provider_id.to_owned(),
        }],
    }
}

fn code(result: Result<(), AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

#[test]
fn every_step_reports_its_own_kind() {
    let cases = [
        (AuthFlowStep::Identify, AuthFlowStepKind::Identify),
        (password(), AuthFlowStepKind::VerifyPrimary),
        (AuthFlowStep::VerifyEmail, AuthFlowStepKind::VerifyEmail),
        (
            second_factor(vec![SecondFactorMethod::Totp]),
            AuthFlowStepKind::VerifySecondFactor,
        ),
        (
            AuthFlowStep::LinkIdentity {
                provider_id: "github".to_owned(),
            },
            AuthFlowStepKind::LinkIdentity,
        ),
        (
            AuthFlowStep::CompleteProfile,
            AuthFlowStepKind::CompleteProfile,
        ),
        (
            AuthFlowStep::SelectOrganization,
            AuthFlowStepKind::SelectOrganization,
        ),
        (
            AuthFlowStep::AcceptTerms {
                policy_version: "tos.v3".to_owned(),
            },
            AuthFlowStepKind::AcceptTerms,
        ),
    ];
    for (step, kind) in cases {
        assert_eq!(step.kind(), kind);
    }
}

#[test]
fn a_full_plan_of_distinct_valid_steps_is_accepted() -> Result<(), AuthError> {
    let flow = plan(vec![
        AuthFlowStep::Identify,
        AuthFlowStep::VerifyPrimary {
            methods: vec![
                PrimaryAuthMethod::Password,
                PrimaryAuthMethod::EmailOtp,
                PrimaryAuthMethod::Passkey,
                PrimaryAuthMethod::Federated {
                    provider_id: "corp_sso-2".to_owned(),
                },
            ],
        },
        AuthFlowStep::VerifyEmail,
        second_factor(vec![
            SecondFactorMethod::Totp,
            SecondFactorMethod::RecoveryCode,
        ]),
        AuthFlowStep::LinkIdentity {
            provider_id: "google".to_owned(),
        },
        AuthFlowStep::CompleteProfile,
        AuthFlowStep::SelectOrganization,
        AuthFlowStep::AcceptTerms {
            policy_version: "terms-2026.12_v1".to_owned(),
        },
    ])?;
    assert_eq!(flow.remaining_steps().len(), 8);
    assert_eq!(flow.completed_steps(), 0);
    assert_eq!(flow.intent(), AuthFlowIntent::SignIn);
    assert_eq!(flow.created_at(), now());
    assert_eq!(flow.updated_at(), now());
    assert_eq!(flow.expires_at(), now() + Duration::minutes(10));
    Ok(())
}

#[test]
fn plans_with_too_many_or_repeated_steps_are_refused() {
    assert!(rejected(vec![AuthFlowStep::Identify; 17]));
    assert!(rejected(vec![
        AuthFlowStep::Identify,
        AuthFlowStep::VerifyEmail,
        AuthFlowStep::Identify,
    ]));
    assert!(rejected(vec![password(), federated("google")]));
}

#[test]
fn a_plan_must_expire_after_it_starts() {
    let realm_id = RealmId::new();
    for expires_at in [now(), now() - Duration::seconds(1)] {
        let flow = AuthFlow::new(
            realm_id,
            AuthFlowIntent::Recover,
            vec![AuthFlowStep::VerifyEmail],
            now(),
            expires_at,
        );
        assert_eq!(
            flow.err().map(|error| error.code()),
            Some(ErrorCode::InvalidInput)
        );
    }
}

#[test]
fn second_factor_steps_offer_one_or_two_distinct_methods() {
    assert!(rejected(vec![second_factor(Vec::new())]));
    assert!(rejected(vec![second_factor(vec![
        SecondFactorMethod::Totp,
        SecondFactorMethod::Totp,
    ])]));
    assert!(rejected(vec![second_factor(vec![
        SecondFactorMethod::Totp,
        SecondFactorMethod::RecoveryCode,
        SecondFactorMethod::Totp,
    ])]));
}

#[test]
fn primary_steps_offer_up_to_eight_distinct_methods() {
    let nine = (0..9)
        .map(|index| PrimaryAuthMethod::Federated {
            provider_id: format!("idp{index}"),
        })
        .collect();
    assert!(rejected(vec![AuthFlowStep::VerifyPrimary {
        methods: nine
    }]));
    assert!(rejected(vec![AuthFlowStep::VerifyPrimary {
        methods: vec![PrimaryAuthMethod::Passkey, PrimaryAuthMethod::Passkey],
    }]));
}

#[test]
fn provider_ids_are_short_lowercase_slugs() {
    let too_long = "a".repeat(33);
    for invalid in [
        "",
        "Google",
        "1password",
        "git hub",
        "okta!",
        too_long.as_str(),
    ] {
        assert!(
            rejected(vec![federated(invalid)]),
            "{invalid:?} must be refused"
        );
        assert!(
            rejected(vec![AuthFlowStep::LinkIdentity {
                provider_id: invalid.to_owned(),
            }]),
            "{invalid:?} must be refused as a link target"
        );
    }
    let longest = "a".repeat(32);
    assert!(plan(vec![federated(&longest)]).is_ok());
}

#[test]
fn policy_versions_are_bounded_plain_keys() {
    let too_long = "v".repeat(65);
    for invalid in ["", "terms 2026", "terms/2026", too_long.as_str()] {
        assert!(
            rejected(vec![AuthFlowStep::AcceptTerms {
                policy_version: invalid.to_owned(),
            }]),
            "{invalid:?} must be refused"
        );
    }
}

/// Within `MAX_CLOCK_SKEW` of the last transition, see `flow.rs`.
#[test]
fn a_transition_dated_further_back_than_the_skew_tolerance_is_refused() -> Result<(), AuthError> {
    let mut flow = plan(vec![AuthFlowStep::Identify, AuthFlowStep::VerifyEmail])?;
    flow.advance(0, AuthFlowStepKind::Identify, now() + Duration::seconds(30))?;
    assert_eq!(
        code(flow.advance(
            1,
            AuthFlowStepKind::VerifyEmail,
            now() + Duration::seconds(27)
        )),
        Some(ErrorCode::DependencyUnavailable)
    );
    assert_eq!(
        code(flow.cancel(1, now() + Duration::seconds(10))),
        Some(ErrorCode::DependencyUnavailable)
    );
    assert_eq!(flow.revision(), 1);
    assert_eq!(flow.status(), AuthFlowStatus::Pending);
    Ok(())
}

#[test]
fn completed_and_cancelled_flows_have_no_remaining_steps() -> Result<(), AuthError> {
    let mut completed = plan(vec![AuthFlowStep::Identify])?;
    completed.advance(0, AuthFlowStepKind::Identify, now())?;
    assert_eq!(completed.status(), AuthFlowStatus::Completed);
    assert!(completed.remaining_steps().is_empty());

    let mut cancelled = plan(vec![AuthFlowStep::Identify])?;
    cancelled.cancel(0, now())?;
    assert!(cancelled.remaining_steps().is_empty());
    assert!(cancelled.current_step().is_none());
    Ok(())
}

#[test]
fn password_completion_appends_the_second_factor_the_account_needs() -> Result<(), AuthError> {
    let mut flow = plan(vec![password()])?;
    flow.complete_password_primary(
        0,
        Some(&[SecondFactorMethod::Totp, SecondFactorMethod::RecoveryCode]),
        now() + Duration::seconds(1),
    )?;
    assert_eq!(flow.revision(), 1);
    assert_eq!(flow.status(), AuthFlowStatus::Pending);
    assert_eq!(
        flow.current_step(),
        Some(&second_factor(vec![
            SecondFactorMethod::Totp,
            SecondFactorMethod::RecoveryCode,
        ]))
    );
    Ok(())
}

#[test]
fn password_completion_keeps_a_matching_planned_second_factor() -> Result<(), AuthError> {
    let planned = second_factor(vec![SecondFactorMethod::Totp]);
    let mut with_methods = plan(vec![password(), planned.clone()])?;
    with_methods.complete_password_primary(0, Some(&[SecondFactorMethod::Totp]), now())?;
    assert_eq!(with_methods.current_step(), Some(&planned));

    let mut without_methods = plan(vec![password(), planned.clone()])?;
    without_methods.complete_password_primary(0, None, now())?;
    assert_eq!(without_methods.current_step(), Some(&planned));
    Ok(())
}

#[test]
fn password_completion_refuses_a_conflicting_or_missing_second_factor() -> Result<(), AuthError> {
    let mut planned = plan(vec![
        password(),
        second_factor(vec![SecondFactorMethod::Totp]),
    ])?;
    assert_eq!(
        code(planned.complete_password_primary(
            0,
            Some(&[SecondFactorMethod::RecoveryCode]),
            now(),
        )),
        Some(ErrorCode::InvalidInput)
    );

    let mut single = plan(vec![password()])?;
    assert_eq!(
        code(single.complete_password_primary(0, None, now())),
        Some(ErrorCode::InvalidInput),
        "a password-only plan needs the second factor to finish the MFA path"
    );
    assert_eq!(
        code(single.complete_password_primary(0, Some(&[]), now())),
        Some(ErrorCode::InvalidInput)
    );

    let mut followed = plan(vec![
        password(),
        AuthFlowStep::AcceptTerms {
            policy_version: "tos.v1".to_owned(),
        },
    ])?;
    assert_eq!(
        code(followed.complete_password_primary(0, Some(&[SecondFactorMethod::Totp]), now())),
        Some(ErrorCode::InvalidInput),
        "a factor is only appended after the last planned step"
    );
    assert_eq!(single.revision(), 0);
    assert_eq!(followed.revision(), 0);
    Ok(())
}

#[test]
fn password_completion_needs_a_password_step() -> Result<(), AuthError> {
    let mut passkey_only = plan(vec![AuthFlowStep::VerifyPrimary {
        methods: vec![PrimaryAuthMethod::Passkey],
    }])?;
    assert_eq!(
        code(passkey_only.complete_password_primary(0, Some(&[SecondFactorMethod::Totp]), now())),
        Some(ErrorCode::InvalidInput)
    );
    let mut stale = plan(vec![password()])?;
    assert_eq!(
        code(stale.complete_password_primary(7, Some(&[SecondFactorMethod::Totp]), now())),
        Some(ErrorCode::Conflict)
    );
    Ok(())
}

#[test]
fn terminal_snapshots_restore_only_with_a_consistent_lifecycle() -> Result<(), AuthError> {
    let mut completed = plan(vec![AuthFlowStep::Identify])?;
    completed.advance(0, AuthFlowStepKind::Identify, now() + Duration::seconds(1))?;
    let restored = AuthFlow::restore(completed.snapshot())?;
    assert_eq!(restored.status(), AuthFlowStatus::Completed);
    assert_eq!(restored.id(), completed.id());
    assert_eq!(restored.realm_id(), completed.realm_id());

    let mut cancelled = plan(vec![AuthFlowStep::Identify, AuthFlowStep::VerifyEmail])?;
    cancelled.cancel(0, now() + Duration::seconds(1))?;
    assert_eq!(
        AuthFlow::restore(cancelled.snapshot())?.status(),
        AuthFlowStatus::Cancelled
    );

    let mut wrong_revision = cancelled.snapshot();
    wrong_revision.revision = 0;
    assert_eq!(
        AuthFlow::restore(wrong_revision).err().map(|e| e.code()),
        Some(ErrorCode::SchemaIncompatible)
    );

    let mut pending_too_far = plan(vec![AuthFlowStep::Identify])?.snapshot();
    pending_too_far.completed_steps = 1;
    pending_too_far.revision = 1;
    assert_eq!(
        AuthFlow::restore(pending_too_far).err().map(|e| e.code()),
        Some(ErrorCode::SchemaIncompatible)
    );

    let mut stale_update = plan(vec![AuthFlowStep::Identify])?.snapshot();
    stale_update.updated_at = stale_update.expires_at;
    assert_eq!(
        AuthFlow::restore(stale_update).err().map(|e| e.code()),
        Some(ErrorCode::SchemaIncompatible)
    );

    let mut invalid_plan = plan(vec![AuthFlowStep::Identify])?.snapshot();
    invalid_plan.steps.clear();
    assert_eq!(
        AuthFlow::restore(invalid_plan).err().map(|e| e.code()),
        Some(ErrorCode::SchemaIncompatible)
    );
    Ok(())
}
