//! Security policy configuration.

use chrono::{DateTime, Duration, Utc};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_validation::PasswordPolicy;

/// Sliding-window attempt policy for one throttling key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginAttemptPolicy {
    /// Maximum attempts allowed in one window.
    pub max_failures: u32,
    /// Window after which attempts no longer count.
    pub window: Duration,
    /// Cooldown applied after the limit is reached, or its cap when
    /// [`Self::progressive`] is set.
    pub lockout: Duration,
    /// Grow the cooldown instead of applying [`Self::lockout`] at once.
    ///
    /// Over the limit, an attempt that arrives outside a cooldown is still
    /// evaluated and starts the next cooldown: after the n-th attempt over
    /// the limit the key waits 2^(n-1) seconds, capped at `lockout`. Attempts
    /// stay counted across cooldowns for the whole window, so the wait keeps
    /// growing. Use it for keys an attacker can drive for someone else, such
    /// as a whole account: guessing slows to one try per cooldown, and a
    /// refused attempt can retry once the current cooldown ends.
    pub progressive: bool,
}

impl LoginAttemptPolicy {
    /// Cooldown for the `excess`-th attempt over [`Self::max_failures`].
    #[must_use]
    pub fn cooldown(&self, excess: usize) -> Duration {
        if !self.progressive {
            return self.lockout;
        }
        let exponent = u32::try_from(excess.saturating_sub(1).min(30)).unwrap_or(30);
        let seconds = 1_i64 << exponent;
        Duration::seconds(seconds).min(self.lockout)
    }

    fn is_valid(&self) -> bool {
        self.max_failures > 0 && self.window > Duration::zero() && self.lockout > Duration::zero()
    }
}

impl Default for LoginAttemptPolicy {
    fn default() -> Self {
        Self {
            max_failures: 5,
            window: Duration::minutes(15),
            lockout: Duration::minutes(15),
            progressive: false,
        }
    }
}

/// Realm policy for optional email one-time-code authentication.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum EmailOtpMode {
    /// No email OTP endpoints or use cases are available.
    #[default]
    Disabled,
    /// Codes are delivered only for an already registered email.
    ExistingUsersOnly,
    /// A valid code may create a new passwordless user.
    SignInOrSignUp,
}

/// Security-sensitive behavior and lifetimes for [`crate::AuthService`].
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Access token lifetime.
    pub access_token_ttl: Duration,
    /// Absolute lifetime for a normal session.
    pub session_ttl: Duration,
    /// Absolute lifetime when remember-me is requested.
    pub remember_me_ttl: Duration,
    /// Email verification challenge lifetime.
    pub email_verification_ttl: Duration,
    /// Password reset challenge lifetime.
    pub password_reset_ttl: Duration,
    /// Optional email one-time-code behavior.
    pub email_otp_mode: EmailOtpMode,
    /// Lifetime of an email one-time code.
    pub email_otp_ttl: Duration,
    /// Invalid codes accepted across resends before the challenge is blocked.
    pub max_email_otp_attempts: u32,
    /// Lifetime of a pending second-factor login.
    pub mfa_login_ttl: Duration,
    /// Lifetime of a resumable multi-step authentication flow.
    pub auth_flow_ttl: Duration,
    /// Lifetime of a pending TOTP enrollment.
    pub mfa_enrollment_ttl: Duration,
    /// Lifetime of a pending WebAuthn ceremony.
    pub passkey_ceremony_ttl: Duration,
    /// Maximum age of a strong passkey or MFA session used as fresh management proof.
    pub passkey_management_max_age: Duration,
    /// Absolute trusted-device lifetime; rotations never extend it.
    pub trusted_device_ttl: Duration,
    /// Maximum invalid proofs accepted per MFA transaction.
    pub max_mfa_attempts: u32,
    /// Maximum invalid responses accepted per WebAuthn ceremony.
    pub max_passkey_attempts: u32,
    /// Number of recovery codes returned on activation or regeneration.
    pub recovery_code_count: usize,
    /// Maximum active passkeys owned by one user.
    pub max_passkeys_per_user: usize,
    /// Whether login requires a verified email.
    pub require_verified_email: bool,
    /// Password attempts per account from one network.
    ///
    /// This is the hard lock. When the host supplies no network fingerprint,
    /// every request counts as one unknown network, which locks the account.
    pub login_attempts: LoginAttemptPolicy,
    /// Password attempts from one network across every account.
    pub network_attempts: LoginAttemptPolicy,
    /// Password attempts against one account across every network.
    ///
    /// Progressive by default, so a distributed attacker slows guessing
    /// without locking the owner out for a fixed period. A sign-in that
    /// presents a valid trusted-device token for the account skips this key.
    pub account_attempts: LoginAttemptPolicy,
    /// Second-factor proofs per account across login challenges.
    ///
    /// Each successful password login opens a fresh challenge, so this key
    /// is what bounds TOTP guessing by someone who knows the password.
    pub second_factor_attempts: LoginAttemptPolicy,
    /// Verification and password-reset emails requested per address.
    pub delivery_attempts: LoginAttemptPolicy,
    /// New accounts created from one network, by password sign-up or by a
    /// first federated login. Skipped when the host supplies no network.
    pub signup_network_attempts: LoginAttemptPolicy,
    /// Password validation policy.
    pub password_policy: PasswordPolicy,
    /// Maximum number of Unicode characters in a device label.
    pub max_device_name_chars: usize,
    /// Maximum bytes accepted for each device fingerprint field.
    pub max_device_metadata_bytes: usize,
    /// Maximum Unicode characters accepted in a passkey label.
    pub max_passkey_label_chars: usize,
    /// Maximum browser WebAuthn JSON request size.
    pub max_webauthn_json_bytes: usize,
    /// Maximum opaque provider state or credential size.
    pub max_webauthn_state_bytes: usize,
    /// Reject sessions created before this instant.
    ///
    /// Store it outside the database backup. After restoring an older dump,
    /// set it to the restore time so sessions that the dump still marks active
    /// are not accepted again.
    pub session_issued_after: Option<DateTime<Utc>>,
    /// Ends a session nobody used for this long. `None` keeps a session until
    /// `session_ttl`. Use is recorded at most once per
    /// `session_touch_interval`, so the timeout must be at least twice that.
    pub session_idle_timeout: Option<Duration>,
    /// Minimum time between two writes of a session's `last_seen_at`. A burst
    /// of requests writes once instead of once per request.
    pub session_touch_interval: Duration,
    /// Lets a client retry a refresh whose response was lost. Within this
    /// window, and only while the replacement token was never used, presenting
    /// the old token again rotates once more and retires that replacement.
    /// Outside it, a second use is reuse and revokes the session. `None`
    /// (the default) treats every second use as reuse.
    pub refresh_reuse_grace: Option<Duration>,
    /// Time between a self-service deletion request and the final deletion.
    /// The account stays disabled meanwhile, and the emailed restore link
    /// undoes the request. Zero deletes at the next purge.
    pub account_deletion_grace: Duration,
    /// Lifetime of the confirmation sent to a new email address.
    pub email_change_ttl: Duration,
    /// Lifetime of the undo link sent to the old address after a change.
    pub email_change_revert_ttl: Duration,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            access_token_ttl: Duration::minutes(10),
            session_ttl: Duration::days(7),
            remember_me_ttl: Duration::days(30),
            email_verification_ttl: Duration::hours(24),
            password_reset_ttl: Duration::minutes(30),
            email_otp_mode: EmailOtpMode::Disabled,
            email_otp_ttl: Duration::minutes(10),
            max_email_otp_attempts: 5,
            mfa_login_ttl: Duration::minutes(5),
            auth_flow_ttl: Duration::minutes(10),
            mfa_enrollment_ttl: Duration::minutes(10),
            passkey_ceremony_ttl: Duration::minutes(5),
            passkey_management_max_age: Duration::minutes(5),
            trusted_device_ttl: Duration::days(30),
            max_mfa_attempts: 5,
            max_passkey_attempts: 5,
            recovery_code_count: 10,
            max_passkeys_per_user: 10,
            require_verified_email: true,
            login_attempts: LoginAttemptPolicy::default(),
            network_attempts: LoginAttemptPolicy {
                max_failures: 20,
                ..LoginAttemptPolicy::default()
            },
            account_attempts: LoginAttemptPolicy {
                max_failures: 50,
                progressive: true,
                ..LoginAttemptPolicy::default()
            },
            second_factor_attempts: LoginAttemptPolicy {
                max_failures: 10,
                window: Duration::hours(1),
                lockout: Duration::minutes(15),
                progressive: false,
            },
            delivery_attempts: LoginAttemptPolicy {
                max_failures: 5,
                window: Duration::hours(1),
                lockout: Duration::hours(1),
                progressive: false,
            },
            signup_network_attempts: LoginAttemptPolicy {
                max_failures: 30,
                window: Duration::hours(1),
                lockout: Duration::hours(1),
                progressive: false,
            },
            password_policy: PasswordPolicy::recommended(),
            max_device_name_chars: 80,
            max_device_metadata_bytes: 512,
            max_passkey_label_chars: 80,
            max_webauthn_json_bytes: 64 * 1024,
            max_webauthn_state_bytes: 64 * 1024,
            session_issued_after: None,
            session_idle_timeout: None,
            session_touch_interval: Duration::seconds(60),
            refresh_reuse_grace: None,
            account_deletion_grace: Duration::days(14),
            email_change_ttl: Duration::hours(1),
            email_change_revert_ttl: Duration::days(7),
        }
    }
}

impl AuthConfig {
    /// Rejects unsafe or nonsensical configuration.
    pub fn validate(&self) -> Result<(), AuthError> {
        let positive = [
            self.access_token_ttl,
            self.session_ttl,
            self.remember_me_ttl,
            self.email_verification_ttl,
            self.password_reset_ttl,
            self.email_otp_ttl,
            self.mfa_login_ttl,
            self.auth_flow_ttl,
            self.mfa_enrollment_ttl,
            self.passkey_ceremony_ttl,
            self.passkey_management_max_age,
            self.trusted_device_ttl,
        ]
        .into_iter()
        .all(|duration| duration > Duration::zero())
            && [
                self.login_attempts,
                self.network_attempts,
                self.account_attempts,
                self.second_factor_attempts,
                self.delivery_attempts,
                self.signup_network_attempts,
            ]
            .iter()
            .all(LoginAttemptPolicy::is_valid);
        let touch_is_bounded = self.session_touch_interval > Duration::zero()
            && self.session_touch_interval <= Duration::minutes(15);
        let idle_is_bounded = self.session_idle_timeout.is_none_or(|idle| {
            idle >= self.session_touch_interval * 2 && idle <= self.remember_me_ttl
        });
        let grace_is_bounded = self
            .refresh_reuse_grace
            .is_none_or(|grace| grace > Duration::zero() && grace <= Duration::minutes(1));
        let lifetimes_are_ordered = self.access_token_ttl <= self.session_ttl
            && self.session_ttl <= self.remember_me_ttl
            && self.remember_me_ttl <= Duration::days(365);
        if !positive
            || !lifetimes_are_ordered
            || !touch_is_bounded
            || !idle_is_bounded
            || !grace_is_bounded
            || self.account_deletion_grace < Duration::zero()
            || self.account_deletion_grace > Duration::days(365)
            || self.email_change_ttl < Duration::minutes(5)
            || self.email_change_ttl > Duration::hours(24)
            || self.email_change_revert_ttl < Duration::hours(1)
            || self.email_change_revert_ttl > Duration::days(30)
            || self.max_device_name_chars == 0
            || self.max_device_metadata_bytes < 64
            || self.max_mfa_attempts == 0
            || self.max_mfa_attempts > 10
            || self.max_passkey_attempts == 0
            || self.max_passkey_attempts > 10
            || self.max_email_otp_attempts == 0
            || self.max_email_otp_attempts > 5
            || !(1..=20).contains(&self.recovery_code_count)
            || !(1..=20).contains(&self.max_passkeys_per_user)
            || self.mfa_login_ttl > Duration::minutes(15)
            || self.auth_flow_ttl > Duration::minutes(30)
            || self.email_otp_ttl > Duration::minutes(15)
            || self.mfa_enrollment_ttl > Duration::hours(1)
            || self.passkey_ceremony_ttl > Duration::minutes(10)
            || self.passkey_management_max_age > Duration::minutes(15)
            || self.trusted_device_ttl > Duration::days(90)
            || self.max_passkey_label_chars == 0
            || self.max_passkey_label_chars > 256
            || !(4_096..=1_048_576).contains(&self.max_webauthn_json_bytes)
            || !(4_096..=1_048_576).contains(&self.max_webauthn_state_bytes)
        {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                "authentication configuration is outside supported bounds",
                false,
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_otp_is_disabled_by_default_and_has_bounded_policy() {
        let default = AuthConfig::default();
        assert_eq!(default.email_otp_mode, EmailOtpMode::Disabled);
        assert_eq!(default.email_otp_ttl, Duration::minutes(10));
        assert_eq!(default.max_email_otp_attempts, 5);
        assert!(default.validate().is_ok());

        let invalid = AuthConfig {
            email_otp_mode: EmailOtpMode::ExistingUsersOnly,
            email_otp_ttl: Duration::hours(2),
            ..default
        };
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn progressive_cooldown_doubles_up_to_the_lockout_cap() {
        let fixed = LoginAttemptPolicy::default();
        assert_eq!(fixed.cooldown(1), Duration::minutes(15));
        assert_eq!(fixed.cooldown(40), Duration::minutes(15));

        let progressive = AuthConfig::default().account_attempts;
        assert!(progressive.progressive);
        assert_eq!(progressive.cooldown(1), Duration::seconds(1));
        assert_eq!(progressive.cooldown(2), Duration::seconds(2));
        assert_eq!(progressive.cooldown(5), Duration::seconds(16));
        assert_eq!(progressive.cooldown(11), Duration::minutes(15));
        assert_eq!(progressive.cooldown(usize::MAX), Duration::minutes(15));
    }

    #[test]
    fn every_throttle_policy_must_be_usable() {
        let mut config = AuthConfig::default();
        config.account_attempts.max_failures = 0;
        assert!(config.validate().is_err());
        let mut config = AuthConfig::default();
        config.delivery_attempts.window = Duration::zero();
        assert!(config.validate().is_err());
    }
}
