//! Security policy configuration.

use std::ops::RangeInclusive;

use chrono::{DateTime, Duration, Utc};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_validation::PasswordPolicy;

/// [`AuthConfig::login_failure_floor`] values a host may configure, in
/// milliseconds.
pub const LOGIN_FAILURE_FLOOR_MS: RangeInclusive<i64> = 0..=5_000;

/// [`AuthConfig::max_consecutive_failures`] values a host may configure.
pub const CONSECUTIVE_FAILURES: RangeInclusive<u32> = 10..=100;

/// Longest cooldown the other password keys may have while
/// [`AuthConfig::max_consecutive_failures`] is on, so its block, of 400 days,
/// stays apart from theirs.
const LONGEST_LOCKOUT_UNDER_A_CEILING: Duration = Duration::days(30);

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

/// The session lifetimes a deployment is judged against: one of the NIST 800-63B
/// assurance levels, or free values inside the global limits.
///
/// A preset sets the times only; it does not make a session AAL2 or AAL3 (that
/// needs a second factor the account must have, which is a policy of the host).
/// The caps of `Aal2` and `Aal3` are the NIST ones: 24 h and 1 h at AAL2, 12 h
/// and 15 min at AAL3 (SP 800-63B-4 sections 2.2.3 and 2.3.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SessionPreset {
    /// The default: 7 days (30 with remember-me), idle 72 h; up to 30 days
    /// of session and 7 days idle.
    #[default]
    Aal1,
    /// 12 h, idle 30 min, no remember-me; at most 24 h and 1 h.
    Aal2,
    /// 8 h, access token 5 min, idle 15 min, no remember-me; at most 12 h and 15 min.
    Aal3,
    /// Free times inside the global limits; idle may be off (the 0.9 behaviour).
    Custom,
}

/// The times of one [`SessionPreset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTimes {
    /// Access token lifetime.
    pub access_token_ttl: Duration,
    /// Absolute lifetime without remember-me.
    pub session_ttl: Duration,
    /// Absolute lifetime with remember-me (the session's, when the preset has none).
    pub remember_me_ttl: Duration,
    /// Idle timeout.
    pub idle_timeout: Duration,
    /// Time between two writes of `last_seen_at`.
    pub touch_interval: Duration,
}

impl SessionPreset {
    /// `aal1`, `aal2`, `aal3` or `custom`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aal1 => "aal1",
            Self::Aal2 => "aal2",
            Self::Aal3 => "aal3",
            Self::Custom => "custom",
        }
    }

    /// Reads the name [`Self::as_str`] gives.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "aal1" => Some(Self::Aal1),
            "aal2" => Some(Self::Aal2),
            "aal3" => Some(Self::Aal3),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    /// The times the preset starts from. `Custom` starts from `Aal1`'s.
    #[must_use]
    pub fn defaults(self) -> SessionTimes {
        match self {
            Self::Aal1 | Self::Custom => SessionTimes {
                access_token_ttl: Duration::minutes(10),
                session_ttl: Duration::days(7),
                remember_me_ttl: Duration::days(30),
                idle_timeout: Duration::hours(72),
                touch_interval: Duration::seconds(60),
            },
            Self::Aal2 => SessionTimes {
                access_token_ttl: Duration::minutes(10),
                session_ttl: Duration::hours(12),
                remember_me_ttl: Duration::hours(12),
                idle_timeout: Duration::minutes(30),
                touch_interval: Duration::seconds(60),
            },
            Self::Aal3 => SessionTimes {
                access_token_ttl: Duration::minutes(5),
                session_ttl: Duration::hours(8),
                remember_me_ttl: Duration::hours(8),
                idle_timeout: Duration::minutes(15),
                touch_interval: Duration::seconds(60),
            },
        }
    }

    /// Whether a login can ask to be remembered: `Aal2` and `Aal3` take the
    /// request and ignore it (NIST SP 800-63B-4 section 5.1: a remembered
    /// browser does not replace authentication).
    #[must_use]
    pub const fn allows_remember_me(self) -> bool {
        matches!(self, Self::Aal1 | Self::Custom)
    }
}

/// What a host sets on top of a [`SessionPreset`]; `None` keeps the preset's
/// time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionOverrides {
    /// Access token lifetime.
    pub access_token_ttl: Option<Duration>,
    /// Lifetime without remember-me. With `Aal2` or `Aal3` the remember-me
    /// lifetime follows it.
    pub session_ttl: Option<Duration>,
    /// Lifetime with remember-me; not accepted by `Aal2` or `Aal3`.
    pub remember_me_ttl: Option<Duration>,
    /// Idle timeout; `Some(None)` turns it off, which only `Custom` accepts.
    pub idle_timeout: Option<Option<Duration>>,
    /// Time between two writes of `last_seen_at`.
    pub touch_interval: Option<Duration>,
}

/// Security-sensitive behavior and lifetimes for [`crate::AuthService`].
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Which assurance level the five session times below are judged against
    /// (default [`SessionPreset::Aal1`]). Changing it does not change the
    /// times: start from [`Self::with_session_preset`], then adjust.
    pub session_preset: SessionPreset,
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
    /// Wrong passwords in a row, within 30 days, after which the account's
    /// password stops being checked until it is reset: 10 to 100, or `None`
    /// (the default) for no such limit. NIST SP 800-63B (3.2.2) asks for at
    /// most 100.
    ///
    /// Anyone who knows the address can reach it, so turn it on only in a host
    /// that delivers reset links and hands out device tokens
    /// ([`crate::AuthService::issue_device_token`]): a browser with one, or
    /// with a trusted-device token, is not stopped. It needs the builder's
    /// `device_token_key`. A right password, a new one and
    /// [`crate::AuthService::enable_account`] start the count again.
    pub max_consecutive_failures: Option<u32>,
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
    /// Least time a refused password sign-in takes (default 250 ms, at most
    /// 5 s). The core raises it by itself while refusals run slower, so an
    /// unknown, unverified or disabled account, a wrong password and a hash of
    /// an older cost answer alike; zero leaves only that. It needs a
    /// [`crate::BlockingExecutor`] with a timer: without one nothing waits.
    pub login_failure_floor: Duration,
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
    /// Ends a session nobody used for this long (default 72 h). `None` keeps a
    /// session until `session_ttl` and needs [`SessionPreset::Custom`]. Use is
    /// recorded at most once per `session_touch_interval`, so the timeout must
    /// be at least twice that.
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
        let times = SessionPreset::Aal1.defaults();
        Self {
            session_preset: SessionPreset::Aal1,
            access_token_ttl: times.access_token_ttl,
            session_ttl: times.session_ttl,
            remember_me_ttl: times.remember_me_ttl,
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
            login_failure_floor: Duration::milliseconds(250),
            max_consecutive_failures: None,
            password_policy: PasswordPolicy::recommended(),
            max_device_name_chars: 80,
            max_device_metadata_bytes: 512,
            max_passkey_label_chars: 80,
            max_webauthn_json_bytes: 64 * 1024,
            max_webauthn_state_bytes: 64 * 1024,
            session_issued_after: None,
            session_idle_timeout: Some(times.idle_timeout),
            session_touch_interval: times.touch_interval,
            refresh_reuse_grace: None,
            account_deletion_grace: Duration::days(14),
            email_change_ttl: Duration::hours(1),
            email_change_revert_ttl: Duration::days(7),
        }
    }
}

impl AuthConfig {
    /// Sets `preset` and its default times (access, session, remember-me, idle,
    /// touch).
    #[must_use]
    pub fn with_session_preset(mut self, preset: SessionPreset) -> Self {
        let times = preset.defaults();
        self.session_preset = preset;
        self.access_token_ttl = times.access_token_ttl;
        self.session_ttl = times.session_ttl;
        self.remember_me_ttl = times.remember_me_ttl;
        self.session_idle_timeout = Some(times.idle_timeout);
        self.session_touch_interval = times.touch_interval;
        self
    }

    /// Sets `preset`, its default times and then `overrides`, and checks the
    /// limits of the preset (see [`Self::validate`]), so a host that only sets
    /// these times learns of a bad one before it builds a service.
    ///
    /// # Errors
    ///
    /// `Misconfigured`, naming the `SDK_AUTH_SESSION_*` variable at fault and
    /// never its value: a remember-me time with `Aal2` or `Aal3`, or a time
    /// outside the preset's range.
    pub fn with_session(
        self,
        preset: SessionPreset,
        overrides: SessionOverrides,
    ) -> Result<Self, AuthError> {
        if overrides.remember_me_ttl.is_some() && !preset.allows_remember_me() {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                "SDK_AUTH_SESSION_REMEMBER_ME_TTL_SECONDS is not accepted by the aal2 and aal3 presets",
                false,
            ));
        }
        let mut config = self.with_session_preset(preset);
        if let Some(access) = overrides.access_token_ttl {
            config.access_token_ttl = access;
        }
        if let Some(session) = overrides.session_ttl {
            config.session_ttl = session;
            if !preset.allows_remember_me() {
                config.remember_me_ttl = session;
            }
        }
        if let Some(remember) = overrides.remember_me_ttl {
            config.remember_me_ttl = remember;
        }
        if let Some(idle) = overrides.idle_timeout {
            config.session_idle_timeout = idle;
        }
        if let Some(touch) = overrides.touch_interval {
            config.session_touch_interval = touch;
        }
        if let Some(message) = config.session_times_error() {
            return Err(AuthError::new(ErrorCode::Misconfigured, message, false));
        }
        Ok(config)
    }

    /// The lifetime of a session: the remember-me one only when asked and the
    /// preset allows it.
    #[must_use]
    pub fn session_lifetime(&self, remember_me: bool) -> Duration {
        if remember_me && self.session_preset.allows_remember_me() {
            self.remember_me_ttl
        } else {
            self.session_ttl
        }
    }

    /// Names the session variable whose value breaks the limits of the preset,
    /// or `None`. Never the value.
    fn session_times_error(&self) -> Option<&'static str> {
        let seconds = Duration::num_seconds;
        let (access, session, remember, touch) = (
            seconds(&self.access_token_ttl),
            seconds(&self.session_ttl),
            seconds(&self.remember_me_ttl),
            seconds(&self.session_touch_interval),
        );
        let idle = self.session_idle_timeout.as_ref().map(seconds);
        let within = |value: i64, low: i64, high: i64| (low..=high).contains(&value);
        if !within(touch, 1, 900) {
            return Some("SDK_AUTH_SESSION_TOUCH_INTERVAL_SECONDS must be 1 to 900");
        }
        let (access_range, session_range, idle_range) = match self.session_preset {
            SessionPreset::Aal1 => ((60, 3_600), (900, 2_592_000), Some((900, 604_800))),
            SessionPreset::Aal2 => ((60, 900), (900, 86_400), Some((300, 3_600))),
            SessionPreset::Aal3 => ((60, 300), (900, 43_200), Some((120, 900))),
            SessionPreset::Custom => ((1, session), (1, remember), None),
        };
        if !within(access, access_range.0, access_range.1) {
            return Some("SDK_AUTH_SESSION_ACCESS_TTL_SECONDS is outside the range of the preset");
        }
        if !within(session, session_range.0, session_range.1) {
            return Some("SDK_AUTH_SESSION_TTL_SECONDS is outside the range of the preset");
        }
        let remember_ok = if self.session_preset.allows_remember_me() {
            let cap = if self.session_preset == SessionPreset::Aal1 {
                2_592_000
            } else {
                31_536_000
            };
            within(remember, session, cap)
        } else {
            remember == session
        };
        if !remember_ok {
            return Some(
                "SDK_AUTH_SESSION_REMEMBER_ME_TTL_SECONDS is outside the range of the preset (aal2 and aal3 take none)",
            );
        }
        match (idle, idle_range) {
            (None, Some(_)) => {
                return Some(
                    "SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS 0 (off) needs the custom preset",
                );
            }
            (Some(idle), Some((low, high))) if !within(idle, low, high) => {
                return Some(
                    "SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS is outside the range of the preset",
                );
            }
            (Some(idle), _) if idle < touch * 2 || idle > remember => {
                return Some(
                    "SDK_AUTH_SESSION_IDLE_TIMEOUT_SECONDS must be at least twice the touch interval and at most the remember-me lifetime",
                );
            }
            _ => {}
        }
        None
    }

    /// Rejects unsafe or nonsensical configuration.
    pub fn validate(&self) -> Result<(), AuthError> {
        if let Some(message) = self.session_times_error() {
            return Err(AuthError::new(ErrorCode::Misconfigured, message, false));
        }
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
        let ceiling_is_bounded = self.max_consecutive_failures.is_none_or(|limit| {
            CONSECUTIVE_FAILURES.contains(&limit)
                && [
                    self.login_attempts,
                    self.network_attempts,
                    self.account_attempts,
                ]
                .iter()
                .all(|policy| policy.lockout <= LONGEST_LOCKOUT_UNDER_A_CEILING)
        });
        let grace_is_bounded = self
            .refresh_reuse_grace
            .is_none_or(|grace| grace > Duration::zero() && grace <= Duration::minutes(1));
        let lifetimes_are_ordered = self.access_token_ttl <= self.session_ttl
            && self.session_ttl <= self.remember_me_ttl
            && self.remember_me_ttl <= Duration::days(365);
        if !positive
            || !lifetimes_are_ordered
            || !grace_is_bounded
            || !ceiling_is_bounded
            || self.account_deletion_grace < Duration::zero()
            || self.account_deletion_grace > Duration::days(365)
            || self.email_change_ttl < Duration::minutes(5)
            || self.email_change_ttl > Duration::hours(24)
            || self.email_change_revert_ttl < Duration::hours(1)
            || self.email_change_revert_ttl > Duration::days(30)
            || self.login_failure_floor < Duration::zero()
            || self.login_failure_floor > Duration::milliseconds(*LOGIN_FAILURE_FLOOR_MS.end())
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
