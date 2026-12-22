//! Attack signals: closed-vocabulary events a host can count.
//!
//! Every value is an enum with a fixed set of variants, never a `String`, so
//! no address, network, session id or free text can reach a counter or a log
//! line by mistake. A signal is raised once per event, after the answer to the
//! caller is decided, and [`SecuritySignals::record`] must not block, fail or
//! take a lock: the sign-in path calls it.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::BreachMetrics;

/// Which sign-in method a failure belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LoginFailureMethod {
    /// Email and password.
    Password,
    /// Passwordless email code.
    EmailOtp,
    /// Passkey as the primary method.
    Passkey,
}

impl LoginFailureMethod {
    /// The label value: `password`, `email_otp` or `passkey`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::EmailOtp => "email_otp",
            Self::Passkey => "passkey",
        }
    }
}

/// Why a sign-in was refused after the checks that apply to every attempt.
///
/// A wrong password and an address with no account are the same reason, as
/// they are the same answer to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LoginFailureReason {
    /// The credentials did not match, or there is no such account.
    InvalidCredentials,
    /// The account's email is not verified yet.
    Unverified,
    /// The account is disabled.
    Disabled,
}

impl LoginFailureReason {
    /// The field value: `invalid_credentials`, `unverified` or `disabled`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "invalid_credentials",
            Self::Unverified => "unverified",
            Self::Disabled => "disabled",
        }
    }
}

/// Which second factor a wrong proof was for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecondFactorKind {
    /// A time-based one-time code.
    Totp,
    /// A single-use recovery code.
    RecoveryCode,
}

impl SecondFactorKind {
    /// The label value: `totp` or `recovery_code`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
        }
    }
}

/// Which limit refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RateLimitScope {
    /// Sign-in or code attempts for an account or network.
    Account,
    /// Second-factor attempts.
    SecondFactor,
}

impl RateLimitScope {
    /// The label value: `account` or `second_factor`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::SecondFactor => "second_factor",
        }
    }
}

/// An event worth counting. New variants can appear in a minor release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecuritySignal {
    /// A refresh token that was already used came back.
    RefreshTokenReuse,
    /// A trusted-device token that was already used came back.
    TrustedDeviceReplay,
    /// A sign-in was refused.
    LoginFailure {
        /// The method tried.
        method: LoginFailureMethod,
        /// Why it was refused.
        reason: LoginFailureReason,
    },
    /// A wrong second-factor proof.
    SecondFactorFailure {
        /// The factor tried.
        method: SecondFactorKind,
    },
    /// A request refused by a limit of the core.
    RateLimited {
        /// The limit that refused it.
        scope: RateLimitScope,
    },
    /// A stored password hash that is not what this service wrote for the
    /// account: its seal does not open, or it has none where one is required.
    PasswordHashRejected,
}

impl SecuritySignal {
    /// The name of the event, as in the `sdk_auth::audit` log target.
    #[must_use]
    pub const fn event(self) -> &'static str {
        match self {
            Self::RefreshTokenReuse => "refresh_token_reuse",
            Self::TrustedDeviceReplay => "trusted_device_replay",
            Self::LoginFailure { .. } => "login_failed",
            Self::SecondFactorFailure { .. } => "second_factor_failed",
            Self::RateLimited { .. } => "rate_limited",
            Self::PasswordHashRejected => "password_hash_rejected",
        }
    }
}

/// Receives the signals of a service.
///
/// `record` runs on the request path: it must be O(1), never block, never
/// panic and never fail. Hand the signal to a counter or a channel and return.
pub trait SecuritySignals: Send + Sync {
    /// Counts one occurrence of `signal`.
    fn record(&self, signal: SecuritySignal);
}

/// The default: signals are dropped (the log events are still written).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSecuritySignals;

impl SecuritySignals for NoSecuritySignals {
    fn record(&self, _signal: SecuritySignal) {}
}

/// Records `signal` to `sink` and writes its `sdk_auth::audit` event.
///
/// The event carries closed values only: no email, address, user agent,
/// password, code, token or session id.
pub(crate) fn raise(sink: &Arc<dyn SecuritySignals>, signal: SecuritySignal) {
    match signal {
        SecuritySignal::LoginFailure { method, reason } => tracing::info!(
            target: "sdk_auth::audit",
            kind = signal.event(),
            outcome = "failed",
            method = method.as_str(),
            reason = reason.as_str(),
        ),
        SecuritySignal::SecondFactorFailure { method } => tracing::info!(
            target: "sdk_auth::audit",
            kind = signal.event(),
            outcome = "failed",
            method = method.as_str(),
        ),
        SecuritySignal::RateLimited { scope } => tracing::info!(
            target: "sdk_auth::audit",
            kind = signal.event(),
            outcome = "failed",
            scope = scope.as_str(),
        ),
        SecuritySignal::RefreshTokenReuse
        | SecuritySignal::TrustedDeviceReplay
        | SecuritySignal::PasswordHashRejected => {
            tracing::warn!(
                target: "sdk_auth::audit",
                kind = signal.event(),
                outcome = "failed",
            );
        }
    }
    sink.record(signal);
}

// ---- counters ----------------------------------------------------------

/// One counter series at the time of a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityCounter {
    /// The metric name, ending in `_total`.
    pub name: &'static str,
    /// The label pairs of the series, in a fixed order; empty for none.
    pub labels: &'static [(&'static str, &'static str)],
    /// Occurrences since the process started.
    pub value: u64,
}

/// A series of the counters the core raises.
struct Series {
    name: &'static str,
    labels: &'static [(&'static str, &'static str)],
}

const SERIES: [Series; 10] = [
    Series {
        name: "sdk_auth_refresh_token_reuse_total",
        labels: &[],
    },
    Series {
        name: "sdk_auth_trusted_device_replay_total",
        labels: &[],
    },
    Series {
        name: "sdk_auth_login_failures_total",
        labels: &[("method", "password")],
    },
    Series {
        name: "sdk_auth_login_failures_total",
        labels: &[("method", "email_otp")],
    },
    Series {
        name: "sdk_auth_login_failures_total",
        labels: &[("method", "passkey")],
    },
    Series {
        name: "sdk_auth_second_factor_failures_total",
        labels: &[("method", "totp")],
    },
    Series {
        name: "sdk_auth_second_factor_failures_total",
        labels: &[("method", "recovery_code")],
    },
    Series {
        name: "sdk_auth_rate_limited_total",
        labels: &[("scope", "account")],
    },
    Series {
        name: "sdk_auth_rate_limited_total",
        labels: &[("scope", "second_factor")],
    },
    Series {
        name: "sdk_auth_integrity_failures_total",
        labels: &[("table", "users.password_hash")],
    },
];

type Labels = &'static [(&'static str, &'static str)];

/// The `clean`, `breached` and `unavailable` series of each breach stage.
const BREACH_SET: [Labels; 3] = [
    &[("stage", "set"), ("outcome", "clean")],
    &[("stage", "set"), ("outcome", "breached")],
    &[("stage", "set"), ("outcome", "unavailable")],
];
const BREACH_LOGIN: [Labels; 3] = [
    &[("stage", "login"), ("outcome", "clean")],
    &[("stage", "login"), ("outcome", "breached")],
    &[("stage", "login"), ("outcome", "unavailable")],
];

/// The series a signal moves. A new variant must get its series here.
const fn slot(signal: SecuritySignal) -> usize {
    match signal {
        SecuritySignal::RefreshTokenReuse => 0,
        SecuritySignal::TrustedDeviceReplay => 1,
        SecuritySignal::LoginFailure { method, .. } => match method {
            LoginFailureMethod::Password => 2,
            LoginFailureMethod::EmailOtp => 3,
            LoginFailureMethod::Passkey => 4,
        },
        SecuritySignal::SecondFactorFailure { method } => match method {
            SecondFactorKind::Totp => 5,
            SecondFactorKind::RecoveryCode => 6,
        },
        SecuritySignal::RateLimited { scope } => match scope {
            RateLimitScope::Account => 7,
            RateLimitScope::SecondFactor => 8,
        },
        SecuritySignal::PasswordHashRejected => 9,
    }
}

/// Counters for the signals of one kit.
///
/// Reading is a load of each atomic; recording is one `fetch_add`. The breach
/// check keeps its own counters in the core, which [`Self::render`] adds.
#[derive(Debug, Default)]
pub struct AtomicSecurityCounters {
    values: [AtomicU64; SERIES.len()],
}

impl AtomicSecurityCounters {
    /// Counters all at zero.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Every counter the core raises, in a fixed order, zeros included.
    #[must_use]
    pub fn snapshot(&self) -> Vec<SecurityCounter> {
        SERIES
            .iter()
            .zip(&self.values)
            .map(|(series, value)| SecurityCounter {
                name: series.name,
                labels: series.labels,
                value: value.load(Ordering::Relaxed),
            })
            .collect()
    }

    /// Every counter, with the breach check's added from `breach`, as a
    /// list of series.
    #[must_use]
    pub fn snapshot_with(&self, breach: Option<BreachMetrics>) -> Vec<SecurityCounter> {
        let mut counters = self.snapshot();
        let breach = breach.unwrap_or_default();
        counters.push(SecurityCounter {
            name: "sdk_auth_password_compromised_total",
            labels: &[("stage", "set")],
            value: breach.set.breached,
        });
        counters.push(SecurityCounter {
            name: "sdk_auth_password_compromised_total",
            labels: &[("stage", "login")],
            value: breach.login.breached,
        });
        let lookups = [(BREACH_SET, breach.set), (BREACH_LOGIN, breach.login)];
        for (labels, counts) in lookups {
            for (index, value) in [counts.clean, counts.breached, counts.unavailable]
                .into_iter()
                .enumerate()
            {
                counters.push(SecurityCounter {
                    name: "sdk_auth_breach_check_total",
                    labels: labels[index],
                    value,
                });
            }
        }
        counters
    }

    /// The counters in the Prometheus text format (version 0.0.4), with the
    /// breach check's from `breach`. Every name has one `# TYPE` line.
    #[must_use]
    pub fn render(&self, breach: Option<BreachMetrics>) -> String {
        let mut text = String::new();
        let mut last = "";
        for counter in self.snapshot_with(breach) {
            if counter.name != last {
                let _ = writeln!(text, "# TYPE {} counter", counter.name);
                last = counter.name;
            }
            text.push_str(counter.name);
            if !counter.labels.is_empty() {
                text.push('{');
                for (index, (key, value)) in counter.labels.iter().enumerate() {
                    if index > 0 {
                        text.push(',');
                    }
                    let _ = write!(text, "{key}=\"{value}\"");
                }
                text.push('}');
            }
            let _ = writeln!(text, " {}", counter.value);
        }
        text
    }
}

impl SecuritySignals for AtomicSecurityCounters {
    fn record(&self, signal: SecuritySignal) {
        self.values[slot(signal)].fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, PoisonError};

    #[derive(Default)]
    struct Sink(Mutex<Vec<SecuritySignal>>);

    impl SecuritySignals for Sink {
        fn record(&self, signal: SecuritySignal) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(signal);
        }
    }

    #[test]
    fn raise_hands_the_signal_to_the_sink_once() {
        let sink = Arc::new(Sink::default());
        let dynamic: Arc<dyn SecuritySignals> = sink.clone();
        raise(&dynamic, SecuritySignal::RefreshTokenReuse);
        assert_eq!(
            *sink.0.lock().unwrap_or_else(PoisonError::into_inner),
            vec![SecuritySignal::RefreshTokenReuse]
        );
    }

    #[test]
    fn every_label_is_a_closed_lowercase_word() {
        let labels = [
            LoginFailureMethod::Password.as_str(),
            LoginFailureMethod::EmailOtp.as_str(),
            LoginFailureMethod::Passkey.as_str(),
            LoginFailureReason::InvalidCredentials.as_str(),
            LoginFailureReason::Unverified.as_str(),
            LoginFailureReason::Disabled.as_str(),
            SecondFactorKind::Totp.as_str(),
            SecondFactorKind::RecoveryCode.as_str(),
            RateLimitScope::Account.as_str(),
            RateLimitScope::SecondFactor.as_str(),
        ];
        for label in labels {
            assert!(
                label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
                "{label}"
            );
        }
    }
}

#[cfg(test)]
mod counter_tests {
    use super::*;

    /// `None` when the series is missing, so a test that asks for one that
    /// does not exist fails on the comparison instead of panicking.
    fn value(counters: &AtomicSecurityCounters, name: &str, label: &str) -> Option<u64> {
        counters
            .snapshot()
            .iter()
            .find(|counter| {
                counter.name == name
                    && (label.is_empty() || counter.labels.iter().any(|(_, value)| *value == label))
            })
            .map(|counter| counter.value)
    }

    #[test]
    fn a_signal_moves_its_own_series_once() {
        let counters = AtomicSecurityCounters::new();
        counters.record(SecuritySignal::LoginFailure {
            method: LoginFailureMethod::EmailOtp,
            reason: LoginFailureReason::InvalidCredentials,
        });
        counters.record(SecuritySignal::RefreshTokenReuse);
        counters.record(SecuritySignal::RateLimited {
            scope: RateLimitScope::SecondFactor,
        });
        let total: u64 = counters.snapshot().iter().map(|c| c.value).sum();
        assert_eq!(total, 3);
        assert_eq!(
            value(&counters, "sdk_auth_login_failures_total", "email_otp"),
            Some(1)
        );
        assert_eq!(
            value(&counters, "sdk_auth_refresh_token_reuse_total", ""),
            Some(1)
        );
        assert_eq!(
            value(&counters, "sdk_auth_rate_limited_total", "second_factor"),
            Some(1)
        );
    }

    #[test]
    fn every_signal_variant_has_a_series_with_matching_labels() {
        let pairs = [
            (
                SecuritySignal::RefreshTokenReuse,
                "sdk_auth_refresh_token_reuse_total",
                "",
            ),
            (
                SecuritySignal::TrustedDeviceReplay,
                "sdk_auth_trusted_device_replay_total",
                "",
            ),
            (
                SecuritySignal::SecondFactorFailure {
                    method: SecondFactorKind::RecoveryCode,
                },
                "sdk_auth_second_factor_failures_total",
                "recovery_code",
            ),
            (
                SecuritySignal::RateLimited {
                    scope: RateLimitScope::Account,
                },
                "sdk_auth_rate_limited_total",
                "account",
            ),
            (
                SecuritySignal::LoginFailure {
                    method: LoginFailureMethod::Passkey,
                    reason: LoginFailureReason::Disabled,
                },
                "sdk_auth_login_failures_total",
                "passkey",
            ),
            (
                SecuritySignal::PasswordHashRejected,
                "sdk_auth_integrity_failures_total",
                "users.password_hash",
            ),
        ];
        for (signal, name, label) in pairs {
            let counters = AtomicSecurityCounters::new();
            counters.record(signal);
            assert_eq!(value(&counters, name, label), Some(1), "{name} {label}");
            assert_eq!(counters.snapshot().iter().map(|c| c.value).sum::<u64>(), 1);
        }
    }

    #[test]
    fn the_text_has_one_type_line_per_name_and_a_fixed_series_count() {
        let counters = AtomicSecurityCounters::new();
        let text = counters.render(None);
        let types = text
            .lines()
            .filter(|line| line.starts_with("# TYPE"))
            .count();
        let series = text.lines().filter(|line| !line.starts_with('#')).count();
        assert_eq!(types, 8);
        assert_eq!(series, SERIES.len() + 2 + 6);
        assert!(text.contains("sdk_auth_login_failures_total{method=\"password\"} 0\n"));
        assert!(
            text.contains(
                "sdk_auth_breach_check_total{stage=\"login\",outcome=\"unavailable\"} 0\n"
            )
        );
        assert!(!text.contains('@'));
    }

    #[test]
    fn breach_counts_are_added_from_the_core() {
        let mut metrics = BreachMetrics::default();
        metrics.login.breached = 4;
        metrics.set.clean = 9;
        let text = AtomicSecurityCounters::new().render(Some(metrics));
        assert!(text.contains("sdk_auth_password_compromised_total{stage=\"login\"} 4\n"));
        assert!(text.contains("sdk_auth_breach_check_total{stage=\"set\",outcome=\"clean\"} 9\n"));
    }

    #[test]
    fn recording_is_safe_from_many_threads() {
        let counters = std::sync::Arc::new(AtomicSecurityCounters::new());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let counters = std::sync::Arc::clone(&counters);
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        counters.record(SecuritySignal::TrustedDeviceReplay);
                    }
                })
            })
            .collect();
        for handle in handles {
            assert!(handle.join().is_ok());
        }
        assert_eq!(
            value(&counters, "sdk_auth_trusted_device_replay_total", ""),
            Some(8000)
        );
    }
}
