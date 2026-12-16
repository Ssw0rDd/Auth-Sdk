//! The breached-password check: every new password (stage `set`) and the
//! account's password after a correct sign-in (stage `login`).
//!
//! The source is the [`PasswordBreachChecker`] port: the core makes no
//! network call and spawns nothing. The login stage only queues a lookup on
//! the sign-in path; a host with a runtime drains the queue with
//! [`LoginBreachWorker`].

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration as Pause;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sdk_auth_error::{AuthError, ErrorCode, PasswordRejectedReason};
use sdk_auth_types::{AuditRecord, AuthEventKind, SecretString};
use zeroize::Zeroizing;

use crate::ports::BREACH_LOOKUPS_PER_HOLDER;
use crate::ports::{
    AuditStore, AuthStore, BREACH_LOOKUPS_IN_FLIGHT, BreachCheckCounts, BreachCheckMode,
    BreachMark, BreachMarkKey, BreachMarks, Clock, PasswordBreachChecker,
    RevokeCompromisedPasswordAccess, RevokedAccess, append_audit_unsupported,
    is_append_audit_unsupported,
};
use crate::service::rate_limited;

/// Lookups the login stage queues at most. A full queue drops a new one and
/// counts it in [`BreachMetrics::dropped`]; the next sign-in asks again.
pub const LOGIN_BREACH_QUEUE: usize = 1024;

/// Marks a [`MemoryBreachMarks`] keeps by default.
pub const MEMORY_BREACH_MARKS: usize = 100_000;

/// Days a `Compromised` mark is kept. Only a new password ends it: the
/// password does not leave the breach lists, and a mark that expired with the
/// recheck period would let the next correct sign-in open a session before
/// the lookup marked it again.
pub const COMPROMISED_MARK_DAYS: i64 = 400;

/// Times the login stage tries to end an account's sessions after it has
/// marked the password breached. The mark stops every later lookup, so a
/// revocation that is given up on is not made again.
pub const REVOKE_ATTEMPTS: usize = 3;

/// The pauses between those attempts, when the host supplies a
/// [`RevokePause`].
const REVOKE_PAUSES: [Pause; REVOKE_ATTEMPTS - 1] = [Pause::from_secs(1), Pause::from_secs(2)];

/// What a correct sign-in does when the account's password is known to be
/// breached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompromisedPasswordPolicy {
    /// No session until the password changes: the sign-in fails with
    /// `PASSWORD_CHANGE_REQUIRED` and the host sends a reset link.
    #[default]
    RequireChange,
    /// The sign-in goes on, and the session says the password must change.
    /// For hosts that cannot deliver a reset link.
    Flag,
    /// No lookup after a sign-in.
    Off,
}

impl CompromisedPasswordPolicy {
    /// `require_change`, `flag` or `off`, as `SDK_AUTH_COMPROMISED_PASSWORD`
    /// names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RequireChange => "require_change",
            Self::Flag => "flag",
            Self::Off => "off",
        }
    }
}

/// The breach check's counters since the service was built.
///
/// Built only by the service: a field may be added in a minor release. Start
/// from [`Default`] to make one in a test.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BreachMetrics {
    /// Lookups of new passwords (sign-up, set, change, reset). `breached` is
    /// also the number of new passwords refused as compromised.
    pub set: BreachCheckCounts,
    /// Lookups of account passwords after a correct sign-in. `breached` is
    /// also the number of passwords marked compromised.
    pub login: BreachCheckCounts,
    /// Login-stage lookups dropped because the queue was full.
    pub dropped: u64,
    /// Findings under `require_change` whose sessions could not be revoked
    /// in any of [`REVOKE_ATTEMPTS`] attempts. The password stays marked, so
    /// the next sign-in is refused, but the sessions the account had open
    /// live until they expire.
    pub revocations_failed: u64,
}

/// Which lookup a [`BreachGuard`] answers, for the counters and the log.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Stage {
    Set,
    Login,
}

impl Stage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Login => "login",
        }
    }
}

#[derive(Default)]
struct Counters {
    clean: AtomicU64,
    breached: AtomicU64,
    unavailable: AtomicU64,
    busy: AtomicU64,
    limited: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> BreachCheckCounts {
        BreachCheckCounts {
            clean: self.clean.load(Ordering::Relaxed),
            breached: self.breached.load(Ordering::Relaxed),
            unavailable: self.unavailable.load(Ordering::Relaxed),
            busy: self.busy.load(Ordering::Relaxed),
            limited: self.limited.load(Ordering::Relaxed),
        }
    }
}

/// Why a lookup gave no answer.
#[derive(Debug)]
enum NoAnswer {
    /// The holder already runs [`BREACH_LOOKUPS_PER_HOLDER`] lookups: the
    /// source was not asked.
    Limited,
    /// Every lookup place was taken: the source was not asked.
    Busy,
    /// The source did not answer.
    Down,
}

/// Why a lookup got no place.
#[derive(Debug, PartialEq, Eq)]
enum Refused {
    /// Its holder already runs [`BREACH_LOOKUPS_PER_HOLDER`] lookups.
    Holder,
    /// [`BREACH_LOOKUPS_IN_FLIGHT`] lookups are running.
    Full,
}

/// One running lookup; leaves its place, and its holder's, when dropped.
struct InFlight<'a> {
    guard: &'a BreachGuard,
    holder: Option<String>,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if let Some(holder) = self.holder.take() {
            let mut holders = self.guard.holders();
            if let Some(running) = holders.get_mut(&holder) {
                *running = running.saturating_sub(1);
                if *running == 0 {
                    holders.remove(&holder);
                }
            }
        }
        self.guard.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The breach source, its mode and what it answered so far.
pub(crate) struct BreachGuard {
    checker: Arc<dyn PasswordBreachChecker>,
    mode: BreachCheckMode,
    /// Set by the first unavailable answer, cleared by the next good one: one
    /// warning per outage, whatever the stage, not one per request.
    down: AtomicBool,
    /// Lookups running now, both stages together, at most
    /// [`BREACH_LOOKUPS_IN_FLIGHT`].
    in_flight: AtomicUsize,
    /// Lookups running now per holder, at most [`BREACH_LOOKUPS_PER_HOLDER`]
    /// each. A holder leaves the map with its last lookup, so the map never
    /// has more than [`BREACH_LOOKUPS_IN_FLIGHT`] entries.
    holders: Mutex<HashMap<String, usize>>,
    /// Set by the first lookup refused because every place is taken, cleared
    /// by the next that finds one: one warning per saturation, not one per
    /// request.
    saturated: AtomicBool,
    set: Counters,
    login: Counters,
    dropped: AtomicU64,
    revocations_failed: AtomicU64,
}

impl BreachGuard {
    pub(crate) fn new(checker: Arc<dyn PasswordBreachChecker>, mode: BreachCheckMode) -> Self {
        Self {
            checker,
            mode,
            down: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            holders: Mutex::new(HashMap::new()),
            saturated: AtomicBool::new(false),
            set: Counters::default(),
            login: Counters::default(),
            dropped: AtomicU64::new(0),
            revocations_failed: AtomicU64::new(0),
        }
    }

    fn holders(&self) -> MutexGuard<'_, HashMap<String, usize>> {
        self.holders.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place among the running lookups, and one of `holder`'s when there
    /// is a holder. The holder's own limit is checked first, so a holder
    /// past it is told so even when every place is taken.
    fn enter(&self, holder: Option<&str>) -> Result<InFlight<'_>, Refused> {
        let mut holders = self.holders();
        if let Some(holder) = holder
            && holders
                .get(holder)
                .is_some_and(|running| *running >= BREACH_LOOKUPS_PER_HOLDER)
        {
            return Err(Refused::Holder);
        }
        // A compare-exchange loop rather than `fetch_update`, which nightly
        // deprecates for `try_update`, a name the MSRV does not have.
        let mut running = self.in_flight.load(Ordering::Acquire);
        loop {
            if running >= BREACH_LOOKUPS_IN_FLIGHT {
                return Err(Refused::Full);
            }
            match self.in_flight.compare_exchange_weak(
                running,
                running + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(current) => running = current,
            }
        }
        if let Some(holder) = holder {
            *holders.entry(holder.to_owned()).or_insert(0) += 1;
        }
        Ok(InFlight {
            guard: self,
            holder: holder.map(str::to_owned),
        })
    }

    /// Asks the source, counts the answer and logs an outage once. A holder
    /// past its own limit gets no lookup and is counted as limited, without
    /// a log line or anything that names the holder. With every place taken
    /// it asks nothing either, counts the lookup as busy and logs one warning
    /// per saturation.
    async fn lookup(
        &self,
        digest: &Zeroizing<[u8; 20]>,
        stage: Stage,
        holder: Option<&str>,
    ) -> Result<bool, NoAnswer> {
        let counters = match stage {
            Stage::Set => &self.set,
            Stage::Login => &self.login,
        };
        let _running = match self.enter(holder) {
            Ok(running) => running,
            Err(Refused::Holder) => {
                counters.limited.fetch_add(1, Ordering::Relaxed);
                return Err(NoAnswer::Limited);
            }
            Err(Refused::Full) => {
                counters.busy.fetch_add(1, Ordering::Relaxed);
                if !self.saturated.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        stage = stage.as_str(),
                        mode = self.mode.as_str(),
                        "every password breach lookup place is taken"
                    );
                }
                return Err(NoAnswer::Busy);
            }
        };
        self.saturated.store(false, Ordering::Relaxed);
        match self.checker.check(digest).await {
            Ok(breached) => {
                if self.down.swap(false, Ordering::Relaxed) {
                    tracing::info!(
                        stage = stage.as_str(),
                        "the password breach source answers again"
                    );
                }
                let counter = if breached {
                    &counters.breached
                } else {
                    &counters.clean
                };
                counter.fetch_add(1, Ordering::Relaxed);
                Ok(breached)
            }
            Err(reason) => {
                counters.unavailable.fetch_add(1, Ordering::Relaxed);
                if !self.down.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        stage = stage.as_str(),
                        mode = self.mode.as_str(),
                        reason = reason.as_str(),
                        "the password breach source is unavailable"
                    );
                }
                Err(NoAnswer::Down)
            }
        }
    }

    /// Looks a new password up. A breached password is
    /// `password_rejected:compromised`; an outage is accepted in `api` and
    /// refused with the retryable `DEPENDENCY_UNAVAILABLE` in `strict`.
    /// `holder` (a network or an account) runs at most
    /// [`BREACH_LOOKUPS_PER_HOLDER`] lookups at once; past that its request
    /// is `RATE_LIMITED` in either mode and the source is not asked. With
    /// every lookup place taken the source is not asked either: `api` accepts
    /// the password as during an outage, and `strict` refuses the request as
    /// busy.
    pub(crate) async fn check(
        &self,
        password: &SecretString,
        holder: Option<&str>,
    ) -> Result<(), AuthError> {
        match self
            .lookup(&password_sha1(password), Stage::Set, holder)
            .await
        {
            Ok(true) => Err(AuthError::password_rejected(
                PasswordRejectedReason::Compromised,
            )),
            Ok(false) => Ok(()),
            Err(NoAnswer::Limited) => Err(rate_limited()),
            Err(NoAnswer::Busy) => match self.mode {
                BreachCheckMode::Api => Ok(()),
                BreachCheckMode::Strict => Err(AuthError::breach_check_busy()),
            },
            Err(NoAnswer::Down) => match self.mode {
                BreachCheckMode::Api => Ok(()),
                BreachCheckMode::Strict => Err(AuthError::breach_check_unavailable()),
            },
        }
    }

    /// Lookups of new passwords.
    pub(crate) fn counts(&self) -> BreachCheckCounts {
        self.set.snapshot()
    }

    pub(crate) fn metrics(&self) -> BreachMetrics {
        BreachMetrics {
            set: self.set.snapshot(),
            login: self.login.snapshot(),
            dropped: self.dropped.load(Ordering::Relaxed),
            revocations_failed: self.revocations_failed.load(Ordering::Relaxed),
        }
    }
}

/// A pause the host supplies between two attempts to end an account's
/// sessions, such as `|pause| Box::pin(tokio::time::sleep(pause))`.
pub type RevokePause = Arc<dyn Fn(Pause) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// The SHA-1 of the password exactly as received: the only thing a breach
/// source gets.
pub(crate) fn password_sha1(password: &SecretString) -> Zeroizing<[u8; 20]> {
    use sha1::Digest as _;
    let mut hasher = sha1::Sha1::new();
    hasher.update(password.expose_secret().as_bytes());
    let mut digest = Zeroizing::new([0_u8; 20]);
    digest.copy_from_slice(&hasher.finalize());
    digest
}

/// The login stage: after a correct password, a breached one is found and
/// marked, and the next correct sign-in with it follows the policy.
///
/// Passed to [`AuthServiceBuilder::login_breach_check`](crate::AuthServiceBuilder::login_breach_check)
/// together with a breach source. It only runs on password sign-ins. The
/// lookup fails open: an unanswered lookup, a full queue or marks that cannot
/// be written never refuse a sign-in. Under
/// [`CompromisedPasswordPolicy::RequireChange`], marks that cannot be read do
/// refuse it, with the retryable `DEPENDENCY_UNAVAILABLE`: with the marks out
/// of reach, a breached password cannot be told from a clean one.
///
/// Under `RequireChange`, the lookup that finds a breached password also
/// revokes every session the account has open, so a session opened before the
/// finding does not outlive it. A session the finding itself races with (a
/// second factor answered after the lookup, a slow commit) is not revoked;
/// the next sign-in is refused.
pub struct LoginBreachCheck {
    policy: CompromisedPasswordPolicy,
    recheck_after: Duration,
    marks: Arc<dyn BreachMarks>,
    audit: Option<Arc<dyn AuditStore>>,
    wake: Arc<dyn Fn() + Send + Sync>,
    revoke_pause: Option<RevokePause>,
}

impl LoginBreachCheck {
    /// The login stage with `policy`, clean marks kept 30 days (breached ones
    /// [`COMPROMISED_MARK_DAYS`]) in a [`MemoryBreachMarks`], and `wake`
    /// called after every queued lookup so
    /// the host's [`LoginBreachWorker`] tasks take it.
    #[must_use]
    pub fn new(policy: CompromisedPasswordPolicy, wake: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            policy,
            recheck_after: Duration::days(30),
            marks: Arc::new(MemoryBreachMarks::new()),
            audit: None,
            wake,
            revoke_pause: None,
        }
    }

    /// How long a clean mark is trusted before the password is looked up
    /// again: 1 to 90 days. A breached mark is not looked up again; it is
    /// kept [`COMPROMISED_MARK_DAYS`].
    ///
    /// # Errors
    ///
    /// `MISCONFIGURED` outside that range.
    pub fn recheck_after(mut self, period: Duration) -> Result<Self, AuthError> {
        if period < Duration::days(1) || period > Duration::days(90) {
            return Err(AuthError::new(
                ErrorCode::Misconfigured,
                "the breach recheck period must be 1 to 90 days",
                false,
            ));
        }
        self.recheck_after = period;
        Ok(self)
    }

    /// Keeps the marks in `marks` (Redis, to share them between replicas).
    #[must_use]
    pub fn marks(mut self, marks: Arc<dyn BreachMarks>) -> Self {
        self.marks = marks;
        self
    }

    /// Records a breached password found after a sign-in in `audit`, as a
    /// `PasswordCompromised` audit record with its outbox event. `SdkAuth`
    /// passes its own store; without one, the finding is only logged.
    #[must_use]
    pub fn audit_store(mut self, audit: Arc<dyn AuditStore>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Waits `pause` between the attempts to end an account's sessions after
    /// a finding (1 s, then 2 s), so a store that is briefly away is tried
    /// again once it is back. The core has no timer: a host with a runtime
    /// passes its own sleep. Without one the attempts follow each other at
    /// once. The pause runs in the worker task that took the lookup, never on
    /// the sign-in path.
    #[must_use]
    pub fn revoke_pause(mut self, pause: RevokePause) -> Self {
        self.revoke_pause = Some(pause);
        self
    }

    pub(crate) const fn policy(&self) -> CompromisedPasswordPolicy {
        self.policy
    }

    pub(crate) fn has_audit_store(&self) -> bool {
        self.audit.is_some()
    }
}

/// One queued lookup: which password, and its SHA-1. The password itself
/// left with the request.
struct LoginBreachJob {
    key: BreachMarkKey,
    digest: Zeroizing<[u8; 20]>,
}

impl fmt::Debug for LoginBreachJob {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoginBreachJob")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// Where a password, or a proof that rests on one, is being accepted: the
/// `stage` of the log line when the marks cannot be read. A closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProofStage {
    /// A password sign-in.
    Login,
    /// The current password given again, or a fresh MFA session standing in
    /// for it, to manage the account.
    Reauth,
    /// A second factor after a password sign-in, or its reset link.
    SecondFactor,
}

impl ProofStage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Reauth => "reauth",
            Self::SecondFactor => "second_factor",
        }
    }
}

/// What one read of the marks gave.
enum MarkRead {
    Marked(BreachMark),
    Unmarked,
    /// The marks could not be read under `flag`: the password is accepted
    /// and nothing is queued.
    Unreadable,
}

#[derive(Default)]
struct LoginQueue {
    jobs: VecDeque<LoginBreachJob>,
    /// Queued or being looked up: a second sign-in does not queue it again.
    pending: HashSet<BreachMarkKey>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) struct LoginStage {
    guard: Arc<BreachGuard>,
    pub(crate) policy: CompromisedPasswordPolicy,
    recheck_after: Duration,
    marks: Arc<dyn BreachMarks>,
    audit: Option<Arc<dyn AuditStore>>,
    /// The accounts and sessions the finding revokes, under `require_change`.
    accounts: Option<Arc<dyn AuthStore>>,
    wake: Arc<dyn Fn() + Send + Sync>,
    revoke_pause: Option<RevokePause>,
    queue: Mutex<LoginQueue>,
}

impl LoginStage {
    pub(crate) fn new(
        guard: Arc<BreachGuard>,
        check: LoginBreachCheck,
        accounts: Option<Arc<dyn AuthStore>>,
    ) -> Self {
        Self {
            guard,
            policy: check.policy,
            recheck_after: check.recheck_after,
            marks: check.marks,
            audit: check.audit,
            accounts,
            wake: check.wake,
            revoke_pause: check.revoke_pause,
            queue: Mutex::new(LoginQueue::default()),
        }
    }

    /// After a correct password, at a sign-in or when the password proves
    /// its owner again: whether it must not be accepted because it is marked
    /// compromised under `require_change`. No mark queues a lookup, through
    /// the same queue and limits for both.
    ///
    /// # Errors
    ///
    /// `DEPENDENCY_UNAVAILABLE` when the marks cannot be read under
    /// `require_change`: a mark may be there, and a password that may be
    /// breached must not open a session or prove anything. Under `flag` the
    /// password is accepted.
    pub(crate) async fn must_change(
        &self,
        stage: ProofStage,
        key: BreachMarkKey,
        password: &SecretString,
        now: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        match self.read(stage, key, now).await? {
            MarkRead::Marked(mark) => Ok(self.refused(mark)),
            MarkRead::Unmarked => {
                self.enqueue(key, password_sha1(password));
                Ok(false)
            }
            MarkRead::Unreadable => Ok(false),
        }
    }

    /// Whether the password at `key` is refused, without the password: the
    /// mark is `Compromised` under `require_change`. Nothing is read or
    /// queued under any other policy. For proofs that rest on a password
    /// typed earlier, such as a second factor or a session opened with one.
    ///
    /// # Errors
    ///
    /// `DEPENDENCY_UNAVAILABLE` when the marks cannot be read under
    /// `require_change`.
    pub(crate) async fn refuses(
        &self,
        stage: ProofStage,
        key: BreachMarkKey,
        now: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        if self.policy != CompromisedPasswordPolicy::RequireChange {
            return Ok(false);
        }
        Ok(matches!(
            self.read(stage, key, now).await?,
            MarkRead::Marked(mark) if self.refused(mark)
        ))
    }

    fn refused(&self, mark: BreachMark) -> bool {
        mark == BreachMark::Compromised && self.policy == CompromisedPasswordPolicy::RequireChange
    }

    /// The mark at `key`, read once for `stage`.
    async fn read(
        &self,
        stage: ProofStage,
        key: BreachMarkKey,
        now: DateTime<Utc>,
    ) -> Result<MarkRead, AuthError> {
        match self.marks.get(key, now).await {
            Ok(Some(mark)) => Ok(MarkRead::Marked(mark)),
            Ok(None) => Ok(MarkRead::Unmarked),
            Err(_) if self.policy == CompromisedPasswordPolicy::RequireChange => {
                tracing::warn!(
                    stage = stage.as_str(),
                    "the breach marks could not be read; the password is refused"
                );
                Err(AuthError::dependency_unavailable())
            }
            Err(_) => {
                tracing::debug!("the breach marks could not be read; the password is accepted");
                Ok(MarkRead::Unreadable)
            }
        }
    }

    fn enqueue(&self, key: BreachMarkKey, digest: Zeroizing<[u8; 20]>) {
        {
            let mut queue = lock(&self.queue);
            if queue.pending.contains(&key) {
                return;
            }
            if queue.jobs.len() >= LOGIN_BREACH_QUEUE {
                self.guard.dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
            queue.pending.insert(key);
            queue.jobs.push_back(LoginBreachJob { key, digest });
        }
        (self.wake)();
    }

    fn next(&self) -> Option<LoginBreachJob> {
        lock(&self.queue).jobs.pop_front()
    }

    fn done(&self, key: BreachMarkKey) {
        lock(&self.queue).pending.remove(&key);
    }

    /// Whether the password at `key` is marked compromised. False when the
    /// policy is `off` or the marks cannot be read.
    pub(crate) async fn is_compromised(&self, key: BreachMarkKey, now: DateTime<Utc>) -> bool {
        self.policy != CompromisedPasswordPolicy::Off
            && matches!(
                self.marks.get(key, now).await,
                Ok(Some(BreachMark::Compromised))
            )
    }
}

/// A password queued or being looked up; leaves `pending` when dropped.
struct Pending<'a> {
    stage: &'a LoginStage,
    key: BreachMarkKey,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.stage.done(self.key);
    }
}

/// Drains the login stage's queue.
///
/// Clone it into as many tasks as should look up at once (the `sdk-auth`
/// kit runs four); each calls [`Self::run_queued`] whenever the stage's wake
/// hook fires. Lookups run here, never on the sign-in path.
#[derive(Clone)]
pub struct LoginBreachWorker {
    stage: Arc<LoginStage>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for LoginBreachWorker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoginBreachWorker")
            .finish_non_exhaustive()
    }
}

impl LoginBreachWorker {
    pub(crate) fn new(stage: Arc<LoginStage>, clock: Arc<dyn Clock>) -> Self {
        Self { stage, clock }
    }

    /// Looks up queued passwords until the queue is empty and returns how
    /// many it took.
    pub async fn run_queued(&self) -> usize {
        let mut taken = 0_usize;
        while let Some(job) = self.stage.next() {
            // Leaves `pending` even when the lookup panics, so the password
            // is queued again by its next sign-in.
            let _pending = Pending {
                stage: &self.stage,
                key: job.key,
            };
            self.screen(job).await;
            taken = taken.saturating_add(1);
        }
        taken
    }

    async fn screen(&self, job: LoginBreachJob) {
        let stage = &self.stage;
        let now = self.clock.now();
        // Another replica may have marked it since the sign-in.
        if matches!(stage.marks.get(job.key, now).await, Ok(Some(_))) {
            return;
        }
        let Ok(breached) = stage.guard.lookup(&job.digest, Stage::Login, None).await else {
            // Fails open, on an outage or with every lookup place taken; the
            // next sign-in queues it again.
            return;
        };
        let mark = if breached {
            BreachMark::Compromised
        } else {
            BreachMark::Clean
        };
        let ttl = if breached {
            Duration::days(COMPROMISED_MARK_DAYS)
        } else {
            stage.recheck_after
        };
        if stage.marks.put(job.key, mark, now, ttl).await.is_err() {
            // Nothing is recorded or revoked for a finding that is not kept:
            // the next sign-in would open a session again, and queue the same
            // lookup, one record and one revocation per sign-in.
            tracing::warn!(stage = "login", "a breach mark could not be kept");
            return;
        }
        if breached {
            self.record_compromised(job.key, now).await;
            if stage.policy == CompromisedPasswordPolicy::RequireChange {
                self.revoke_sessions(job.key).await;
            }
        }
    }

    /// Ends every session the account has open, and every second-factor
    /// sign-in still pending: the password that opened them is marked
    /// breached, and no session is to outlive that finding. Skipped when the
    /// account's password has changed since the sign-in that queued the
    /// lookup: the access then belongs to the new password. The store checks
    /// that and writes in one transaction.
    ///
    /// The mark is already kept, so no later lookup comes back to this, and
    /// the refused sign-in must never end sessions (whoever knows the password
    /// would end the account's sessions with every attempt). So a store that
    /// fails is tried [`REVOKE_ATTEMPTS`] times here, with the host's pause
    /// between them, and then given up on, loudly and counted.
    async fn revoke_sessions(&self, key: BreachMarkKey) {
        let Some(accounts) = &self.stage.accounts else {
            return;
        };
        for attempt in 0..REVOKE_ATTEMPTS {
            match Self::revoke_current(accounts.as_ref(), key, self.clock.now()).await {
                Ok(RevokedAccess {
                    sessions: 0,
                    challenges: 0,
                }) => return,
                Ok(revoked) => {
                    tracing::info!(
                        stage = "login",
                        sessions = revoked.sessions,
                        challenges = revoked.challenges,
                        "ended the access of an account whose password is breached"
                    );
                    return;
                }
                Err(_) => {
                    if let (Some(pause), Some(pause_hook)) =
                        (REVOKE_PAUSES.get(attempt), &self.stage.revoke_pause)
                    {
                        pause_hook(*pause).await;
                    }
                }
            }
        }
        self.stage
            .guard
            .revocations_failed
            .fetch_add(1, Ordering::Relaxed);
        tracing::error!(
            stage = "login",
            attempts = REVOKE_ATTEMPTS,
            "the sessions of an account whose password is breached could not be revoked; its password stays marked and the sessions it has open stay until they expire"
        );
    }

    async fn revoke_current(
        accounts: &dyn AuthStore,
        key: BreachMarkKey,
        now: DateTime<Utc>,
    ) -> Result<RevokedAccess, AuthError> {
        let mut audit = AuditRecord::succeeded_system_action(
            key.realm_id,
            key.user_id,
            AuthEventKind::SessionsRevoked,
            now,
        )
        .published();
        r#"{"stage":"login","reason":"password_compromised"}"#.clone_into(&mut audit.metadata_json);
        accounts
            .revoke_compromised_password_access(RevokeCompromisedPasswordAccess {
                realm_id: key.realm_id,
                user_id: key.user_id,
                revision: key.revision,
                now,
                audit,
            })
            .await
    }

    /// The `PasswordCompromised` audit record and its outbox event.
    async fn record_compromised(&self, key: BreachMarkKey, now: DateTime<Utc>) {
        let mut audit = AuditRecord::succeeded_system_action(
            key.realm_id,
            key.user_id,
            AuthEventKind::PasswordCompromised,
            now,
        )
        .published();
        r#"{"stage":"login"}"#.clone_into(&mut audit.metadata_json);
        let refused = match &self.stage.audit {
            Some(store) => store.append_audit(audit).await.err(),
            None => Some(append_audit_unsupported()),
        };
        match refused {
            None => {}
            // A store that cannot do it never will: said once per process,
            // not once per finding.
            Some(error) if is_append_audit_unsupported(&error) => {
                static WARNED: AtomicBool = AtomicBool::new(false);
                if !WARNED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        stage = "login",
                        "the store does not append audit records on their own: breached passwords found after a sign-in are marked but not recorded"
                    );
                }
            }
            Some(_) => tracing::warn!(
                stage = "login",
                "a breached password was found after a sign-in but could not be recorded"
            ),
        }
    }
}

/// Marks in process memory: at most a capacity (100 000 by default), the
/// least recently used `Clean` mark dropped first, and a `Compromised` one
/// only when no `Clean` mark is left. Each process keeps its own; replicas
/// share marks through the Redis adapter.
pub struct MemoryBreachMarks {
    capacity: usize,
    state: Mutex<MarkTable>,
}

#[derive(Default)]
struct MarkTable {
    entries: HashMap<BreachMarkKey, MarkEntry>,
    /// Use order of the `Clean` marks: the smallest stamp is the least
    /// recently used key.
    order: BTreeMap<u64, BreachMarkKey>,
    /// Use order of the `Compromised` marks, dropped only after every
    /// `Clean` one.
    kept: BTreeMap<u64, BreachMarkKey>,
    clock: u64,
}

#[derive(Clone, Copy)]
struct MarkEntry {
    mark: BreachMark,
    expires_at: DateTime<Utc>,
    stamp: u64,
}

impl MarkTable {
    fn order_of(&mut self, mark: BreachMark) -> &mut BTreeMap<u64, BreachMarkKey> {
        match mark {
            BreachMark::Clean => &mut self.order,
            BreachMark::Compromised => &mut self.kept,
        }
    }

    fn stamp(&mut self, key: BreachMarkKey, mark: BreachMark) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        let stamp = self.clock;
        self.order_of(mark).insert(stamp, key);
        stamp
    }
}

impl MemoryBreachMarks {
    /// Up to [`MEMORY_BREACH_MARKS`] marks.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(MEMORY_BREACH_MARKS)
    }

    /// Up to `capacity` marks (at least one).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            state: Mutex::new(MarkTable::default()),
        }
    }
}

impl Default for MemoryBreachMarks {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl BreachMarks for MemoryBreachMarks {
    async fn get(
        &self,
        key: BreachMarkKey,
        now: DateTime<Utc>,
    ) -> Result<Option<BreachMark>, AuthError> {
        let mut table = lock(&self.state);
        let Some(entry) = table.entries.get(&key).copied() else {
            return Ok(None);
        };
        table.order_of(entry.mark).remove(&entry.stamp);
        if entry.expires_at <= now {
            table.entries.remove(&key);
            return Ok(None);
        }
        let stamp = table.stamp(key, entry.mark);
        if let Some(current) = table.entries.get_mut(&key) {
            current.stamp = stamp;
        }
        Ok(Some(entry.mark))
    }

    async fn put(
        &self,
        key: BreachMarkKey,
        mark: BreachMark,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> Result<(), AuthError> {
        let expires_at = now
            .checked_add_signed(ttl)
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        let mut table = lock(&self.state);
        let stamp = table.stamp(key, mark);
        let entry = MarkEntry {
            mark,
            expires_at,
            stamp,
        };
        if let Some(previous) = table.entries.insert(key, entry) {
            table.order_of(previous.mark).remove(&previous.stamp);
        }
        while table.entries.len() > self.capacity {
            let Some((_, oldest)) = table.order.pop_first().or_else(|| table.kept.pop_first())
            else {
                break;
            };
            table.entries.remove(&oldest);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    use super::*;
    use crate::ports::BreachUnavailable;
    use sdk_auth_types::{RealmId, UserId};

    /// Runs a future that completes without waiting, as every
    /// `MemoryBreachMarks` call does.
    fn now_or_never<T>(future: impl Future<Output = Result<T, AuthError>>) -> Result<T, AuthError> {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(output) => output,
            Poll::Pending => Err(AuthError::new(ErrorCode::Internal, "pending", false)),
        }
    }

    fn key(revision: u64) -> BreachMarkKey {
        BreachMarkKey {
            realm_id: RealmId::new(),
            user_id: UserId::new(),
            revision,
        }
    }

    #[test]
    fn memory_marks_expire_and_drop_the_least_recently_used() -> Result<(), AuthError> {
        let marks = MemoryBreachMarks::with_capacity(2);
        let now = Utc::now();
        let month = Duration::days(30);
        let (first, second, third) = (key(1), key(2), key(3));
        now_or_never(marks.put(first, BreachMark::Clean, now, month))?;
        now_or_never(marks.put(second, BreachMark::Clean, now, month))?;
        // Reading `first` makes `second` the least recently used.
        assert_eq!(
            now_or_never(marks.get(first, now))?,
            Some(BreachMark::Clean)
        );
        now_or_never(marks.put(third, BreachMark::Clean, now, month))?;
        assert_eq!(now_or_never(marks.get(second, now))?, None);
        assert_eq!(
            now_or_never(marks.get(first, now))?,
            Some(BreachMark::Clean)
        );
        assert_eq!(
            now_or_never(marks.get(third, now))?,
            Some(BreachMark::Clean)
        );
        // A mark is gone at its expiry.
        assert_eq!(now_or_never(marks.get(first, now + month))?, None);
        // A new mark replaces the old one for the same key.
        now_or_never(marks.put(third, BreachMark::Compromised, now, Duration::days(1)))?;
        assert_eq!(
            now_or_never(marks.get(third, now))?,
            Some(BreachMark::Compromised)
        );
        Ok(())
    }

    /// A full table drops every `Clean` mark, however recently used, before
    /// a `Compromised` one.
    #[test]
    fn memory_marks_drop_clean_marks_before_compromised_ones() -> Result<(), AuthError> {
        let marks = MemoryBreachMarks::with_capacity(2);
        let now = Utc::now();
        let month = Duration::days(30);
        let (breached, clean, newer) = (key(1), key(2), key(3));
        now_or_never(marks.put(breached, BreachMark::Compromised, now, month))?;
        now_or_never(marks.put(clean, BreachMark::Clean, now, month))?;
        now_or_never(marks.get(clean, now))?;
        now_or_never(marks.put(newer, BreachMark::Clean, now, month))?;
        assert_eq!(now_or_never(marks.get(clean, now))?, None);
        assert_eq!(
            now_or_never(marks.get(breached, now))?,
            Some(BreachMark::Compromised)
        );
        // With only `Compromised` marks left, the least recently used goes.
        let other = key(4);
        now_or_never(marks.put(newer, BreachMark::Compromised, now, month))?;
        now_or_never(marks.get(newer, now))?;
        now_or_never(marks.put(other, BreachMark::Compromised, now, month))?;
        assert_eq!(now_or_never(marks.get(breached, now))?, None);
        assert_eq!(
            now_or_never(marks.get(newer, now))?,
            Some(BreachMark::Compromised)
        );
        Ok(())
    }

    /// With every lookup place taken the source is never asked: a new
    /// password follows the mode (accepted in `api`, busy in `strict`), a
    /// login lookup fails open, and each stage counts its own.
    #[test]
    fn a_full_set_of_places_is_busy_not_an_outage() -> Result<(), AuthError> {
        for mode in [BreachCheckMode::Api, BreachCheckMode::Strict] {
            let guard = BreachGuard::new(Arc::new(Never), mode);
            guard
                .in_flight
                .store(BREACH_LOOKUPS_IN_FLIGHT, Ordering::SeqCst);
            let refused = now_or_never(async {
                Ok::<_, AuthError>(
                    guard
                        .check(&SecretString::new("unused password"), None)
                        .await,
                )
            })?;
            let expected = match mode {
                BreachCheckMode::Api => Ok(()),
                BreachCheckMode::Strict => Err(AuthError::breach_check_busy()),
            };
            assert_eq!(refused, expected);
            let login = now_or_never(async {
                Ok::<_, AuthError>(
                    guard
                        .lookup(&Zeroizing::new([0; 20]), Stage::Login, None)
                        .await,
                )
            })?;
            assert!(matches!(login, Err(NoAnswer::Busy)));
            let metrics = guard.metrics();
            assert_eq!((metrics.set.busy, metrics.login.busy), (1, 1));
            assert_eq!((metrics.set.unavailable, metrics.login.unavailable), (0, 0));
            // A place comes back when its lookup ends.
            guard
                .in_flight
                .store(BREACH_LOOKUPS_IN_FLIGHT - 1, Ordering::SeqCst);
            now_or_never(async {
                Ok::<_, AuthError>(
                    guard
                        .check(&SecretString::new("unused password"), None)
                        .await,
                )
            })??;
            assert_eq!(
                guard.in_flight.load(Ordering::SeqCst),
                BREACH_LOOKUPS_IN_FLIGHT - 1
            );
        }
        Ok(())
    }

    /// A request past its holder's own limit is counted as limited, once per
    /// request and apart from busy, also with every place taken; a request
    /// that finds every place taken is busy, not limited. Lookups after a
    /// sign-in have no holder and count nothing here.
    #[test]
    fn a_holder_past_its_limit_is_counted_as_limited_not_busy() -> Result<(), AuthError> {
        let guard = BreachGuard::new(Arc::new(Never), BreachCheckMode::Strict);
        let password = SecretString::new("unused password");
        let refusal = |holder: &'static str| {
            now_or_never(async { Ok::<_, AuthError>(guard.check(&password, Some(holder)).await) })
                .map(|checked| checked.err().map(|error| error.code()))
        };
        let mine: Vec<_> = (0..BREACH_LOOKUPS_PER_HOLDER)
            .map(|_| guard.enter(Some("net:a")))
            .collect();
        assert!(mine.iter().all(Result::is_ok));
        for _ in 0..3 {
            assert_eq!(refusal("net:a")?, Some(ErrorCode::RateLimited));
        }
        let metrics = guard.metrics();
        assert_eq!((metrics.set.limited, metrics.set.busy), (3, 0));

        guard
            .in_flight
            .store(BREACH_LOOKUPS_IN_FLIGHT, Ordering::SeqCst);
        assert_eq!(refusal("net:b")?, Some(ErrorCode::PoolExhausted));
        assert_eq!(refusal("net:a")?, Some(ErrorCode::RateLimited));
        let metrics = guard.metrics();
        assert_eq!((metrics.set.limited, metrics.set.busy), (4, 1));
        assert_eq!(metrics.login, BreachCheckCounts::default());
        Ok(())
    }

    /// A holder gets at most `BREACH_LOOKUPS_PER_HOLDER` places and all of
    /// them together `BREACH_LOOKUPS_IN_FLIGHT`; a holder leaves the map with
    /// its last lookup.
    #[test]
    fn holders_are_bounded_and_leave_with_their_last_lookup() {
        let guard = BreachGuard::new(Arc::new(Never), BreachCheckMode::Api);
        let mut mine = Vec::new();
        for _ in 0..BREACH_LOOKUPS_PER_HOLDER {
            let entered = guard.enter(Some("net:a"));
            assert!(entered.is_ok());
            mine.extend(entered.ok());
        }
        assert_eq!(guard.enter(Some("net:a")).err(), Some(Refused::Holder));
        let mut others = Vec::new();
        for index in BREACH_LOOKUPS_PER_HOLDER..BREACH_LOOKUPS_IN_FLIGHT {
            let entered = guard.enter(Some(&format!("net:{index}")));
            assert!(entered.is_ok());
            others.extend(entered.ok());
        }
        assert_eq!(guard.enter(Some("net:new")).err(), Some(Refused::Full));
        assert_eq!(guard.enter(None).err(), Some(Refused::Full));
        // Past its own limit a holder is told so, even with every place
        // taken.
        assert_eq!(guard.enter(Some("net:a")).err(), Some(Refused::Holder));
        assert_eq!(
            guard.holders().len(),
            BREACH_LOOKUPS_IN_FLIGHT - BREACH_LOOKUPS_PER_HOLDER + 1
        );

        drop(others);
        mine.pop();
        assert!(guard.enter(Some("net:a")).is_ok());
        assert!(guard.enter(None).is_ok());
        assert_eq!(
            guard.holders().get("net:a").copied(),
            Some(BREACH_LOOKUPS_PER_HOLDER - 1)
        );
        drop(mine);
        assert!(guard.holders().is_empty());
        assert_eq!(guard.in_flight.load(Ordering::Acquire), 0);
    }

    struct Never;

    #[async_trait]
    impl PasswordBreachChecker for Never {
        async fn check(&self, _sha1: &Zeroizing<[u8; 20]>) -> Result<bool, BreachUnavailable> {
            Ok(false)
        }
    }

    #[test]
    fn the_queue_holds_each_password_once_and_drops_past_its_bound() {
        let wakes = Arc::new(AtomicU64::new(0));
        let hook = {
            let wakes = Arc::clone(&wakes);
            Arc::new(move || {
                wakes.fetch_add(1, Ordering::Relaxed);
            })
        };
        let guard = Arc::new(BreachGuard::new(Arc::new(Never), BreachCheckMode::Api));
        let stage = LoginStage::new(
            Arc::clone(&guard),
            LoginBreachCheck::new(CompromisedPasswordPolicy::RequireChange, hook),
            None,
        );
        let digest = || Zeroizing::new([7_u8; 20]);
        let first = key(1);
        stage.enqueue(first, digest());
        stage.enqueue(first, digest());
        for revision in 2..=1_025 {
            stage.enqueue(key(revision), digest());
        }
        assert_eq!(wakes.load(Ordering::Relaxed), 1_024);
        assert_eq!(guard.metrics().dropped, 1);
        // Taken but not done: still not queued again.
        let job = stage.next().map(|job| job.key);
        assert_eq!(job, Some(first));
        stage.enqueue(first, digest());
        assert_eq!(guard.metrics().dropped, 1);
        stage.done(first);
        stage.enqueue(first, digest());
        assert_eq!(wakes.load(Ordering::Relaxed), 1_025);
        let debug = format!("{:?}", stage.next());
        assert!(
            debug.contains("LoginBreachJob") && !debug.contains("digest"),
            "{debug}"
        );
    }

    #[test]
    fn the_recheck_period_is_one_to_ninety_days() {
        let check = || LoginBreachCheck::new(CompromisedPasswordPolicy::Flag, Arc::new(|| {}));
        assert!(check().recheck_after(Duration::days(1)).is_ok());
        assert!(check().recheck_after(Duration::days(90)).is_ok());
        assert!(check().recheck_after(Duration::hours(23)).is_err());
        assert!(check().recheck_after(Duration::days(91)).is_err());
    }
}
