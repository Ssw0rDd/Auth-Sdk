//! Keeps memory-hard password hashing from stalling async worker threads.

use std::{
    num::NonZeroUsize,
    ops::RangeInclusive,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{BlockingExecutor, BlockingFuture, BlockingJob, PasswordEngine};
use sdk_auth_error::AuthError;
use sdk_auth_types::SecretString;
use tokio::{
    runtime::{Handle, RuntimeFlavor},
    sync::{Semaphore, TryAcquireError},
};

/// Concurrent hashes a host may configure. Each Argon2 call holds ~19 MiB.
pub const CONCURRENT_HASHES: RangeInclusive<usize> = 1..=256;
/// Wait for a hashing slot a host may configure, in milliseconds.
pub const HASH_QUEUE_TIMEOUT_MS: RangeInclusive<u64> = 100..=30_000;
/// Default wait for a hashing slot.
pub const DEFAULT_HASH_QUEUE_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs blocking jobs on Tokio's blocking pool, at most `limit` at once.
///
/// Waiting for a slot is asynchronous and does not hold a thread or hash
/// memory: at most `limit` Argon2 calls exist at any moment. The wait is
/// bounded (2 s by default): when no slot frees in time the job fails with
/// [`AuthError::hashing_busy`], a retryable error, so a burst of logins is
/// shed instead of queuing without limit. The slot is released when the job
/// ends, even if the caller stopped waiting. Works on current-thread and
/// multi-thread runtimes; a full queue and a failed sign-in need the runtime's
/// timer (`enable_all`, as `#[tokio::main]` does).
pub struct TokioBlockingExecutor {
    slots: Arc<Semaphore>,
    queue_timeout: Duration,
}

impl TokioBlockingExecutor {
    /// Allows `limit` concurrent jobs; each waits up to 2 s for a slot.
    #[must_use]
    pub fn new(limit: NonZeroUsize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(limit.get())),
            queue_timeout: DEFAULT_HASH_QUEUE_TIMEOUT,
        }
    }

    /// Sets how long a job waits for a free slot before it fails with
    /// [`AuthError::hashing_busy`].
    #[must_use]
    pub fn with_queue_timeout(mut self, timeout: Duration) -> Self {
        self.queue_timeout = timeout;
        self
    }

    /// One slot per available CPU, and at least two.
    #[must_use]
    pub fn recommended() -> Self {
        let cpus = std::thread::available_parallelism().map_or(2, NonZeroUsize::get);
        Self::new(NonZeroUsize::new(cpus.max(2)).unwrap_or(NonZeroUsize::MIN))
    }
}

impl BlockingExecutor for TokioBlockingExecutor {
    fn execute(&self, job: BlockingJob) -> BlockingFuture {
        let slots = Arc::clone(&self.slots);
        let wait = self.queue_timeout;
        Box::pin(async move {
            let handle = Handle::try_current().map_err(|_| AuthError::dependency_unavailable())?;
            // A free slot is taken at once; only a full queue arms the timer.
            let slot = match Arc::clone(&slots).try_acquire_owned() {
                Ok(slot) => slot,
                Err(TryAcquireError::NoPermits) => {
                    tokio::time::timeout(wait, slots.acquire_owned())
                        .await
                        .map_err(|_| AuthError::hashing_busy())?
                        .map_err(|_| AuthError::dependency_unavailable())?
                }
                Err(TryAcquireError::Closed) => return Err(AuthError::dependency_unavailable()),
            };
            handle
                .spawn_blocking(move || {
                    let _slot = slot;
                    job();
                })
                .await
                .map_err(|_| AuthError::crypto_failure())
        })
    }

    fn wait_until(&self, deadline: Instant) -> BlockingFuture {
        Box::pin(async move {
            Handle::try_current().map_err(|_| AuthError::dependency_unavailable())?;
            tokio::time::sleep_until(deadline.into()).await;
            Ok(())
        })
    }
}

/// Runs a [`PasswordEngine`] inside `tokio::task::block_in_place` when the
/// caller is on a multi-thread Tokio runtime.
///
/// Argon2id with the recommended settings takes tens of milliseconds and
/// ~19 MiB per call. The core's use cases are `async`, so without this wrapper
/// every concurrent login occupies a worker thread for the whole hash and
/// delays unrelated requests on that worker. `block_in_place` hands the
/// worker's other tasks to another thread first.
///
/// On a current-thread runtime, or outside Tokio, the engine runs inline:
/// `block_in_place` is not available there and the behavior is unchanged.
#[deprecated(
    since = "0.8.0",
    note = "set a TokioBlockingExecutor with blocking_executor(): it bounds concurrent hashes"
)]
pub struct OffloadedPasswordEngine {
    inner: Arc<dyn PasswordEngine>,
}

#[allow(deprecated)]
impl OffloadedPasswordEngine {
    /// Wraps an existing engine.
    #[must_use]
    pub fn new(inner: Arc<dyn PasswordEngine>) -> Self {
        Self { inner }
    }

    fn run<T>(&self, operation: impl FnOnce(&dyn PasswordEngine) -> T) -> T {
        let multi_thread = Handle::try_current()
            .is_ok_and(|handle| handle.runtime_flavor() == RuntimeFlavor::MultiThread);
        if multi_thread {
            tokio::task::block_in_place(|| operation(self.inner.as_ref()))
        } else {
            operation(self.inner.as_ref())
        }
    }
}

#[allow(deprecated)]
impl PasswordEngine for OffloadedPasswordEngine {
    fn hash(&self, password: &SecretString) -> Result<String, AuthError> {
        self.run(|engine| engine.hash(password))
    }

    fn verify(&self, password: &SecretString, encoded: &str) -> Result<bool, AuthError> {
        self.run(|engine| engine.verify(password, encoded))
    }

    fn fake_verify(&self, password: &SecretString) -> Result<(), AuthError> {
        self.run(|engine| engine.fake_verify(password))
    }

    fn needs_rehash(&self, encoded: &str) -> bool {
        // Parses a PHC header only; cheap enough to stay on the worker.
        self.inner.needs_rehash(encoded)
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn a_wait_ends_at_its_deadline_and_holds_no_slot() -> Result<(), AuthError> {
        let executor = TokioBlockingExecutor::new(NonZeroUsize::MIN);
        let deadline = Instant::now() + Duration::from_millis(60);
        let wait = executor.wait_until(deadline);
        executor.execute(Box::new(|| {})).await?;
        wait.await?;
        assert!(Instant::now() >= deadline);
        executor.wait_until(deadline).await
    }

    #[tokio::test(flavor = "current_thread")]
    async fn executor_runs_jobs_off_a_current_thread_runtime() -> Result<(), AuthError> {
        let executor = TokioBlockingExecutor::recommended();
        let ran = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&ran);
        let caller = std::thread::current().id();
        let other = Arc::new(std::sync::Mutex::new(None));
        let thread = Arc::clone(&other);
        executor
            .execute(Box::new(move || {
                seen.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut slot) = thread.lock() {
                    *slot = Some(std::thread::current().id());
                }
            }))
            .await?;
        assert_eq!(ran.load(Ordering::SeqCst), 1);
        let worker = other
            .lock()
            .map_err(|_| AuthError::crypto_failure())?
            .take();
        assert!(worker.is_some_and(|id| id != caller));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn executor_never_exceeds_its_limit() -> Result<(), AuthError> {
        let executor = Arc::new(TokioBlockingExecutor::new(
            NonZeroUsize::new(2).ok_or_else(AuthError::invalid_input)?,
        ));
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut jobs = Vec::new();
        for _ in 0..12 {
            let (executor, running, peak) = (
                Arc::clone(&executor),
                Arc::clone(&running),
                Arc::clone(&peak),
            );
            jobs.push(tokio::spawn(async move {
                executor
                    .execute(Box::new(move || {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(15));
                        running.fetch_sub(1, Ordering::SeqCst);
                    }))
                    .await
            }));
        }
        for job in jobs {
            job.await.map_err(|_| AuthError::crypto_failure())??;
        }
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_queue_fails_fast_with_a_retryable_error() -> Result<(), AuthError> {
        let timeout = std::time::Duration::from_millis(150);
        let executor =
            Arc::new(TokioBlockingExecutor::new(NonZeroUsize::MIN).with_queue_timeout(timeout));
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let (started, running) = tokio::sync::oneshot::channel::<()>();
        let holder = {
            let executor = Arc::clone(&executor);
            tokio::spawn(async move {
                executor
                    .execute(Box::new(move || {
                        let _sent = started.send(());
                        let _released = hold.recv();
                    }))
                    .await
            })
        };
        running.await.map_err(|_| AuthError::crypto_failure())?;

        let begun = std::time::Instant::now();
        let refused = executor.execute(Box::new(|| {})).await;
        let waited = begun.elapsed();
        assert_eq!(refused, Err(AuthError::hashing_busy()));
        assert!(refused.err().is_some_and(|error| error.retryable()));
        assert!(waited >= timeout, "returned before the timeout: {waited:?}");
        assert!(
            waited < timeout + std::time::Duration::from_secs(2),
            "waited far past the timeout: {waited:?}"
        );

        // The slot frees, and the next job runs normally.
        release.send(()).map_err(|_| AuthError::crypto_failure())?;
        holder.await.map_err(|_| AuthError::crypto_failure())??;
        executor.execute(Box::new(|| {})).await
    }

    #[test]
    fn hashing_bounds_match_the_documented_ranges() {
        assert_eq!(CONCURRENT_HASHES, 1..=256);
        assert_eq!(HASH_QUEUE_TIMEOUT_MS, 100..=30_000);
        let default = u64::try_from(DEFAULT_HASH_QUEUE_TIMEOUT.as_millis()).unwrap_or(0);
        assert!(HASH_QUEUE_TIMEOUT_MS.contains(&default));
    }

    #[test]
    fn executor_refuses_outside_a_runtime() {
        let executor = TokioBlockingExecutor::recommended();
        let mut future = executor.execute(Box::new(|| {}));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let polled = future.as_mut().poll(&mut context);
        assert!(matches!(polled, std::task::Poll::Ready(Err(_))));
    }
    use crate::Argon2PasswordEngine;

    fn engine() -> Result<OffloadedPasswordEngine, AuthError> {
        Ok(OffloadedPasswordEngine::new(Arc::new(
            Argon2PasswordEngine::recommended()?,
        )))
    }

    fn round_trip(engine: &OffloadedPasswordEngine) -> Result<(), AuthError> {
        let password = SecretString::new("correct horse battery staple");
        let encoded = engine.hash(&password)?;
        assert!(engine.verify(&password, &encoded)?);
        assert!(!engine.verify(&SecretString::new("wrong password value"), &encoded)?);
        engine.fake_verify(&password)?;
        assert!(!engine.needs_rehash(&encoded));
        Ok(())
    }

    #[test]
    fn works_outside_any_runtime() -> Result<(), AuthError> {
        round_trip(&engine()?)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn works_on_a_current_thread_runtime() -> Result<(), AuthError> {
        round_trip(&engine()?)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn works_on_a_multi_thread_runtime() -> Result<(), AuthError> {
        round_trip(&engine()?)
    }
}
