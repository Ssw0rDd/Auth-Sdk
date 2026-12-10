//! Keeps memory-hard password hashing from stalling async worker threads.

use std::{num::NonZeroUsize, sync::Arc};

use crate::{BlockingExecutor, BlockingFuture, BlockingJob, PasswordEngine};
use sdk_auth_error::AuthError;
use sdk_auth_types::SecretString;
use tokio::{
    runtime::{Handle, RuntimeFlavor},
    sync::Semaphore,
};

/// Runs blocking jobs on Tokio's blocking pool, at most `limit` at once.
///
/// Waiting for a slot is asynchronous, so a burst of logins queues without
/// holding threads or hash memory: at most `limit` Argon2 calls exist at any
/// moment. The slot is released when the job ends, even if the caller
/// stopped waiting. Works on current-thread and multi-thread runtimes.
pub struct TokioBlockingExecutor {
    slots: Arc<Semaphore>,
}

impl TokioBlockingExecutor {
    /// Allows `limit` concurrent jobs.
    #[must_use]
    pub fn new(limit: NonZeroUsize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(limit.get())),
        }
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
        Box::pin(async move {
            let handle = Handle::try_current().map_err(|_| AuthError::dependency_unavailable())?;
            let slot = slots
                .acquire_owned()
                .await
                .map_err(|_| AuthError::dependency_unavailable())?;
            handle
                .spawn_blocking(move || {
                    let _slot = slot;
                    job();
                })
                .await
                .map_err(|_| AuthError::crypto_failure())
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
