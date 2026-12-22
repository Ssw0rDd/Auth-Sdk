//! Port for CPU-heavy work that must not run on async worker threads.

use std::{future::Future, pin::Pin, time::Instant};

use sdk_auth_error::AuthError;

/// A job for [`BlockingExecutor::execute`].
pub type BlockingJob = Box<dyn FnOnce() + Send + 'static>;

/// Completion of a [`BlockingJob`].
pub type BlockingFuture = Pin<Box<dyn Future<Output = Result<(), AuthError>> + Send + 'static>>;

/// Runs CPU-heavy jobs, such as password hashing, away from async workers.
///
/// Argon2 takes tens of milliseconds and ~19 MiB per call. Run inline on an
/// async worker it stalls every other task on that thread, database I/O
/// included, and a burst of logins allocates without bound. Implementations
/// should therefore cap how many jobs run at once, and hold that cap until
/// the job itself ends, not until the caller stops waiting.
pub trait BlockingExecutor: Send + Sync {
    /// Runs `job` to completion. An error means the job did not finish.
    fn execute(&self, job: BlockingJob) -> BlockingFuture;

    /// Completes at `deadline`, or at once when it has passed. Failed password
    /// sign-ins wait here, so their duration does not tell whether the account
    /// exists. This default has no timer and does not wait.
    fn wait_until(&self, _deadline: Instant) -> BlockingFuture {
        Box::pin(std::future::ready(Ok(())))
    }
}
