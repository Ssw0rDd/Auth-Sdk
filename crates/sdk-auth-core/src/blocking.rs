//! CPU-heavy work kept off async worker threads.
//!
//! Argon2 takes tens of milliseconds and ~19 MiB per call. Run inline on an
//! async worker it stalls every other task on that thread, including database
//! I/O, and a burst of logins can allocate without bound. A host with a
//! runtime supplies a [`BlockingExecutor`] that runs the job on a blocking
//! pool and caps how many run at once. Without one, the core stays
//! runtime-neutral and runs the job inline.

use std::sync::{Arc, Mutex};

use sdk_auth_crypto::BlockingExecutor;
use sdk_auth_error::AuthError;

/// Runs `job` on `executor`, or inline when there is none.
pub(crate) async fn run<T, F>(
    executor: Option<&Arc<dyn BlockingExecutor>>,
    job: F,
) -> Result<T, AuthError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, AuthError> + Send + 'static,
{
    let Some(executor) = executor else {
        return job();
    };
    let slot = Arc::new(Mutex::new(None));
    let output = Arc::clone(&slot);
    executor
        .execute(Box::new(move || {
            let result = job();
            if let Ok(mut guard) = output.lock() {
                *guard = Some(result);
            }
        }))
        .await?;
    let result = slot.lock().map_err(|_| AuthError::crypto_failure())?.take();
    result.unwrap_or_else(|| Err(AuthError::crypto_failure()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sdk_auth_crypto::{BlockingFuture, BlockingJob};

    struct Deferred;

    impl BlockingExecutor for Deferred {
        fn execute(&self, job: BlockingJob) -> BlockingFuture {
            Box::pin(async move {
                job();
                Ok(())
            })
        }
    }

    struct Refusing;

    impl BlockingExecutor for Refusing {
        fn execute(&self, _job: BlockingJob) -> BlockingFuture {
            Box::pin(async { Err(AuthError::dependency_unavailable()) })
        }
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        use std::task::{Context, Poll, Waker};
        let mut future = std::pin::pin!(future);
        let mut context = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
                return output;
            }
        }
    }

    #[test]
    fn runs_inline_without_an_executor() {
        assert_eq!(block_on(run(None, || Ok(7))).ok(), Some(7));
    }

    #[test]
    fn returns_the_job_result_through_an_executor() {
        let executor: Arc<dyn BlockingExecutor> = Arc::new(Deferred);
        assert_eq!(block_on(run(Some(&executor), || Ok(7))).ok(), Some(7));
        let failed = block_on(run::<u8, _>(Some(&executor), || {
            Err(AuthError::invalid_credentials())
        }));
        assert_eq!(
            failed.err().map(|error| error.code()),
            Some(AuthError::invalid_credentials().code())
        );
    }

    #[test]
    fn surfaces_an_executor_that_did_not_run_the_job() {
        let executor: Arc<dyn BlockingExecutor> = Arc::new(Refusing);
        let refused = block_on(run(Some(&executor), || Ok(7)));
        assert_eq!(
            refused.err().map(|error| error.code()),
            Some(AuthError::dependency_unavailable().code())
        );
    }
}
