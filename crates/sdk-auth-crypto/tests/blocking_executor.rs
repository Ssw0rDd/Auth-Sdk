//! `TokioBlockingExecutor` contract: a job that dies reports failure to its
//! caller and gives its slot back, so one bad hash cannot wedge every login.
#![cfg(feature = "tokio")]

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sdk_auth_crypto::{BlockingExecutor as _, TokioBlockingExecutor};
use sdk_auth_error::{AuthError, ErrorCode};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_job_that_panics_fails_and_releases_its_slot() -> Result<(), AuthError> {
    let executor = TokioBlockingExecutor::new(NonZeroUsize::MIN);

    let failed = executor
        .execute(Box::new(|| {
            std::panic::resume_unwind(Box::new("simulated hashing failure"));
        }))
        .await;
    assert_eq!(
        failed.err().map(|error| error.code()),
        Some(ErrorCode::CryptoFailure)
    );

    // With a single slot, this would wait forever if the panic leaked it.
    let ran = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&ran);
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        executor.execute(Box::new(move || seen.store(true, Ordering::SeqCst))),
    )
    .await
    .map_err(|_| AuthError::dependency_unavailable())??;
    assert!(ran.load(Ordering::SeqCst));
    Ok(())
}
