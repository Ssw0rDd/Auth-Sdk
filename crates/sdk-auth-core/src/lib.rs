//! Runtime-agnostic authentication domain and application services.
//!
//! Hosts provide storage and cryptographic adapters. The core owns validation,
//! state transitions, token rotation, realm isolation, and security events.
#![cfg_attr(docsrs, feature(doc_cfg))]

mod blocking;
mod breach;
mod config;
mod export;
mod facades;
mod failure_floor;
mod federation;
mod flow;
mod iam;
mod identity;
mod key_check;
mod model;
mod ports;
mod sdk;
mod service;
mod signals;
mod webauthn;

pub use breach::{
    BreachMetrics, COMPROMISED_MARK_DAYS, CompromisedPasswordPolicy, LOGIN_BREACH_QUEUE,
    LoginBreachCheck, LoginBreachWorker, MEMORY_BREACH_MARKS, MemoryBreachMarks, REVOKE_ATTEMPTS,
    RevokePause,
};
pub use config::{
    AuthConfig, CONSECUTIVE_FAILURES, EmailOtpMode, LOGIN_FAILURE_FLOOR_MS, LoginAttemptPolicy,
    SessionOverrides, SessionPreset, SessionTimes,
};
pub use export::{
    AccountDataExport, EXPORT_AUDIT_LIMIT, ExportedAccount, ExportedAuditRecord, ExportedDevice,
    ExportedIdentity, ExportedPasskey, ExportedSession,
};
pub use facades::{
    AuditService, AuthenticationService, AuthenticatorService, IdentityService, OutboxService,
    RecoveryService, SessionService,
};
pub use federation::{
    BeginFederatedLoginRequest, CompleteFederatedLink, CompleteFederatedLinkRequest, EmailEvidence,
    EmailEvidenceGrade, FederatedIdentity, FederatedIdentityKey, FederatedLinkDispatch,
    FederatedLinkProof, FederatedLinkResolution, FederatedLoginOutcome,
    FederatedRegistrationResolution, FederatedResolution, FederationConfig, FederationService,
    FederationStore, PendingFederatedLink, RegisterFederatedUser, UnlinkFederatedIdentity,
    UnlinkFederatedIdentityRequest, UnlinkFederatedIdentityResolution, VerifiedFederatedClaims,
};
pub use flow::{
    AdvanceAuthFlow, AuthFlow, AuthFlowIntent, AuthFlowService, AuthFlowSnapshot, AuthFlowStatus,
    AuthFlowStep, AuthFlowStepKind, CancelAuthFlow, PrimaryAuthMethod, StartAuthFlow,
};
pub use iam::{
    ApiKeyAuthentication, ApiKeyGrant, ApplicationPermissionSpec, AuthorizationConfig,
    AuthorizationCredential, AuthorizationService, AuthorizeRequest, BootstrapIam, CreateApiKey,
    CreatePermission, CreateRole, CreateServiceAccount, IamAdminProof, IamService, IamStore,
    ReconcileApplicationRole, ReconciledApplicationRole, RotateApiKey, StoredApiKey,
};
pub use identity::{IdentityFacts, IdentityPolicy, IdentityResolution, IdentityResolver};
pub use key_check::{
    PasswordSeal, ResealedPasswords, check_root_keys, password_sealer, verify_root_key_backup,
};
pub use model::{
    AccessTokenRecord, AccessValidation, AccountDeletionRequest, AccountSecurityState,
    Authentication, BeginTotpEnrollmentRequest, BeginTotpReplacementRequest, ChallengeDispatch,
    ChallengeKind, ChangePasswordRequest, CompleteEmailOtpRequest, CompleteLoginRequest,
    ConfirmTotpEnrollmentRequest, EmailChangeConfirmation, EmailOtpDelivery,
    ImportLegacyUserRequest, LegacyUserImportOutcome, LoginOutcome, LoginRequest, ManageMfaRequest,
    MfaLoginChallenge, MfaManagementProof, RefreshRequest, RegisterRequest, Registration,
    RequestEmailChangeRequest, RequestEmailOtpOutcome, RequestEmailOtpRequest,
    ResetPasswordRequest, RevokeTrustedDeviceRequest, ScheduledAccountDeletion, SecondFactorMethod,
    SecondFactorProof, SetPasswordRequest, TotpActivation, TotpEnrollment, TrustedDeviceGrant,
};
pub use ports::BREACH_LOOKUPS_IN_FLIGHT;
pub use ports::BREACH_LOOKUPS_PER_HOLDER;
pub use ports::{
    AccountStatus, ActivateTotp, AttemptDecision, AttemptKey, AuditStore, AuthFlowMutation,
    AuthFlowStore, AuthStore, BreachCheckCounts, BreachCheckMode, BreachMark, BreachMarkKey,
    BreachMarks, BreachUnavailable, ChallengeStore, ChangePassword, ClaimEventsRequest,
    ClaimedEvent, Clock, CompleteEmailChange, CompleteEmailOtp, CompleteMfaLogin, CreateSession,
    CreateTrustedDevice, CreateUser, DeleteAccount, DisableAccount, EmailChangeChallenge,
    EmailChangeKind, EmailChangeOutcome, EmailOtpCompletionOutcome, EmailOtpLookup, EmailOtpStore,
    EnableAccount, EventStore, FlowBoundMfaCompletion, FlowBoundPasswordChallenge,
    FlowBoundPasswordLogin, FlowReceiptGrant, FlowReceiptOperation, IdentityStore, KeyCheck,
    LeasedEventStore, MAX_CLOCK_SKEW, MfaChallengeLookup, MfaCompletionOutcome,
    MfaEnrollmentOutcome, MfaFlowBinding, MfaStore, MutateAuthFlow, OneTimeChallenge,
    OneTimeOutcome, PasswordBreachChecker, PasswordLoginCommit, PasswordLoginGrant,
    PasswordLoginGuard, PendingTotpEnrollment, PurgeExpired, PurgeReport, RateLimitStore,
    RefreshRotation, RehashPassword, RevokeCompromisedPasswordAccess, RevokedAccess, RootKeyStore,
    RotateRefresh, RotateTrustedLogin, SessionCheck, SessionStore, SetInitialPassword,
    StoredEmailOtpChallenge, StoredFlowReceipt, StoredMfaLoginChallenge, StoredPasswordUser,
    StoredTotpFactor, StoredUser, SystemClock, TrustedLoginOutcome, UnitOfWorkCapabilities,
    UnitOfWorkStore, VerifiedManagementProof, VerifiedMfaProof, refreshed_last_seen_at,
    within_refresh_reuse_grace,
};
pub use sdk::{SdkAuth, SdkAuthBuilder, SdkStore};
pub use sdk_auth_crypto::{BlockingExecutor, BlockingFuture, BlockingJob};
pub use service::{AuthService, AuthServiceBuilder};
pub use signals::{
    AtomicSecurityCounters, LoginFailureMethod, LoginFailureReason, NoSecuritySignals,
    RateLimitScope, SecondFactorKind, SecurityCounter, SecuritySignal, SecuritySignals,
};
pub use webauthn::{
    AuthenticatorManagementProof, BeginPasskeyLoginRequest, BeginPasskeyRegistrationRequest,
    CompletePasskeyAuthentication, CompletePasskeyRegistration, FinishPasskeyLoginRequest,
    FinishPasskeyRegistrationRequest, MAX_CREDENTIAL_ID_BYTES, PasskeyAuthenticationOutcome,
    PasskeyCeremonyKind, PasskeyCeremonyLookup, PasskeyLoginChallenge,
    PasskeyRegistrationChallenge, PasskeyRegistrationOutcome, PasskeyService, PasskeyStore,
    PendingPasskeyCeremony, RenamePasskeyRequest, RevokePasskeyRequest, StoredPasskey,
    VersionedPasskeyCredential, WebAuthnAuthenticationResult, WebAuthnCeremony, WebAuthnEngine,
    WebAuthnProviderMetadata, WebAuthnRegistrationResult,
};
