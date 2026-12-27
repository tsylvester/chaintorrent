//! Public closed-set diagnostic identifiers, coordinator-local refusal payloads, 32-family inner error confinement sum, constructor parameter structs, and uniquely owned pointer-sized [`InstallCoordinatorError`] for [`super`].

use artifact_verifier_port::error::ArtifactVerifierError;
use at_rest_cipher_port::error::AtRestCipherError;
use cas_port::error::CasError;
use chain_forms_port::error::ChainFormsError;
use chain_port::error::ChainError;
use claim_verifier_port::error::ClaimVerifierError;
use credential_store_port::error::CredentialStoreError;
use custody_port::error::CustodyError;
use discovery_port::error::DiscoveryError;
use entropy_port::error::EntropyError;
use envelope_port::error::EnvelopeError;
use filesystem_port::error::FilesystemError;
use firewall_port::error::FirewallError;
use hashing_port::error::HashingError;
use idempotency_store_port::error::IdempotencyStoreError;
use identity_port::error::IdentityError;
use ingest_port::error::IngestError;
use install_stage_port::acceptance::InstallStageCompositionRefusal;
use install_stage_port::declaration::{
    InstallCheckpointKind, InstallControlSurface, InstallHealthState, InstallOperationKind,
    InstallStageInnerFamilyKind, InstallStoreRootKind, OnboardingEntrySurface, RedirectScopeKind,
    UninstallPreservationPolicy,
};
use install_stage_port::error::InstallStageDisposition;
use ipc_port::error::IpcError;
use kdf_port::error::KdfError;
use lifecycle_port::error::LifecycleError;
use package_host_port::error::PackageHostError;
use pairing_stage_port::error::PairingStageError;
use payment_port::error::PaymentError;
use platform_paths_port::error::PlatformPathsError;
use publisher_proof_port::error::PublisherProofError;
use redirect_port::error::RedirectError;
use seed_host_port::error::SeedHostError;
use signature_port::error::SignatureError;
use storage_port::error::StorageError;
use submission_port::error::SubmissionError;
use transport_port::error::TransportError;
use wallet_port::error::WalletError;

use crate::declaration::CoordinatorDeclarationError;

/// Closed-set subsystem responsibility classification for secret-free `XA-04` coordinator diagnostics.
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING
/// // Contract: InstallCoordinatorFailureDomain::ALL is strictly ascending in derived Ord order and maps each variant to its canonical snake-case spelling.
/// // Arrange: the complete InstallCoordinatorFailureDomain::ALL array.
/// // Act: inspect spellings and verify strictly ascending adjacent ordering.
/// // Assert: spellings match the four canonical domains and every adjacent pair is strictly ascending.
/// use concrete_install_stage::error::InstallCoordinatorFailureDomain;
///
/// // Arrange
/// let all = InstallCoordinatorFailureDomain::ALL;
///
/// // Act
/// let names: Vec<&str> = all.iter().copied().map(InstallCoordinatorFailureDomain::name).collect();
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
///
/// // Assert
/// assert_eq!(
///     names,
///     vec![
///         "declaration_and_admission",
///         "host_provisioning",
///         "checkpoint_custody",
///         "inner_family_call",
///     ]
/// );
/// assert!(strictly_ascending);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallCoordinatorFailureDomain {
    /// Static declaration, composition admission, or install-time script refusal (`"declaration_and_admission"`).
    DeclarationAndAdmission,
    /// Host artifact, six-store-root, redirect backup, readiness probe, or uninstall confirmation refusal (`"host_provisioning"`).
    HostProvisioning,
    /// Durable checkpoint ordering or `CacheOnly` isolation refusal (`"checkpoint_custody"`).
    CheckpointCustody,
    /// Failure confined from one of the `32` declared inner family ports (`"inner_family_call"`).
    InnerFamilyCall,
}

/// Closed-set coordinator-local refusal kind mapping 1-to-1 onto [`InstallCoordinatorRefusal`] variants (`SI-01`..`SI-20`, `IC-01`..`IC-08`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-13, SI-19, SI-20, IC-08, XA-04, BRANCH-IDENTIFIER-SPELLING, BRANCH-REFUSAL-KIND-DOMAIN
/// // Contract: InstallCoordinatorRefusalKind exposes canonical snake-case spellings and maps each kind onto its owning InstallCoordinatorFailureDomain.
/// // Arrange: HealthNotReady and CacheOnlyIsolationBreach refusal kinds.
/// // Act: inspect name() and failure_domain() on both variants.
/// // Assert: HealthNotReady maps to "health_not_ready" in HostProvisioning and CacheOnlyIsolationBreach maps to "cache_only_isolation_breach" in CheckpointCustody.
/// use concrete_install_stage::error::{
///     InstallCoordinatorFailureDomain, InstallCoordinatorRefusalKind,
/// };
///
/// // Arrange
/// let health = InstallCoordinatorRefusalKind::HealthNotReady;
/// let cache_only = InstallCoordinatorRefusalKind::CacheOnlyIsolationBreach;
///
/// // Act
/// let health_name = health.name();
/// let health_domain = health.failure_domain();
/// let cache_name = cache_only.name();
/// let cache_domain = cache_only.failure_domain();
///
/// // Assert
/// assert_eq!(health_name, "health_not_ready");
/// assert_eq!(health_domain, InstallCoordinatorFailureDomain::HostProvisioning);
/// assert_eq!(cache_name, "cache_only_isolation_breach");
/// assert_eq!(cache_domain, InstallCoordinatorFailureDomain::CheckpointCustody);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallCoordinatorRefusalKind {
    /// Static coordinator declaration or pre-run admission refusal (`"declaration"`).
    Declaration,
    /// Pre-decode or pre-run install-stage composition refusal (`"composition"`).
    Composition,
    /// Forbidden install-time package-manager script invocation (`"install_time_script_forbidden"`).
    InstallTimeScriptForbidden,
    /// Release artifact payload exceeds configured byte ceiling (`"artifact_ceiling_exceeded"`).
    ArtifactCeilingExceeded,
    /// Two logical store roots or a store root and IPC endpoint coincide on disk (`"store_root_non_coincidence_violated"`).
    StoreRootNonCoincidenceViolated,
    /// Accepted package-manager redirect lacks its mandatory pre-change backup snapshot (`"redirect_backup_missing"`).
    RedirectBackupMissing,
    /// Active end-to-end readiness probe observed a non-`Ready` installation state (`"health_not_ready"`).
    HealthNotReady,
    /// Durable checkpoint sequence violated expected progression (`"checkpoint_sequence_violation"`).
    CheckpointSequenceViolation,
    /// Zero-identity `CacheOnly` mode attempted an excluded inner family (`"cache_only_isolation_breach"`).
    CacheOnlyIsolationBreach,
    /// Destructive uninstall preservation policy lacked explicit user confirmation (`"uninstall_removal_unconfirmed"`).
    UninstallRemovalUnconfirmed,
}

/// Coordinator-local secret-free refusal payload for [`InstallCoordinatorError`] (`SI-01`..`SI-20`, `IC-01`..`IC-08`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-02, SI-13, IC-01, IC-08, XA-04, BRANCH-REFUSAL-PROJECTIONS, BRANCH-REFUSAL-DEFAULT-DISPOSITION-PRE-EFFECT, BRANCH-REFUSAL-DEFAULT-DISPOSITION-VALUE, BRANCH-REFUSAL-DISPLAY-REDACTED
/// // Contract: InstallCoordinatorRefusal projects its kind, failure domain, default disposition, and redacted Display summary.
/// // Arrange: InstallTimeScriptForbidden and HealthNotReady refusal payloads.
/// // Act: read kind(), failure_domain(), default_disposition(), and Display output on both payloads.
/// // Assert: InstallTimeScriptForbidden defaults to ValueRefusal in DeclarationAndAdmission while HealthNotReady defaults to PreEffectFailure in HostProvisioning.
/// use concrete_install_stage::error::{
///     InstallCoordinatorFailureDomain, InstallCoordinatorRefusal, InstallCoordinatorRefusalKind,
/// };
/// use install_stage_port::declaration::{
///     InstallControlSurface, InstallHealthState, OnboardingEntrySurface,
/// };
/// use install_stage_port::error::InstallStageDisposition;
///
/// // Arrange
/// let script = InstallCoordinatorRefusal::InstallTimeScriptForbidden {
///     entry_surface: OnboardingEntrySurface::NpmBootstrap,
/// };
/// let health = InstallCoordinatorRefusal::HealthNotReady {
///     observed_state: InstallHealthState::Degraded,
///     control_surface: InstallControlSurface::Cli,
/// };
///
/// // Act
/// let script_disp = script.default_disposition();
/// let health_disp = health.default_disposition();
/// let health_rendered = health.to_string();
///
/// // Assert
/// assert_eq!(script.kind(), InstallCoordinatorRefusalKind::InstallTimeScriptForbidden);
/// assert_eq!(script.failure_domain(), InstallCoordinatorFailureDomain::DeclarationAndAdmission);
/// assert_eq!(script_disp, InstallStageDisposition::ValueRefusal);
/// assert_eq!(health.kind(), InstallCoordinatorRefusalKind::HealthNotReady);
/// assert_eq!(health.failure_domain(), InstallCoordinatorFailureDomain::HostProvisioning);
/// assert_eq!(health_disp, InstallStageDisposition::PreEffectFailure);
/// assert!(health_rendered.contains("health_not_ready"));
/// assert!(health_rendered.contains("degraded"));
/// assert!(health_rendered.contains("cli"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallCoordinatorRefusal {
    /// Static coordinator declaration or pre-run admission refusal from [`crate::declaration`].
    Declaration(Box<CoordinatorDeclarationError>),
    /// Pre-decode or pre-run composition refusal from [`install_stage_port::acceptance`].
    Composition(Box<InstallStageCompositionRefusal>),
    /// Forbidden install-time package-manager script invocation (`SI-02`, `IC-01`).
    InstallTimeScriptForbidden {
        /// Onboarding entry surface on which the forbidden install-time script was attempted.
        entry_surface: OnboardingEntrySurface,
    },
    /// Release artifact byte length exceeded the configured maximum ceiling (`SI-04`, `IC-02`).
    ArtifactCeilingExceeded {
        /// Observed artifact byte length.
        actual_bytes: u64,
        /// Configured maximum artifact byte ceiling.
        max_bytes: u64,
    },
    /// Store-root non-coincidence invariant violated (`Some(second_root)` for root-root collision; `None` for root-IPC collision, `SI-05`, `SI-14`).
    StoreRootNonCoincidenceViolated {
        /// First logical store root involved in the collision.
        first_root: InstallStoreRootKind,
        /// Second logical store root when two store roots collide, or `None` when colliding with the local IPC endpoint.
        second_root: Option<InstallStoreRootKind>,
    },
    /// Accepted package-manager redirect missing its mandatory pre-change backup snapshot (`SI-07`, `SI-08`, `IC-06`).
    RedirectBackupMissing {
        /// Package-manager redirect scope requiring a backup snapshot prior to mutation.
        scope: RedirectScopeKind,
    },
    /// Active end-to-end health probe observed a non-`Ready` state (`SI-13`, `IC-08`).
    HealthNotReady {
        /// Non-`Ready` health state returned by the active probe.
        observed_state: InstallHealthState,
        /// Control surface that observed `observed_state`.
        control_surface: InstallControlSurface,
    },
    /// Durable checkpoint progression violated expected order (`SI-15`, `SI-16`, `SI-17`, `IC-07`).
    CheckpointSequenceViolation {
        /// Next expected durable checkpoint in sequence.
        expected_checkpoint: InstallCheckpointKind,
        /// Observed checkpoint, or `None` when no prior checkpoint was recorded.
        observed_checkpoint: Option<InstallCheckpointKind>,
    },
    /// Zero-identity `CacheOnly` mode attempted an excluded inner family (`SI-19`, `SI-20`).
    CacheOnlyIsolationBreach {
        /// Inner family port whose invocation is forbidden in `CacheOnly` mode.
        attempted_family: InstallStageInnerFamilyKind,
    },
    /// Destructive uninstall policy lacked explicit user removal confirmation (`SI-18`).
    UninstallRemovalUnconfirmed {
        /// Uninstall preservation policy requiring explicit removal confirmation.
        policy: UninstallPreservationPolicy,
    },
}

/// Move-only inner-family error confinement sum holding every one of the `32` declared [`InstallStageInnerFamilyKind::ALL`] family errors unchanged behind uniquely owned `Box<...>` indirection (`SI-01`..`SI-20`, `IC-01`..`IC-08`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-15, IC-07, XA-04, BRANCH-INNER-ERROR-FAMILY-MAPPING, BRANCH-INNER-ERROR-DISPOSITION-PROJECTION, BRANCH-INNER-ERROR-DOWNCAST-MATCH, BRANCH-INNER-ERROR-DOWNCAST-MISMATCH
/// // Contract: InstallCoordinatorInnerError confines any declared inner family error via From, projects its family and disposition, and supports exact reference downcasting.
/// // Arrange: an EntropyError with PreEffectFailure disposition converted via From.
/// // Act: inspect inner_family(), disposition(), matching downcast_ref::<EntropyError>(), and mismatched downcast_ref::<FilesystemError>().
/// // Assert: family is Entropy, disposition is PreEffectFailure, matching downcast succeeds, and mismatched downcast returns None.
/// use concrete_install_stage::error::InstallCoordinatorInnerError;
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParams,
/// };
/// use filesystem_port::error::FilesystemError;
/// use install_stage_port::declaration::InstallStageInnerFamilyKind;
/// use install_stage_port::error::InstallStageDisposition;
///
/// // Arrange
/// let entropy_err = EntropyError::from_refusal_detail(EntropyRefusalParams {
///     disposition: EntropyDisposition::PreEffectFailure,
///     detail: EntropyRefusalDetail::LiveLeaseConflict,
/// });
/// let confined = InstallCoordinatorInnerError::from(entropy_err);
///
/// // Act
/// let family = confined.inner_family();
/// let disposition = confined.disposition();
/// let matched = confined.downcast_ref::<EntropyError>();
/// let mismatched = confined.downcast_ref::<FilesystemError>();
///
/// // Assert
/// assert_eq!(family, InstallStageInnerFamilyKind::Entropy);
/// assert_eq!(disposition, InstallStageDisposition::PreEffectFailure);
/// assert!(matched.is_some());
/// assert!(mismatched.is_none());
/// ```
#[derive(Debug)]
pub enum InstallCoordinatorInnerError {
    /// Confined [`PlatformPathsError`] from [`platform_paths_port::error`].
    PlatformPaths(Box<PlatformPathsError>),
    /// Confined [`IpcError`] from [`ipc_port::error`].
    Ipc(Box<IpcError>),
    /// Confined [`ArtifactVerifierError`] from [`artifact_verifier_port::error`].
    ArtifactVerifier(Box<ArtifactVerifierError>),
    /// Confined [`LifecycleError`] from [`lifecycle_port::error`].
    Lifecycle(Box<LifecycleError>),
    /// Confined [`CredentialStoreError`] from [`credential_store_port::error`].
    CredentialStore(Box<CredentialStoreError>),
    /// Confined [`FirewallError`] from [`firewall_port::error`].
    Firewall(Box<FirewallError>),
    /// Confined [`RedirectError`] from [`redirect_port::error`].
    Redirect(Box<RedirectError>),
    /// Confined [`CasError`] from [`cas_port::error`].
    Cas(Box<CasError>),
    /// Confined [`PackageHostError`] from [`package_host_port::error`].
    PackageHost(Box<PackageHostError>),
    /// Confined [`IngestError`] from [`ingest_port::error`].
    Ingest(Box<IngestError>),
    /// Confined [`CustodyError`] from [`custody_port::error`].
    Custody(Box<CustodyError>),
    /// Confined [`PairingStageError`] from [`pairing_stage_port::error`].
    PairingStage(Box<PairingStageError>),
    /// Confined [`WalletError`] from [`wallet_port::error`].
    Wallet(Box<WalletError>),
    /// Confined [`IdentityError`] from [`identity_port::error`].
    Identity(Box<IdentityError>),
    /// Confined [`PaymentError`] from [`payment_port::error`].
    Payment(Box<PaymentError>),
    /// Confined [`SubmissionError`] from [`submission_port::error`].
    Submission(Box<SubmissionError>),
    /// Confined [`PublisherProofError`] from [`publisher_proof_port::error`].
    PublisherProof(Box<PublisherProofError>),
    /// Confined [`ClaimVerifierError`] from [`claim_verifier_port::error`].
    ClaimVerifier(Box<ClaimVerifierError>),
    /// Confined [`ChainError`] from [`chain_port::error`].
    Chain(Box<ChainError>),
    /// Confined [`StorageError`] from [`storage_port::error`].
    Storage(Box<StorageError>),
    /// Confined [`TransportError`] from [`transport_port::error`].
    Transport(Box<TransportError>),
    /// Confined [`DiscoveryError`] from [`discovery_port::error`].
    Discovery(Box<DiscoveryError>),
    /// Confined [`SeedHostError`] from [`seed_host_port::error`].
    SeedHost(Box<SeedHostError>),
    /// Confined [`HashingError`] from [`hashing_port::error`].
    Hashing(Box<HashingError>),
    /// Confined [`KdfError`] from [`kdf_port::error`].
    Kdf(Box<KdfError>),
    /// Confined [`SignatureError`] from [`signature_port::error`].
    Signature(Box<SignatureError>),
    /// Confined [`ChainFormsError`] from [`chain_forms_port::error`].
    ChainForms(Box<ChainFormsError>),
    /// Confined [`EnvelopeError`] from [`envelope_port::error`].
    Envelope(Box<EnvelopeError>),
    /// Confined [`EntropyError`] from [`entropy_port::error`].
    Entropy(Box<EntropyError>),
    /// Confined [`FilesystemError`] from [`filesystem_port::error`].
    Filesystem(Box<FilesystemError>),
    /// Confined [`IdempotencyStoreError`] from [`idempotency_store_port::error`].
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Confined [`AtRestCipherError`] from [`at_rest_cipher_port::error`].
    AtRestCipher(Box<AtRestCipherError>),
}

/// Move-only cause sum inside [`InstallCoordinatorError`] distinguishing coordinator-local refusals from confined inner-family errors.
#[derive(Debug)]
pub enum InstallCoordinatorCause {
    /// Coordinator-local declaration, composition, host-provisioning, or checkpoint-custody refusal.
    Refusal(InstallCoordinatorRefusal),
    /// Confined error from one of the `32` declared inner family ports.
    InnerFamily(InstallCoordinatorInnerError),
}

/// Named constructor parameters for [`InstallCoordinatorError::from_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallCoordinatorRefusalErrorParams {
    /// Coordinator-local refusal payload.
    pub refusal: InstallCoordinatorRefusal,
    /// Optional explicit disposition override; defaults to [`InstallCoordinatorRefusal::default_disposition`].
    pub disposition_override: Option<InstallStageDisposition>,
    /// Optional installation lifecycle operation context.
    pub operation: Option<InstallOperationKind>,
    /// Optional durable checkpoint context.
    pub checkpoint: Option<InstallCheckpointKind>,
}

/// Named constructor parameters for [`InstallCoordinatorError::from_inner_error`].
#[derive(Debug)]
pub struct InstallCoordinatorInnerErrorParams {
    /// Confined inner-family error across one of the `32` declared inner ports.
    pub inner: InstallCoordinatorInnerError,
    /// Optional explicit disposition override; defaults to [`InstallCoordinatorInnerError::disposition`].
    pub disposition_override: Option<InstallStageDisposition>,
    /// Optional installation lifecycle operation context.
    pub operation: Option<InstallOperationKind>,
    /// Optional durable checkpoint context.
    pub checkpoint: Option<InstallCheckpointKind>,
}

#[derive(Debug)]
pub(super) struct InstallCoordinatorErrorInner {
    pub(super) disposition: InstallStageDisposition,
    pub(super) operation: Option<InstallOperationKind>,
    pub(super) checkpoint: Option<InstallCheckpointKind>,
    pub(super) cause: InstallCoordinatorCause,
}

/// Uniquely owned, pointer-sized, thread-safe, secret-free concrete member error for `InstallStageIdentifier::Coordinator` (`SI-01`..`SI-20`, `IC-01`..`IC-08`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-01, SI-11, SI-15, IC-01, IC-04, IC-07, XA-04, BRANCH-COORDINATOR-ERROR-FROM-REFUSAL, BRANCH-COORDINATOR-ERROR-METADATA-ACCESSORS, BRANCH-COORDINATOR-ERROR-SAFE-RECOVERY-ACTION, BRANCH-PROJECT-PRE-EFFECT
/// // Contract: InstallCoordinatorError stays pointer-sized, projects safe recovery guidance, and projects into InstallStageError while preserving opaque member-source downcasting and unconsumed inputs on PreEffectFailure.
/// // Arrange: a HealthNotReady coordinator refusal error for CleanInstall at HealthVerified and empty UnconsumedInstallStageInputs.
/// // Act: construct InstallCoordinatorError::from_refusal, inspect metadata, and project via into_install_stage_error.
/// // Assert: size equals usize, disposition is PreEffectFailure, safe_recovery_action is RetryWithRecoveredInputs, and InstallStageError downcasts back to InstallCoordinatorError.
/// use std::mem::size_of;
/// use concrete_install_stage::error::{
///     InstallCoordinatorError, InstallCoordinatorFailureDomain, InstallCoordinatorRefusal,
///     InstallCoordinatorRefusalErrorParams,
/// };
/// use install_stage_port::declaration::{
///     InstallCheckpointKind, InstallControlSurface, InstallHealthState, InstallOperationKind,
/// };
/// use install_stage_port::error::{
///     InstallStageDisposition, InstallStageRecoveryAction, UnconsumedInstallStageInputs,
/// };
///
/// // Arrange
/// let error = InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
///     refusal: InstallCoordinatorRefusal::HealthNotReady {
///         observed_state: InstallHealthState::Configured,
///         control_surface: InstallControlSurface::Cli,
///     },
///     disposition_override: None,
///     operation: Some(InstallOperationKind::CleanInstall),
///     checkpoint: Some(InstallCheckpointKind::HealthVerified),
/// });
///
/// // Act
/// let domain = error.failure_domain();
/// let action = error.safe_recovery_action();
/// let stage_error = error.into_install_stage_error(UnconsumedInstallStageInputs::empty());
/// let recovered = stage_error.downcast_member_source_ref::<InstallCoordinatorError>();
///
/// // Assert
/// assert_eq!(size_of::<InstallCoordinatorError>(), size_of::<usize>());
/// assert_eq!(domain, InstallCoordinatorFailureDomain::HostProvisioning);
/// assert_eq!(action, InstallStageRecoveryAction::RetryWithRecoveredInputs);
/// assert_eq!(stage_error.disposition(), InstallStageDisposition::PreEffectFailure);
/// assert!(recovered.is_some());
/// ```
#[derive(Debug)]
pub struct InstallCoordinatorError {
    pub(super) inner: Box<InstallCoordinatorErrorInner>,
}
