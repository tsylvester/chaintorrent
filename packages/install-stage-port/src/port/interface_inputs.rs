//! Bound constants, closed invocation-envelope discriminant, port call parameters, ten typed input slot records, and move-only invocation payload types for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::compatibility_suite::{
    CompatibilityStatementProduct, ReleaseCompatibilitySetProduct,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, HandshakeKeyCommitment, PqKeyCommitment,
};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::{
    ArtifactSignatureScheme, ConfigurableEndpointRole, InstallCompositionFormDescriptor,
    InstallConsentFormDescriptor, InstallConsentItem, InstallStagePlanParams, InstallStoreRootKind,
    OnboardingSecretFormDescriptor, PlatformTargetFormDescriptor, RedirectFormDescriptor,
    RepairFormDescriptor, ServiceFacilityKind, StoreRootLayoutFormDescriptor,
    SupportedPackageManager, TargetCpuArchitecture, TargetOperatingSystem,
    UninstallPreservationPolicy, UpdateFormDescriptor,
};

/// Minimum valid anti-downgrade release sequence number (`1`, refusing zero-initialized sequence slots under `SI-04`, `SI-17`, and `IC-02`).
pub const MIN_RELEASE_SEQUENCE: u64 = 1_u64;

/// Maximum declared native installer or daemon bundle byte length (`512 MiB`, `SI-04`, `IC-02`).
pub const MAX_INSTALL_ARTIFACT_BYTES: u64 = 536_870_912_u64;

/// Maximum chronological onboarding consent prompt interaction trace length (`32`, `SI-19`).
pub const MAX_CONSENT_INTERACTION_TRACE_LEN: usize = 32_usize;

/// Maximum chronological [`crate::declaration::ServiceLifecycleAction`] records emitted within one stage invocation (`16`, `SI-06`, `IC-03`).
pub const MAX_SERVICE_ACTIONS_PER_RUN: usize = 16_usize;

/// Maximum non-repeating durable recovery checkpoints recorded within one stage invocation (`9`, matching [`crate::declaration::InstallCheckpointKind::ALL`], `SI-08`, `SI-15`, `IC-07`).
pub const MAX_COMPLETED_CHECKPOINTS_PER_RUN: usize = 9_usize;

/// Closed invocation-envelope discriminant classifying fresh calls versus key-only resumptions (`SI-15`, `IC-07`).
///
/// # Examples
///
/// ```
/// // Covers: SI-15, IC-07, BRANCH-CLOSED-SET-ORDER, BRANCH-INVOCATION-KIND-NAME
/// // Contract: InstallStageInvocationKind::ALL ranks Fresh ahead of ResumeByKey and maps each variant to its canonical snake-case name.
/// // Arrange: InstallStageInvocationKind::ALL.
/// // Act: compare Fresh against ResumeByKey and map every variant through name().
/// // Assert: Fresh < ResumeByKey and the names equal ["fresh", "resume_by_key"].
/// use install_stage_port::port::InstallStageInvocationKind;
///
/// // Arrange
/// let all = InstallStageInvocationKind::ALL;
///
/// // Act
/// let names: Vec<&'static str> = all
///     .into_iter()
///     .map(InstallStageInvocationKind::name)
///     .collect();
///
/// // Assert
/// assert!(InstallStageInvocationKind::Fresh < InstallStageInvocationKind::ResumeByKey);
/// assert_eq!(names, vec!["fresh", "resume_by_key"]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageInvocationKind {
    /// Fresh invocation supplying operation inputs (`"fresh"`).
    Fresh,
    /// Key-only resumption continuing an in-flight durable checkpoint lease (`"resume_by_key"`).
    ResumeByKey,
}

/// Validated port call parameters handed to [`super::IInstallStagePort::invoke`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStagePortParams {
    /// Admitted, validated stage plan parameters from [`crate::declaration`].
    pub plan_params: InstallStagePlanParams,
}

/// Host platform, package-manager, service-facility, elevation, and integration availability context (`SI-03`, `SI-06`, `SI-07`, `SI-11`, `IC-02`, `IC-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformContextInput {
    /// Validated target OS, architecture, service-facility, and artifact-verifier form descriptor.
    pub form: PlatformTargetFormDescriptor,
    /// Package managers detected on the host machine.
    pub detected_package_managers: BTreeSet<SupportedPackageManager>,
    /// Host daemon service facilities detected on the host machine.
    pub detected_service_facilities: BTreeSet<ServiceFacilityKind>,
    /// Whether host privilege elevation is available when required by the service facility.
    pub elevation_available: bool,
    /// Whether host secret custody integration is available on the host machine.
    pub custody_integration_available: bool,
    /// Whether wallet integration is available on the host machine.
    pub wallet_integration_available: bool,
}

/// Signed native installer and daemon artifact bundle input (`SI-03`, `SI-04`, `IC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactBundleInput {
    /// Target operating system of the artifact bundle.
    pub operating_system: TargetOperatingSystem,
    /// Target CPU architecture of the artifact bundle.
    pub architecture: TargetCpuArchitecture,
    /// Signature verification scheme authenticating the artifact bundle.
    pub artifact_verifier: ArtifactSignatureScheme,
    /// Authenticated Merkle root commitment over the artifact bundle.
    pub artifact_root: MerkleRoot,
    /// Authenticated signer key commitment verifying the artifact signature.
    pub signer_key_commitment: HandshakeKeyCommitment,
    /// Monotonic anti-downgrade release sequence number (`>= MIN_RELEASE_SEQUENCE`).
    pub release_sequence: u64,
    /// Declared artifact bundle byte length (`1..=MAX_INSTALL_ARTIFACT_BYTES`).
    pub artifact_byte_length: u64,
}

/// Six-store-root layout, non-coincidence assignments, IPC isolation, and migration input (`SI-05`, `SI-14`, `IC-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootLayoutInput {
    /// Validated six-store-root and IPC endpoint permission scope layout descriptor.
    pub layout: StoreRootLayoutFormDescriptor,
    /// Pairwise partition target assignments mapping each declared store root without exposing raw OS paths.
    pub root_target_assignments: BTreeMap<InstallStoreRootKind, InstallStoreRootKind>,
    /// Whether the local daemon IPC endpoint is isolated from all six store roots.
    pub ipc_isolated_from_store_roots: bool,
    /// Store roots being repointed during `StoreRootMigration`.
    pub repointed_roots: BTreeSet<InstallStoreRootKind>,
    /// Whether existing populated stores must be preserved intact.
    pub preserve_existing_populated_stores: bool,
}

/// Validated explicit onboarding consent disposition and chronological interaction trace input (`SI-19`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsentRecordInput {
    /// Validated operating-mode consent and first-run closure disclosure form descriptor.
    pub form: InstallConsentFormDescriptor,
    /// Recording timestamp in Unix milliseconds.
    pub recorded_at_unix_millis: u64,
    /// Chronological onboarding prompt interaction sequence (bounded by [`MAX_CONSENT_INTERACTION_TRACE_LEN`]).
    pub interaction_trace: Vec<InstallConsentItem>,
}

/// Explicit reversible package-manager redirect configuration input (`SI-07`, `SI-08`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectConfigInput {
    /// Closed reversible redirect consent and mandatory backup form descriptor.
    pub form: RedirectFormDescriptor,
    /// Whether prior backup snapshot restoration is enabled on rollback.
    pub restore_prior_backup_on_rollback: bool,
    /// Whether a pre-existing custom registry or proxy configuration was detected before redirect.
    pub prior_custom_registry_present: bool,
}

/// Validated multi-family adapter composition plan and compatibility suite input (`SI-09`, `SI-10`, `SI-12`, `IC-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositionPlanInput {
    /// Validated cross-family composition form descriptor.
    pub form: InstallCompositionFormDescriptor,
    /// Admitted cryptographic compatibility statement product.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Admitted release compatibility set product.
    pub release_compatibility_set: ReleaseCompatibilitySetProduct,
    /// Default network endpoint roles configured by the composition plan.
    pub default_endpoints_configured: BTreeSet<ConfigurableEndpointRole>,
    /// Whether default endpoints remain user-replaceable.
    pub allow_endpoint_replacement: bool,
}

/// Move-only custody-protected single-use onboarding secret input (`SI-11`, `IC-04`).
pub struct OnboardingSecretInput {
    /// Validated custody-protected single-use onboarding secret form descriptor.
    pub form: OnboardingSecretFormDescriptor,
    /// Move-only single-use onboarding secret wrapper preserving zeroize-on-drop custody.
    pub secret_material: SingleUseWrapper,
    /// Optional imported `ML-DSA-87` post-quantum identity anchor commitment.
    pub identity_anchor_commitment: Option<PqKeyCommitment>,
    /// Optional imported DID document anchor.
    pub did_document_anchor: Option<DidDocumentAnchor>,
}

/// Signed atomic update manifest input (`SI-04`, `SI-17`, `IC-02`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdateManifestInput {
    /// Validated update verifier and additive schema-transition form descriptor.
    pub form: UpdateFormDescriptor,
    /// Target release sequence number (`>= MIN_RELEASE_SEQUENCE`).
    pub target_release_sequence: u64,
    /// Previously installed release sequence number (`>= MIN_RELEASE_SEQUENCE`).
    pub previous_release_sequence: u64,
    /// Authenticated Merkle root of the prior release for atomic rollback.
    pub previous_artifact_root: MerkleRoot,
    /// Whether active durable jobs are currently present and must survive the update.
    pub active_durable_jobs_present: bool,
}

/// State-preserving installation repair request input (`SI-13`, `SI-16`, `IC-07`, `IC-08`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepairRequestInput {
    /// Validated repair target components and invoking control surface form descriptor.
    pub form: RepairFormDescriptor,
    /// Whether existing user state must be preserved during repair.
    pub preserve_user_state: bool,
    /// Whether active end-to-end health readiness must be verified after repair.
    pub verify_active_health_after_repair: bool,
}

/// State-preserving uninstall saga request input (`SI-18`, `IC-03`, `IC-06`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UninstallRequestInput {
    /// User-state preservation or explicitly confirmed removal policy.
    pub preservation_policy: UninstallPreservationPolicy,
    /// Explicit user confirmation flag required for any non-default removal policy.
    pub explicit_removal_confirmed: bool,
    /// Whether redirected package-manager configurations must be restored from backup.
    pub restore_package_manager_config: bool,
    /// Whether owned host daemon services or tasks must be removed.
    pub remove_owned_services: bool,
}

/// Move-only input slot bundle carrying mandatory platform context and operation-scoped slot records (`SI-01`..`SI-20`, `IC-01`..`IC-08`).
pub struct InstallStageInput {
    /// Mandatory host platform context present across every installation operation.
    pub platform_context: PlatformContextInput,
    /// Optional signed artifact bundle slot.
    pub artifact_bundle: Option<ArtifactBundleInput>,
    /// Optional six-store-root layout and migration slot.
    pub store_root_layout: Option<StoreRootLayoutInput>,
    /// Optional explicit onboarding consent record slot.
    pub consent_record: Option<ConsentRecordInput>,
    /// Optional reversible package-manager redirect configuration slot.
    pub redirect_config: Option<RedirectConfigInput>,
    /// Optional multi-family adapter composition plan slot.
    pub composition_plan: Option<CompositionPlanInput>,
    /// Optional move-only single-use custody onboarding secret slot.
    pub onboarding_secret: Option<OnboardingSecretInput>,
    /// Optional signed atomic update manifest slot.
    pub update_manifest: Option<UpdateManifestInput>,
    /// Optional state-preserving repair request slot.
    pub repair_request: Option<RepairRequestInput>,
    /// Optional state-preserving uninstall request slot.
    pub uninstall_request: Option<UninstallRequestInput>,
}

/// Closed two-arm move-only invocation envelope distinguishing fresh input delivery from key-only resumption (`SI-11`, `SI-15`, `IC-07`).
pub enum InstallStageInvocationEnvelope {
    /// Fresh invocation carrying boxed move-only [`InstallStageInput`].
    Fresh(Box<InstallStageInput>),
    /// Key-only resumption continuing an in-flight durable checkpoint lease without re-supplying single-use custody inputs.
    ResumeByKey,
}

/// Move-only port payload pairing a narrowed non-`SagaRun` execution idempotency key, optional reclaimed fencing token, and invocation envelope (`SI-11`, `SI-15`, `IC-07`).
///
/// # Examples
///
/// ```
/// // Covers: SI-11, SI-15, IC-04, IC-07, BRANCH-ENVELOPE-RESUME-BY-KEY, BRANCH-PAYLOAD-PROJECTIONS-AND-RECOVERY, BRANCH-PAYLOAD-DEBUG-SECRET-FREE
/// // Contract: a ResumeByKey InstallStagePortPayload reports ResumeByKey kind, zero unconsumed inputs, secret-free Debug output, and empty single-use recovery.
/// // Arrange: a validated ExecutionStageIdempotencyKey paired with InstallStageInvocationEnvelope::ResumeByKey.
/// // Act: inspect invocation_kind(), has_unconsumed_inputs(), format via Debug, and consume via into_unconsumed_inputs().
/// // Assert: kind is ResumeByKey, has_unconsumed_inputs() is false, Debug includes "ResumeByKey", and recovered inputs are empty.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, IdempotencyPrimitiveError,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use install_stage_port::port::{
///     InstallStageInvocationEnvelope, InstallStageInvocationKind, InstallStagePortPayload,
/// };
///
/// // Arrange
/// let key = ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
///     scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_740_000_000_000_u64,
/// })?;
/// let payload = InstallStagePortPayload {
///     idempotency_key: key,
///     reclaimed_fencing_token: Some(FencingToken::initial()),
///     envelope: InstallStageInvocationEnvelope::ResumeByKey,
/// };
///
/// // Act
/// let kind = payload.invocation_kind();
/// let has_inputs = payload.has_unconsumed_inputs();
/// let rendered = format!("{payload:?}");
/// let recovered = payload.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(kind, InstallStageInvocationKind::ResumeByKey);
/// assert!(!has_inputs);
/// assert!(rendered.contains("ResumeByKey"));
/// assert!(recovered.is_empty());
/// # Ok::<(), IdempotencyPrimitiveError>(())
/// ```
pub struct InstallStagePortPayload {
    /// Narrowed non-`SagaRun` execution idempotency key.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Optional reclaimed fencing token handed by `install-stage-port/reconcile`.
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Move-only fresh or key-only resumption invocation envelope.
    pub envelope: InstallStageInvocationEnvelope,
}
