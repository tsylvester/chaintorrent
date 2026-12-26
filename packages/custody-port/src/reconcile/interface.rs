//! Named collaborator, map, return, `Send` future, and function-pointer aliases alongside production collaborators, parameters, verification expectations, payload, and outcome/error re-exports for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, ServiceDeduplicationIdentity, SingleUseCustodySlotForm,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::envelope_and_pop_forms::EnvelopePublicKeyProduct;
use protocol_products::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};

use crate::declaration::{
    CustodyBlobVersion, CustodyIdentifier, CustodyInputFormDescriptor, CustodyMemberDeclaration,
    CustodyRecoveryMode, CustodyStagePlanParams, RecipientEnvelopeAlgebra,
};
use crate::port::ICustodyPort;

pub use super::interface_errors::{
    CustodyDefinitiveRefusalError, CustodyDefinitiveRefusalParts, CustodyEscalationReason,
    CustodyOutputConformanceViolation, CustodyReconcileError, CustodyReconcileSlotRefusal,
    CustodyReconcileSuccessReturn, CustodyReconciledCommitOutcome, CustodySettledPostEffectError,
    CustodySettledReplayOutcome, CustodySettlementStoreFailure, CustodyUnresolvableCause,
    CustodyUnresolvableReconcileError,
};

/// Shared dynamically dispatchable [`ICustodyPort`] handle stored inside [`CustodyReconcileMember`].
pub type SharedCustodyPort = Arc<dyn ICustodyPort>;

/// Deterministic ordered member map keying [`CustodyReconcileMember`] entries by [`CustodyIdentifier`].
pub type CustodyReconcileMemberMap = BTreeMap<CustodyIdentifier, CustodyReconcileMember>;

/// Direct two-arm reconciliation outcome returning [`CustodyReconcileSuccessReturn`] or [`CustodyReconcileError`].
pub type CustodyReconcileReturn = Result<CustodyReconcileSuccessReturn, CustodyReconcileError>;

/// Heap-allocated sendable future returned by [`super::reconcile_custody`].
pub type CustodyReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = CustodyReconcileReturn> + Send + 'a>>;

/// Four-slot standalone reconciliation function-pointer signature implemented by [`super::reconcile_custody`].
pub type CustodyReconcileFn = for<'a> fn(
    &'a CustodyReconcileDeps,
    CustodyReconcileParams,
    CustodyReconcilePayload,
) -> CustodyReconcileFuture<'a>;

/// Registered custody member pairing its static [`CustodyMemberDeclaration`] with its dynamically dispatchable [`SharedCustodyPort`] handle (`IW-02`, `IW-04`, `IW-05`, `XA-03`).
///
/// Omits `Default` in production code so callers must wire an explicit member declaration and port handle.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, IW-04@v3, BRANCH-RECONCILE-DIAGNOSTICS-SECRET-FREE
/// // Contract: CustodyReconcileMember formats declaration metadata via Debug without requiring Debug on dyn ICustodyPort or exposing adapter fields.
/// // Arrange: a non-Debug ICustodyPort implementer carrying a private sentinel string and a validated Keyring CustodyMemberDeclaration.
/// // Act: construct CustodyReconcileMember and format it via std::fmt::Debug.
/// // Assert: formatted Debug contains CustodyReconcileMember and Keyring while omitting the private sentinel string.
/// use std::collections::BTreeSet;
/// use std::sync::Arc;
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use custody_port::declaration::{
///     CustodyBlobVersion, CustodyCrashRepetitionBehavior, CustodyIdentifier, CustodyKdfProfile,
///     CustodyMemberDeclaration, CustodyMemberDeclarationInfallibleParams, CustodyOperationKind,
///     CustodyRecoveryMode, CustodyRoleTopologySpec, CustodyUserPresenceMode,
///     DeviceAdmissionCapability, RecipientEnvelopeAlgebra, WrappingKeyProtectionKind,
/// };
/// use custody_port::port::{
///     CustodyCallFuture, CustodyPortParams, CustodyPortPayload, ICustodyPort,
/// };
/// use custody_port::reconcile::CustodyReconcileMember;
/// use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
/// };
///
/// struct OpaqueCustodyAdapter {
///     private_sentinel: &'static str,
/// }
///
/// impl ICustodyPort for OpaqueCustodyAdapter {
///     fn invoke<'a>(
///         &'a self,
///         _params: CustodyPortParams,
///         _payload: CustodyPortPayload,
///     ) -> CustodyCallFuture<'a> {
///         let _ = self.private_sentinel;
///         unreachable!("not invoked during Debug formatting")
///     }
/// }
///
/// // Arrange
/// let declaration = CustodyMemberDeclaration::new(CustodyMemberDeclarationInfallibleParams {
///     identifier: CustodyIdentifier::Keyring,
///     emitted_blob_version: CustodyBlobVersion::V1,
///     additional_readable_blob_versions: BTreeSet::new(),
///     primary_outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     additional_outcome_record_versions: BTreeSet::new(),
///     role_topology: CustodyRoleTopologySpec::RootSingleDevice {
///         device_admission: DeviceAdmissionCapability::Disabled,
///         primary_issuance_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
///         additional_issuance_forms: BTreeSet::new(),
///         primary_pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         additional_pq_anchor_forms: BTreeSet::new(),
///         primary_recovery_mode: CustodyRecoveryMode::PreserveBindings,
///         additional_recovery_modes: BTreeSet::new(),
///         supports_root_publisher_seed: true,
///         primary_operation: CustodyOperationKind::ProvisionRootAuthority,
///         additional_operations: BTreeSet::new(),
///     },
///     primary_wrapping_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///     additional_wrapping_protections: BTreeSet::new(),
///     primary_kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///     additional_kdf_profiles: BTreeSet::new(),
///     primary_user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
///     additional_user_presence_modes: BTreeSet::new(),
///     primary_signing_scheme: SignatureSchemeId::MlDsa87,
///     additional_signing_schemes: BTreeSet::new(),
///     primary_principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     additional_principal_id_forms: BTreeSet::new(),
///     primary_handshake_commitment_form:
///         HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     additional_handshake_commitment_forms: BTreeSet::new(),
///     primary_recipient_envelope_algebra: RecipientEnvelopeAlgebra::ModuleLweCat5,
///     additional_recipient_envelope_algebras: BTreeSet::new(),
///     primary_upgrade_verification_suite: CredentialForm::C12MpCat5Asset,
///     additional_upgrade_verification_suites: BTreeSet::new(),
///     crash_repetition_behavior: CustodyCrashRepetitionBehavior::DeduplicatedByKeyAndBlobIdentity,
/// });
/// let member = CustodyReconcileMember {
///     declaration,
///     port: Arc::new(OpaqueCustodyAdapter {
///         private_sentinel: "CUSTODY_DOC_PRIVATE_SENTINEL_19AB",
///     }),
/// };
///
/// // Act
/// let rendered = format!("{member:?}");
///
/// // Assert
/// assert!(rendered.contains("CustodyReconcileMember"));
/// assert!(rendered.contains("Keyring"));
/// assert!(!rendered.contains("CUSTODY_DOC_PRIVATE_SENTINEL_19AB"));
/// ```
#[derive(Clone)]
pub struct CustodyReconcileMember {
    /// Static capability declaration enforced ahead of store reclamation and port invocation.
    pub declaration: CustodyMemberDeclaration,
    /// Shared dynamically dispatchable [`ICustodyPort`] handle.
    pub port: SharedCustodyPort,
}

/// Collaborator dependency registry for [`super::reconcile_custody`] holding solely registered [`CustodyReconcileMember`] handles and [`IdempotencyStoreCallDeps`] (`XA-03`).
///
/// Uses ordered [`BTreeMap`] and omits `Default` in production code.
#[derive(Clone)]
pub struct CustodyReconcileDeps {
    /// Ordered registry of constructed custody members keyed by [`CustodyIdentifier`].
    pub custody_members: CustodyReconcileMemberMap,
    /// Collaborator dependency map forwarded to [`idempotency_store_port::call::call_idempotency_store`].
    pub idempotency_store: IdempotencyStoreCallDeps,
}

/// Fixed reconciliation parameters selecting the custody member, stage plan, and holder-scoped idempotency-store call parameters (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyReconcileParams {
    /// Selected custody member identifier looked up in [`CustodyReconcileDeps::custody_members`].
    pub custody_identifier: CustodyIdentifier,
    /// Validated irreversible custody stage plan parameters.
    pub custody_plan_params: CustodyStagePlanParams,
    /// Holder-scoped least-authority idempotency-store call parameters.
    pub store_params: IdempotencyStoreCallParams,
}

/// `IW-02` and `IW-04` verification expectations enforced against [`crate::port::VerifyAndStageInPlaceUpgradeResponse`] before committing settled `OutputProducts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeReconcileExpectation {
    /// Expected re-derived account [`PrincipalId`].
    pub expected_principal: PrincipalId,
    /// Expected re-derived [`HandshakeKeyCommitment`].
    pub expected_handshake_commitment: HandshakeKeyCommitment,
    /// Expected re-derived Day-1 `ML-DSA-87` [`PqKeyCommitment`] (`Some` on `Root`, `None` on `Reader`).
    pub expected_pq_anchor_commitment: Option<PqKeyCommitment>,
    /// Expected re-derived recipient [`EnvelopePublicKeyProduct`] map keyed by [`RecipientEnvelopeAlgebra`].
    pub expected_envelope_public_keys: BTreeMap<RecipientEnvelopeAlgebra, EnvelopePublicKeyProduct>,
    /// Expected held entitlement credential suites verified transiently in memory.
    pub expected_held_suites: BTreeSet<CredentialForm>,
    /// Inclusive minimum count of held entitlement envelopes verified transiently in memory.
    pub min_verified_held_envelope_count: u32,
}

/// `IW-02` and `IW-04` verification expectations enforced against [`crate::port::FinalizeVerifiedUpgradeResponse`] before retiring old blobs and settling `OutputProducts`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FinalizeUpgradeReconcileExpectation {
    /// Expected bound account [`PrincipalId`].
    pub expected_principal: PrincipalId,
    /// Expected finalized active [`CustodyBlobVersion`].
    pub expected_active_blob_version: CustodyBlobVersion,
}

/// `IW-05` verification expectations enforced against [`crate::port::RecoverRootFromHolderSeedResponse`] before committing recovered `Root` custody state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootRecoveryReconcileExpectation {
    /// Expected [`CustodyRecoveryMode`] (`PreserveBindings` vs `ExplicitRotation`).
    pub expected_recovery_mode: CustodyRecoveryMode,
    /// Expected recovered account [`PrincipalId`].
    pub expected_principal: PrincipalId,
    /// Expected recovered or rotated [`HandshakeKeyCommitment`].
    pub expected_handshake_commitment: HandshakeKeyCommitment,
    /// Expected recovered or rotated Day-1 `ML-DSA-87` [`PqKeyCommitment`].
    pub expected_pq_anchor_commitment: PqKeyCommitment,
    /// Expected set of recovered recipient [`RecipientEnvelopeAlgebra`] keys.
    pub expected_envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra>,
}

/// Closed operation-specific upgrade and recovery verification expectation checked prior to committing settled `OutputProducts` (`IW-02`, `IW-04`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyReconcileVerificationExpectation {
    /// No operation-specific upgrade or recovery expectation beyond form projection and receipt decoding.
    Unconstrained,
    /// `IW-02` / `IW-04` in-place upgrade staging expectations (`VerifyAndStageInPlaceUpgrade` only).
    InPlaceUpgrade(Box<UpgradeReconcileExpectation>),
    /// `IW-02` / `IW-04` upgrade finalization expectations (`FinalizeVerifiedUpgrade` only).
    FinalizeUpgrade(FinalizeUpgradeReconcileExpectation),
    /// `IW-05` fresh-profile `Root` recovery expectations (`RecoverRootFromHolderSeed` only).
    RootRecovery(Box<RootRecoveryReconcileExpectation>),
}

/// Per-reconciliation invocation payload supplying keys, clock start time, expected forms, custodied slot declarations, optional fingerprint/deduplication guards, and verification expectations (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyReconcilePayload {
    /// Enclosing run or stage [`StageIdempotencyKey`] forwarded to [`idempotency_store_port::call::IdempotencyCallExecutionContext`].
    pub run_key: StageIdempotencyKey,
    /// Stage execution [`StageIdempotencyKey`] identifying the lapsed in-flight record.
    pub stage_key: StageIdempotencyKey,
    /// Caller's `clock-port`-issued start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub reconcile_started_at_unix_millis: u64,
    /// Closed operation input form descriptor verified through [`crate::acceptance::accept_custody`].
    pub expected_input_form: CustodyInputFormDescriptor,
    /// Positional custodied single-use input slot descriptors (`0..slot_count`) aligned with `ResumeStageByKey` with zero repeated entries across admitted custody operations.
    pub custodied_input_slots: Vec<SingleUseCustodySlotForm>,
    /// Optional expected composite [`InputFingerprint`] forwarded to `ResumeStageByKey`.
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Optional expected [`ServiceDeduplicationIdentity`] checked against reclaimed stage state.
    pub expected_deduplication: Option<ServiceDeduplicationIdentity>,
    /// Expected data-only `OutputProducts` settlement outcome record form (`PublicMultiUse` slots only).
    pub expected_outcome_form: IdempotencyOutcomeRecordForm,
    /// Operation-specific `IW-02`, `IW-04`, or `IW-05` verification expectation.
    pub verification_expectation: CustodyReconcileVerificationExpectation,
}
