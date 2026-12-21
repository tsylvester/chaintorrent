//! Distinct, secret-free pre-run and pre-decode composition refusal enum [`CasCompositionRefusal`] for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
};

use crate::declaration::{
    CasAdmittedFinalityMode, CasCiphertextIsolationForm, CasCommitProvenanceKind,
    CasEvictionFormDescriptor, CasFinalityMode, CasHitAccessBoundaryForm, CasInputSlotName,
    CasOperationKind, CasPinFormDescriptor, CasQuotaBytes, CasQuotaMode, CasRootFormDescriptor,
    CasSymlinkPolicyForm, CasTarballByteLimit,
};

/// Distinct, secret-free, heap-free, thread-safe pre-run and receipt composition refusal returned by [`super::accept_cas_forms`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, PR-04, PR-06, BRANCH-ACCEPT-REFUSE-SYMLINK-POLICY, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: accept_cas_forms refuses SymlinksPermitted with SymlinkPolicyViolation whose Display uses canonical names and Error::source returns None.
/// // Arrange: cohesive Filesystem member declaration paired with a stage plan requesting SymlinksPermitted.
/// // Act: evaluate accept_cas_forms, format the returned CasCompositionRefusal via Display, and inspect Error::source.
/// // Assert: returns Err(SymlinkPolicyViolation { requested_policy: SymlinksPermitted }), Display names "symlinks_permitted", and source() is None.
/// use std::collections::BTreeSet;
/// use std::error::Error;
///
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, SettlementOutcomeRecordVersion,
/// };
/// use cas_port::acceptance::{
///     CasAcceptanceDeps, CasAcceptanceParams, CasAcceptancePayload, CasCompositionRefusal,
///     accept_cas_forms,
/// };
/// use cas_port::declaration::{
///     CasCiphertextIsolationForm, CasCohesiveMemberDeclarationParams, CasCohesiveOperationTable,
///     CasCommitProvenanceForm, CasCompensableRefusalProfile, CasCrashRepetitionBehavior,
///     CasCrossSlotRelation, CasEvictionFormDescriptor, CasFinalityMode,
///     CasHitAccessBoundaryForm, CasIdentifier, CasIndependentCiphertextGuarantee,
///     CasInnerSelectionPolicy, CasInputSlotForms, CasLocalHitBoundaryGuarantee,
///     CasMemberDeclaration, CasOperationKind, CasPinFormDescriptor,
///     CasPrimaryExecutionScopeProfile, CasPrimaryFinalityProfile,
///     CasProvenanceAcceptanceProfile, CasPublicOutputCustodyGuarantee, CasQuotaFormDescriptor,
///     CasQuotaMode, CasRootFormDescriptor, CasStagePlanParams, CasSymlinkPolicyForm,
///     CasTarballByteLimit, CasTarballLimitPreset, CasTarballLimitPresetParams,
///     CasValidCompensationOperationParams, CasValidEvictionOperationParams,
///     CasValidFinalizerOperationParams, CasValidPrimaryIrreversibleParams,
///     CasValidReadOnlyOperationParams, CasZeroSymlinkGuarantee,
/// };
/// use protocol_products::merkle_commitment::{
///     MerkleCodecKind, MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
/// };
///
/// // Arrange
/// let primary_ops = CasValidPrimaryIrreversibleParams {
///     execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall,
///     crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///     finality_profile: CasPrimaryFinalityProfile::CompensableAndResumable {
///         refusal_profile: CasCompensableRefusalProfile::PreEffectRefusalOnly,
///     },
/// };
/// let declaration = CasMemberDeclaration::from_cohesive(CasCohesiveMemberDeclarationParams {
///     identifier: CasIdentifier::Filesystem,
///     primary_root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     },
///     additional_root_forms: BTreeSet::new(),
///     primary_pin_form: CasPinFormDescriptor::Unpinned,
///     additional_pin_forms: BTreeSet::from([
///         CasPinFormDescriptor::LiveProjectPinned,
///         CasPinFormDescriptor::LiveProjectUnpin,
///     ]),
///     primary_quota_mode: CasQuotaMode::UnboundedRetention,
///     additional_quota_modes: BTreeSet::from([CasQuotaMode::BoundedBytes]),
///     primary_eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///     additional_eviction_forms: BTreeSet::new(),
///     provenance_profile: CasProvenanceAcceptanceProfile::UpstreamOnly,
///     symlink_guarantee: CasZeroSymlinkGuarantee::ZeroSymlinks,
///     ciphertext_isolation_guarantee:
///         CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations,
///     hit_access_boundary_guarantee:
///         CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
///     admits_public_single_use_input: true,
///     max_tarball_byte_length: CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
///         preset: CasTarballLimitPreset::Maximum1GiB,
///     }),
///     required_slot_relations: BTreeSet::from(CasCrossSlotRelation::ALL),
///     inner_selection_policy: CasInnerSelectionPolicy::ProcessBoundaryLeafAdapter,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     output_slot_custody_guarantee: CasPublicOutputCustodyGuarantee::PublicMultiUse,
///     operations: CasCohesiveOperationTable {
///         commit_artifact: primary_ops,
///         finalize_commit: CasValidFinalizerOperationParams {
///             crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///             can_raise_post_admission_refusal: true,
///         },
///         compensate_commit: CasValidCompensationOperationParams {
///             crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///             can_raise_post_admission_refusal: true,
///         },
///         serve_hit: CasValidReadOnlyOperationParams {
///             can_raise_post_admission_refusal: true,
///         },
///         pin_project: primary_ops,
///         unpin_project: primary_ops,
///         enforce_quota_eviction: CasValidEvictionOperationParams {
///             execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall,
///             crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///             can_raise_post_admission_refusal: true,
///         },
///         inspect_cache_policy: CasValidReadOnlyOperationParams {
///             can_raise_post_admission_refusal: true,
///         },
///     },
/// });
/// let plan_params = CasStagePlanParams {
///     operation: CasOperationKind::CommitArtifact,
///     requested_finality: Some(CasFinalityMode::Compensable),
///     finalizer_wired: true,
///     compensation_wired: true,
///     admit_crash_repetition: false,
///     quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///     eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///     symlink_policy: CasSymlinkPolicyForm::SymlinksPermitted,
///     ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
///     hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
///     declared_tarball_byte_ceiling: Some(67_108_864),
/// };
/// let input_forms = CasInputSlotForms {
///     target_root_form: Some(MerkleRootForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }),
///     tarball_outboard_form: Some(MerkleOutboardForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }),
///     tarball_verified_slice_form: Some(MerkleVerifiedSliceForm::PlaintextPublic {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }),
///     commit_provenance_form: Some(CasCommitProvenanceForm::PublicUpstreamIngest),
///     project_pin_form: Some(CasPinFormDescriptor::Unpinned),
///     single_use_ticket_form: None,
/// };
/// let deps = CasAcceptanceDeps {};
///
/// // Act
/// let outcome = accept_cas_forms(
///     &deps,
///     CasAcceptanceParams {
///         declaration,
///         plan_params,
///     },
///     CasAcceptancePayload {
///         input_forms,
///         requested_execution_scope: Some(IdempotencyScopeKind::StageExecution),
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(CasCompositionRefusal::SymlinkPolicyViolation {
///         requested_policy: CasSymlinkPolicyForm::SymlinksPermitted,
///     })
/// );
/// if let Err(refusal) = outcome {
///     assert!(refusal.to_string().contains("symlinks_permitted"));
///     assert!(refusal.source().is_none());
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasCompositionRefusal {
    /// Stage plan requested a symlink policy disallowed by the member declaration (`PR-04`).
    SymlinkPolicyViolation {
        /// Requested non-compliant symlink policy descriptor.
        requested_policy: CasSymlinkPolicyForm,
    },
    /// Stage plan requested coupling plaintext CAS retention or eviction to ciphertext storage obligations (`PR-05`).
    CiphertextStoreCoupling {
        /// Requested non-compliant ciphertext isolation descriptor.
        requested_isolation: CasCiphertextIsolationForm,
    },
    /// Stage plan requested remote or authorization access to serve a local plaintext CAS hit (`PR-06`).
    HitRequiresRemoteOrAuthorization {
        /// Requested non-compliant local hit access boundary descriptor.
        requested_boundary: CasHitAccessBoundaryForm,
    },
    /// Stage plan requested a plaintext CAS quota mode absent from `declaration.accepted_quota_modes()` (`IC-05`, `PR-05`).
    UnacceptedQuotaMode {
        /// Requested quota mode absent from the member declaration.
        requested_mode: CasQuotaMode,
    },
    /// Stage plan requested an unpinned eviction policy absent from `declaration.accepted_eviction_forms()` (`IC-05`, `PR-05`).
    UnacceptedEvictionForm {
        /// Requested eviction policy descriptor absent from the member declaration.
        requested_form: CasEvictionFormDescriptor,
    },
    /// Stage plan declared a zero-byte tarball ceiling below [`crate::declaration::MIN_CAS_TARBALL_BYTE_LENGTH`] (`PR-04`).
    ZeroDeclaredTarballByteCeiling,
    /// Stage plan declared a tarball byte ceiling exceeding [`crate::declaration::MAX_CAS_TARBALL_BYTE_LENGTH`] (`PR-04`).
    DeclaredTarballCeilingExceedsProtocolMaximum {
        /// Declared tarball byte ceiling supplied in stage plan parameters.
        declared_bytes: u64,
        /// Protocol-wide maximum tarball byte ceiling.
        protocol_max_bytes: u64,
    },
    /// Stage plan declared a tarball byte ceiling exceeding `declaration.max_tarball_byte_length()` (`IC-05`, `PR-04`).
    DeclaredTarballCeilingExceedsMemberLimit {
        /// Validated stage tarball byte ceiling.
        declared_limit: CasTarballByteLimit,
        /// Member declaration's maximum supported tarball byte ceiling.
        member_limit: CasTarballByteLimit,
    },
    /// Bounded plaintext quota ceiling is smaller than the stage's effective tarball byte ceiling (`IC-05`, `PR-05`).
    BoundedQuotaBelowTarballCeiling {
        /// Configured positive bounded quota ceiling.
        quota_bytes: CasQuotaBytes,
        /// Effective tarball byte ceiling enforced for the stage.
        tarball_ceiling: CasTarballByteLimit,
    },
    /// Side-effect-free read-only CAS operation requested an irreversible finality mode (`IC-05`, `PR-05`, `PR-06`).
    ReadOnlyOperationRequestsFinality {
        /// Read-only CAS operation kind (`ServeHit` or `InspectCachePolicy`).
        operation: CasOperationKind,
        /// Disallowed finality mode requested on the read-only operation.
        requested_finality: CasFinalityMode,
    },
    /// Side-effect-free read-only CAS operation wired a saga finalizer or compensation handler (`IC-05`, `PR-05`, `PR-06`).
    ReadOnlyOperationWiresSagaHandlers {
        /// Read-only CAS operation kind (`ServeHit` or `InspectCachePolicy`).
        operation: CasOperationKind,
        /// Whether a finalizer stage was wired in the plan.
        finalizer_wired: bool,
        /// Whether a compensation stage was wired in the plan.
        compensation_wired: bool,
    },
    /// Irreversible CAS operation omitted an explicit [`CasFinalityMode`] (`IC-05`).
    MissingIrreversibleFinalityMode {
        /// Irreversible CAS operation kind lacking an explicit finality mode.
        operation: CasOperationKind,
    },
    /// Irreversible CAS operation requested forbidden [`CasFinalityMode::Terminal`] finality (`IC-05`, `PR-04`, `PR-05`).
    TerminalFinalityForbidden {
        /// Irreversible CAS operation kind requesting `Terminal` finality.
        operation: CasOperationKind,
        /// Forbidden `Terminal` finality mode value.
        requested_finality: CasFinalityMode,
    },
    /// Irreversible CAS operation requested a [`CasAdmittedFinalityMode`] outside `operation_decl.admitted_finality_modes()` (`IC-05`).
    UnacceptedOperationFinalityMode {
        /// Irreversible CAS operation kind.
        operation: CasOperationKind,
        /// Requested CAS-admitted finality mode not admitted for `operation`.
        requested_finality: CasAdmittedFinalityMode,
    },
    /// Operation capable of post-effect refusal requested `Resumable` finality instead of `Compensable` (`IC-05`).
    PostEffectRefusalRequiresCompensableStage {
        /// Irreversible CAS operation kind whose refusal can follow its own durable effect.
        operation: CasOperationKind,
    },
    /// `Compensable` CAS stage omitted either its idempotent finalizer or its idempotent compensation wiring (`IC-05`, `PR-04`).
    CompensableStageMissingSagaWiring {
        /// Compensable CAS operation kind.
        operation: CasOperationKind,
        /// Whether a finalizer stage was wired in the plan.
        finalizer_wired: bool,
        /// Whether a compensation stage was wired in the plan.
        compensation_wired: bool,
    },
    /// `Resumable` CAS stage wired provisional finalizer or compensation handlers (`IC-05`).
    ResumableStageWiresCompensableHandlers {
        /// Resumable CAS operation kind.
        operation: CasOperationKind,
        /// Whether a finalizer stage was wired in the plan.
        finalizer_wired: bool,
        /// Whether a compensation stage was wired in the plan.
        compensation_wired: bool,
    },
    /// Operation whose effect may repeat after a crash lacked explicit `admit_crash_repetition` admission (`IC-05`).
    UnadmittedCrashRepetition {
        /// Irreversible CAS operation kind declaring `MayRepeatAfterCrash`.
        operation: CasOperationKind,
    },
    /// Caller execution idempotency scope is disallowed for `operation` (`IC-05`).
    UnacceptedExecutionScope {
        /// Target CAS operation kind.
        operation: CasOperationKind,
        /// Requested idempotency scope kind refused for `operation`.
        requested_scope: IdempotencyScopeKind,
    },
    /// Secret-bearing [`SingleUseFormDescriptor`] was supplied to a plaintext CAS input slot (`PR-04`).
    SecretSingleUseTicketForbidden {
        /// Rejected secret-bearing single-use form descriptor.
        single_use_form: SingleUseFormDescriptor,
        /// Extracted underlying [`SecretFormDescriptor`].
        secret_form: SecretFormDescriptor,
    },
    /// Public single-use ticket form descriptor declared a byte length outside `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]` (`IC-05`, `PR-04`).
    SingleUseTicketByteLengthOutOfBounds {
        /// Declared payload byte length supplied in the form descriptor.
        declared_byte_length: usize,
        /// Inclusive minimum permitted single-use payload byte length.
        min_byte_length: usize,
        /// Inclusive maximum permitted single-use payload byte length.
        max_byte_length: usize,
    },
    /// Input slot bundle populated a slot forbidden for `operation` (`IC-05`, `PR-06`).
    UnexpectedInputSlot {
        /// Target CAS operation kind.
        operation: CasOperationKind,
        /// First forbidden input slot populated in deterministic slot order.
        slot: CasInputSlotName,
    },
    /// Member declaration disabled optional public single-use ticket input admission (`IC-05`).
    PublicSingleUseTicketNotAdmittedByMember {
        /// Bounded public single-use form descriptor refused by the member declaration.
        single_use_form: SingleUseFormDescriptor,
    },
    /// Input slot bundle omitted a required input slot for `operation` (`IC-05`, `PR-04`, `PR-05`, `PR-06`).
    MissingRequiredInputSlot {
        /// Target CAS operation kind.
        operation: CasOperationKind,
        /// First missing required input slot in deterministic slot order.
        slot: CasInputSlotName,
    },
    /// Target root slot carried a non-`PlaintextPublic` `CT-MERKLE-512-4K-V1` [`MerkleRootForm`] (`PR-04`, `PR-06`).
    NonPlaintextPublicCtMerkle512RootForm {
        /// Target CAS operation kind.
        operation: CasOperationKind,
        /// Rejected non-`PlaintextPublic` Merkle root form descriptor.
        actual_form: MerkleRootForm,
    },
    /// Validated `PlaintextPublic` root form is absent from `declaration.accepted_root_forms()` (`IC-05`).
    UnacceptedRootForm {
        /// Target CAS operation kind.
        operation: CasOperationKind,
        /// Validated root form absent from the member declaration.
        root_form: CasRootFormDescriptor,
    },
    /// `CommitArtifact` root, outboard, and verified-slice slots disagreed on role, disclosure mode, scheme, or codec (`IC-05`, `PR-04`).
    CommitArtifactSlotCodecOrRoleMismatch {
        /// Accepted target plaintext root form descriptor.
        root_form: CasRootFormDescriptor,
        /// Supplied tarball outboard form descriptor.
        outboard_form: MerkleOutboardForm,
        /// Supplied tarball verified-slice form descriptor.
        verified_slice_form: MerkleVerifiedSliceForm,
    },
    /// `CommitArtifact` provenance kind is absent from `declaration.accepted_commit_provenance_kinds()` (`IC-05`).
    UnacceptedCommitProvenanceKind {
        /// Rejected commit provenance kind.
        provenance_kind: CasCommitProvenanceKind,
    },
    /// `AuthorizedCiphertextDecryption` deployment identity form is absent from `declaration.accepted_deployment_id_forms()` (`IC-05`).
    UnacceptedAuthorizedDeploymentIdForm {
        /// Rejected deployment identity form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
    },
    /// Supplied `project_pin_form` violates `operation`'s live-project pin semantics (`IC-05`, `PR-05`).
    InvalidOperationPinForm {
        /// Target CAS operation kind (`CommitArtifact`, `PinProject`, or `UnpinProject`).
        operation: CasOperationKind,
        /// Disallowed pin form descriptor for `operation`.
        pin_form: CasPinFormDescriptor,
    },
    /// Operation-valid `project_pin_form` is absent from `declaration.accepted_pin_forms()` (`IC-05`, `PR-05`).
    UnacceptedPinForm {
        /// Target CAS operation kind (`CommitArtifact`, `PinProject`, or `UnpinProject`).
        operation: CasOperationKind,
        /// Pin form descriptor absent from the member declaration.
        pin_form: CasPinFormDescriptor,
    },
}
