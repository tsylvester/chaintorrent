//! Cohesive operation and member declaration types for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use super::interface::{
    CasAdmittedFinalityMode, CasCiphertextIsolationForm, CasCommitProvenanceKind,
    CasCompensableRefusalProfile, CasCrashRepetitionBehavior, CasCrossSlotRelation,
    CasEvictionFormDescriptor, CasHitAccessBoundaryForm, CasIdentifier,
    CasIndependentCiphertextGuarantee, CasInnerSelectionPolicy, CasLocalHitBoundaryGuarantee,
    CasOperationKind, CasPinFormDescriptor, CasPrimaryExecutionScopeProfile,
    CasPrimaryIrreversibleOperationKind, CasPublicOutputCustodyGuarantee, CasQuotaMode,
    CasReadOnlyOperationKind, CasRootFormDescriptor, CasSymlinkPolicyForm, CasTarballByteLimit,
    CasZeroSymlinkGuarantee,
};

/// Valid-by-construction parameters for a read-only CAS operation declaration (`ServeHit` or `InspectCachePolicy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasValidReadOnlyOperationParams {
    /// Whether the read-only operation may raise a post-admission refusal.
    pub can_raise_post_admission_refusal: bool,
}

/// Closed parameterized finality profile for primary irreversible CAS operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPrimaryFinalityProfile {
    /// Admits `Resumable` finality only, fixing `can_refuse_after_own_effect: false`.
    ResumableOnly {
        /// Whether the operation may raise a post-admission pre-effect refusal.
        can_raise_post_admission_refusal: bool,
    },
    /// Admits `Compensable` finality only with the typed refusal profile.
    CompensableOnly {
        /// Post-admission and post-effect refusal capability.
        refusal_profile: CasCompensableRefusalProfile,
    },
    /// Admits both `Compensable` and `Resumable` finality with the typed refusal profile.
    CompensableAndResumable {
        /// Post-admission and post-effect refusal capability.
        refusal_profile: CasCompensableRefusalProfile,
    },
}

/// Valid-by-construction parameters for primary mutating CAS operations (`CommitArtifact`, `PinProject`, `UnpinProject`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasValidPrimaryIrreversibleParams {
    /// Non-empty execution scope subset of `{StageExecution, InnerFamilyCall}`.
    pub execution_scope_profile: CasPrimaryExecutionScopeProfile,
    /// Declared crash-repetition behavior.
    pub crash_repetition: CasCrashRepetitionBehavior,
    /// Admitted finality and refusal capability profile.
    pub finality_profile: CasPrimaryFinalityProfile,
}

/// Valid-by-construction parameters for [`CasOperationKind::FinalizeCommit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasValidFinalizerOperationParams {
    /// Declared crash-repetition behavior.
    pub crash_repetition: CasCrashRepetitionBehavior,
    /// Whether the finalizer may raise a post-admission pre-effect refusal.
    pub can_raise_post_admission_refusal: bool,
}

/// Valid-by-construction parameters for [`CasOperationKind::CompensateCommit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasValidCompensationOperationParams {
    /// Declared crash-repetition behavior.
    pub crash_repetition: CasCrashRepetitionBehavior,
    /// Whether compensation may raise a post-admission pre-effect refusal.
    pub can_raise_post_admission_refusal: bool,
}

/// Valid-by-construction parameters for [`CasOperationKind::EnforceQuotaEviction`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasValidEvictionOperationParams {
    /// Non-empty execution scope subset of `{StageExecution, InnerFamilyCall}`.
    pub execution_scope_profile: CasPrimaryExecutionScopeProfile,
    /// Declared crash-repetition behavior.
    pub crash_repetition: CasCrashRepetitionBehavior,
    /// Whether quota eviction may raise a post-admission pre-effect refusal.
    pub can_raise_post_admission_refusal: bool,
}

/// Closed valid-by-construction sum for [`CasOperationDeclaration::from_valid`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasValidOperationDeclarationParams {
    /// Valid read-only operation declaration (`ServeHit` or `InspectCachePolicy`).
    ReadOnly {
        /// Narrowed read-only CAS operation kind.
        operation: CasReadOnlyOperationKind,
        /// Read-only refusal capability parameters.
        params: CasValidReadOnlyOperationParams,
    },
    /// Valid primary mutating operation declaration (`CommitArtifact`, `PinProject`, or `UnpinProject`).
    PrimaryIrreversible {
        /// Narrowed primary irreversible CAS operation kind.
        operation: CasPrimaryIrreversibleOperationKind,
        /// Primary irreversible execution-scope, crash-repetition, and finality parameters.
        params: CasValidPrimaryIrreversibleParams,
    },
    /// Valid [`CasOperationKind::FinalizeCommit`] declaration.
    Finalizer(CasValidFinalizerOperationParams),
    /// Valid [`CasOperationKind::CompensateCommit`] declaration.
    Compensation(CasValidCompensationOperationParams),
    /// Valid [`CasOperationKind::EnforceQuotaEviction`] declaration.
    Eviction(CasValidEvictionOperationParams),
}

/// Boundary constructor parameters for [`CasOperationDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasOperationDeclarationConstructorParams {
    /// Declared CAS operation kind.
    pub operation: CasOperationKind,
    /// Whether the operation performs durable filesystem or index mutations.
    pub performs_irreversible_effect: bool,
    /// Admitted CAS finality modes (`Compensable`, `Resumable`).
    pub admitted_finality_modes: BTreeSet<CasAdmittedFinalityMode>,
    /// Admitted non-`SagaRun` execution idempotency scopes.
    pub admitted_execution_scopes: BTreeSet<ExecutionIdempotencyScopeKind>,
    /// Declared crash-repetition behavior.
    pub crash_repetition: CasCrashRepetitionBehavior,
    /// Whether the operation may refuse after fold admission.
    pub can_raise_post_admission_refusal: bool,
    /// Whether the operation may refuse after its own durable effect.
    pub can_refuse_after_own_effect: bool,
}

/// Validated per-operation capability and saga-finality declaration.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasOperationDeclaration {
    pub(super) operation: CasOperationKind,
    pub(super) performs_irreversible_effect: bool,
    pub(super) admitted_finality_modes: BTreeSet<CasAdmittedFinalityMode>,
    pub(super) admitted_execution_scopes: BTreeSet<ExecutionIdempotencyScopeKind>,
    pub(super) crash_repetition: CasCrashRepetitionBehavior,
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) can_refuse_after_own_effect: bool,
}

/// Closed provenance acceptance profile guaranteeing non-empty provenance kinds and required deployment-id forms by construction.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasProvenanceAcceptanceProfile {
    /// Accepts `PublicUpstreamIngest` commits only with zero deployment-id forms.
    UpstreamOnly,
    /// Accepts `AuthorizedCiphertextDecryption` commits only with non-empty deployment-id forms.
    AuthorizedDecryptionOnly {
        /// Primary accepted deployment identity form descriptor.
        primary_deployment_id_form: DeploymentIdFormDescriptor,
        /// Additional accepted deployment identity form descriptors.
        additional_deployment_id_forms: BTreeSet<DeploymentIdFormDescriptor>,
    },
    /// Accepts both `PublicUpstreamIngest` and `AuthorizedCiphertextDecryption` commits with non-empty deployment-id forms.
    UpstreamAndAuthorizedDecryption {
        /// Primary accepted deployment identity form descriptor.
        primary_deployment_id_form: DeploymentIdFormDescriptor,
        /// Additional accepted deployment identity form descriptors.
        additional_deployment_id_forms: BTreeSet<DeploymentIdFormDescriptor>,
    },
}

/// Eight-field cohesive operation table guaranteeing total coverage of [`CasOperationKind::ALL`] by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasCohesiveOperationTable {
    /// Cohesive parameters for [`CasOperationKind::CommitArtifact`].
    pub commit_artifact: CasValidPrimaryIrreversibleParams,
    /// Cohesive parameters for [`CasOperationKind::FinalizeCommit`].
    pub finalize_commit: CasValidFinalizerOperationParams,
    /// Cohesive parameters for [`CasOperationKind::CompensateCommit`].
    pub compensate_commit: CasValidCompensationOperationParams,
    /// Cohesive parameters for [`CasOperationKind::ServeHit`].
    pub serve_hit: CasValidReadOnlyOperationParams,
    /// Cohesive parameters for [`CasOperationKind::PinProject`].
    pub pin_project: CasValidPrimaryIrreversibleParams,
    /// Cohesive parameters for [`CasOperationKind::UnpinProject`].
    pub unpin_project: CasValidPrimaryIrreversibleParams,
    /// Cohesive parameters for [`CasOperationKind::EnforceQuotaEviction`].
    pub enforce_quota_eviction: CasValidEvictionOperationParams,
    /// Cohesive parameters for [`CasOperationKind::InspectCachePolicy`].
    pub inspect_cache_policy: CasValidReadOnlyOperationParams,
}

/// Valid-by-construction parameters for [`CasMemberDeclaration::from_cohesive`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasCohesiveMemberDeclarationParams {
    /// Declared CAS member identifier.
    pub identifier: CasIdentifier,
    /// Primary accepted `CT-MERKLE-512-4K-V1` `PlaintextPublic` root form.
    pub primary_root_form: CasRootFormDescriptor,
    /// Additional accepted `CT-MERKLE-512-4K-V1` `PlaintextPublic` root forms.
    pub additional_root_forms: BTreeSet<CasRootFormDescriptor>,
    /// Primary accepted live-project pin form.
    pub primary_pin_form: CasPinFormDescriptor,
    /// Additional accepted live-project pin forms.
    pub additional_pin_forms: BTreeSet<CasPinFormDescriptor>,
    /// Primary accepted plaintext CAS quota mode.
    pub primary_quota_mode: CasQuotaMode,
    /// Additional accepted plaintext CAS quota modes.
    pub additional_quota_modes: BTreeSet<CasQuotaMode>,
    /// Primary accepted unpinned eviction policy.
    pub primary_eviction_form: CasEvictionFormDescriptor,
    /// Additional accepted unpinned eviction policies.
    pub additional_eviction_forms: BTreeSet<CasEvictionFormDescriptor>,
    /// Cohesive commit provenance and deployment-id acceptance profile.
    pub provenance_profile: CasProvenanceAcceptanceProfile,
    /// Zero-symlink compliance guarantee (`PR-04`).
    pub symlink_guarantee: CasZeroSymlinkGuarantee,
    /// Ciphertext lifecycle isolation guarantee (`PR-05`).
    pub ciphertext_isolation_guarantee: CasIndependentCiphertextGuarantee,
    /// Zero-remote/zero-auth local hit boundary guarantee (`PR-06`).
    pub hit_access_boundary_guarantee: CasLocalHitBoundaryGuarantee,
    /// Whether the member admits optional non-secret `PublicUnscoped` single-use ticket inputs.
    pub admits_public_single_use_input: bool,
    /// Validated per-tarball byte ceiling enforced by the member.
    pub max_tarball_byte_length: CasTarballByteLimit,
    /// Cross-slot consistency relations required by the member.
    pub required_slot_relations: BTreeSet<CasCrossSlotRelation>,
    /// Inner-call selection policy.
    pub inner_selection_policy: CasInnerSelectionPolicy,
    /// Durable settlement outcome record version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Public multi-use settlement output custody guarantee.
    pub output_slot_custody_guarantee: CasPublicOutputCustodyGuarantee,
    /// Exhaustive eight-operation cohesive capability table.
    pub operations: CasCohesiveOperationTable,
}

/// Boundary constructor parameters for [`CasMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasMemberDeclarationConstructorParams {
    /// Declared CAS member identifier.
    pub identifier: CasIdentifier,
    /// Non-empty set of accepted `CT-MERKLE-512-4K-V1` `PlaintextPublic` root forms.
    pub accepted_root_forms: BTreeSet<CasRootFormDescriptor>,
    /// Non-empty set of accepted live-project pin forms.
    pub accepted_pin_forms: BTreeSet<CasPinFormDescriptor>,
    /// Non-empty set of accepted plaintext CAS quota modes.
    pub accepted_quota_modes: BTreeSet<CasQuotaMode>,
    /// Non-empty set of accepted unpinned eviction policies.
    pub accepted_eviction_forms: BTreeSet<CasEvictionFormDescriptor>,
    /// Non-empty set of accepted commit provenance kinds.
    pub accepted_commit_provenance_kinds: BTreeSet<CasCommitProvenanceKind>,
    /// Accepted deployment identity forms (must be non-empty when `AuthorizedCiphertextDecryption` is accepted).
    pub accepted_deployment_id_forms: BTreeSet<DeploymentIdFormDescriptor>,
    /// Declared symlink policy (must equal `ZeroSymlinks`).
    pub accepted_symlink_policy: CasSymlinkPolicyForm,
    /// Declared ciphertext lifecycle isolation policy (must equal `IndependentFromSeedHostObligations`).
    pub ciphertext_isolation: CasCiphertextIsolationForm,
    /// Declared local hit access boundary (must equal `LocalRetainedZeroRemoteZeroAuth`).
    pub hit_access_boundary: CasHitAccessBoundaryForm,
    /// Whether the member admits optional non-secret `PublicUnscoped` single-use ticket inputs.
    pub admits_public_single_use_input: bool,
    /// Validated per-tarball byte ceiling enforced by the member.
    pub max_tarball_byte_length: CasTarballByteLimit,
    /// Cross-slot consistency relations required by the member.
    pub required_slot_relations: BTreeSet<CasCrossSlotRelation>,
    /// Inner-call selection policy.
    pub inner_selection_policy: CasInnerSelectionPolicy,
    /// Durable settlement outcome record version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Settlement output slot custody mode (must equal `OutputSlotCustodyMode::PublicMultiUse`).
    pub output_slot_custody_mode: OutputSlotCustodyMode,
    /// Cohesive operation declarations covering every variant in [`CasOperationKind::ALL`].
    pub supported_operations: BTreeMap<CasOperationKind, CasOperationDeclaration>,
}

/// Validated cohesive CAS member declaration enforcing `PR-04`, `PR-05`, `PR-06`, and total eight-operation coverage.
///
/// # Examples
///
/// ```
/// // Covers: PR-04, PR-05, PR-06, BRANCH-MEMBER-DECL-FROM-COHESIVE, BRANCH-MEMBER-DECL-TRY-NEW-VALID-AND-LOOKUP
/// // Contract: CasMemberDeclaration::from_cohesive constructs a compliant Filesystem member covering all eight operations.
/// // Arrange: CasCohesiveMemberDeclarationParams with compliant guarantees and cohesive eight-operation table.
/// // Act: construct CasMemberDeclaration::from_cohesive and inspect policy guarantees and ServeHit declaration.
/// // Assert: identifier is Filesystem, zero-symlink/isolation/local-hit guarantees hold, and ServeHit is read-only.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use cas_port::declaration::{
///     CasCiphertextIsolationForm, CasCohesiveMemberDeclarationParams, CasCohesiveOperationTable,
///     CasCompensableRefusalProfile, CasCrashRepetitionBehavior, CasCrossSlotRelation,
///     CasEvictionFormDescriptor, CasHitAccessBoundaryForm, CasIdentifier,
///     CasIndependentCiphertextGuarantee, CasInnerSelectionPolicy, CasLocalHitBoundaryGuarantee,
///     CasMemberDeclaration, CasOperationKind, CasPinFormDescriptor,
///     CasPrimaryExecutionScopeProfile, CasPrimaryFinalityProfile, CasProvenanceAcceptanceProfile,
///     CasPublicOutputCustodyGuarantee, CasQuotaMode, CasRootFormDescriptor, CasSymlinkPolicyForm,
///     CasTarballByteLimit, CasTarballLimitPreset, CasTarballLimitPresetParams,
///     CasValidCompensationOperationParams, CasValidEvictionOperationParams,
///     CasValidFinalizerOperationParams, CasValidPrimaryIrreversibleParams,
///     CasValidReadOnlyOperationParams, CasZeroSymlinkGuarantee,
/// };
/// use protocol_products::merkle_commitment::MerkleCodecKind;
///
/// // Arrange
/// let primary_op = CasValidPrimaryIrreversibleParams {
///     execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall,
///     crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///     finality_profile: CasPrimaryFinalityProfile::CompensableAndResumable {
///         refusal_profile: CasCompensableRefusalProfile::PreEffectRefusalOnly,
///     },
/// };
/// let params = CasCohesiveMemberDeclarationParams {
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
///     ciphertext_isolation_guarantee: CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations,
///     hit_access_boundary_guarantee: CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
///     admits_public_single_use_input: true,
///     max_tarball_byte_length: CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
///         preset: CasTarballLimitPreset::StandardPackage64MiB,
///     }),
///     required_slot_relations: BTreeSet::from(CasCrossSlotRelation::ALL),
///     inner_selection_policy: CasInnerSelectionPolicy::ProcessBoundaryLeafAdapter,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     output_slot_custody_guarantee: CasPublicOutputCustodyGuarantee::PublicMultiUse,
///     operations: CasCohesiveOperationTable {
///         commit_artifact: primary_op,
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
///         pin_project: primary_op,
///         unpin_project: primary_op,
///         enforce_quota_eviction: CasValidEvictionOperationParams {
///             execution_scope_profile: CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall,
///             crash_repetition: CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey,
///             can_raise_post_admission_refusal: true,
///         },
///         inspect_cache_policy: CasValidReadOnlyOperationParams {
///             can_raise_post_admission_refusal: false,
///         },
///     },
/// };
///
/// // Act
/// let declaration = CasMemberDeclaration::from_cohesive(params);
/// let serve_hit = declaration.operation_declaration(CasOperationKind::ServeHit);
///
/// // Assert
/// assert_eq!(declaration.identifier(), CasIdentifier::Filesystem);
/// assert_eq!(declaration.accepted_symlink_policy(), CasSymlinkPolicyForm::ZeroSymlinks);
/// assert_eq!(
///     declaration.ciphertext_isolation(),
///     CasCiphertextIsolationForm::IndependentFromSeedHostObligations
/// );
/// assert_eq!(
///     declaration.hit_access_boundary(),
///     CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
/// );
/// assert!(!serve_hit.performs_irreversible_effect());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasMemberDeclaration {
    pub(super) identifier: CasIdentifier,
    pub(super) accepted_root_forms: BTreeSet<CasRootFormDescriptor>,
    pub(super) accepted_pin_forms: BTreeSet<CasPinFormDescriptor>,
    pub(super) accepted_quota_modes: BTreeSet<CasQuotaMode>,
    pub(super) accepted_eviction_forms: BTreeSet<CasEvictionFormDescriptor>,
    pub(super) accepted_commit_provenance_kinds: BTreeSet<CasCommitProvenanceKind>,
    pub(super) accepted_deployment_id_forms: BTreeSet<DeploymentIdFormDescriptor>,
    pub(super) accepted_symlink_policy: CasSymlinkPolicyForm,
    pub(super) ciphertext_isolation: CasCiphertextIsolationForm,
    pub(super) hit_access_boundary: CasHitAccessBoundaryForm,
    pub(super) admits_public_single_use_input: bool,
    pub(super) max_tarball_byte_length: CasTarballByteLimit,
    pub(super) required_slot_relations: BTreeSet<CasCrossSlotRelation>,
    pub(super) inner_selection_policy: CasInnerSelectionPolicy,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) output_slot_custody_mode: OutputSlotCustodyMode,
    pub(super) supported_operations: BTreeMap<CasOperationKind, CasOperationDeclaration>,
    pub(super) commit_artifact_operation: CasOperationDeclaration,
    pub(super) finalize_commit_operation: CasOperationDeclaration,
    pub(super) compensate_commit_operation: CasOperationDeclaration,
    pub(super) serve_hit_operation: CasOperationDeclaration,
    pub(super) pin_project_operation: CasOperationDeclaration,
    pub(super) unpin_project_operation: CasOperationDeclaration,
    pub(super) enforce_quota_eviction_operation: CasOperationDeclaration,
    pub(super) inspect_cache_policy_operation: CasOperationDeclaration,
}
