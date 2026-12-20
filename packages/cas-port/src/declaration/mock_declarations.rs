//! Reusable `test-support` builders for [`super`] operation declarations and cohesive member declarations.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::MerkleCodecKind;

use super::interface::{
    CasAdmittedFinalityMode, CasCiphertextIsolationForm, CasCohesiveMemberDeclarationParams,
    CasCohesiveOperationTable, CasCommitProvenanceKind, CasCompensableRefusalProfile,
    CasCrashRepetitionBehavior, CasCrossSlotRelation, CasEvictionFormDescriptor,
    CasHitAccessBoundaryForm, CasIdentifier, CasIndependentCiphertextGuarantee,
    CasInnerSelectionPolicy, CasLocalHitBoundaryGuarantee, CasMemberDeclaration,
    CasMemberDeclarationConstructorParams, CasOperationDeclaration,
    CasOperationDeclarationConstructorParams, CasOperationKind, CasPinFormDescriptor,
    CasPrimaryExecutionScopeProfile, CasPrimaryFinalityProfile,
    CasPrimaryIrreversibleOperationKind, CasProvenanceAcceptanceProfile,
    CasPublicOutputCustodyGuarantee, CasQuotaMode, CasRootFormDescriptor, CasSymlinkPolicyForm,
    CasTarballByteLimit, CasTarballLimitPreset, CasTarballLimitPresetParams,
    CasValidCompensationOperationParams, CasValidEvictionOperationParams,
    CasValidFinalizerOperationParams, CasValidOperationDeclarationParams,
    CasValidPrimaryIrreversibleParams, CasValidReadOnlyOperationParams, CasZeroSymlinkGuarantee,
};

/// Optional field overrides for [`build_cas_valid_read_only_operation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasValidReadOnlyOperationParamsOverrides {
    /// Optional replacement post-admission refusal flag.
    pub can_raise_post_admission_refusal: Option<bool>,
}

/// Builds a valid [`CasValidReadOnlyOperationParams`].
#[must_use]
pub fn build_cas_valid_read_only_operation_params(
    overrides: CasValidReadOnlyOperationParamsOverrides,
) -> CasValidReadOnlyOperationParams {
    CasValidReadOnlyOperationParams {
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_cas_valid_primary_irreversible_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasValidPrimaryIrreversibleParamsOverrides {
    /// Optional replacement [`CasPrimaryExecutionScopeProfile`].
    pub execution_scope_profile: Option<CasPrimaryExecutionScopeProfile>,
    /// Optional replacement [`CasCrashRepetitionBehavior`].
    pub crash_repetition: Option<CasCrashRepetitionBehavior>,
    /// Optional replacement [`CasPrimaryFinalityProfile`].
    pub finality_profile: Option<CasPrimaryFinalityProfile>,
}

/// Builds a valid [`CasValidPrimaryIrreversibleParams`].
#[must_use]
pub fn build_cas_valid_primary_irreversible_params(
    overrides: CasValidPrimaryIrreversibleParamsOverrides,
) -> CasValidPrimaryIrreversibleParams {
    CasValidPrimaryIrreversibleParams {
        execution_scope_profile: overrides
            .execution_scope_profile
            .unwrap_or(CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey),
        finality_profile: overrides.finality_profile.unwrap_or(
            CasPrimaryFinalityProfile::CompensableAndResumable {
                refusal_profile: CasCompensableRefusalProfile::PreEffectRefusalOnly,
            },
        ),
    }
}

/// Optional field overrides for [`build_cas_valid_finalizer_operation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasValidFinalizerOperationParamsOverrides {
    /// Optional replacement [`CasCrashRepetitionBehavior`].
    pub crash_repetition: Option<CasCrashRepetitionBehavior>,
    /// Optional replacement post-admission refusal flag.
    pub can_raise_post_admission_refusal: Option<bool>,
}

/// Builds a valid [`CasValidFinalizerOperationParams`].
#[must_use]
pub fn build_cas_valid_finalizer_operation_params(
    overrides: CasValidFinalizerOperationParamsOverrides,
) -> CasValidFinalizerOperationParams {
    CasValidFinalizerOperationParams {
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_cas_valid_compensation_operation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasValidCompensationOperationParamsOverrides {
    /// Optional replacement [`CasCrashRepetitionBehavior`].
    pub crash_repetition: Option<CasCrashRepetitionBehavior>,
    /// Optional replacement post-admission refusal flag.
    pub can_raise_post_admission_refusal: Option<bool>,
}

/// Builds a valid [`CasValidCompensationOperationParams`].
#[must_use]
pub fn build_cas_valid_compensation_operation_params(
    overrides: CasValidCompensationOperationParamsOverrides,
) -> CasValidCompensationOperationParams {
    CasValidCompensationOperationParams {
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_cas_valid_eviction_operation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasValidEvictionOperationParamsOverrides {
    /// Optional replacement [`CasPrimaryExecutionScopeProfile`].
    pub execution_scope_profile: Option<CasPrimaryExecutionScopeProfile>,
    /// Optional replacement [`CasCrashRepetitionBehavior`].
    pub crash_repetition: Option<CasCrashRepetitionBehavior>,
    /// Optional replacement post-admission refusal flag.
    pub can_raise_post_admission_refusal: Option<bool>,
}

/// Builds a valid [`CasValidEvictionOperationParams`].
#[must_use]
pub fn build_cas_valid_eviction_operation_params(
    overrides: CasValidEvictionOperationParamsOverrides,
) -> CasValidEvictionOperationParams {
    CasValidEvictionOperationParams {
        execution_scope_profile: overrides
            .execution_scope_profile
            .unwrap_or(CasPrimaryExecutionScopeProfile::StageAndInnerFamilyCall),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(CasCrashRepetitionBehavior::DeduplicatedByContentRootAndKey),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_cas_operation_declaration_constructor_params`] and [`build_cas_operation_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasOperationDeclarationConstructorParamsOverrides {
    /// Optional replacement [`CasOperationKind`].
    pub operation: Option<CasOperationKind>,
    /// Optional replacement irreversible-effect flag.
    pub performs_irreversible_effect: Option<bool>,
    /// Optional replacement admitted finality modes.
    pub admitted_finality_modes: Option<BTreeSet<CasAdmittedFinalityMode>>,
    /// Optional replacement admitted execution scopes.
    pub admitted_execution_scopes: Option<BTreeSet<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement [`CasCrashRepetitionBehavior`].
    pub crash_repetition: Option<CasCrashRepetitionBehavior>,
    /// Optional replacement post-admission refusal flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement post-effect refusal flag.
    pub can_refuse_after_own_effect: Option<bool>,
}

/// Builds a valid [`CasOperationDeclarationConstructorParams`] defaulting to `CommitArtifact`.
#[must_use]
pub fn build_cas_operation_declaration_constructor_params(
    overrides: CasOperationDeclarationConstructorParamsOverrides,
) -> CasOperationDeclarationConstructorParams {
    let default_decl = CasOperationDeclaration::from_valid(
        CasValidOperationDeclarationParams::PrimaryIrreversible {
            operation: CasPrimaryIrreversibleOperationKind::CommitArtifact,
            params: build_cas_valid_primary_irreversible_params(Default::default()),
        },
    );
    CasOperationDeclarationConstructorParams {
        operation: overrides.operation.unwrap_or(default_decl.operation()),
        performs_irreversible_effect: overrides
            .performs_irreversible_effect
            .unwrap_or(default_decl.performs_irreversible_effect()),
        admitted_finality_modes: overrides
            .admitted_finality_modes
            .unwrap_or_else(|| default_decl.admitted_finality_modes().clone()),
        admitted_execution_scopes: overrides
            .admitted_execution_scopes
            .unwrap_or_else(|| default_decl.admitted_execution_scopes().clone()),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(default_decl.crash_repetition()),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(default_decl.can_raise_post_admission_refusal()),
        can_refuse_after_own_effect: overrides
            .can_refuse_after_own_effect
            .unwrap_or(default_decl.can_refuse_after_own_effect()),
    }
}

/// Builds a valid real [`CasOperationDeclaration`] via [`CasOperationDeclaration::try_new`].
#[must_use]
pub fn build_cas_operation_declaration(
    overrides: CasOperationDeclarationConstructorParamsOverrides,
) -> CasOperationDeclaration {
    CasOperationDeclaration::try_new(build_cas_operation_declaration_constructor_params(
        overrides,
    ))
    .expect("default and overridden CasOperationDeclarationConstructorParams are valid")
}

/// Optional field overrides for [`build_cas_cohesive_operation_table`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasCohesiveOperationTableOverrides {
    /// Optional replacement `CommitArtifact` parameters.
    pub commit_artifact: Option<CasValidPrimaryIrreversibleParams>,
    /// Optional replacement `FinalizeCommit` parameters.
    pub finalize_commit: Option<CasValidFinalizerOperationParams>,
    /// Optional replacement `CompensateCommit` parameters.
    pub compensate_commit: Option<CasValidCompensationOperationParams>,
    /// Optional replacement `ServeHit` parameters.
    pub serve_hit: Option<CasValidReadOnlyOperationParams>,
    /// Optional replacement `PinProject` parameters.
    pub pin_project: Option<CasValidPrimaryIrreversibleParams>,
    /// Optional replacement `UnpinProject` parameters.
    pub unpin_project: Option<CasValidPrimaryIrreversibleParams>,
    /// Optional replacement `EnforceQuotaEviction` parameters.
    pub enforce_quota_eviction: Option<CasValidEvictionOperationParams>,
    /// Optional replacement `InspectCachePolicy` parameters.
    pub inspect_cache_policy: Option<CasValidReadOnlyOperationParams>,
}

/// Builds a valid cohesive [`CasCohesiveOperationTable`] covering all eight CAS operations.
#[must_use]
pub fn build_cas_cohesive_operation_table(
    overrides: CasCohesiveOperationTableOverrides,
) -> CasCohesiveOperationTable {
    CasCohesiveOperationTable {
        commit_artifact: overrides
            .commit_artifact
            .unwrap_or_else(|| build_cas_valid_primary_irreversible_params(Default::default())),
        finalize_commit: overrides
            .finalize_commit
            .unwrap_or_else(|| build_cas_valid_finalizer_operation_params(Default::default())),
        compensate_commit: overrides
            .compensate_commit
            .unwrap_or_else(|| build_cas_valid_compensation_operation_params(Default::default())),
        serve_hit: overrides
            .serve_hit
            .unwrap_or_else(|| build_cas_valid_read_only_operation_params(Default::default())),
        pin_project: overrides
            .pin_project
            .unwrap_or_else(|| build_cas_valid_primary_irreversible_params(Default::default())),
        unpin_project: overrides
            .unpin_project
            .unwrap_or_else(|| build_cas_valid_primary_irreversible_params(Default::default())),
        enforce_quota_eviction: overrides
            .enforce_quota_eviction
            .unwrap_or_else(|| build_cas_valid_eviction_operation_params(Default::default())),
        inspect_cache_policy: overrides
            .inspect_cache_policy
            .unwrap_or_else(|| build_cas_valid_read_only_operation_params(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_cohesive_member_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasCohesiveMemberDeclarationParamsOverrides {
    /// Optional replacement [`CasIdentifier`].
    pub identifier: Option<CasIdentifier>,
    /// Optional replacement primary root form.
    pub primary_root_form: Option<CasRootFormDescriptor>,
    /// Optional replacement additional root forms.
    pub additional_root_forms: Option<BTreeSet<CasRootFormDescriptor>>,
    /// Optional replacement primary pin form.
    pub primary_pin_form: Option<CasPinFormDescriptor>,
    /// Optional replacement additional pin forms.
    pub additional_pin_forms: Option<BTreeSet<CasPinFormDescriptor>>,
    /// Optional replacement primary quota mode.
    pub primary_quota_mode: Option<CasQuotaMode>,
    /// Optional replacement additional quota modes.
    pub additional_quota_modes: Option<BTreeSet<CasQuotaMode>>,
    /// Optional replacement primary eviction form.
    pub primary_eviction_form: Option<CasEvictionFormDescriptor>,
    /// Optional replacement additional eviction forms.
    pub additional_eviction_forms: Option<BTreeSet<CasEvictionFormDescriptor>>,
    /// Optional replacement [`CasProvenanceAcceptanceProfile`].
    pub provenance_profile: Option<CasProvenanceAcceptanceProfile>,
    /// Optional replacement [`CasZeroSymlinkGuarantee`].
    pub symlink_guarantee: Option<CasZeroSymlinkGuarantee>,
    /// Optional replacement [`CasIndependentCiphertextGuarantee`].
    pub ciphertext_isolation_guarantee: Option<CasIndependentCiphertextGuarantee>,
    /// Optional replacement [`CasLocalHitBoundaryGuarantee`].
    pub hit_access_boundary_guarantee: Option<CasLocalHitBoundaryGuarantee>,
    /// Optional replacement public single-use admission flag.
    pub admits_public_single_use_input: Option<bool>,
    /// Optional replacement [`CasTarballByteLimit`].
    pub max_tarball_byte_length: Option<CasTarballByteLimit>,
    /// Optional replacement required cross-slot relations.
    pub required_slot_relations: Option<BTreeSet<CasCrossSlotRelation>>,
    /// Optional replacement [`CasInnerSelectionPolicy`].
    pub inner_selection_policy: Option<CasInnerSelectionPolicy>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement [`CasPublicOutputCustodyGuarantee`].
    pub output_slot_custody_guarantee: Option<CasPublicOutputCustodyGuarantee>,
    /// Optional replacement [`CasCohesiveOperationTable`].
    pub operations: Option<CasCohesiveOperationTable>,
}

/// Builds a valid cohesive [`CasCohesiveMemberDeclarationParams`] for `CasIdentifier::Filesystem`.
#[must_use]
pub fn build_cas_cohesive_member_declaration_params(
    overrides: CasCohesiveMemberDeclarationParamsOverrides,
) -> CasCohesiveMemberDeclarationParams {
    CasCohesiveMemberDeclarationParams {
        identifier: overrides.identifier.unwrap_or(CasIdentifier::Filesystem),
        primary_root_form: overrides.primary_root_form.unwrap_or(
            CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
        additional_root_forms: overrides.additional_root_forms.unwrap_or_else(|| {
            BTreeSet::from([CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            }])
        }),
        primary_pin_form: overrides
            .primary_pin_form
            .unwrap_or(CasPinFormDescriptor::Unpinned),
        additional_pin_forms: overrides.additional_pin_forms.unwrap_or_else(|| {
            BTreeSet::from([
                CasPinFormDescriptor::LiveProjectPinned,
                CasPinFormDescriptor::LiveProjectUnpin,
            ])
        }),
        primary_quota_mode: overrides
            .primary_quota_mode
            .unwrap_or(CasQuotaMode::UnboundedRetention),
        additional_quota_modes: overrides
            .additional_quota_modes
            .unwrap_or_else(|| BTreeSet::from([CasQuotaMode::BoundedBytes])),
        primary_eviction_form: overrides
            .primary_eviction_form
            .unwrap_or(CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning),
        additional_eviction_forms: overrides.additional_eviction_forms.unwrap_or_else(|| {
            BTreeSet::from([
                CasEvictionFormDescriptor::RefuseOnQuotaExceeded,
                CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly,
            ])
        }),
        provenance_profile: overrides.provenance_profile.unwrap_or_else(|| {
            CasProvenanceAcceptanceProfile::UpstreamAndAuthorizedDecryption {
                primary_deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                additional_deployment_id_forms: BTreeSet::new(),
            }
        }),
        symlink_guarantee: overrides
            .symlink_guarantee
            .unwrap_or(CasZeroSymlinkGuarantee::ZeroSymlinks),
        ciphertext_isolation_guarantee: overrides
            .ciphertext_isolation_guarantee
            .unwrap_or(CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations),
        hit_access_boundary_guarantee: overrides
            .hit_access_boundary_guarantee
            .unwrap_or(CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth),
        admits_public_single_use_input: overrides.admits_public_single_use_input.unwrap_or(true),
        max_tarball_byte_length: overrides.max_tarball_byte_length.unwrap_or_else(|| {
            CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
                preset: CasTarballLimitPreset::Maximum1GiB,
            })
        }),
        required_slot_relations: overrides
            .required_slot_relations
            .unwrap_or_else(|| BTreeSet::from(CasCrossSlotRelation::ALL)),
        inner_selection_policy: overrides
            .inner_selection_policy
            .unwrap_or(CasInnerSelectionPolicy::ProcessBoundaryLeafAdapter),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        output_slot_custody_guarantee: overrides
            .output_slot_custody_guarantee
            .unwrap_or(CasPublicOutputCustodyGuarantee::PublicMultiUse),
        operations: overrides
            .operations
            .unwrap_or_else(|| build_cas_cohesive_operation_table(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_member_declaration_constructor_params`] and [`build_cas_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement [`CasIdentifier`].
    pub identifier: Option<CasIdentifier>,
    /// Optional replacement accepted root forms.
    pub accepted_root_forms: Option<BTreeSet<CasRootFormDescriptor>>,
    /// Optional replacement accepted pin forms.
    pub accepted_pin_forms: Option<BTreeSet<CasPinFormDescriptor>>,
    /// Optional replacement accepted quota modes.
    pub accepted_quota_modes: Option<BTreeSet<CasQuotaMode>>,
    /// Optional replacement accepted eviction forms.
    pub accepted_eviction_forms: Option<BTreeSet<CasEvictionFormDescriptor>>,
    /// Optional replacement accepted commit provenance kinds.
    pub accepted_commit_provenance_kinds: Option<BTreeSet<CasCommitProvenanceKind>>,
    /// Optional replacement accepted deployment id forms.
    pub accepted_deployment_id_forms: Option<BTreeSet<DeploymentIdFormDescriptor>>,
    /// Optional replacement symlink policy.
    pub accepted_symlink_policy: Option<CasSymlinkPolicyForm>,
    /// Optional replacement ciphertext isolation policy.
    pub ciphertext_isolation: Option<CasCiphertextIsolationForm>,
    /// Optional replacement hit access boundary.
    pub hit_access_boundary: Option<CasHitAccessBoundaryForm>,
    /// Optional replacement public single-use admission flag.
    pub admits_public_single_use_input: Option<bool>,
    /// Optional replacement [`CasTarballByteLimit`].
    pub max_tarball_byte_length: Option<CasTarballByteLimit>,
    /// Optional replacement required cross-slot relations.
    pub required_slot_relations: Option<BTreeSet<CasCrossSlotRelation>>,
    /// Optional replacement [`CasInnerSelectionPolicy`].
    pub inner_selection_policy: Option<CasInnerSelectionPolicy>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement [`OutputSlotCustodyMode`].
    pub output_slot_custody_mode: Option<OutputSlotCustodyMode>,
    /// Optional replacement supported operations map.
    pub supported_operations: Option<BTreeMap<CasOperationKind, CasOperationDeclaration>>,
}

/// Builds a valid [`CasMemberDeclarationConstructorParams`] for `CasIdentifier::Filesystem`.
#[must_use]
pub fn build_cas_member_declaration_constructor_params(
    overrides: CasMemberDeclarationConstructorParamsOverrides,
) -> CasMemberDeclarationConstructorParams {
    let default_decl = CasMemberDeclaration::from_cohesive(
        build_cas_cohesive_member_declaration_params(Default::default()),
    );
    CasMemberDeclarationConstructorParams {
        identifier: overrides.identifier.unwrap_or(default_decl.identifier()),
        accepted_root_forms: overrides
            .accepted_root_forms
            .unwrap_or_else(|| default_decl.accepted_root_forms().clone()),
        accepted_pin_forms: overrides
            .accepted_pin_forms
            .unwrap_or_else(|| default_decl.accepted_pin_forms().clone()),
        accepted_quota_modes: overrides
            .accepted_quota_modes
            .unwrap_or_else(|| default_decl.accepted_quota_modes().clone()),
        accepted_eviction_forms: overrides
            .accepted_eviction_forms
            .unwrap_or_else(|| default_decl.accepted_eviction_forms().clone()),
        accepted_commit_provenance_kinds: overrides
            .accepted_commit_provenance_kinds
            .unwrap_or_else(|| default_decl.accepted_commit_provenance_kinds().clone()),
        accepted_deployment_id_forms: overrides
            .accepted_deployment_id_forms
            .unwrap_or_else(|| default_decl.accepted_deployment_id_forms().clone()),
        accepted_symlink_policy: overrides
            .accepted_symlink_policy
            .unwrap_or(default_decl.accepted_symlink_policy()),
        ciphertext_isolation: overrides
            .ciphertext_isolation
            .unwrap_or(default_decl.ciphertext_isolation()),
        hit_access_boundary: overrides
            .hit_access_boundary
            .unwrap_or(default_decl.hit_access_boundary()),
        admits_public_single_use_input: overrides
            .admits_public_single_use_input
            .unwrap_or(default_decl.admits_public_single_use_input()),
        max_tarball_byte_length: overrides
            .max_tarball_byte_length
            .unwrap_or(default_decl.max_tarball_byte_length()),
        required_slot_relations: overrides
            .required_slot_relations
            .unwrap_or_else(|| default_decl.required_slot_relations().clone()),
        inner_selection_policy: overrides
            .inner_selection_policy
            .unwrap_or(default_decl.inner_selection_policy()),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(default_decl.outcome_record_version()),
        output_slot_custody_mode: overrides
            .output_slot_custody_mode
            .unwrap_or(default_decl.output_slot_custody_mode()),
        supported_operations: overrides
            .supported_operations
            .unwrap_or_else(|| default_decl.supported_operations().clone()),
    }
}

/// Builds a valid real [`CasMemberDeclaration`] via [`CasMemberDeclaration::try_new`].
#[must_use]
pub fn build_cas_member_declaration(
    overrides: CasMemberDeclarationConstructorParamsOverrides,
) -> CasMemberDeclaration {
    CasMemberDeclaration::try_new(build_cas_member_declaration_constructor_params(overrides))
        .expect("default and overridden CasMemberDeclarationConstructorParams are valid")
}
