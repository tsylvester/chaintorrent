//! Public family-call collaborator registry, parameter types, function-pointer alias, and `test-support` contract-runner type re-exports for [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};

use crate::declaration::{CasIdentifier, CasMemberDeclaration, CasStagePlanParams};
use crate::port::{CasCallFuture, CasCallPayload, ICasPort};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    CasConsumerContractCheck, CasConsumerContractDeps, CasConsumerContractError,
    CasConsumerContractFn, CasConsumerContractParams, CasConsumerContractPayload,
    CasConsumerContractReturn, CasConsumerContractSuccessReturn, CasConsumerRegressionCase,
    CasConsumerRegressionExpectation, CasContractTicketSample, CasProducerContractCheck,
    CasProducerContractDeps, CasProducerContractError, CasProducerContractFn,
    CasProducerContractParams, CasProducerContractPayload, CasProducerContractReturn,
    CasProducerContractSuccessReturn, CasProducerRegressionCase, CasVerifiedTarballFixture,
};

#[cfg(any(test, feature = "test-support"))]
pub(super) use super::interface_contract::{
    InternalConsumerStepReturn, InternalConsumerUnitReturn, InternalProducerOutputReturn,
    InternalProducerStepReturn, InternalProducerUnitReturn,
};

#[cfg(test)]
pub(super) use super::interface_contract::{
    DecodedTestRoot, InternalTestDecodeRootReturn, InternalTestPortExecuteReturn,
};

/// Registered `cas-port` family member pairing its cohesive [`CasMemberDeclaration`] with its uniquely owned [`ICasPort`] handle (`!Clone`, `!Copy`, `Send + Sync`, zero `Arc`/`Rc`; `PR-04`, `PR-05`, `PR-06`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CALL-TYPES-DEBUG-AND-ORDER
/// // Contract: CasRegisteredMember formats secret-free Debug output with identifier and declaration without requiring Debug on dyn ICasPort, and CasCallParams orders deterministically by identifier then plan_params.
/// // Arrange: a minimal Send + Sync ICasPort stub paired with a cohesive Filesystem declaration inside CasCallDeps, plus two distinct CasCallParams values.
/// // Act: format CasRegisteredMember and CasCallDeps via Debug and collect both CasCallParams values into a BTreeSet.
/// // Assert: Debug output names Filesystem and omits port internals, and BTreeSet orders CommitArtifact ahead of ServeHit.
/// use std::collections::{BTreeMap, BTreeSet};
///
/// use cas_port::call::{CasCallDeps, CasCallParams, CasRegisteredMember};
/// use cas_port::declaration::{
///     CasCiphertextIsolationForm, CasCohesiveMemberDeclarationParams, CasCohesiveOperationTable,
///     CasCompensableRefusalProfile, CasCrashRepetitionBehavior, CasCrossSlotRelation,
///     CasEvictionFormDescriptor, CasFinalityMode, CasHitAccessBoundaryForm, CasIdentifier,
///     CasIndependentCiphertextGuarantee, CasInnerSelectionPolicy, CasLocalHitBoundaryGuarantee,
///     CasMemberDeclaration, CasOperationKind, CasPinFormDescriptor,
///     CasPrimaryExecutionScopeProfile, CasPrimaryFinalityProfile,
///     CasProvenanceAcceptanceProfile, CasPublicOutputCustodyGuarantee, CasQuotaFormDescriptor,
///     CasQuotaMode, CasRootFormDescriptor, CasStagePlanParams, CasSymlinkPolicyForm,
///     CasTarballByteLimit, CasTarballLimitPreset, CasTarballLimitPresetParams,
///     CasValidCompensationOperationParams, CasValidEvictionOperationParams,
///     CasValidFinalizerOperationParams, CasValidPrimaryIrreversibleParams,
///     CasValidReadOnlyOperationParams, CasZeroSymlinkGuarantee,
/// };
/// use cas_port::error::{
///     CasError, CasPreEffectDisposition, CasPreEffectRefusalErrorParams,
///     CasTicketEligibleRefusalDetail,
/// };
/// use cas_port::port::{CasCallFuture, CasCallPayload, CasPortParams, ICasPort};
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use protocol_products::merkle_commitment::MerkleCodecKind;
///
/// struct NoDebugPort;
///
/// impl ICasPort for NoDebugPort {
///     fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
///         let err = CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
///             disposition: CasPreEffectDisposition::ValueRefusal,
///             operation: params.plan_params.operation,
///             member: Some(CasIdentifier::Filesystem),
///             detail: CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
///             unconsumed_single_use_ticket: payload.into_unconsumed_single_use_ticket(),
///         });
///         Box::pin(async move { Err(err) })
///     }
/// }
///
/// // Arrange
/// let primary = CasValidPrimaryIrreversibleParams {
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
///         commit_artifact: primary,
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
///         pin_project: primary,
///         unpin_project: primary,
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
/// let member = CasRegisteredMember {
///     declaration,
///     port: Box::new(NoDebugPort),
/// };
/// let deps = CasCallDeps {
///     members: BTreeMap::from([(CasIdentifier::Filesystem, member)]),
/// };
/// let commit_params = CasCallParams {
///     identifier: CasIdentifier::Filesystem,
///     plan_params: CasStagePlanParams {
///         operation: CasOperationKind::CommitArtifact,
///         requested_finality: Some(CasFinalityMode::Compensable),
///         finalizer_wired: true,
///         compensation_wired: true,
///         admit_crash_repetition: false,
///         quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///         eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///         symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
///         ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
///         hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
///         declared_tarball_byte_ceiling: Some(67_108_864),
///     },
/// };
/// let serve_params = CasCallParams {
///     identifier: CasIdentifier::Filesystem,
///     plan_params: CasStagePlanParams {
///         operation: CasOperationKind::ServeHit,
///         requested_finality: None,
///         finalizer_wired: false,
///         compensation_wired: false,
///         admit_crash_repetition: false,
///         quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///         eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///         symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
///         ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
///         hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
///         declared_tarball_byte_ceiling: None,
///     },
/// };
///
/// // Act
/// let member_debug = format!("{:?}", deps.members.get(&CasIdentifier::Filesystem));
/// let deps_debug = format!("{deps:?}");
/// let ordered: Vec<CasCallParams> = BTreeSet::from([serve_params, commit_params])
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert!(member_debug.contains("CasRegisteredMember"));
/// assert!(member_debug.contains("Filesystem"));
/// assert!(deps_debug.contains("CasCallDeps"));
/// assert_eq!(ordered, vec![commit_params, serve_params]);
/// ```
pub struct CasRegisteredMember {
    /// Static cohesive member declaration published by the registered CAS adapter.
    pub declaration: CasMemberDeclaration,
    /// Uniquely owned dynamically dispatched [`ICasPort`] member handle.
    pub port: Box<dyn ICasPort>,
}

impl Debug for CasRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CasRegisteredMember")
            .field("identifier", &self.declaration.identifier())
            .field("declaration", &self.declaration)
            .finish()
    }
}

/// Family-call collaborator registry injected into [`super::call_cas`] (`!Clone`, `!Copy`, `Send + Sync`, `Debug`, zero `Arc`/`Rc`, omitting production `Default`).
#[derive(Debug)]
pub struct CasCallDeps {
    /// Ordered map of registered CAS members keyed by [`CasIdentifier`].
    pub members: BTreeMap<CasIdentifier, CasRegisteredMember>,
}

/// Copyable family-call selection and plan parameters consumed by [`super::call_cas`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasCallParams {
    /// Selected [`CasIdentifier`] resolved against [`CasCallDeps::members`].
    pub identifier: CasIdentifier,
    /// Fold-admitted stage plan parameters governing CAS acceptance and dispatch.
    pub plan_params: CasStagePlanParams,
}

/// Four-slot family-call function-pointer signature implemented by [`super::call_cas`].
pub type CasCallFn =
    for<'a> fn(&'a CasCallDeps, CasCallParams, CasCallPayload) -> CasCallFuture<'a>;
