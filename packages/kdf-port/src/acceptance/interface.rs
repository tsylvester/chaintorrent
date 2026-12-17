//! Deterministic context-capacity constants, pre-run compatibility-suite posture, four-slot acceptance records, return and function aliases, and [`KdfCompositionRefusal`] surface for [`super`].

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::{
    MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::piece_geometry::{
    CounterLayout, GROUP_INDEX_MAX_ENCODED_BYTES, GroupIndexForm,
};

use crate::declaration::{
    KdfDomainProfile, KdfIdentifier, KdfMemberDeclaration, KdfOperationMode,
    KdfOutputFormDescriptor, KdfOutputSlotInheritance, KdfOutputWidthDescriptor, KdfPlanParams,
    KdfSlotForms,
};

pub use super::interface_refusal::KdfCompositionRefusal;

const fn sum_context_ceiling(lhs: usize, rhs: usize) -> usize {
    if let Some(sum) = lhs.checked_add(rhs) {
        sum
    } else {
        usize::MAX
    }
}

/// Deterministic minimum encoded context capacity for `KdfContextKind::BoundedPublicTranscript` (`0`, admitting canonical empty public transcripts).
pub const BOUNDED_PUBLIC_TRANSCRIPT_MIN_CONTEXT_BYTES: usize = 0;

/// Deterministic minimum encoded context capacity for `KdfContextKind::PairwiseSessionTranscript` (`1`, reflecting non-empty session transcripts).
pub const PAIRWISE_SESSION_TRANSCRIPT_MIN_CONTEXT_BYTES: usize = 1;

/// Deterministic minimum encoded context capacity for `KdfContextKind::DeploymentPieceGroup` (`98`, `VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` `65` B plus `GROUP_INDEX_MAX_ENCODED_BYTES` `33` B).
pub const DEPLOYMENT_PIECE_GROUP_MIN_CONTEXT_BYTES: usize = sum_context_ceiling(
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    GROUP_INDEX_MAX_ENCODED_BYTES,
);

/// Deterministic minimum encoded context capacity for `KdfContextKind::SidecarParameterSetGroup` (`163`, two `VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES` products plus `GROUP_INDEX_MAX_ENCODED_BYTES`).
pub const SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES: usize = sum_context_ceiling(
    DEPLOYMENT_PIECE_GROUP_MIN_CONTEXT_BYTES,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
);

/// Deterministic minimum encoded context capacity for `KdfContextKind::DualKemCapsuleTranscript` (`136_292`, `SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES` plus `MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES` `136_129` B).
pub const DUAL_KEM_CAPSULE_TRANSCRIPT_MIN_CONTEXT_BYTES: usize = sum_context_ceiling(
    SIDECAR_PARAMETER_SET_GROUP_MIN_CONTEXT_BYTES,
    MAX_ALTERNATIVE_D_CAPSULE_ENCODED_BYTES,
);

/// Optional pre-run compatibility-suite and deployment-authority posture bound during DAG fold admission.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CR-11, BRANCH-ORDERED-ACCEPTANCE-RECORDS
/// // Contract: KdfSuitePosture orders deterministically in ascending closed-set field order across BTreeSet insertion.
/// // Arrange: two coherent KdfSuitePosture records differing in statement_form (PurePostQuantumLattice vs HybridDualCombiner).
/// // Act: insert both postures in reverse order into a BTreeSet.
/// // Assert: BTreeSet iteration yields PurePostQuantumLattice ahead of HybridDualCombiner.
/// use std::collections::BTreeSet;
/// use kdf_port::acceptance::KdfSuitePosture;
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture, SuiteKdfIdentifier,
/// };
/// use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
/// use protocol_products::piece_geometry::CounterLayout;
///
/// // Arrange
/// let pure_pq = KdfSuitePosture {
///     statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     suite_kdf: SuiteKdfIdentifier::Kmac256,
///     capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
///     counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
/// };
/// let hybrid = KdfSuitePosture {
///     statement_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
///     suite_kdf: SuiteKdfIdentifier::Kmac256,
///     capability_choice: AlgebraicCapabilityChoice::DualModuleLweBls12_381,
///     credential_form: CredentialForm::AlternativeDDualEntitlement,
///     authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
///     counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
/// };
///
/// // Act
/// let ordered: BTreeSet<KdfSuitePosture> = [hybrid, pure_pq].into_iter().collect();
/// let collected: Vec<KdfSuitePosture> = ordered.into_iter().collect();
///
/// // Assert
/// assert_eq!(collected, vec![pure_pq, hybrid]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfSuitePosture {
    /// Compatibility-statement form descriptor classifying pure-PQ, hybrid dual-combiner, or classical pairing launch suites.
    pub statement_form: CompatibilityStatementFormDescriptor,
    /// Suite KDF identifier declared by the compatibility statement.
    pub suite_kdf: SuiteKdfIdentifier,
    /// Algebraic-capability choice declared by the compatibility statement.
    pub capability_choice: AlgebraicCapabilityChoice,
    /// Credential form governed by the compatibility statement.
    pub credential_form: CredentialForm,
    /// Optional deployment authority posture (`None` on pre-deployment statement admission; `Some` on deployment plans).
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional stream-cipher counter layout (`None` on pre-deployment statement admission; `Some` on deployment plans).
    pub counter_layout: Option<CounterLayout>,
}

/// Fieldless collaborator slot for pure deterministic KDF acceptance (`accept_kdf`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfAcceptanceDeps;

/// Fixed member-declaration, stage plan-parameter, and optional compatibility-suite posture parameters for `accept_kdf`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfAcceptanceParams {
    /// Static capability and byte-bound declaration of the selected KDF member.
    pub declaration: KdfMemberDeclaration,
    /// Validated stage operation mode, domain profile, customization policy, output width, and target output form.
    pub plan_params: KdfPlanParams,
    /// Optional compatibility-suite and deployment-authority posture (`None` on standalone receipt checks and pairwise pairing sessions).
    pub suite_posture: Option<KdfSuitePosture>,
}

/// Per-stage input slot form descriptors evaluated by `accept_kdf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfAcceptancePayload {
    /// Input key and derivation-context slot form descriptors.
    pub slot_forms: KdfSlotForms,
}

/// Computed output form, custody class, single-use scope, slot provenance, and agreed cross-slot bindings admitted by `accept_kdf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdfAcceptedForms {
    /// Selected KDF member identifier.
    pub member: KdfIdentifier,
    /// Admitted KDF operation mode.
    pub operation_mode: KdfOperationMode,
    /// Admitted KDF protocol or custom domain profile.
    pub domain_profile: KdfDomainProfile,
    /// Admitted output byte and bit width descriptor.
    pub output_width: KdfOutputWidthDescriptor,
    /// Admitted target output product or wrapper form descriptor.
    pub output_form: KdfOutputFormDescriptor,
    /// Custody persistence classification of the emitted secret output.
    pub output_custody_class: SecretCustodyClass,
    /// Single-use scope of the emitted output when move-only single-use (`None` on multi-use outputs).
    pub output_single_use_scope: Option<SingleUseScope>,
    /// Strictly ascending static input-slot provenance slice inherited by `output_form` under `domain_profile`.
    pub inherited_slot_provenance: &'static [KdfOutputSlotInheritance],
    /// Agreed deployment identifier form projected from structured derivation contexts, when present.
    pub bound_deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Agreed parameter-set digest form projected from sidecar or dual-KEM contexts, when present.
    pub bound_parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    /// Agreed group-index form projected from piece-group, sidecar, or dual-KEM contexts, when present.
    pub bound_group_index_form: Option<GroupIndexForm>,
    /// Agreed stream-cipher counter layout projected from context, output, or suite posture, when present.
    pub bound_counter_layout: Option<CounterLayout>,
    /// Agreed credential form projected from slots, output, or suite posture, when present.
    pub bound_credential_form: Option<CredentialForm>,
    /// Agreed algebraic-capability choice projected from slots, output, or suite posture, when present.
    pub bound_capability_choice: Option<AlgebraicCapabilityChoice>,
    /// Agreed credential-KEM identity scope projected from slots, output, or suite posture, when present.
    pub bound_identity_scope: Option<IdentityScope>,
    /// Agreed sidecar key-wrapping suite projected from `SidecarParameterSetGroup` context, when present.
    pub bound_wrap_suite: Option<SidecarWrapSuiteIdentifier>,
}

/// Direct two-arm return alias for `accept_kdf` with zero per-function return wrapper.
pub type KdfAcceptanceReturn = Result<KdfAcceptedForms, KdfCompositionRefusal>;

/// Four-slot pure function pointer signature for `accept_kdf`.
pub type KdfAcceptanceFn =
    fn(&KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload) -> KdfAcceptanceReturn;

pub(super) type InternalAcceptanceCheckReturn = Result<(), KdfCompositionRefusal>;
