//! Public declaration, stage-plan, slot-form, inheritance, return-alias, and secret-free error types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKemConstructionIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsError,
    CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor, ParameterSetDigestFormDescriptor,
};

pub use super::interface_identifiers::{
    KemCapsuleGeometry, KemCapsuleGeometryAdmissionReturn, KemCollaboratorProfile,
    KemCollaboratorSet, KemCollaboratorSetAdmissionReturn, KemCrashRepetition,
    KemCrashRepetitionAdmissionReturn, KemCrossSlotRelation, KemCrossSlotRelationAdmissionReturn,
    KemDeclarationDomain, KemDeclarationDomainAdmissionReturn, KemEffectPosture,
    KemEffectPostureAdmissionReturn, KemIdentifier, KemIdentifierAdmissionReturn,
    KemInheritedProperty, KemInheritedPropertyAdmissionReturn, KemInputSlot,
    KemInputSlotAdmissionReturn, KemOperation, KemOperationAdmissionReturn, KemOutputSlot,
    KemOutputSlotAdmissionReturn, KemReissueHopBound, KemReissueHopBoundAdmissionReturn,
    KemRuntimeFailurePosture, KemRuntimeFailurePostureAdmissionReturn, KemSupportedScopes,
    KemSupportedScopesAdmissionReturn,
};

/// Closed identity-binding form modeling asset-scoped deployment bindings without an unused entitlement slot while requiring an entitlement slot on entitlement-scoped operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemIdentityBindingForm {
    /// Asset-scoped deployment binding (`IdentityScope::Asset`).
    AssetDeployment {
        /// Deployment-identifier form descriptor bound into the asset credential.
        deployment_id_form: DeploymentIdFormDescriptor,
    },
    /// Entitlement-scoped deployment and entitlement-token binding (`IdentityScope::Entitlement`).
    EntitlementToken {
        /// Deployment-identifier form descriptor bound into the entitlement credential.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Entitlement-identifier form descriptor bound into the entitlement credential.
        entitlement_id_form: EntitlementIdFormDescriptor,
    },
}

/// Candidate stage plan parameters evaluated during pre-run DAG fold acceptance and pre-decode receipt checking (`CD-08`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08, BRANCH-STAGE-PLAN-PARAMS-OPERATION-PURPOSE, BRANCH-STAGE-PLAN-PARAMS-HOLDER-GRANT-ENTITLEMENT-DETECTION
/// // Contract: KemStagePlanParams admits Reissue Grant under Asset scope with HolderAssistedGrantEmission commit mode and flags Grant under Entitlement scope.
/// // Arrange: Asset-scoped and Entitlement-scoped Reissue Grant KemStagePlanParams.
/// // Act: query admits_operation_purpose, expected_single_use_commit_mode, and is_holder_assisted_grant_under_entitlement_scope.
/// // Assert: both pairs satisfy operation-purpose pairing with HolderAssistedGrantEmission, while only Entitlement scope flags holder-assisted grant refusal.
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
/// use kem_port::declaration::{KemOperation, KemStagePlanParams};
/// use protocol_products::credential_forms::IdentityScope;
/// use protocol_products::delivery_statements::DeliveryPurpose;
///
/// // Arrange
/// let asset_grant = KemStagePlanParams {
///     operation: KemOperation::Reissue,
///     identity_scope: IdentityScope::Asset,
///     delivery_purpose: Some(DeliveryPurpose::Grant),
/// };
/// let entitlement_grant = KemStagePlanParams {
///     operation: KemOperation::Reissue,
///     identity_scope: IdentityScope::Entitlement,
///     delivery_purpose: Some(DeliveryPurpose::Grant),
/// };
///
/// // Act
/// let asset_flagged = asset_grant.is_holder_assisted_grant_under_entitlement_scope();
/// let entitlement_flagged = entitlement_grant.is_holder_assisted_grant_under_entitlement_scope();
///
/// // Assert
/// assert!(asset_grant.admits_operation_purpose());
/// assert_eq!(
///     asset_grant.expected_single_use_commit_mode(),
///     Some(SingleUseCommitMode::HolderAssistedGrantEmission)
/// );
/// assert!(entitlement_grant.admits_operation_purpose());
/// assert_eq!(
///     entitlement_grant.expected_single_use_commit_mode(),
///     Some(SingleUseCommitMode::HolderAssistedGrantEmission)
/// );
/// assert!(!asset_flagged);
/// assert!(entitlement_flagged);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemStagePlanParams {
    /// Target `kem-port` transform selected for the stage.
    pub operation: KemOperation,
    /// Candidate credential identity scope declared by the stage.
    pub identity_scope: IdentityScope,
    /// Optional delivery purpose governing `Issue` (`Mint` / `Replacement`) and `Reissue` (`Resale` / `Grant`).
    pub delivery_purpose: Option<DeliveryPurpose>,
}

/// Closed per-operation input slot form descriptor sets across all five cohesive `kem-port` transforms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemInputSlotForms {
    /// Trapdoor or master-secret setup taking zero upstream product slots.
    Setup,
    /// Primary mint or replacement issuance taking parameter set, single-use issuance secret, and identity binding.
    Issue {
        /// Public parameter-set form descriptor.
        parameter_set_form: ParameterSetFormDescriptor,
        /// Single-use issuance-secret form descriptor.
        issuance_secret_form: IssuanceSecretFormDescriptor,
        /// Asset-deployment or entitlement-token identity-binding form.
        identity_binding: KemIdentityBindingForm,
    },
    /// Secondary holder credential re-issuance taking parameter set, single-use source credential, source single-use scope, and identity binding.
    Reissue {
        /// Public parameter-set form descriptor.
        parameter_set_form: ParameterSetFormDescriptor,
        /// Single-use source credential form descriptor.
        source_credential_form: CredentialProductFormDescriptor,
        /// Single-use wrapper scope carried by the source credential.
        source_single_use_scope: SingleUseScope,
        /// Asset-deployment or entitlement-token identity-binding form.
        identity_binding: KemIdentityBindingForm,
    },
    /// Public piece-group key encapsulation taking parameter set and deployment identifier.
    Encapsulate {
        /// Public parameter-set form descriptor.
        parameter_set_form: ParameterSetFormDescriptor,
        /// Deployment-identifier form descriptor bound into the capsule and encapsulated key.
        deployment_id_form: DeploymentIdFormDescriptor,
    },
    /// Credential-authenticated capsule decapsulation taking parameter set, credential, capsule, and identity binding.
    Decapsulate {
        /// Public parameter-set form descriptor.
        parameter_set_form: ParameterSetFormDescriptor,
        /// Borrowed credential form descriptor.
        credential_form: CredentialProductFormDescriptor,
        /// Public capsule form descriptor.
        capsule_form: CapsuleFormDescriptor,
        /// Asset-deployment or entitlement-token identity-binding form.
        identity_binding: KemIdentityBindingForm,
    },
}

/// Provenance rule declaring that `output_slot` inherits `property` from `source_input_slot` during DAG fold tracking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemSlotInheritanceRule {
    /// Emitted output slot receiving the inherited property.
    pub output_slot: KemOutputSlot,
    /// Upstream input slot supplying the inherited property.
    pub source_input_slot: KemInputSlot,
    /// Closed form or decoded-digest provenance property inherited across the stage.
    pub property: KemInheritedProperty,
}

/// Closed per-operation output slot form descriptor sets resolved from `(KemOperation, CredentialForm)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemOutputSlotForms {
    /// Setup output forms emitting parameter set, single-use issuance secret, and canonical parameter-set digest.
    Setup {
        /// Emitted public parameter-set form descriptor.
        parameter_set_form: ParameterSetFormDescriptor,
        /// Emitted single-use issuance-secret form descriptor.
        issuance_secret_form: IssuanceSecretFormDescriptor,
        /// Emitted canonical `64`-byte parameter-set digest form descriptor.
        parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    },
    /// Issue output forms emitting successor single-use issuance secret, memory-only issued credential, and single-use mint witness.
    Issue {
        /// Emitted successor single-use issuance-secret form descriptor preserving mint authority without `Clone`.
        retained_issuance_secret_form: IssuanceSecretFormDescriptor,
        /// Emitted memory-only issued credential form descriptor.
        issued_credential_form: CredentialProductFormDescriptor,
        /// Emitted single-use mint-issuance witness form descriptor.
        reissue_witness_form: ReissueWitnessFormDescriptor,
    },
    /// Reissue output forms emitting memory-only reissued credential and single-use transfer witness.
    Reissue {
        /// Emitted memory-only reissued credential form descriptor.
        reissued_credential_form: CredentialProductFormDescriptor,
        /// Emitted single-use transfer-reissue witness form descriptor.
        reissue_witness_form: ReissueWitnessFormDescriptor,
    },
    /// Encapsulate output forms emitting supply-independent `O(1)` capsule and single-use encapsulated key.
    Encapsulate {
        /// Emitted public supply-independent capsule form descriptor.
        capsule_form: CapsuleFormDescriptor,
        /// Emitted single-use derived encapsulated-key form descriptor.
        encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    },
    /// Decapsulate output form emitting single-use derived encapsulated key.
    Decapsulate {
        /// Emitted single-use derived encapsulated-key form descriptor.
        encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    },
}

/// Constructor input parameters validated by [`KemMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemMemberDeclarationConstructorParams {
    /// Plan-selectable `kem-port` member identifier.
    pub identifier: KemIdentifier,
    /// Closed algebraic capability choice realized by `identifier`.
    pub capability_choice: AlgebraicCapabilityChoice,
    /// Closed compatibility-suite KEM construction realized by `identifier`.
    pub kem_construction: SuiteKemConstructionIdentifier,
    /// Closed compatibility-statement form required by `identifier`.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Closed collaborator profile required by `identifier`.
    pub collaborator_profile: KemCollaboratorProfile,
    /// Closed supported identity-scope classification for `identifier`.
    pub supported_scopes: KemSupportedScopes,
    /// Closed `O(1)` supply-independent capsule geometry (`R01`).
    pub capsule_geometry: KemCapsuleGeometry,
    /// Closed unbounded-hop holder `reissue` bound (`R09`).
    pub reissue_hop_bound: KemReissueHopBound,
    /// Closed side-effect posture (`PureInProcessZeroIrreversibleEffects`).
    pub effect_posture: KemEffectPosture,
    /// Closed stateless crash-repetition posture (`StatelessSafeRerun`).
    pub crash_repetition: KemCrashRepetition,
    /// Closed pre-output refusal and single-use move recovery posture.
    pub runtime_failure_posture: KemRuntimeFailurePosture,
    /// Closed [`CredentialForm`] set admitted by `identifier`.
    pub admitted_credential_forms: BTreeSet<CredentialForm>,
}

/// Validated static member declaration for a selectable `kem-port` concrete member.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, R01, R09, S32, BRANCH-KEM-IDENTIFIER-CANONICAL-DECLARATION@v2, BRANCH-MEMBER-DECLARATION-TRY-NEW-VALID, BRANCH-MEMBER-DECLARATION-ACCESSORS-AND-COMPUTE-OUTPUTS@v2
/// // Contract: canonical_declaration validates member invariants via KemMemberDeclaration::try_new and computes exact operation output slot forms for supported scopes.
/// // Arrange: canonical KemMemberDeclaration for KemIdentifier::C12MpCat5.
/// // Act: inspect geometry, hop-bound, and execution postures, and compute Encapsulate output forms under IdentityScope::Asset.
/// // Assert: declaration carries SupplyIndependentConstant geometry, Unbounded reissue hops, pure stateless posture, and C12MpCat5Asset Encapsulate forms.
/// use kem_port::declaration::{
///     KemCapsuleGeometry, KemCrashRepetition, KemDeclarationError, KemEffectPosture,
///     KemIdentifier, KemOperation, KemOutputSlotForms, KemReissueHopBound,
///     KemRuntimeFailurePosture,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
/// };
/// use protocol_products::credential_forms::IdentityScope;
///
/// // Arrange
/// let declaration = KemIdentifier::C12MpCat5.canonical_declaration()?;
///
/// // Act
/// let outputs = declaration.compute_output_slot_forms(
///     KemOperation::Encapsulate,
///     IdentityScope::Asset,
/// )?;
///
/// // Assert
/// assert_eq!(declaration.capsule_geometry(), KemCapsuleGeometry::SupplyIndependentConstant);
/// assert_eq!(declaration.reissue_hop_bound(), KemReissueHopBound::Unbounded);
/// assert_eq!(
///     declaration.effect_posture(),
///     KemEffectPosture::PureInProcessZeroIrreversibleEffects
/// );
/// assert_eq!(declaration.crash_repetition(), KemCrashRepetition::StatelessSafeRerun);
/// assert_eq!(
///     declaration.runtime_failure_posture(),
///     KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery
/// );
/// assert_eq!(
///     outputs,
///     KemOutputSlotForms::Encapsulate {
///         capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
///         encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
///     }
/// );
/// # Ok::<(), KemDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemMemberDeclaration {
    pub(super) identifier: KemIdentifier,
    pub(super) capability_choice: AlgebraicCapabilityChoice,
    pub(super) kem_construction: SuiteKemConstructionIdentifier,
    pub(super) compatibility_statement_form: CompatibilityStatementFormDescriptor,
    pub(super) collaborator_profile: KemCollaboratorProfile,
    pub(super) supported_scopes: KemSupportedScopes,
    pub(super) capsule_geometry: KemCapsuleGeometry,
    pub(super) reissue_hop_bound: KemReissueHopBound,
    pub(super) effect_posture: KemEffectPosture,
    pub(super) crash_repetition: KemCrashRepetition,
    pub(super) runtime_failure_posture: KemRuntimeFailurePosture,
    pub(super) admitted_credential_forms: BTreeSet<CredentialForm>,
}

/// Two-arm return type for [`KemIdentifier::resolve_credential_form`] and [`KemMemberDeclaration::resolve_credential_form`].
pub type KemCredentialFormResolveReturn = Result<CredentialForm, KemDeclarationError>;

/// Two-arm return type for [`KemMemberDeclaration::compute_output_slot_forms`].
pub type KemComputedOutputFormsReturn = Result<KemOutputSlotForms, KemDeclarationError>;

/// Two-arm return type for [`KemMemberDeclaration::try_new`] and [`KemIdentifier::canonical_declaration`].
pub type KemMemberDeclarationReturn = Result<KemMemberDeclaration, KemDeclarationError>;

pub(super) type InternalAdmissionReturn<T> = Result<T, KemDeclarationError>;

/// Secret-free uniquely owned thread-safe error surface for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KemDeclarationError {
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed declaration identifier domain that rejected `unrecognized_name`.
        domain: KemDeclarationDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain` (including `0_u8`).
    UnknownWireCode {
        /// Closed declaration identifier domain that rejected `wire_code`.
        domain: KemDeclarationDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Supplied `capability_choice` disagreed with `identifier.capability_choice()`.
    CapabilityChoiceMismatch {
        /// Selected member identifier.
        identifier: KemIdentifier,
        /// Canonical algebraic capability choice required by `identifier`.
        expected: AlgebraicCapabilityChoice,
        /// Mismatched algebraic capability choice supplied to construction.
        actual: AlgebraicCapabilityChoice,
    },
    /// Supplied `kem_construction` disagreed with `identifier.kem_construction()`.
    KemConstructionMismatch {
        /// Selected member identifier.
        identifier: KemIdentifier,
        /// Canonical compatibility-suite KEM construction required by `identifier`.
        expected: SuiteKemConstructionIdentifier,
        /// Mismatched compatibility-suite KEM construction supplied to construction.
        actual: SuiteKemConstructionIdentifier,
    },
    /// Supplied `compatibility_statement_form` disagreed with `identifier.compatibility_statement_form()`.
    CompatibilityStatementFormMismatch {
        /// Selected member identifier.
        identifier: KemIdentifier,
        /// Canonical compatibility-statement form required by `identifier`.
        expected: CompatibilityStatementFormDescriptor,
        /// Mismatched compatibility-statement form supplied to construction.
        actual: CompatibilityStatementFormDescriptor,
    },
    /// Supplied `collaborator_profile` disagreed with `identifier.collaborator_profile()`.
    CollaboratorProfileMismatch {
        /// Selected member identifier.
        identifier: KemIdentifier,
        /// Canonical collaborator profile required by `identifier`.
        expected: KemCollaboratorProfile,
        /// Mismatched collaborator profile supplied to construction.
        actual: KemCollaboratorProfile,
    },
    /// Supplied `supported_scopes` disagreed with `identifier.supported_scopes()`.
    SupportedScopesMismatch {
        /// Selected member identifier.
        identifier: KemIdentifier,
        /// Canonical supported scopes required by `identifier`.
        expected: KemSupportedScopes,
        /// Mismatched supported scopes supplied to construction.
        actual: KemSupportedScopes,
    },
    /// Supplied `capsule_geometry` disagreed with `identifier.capsule_geometry()` (`R01`).
    CapsuleGeometryMismatch {
        /// Selected member identifier.
        identifier: KemIdentifier,
        /// Canonical `O(1)` supply-independent capsule geometry required by `identifier`.
        expected: KemCapsuleGeometry,
        /// Mismatched capsule geometry supplied to construction.
        actual: KemCapsuleGeometry,
    },
    /// Supplied `reissue_hop_bound` disagreed with `identifier.reissue_hop_bound()` (`R09`).
    ReissueHopBoundMismatch {
        /// Selected member identifier.
        identifier: KemIdentifier,
        /// Canonical unbounded-hop reissue bound required by `identifier`.
        expected: KemReissueHopBound,
        /// Mismatched reissue hop bound supplied to construction.
        actual: KemReissueHopBound,
    },
    /// Supplied `effect_posture` disagreed with [`KemEffectPosture::PureInProcessZeroIrreversibleEffects`].
    EffectPostureMismatch {
        /// Selected member identifier.
        identifier: KemIdentifier,
        /// Canonical effect posture required across `kem-port`.
        expected: KemEffectPosture,
        /// Mismatched effect posture supplied to construction.
        actual: KemEffectPosture,
    },
    /// Supplied `crash_repetition` disagreed with [`KemCrashRepetition::StatelessSafeRerun`].
    CrashRepetitionMismatch {
        /// Selected member identifier.
        identifier: KemIdentifier,
        /// Canonical crash-repetition posture required across `kem-port`.
        expected: KemCrashRepetition,
        /// Mismatched crash-repetition posture supplied to construction.
        actual: KemCrashRepetition,
    },
    /// Supplied `runtime_failure_posture` disagreed with [`KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery`].
    RuntimeFailurePostureMismatch {
        /// Selected member identifier.
        identifier: KemIdentifier,
        /// Canonical runtime failure posture required across `kem-port`.
        expected: KemRuntimeFailurePosture,
        /// Mismatched runtime failure posture supplied to construction.
        actual: KemRuntimeFailurePosture,
    },
    /// Supplied `admitted_credential_forms` disagreed with `identifier.admitted_credential_forms()`.
    AdmittedCredentialFormsMismatch {
        /// Selected member identifier.
        identifier: KemIdentifier,
        /// Canonical credential-form set required by `identifier`.
        expected: BTreeSet<CredentialForm>,
        /// Mismatched credential-form set supplied to construction.
        actual: BTreeSet<CredentialForm>,
    },
    /// Requested `attempted_scope` is not supported by `identifier` (`CD-08`, `S32`).
    UnsupportedIdentityScopeForMember {
        /// Selected member identifier.
        identifier: KemIdentifier,
        /// Unsupported [`IdentityScope`] requested on `identifier`.
        attempted_scope: IdentityScope,
        /// Closed scopes actually supported by `identifier`.
        supported_scopes: KemSupportedScopes,
    },
    /// Upstream [`protocol_products::credential_forms`] form-resolution refusal surfaced intact.
    CredentialForms(CredentialFormsError),
}
