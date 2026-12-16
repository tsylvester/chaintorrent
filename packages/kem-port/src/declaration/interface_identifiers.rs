//! Closed domain, member, operation, geometry, hop-bound, supported-scope, collaborator, execution-posture, cross-slot-relation, slot, and inherited-property identifiers and collaborator profiles for [`super`].

use protocol_products::compatibility_suite::{
    SuiteHashToScalarIdentifier, SuiteTargetGroupEncodingIdentifier,
};

use super::interface::KemDeclarationError;

/// Closed identifier naming every declaration identifier domain in [`super`] for typed boundary refusals (`1_u8..=14_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemDeclarationDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Plan-selectable `kem-port` member identifier set (`"kem_identifier"`, wire code `2_u8`).
    MemberIdentifier,
    /// Cohesive `kem-port` operation identifier set (`"kem_operation"`, wire code `3_u8`).
    Operation,
    /// Capsule geometry classification set (`"kem_capsule_geometry"`, wire code `4_u8`).
    CapsuleGeometry,
    /// Reissue hop-bound classification set (`"kem_reissue_hop_bound"`, wire code `5_u8`).
    ReissueHopBound,
    /// Supported identity-scope classification set (`"kem_supported_scopes"`, wire code `6_u8`).
    SupportedScopes,
    /// Collaborator-set classification set (`"kem_collaborator_set"`, wire code `7_u8`).
    CollaboratorSet,
    /// Side-effect posture classification set (`"kem_effect_posture"`, wire code `8_u8`).
    EffectPosture,
    /// Crash-repetition posture classification set (`"kem_crash_repetition"`, wire code `9_u8`).
    CrashRepetition,
    /// Runtime failure and single-use recovery posture set (`"kem_runtime_failure_posture"`, wire code `10_u8`).
    RuntimeFailurePosture,
    /// Cross-slot descriptor and digest relation set (`"kem_cross_slot_relation"`, wire code `11_u8`).
    CrossSlotRelation,
    /// Input slot identifier set (`"kem_input_slot"`, wire code `12_u8`).
    InputSlot,
    /// Output slot identifier set (`"kem_output_slot"`, wire code `13_u8`).
    OutputSlot,
    /// Slot-inherited property identifier set (`"kem_inherited_property"`, wire code `14_u8`).
    InheritedProperty,
}

/// Two-arm boundary admission return type for [`KemDeclarationDomain`].
pub type KemDeclarationDomainAdmissionReturn = Result<KemDeclarationDomain, KemDeclarationError>;

/// Closed plan-selectable `kem-port` member identifier (`1_u8..=7_u8`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, R01, R09, S32, BRANCH-CLOSED-IDENTIFIER-SPELLING, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-KEM-IDENTIFIER-STATIC-PROJECTIONS, BRANCH-KEM-IDENTIFIER-RESOLVE-CREDENTIAL-FORM-ADMITTED, BRANCH-KEM-IDENTIFIER-RESOLVE-CREDENTIAL-FORM-UNSUPPORTED-SCOPE
/// // Contract: KemIdentifier round-trips canonical snake-case spellings, projects O(1) capsule geometry and unbounded reissue hops, and confines Alternative D DualC12Bls12_381 strictly to IdentityScope::Entitlement.
/// // Arrange: KemIdentifier::DualC12Bls12_381 alongside IdentityScope::Entitlement and IdentityScope::Asset.
/// // Act: round-trip try_from_name, inspect geometry and hop-bound projections, and resolve credential forms across both scopes.
/// // Assert: spelling is "dual_c12_bls12_381", try_from_name round-trips to DualC12Bls12_381, geometry is SupplyIndependentConstant, hop bound is Unbounded, Entitlement resolves to AlternativeDDualEntitlement, and Asset fails with UnsupportedIdentityScopeForMember.
/// use kem_port::declaration::{
///     KemCapsuleGeometry, KemDeclarationError, KemIdentifier, KemReissueHopBound,
///     KemSupportedScopes,
/// };
/// use protocol_products::credential_forms::{CredentialForm, IdentityScope};
///
/// // Arrange
/// let dual = KemIdentifier::DualC12Bls12_381;
///
/// // Act
/// let round_trip = KemIdentifier::try_from_name(dual.name())?;
/// let entitlement_form = dual.resolve_credential_form(IdentityScope::Entitlement)?;
/// let asset_refusal = dual.resolve_credential_form(IdentityScope::Asset);
///
/// // Assert
/// assert_eq!(dual.name(), "dual_c12_bls12_381");
/// assert_eq!(round_trip, KemIdentifier::DualC12Bls12_381);
/// assert_eq!(dual.capsule_geometry(), KemCapsuleGeometry::SupplyIndependentConstant);
/// assert_eq!(dual.reissue_hop_bound(), KemReissueHopBound::Unbounded);
/// assert_eq!(entitlement_form, CredentialForm::AlternativeDDualEntitlement);
/// assert_eq!(
///     asset_refusal,
///     Err(KemDeclarationError::UnsupportedIdentityScopeForMember {
///         identifier: KemIdentifier::DualC12Bls12_381,
///         attempted_scope: IdentityScope::Asset,
///         supported_scopes: KemSupportedScopes::EntitlementOnly,
///     })
/// );
/// # Ok::<(), KemDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemIdentifier {
    /// Pure post-quantum `C12-MP` (`[MP12]` `Module-LWE`) Category 5 member (`"c12_mp_cat5"`, wire code `1_u8`).
    C12MpCat5,
    /// Pure post-quantum `C12-MP` (`[MP12]` `Module-LWE`) Category 3 member (`"c12_mp_cat3"`, wire code `2_u8`).
    C12MpCat3,
    /// `Alternative D` dual (`C12-MP` Category 5 + `BLS12-381` `BonehBoyen`) combiner member (`"dual_c12_bls12_381"`, wire code `3_u8`).
    DualC12Bls12_381,
    /// Classical depth-one `BonehBoyen` `BLS12-381` `arkworks` member (`"bb1_bls12_381_arkworks"`, wire code `4_u8`).
    Bb1Bls12_381Arkworks,
    /// Classical depth-one `BonehBoyen` `BLS12-381` `halo2curves` member (`"bb1_bls12_381_halo2curves"`, wire code `5_u8`).
    Bb1Bls12_381Halo2curves,
    /// Classical depth-one `BonehBoyen` `BN254` `arkworks` member (`"bb1_bn254_arkworks"`, wire code `6_u8`).
    Bb1Bn254Arkworks,
    /// Classical depth-one `BonehBoyen` `BN254` `halo2curves` member (`"bb1_bn254_halo2curves"`, wire code `7_u8`).
    Bb1Bn254Halo2curves,
}

/// Two-arm boundary admission return type for [`KemIdentifier`].
pub type KemIdentifierAdmissionReturn = Result<KemIdentifier, KemDeclarationError>;

/// Closed identifier naming all five cohesive `kem-port` transforms (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemOperation {
    /// Trapdoor or master-secret setup emitting parameter set, issuance secret, and digest (`"setup"`, wire code `1_u8`).
    Setup,
    /// Primary mint or replacement credential issuance (`"issue"`, wire code `2_u8`).
    Issue,
    /// Holder credential re-issuance for resale or asset-scoped grant (`"reissue"`, wire code `3_u8`).
    Reissue,
    /// Public supply-independent `O(1)` piece-group key encapsulation (`"encapsulate"`, wire code `4_u8`).
    Encapsulate,
    /// Credential-authenticated capsule decapsulation (`"decapsulate"`, wire code `5_u8`).
    Decapsulate,
}

/// Two-arm boundary admission return type for [`KemOperation`].
pub type KemOperationAdmissionReturn = Result<KemOperation, KemDeclarationError>;

/// Closed supply-independent `O(1)` capsule geometry classification (`R01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemCapsuleGeometry {
    /// Supply-independent `O(1)` per-piece-group capsule and header-sidecar entry geometry (`"o1_supply_independent_capsule"`, wire code `1_u8`).
    SupplyIndependentConstant,
}

/// Two-arm boundary admission return type for [`KemCapsuleGeometry`].
pub type KemCapsuleGeometryAdmissionReturn = Result<KemCapsuleGeometry, KemDeclarationError>;

/// Closed holder `reissue` hop-bound classification (`R09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemReissueHopBound {
    /// Constant-size holder `reissue` without the issuance secret across unbounded secondary hops (`"unbounded_reissue_hops"`, wire code `1_u8`).
    Unbounded,
}

/// Two-arm boundary admission return type for [`KemReissueHopBound`].
pub type KemReissueHopBoundAdmissionReturn = Result<KemReissueHopBound, KemDeclarationError>;

/// Closed identity-scope support classification across `kem-port` members (`CD-08`, `S32`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08, S32, BRANCH-SUPPORTED-SCOPES-SLICE-AND-ADMISSION, BRANCH-SUPPORTED-SCOPES-HOLDER-GRANT-ADMITTED, BRANCH-SUPPORTED-SCOPES-HOLDER-GRANT-REFUSED
/// // Contract: KemSupportedScopes admits holder-assisted zero-price grant authorship solely under IdentityScope::Asset and refuses IdentityScope::Entitlement across all profiles.
/// // Arrange: AssetOnly, EntitlementOnly, and AssetAndEntitlement alongside Asset and Entitlement scopes.
/// // Act: inspect as_slice and evaluate admits_holder_assisted_grant_for_scope on each profile and scope.
/// // Assert: both.as_slice() equals &[Asset, Entitlement], AssetOnly and AssetAndEntitlement admit Asset grants while refusing Entitlement grants, and EntitlementOnly refuses both Asset and Entitlement grants.
/// use kem_port::declaration::KemSupportedScopes;
/// use protocol_products::credential_forms::IdentityScope;
///
/// // Arrange
/// let asset_only = KemSupportedScopes::AssetOnly;
/// let entitlement_only = KemSupportedScopes::EntitlementOnly;
/// let both = KemSupportedScopes::AssetAndEntitlement;
///
/// // Act
/// let both_slice = both.as_slice();
/// let asset_grant_on_asset_only = asset_only.admits_holder_assisted_grant_for_scope(IdentityScope::Asset);
/// let entitlement_grant_on_asset_only = asset_only.admits_holder_assisted_grant_for_scope(IdentityScope::Entitlement);
/// let asset_grant_on_both = both.admits_holder_assisted_grant_for_scope(IdentityScope::Asset);
/// let entitlement_grant_on_both = both.admits_holder_assisted_grant_for_scope(IdentityScope::Entitlement);
/// let asset_grant_on_entitlement_only = entitlement_only.admits_holder_assisted_grant_for_scope(IdentityScope::Asset);
/// let entitlement_grant_on_entitlement_only = entitlement_only.admits_holder_assisted_grant_for_scope(IdentityScope::Entitlement);
///
/// // Assert
/// assert_eq!(both_slice, &[IdentityScope::Asset, IdentityScope::Entitlement]);
/// assert!(asset_grant_on_asset_only);
/// assert!(!entitlement_grant_on_asset_only);
/// assert!(asset_grant_on_both);
/// assert!(!entitlement_grant_on_both);
/// assert!(!asset_grant_on_entitlement_only);
/// assert!(!entitlement_grant_on_entitlement_only);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemSupportedScopes {
    /// Supports solely [`protocol_products::credential_forms::IdentityScope::Asset`] (`"asset_only"`, wire code `1_u8`).
    AssetOnly,
    /// Supports solely [`protocol_products::credential_forms::IdentityScope::Entitlement`] (`"entitlement_only"`, wire code `2_u8`).
    EntitlementOnly,
    /// Supports both `Asset` and `Entitlement` identity scopes (`"asset_and_entitlement"`, wire code `3_u8`).
    AssetAndEntitlement,
}

/// Two-arm boundary admission return type for [`KemSupportedScopes`].
pub type KemSupportedScopesAdmissionReturn = Result<KemSupportedScopes, KemDeclarationError>;

/// Closed algebraic collaborator-set classification (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemCollaboratorSet {
    /// Pure post-quantum lattice XOF collaborator usage (`"lattice_xof"`, wire code `1_u8`).
    LatticeXof,
    /// Classical bilinear pairing and hash-to-scalar collaborator usage (`"pairing_and_hash_to_scalar"`, wire code `2_u8`).
    PairingAndHashToScalar,
    /// Conjunctive dual lattice XOF and bilinear pairing collaborator usage (`"dual_lattice_and_pairing"`, wire code `3_u8`).
    DualLatticeAndPairing,
}

/// Two-arm boundary admission return type for [`KemCollaboratorSet`].
pub type KemCollaboratorSetAdmissionReturn = Result<KemCollaboratorSet, KemDeclarationError>;

/// Closed collaborator profile carrying pairing collaborator identifiers strictly on pairing-backed members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemCollaboratorProfile {
    /// Pure post-quantum lattice member carrying zero pairing or hash-to-scalar slots.
    LatticeXofOnly,
    /// Classical pairing member carrying its hash-to-scalar and `Fp12` target-group encoding identifiers.
    ClassicalPairing {
        /// Pairing hash-to-scalar collaborator identifier.
        hash_to_scalar: SuiteHashToScalarIdentifier,
        /// Target-group `Fp12` element encoding collaborator identifier.
        target_group_encoding: SuiteTargetGroupEncodingIdentifier,
    },
    /// `Alternative D` dual combiner member carrying its pairing leg's hash-to-scalar and `Fp12` target-group encoding identifiers.
    DualCombiner {
        /// Option H1 post-quantum capable hash-to-scalar collaborator identifier.
        hash_to_scalar: SuiteHashToScalarIdentifier,
        /// Target-group `Fp12` element encoding collaborator identifier.
        target_group_encoding: SuiteTargetGroupEncodingIdentifier,
    },
}

/// Closed side-effect posture declaring that `kem-port` members perform zero irreversible side effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemEffectPosture {
    /// Pure in-process transform performing zero irreversible side effects (`"pure_in_process_zero_irreversible_effects"`, wire code `1_u8`).
    PureInProcessZeroIrreversibleEffects,
}

/// Two-arm boundary admission return type for [`KemEffectPosture`].
pub type KemEffectPostureAdmissionReturn = Result<KemEffectPosture, KemDeclarationError>;

/// Closed crash-repetition posture across stateless `kem-port` transforms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemCrashRepetition {
    /// Stateless transform admitting safe crash-repetition reruns (`"stateless_safe_rerun"`, wire code `1_u8`).
    StatelessSafeRerun,
}

/// Two-arm boundary admission return type for [`KemCrashRepetition`].
pub type KemCrashRepetitionAdmissionReturn = Result<KemCrashRepetition, KemDeclarationError>;

/// Closed post-admission runtime failure and single-use input recovery posture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemRuntimeFailurePosture {
    /// Post-admission refusals occur strictly before output emission and return unconsumed single-use inputs by move (`"pre_output_refusal_with_single_use_move_recovery"`, wire code `1_u8`).
    PreOutputRefusalWithSingleUseMoveRecovery,
}

/// Two-arm boundary admission return type for [`KemRuntimeFailurePosture`].
pub type KemRuntimeFailurePostureAdmissionReturn =
    Result<KemRuntimeFailurePosture, KemDeclarationError>;

/// Closed cross-slot descriptor and decoded-digest relation enforced per [`KemOperation`] (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemCrossSlotRelation {
    /// Zero cross-slot relation required (`Setup`, `"none_required"`, wire code `1_u8`).
    NoneRequired,
    /// Parameter-set credential form and deployment binding alignment (`Encapsulate`, `"credential_form_and_deployment_binding"`, wire code `2_u8`).
    CredentialFormAndDeploymentBinding,
    /// Matching parameter-set digest and identity scope across slots (`Issue`, `Reissue`, `Decapsulate`, `"matching_parameter_set_digest_and_identity_scope"`, wire code `3_u8`).
    MatchingParameterSetDigestAndIdentityScope,
}

/// Two-arm boundary admission return type for [`KemCrossSlotRelation`].
pub type KemCrossSlotRelationAdmissionReturn = Result<KemCrossSlotRelation, KemDeclarationError>;

/// Closed input-slot identifier across `kem-port` operations (`1_u8..=7_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemInputSlot {
    /// Public parameter-set product slot (`"parameter_set"`, wire code `1_u8`).
    ParameterSet,
    /// Single-use custody-protected issuance-secret product slot (`"issuance_secret"`, wire code `2_u8`).
    IssuanceSecret,
    /// Single-use source credential product slot consumed by `Reissue` (`"source_credential"`, wire code `3_u8`).
    SourceCredential,
    /// Borrowed credential product slot inspected by `Decapsulate` (`"credential"`, wire code `4_u8`).
    Credential,
    /// Public capsule product slot inspected by `Decapsulate` (`"capsule"`, wire code `5_u8`).
    Capsule,
    /// Public deployment-identifier product slot bound by `Encapsulate` (`"deployment_id"`, wire code `6_u8`).
    DeploymentId,
    /// Asset-deployment or entitlement-token identity binding slot (`"identity_binding"`, wire code `7_u8`).
    IdentityBinding,
}

/// Two-arm boundary admission return type for [`KemInputSlot`].
pub type KemInputSlotAdmissionReturn = Result<KemInputSlot, KemDeclarationError>;

/// Closed output-slot identifier across `kem-port` operations (`1_u8..=9_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemOutputSlot {
    /// Public parameter-set product emitted by `Setup` (`"parameter_set"`, wire code `1_u8`).
    ParameterSet,
    /// Single-use custody-protected issuance secret emitted by `Setup` (`"issuance_secret"`, wire code `2_u8`).
    IssuanceSecret,
    /// Canonical `64`-byte parameter-set digest emitted by `Setup` (`"parameter_set_digest"`, wire code `3_u8`).
    ParameterSetDigest,
    /// Successor single-use custody-protected issuance secret retained across `Issue` (`"retained_issuance_secret"`, wire code `4_u8`).
    RetainedIssuanceSecret,
    /// Memory-only issued credential emitted by `Issue` (`"issued_credential"`, wire code `5_u8`).
    IssuedCredential,
    /// Memory-only reissued credential emitted by `Reissue` (`"reissued_credential"`, wire code `6_u8`).
    ReissuedCredential,
    /// Single-use memory-only protocol witness emitted by `Issue` or `Reissue` (`"reissue_witness"`, wire code `7_u8`).
    ReissueWitness,
    /// Public supply-independent `O(1)` capsule emitted by `Encapsulate` (`"capsule"`, wire code `8_u8`).
    Capsule,
    /// Single-use memory-only derived encapsulated key emitted by `Encapsulate` or `Decapsulate` (`"encapsulated_key"`, wire code `9_u8`).
    EncapsulatedKey,
}

/// Two-arm boundary admission return type for [`KemOutputSlot`].
pub type KemOutputSlotAdmissionReturn = Result<KemOutputSlot, KemDeclarationError>;

/// Closed provenance property inherited by an output slot from a named upstream input slot (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KemInheritedProperty {
    /// Closed [`protocol_products::credential_forms::CredentialForm`] suite alignment (`"credential_form"`, wire code `1_u8`).
    CredentialForm,
    /// Closed [`protocol_products::credential_forms::IdentityScope`] domain alignment (`"identity_scope"`, wire code `2_u8`).
    IdentityScope,
    /// Decoded `64`-byte [`protocol_products::deployment_identity::ParameterSetDigest`] provenance (`"parameter_set_digest"`, wire code `3_u8`).
    ParameterSetDigest,
    /// Decoded [`protocol_products::deployment_identity::DeploymentId`] binding provenance (`"deployment_binding"`, wire code `4_u8`).
    DeploymentBinding,
    /// Decoded [`protocol_products::deployment_identity::EntitlementId`] token binding provenance (`"entitlement_binding"`, wire code `5_u8`).
    EntitlementBinding,
}

/// Two-arm boundary admission return type for [`KemInheritedProperty`].
pub type KemInheritedPropertyAdmissionReturn = Result<KemInheritedProperty, KemDeclarationError>;
