//! Public byte-floor sizing constants, closed liveness/geometry/custody/constraint types, four-slot acceptance signature types, accepted-form bundle, and uniquely owned secret-free composition-refusal error for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
    SuitePayloadCipherIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryError, PieceGeometryWireEncoding,
};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    SidecarCrossSlotRelation, SidecarInputSlot, SidecarRequiredInnerFamily,
    SidecarStageDeclarationError, SidecarStageIdentifier, SidecarStageInputForm,
    SidecarStageMemberDeclaration, SidecarStageOperationKind, SidecarStageOutputForm,
    SidecarStagePlanParams,
};

/// Minimum canonical encoded byte width (`4_673`) of a valid `C12MpCat5AssetKmac256` or `C12MpCat3AssetKmac256` `SidecarEntryProduct` (`1`-byte version tag + `384`-byte `EvmAbiCodec` head + `4_128`-byte `c_A` tail + `160`-byte `c_U` tail).
pub const MIN_C12_MP_SIDECAR_ENTRY_ENCODED_BYTES: usize = 4_673;

/// Minimum canonical encoded byte width (`5_377`) of a valid `AlternativeDDualEntitlementKmac256` `SidecarEntryProduct` (`MIN_C12_MP_SIDECAR_ENTRY_ENCODED_BYTES` + `704` bytes for `BLS12-381` `G2`/`G1`/`G1` dynamic head offsets, lengths, and coordinates).
pub const MIN_ALTERNATIVE_D_SIDECAR_ENTRY_ENCODED_BYTES: usize = 5_377;

/// Minimum canonical encoded byte width (`4_657`) of a `C12-MP` `KeyedVerificationSidecarEntry` (`V1` framing over `DeploymentId`, `ParameterSetDigest`, `SidecarWrapSuiteIdentifier`, `32`-byte mask, and minimum `4_481`-byte `C12-MP` `CapsuleProduct`).
pub const MIN_C12_MP_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES: usize = 4_657;

/// Minimum canonical encoded byte width (`5_361`) of an `AlternativeDDualEntitlement` `KeyedVerificationSidecarEntry` matching minimum `5_185`-byte `CapsuleProduct` framing.
pub const MIN_ALTERNATIVE_D_KEYED_VERIFICATION_ENTRY_ENCODED_BYTES: usize = 5_361;

/// Closed asset parameter-set lifecycle state governing live-set header-sidecar coverage and retirement admission (`IC-05`, `CR-06`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CR-06, BRANCH-CLOSED-SET-ORDER, BRANCH-LIFECYCLE-STATE-SPELLING-AND-WIRE-CODE
/// // Contract: SidecarParameterSetLifecycleState::ALL lists variants in strictly ascending Ord and nonzero wire_code order with canonical snake-case names.
/// // Arrange: all three closed variants from SidecarParameterSetLifecycleState::ALL.
/// // Act: collect name() and wire_code() across ALL and compare adjacent elements.
/// // Assert: names match canonical spellings, wire codes equal [1, 2, 3] reserving 0, and ALL is strictly ascending.
/// use sidecar_stage_port::acceptance::SidecarParameterSetLifecycleState;
///
/// // Arrange
/// let all = SidecarParameterSetLifecycleState::ALL;
///
/// // Act
/// let names: Vec<&str> = all.iter().map(|state| state.name()).collect();
/// let codes: Vec<u8> = all.iter().map(|state| state.wire_code()).collect();
///
/// // Assert
/// assert_eq!(names, vec!["unregistered", "live", "retired_zero_live_entitlements"]);
/// assert_eq!(codes, vec![1_u8, 2_u8, 3_u8]);
/// assert!(all[0] < all[1] && all[1] < all[2]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarParameterSetLifecycleState {
    /// Parameter set not yet registered on the asset roster (`"unregistered"`, wire code `1_u8`).
    Unregistered,
    /// Active live parameter set requiring header-sidecar coverage (`"live"`, wire code `2_u8`).
    Live,
    /// Retired parameter set with zero remaining live entitlements (`"retired_zero_live_entitlements"`, wire code `3_u8`).
    RetiredZeroLiveEntitlements,
}

/// Closed parameter-set registration slot descriptor evaluated without reading runtime `ParameterSetDigest` payload bytes (`slot_ordinal < 32_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarAssetParameterSetSlot {
    /// Bounded parameter-set roster ordinal (`0..32_u8` matching `MAX_HASH_CARD_LIVE_PARAMETER_SETS`).
    pub slot_ordinal: u8,
    /// Governing credential-KEM form registered in this slot.
    pub credential_form: CredentialForm,
    /// Option H1 key-wrapping suite registered in this slot.
    pub wrap_suite: SidecarWrapSuiteIdentifier,
    /// Closed parameter-set lifecycle state.
    pub lifecycle_state: SidecarParameterSetLifecycleState,
    /// Whether any live entitlements remain bound to this parameter set.
    pub has_live_entitlements: bool,
}

/// Closed parameter-set liveness and header-sidecar coverage admission policy (`IC-05`, `CR-06`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarParameterSetLivenessPolicy {
    /// Single-set stage or pre-decode receipt validation targeting one active set without an asset roster.
    SingleTargetActiveSet,
    /// Pre-run DAG fold and deployment/claim coverage admission over an asset's bounded parameter-set roster.
    AssetRosterCoverage {
        /// Registered parameter-set slots (`1..=MAX_HASH_CARD_LIVE_PARAMETER_SETS`, distinct ordinals `< 32_u8`).
        registered_sets: BTreeSet<SidecarAssetParameterSetSlot>,
        /// Parameter-set ordinals covered by published header sidecars (must equal the exact `Live` ordinal set).
        covered_live_set_ordinals: BTreeSet<u8>,
        /// Target active `Live` parameter-set ordinal matching the stage's planned `(credential_form, wrap_suite)`.
        target_slot_ordinal: u8,
    },
}

/// Planned deployment piece-group geometry bounds evaluated under checked integer arithmetic (`IC-05`, `CR-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarPlannedGeometryBounds {
    /// Planned power-of-two CAN piece byte width (`16 KiB..=2 GiB`).
    pub piece_size_bytes: u32,
    /// Planned `16`-byte-aligned piece-group byte width (exact positive multiple of `piece_size_bytes`).
    pub piece_group_size_bytes: u32,
    /// Planned total addressable deployment byte extent (`u128` checked against `CounterLayout` and `ExtentWireWidth`).
    pub total_extent_bytes: u128,
    /// Target piece-group index (`Some` on single-group operations; `None` on full-bundle operations).
    pub target_group_index: Option<u64>,
}

/// Closed deployment geometry admission policy separating form-only receipt checks from pre-run planned geometry sizing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarGeometryPlanPolicy {
    /// Checks slot form descriptors alone when concrete geometry dimensions are fixed at receipt decode.
    DescriptorFormAlignmentOnly,
    /// Checks planned piece, group, counter-extent, group-ceiling, canonical sidecar object, and Bao outboard ceilings.
    PlannedDeploymentGeometry(SidecarPlannedGeometryBounds),
}

/// Closed unmet member-declaration constraint identifier typing member rejections without carrying closed-set names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarUnmetDeclarationConstraint {
    /// Member declaration omits the required [`SidecarStageOperationKind`].
    Operation(SidecarStageOperationKind),
    /// Member declaration omits a required target or live-roster [`CredentialForm`].
    CredentialForm(CredentialForm),
    /// Member declaration omits a required target or live-roster [`SidecarWrapSuiteIdentifier`].
    WrapSuite(SidecarWrapSuiteIdentifier),
    /// Member declaration omits the required [`CounterLayout`].
    CounterLayout(CounterLayout),
    /// Member declaration omits the deployment or Option C1 universal [`CommitmentSchemeId`].
    CommitmentScheme(CommitmentSchemeId),
    /// Member declaration omits the required [`PlaintextRootDisclosureMode`].
    PlaintextDisclosure(PlaintextRootDisclosureMode),
    /// Member declaration omits the required [`DeploymentAuthorityPosture`].
    AuthorityPosture(DeploymentAuthorityPosture),
    /// Member declaration omits the required [`DeploymentHashCardFormDescriptor`].
    HashCardForm(DeploymentHashCardFormDescriptor),
    /// Member declaration omits the required [`ReleaseCompatibilitySetFormDescriptor`].
    ReleaseSetForm(ReleaseCompatibilitySetFormDescriptor),
    /// Member declaration omits the required [`MerkleCodecKind`].
    MerkleCodec(MerkleCodecKind),
    /// Member declaration omits a required [`PieceGeometryWireEncoding`].
    GeometryWireEncoding(PieceGeometryWireEncoding),
    /// Member declaration omits the required [`ExtentWireWidth`].
    ExtentWireWidth(ExtentWireWidth),
    /// Member declaration omits a required [`SwarmLocatorKind`] admitted by `SidecarLocatorSetKind`.
    SwarmLocatorKind(SwarmLocatorKind),
    /// Member declaration omits a required [`SidecarCrossSlotRelation`].
    CrossSlotRelation(SidecarCrossSlotRelation),
}

/// Closed unmet inner capability expectation identifier typing `SidecarInnerCapabilityExpectations` rejections.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarUnmetInnerCapability {
    /// Member declaration omits a required [`SidecarRequiredInnerFamily`].
    RequiredFamily(SidecarRequiredInnerFamily),
    /// Member declaration omits a required [`SuiteKemConstructionIdentifier`].
    KemConstruction(SuiteKemConstructionIdentifier),
    /// Member declaration omits a required [`SuiteKdfIdentifier`].
    WrappingKdf(SuiteKdfIdentifier),
    /// Member declaration omits the required [`SuitePayloadCipherIdentifier`].
    PayloadCipher(SuitePayloadCipherIdentifier),
}

/// Deterministic binding pairing a named [`SidecarInputSlot`] with its memory-only [`SecretFormDescriptor`] (`SecretCustodyClass::MemoryOnly`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarMemoryOnlySecretSlotBinding {
    /// Named input slot carrying memory-only secret material.
    pub slot: SidecarInputSlot,
    /// Memory-only [`SecretFormDescriptor`] projected from plan parameters and slot form descriptors.
    pub secret_form: SecretFormDescriptor,
}

/// Deterministic binding pairing a named [`SidecarInputSlot`] with its move-only [`SingleUseFormDescriptor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarSingleUseInputBinding {
    /// Named input slot carrying move-only single-use material.
    pub slot: SidecarInputSlot,
    /// Move-only [`SingleUseFormDescriptor`] projected from plan parameters and slot form descriptors.
    pub single_use_form: SingleUseFormDescriptor,
}

/// Fieldless collaborator slot for [`super::accept_sidecar_stage_forms`], preserving the four-slot acceptance signature with zero unused collaborator handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarStageAcceptanceDeps;

/// Pre-run control and stage plan parameters evaluated by [`super::accept_sidecar_stage_forms`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarStageAcceptanceParams {
    /// Stage plan parameters across one of the four `sidecar-stage-port` operations.
    pub stage_plan_params: SidecarStagePlanParams,
    /// Parameter-set liveness and sidecar coverage policy.
    pub liveness_policy: SidecarParameterSetLivenessPolicy,
    /// Deployment geometry alignment and byte-ceiling policy.
    pub geometry_policy: SidecarGeometryPlanPolicy,
}

/// Borrowed member declaration and input slot form descriptors evaluated by [`super::accept_sidecar_stage_forms`] without reading runtime payload values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SidecarStageAcceptancePayload<'a> {
    /// Borrowed static member declaration under admission.
    pub declaration: &'a SidecarStageMemberDeclaration,
    /// Declared or received input slot form descriptors across the selected operation.
    pub input_form: SidecarStageInputForm,
}

/// Deterministically computed output forms, Option C1 commitment schemes, suite primitives, custody projections, and geometry/liveness counts emitted by [`super::accept_sidecar_stage_forms`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CR-06, BRANCH-ACCEPTED-FORMS-INHERITED-SLOT-BINDINGS, BRANCH-ACCEPT-SIDECAR-FORMS-ADMITTED
/// // Contract: SidecarStageAcceptedForms::inherited_slot_bindings delegates to output_form.inherited_slot_bindings() without reading runtime payloads.
/// // Arrange: default WrapPieceGroupKey acceptance deps, params, declaration, and payload.
/// // Act: invoke accept_sidecar_stage_forms and query inherited_slot_bindings().
/// // Assert: returned slice matches output_form.inherited_slot_bindings() and is non-empty.
/// use std::collections::BTreeSet;
/// use protocol_products::capsule_and_key_forms::{
///     CapsuleFormDescriptor, SidecarWrapSuiteIdentifier,
/// };
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
///     ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
///     SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
/// };
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
/// };
/// use protocol_products::piece_geometry::{
///     CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryWireEncoding,
/// };
/// use protocol_products::swarm_locators::SwarmLocatorKind;
/// use sidecar_stage_port::acceptance::{
///     SidecarGeometryPlanPolicy, SidecarParameterSetLivenessPolicy, SidecarStageAcceptanceDeps,
///     SidecarStageAcceptanceParams, SidecarStageAcceptancePayload, accept_sidecar_stage_forms,
/// };
/// use sidecar_stage_port::declaration::{
///     KeyCustodyLifecycleMode, SidecarCrossSlotRelation, SidecarInnerCapabilityExpectations,
///     SidecarKeySlotForm, SidecarPieceGroupKeySlotForm, SidecarRequiredInnerFamily,
///     SidecarStageIdentifier, SidecarStageInputForm, SidecarStageMemberDeclaration,
///     SidecarStageMemberDeclarationConstructorParams, SidecarStageOperationKind,
///     SidecarStagePlanParams, SidecarWrapInputForm, SidecarWrapPlanParams,
/// };
/// use sidecar_stage_port::derivation_context::{DerivationContextForm, DerivationRole};
///
/// // Arrange
/// let declaration = SidecarStageMemberDeclaration::try_new(
///     SidecarStageMemberDeclarationConstructorParams {
///         identifier: SidecarStageIdentifier::SidecarStage,
///         accepted_operations: BTreeSet::from(SidecarStageOperationKind::ALL),
///         accepted_credential_forms: BTreeSet::from([CredentialForm::C12MpCat5Asset]),
///         accepted_wrap_suites: BTreeSet::from([SidecarWrapSuiteIdentifier::Kmac256OptionH1]),
///         accepted_counter_layouts: BTreeSet::from([CounterLayout::SixtyFourIvSixtyFour]),
///         accepted_commitment_schemes: BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1]),
///         accepted_plaintext_disclosure_modes: BTreeSet::from([PlaintextRootDisclosureMode::Public]),
///         accepted_authority_postures: BTreeSet::from([DeploymentAuthorityPosture::FirstFinderEscrow]),
///         accepted_hash_card_forms: BTreeSet::from([DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic]),
///         accepted_release_set_forms: BTreeSet::from([ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly]),
///         accepted_merkle_codecs: BTreeSet::from([MerkleCodecKind::EvmAbi]),
///         accepted_geometry_wire_encodings: BTreeSet::from([PieceGeometryWireEncoding::EvmAbi]),
///         accepted_extent_wire_widths: BTreeSet::from([ExtentWireWidth::SixtyFour]),
///         accepted_swarm_locator_kinds: BTreeSet::from([SwarmLocatorKind::MerkleStreamNative]),
///         required_cross_slot_relations: BTreeSet::from(SidecarCrossSlotRelation::ALL),
///         inner_capabilities: SidecarInnerCapabilityExpectations {
///             required_inner_families: BTreeSet::from(SidecarRequiredInnerFamily::ALL),
///             supported_kem_constructions: BTreeSet::from([SuiteKemConstructionIdentifier::C12Mp]),
///             supported_kdfs: BTreeSet::from([SuiteKdfIdentifier::Kmac256]),
///             supported_payload_ciphers: BTreeSet::from([SuitePayloadCipherIdentifier::Aes256Ctr]),
///         },
///         max_groups_per_build: 16,
///     },
/// )?;
/// let params = SidecarStageAcceptanceParams {
///     stage_plan_params: SidecarStagePlanParams::WrapPieceGroupKey(SidecarWrapPlanParams {
///         authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///         credential_form: CredentialForm::C12MpCat5Asset,
///         wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///         encapsulated_key_custody: KeyCustodyLifecycleMode::MultiUseInMemory,
///         piece_group_key_custody: KeyCustodyLifecycleMode::MultiUseInMemory,
///     }),
///     liveness_policy: SidecarParameterSetLivenessPolicy::SingleTargetActiveSet,
///     geometry_policy: SidecarGeometryPlanPolicy::DescriptorFormAlignmentOnly,
/// };
/// let payload = SidecarStageAcceptancePayload {
///     declaration: &declaration,
///     input_form: SidecarStageInputForm::WrapPieceGroupKey(SidecarWrapInputForm {
///         wrap_context_form: DerivationContextForm::ParameterSetGroup {
///             role: DerivationRole::SidecarKeyWrap,
///             authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///             credential_form: CredentialForm::C12MpCat5Asset,
///             wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///             plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///         },
///         encapsulated_key_slot: SidecarKeySlotForm {
///             credential_form: CredentialForm::C12MpCat5Asset,
///             custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
///         },
///         piece_group_key_slot: SidecarPieceGroupKeySlotForm {
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
///         },
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///         group_index_form: GroupIndexForm::EvmAbi,
///         capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
///     }),
/// };
///
/// // Act
/// let accepted = accept_sidecar_stage_forms(&SidecarStageAcceptanceDeps, params, payload)?;
/// let bindings = accepted.inherited_slot_bindings();
///
/// // Assert
/// assert_eq!(bindings, accepted.output_form.inherited_slot_bindings());
/// assert!(!bindings.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarStageAcceptedForms {
    /// Admitted closed member identifier from `payload.declaration.identifier()`.
    pub admitted_member: SidecarStageIdentifier,
    /// Admitted `sidecar-stage-port` operation kind.
    pub operation_kind: SidecarStageOperationKind,
    /// Resolved output form descriptor bundle.
    pub output_form: SidecarStageOutputForm,
    /// Active deployment verified-streaming commitment scheme.
    pub deployment_commitment_scheme: CommitmentSchemeId,
    /// Option C1 decoupled plaintext commitment scheme (`Some(CtMerkle512_4kV1)` under `Public`, `Some(deployment_commitment_scheme)` under `Keyed`, `None` under `Absent`).
    pub plaintext_commitment_scheme: Option<CommitmentSchemeId>,
    /// Resolved credential-KEM construction identifier for the target `CredentialForm`.
    pub resolved_suite_kem: SuiteKemConstructionIdentifier,
    /// Resolved wrapping-key KDF identifier for the target `SidecarWrapSuiteIdentifier`.
    pub resolved_suite_kdf: SuiteKdfIdentifier,
    /// Resolved payload stream-cipher identifier (`SuitePayloadCipherIdentifier::Aes256Ctr`).
    pub resolved_payload_cipher: SuitePayloadCipherIdentifier,
    /// Ordered set of input slots carrying `SecretCustodyClass::MemoryOnly` secret material (empty on `ValidateManifestAndSidecar`).
    pub memory_only_secret_inputs: BTreeSet<SidecarMemoryOnlySecretSlotBinding>,
    /// Optional emitted `SecretCustodyClass::MemoryOnly` secret form descriptor (`Some` on `UnwrapPieceGroupKey`; `None` otherwise).
    pub emitted_memory_only_secret_form: Option<SecretFormDescriptor>,
    /// Ordered set of input slots carrying move-only `SingleUseWrapper` material (empty on `ValidateManifestAndSidecar`).
    pub single_use_input_bindings: BTreeSet<SidecarSingleUseInputBinding>,
    /// Optional emitted move-only `SingleUseFormDescriptor` (`Some` on `UnwrapPieceGroupKey` under `SingleUseMoveOnly`; `None` otherwise).
    pub emitted_single_use_output_form: Option<SingleUseFormDescriptor>,
    /// Computed `PieceGeometry::group_count()` under `PlannedDeploymentGeometry`, or `None` under `DescriptorFormAlignmentOnly`.
    pub computed_group_count: Option<u64>,
    /// Count of validated `Live` parameter sets under `AssetRosterCoverage`, or `None` under `SingleTargetActiveSet`.
    pub admitted_live_set_count: Option<usize>,
}

/// Uniquely owned secret-free thread-safe composition-refusal error surface for [`super`] (`Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CR-06, BRANCH-REFUSAL-DISPLAY-AND-ERROR-SOURCE
/// // Contract: SidecarStageCompositionRefusal formats secret-free diagnostics using canonical identifier spellings and surfaces Declaration/PieceGeometry sources intact while returning None on direct refusal variants.
/// // Arrange: one direct UnacceptedMemberConstraint refusal and one wrapping Declaration refusal.
/// // Act: format both errors via Display and inspect std::error::Error::source.
/// // Assert: Display includes canonical identifier names, direct variant source is None, and Declaration variant source downcasts to SidecarStageDeclarationError.
/// use std::error::Error;
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::credential_forms::CredentialForm;
/// use sidecar_stage_port::acceptance::{
///     SidecarStageCompositionRefusal, SidecarUnmetDeclarationConstraint,
/// };
/// use sidecar_stage_port::declaration::{
///     SidecarStageDeclarationError, SidecarStageIdentifier,
/// };
///
/// // Arrange
/// let direct = SidecarStageCompositionRefusal::UnacceptedMemberConstraint {
///     member: SidecarStageIdentifier::SidecarStage,
///     unmet: SidecarUnmetDeclarationConstraint::WrapSuite(
///         SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///     ),
/// };
/// let inner = SidecarStageDeclarationError::DisallowedOptionH1WrapSuite {
///     credential_form: CredentialForm::C12MpCat5Asset,
///     wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
/// };
/// let wrapped = SidecarStageCompositionRefusal::Declaration(inner.clone());
///
/// // Act
/// let direct_text = direct.to_string();
/// let direct_source = direct.source();
/// let wrapped_source = wrapped
///     .source()
///     .and_then(|err| err.downcast_ref::<SidecarStageDeclarationError>());
///
/// // Assert
/// assert!(direct_text.contains("sidecar_stage"));
/// assert!(direct_text.contains("kmac256_option_h1"));
/// assert!(direct_source.is_none());
/// assert_eq!(wrapped_source, Some(&inner));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidecarStageCompositionRefusal {
    /// Underlying [`crate::declaration`] structural plan, input-form, or output-form validation failure surfaced intact.
    Declaration(SidecarStageDeclarationError),
    /// Underlying [`protocol_products::piece_geometry`] planned geometry or group-index failure surfaced intact.
    PieceGeometry(PieceGeometryError),
    /// Member declaration omits a required closed-set constraint.
    UnacceptedMemberConstraint {
        /// Rejected member identifier.
        member: SidecarStageIdentifier,
        /// First unmet closed member-declaration constraint.
        unmet: SidecarUnmetDeclarationConstraint,
    },
    /// Member declaration omits a required inner capability family or suite construction.
    UnsupportedInnerCapability {
        /// Rejected member identifier.
        member: SidecarStageIdentifier,
        /// First unmet inner capability expectation.
        unmet: SidecarUnmetInnerCapability,
    },
    /// Asset parameter-set roster cardinality lies outside `1..=MAX_HASH_CARD_LIVE_PARAMETER_SETS`.
    ParameterSetRosterCountOutOfBounds {
        /// Observed roster entry count.
        actual_sets: usize,
        /// Maximum permitted live parameter-set count (`MAX_HASH_CARD_LIVE_PARAMETER_SETS`).
        max_sets: usize,
    },
    /// Asset parameter-set roster contains zero `Live` entries.
    ZeroLiveParameterSetsInRoster,
    /// Parameter-set ordinal in `registered_sets`, `covered_live_set_ordinals`, or `target_slot_ordinal` is `>= max_sets`.
    ParameterSetSlotOrdinalOutOfRange {
        /// Out-of-range parameter-set ordinal.
        slot_ordinal: u8,
        /// Exclusive upper bound (`MAX_HASH_CARD_LIVE_PARAMETER_SETS`).
        max_sets: usize,
    },
    /// Two entries in `registered_sets` share the same `slot_ordinal`.
    DuplicateParameterSetSlotOrdinal {
        /// Duplicated parameter-set ordinal.
        slot_ordinal: u8,
    },
    /// Roster entry carries `SidecarParameterSetLifecycleState::Unregistered`.
    UnregisteredParameterSetInRoster {
        /// Unregistered parameter-set ordinal.
        slot_ordinal: u8,
    },
    /// Retired roster entry still reports `has_live_entitlements == true`.
    RetiredParameterSetRetainsLiveEntitlements {
        /// Retired parameter-set ordinal retaining live entitlements.
        slot_ordinal: u8,
    },
    /// Roster slot pairs an incompatible `(credential_form, wrap_suite)` violating Option H1.
    DisallowedLiveSlotOptionH1Suite {
        /// Offending parameter-set ordinal.
        slot_ordinal: u8,
        /// Governing credential form of the slot.
        credential_form: CredentialForm,
        /// Disallowed wrapping suite of the slot.
        wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// Live lattice-bearing roster slot is paired with classical `CommitmentSchemeId::Blake3Bao1k`.
    LiveSlotIncompatibleWithDeploymentCommitment {
        /// Offending live parameter-set ordinal.
        slot_ordinal: u8,
        /// Lattice-bearing credential form of the live slot.
        credential_form: CredentialForm,
        /// Disallowed deployment commitment scheme.
        deployment_commitment_scheme: CommitmentSchemeId,
    },
    /// Live parameter-set ordinal in `registered_sets` is missing from `covered_live_set_ordinals`.
    MissingLiveParameterSetSidecarCoverage {
        /// Uncovered live parameter-set ordinal.
        uncovered_live_slot_ordinal: u8,
    },
    /// Ordinal in `covered_live_set_ordinals` refers to an unknown or retired parameter set.
    NonLiveOrUnknownCoveredParameterSetSlot {
        /// Extra, unknown, or retired covered ordinal.
        slot_ordinal: u8,
    },
    /// `target_slot_ordinal` fails to select a `Live` entry matching the stage's planned `(credential_form, wrap_suite)`.
    TargetParameterSetNotLiveOrMismatched {
        /// Requested target parameter-set ordinal.
        target_slot_ordinal: u8,
    },
    /// `ExtentWireWidth::SixtyFour` is selected while planned `total_extent_bytes` exceeds `u64::MAX`.
    PlannedExtentExceedsUint64WireWidth {
        /// Overflowing planned total byte extent.
        total_extent_bytes: u128,
    },
    /// Presence of `target_group_index` disagrees with single-group versus full-bundle operation targeting.
    TargetGroupIndexPresenceMismatch {
        /// Target operation kind whose group-index presence rule failed.
        operation: SidecarStageOperationKind,
        /// Whether `bounds.target_group_index` was `Some`.
        has_target_group_index: bool,
    },
    /// Planned `PieceGeometry::group_count()` fails `usize::try_from` or exceeds `declaration.max_groups_per_build()`.
    PlannedGroupCountExceedsMemberCeiling {
        /// Planned `PieceGeometry::group_count()`.
        planned_groups: u64,
        /// Declared `max_groups_per_build` ceiling.
        member_max_groups: usize,
    },
    /// Checked minimum canonical sidecar swarm-object byte floor overflows or exceeds `MAX_SIDECAR_SWARM_OBJECT_BYTES`.
    PlannedSidecarObjectExceedsByteCeiling {
        /// Planned `PieceGeometry::group_count()`.
        planned_groups: u64,
        /// Checked minimum canonical byte floor, or `None` on arithmetic overflow.
        min_canonical_bytes: Option<usize>,
        /// Maximum permitted canonical sidecar swarm-object byte ceiling.
        max_object_bytes: usize,
    },
    /// Checked minimum Bao pre-order sidecar outboard byte floor overflows or exceeds `MAX_OUTBOARD_PAYLOAD_BYTES`.
    PlannedSidecarOutboardExceedsByteCeiling {
        /// Planned `PieceGeometry::group_count()`.
        planned_groups: u64,
        /// Checked minimum outboard byte length, or `None` on overflow or `expected_outboard_byte_length` ceiling overflow.
        min_outboard_bytes: Option<usize>,
        /// Maximum permitted Bao outboard payload byte ceiling.
        max_outboard_bytes: usize,
    },
}

/// Direct two-arm return alias for [`super::accept_sidecar_stage_forms`] with zero per-function return wrapper.
pub type SidecarStageAcceptanceReturn =
    Result<SidecarStageAcceptedForms, SidecarStageCompositionRefusal>;

/// Function pointer alias matching [`super::accept_sidecar_stage_forms`] and the `test-support` mock `mock_accept_sidecar_stage_forms`.
pub type AcceptSidecarStageFormsFn = fn(
    &SidecarStageAcceptanceDeps,
    SidecarStageAcceptanceParams,
    SidecarStageAcceptancePayload<'_>,
) -> SidecarStageAcceptanceReturn;

pub(super) type InternalAcceptanceUnitReturn = Result<(), SidecarStageCompositionRefusal>;
