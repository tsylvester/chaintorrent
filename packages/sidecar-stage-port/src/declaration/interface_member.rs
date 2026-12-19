//! Closed output product form descriptors, explicit slot-inheritance bindings, and static non-irreversible [`SidecarStageMemberDeclaration`] types for [`super`].

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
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
    CounterLayout, ExtentWireWidth, PieceGeometryForm, PieceGeometryWireEncoding,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use super::interface::{
    SidecarCrossSlotRelation, SidecarInheritedProperty, SidecarInputSlot, SidecarLocatorSetKind,
    SidecarPieceGroupKeySlotForm, SidecarReleaseAdmissionPolicy, SidecarRequiredInnerFamily,
    SidecarStageIdentifier, SidecarStageOperationKind, SidecarValidationTargetScope,
};

/// Explicit binding declaring which [`SidecarInputSlot`] fixes a [`SidecarInheritedProperty`] on an emitted output form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarOutputFieldInheritance {
    /// Closed output property whose value is fixed by `source_slot`.
    pub property: SidecarInheritedProperty,
    /// Named [`SidecarInputSlot`] from which `property` is inherited.
    pub source_slot: SidecarInputSlot,
}

/// Closed output form descriptor for [`SidecarStageOperationKind::WrapPieceGroupKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarWrapOutputForm {
    /// Emitted standalone wrapped piece-group-key form descriptor.
    pub wrapped_piece_group_key_form: WrappedPieceGroupKeyFormDescriptor,
    /// Emitted per-group header-sidecar entry form descriptor.
    pub sidecar_entry_form: SidecarEntryFormDescriptor,
}

/// Closed output form descriptor for [`SidecarStageOperationKind::UnwrapPieceGroupKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarUnwrapOutputForm {
    /// Emitted decrypted piece-group-key slot form descriptor.
    pub emitted_piece_group_key_slot: SidecarPieceGroupKeySlotForm,
}

/// Closed bounded form descriptor for [`super::HeaderSidecarBundle`] computable strictly from declarations and plan parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HeaderSidecarBundleForm {
    /// Deployment authority posture (`FirstFinderEscrow` vs `ExplicitPublisher`).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Per-group sidecar entry form descriptor fixing `CredentialForm` and `SidecarWrapSuiteIdentifier`.
    pub entry_form: SidecarEntryFormDescriptor,
    /// Manifest piece-geometry form descriptor fixing `CounterLayout`, wire encoding, and extent width.
    pub piece_geometry_form: PieceGeometryForm,
    /// Active deployment verified-streaming commitment scheme.
    pub deployment_commitment_scheme: CommitmentSchemeId,
    /// Canonical wire framing selector for `sidecar_root` and `sidecar_outboard`.
    pub merkle_codec_kind: MerkleCodecKind,
    /// Option C1 plaintext-root disclosure mode (`Keyed` requires a `KeyedVerificationSidecarEntry`).
    pub plaintext_disclosure_mode: PlaintextRootDisclosureMode,
}

/// Closed bounded form descriptor for [`super::ValidatedSidecarGateProduct`] computable strictly from declarations and plan parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedSidecarGateForm {
    /// Closed deployment hash-card form descriptor fixing `DeploymentAuthorityPosture`.
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// Closed `IC-09` release-compatibility-set admission policy.
    pub release_admission_policy: SidecarReleaseAdmissionPolicy,
    /// Per-group sidecar entry form descriptor fixing `CredentialForm` and `SidecarWrapSuiteIdentifier`.
    pub entry_form: SidecarEntryFormDescriptor,
    /// Manifest piece-geometry form descriptor fixing `CounterLayout`, wire encoding, and extent width.
    pub piece_geometry_form: PieceGeometryForm,
    /// Active deployment verified-streaming commitment scheme.
    pub deployment_commitment_scheme: CommitmentSchemeId,
    /// Canonical wire framing selector for `sidecar_root`.
    pub merkle_codec_kind: MerkleCodecKind,
    /// Canonical wire framing selector for authenticated `SwarmLocatorProduct` sidecar locators.
    pub swarm_codec_kind: SwarmCodecKind,
    /// Option C1 plaintext-root disclosure mode.
    pub plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    /// Single-transport or multi-homed sidecar locator set classification.
    pub locator_set_kind: SidecarLocatorSetKind,
    /// Full-bundle versus single-group verified-slice validation scope.
    pub target_scope: SidecarValidationTargetScope,
}

/// Closed sum of output form descriptors across all four [`SidecarStageOperationKind`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarStageOutputForm {
    /// Output form descriptors emitted by piece-group key wrapping.
    WrapPieceGroupKey(SidecarWrapOutputForm),
    /// Output form descriptors emitted by piece-group key unwrapping.
    UnwrapPieceGroupKey(SidecarUnwrapOutputForm),
    /// Output form descriptor emitted by per-live-parameter-set header-sidecar construction.
    BuildHeaderSidecar(HeaderSidecarBundleForm),
    /// Output form descriptor emitted by pre-decapsulation manifest, hash-card, and sidecar validation.
    ValidateManifestAndSidecar(ValidatedSidecarGateForm),
}

/// Ordered inner capability-family and suite-construction expectations declared by a concrete [`SidecarStageMemberDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarInnerCapabilityExpectations {
    /// Non-empty ordered set of inner capability families required by the concrete member.
    pub required_inner_families: BTreeSet<SidecarRequiredInnerFamily>,
    /// Non-empty ordered set of credential-KEM constructions supported by the concrete member.
    pub supported_kem_constructions: BTreeSet<SuiteKemConstructionIdentifier>,
    /// Non-empty ordered set of suite KDF constructions supported by the concrete member.
    pub supported_kdfs: BTreeSet<SuiteKdfIdentifier>,
    /// Non-empty ordered set of payload stream-cipher constructions supported by the concrete member.
    pub supported_payload_ciphers: BTreeSet<SuitePayloadCipherIdentifier>,
}

/// Constructor parameters for [`SidecarStageMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarStageMemberDeclarationConstructorParams {
    /// Closed member identifier (`SidecarStageIdentifier::SidecarStage`).
    pub identifier: SidecarStageIdentifier,
    /// Non-empty ordered set of supported [`SidecarStageOperationKind`] operations.
    pub accepted_operations: BTreeSet<SidecarStageOperationKind>,
    /// Non-empty ordered set of supported [`CredentialForm`] variants.
    pub accepted_credential_forms: BTreeSet<CredentialForm>,
    /// Non-empty ordered set of supported Option H1 [`SidecarWrapSuiteIdentifier`] variants.
    pub accepted_wrap_suites: BTreeSet<SidecarWrapSuiteIdentifier>,
    /// Non-empty ordered set of supported [`CounterLayout`] variants.
    pub accepted_counter_layouts: BTreeSet<CounterLayout>,
    /// Non-empty ordered set of supported [`CommitmentSchemeId`] variants.
    pub accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    /// Non-empty ordered set of supported [`PlaintextRootDisclosureMode`] variants.
    pub accepted_plaintext_disclosure_modes: BTreeSet<PlaintextRootDisclosureMode>,
    /// Non-empty ordered set of supported [`DeploymentAuthorityPosture`] variants.
    pub accepted_authority_postures: BTreeSet<DeploymentAuthorityPosture>,
    /// Non-empty ordered set of supported [`DeploymentHashCardFormDescriptor`] variants.
    pub accepted_hash_card_forms: BTreeSet<DeploymentHashCardFormDescriptor>,
    /// Non-empty ordered set of supported [`ReleaseCompatibilitySetFormDescriptor`] variants.
    pub accepted_release_set_forms: BTreeSet<ReleaseCompatibilitySetFormDescriptor>,
    /// Non-empty ordered set of supported [`MerkleCodecKind`] variants.
    pub accepted_merkle_codecs: BTreeSet<MerkleCodecKind>,
    /// Non-empty ordered set of supported [`PieceGeometryWireEncoding`] variants.
    pub accepted_geometry_wire_encodings: BTreeSet<PieceGeometryWireEncoding>,
    /// Non-empty ordered set of supported [`ExtentWireWidth`] variants.
    pub accepted_extent_wire_widths: BTreeSet<ExtentWireWidth>,
    /// Non-empty ordered set of supported [`SwarmLocatorKind`] variants.
    pub accepted_swarm_locator_kinds: BTreeSet<SwarmLocatorKind>,
    /// Non-empty ordered set of enforced [`SidecarCrossSlotRelation`] invariants.
    pub required_cross_slot_relations: BTreeSet<SidecarCrossSlotRelation>,
    /// Inner capability-family and suite-construction expectations.
    pub inner_capabilities: SidecarInnerCapabilityExpectations,
    /// Per-call in-memory group ceiling bounded to `1..=MAX_SIDECAR_GROUPS_PER_BUILD`.
    pub max_groups_per_build: usize,
}

/// Static non-irreversible member declaration for `sidecar-stage-port` holding private ordered `BTreeSet`s and zero `reconcile` surface.
///
/// # Examples
///
/// ```
/// // Covers: CR-06, CR-11, EC-01, BRANCH-MEMBER-DECLARATION-VALID-AND-PROJECTIONS
/// // Contract: SidecarStageMemberDeclaration::try_new constructs a static non-irreversible declaration reporting zero irreversible effect and zero crash repetition.
/// // Arrange: non-empty ordered BTreeSets across all eighteen SidecarDeclarationSetField sets and max_groups_per_build = 16.
/// // Act: construct SidecarStageMemberDeclaration via try_new and inspect effect-posture predicates.
/// // Assert: performs_irreversible_effect and repeats_external_effect_after_crash are false and can_raise_post_admission_refusal is true.
/// use std::collections::BTreeSet;
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
///     ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
///     SuitePayloadCipherIdentifier,
/// };
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
/// };
/// use protocol_products::piece_geometry::{
///     CounterLayout, ExtentWireWidth, PieceGeometryWireEncoding,
/// };
/// use protocol_products::swarm_locators::SwarmLocatorKind;
/// use sidecar_stage_port::declaration::{
///     SidecarCrossSlotRelation, SidecarInnerCapabilityExpectations, SidecarRequiredInnerFamily,
///     SidecarStageDeclarationError, SidecarStageIdentifier, SidecarStageMemberDeclaration,
///     SidecarStageMemberDeclarationConstructorParams, SidecarStageOperationKind,
/// };
///
/// // Arrange
/// let params = SidecarStageMemberDeclarationConstructorParams {
///     identifier: SidecarStageIdentifier::SidecarStage,
///     accepted_operations: BTreeSet::from(SidecarStageOperationKind::ALL),
///     accepted_credential_forms: BTreeSet::from([CredentialForm::C12MpCat5Asset]),
///     accepted_wrap_suites: BTreeSet::from([SidecarWrapSuiteIdentifier::Kmac256OptionH1]),
///     accepted_counter_layouts: BTreeSet::from([CounterLayout::SixtyFourIvSixtyFour]),
///     accepted_commitment_schemes: BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1]),
///     accepted_plaintext_disclosure_modes: BTreeSet::from([PlaintextRootDisclosureMode::Public]),
///     accepted_authority_postures: BTreeSet::from([DeploymentAuthorityPosture::FirstFinderEscrow]),
///     accepted_hash_card_forms: BTreeSet::from([DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic]),
///     accepted_release_set_forms: BTreeSet::from([ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly]),
///     accepted_merkle_codecs: BTreeSet::from([MerkleCodecKind::EvmAbi]),
///     accepted_geometry_wire_encodings: BTreeSet::from([PieceGeometryWireEncoding::EvmAbi]),
///     accepted_extent_wire_widths: BTreeSet::from([ExtentWireWidth::SixtyFour]),
///     accepted_swarm_locator_kinds: BTreeSet::from([SwarmLocatorKind::MerkleStreamNative]),
///     required_cross_slot_relations: BTreeSet::from(SidecarCrossSlotRelation::ALL),
///     inner_capabilities: SidecarInnerCapabilityExpectations {
///         required_inner_families: BTreeSet::from(SidecarRequiredInnerFamily::ALL),
///         supported_kem_constructions: BTreeSet::from([SuiteKemConstructionIdentifier::C12Mp]),
///         supported_kdfs: BTreeSet::from([SuiteKdfIdentifier::Kmac256]),
///         supported_payload_ciphers: BTreeSet::from([SuitePayloadCipherIdentifier::Aes256Ctr]),
///     },
///     max_groups_per_build: 16,
/// };
///
/// // Act
/// let decl = SidecarStageMemberDeclaration::try_new(params)?;
///
/// // Assert
/// assert_eq!(decl.identifier(), SidecarStageIdentifier::SidecarStage);
/// assert_eq!(decl.max_groups_per_build(), 16);
/// assert!(!decl.performs_irreversible_effect());
/// assert!(!decl.repeats_external_effect_after_crash());
/// assert!(decl.can_raise_post_admission_refusal());
/// assert!(!decl.can_refuse_after_own_irreversible_effect());
/// # Ok::<(), SidecarStageDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarStageMemberDeclaration {
    pub(super) identifier: SidecarStageIdentifier,
    pub(super) accepted_operations: BTreeSet<SidecarStageOperationKind>,
    pub(super) accepted_credential_forms: BTreeSet<CredentialForm>,
    pub(super) accepted_wrap_suites: BTreeSet<SidecarWrapSuiteIdentifier>,
    pub(super) accepted_counter_layouts: BTreeSet<CounterLayout>,
    pub(super) accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    pub(super) accepted_plaintext_disclosure_modes: BTreeSet<PlaintextRootDisclosureMode>,
    pub(super) accepted_authority_postures: BTreeSet<DeploymentAuthorityPosture>,
    pub(super) accepted_hash_card_forms: BTreeSet<DeploymentHashCardFormDescriptor>,
    pub(super) accepted_release_set_forms: BTreeSet<ReleaseCompatibilitySetFormDescriptor>,
    pub(super) accepted_merkle_codecs: BTreeSet<MerkleCodecKind>,
    pub(super) accepted_geometry_wire_encodings: BTreeSet<PieceGeometryWireEncoding>,
    pub(super) accepted_extent_wire_widths: BTreeSet<ExtentWireWidth>,
    pub(super) accepted_swarm_locator_kinds: BTreeSet<SwarmLocatorKind>,
    pub(super) required_cross_slot_relations: BTreeSet<SidecarCrossSlotRelation>,
    pub(super) inner_capabilities: SidecarInnerCapabilityExpectations,
    pub(super) max_groups_per_build: usize,
}
