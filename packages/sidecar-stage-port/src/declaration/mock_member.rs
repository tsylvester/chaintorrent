//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for output forms, slot inheritance, inner capability expectations, and [`SidecarStageMemberDeclaration`].

#![allow(clippy::expect_used)]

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
    HeaderSidecarBundleForm, KeyCustodyLifecycleMode, MAX_SIDECAR_GROUPS_PER_BUILD,
    SidecarCrossSlotRelation, SidecarInheritedProperty, SidecarInnerCapabilityExpectations,
    SidecarInputSlot, SidecarLocatorSetKind, SidecarOutputFieldInheritance,
    SidecarPieceGroupKeySlotForm, SidecarReleaseAdmissionPolicy, SidecarRequiredInnerFamily,
    SidecarStageIdentifier, SidecarStageMemberDeclaration,
    SidecarStageMemberDeclarationConstructorParams, SidecarStageOperationKind,
    SidecarUnwrapOutputForm, SidecarValidationTargetScope, SidecarWrapOutputForm,
    ValidatedSidecarGateForm,
};
use super::mock::{SidecarPieceGroupKeySlotFormOverrides, build_sidecar_piece_group_key_slot_form};

/// Optional field overrides for [`build_sidecar_output_field_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarOutputFieldInheritanceOverrides {
    pub property: Option<SidecarInheritedProperty>,
    pub source_slot: Option<SidecarInputSlot>,
}

/// Builds a valid [`SidecarOutputFieldInheritance`].
#[must_use]
pub fn build_sidecar_output_field_inheritance(
    overrides: SidecarOutputFieldInheritanceOverrides,
) -> SidecarOutputFieldInheritance {
    SidecarOutputFieldInheritance {
        property: overrides
            .property
            .unwrap_or(SidecarInheritedProperty::CredentialForm),
        source_slot: overrides
            .source_slot
            .unwrap_or(SidecarInputSlot::EncapsulatedKey),
    }
}

/// Optional field overrides for [`build_sidecar_wrap_output_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarWrapOutputFormOverrides {
    pub wrapped_piece_group_key_form: Option<WrappedPieceGroupKeyFormDescriptor>,
    pub sidecar_entry_form: Option<SidecarEntryFormDescriptor>,
}

/// Builds a valid [`SidecarWrapOutputForm`].
#[must_use]
pub fn build_sidecar_wrap_output_form(
    overrides: SidecarWrapOutputFormOverrides,
) -> SidecarWrapOutputForm {
    SidecarWrapOutputForm {
        wrapped_piece_group_key_form: overrides
            .wrapped_piece_group_key_form
            .unwrap_or(WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour),
        sidecar_entry_form: overrides
            .sidecar_entry_form
            .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
    }
}

/// Optional field overrides for [`build_sidecar_unwrap_output_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarUnwrapOutputFormOverrides {
    pub emitted_piece_group_key_slot: Option<SidecarPieceGroupKeySlotForm>,
}

/// Builds a valid [`SidecarUnwrapOutputForm`].
#[must_use]
pub fn build_sidecar_unwrap_output_form(
    overrides: SidecarUnwrapOutputFormOverrides,
) -> SidecarUnwrapOutputForm {
    SidecarUnwrapOutputForm {
        emitted_piece_group_key_slot: overrides.emitted_piece_group_key_slot.unwrap_or_else(|| {
            build_sidecar_piece_group_key_slot_form(SidecarPieceGroupKeySlotFormOverrides {
                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                custody_mode: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
            })
        }),
    }
}

/// Optional field overrides for [`build_header_sidecar_bundle_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HeaderSidecarBundleFormOverrides {
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    pub entry_form: Option<SidecarEntryFormDescriptor>,
    pub piece_geometry_form: Option<PieceGeometryForm>,
    pub deployment_commitment_scheme: Option<CommitmentSchemeId>,
    pub merkle_codec_kind: Option<MerkleCodecKind>,
    pub plaintext_disclosure_mode: Option<PlaintextRootDisclosureMode>,
}

/// Builds a valid [`HeaderSidecarBundleForm`] (`FirstFinderEscrow`, `C12MpCat5AssetKmac256`, `CtMerkle512_4kV1`, `Public` by default).
#[must_use]
pub fn build_header_sidecar_bundle_form(
    overrides: HeaderSidecarBundleFormOverrides,
) -> HeaderSidecarBundleForm {
    HeaderSidecarBundleForm {
        authority_posture: overrides
            .authority_posture
            .unwrap_or(DeploymentAuthorityPosture::FirstFinderEscrow),
        entry_form: overrides
            .entry_form
            .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        piece_geometry_form: overrides
            .piece_geometry_form
            .unwrap_or(PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
        deployment_commitment_scheme: overrides
            .deployment_commitment_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        merkle_codec_kind: overrides
            .merkle_codec_kind
            .unwrap_or(MerkleCodecKind::EvmAbi),
        plaintext_disclosure_mode: overrides
            .plaintext_disclosure_mode
            .unwrap_or(PlaintextRootDisclosureMode::Public),
    }
}

/// Optional field overrides for [`build_validated_sidecar_gate_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedSidecarGateFormOverrides {
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    pub release_admission_policy: Option<SidecarReleaseAdmissionPolicy>,
    pub entry_form: Option<SidecarEntryFormDescriptor>,
    pub piece_geometry_form: Option<PieceGeometryForm>,
    pub deployment_commitment_scheme: Option<CommitmentSchemeId>,
    pub merkle_codec_kind: Option<MerkleCodecKind>,
    pub swarm_codec_kind: Option<SwarmCodecKind>,
    pub plaintext_disclosure_mode: Option<PlaintextRootDisclosureMode>,
    pub locator_set_kind: Option<SidecarLocatorSetKind>,
    pub target_scope: Option<SidecarValidationTargetScope>,
}

/// Builds a valid [`ValidatedSidecarGateForm`] (`FirstFinderEscrowPublic`, `PostQuantumOnly`, `C12MpCat5AssetKmac256` by default).
#[must_use]
pub fn build_validated_sidecar_gate_form(
    overrides: ValidatedSidecarGateFormOverrides,
) -> ValidatedSidecarGateForm {
    let hash_card_form = overrides
        .hash_card_form
        .unwrap_or(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic);
    let default_disclosure = match hash_card_form {
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {
            PlaintextRootDisclosureMode::Keyed
        }
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => {
            PlaintextRootDisclosureMode::Public
        }
    };
    ValidatedSidecarGateForm {
        hash_card_form,
        release_admission_policy: overrides.release_admission_policy.unwrap_or(
            SidecarReleaseAdmissionPolicy::EnforceReleaseSet(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
        ),
        entry_form: overrides
            .entry_form
            .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        piece_geometry_form: overrides
            .piece_geometry_form
            .unwrap_or(PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
        deployment_commitment_scheme: overrides
            .deployment_commitment_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        merkle_codec_kind: overrides
            .merkle_codec_kind
            .unwrap_or(MerkleCodecKind::EvmAbi),
        swarm_codec_kind: overrides.swarm_codec_kind.unwrap_or(SwarmCodecKind::EvmAbi),
        plaintext_disclosure_mode: overrides
            .plaintext_disclosure_mode
            .unwrap_or(default_disclosure),
        locator_set_kind: overrides
            .locator_set_kind
            .unwrap_or(SidecarLocatorSetKind::MerkleStreamNativeOnly),
        target_scope: overrides
            .target_scope
            .unwrap_or(SidecarValidationTargetScope::FullSidecarBundle),
    }
}

/// Optional field overrides for [`build_sidecar_inner_capability_expectations`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarInnerCapabilityExpectationsOverrides {
    pub required_inner_families: Option<BTreeSet<SidecarRequiredInnerFamily>>,
    pub supported_kem_constructions: Option<BTreeSet<SuiteKemConstructionIdentifier>>,
    pub supported_kdfs: Option<BTreeSet<SuiteKdfIdentifier>>,
    pub supported_payload_ciphers: Option<BTreeSet<SuitePayloadCipherIdentifier>>,
}

/// Builds a valid non-empty [`SidecarInnerCapabilityExpectations`].
#[must_use]
pub fn build_sidecar_inner_capability_expectations(
    overrides: SidecarInnerCapabilityExpectationsOverrides,
) -> SidecarInnerCapabilityExpectations {
    SidecarInnerCapabilityExpectations {
        required_inner_families: overrides
            .required_inner_families
            .unwrap_or_else(|| BTreeSet::from(SidecarRequiredInnerFamily::ALL)),
        supported_kem_constructions: overrides
            .supported_kem_constructions
            .unwrap_or_else(|| BTreeSet::from(SuiteKemConstructionIdentifier::ALL)),
        supported_kdfs: overrides
            .supported_kdfs
            .unwrap_or_else(|| BTreeSet::from(SuiteKdfIdentifier::ALL)),
        supported_payload_ciphers: overrides
            .supported_payload_ciphers
            .unwrap_or_else(|| BTreeSet::from(SuitePayloadCipherIdentifier::ALL)),
    }
}

/// Optional field overrides for [`build_sidecar_stage_member_declaration_constructor_params`] and [`build_sidecar_stage_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarStageMemberDeclarationConstructorParamsOverrides {
    pub identifier: Option<SidecarStageIdentifier>,
    pub accepted_operations: Option<BTreeSet<SidecarStageOperationKind>>,
    pub accepted_credential_forms: Option<BTreeSet<CredentialForm>>,
    pub accepted_wrap_suites: Option<BTreeSet<SidecarWrapSuiteIdentifier>>,
    pub accepted_counter_layouts: Option<BTreeSet<CounterLayout>>,
    pub accepted_commitment_schemes: Option<BTreeSet<CommitmentSchemeId>>,
    pub accepted_plaintext_disclosure_modes: Option<BTreeSet<PlaintextRootDisclosureMode>>,
    pub accepted_authority_postures: Option<BTreeSet<DeploymentAuthorityPosture>>,
    pub accepted_hash_card_forms: Option<BTreeSet<DeploymentHashCardFormDescriptor>>,
    pub accepted_release_set_forms: Option<BTreeSet<ReleaseCompatibilitySetFormDescriptor>>,
    pub accepted_merkle_codecs: Option<BTreeSet<MerkleCodecKind>>,
    pub accepted_geometry_wire_encodings: Option<BTreeSet<PieceGeometryWireEncoding>>,
    pub accepted_extent_wire_widths: Option<BTreeSet<ExtentWireWidth>>,
    pub accepted_swarm_locator_kinds: Option<BTreeSet<SwarmLocatorKind>>,
    pub required_cross_slot_relations: Option<BTreeSet<SidecarCrossSlotRelation>>,
    pub inner_capabilities: Option<SidecarInnerCapabilityExpectations>,
    pub max_groups_per_build: Option<usize>,
}

/// Override alias for [`build_sidecar_stage_member_declaration`].
pub type SidecarStageMemberDeclarationOverrides =
    SidecarStageMemberDeclarationConstructorParamsOverrides;

/// Builds valid [`SidecarStageMemberDeclarationConstructorParams`] with full closed-set coverage defaults.
#[must_use]
pub fn build_sidecar_stage_member_declaration_constructor_params(
    overrides: SidecarStageMemberDeclarationConstructorParamsOverrides,
) -> SidecarStageMemberDeclarationConstructorParams {
    SidecarStageMemberDeclarationConstructorParams {
        identifier: overrides
            .identifier
            .unwrap_or(SidecarStageIdentifier::SidecarStage),
        accepted_operations: overrides
            .accepted_operations
            .unwrap_or_else(|| BTreeSet::from(SidecarStageOperationKind::ALL)),
        accepted_credential_forms: overrides
            .accepted_credential_forms
            .unwrap_or_else(|| BTreeSet::from(CredentialForm::ALL)),
        accepted_wrap_suites: overrides
            .accepted_wrap_suites
            .unwrap_or_else(|| BTreeSet::from(SidecarWrapSuiteIdentifier::ALL)),
        accepted_counter_layouts: overrides
            .accepted_counter_layouts
            .unwrap_or_else(|| BTreeSet::from(CounterLayout::ALL)),
        accepted_commitment_schemes: overrides
            .accepted_commitment_schemes
            .unwrap_or_else(|| BTreeSet::from(CommitmentSchemeId::ALL)),
        accepted_plaintext_disclosure_modes: overrides
            .accepted_plaintext_disclosure_modes
            .unwrap_or_else(|| BTreeSet::from(PlaintextRootDisclosureMode::ALL)),
        accepted_authority_postures: overrides
            .accepted_authority_postures
            .unwrap_or_else(|| BTreeSet::from(DeploymentAuthorityPosture::ALL)),
        accepted_hash_card_forms: overrides
            .accepted_hash_card_forms
            .unwrap_or_else(|| BTreeSet::from(DeploymentHashCardFormDescriptor::ALL)),
        accepted_release_set_forms: overrides
            .accepted_release_set_forms
            .unwrap_or_else(|| BTreeSet::from(ReleaseCompatibilitySetFormDescriptor::ALL)),
        accepted_merkle_codecs: overrides
            .accepted_merkle_codecs
            .unwrap_or_else(|| BTreeSet::from(MerkleCodecKind::ALL)),
        accepted_geometry_wire_encodings: overrides
            .accepted_geometry_wire_encodings
            .unwrap_or_else(|| BTreeSet::from(PieceGeometryWireEncoding::ALL)),
        accepted_extent_wire_widths: overrides
            .accepted_extent_wire_widths
            .unwrap_or_else(|| BTreeSet::from(ExtentWireWidth::ALL)),
        accepted_swarm_locator_kinds: overrides
            .accepted_swarm_locator_kinds
            .unwrap_or_else(|| BTreeSet::from(SwarmLocatorKind::ALL)),
        required_cross_slot_relations: overrides
            .required_cross_slot_relations
            .unwrap_or_else(|| BTreeSet::from(SidecarCrossSlotRelation::ALL)),
        inner_capabilities: overrides.inner_capabilities.unwrap_or_else(|| {
            build_sidecar_inner_capability_expectations(
                SidecarInnerCapabilityExpectationsOverrides::default(),
            )
        }),
        max_groups_per_build: overrides
            .max_groups_per_build
            .unwrap_or(MAX_SIDECAR_GROUPS_PER_BUILD),
    }
}

/// Builds a validated real [`SidecarStageMemberDeclaration`] via [`SidecarStageMemberDeclaration::try_new`].
#[must_use]
pub fn build_sidecar_stage_member_declaration(
    overrides: SidecarStageMemberDeclarationOverrides,
) -> SidecarStageMemberDeclaration {
    SidecarStageMemberDeclaration::try_new(
        build_sidecar_stage_member_declaration_constructor_params(overrides),
    )
    .expect("built SidecarStageMemberDeclarationConstructorParams satisfy member invariants")
}
