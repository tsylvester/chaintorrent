//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders, seeded `proptest` form builders, and malformed-encoding generators for [`super`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryWireEncoding,
};
use protocol_products::swarm_locators::SwarmCodecKind;

use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::interface::{
    KeyCustodyLifecycleMode, SidecarBuildPlanParams, SidecarBuildSourceMode,
    SidecarCapsuleDerivationMode, SidecarLocatorSetKind, SidecarReleaseAdmissionPolicy,
    SidecarUnwrapPlanParams, SidecarUnwrapSourceKind, SidecarValidatePlanParams,
    SidecarValidationTargetScope, SidecarWrapPlanParams,
};
pub use super::mock_inputs::{
    SidecarBuildInputFormOverrides, SidecarKeySlotFormOverrides,
    SidecarPieceGroupKeySlotFormOverrides, SidecarUnwrapInputFormOverrides,
    SidecarValidateInputFormOverrides, SidecarWrapInputFormOverrides,
    build_sidecar_build_input_form, build_sidecar_key_slot_form,
    build_sidecar_piece_group_key_slot_form, build_sidecar_unwrap_input_form,
    build_sidecar_validate_input_form, build_sidecar_wrap_input_form,
};
pub use super::mock_malformed::{
    arb_malformed_header_sidecar_bundle, arb_malformed_header_sidecar_bundle_for_form,
    arb_malformed_keyed_verification_sidecar_entry,
    arb_malformed_keyed_verification_sidecar_entry_for_form, arb_malformed_validated_sidecar_gate,
    arb_malformed_validated_sidecar_gate_for_form,
    malformed_header_sidecar_bundle_regression_fixtures,
    malformed_keyed_verification_entry_regression_fixtures,
    malformed_validated_sidecar_gate_regression_fixtures,
};
pub use super::mock_member::{
    HeaderSidecarBundleFormOverrides, SidecarInnerCapabilityExpectationsOverrides,
    SidecarOutputFieldInheritanceOverrides,
    SidecarStageMemberDeclarationConstructorParamsOverrides,
    SidecarStageMemberDeclarationOverrides, SidecarUnwrapOutputFormOverrides,
    SidecarWrapOutputFormOverrides, ValidatedSidecarGateFormOverrides,
    build_header_sidecar_bundle_form, build_sidecar_inner_capability_expectations,
    build_sidecar_output_field_inheritance, build_sidecar_stage_member_declaration,
    build_sidecar_stage_member_declaration_constructor_params, build_sidecar_unwrap_output_form,
    build_sidecar_wrap_output_form, build_validated_sidecar_gate_form,
};
pub use super::mock_products::{
    DecodeHeaderSidecarBundleParamsOverrides, DecodeKeyedVerificationSidecarEntryParamsOverrides,
    DecodeValidatedSidecarGateParamsOverrides, HeaderSidecarBundleConstructorParamsOverrides,
    HeaderSidecarBundleOverrides, HeaderSidecarBundleViewOverrides,
    KeyedVerificationSidecarEntryConstructorParamsOverrides,
    KeyedVerificationSidecarEntryOverrides, KeyedVerificationSidecarEntryViewOverrides,
    ValidatedSidecarGateConstructorParamsOverrides, ValidatedSidecarGateProductOverrides,
    ValidatedSidecarGateViewOverrides, build_decode_header_sidecar_bundle_params,
    build_decode_keyed_verification_sidecar_entry_params,
    build_decode_validated_sidecar_gate_params, build_header_sidecar_bundle,
    build_header_sidecar_bundle_constructor_params, build_header_sidecar_bundle_view,
    build_keyed_verification_sidecar_entry,
    build_keyed_verification_sidecar_entry_constructor_params,
    build_keyed_verification_sidecar_entry_view, build_validated_sidecar_gate_constructor_params,
    build_validated_sidecar_gate_product, build_validated_sidecar_gate_view,
};
pub use super::mock_proptest::{
    arb_header_sidecar_bundle, arb_header_sidecar_bundle_for_form, arb_header_sidecar_bundle_form,
    arb_keyed_verification_sidecar_entry, arb_keyed_verification_sidecar_entry_for_form,
    arb_sidecar_stage_plan_params, arb_validated_sidecar_gate, arb_validated_sidecar_gate_for_form,
    arb_validated_sidecar_gate_form,
};

pub(super) const fn default_wrap_derivation_context_form() -> DerivationContextForm {
    DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    }
}

/// Optional field overrides for [`build_sidecar_wrap_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarWrapPlanParamsOverrides {
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    pub credential_form: Option<CredentialForm>,
    pub wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    pub counter_layout: Option<CounterLayout>,
    pub deployment_commitment_scheme: Option<CommitmentSchemeId>,
    pub plaintext_disclosure_mode: Option<PlaintextRootDisclosureMode>,
    pub encapsulated_key_custody: Option<KeyCustodyLifecycleMode>,
    pub piece_group_key_custody: Option<KeyCustodyLifecycleMode>,
}

/// Builds a valid [`SidecarWrapPlanParams`] (`FirstFinderEscrow`, `C12MpCat5Asset`, `Kmac256OptionH1`, `SixtyFourIvSixtyFour`, `CtMerkle512_4kV1`, `Public` by default).
#[must_use]
pub fn build_sidecar_wrap_plan_params(
    overrides: SidecarWrapPlanParamsOverrides,
) -> SidecarWrapPlanParams {
    SidecarWrapPlanParams {
        authority_posture: overrides
            .authority_posture
            .unwrap_or(DeploymentAuthorityPosture::FirstFinderEscrow),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        wrap_suite: overrides
            .wrap_suite
            .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        deployment_commitment_scheme: overrides
            .deployment_commitment_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        plaintext_disclosure_mode: overrides
            .plaintext_disclosure_mode
            .unwrap_or(PlaintextRootDisclosureMode::Public),
        encapsulated_key_custody: overrides
            .encapsulated_key_custody
            .unwrap_or(KeyCustodyLifecycleMode::MultiUseInMemory),
        piece_group_key_custody: overrides
            .piece_group_key_custody
            .unwrap_or(KeyCustodyLifecycleMode::MultiUseInMemory),
    }
}

/// Optional field overrides for [`build_sidecar_unwrap_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarUnwrapPlanParamsOverrides {
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    pub credential_form: Option<CredentialForm>,
    pub wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    pub counter_layout: Option<CounterLayout>,
    pub deployment_commitment_scheme: Option<CommitmentSchemeId>,
    pub plaintext_disclosure_mode: Option<PlaintextRootDisclosureMode>,
    pub encapsulated_key_custody: Option<KeyCustodyLifecycleMode>,
    pub unwrap_source_kind: Option<SidecarUnwrapSourceKind>,
    pub emitted_piece_group_key_custody: Option<KeyCustodyLifecycleMode>,
}

/// Builds a valid [`SidecarUnwrapPlanParams`] with Option H1 post-quantum defaults.
#[must_use]
pub fn build_sidecar_unwrap_plan_params(
    overrides: SidecarUnwrapPlanParamsOverrides,
) -> SidecarUnwrapPlanParams {
    SidecarUnwrapPlanParams {
        authority_posture: overrides
            .authority_posture
            .unwrap_or(DeploymentAuthorityPosture::FirstFinderEscrow),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        wrap_suite: overrides
            .wrap_suite
            .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        deployment_commitment_scheme: overrides
            .deployment_commitment_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        plaintext_disclosure_mode: overrides
            .plaintext_disclosure_mode
            .unwrap_or(PlaintextRootDisclosureMode::Public),
        encapsulated_key_custody: overrides
            .encapsulated_key_custody
            .unwrap_or(KeyCustodyLifecycleMode::SingleUseMoveOnly),
        unwrap_source_kind: overrides
            .unwrap_source_kind
            .unwrap_or(SidecarUnwrapSourceKind::SidecarEntry),
        emitted_piece_group_key_custody: overrides
            .emitted_piece_group_key_custody
            .unwrap_or(KeyCustodyLifecycleMode::SingleUseMoveOnly),
    }
}

/// Optional field overrides for [`build_sidecar_build_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarBuildPlanParamsOverrides {
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    pub credential_form: Option<CredentialForm>,
    pub wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    pub counter_layout: Option<CounterLayout>,
    pub geometry_wire_encoding: Option<PieceGeometryWireEncoding>,
    pub extent_wire_width: Option<ExtentWireWidth>,
    pub deployment_commitment_scheme: Option<CommitmentSchemeId>,
    pub merkle_codec_kind: Option<MerkleCodecKind>,
    pub plaintext_disclosure_mode: Option<PlaintextRootDisclosureMode>,
    pub build_source_mode: Option<SidecarBuildSourceMode>,
    pub piece_group_key_custody: Option<KeyCustodyLifecycleMode>,
    pub capsule_derivation_mode: Option<SidecarCapsuleDerivationMode>,
}

/// Builds a valid [`SidecarBuildPlanParams`] with `FirstFinderEscrow` + `KemEncapsulation` defaults.
#[must_use]
pub fn build_sidecar_build_plan_params(
    overrides: SidecarBuildPlanParamsOverrides,
) -> SidecarBuildPlanParams {
    let authority_posture = overrides
        .authority_posture
        .unwrap_or(DeploymentAuthorityPosture::FirstFinderEscrow);
    let default_derivation = match authority_posture {
        DeploymentAuthorityPosture::FirstFinderEscrow => {
            SidecarCapsuleDerivationMode::KemEncapsulation
        }
        DeploymentAuthorityPosture::ExplicitPublisher => {
            SidecarCapsuleDerivationMode::PublisherCapsuleCoins
        }
    };
    SidecarBuildPlanParams {
        authority_posture,
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        wrap_suite: overrides
            .wrap_suite
            .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        geometry_wire_encoding: overrides
            .geometry_wire_encoding
            .unwrap_or(PieceGeometryWireEncoding::EvmAbi),
        extent_wire_width: overrides
            .extent_wire_width
            .unwrap_or(ExtentWireWidth::SixtyFour),
        deployment_commitment_scheme: overrides
            .deployment_commitment_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        merkle_codec_kind: overrides
            .merkle_codec_kind
            .unwrap_or(MerkleCodecKind::EvmAbi),
        plaintext_disclosure_mode: overrides
            .plaintext_disclosure_mode
            .unwrap_or(PlaintextRootDisclosureMode::Public),
        build_source_mode: overrides
            .build_source_mode
            .unwrap_or(SidecarBuildSourceMode::EncapsulateAndWrap),
        piece_group_key_custody: overrides
            .piece_group_key_custody
            .unwrap_or(KeyCustodyLifecycleMode::MultiUseInMemory),
        capsule_derivation_mode: overrides
            .capsule_derivation_mode
            .unwrap_or(default_derivation),
    }
}

/// Optional field overrides for [`build_sidecar_validate_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SidecarValidatePlanParamsOverrides {
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    pub release_admission_policy: Option<SidecarReleaseAdmissionPolicy>,
    pub credential_form: Option<CredentialForm>,
    pub wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    pub counter_layout: Option<CounterLayout>,
    pub geometry_wire_encoding: Option<PieceGeometryWireEncoding>,
    pub extent_wire_width: Option<ExtentWireWidth>,
    pub deployment_commitment_scheme: Option<CommitmentSchemeId>,
    pub merkle_codec_kind: Option<MerkleCodecKind>,
    pub swarm_codec_kind: Option<SwarmCodecKind>,
    pub plaintext_disclosure_mode: Option<PlaintextRootDisclosureMode>,
    pub locator_set_kind: Option<SidecarLocatorSetKind>,
    pub target_scope: Option<SidecarValidationTargetScope>,
}

/// Builds a valid [`SidecarValidatePlanParams`] with `FirstFinderEscrowPublic` + `PostQuantumOnly` release admission defaults.
#[must_use]
pub fn build_sidecar_validate_plan_params(
    overrides: SidecarValidatePlanParamsOverrides,
) -> SidecarValidatePlanParams {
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
    SidecarValidatePlanParams {
        hash_card_form,
        release_admission_policy: overrides.release_admission_policy.unwrap_or(
            SidecarReleaseAdmissionPolicy::EnforceReleaseSet(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
        ),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        wrap_suite: overrides
            .wrap_suite
            .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
        counter_layout: overrides
            .counter_layout
            .unwrap_or(CounterLayout::SixtyFourIvSixtyFour),
        geometry_wire_encoding: overrides
            .geometry_wire_encoding
            .unwrap_or(PieceGeometryWireEncoding::EvmAbi),
        extent_wire_width: overrides
            .extent_wire_width
            .unwrap_or(ExtentWireWidth::SixtyFour),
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
