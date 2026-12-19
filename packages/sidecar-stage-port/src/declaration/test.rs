//! Unit tests for closed-set canonical `Ord` / `ALL` / `wire_code` / `wire_tag` ordering, identifier metadata projections, and boundary admissions.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleVerifiedSliceForm};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::derivation_context::DerivationRole;

use super::{
    HeaderSidecarBundleFormOverrides, KeyCustodyLifecycleMode, SidecarBuildInputFormOverrides,
    SidecarBuildPlanParamsOverrides, SidecarBuildSourceMode, SidecarBuildSourceSlotForm,
    SidecarCapsuleDerivationMode, SidecarCrossSlotRelation, SidecarDeclarationSetField,
    SidecarInheritedProperty, SidecarInputSlot, SidecarKeySlotFormOverrides, SidecarLocatorSetKind,
    SidecarObjectEncodingVersion, SidecarPieceGroupKeySlotFormOverrides,
    SidecarReleaseAdmissionPolicy, SidecarRequiredInnerFamily, SidecarStageDeclarationError,
    SidecarStageIdentifier, SidecarStageInputForm, SidecarStageOperationKind,
    SidecarStageOutputForm, SidecarStagePlanParams, SidecarUnwrapInputFormOverrides,
    SidecarUnwrapOutputFormOverrides, SidecarUnwrapPlanParamsOverrides, SidecarUnwrapSourceKind,
    SidecarUnwrapSourceSlotForm, SidecarValidateInputFormOverrides,
    SidecarValidatePlanParamsOverrides, SidecarValidationPhase, SidecarValidationTargetScope,
    SidecarVerificationCarrierForm, SidecarWrapInputFormOverrides, SidecarWrapOutputFormOverrides,
    SidecarWrapPlanParamsOverrides, ValidatedSidecarGateFormOverrides,
    build_header_sidecar_bundle_form, build_sidecar_build_input_form,
    build_sidecar_build_plan_params, build_sidecar_key_slot_form,
    build_sidecar_piece_group_key_slot_form, build_sidecar_unwrap_input_form,
    build_sidecar_unwrap_output_form, build_sidecar_unwrap_plan_params,
    build_sidecar_validate_input_form, build_sidecar_validate_plan_params,
    build_sidecar_wrap_input_form, build_sidecar_wrap_output_form, build_sidecar_wrap_plan_params,
    build_validated_sidecar_gate_form,
};

fn assert_strictly_ascending_wire_set<T: Ord + Copy + std::fmt::Debug>(
    all: &[T],
    wire_fn: fn(T) -> u8,
) {
    assert!(!all.is_empty());
    assert!(wire_fn(all[0]) >= 1_u8);
    let ordered: Vec<T> = BTreeSet::from_iter(all.iter().copied())
        .into_iter()
        .collect();
    assert_eq!(ordered, all);
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_fn(pair[0]) < wire_fn(pair[1]));
    }
}

/// Covers: CR-06, CR-11, EC-01, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL arrays across all fifteen parameterless closed enums ascend strictly in Ord and nonzero wire discriminant order matching BTreeSet iteration, and parameterized descriptors order by variant then field.
/// Arrange: ALL slices for all fifteen closed enums plus distinct variant and single-field instances of every parameterized plan-parameter and form-descriptor type.
/// Act: check adjacent ALL pairs, BTreeSet iteration order, and Ord comparisons across parameterized variants and differing fields.
/// Assert: every wire_code/wire_tag starts >= 1_u8 and ascends strictly, BTreeSet order matches ALL, and parameterized values order strictly by variant then declared field order.
#[test]
fn closed_set_identifiers_and_parameterized_forms_order_canonically() {
    // Arrange
    let policy_enforce_dual = SidecarReleaseAdmissionPolicy::EnforceReleaseSet(
        ReleaseCompatibilitySetFormDescriptor::DualStage,
    );
    let policy_enforce_pq = SidecarReleaseAdmissionPolicy::EnforceReleaseSet(
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    );
    let policy_standalone = SidecarReleaseAdmissionPolicy::StandaloneStatement;

    let plan_wrap_escrow = SidecarStagePlanParams::WrapPieceGroupKey(
        build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..SidecarWrapPlanParamsOverrides::default()
        }),
    );
    let plan_wrap_pub = SidecarStagePlanParams::WrapPieceGroupKey(build_sidecar_wrap_plan_params(
        SidecarWrapPlanParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
            ..SidecarWrapPlanParamsOverrides::default()
        },
    ));
    let plan_unwrap = SidecarStagePlanParams::UnwrapPieceGroupKey(
        build_sidecar_unwrap_plan_params(SidecarUnwrapPlanParamsOverrides::default()),
    );
    let plan_build = SidecarStagePlanParams::BuildHeaderSidecar(build_sidecar_build_plan_params(
        SidecarBuildPlanParamsOverrides::default(),
    ));
    let plan_validate = SidecarStagePlanParams::ValidateManifestAndSidecar(
        build_sidecar_validate_plan_params(SidecarValidatePlanParamsOverrides::default()),
    );

    let unwrap_src_entry = SidecarUnwrapSourceSlotForm::SidecarEntry(
        SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
    );
    let unwrap_src_entry_hi = SidecarUnwrapSourceSlotForm::SidecarEntry(
        SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256,
    );
    let unwrap_src_standalone = SidecarUnwrapSourceSlotForm::StandaloneWrappedKey {
        wrapped_key_form: WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
        credential_form: CredentialForm::C12MpCat5Asset,
    };

    let build_src_enc = SidecarBuildSourceSlotForm::EncapsulateAndWrap {
        piece_group_key_slot: build_sidecar_piece_group_key_slot_form(
            SidecarPieceGroupKeySlotFormOverrides {
                custody_mode: Some(KeyCustodyLifecycleMode::MultiUseInMemory),
                ..SidecarPieceGroupKeySlotFormOverrides::default()
            },
        ),
    };
    let build_src_enc_single = SidecarBuildSourceSlotForm::EncapsulateAndWrap {
        piece_group_key_slot: build_sidecar_piece_group_key_slot_form(
            SidecarPieceGroupKeySlotFormOverrides {
                custody_mode: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
                ..SidecarPieceGroupKeySlotFormOverrides::default()
            },
        ),
    };
    let build_src_pre = SidecarBuildSourceSlotForm::PreWrappedEntries {
        entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
    };

    let bundle_form_ff = build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides {
        merkle_codec_kind: Some(MerkleCodecKind::FieldFrame),
        ..HeaderSidecarBundleFormOverrides::default()
    });
    let bundle_form_evm = build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides {
        merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
        ..HeaderSidecarBundleFormOverrides::default()
    });
    let carrier_full_ff = SidecarVerificationCarrierForm::FullBundle(bundle_form_ff);
    let carrier_full = SidecarVerificationCarrierForm::FullBundle(bundle_form_evm);
    let carrier_slice = SidecarVerificationCarrierForm::VerifiedGroupSlice {
        slice_form: MerkleVerifiedSliceForm::Sidecar {
            scheme_id: protocol_products::merkle_commitment::CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
    };

    let gate_form_escrow = build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides {
        hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
        ..ValidatedSidecarGateFormOverrides::default()
    });
    let gate_form_pub = build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides {
        hash_card_form: Some(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder),
        ..ValidatedSidecarGateFormOverrides::default()
    });

    let input_wrap = SidecarStageInputForm::WrapPieceGroupKey(build_sidecar_wrap_input_form(
        SidecarWrapInputFormOverrides::default(),
    ));
    let input_wrap_single = SidecarStageInputForm::WrapPieceGroupKey(
        build_sidecar_wrap_input_form(SidecarWrapInputFormOverrides {
            encapsulated_key_slot: Some(build_sidecar_key_slot_form(SidecarKeySlotFormOverrides {
                custody_mode: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
                ..SidecarKeySlotFormOverrides::default()
            })),
            ..SidecarWrapInputFormOverrides::default()
        }),
    );
    let input_unwrap = SidecarStageInputForm::UnwrapPieceGroupKey(build_sidecar_unwrap_input_form(
        SidecarUnwrapInputFormOverrides::default(),
    ));
    let input_build = SidecarStageInputForm::BuildHeaderSidecar(build_sidecar_build_input_form(
        SidecarBuildInputFormOverrides::default(),
    ));
    let input_validate = SidecarStageInputForm::ValidateManifestAndSidecar(
        build_sidecar_validate_input_form(SidecarValidateInputFormOverrides::default()),
    );

    let out_wrap = SidecarStageOutputForm::WrapPieceGroupKey(build_sidecar_wrap_output_form(
        SidecarWrapOutputFormOverrides::default(),
    ));
    let out_unwrap = SidecarStageOutputForm::UnwrapPieceGroupKey(build_sidecar_unwrap_output_form(
        SidecarUnwrapOutputFormOverrides::default(),
    ));
    let out_build_ff = SidecarStageOutputForm::BuildHeaderSidecar(bundle_form_ff);
    let out_build = SidecarStageOutputForm::BuildHeaderSidecar(bundle_form_evm);
    let out_validate = SidecarStageOutputForm::ValidateManifestAndSidecar(gate_form_escrow);

    // Act
    let policy_ordered =
        policy_enforce_dual < policy_enforce_pq && policy_enforce_pq < policy_standalone;
    let plan_ordered = plan_wrap_escrow < plan_wrap_pub
        && plan_wrap_pub < plan_unwrap
        && plan_unwrap < plan_build
        && plan_build < plan_validate;
    let unwrap_src_ordered =
        unwrap_src_entry < unwrap_src_entry_hi && unwrap_src_entry_hi < unwrap_src_standalone;
    let build_src_ordered =
        build_src_enc < build_src_enc_single && build_src_enc_single < build_src_pre;
    let bundle_ordered = bundle_form_ff < bundle_form_evm;
    let carrier_ordered = carrier_full_ff < carrier_full && carrier_full < carrier_slice;
    let gate_ordered = gate_form_escrow < gate_form_pub;
    let input_ordered = input_wrap < input_wrap_single
        && input_wrap_single < input_unwrap
        && input_unwrap < input_build
        && input_build < input_validate;
    let out_ordered = out_wrap < out_unwrap
        && out_unwrap < out_build_ff
        && out_build_ff < out_build
        && out_build < out_validate;

    // Assert
    assert_strictly_ascending_wire_set(
        &SidecarStageIdentifier::ALL,
        SidecarStageIdentifier::wire_code,
    );
    assert_strictly_ascending_wire_set(
        &SidecarObjectEncodingVersion::ALL,
        SidecarObjectEncodingVersion::wire_tag,
    );
    assert_strictly_ascending_wire_set(
        &SidecarStageOperationKind::ALL,
        SidecarStageOperationKind::wire_code,
    );
    assert_strictly_ascending_wire_set(
        &KeyCustodyLifecycleMode::ALL,
        KeyCustodyLifecycleMode::wire_code,
    );
    assert_strictly_ascending_wire_set(
        &SidecarUnwrapSourceKind::ALL,
        SidecarUnwrapSourceKind::wire_code,
    );
    assert_strictly_ascending_wire_set(
        &SidecarBuildSourceMode::ALL,
        SidecarBuildSourceMode::wire_code,
    );
    assert_strictly_ascending_wire_set(
        &SidecarCapsuleDerivationMode::ALL,
        SidecarCapsuleDerivationMode::wire_code,
    );
    assert_strictly_ascending_wire_set(
        &SidecarLocatorSetKind::ALL,
        SidecarLocatorSetKind::wire_code,
    );
    assert_strictly_ascending_wire_set(
        &SidecarValidationTargetScope::ALL,
        SidecarValidationTargetScope::wire_code,
    );
    assert_strictly_ascending_wire_set(
        &SidecarValidationPhase::ALL,
        SidecarValidationPhase::wire_code,
    );
    assert_strictly_ascending_wire_set(
        &SidecarRequiredInnerFamily::ALL,
        SidecarRequiredInnerFamily::wire_code,
    );
    assert_strictly_ascending_wire_set(
        &SidecarCrossSlotRelation::ALL,
        SidecarCrossSlotRelation::wire_code,
    );
    assert_strictly_ascending_wire_set(
        &SidecarDeclarationSetField::ALL,
        SidecarDeclarationSetField::wire_code,
    );
    assert_strictly_ascending_wire_set(&SidecarInputSlot::ALL, SidecarInputSlot::wire_code);
    assert_strictly_ascending_wire_set(
        &SidecarInheritedProperty::ALL,
        SidecarInheritedProperty::wire_code,
    );

    assert!(policy_ordered);
    assert!(plan_ordered);
    assert!(unwrap_src_ordered);
    assert!(build_src_ordered);
    assert!(bundle_ordered);
    assert!(carrier_ordered);
    assert!(gate_ordered);
    assert!(input_ordered);
    assert!(out_ordered);
} // closed_set_identifiers_and_parameterized_forms_order_canonically

fn assert_distinct_snake_case_spellings_and_codes<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
    expected_len: usize,
) {
    assert_eq!(all.len(), expected_len);
    let mut names = BTreeSet::new();
    let mut codes = BTreeSet::new();
    for (idx, item) in all.iter().copied().enumerate() {
        let spelling = name_fn(item);
        let code = wire_fn(item);
        assert!(!spelling.is_empty());
        assert!(
            spelling
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        );
        assert_eq!(usize::from(code), idx + 1);
        assert!(names.insert(spelling));
        assert!(codes.insert(code));
    }
}

/// Covers: CR-06, CR-11, EC-01, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-DISCRIMINANT
/// Contract: every closed identifier variant projects a distinct canonical lowercase snake-case spelling, nonzero u8 discriminant, DerivationRole, or SwarmLocatorKind membership predicate.
/// Arrange: ALL arrays across all fifteen closed identifier enums plus SwarmLocatorKind variants.
/// Act: project name, wire_code / wire_tag, derivation_role, and admits_locator_kind across every variant.
/// Assert: every set has exact 1..=N wire codes and distinct lowercase snake-case spellings, derivation_role maps PublisherCapsuleCoins and KemEncapsulation, and admits_locator_kind matches single-transport vs multi-homed sets.
#[test]
fn closed_identifier_spellings_wire_discriminants_and_predicates_match_contract() {
    // Arrange
    let bt = SwarmLocatorKind::BitTorrentV1;
    let merkle = SwarmLocatorKind::MerkleStreamNative;

    // Act
    let pub_role = SidecarCapsuleDerivationMode::PublisherCapsuleCoins.derivation_role();
    let kem_role = SidecarCapsuleDerivationMode::KemEncapsulation.derivation_role();
    let bt_only = (
        SidecarLocatorSetKind::BitTorrentV1Only.admits_locator_kind(bt),
        SidecarLocatorSetKind::BitTorrentV1Only.admits_locator_kind(merkle),
    );
    let merkle_only = (
        SidecarLocatorSetKind::MerkleStreamNativeOnly.admits_locator_kind(bt),
        SidecarLocatorSetKind::MerkleStreamNativeOnly.admits_locator_kind(merkle),
    );
    let multi_homed = (
        SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream.admits_locator_kind(bt),
        SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream.admits_locator_kind(merkle),
    );

    // Assert
    assert_eq!(
        (
            SidecarStageIdentifier::SidecarStage.name(),
            SidecarStageIdentifier::SidecarStage.wire_code()
        ),
        ("sidecar_stage", 1_u8)
    );
    assert_eq!(
        (
            SidecarObjectEncodingVersion::V1.name(),
            SidecarObjectEncodingVersion::V1.wire_tag()
        ),
        ("v1", 1_u8)
    );
    assert_eq!(
        SidecarStageOperationKind::ALL.map(SidecarStageOperationKind::name),
        [
            "wrap_piece_group_key",
            "unwrap_piece_group_key",
            "build_header_sidecar",
            "validate_manifest_and_sidecar",
        ]
    );
    assert_eq!(
        KeyCustodyLifecycleMode::ALL.map(KeyCustodyLifecycleMode::name),
        ["multi_use_in_memory", "single_use_move_only"]
    );
    assert_eq!(
        SidecarUnwrapSourceKind::ALL.map(SidecarUnwrapSourceKind::name),
        ["sidecar_entry", "standalone_wrapped_key"]
    );
    assert_eq!(
        SidecarBuildSourceMode::ALL.map(SidecarBuildSourceMode::name),
        ["encapsulate_and_wrap", "pre_wrapped_entries"]
    );
    assert_eq!(
        SidecarCapsuleDerivationMode::ALL.map(SidecarCapsuleDerivationMode::name),
        ["publisher_capsule_coins", "kem_encapsulation"]
    );
    assert_eq!(
        SidecarLocatorSetKind::ALL.map(SidecarLocatorSetKind::name),
        [
            "bittorrent_v1_only",
            "merkle_stream_native_only",
            "multi_homed_bittorrent_and_merkle_stream",
        ]
    );
    assert_eq!(
        SidecarValidationTargetScope::ALL.map(SidecarValidationTargetScope::name),
        ["full_sidecar_bundle", "single_group_verified_slice"]
    );
    assert_eq!(
        SidecarRequiredInnerFamily::ALL.map(SidecarRequiredInnerFamily::name),
        ["hashing", "kdf", "kem", "payload_cipher"]
    );
    assert_distinct_snake_case_spellings_and_codes(
        &SidecarValidationPhase::ALL,
        SidecarValidationPhase::name,
        SidecarValidationPhase::wire_code,
        4,
    );
    assert_distinct_snake_case_spellings_and_codes(
        &SidecarCrossSlotRelation::ALL,
        SidecarCrossSlotRelation::name,
        SidecarCrossSlotRelation::wire_code,
        7,
    );
    assert_distinct_snake_case_spellings_and_codes(
        &SidecarDeclarationSetField::ALL,
        SidecarDeclarationSetField::name,
        SidecarDeclarationSetField::wire_code,
        18,
    );
    assert_distinct_snake_case_spellings_and_codes(
        &SidecarInputSlot::ALL,
        SidecarInputSlot::name,
        SidecarInputSlot::wire_code,
        20,
    );
    assert_distinct_snake_case_spellings_and_codes(
        &SidecarInheritedProperty::ALL,
        SidecarInheritedProperty::name,
        SidecarInheritedProperty::wire_code,
        14,
    );
    assert_eq!(pub_role, DerivationRole::PublisherCapsuleCoins);
    assert_eq!(kem_role, DerivationRole::KemEncapsulation);
    assert_eq!(bt_only, (true, false));
    assert_eq!(merkle_only, (false, true));
    assert_eq!(multi_homed, (true, true));
} // closed_identifier_spellings_wire_discriminants_and_predicates_match_contract

/// Covers: CR-06, CR-11, BRANCH-MEMBER-IDENTIFIER-ADMIT-KNOWN
/// Contract: SidecarStageIdentifier and SidecarObjectEncodingVersion admit their known canonical spellings and nonzero wire discriminants via direct methods and TryFrom.
/// Arrange: canonical spellings "sidecar_stage" and "v1" and wire discriminants 1_u8.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code / try_from_wire_tag, and TryFrom<u8>.
/// Assert: every call returns Ok(SidecarStageIdentifier::SidecarStage) or Ok(SidecarObjectEncodingVersion::V1).
#[test]
fn member_identifier_and_encoding_version_admit_known_spellings_and_wire_discriminants() {
    // Arrange
    let member_name = "sidecar_stage";
    let version_name = "v1";

    // Act
    let m_by_name = SidecarStageIdentifier::try_from_name(member_name);
    let m_try_str = SidecarStageIdentifier::try_from(member_name);
    let m_by_code = SidecarStageIdentifier::try_from_wire_code(1_u8);
    let m_try_u8 = SidecarStageIdentifier::try_from(1_u8);
    let v_by_name = SidecarObjectEncodingVersion::try_from_name(version_name);
    let v_try_str = SidecarObjectEncodingVersion::try_from(version_name);
    let v_by_tag = SidecarObjectEncodingVersion::try_from_wire_tag(1_u8);
    let v_try_u8 = SidecarObjectEncodingVersion::try_from(1_u8);

    // Assert
    assert_eq!(m_by_name, Ok(SidecarStageIdentifier::SidecarStage));
    assert_eq!(m_try_str, Ok(SidecarStageIdentifier::SidecarStage));
    assert_eq!(m_by_code, Ok(SidecarStageIdentifier::SidecarStage));
    assert_eq!(m_try_u8, Ok(SidecarStageIdentifier::SidecarStage));
    assert_eq!(v_by_name, Ok(SidecarObjectEncodingVersion::V1));
    assert_eq!(v_try_str, Ok(SidecarObjectEncodingVersion::V1));
    assert_eq!(v_by_tag, Ok(SidecarObjectEncodingVersion::V1));
    assert_eq!(v_try_u8, Ok(SidecarObjectEncodingVersion::V1));
} // member_identifier_and_encoding_version_admit_known_spellings_and_wire_discriminants

/// Covers: CR-06, EC-01, BRANCH-MEMBER-IDENTIFIER-REFUSE-UNKNOWN
/// Contract: SidecarStageIdentifier and SidecarObjectEncodingVersion fail closed on unrecognized spellings and reserved 0_u8 or unknown 2_u8..=u8::MAX wire discriminants.
/// Arrange: unknown spellings ("", "SIDECAR_STAGE", "v2") and wire discriminants (0_u8, 2_u8, u8::MAX).
/// Act: invoke try_from_name and try_from_wire_code / try_from_wire_tag across each invalid candidate.
/// Assert: each call returns the exact expected SidecarStageDeclarationError refusal variant.
#[test]
fn member_identifier_and_encoding_version_refuse_unknown_spellings_and_wire_discriminants() {
    // Arrange
    let bad_member_names = ["", "SIDECAR_STAGE", "other_stage"];
    let bad_version_names = ["", "V1", "v2"];
    let bad_codes = [0_u8, 2_u8, u8::MAX];

    // Act
    let member_name_results = bad_member_names.map(SidecarStageIdentifier::try_from_name);
    let version_name_results = bad_version_names.map(SidecarObjectEncodingVersion::try_from_name);
    let member_code_results = bad_codes.map(SidecarStageIdentifier::try_from_wire_code);
    let version_tag_results = bad_codes.map(SidecarObjectEncodingVersion::try_from_wire_tag);

    // Assert
    for (bad_name, actual) in bad_member_names.into_iter().zip(member_name_results) {
        assert_eq!(
            actual,
            Err(SidecarStageDeclarationError::UnknownMemberIdentifierName {
                unrecognized_name: String::from(bad_name),
            }),
            "member spelling {bad_name:?}"
        );
    }
    for (bad_name, actual) in bad_version_names.into_iter().zip(version_name_results) {
        assert_eq!(
            actual,
            Err(SidecarStageDeclarationError::UnknownEncodingVersionName {
                unrecognized_name: String::from(bad_name),
            }),
            "version spelling {bad_name:?}"
        );
    }
    for ((code, actual_member), actual_version) in bad_codes
        .into_iter()
        .zip(member_code_results)
        .zip(version_tag_results)
    {
        assert_eq!(
            actual_member,
            Err(SidecarStageDeclarationError::UnknownMemberIdentifierWireCode { wire_code: code }),
            "member wire code {code}"
        );
        assert_eq!(
            actual_version,
            Err(SidecarStageDeclarationError::UnsupportedEncodingVersion { wire_tag: code }),
            "version wire tag {code}"
        );
    }
} // member_identifier_and_encoding_version_refuse_unknown_spellings_and_wire_discriminants
