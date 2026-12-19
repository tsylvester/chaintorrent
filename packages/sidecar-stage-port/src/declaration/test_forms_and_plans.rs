//! Unit tests for stage plan parameters, input/output form projections, explicit slot inheritance, Option H1 / Option C1 / First Finder posture validation, and cross-slot output-form resolution.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::CounterLayout;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};

use crate::derivation_context::{DerivationContextError, DerivationContextForm, DerivationRole};

use super::{
    HeaderSidecarBundleFormOverrides, KeyCustodyLifecycleMode, SidecarBuildInputFormOverrides,
    SidecarBuildPlanParamsOverrides, SidecarBuildSourceMode, SidecarBuildSourceSlotForm,
    SidecarCapsuleDerivationMode, SidecarInheritedProperty, SidecarInputSlot,
    SidecarKeySlotFormOverrides, SidecarLocatorSetKind, SidecarOutputFieldInheritance,
    SidecarPieceGroupKeySlotFormOverrides, SidecarReleaseAdmissionPolicy,
    SidecarStageDeclarationError, SidecarStageInputForm, SidecarStageOperationKind,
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

/// Covers: CR-06, CR-11, EC-01, BRANCH-FORM-AND-PLAN-PROJECTIONS-AND-INHERITANCE
/// Contract: plan-parameter, slot, bundle, gate, and output form descriptors project exact closed identifiers, upstream form descriptors, locator forms, validation phases, and static inherited_slot_bindings.
/// Arrange: key/piece-group-key slots, unwrap/build/carrier slot variants, Public and Keyed bundle forms, BitTorrentV1Only and MultiHomed gate forms, and all four SidecarStagePlanParams / SidecarStageInputForm / SidecarStageOutputForm variants.
/// Act: invoke every projection accessor and inherited_slot_bindings across all arranged descriptors.
/// Assert: every projection matches its closed upstream descriptor or None, completed_validation_phases equals SidecarValidationPhase::ALL, and every output form declares explicit slot-inheritance bindings.
#[test]
fn form_and_plan_descriptors_project_metadata_and_inherited_slots() {
    // Arrange
    let key_slot = build_sidecar_key_slot_form(SidecarKeySlotFormOverrides {
        credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
        custody_mode: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
    });
    let pgk_slot = build_sidecar_piece_group_key_slot_form(SidecarPieceGroupKeySlotFormOverrides {
        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        custody_mode: Some(KeyCustodyLifecycleMode::MultiUseInMemory),
    });
    let unwrap_entry = SidecarUnwrapSourceSlotForm::SidecarEntry(
        SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed,
    );
    let unwrap_standalone = SidecarUnwrapSourceSlotForm::StandaloneWrappedKey {
        wrapped_key_form: WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
        credential_form: CredentialForm::C12MpCat3Asset,
    };
    let build_enc = SidecarBuildSourceSlotForm::EncapsulateAndWrap {
        piece_group_key_slot: pgk_slot,
    };
    let build_pre = SidecarBuildSourceSlotForm::PreWrappedEntries {
        entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
    };
    let public_bundle_form = build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides {
        plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
        ..HeaderSidecarBundleFormOverrides::default()
    });
    let keyed_bundle_form = build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides {
        authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
        plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
        ..HeaderSidecarBundleFormOverrides::default()
    });
    let carrier_full = SidecarVerificationCarrierForm::FullBundle(public_bundle_form);
    let carrier_slice = SidecarVerificationCarrierForm::VerifiedGroupSlice {
        slice_form: MerkleVerifiedSliceForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
    };
    let bt_only_gate_form = build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides {
        locator_set_kind: Some(SidecarLocatorSetKind::BitTorrentV1Only),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..ValidatedSidecarGateFormOverrides::default()
    });
    let multi_gate_form = build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides {
        locator_set_kind: Some(SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream),
        swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
        ..ValidatedSidecarGateFormOverrides::default()
    });

    let plans = [
        SidecarStagePlanParams::WrapPieceGroupKey(build_sidecar_wrap_plan_params(
            SidecarWrapPlanParamsOverrides::default(),
        )),
        SidecarStagePlanParams::UnwrapPieceGroupKey(build_sidecar_unwrap_plan_params(
            SidecarUnwrapPlanParamsOverrides::default(),
        )),
        SidecarStagePlanParams::BuildHeaderSidecar(build_sidecar_build_plan_params(
            SidecarBuildPlanParamsOverrides::default(),
        )),
        SidecarStagePlanParams::ValidateManifestAndSidecar(build_sidecar_validate_plan_params(
            SidecarValidatePlanParamsOverrides::default(),
        )),
    ];
    let inputs = [
        SidecarStageInputForm::WrapPieceGroupKey(build_sidecar_wrap_input_form(
            SidecarWrapInputFormOverrides::default(),
        )),
        SidecarStageInputForm::UnwrapPieceGroupKey(build_sidecar_unwrap_input_form(
            SidecarUnwrapInputFormOverrides::default(),
        )),
        SidecarStageInputForm::BuildHeaderSidecar(build_sidecar_build_input_form(
            SidecarBuildInputFormOverrides::default(),
        )),
        SidecarStageInputForm::ValidateManifestAndSidecar(build_sidecar_validate_input_form(
            SidecarValidateInputFormOverrides::default(),
        )),
    ];
    let outputs = [
        SidecarStageOutputForm::WrapPieceGroupKey(build_sidecar_wrap_output_form(
            SidecarWrapOutputFormOverrides::default(),
        )),
        SidecarStageOutputForm::UnwrapPieceGroupKey(build_sidecar_unwrap_output_form(
            SidecarUnwrapOutputFormOverrides::default(),
        )),
        SidecarStageOutputForm::BuildHeaderSidecar(public_bundle_form),
        SidecarStageOutputForm::ValidateManifestAndSidecar(bt_only_gate_form),
    ];

    // Act
    let enc_key_form = key_slot.encapsulated_key_form();
    let pgk_form = pgk_slot.piece_group_key_form();
    let unwrap_entry_proj = (
        unwrap_entry.source_kind(),
        unwrap_entry.credential_form(),
        unwrap_entry.wrap_suite(),
        unwrap_entry.counter_layout(),
    );
    let unwrap_standalone_proj = (
        unwrap_standalone.source_kind(),
        unwrap_standalone.credential_form(),
        unwrap_standalone.wrap_suite(),
        unwrap_standalone.counter_layout(),
    );
    let build_enc_mode = build_enc.source_mode();
    let build_pre_mode = build_pre.source_mode();
    let carrier_full_scope = carrier_full.target_scope();
    let carrier_slice_scope = carrier_slice.target_scope();
    let public_bundle_cred = public_bundle_form.credential_form();
    let public_bundle_suite = public_bundle_form.wrap_suite();
    let public_bundle_layout = public_bundle_form.counter_layout();
    let public_bundle_root = public_bundle_form.sidecar_root_form();
    let public_bundle_outboard = public_bundle_form.sidecar_outboard_form();
    let public_requires_keyed = public_bundle_form.requires_keyed_verification_entry();
    let keyed_requires_keyed = keyed_bundle_form.requires_keyed_verification_entry();
    let bt_gate_posture = bt_only_gate_form.authority_posture();
    let bt_gate_cred = bt_only_gate_form.credential_form();
    let bt_gate_suite = bt_only_gate_form.wrap_suite();
    let bt_gate_layout = bt_only_gate_form.counter_layout();
    let bt_gate_root = bt_only_gate_form.sidecar_root_form();
    let bt_gate_loc_bt = bt_only_gate_form.locator_form_for_kind(SwarmLocatorKind::BitTorrentV1);
    let bt_gate_loc_merkle =
        bt_only_gate_form.locator_form_for_kind(SwarmLocatorKind::MerkleStreamNative);
    let multi_gate_loc_merkle =
        multi_gate_form.locator_form_for_kind(SwarmLocatorKind::MerkleStreamNative);
    let gate_phases = bt_only_gate_form.completed_validation_phases();
    let plan_ops = plans.map(SidecarStagePlanParams::operation_kind);
    let input_ops = inputs.map(SidecarStageInputForm::operation_kind);
    let output_ops = outputs.map(SidecarStageOutputForm::operation_kind);
    let inherited_tables = outputs.map(SidecarStageOutputForm::inherited_slot_bindings);

    // Assert
    assert_eq!(
        enc_key_form,
        EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement
    );
    assert_eq!(pgk_form, PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo);
    assert_eq!(
        unwrap_entry_proj,
        (
            SidecarUnwrapSourceKind::SidecarEntry,
            CredentialForm::BonehBoyenBls12_381Asset,
            SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            None
        )
    );
    assert_eq!(
        unwrap_standalone_proj,
        (
            SidecarUnwrapSourceKind::StandaloneWrappedKey,
            CredentialForm::C12MpCat3Asset,
            SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            Some(CounterLayout::NinetySixIvThirtyTwo)
        )
    );
    assert_eq!(build_enc_mode, SidecarBuildSourceMode::EncapsulateAndWrap);
    assert_eq!(build_pre_mode, SidecarBuildSourceMode::PreWrappedEntries);
    assert_eq!(
        carrier_full_scope,
        SidecarValidationTargetScope::FullSidecarBundle
    );
    assert_eq!(
        carrier_slice_scope,
        SidecarValidationTargetScope::SingleGroupVerifiedSlice
    );
    assert_eq!(public_bundle_cred, CredentialForm::C12MpCat5Asset);
    assert_eq!(
        public_bundle_suite,
        SidecarWrapSuiteIdentifier::Kmac256OptionH1
    );
    assert_eq!(public_bundle_layout, CounterLayout::SixtyFourIvSixtyFour);
    assert_eq!(
        public_bundle_root,
        MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        }
    );
    assert_eq!(
        public_bundle_outboard,
        MerkleOutboardForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        }
    );
    assert!(!public_requires_keyed);
    assert!(keyed_requires_keyed);

    assert_eq!(
        bt_gate_posture,
        DeploymentAuthorityPosture::FirstFinderEscrow
    );
    assert_eq!(bt_gate_cred, CredentialForm::C12MpCat5Asset);
    assert_eq!(bt_gate_suite, SidecarWrapSuiteIdentifier::Kmac256OptionH1);
    assert_eq!(bt_gate_layout, CounterLayout::SixtyFourIvSixtyFour);
    assert_eq!(
        bt_gate_root,
        MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        }
    );
    assert_eq!(
        bt_gate_loc_bt,
        Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        })
    );
    assert_eq!(bt_gate_loc_merkle, None);
    assert_eq!(
        multi_gate_loc_merkle,
        Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        })
    );
    assert_eq!(gate_phases, SidecarValidationPhase::ALL);

    assert_eq!(plan_ops, SidecarStageOperationKind::ALL);
    assert_eq!(input_ops, SidecarStageOperationKind::ALL);
    assert_eq!(output_ops, SidecarStageOperationKind::ALL);
    assert!(
        inherited_tables[0].contains(&SidecarOutputFieldInheritance {
            property: SidecarInheritedProperty::CredentialForm,
            source_slot: SidecarInputSlot::EncapsulatedKey,
        })
    );
    for bindings in inherited_tables {
        assert!(!bindings.is_empty());
    }
} // form_and_plan_descriptors_project_metadata_and_inherited_slots

/// Covers: CR-06, CR-11, EC-01, BRANCH-FORM-OR-PLAN-POSTURE-AND-OPTION-H1-REFUSAL
/// Contract: validate on plan-parameter and form descriptors refuses First Finder publisher derivation, entitlement/confidential escrow, non-lattice confidential disclosure, Option H1 wrap/commitment violations, incompatible hash-card/release forms, and invalid DerivationContextForm roles.
/// Arrange: defective SidecarStagePlanParams, HeaderSidecarBundleForm, ValidatedSidecarGateForm, and SidecarStageInputForm cases isolating each posture, Option C1, Option H1, and derivation-context violation.
/// Act: invoke validate() on each defective descriptor and inspect Error::source on the DerivationContext refusal.
/// Assert: each case fails closed with the exact whole SidecarStageDeclarationError variant and preserves the inner DerivationContextError via Error::source.
#[test]
fn forms_and_plans_refuse_disallowed_posture_disclosure_and_option_h1_combinations() {
    // Arrange
    let escrow_publisher_coins = SidecarStagePlanParams::BuildHeaderSidecar(
        build_sidecar_build_plan_params(SidecarBuildPlanParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            capsule_derivation_mode: Some(SidecarCapsuleDerivationMode::PublisherCapsuleCoins),
            ..SidecarBuildPlanParamsOverrides::default()
        }),
    );
    let escrow_entitlement = SidecarStagePlanParams::WrapPieceGroupKey(
        build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
            ..SidecarWrapPlanParamsOverrides::default()
        }),
    );
    let escrow_keyed_bundle = build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides {
        authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
        plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
        ..HeaderSidecarBundleFormOverrides::default()
    });
    let classical_keyed_plan = SidecarStagePlanParams::UnwrapPieceGroupKey(
        build_sidecar_unwrap_plan_params(SidecarUnwrapPlanParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
            ..SidecarUnwrapPlanParamsOverrides::default()
        }),
    );
    let disallowed_wrap_plan = SidecarStagePlanParams::WrapPieceGroupKey(
        build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
            credential_form: Some(CredentialForm::C12MpCat3Asset),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
            ..SidecarWrapPlanParamsOverrides::default()
        }),
    );
    let disallowed_scheme_gate =
        build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides {
            entry_form: Some(SidecarEntryFormDescriptor::AlternativeDDualEntitlementKmac256),
            hash_card_form: Some(
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            ),
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
            deployment_commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
            ..ValidatedSidecarGateFormOverrides::default()
        });
    let incompatible_hc_disclosure =
        build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides {
            hash_card_form: Some(
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            ),
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Absent),
            ..ValidatedSidecarGateFormOverrides::default()
        });
    let incompatible_release_set =
        build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides {
            hash_card_form: Some(
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            ),
            release_admission_policy: Some(SidecarReleaseAdmissionPolicy::EnforceReleaseSet(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            )),
            entry_form: Some(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256),
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
            ..ValidatedSidecarGateFormOverrides::default()
        });
    let wrong_role_input = SidecarStageInputForm::WrapPieceGroupKey(build_sidecar_wrap_input_form(
        SidecarWrapInputFormOverrides {
            wrap_context_form: Some(DerivationContextForm::PublisherHierarchyRoot {
                credential_form: CredentialForm::C12MpCat5Asset,
                suite_kdf: SuiteKdfIdentifier::Kmac256,
            }),
            ..SidecarWrapInputFormOverrides::default()
        },
    ));
    let invalid_ctx_input = SidecarStageInputForm::WrapPieceGroupKey(
        build_sidecar_wrap_input_form(SidecarWrapInputFormOverrides {
            wrap_context_form: Some(DerivationContextForm::PublisherHierarchyRoot {
                credential_form: CredentialForm::C12MpCat5Asset,
                suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
            }),
            ..SidecarWrapInputFormOverrides::default()
        }),
    );

    // Act
    let r_escrow_coins = escrow_publisher_coins.validate();
    let r_escrow_ent = escrow_entitlement.validate();
    let r_escrow_keyed = escrow_keyed_bundle.validate();
    let r_classical_keyed = classical_keyed_plan.validate();
    let r_disallowed_wrap = disallowed_wrap_plan.validate();
    let r_disallowed_scheme = disallowed_scheme_gate.validate();
    let r_bad_hc = incompatible_hc_disclosure.validate();
    let r_bad_rel = incompatible_release_set.validate();
    let r_wrong_role = wrong_role_input.validate();
    let r_invalid_ctx = invalid_ctx_input
        .validate()
        .expect_err("invalid context form fails");
    let source_ctx = r_invalid_ctx
        .source()
        .and_then(|src| src.downcast_ref::<DerivationContextError>());

    // Assert
    assert_eq!(
        r_escrow_coins,
        Err(SidecarStageDeclarationError::PublisherCapsuleDerivationForbiddenUnderEscrow)
    );
    assert_eq!(
        r_escrow_ent,
        Err(
            SidecarStageDeclarationError::FirstFinderEscrowRequiresAssetScopeAndPublicDisclosure {
                actual_scope: IdentityScope::Entitlement,
                actual_mode: PlaintextRootDisclosureMode::Public,
            }
        )
    );
    assert_eq!(
        r_escrow_keyed,
        Err(
            SidecarStageDeclarationError::FirstFinderEscrowRequiresAssetScopeAndPublicDisclosure {
                actual_scope: IdentityScope::Asset,
                actual_mode: PlaintextRootDisclosureMode::Keyed,
            }
        )
    );
    assert_eq!(
        r_classical_keyed,
        Err(
            SidecarStageDeclarationError::ConfidentialDisclosureRequiresLatticeCapability {
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            }
        )
    );
    assert_eq!(
        r_disallowed_wrap,
        Err(SidecarStageDeclarationError::DisallowedOptionH1WrapSuite {
            credential_form: CredentialForm::C12MpCat3Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        })
    );
    assert_eq!(
        r_disallowed_scheme,
        Err(
            SidecarStageDeclarationError::DisallowedCommitmentSchemeForCapability {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                capability_choice: AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            }
        )
    );
    assert_eq!(
        r_bad_hc,
        Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::HashCard,
                right_slot: SidecarInputSlot::PlanParameters,
            }
        )
    );
    assert_eq!(
        r_bad_rel,
        Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::ReleaseCompatibilitySet,
                right_slot: SidecarInputSlot::CompatibilityStatement,
            }
        )
    );
    assert_eq!(
        r_wrong_role,
        Err(SidecarStageDeclarationError::InvalidWrapContextRole {
            expected_role: DerivationRole::SidecarKeyWrap,
            actual_role: DerivationRole::PublisherRoot,
        })
    );
    let expected_inner = DerivationContextError::DisallowedSuiteKdfForCapability {
        suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
        capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
    };
    assert_eq!(
        r_invalid_ctx,
        SidecarStageDeclarationError::DerivationContext(expected_inner.clone())
    );
    assert_eq!(source_ctx, Some(&expected_inner));
} // forms_and_plans_refuse_disallowed_posture_disclosure_and_option_h1_combinations
