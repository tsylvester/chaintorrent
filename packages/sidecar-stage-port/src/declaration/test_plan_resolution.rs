//! Unit tests for [`SidecarStagePlanParams::resolve_output_form`], cross-slot refusal diagnostics, and deterministic output-form resolution across all four operations.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
    WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleVerificationSecretForm, MerkleVerifiedSliceForm,
    PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};

use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::{
    HeaderSidecarBundleFormOverrides, KeyCustodyLifecycleMode, SidecarBuildInputFormOverrides,
    SidecarBuildPlanParamsOverrides, SidecarCapsuleDerivationMode, SidecarInputSlot,
    SidecarKeySlotFormOverrides, SidecarPieceGroupKeySlotForm, SidecarStageDeclarationError,
    SidecarStageInputForm, SidecarStageOperationKind, SidecarStageOutputForm,
    SidecarStagePlanParams, SidecarUnwrapInputFormOverrides, SidecarUnwrapOutputForm,
    SidecarUnwrapPlanParamsOverrides, SidecarUnwrapSourceSlotForm,
    SidecarValidateInputFormOverrides, SidecarValidatePlanParamsOverrides,
    SidecarValidationTargetScope, SidecarVerificationCarrierForm, SidecarWrapInputFormOverrides,
    SidecarWrapOutputForm, SidecarWrapPlanParamsOverrides, ValidatedSidecarGateFormOverrides,
    build_header_sidecar_bundle_form, build_sidecar_build_input_form,
    build_sidecar_build_plan_params, build_sidecar_key_slot_form, build_sidecar_unwrap_input_form,
    build_sidecar_unwrap_plan_params, build_sidecar_validate_input_form,
    build_sidecar_validate_plan_params, build_sidecar_wrap_input_form,
    build_sidecar_wrap_plan_params, build_validated_sidecar_gate_form,
};

/// Covers: CR-06, CR-11, EC-01, BRANCH-RESOLVE-OUTPUT-FORM-CROSS-SLOT-REFUSAL
/// Contract: SidecarStagePlanParams::resolve_output_form and SidecarStageInputForm::validate refuse mismatched operation kinds and conflicting closed descriptor properties across SidecarInputSlot pairs.
/// Arrange: mismatched Wrap plan vs Unwrap input, plus wrap/unwrap/build/validate inputs and plan parameters carrying conflicting credential_form, counter_layout, keyed_verification_secret_form, or group_index_form slots.
/// Act: invoke resolve_output_form and validate across all arranged conflicting cases.
/// Assert: mismatched operations fail with OperationKindMismatch and conflicting slot descriptors fail with InputSlotDescriptorDisagreement naming the disagreeing slots.
#[test]
fn resolve_output_form_and_input_validate_refuse_operation_and_cross_slot_disagreements() {
    // Arrange
    let wrap_plan = SidecarStagePlanParams::WrapPieceGroupKey(build_sidecar_wrap_plan_params(
        SidecarWrapPlanParamsOverrides::default(),
    ));
    let unwrap_input = SidecarStageInputForm::UnwrapPieceGroupKey(build_sidecar_unwrap_input_form(
        SidecarUnwrapInputFormOverrides::default(),
    ));

    let bad_wrap_capsule = SidecarStageInputForm::WrapPieceGroupKey(build_sidecar_wrap_input_form(
        SidecarWrapInputFormOverrides {
            capsule_form: Some(CapsuleFormDescriptor::BonehBoyenBls12_381Asset),
            ..SidecarWrapInputFormOverrides::default()
        },
    ));
    let bad_unwrap_source = SidecarStageInputForm::UnwrapPieceGroupKey(
        build_sidecar_unwrap_input_form(SidecarUnwrapInputFormOverrides {
            unwrap_source_slot: Some(SidecarUnwrapSourceSlotForm::StandaloneWrappedKey {
                wrapped_key_form: WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
                credential_form: CredentialForm::C12MpCat5Asset,
            }),
            ..SidecarUnwrapInputFormOverrides::default()
        }),
    );
    let bad_build_secret = SidecarStageInputForm::BuildHeaderSidecar(
        build_sidecar_build_input_form(SidecarBuildInputFormOverrides {
            keyed_verification_secret_form: Some(Some(MerkleVerificationSecretForm {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            })),
            ..SidecarBuildInputFormOverrides::default()
        }),
    );
    let bad_validate_group = SidecarStageInputForm::ValidateManifestAndSidecar(
        build_sidecar_validate_input_form(SidecarValidateInputFormOverrides {
            group_index_form: Some(Some(GroupIndexForm::EvmAbi)),
            ..SidecarValidateInputFormOverrides::default()
        }),
    );
    let mismatched_custody_wrap_input = SidecarStageInputForm::WrapPieceGroupKey(
        build_sidecar_wrap_input_form(SidecarWrapInputFormOverrides {
            encapsulated_key_slot: Some(build_sidecar_key_slot_form(SidecarKeySlotFormOverrides {
                credential_form: Some(CredentialForm::C12MpCat5Asset),
                custody_mode: Some(KeyCustodyLifecycleMode::SingleUseMoveOnly),
            })),
            ..SidecarWrapInputFormOverrides::default()
        }),
    );

    // Act
    let op_mismatch = wrap_plan.resolve_output_form(unwrap_input);
    let capsule_mismatch = bad_wrap_capsule.validate();
    let unwrap_layout_mismatch = bad_unwrap_source.validate();
    let build_secret_mismatch = bad_build_secret.validate();
    let validate_group_mismatch = bad_validate_group.validate();
    let plan_custody_mismatch = wrap_plan.resolve_output_form(mismatched_custody_wrap_input);

    // Assert
    assert_eq!(
        op_mismatch,
        Err(SidecarStageDeclarationError::OperationKindMismatch {
            expected_operation: SidecarStageOperationKind::WrapPieceGroupKey,
            actual_operation: SidecarStageOperationKind::UnwrapPieceGroupKey,
        })
    );
    assert_eq!(
        capsule_mismatch,
        Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::Capsule,
                right_slot: SidecarInputSlot::EncapsulatedKey,
            }
        )
    );
    assert_eq!(
        unwrap_layout_mismatch,
        Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::UnwrapSource,
                right_slot: SidecarInputSlot::WrapContext,
            }
        )
    );
    assert_eq!(
        build_secret_mismatch,
        Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::KeyedVerificationSecret,
                right_slot: SidecarInputSlot::PlaintextCommitment,
            }
        )
    );
    assert_eq!(
        validate_group_mismatch,
        Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::GroupIndex,
                right_slot: SidecarInputSlot::VerificationCarrier,
            }
        )
    );
    assert_eq!(
        plan_custody_mismatch,
        Err(
            SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
                left_slot: SidecarInputSlot::EncapsulatedKey,
                right_slot: SidecarInputSlot::PlanParameters,
            }
        )
    );
} // resolve_output_form_and_input_validate_refuse_operation_and_cross_slot_disagreements

/// Covers: CR-06, CR-11, EC-01, BRANCH-FORM-VALIDATE-AND-RESOLVE-OUTPUT-ADMITTED
/// Contract: valid plan parameters, input form bundles, and output form bundles validate cleanly and resolve deterministic SidecarStageOutputForm values across all four operations.
/// Arrange: aligned SidecarStagePlanParams and SidecarStageInputForm pairs across WrapPieceGroupKey, UnwrapPieceGroupKey, BuildHeaderSidecar (ExplicitPublisher + Keyed), and ValidateManifestAndSidecar (SingleGroupVerifiedSlice).
/// Act: invoke validate() on each plan and input form, resolve_output_form(input), and validate() on each resolved SidecarStageOutputForm.
/// Assert: every validate() and resolve_output_form() call returns Ok matching the exact expected SidecarStageOutputForm.
#[test]
fn valid_forms_and_plan_params_validate_and_resolve_output_forms_across_all_operations() {
    // Arrange
    let wrap_plan = SidecarStagePlanParams::WrapPieceGroupKey(build_sidecar_wrap_plan_params(
        SidecarWrapPlanParamsOverrides::default(),
    ));
    let wrap_in = SidecarStageInputForm::WrapPieceGroupKey(build_sidecar_wrap_input_form(
        SidecarWrapInputFormOverrides::default(),
    ));

    let unwrap_plan = SidecarStagePlanParams::UnwrapPieceGroupKey(
        build_sidecar_unwrap_plan_params(SidecarUnwrapPlanParamsOverrides::default()),
    );
    let unwrap_in = SidecarStageInputForm::UnwrapPieceGroupKey(build_sidecar_unwrap_input_form(
        SidecarUnwrapInputFormOverrides::default(),
    ));

    let keyed_wrap_ctx = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        credential_form: CredentialForm::C12MpCat3Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Keyed,
    };
    let build_plan = SidecarStagePlanParams::BuildHeaderSidecar(build_sidecar_build_plan_params(
        SidecarBuildPlanParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
            credential_form: Some(CredentialForm::C12MpCat3Asset),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
            counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
            capsule_derivation_mode: Some(SidecarCapsuleDerivationMode::PublisherCapsuleCoins),
            ..SidecarBuildPlanParamsOverrides::default()
        },
    ));
    let build_in = SidecarStageInputForm::BuildHeaderSidecar(build_sidecar_build_input_form(
        SidecarBuildInputFormOverrides {
            wrap_context_form: Some(keyed_wrap_ctx),
            ..SidecarBuildInputFormOverrides::default()
        },
    ));

    let validate_plan = SidecarStagePlanParams::ValidateManifestAndSidecar(
        build_sidecar_validate_plan_params(SidecarValidatePlanParamsOverrides {
            target_scope: Some(SidecarValidationTargetScope::SingleGroupVerifiedSlice),
            ..SidecarValidatePlanParamsOverrides::default()
        }),
    );
    let validate_in = SidecarStageInputForm::ValidateManifestAndSidecar(
        build_sidecar_validate_input_form(SidecarValidateInputFormOverrides {
            verification_carrier_form: Some(SidecarVerificationCarrierForm::VerifiedGroupSlice {
                slice_form: MerkleVerifiedSliceForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            }),
            ..SidecarValidateInputFormOverrides::default()
        }),
    );

    // Act
    let v_wrap_plan = wrap_plan.validate();
    let v_wrap_in = wrap_in.validate();
    let v_unwrap_plan = unwrap_plan.validate();
    let v_unwrap_in = unwrap_in.validate();
    let v_build_plan = build_plan.validate();
    let v_build_in = build_in.validate();
    let v_validate_plan = validate_plan.validate();
    let v_validate_in = validate_in.validate();
    let out_wrap = wrap_plan
        .resolve_output_form(wrap_in)
        .expect("wrap resolves");
    let out_unwrap = unwrap_plan
        .resolve_output_form(unwrap_in)
        .expect("unwrap resolves");
    let out_build = build_plan
        .resolve_output_form(build_in)
        .expect("build resolves");
    let out_validate = validate_plan
        .resolve_output_form(validate_in)
        .expect("validate resolves");

    // Assert
    assert_eq!(v_wrap_plan, Ok(wrap_plan));
    assert_eq!(v_wrap_in, Ok(wrap_in));
    assert_eq!(v_unwrap_plan, Ok(unwrap_plan));
    assert_eq!(v_unwrap_in, Ok(unwrap_in));
    assert_eq!(v_build_plan, Ok(build_plan));
    assert_eq!(v_build_in, Ok(build_in));
    assert_eq!(v_validate_plan, Ok(validate_plan));
    assert_eq!(v_validate_in, Ok(validate_in));
    assert_eq!(
        out_wrap,
        SidecarStageOutputForm::WrapPieceGroupKey(SidecarWrapOutputForm {
            wrapped_piece_group_key_form:
                WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
            sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        })
    );
    assert_eq!(out_wrap.validate(), Ok(out_wrap));
    assert_eq!(
        out_unwrap,
        SidecarStageOutputForm::UnwrapPieceGroupKey(SidecarUnwrapOutputForm {
            emitted_piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                custody_mode: KeyCustodyLifecycleMode::SingleUseMoveOnly,
            },
        })
    );
    assert_eq!(out_unwrap.validate(), Ok(out_unwrap));
    assert_eq!(
        out_build,
        SidecarStageOutputForm::BuildHeaderSidecar(build_header_sidecar_bundle_form(
            HeaderSidecarBundleFormOverrides {
                authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                entry_form: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
                piece_geometry_form: Some(PieceGeometryForm::EvmAbi {
                    counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                    extent_width: ExtentWireWidth::SixtyFour,
                }),
                deployment_commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
                plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
            }
        ))
    );
    assert_eq!(out_build.validate(), Ok(out_build));
    assert_eq!(
        out_validate,
        SidecarStageOutputForm::ValidateManifestAndSidecar(build_validated_sidecar_gate_form(
            ValidatedSidecarGateFormOverrides {
                target_scope: Some(SidecarValidationTargetScope::SingleGroupVerifiedSlice),
                ..ValidatedSidecarGateFormOverrides::default()
            }
        ))
    );
    assert_eq!(out_validate.validate(), Ok(out_validate));
} // valid_forms_and_plan_params_validate_and_resolve_output_forms_across_all_operations
