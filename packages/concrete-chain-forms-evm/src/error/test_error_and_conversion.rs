//! Unit tests for [`super::EvmChainFormsFailureClassification`], pointer-sized [`super::EvmChainFormsError`] construction, non-consuming inspection, and by-value move extraction (`CR-09`, `LC-13`, `BS33`, `X33`).

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use chain_forms_port::acceptance::{ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, EVM_WORD_BYTES,
};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsInputSlot, ChainFormsPreEffectDisposition,
    ChainFormsSingleUseInput, ChainFormsStageKeyContext,
};
use protocol_products::intent_and_voucher_forms::{
    build_claim_voucher_product, build_signed_intent_product,
};

use crate::declaration::EvmIntentSignerAuthorityClass;

use super::{
    EvmCanonicalFramingDefect, EvmChainFormsError, EvmChainFormsErrorContextOverrides,
    EvmChainFormsErrorDetail, EvmChainFormsErrorKind, EvmChainFormsErrorParamsOverrides,
    EvmChainFormsErrorPartsOverrides, EvmChainFormsFailureClassification, EvmCodecStage,
    EvmIntentFieldDefect, build_evm_chain_forms_error, build_evm_chain_forms_error_context,
    build_evm_chain_forms_error_params, build_evm_chain_forms_error_parts,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: X33, BRANCH-CLASSIFICATION-WITHOUT-INPUT-RECOVERY
/// Contract: EvmChainFormsFailureClassification::WithoutInputRecovery projects every ChainFormsDisposition, borrows its detail, and returns an empty unconsumed_inputs slice.
/// Arrange: four WithoutInputRecovery classifications spanning every ChainFormsDisposition variant.
/// Act: query disposition(), detail(), and unconsumed_inputs() on each classification.
/// Assert: each returns its exact disposition, exact borrowed detail, and an empty unconsumed_inputs slice.
#[test]
fn classification_without_input_recovery_projects_disposition_detail_and_empty_inputs() {
    // Arrange
    let detail = EvmChainFormsErrorDetail::WordAlignment {
        slot: ChainFormsInputSlot::StatementTranscript,
        defect: EvmCanonicalFramingDefect::UnalignedWordBoundary,
        actual_byte_length: 33,
        word_bytes: EVM_WORD_BYTES,
    };

    for expected_disposition in ChainFormsDisposition::ALL {
        let classification = EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: expected_disposition,
            detail: detail.clone(),
        };

        // Act
        let disposition = classification.disposition();
        let projected_detail = classification.detail();
        let unconsumed = classification.unconsumed_inputs();

        // Assert
        assert_eq!(disposition, expected_disposition);
        assert_eq!(projected_detail, &detail);
        assert!(unconsumed.is_empty());
    }
} // classification_without_input_recovery_projects_disposition_detail_and_empty_inputs

/// Covers: X33, BRANCH-CLASSIFICATION-PRE-EFFECT-RECOVERED
/// Contract: EvmChainFormsFailureClassification::PreEffectRecovered embeds pre-effect dispositions into ChainFormsDisposition, borrows its detail, and borrows all unconsumed single-use inputs without consuming them.
/// Arrange: PreEffectRecovered classifications for ValueRefusal and PreEffectFailure carrying a PublicUnscoped DeploymentId wrapper.
/// Act: query disposition(), detail(), and unconsumed_inputs() on both classifications.
/// Assert: dispositions equal ValueRefusal and PreEffectFailure, detail matches, and unconsumed_inputs borrows the exact wrapper.
#[test]
fn classification_pre_effect_recovered_projects_pre_effect_disposition_and_inputs() {
    // Arrange
    let detail = EvmChainFormsErrorDetail::Eip712Intent {
        slot: ChainFormsInputSlot::IntentNonce,
        defect: EvmIntentFieldDefect::ZeroOrInvalidIntentNonce,
    };
    let cases = [
        (
            ChainFormsPreEffectDisposition::ValueRefusal,
            ChainFormsDisposition::ValueRefusal,
        ),
        (
            ChainFormsPreEffectDisposition::PreEffectFailure,
            ChainFormsDisposition::PreEffectFailure,
        ),
    ];

    for (pre_effect, expected_disposition) in cases {
        let expected_input = ChainFormsSingleUseInput::BoundaryWrapper(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::DeploymentId,
                    declared_byte_length: 32,
                }),
                ..Default::default()
            }),
        );
        let classification = EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: pre_effect,
            detail: detail.clone(),
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::DeploymentId,
                        declared_byte_length: 32,
                    }),
                    ..Default::default()
                }),
            )],
        };

        // Act
        let disposition = classification.disposition();
        let projected_detail = classification.detail();
        let unconsumed = classification.unconsumed_inputs();

        // Assert
        assert_eq!(disposition, expected_disposition);
        assert_eq!(projected_detail, &detail);
        assert_eq!(unconsumed, std::slice::from_ref(&expected_input));
    }
} // classification_pre_effect_recovered_projects_pre_effect_disposition_and_inputs

/// Covers: CR-09@v2, LC-13, BS33, BRANCH-ERROR-NEW-WITHOUT-INPUT-RECOVERY
/// Contract: EvmChainFormsError::new under WithoutInputRecovery produces a pointer-sized (< 128 bytes), Send + Sync + 'static error holding context, disposition, detail, and zero unconsumed inputs.
/// Arrange: EvmChainFormsErrorParams with Bound stage key and WithoutInputRecovery(SettledPostEffectFailure, PrincipalDerivation).
/// Act: construct EvmChainFormsError::new and inspect size, thread safety, member_identifier, context, disposition, detail, and unconsumed inputs.
/// Assert: size equals size_of::<usize>() (< 128), Send + Sync + 'static holds, member_identifier equals Evm, and all projected fields match the constructor parameters with empty unconsumed inputs.
#[test]
fn error_new_without_input_recovery_is_pointer_sized_thread_safe_and_empty_inputs() {
    // Arrange
    assert_send_sync_static::<EvmChainFormsError>();
    assert_send_sync_static::<EvmChainFormsErrorDetail>();
    let bound_key = build_stage_idempotency_key(Default::default());
    let context = build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
        operation: Some(ChainFormsOperationKind::DerivePrincipal),
        stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
    });
    let detail = EvmChainFormsErrorDetail::PrincipalDerivation {
        slot: ChainFormsInputSlot::ActingIdentity,
        expected_byte_length: 20,
        actual_byte_length: 64,
    };
    let params = build_evm_chain_forms_error_params(EvmChainFormsErrorParamsOverrides {
        context: Some(context),
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::SettledPostEffectFailure,
            detail: detail.clone(),
        }),
    });

    // Act
    let error = EvmChainFormsError::new(params);

    // Assert
    assert_eq!(
        std::mem::size_of::<EvmChainFormsError>(),
        std::mem::size_of::<usize>(),
    );
    assert!(std::mem::size_of::<EvmChainFormsError>() < 128);
    assert_eq!(error.member_identifier(), ChainFormsIdentifier::Evm);
    assert_eq!(
        error.disposition(),
        ChainFormsDisposition::SettledPostEffectFailure
    );
    assert_eq!(error.context(), context);
    assert_eq!(error.detail(), &detail);
    assert!(error.unconsumed_single_use_inputs().is_empty());
} // error_new_without_input_recovery_is_pointer_sized_thread_safe_and_empty_inputs

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ERROR-NEW-PRE-EFFECT-RECOVERED
/// Contract: EvmChainFormsError::new under PreEffectRecovered stays pointer-sized and owns all moved deployment-allocation, signed-intent, and claim-voucher single-use wrappers intact.
/// Arrange: EvmChainFormsErrorParams with PreEffectRecovered(PreEffectFailure) carrying deployment-allocation, signed-intent, and claim-voucher inputs.
/// Act: construct EvmChainFormsError::new and inspect size, disposition, context, detail, and borrowed unconsumed inputs.
/// Assert: size equals size_of::<usize>() (< 128), disposition equals PreEffectFailure, context and detail match, and all three single-use inputs are preserved in order.
#[test]
fn error_new_pre_effect_recovered_preserves_all_three_single_use_wrappers() {
    // Arrange
    let context = build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
        operation: Some(ChainFormsOperationKind::AssembleSignedIntent),
        stage_key: Some(ChainFormsStageKeyContext::Absent),
    });
    let detail = EvmChainFormsErrorDetail::SignerAuthority {
        authority_class: EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor,
        slot: ChainFormsInputSlot::SignerKeyCommitment,
        defect: EvmIntentFieldDefect::UnauthorizedRotationSigner,
    };
    let expected_inputs = vec![
        ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::DeploymentId,
                    declared_byte_length: 32,
                }),
                ..Default::default()
            },
        )),
        ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(Default::default())),
        ChainFormsSingleUseInput::ClaimVoucher(build_claim_voucher_product(Default::default())),
    ];
    let params = build_evm_chain_forms_error_params(EvmChainFormsErrorParamsOverrides {
        context: Some(context),
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::PreEffectFailure,
            detail: detail.clone(),
            unconsumed_inputs: vec![
                ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::DeploymentId,
                            declared_byte_length: 32,
                        }),
                        ..Default::default()
                    },
                )),
                ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
                    Default::default(),
                )),
                ChainFormsSingleUseInput::ClaimVoucher(build_claim_voucher_product(
                    Default::default(),
                )),
            ],
        }),
    });

    // Act
    let error = EvmChainFormsError::new(params);

    // Assert
    assert_eq!(
        std::mem::size_of::<EvmChainFormsError>(),
        std::mem::size_of::<usize>(),
    );
    assert!(std::mem::size_of::<EvmChainFormsError>() < 128);
    assert_eq!(error.disposition(), ChainFormsDisposition::PreEffectFailure);
    assert_eq!(error.context(), context);
    assert_eq!(error.detail(), &detail);
    assert_eq!(
        error.unconsumed_single_use_inputs(),
        expected_inputs.as_slice()
    );
} // error_new_pre_effect_recovered_preserves_all_three_single_use_wrappers

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ERROR-INSPECT-CONTEXT-DETAIL-AND-INPUTS
/// Contract: non-consuming inspection accessors on EvmChainFormsError project fixed Evm member identifier, kind, disposition, context, operation, stage_key, detail, input_slot, acceptance_slot, and unconsumed_single_use_inputs without consuming the error.
/// Arrange: one ReceiptAcceptance error (acceptance_slot present, input_slot absent) with Bound stage key and one PrivateCodec PreEffectRecovered error (input_slot present, acceptance_slot absent) with one unconsumed wrapper.
/// Act: call all ten non-consuming accessors on both errors.
/// Assert: every accessor returns the exact expected projection on both errors.
#[test]
fn error_non_consuming_accessors_project_context_slots_detail_and_inputs() {
    // Arrange
    let bound_key = build_stage_idempotency_key(Default::default());
    let acceptance_detail = EvmChainFormsErrorDetail::ReceiptAcceptance {
        slot: ChainFormsAcceptanceSlot::SignedIntent,
        source: ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::SignedIntent,
        },
    };
    let acceptance_error = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: Some(build_evm_chain_forms_error_context(
            EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::ExtractSignedIntentTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            },
        )),
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            detail: acceptance_detail.clone(),
        }),
    });
    let codec_detail = EvmChainFormsErrorDetail::PrivateCodec {
        stage: EvmCodecStage::DeliveryTranscriptEncoding,
        slot: ChainFormsInputSlot::DeliveryStatement,
        defect: EvmCanonicalFramingDefect::MalformedDynamicOffset,
    };
    let expected_wrapper = ChainFormsSingleUseInput::BoundaryWrapper(
        build_public_single_use_wrapper(Default::default()),
    );
    let codec_error = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: Some(build_evm_chain_forms_error_context(
            EvmChainFormsErrorContextOverrides {
                operation: Some(ChainFormsOperationKind::EncodeStatementTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            },
        )),
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            detail: codec_detail.clone(),
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_public_single_use_wrapper(Default::default()),
            )],
        }),
    });

    // Act
    let acceptance_member = acceptance_error.member_identifier();
    let acceptance_kind = acceptance_error.kind();
    let acceptance_disposition = acceptance_error.disposition();
    let acceptance_context = acceptance_error.context();
    let acceptance_operation = acceptance_error.operation();
    let acceptance_stage_key = acceptance_error.stage_key();
    let acceptance_detail_ref = acceptance_error.detail();
    let acceptance_input_slot = acceptance_error.input_slot();
    let acceptance_slot = acceptance_error.acceptance_slot();
    let acceptance_inputs = acceptance_error.unconsumed_single_use_inputs();

    let codec_member = codec_error.member_identifier();
    let codec_kind = codec_error.kind();
    let codec_disposition = codec_error.disposition();
    let codec_context = codec_error.context();
    let codec_operation = codec_error.operation();
    let codec_stage_key = codec_error.stage_key();
    let codec_detail_ref = codec_error.detail();
    let codec_input_slot = codec_error.input_slot();
    let codec_acceptance_slot = codec_error.acceptance_slot();
    let codec_inputs = codec_error.unconsumed_single_use_inputs();

    // Assert
    assert_eq!(acceptance_member, ChainFormsIdentifier::Evm);
    assert_eq!(
        acceptance_kind,
        EvmChainFormsErrorKind::ReceiptAcceptanceRefusal,
    );
    assert_eq!(acceptance_disposition, ChainFormsDisposition::ValueRefusal);
    assert_eq!(
        acceptance_context,
        build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
            operation: Some(ChainFormsOperationKind::ExtractSignedIntentTranscript),
            stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
        }),
    );
    assert_eq!(
        acceptance_operation,
        ChainFormsOperationKind::ExtractSignedIntentTranscript,
    );
    assert_eq!(
        acceptance_stage_key,
        ChainFormsStageKeyContext::Bound(bound_key),
    );
    assert_eq!(acceptance_detail_ref, &acceptance_detail);
    assert_eq!(acceptance_input_slot, None);
    assert_eq!(
        acceptance_slot,
        Some(ChainFormsAcceptanceSlot::SignedIntent)
    );
    assert!(acceptance_inputs.is_empty());

    assert_eq!(codec_member, ChainFormsIdentifier::Evm);
    assert_eq!(codec_kind, EvmChainFormsErrorKind::PrivateCodecRefusal);
    assert_eq!(codec_disposition, ChainFormsDisposition::ValueRefusal);
    assert_eq!(
        codec_context,
        build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
            operation: Some(ChainFormsOperationKind::EncodeStatementTranscript),
            stage_key: Some(ChainFormsStageKeyContext::Absent),
        }),
    );
    assert_eq!(
        codec_operation,
        ChainFormsOperationKind::EncodeStatementTranscript,
    );
    assert_eq!(codec_stage_key, ChainFormsStageKeyContext::Absent);
    assert_eq!(codec_detail_ref, &codec_detail);
    assert_eq!(
        codec_input_slot,
        Some(ChainFormsInputSlot::DeliveryStatement),
    );
    assert_eq!(codec_acceptance_slot, None);
    assert_eq!(codec_inputs, std::slice::from_ref(&expected_wrapper));
} // error_non_consuming_accessors_project_context_slots_detail_and_inputs

/// Covers: CR-09@v2, BRANCH-ERROR-EXTRACT-UNCONSUMED-INPUTS-EMPTY
/// Contract: EvmChainFormsError::into_unconsumed_single_use_inputs returns an empty Vec when classification is WithoutInputRecovery.
/// Arrange: a default WithoutInputRecovery EvmChainFormsError.
/// Act: consume the error via into_unconsumed_single_use_inputs().
/// Assert: returned Vec is empty.
#[test]
fn error_extract_unconsumed_inputs_returns_empty_on_without_input_recovery() {
    // Arrange
    let error = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides::default());

    // Act
    let extracted = error.into_unconsumed_single_use_inputs();

    // Assert
    assert!(extracted.is_empty());
} // error_extract_unconsumed_inputs_returns_empty_on_without_input_recovery

/// Covers: X33, BRANCH-ERROR-EXTRACT-UNCONSUMED-INPUTS-RECOVERED
/// Contract: EvmChainFormsError::into_unconsumed_single_use_inputs moves all unconsumed single-use wrappers out intact on PreEffectRecovered.
/// Arrange: PreEffectRecovered EvmChainFormsError carrying deployment-allocation, signed-intent, and claim-voucher inputs.
/// Act: consume the error via into_unconsumed_single_use_inputs().
/// Assert: extracted Vec equals the exact three expected single-use inputs in order.
#[test]
fn error_extract_unconsumed_inputs_returns_moved_wrappers_on_pre_effect_recovered() {
    // Arrange
    let expected = vec![
        ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::DeploymentId,
                    declared_byte_length: 32,
                }),
                ..Default::default()
            },
        )),
        ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(Default::default())),
        ChainFormsSingleUseInput::ClaimVoucher(build_claim_voucher_product(Default::default())),
    ];
    let error = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            detail: EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::SignedIntent,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            },
            unconsumed_inputs: vec![
                ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::DeploymentId,
                            declared_byte_length: 32,
                        }),
                        ..Default::default()
                    },
                )),
                ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
                    Default::default(),
                )),
                ChainFormsSingleUseInput::ClaimVoucher(build_claim_voucher_product(
                    Default::default(),
                )),
            ],
        }),
        ..Default::default()
    });

    // Act
    let extracted = error.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(extracted, expected);
} // error_extract_unconsumed_inputs_returns_moved_wrappers_on_pre_effect_recovered

/// Covers: X33, BRANCH-ERROR-INTO-PARTS-BY-MOVE
/// Contract: EvmChainFormsError::into_parts decomposes both WithoutInputRecovery and PreEffectRecovered into EvmChainFormsErrorParts preserving disposition, context, detail, and unconsumed_inputs.
/// Arrange: one default WithoutInputRecovery EvmChainFormsError and one PreEffectRecovered EvmChainFormsError carrying a single-use input.
/// Act: consume both errors via into_parts().
/// Assert: both decomposed EvmChainFormsErrorParts equal the exact expected EvmChainFormsErrorParts built by build_evm_chain_forms_error_parts.
#[test]
fn error_into_parts_preserves_all_fields_across_both_classifications() {
    // Arrange
    let without_recovery =
        build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides::default());
    let expected_without =
        build_evm_chain_forms_error_parts(EvmChainFormsErrorPartsOverrides::default());

    let pre_effect_context =
        build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
            operation: Some(ChainFormsOperationKind::EncodeUnsignedIntentTranscript),
            stage_key: Some(ChainFormsStageKeyContext::Absent),
        });
    let pre_effect_detail = EvmChainFormsErrorDetail::Eip712Intent {
        slot: ChainFormsInputSlot::Caip2ChainId,
        defect: EvmIntentFieldDefect::InvalidCaip2ChainReference,
    };
    let pre_effect = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: Some(pre_effect_context),
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::PreEffectFailure,
            detail: pre_effect_detail.clone(),
            unconsumed_inputs: vec![ChainFormsSingleUseInput::BoundaryWrapper(
                build_public_single_use_wrapper(Default::default()),
            )],
        }),
    });
    let expected_pre_effect = build_evm_chain_forms_error_parts(EvmChainFormsErrorPartsOverrides {
        disposition: Some(ChainFormsDisposition::PreEffectFailure),
        context: Some(pre_effect_context),
        detail: Some(pre_effect_detail),
        unconsumed_inputs: Some(vec![ChainFormsSingleUseInput::BoundaryWrapper(
            build_public_single_use_wrapper(Default::default()),
        )]),
    });

    // Act
    let actual_without = without_recovery.into_parts();
    let actual_pre_effect = pre_effect.into_parts();

    // Assert
    assert_eq!(actual_without, expected_without);
    assert_eq!(actual_pre_effect, expected_pre_effect);
} // error_into_parts_preserves_all_fields_across_both_classifications
