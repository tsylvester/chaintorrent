//! Unit tests for lossless [`super::EvmChainFormsError::into_family_error`] and `From<EvmChainFormsError> for ChainFormsError` conversion (`CR-09`, `LC-13`, `BS33`, `X33`).

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::single_use_wrapper::build_public_single_use_wrapper;
use chain_forms_port::declaration::{ChainFormsIdentifier, ChainFormsOperationKind};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContextOverrides,
    ChainFormsErrorParamsOverrides, ChainFormsFailureClassification, ChainFormsInputSlot,
    ChainFormsMemberContext, ChainFormsPreEffectCause, ChainFormsPreEffectDisposition,
    ChainFormsSingleUseInput, ChainFormsStageKeyContext, build_chain_forms_error,
    build_chain_forms_error_context,
};
use protocol_products::intent_and_voucher_forms::build_signed_intent_product;

use crate::declaration::EvmDeliveryTranscriptFamily;

use super::{
    EvmCanonicalFramingDefect, EvmChainFormsError, EvmChainFormsErrorContextOverrides,
    EvmChainFormsErrorDetail, EvmChainFormsErrorParamsOverrides,
    EvmChainFormsFailureClassification, EvmIntentFieldDefect, build_evm_chain_forms_error,
    build_evm_chain_forms_error_context,
};

/// Covers: CR-09@v2, LC-13, BS33, BRANCH-ERROR-INTO-FAMILY-WITHOUT-INPUT-RECOVERY
/// Contract: EvmChainFormsError::into_family_error and ChainFormsError::from convert WithoutInputRecovery into ChainFormsError with Selected(Evm), zero unconsumed inputs, and intact downcast_member_source::<EvmChainFormsError>() recovery.
/// Arrange: two identical WithoutInputRecovery(AmbiguousInFlightFailure) EvmChainFormsError instances with a Bound stage key and the expected outer ChainFormsError and expected member error.
/// Act: convert one via into_family_error() and the second via ChainFormsError::from(), downcast_member_source::<EvmChainFormsError>(), and extract unconsumed inputs.
/// Assert: both outer ChainFormsErrors equal expected_outer, downcast_member_source equals Some(&expected_member), and extracted unconsumed inputs are empty.
#[test]
fn error_into_family_without_input_recovery_preserves_context_and_member_downcast() {
    // Arrange
    let bound_key = build_stage_idempotency_key(Default::default());
    let context = build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
        operation: Some(ChainFormsOperationKind::EncodeStatementTranscript),
        stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
    });
    let detail = EvmChainFormsErrorDetail::DeliveryTranscript {
        family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
        slot: ChainFormsInputSlot::DeliveryStatement,
        defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
    };
    let member_for_method = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: Some(context),
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::AmbiguousInFlightFailure,
            detail: detail.clone(),
        }),
    });
    let member_for_from = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: Some(context),
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::AmbiguousInFlightFailure,
            detail: detail.clone(),
        }),
    });
    let expected_member = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: Some(context),
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::AmbiguousInFlightFailure,
            detail: detail.clone(),
        }),
    });
    let expected_outer = build_chain_forms_error(ChainFormsErrorParamsOverrides {
        context: Some(build_chain_forms_error_context(
            ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::EncodeStatementTranscript),
                stage_key: Some(ChainFormsStageKeyContext::Bound(bound_key)),
            },
        )),
        classification: Some(ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::AmbiguousInFlightFailure,
            cause: ChainFormsErrorCause::from_member_error(build_evm_chain_forms_error(
                EvmChainFormsErrorParamsOverrides {
                    context: Some(context),
                    classification: Some(
                        EvmChainFormsFailureClassification::WithoutInputRecovery {
                            disposition: ChainFormsDisposition::AmbiguousInFlightFailure,
                            detail,
                        },
                    ),
                },
            )),
        }),
    });

    // Act
    let via_method = member_for_method.into_family_error();
    let via_from = ChainFormsError::from(member_for_from);
    let downcast_method = via_method.downcast_member_source::<EvmChainFormsError>();
    let downcast_from = via_from.downcast_member_source::<EvmChainFormsError>();

    // Assert
    assert_eq!(via_method, expected_outer);
    assert_eq!(via_from, expected_outer);
    assert_eq!(downcast_method, Some(&expected_member));
    assert_eq!(downcast_from, Some(&expected_member));
    assert!(via_method.into_unconsumed_single_use_inputs().is_empty());
    assert!(via_from.into_unconsumed_single_use_inputs().is_empty());
} // error_into_family_without_input_recovery_preserves_context_and_member_downcast

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-ERROR-INTO-FAMILY-PRE-EFFECT-RECOVERED
/// Contract: EvmChainFormsError::into_family_error and ChainFormsError::from move unconsumed single-use inputs onto ChainFormsError while retaining intact downcast_member_source::<EvmChainFormsError>() holding WithoutInputRecovery over disposition, context, and detail.
/// Arrange: two identical PreEffectRecovered(ValueRefusal) EvmChainFormsError instances carrying public boundary and signed-intent inputs, plus expected outer ChainFormsError and expected inner member error without duplicated wrappers.
/// Act: convert via into_family_error() and ChainFormsError::from(), downcast_member_source::<EvmChainFormsError>(), and extract unconsumed inputs by move.
/// Assert: both outer ChainFormsErrors equal expected_outer, downcast_member_source equals Some(&expected_downcast_member) with empty unconsumed inputs on the member source, and extracted outer inputs equal the original moved wrappers.
#[test]
fn error_into_family_pre_effect_recovered_moves_inputs_and_preserves_member_downcast() {
    // Arrange
    let context = build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides {
        operation: Some(ChainFormsOperationKind::AssembleSignedIntent),
        stage_key: Some(ChainFormsStageKeyContext::Absent),
    });
    let detail = EvmChainFormsErrorDetail::Eip712Intent {
        slot: ChainFormsInputSlot::SignedIntent,
        defect: EvmIntentFieldDefect::SignatureDependentTxidAttempt,
    };
    let member_for_method = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: Some(context),
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            detail: detail.clone(),
            unconsumed_inputs: vec![
                ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
                    Default::default(),
                )),
                ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
                    Default::default(),
                )),
            ],
        }),
    });
    let member_for_from = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: Some(context),
        classification: Some(EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            detail: detail.clone(),
            unconsumed_inputs: vec![
                ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
                    Default::default(),
                )),
                ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
                    Default::default(),
                )),
            ],
        }),
    });
    let expected_downcast_member = build_evm_chain_forms_error(EvmChainFormsErrorParamsOverrides {
        context: Some(context),
        classification: Some(EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            detail: detail.clone(),
        }),
    });
    let expected_outer = build_chain_forms_error(ChainFormsErrorParamsOverrides {
        context: Some(build_chain_forms_error_context(
            ChainFormsErrorContextOverrides {
                member: Some(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
                operation: Some(ChainFormsOperationKind::AssembleSignedIntent),
                stage_key: Some(ChainFormsStageKeyContext::Absent),
            },
        )),
        classification: Some(ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::from_member_error(build_evm_chain_forms_error(
                EvmChainFormsErrorParamsOverrides {
                    context: Some(context),
                    classification: Some(
                        EvmChainFormsFailureClassification::WithoutInputRecovery {
                            disposition: ChainFormsDisposition::ValueRefusal,
                            detail,
                        },
                    ),
                },
            )),
            unconsumed_inputs: vec![
                ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
                    Default::default(),
                )),
                ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(
                    Default::default(),
                )),
            ],
        }),
    });
    let expected_inputs_for_method = vec![
        ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
            Default::default(),
        )),
        ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(Default::default())),
    ];
    let expected_inputs_for_from = vec![
        ChainFormsSingleUseInput::BoundaryWrapper(build_public_single_use_wrapper(
            Default::default(),
        )),
        ChainFormsSingleUseInput::SignedIntent(build_signed_intent_product(Default::default())),
    ];

    // Act
    let via_method = member_for_method.into_family_error();
    let via_from = ChainFormsError::from(member_for_from);
    let downcast_method = via_method.downcast_member_source::<EvmChainFormsError>();
    let downcast_from = via_from.downcast_member_source::<EvmChainFormsError>();

    // Assert
    assert_eq!(via_method, expected_outer);
    assert_eq!(via_from, expected_outer);
    assert_eq!(downcast_method, Some(&expected_downcast_member));
    assert_eq!(downcast_from, Some(&expected_downcast_member));
    assert_eq!(
        via_method.into_unconsumed_single_use_inputs(),
        expected_inputs_for_method,
    );
    assert_eq!(
        via_from.into_unconsumed_single_use_inputs(),
        expected_inputs_for_from,
    );
} // error_into_family_pre_effect_recovered_moves_inputs_and_preserves_member_downcast
