//! Unit tests proving `accept_chain` non-consuming borrowed single-use wrapper refusals on `EstimateFeeAndResources` (`BorrowedSignedIntent` and `BorrowedClaimVoucher`).

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
};
use chain_forms_port::acceptance::{ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, IntentActionKind, MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
    MAX_EVM_SIGNED_INTENT_ENCODED_BYTES, PQ_CLAIM_VOUCHER_ENCODED_BYTES,
    SignedIntentFormDescriptor,
};

use crate::declaration::{
    ChainInputForms, ChainOperation, ChainStagePlanParamsOverrides,
    EstimateFeeAndResourcesInputFormsOverrides, ResourceEstimationInputForm,
    build_chain_stage_plan_params, build_estimate_fee_and_resources_input_forms,
};
use crate::ledger_views::ChainIdentifier;

use super::{
    ChainAcceptanceDepsOverrides, ChainAcceptanceParamsOverrides, ChainAcceptancePayloadOverrides,
    ChainAcceptanceSlot, ChainCompositionRefusal, ChainSingleUseInspection, accept_chain,
    build_chain_acceptance_deps, build_chain_acceptance_params, build_chain_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-ESTIMATE-BORROWED-SIGNED-INTENT-REFUSAL
/// Contract: EstimateFeeAndResources(BorrowedSignedIntent) refuses secret-backed single-use wrappers and delegates SignedIntentFormDescriptor and byte-bound validation to accept_chain_forms, retaining ChainFormsCompositionRefusal as Error::source.
/// Arrange: Base EstimateFeeAndResources(BorrowedSignedIntent) with a secret-backed wrapper, a mismatched PqNativeMlDsa87 signed intent form, and an over-length SignedIntent wrapper.
/// Act: invoke accept_chain over all three cases and downcast delegated Error::source.
/// Assert: secret wrapper returns SecretMaterialOnPublicChainSlot; mismatched form and over-length wrapper return ChainFormsAlignmentRefused with downcastable ChainFormsCompositionRefusal sources.
#[test]
fn accept_chain_estimate_borrowed_signed_intent_refuses_secret_wrappers_and_delegated_chain_forms_errors()
 {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::EstimateFeeAndResources),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let secret_wrapper =
        ChainSingleUseInspection::BorrowedReceiptWrapper(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 32,
            },
        });
    let oversized_wrapper =
        ChainSingleUseInspection::BorrowedReceiptWrapper(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: MAX_EVM_SIGNED_INTENT_ENCODED_BYTES + 1,
        });

    // Act
    let secret_result = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        target_form: Some(ResourceEstimationInputForm::BorrowedSignedIntent(
                            SignedIntentFormDescriptor::EvmEip712,
                        )),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            )),
            single_use_inspection: Some(secret_wrapper),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let wrong_form_result = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        target_form: Some(ResourceEstimationInputForm::BorrowedSignedIntent(
                            SignedIntentFormDescriptor::PqNativeMlDsa87,
                        )),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let oversized_result = accept_chain(
        &deps,
        base_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        target_form: Some(ResourceEstimationInputForm::BorrowedSignedIntent(
                            SignedIntentFormDescriptor::EvmEip712,
                        )),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            )),
            single_use_inspection: Some(oversized_wrapper),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        secret_result,
        Err(ChainCompositionRefusal::SecretMaterialOnPublicChainSlot {
            slot: ChainAcceptanceSlot::SingleUseCustody,
            material_kind: SecretMaterialKind::IdentitySigningKey,
            custody_class: SecretCustodyClass::CustodyProtected,
        })
    );
    let wrong_form_err =
        wrong_form_result.expect_err("PqNativeMlDsa87 signed intent must fail on Base");
    assert_eq!(
        wrong_form_err,
        ChainCompositionRefusal::ChainFormsAlignmentRefused {
            slot: ChainAcceptanceSlot::ResourceEstimationTarget,
            source: ChainFormsCompositionRefusal::SignedIntentFormDisagreement {
                expected_form: SignedIntentFormDescriptor::EvmEip712,
                actual_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            },
        }
    );
    assert_eq!(
        wrong_form_err
            .source()
            .and_then(|err| err.downcast_ref::<ChainFormsCompositionRefusal>()),
        Some(
            &ChainFormsCompositionRefusal::SignedIntentFormDisagreement {
                expected_form: SignedIntentFormDescriptor::EvmEip712,
                actual_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            }
        )
    );
    let oversized_err = oversized_result.expect_err("over-length SignedIntent must fail");
    assert_eq!(
        oversized_err,
        ChainCompositionRefusal::ChainFormsAlignmentRefused {
            slot: ChainAcceptanceSlot::ResourceEstimationTarget,
            source: ChainFormsCompositionRefusal::InadmissibleSingleUsePublicForm {
                slot: ChainFormsAcceptanceSlot::SignedIntent,
                expected_material: PublicSingleUseMaterialKind::SignedIntent,
                actual_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: MAX_EVM_SIGNED_INTENT_ENCODED_BYTES + 1,
                },
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
            },
        }
    );
    assert_eq!(
        oversized_err
            .source()
            .and_then(|err| err.downcast_ref::<ChainFormsCompositionRefusal>()),
        Some(
            &ChainFormsCompositionRefusal::InadmissibleSingleUsePublicForm {
                slot: ChainFormsAcceptanceSlot::SignedIntent,
                expected_material: PublicSingleUseMaterialKind::SignedIntent,
                actual_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: MAX_EVM_SIGNED_INTENT_ENCODED_BYTES + 1,
                },
                min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                max_bytes: MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
            }
        )
    );
} // accept_chain_estimate_borrowed_signed_intent_refuses_secret_wrappers_and_delegated_chain_forms_errors

/// Covers: IC-05, BRANCH-ACCEPT-ESTIMATE-BORROWED-VOUCHER-SINGLE-USE-REFUSAL
/// Contract: EstimateFeeAndResources(BorrowedClaimVoucher) refuses secret-backed wrappers, wrong public material kinds, and out-of-range claim-voucher byte lengths on Base and ChainPq.
/// Arrange: Base and ChainPq BorrowedClaimVoucher fixtures with a secret wrapper, wrong SignedIntent material kind, zero byte length, and exceeding MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES / PQ_CLAIM_VOUCHER_ENCODED_BYTES.
/// Act: invoke accept_chain over each invalid BorrowedReceiptWrapper.
/// Assert: returns exact SecretMaterialOnPublicChainSlot and InadmissibleSingleUsePublicForm errors on ClaimVoucher slot.
#[test]
fn accept_chain_estimate_borrowed_claim_voucher_refuses_secret_wrappers_wrong_material_and_out_of_range_bytes()
 {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::EstimateFeeAndResources),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let pq_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::EstimateFeeAndResources),
                expected_chain: Some(ChainIdentifier::ChainPq),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let base_voucher_input = ChainInputForms::EstimateFeeAndResources(
        build_estimate_fee_and_resources_input_forms(EstimateFeeAndResourcesInputFormsOverrides {
            action_kind: Some(IntentActionKind::ClaimEscrow),
            target_form: Some(ResourceEstimationInputForm::BorrowedClaimVoucher(
                ClaimVoucherFormDescriptor::BaseDualSigned,
            )),
            ..EstimateFeeAndResourcesInputFormsOverrides::default()
        }),
    );
    let pq_voucher_input = ChainInputForms::EstimateFeeAndResources(
        build_estimate_fee_and_resources_input_forms(EstimateFeeAndResourcesInputFormsOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            action_kind: Some(IntentActionKind::ClaimEscrow),
            target_form: Some(ResourceEstimationInputForm::BorrowedClaimVoucher(
                ClaimVoucherFormDescriptor::PqPureMlDsa87,
            )),
            ..EstimateFeeAndResourcesInputFormsOverrides::default()
        }),
    );
    let secret_wrapper = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: 64,
        },
    };
    let wrong_material = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 64,
    };
    let zero_bytes = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: 0,
    };
    let base_oversized = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES + 1,
    };
    let pq_oversized = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: PQ_CLAIM_VOUCHER_ENCODED_BYTES + 1,
    };

    // Act
    let secret_res = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(base_voucher_input),
            single_use_inspection: Some(ChainSingleUseInspection::BorrowedReceiptWrapper(
                secret_wrapper,
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let wrong_mat_res = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(base_voucher_input),
            single_use_inspection: Some(ChainSingleUseInspection::BorrowedReceiptWrapper(
                wrong_material,
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let zero_bytes_res = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(base_voucher_input),
            single_use_inspection: Some(ChainSingleUseInspection::BorrowedReceiptWrapper(
                zero_bytes,
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let base_over_res = accept_chain(
        &deps,
        base_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(base_voucher_input),
            single_use_inspection: Some(ChainSingleUseInspection::BorrowedReceiptWrapper(
                base_oversized,
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let pq_over_res = accept_chain(
        &deps,
        pq_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(pq_voucher_input),
            single_use_inspection: Some(ChainSingleUseInspection::BorrowedReceiptWrapper(
                pq_oversized,
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        secret_res,
        Err(ChainCompositionRefusal::SecretMaterialOnPublicChainSlot {
            slot: ChainAcceptanceSlot::ClaimVoucher,
            material_kind: SecretMaterialKind::PostQuantumAnchorKey,
            custody_class: SecretCustodyClass::CustodyProtected,
        })
    );
    assert_eq!(
        wrong_mat_res,
        Err(ChainCompositionRefusal::InadmissibleSingleUsePublicForm {
            slot: ChainAcceptanceSlot::ClaimVoucher,
            expected_material: PublicSingleUseMaterialKind::ClaimVoucher,
            actual_form: wrong_material,
            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
            max_bytes: MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
        })
    );
    assert_eq!(
        zero_bytes_res,
        Err(ChainCompositionRefusal::InadmissibleSingleUsePublicForm {
            slot: ChainAcceptanceSlot::ClaimVoucher,
            expected_material: PublicSingleUseMaterialKind::ClaimVoucher,
            actual_form: zero_bytes,
            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
            max_bytes: MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
        })
    );
    assert_eq!(
        base_over_res,
        Err(ChainCompositionRefusal::InadmissibleSingleUsePublicForm {
            slot: ChainAcceptanceSlot::ClaimVoucher,
            expected_material: PublicSingleUseMaterialKind::ClaimVoucher,
            actual_form: base_oversized,
            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
            max_bytes: MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
        })
    );
    assert_eq!(
        pq_over_res,
        Err(ChainCompositionRefusal::InadmissibleSingleUsePublicForm {
            slot: ChainAcceptanceSlot::ClaimVoucher,
            expected_material: PublicSingleUseMaterialKind::ClaimVoucher,
            actual_form: pq_oversized,
            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
            max_bytes: PQ_CLAIM_VOUCHER_ENCODED_BYTES,
        })
    );
} // accept_chain_estimate_borrowed_claim_voucher_refuses_secret_wrappers_wrong_material_and_out_of_range_bytes
