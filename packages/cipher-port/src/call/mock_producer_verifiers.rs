//! Output-form, receipt-decoder, inherited-metadata, and single-use commit verifiers for [`super::mock_producer_contract`] (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;

use crate::acceptance::{
    AcceptCipherFormsDeps, AcceptCipherFormsParams, AcceptCipherFormsPayload, accept_cipher_forms,
};
use crate::declaration::{
    CipherCounterWindow, CipherIdentifier, CipherIvCustodyMode, CipherIvFormDescriptor,
    CipherIvReceiptParams, CipherIvSlotFormDescriptor, CipherKeyCustodyMode,
    CipherKeySlotFormDescriptor, CipherOperation, CipherPlanParams, CipherSliceReceiptParams,
};
use crate::port::CipherOutput;

use super::interface::{
    CipherCallDeps, CipherContractRegressionCase, CipherMemberMap, CipherPortHandle,
    CipherProducerContractCheck, CipherProducerContractError, RelatedCipherCallSampleSpec,
};

pub(super) const fn classify_plan_check(
    plan_params: CipherPlanParams,
) -> CipherProducerContractCheck {
    match (
        plan_params.operation,
        plan_params.iv_custody_mode,
        plan_params.key_custody_mode,
    ) {
        (
            CipherOperation::Encrypt,
            CipherIvCustodyMode::MultiUseDeployment,
            CipherKeyCustodyMode::MultiUseInMemory,
        ) => CipherProducerContractCheck::MultiUseEncryptOutputConformance,
        (
            CipherOperation::Encrypt,
            CipherIvCustodyMode::MultiUseDeployment,
            CipherKeyCustodyMode::SingleUseMoveOnly,
        ) => CipherProducerContractCheck::SingleUseKeyEncryptCommit,
        (
            CipherOperation::Encrypt,
            CipherIvCustodyMode::SingleUseAllocation,
            CipherKeyCustodyMode::MultiUseInMemory,
        ) => CipherProducerContractCheck::SingleUseIvEncryptCommitAndSuccessor,
        (
            CipherOperation::Encrypt,
            CipherIvCustodyMode::SingleUseAllocation,
            CipherKeyCustodyMode::SingleUseMoveOnly,
        ) => CipherProducerContractCheck::SingleUseBothEncryptCommit,
        (
            CipherOperation::Decrypt,
            CipherIvCustodyMode::MultiUseDeployment,
            CipherKeyCustodyMode::MultiUseInMemory,
        ) => CipherProducerContractCheck::MultiUseDecryptOutputConformance,
        (
            CipherOperation::Decrypt,
            CipherIvCustodyMode::MultiUseDeployment,
            CipherKeyCustodyMode::SingleUseMoveOnly,
        ) => CipherProducerContractCheck::SingleUseKeyDecryptCommit,
        (
            CipherOperation::Decrypt,
            CipherIvCustodyMode::SingleUseAllocation,
            CipherKeyCustodyMode::MultiUseInMemory | CipherKeyCustodyMode::SingleUseMoveOnly,
        ) => CipherProducerContractCheck::MultiUseDecryptOutputConformance,
    }
}

pub(super) fn single_member_call_deps(
    identifier: CipherIdentifier,
    member: &CipherPortHandle,
) -> CipherCallDeps {
    let mut members = CipherMemberMap::new();
    members.insert(identifier, member.clone());
    CipherCallDeps { members }
}

pub(super) fn regression_box(
    spec: &RelatedCipherCallSampleSpec,
) -> Box<CipherContractRegressionCase> {
    Box::new(CipherContractRegressionCase {
        spec: spec.clone(),
        corrupted_slot: None,
        corruption_seed: 0,
    })
}

pub(super) fn verify_emitted_output(
    check: CipherProducerContractCheck,
    spec: &RelatedCipherCallSampleSpec,
    output: &CipherOutput,
    counter_window: &CipherCounterWindow,
) -> Result<Vec<u8>, CipherProducerContractError> {
    let iv_form = CipherIvFormDescriptor::from_counter_layout(spec.plan_params.counter_layout);
    let iv_slot_form =
        CipherIvSlotFormDescriptor::resolve(spec.plan_params.iv_custody_mode, iv_form);
    let key_form =
        PieceGroupKeyFormDescriptor::from_counter_layout(spec.plan_params.counter_layout);
    let key_slot_form =
        CipherKeySlotFormDescriptor::resolve(spec.plan_params.key_custody_mode, key_form);
    let accepted_forms = accept_cipher_forms(
        &AcceptCipherFormsDeps::default(),
        AcceptCipherFormsParams {
            declaration: spec.identifier.declaration(),
            plan_params: spec.plan_params,
            suite_expectations: None,
        },
        AcceptCipherFormsPayload {
            piece_geometry_form: spec.piece_geometry_form,
            iv_slot_form,
            iv_form,
            declared_iv_single_use_form: iv_slot_form.expected_single_use_form(),
            key_slot_form,
            piece_group_key_form: key_form,
            declared_key_secret_form: None,
            declared_key_single_use_form: None,
            input_slice_form: spec.plan_params.expected_input_slice_form(),
            dag_provenance: None,
        },
    )
    .expect("producer contract sample spec satisfies accept_cipher_forms");

    let actual_form = output.output_slice.form_descriptor();
    if actual_form != accepted_forms.emitted_output_slice_form {
        return Err(CipherProducerContractError::EmittedFormMismatch {
            check,
            minimized_regression: regression_box(spec),
            expected_form: accepted_forms.emitted_output_slice_form,
            actual_form,
        });
    }

    let decoded_slice = output
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: accepted_forms.emitted_output_slice_form,
        })
        .map_err(
            |error| CipherProducerContractError::OutputReceiptDecodeFailed {
                check,
                minimized_regression: regression_box(spec),
                error,
            },
        )?;
    decoded_slice
        .validate_against_window(counter_window)
        .map_err(
            |error| CipherProducerContractError::OutputReceiptDecodeFailed {
                check,
                minimized_regression: regression_box(spec),
                error,
            },
        )?;

    let expected_byte_length =
        usize::try_from(spec.slice_byte_length).expect("u32 slice_byte_length fits in usize");
    let actual_byte_length = decoded_slice.slice_bytes.len();
    if decoded_slice.counter_layout != spec.plan_params.counter_layout
        || decoded_slice.deployment_id != spec.deployment_id
        || decoded_slice.group_index != spec.group_index
        || decoded_slice.group_byte_offset != spec.group_byte_offset
        || decoded_slice.starting_block_index != spec.starting_block_index
        || decoded_slice.is_final_deployment_slice != spec.is_final_deployment_slice
        || actual_byte_length != expected_byte_length
    {
        return Err(
            CipherProducerContractError::InheritedMetadataOrLengthViolation {
                check,
                minimized_regression: regression_box(spec),
                expected_byte_length,
                actual_byte_length,
            },
        );
    }

    let expected_key_commit = accepted_forms.consumes_single_use_piece_group_key;
    let actual_key_commit = match output.piece_group_key_commit_receipt {
        Some(receipt) => {
            receipt.commit_mode == SingleUseCommitMode::OutputEmission
                && Some(receipt.form_descriptor) == accepted_forms.accepted_key_single_use_form
        }
        None => false,
    };
    let key_receipt_matches = if expected_key_commit {
        actual_key_commit
    } else {
        output.piece_group_key_commit_receipt.is_none()
    };

    let expected_iv_commit = accepted_forms.consumes_single_use_initialization_vector;
    let (iv_receipt_matches, actual_iv_commit) = if expected_iv_commit {
        let receipt_ok = match output.initialization_vector_commit_receipt {
            Some(receipt) => {
                receipt.commit_mode == SingleUseCommitMode::OutputEmission
                    && Some(receipt.form_descriptor) == accepted_forms.accepted_iv_single_use_form
            }
            None => false,
        };
        let committed_iv_ok = match &output.committed_cipher_iv {
            Some(committed_iv) => {
                if committed_iv.form_descriptor() != accepted_forms.accepted_iv_form {
                    false
                } else {
                    let iv_view = committed_iv
                        .decode_receipt(CipherIvReceiptParams {
                            accepted_form: accepted_forms.accepted_iv_form,
                        })
                        .map_err(|error| {
                            CipherProducerContractError::OutputReceiptDecodeFailed {
                                check,
                                minimized_regression: regression_box(spec),
                                error,
                            }
                        })?;
                    iv_view.deployment_id == spec.deployment_id
                        && iv_view.initialization_vector == spec.initialization_vector
                }
            }
            None => false,
        };
        let both_ok = receipt_ok && committed_iv_ok;
        (both_ok, both_ok)
    } else {
        let none_present = output.initialization_vector_commit_receipt.is_none()
            && output.committed_cipher_iv.is_none();
        (
            none_present,
            output.initialization_vector_commit_receipt.is_some()
                || output.committed_cipher_iv.is_some(),
        )
    };

    if !key_receipt_matches || !iv_receipt_matches {
        return Err(
            CipherProducerContractError::SingleUseCommitOrCommittedIvViolation {
                check,
                minimized_regression: regression_box(spec),
                expected_key_commit,
                actual_key_commit: if expected_key_commit {
                    actual_key_commit
                } else {
                    output.piece_group_key_commit_receipt.is_some()
                },
                expected_iv_commit,
                actual_iv_commit,
            },
        );
    }

    Ok(decoded_slice.slice_bytes)
}
