//! Private pre-dispatch single-use extraction, pre-decode `accept_cipher_forms` descriptor mapping, and exhaustive `CipherCompositionRefusal` translation helpers for [`super::call_cipher`] (`CR-01@v2`).

use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;

use crate::acceptance::{AcceptCipherFormsPayload, CipherCompositionRefusal};
use crate::declaration::{
    CipherDeclarationError, CipherInputSlot, CipherIvCustodyMode, CipherIvSlotFormDescriptor,
    CipherKeyCustodyMode, CipherKeySlotFormDescriptor, CipherPlanParams,
};
use crate::error::{
    CipherReceiptRefusalReason, CipherRecoveredSingleUseInputs, CipherValueRefusalCause,
};
use crate::port::{CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput};

/// Moves any unconsumed [`SingleUsePieceGroupKeyProduct`](protocol_products::capsule_and_key_forms::SingleUsePieceGroupKeyProduct) and [`SingleUseCipherIvProduct`](crate::declaration::SingleUseCipherIvProduct) wrappers out of `envelope` without copying secret bytes.
pub(super) fn extract_unconsumed_single_use_from_envelope(
    envelope: CipherInvocationEnvelope,
) -> CipherRecoveredSingleUseInputs {
    match envelope {
        CipherInvocationEnvelope::ResumeByKey => CipherRecoveredSingleUseInputs {
            piece_group_key: None,
            initialization_vector: None,
        },
        CipherInvocationEnvelope::Fresh(boxed_input) => {
            let input = *boxed_input;
            let initialization_vector = match input.initialization_vector {
                CipherIvSlotInput::MultiUseDeployment(_) => None,
                CipherIvSlotInput::SingleUseAllocation(single_use_iv) => Some(single_use_iv),
            };
            let piece_group_key = match input.piece_group_key {
                CipherKeySlotInput::MultiUseInMemory(_) => None,
                CipherKeySlotInput::SingleUseMoveOnly(single_use_key) => Some(single_use_key),
            };
            CipherRecoveredSingleUseInputs {
                piece_group_key,
                initialization_vector,
            }
        }
    }
}

/// Projects borrowed `&CipherInput` slot form descriptors into [`AcceptCipherFormsPayload`] ahead of any `decode_receipt` or `ICipherPort::invoke` call.
pub(super) fn build_pre_decode_accept_payload(input: &CipherInput) -> AcceptCipherFormsPayload {
    let (iv_slot_form, iv_form, declared_iv_single_use_form) = match &input.initialization_vector {
        CipherIvSlotInput::MultiUseDeployment(iv) => {
            let form = iv.form_descriptor();
            (
                CipherIvSlotFormDescriptor::resolve(CipherIvCustodyMode::MultiUseDeployment, form),
                form,
                None,
            )
        }
        CipherIvSlotInput::SingleUseAllocation(single_use_iv) => {
            let form = single_use_iv.form_descriptor();
            (
                CipherIvSlotFormDescriptor::resolve(CipherIvCustodyMode::SingleUseAllocation, form),
                form,
                Some(single_use_iv.single_use_form_descriptor()),
            )
        }
    };
    let (key_slot_form, piece_group_key_form) = match &input.piece_group_key {
        CipherKeySlotInput::MultiUseInMemory(key) => {
            let form = key.form_descriptor();
            (
                CipherKeySlotFormDescriptor::resolve(CipherKeyCustodyMode::MultiUseInMemory, form),
                form,
            )
        }
        CipherKeySlotInput::SingleUseMoveOnly(single_use_key) => {
            let form = single_use_key.form_descriptor();
            (
                CipherKeySlotFormDescriptor::resolve(CipherKeyCustodyMode::SingleUseMoveOnly, form),
                form,
            )
        }
    };
    AcceptCipherFormsPayload {
        piece_geometry_form: input.piece_geometry.form(),
        iv_slot_form,
        iv_form,
        declared_iv_single_use_form,
        key_slot_form,
        piece_group_key_form,
        declared_key_secret_form: None,
        declared_key_single_use_form: None,
        input_slice_form: input.input_slice.form_descriptor(),
        dag_provenance: None,
    }
}

/// Exhaustively translates every [`CipherCompositionRefusal`] variant onto [`CipherValueRefusalCause::ReceiptFormRefusal`] with zero wildcard arms.
pub(super) fn map_composition_refusal_to_value_cause(
    plan_params: CipherPlanParams,
    accept_payload: &AcceptCipherFormsPayload,
    refusal: CipherCompositionRefusal,
) -> CipherValueRefusalCause {
    let (slot, reason) = match refusal {
        CipherCompositionRefusal::ZeroProvenanceIdentifier => (
            CipherInputSlot::PieceGeometry,
            CipherReceiptRefusalReason::GeometryFormUnaccepted {
                received_form: accept_payload.piece_geometry_form,
            },
        ),
        CipherCompositionRefusal::PlanCounterLayoutUnsupportedByMember {
            member: _,
            declared_layout,
            planned_layout,
        } => (
            CipherInputSlot::PieceGeometry,
            CipherReceiptRefusalReason::Declaration(
                CipherDeclarationError::CounterLayoutMismatch {
                    expected_layout: declared_layout,
                    actual_layout: planned_layout,
                },
            ),
        ),
        CipherCompositionRefusal::SuiteGeometryCodecConflict {
            expected_codec: _,
            actual_geometry_form,
        }
        | CipherCompositionRefusal::SuiteGeometryExtentWidthConflict {
            expected_extent_width: _,
            actual_geometry_form,
        } => (
            CipherInputSlot::PieceGeometry,
            CipherReceiptRefusalReason::GeometryFormUnaccepted {
                received_form: actual_geometry_form,
            },
        ),
        CipherCompositionRefusal::SlotCounterLayoutConflict {
            slot,
            relation: _,
            expected_layout: _,
            actual_layout: _,
        } => match slot {
            CipherInputSlot::PieceGeometry => (
                slot,
                CipherReceiptRefusalReason::GeometryFormUnaccepted {
                    received_form: accept_payload.piece_geometry_form,
                },
            ),
            CipherInputSlot::InitializationVector => (
                slot,
                CipherReceiptRefusalReason::IvFormUnaccepted {
                    expected_form: plan_params.expected_iv_form(),
                    received_form: accept_payload.iv_form,
                },
            ),
            CipherInputSlot::PieceGroupKey => (
                slot,
                CipherReceiptRefusalReason::KeySlotFormUnaccepted {
                    expected_form: plan_params.expected_key_slot_form(),
                    received_form: accept_payload.key_slot_form,
                },
            ),
            CipherInputSlot::InputSlice => (
                slot,
                CipherReceiptRefusalReason::SliceFormUnaccepted {
                    expected_form: plan_params.expected_input_slice_form(),
                    received_form: accept_payload.input_slice_form,
                },
            ),
        },
        CipherCompositionRefusal::UnacceptedPieceGeometryForm {
            member: _,
            slot,
            actual_form,
        } => (
            slot,
            CipherReceiptRefusalReason::GeometryFormUnaccepted {
                received_form: actual_form,
            },
        ),
        CipherCompositionRefusal::IvCustodyUnsupportedForOperation {
            operation,
            slot,
            relation: _,
            custody_mode,
        } => (
            slot,
            CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
                operation,
                received_mode: custody_mode,
            },
        ),
        CipherCompositionRefusal::IvSlotDescriptorDisagreement {
            slot,
            iv_slot_form,
            iv_form: _,
        } => (
            slot,
            CipherReceiptRefusalReason::IvSlotFormUnaccepted {
                expected_form: plan_params.expected_iv_slot_form(),
                received_form: iv_slot_form,
            },
        ),
        CipherCompositionRefusal::IvCustodyConflict {
            slot,
            relation: _,
            expected_custody,
            actual_custody,
        } => {
            if !plan_params.operation.admits_iv_custody_mode(actual_custody) {
                (
                    slot,
                    CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
                        operation: plan_params.operation,
                        received_mode: actual_custody,
                    },
                )
            } else {
                (
                    slot,
                    CipherReceiptRefusalReason::IvCustodyModeMismatch {
                        expected_mode: expected_custody,
                        received_mode: actual_custody,
                    },
                )
            }
        }
        CipherCompositionRefusal::UnacceptedIvSlotForm {
            member: _,
            operation: _,
            slot,
            actual_form,
        } => (
            slot,
            CipherReceiptRefusalReason::IvSlotFormUnaccepted {
                expected_form: plan_params.expected_iv_slot_form(),
                received_form: actual_form,
            },
        ),
        CipherCompositionRefusal::UnexpectedSingleUseIvWrapper {
            slot,
            custody_mode,
            actual_single_use_form: _,
        } => (
            slot,
            CipherReceiptRefusalReason::IvCustodyModeMismatch {
                expected_mode: custody_mode,
                received_mode: CipherIvCustodyMode::SingleUseAllocation,
            },
        ),
        CipherCompositionRefusal::MissingSingleUseIvWrapper {
            slot,
            custody_mode,
            expected_single_use_form: _,
        } => (
            slot,
            CipherReceiptRefusalReason::IvCustodyModeMismatch {
                expected_mode: custody_mode,
                received_mode: CipherIvCustodyMode::MultiUseDeployment,
            },
        ),
        CipherCompositionRefusal::IvSingleUseWrapperFormMismatch {
            slot,
            expected_single_use_form,
            actual_single_use_form,
        } => (
            slot,
            CipherReceiptRefusalReason::SingleUsePayloadIvFormMismatch {
                expected_form: expected_single_use_form,
                received_form: actual_single_use_form,
            },
        ),
        CipherCompositionRefusal::KeySlotDescriptorDisagreement {
            slot,
            key_slot_form,
            piece_group_key_form: _,
        } => (
            slot,
            CipherReceiptRefusalReason::KeySlotFormUnaccepted {
                expected_form: plan_params.expected_key_slot_form(),
                received_form: key_slot_form,
            },
        ),
        CipherCompositionRefusal::KeyCustodyConflict {
            slot,
            relation: _,
            expected_custody,
            actual_custody,
        } => (
            slot,
            CipherReceiptRefusalReason::KeyCustodyModeMismatch {
                expected_mode: expected_custody,
                received_mode: actual_custody,
            },
        ),
        CipherCompositionRefusal::UnacceptedKeySlotForm {
            member: _,
            slot,
            actual_form,
        } => (
            slot,
            CipherReceiptRefusalReason::KeySlotFormUnaccepted {
                expected_form: plan_params.expected_key_slot_form(),
                received_form: actual_form,
            },
        ),
        CipherCompositionRefusal::KeySecretWrapperFormMismatch {
            slot,
            expected_secret_form,
            actual_secret_form,
        } => (
            slot,
            CipherReceiptRefusalReason::PieceGroupKeySecretMetadataMismatch {
                expected_material_kind: expected_secret_form.material_kind(),
                received_material_kind: actual_secret_form.material_kind(),
                expected_custody_class: expected_secret_form.custody_class(),
                received_custody_class: actual_secret_form.custody_class(),
            },
        ),
        CipherCompositionRefusal::UnexpectedSingleUseKeyWrapper {
            slot,
            custody_mode,
            actual_single_use_form: _,
        } => (
            slot,
            CipherReceiptRefusalReason::KeyCustodyModeMismatch {
                expected_mode: custody_mode,
                received_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
            },
        ),
        CipherCompositionRefusal::KeySingleUseWrapperFormMismatch {
            slot,
            expected_single_use_form,
            actual_single_use_form,
        } => (
            slot,
            CipherReceiptRefusalReason::SingleUseWrapper(
                SingleUseWrapperError::ReceiptFormMismatch {
                    expected_form: expected_single_use_form,
                    actual_form: actual_single_use_form,
                },
            ),
        ),
        CipherCompositionRefusal::InputSlicePayloadKindConflict {
            operation,
            slot,
            relation: _,
            expected_kind,
            actual_kind,
            actual_form: _,
        } => (
            slot,
            CipherReceiptRefusalReason::OperationSliceKindMismatch {
                operation,
                expected_kind,
                received_kind: actual_kind,
            },
        ),
        CipherCompositionRefusal::DeploymentProvenanceConflict { .. }
        | CipherCompositionRefusal::GroupIndexProvenanceConflict { .. } => (
            CipherInputSlot::InputSlice,
            CipherReceiptRefusalReason::SliceFormUnaccepted {
                expected_form: plan_params.expected_input_slice_form(),
                received_form: accept_payload.input_slice_form,
            },
        ),
        CipherCompositionRefusal::GeometryWindowProvenanceConflict { .. } => (
            CipherInputSlot::PieceGeometry,
            CipherReceiptRefusalReason::GeometryFormUnaccepted {
                received_form: accept_payload.piece_geometry_form,
            },
        ),
    };
    CipherValueRefusalCause::ReceiptFormRefusal { slot, reason }
}
