//! Private slot-form, wrapper-descriptor, compatibility-suite, and cross-slot DAG provenance validation helpers for [`super::accept_cipher_forms`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::capsule_and_key_forms::PIECE_GROUP_KEY_ENCODED_BYTES;
use protocol_products::compatibility_suite::SuitePayloadCipherIdentifier;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::declaration::{
    CipherCrossSlotRelation, CipherInputSlot, CipherIvCustodyMode, CipherKeyCustodyMode,
};

use super::interface::{
    AcceptCipherFormsParams, AcceptCipherFormsPayload, CipherCompositionRefusal,
    InternalOptionalSingleUseFormReturn, InternalSuiteCipherReturn, InternalUnitReturn,
};

/// Validates member counter-layout support, optional compatibility-suite geometry codec and extent-width bindings, and `CipherInputSlot::PieceGeometry` descriptor admission.
pub(super) fn validate_plan_suite_and_geometry_slot(
    params: &AcceptCipherFormsParams,
    payload: &AcceptCipherFormsPayload,
) -> InternalSuiteCipherReturn {
    if !params
        .declaration
        .admits_counter_layout(params.plan_params.counter_layout)
    {
        return Err(
            CipherCompositionRefusal::PlanCounterLayoutUnsupportedByMember {
                member: params.declaration.identifier(),
                declared_layout: params.declaration.counter_layout(),
                planned_layout: params.plan_params.counter_layout,
            },
        );
    }

    let suite_payload_cipher = match params.suite_expectations {
        Some(suite) => {
            let matched_suite_cipher = match (
                suite.payload_cipher,
                params.declaration.suite_payload_cipher(),
            ) {
                (
                    SuitePayloadCipherIdentifier::Aes256Ctr,
                    SuitePayloadCipherIdentifier::Aes256Ctr,
                ) => SuitePayloadCipherIdentifier::Aes256Ctr,
            };
            if suite.geometry_codec.to_piece_geometry_wire_encoding()
                != payload.piece_geometry_form.wire_encoding()
            {
                return Err(CipherCompositionRefusal::SuiteGeometryCodecConflict {
                    expected_codec: suite.geometry_codec,
                    actual_geometry_form: payload.piece_geometry_form,
                });
            }
            if suite.geometry_extent_width.to_extent_wire_width()
                != payload.piece_geometry_form.extent_width()
            {
                return Err(CipherCompositionRefusal::SuiteGeometryExtentWidthConflict {
                    expected_extent_width: suite.geometry_extent_width,
                    actual_geometry_form: payload.piece_geometry_form,
                });
            }
            matched_suite_cipher
        }
        None => params.declaration.suite_payload_cipher(),
    };

    if payload.piece_geometry_form.counter_layout() != params.plan_params.counter_layout {
        return Err(CipherCompositionRefusal::SlotCounterLayoutConflict {
            slot: CipherInputSlot::PieceGeometry,
            relation: CipherCrossSlotRelation::UniformCounterLayout,
            expected_layout: params.plan_params.counter_layout,
            actual_layout: payload.piece_geometry_form.counter_layout(),
        });
    }

    if !params
        .declaration
        .admits_piece_geometry_form(payload.piece_geometry_form)
    {
        return Err(CipherCompositionRefusal::UnacceptedPieceGeometryForm {
            member: params.declaration.identifier(),
            slot: CipherInputSlot::PieceGeometry,
            actual_form: payload.piece_geometry_form,
        });
    }

    Ok(suite_payload_cipher)
}

/// Validates operation IV-custody rules, `CipherInputSlot::InitializationVector` descriptor uniformity, member admission, and single-use IV wrapper forms.
pub(super) fn validate_iv_slot_and_single_use_wrapper(
    params: &AcceptCipherFormsParams,
    payload: &AcceptCipherFormsPayload,
) -> InternalOptionalSingleUseFormReturn {
    if !params
        .plan_params
        .operation
        .admits_iv_custody_mode(params.plan_params.iv_custody_mode)
        || !params
            .plan_params
            .iv_custody_mode
            .is_admitted_for_operation(params.plan_params.operation)
    {
        return Err(CipherCompositionRefusal::IvCustodyUnsupportedForOperation {
            operation: params.plan_params.operation,
            slot: CipherInputSlot::InitializationVector,
            relation: CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation,
            custody_mode: params.plan_params.iv_custody_mode,
        });
    }

    if payload.iv_slot_form.iv_form() != payload.iv_form {
        return Err(CipherCompositionRefusal::IvSlotDescriptorDisagreement {
            slot: CipherInputSlot::InitializationVector,
            iv_slot_form: payload.iv_slot_form,
            iv_form: payload.iv_form,
        });
    }

    if payload.iv_form.counter_layout() != params.plan_params.counter_layout
        || payload.iv_slot_form.counter_layout() != params.plan_params.counter_layout
        || payload.iv_form != params.plan_params.expected_iv_form()
        || !params.declaration.admits_iv_form(payload.iv_form)
    {
        return Err(CipherCompositionRefusal::SlotCounterLayoutConflict {
            slot: CipherInputSlot::InitializationVector,
            relation: CipherCrossSlotRelation::UniformCounterLayout,
            expected_layout: params.plan_params.counter_layout,
            actual_layout: payload.iv_form.counter_layout(),
        });
    }

    if payload.iv_slot_form.custody_mode() != params.plan_params.iv_custody_mode {
        return Err(CipherCompositionRefusal::IvCustodyConflict {
            slot: CipherInputSlot::InitializationVector,
            relation: CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation,
            expected_custody: params.plan_params.iv_custody_mode,
            actual_custody: payload.iv_slot_form.custody_mode(),
        });
    }

    if !params
        .declaration
        .admits_iv_slot_form(params.plan_params.operation, payload.iv_slot_form)
    {
        return Err(CipherCompositionRefusal::UnacceptedIvSlotForm {
            member: params.declaration.identifier(),
            operation: params.plan_params.operation,
            slot: CipherInputSlot::InitializationVector,
            actual_form: payload.iv_slot_form,
        });
    }

    match (
        params.plan_params.iv_custody_mode,
        payload.declared_iv_single_use_form,
    ) {
        (CipherIvCustodyMode::MultiUseDeployment, None) => Ok(None),
        (CipherIvCustodyMode::MultiUseDeployment, Some(actual_single_use_form)) => {
            Err(CipherCompositionRefusal::UnexpectedSingleUseIvWrapper {
                slot: CipherInputSlot::InitializationVector,
                custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                actual_single_use_form,
            })
        }
        (CipherIvCustodyMode::SingleUseAllocation, None) => {
            Err(CipherCompositionRefusal::MissingSingleUseIvWrapper {
                slot: CipherInputSlot::InitializationVector,
                custody_mode: CipherIvCustodyMode::SingleUseAllocation,
                expected_single_use_form: payload.iv_form.single_use_form_descriptor(),
            })
        }
        (CipherIvCustodyMode::SingleUseAllocation, Some(actual_single_use_form)) => {
            let expected_single_use_form = payload.iv_form.single_use_form_descriptor();
            if actual_single_use_form.scope() != SingleUseScope::Unscoped
                || actual_single_use_form.payload_kind() != SingleUsePayloadKind::Public
                || actual_single_use_form.public_material_kind()
                    != Some(PublicSingleUseMaterialKind::PayloadCipherIv)
                || actual_single_use_form.declared_byte_length()
                    != payload.iv_form.encoded_byte_length()
                || actual_single_use_form != expected_single_use_form
            {
                return Err(CipherCompositionRefusal::IvSingleUseWrapperFormMismatch {
                    slot: CipherInputSlot::InitializationVector,
                    expected_single_use_form,
                    actual_single_use_form,
                });
            }
            Ok(Some(expected_single_use_form))
        }
    }
}

/// Validates `CipherInputSlot::PieceGroupKey` descriptor uniformity, member admission, and optional secret and single-use wrapper forms.
pub(super) fn validate_key_slot_and_wrappers(
    params: &AcceptCipherFormsParams,
    payload: &AcceptCipherFormsPayload,
) -> InternalOptionalSingleUseFormReturn {
    if payload.key_slot_form.piece_group_key_form() != payload.piece_group_key_form {
        return Err(CipherCompositionRefusal::KeySlotDescriptorDisagreement {
            slot: CipherInputSlot::PieceGroupKey,
            key_slot_form: payload.key_slot_form,
            piece_group_key_form: payload.piece_group_key_form,
        });
    }

    if payload.key_slot_form.counter_layout() != params.plan_params.counter_layout
        || payload.piece_group_key_form.counter_layout() != params.plan_params.counter_layout
    {
        return Err(CipherCompositionRefusal::SlotCounterLayoutConflict {
            slot: CipherInputSlot::PieceGroupKey,
            relation: CipherCrossSlotRelation::UniformCounterLayout,
            expected_layout: params.plan_params.counter_layout,
            actual_layout: payload.key_slot_form.counter_layout(),
        });
    }

    if payload.key_slot_form.custody_mode() != params.plan_params.key_custody_mode {
        return Err(CipherCompositionRefusal::KeyCustodyConflict {
            slot: CipherInputSlot::PieceGroupKey,
            relation: CipherCrossSlotRelation::KeyCustodyMatchesPlan,
            expected_custody: params.plan_params.key_custody_mode,
            actual_custody: payload.key_slot_form.custody_mode(),
        });
    }

    if !params
        .declaration
        .admits_key_slot_form(payload.key_slot_form)
    {
        return Err(CipherCompositionRefusal::UnacceptedKeySlotForm {
            member: params.declaration.identifier(),
            slot: CipherInputSlot::PieceGroupKey,
            actual_form: payload.key_slot_form,
        });
    }

    let expected_secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
    };
    if let Some(actual_secret_form) = payload.declared_key_secret_form
        && (actual_secret_form.material_kind() != payload.key_slot_form.secret_material_kind()
            || actual_secret_form.custody_class() != payload.key_slot_form.secret_custody_class()
            || actual_secret_form.declared_byte_length() != PIECE_GROUP_KEY_ENCODED_BYTES
            || actual_secret_form != expected_secret_form)
    {
        return Err(CipherCompositionRefusal::KeySecretWrapperFormMismatch {
            slot: CipherInputSlot::PieceGroupKey,
            expected_secret_form,
            actual_secret_form,
        });
    }

    let expected_single_use_form = SingleUseFormDescriptor::Unscoped {
        secret_form: expected_secret_form,
    };
    match (
        params.plan_params.key_custody_mode,
        payload.declared_key_single_use_form,
    ) {
        (CipherKeyCustodyMode::MultiUseInMemory, None) => Ok(None),
        (CipherKeyCustodyMode::MultiUseInMemory, Some(actual_single_use_form)) => {
            Err(CipherCompositionRefusal::UnexpectedSingleUseKeyWrapper {
                slot: CipherInputSlot::PieceGroupKey,
                custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
                actual_single_use_form,
            })
        }
        (CipherKeyCustodyMode::SingleUseMoveOnly, None) => Ok(Some(expected_single_use_form)),
        (CipherKeyCustodyMode::SingleUseMoveOnly, Some(actual_single_use_form)) => {
            if actual_single_use_form.scope() != SingleUseScope::Unscoped
                || actual_single_use_form.payload_kind() != SingleUsePayloadKind::Secret
                || actual_single_use_form.secret_form() != Some(expected_secret_form)
                || actual_single_use_form != expected_single_use_form
            {
                return Err(CipherCompositionRefusal::KeySingleUseWrapperFormMismatch {
                    slot: CipherInputSlot::PieceGroupKey,
                    expected_single_use_form,
                    actual_single_use_form,
                });
            }
            Ok(Some(expected_single_use_form))
        }
    }
}

/// Validates `CipherInputSlot::InputSlice` counter-layout and operation payload-kind agreement together with optional cross-slot DAG provenance tokens.
pub(super) fn validate_input_slice_and_dag_provenance(
    params: &AcceptCipherFormsParams,
    payload: &AcceptCipherFormsPayload,
) -> InternalUnitReturn {
    if payload.input_slice_form.counter_layout() != params.plan_params.counter_layout {
        return Err(CipherCompositionRefusal::SlotCounterLayoutConflict {
            slot: CipherInputSlot::InputSlice,
            relation: CipherCrossSlotRelation::UniformCounterLayout,
            expected_layout: params.plan_params.counter_layout,
            actual_layout: payload.input_slice_form.counter_layout(),
        });
    }

    if payload.input_slice_form.payload_kind() != params.plan_params.operation.input_slice_kind()
        || payload.input_slice_form != params.plan_params.expected_input_slice_form()
        || !params
            .declaration
            .admits_input_slice_form(params.plan_params.operation, payload.input_slice_form)
    {
        return Err(CipherCompositionRefusal::InputSlicePayloadKindConflict {
            operation: params.plan_params.operation,
            slot: CipherInputSlot::InputSlice,
            relation: CipherCrossSlotRelation::InputSliceKindMatchesOperation,
            expected_kind: params.plan_params.operation.input_slice_kind(),
            actual_kind: payload.input_slice_form.payload_kind(),
            actual_form: payload.input_slice_form,
        });
    }

    if let Some(provenance) = payload.dag_provenance {
        let deployment_id_form = match provenance.deployment_id_form {
            DeploymentIdFormDescriptor::CanonicalBytes64 => {
                DeploymentIdFormDescriptor::CanonicalBytes64
            }
        };
        if provenance.iv_deployment_source != provenance.key_deployment_source
            || provenance.key_deployment_source != provenance.slice_deployment_source
        {
            return Err(CipherCompositionRefusal::DeploymentProvenanceConflict {
                relation: CipherCrossSlotRelation::MatchingDeploymentIdentity,
                deployment_id_form,
                iv_source: provenance.iv_deployment_source,
                key_source: provenance.key_deployment_source,
                slice_source: provenance.slice_deployment_source,
            });
        }
        if provenance.key_group_index_source != provenance.slice_group_index_source {
            return Err(CipherCompositionRefusal::GroupIndexProvenanceConflict {
                relation: CipherCrossSlotRelation::MatchingPieceGroupIndex,
                group_index_form: provenance.group_index_form,
                key_group_source: provenance.key_group_index_source,
                slice_group_source: provenance.slice_group_index_source,
            });
        }
        if provenance.slice_geometry_window_source != provenance.piece_geometry_source {
            return Err(CipherCompositionRefusal::GeometryWindowProvenanceConflict {
                relation: CipherCrossSlotRelation::SliceWithinGroupAndExtentBounds,
                piece_geometry_form: payload.piece_geometry_form,
                geometry_slot_source: provenance.piece_geometry_source,
                slice_window_source: provenance.slice_geometry_window_source,
            });
        }
    }

    Ok(())
}
