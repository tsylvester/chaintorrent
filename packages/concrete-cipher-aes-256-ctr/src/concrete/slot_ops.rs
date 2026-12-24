//! Private four-slot receipt decoding, key/IV metadata validation, cross-slot identity and group
//! validation, checked counter-window resolution, and post-encode single-use commit helpers for
//! [`super`] (`CR-01`, `CR-07`).

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceipt,
};
use cipher_port::acceptance::CipherAcceptedOutputForms;
use cipher_port::declaration::{
    CipherCounterWindow, CipherDeclarationError, CipherInputSlot, CipherIvProduct,
    CipherIvReceiptParams, CipherIvView, CipherSliceReceiptParams, CipherSliceView,
    ResolveCipherCounterWindowParams,
};
use cipher_port::error::{CipherReceiptRefusalReason, CipherRecoveredSingleUseInputs};
use cipher_port::port::{CipherInput, CipherIvSlotInput, CipherKeySlotInput};
use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, PieceGroupKeyProductReceiptParams, PieceGroupKeyView,
    SingleUsePieceGroupKeyProductReceiptParams,
};
use protocol_products::compatibility_suite::PayloadCipherIv;
use protocol_products::piece_geometry::{DecodePieceGeometryReceiptParams, PieceGeometry};

use crate::declaration::{
    AES_256_CTR_IV_BYTES, AES_256_CTR_KEY_BYTES, AES_256_CTR_KEY_CUSTODY_CLASS,
    AES_256_CTR_KEY_MATERIAL_KIND, Aes256CtrDeclaration,
};
use crate::error::{
    Aes256CtrDeclarationErrorParams, Aes256CtrError, Aes256CtrErrorConstructorParams,
    Aes256CtrErrorReason,
};

use super::interface::{DecodedCipherInputs, InternalDecodedInputsReturn};

/// Post-encode committed single-use outputs moved into [`cipher_port::port::CipherOutput`].
pub(super) struct CommittedSingleUseOutputs {
    pub(super) committed_cipher_iv: Option<CipherIvProduct>,
    pub(super) initialization_vector_commit_receipt: Option<SingleUseCommitReceipt>,
    pub(super) piece_group_key_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Borrow-only receipt decoding across all four boundary input slots ahead of cross-slot checks.
pub(super) fn decode_all_slots(
    declaration: &Aes256CtrDeclaration,
    accepted_forms: &CipherAcceptedOutputForms,
    input: &CipherInput,
) -> InternalDecodedInputsReturn {
    let geometry = input
        .piece_geometry
        .decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: accepted_forms.accepted_piece_geometry_form,
        })
        .map_err(|err| Aes256CtrErrorReason::ReceiptRefusal {
            slot: CipherInputSlot::PieceGeometry,
            reason: CipherReceiptRefusalReason::PieceGeometry(err),
        })?
        .geometry;

    let iv_view = match &input.initialization_vector {
        CipherIvSlotInput::MultiUseDeployment(iv) => iv.decode_receipt(CipherIvReceiptParams {
            accepted_form: accepted_forms.accepted_iv_form,
        }),
        CipherIvSlotInput::SingleUseAllocation(single_use_iv) => {
            single_use_iv.decode_receipt(CipherIvReceiptParams {
                accepted_form: accepted_forms.accepted_iv_form,
            })
        }
    }
    .map_err(|err| Aes256CtrErrorReason::ReceiptRefusal {
        slot: CipherInputSlot::InitializationVector,
        reason: CipherReceiptRefusalReason::Declaration(err),
    })?;

    let key_view = match &input.piece_group_key {
        CipherKeySlotInput::MultiUseInMemory(key) => {
            key.decode_receipt(PieceGroupKeyProductReceiptParams {
                accepted_form: accepted_forms.accepted_piece_group_key_form,
            })
        }
        CipherKeySlotInput::SingleUseMoveOnly(single_use_key) => {
            single_use_key.decode_receipt(SingleUsePieceGroupKeyProductReceiptParams {
                accepted_form: accepted_forms.accepted_piece_group_key_form,
            })
        }
    }
    .map_err(|err| Aes256CtrErrorReason::ReceiptRefusal {
        slot: CipherInputSlot::PieceGroupKey,
        reason: CipherReceiptRefusalReason::CapsuleAndKeyForms(err),
    })?;

    if let Err(reason) = validate_decoded_key_and_iv_metadata(
        declaration,
        &key_view.key_material,
        iv_view.initialization_vector,
    ) {
        drop(key_view);
        return Err(reason);
    }

    let slice_view = input
        .input_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: accepted_forms.accepted_input_slice_form,
        })
        .map_err(|err| Aes256CtrErrorReason::ReceiptRefusal {
            slot: CipherInputSlot::InputSlice,
            reason: CipherReceiptRefusalReason::Declaration(err),
        })?;

    Ok(DecodedCipherInputs {
        geometry,
        iv_view,
        key_view,
        slice_view,
    })
}

/// Validates decoded `MemoryOnly` piece-group key custody metadata and exact `32`-byte key /
/// `8`-byte IV widths.
pub(super) fn validate_decoded_key_and_iv_metadata(
    declaration: &Aes256CtrDeclaration,
    key_material: &SecretWrapper,
    initialization_vector: PayloadCipherIv,
) -> Result<(), Aes256CtrErrorReason> {
    let secret_form = key_material.form_descriptor();
    let material_kind = secret_form.material_kind();
    let custody_class = secret_form.custody_class();
    if !declaration.admits_key_custody(material_kind, custody_class) {
        return Err(Aes256CtrErrorReason::ReceiptRefusal {
            slot: CipherInputSlot::PieceGroupKey,
            reason: CipherReceiptRefusalReason::PieceGroupKeySecretMetadataMismatch {
                expected_material_kind: AES_256_CTR_KEY_MATERIAL_KIND,
                received_material_kind: material_kind,
                expected_custody_class: AES_256_CTR_KEY_CUSTODY_CLASS,
                received_custody_class: custody_class,
            },
        });
    }
    let key_len = key_material.expose_secret_bytes().len();
    if key_len != AES_256_CTR_KEY_BYTES {
        return Err(Aes256CtrErrorReason::KeyLengthMismatch {
            expected_bytes: AES_256_CTR_KEY_BYTES,
            actual_bytes: key_len,
        });
    }
    let iv_len = initialization_vector.as_bytes().len();
    if iv_len != AES_256_CTR_IV_BYTES {
        return Err(Aes256CtrErrorReason::IvLengthMismatch {
            expected_bytes: AES_256_CTR_IV_BYTES,
            actual_bytes: iv_len,
        });
    }
    Ok(())
}

/// Validates cross-slot `DeploymentId` and `GroupIndex` agreement across IV, key, and slice views.
pub(super) fn validate_cross_slot_identities(
    iv_view: &CipherIvView,
    key_view: &PieceGroupKeyView,
    slice_view: &CipherSliceView,
) -> Result<(), Aes256CtrErrorReason> {
    if key_view.deployment_id != iv_view.deployment_id {
        return Err(Aes256CtrErrorReason::ReceiptRefusal {
            slot: CipherInputSlot::PieceGroupKey,
            reason: CipherReceiptRefusalReason::CrossSlotDeploymentIdMismatch {
                reference_slot: CipherInputSlot::InitializationVector,
                mismatched_slot: CipherInputSlot::PieceGroupKey,
                expected_deployment_id: iv_view.deployment_id.clone(),
                received_deployment_id: key_view.deployment_id.clone(),
            },
        });
    }
    if slice_view.deployment_id != iv_view.deployment_id {
        return Err(Aes256CtrErrorReason::ReceiptRefusal {
            slot: CipherInputSlot::InputSlice,
            reason: CipherReceiptRefusalReason::CrossSlotDeploymentIdMismatch {
                reference_slot: CipherInputSlot::InitializationVector,
                mismatched_slot: CipherInputSlot::InputSlice,
                expected_deployment_id: iv_view.deployment_id.clone(),
                received_deployment_id: slice_view.deployment_id.clone(),
            },
        });
    }
    if slice_view.group_index != key_view.group_index {
        return Err(Aes256CtrErrorReason::ReceiptRefusal {
            slot: CipherInputSlot::InputSlice,
            reason: CipherReceiptRefusalReason::CrossSlotGroupIndexMismatch {
                key_group_index: key_view.group_index,
                slice_group_index: slice_view.group_index,
            },
        });
    }
    Ok(())
}

/// Resolves and validates the non-wrapping `64/64` [`CipherCounterWindow`] and verifies initial
/// and terminal counter-block construction ahead of keystream application.
pub(super) fn resolve_and_validate_window(
    geometry: &PieceGeometry,
    initialization_vector: PayloadCipherIv,
    slice_view: &CipherSliceView,
) -> Result<CipherCounterWindow, CipherDeclarationError> {
    let slice_byte_length = u32::try_from(slice_view.slice_bytes.len())
        .map_err(|_| CipherDeclarationError::ArithmeticOverflow)?;
    let resolved_window = CipherCounterWindow::resolve(ResolveCipherCounterWindowParams {
        geometry,
        initialization_vector,
        group_index: slice_view.group_index,
        group_byte_offset: slice_view.group_byte_offset,
        slice_byte_length,
    })?;
    let validated_window = slice_view.validate_against_window(&resolved_window)?;
    let _ = validated_window.initial_counter_block()?;
    let last_offset = validated_window
        .block_count()
        .checked_sub(1)
        .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
    let _ = validated_window.counter_block_at(last_offset)?;
    Ok(validated_window)
}

/// Commits move-only single-use IV and piece-group key wrappers strictly after output slice
/// encoding succeeds, recovering every unconsumed wrapper intact by move on refusal.
pub(super) fn commit_single_use_inputs_with_mode(
    iv_slot: CipherIvSlotInput,
    key_slot: CipherKeySlotInput,
    commit_mode: SingleUseCommitMode,
) -> Result<CommittedSingleUseOutputs, Aes256CtrError> {
    let commit_params = SingleUseCommitParams { mode: commit_mode };
    let (committed_cipher_iv, initialization_vector_commit_receipt) = match iv_slot {
        CipherIvSlotInput::MultiUseDeployment(_) => (None, None),
        CipherIvSlotInput::SingleUseAllocation(single_use_iv) => {
            match single_use_iv.commit(commit_params) {
                Ok(outcome) => (Some(outcome.cipher_iv), Some(outcome.commit_receipt)),
                Err(commit_err) => {
                    let declaration_error = commit_err.reason().clone();
                    let unconsumed_iv = commit_err.into_unconsumed();
                    let unconsumed_key = match key_slot {
                        CipherKeySlotInput::MultiUseInMemory(_) => None,
                        CipherKeySlotInput::SingleUseMoveOnly(single_use_key) => {
                            Some(single_use_key)
                        }
                    };
                    return Err(Aes256CtrError::from_declaration_error(
                        Aes256CtrDeclarationErrorParams {
                            error: declaration_error,
                            unconsumed_inputs: CipherRecoveredSingleUseInputs {
                                piece_group_key: unconsumed_key,
                                initialization_vector: Some(unconsumed_iv),
                            },
                        },
                    ));
                }
            }
        }
    };

    let piece_group_key_commit_receipt = match key_slot {
        CipherKeySlotInput::MultiUseInMemory(_) => None,
        CipherKeySlotInput::SingleUseMoveOnly(single_use_key) => {
            match single_use_key.commit(commit_params) {
                Ok(receipt) => Some(receipt),
                Err(commit_err) => {
                    let reason = if let CapsuleAndKeyFormsError::SingleUseWrapper(err) =
                        commit_err.reason()
                    {
                        Aes256CtrErrorReason::SingleUseWrapper(*err)
                    } else {
                        Aes256CtrErrorReason::ReceiptRefusal {
                            slot: CipherInputSlot::PieceGroupKey,
                            reason: CipherReceiptRefusalReason::CapsuleAndKeyForms(
                                commit_err.reason().clone(),
                            ),
                        }
                    };
                    let unconsumed_key = commit_err.into_unconsumed();
                    return Err(Aes256CtrError::new(Aes256CtrErrorConstructorParams {
                        reason,
                        unconsumed_inputs: CipherRecoveredSingleUseInputs {
                            piece_group_key: Some(unconsumed_key),
                            initialization_vector: None,
                        },
                    }));
                }
            }
        }
    };

    Ok(CommittedSingleUseOutputs {
        committed_cipher_iv,
        initialization_vector_commit_receipt,
        piece_group_key_commit_receipt,
    })
}
