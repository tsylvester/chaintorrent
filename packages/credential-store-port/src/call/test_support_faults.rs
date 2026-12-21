//! Fault-injected output mutator for [`super::test_support_port`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, DistinctWrappingKeySlotPair,
    DistinctWrappingKeySlotPairParams, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId,
    WrappingKeySlotIdConstructorParams, WrappingKeyWidthClass,
};
use crate::port::{
    CredentialStoreOutput, CredentialStoreOutputConstructorParams, CredentialStorePortParams,
    CredentialStoreSlotReceipt, CredentialStoreSlotReceiptConstructorParams,
    CredentialStoreSlotSubject, LoadWrappingKeyReceiptParams, LoadedWrappingKeyOutputParams,
    SingleSlotIrreversibleOperationKind, SingleSlotIrreversibleReceiptParams,
};

use super::test_support_port::TestKeystoreFault;

pub(super) fn apply_output_fault(
    fault: &TestKeystoreFault,
    params: &CredentialStorePortParams,
    normal: CredentialStoreOutput,
) -> CredentialStoreOutput {
    let receipt = normal.slot_receipt().clone();
    match fault {
        TestKeystoreFault::EmitOutputWrongCustodyOrLoadedKey => {
            if receipt.operation_kind() == CredentialStoreOperationKind::LoadWrappingKey {
                return CredentialStoreOutput::new_single_slot_irreversible(
                    SingleSlotIrreversibleReceiptParams {
                        member_identifier: receipt.member_identifier(),
                        holder_principal: receipt.holder_principal().clone(),
                        operation: SingleSlotIrreversibleOperationKind::FinalizeWrappingKey,
                        target_slot_id: receipt.primary_target_slot_id(),
                        wrapping_key_width: receipt.wrapping_key_width(),
                        settled_fencing_token: FencingToken::initial(),
                    },
                );
            }
            let Ok(secret) = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: receipt.wrapping_key_width().secret_form_descriptor(),
                secret_bytes: vec![0x77_u8; receipt.wrapping_key_width().declared_byte_length()],
            }) else {
                return normal;
            };
            CredentialStoreOutput::try_new_load(LoadedWrappingKeyOutputParams {
                receipt_params: LoadWrappingKeyReceiptParams {
                    member_identifier: receipt.member_identifier(),
                    holder_principal: receipt.holder_principal().clone(),
                    target_slot_id: receipt.primary_target_slot_id(),
                    wrapping_key_width: receipt.wrapping_key_width(),
                },
                loaded_wrapping_key: secret,
            })
            .unwrap_or(normal)
        }
        TestKeystoreFault::EmitOutputWrongWidth => {
            let other_width = match receipt.wrapping_key_width() {
                WrappingKeyWidthClass::Bits256 => WrappingKeyWidthClass::Bits512,
                WrappingKeyWidthClass::Bits512 => WrappingKeyWidthClass::Bits256,
            };
            match receipt.operation_kind() {
                CredentialStoreOperationKind::LoadWrappingKey => {
                    let Ok(secret) = SecretWrapper::try_new(SecretWrapperConstructorParams {
                        form_descriptor: other_width.secret_form_descriptor(),
                        secret_bytes: vec![0x55_u8; other_width.declared_byte_length()],
                    }) else {
                        return normal;
                    };
                    CredentialStoreOutput::try_new_load(LoadedWrappingKeyOutputParams {
                        receipt_params: LoadWrappingKeyReceiptParams {
                            member_identifier: receipt.member_identifier(),
                            holder_principal: receipt.holder_principal().clone(),
                            target_slot_id: receipt.primary_target_slot_id(),
                            wrapping_key_width: other_width,
                        },
                        loaded_wrapping_key: secret,
                    })
                    .unwrap_or(normal)
                }
                CredentialStoreOperationKind::StoreWrappingKey
                | CredentialStoreOperationKind::FinalizeWrappingKey
                | CredentialStoreOperationKind::CompensateWrappingKey
                | CredentialStoreOperationKind::RotateWrappingKey
                | CredentialStoreOperationKind::RetireWrappingKey => {
                    let Ok(bad_receipt) = CredentialStoreSlotReceipt::try_new(
                        CredentialStoreSlotReceiptConstructorParams {
                            member_identifier: receipt.member_identifier(),
                            holder_principal: receipt.holder_principal().clone(),
                            operation_kind: receipt.operation_kind(),
                            slot_subject: receipt.slot_subject(),
                            wrapping_key_width: other_width,
                            resulting_slot_state: receipt.resulting_slot_state(),
                            outcome_custody_mode: receipt.outcome_custody_mode(),
                            settled_fencing_token: receipt.settled_fencing_token(),
                        },
                    ) else {
                        return normal;
                    };
                    CredentialStoreOutput::try_new(CredentialStoreOutputConstructorParams {
                        slot_receipt: bad_receipt,
                        loaded_wrapping_key: None,
                    })
                    .unwrap_or(normal)
                }
            }
        }
        TestKeystoreFault::EmitOutputWrongMemberIdentifier(wrong_id) => {
            rebuild_output_with_receipt_override(normal, Some(*wrong_id), None, None, None)
        }
        TestKeystoreFault::EmitOutputWrongOperationKind => {
            let wrong_op = match params.stage_plan_params.operation_kind() {
                CredentialStoreOperationKind::StoreWrappingKey => {
                    CredentialStoreOperationKind::RotateWrappingKey
                }
                CredentialStoreOperationKind::RotateWrappingKey => {
                    CredentialStoreOperationKind::StoreWrappingKey
                }
                CredentialStoreOperationKind::LoadWrappingKey
                | CredentialStoreOperationKind::FinalizeWrappingKey
                | CredentialStoreOperationKind::CompensateWrappingKey
                | CredentialStoreOperationKind::RetireWrappingKey => return normal,
            };
            let wrong_subject = match wrong_op {
                CredentialStoreOperationKind::RotateWrappingKey => {
                    let Ok(other_slot) =
                        WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
                            bytes: [0xFE_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
                        })
                    else {
                        return normal;
                    };
                    let Ok(pair) =
                        DistinctWrappingKeySlotPair::try_new(DistinctWrappingKeySlotPairParams {
                            origin_slot_id: other_slot,
                            target_slot_id: receipt.primary_target_slot_id(),
                        })
                    else {
                        return normal;
                    };
                    CredentialStoreSlotSubject::Rotation { slot_pair: pair }
                }
                CredentialStoreOperationKind::StoreWrappingKey
                | CredentialStoreOperationKind::LoadWrappingKey
                | CredentialStoreOperationKind::FinalizeWrappingKey
                | CredentialStoreOperationKind::CompensateWrappingKey
                | CredentialStoreOperationKind::RetireWrappingKey => {
                    CredentialStoreSlotSubject::SingleSlot {
                        target_slot_id: receipt.primary_target_slot_id(),
                    }
                }
            };
            rebuild_output_with_receipt_override(
                normal,
                None,
                Some((wrong_op, wrong_subject)),
                None,
                None,
            )
        }
        TestKeystoreFault::EmitOutputWrongHolderPrincipal(wrong_principal) => {
            rebuild_output_with_receipt_override(
                normal,
                None,
                None,
                Some(wrong_principal.clone()),
                None,
            )
        }
        TestKeystoreFault::EmitOutputWrongPrimarySlot(wrong_slot) => {
            let wrong_subject = match receipt.slot_subject() {
                CredentialStoreSlotSubject::SingleSlot { .. } => {
                    CredentialStoreSlotSubject::SingleSlot {
                        target_slot_id: *wrong_slot,
                    }
                }
                CredentialStoreSlotSubject::Rotation { slot_pair } => {
                    let Ok(pair) =
                        DistinctWrappingKeySlotPair::try_new(DistinctWrappingKeySlotPairParams {
                            origin_slot_id: slot_pair.origin_slot_id(),
                            target_slot_id: *wrong_slot,
                        })
                    else {
                        return normal;
                    };
                    CredentialStoreSlotSubject::Rotation { slot_pair: pair }
                }
                CredentialStoreSlotSubject::Retirement { slot_pair } => {
                    let Ok(pair) =
                        DistinctWrappingKeySlotPair::try_new(DistinctWrappingKeySlotPairParams {
                            origin_slot_id: *wrong_slot,
                            target_slot_id: slot_pair.target_slot_id(),
                        })
                    else {
                        return normal;
                    };
                    CredentialStoreSlotSubject::Retirement { slot_pair: pair }
                }
            };
            rebuild_output_with_receipt_override(normal, None, None, None, Some(wrong_subject))
        }
        TestKeystoreFault::EmitOutputWrongRelatedSlot(wrong_related) => {
            let Some(rel_slot) = wrong_related else {
                return normal;
            };
            let wrong_subject = match receipt.slot_subject() {
                CredentialStoreSlotSubject::Rotation { slot_pair } => {
                    let Ok(pair) =
                        DistinctWrappingKeySlotPair::try_new(DistinctWrappingKeySlotPairParams {
                            origin_slot_id: *rel_slot,
                            target_slot_id: slot_pair.target_slot_id(),
                        })
                    else {
                        return normal;
                    };
                    CredentialStoreSlotSubject::Rotation { slot_pair: pair }
                }
                CredentialStoreSlotSubject::Retirement { slot_pair } => {
                    let Ok(pair) =
                        DistinctWrappingKeySlotPair::try_new(DistinctWrappingKeySlotPairParams {
                            origin_slot_id: slot_pair.origin_slot_id(),
                            target_slot_id: *rel_slot,
                        })
                    else {
                        return normal;
                    };
                    CredentialStoreSlotSubject::Retirement { slot_pair: pair }
                }
                CredentialStoreSlotSubject::SingleSlot { .. } => return normal,
            };
            rebuild_output_with_receipt_override(normal, None, None, None, Some(wrong_subject))
        }
        TestKeystoreFault::CorruptLoadedWrappingKeyBytes => {
            if receipt.operation_kind() != CredentialStoreOperationKind::LoadWrappingKey {
                return normal;
            }
            let Ok(bad_secret) = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: receipt.wrapping_key_width().secret_form_descriptor(),
                secret_bytes: vec![0x99_u8; receipt.wrapping_key_width().declared_byte_length()],
            }) else {
                return normal;
            };
            CredentialStoreOutput::try_new(CredentialStoreOutputConstructorParams {
                slot_receipt: receipt,
                loaded_wrapping_key: Some(bad_secret),
            })
            .unwrap_or(normal)
        }
        TestKeystoreFault::None
        | TestKeystoreFault::MemberPreEffectError(_)
        | TestKeystoreFault::AcceptUnauthorizedOrMalformedPrincipal
        | TestKeystoreFault::WrongDispositionOnPrincipalRefusal
        | TestKeystoreFault::DropUnconsumedSingleUseOnPrincipalRefusal => normal,
    }
}

fn rebuild_output_with_receipt_override(
    normal: CredentialStoreOutput,
    member_override: Option<CredentialStoreIdentifier>,
    op_override: Option<(CredentialStoreOperationKind, CredentialStoreSlotSubject)>,
    principal_override: Option<PrincipalId>,
    subject_override: Option<CredentialStoreSlotSubject>,
) -> CredentialStoreOutput {
    let fallback = normal.clone();
    let parts = normal.into_parts();
    let old = parts.slot_receipt;
    let (operation_kind, default_subject) = match op_override {
        Some((op, subj)) => (op, subj),
        None => (old.operation_kind(), old.slot_subject()),
    };
    let slot_subject = subject_override.unwrap_or(default_subject);
    let Ok(new_receipt) =
        CredentialStoreSlotReceipt::try_new(CredentialStoreSlotReceiptConstructorParams {
            member_identifier: member_override.unwrap_or_else(|| old.member_identifier()),
            holder_principal: principal_override.unwrap_or_else(|| old.holder_principal().clone()),
            operation_kind,
            slot_subject,
            wrapping_key_width: old.wrapping_key_width(),
            resulting_slot_state: operation_kind.resulting_slot_state(),
            outcome_custody_mode: operation_kind.output_custody_mode(),
            settled_fencing_token: old.settled_fencing_token(),
        })
    else {
        return fallback;
    };
    CredentialStoreOutput::try_new(CredentialStoreOutputConstructorParams {
        slot_receipt: new_receipt,
        loaded_wrapping_key: parts.loaded_wrapping_key,
    })
    .unwrap_or(fallback)
}
