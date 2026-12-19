//! Storage records and receipt/confirmation helpers for [`super::test_reference_store`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, build_keyed_digest};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUseCommitMode,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, build_single_use_commit_receipt,
};
use protocol_products::credential_forms::{
    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, IssuanceSecretFormDescriptor,
    IssuanceSecretProductReceiptParams, MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES,
    MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, EntitlementIdReceiptParams, IntervalIndexReceiptParams,
    PrincipalIdReceiptParams,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, ClaimVoucherReceiptParams,
    MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES, MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
    MAX_PQ_SIGNED_INTENT_ENCODED_BYTES, PQ_CLAIM_VOUCHER_ENCODED_BYTES, SignedIntentFormDescriptor,
    SignedIntentReceiptParams,
};

use crate::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecord, IdempotencyStoreIdentifier,
    InputFingerprintRecord, SagaRunProgressRecord, ServiceDeduplicationIdentity,
    SingleUseCustodySlot, SingleUseCustodySlotForm, SingleUseCustodyValue,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};
use crate::port::{
    CustodyCommitConfirmation, IdempotencyStoreInput, SettledOutputSlotClaimEntry,
    SettledOutputSlotStatus, SettledStageReplay,
};

pub(super) struct StoredStageEntry {
    pub(super) input_fingerprint: InputFingerprintRecord,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) active_token: FencingToken,
    pub(super) lease_expires_at: u64,
    pub(super) in_flight_inputs: Vec<SingleUseCustodySlot>,
    pub(super) settled_outcome: Option<IdempotencyOutcomeRecord>,
    pub(super) retention_expires_at: Option<u64>,
    pub(super) unclaimed_outputs: BTreeMap<u16, SingleUseCustodySlot>,
}

pub(super) struct StoredSagaEntry {
    pub(super) progress_record: SagaRunProgressRecord,
    pub(super) active_token: FencingToken,
}

#[derive(Default)]
pub(super) struct ReferenceStoreState {
    pub(super) stages: BTreeMap<(IdempotencyNamespace, StageIdempotencyKey), StoredStageEntry>,
    pub(super) sagas: BTreeMap<(IdempotencyNamespace, StageIdempotencyKey), StoredSagaEntry>,
}

pub(super) fn extract_input_slots(input: IdempotencyStoreInput) -> Vec<SingleUseCustodySlot> {
    match input {
        IdempotencyStoreInput::AcquireStageLease(req) => req.single_use_custody_inputs,
        IdempotencyStoreInput::SettleStageOutcome(req) => req.single_use_output_custody,
        IdempotencyStoreInput::ResumeStageByKey(_)
        | IdempotencyStoreInput::RenewStageLease(_)
        | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
        | IdempotencyStoreInput::CheckpointSagaRun(_)
        | IdempotencyStoreInput::ListLapsedRecords(_)
        | IdempotencyStoreInput::PurgeExpiredRecords(_) => Vec::new(),
    }
}

pub(super) fn receipt_err(
    target: OperationScopedReceiptSlot,
    slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    IdempotencyStoreError::from_pre_custody_receipt_refusal(PreCustodyReceiptRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
            ScopedReceiptFormRefusalParams {
                target,
                declaration_error: None,
            },
        ),
        unconsumed_single_use_slots: slots,
    })
}

pub(super) fn slot_valid_for_receipt(
    slot: &SingleUseCustodySlot,
    expected: SingleUseCustodySlotForm,
) -> bool {
    if slot.slot_form() != expected {
        return false;
    }
    match slot.borrow_value() {
        SingleUseCustodyValue::RawWrapper(w) => {
            if let SingleUseCustodySlotForm::RawWrapper(f) = expected {
                w.inspect_for_receipt(ReceiptInspectionParams { accepted_form: f })
                    .is_ok()
                    && w.expose_for_custody().is_ok()
            } else {
                false
            }
        }
        SingleUseCustodyValue::DeploymentAllocation(p) => {
            if let SingleUseCustodySlotForm::DeploymentAllocation(f) = expected {
                p.decode_receipt(DeploymentIdReceiptParams { accepted_form: f })
                    .is_ok()
            } else {
                false
            }
        }
        SingleUseCustodyValue::IssuanceSecret(p) => {
            if let SingleUseCustodySlotForm::IssuanceSecret(f) = expected {
                p.decode_receipt(IssuanceSecretProductReceiptParams { accepted_form: f })
                    .is_ok()
            } else {
                false
            }
        }
        SingleUseCustodyValue::SignedIntent(p) => {
            if let SingleUseCustodySlotForm::SignedIntent(f) = expected {
                p.decode_receipt(SignedIntentReceiptParams { accepted_form: f })
                    .is_ok()
            } else {
                false
            }
        }
        SingleUseCustodyValue::ClaimVoucher(p) => {
            if let SingleUseCustodySlotForm::ClaimVoucher(f) = expected {
                p.decode_receipt(ClaimVoucherReceiptParams { accepted_form: f })
                    .is_ok()
            } else {
                false
            }
        }
    }
}

pub(super) fn dedup_valid_for_receipt(dedup: &ServiceDeduplicationIdentity) -> bool {
    match dedup {
        ServiceDeduplicationIdentity::ChainIntent {
            acting_principal, ..
        }
        | ServiceDeduplicationIdentity::KeyRotation {
            acting_principal, ..
        } => acting_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: acting_principal.form_descriptor(),
            })
            .is_ok(),
        ServiceDeduplicationIdentity::RegistryDeployment {
            deployment_id,
            entitlement_id,
            interval_index,
            ..
        } => {
            deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: deployment_id.form_descriptor(),
                })
                .is_ok()
                && entitlement_id.as_ref().is_none_or(|ent| {
                    ent.decode_receipt(EntitlementIdReceiptParams {
                        accepted_form: ent.form_descriptor(),
                    })
                    .is_ok()
                })
                && interval_index.as_ref().is_none_or(|iv| {
                    iv.decode_receipt(IntervalIndexReceiptParams {
                        accepted_form: iv.form_descriptor(),
                    })
                    .is_ok()
                })
        }
        ServiceDeduplicationIdentity::ClaimVoucher { .. }
        | ServiceDeduplicationIdentity::MerkleArtifact { .. }
        | ServiceDeduplicationIdentity::HostResource { .. } => true,
    }
}

const fn single_use_form_for_slot(slot_form: SingleUseCustodySlotForm) -> SingleUseFormDescriptor {
    match slot_form {
        SingleUseCustodySlotForm::RawWrapper(form) => form,
        SingleUseCustodySlotForm::DeploymentAllocation(form) => form.single_use_form_descriptor(),
        SingleUseCustodySlotForm::IssuanceSecret(form) => {
            let declared_byte_length = match form {
                IssuanceSecretFormDescriptor::C12MpCat5Asset
                | IssuanceSecretFormDescriptor::C12MpCat3Asset => {
                    MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES
                }
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset
                | IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement
                | IssuanceSecretFormDescriptor::BonehBoyenBn254Asset
                | IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => {
                    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES
                }
                IssuanceSecretFormDescriptor::AlternativeDDualEntitlement => {
                    MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES
                }
            };
            form.identity_scope().to_single_use_form_descriptor(
                SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length,
                },
            )
        }
        SingleUseCustodySlotForm::SignedIntent(form) => {
            let declared_byte_length = match form {
                SignedIntentFormDescriptor::EvmEip712 => MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
                SignedIntentFormDescriptor::PqNativeMlDsa87 => MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
            };
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length,
            }
        }
        SingleUseCustodySlotForm::ClaimVoucher(form) => {
            let declared_byte_length = match form {
                ClaimVoucherFormDescriptor::BaseDualSigned => {
                    MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES
                }
                ClaimVoucherFormDescriptor::PqPureMlDsa87 => PQ_CLAIM_VOUCHER_ENCODED_BYTES,
            };
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length,
            }
        }
    }
}

pub(super) fn make_confirmation(
    slot_index: u16,
    slot_form: SingleUseCustodySlotForm,
) -> CustodyCommitConfirmation {
    CustodyCommitConfirmation {
        slot_index,
        slot_form,
        payload_digest: build_keyed_digest(Default::default()),
        commit_receipt: build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(single_use_form_for_slot(slot_form)),
            commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
        }),
        encrypted_at_rest: slot_form.requires_at_rest_encryption(),
    }
}

pub(super) fn build_replay_payload(
    entry: &StoredStageEntry,
    record: IdempotencyOutcomeRecord,
) -> SettledStageReplay {
    let statuses = record
        .output_slot_declarations()
        .iter()
        .copied()
        .map(|declaration| {
            let status = if !declaration.custody_mode().is_single_use() {
                SettledOutputSlotStatus::MultiUseAvailable
            } else if entry
                .unclaimed_outputs
                .contains_key(&declaration.slot_index())
            {
                SettledOutputSlotStatus::SingleUseUnclaimed
            } else {
                SettledOutputSlotStatus::SingleUseAlreadyClaimed
            };
            SettledOutputSlotClaimEntry {
                declaration,
                status,
            }
        })
        .collect();
    SettledStageReplay {
        outcome_record: record,
        retention_expires_at_unix_millis: entry.retention_expires_at.unwrap_or(1_700_086_400_000),
        output_slot_statuses: statuses,
    }
}
