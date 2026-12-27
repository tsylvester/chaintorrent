//! Stage input fingerprinting and data-only settled-receipt witness / observed-slot fact framing for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, FencingToken, InputFingerprint, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestParams, SecretWrapper};
use credential_store_port::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, CredentialStoreOperationPlan,
    CredentialStoreStagePlanParams, SlotTransitionOperationPlan, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId,
};
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreSlotObservation, CredentialStoreSlotPresence,
    CredentialStoreSlotReceipt,
};
use credential_store_port::reconcile::{
    OBSERVED_ABSENT_SLOT_FACT_BYTE_LENGTH, OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH,
    SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH,
};
use idempotency_store_port::declaration::{
    InputFingerprintRecord, InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
};

use crate::error::{WindowsDpapiBackendDetail, WindowsDpapiBackendFailureKind};

use super::dpapi_backend::compute_principal_digest;
use super::interface::WINDOWS_DPAPI_STAGE_FINGERPRINT_CUSTOMIZATION;

pub(super) fn build_stage_input_fingerprint_record(
    seal_key: &SecretWrapper,
    keystore_namespace: &str,
    plan_params: &CredentialStoreStagePlanParams,
    input: &CredentialStoreInput,
) -> Result<InputFingerprintRecord, WindowsDpapiBackendDetail> {
    let principal_digest =
        compute_principal_digest(seal_key, keystore_namespace, input.holder_principal())?;

    let mut public_bytes = Vec::with_capacity(
        keystore_namespace
            .len()
            .saturating_add(WRAPPING_KEY_SLOT_ID_BYTE_LENGTH.saturating_mul(2))
            .saturating_add(16_usize),
    );
    public_bytes.extend_from_slice(keystore_namespace.as_bytes());
    public_bytes.push(plan_params.operation_kind().tag());
    public_bytes.push(plan_params.expected_width().tag());
    public_bytes.push(plan_params.execution_scope().into_scope_kind().tag());
    public_bytes.extend_from_slice(plan_params.primary_target_slot_id().as_bytes());
    match plan_params.operation_plan() {
        CredentialStoreOperationPlan::SingleSlot(_) => {
            public_bytes.push(1_u8);
        }
        CredentialStoreOperationPlan::SlotTransition(transition) => {
            public_bytes.push(2_u8);
            match transition {
                SlotTransitionOperationPlan::RotateWrappingKey { slot_pair, .. } => {
                    public_bytes.extend_from_slice(slot_pair.origin_slot_id().as_bytes());
                }
                SlotTransitionOperationPlan::RetireWrappingKey { slot_pair, .. } => {
                    public_bytes.extend_from_slice(slot_pair.target_slot_id().as_bytes());
                }
            }
        }
    }

    let make_err = || WindowsDpapiBackendDetail {
        failure_kind: WindowsDpapiBackendFailureKind::ProtectDataFailed,
        slot_id: Some(plan_params.primary_target_slot_id()),
        expected_width: Some(plan_params.expected_width()),
        fencing_token: None,
        win32_error_code: None,
    };

    let mut secret_digests = vec![principal_digest];
    let mut slots = Vec::with_capacity(2_usize);
    let slot0 = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0_u16,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 256_usize,
        },
        slot_digest: principal_digest,
    })
    .map_err(|_| make_err())?;
    slots.push(slot0);

    if let Some(wrapping_key) = input.single_use_wrapping_key() {
        let key_digest = wrapping_key
            .keyed_digest(KeyedDigestParams {
                digest_key: seal_key.expose_secret_bytes(),
                customization: WINDOWS_DPAPI_STAGE_FINGERPRINT_CUSTOMIZATION,
                context: &public_bytes,
            })
            .map_err(|_| make_err())?;
        secret_digests.push(key_digest);
        let slot1 = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
            slot_index: 1_u16,
            slot_form: InputFingerprintSlotForm::SingleUseWrapperDigest {
                single_use_form: wrapping_key.form_descriptor(),
            },
            slot_digest: key_digest,
        })
        .map_err(|_| make_err())?;
        slots.push(slot1);
    }

    let composite_fingerprint =
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: seal_key.expose_secret_bytes(),
            customization: WINDOWS_DPAPI_STAGE_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &public_bytes,
            secret_digests: &secret_digests,
        })
        .map_err(|_| make_err())?;

    InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
        composite_fingerprint,
        slots,
    })
    .map_err(|_| make_err())
}

pub(super) fn encode_settled_slot_receipt_witness(
    record_version: SettlementOutcomeRecordVersion,
    receipt: &CredentialStoreSlotReceipt,
    settled_fencing_token: FencingToken,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH);
    bytes.push(record_version.tag());
    bytes.push(receipt.member_identifier().tag());
    bytes.push(receipt.operation_kind().tag());
    bytes.push(receipt.slot_subject().kind().tag());
    bytes.push(receipt.wrapping_key_width().tag());
    bytes.push(receipt.resulting_slot_state().tag());
    bytes.push(receipt.outcome_custody_mode().tag());
    bytes.extend_from_slice(&settled_fencing_token.sequence().to_le_bytes());
    bytes.extend_from_slice(receipt.primary_target_slot_id().as_bytes());
    match receipt.related_slot_id() {
        Some(related_slot_id) => {
            bytes.push(2_u8);
            bytes.extend_from_slice(related_slot_id.as_bytes());
        }
        None => {
            bytes.push(1_u8);
            bytes.extend_from_slice(&[0_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]);
        }
    }
    bytes
}

pub(super) fn encode_observed_slot_fact(
    record_version: SettlementOutcomeRecordVersion,
    member_identifier: CredentialStoreIdentifier,
    operation_kind: CredentialStoreOperationKind,
    target_slot_id: WrappingKeySlotId,
    observation: CredentialStoreSlotObservation,
) -> Vec<u8> {
    match observation {
        CredentialStoreSlotObservation::Absent => {
            let mut bytes = Vec::with_capacity(OBSERVED_ABSENT_SLOT_FACT_BYTE_LENGTH);
            bytes.push(record_version.tag());
            bytes.push(member_identifier.tag());
            bytes.push(operation_kind.tag());
            bytes.push(CredentialStoreSlotPresence::Absent.tag());
            bytes.extend_from_slice(target_slot_id.as_bytes());
            bytes
        }
        CredentialStoreSlotObservation::Occupied(slot) => {
            let mut bytes = Vec::with_capacity(OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH);
            bytes.push(record_version.tag());
            bytes.push(member_identifier.tag());
            bytes.push(operation_kind.tag());
            bytes.push(CredentialStoreSlotPresence::Occupied.tag());
            bytes.extend_from_slice(target_slot_id.as_bytes());
            bytes.push(slot.wrapping_key_width.tag());
            bytes.push(slot.lifecycle_state.tag());
            match slot.recorded_fencing_token {
                Some(token) => {
                    bytes.push(2_u8);
                    bytes.extend_from_slice(&token.sequence().to_le_bytes());
                }
                None => {
                    bytes.push(1_u8);
                    bytes.extend_from_slice(&0_u64.to_le_bytes());
                }
            }
            bytes
        }
    }
}
