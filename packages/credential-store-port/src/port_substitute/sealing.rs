//! In-memory `KMAC256` wrapping-key sealing/unsealing, stage `InputFingerprintRecord` assembly, and non-secret witness/observed-slot framing for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, FencingToken, InputFingerprint, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, KeyedDigestParams, SecretWrapper,
    SecretWrapperConstructorParams,
};
use idempotency_store_port::declaration::{
    InputFingerprintRecord, InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
};
use protocol_products::deployment_identity::{PrincipalId, ProductKeyedDigestParams};
use subtle::ConstantTimeEq;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, CredentialStoreOperationPlan,
    CredentialStoreStagePlanParams, SlotTransitionOperationPlan, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId, WrappingKeyWidthClass,
};
use crate::port::{
    CredentialStoreInput, CredentialStoreSlotObservation, CredentialStoreSlotPresence,
    CredentialStoreSlotReceipt,
};
use crate::reconcile::{
    OBSERVED_ABSENT_SLOT_FACT_BYTE_LENGTH, OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH,
    SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH,
};

use super::interface::{
    CredentialStoreSubstituteMemberError, SUBSTITUTE_KEYSTORE_AUTH_TAG_BYTES,
    SUBSTITUTE_KEYSTORE_STREAM_CUSTOMIZATION, SUBSTITUTE_KEYSTORE_TAG_CUSTOMIZATION,
    SUBSTITUTE_STAGE_FINGERPRINT_CUSTOMIZATION,
};
use super::interface_contract::{
    InternalDigestReturn, InternalFingerprintRecordReturn, InternalSealedMaterialReturn,
    InternalUnsealedSecretReturn,
};
use super::interface_substitute::SealedKeystoreMaterial;

fn compute_principal_digest(
    seal_key: &SecretWrapper,
    keystore_namespace: &str,
    principal: &PrincipalId,
) -> InternalDigestReturn {
    principal
        .keyed_digest(ProductKeyedDigestParams {
            secret: seal_key,
            digest_key: seal_key.expose_secret_bytes(),
            context: keystore_namespace.as_bytes(),
        })
        .map_err(|err| CredentialStoreSubstituteMemberError::PrincipalReceiptDecode(Box::new(err)))
}

fn build_slot_seal_aad(
    keystore_namespace: &str,
    principal_digest: KeyedDigest,
    slot_id: WrappingKeySlotId,
    width: WrappingKeyWidthClass,
) -> Vec<u8> {
    let ns_bytes = keystore_namespace.as_bytes();
    let ns_len_u32 = u32::try_from(ns_bytes.len()).unwrap_or(u32::MAX);
    let mut aad = Vec::with_capacity(
        4_usize
            .saturating_add(ns_bytes.len())
            .saturating_add(KEYED_DIGEST_BYTE_LENGTH)
            .saturating_add(WRAPPING_KEY_SLOT_ID_BYTE_LENGTH)
            .saturating_add(1_usize),
    );
    aad.extend_from_slice(&ns_len_u32.to_le_bytes());
    aad.extend_from_slice(ns_bytes);
    aad.extend_from_slice(&principal_digest.bytes);
    aad.extend_from_slice(slot_id.as_bytes());
    aad.push(width.tag());
    aad
}

fn xor_with_slot_keystream(
    seal_key: &SecretWrapper,
    slot_id: WrappingKeySlotId,
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<(), CredentialStoreSubstituteMemberError> {
    let digest_key = seal_key.expose_secret_bytes();
    let mut block_counter: u64 = 0_u64;
    for chunk in buffer.chunks_mut(KEYED_DIGEST_BYTE_LENGTH) {
        let mut ctx = Vec::with_capacity(aad.len().saturating_add(8_usize));
        ctx.extend_from_slice(aad);
        ctx.extend_from_slice(&block_counter.to_le_bytes());
        let mut block = seal_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization: SUBSTITUTE_KEYSTORE_STREAM_CUSTOMIZATION,
                context: &ctx,
            })
            .map_err(
                |_| CredentialStoreSubstituteMemberError::KeystoreCipherIntegrityFailed {
                    slot_id: Box::new(slot_id),
                },
            )?;
        for (dst, &ks) in chunk.iter_mut().zip(block.bytes.iter()) {
            *dst ^= ks;
        }
        block.bytes.fill(0_u8);
        block_counter = block_counter.saturating_add(1_u64);
    }
    Ok(())
}

fn compute_slot_auth_tag(
    seal_key: &SecretWrapper,
    slot_id: WrappingKeySlotId,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; SUBSTITUTE_KEYSTORE_AUTH_TAG_BYTES], CredentialStoreSubstituteMemberError> {
    let mut ctx = Vec::with_capacity(aad.len().saturating_add(ciphertext.len()));
    ctx.extend_from_slice(aad);
    ctx.extend_from_slice(ciphertext);
    let digest = seal_key
        .keyed_digest(KeyedDigestParams {
            digest_key: seal_key.expose_secret_bytes(),
            customization: SUBSTITUTE_KEYSTORE_TAG_CUSTOMIZATION,
            context: &ctx,
        })
        .map_err(
            |_| CredentialStoreSubstituteMemberError::KeystoreCipherIntegrityFailed {
                slot_id: Box::new(slot_id),
            },
        )?;
    let mut tag = [0_u8; SUBSTITUTE_KEYSTORE_AUTH_TAG_BYTES];
    tag.copy_from_slice(&digest.bytes[..SUBSTITUTE_KEYSTORE_AUTH_TAG_BYTES]);
    Ok(tag)
}

pub(super) fn seal_wrapping_key_bytes(
    seal_key: &SecretWrapper,
    keystore_namespace: &str,
    principal: &PrincipalId,
    slot_id: WrappingKeySlotId,
    width: WrappingKeyWidthClass,
    plaintext_slice: &[u8],
) -> InternalSealedMaterialReturn {
    let principal_digest = compute_principal_digest(seal_key, keystore_namespace, principal)?;
    let aad = build_slot_seal_aad(keystore_namespace, principal_digest, slot_id, width);
    let mut buf = plaintext_slice.to_vec();
    xor_with_slot_keystream(seal_key, slot_id, &aad, &mut buf)?;
    let tag = compute_slot_auth_tag(seal_key, slot_id, &aad, &buf)?;
    let mut ciphertext_and_tag =
        Vec::with_capacity(buf.len().saturating_add(SUBSTITUTE_KEYSTORE_AUTH_TAG_BYTES));
    ciphertext_and_tag.extend_from_slice(&buf);
    ciphertext_and_tag.extend_from_slice(&tag);
    buf.fill(0_u8);
    Ok(SealedKeystoreMaterial { ciphertext_and_tag })
}

pub(super) fn unseal_wrapping_key_secret(
    seal_key: &SecretWrapper,
    keystore_namespace: &str,
    principal: &PrincipalId,
    slot_id: WrappingKeySlotId,
    width: WrappingKeyWidthClass,
    sealed: &SealedKeystoreMaterial,
) -> InternalUnsealedSecretReturn {
    let integrity_err = || CredentialStoreSubstituteMemberError::KeystoreCipherIntegrityFailed {
        slot_id: Box::new(slot_id),
    };
    let Some(cipher_len) = sealed
        .ciphertext_and_tag
        .len()
        .checked_sub(SUBSTITUTE_KEYSTORE_AUTH_TAG_BYTES)
    else {
        return Err(integrity_err());
    };
    if cipher_len != width.declared_byte_length() {
        return Err(integrity_err());
    }
    let Some((ciphertext, stored_tag)) = sealed.ciphertext_and_tag.split_at_checked(cipher_len)
    else {
        return Err(integrity_err());
    };
    let principal_digest = compute_principal_digest(seal_key, keystore_namespace, principal)?;
    let aad = build_slot_seal_aad(keystore_namespace, principal_digest, slot_id, width);
    let expected_tag = compute_slot_auth_tag(seal_key, slot_id, &aad, ciphertext)?;
    if !bool::from(stored_tag.ct_eq(&expected_tag)) {
        return Err(integrity_err());
    }
    let mut plaintext = ciphertext.to_vec();
    xor_with_slot_keystream(seal_key, slot_id, &aad, &mut plaintext)?;
    let secret_result = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: width.secret_form_descriptor(),
        secret_bytes: plaintext.clone(),
    })
    .map_err(CredentialStoreSubstituteMemberError::LoadedSecretConstruction);
    plaintext.fill(0_u8);
    secret_result
}

pub(super) fn build_stage_input_fingerprint_record(
    seal_key: &SecretWrapper,
    keystore_namespace: &str,
    plan_params: &CredentialStoreStagePlanParams,
    input: &CredentialStoreInput,
) -> InternalFingerprintRecordReturn {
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

    let mut secret_digests = vec![principal_digest];
    let mut slots = Vec::with_capacity(2_usize);
    let slot0 = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0_u16,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 256_usize,
        },
        slot_digest: principal_digest,
    })
    .map_err(|err| CredentialStoreSubstituteMemberError::OutcomeRecordAssembly(Box::new(err)))?;
    slots.push(slot0);

    if let Some(wrapping_key) = input.single_use_wrapping_key() {
        let key_digest = wrapping_key
            .keyed_digest(KeyedDigestParams {
                digest_key: seal_key.expose_secret_bytes(),
                customization: SUBSTITUTE_STAGE_FINGERPRINT_CUSTOMIZATION,
                context: &public_bytes,
            })
            .map_err(CredentialStoreSubstituteMemberError::WrappingKeyCustodyInspection)?;
        secret_digests.push(key_digest);
        let slot1 = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
            slot_index: 1_u16,
            slot_form: InputFingerprintSlotForm::SingleUseWrapperDigest {
                single_use_form: wrapping_key.form_descriptor(),
            },
            slot_digest: key_digest,
        })
        .map_err(|err| {
            CredentialStoreSubstituteMemberError::OutcomeRecordAssembly(Box::new(err))
        })?;
        slots.push(slot1);
    }

    let composite_fingerprint =
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: seal_key.expose_secret_bytes(),
            customization: SUBSTITUTE_STAGE_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &public_bytes,
            secret_digests: &secret_digests,
        })
        .map_err(CredentialStoreSubstituteMemberError::IdempotencyPrimitive)?;

    InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
        composite_fingerprint,
        slots,
    })
    .map_err(|err| CredentialStoreSubstituteMemberError::OutcomeRecordAssembly(Box::new(err)))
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
