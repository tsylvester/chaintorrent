//! `KMAC256` at-rest custody encryption, constant-time `16`-byte tag verification, in-place `0_u8` scrubbing, durable custody commit, and slot reconstruction for [`super`].

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, KeyedDigestParams, SecretWrapper,
    SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::credential_forms::{
    IssuanceSecretProduct, IssuanceSecretProductConstructorParams,
    IssuanceSecretProductReceiptParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdReceiptParams, DeploymentIdView, SingleUseDeploymentId,
    SingleUseDeploymentIdConstructorParams,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParams, ClaimVoucherProduct, ClaimVoucherReceiptParams,
    SignedIntentConstructorParams, SignedIntentProduct, SignedIntentReceiptParams,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    CustodyEligibleProtocolProduct, CustodyStorageEnvelope, EncryptedCustodySlotRecord,
    EncryptedCustodySlotRecordConstructorParams, ProtocolProductCustodySlotParams,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue,
};
use crate::port::CustodyCommitConfirmation;

use super::custody_views::{
    decode_claim_voucher_view, decode_issuance_secret_view, decode_signed_intent_view,
    encode_claim_voucher_view, encode_issuance_secret_view, encode_signed_intent_view,
};
use super::interface::{
    IdempotencyStoreSubstituteMemberError, SUBSTITUTE_AT_REST_AUTH_TAG_BYTES,
    SUBSTITUTE_AT_REST_STREAM_CUSTOMIZATION, SUBSTITUTE_AT_REST_TAG_CUSTOMIZATION,
    SUBSTITUTE_CUSTODY_DIGEST_CUSTOMIZATION,
};
use super::interface_contract::{
    InternalBytesDecodeReturn, InternalCustodyDecodeReturn, InternalCustodyPersistReturn,
    PersistedCustodyBatch,
};
use super::interface_substitute::PersistedCustodySlot;

const KMAC_CHUNK_BYTES: usize = 32_768;

fn kmac_folded_digest(
    wrapping_key: &SecretWrapper,
    customization: &[u8],
    header: &[u8],
    data: &[u8],
    slot_index: u16,
) -> Result<KeyedDigest, IdempotencyStoreSubstituteMemberError> {
    let err = || IdempotencyStoreSubstituteMemberError::CustodyCipherIntegrityFailed { slot_index };
    let digest_key = wrapping_key.expose_secret_bytes();
    let mut running = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    let mut chunk_index: u32 = 0;

    if data.is_empty() {
        let mut ctx = Vec::with_capacity(header.len().saturating_add(4));
        ctx.extend_from_slice(header);
        ctx.extend_from_slice(&0_u32.to_le_bytes());
        return wrapping_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization,
                context: &ctx,
            })
            .map_err(|_| err());
    }

    for chunk in data.chunks(KMAC_CHUNK_BYTES) {
        let mut ctx = Vec::with_capacity(
            header
                .len()
                .saturating_add(KEYED_DIGEST_BYTE_LENGTH)
                .saturating_add(4)
                .saturating_add(chunk.len()),
        );
        ctx.extend_from_slice(header);
        ctx.extend_from_slice(&chunk_index.to_le_bytes());
        ctx.extend_from_slice(&running);
        ctx.extend_from_slice(chunk);
        let digest = wrapping_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization,
                context: &ctx,
            })
            .map_err(|_| err())?;
        running = digest.bytes;
        chunk_index = chunk_index.saturating_add(1);
    }
    Ok(KeyedDigest { bytes: running })
}

fn build_slot_aad(slot_index: u16, nonce_counter: u64) -> [u8; 10] {
    let mut aad = [0_u8; 10];
    aad[0..2].copy_from_slice(&slot_index.to_le_bytes());
    aad[2..10].copy_from_slice(&nonce_counter.to_le_bytes());
    aad
}

fn xor_with_kmac_stream(
    wrapping_key: &SecretWrapper,
    slot_index: u16,
    nonce_counter: u64,
    buffer: &mut [u8],
) -> Result<(), IdempotencyStoreSubstituteMemberError> {
    let err = || IdempotencyStoreSubstituteMemberError::CustodyCipherIntegrityFailed { slot_index };
    let digest_key = wrapping_key.expose_secret_bytes();
    let mut block_counter: u64 = 0;
    for chunk in buffer.chunks_mut(KEYED_DIGEST_BYTE_LENGTH) {
        let mut ctx = [0_u8; 18];
        ctx[0..2].copy_from_slice(&slot_index.to_le_bytes());
        ctx[2..10].copy_from_slice(&nonce_counter.to_le_bytes());
        ctx[10..18].copy_from_slice(&block_counter.to_le_bytes());
        let stream_block = wrapping_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization: SUBSTITUTE_AT_REST_STREAM_CUSTOMIZATION,
                context: &ctx,
            })
            .map_err(|_| err())?;
        for (dst, &ks) in chunk.iter_mut().zip(stream_block.bytes.iter()) {
            *dst ^= ks;
        }
        block_counter = block_counter.saturating_add(1);
    }
    Ok(())
}

fn encrypt_custody_bytes(
    wrapping_key: &SecretWrapper,
    slot_index: u16,
    slot_form: SingleUseCustodySlotForm,
    nonce_counter: u64,
    mut plaintext: Vec<u8>,
) -> InternalBytesDecodeReturn {
    xor_with_kmac_stream(wrapping_key, slot_index, nonce_counter, &mut plaintext)?;
    let aad = build_slot_aad(slot_index, nonce_counter);
    let tag_digest = kmac_folded_digest(
        wrapping_key,
        SUBSTITUTE_AT_REST_TAG_CUSTOMIZATION,
        &aad,
        &plaintext,
        slot_index,
    )?;
    let mut out = Vec::with_capacity(
        plaintext
            .len()
            .saturating_add(SUBSTITUTE_AT_REST_AUTH_TAG_BYTES),
    );
    out.extend_from_slice(&plaintext);
    out.extend_from_slice(&tag_digest.bytes[..SUBSTITUTE_AT_REST_AUTH_TAG_BYTES]);
    plaintext.fill(0_u8);
    let payload_digest = kmac_folded_digest(
        wrapping_key,
        SUBSTITUTE_CUSTODY_DIGEST_CUSTOMIZATION,
        &aad,
        &out,
        slot_index,
    )?;
    let _validated =
        EncryptedCustodySlotRecord::try_new(EncryptedCustodySlotRecordConstructorParams {
            slot_index,
            slot_form,
            storage_envelope: CustodyStorageEnvelope::AtRestEncryptedCiphertext {
                ciphertext_bytes: out.clone(),
            },
            payload_digest,
        })
        .map_err(|_| {
            IdempotencyStoreSubstituteMemberError::CustodyCipherIntegrityFailed { slot_index }
        })?;
    Ok(out)
}

fn decrypt_custody_bytes(
    wrapping_key: &SecretWrapper,
    persisted: &PersistedCustodySlot,
) -> InternalBytesDecodeReturn {
    let slot_index = persisted.slot_index;
    let err = || IdempotencyStoreSubstituteMemberError::CustodyCipherIntegrityFailed { slot_index };
    let Some(ciphertext_len) = persisted
        .persisted_bytes
        .len()
        .checked_sub(SUBSTITUTE_AT_REST_AUTH_TAG_BYTES)
    else {
        return Err(err());
    };
    let Some((ciphertext, stored_tag)) = persisted.persisted_bytes.split_at_checked(ciphertext_len)
    else {
        return Err(err());
    };
    let aad = build_slot_aad(slot_index, persisted.nonce_counter);
    let expected_digest = kmac_folded_digest(
        wrapping_key,
        SUBSTITUTE_AT_REST_TAG_CUSTOMIZATION,
        &aad,
        ciphertext,
        slot_index,
    )?;
    let expected_tag = &expected_digest.bytes[..SUBSTITUTE_AT_REST_AUTH_TAG_BYTES];
    if !bool::from(stored_tag.ct_eq(expected_tag)) {
        return Err(err());
    }
    let mut plaintext = ciphertext.to_vec();
    xor_with_kmac_stream(
        wrapping_key,
        slot_index,
        persisted.nonce_counter,
        &mut plaintext,
    )?;
    Ok(plaintext)
}

pub(super) fn scrub_persisted_slot(slot: &mut PersistedCustodySlot) -> bool {
    let was_encrypted = slot.encrypted_at_rest;
    slot.persisted_bytes.fill(0_u8);
    slot.persisted_bytes.clear();
    was_encrypted
}

pub(super) fn scrub_persisted_slots(slots: &mut Vec<PersistedCustodySlot>) -> u32 {
    let mut erased: u32 = 0;
    for slot in slots.iter_mut() {
        if scrub_persisted_slot(slot) {
            erased = erased.saturating_add(1);
        }
    }
    slots.clear();
    erased
}

pub(super) fn persist_custody_slots(
    wrapping_key: &SecretWrapper,
    next_cipher_nonce: &mut u64,
    slots: Vec<SingleUseCustodySlot>,
) -> InternalCustodyPersistReturn {
    let mut persisted_slots = Vec::with_capacity(slots.len());
    let mut confirmations = Vec::with_capacity(slots.len());

    for slot in slots {
        let slot_index = slot.slot_index();
        let slot_form = slot.slot_form();
        let encrypted_at_rest = slot_form.requires_at_rest_encryption();
        let nonce_counter = *next_cipher_nonce;
        *next_cipher_nonce = next_cipher_nonce.saturating_add(1);
        let aad = build_slot_aad(slot_index, nonce_counter);
        let commit_params = SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        };
        let err =
            || IdempotencyStoreSubstituteMemberError::CustodyCipherIntegrityFailed { slot_index };

        let (mut plaintext, digest_source_bytes, commit_receipt) = match slot.into_value() {
            SingleUseCustodyValue::RawWrapper(wrapper) => {
                let exposed = wrapper.expose_for_custody().map_err(|_| err())?.to_vec();
                let digest_copy = exposed.clone();
                let receipt = wrapper.commit(commit_params).map_err(|_| err())?;
                (exposed, digest_copy, receipt)
            }
            SingleUseCustodyValue::DeploymentAllocation(product) => {
                let view = product
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: product.form_descriptor(),
                    })
                    .map_err(|_| err())?;
                let bytes = view.bytes.to_vec();
                let digest_copy = bytes.clone();
                let outcome = product.commit(commit_params).map_err(|_| err())?;
                (bytes, digest_copy, outcome.commit_receipt)
            }
            SingleUseCustodyValue::IssuanceSecret(product) => {
                let exposed = product.expose_for_custody().map_err(|_| err())?.to_vec();
                let view = product
                    .decode_receipt(IssuanceSecretProductReceiptParams {
                        accepted_form: product.form_descriptor(),
                    })
                    .map_err(|_| err())?;
                let encoded_view = encode_issuance_secret_view(&view, slot_index)?;
                let receipt = product.commit(commit_params).map_err(|_| err())?;
                (encoded_view, exposed, receipt)
            }
            SingleUseCustodyValue::SignedIntent(product) => {
                let exposed = product.expose_for_custody().map_err(|_| err())?.to_vec();
                let view = product
                    .decode_receipt(SignedIntentReceiptParams {
                        accepted_form: product.form_descriptor(),
                    })
                    .map_err(|_| err())?;
                let encoded_view = encode_signed_intent_view(&view, slot_index)?;
                let receipt = product.commit(commit_params).map_err(|_| err())?;
                (encoded_view, exposed, receipt)
            }
            SingleUseCustodyValue::ClaimVoucher(product) => {
                let exposed = product.expose_for_custody().map_err(|_| err())?.to_vec();
                let view = product
                    .decode_receipt(ClaimVoucherReceiptParams {
                        accepted_form: product.form_descriptor(),
                    })
                    .map_err(|_| err())?;
                let encoded_view = encode_claim_voucher_view(&view, slot_index)?;
                let receipt = product.commit(commit_params).map_err(|_| err())?;
                (encoded_view, exposed, receipt)
            }
        };

        let payload_digest = kmac_folded_digest(
            wrapping_key,
            SUBSTITUTE_CUSTODY_DIGEST_CUSTOMIZATION,
            &aad,
            &digest_source_bytes,
            slot_index,
        )?;
        let persisted_bytes = if encrypted_at_rest {
            encrypt_custody_bytes(
                wrapping_key,
                slot_index,
                slot_form,
                nonce_counter,
                plaintext,
            )?
        } else {
            let mut moved = Vec::new();
            std::mem::swap(&mut moved, &mut plaintext);
            moved
        };

        persisted_slots.push(PersistedCustodySlot {
            slot_index,
            slot_form,
            encrypted_at_rest,
            nonce_counter,
            persisted_bytes,
        });
        confirmations.push(CustodyCommitConfirmation {
            slot_index,
            slot_form,
            payload_digest,
            commit_receipt,
            encrypted_at_rest,
        });
    }
    Ok(PersistedCustodyBatch {
        persisted_slots,
        confirmations,
    })
}

fn decode_reconstructed_custody_slot(
    persisted: &PersistedCustodySlot,
    plaintext: &mut Vec<u8>,
) -> InternalCustodyDecodeReturn {
    let slot_index = persisted.slot_index;
    let err = || IdempotencyStoreSubstituteMemberError::CustodyCipherIntegrityFailed { slot_index };
    match persisted.slot_form {
        SingleUseCustodySlotForm::RawWrapper(single_use_form) => {
            let material = match single_use_form {
                SingleUseFormDescriptor::Unscoped { secret_form }
                | SingleUseFormDescriptor::AssetScoped { secret_form }
                | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
                    let mut owned = Vec::new();
                    std::mem::swap(&mut owned, plaintext);
                    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                        form_descriptor: secret_form,
                        secret_bytes: owned,
                    })
                    .map_err(|_| err())?;
                    SingleUseMaterial::Secret(secret)
                }
                SingleUseFormDescriptor::PublicUnscoped { .. } => {
                    let mut owned = Vec::new();
                    std::mem::swap(&mut owned, plaintext);
                    SingleUseMaterial::Public(owned)
                }
            };
            let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: single_use_form,
                material,
            })
            .map_err(|_| err())?;
            SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
                slot_index,
                slot_form: persisted.slot_form,
                value: SingleUseCustodyValue::RawWrapper(wrapper),
            })
            .map_err(|_| err())
        }
        SingleUseCustodySlotForm::DeploymentAllocation(form_descriptor) => {
            if plaintext.len() != BYTES64_IDENTIFIER_BYTES {
                return Err(err());
            }
            let mut bytes = [0_u8; BYTES64_IDENTIFIER_BYTES];
            bytes.copy_from_slice(plaintext);
            let product = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
                form_descriptor,
                view: DeploymentIdView { bytes },
            })
            .map_err(|_| err())?;
            Ok(SingleUseCustodySlot::from_protocol_product(
                ProtocolProductCustodySlotParams {
                    slot_index,
                    product: CustodyEligibleProtocolProduct::DeploymentAllocation(product),
                },
            ))
        }
        SingleUseCustodySlotForm::IssuanceSecret(form_descriptor) => {
            let view = decode_issuance_secret_view(form_descriptor, plaintext, slot_index)?;
            let product = IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
                form_descriptor,
                view,
            })
            .map_err(|_| err())?;
            Ok(SingleUseCustodySlot::from_protocol_product(
                ProtocolProductCustodySlotParams {
                    slot_index,
                    product: CustodyEligibleProtocolProduct::IssuanceSecret(product),
                },
            ))
        }
        SingleUseCustodySlotForm::SignedIntent(form_descriptor) => {
            let view = decode_signed_intent_view(form_descriptor, plaintext, slot_index)?;
            let product = SignedIntentProduct::try_new(SignedIntentConstructorParams {
                form_descriptor,
                view,
            })
            .map_err(|_| err())?;
            Ok(SingleUseCustodySlot::from_protocol_product(
                ProtocolProductCustodySlotParams {
                    slot_index,
                    product: CustodyEligibleProtocolProduct::SignedIntent(product),
                },
            ))
        }
        SingleUseCustodySlotForm::ClaimVoucher(form_descriptor) => {
            let view = decode_claim_voucher_view(form_descriptor, plaintext, slot_index)?;
            let product = ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
                form_descriptor,
                view,
            })
            .map_err(|_| err())?;
            Ok(SingleUseCustodySlot::from_protocol_product(
                ProtocolProductCustodySlotParams {
                    slot_index,
                    product: CustodyEligibleProtocolProduct::ClaimVoucher(product),
                },
            ))
        }
    }
}

pub(super) fn reconstruct_custody_slot(
    wrapping_key: &SecretWrapper,
    persisted: &PersistedCustodySlot,
) -> InternalCustodyDecodeReturn {
    let mut plaintext = if persisted.encrypted_at_rest {
        decrypt_custody_bytes(wrapping_key, persisted)?
    } else {
        persisted.persisted_bytes.clone()
    };
    let result = decode_reconstructed_custody_slot(persisted, &mut plaintext);
    plaintext.fill(0_u8);
    result
}
