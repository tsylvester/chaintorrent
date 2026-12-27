//! Stage `InputFingerprintRecord` derivation, `144`-byte receipt witness framing, observed slot fact framing, and in-memory `KMAC256` sealing for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, FencingToken, InputFingerprint, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use credential_store_port::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, CredentialStoreOperationPlan,
    CredentialStoreStagePlanParams, SlotTransitionOperationPlan, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId,
};
use credential_store_port::error::{
    CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
};
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreSlotObservation, CredentialStoreSlotPresence,
    CredentialStoreSlotReceipt,
};
use credential_store_port::reconcile::{
    OBSERVED_ABSENT_SLOT_FACT_BYTE_LENGTH, OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH,
};
use idempotency_store_port::declaration::{
    InputFingerprintRecord, InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
};
use protocol_products::deployment_identity::{PrincipalId, ProductKeyedDigestParams};
use zeroize::Zeroize;

use crate::error::{
    MacosKeychainCause, MacosKeychainError, MacosKeychainOsFailureKind,
    PreEffectMacosKeychainErrorParams,
};
use crate::settings::MACOS_KEYCHAIN_MEMBER_IDENTIFIER;

use super::interface::{
    InternalDigestReturn, InternalFingerprintRecordReturn, MACOS_KEYCHAIN_FINGERPRINT_KEY_DOMAIN,
    MACOS_KEYCHAIN_SETTLED_RECEIPT_WITNESS_BYTES, MACOS_KEYCHAIN_STAGE_FINGERPRINT_CUSTOMIZATION,
};

fn build_fingerprint_key_wrapper(
    keystore_namespace: &str,
    operation_kind: CredentialStoreOperationKind,
) -> Result<SecretWrapper, MacosKeychainError> {
    let ns_bytes = keystore_namespace.as_bytes();
    let mut key_bytes = Vec::with_capacity(
        MACOS_KEYCHAIN_FINGERPRINT_KEY_DOMAIN
            .len()
            .saturating_add(ns_bytes.len())
            .saturating_add(1_usize),
    );
    key_bytes.extend_from_slice(MACOS_KEYCHAIN_FINGERPRINT_KEY_DOMAIN);
    key_bytes.extend_from_slice(ns_bytes);
    key_bytes.push(MACOS_KEYCHAIN_MEMBER_IDENTIFIER.tag());

    let declared_byte_length = key_bytes.len();
    let wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        secret_bytes: key_bytes.clone(),
    })
    .map_err(|err| {
        MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
            disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
            operation_kind,
            cause: MacosKeychainCause::SecretBoundary(err),
            unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
        })
    });
    key_bytes.zeroize();
    wrapper
}

fn compute_principal_digest(
    key_wrapper: &SecretWrapper,
    keystore_namespace: &str,
    operation_kind: CredentialStoreOperationKind,
    principal: &PrincipalId,
) -> InternalDigestReturn {
    principal
        .keyed_digest(ProductKeyedDigestParams {
            secret: key_wrapper,
            digest_key: key_wrapper.expose_secret_bytes(),
            context: keystore_namespace.as_bytes(),
        })
        .map_err(|_| {
            MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                cause: MacosKeychainCause::HolderScopeRefused,
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
        })
}

pub(super) fn build_stage_input_fingerprint_record(
    keystore_namespace: &str,
    plan_params: &CredentialStoreStagePlanParams,
    input: &CredentialStoreInput,
) -> InternalFingerprintRecordReturn {
    let operation_kind = plan_params.operation_kind();
    let key_wrapper = build_fingerprint_key_wrapper(keystore_namespace, operation_kind)?;
    let principal_digest = compute_principal_digest(
        &key_wrapper,
        keystore_namespace,
        operation_kind,
        input.holder_principal(),
    )?;

    let mut public_bytes = Vec::with_capacity(
        keystore_namespace
            .len()
            .saturating_add(WRAPPING_KEY_SLOT_ID_BYTE_LENGTH.saturating_mul(2))
            .saturating_add(16_usize),
    );
    public_bytes.extend_from_slice(keystore_namespace.as_bytes());
    public_bytes.push(operation_kind.tag());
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
    .map_err(|_| {
        MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
            disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
            operation_kind,
            cause: MacosKeychainCause::OsKeychain {
                kind: MacosKeychainOsFailureKind::SystemCallFailed,
                os_status_code: None,
                target_slot_id: Some(plan_params.primary_target_slot_id()),
            },
            unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
        })
    })?;
    slots.push(slot0);

    if let Some(wrapping_key) = input.single_use_wrapping_key() {
        let key_digest = wrapping_key
            .keyed_digest(KeyedDigestParams {
                digest_key: key_wrapper.expose_secret_bytes(),
                customization: MACOS_KEYCHAIN_STAGE_FINGERPRINT_CUSTOMIZATION,
                context: &public_bytes,
            })
            .map_err(|err| {
                MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    cause: MacosKeychainCause::SingleUseBoundary(err),
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                })
            })?;
        secret_digests.push(key_digest);
        let slot1 = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
            slot_index: 1_u16,
            slot_form: InputFingerprintSlotForm::SingleUseWrapperDigest {
                single_use_form: wrapping_key.form_descriptor(),
            },
            slot_digest: key_digest,
        })
        .map_err(|_| {
            MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind,
                cause: MacosKeychainCause::OsKeychain {
                    kind: MacosKeychainOsFailureKind::SystemCallFailed,
                    os_status_code: None,
                    target_slot_id: Some(plan_params.primary_target_slot_id()),
                },
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
        })?;
        slots.push(slot1);
    }

    let composite_fingerprint =
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: key_wrapper.expose_secret_bytes(),
            customization: MACOS_KEYCHAIN_STAGE_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &public_bytes,
            secret_digests: &secret_digests,
        })
        .map_err(|err| {
            MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind,
                cause: MacosKeychainCause::IdempotencyPrimitive(err),
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            })
        })?;

    InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
        composite_fingerprint,
        slots,
    })
    .map_err(|_| {
        MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
            disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
            operation_kind,
            cause: MacosKeychainCause::OsKeychain {
                kind: MacosKeychainOsFailureKind::SystemCallFailed,
                os_status_code: None,
                target_slot_id: Some(plan_params.primary_target_slot_id()),
            },
            unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
        })
    })
}

pub(super) fn encode_settled_slot_receipt_witness(
    record_version: SettlementOutcomeRecordVersion,
    receipt: &CredentialStoreSlotReceipt,
    settled_fencing_token: FencingToken,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(MACOS_KEYCHAIN_SETTLED_RECEIPT_WITNESS_BYTES);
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

#[cfg(any(test, feature = "test-support"))]
pub(super) mod in_memory_sealing {
    use boundary_wrappers::secret_wrapper::{
        KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretFormDescriptor, SecretWrapper,
        SecretWrapperConstructorParams,
    };
    use credential_store_port::declaration::{
        WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId, WrappingKeyWidthClass,
    };
    use protocol_products::deployment_identity::{PrincipalId, ProductKeyedDigestParams};
    use subtle::ConstantTimeEq;
    use zeroize::Zeroize;

    const AUTH_TAG_BYTES: usize = 16;
    const STREAM_CUSTOMIZATION: &[u8] = b"chaintorrent.macos-keychain.in-memory-stream.v1";
    const TAG_CUSTOMIZATION: &[u8] = b"chaintorrent.macos-keychain.in-memory-tag.v1";

    pub(in super::super) struct SealedInMemoryKey {
        pub(super) ciphertext_and_tag: Vec<u8>,
    }

    impl Drop for SealedInMemoryKey {
        fn drop(&mut self) {
            self.ciphertext_and_tag.zeroize();
        }
    }

    pub(in super::super) fn make_seal_key(keystore_namespace: &str) -> Option<SecretWrapper> {
        let mut seed = Vec::with_capacity(32_usize.saturating_add(keystore_namespace.len()));
        seed.extend_from_slice(b"chaintorrent.macos-keychain.mem.");
        seed.extend_from_slice(keystore_namespace.as_bytes());
        let len = seed.len();
        let wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::WrappingKey {
                declared_byte_length: len,
            },
            secret_bytes: seed.clone(),
        })
        .ok();
        seed.zeroize();
        wrapper
    }

    fn build_aad(
        seal_key: &SecretWrapper,
        keystore_namespace: &str,
        principal: &PrincipalId,
        slot_id: WrappingKeySlotId,
        width: WrappingKeyWidthClass,
    ) -> Option<Vec<u8>> {
        let digest = principal
            .keyed_digest(ProductKeyedDigestParams {
                secret: seal_key,
                digest_key: seal_key.expose_secret_bytes(),
                context: keystore_namespace.as_bytes(),
            })
            .ok()?;
        let mut aad = Vec::with_capacity(
            keystore_namespace
                .len()
                .saturating_add(KEYED_DIGEST_BYTE_LENGTH)
                .saturating_add(WRAPPING_KEY_SLOT_ID_BYTE_LENGTH)
                .saturating_add(1_usize),
        );
        aad.extend_from_slice(keystore_namespace.as_bytes());
        aad.extend_from_slice(&digest.bytes);
        aad.extend_from_slice(slot_id.as_bytes());
        aad.push(width.tag());
        Some(aad)
    }

    fn xor_keystream(seal_key: &SecretWrapper, aad: &[u8], buf: &mut [u8]) -> bool {
        let mut counter = 0_u64;
        for chunk in buf.chunks_mut(KEYED_DIGEST_BYTE_LENGTH) {
            let mut ctx = Vec::with_capacity(aad.len().saturating_add(8_usize));
            ctx.extend_from_slice(aad);
            ctx.extend_from_slice(&counter.to_le_bytes());
            let Ok(mut digest) = seal_key.keyed_digest(KeyedDigestParams {
                digest_key: seal_key.expose_secret_bytes(),
                customization: STREAM_CUSTOMIZATION,
                context: &ctx,
            }) else {
                return false;
            };
            for (dst, &ks) in chunk.iter_mut().zip(digest.bytes.iter()) {
                *dst ^= ks;
            }
            digest.bytes.zeroize();
            counter = counter.saturating_add(1_u64);
        }
        true
    }

    fn compute_tag(
        seal_key: &SecretWrapper,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Option<[u8; AUTH_TAG_BYTES]> {
        let mut ctx = Vec::with_capacity(aad.len().saturating_add(ciphertext.len()));
        ctx.extend_from_slice(aad);
        ctx.extend_from_slice(ciphertext);
        let digest = seal_key
            .keyed_digest(KeyedDigestParams {
                digest_key: seal_key.expose_secret_bytes(),
                customization: TAG_CUSTOMIZATION,
                context: &ctx,
            })
            .ok()?;
        let mut tag = [0_u8; AUTH_TAG_BYTES];
        tag.copy_from_slice(&digest.bytes[..AUTH_TAG_BYTES]);
        Some(tag)
    }

    pub(in super::super) fn seal_bytes(
        seal_key: &SecretWrapper,
        keystore_namespace: &str,
        principal: &PrincipalId,
        slot_id: WrappingKeySlotId,
        width: WrappingKeyWidthClass,
        plaintext: &[u8],
    ) -> Option<SealedInMemoryKey> {
        let aad = build_aad(seal_key, keystore_namespace, principal, slot_id, width)?;
        let mut buf = plaintext.to_vec();
        if !xor_keystream(seal_key, &aad, &mut buf) {
            buf.zeroize();
            return None;
        }
        let tag = compute_tag(seal_key, &aad, &buf)?;
        let mut ciphertext_and_tag = Vec::with_capacity(buf.len().saturating_add(AUTH_TAG_BYTES));
        ciphertext_and_tag.extend_from_slice(&buf);
        ciphertext_and_tag.extend_from_slice(&tag);
        buf.zeroize();
        Some(SealedInMemoryKey { ciphertext_and_tag })
    }

    pub(in super::super) fn unseal_bytes(
        seal_key: &SecretWrapper,
        keystore_namespace: &str,
        principal: &PrincipalId,
        slot_id: WrappingKeySlotId,
        width: WrappingKeyWidthClass,
        sealed: &SealedInMemoryKey,
    ) -> Option<Vec<u8>> {
        let cipher_len = sealed
            .ciphertext_and_tag
            .len()
            .checked_sub(AUTH_TAG_BYTES)?;
        if cipher_len != width.declared_byte_length() {
            return None;
        }
        let (ciphertext, stored_tag) = sealed.ciphertext_and_tag.split_at_checked(cipher_len)?;
        let aad = build_aad(seal_key, keystore_namespace, principal, slot_id, width)?;
        let expected_tag = compute_tag(seal_key, &aad, ciphertext)?;
        if !bool::from(stored_tag.ct_eq(&expected_tag)) {
            return None;
        }
        let mut plaintext = ciphertext.to_vec();
        if !xor_keystream(seal_key, &aad, &mut plaintext) {
            plaintext.zeroize();
            return None;
        }
        Some(plaintext)
    }
}
