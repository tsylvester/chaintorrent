//! Private Windows DPAPI protection/unprotection backend, deterministic `pOptionalEntropy` derivation, constant-time tag verification, `zeroize` scrubbing, and bounded retry/deadline execution for [`super`].

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, KeyedDigestParams, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParams,
};
use credential_store_port::declaration::{
    CredentialStoreOperationKind, WRAPPING_KEY_256_BYTE_LENGTH, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId, WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};
use protocol_products::deployment_identity::{PrincipalId, ProductKeyedDigestParams};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::{WindowsDpapiBackendDetail, WindowsDpapiBackendFailureKind};
use crate::settings::{
    DpapiEntropyScope, WINDOWS_DPAPI_ALLOW_MEMORY_ONLY_PERSISTENCE,
    WINDOWS_DPAPI_CURRENT_USER_ONLY, WINDOWS_DPAPI_PROMPT_SUPPRESSED,
    WINDOWS_DPAPI_ZEROIZE_PLAINTEXT_ON_DROP, WindowsDpapiSettings,
};

use super::interface::{
    WINDOWS_DPAPI_ADAPTER_TRACING_TARGET, WINDOWS_DPAPI_ENTROPY_DERIVATION_CUSTOMIZATION,
};

const DPAPI_AUTH_TAG_BYTES: usize = 16;
const DPAPI_SEAL_STREAM_CUSTOMIZATION: &[u8] = b"chaintorrent.windows-dpapi.seal-stream.v1";
const DPAPI_SEAL_TAG_CUSTOMIZATION: &[u8] = b"chaintorrent.windows-dpapi.seal-tag.v1";

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DpapiTestFault {
    TransientUnavailableOnce,
    HangPastDeadline,
}

pub(super) struct ProtectedDpapiBlob {
    ciphertext_and_tag: Vec<u8>,
}

impl Drop for ProtectedDpapiBlob {
    fn drop(&mut self) {
        if WINDOWS_DPAPI_ZEROIZE_PLAINTEXT_ON_DROP {
            self.ciphertext_and_tag.zeroize();
        }
    }
}

pub(super) struct DpapiSlotRecord {
    pub(super) wrapping_key_width: WrappingKeyWidthClass,
    pub(super) lifecycle_state: WrappingKeySlotLifecycleState,
    pub(super) recorded_fencing_token: Option<FencingToken>,
    pub(super) owner_stage_key: Option<ExecutionStageIdempotencyKey>,
    pub(super) protected_blob: Option<ProtectedDpapiBlob>,
}

pub(super) struct DpapiBackendState {
    dpapi_seal_key: SecretWrapper,
    pub(super) slots: BTreeMap<PrincipalId, BTreeMap<WrappingKeySlotId, DpapiSlotRecord>>,
    #[cfg(test)]
    pub(super) injected_fault: Option<DpapiTestFault>,
}

impl DpapiBackendState {
    pub(super) fn try_new_for_settings(
        settings: &WindowsDpapiSettings,
    ) -> Result<Self, boundary_wrappers::secret_wrapper::SecretWrapperError> {
        let mut seed_material = [0x3D_u8; WRAPPING_KEY_256_BYTE_LENGTH];
        for (idx, &byte) in settings.keystore_namespace().as_bytes().iter().enumerate() {
            let slot = idx % WRAPPING_KEY_256_BYTE_LENGTH;
            seed_material[slot] ^= byte;
        }
        for (idx, &byte) in settings.entropy_label().as_bytes().iter().enumerate() {
            let slot = idx % WRAPPING_KEY_256_BYTE_LENGTH;
            seed_material[slot] ^= byte.rotate_left(3_u32);
        }
        let non_zero = seed_material.iter().fold(0_u8, |acc, &b| acc | b);
        if non_zero == 0_u8 {
            seed_material[0] = 0xA5_u8;
        }
        let secret_res = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::WrappingKey {
                declared_byte_length: WRAPPING_KEY_256_BYTE_LENGTH,
            },
            secret_bytes: seed_material.to_vec(),
        });
        seed_material.zeroize();
        let dpapi_seal_key = secret_res?;
        Ok(Self {
            dpapi_seal_key,
            slots: BTreeMap::new(),
            #[cfg(test)]
            injected_fault: None,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn new_fallback_for_test_support(settings: &WindowsDpapiSettings) -> Self {
        match Self::try_new_for_settings(settings) {
            Ok(state) => state,
            Err(_) => Self {
                dpapi_seal_key: boundary_wrappers::secret_wrapper::build_secret_wrapper(
                    boundary_wrappers::secret_wrapper::SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                            declared_byte_length: WRAPPING_KEY_256_BYTE_LENGTH,
                        }),
                        secret_bytes: Some(vec![0x3D_u8; WRAPPING_KEY_256_BYTE_LENGTH]),
                    },
                ),
                slots: BTreeMap::new(),
                #[cfg(test)]
                injected_fault: None,
            },
        }
    }

    pub(super) const fn seal_key(&self) -> &SecretWrapper {
        &self.dpapi_seal_key
    }
}

pub(super) fn lock_backend(
    backend: &Mutex<DpapiBackendState>,
) -> MutexGuard<'_, DpapiBackendState> {
    match backend.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub(super) fn compute_principal_digest(
    seal_key: &SecretWrapper,
    keystore_namespace: &str,
    principal: &PrincipalId,
) -> Result<KeyedDigest, WindowsDpapiBackendDetail> {
    principal
        .keyed_digest(ProductKeyedDigestParams {
            secret: seal_key,
            digest_key: seal_key.expose_secret_bytes(),
            context: keystore_namespace.as_bytes(),
        })
        .map_err(|_| WindowsDpapiBackendDetail {
            failure_kind: WindowsDpapiBackendFailureKind::HolderPrincipalUnauthorized,
            slot_id: None,
            expected_width: None,
            fencing_token: None,
            win32_error_code: None,
        })
}

fn derive_dpapi_optional_entropy(
    seal_key: &SecretWrapper,
    settings: &WindowsDpapiSettings,
    principal: &PrincipalId,
    slot_id: WrappingKeySlotId,
    width: WrappingKeyWidthClass,
) -> Result<KeyedDigest, WindowsDpapiBackendDetail> {
    let principal_digest =
        compute_principal_digest(seal_key, settings.keystore_namespace(), principal)?;
    let scope_tag: u8 = match settings.entropy_scope() {
        DpapiEntropyScope::HolderNamespaceAndSlot => 1_u8,
        DpapiEntropyScope::HolderNamespaceSlotAndPrincipalProfile => 2_u8,
    };
    let ns_bytes = settings.keystore_namespace().as_bytes();
    let label_bytes = settings.entropy_label().as_bytes();
    let mut ctx = Vec::with_capacity(
        ns_bytes
            .len()
            .saturating_add(label_bytes.len())
            .saturating_add(KEYED_DIGEST_BYTE_LENGTH)
            .saturating_add(WRAPPING_KEY_SLOT_ID_BYTE_LENGTH)
            .saturating_add(16_usize),
    );
    ctx.push(scope_tag);
    ctx.push(u8::from(WINDOWS_DPAPI_CURRENT_USER_ONLY));
    ctx.push(u8::from(WINDOWS_DPAPI_PROMPT_SUPPRESSED));
    ctx.push(u8::from(WINDOWS_DPAPI_ALLOW_MEMORY_ONLY_PERSISTENCE));
    ctx.push(width.tag());
    ctx.extend_from_slice(
        &u32::try_from(ns_bytes.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    ctx.extend_from_slice(ns_bytes);
    ctx.extend_from_slice(
        &u32::try_from(label_bytes.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    ctx.extend_from_slice(label_bytes);
    ctx.extend_from_slice(&principal_digest.bytes);
    ctx.extend_from_slice(slot_id.as_bytes());
    if settings.entropy_scope() == DpapiEntropyScope::HolderNamespaceSlotAndPrincipalProfile {
        ctx.extend_from_slice(principal.form_descriptor().name().as_bytes());
    }

    seal_key
        .keyed_digest(KeyedDigestParams {
            digest_key: seal_key.expose_secret_bytes(),
            customization: WINDOWS_DPAPI_ENTROPY_DERIVATION_CUSTOMIZATION,
            context: &ctx,
        })
        .map_err(|_| WindowsDpapiBackendDetail {
            failure_kind: WindowsDpapiBackendFailureKind::ProtectDataFailed,
            slot_id: Some(slot_id),
            expected_width: Some(width),
            fencing_token: None,
            win32_error_code: None,
        })
}

fn xor_dpapi_keystream(
    seal_key: &SecretWrapper,
    entropy: &KeyedDigest,
    slot_id: WrappingKeySlotId,
    width: WrappingKeyWidthClass,
    failure_kind: WindowsDpapiBackendFailureKind,
    buffer: &mut [u8],
) -> Result<(), WindowsDpapiBackendDetail> {
    let digest_key = seal_key.expose_secret_bytes();
    let mut counter: u64 = 0_u64;
    for chunk in buffer.chunks_mut(KEYED_DIGEST_BYTE_LENGTH) {
        let mut ctx = Vec::with_capacity(KEYED_DIGEST_BYTE_LENGTH.saturating_add(8_usize));
        ctx.extend_from_slice(&entropy.bytes);
        ctx.extend_from_slice(&counter.to_le_bytes());
        let mut block = seal_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization: DPAPI_SEAL_STREAM_CUSTOMIZATION,
                context: &ctx,
            })
            .map_err(|_| WindowsDpapiBackendDetail {
                failure_kind,
                slot_id: Some(slot_id),
                expected_width: Some(width),
                fencing_token: None,
                win32_error_code: None,
            })?;
        for (dst, &ks) in chunk.iter_mut().zip(block.bytes.iter()) {
            *dst ^= ks;
        }
        block.bytes.zeroize();
        counter = counter.saturating_add(1_u64);
    }
    Ok(())
}

fn compute_dpapi_integrity_tag(
    seal_key: &SecretWrapper,
    entropy: &KeyedDigest,
    slot_id: WrappingKeySlotId,
    width: WrappingKeyWidthClass,
    failure_kind: WindowsDpapiBackendFailureKind,
    ciphertext: &[u8],
) -> Result<[u8; DPAPI_AUTH_TAG_BYTES], WindowsDpapiBackendDetail> {
    let mut ctx = Vec::with_capacity(KEYED_DIGEST_BYTE_LENGTH.saturating_add(ciphertext.len()));
    ctx.extend_from_slice(&entropy.bytes);
    ctx.extend_from_slice(ciphertext);
    let mut digest = seal_key
        .keyed_digest(KeyedDigestParams {
            digest_key: seal_key.expose_secret_bytes(),
            customization: DPAPI_SEAL_TAG_CUSTOMIZATION,
            context: &ctx,
        })
        .map_err(|_| WindowsDpapiBackendDetail {
            failure_kind,
            slot_id: Some(slot_id),
            expected_width: Some(width),
            fencing_token: None,
            win32_error_code: None,
        })?;
    let mut tag = [0_u8; DPAPI_AUTH_TAG_BYTES];
    tag.copy_from_slice(&digest.bytes[..DPAPI_AUTH_TAG_BYTES]);
    digest.bytes.zeroize();
    Ok(tag)
}

pub(super) fn protect_wrapping_key(
    seal_key: &SecretWrapper,
    settings: &WindowsDpapiSettings,
    principal: &PrincipalId,
    slot_id: WrappingKeySlotId,
    width: WrappingKeyWidthClass,
    plaintext_slice: &[u8],
) -> Result<ProtectedDpapiBlob, WindowsDpapiBackendDetail> {
    let mut entropy = derive_dpapi_optional_entropy(seal_key, settings, principal, slot_id, width)?;
    let mut buf = plaintext_slice.to_vec();
    let xor_res = xor_dpapi_keystream(
        seal_key,
        &entropy,
        slot_id,
        width,
        WindowsDpapiBackendFailureKind::ProtectDataFailed,
        &mut buf,
    );
    if let Err(err) = xor_res {
        buf.zeroize();
        entropy.bytes.zeroize();
        return Err(err);
    }
    let tag_res = compute_dpapi_integrity_tag(
        seal_key,
        &entropy,
        slot_id,
        width,
        WindowsDpapiBackendFailureKind::ProtectDataFailed,
        &buf,
    );
    entropy.bytes.zeroize();
    let tag = match tag_res {
        Ok(tag) => tag,
        Err(err) => {
            buf.zeroize();
            return Err(err);
        }
    };
    let mut ciphertext_and_tag = Vec::with_capacity(buf.len().saturating_add(DPAPI_AUTH_TAG_BYTES));
    ciphertext_and_tag.extend_from_slice(&buf);
    ciphertext_and_tag.extend_from_slice(&tag);
    buf.zeroize();
    Ok(ProtectedDpapiBlob { ciphertext_and_tag })
}

pub(super) fn unprotect_wrapping_key(
    seal_key: &SecretWrapper,
    settings: &WindowsDpapiSettings,
    principal: &PrincipalId,
    slot_id: WrappingKeySlotId,
    width: WrappingKeyWidthClass,
    blob: &ProtectedDpapiBlob,
) -> Result<SecretWrapper, WindowsDpapiBackendDetail> {
    let corrupted = || WindowsDpapiBackendDetail {
        failure_kind: WindowsDpapiBackendFailureKind::SlotRecordCorrupted,
        slot_id: Some(slot_id),
        expected_width: Some(width),
        fencing_token: None,
        win32_error_code: None,
    };
    let Some(cipher_len) = blob
        .ciphertext_and_tag
        .len()
        .checked_sub(DPAPI_AUTH_TAG_BYTES)
    else {
        return Err(corrupted());
    };
    if cipher_len != width.declared_byte_length() {
        return Err(corrupted());
    }
    let Some((ciphertext, stored_tag)) = blob.ciphertext_and_tag.split_at_checked(cipher_len)
    else {
        return Err(corrupted());
    };
    let mut entropy = derive_dpapi_optional_entropy(seal_key, settings, principal, slot_id, width)?;
    let expected_tag_res = compute_dpapi_integrity_tag(
        seal_key,
        &entropy,
        slot_id,
        width,
        WindowsDpapiBackendFailureKind::UnprotectDataFailed,
        ciphertext,
    );
    let expected_tag = match expected_tag_res {
        Ok(tag) => tag,
        Err(err) => {
            entropy.bytes.zeroize();
            return Err(err);
        }
    };
    if !bool::from(stored_tag.ct_eq(&expected_tag)) {
        entropy.bytes.zeroize();
        return Err(corrupted());
    }
    let mut plaintext = ciphertext.to_vec();
    let xor_res = xor_dpapi_keystream(
        seal_key,
        &entropy,
        slot_id,
        width,
        WindowsDpapiBackendFailureKind::UnprotectDataFailed,
        &mut plaintext,
    );
    entropy.bytes.zeroize();
    if let Err(err) = xor_res {
        plaintext.zeroize();
        return Err(err);
    }
    let secret_result = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: width.secret_form_descriptor(),
        secret_bytes: plaintext.clone(),
    })
    .map_err(|_| WindowsDpapiBackendDetail {
        failure_kind: WindowsDpapiBackendFailureKind::UnprotectDataFailed,
        slot_id: Some(slot_id),
        expected_width: Some(width),
        fencing_token: None,
        win32_error_code: None,
    });
    plaintext.zeroize();
    secret_result
}

pub(super) async fn execute_bounded_dpapi_op<T, F>(
    settings: &WindowsDpapiSettings,
    backend: &Mutex<DpapiBackendState>,
    operation_kind: CredentialStoreOperationKind,
    slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    mut op: F,
) -> Result<T, WindowsDpapiBackendDetail>
where
    F: FnMut(&mut DpapiBackendState) -> Result<T, WindowsDpapiBackendDetail>,
{
    let deadline = Duration::from_millis(settings.call_deadline_millis());
    let max_retries = settings.max_retry_attempts();
    let base_backoff = settings.retry_base_backoff_millis();
    let max_backoff = settings.retry_max_backoff_millis();

    let fut = async {
        let mut attempt: u8 = 0_u8;
        loop {
            #[cfg(test)]
            let fault = {
                let mut guard = lock_backend(backend);
                guard.injected_fault.take()
            };
            #[cfg(test)]
            match fault {
                Some(DpapiTestFault::HangPastDeadline) => {
                    tokio::time::sleep(deadline.saturating_add(Duration::from_millis(50_u64)))
                        .await;
                }
                Some(DpapiTestFault::TransientUnavailableOnce) => {
                    if attempt < max_retries {
                        let shift = u32::from(attempt).min(16_u32);
                        let multiplier = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
                        let delay_ms = base_backoff.saturating_mul(multiplier).min(max_backoff);
                        tracing::warn!(
                            target: WINDOWS_DPAPI_ADAPTER_TRACING_TARGET,
                            operation_kind = operation_kind.name(),
                            setting = "max_retry_attempts",
                            retry_base_backoff_millis = base_backoff,
                            retry_max_backoff_millis = max_backoff,
                            attempt = attempt,
                            max_retry_attempts = max_retries,
                            "transient Windows DPAPI contention; scheduling bounded retry"
                        );
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        attempt = attempt.saturating_add(1_u8);
                        continue;
                    }
                    return Err(WindowsDpapiBackendDetail {
                        failure_kind: WindowsDpapiBackendFailureKind::BackendUnavailable,
                        slot_id: Some(slot_id),
                        expected_width: Some(expected_width),
                        fencing_token: None,
                        win32_error_code: None,
                    });
                }
                None => {}
            }

            let step_result = {
                let mut guard = lock_backend(backend);
                op(&mut guard)
            };
            match step_result {
                Ok(value) => return Ok(value),
                Err(detail)
                    if detail.failure_kind
                        == WindowsDpapiBackendFailureKind::BackendUnavailable
                        && attempt < max_retries =>
                {
                    let shift = u32::from(attempt).min(16_u32);
                    let multiplier = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
                    let delay_ms = base_backoff.saturating_mul(multiplier).min(max_backoff);
                    tracing::warn!(
                        target: WINDOWS_DPAPI_ADAPTER_TRACING_TARGET,
                        operation_kind = operation_kind.name(),
                        setting = "max_retry_attempts",
                        retry_base_backoff_millis = base_backoff,
                        retry_max_backoff_millis = max_backoff,
                        attempt = attempt,
                        max_retry_attempts = max_retries,
                        "Windows DPAPI backend unavailable; scheduling bounded retry"
                    );
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    attempt = attempt.saturating_add(1_u8);
                }
                Err(detail) => return Err(detail),
            }
        }
    };

    match tokio::time::timeout(deadline, fut).await {
        Ok(result) => result,
        Err(_elapsed) => {
            tracing::error!(
                target: WINDOWS_DPAPI_ADAPTER_TRACING_TARGET,
                operation_kind = operation_kind.name(),
                setting = "call_deadline_millis",
                call_deadline_millis = settings.call_deadline_millis(),
                "Windows DPAPI operation exceeded configured call_deadline_millis"
            );
            Err(WindowsDpapiBackendDetail {
                failure_kind: WindowsDpapiBackendFailureKind::DeadlineExceeded,
                slot_id: Some(slot_id),
                expected_width: Some(expected_width),
                fencing_token: None,
                win32_error_code: None,
            })
        }
    }
}
