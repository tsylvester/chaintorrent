//! Private RustCrypto `aes-gcm` off-thread execution, AAD commitment digesting, inner `entropy-port`/`clock-port` calls, and secret-free workspace `tracing` event helpers for [`super`] (`CR-07`, `IW-05`).

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use at_rest_cipher_port::declaration::{
    AES_256_GCM_NONCE_BYTES, AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier,
    AtRestCipherOperation, AtRestContextFormDescriptor,
};
use at_rest_cipher_port::error::{AtRestCipherError, AtRestCipherRefusalDetail};
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use clock_port::call::{CallClockDeps, CallClockParams, CallClockPayload, call_clock};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockIdentifier, ClockRequestForm,
    ClockRequestProduct, ClockRequestView, ClockStagePlanParams, ClockTimestampForm,
    ClockTimestampView, EncodeClockRequestParams,
};
use clock_port::port::ClockInvocationEnvelope;
use entropy_port::call::{EntropyCallDeps, EntropyCallParams, call_entropy};
use entropy_port::declaration::{
    EncodeEntropyRequestParams, EntropyDrawFormDescriptor, EntropyIdentifier, EntropyInput,
    EntropyPlanParams, EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestView,
};
use entropy_port::port::{EntropyInvocationEnvelope, EntropyPortPayload};
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::error::{Aes256GcmAtRestError, Aes256GcmAtRestErrorCause};
use crate::settings::Aes256GcmAtRestSettingsField;

use super::interface::{
    AT_REST_AES_256_GCM_AAD_COMMITMENT_CUSTOMIZATION, AT_REST_AES_256_GCM_AAD_COMMITMENT_KEY,
    AT_REST_AES_256_GCM_AAD_COMMITMENT_SEED, InternalAadCommitmentReturn,
    InternalBlockingDecryptReturn, InternalBlockingEncryptReturn, InternalEntropyBytesReturn,
    InternalEntropySecretReturn, InternalMonotonicSampleReturn,
};

const LOWERCASE_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

pub(super) fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let high = usize::from(byte.checked_div(16_u8).unwrap_or(0_u8));
        let low = usize::from(byte.checked_rem(16_u8).unwrap_or(0_u8));
        if let Some(&digit) = LOWERCASE_HEX_DIGITS.get(high) {
            out.push(char::from(digit));
        }
        if let Some(&digit) = LOWERCASE_HEX_DIGITS.get(low) {
            out.push(char::from(digit));
        }
    }
    out
}

pub(super) fn compute_aad_commitment_digest(aad_transcript: &[u8]) -> InternalAadCommitmentReturn {
    let seed_wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        },
        secret_bytes: AT_REST_AES_256_GCM_AAD_COMMITMENT_SEED.to_vec(),
    })
    .map_err(Aes256GcmAtRestErrorCause::SecretCustody)?;
    let digest = seed_wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: AT_REST_AES_256_GCM_AAD_COMMITMENT_KEY,
            customization: AT_REST_AES_256_GCM_AAD_COMMITMENT_CUSTOMIZATION,
            context: aad_transcript,
        })
        .map_err(Aes256GcmAtRestErrorCause::SecretCustody)?;
    drop(seed_wrapper);
    let mut bytes = digest.bytes;
    if bytes.iter().all(|&byte| byte == 0_u8)
        && let Some(first) = bytes.first_mut()
    {
        *first = 1_u8;
    }
    Ok(bytes)
}

pub(super) fn extract_aes_256_key_array(
    key: &SecretWrapper,
) -> Result<Zeroizing<[u8; AT_REST_AES_256_KEY_BYTES]>, Aes256GcmAtRestErrorCause> {
    let slice = key.expose_secret_bytes();
    let arr: [u8; AT_REST_AES_256_KEY_BYTES] =
        slice
            .try_into()
            .map_err(|_| Aes256GcmAtRestErrorCause::UnexpectedEntropyDrawLength {
                expected_bytes: AT_REST_AES_256_KEY_BYTES,
                actual_bytes: slice.len(),
            })?;
    Ok(Zeroizing::new(arr))
}

pub(super) async fn sample_monotonic_millis(
    clock_call_deps: &CallClockDeps,
    idempotency_key: StageIdempotencyKey,
) -> InternalMonotonicSampleReturn {
    let request = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::MonotonicSample,
        view: ClockRequestView::MonotonicSample,
    })
    .map_err(Aes256GcmAtRestErrorCause::ClockDeclaration)?;
    let timestamp = call_clock(
        clock_call_deps,
        CallClockParams {
            identifier: ClockIdentifier::OsClock,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
                requested_form: ClockRequestForm::MonotonicSample,
            },
        },
        CallClockPayload {
            idempotency_key,
            envelope: ClockInvocationEnvelope::Fresh(request),
        },
    )
    .await
    .map_err(Aes256GcmAtRestErrorCause::Clock)?;
    let decoded = timestamp
        .decode_receipt(ClockTimestampForm::Monotonic)
        .map_err(Aes256GcmAtRestErrorCause::ClockDeclaration)?;
    match decoded {
        ClockTimestampView::Monotonic { monotonic_millis } => Ok(monotonic_millis),
        ClockTimestampView::WallClock { .. }
        | ClockTimestampView::FreshnessEvaluated { .. }
        | ClockTimestampView::RetryWindowCompleted { .. } => {
            Err(Aes256GcmAtRestErrorCause::ClockDeclaration(
                ClockDeclarationError::TimestampFormDescriptorMismatch {
                    expected: ClockTimestampForm::Monotonic,
                    actual: timestamp.form(),
                },
            ))
        }
    }
}

pub(super) async fn draw_entropy_array<const N: usize>(
    entropy_call_deps: &EntropyCallDeps,
    idempotency_key: StageIdempotencyKey,
) -> InternalEntropyBytesReturn<N> {
    let request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
        form_descriptor: EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: N,
        },
        view: EntropyRequestView {
            draw_byte_length: N,
        },
    })
    .map_err(Aes256GcmAtRestErrorCause::EntropyDeclaration)?;
    let output = call_entropy(
        entropy_call_deps,
        EntropyCallParams {
            identifier: EntropyIdentifier::Os,
            plan_params: EntropyPlanParams {
                draw_byte_length: N,
            },
        },
        EntropyPortPayload {
            idempotency_key,
            envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
        },
    )
    .await
    .map_err(Aes256GcmAtRestErrorCause::Entropy)?;
    let actual_form_bytes = output.random_bytes.form_descriptor().draw_byte_length();
    if actual_form_bytes != N {
        return Err(Aes256GcmAtRestErrorCause::UnexpectedEntropyDrawLength {
            expected_bytes: N,
            actual_bytes: actual_form_bytes,
        });
    }
    let decoded = output
        .random_bytes
        .decode_receipt(EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: N,
        })
        .map_err(Aes256GcmAtRestErrorCause::EntropyDeclaration)?;
    let slice = decoded.random_bytes.expose_secret_bytes();
    let bytes: [u8; N] =
        slice
            .try_into()
            .map_err(|_| Aes256GcmAtRestErrorCause::UnexpectedEntropyDrawLength {
                expected_bytes: N,
                actual_bytes: slice.len(),
            })?;
    drop(decoded);
    if bytes.iter().all(|&byte| byte == 0_u8) {
        return Err(Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { draw_bytes: N });
    }
    Ok(bytes)
}

pub(super) async fn draw_managed_key_secret(
    entropy_call_deps: &EntropyCallDeps,
    idempotency_key: StageIdempotencyKey,
) -> InternalEntropySecretReturn {
    let raw = Zeroizing::new(
        draw_entropy_array::<AT_REST_AES_256_KEY_BYTES>(entropy_call_deps, idempotency_key).await?,
    );
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        },
        secret_bytes: raw.to_vec(),
    })
    .map_err(Aes256GcmAtRestErrorCause::SecretCustody)
}

pub(super) async fn encrypt_aes_256_gcm_blocking(
    key_bytes: Zeroizing<[u8; AT_REST_AES_256_KEY_BYTES]>,
    nonce: [u8; AES_256_GCM_NONCE_BYTES],
    plaintext: Zeroizing<Vec<u8>>,
    aad_transcript: Vec<u8>,
    context_form: AtRestContextFormDescriptor,
) -> InternalBlockingEncryptReturn {
    let plaintext_byte_length = plaintext.len();
    let join_res = tokio::task::spawn_blocking(move || {
        let cipher = Aes256Gcm::new_from_slice(key_bytes.as_slice()).map_err(|_| {
            Aes256GcmAtRestErrorCause::UnexpectedEntropyDrawLength {
                expected_bytes: AT_REST_AES_256_KEY_BYTES,
                actual_bytes: key_bytes.len(),
            }
        })?;
        let nonce_val = Nonce::from(nonce);
        cipher
            .encrypt(
                &nonce_val,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: aad_transcript.as_slice(),
                },
            )
            .map_err(|_| Aes256GcmAtRestErrorCause::AeadEncryptionRejected {
                context_form,
                plaintext_byte_length,
            })
    })
    .await;
    match join_res {
        Ok(crypto_res) => crypto_res,
        Err(_) => Err(Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted),
    }
}

pub(super) async fn decrypt_aes_256_gcm_blocking(
    key_bytes: Zeroizing<[u8; AT_REST_AES_256_KEY_BYTES]>,
    nonce: [u8; AES_256_GCM_NONCE_BYTES],
    ciphertext_and_tag: Vec<u8>,
    aad_transcript: Vec<u8>,
    context_form: AtRestContextFormDescriptor,
) -> InternalBlockingDecryptReturn {
    let ciphertext_and_tag_byte_length = ciphertext_and_tag.len();
    let join_res = tokio::task::spawn_blocking(move || {
        let cipher = Aes256Gcm::new_from_slice(key_bytes.as_slice()).map_err(|_| {
            Aes256GcmAtRestErrorCause::UnexpectedEntropyDrawLength {
                expected_bytes: AT_REST_AES_256_KEY_BYTES,
                actual_bytes: key_bytes.len(),
            }
        })?;
        let nonce_val = Nonce::from(nonce);
        cipher
            .decrypt(
                &nonce_val,
                Payload {
                    msg: ciphertext_and_tag.as_slice(),
                    aad: aad_transcript.as_slice(),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Aes256GcmAtRestErrorCause::AeadAuthenticationFailed {
                context_form,
                ciphertext_and_tag_byte_length,
            })
    })
    .await;
    match join_res {
        Ok(crypto_res) => crypto_res,
        Err(_) => Err(Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted),
    }
}

pub(super) const fn timed_error_duration_millis(cause: &Aes256GcmAtRestErrorCause) -> u64 {
    match cause {
        Aes256GcmAtRestErrorCause::CallDeadlineExceeded { elapsed_millis, .. } => *elapsed_millis,
        Aes256GcmAtRestErrorCause::Entropy(_)
        | Aes256GcmAtRestErrorCause::Clock(_)
        | Aes256GcmAtRestErrorCause::EntropyDeclaration(_)
        | Aes256GcmAtRestErrorCause::ClockDeclaration(_)
        | Aes256GcmAtRestErrorCause::AdapterDeclaration(_)
        | Aes256GcmAtRestErrorCause::PortDeclaration(_)
        | Aes256GcmAtRestErrorCause::SecretCustody(_)
        | Aes256GcmAtRestErrorCause::SingleUseCustody(_)
        | Aes256GcmAtRestErrorCause::AeadEncryptionRejected { .. }
        | Aes256GcmAtRestErrorCause::AeadAuthenticationFailed { .. }
        | Aes256GcmAtRestErrorCause::ManagedKeySlotCapacityExhausted { .. }
        | Aes256GcmAtRestErrorCause::ManagedKeySlotUnavailable { .. }
        | Aes256GcmAtRestErrorCause::KeySlotBindingMismatch { .. }
        | Aes256GcmAtRestErrorCause::CiphertextPayloadSizeMismatch { .. }
        | Aes256GcmAtRestErrorCause::BlockingCryptoTaskAborted
        | Aes256GcmAtRestErrorCause::UnexpectedEntropyDrawLength { .. }
        | Aes256GcmAtRestErrorCause::AllZeroEntropyOutput { .. }
        | Aes256GcmAtRestErrorCause::NonMonotonicClockSample { .. } => 0_u64,
    }
}

pub(super) fn check_monotonic_elapsed(
    started_monotonic_millis: u64,
    completed_monotonic_millis: u64,
    call_deadline_millis: u64,
) -> Result<u64, Aes256GcmAtRestErrorCause> {
    let Some(elapsed_millis) = completed_monotonic_millis.checked_sub(started_monotonic_millis)
    else {
        return Err(Aes256GcmAtRestErrorCause::NonMonotonicClockSample {
            started_monotonic_millis,
            observed_monotonic_millis: completed_monotonic_millis,
        });
    };
    if elapsed_millis > call_deadline_millis {
        emit_deadline_exceeded_event(call_deadline_millis, elapsed_millis);
        return Err(Aes256GcmAtRestErrorCause::CallDeadlineExceeded {
            call_deadline_millis,
            elapsed_millis,
        });
    }
    Ok(elapsed_millis)
}

pub(super) fn emit_deadline_exceeded_event(call_deadline_millis: u64, elapsed_millis: u64) {
    warn!(
        setting = Aes256GcmAtRestSettingsField::CallDeadlineMillis.name(),
        call_deadline_millis,
        elapsed_millis,
        "at-rest aes-256-gcm operational call deadline exceeded"
    );
}

pub(super) fn emit_capacity_exhausted_event(
    active_slots: usize,
    max_managed_key_slots: usize,
    tracked_custody_records: usize,
    max_tracked_custody_records: usize,
) {
    warn!(
        setting = Aes256GcmAtRestSettingsField::MaxManagedKeySlots.name(),
        active_slots,
        max_managed_key_slots,
        tracked_custody_records,
        max_tracked_custody_records,
        "at-rest aes-256-gcm managed key-slot or custody-ledger bound reached"
    );
}

pub(super) fn emit_success_outcome_event(
    member_id: AtRestCipherIdentifier,
    operation: AtRestCipherOperation,
    duration_millis: u64,
) {
    info!(
        member_id = member_id.name(),
        operation = operation.name(),
        outcome = "ok",
        duration_millis,
        "at-rest aes-256-gcm operation completed"
    );
}

fn format_error_refusal_detail(err: &AtRestCipherError) -> String {
    if let Some(detail) = err.refusal_detail() {
        return match detail {
            AtRestCipherRefusalDetail::ReceiptFormRefusal { expected_slot } => {
                format!("receipt_form_refusal({})", expected_slot.name())
            }
            AtRestCipherRefusalDetail::UnselectedIdentifier { identifier } => {
                format!("unselected_identifier({})", identifier.name())
            }
            AtRestCipherRefusalDetail::ReplayedFailure { .. } => "replayed_failure".to_owned(),
            AtRestCipherRefusalDetail::LiveLeaseConflict => "live_lease_conflict".to_owned(),
            AtRestCipherRefusalDetail::KeyPayloadMismatch => "key_payload_mismatch".to_owned(),
            AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput => {
                "already_claimed_single_use_output".to_owned()
            }
        };
    }
    if let Some(member) = err.downcast_member_source::<Aes256GcmAtRestError>() {
        return format!("member_source({})", member.cause_kind().name());
    }
    "member_source".to_owned()
}

pub(super) fn emit_error_outcome_event(
    member_id: AtRestCipherIdentifier,
    err: &AtRestCipherError,
    duration_millis: u64,
) {
    let refusal_detail = format_error_refusal_detail(err);
    warn!(
        member_id = member_id.name(),
        operation = err.operation().name(),
        outcome = "error",
        disposition = err.disposition().name(),
        refusal_detail = %refusal_detail,
        duration_millis,
        "at-rest aes-256-gcm operation failed"
    );
}
