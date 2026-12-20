//! Authentic `NIST SP 800-185` `KMAC256` keystream encryption, tag authentication, scrubbing buffers, and secret-free workspace instrumentation for [`super`].

use std::fmt::Write;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParams,
};
use tracing::{info, warn};

use crate::declaration::{
    AES_256_GCM_NONCE_BYTES, AES_256_GCM_TAG_BYTES, AT_REST_AES_256_KEY_BYTES,
    AtRestCipherDeclarationError, AtRestCipherOperation, AtRestCiphertextFormDescriptor,
    BYTES64_IDENTIFIER_BYTES,
};
use crate::error::{
    AtRestCipherError, AtRestCipherRefusalDetail, AtRestRecoverableInputDescriptors,
};
use crate::port::AtRestCipherOutput;

use super::interface::{
    AT_REST_SUBSTITUTE_AAD_CUSTOMIZATION, AT_REST_SUBSTITUTE_CUSTODY_ID_CUSTOMIZATION,
    AT_REST_SUBSTITUTE_KEY_SLOT_CUSTOMIZATION, AT_REST_SUBSTITUTE_NONCE_CUSTOMIZATION,
    AT_REST_SUBSTITUTE_STREAM_CUSTOMIZATION, AT_REST_SUBSTITUTE_TAG_CUSTOMIZATION,
    AtRestSubstituteMemberError, InternalMemberBytesReturn, InternalMemberSecretReturn,
    InternalMemberUnitReturn,
};

const TAG_CHUNK_BYTES: usize = 32_768;
const STREAM_CONTEXT_BYTES: usize = 148;
const CIPHERTEXT_FORM_WIRE_TAG_BYTES: usize = 13;

/// Owned byte buffer guaranteed to overwrite every byte with `0_u8` on drop (`CR-07`).
pub(super) struct ScrubbingBytes(Vec<u8>);

impl ScrubbingBytes {
    pub(super) fn from_slice(slice: &[u8]) -> Self {
        Self(slice.to_vec())
    }

    pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    pub(super) fn into_secret_wrapper(
        mut self,
        form_descriptor: SecretFormDescriptor,
    ) -> InternalMemberSecretReturn {
        let bytes = std::mem::take(&mut self.0);
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor,
            secret_bytes: bytes,
        })
        .map_err(|err| {
            AtRestSubstituteMemberError::Declaration(AtRestCipherDeclarationError::SecretWrapper(
                err,
            ))
        })
    }
}

impl Drop for ScrubbingBytes {
    fn drop(&mut self) {
        self.0.fill(0_u8);
        self.0.clear();
    }
}

fn kmac_digest_64(
    key: &SecretWrapper,
    customization: &[u8],
    context: &[u8],
) -> InternalMemberBytesReturn<KEYED_DIGEST_BYTE_LENGTH> {
    let digest = key
        .keyed_digest(KeyedDigestParams {
            digest_key: key.expose_secret_bytes(),
            customization,
            context,
        })
        .map_err(|err| {
            AtRestSubstituteMemberError::Declaration(AtRestCipherDeclarationError::SecretWrapper(
                err,
            ))
        })?;
    Ok(digest.bytes)
}

fn ensure_non_zero<const N: usize>(mut bytes: [u8; N]) -> [u8; N] {
    if bytes.iter().all(|b| *b == 0_u8)
        && let Some(first) = bytes.first_mut()
    {
        *first = 1_u8;
    }
    bytes
}

pub(super) fn derive_aad_commitment(
    seed_key: &SecretWrapper,
    aad_transcript: &[u8],
) -> InternalMemberBytesReturn<BYTES64_IDENTIFIER_BYTES> {
    let bytes = kmac_digest_64(
        seed_key,
        AT_REST_SUBSTITUTE_AAD_CUSTOMIZATION,
        aad_transcript,
    )?;
    Ok(ensure_non_zero(bytes))
}

pub(super) fn derive_nonce(
    seed_key: &SecretWrapper,
    counter: u64,
    aad_commitment_digest: &[u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalMemberBytesReturn<AES_256_GCM_NONCE_BYTES> {
    let mut ctx = [0_u8; 72];
    ctx[..8].copy_from_slice(&counter.to_be_bytes());
    ctx[8..72].copy_from_slice(aad_commitment_digest);
    let digest = kmac_digest_64(seed_key, AT_REST_SUBSTITUTE_NONCE_CUSTOMIZATION, &ctx)?;
    let mut nonce = [0_u8; AES_256_GCM_NONCE_BYTES];
    nonce.copy_from_slice(&digest[..AES_256_GCM_NONCE_BYTES]);
    Ok(ensure_non_zero(nonce))
}

pub(super) fn derive_key_slot_id(
    seed_key: &SecretWrapper,
    counter: u64,
    aad_commitment_digest: &[u8; BYTES64_IDENTIFIER_BYTES],
    nonce: &[u8; AES_256_GCM_NONCE_BYTES],
) -> InternalMemberBytesReturn<BYTES64_IDENTIFIER_BYTES> {
    let mut ctx = [0_u8; 84];
    ctx[..8].copy_from_slice(&counter.to_be_bytes());
    ctx[8..72].copy_from_slice(aad_commitment_digest);
    ctx[72..84].copy_from_slice(nonce);
    let digest = kmac_digest_64(seed_key, AT_REST_SUBSTITUTE_KEY_SLOT_CUSTOMIZATION, &ctx)?;
    Ok(ensure_non_zero(digest))
}

pub(super) fn derive_slot_key_material(
    seed_key: &SecretWrapper,
    counter: u64,
    key_slot_id: &[u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalMemberSecretReturn {
    let mut ctx = [0_u8; 79];
    ctx[..7].copy_from_slice(b"key-mat");
    ctx[7..15].copy_from_slice(&counter.to_be_bytes());
    ctx[15..79].copy_from_slice(key_slot_id);
    let mut digest = kmac_digest_64(seed_key, AT_REST_SUBSTITUTE_KEY_SLOT_CUSTOMIZATION, &ctx)?;
    let mut raw = [0_u8; AT_REST_AES_256_KEY_BYTES];
    raw.copy_from_slice(&digest[..AT_REST_AES_256_KEY_BYTES]);
    digest.fill(0_u8);
    let key_bytes = ensure_non_zero(raw).to_vec();
    raw.fill(0_u8);
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: AT_REST_AES_256_KEY_BYTES,
        },
        secret_bytes: key_bytes,
    })
    .map_err(|err| {
        AtRestSubstituteMemberError::Declaration(AtRestCipherDeclarationError::SecretWrapper(err))
    })
}

pub(super) fn derive_ciphertext_custody_id(
    seed_key: &SecretWrapper,
    counter: u64,
    key_slot_id: &[u8; BYTES64_IDENTIFIER_BYTES],
    aad_commitment_digest: &[u8; BYTES64_IDENTIFIER_BYTES],
    nonce: &[u8; AES_256_GCM_NONCE_BYTES],
) -> InternalMemberBytesReturn<BYTES64_IDENTIFIER_BYTES> {
    let mut ctx = [0_u8; 148];
    ctx[..8].copy_from_slice(&counter.to_be_bytes());
    ctx[8..72].copy_from_slice(key_slot_id);
    ctx[72..136].copy_from_slice(aad_commitment_digest);
    ctx[136..148].copy_from_slice(nonce);
    let digest = kmac_digest_64(seed_key, AT_REST_SUBSTITUTE_CUSTODY_ID_CUSTOMIZATION, &ctx)?;
    Ok(ensure_non_zero(digest))
}

pub(super) fn xor_kmac_keystream(
    active_key: &SecretWrapper,
    nonce: &[u8; AES_256_GCM_NONCE_BYTES],
    key_slot_id: &[u8; BYTES64_IDENTIFIER_BYTES],
    aad_commitment_digest: &[u8; BYTES64_IDENTIFIER_BYTES],
    buffer: &mut [u8],
) -> InternalMemberUnitReturn {
    let digest_key = active_key.expose_secret_bytes();
    let mut ctx = [0_u8; STREAM_CONTEXT_BYTES];
    ctx[..12].copy_from_slice(nonce);
    ctx[12..76].copy_from_slice(key_slot_id);
    ctx[76..140].copy_from_slice(aad_commitment_digest);
    let mut block_counter = 0_u64;
    for chunk in buffer.chunks_mut(KEYED_DIGEST_BYTE_LENGTH) {
        ctx[140..148].copy_from_slice(&block_counter.to_be_bytes());
        let stream_block = active_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization: AT_REST_SUBSTITUTE_STREAM_CUSTOMIZATION,
                context: &ctx,
            })
            .map_err(|err| {
                AtRestSubstituteMemberError::Declaration(
                    AtRestCipherDeclarationError::SecretWrapper(err),
                )
            })?;
        for (dst, &ks) in chunk.iter_mut().zip(stream_block.bytes.iter()) {
            *dst ^= ks;
        }
        block_counter = block_counter
            .checked_add(1)
            .ok_or(AtRestSubstituteMemberError::NonceSequenceOverflow)?;
    }
    Ok(())
}

fn encode_ciphertext_form_tag(
    ciphertext_form: AtRestCiphertextFormDescriptor,
) -> InternalMemberBytesReturn<CIPHERTEXT_FORM_WIRE_TAG_BYTES> {
    let pt_wire = ciphertext_form
        .plaintext_form()
        .encode_wire_bytes()
        .map_err(AtRestSubstituteMemberError::Declaration)?;
    let mut out = [0_u8; CIPHERTEXT_FORM_WIRE_TAG_BYTES];
    out[0] = ciphertext_form.form_kind().wire_code();
    out[1] = ciphertext_form.suite().wire_code();
    out[2] = ciphertext_form.context_form().wire_code();
    out[3..CIPHERTEXT_FORM_WIRE_TAG_BYTES].copy_from_slice(&pt_wire);
    Ok(out)
}

pub(super) fn compute_auth_tag(
    active_key: &SecretWrapper,
    nonce: &[u8; AES_256_GCM_NONCE_BYTES],
    key_slot_id: &[u8; BYTES64_IDENTIFIER_BYTES],
    aad_commitment_digest: &[u8; BYTES64_IDENTIFIER_BYTES],
    ciphertext_form: AtRestCiphertextFormDescriptor,
    ciphertext_payload: &[u8],
) -> InternalMemberBytesReturn<AES_256_GCM_TAG_BYTES> {
    let form_tag = encode_ciphertext_form_tag(ciphertext_form)?;
    let payload_len_u32 = u32::try_from(ciphertext_payload.len()).map_err(|_| {
        AtRestSubstituteMemberError::Declaration(AtRestCipherDeclarationError::ArithmeticOverflow)
    })?;
    let mut header = [0_u8; 157];
    header[..12].copy_from_slice(nonce);
    header[12..76].copy_from_slice(key_slot_id);
    header[76..140].copy_from_slice(aad_commitment_digest);
    header[140..153].copy_from_slice(&form_tag);
    header[153..157].copy_from_slice(&payload_len_u32.to_be_bytes());

    let mut running = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    let mut chunk_idx = 0_u32;
    let digest_key = active_key.expose_secret_bytes();
    for chunk in ciphertext_payload.chunks(TAG_CHUNK_BYTES) {
        let cap = header
            .len()
            .checked_add(4)
            .and_then(|n| n.checked_add(KEYED_DIGEST_BYTE_LENGTH))
            .and_then(|n| n.checked_add(chunk.len()))
            .ok_or(AtRestSubstituteMemberError::Declaration(
                AtRestCipherDeclarationError::ArithmeticOverflow,
            ))?;
        let mut ctx = Vec::with_capacity(cap);
        ctx.extend_from_slice(&header);
        ctx.extend_from_slice(&chunk_idx.to_be_bytes());
        ctx.extend_from_slice(&running);
        ctx.extend_from_slice(chunk);
        let digest = active_key
            .keyed_digest(KeyedDigestParams {
                digest_key,
                customization: AT_REST_SUBSTITUTE_TAG_CUSTOMIZATION,
                context: &ctx,
            })
            .map_err(|err| {
                AtRestSubstituteMemberError::Declaration(
                    AtRestCipherDeclarationError::SecretWrapper(err),
                )
            })?;
        running = digest.bytes;
        chunk_idx = chunk_idx
            .checked_add(1)
            .ok_or(AtRestSubstituteMemberError::Declaration(
                AtRestCipherDeclarationError::ArithmeticOverflow,
            ))?;
    }

    let mut tag = [0_u8; AES_256_GCM_TAG_BYTES];
    tag.copy_from_slice(&running[..AES_256_GCM_TAG_BYTES]);
    Ok(tag)
}

pub(super) fn format_hex_bytes<const N: usize>(bytes: &[u8; N]) -> String {
    let mut rendered = String::with_capacity(N.saturating_mul(2));
    for byte in bytes {
        let _ = write!(&mut rendered, "{byte:02x}");
    }
    rendered
}

const fn refusal_kind_label(detail: Option<&AtRestCipherRefusalDetail>) -> &'static str {
    match detail {
        Some(inner) => inner.kind().name(),
        None => "none",
    }
}

const fn refusal_slot_label(detail: Option<&AtRestCipherRefusalDetail>) -> &'static str {
    match detail {
        Some(AtRestCipherRefusalDetail::ReceiptFormRefusal { expected_slot }) => {
            expected_slot.name()
        }
        Some(
            AtRestCipherRefusalDetail::UnselectedIdentifier { .. }
            | AtRestCipherRefusalDetail::ReplayedFailure { .. }
            | AtRestCipherRefusalDetail::LiveLeaseConflict
            | AtRestCipherRefusalDetail::KeyPayloadMismatch
            | AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput,
        )
        | None => "none",
    }
}

const fn recoverable_subject_label(
    descriptors: Option<AtRestRecoverableInputDescriptors>,
) -> &'static str {
    match descriptors {
        Some(
            AtRestRecoverableInputDescriptors::CustodySubject(subject)
            | AtRestRecoverableInputDescriptors::SubjectWithPairwise {
                subject_form: subject,
                ..
            },
        ) => subject.target_kind().name(),
        Some(AtRestRecoverableInputDescriptors::PairwiseSessionKey(_)) | None => "none",
    }
}

pub(super) fn emit_substitute_error_event(error: &AtRestCipherError, duration_millis: u64) {
    let detail = error.refusal_detail();
    let recoverable = error.recoverable_input_descriptors();
    warn!(
        duration_millis,
        operation = error.operation().name(),
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        refusal_kind = refusal_kind_label(detail),
        refusal_slot = refusal_slot_label(detail),
        recoverable_subject = recoverable_subject_label(recoverable),
        "at-rest cipher substitute invocation failed"
    );
}

pub(super) fn emit_substitute_success_event(
    operation: AtRestCipherOperation,
    output: &AtRestCipherOutput,
    duration_millis: u64,
) {
    match output {
        AtRestCipherOutput::SealedCiphertext(sealed) => {
            info!(
                duration_millis,
                operation = operation.name(),
                output_form_kind = sealed.ciphertext.form_descriptor().form_kind().name(),
                context_form = sealed.ciphertext.form_descriptor().context_form().name(),
                plaintext_target = sealed
                    .ciphertext
                    .form_descriptor()
                    .plaintext_form()
                    .target_kind()
                    .name(),
                "at-rest cipher substitute invocation succeeded"
            );
        }
        AtRestCipherOutput::OpenedPlaintext(opened) => {
            info!(
                duration_millis,
                operation = operation.name(),
                plaintext_target = opened.subject.form_descriptor().target_kind().name(),
                "at-rest cipher substitute invocation succeeded"
            );
        }
        AtRestCipherOutput::ErasureConfirmed(erased) => {
            info!(
                duration_millis,
                operation = operation.name(),
                erasure_receipt_kind = erased.erasure_receipt.form_descriptor().form_kind().name(),
                context_form = erased
                    .erasure_receipt
                    .form_descriptor()
                    .context_form()
                    .name(),
                "at-rest cipher substitute invocation succeeded"
            );
        }
    }
}
