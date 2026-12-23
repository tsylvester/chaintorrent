//! Private RustCrypto `p256` deterministic `RFC 6979` `ECDSA P-256` signing, verification,
//! `CT-KEY-COMMIT-V1` `cSHAKE256-512` key-commitment computation, and `CT-ECDSA-P256-CTX-V1`
//! injective domain-context transcript framing for [`super`] (`CR-03`, `IW-07`, `LC-13`, `LC08`).

use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    MAX_ECDSA_P256_SIGNATURE_BYTES, MIN_ECDSA_P256_SIGNATURE_BYTES,
};
use protocol_products::key_commitment::{
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    KEY_COMMITMENT_DOMAIN_TAG, SignatureSchemeId,
};
use signature_port::declaration::{
    ECDSA_P256_SIGNING_KEY_BYTES, SignatureContextPolicy, SignatureLayerRole,
};
use tiny_keccak::{CShake, Hasher as _};
use zeroize::Zeroizing;

use crate::error::{P256SignErrorReason, P256VerifyErrorReason};

const CTX_TRANSCRIPT_PREFIX: &[u8] = b"CT-ECDSA-P256-CTX-V1";
const DER_SEQUENCE_TAG: u8 = 0x30_u8;
const DER_INTEGER_TAG: u8 = 0x02_u8;
const DER_64_BYTE_PREFIX: [u8; 3] = [DER_SEQUENCE_TAG, 0x3E_u8, DER_INTEGER_TAG];
const MAX_P256_DER_INTEGER_BODY_BYTES: usize = 33_usize;

pub(super) struct P256SignCryptoParams<'a> {
    pub(super) signing_key: &'a SigningKey,
    pub(super) context_policy: SignatureContextPolicy,
    pub(super) layer_role: SignatureLayerRole,
    pub(super) domain_context: &'a [u8],
    pub(super) message_bytes: &'a [u8],
}

pub(super) struct P256VerifyCryptoParams<'a> {
    pub(super) verifying_key: &'a VerifyingKey,
    pub(super) signature: Signature,
    pub(super) context_policy: SignatureContextPolicy,
    pub(super) layer_role: SignatureLayerRole,
    pub(super) domain_context: &'a [u8],
    pub(super) message_bytes: &'a [u8],
}

pub(super) fn compute_p256_key_commitment(
    public_key_bytes: &[u8],
) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let preimage = SignatureSchemeId::EcdsaP256
        .frame_commitment_preimage(public_key_bytes)
        .ok()?;
    let mut sponge = CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG);
    sponge.update(&preimage);
    let mut commitment = [0_u8; BYTES64_IDENTIFIER_BYTES];
    sponge.finalize(&mut commitment);
    Some(commitment)
}

pub(super) fn frame_p256_transcript(
    layer_role: SignatureLayerRole,
    domain_context: &[u8],
    message_bytes: &[u8],
) -> Result<Vec<u8>, P256SignErrorReason> {
    let ctx_len_u8 =
        u8::try_from(domain_context.len()).map_err(|_| P256SignErrorReason::SigningFailed)?;
    let msg_len_u32 =
        u32::try_from(message_bytes.len()).map_err(|_| P256SignErrorReason::SigningFailed)?;

    let total_len = CTX_TRANSCRIPT_PREFIX
        .len()
        .checked_add(1_usize)
        .and_then(|n| n.checked_add(1_usize))
        .and_then(|n| n.checked_add(domain_context.len()))
        .and_then(|n| n.checked_add(4_usize))
        .and_then(|n| n.checked_add(message_bytes.len()))
        .ok_or(P256SignErrorReason::SigningFailed)?;

    let mut framed = Vec::with_capacity(total_len);
    framed.extend_from_slice(CTX_TRANSCRIPT_PREFIX);
    framed.push(layer_role.wire_code());
    framed.push(ctx_len_u8);
    framed.extend_from_slice(domain_context);
    framed.extend_from_slice(&msg_len_u32.to_be_bytes());
    framed.extend_from_slice(message_bytes);
    Ok(framed)
}

pub(super) fn decode_p256_signing_key(
    raw_scalar_bytes: &[u8],
) -> Result<SigningKey, P256SignErrorReason> {
    let mut scalar_buf = Zeroizing::new([0_u8; ECDSA_P256_SIGNING_KEY_BYTES]);
    if raw_scalar_bytes.len() != ECDSA_P256_SIGNING_KEY_BYTES {
        return Err(P256SignErrorReason::InvalidSigningKeyScalar);
    }
    scalar_buf.copy_from_slice(raw_scalar_bytes);
    SigningKey::from_bytes(&(*scalar_buf).into())
        .map_err(|_| P256SignErrorReason::InvalidSigningKeyScalar)
}

pub(super) fn verify_signing_key_commitment(
    signing_key: &SigningKey,
    claimed_commitment: &[u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<(), P256SignErrorReason> {
    let verifying_key = signing_key.verifying_key();
    let compressed_point = verifying_key.to_sec1_point(true);
    let uncompressed_point = verifying_key.to_sec1_point(false);

    let compressed_matches = compute_p256_key_commitment(compressed_point.as_bytes())
        .is_some_and(|expected| expected == *claimed_commitment);
    let uncompressed_matches = compute_p256_key_commitment(uncompressed_point.as_bytes())
        .is_some_and(|expected| expected == *claimed_commitment);

    if compressed_matches || uncompressed_matches {
        Ok(())
    } else {
        Err(P256SignErrorReason::SigningKeyCommitmentMismatch)
    }
}

pub(super) fn sign_p256_deterministic(
    params: P256SignCryptoParams<'_>,
) -> Result<Vec<u8>, P256SignErrorReason> {
    let signature: Signature = match params.context_policy {
        SignatureContextPolicy::EmptyExternalStandard => params
            .signing_key
            .try_sign(params.message_bytes)
            .map_err(|_| P256SignErrorReason::SigningFailed)?,
        SignatureContextPolicy::RequiredNonEmpty => {
            let framed = frame_p256_transcript(
                params.layer_role,
                params.domain_context,
                params.message_bytes,
            )?;
            params
                .signing_key
                .try_sign(&framed)
                .map_err(|_| P256SignErrorReason::SigningFailed)?
        }
    };

    let normalized = signature.normalize_s();
    Ok(normalized.to_bytes().to_vec())
}

pub(super) fn decode_p256_verifying_key(
    public_key_bytes: &[u8],
) -> Result<VerifyingKey, P256VerifyErrorReason> {
    let valid_sec1_prefix = matches!(
        (public_key_bytes.len(), public_key_bytes.first().copied()),
        (
            ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES,
            Some(0x02_u8 | 0x03_u8),
        ) | (ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES, Some(0x04_u8))
    );
    if !valid_sec1_prefix {
        return Err(P256VerifyErrorReason::InvalidVerifyingKeyEncoding);
    }
    VerifyingKey::from_sec1_bytes(public_key_bytes)
        .map_err(|_| P256VerifyErrorReason::InvalidVerifyingKeyEncoding)
}

pub(super) fn verify_verifying_key_commitment(
    public_key_bytes: &[u8],
    claimed_commitment: &[u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<(), P256VerifyErrorReason> {
    let expected = compute_p256_key_commitment(public_key_bytes)
        .ok_or(P256VerifyErrorReason::VerifyingKeyCommitmentMismatch)?;
    if expected == *claimed_commitment {
        Ok(())
    } else {
        Err(P256VerifyErrorReason::VerifyingKeyCommitmentMismatch)
    }
}

fn parse_canonical_der_positive_int(slice: &[u8]) -> Option<&[u8]> {
    let (&tag, after_tag) = slice.split_first()?;
    if tag != DER_INTEGER_TAG {
        return None;
    }
    let (&len_byte, after_len) = after_tag.split_first()?;
    // Short-form DER length only (< 0x80), non-empty, bounded to 33 bytes for P-256.
    if len_byte == 0_u8 || len_byte >= 0x80_u8 {
        return None;
    }
    let int_len = usize::from(len_byte);
    if int_len > MAX_P256_DER_INTEGER_BODY_BYTES || after_len.len() < int_len {
        return None;
    }
    let (body, rest) = after_len.split_at(int_len);
    let first = *body.first()?;
    // Negative ASN.1 INTEGER is forbidden for positive ECDSA r/s.
    if first >= 0x80_u8 {
        return None;
    }
    // Leading 0x00 is permitted solely when the following byte has MSB set (>= 0x80).
    if first == 0x00_u8 {
        let second = *body.get(1)?;
        if second < 0x80_u8 {
            return None;
        }
    }
    Some(rest)
}

fn is_strict_canonical_der_p256_signature(bytes: &[u8]) -> bool {
    let Some((&seq_tag, after_seq_tag)) = bytes.split_first() else {
        return false;
    };
    if seq_tag != DER_SEQUENCE_TAG {
        return false;
    }
    let Some((&seq_len_byte, seq_body)) = after_seq_tag.split_first() else {
        return false;
    };
    if seq_len_byte >= 0x80_u8 || usize::from(seq_len_byte) != seq_body.len() {
        return false;
    }
    let Some(after_r) = parse_canonical_der_positive_int(seq_body) else {
        return false;
    };
    let Some(after_s) = parse_canonical_der_positive_int(after_r) else {
        return false;
    };
    after_s.is_empty()
}

pub(super) fn decode_p256_signature(
    signature_bytes: &[u8],
) -> Result<Signature, P256VerifyErrorReason> {
    let len = signature_bytes.len();
    if len == MIN_ECDSA_P256_SIGNATURE_BYTES {
        if signature_bytes.starts_with(&DER_64_BYTE_PREFIX)
            && is_strict_canonical_der_p256_signature(signature_bytes)
            && let Ok(der_sig) = Signature::from_der(signature_bytes)
        {
            return Ok(der_sig);
        }
        return Signature::from_slice(signature_bytes)
            .map_err(|_| P256VerifyErrorReason::InvalidSignatureEncoding);
    }

    if len > MIN_ECDSA_P256_SIGNATURE_BYTES && len <= MAX_ECDSA_P256_SIGNATURE_BYTES {
        if !is_strict_canonical_der_p256_signature(signature_bytes) {
            return Err(P256VerifyErrorReason::InvalidSignatureEncoding);
        }
        return Signature::from_der(signature_bytes)
            .map_err(|_| P256VerifyErrorReason::InvalidSignatureEncoding);
    }

    Err(P256VerifyErrorReason::InvalidSignatureEncoding)
}

pub(super) fn verify_p256_signature(
    params: P256VerifyCryptoParams<'_>,
) -> Result<(), P256VerifyErrorReason> {
    let normalized = params.signature.normalize_s();
    match params.context_policy {
        SignatureContextPolicy::EmptyExternalStandard => params
            .verifying_key
            .verify(params.message_bytes, &normalized)
            .map_err(|_| P256VerifyErrorReason::VerificationFailed),
        SignatureContextPolicy::RequiredNonEmpty => {
            let framed = frame_p256_transcript(
                params.layer_role,
                params.domain_context,
                params.message_bytes,
            )
            .map_err(|_| P256VerifyErrorReason::VerificationFailed)?;
            params
                .verifying_key
                .verify(&framed, &normalized)
                .map_err(|_| P256VerifyErrorReason::VerificationFailed)
        }
    }
}
