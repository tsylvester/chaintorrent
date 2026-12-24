//! Private deterministic `RFC 6979` `secp256k1` cryptography (`k256`) and `CT-KEY-COMMIT-V1` `cSHAKE256-512` key-commitment verification (`tiny-keccak`) with zero vendor type leakage (`CR-03`, `IW-07`, `LC-13`, `X33`).

use k256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use k256::elliptic_curve::subtle::ConstantTimeEq;
use k256::sha2::{Digest, Sha256};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::EIP712_HASH_BYTES;
use protocol_products::key_commitment::{
    KEY_COMMITMENT_DOMAIN_TAG, SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
    SECP256K1_RAW_PUBLIC_KEY_BYTES, SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES,
};
use signature_port::declaration::{
    SignatureContextPolicy, SignatureMessageView, SignatureReplayBinding,
};
use tiny_keccak::{CShake, Hasher};

use crate::declaration::{
    SECP256K1_SCHEME_ID, SECP256K1_SIGNATURE_BYTE_MAX, SECP256K1_SIGNATURE_BYTE_MIN,
};
use crate::error::{Secp256k1SignReason, Secp256k1VerifyReason};

use super::interface::{
    SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES, SECP256K1_CONTEXT_DIGEST_DOMAIN_TAG,
};

pub(super) fn ct_eq_bytes64(
    left: &[u8; BYTES64_IDENTIFIER_BYTES],
    right: &[u8; BYTES64_IDENTIFIER_BYTES],
) -> bool {
    bool::from(left.ct_eq(right))
}

pub(super) fn compute_key_commitment(
    public_key_bytes: &[u8],
) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let preimage = SECP256K1_SCHEME_ID
        .frame_commitment_preimage(public_key_bytes)
        .ok()?;
    let mut hasher = CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG);
    hasher.update(&preimage);
    let mut output = [0_u8; BYTES64_IDENTIFIER_BYTES];
    hasher.finalize(&mut output);
    Some(output)
}

pub(super) fn decode_secp256k1_signing_key(
    raw_scalar: &[u8],
) -> Result<k256::ecdsa::SigningKey, Secp256k1SignReason> {
    k256::ecdsa::SigningKey::from_slice(raw_scalar).map_err(|_| {
        Secp256k1SignReason::InvalidSigningKeyScalar {
            actual_bytes: raw_scalar.len(),
        }
    })
}

pub(super) fn verify_signing_key_commitment_three_widths(
    signing_key: &k256::ecdsa::SigningKey,
    expected_commitment: &[u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<(), Secp256k1SignReason> {
    let verifying_key = signing_key.verifying_key();
    let compressed_point = verifying_key.to_sec1_point(true);
    let uncompressed_point = verifying_key.to_sec1_point(false);
    let compressed_bytes = compressed_point.as_bytes();
    let uncompressed_bytes = uncompressed_point.as_bytes();
    let Some(raw_xy_bytes) = uncompressed_bytes.strip_prefix(&[0x04_u8]) else {
        return Err(Secp256k1SignReason::SigningKeyCommitmentMismatch);
    };

    let Some(compressed_commitment) = compute_key_commitment(compressed_bytes) else {
        return Err(Secp256k1SignReason::SigningKeyCommitmentMismatch);
    };
    let Some(raw_commitment) = compute_key_commitment(raw_xy_bytes) else {
        return Err(Secp256k1SignReason::SigningKeyCommitmentMismatch);
    };
    let Some(uncompressed_commitment) = compute_key_commitment(uncompressed_bytes) else {
        return Err(Secp256k1SignReason::SigningKeyCommitmentMismatch);
    };

    let matches_any = expected_commitment.ct_eq(&compressed_commitment)
        | expected_commitment.ct_eq(&raw_commitment)
        | expected_commitment.ct_eq(&uncompressed_commitment);
    if bool::from(matches_any) {
        Ok(())
    } else {
        Err(Secp256k1SignReason::SigningKeyCommitmentMismatch)
    }
}

pub(super) fn decode_secp256k1_verifying_key(
    public_key_bytes: &[u8],
) -> Result<k256::ecdsa::VerifyingKey, Secp256k1VerifyReason> {
    let invalid = || Secp256k1VerifyReason::InvalidVerifyingKeyEncoding {
        actual_bytes: public_key_bytes.len(),
    };
    match public_key_bytes.len() {
        SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES => {
            if !matches!(public_key_bytes.first(), Some(0x02_u8 | 0x03_u8)) {
                return Err(invalid());
            }
            k256::ecdsa::VerifyingKey::from_sec1_bytes(public_key_bytes).map_err(|_| invalid())
        }
        SECP256K1_RAW_PUBLIC_KEY_BYTES => {
            let mut uncompressed = [0_u8; SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES];
            if let Some(prefix) = uncompressed.first_mut() {
                *prefix = 0x04_u8;
            }
            if let Some(coords) = uncompressed.get_mut(1..) {
                coords.copy_from_slice(public_key_bytes);
            }
            k256::ecdsa::VerifyingKey::from_sec1_bytes(&uncompressed).map_err(|_| invalid())
        }
        SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES => {
            if !matches!(public_key_bytes.first(), Some(0x04_u8)) {
                return Err(invalid());
            }
            k256::ecdsa::VerifyingKey::from_sec1_bytes(public_key_bytes).map_err(|_| invalid())
        }
        _ => Err(invalid()),
    }
}

pub(super) fn derive_message_prehash(
    message_view: &SignatureMessageView,
) -> Option<[u8; EIP712_HASH_BYTES]> {
    match message_view.context_policy {
        SignatureContextPolicy::EmptyExternalStandard => {
            <[u8; EIP712_HASH_BYTES]>::try_from(message_view.message_bytes.as_slice()).ok()
        }
        SignatureContextPolicy::RequiredNonEmpty => {
            let ctx_len = u8::try_from(message_view.domain_context.len()).ok()?;
            let msg_len = u32::try_from(message_view.message_bytes.len()).ok()?;
            let mut hasher = Sha256::new();
            hasher.update(SECP256K1_CONTEXT_DIGEST_DOMAIN_TAG);
            hasher.update([message_view.layer_role.wire_code()]);
            hasher.update([message_view.replay_binding.kind().wire_code()]);
            match message_view.replay_binding {
                SignatureReplayBinding::LayerScopedNoCounter => {}
                SignatureReplayBinding::ExplicitIntentCounter(nonce) => {
                    hasher.update(nonce.counter().to_be_bytes());
                }
                SignatureReplayBinding::ExplicitVoucherIdentifier(nonce) => {
                    hasher.update(nonce.nonce().to_be_bytes());
                }
                SignatureReplayBinding::ExplicitRotationCounter(counter) => {
                    hasher.update(counter.to_be_bytes());
                }
            }
            hasher.update([ctx_len]);
            hasher.update(&message_view.domain_context);
            hasher.update(msg_len.to_be_bytes());
            hasher.update(&message_view.message_bytes);
            let digest: [u8; EIP712_HASH_BYTES] = hasher.finalize().into();
            Some(digest)
        }
    }
}

pub(super) fn sign_prehash_slice_canonical_low_s(
    signing_key: &k256::ecdsa::SigningKey,
    prehash: &[u8],
) -> Result<Vec<u8>, Secp256k1SignReason> {
    if prehash.len() != EIP712_HASH_BYTES {
        return Err(Secp256k1SignReason::DeterministicSigningRefused);
    }
    let signature: k256::ecdsa::Signature = signing_key
        .sign_prehash(prehash)
        .map_err(|_| Secp256k1SignReason::DeterministicSigningRefused)?;
    let canonical = signature.normalize_s();
    Ok(canonical.to_bytes().to_vec())
}

pub(super) fn verify_signature_canonical_low_s(
    verifying_key: &k256::ecdsa::VerifyingKey,
    prehash: &[u8; EIP712_HASH_BYTES],
    signature_bytes: &[u8],
) -> Result<(), Secp256k1VerifyReason> {
    let invalid_sig = || Secp256k1VerifyReason::InvalidSignatureEncoding {
        actual_bytes: signature_bytes.len(),
    };
    let compact_bytes: &[u8] = match signature_bytes.len() {
        SECP256K1_SIGNATURE_BYTE_MIN => signature_bytes,
        SECP256K1_SIGNATURE_BYTE_MAX => {
            let Some((compact, trailer_slice)) =
                signature_bytes.split_at_checked(SECP256K1_SIGNATURE_BYTE_MIN)
            else {
                return Err(invalid_sig());
            };
            let Some(&trailer) = trailer_slice.first() else {
                return Err(invalid_sig());
            };
            if !SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES.contains(&trailer) {
                return Err(invalid_sig());
            }
            compact
        }
        _ => return Err(invalid_sig()),
    };
    let signature = k256::ecdsa::Signature::from_slice(compact_bytes).map_err(|_| invalid_sig())?;
    if signature.normalize_s() != signature {
        return Err(Secp256k1VerifyReason::NonCanonicalHighSSignature);
    }
    verifying_key
        .verify_prehash(prehash, &signature)
        .map_err(|_| Secp256k1VerifyReason::VerificationRejected)
}
