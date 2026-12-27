//! Private `SHA-512` digest, transcript framing, `p256` ECDSA, `fips204` `ML-DSA-87`, and `zeroize` cryptographic primitives for [`super`] (`SI-04@v2`, `XA-08@v2`, `S30@v2`).

use artifact_verifier_port::declaration::SignedArtifactBundleView;
use fips204::ml_dsa_87::PublicKey as MlDsa87PublicKey;
use fips204::traits::{SerDes, Verifier as Fips204Verifier};
use p256::ecdsa::signature::Verifier as P256Verifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, RotationGuardedPqKeyCommitmentView,
    SignatureSchemeId,
};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::error::AppleNotarizationFailureDetail;
use crate::settings::StapledTicketPolicy;

#[cfg(any(test, feature = "test-support"))]
use fips204::ml_dsa_87::KG as MlDsa87KeyGen;
#[cfg(any(test, feature = "test-support"))]
use fips204::traits::{KeyGen as Fips204KeyGen, Signer as Fips204Signer};
#[cfg(any(test, feature = "test-support"))]
use p256::ecdsa::SigningKey as P256SigningKey;
#[cfg(any(test, feature = "test-support"))]
use p256::ecdsa::signature::Signer as P256Signer;

const DEV_ID_KEY_COMMITMENT_TAG: &[u8] = b"CT-APPLE-DEV-ID-KEY-V1";
const DEV_ID_SIGNATURE_TAG: &[u8] = b"CT-APPLE-DEV-ID-SIG-V1";
const BUNDLE_DIGEST_TAG: &[u8] = b"CT-APPLE-BUNDLE-DIGEST-V1";
const NOTARY_TICKET_TAG: &[u8] = b"CT-APPLE-NOTARY-TICKET-V1";
const PQ_ROTATION_SELF_SIG_TAG: &[u8] = b"CT-PQ-ROTATION-V1";

/// Setting-named bound reached during private cryptographic/ticket verification, returned to the async caller for `tracing` emission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CryptoBoundHit {
    MaxCertificateChainDepth { limit: u8, actual: u8 },
    StapledTicketPolicy { required: StapledTicketPolicy },
    MinNotarizationTicketVersion { min_version: u8, actual_version: u8 },
}

/// Private cryptographic verification failure pairing the closed failure detail with any reached setting bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CryptoVerifyError {
    pub(super) detail: AppleNotarizationFailureDetail,
    pub(super) bound_hit: Option<CryptoBoundHit>,
}

impl CryptoVerifyError {
    pub(super) const fn without_bound(detail: AppleNotarizationFailureDetail) -> Self {
        Self {
            detail,
            bound_hit: None,
        }
    }

    pub(super) const fn with_bound(
        detail: AppleNotarizationFailureDetail,
        bound_hit: CryptoBoundHit,
    ) -> Self {
        Self {
            detail,
            bound_hit: Some(bound_hit),
        }
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        b'A'..=b'F' => byte.checked_sub(b'A').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

pub(super) fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let raw = text.as_bytes();
    let (chunks, remainder) = raw.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[hi_byte, lo_byte] in chunks {
        let hi = hex_nibble(hi_byte)?;
        let lo = hex_nibble(lo_byte)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let cap = bytes.len().saturating_mul(2);
    let mut out = String::with_capacity(cap);
    for &b in bytes {
        let hi_idx = usize::from(b >> 4);
        let lo_idx = usize::from(b & 0x0F);
        if let (Some(&hi), Some(&lo)) = (HEX.get(hi_idx), HEX.get(lo_idx)) {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}

pub(super) fn compute_signer_key_commitment(
    scheme: SignatureSchemeId,
    public_key_bytes: &[u8],
) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let mut hasher = Sha512::new();
    hasher.update(DEV_ID_KEY_COMMITMENT_TAG);
    hasher.update(scheme.wire_code().to_be_bytes());
    hasher.update(public_key_bytes);
    let digest = hasher.finalize();
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    out.copy_from_slice(digest.as_slice());
    out
}

pub(super) fn compute_bundle_digest(
    artifact_sha512_digest: &[u8; BYTES64_IDENTIFIER_BYTES],
    signature_bundle_bytes: &[u8],
) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let mut hasher = Sha512::new();
    hasher.update(BUNDLE_DIGEST_TAG);
    hasher.update(artifact_sha512_digest);
    hasher.update(signature_bundle_bytes);
    let digest = hasher.finalize();
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    out.copy_from_slice(digest.as_slice());
    out
}

pub(super) fn build_dev_id_signing_transcript(
    bundle_view: &SignedArtifactBundleView,
    trusted_root_id: &str,
    cert_chain_depth: u8,
    hardened_runtime: bool,
) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::new());
    buf.extend_from_slice(DEV_ID_SIGNATURE_TAG);
    buf.push(bundle_view.target_os.wire_code());
    buf.push(bundle_view.target_arch.wire_code());
    buf.push(bundle_view.artifact_role.wire_code());
    buf.push(bundle_view.update_channel.wire_code());
    buf.extend_from_slice(&bundle_view.release_version.major().to_be_bytes());
    buf.extend_from_slice(&bundle_view.release_version.minor().to_be_bytes());
    buf.extend_from_slice(&bundle_view.release_version.patch().to_be_bytes());
    buf.extend_from_slice(&bundle_view.release_version.build_sequence().to_be_bytes());
    buf.extend_from_slice(&bundle_view.artifact_byte_length.to_be_bytes());
    buf.extend_from_slice(&bundle_view.artifact_sha512_digest);
    let root_bytes = trusted_root_id.as_bytes();
    let root_len = u32::try_from(root_bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&root_len.to_be_bytes());
    buf.extend_from_slice(root_bytes);
    buf.push(cert_chain_depth);
    buf.push(u8::from(hardened_runtime));
    buf
}

pub(super) fn build_notary_ticket_transcript(
    ticket_version: u8,
    trusted_root_id: &str,
    hardened_runtime: bool,
    bundle_digest: &[u8; BYTES64_IDENTIFIER_BYTES],
    compatibility_suite_digest: &[u8; BYTES64_IDENTIFIER_BYTES],
    signed_at_unix_millis: u64,
    ticket_sequence: u64,
) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::new());
    buf.extend_from_slice(NOTARY_TICKET_TAG);
    buf.push(ticket_version);
    let root_bytes = trusted_root_id.as_bytes();
    let root_len = u32::try_from(root_bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&root_len.to_be_bytes());
    buf.extend_from_slice(root_bytes);
    buf.push(u8::from(hardened_runtime));
    buf.extend_from_slice(bundle_digest);
    buf.extend_from_slice(compatibility_suite_digest);
    buf.extend_from_slice(&signed_at_unix_millis.to_be_bytes());
    buf.extend_from_slice(&ticket_sequence.to_be_bytes());
    buf
}

pub(super) fn build_pq_rotation_transcript(
    scheme_id: SignatureSchemeId,
    previous_commitment: &[u8; BYTES64_IDENTIFIER_BYTES],
    new_commitment: &[u8; BYTES64_IDENTIFIER_BYTES],
    explicit_rotation_nonce: u64,
) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::new());
    buf.extend_from_slice(PQ_ROTATION_SELF_SIG_TAG);
    buf.extend_from_slice(&scheme_id.wire_code().to_be_bytes());
    buf.extend_from_slice(previous_commitment);
    buf.extend_from_slice(new_commitment);
    buf.extend_from_slice(&explicit_rotation_nonce.to_be_bytes());
    buf
}

/// Verifies the `ML-DSA-87` self-signature carried by a `RotationGuardedMlDsa87` `PqKeyCommitment` (`XA-08@v2`).
pub(super) fn verify_rotation_anchor_self_signature(
    view: &RotationGuardedPqKeyCommitmentView,
) -> bool {
    if view.scheme_id != SignatureSchemeId::MlDsa87 {
        return false;
    }
    if view.authorizing_mldsa87_public_key.len() != ML_DSA_87_PUBLIC_KEY_BYTES
        || view.mldsa87_self_signature.len() != ML_DSA_87_SIGNATURE_BYTES
    {
        return false;
    }
    let mut pk_bytes = Zeroizing::new([0_u8; ML_DSA_87_PUBLIC_KEY_BYTES]);
    pk_bytes.copy_from_slice(&view.authorizing_mldsa87_public_key);
    let mut sig_bytes = Zeroizing::new([0_u8; ML_DSA_87_SIGNATURE_BYTES]);
    sig_bytes.copy_from_slice(&view.mldsa87_self_signature);
    let Ok(pk) = MlDsa87PublicKey::try_from_bytes(*pk_bytes) else {
        return false;
    };
    let transcript = build_pq_rotation_transcript(
        view.scheme_id,
        &view.previous_commitment,
        &view.new_commitment,
        view.explicit_rotation_nonce,
    );
    pk.verify(&transcript, &sig_bytes, b"")
}

pub(super) fn verify_signature_bytes(
    scheme: SignatureSchemeId,
    public_key_bytes: &[u8],
    signature_bytes: &[u8],
    message: &[u8],
) -> bool {
    match scheme {
        SignatureSchemeId::EcdsaP256 => {
            let Ok(vk) = P256VerifyingKey::from_sec1_bytes(public_key_bytes) else {
                return false;
            };
            let Ok(sig) = P256Signature::from_slice(signature_bytes) else {
                return false;
            };
            vk.verify(message, &sig).is_ok()
        }
        SignatureSchemeId::MlDsa87 => {
            if public_key_bytes.len() != ML_DSA_87_PUBLIC_KEY_BYTES
                || signature_bytes.len() != ML_DSA_87_SIGNATURE_BYTES
            {
                return false;
            }
            let mut pk_arr = Zeroizing::new([0_u8; ML_DSA_87_PUBLIC_KEY_BYTES]);
            pk_arr.copy_from_slice(public_key_bytes);
            let mut sig_arr = Zeroizing::new([0_u8; ML_DSA_87_SIGNATURE_BYTES]);
            sig_arr.copy_from_slice(signature_bytes);
            let Ok(pk) = MlDsa87PublicKey::try_from_bytes(*pk_arr) else {
                return false;
            };
            pk.verify(message, &sig_arr, b"")
        }
        SignatureSchemeId::MlDsa65
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1
        | SignatureSchemeId::EcdsaP384 => false,
    }
}

/// Deterministic `test-support` signing helper returning `(public_key_bytes, signature_bytes)` for `EcdsaP256` or `MlDsa87`.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn sign_for_test_fixture(
    scheme: SignatureSchemeId,
    seed: [u8; 32],
    message: &[u8],
) -> Option<(Vec<u8>, Vec<u8>)> {
    match scheme {
        SignatureSchemeId::EcdsaP256 => {
            let mut normalized = Zeroizing::new(seed);
            if *normalized == [0_u8; 32] {
                normalized[31] = 1_u8;
            }
            let sk = P256SigningKey::from_bytes(&(*normalized).into()).ok()?;
            let pk_bytes = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
            let sig: P256Signature = sk.sign(message);
            Some((pk_bytes, sig.to_bytes().to_vec()))
        }
        SignatureSchemeId::MlDsa87 => {
            let (pk, sk) = MlDsa87KeyGen::keygen_from_seed(&seed);
            let sig = sk.try_sign_with_seed(&[0_u8; 32], message, b"").ok()?;
            Some((pk.into_bytes().to_vec(), sig.to_vec()))
        }
        SignatureSchemeId::MlDsa65
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1
        | SignatureSchemeId::EcdsaP384 => None,
    }
}

/// Deterministic `test-support` helper deriving the public key bytes for `EcdsaP256` or `MlDsa87` from a `32`-byte seed.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn derive_public_key_for_test_fixture(
    scheme: SignatureSchemeId,
    seed: [u8; 32],
) -> Option<Vec<u8>> {
    match scheme {
        SignatureSchemeId::EcdsaP256 => {
            let mut normalized = Zeroizing::new(seed);
            if *normalized == [0_u8; 32] {
                normalized[31] = 1_u8;
            }
            let sk = P256SigningKey::from_bytes(&(*normalized).into()).ok()?;
            Some(sk.verifying_key().to_sec1_point(true).as_bytes().to_vec())
        }
        SignatureSchemeId::MlDsa87 => {
            let (pk, _sk) = MlDsa87KeyGen::keygen_from_seed(&seed);
            Some(pk.into_bytes().to_vec())
        }
        SignatureSchemeId::MlDsa65
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1
        | SignatureSchemeId::EcdsaP384 => None,
    }
}
