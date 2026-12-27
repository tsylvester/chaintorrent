//! Private `cosign` bundle JSON parser, Rekor transparency-log Merkle inclusion and checkpoint quorum verifier, and `ML-DSA-87` rotation-anchor verifier confining `serde_json`, `p256`, `fips204`, `sha2`, `subtle`, and `zeroize` locally for [`super`] (`SI-04@v2`, `XA-08@v2`, `S30@v2`).

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{ArtifactProvenanceBundleView, SignedArtifactBundleView};
use fips204::ml_dsa_87::PublicKey as MlDsa87PublicKey;
use fips204::traits::{SerDes as _, Verifier as _};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitmentView, SignatureSchemeId,
};
use serde_json::Value;
use sha2::{Digest as _, Sha512};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::error::{CosignBundleDefect, RekorAttestationDefect, SigstoreVerifierErrorKind};
use crate::settings::{RekorInclusionPolicy, SigstoreVerifierSettings};

const COSIGN_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle+json;version=0.3";
const COSIGN_SIGNING_DOMAIN: &[u8] = b"chaintorrent.sigstore.cosign.v1";
const REKOR_CHECKPOINT_DOMAIN: &[u8] = b"chaintorrent.sigstore.rekor.checkpoint.v1";
const ROTATION_ANCHOR_DOMAIN: &[u8] = b"chaintorrent.sigstore.rotation-anchor.v1";

pub(super) fn sha512_digest(data: &[u8]) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let digest = Sha512::digest(data);
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    out.copy_from_slice(&digest);
    out
}

pub(super) fn ct_eq_bytes(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        b'A'..=b'F' => byte.checked_sub(b'A').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn decode_hex_64(input: &str) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let bytes = decode_hex(input)?;
    if bytes.len() != BYTES64_IDENTIFIER_BYTES {
        return None;
    }
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn build_cosign_signing_message(view: &SignedArtifactBundleView) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(COSIGN_SIGNING_DOMAIN);
    msg.push(view.target_os.wire_code());
    msg.push(view.target_arch.wire_code());
    msg.push(view.artifact_role.wire_code());
    msg.push(view.update_channel.wire_code());
    msg.extend_from_slice(&view.release_version.major().to_be_bytes());
    msg.extend_from_slice(&view.release_version.minor().to_be_bytes());
    msg.extend_from_slice(&view.release_version.patch().to_be_bytes());
    msg.extend_from_slice(&view.release_version.build_sequence().to_be_bytes());
    msg.extend_from_slice(&view.artifact_byte_length.to_be_bytes());
    msg.extend_from_slice(&view.artifact_sha512_digest);
    msg
}

fn verify_p256_signature(public_key_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(verifying_key) = P256VerifyingKey::from_sec1_bytes(public_key_bytes) else {
        return false;
    };
    let parsed_sig =
        P256Signature::from_slice(sig_bytes).or_else(|_| P256Signature::from_der(sig_bytes));
    let Ok(signature) = parsed_sig else {
        return false;
    };
    verifying_key.verify(msg, &signature).is_ok()
}

fn verify_ml_dsa_87_signature(public_key_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; ML_DSA_87_PUBLIC_KEY_BYTES], _> = public_key_bytes.try_into()
    else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ML_DSA_87_SIGNATURE_BYTES], _> = sig_bytes.try_into() else {
        return false;
    };
    let Ok(pk) = MlDsa87PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    pk.verify(msg, &sig_arr, b"")
}

/// Verifies an optional `ML-DSA-87` post-quantum rotation-anchor view fail-closed (`XA-08@v2`).
pub(super) fn verify_rotation_anchor(
    anchor_view: &PqKeyCommitmentView,
) -> Result<(), SigstoreVerifierErrorKind> {
    match anchor_view {
        PqKeyCommitmentView::InitialAnchor(initial) => {
            if initial.scheme_id != SignatureSchemeId::MlDsa87 {
                return Err(SigstoreVerifierErrorKind::RotationAnchorPolicyRefused);
            }
            Ok(())
        }
        PqKeyCommitmentView::RotationGuarded(guarded) => {
            if guarded.scheme_id != SignatureSchemeId::MlDsa87 {
                return Err(SigstoreVerifierErrorKind::RotationAnchorPolicyRefused);
            }
            let mut transcript = Vec::with_capacity(180);
            transcript.extend_from_slice(ROTATION_ANCHOR_DOMAIN);
            transcript.extend_from_slice(&guarded.previous_commitment);
            transcript.extend_from_slice(&guarded.new_commitment);
            transcript.extend_from_slice(&guarded.explicit_rotation_nonce.to_be_bytes());
            if !verify_ml_dsa_87_signature(
                &guarded.authorizing_mldsa87_public_key,
                &transcript,
                &guarded.mldsa87_self_signature,
            ) {
                return Err(SigstoreVerifierErrorKind::RotationAnchorPolicyRefused);
            }
            Ok(())
        }
    }
}

/// Parses and cryptographically verifies an untrusted `cosign` bundle JSON payload (`SI-04@v2`, `S30@v2`).
pub(super) fn verify_cosign_bundle(
    bundle_view: &SignedArtifactBundleView,
    settings: &SigstoreVerifierSettings,
) -> Result<(), SigstoreVerifierErrorKind> {
    if bundle_view.signature_bundle_bytes.is_empty() {
        return Err(SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::EmptyPayload,
        });
    }

    let parsed: Value =
        serde_json::from_slice(&bundle_view.signature_bundle_bytes).map_err(|_| {
            SigstoreVerifierErrorKind::MalformedCosignBundle {
                detail: CosignBundleDefect::InvalidJsonStructure,
            }
        })?;
    let Some(root) = parsed.as_object() else {
        return Err(SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::InvalidJsonStructure,
        });
    };

    let media_type = root.get("mediaType").and_then(Value::as_str).ok_or(
        SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::UnsupportedMediaType,
        },
    )?;
    if media_type != COSIGN_MEDIA_TYPE {
        return Err(SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::UnsupportedMediaType,
        });
    }

    let sig_hex = root.get("signatureHex").and_then(Value::as_str).ok_or(
        SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::MissingSignatureField,
        },
    )?;
    let sig_bytes =
        decode_hex(sig_hex).ok_or(SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::MissingSignatureField,
        })?;

    let trusted_root_id = root.get("trustedRootId").and_then(Value::as_str).ok_or(
        SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::InvalidCertificateChain,
        },
    )?;
    if trusted_root_id != settings.trusted_root_id() {
        return Err(SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::InvalidCertificateChain,
        });
    }

    let cert_chain = root
        .get("certificateChain")
        .and_then(Value::as_array)
        .ok_or(SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::InvalidCertificateChain,
        })?;
    let max_depth = usize::from(settings.max_certificate_chain_depth());
    if cert_chain.is_empty() || cert_chain.len() > max_depth {
        return Err(SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::InvalidCertificateChain,
        });
    }
    let leaf_pk_hex =
        cert_chain[0]
            .as_str()
            .ok_or(SigstoreVerifierErrorKind::MalformedCosignBundle {
                detail: CosignBundleDefect::InvalidCertificateChain,
            })?;
    let leaf_pk_bytes = Zeroizing::new(decode_hex(leaf_pk_hex).ok_or(
        SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::InvalidCertificateChain,
        },
    )?);

    let artifact_digest_hex = root
        .get("artifactDigestHex")
        .and_then(Value::as_str)
        .ok_or(SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::InvalidJsonStructure,
        })?;
    let declared_digest = decode_hex_64(artifact_digest_hex).ok_or(
        SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::InvalidJsonStructure,
        },
    )?;
    if !ct_eq_bytes(&declared_digest, &bundle_view.artifact_sha512_digest) {
        return Err(SigstoreVerifierErrorKind::ArtifactDigestMismatch);
    }

    let preimage = bundle_view
        .signer_scheme
        .frame_commitment_preimage(&leaf_pk_bytes)
        .map_err(|_| SigstoreVerifierErrorKind::UntrustedSignerCommitment)?;
    let computed_commitment = sha512_digest(&preimage);
    if !ct_eq_bytes(&computed_commitment, &bundle_view.signer_key_commitment) {
        return Err(SigstoreVerifierErrorKind::UntrustedSignerCommitment);
    }

    let signing_msg = build_cosign_signing_message(bundle_view);
    let verified = match bundle_view.signer_scheme {
        SignatureSchemeId::EcdsaP256 => {
            verify_p256_signature(&leaf_pk_bytes, &signing_msg, &sig_bytes)
        }
        SignatureSchemeId::MlDsa87 => {
            verify_ml_dsa_87_signature(&leaf_pk_bytes, &signing_msg, &sig_bytes)
        }
        SignatureSchemeId::MlDsa65
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1
        | SignatureSchemeId::EcdsaP384 => {
            return Err(SigstoreVerifierErrorKind::UntrustedSignerCommitment);
        }
    };
    if !verified {
        return Err(SigstoreVerifierErrorKind::CosignSignatureVerificationFailed);
    }
    Ok(())
}

fn verify_merkle_inclusion_path(
    leaf_hash: [u8; BYTES64_IDENTIFIER_BYTES],
    log_index: u64,
    tree_size: u64,
    audit_hashes: &[[u8; BYTES64_IDENTIFIER_BYTES]],
    expected_root: [u8; BYTES64_IDENTIFIER_BYTES],
) -> bool {
    let Some(mut last_index) = tree_size.checked_sub(1) else {
        return false;
    };
    if log_index > last_index {
        return false;
    }
    let mut index = log_index;
    let mut current = leaf_hash;
    for sibling in audit_hashes {
        if last_index == 0 {
            return false;
        }
        let mut node = [0_u8; 129];
        node[0] = 0x01_u8;
        if (index & 1) == 1 || index == last_index {
            node[1..65].copy_from_slice(sibling);
            node[65..129].copy_from_slice(&current);
            while index > 0 && (index & 1) == 0 {
                index >>= 1;
                last_index >>= 1;
            }
        } else {
            node[1..65].copy_from_slice(&current);
            node[65..129].copy_from_slice(sibling);
        }
        current = sha512_digest(&node);
        index >>= 1;
        last_index >>= 1;
    }
    last_index == 0 && ct_eq_bytes(&current, &expected_root)
}

/// Parses and verifies an untrusted Rekor transparency-log attestation, `SHA-512` Merkle inclusion proof, and witness checkpoint quorum (`SI-04@v2`, `XA-08@v2`, `S30@v2`).
pub(super) fn verify_rekor_attestation(
    provenance_view: &ArtifactProvenanceBundleView,
    settings: &SigstoreVerifierSettings,
) -> Result<(), SigstoreVerifierErrorKind> {
    if provenance_view.provenance_payload_bytes.is_empty() {
        return Err(SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::EmptyLogProof,
        });
    }

    let parsed: Value =
        serde_json::from_slice(&provenance_view.provenance_payload_bytes).map_err(|_| {
            SigstoreVerifierErrorKind::MalformedRekorAttestation {
                detail: RekorAttestationDefect::MalformedCheckpoint,
            }
        })?;
    let Some(root) = parsed.as_object() else {
        return Err(SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::MalformedCheckpoint,
        });
    };

    let trusted_root_id = root.get("trustedRootId").and_then(Value::as_str).ok_or(
        SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::MalformedCheckpoint,
        },
    )?;
    if trusted_root_id != settings.trusted_root_id() {
        return Err(SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::MalformedCheckpoint,
        });
    }

    let log_index = root.get("logIndex").and_then(Value::as_u64).ok_or(
        SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::MalformedCheckpoint,
        },
    )?;
    if log_index != provenance_view.transparency_or_ticket_sequence {
        return Err(SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::LogIndexMismatch,
        });
    }

    let tree_size = root.get("treeSize").and_then(Value::as_u64).ok_or(
        SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::MalformedCheckpoint,
        },
    )?;
    let root_hash_hex = root.get("rootHashHex").and_then(Value::as_str).ok_or(
        SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::MalformedCheckpoint,
        },
    )?;
    let expected_root = decode_hex_64(root_hash_hex).ok_or(
        SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::MalformedCheckpoint,
        },
    )?;

    let raw_hashes = root.get("hashesHex").and_then(Value::as_array).ok_or(
        SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::InvalidInclusionPath,
        },
    )?;
    let mut audit_hashes = Vec::with_capacity(raw_hashes.len());
    for entry in raw_hashes {
        let hex_str =
            entry
                .as_str()
                .ok_or(SigstoreVerifierErrorKind::MalformedRekorAttestation {
                    detail: RekorAttestationDefect::InvalidInclusionPath,
                })?;
        let hash =
            decode_hex_64(hex_str).ok_or(SigstoreVerifierErrorKind::MalformedRekorAttestation {
                detail: RekorAttestationDefect::InvalidInclusionPath,
            })?;
        audit_hashes.push(hash);
    }

    let mut leaf_preimage = Vec::with_capacity(145);
    leaf_preimage.push(0x00_u8);
    leaf_preimage.extend_from_slice(&provenance_view.bundle_digest);
    leaf_preimage.extend_from_slice(&provenance_view.compatibility_suite_digest);
    leaf_preimage.extend_from_slice(&provenance_view.signed_at_unix_millis.to_be_bytes());
    leaf_preimage.extend_from_slice(
        &provenance_view
            .transparency_or_ticket_sequence
            .to_be_bytes(),
    );
    let leaf_hash = sha512_digest(&leaf_preimage);

    if !verify_merkle_inclusion_path(
        leaf_hash,
        log_index,
        tree_size,
        &audit_hashes,
        expected_root,
    ) {
        return Err(SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::InvalidInclusionPath,
        });
    }

    let raw_sigs = root
        .get("checkpointSignatures")
        .and_then(Value::as_array)
        .ok_or(SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::CheckpointSignatureMismatch,
        })?;
    let mut checkpoint_body = Vec::with_capacity(128);
    checkpoint_body.extend_from_slice(REKOR_CHECKPOINT_DOMAIN);
    checkpoint_body.extend_from_slice(trusted_root_id.as_bytes());
    checkpoint_body.extend_from_slice(&tree_size.to_be_bytes());
    checkpoint_body.extend_from_slice(&expected_root);

    let required_quorum = match settings.rekor_inclusion_policy() {
        RekorInclusionPolicy::VerifiedProof => 1_usize,
        RekorInclusionPolicy::CheckpointQuorum => {
            usize::from(settings.min_rekor_checkpoint_quorum())
        }
    };

    let mut distinct_witnesses: BTreeSet<Vec<u8>> = BTreeSet::new();
    for entry in raw_sigs {
        let Some(sig_obj) = entry.as_object() else {
            return Err(SigstoreVerifierErrorKind::MalformedRekorAttestation {
                detail: RekorAttestationDefect::CheckpointSignatureMismatch,
            });
        };
        let witness_key_hex = sig_obj.get("witnessKeyHex").and_then(Value::as_str).ok_or(
            SigstoreVerifierErrorKind::MalformedRekorAttestation {
                detail: RekorAttestationDefect::CheckpointSignatureMismatch,
            },
        )?;
        let sig_hex = sig_obj.get("signatureHex").and_then(Value::as_str).ok_or(
            SigstoreVerifierErrorKind::MalformedRekorAttestation {
                detail: RekorAttestationDefect::CheckpointSignatureMismatch,
            },
        )?;
        let witness_key = decode_hex(witness_key_hex).ok_or(
            SigstoreVerifierErrorKind::MalformedRekorAttestation {
                detail: RekorAttestationDefect::CheckpointSignatureMismatch,
            },
        )?;
        let sig_bytes =
            decode_hex(sig_hex).ok_or(SigstoreVerifierErrorKind::MalformedRekorAttestation {
                detail: RekorAttestationDefect::CheckpointSignatureMismatch,
            })?;
        if !verify_p256_signature(&witness_key, &checkpoint_body, &sig_bytes) {
            return Err(SigstoreVerifierErrorKind::MalformedRekorAttestation {
                detail: RekorAttestationDefect::CheckpointSignatureMismatch,
            });
        }
        distinct_witnesses.insert(witness_key);
    }

    if distinct_witnesses.len() < required_quorum {
        return Err(SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::CheckpointSignatureMismatch,
        });
    }
    Ok(())
}
