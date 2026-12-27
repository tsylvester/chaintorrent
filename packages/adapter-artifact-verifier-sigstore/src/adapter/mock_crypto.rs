//! Private deterministic `p256`, `fips204`, `sha2`, and Rekor fixture-minting helpers for [`super::mock_fixtures`].

use artifact_verifier_port::declaration::{
    ArtifactReleaseVersion, ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    NativeArtifactRole,
};
use fips204::ml_dsa_87::KG as MlDsa87Kg;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentView, RotationGuardedPqKeyCommitmentView, SignatureSchemeId,
};
use serde_json::json;
use sha2::{Digest as _, Sha512};

use crate::error::{
    CosignBundleDefect, RekorAttestationDefect, SigstoreVerifierError, SigstoreVerifierErrorKind,
    SigstoreVerifierErrorParams,
};

use super::mock_fixtures::{SigstoreFixtureMutation, SigstoreFixtureParams};

pub(super) const COSIGN_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle+json;version=0.3";
const COSIGN_SIGNING_DOMAIN: &[u8] = b"chaintorrent.sigstore.cosign.v1";
const REKOR_CHECKPOINT_DOMAIN: &[u8] = b"chaintorrent.sigstore.rekor.checkpoint.v1";
const ROTATION_ANCHOR_DOMAIN: &[u8] = b"chaintorrent.sigstore.rotation-anchor.v1";

pub(super) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F_u8);
        out.push(char::from(HEX[hi]));
        out.push(char::from(HEX[lo]));
    }
    out
}

pub(super) fn sha512_bytes(data: &[u8]) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let digest = Sha512::digest(data);
    let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
    out.copy_from_slice(&digest);
    out
}

pub(super) fn fixture_error(kind: SigstoreVerifierErrorKind) -> SigstoreVerifierError {
    SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
        kind,
        unconsumed_single_use_ticket: None,
    })
}

pub(super) fn compute_signer_commitment(
    scheme: SignatureSchemeId,
    public_key_bytes: &[u8],
) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], SigstoreVerifierError> {
    let preimage = scheme
        .frame_commitment_preimage(public_key_bytes)
        .map_err(|_| fixture_error(SigstoreVerifierErrorKind::UntrustedSignerCommitment))?;
    Ok(sha512_bytes(&preimage))
}

pub(super) struct CosignMessageFields {
    pub(super) target_os: ArtifactTargetOs,
    pub(super) target_arch: ArtifactTargetArchitecture,
    pub(super) artifact_role: NativeArtifactRole,
    pub(super) update_channel: ArtifactUpdateChannel,
    pub(super) release_version: ArtifactReleaseVersion,
    pub(super) artifact_byte_length: u64,
    pub(super) artifact_sha512_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

pub(super) fn build_cosign_signing_message(fields: &CosignMessageFields) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(COSIGN_SIGNING_DOMAIN);
    msg.push(fields.target_os.wire_code());
    msg.push(fields.target_arch.wire_code());
    msg.push(fields.artifact_role.wire_code());
    msg.push(fields.update_channel.wire_code());
    msg.extend_from_slice(&fields.release_version.major().to_be_bytes());
    msg.extend_from_slice(&fields.release_version.minor().to_be_bytes());
    msg.extend_from_slice(&fields.release_version.patch().to_be_bytes());
    msg.extend_from_slice(&fields.release_version.build_sequence().to_be_bytes());
    msg.extend_from_slice(&fields.artifact_byte_length.to_be_bytes());
    msg.extend_from_slice(&fields.artifact_sha512_digest);
    msg
}

pub(super) fn mint_p256_key(seed_byte: u8) -> Result<P256SigningKey, SigstoreVerifierError> {
    let nonzero = if seed_byte == 0 { 1_u8 } else { seed_byte };
    let mut scalar = [0_u8; 32];
    scalar[31] = nonzero;
    scalar[0] = nonzero;
    P256SigningKey::from_bytes(&scalar.into()).map_err(|_| {
        fixture_error(SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::InvalidCertificateChain,
        })
    })
}

/// Builds a deterministic rotation-guarded `ML-DSA-87` [`PqKeyCommitment`] with either a valid or tampered self-signature.
pub fn build_sigstore_rotation_anchor(
    seed_byte: u8,
    tamper_signature: bool,
) -> Result<PqKeyCommitment, SigstoreVerifierError> {
    let seed = [if seed_byte == 0 { 0x55_u8 } else { seed_byte }; 32];
    let (pk, sk) = MlDsa87Kg::keygen_from_seed(&seed);
    let pk_bytes = pk.into_bytes().to_vec();
    let previous_commitment = compute_signer_commitment(SignatureSchemeId::MlDsa87, &pk_bytes)?;
    let mut new_commitment = previous_commitment;
    new_commitment[0] ^= 0xFF_u8;
    let nonce = 1_u64;

    let mut transcript = Vec::with_capacity(180);
    transcript.extend_from_slice(ROTATION_ANCHOR_DOMAIN);
    transcript.extend_from_slice(&previous_commitment);
    transcript.extend_from_slice(&new_commitment);
    transcript.extend_from_slice(&nonce.to_be_bytes());

    let rnd = [0xA5_u8; 32];
    let mut sig = sk
        .try_sign_with_seed(&rnd, &transcript, b"")
        .map_err(|_| fixture_error(SigstoreVerifierErrorKind::RotationAnchorPolicyRefused))?
        .to_vec();
    if tamper_signature && let Some(first) = sig.first_mut() {
        *first ^= 0x01_u8;
    }

    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        view: PqKeyCommitmentView::RotationGuarded(RotationGuardedPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            previous_commitment,
            new_commitment,
            explicit_rotation_nonce: nonce,
            authorizing_mldsa87_public_key: pk_bytes,
            mldsa87_self_signature: sig,
        }),
    })
    .map_err(|_| fixture_error(SigstoreVerifierErrorKind::RotationAnchorPolicyRefused))
}

pub(super) fn build_rekor_payload(
    params: &SigstoreFixtureParams,
    bundle_digest: [u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<Vec<u8>, SigstoreVerifierError> {
    if params.mutation == SigstoreFixtureMutation::MalformedRekorCheckpoint {
        return Ok(b"{not-valid-rekor-json".to_vec());
    }

    let mut leaf_preimage = Vec::with_capacity(145);
    leaf_preimage.push(0x00_u8);
    leaf_preimage.extend_from_slice(&bundle_digest);
    leaf_preimage.extend_from_slice(&params.compatibility_suite_digest);
    leaf_preimage.extend_from_slice(&params.signed_at_unix_millis.to_be_bytes());
    leaf_preimage.extend_from_slice(&params.transparency_log_index.to_be_bytes());
    let leaf_hash = sha512_bytes(&leaf_preimage);

    let sibling_hash = sha512_bytes(b"chaintorrent.rekor.sibling.fixture.v1");
    let tree_size = params.transparency_log_index.saturating_add(1);
    let mut hashes_hex: Vec<String> = Vec::new();
    let root_hash = if params.transparency_log_index == 1 && tree_size == 2 {
        let mut node_preimage = Vec::with_capacity(129);
        node_preimage.push(0x01_u8);
        node_preimage.extend_from_slice(&sibling_hash);
        node_preimage.extend_from_slice(&leaf_hash);
        let mut pushed = sibling_hash;
        if params.mutation == SigstoreFixtureMutation::MalformedRekorInclusionPath {
            pushed[0] ^= 0xFF_u8;
        }
        hashes_hex.push(encode_hex(&pushed));
        sha512_bytes(&node_preimage)
    } else if params.mutation == SigstoreFixtureMutation::MalformedRekorInclusionPath {
        let mut bad = leaf_hash;
        bad[0] ^= 0xFF_u8;
        bad
    } else {
        leaf_hash
    };

    let mut checkpoint_body = Vec::with_capacity(128);
    checkpoint_body.extend_from_slice(REKOR_CHECKPOINT_DOMAIN);
    checkpoint_body.extend_from_slice(params.trusted_root_id.as_bytes());
    checkpoint_body.extend_from_slice(&tree_size.to_be_bytes());
    checkpoint_body.extend_from_slice(&root_hash);

    let witness_count = if params.rekor_witness_count == 0 {
        1_u8
    } else {
        params.rekor_witness_count
    };
    let mut signatures = Vec::with_capacity(usize::from(witness_count));
    for idx in 0..witness_count {
        let seed = idx.saturating_add(0x41_u8);
        let key = mint_p256_key(seed)?;
        let pk_bytes = key.verifying_key().to_sec1_point(true).as_bytes().to_vec();
        let sig: P256Signature = key.sign(&checkpoint_body);
        let mut sig_bytes = sig.to_bytes().to_vec();
        if params.mutation == SigstoreFixtureMutation::MalformedRekorCheckpointSignature
            && idx == 0
            && let Some(first) = sig_bytes.first_mut()
        {
            *first ^= 0xFF_u8;
        }
        signatures.push(json!({
            "witnessKeyHex": encode_hex(&pk_bytes),
            "signatureHex": encode_hex(&sig_bytes),
        }));
    }

    let reported_log_index = if params.mutation == SigstoreFixtureMutation::MalformedRekorLogIndex {
        params.transparency_log_index.saturating_add(7)
    } else {
        params.transparency_log_index
    };

    let doc = json!({
        "trustedRootId": params.trusted_root_id,
        "logIndex": reported_log_index,
        "treeSize": tree_size,
        "rootHashHex": encode_hex(&root_hash),
        "hashesHex": hashes_hex,
        "checkpointSignatures": signatures,
    });
    serde_json::to_vec(&doc).map_err(|_| {
        fixture_error(SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::MalformedCheckpoint,
        })
    })
}
