//! Private canonical Authenticode PKCS#7 / `SpcIndirectDataContent` / RFC 3161 framing constants and `SHA-512` transcript helpers confined inside [`super`].

use artifact_verifier_port::declaration::{
    ArtifactReleaseVersion, ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    NativeArtifactRole, SignedArtifactBundleView,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;
use sha2::{Digest, Sha512};

pub(super) const PKCS7_ENVELOPE_MAGIC: &[u8; 6] = b"CTAC7\x01";
pub(super) const PKCS7_DIGEST_ALG_SHA512: u8 = 1_u8;
pub(super) const PKCS7_EKU_CODE_SIGNING_BIT: u8 = 0x01_u8;
pub(super) const PKCS7_STATUS_GOOD: u8 = 0_u8;
pub(super) const PKCS7_STATUS_REVOKED: u8 = 1_u8;
pub(super) const PKCS7_STATUS_EXPIRED_OR_NOT_YET_VALID: u8 = 2_u8;
pub(super) const PKCS7_STATUS_SUBJECT_NOT_TRUSTED: u8 = 3_u8;
pub(super) const PKCS7_STATUS_NO_SIGNATURE: u8 = 4_u8;
pub(super) const PKCS7_STATUS_BAD_DIGEST: u8 = 5_u8;

pub(super) const WINTRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
pub(super) const CERT_E_EXPIRED: u32 = 0x800B_0101;
pub(super) const TRUST_E_SUBJECT_NOT_TRUSTED: u32 = 0x800B_0004;
pub(super) const CERT_E_REVOKED: u32 = 0x800B_010C;
pub(super) const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;

pub(super) const RFC3161_TOKEN_MAGIC: &[u8; 6] = b"CTTS1\x01";
pub(super) const RFC3161_MISSING_MAGIC: &[u8; 6] = b"CTTS0\x00";
pub(super) const RFC3161_TSA_TRUSTED_BIT: u8 = 0x01_u8;
pub(super) const RFC3161_TOKEN_EXACT_BYTES: usize = 79;

pub(super) const AUTHENTICODE_BUNDLE_DIGEST_DOMAIN: &[u8] = b"CT-AUTHENTICODE-BUNDLE-V1";
pub(super) const AUTHENTICODE_SPC_SIGNING_CONTEXT: &[u8] = b"CT-AUTHENTICODE-SPC-V1";
pub(super) const RFC3161_IMPRINT_DOMAIN: &[u8] = b"CT-RFC3161-IMPRINT-V1";

pub(super) struct SpcTranscriptParams {
    pub(super) target_os: ArtifactTargetOs,
    pub(super) target_arch: ArtifactTargetArchitecture,
    pub(super) artifact_role: NativeArtifactRole,
    pub(super) update_channel: ArtifactUpdateChannel,
    pub(super) release_version: ArtifactReleaseVersion,
    pub(super) artifact_byte_length: u64,
    pub(super) artifact_sha512_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) signer_scheme: SignatureSchemeId,
    pub(super) signer_key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

pub(super) fn build_spc_signing_transcript(params: &SpcTranscriptParams) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(192);
    transcript.extend_from_slice(AUTHENTICODE_SPC_SIGNING_CONTEXT);
    transcript.push(params.target_os.wire_code());
    transcript.push(params.target_arch.wire_code());
    transcript.push(params.artifact_role.wire_code());
    transcript.push(params.update_channel.wire_code());
    transcript.extend_from_slice(&params.release_version.major().to_be_bytes());
    transcript.extend_from_slice(&params.release_version.minor().to_be_bytes());
    transcript.extend_from_slice(&params.release_version.patch().to_be_bytes());
    transcript.extend_from_slice(&params.release_version.build_sequence().to_be_bytes());
    transcript.extend_from_slice(&params.artifact_byte_length.to_be_bytes());
    transcript.extend_from_slice(&params.artifact_sha512_digest);
    transcript.extend_from_slice(&params.signer_scheme.wire_code().to_be_bytes());
    transcript.extend_from_slice(&params.signer_key_commitment);
    transcript
}

pub(super) fn compute_canonical_bundle_digest(
    bundle_view: &SignedArtifactBundleView,
) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let sig_len = u32::try_from(bundle_view.signature_bundle_bytes.len()).ok()?;
    let mut hasher = Sha512::new();
    hasher.update(AUTHENTICODE_BUNDLE_DIGEST_DOMAIN);
    hasher.update([
        bundle_view.target_os.wire_code(),
        bundle_view.target_arch.wire_code(),
        bundle_view.artifact_role.wire_code(),
        bundle_view.update_channel.wire_code(),
    ]);
    hasher.update(bundle_view.release_version.major().to_be_bytes());
    hasher.update(bundle_view.release_version.minor().to_be_bytes());
    hasher.update(bundle_view.release_version.patch().to_be_bytes());
    hasher.update(bundle_view.release_version.build_sequence().to_be_bytes());
    hasher.update(bundle_view.artifact_byte_length.to_be_bytes());
    hasher.update(bundle_view.artifact_sha512_digest);
    hasher.update(bundle_view.signer_scheme.wire_code().to_be_bytes());
    hasher.update(bundle_view.signer_key_commitment);
    hasher.update(sig_len.to_be_bytes());
    hasher.update(&bundle_view.signature_bundle_bytes);
    Some(hasher.finalize().into())
}

pub(super) fn compute_rfc3161_imprint_digest(sig_bytes: &[u8]) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let mut hasher = Sha512::new();
    hasher.update(RFC3161_IMPRINT_DOMAIN);
    hasher.update(sig_bytes);
    hasher.finalize().into()
}

pub(super) fn compute_public_key_commitment(
    scheme: SignatureSchemeId,
    public_key_bytes: &[u8],
) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let preimage = scheme.frame_commitment_preimage(public_key_bytes).ok()?;
    let mut hasher = Sha512::new();
    hasher.update(&preimage);
    Some(hasher.finalize().into())
}
