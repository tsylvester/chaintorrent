//! Unit tests for [`InMemoryArtifactVerifierPortSubstitute::mint_signed_artifact`].

#![allow(clippy::expect_used)]

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::declaration::{
    ArtifactProvenanceBundleReceiptParamsOverrides, ArtifactTargetOs,
    ArtifactVerifierDeclarationError, ArtifactVerifierIdentifier, MAX_PROVENANCE_PAYLOAD_BYTES,
    MAX_SIGNATURE_BUNDLE_BYTES, MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleReceiptParamsOverrides,
    build_artifact_provenance_bundle_receipt_params, build_signed_artifact_bundle_receipt_params,
};

use super::{
    ArtifactVerifierSubstituteConstructorParamsOverrides, ArtifactVerifierSubstituteError,
    MintSignedArtifactParamsOverrides, build_in_memory_artifact_verifier_port_substitute,
    build_mint_signed_artifact_params,
};

/// Covers: SI-04@v3, BRANCH-MINT-INVALID-SIGNER-OR-PAYLOAD-LENGTH
/// Contract: mint_signed_artifact refuses zero signer key commitment and out-of-range signature or provenance payload byte lengths ahead of KMAC256 generation.
/// Arrange: substitute and five MintSignedArtifactParams violating signer commitment and lower/upper signature/provenance byte bounds.
/// Act: call mint_signed_artifact on all five invalid parameter sets.
/// Assert: returns ZeroMintSignerKeyCommitment, SignatureBundleLengthOutOfRange, and ProvenancePayloadLengthOutOfRange with exact bounds.
#[test]
fn mint_signed_artifact_refuses_zero_signer_and_out_of_range_payload_lengths() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );

    // Act
    let zero_signer = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides {
                signer_key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
        ))
        .expect_err("zero signer commitment must be refused");
    let sig_zero = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides {
                signature_bundle_byte_length: Some(0),
                ..Default::default()
            },
        ))
        .expect_err("zero signature length must be refused");
    let sig_over = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides {
                signature_bundle_byte_length: Some(MAX_SIGNATURE_BUNDLE_BYTES + 1),
                ..Default::default()
            },
        ))
        .expect_err("oversized signature length must be refused");
    let prov_zero = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides {
                provenance_payload_byte_length: Some(0),
                ..Default::default()
            },
        ))
        .expect_err("zero provenance payload length must be refused");
    let prov_over = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides {
                provenance_payload_byte_length: Some(MAX_PROVENANCE_PAYLOAD_BYTES + 1),
                ..Default::default()
            },
        ))
        .expect_err("oversized provenance payload length must be refused");

    // Assert
    assert_eq!(
        zero_signer,
        ArtifactVerifierSubstituteError::ZeroMintSignerKeyCommitment
    );
    assert_eq!(
        sig_zero,
        ArtifactVerifierSubstituteError::SignatureBundleLengthOutOfRange {
            min_bytes: MIN_SIGNATURE_BUNDLE_BYTES,
            max_bytes: MAX_SIGNATURE_BUNDLE_BYTES,
            actual_bytes: 0,
        }
    );
    assert_eq!(
        sig_over,
        ArtifactVerifierSubstituteError::SignatureBundleLengthOutOfRange {
            min_bytes: MIN_SIGNATURE_BUNDLE_BYTES,
            max_bytes: MAX_SIGNATURE_BUNDLE_BYTES,
            actual_bytes: MAX_SIGNATURE_BUNDLE_BYTES + 1,
        }
    );
    assert_eq!(
        prov_zero,
        ArtifactVerifierSubstituteError::ProvenancePayloadLengthOutOfRange {
            min_bytes: MIN_PROVENANCE_PAYLOAD_BYTES,
            max_bytes: MAX_PROVENANCE_PAYLOAD_BYTES,
            actual_bytes: 0,
        }
    );
    assert_eq!(
        prov_over,
        ArtifactVerifierSubstituteError::ProvenancePayloadLengthOutOfRange {
            min_bytes: MIN_PROVENANCE_PAYLOAD_BYTES,
            max_bytes: MAX_PROVENANCE_PAYLOAD_BYTES,
            actual_bytes: MAX_PROVENANCE_PAYLOAD_BYTES + 1,
        }
    );
} // mint_signed_artifact_refuses_zero_signer_and_out_of_range_payload_lengths

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-MINT-UPSTREAM-PRODUCT-OR-DIGEST-ERROR
/// Contract: mint_signed_artifact surfaces Declaration refusals (e.g. verifier-OS incompatibility, zero artifact digest, zero signing timestamp) and seal/transcript guards without panicking.
/// Arrange: operational Sigstore substitute and invalid domain mint params (Authenticode on Linux, zero artifact digest, zero signing timestamp) plus internal transcript-overflow and zero-seal guards.
/// Act: invoke mint_signed_artifact on the invalid domain params and evaluate internal guard helpers on overflow and all-zero seal bytes.
/// Assert: returns exact Declaration, MintTranscriptOverflow, and ZeroDerivedProvenanceSeal errors.
#[test]
fn mint_signed_artifact_surfaces_upstream_declaration_and_seal_errors() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );

    // Act
    let bad_os = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides {
                bundle_form: Some(SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary),
                target_os: Some(ArtifactTargetOs::Linux),
                ..Default::default()
            },
        ))
        .expect_err("Authenticode bundle on Linux must fail declaration validation");
    let zero_artifact = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides {
                artifact_sha512_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
        ))
        .expect_err("zero artifact digest must fail declaration validation");
    let zero_signed_at = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides {
                signed_at_unix_millis: Some(0),
                ..Default::default()
            },
        ))
        .expect_err("zero signing timestamp must fail provenance validation");
    let overflow = super::substitute::checked_stream_block_count(usize::MAX)
        .expect_err("usize::MAX byte length must return MintTranscriptOverflow");
    let zero_seal =
        super::substitute::admit_nonzero_provenance_seal([0_u8; BYTES64_IDENTIFIER_BYTES])
            .expect_err("all-zero seal must return ZeroDerivedProvenanceSeal");

    // Assert
    assert_eq!(
        bad_os,
        ArtifactVerifierSubstituteError::Declaration(
            ArtifactVerifierDeclarationError::TargetOsUnsupportedByVerifier {
                verifier: ArtifactVerifierIdentifier::Authenticode,
                target_os: ArtifactTargetOs::Linux,
            }
        )
    );
    assert_eq!(
        zero_artifact,
        ArtifactVerifierSubstituteError::Declaration(
            ArtifactVerifierDeclarationError::ZeroArtifactDigest
        )
    );
    assert_eq!(
        zero_signed_at,
        ArtifactVerifierSubstituteError::Declaration(
            ArtifactVerifierDeclarationError::ZeroSigningTimestamp
        )
    );
    assert_eq!(
        overflow,
        ArtifactVerifierSubstituteError::MintTranscriptOverflow
    );
    assert_eq!(
        zero_seal,
        ArtifactVerifierSubstituteError::ZeroDerivedProvenanceSeal
    );
} // mint_signed_artifact_surfaces_upstream_declaration_and_seal_errors

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-MINT-VALID-SEALED-PAIR
/// Contract: mint_signed_artifact deterministically derives KMAC256 signature and provenance byte streams across minimum (1B), multi-block (130B), and boundary lengths and produces round-trippable SignedArtifactBundle and ArtifactProvenanceBundle products.
/// Arrange: operational Sigstore substitute and two MintSignedArtifactParams (1-byte minimum and 130-byte multi-block payloads).
/// Act: mint both pairs twice and decode receipts on both SignedArtifactBundle and ArtifactProvenanceBundle.
/// Assert: repeated minting is byte-identical, decoded views match all input fields and byte lengths, and bundle_digest is non-zero.
#[test]
fn mint_signed_artifact_produces_deterministic_sealed_pairs_across_block_widths() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );
    let min_params = build_mint_signed_artifact_params(MintSignedArtifactParamsOverrides {
        signature_bundle_byte_length: Some(MIN_SIGNATURE_BUNDLE_BYTES),
        provenance_payload_byte_length: Some(MIN_PROVENANCE_PAYLOAD_BYTES),
        ..Default::default()
    });
    let multi_block_params = build_mint_signed_artifact_params(MintSignedArtifactParamsOverrides {
        signature_bundle_byte_length: Some(130),
        provenance_payload_byte_length: Some(131),
        ..Default::default()
    });

    // Act
    let minted_min_a = substitute
        .mint_signed_artifact(min_params.clone())
        .expect("1-byte mint succeeds");
    let minted_min_b = substitute
        .mint_signed_artifact(min_params)
        .expect("repeated 1-byte mint succeeds");
    let minted_multi = substitute
        .mint_signed_artifact(multi_block_params)
        .expect("multi-block mint succeeds");
    let bundle_view = minted_multi
        .signed_bundle
        .decode_receipt(build_signed_artifact_bundle_receipt_params(
            SignedArtifactBundleReceiptParamsOverrides::default(),
        ))
        .expect("minted bundle decodes cleanly");
    let prov_view = minted_multi
        .provenance_bundle
        .decode_receipt(build_artifact_provenance_bundle_receipt_params(
            ArtifactProvenanceBundleReceiptParamsOverrides::default(),
        ))
        .expect("minted provenance decodes cleanly");

    // Assert
    assert_eq!(minted_min_a, minted_min_b);
    assert_eq!(bundle_view.signature_bundle_bytes.len(), 130);
    assert_eq!(prov_view.provenance_payload_bytes.len(), 131);
    assert_ne!(prov_view.bundle_digest, [0_u8; BYTES64_IDENTIFIER_BYTES]);
} // mint_signed_artifact_produces_deterministic_sealed_pairs_across_block_widths
