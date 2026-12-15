//! Unit tests for secret-free `std::fmt::Display` and `std::error::Error` implementations on `KeyCommitmentError`.

#![allow(clippy::expect_used, clippy::panic)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use canonical_codec::field_frame::CanonicalCodecError;

use super::{
    DidDocumentAnchorFormDescriptor, DidKeyAgreementSuiteIdentifier, DidVerificationMethodEncoding,
    HandshakeKeyCommitmentFormDescriptor, KeyCommitmentDomain, KeyCommitmentError,
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, MULTICODEC_MLDSA65_PUB_CODE,
    MULTICODEC_MLDSA87_PUB_CODE, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptorFormDescriptor,
};

fn assert_send_sync_static_error<T: Error + Send + Sync + 'static>() {}

/// Covers: IW-03@v2, S42@v2, X33@v2, XA-01@v2, XA-11@v2, BRANCH-ERROR-DISPLAY-SECRET-FREE@v2, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: every KeyCommitmentError variant is Send + Sync + 'static, formats a non-empty secret-free diagnostic message via Display without rendering raw unrecognized_name or payload bytes, and std::error::Error::source exposes CanonicalCodecError and SecretWrapperError by reference while returning None on all 45 local variants.
/// Arrange: all 47 KeyCommitmentError variants including UnknownIdentifierName holding sentinel text "RAW_SECRET_PAYLOAD_CANARY".
/// Act: assert Send + Sync + 'static, format all 47 variants via Display::to_string, and query Error::source across all 47 variants.
/// Assert: every formatted message is non-empty, zero messages contain "RAW_SECRET_PAYLOAD_CANARY", Error::source downcasts CanonicalCodecError and SecretWrapperError accurately, and all 45 local variants return None from Error::source.
#[test]
fn key_commitment_error_display_is_secret_free_and_exposes_opaque_callee_sources() {
    // Arrange
    assert_send_sync_static_error::<KeyCommitmentError>();
    let secret_canary = "RAW_SECRET_PAYLOAD_CANARY";
    let codec_inner = CanonicalCodecError::TruncatedHeader {
        needed_bytes: 96,
        actual_bytes: 0,
    };
    let secret_inner = SecretWrapperError::EmptyDigestKey;
    let all_variants = [
        KeyCommitmentError::CanonicalCodec(codec_inner.clone()),
        KeyCommitmentError::SecretWrapper(secret_inner),
        KeyCommitmentError::EmptyProductEncoding,
        KeyCommitmentError::UnsupportedEncodingVersion { wire_code: 7 },
        KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::SignatureScheme,
            unrecognized_name: secret_canary.to_owned(),
        },
        KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::Domain,
            wire_code: 99,
        },
        KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::TlsKeyExchangeGroup,
            wire_code: 0x6399,
        },
        KeyCommitmentError::DigestContextExceedsMaximum {
            actual_bytes: 40_000,
            max_bytes: 32_768,
        },
        KeyCommitmentError::DigestTranscriptLengthOverflow {
            context_bytes: 16,
            encoding_bytes: usize::MAX,
        },
        KeyCommitmentError::PreimageFrameLengthOverflow {
            public_key_bytes: usize::MAX,
        },
        KeyCommitmentError::PublicKeyLengthOutOfBounds {
            scheme_id: SignatureSchemeId::MlDsa87,
            min_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
            max_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
            actual_bytes: 16,
        },
        KeyCommitmentError::InvalidEllipticCurvePublicKeyWidth {
            scheme_id: SignatureSchemeId::Secp256k1,
            actual_bytes: 40,
        },
        KeyCommitmentError::HandshakeKeyCommitmentFormMismatch {
            expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            actual_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        },
        KeyCommitmentError::SignatureSchemeDisallowedForHandshakeForm {
            form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            scheme_id: SignatureSchemeId::Ed25519,
        },
        KeyCommitmentError::ZeroHandshakeKeyCommitment,
        KeyCommitmentError::PqKeyCommitmentFormMismatch {
            expected_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        },
        KeyCommitmentError::NonMlDsa87PqAnchorScheme {
            actual_scheme: SignatureSchemeId::Secp256k1,
        },
        KeyCommitmentError::ZeroPqKeyCommitment,
        KeyCommitmentError::ZeroPreviousPqKeyCommitment,
        KeyCommitmentError::UnchangedRotatedPqKeyCommitment,
        KeyCommitmentError::ZeroExplicitRotationNonce,
        KeyCommitmentError::InvalidRotationMlDsa87PublicKeyLength {
            expected_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
            actual_bytes: 8,
        },
        KeyCommitmentError::ZeroRotationMlDsa87PublicKey,
        KeyCommitmentError::InvalidRotationMlDsa87SignatureLength {
            expected_bytes: ML_DSA_87_SIGNATURE_BYTES,
            actual_bytes: 8,
        },
        KeyCommitmentError::ZeroRotationMlDsa87Signature,
        KeyCommitmentError::DidDocumentAnchorFormMismatch {
            expected_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            actual_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        },
        KeyCommitmentError::ZeroDidDocumentAnchorDigest,
        KeyCommitmentError::InvalidDidAuthenticationScheme {
            scheme_id: SignatureSchemeId::Ed25519,
        },
        KeyCommitmentError::DidVerificationMethodEncodingMismatch {
            expected_encoding: DidVerificationMethodEncoding::JsonWebKeyAkp,
            actual_encoding: DidVerificationMethodEncoding::Multikey,
        },
        KeyCommitmentError::ZeroRfc9964AkpThumbprint,
        KeyCommitmentError::InvalidMultikeyMulticodecPrefix {
            scheme_id: SignatureSchemeId::MlDsa87,
            expected_prefix: MULTICODEC_MLDSA87_PUB_CODE,
            actual_prefix: MULTICODEC_MLDSA65_PUB_CODE,
        },
        KeyCommitmentError::UnsupportedDidKeyAgreementSuite {
            actual_suite: DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024,
        },
        KeyCommitmentError::InvalidDidDocumentJcsUtf8 { byte_length: 12 },
        KeyCommitmentError::NonCanonicalDidDocumentJcs { byte_length: 14 },
        KeyCommitmentError::DidDocumentContainsPrivateKeyMaterial,
        KeyCommitmentError::DidVerificationMethodMixesRepresentations,
        KeyCommitmentError::DidDocumentMissingRequiredProfileClaims,
        KeyCommitmentError::TlsProfileDescriptorFormMismatch {
            expected_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            actual_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        },
        KeyCommitmentError::TlsPeerAuthenticationModeMismatch {
            expected_mode: TlsPeerAuthenticationMode::PinnedPureMlDsa87,
            actual_mode: TlsPeerAuthenticationMode::WebPkiHybridChain,
        },
        KeyCommitmentError::NonCategory5PrimaryTlsGroup {
            actual_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
        },
        KeyCommitmentError::ClassicalOnlyEcdheEnabled,
        KeyCommitmentError::KyberDraftEnabled,
        KeyCommitmentError::Fips203EkValidationDisabled,
        KeyCommitmentError::HedgedEncapsulationRngDisabled,
        KeyCommitmentError::ZeroRttEarlyDataEnabled,
        KeyCommitmentError::NonMlDsa87PinnedTlsPeerScheme {
            actual_scheme: SignatureSchemeId::MlDsa65,
        },
        KeyCommitmentError::ZeroPinnedTlsPeerKeyCommitment,
    ];

    // Act
    let rendered: Vec<String> = all_variants.iter().map(ToString::to_string).collect();
    let recovered_codec = all_variants[0]
        .source()
        .and_then(|src| src.downcast_ref::<CanonicalCodecError>());
    let recovered_secret = all_variants[1]
        .source()
        .and_then(|src| src.downcast_ref::<SecretWrapperError>());
    let all_local_sources_none = all_variants[2..].iter().all(|err| err.source().is_none());

    // Assert
    assert_eq!(rendered.len(), 47);
    for msg in &rendered {
        assert!(!msg.is_empty());
        assert!(!msg.contains(secret_canary));
    }
    assert_eq!(recovered_codec, Some(&codec_inner));
    assert_eq!(recovered_secret, Some(&secret_inner));
    assert!(all_local_sources_none);
} // key_commitment_error_display_is_secret_free_and_exposes_opaque_callee_sources
