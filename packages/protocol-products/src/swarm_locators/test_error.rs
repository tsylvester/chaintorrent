//! Unit tests for [`SwarmLocatorsError`] secret-free `Display` diagnostics and `std::error::Error::source`
//! delegation.

#![allow(clippy::expect_used, clippy::panic)]

use std::error::Error;

use canonical_codec::field_frame::CanonicalCodecError;

use crate::deployment_identity::DeploymentIdentityError;
use crate::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

use super::{
    CandidatePeerEndpointKind, CandidatePeerForm, CandidatePeerPolicy, PeerIpReachability,
    SwarmCodecKind, SwarmLocatorDomain, SwarmLocatorForm, SwarmLocatorsError,
};

/// Covers: SW-01@v2, SW-02@v2, XA-01@v2, BS20, BRANCH-ERROR-DISPLAY-DIAGNOSTIC@v2, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: SwarmLocatorsError::fmt renders canonical identifier names, wire codes, encoding-version bytes, ports, byte counts, and inner error causes across all 25 variants with zero raw untrusted payload bytes, and Error::source delegates exclusively on CanonicalCodec, DeploymentIdentity, and MerkleCommitment.
/// Arrange: all 25 SwarmLocatorsError variants including EmptyCanonicalEncoding, UnsupportedEncodingVersion, and UnknownIdentifierName holding "SENSITIVE_UNTRUSTED_TOKEN".
/// Act: format each variant via Display and query std::error::Error::source with typed downcast recovery.
/// Assert: every formatted message is non-empty, UnknownIdentifierName omits "SENSITIVE_UNTRUSTED_TOKEN" while rendering domain spelling and byte length, Error::source downcasts to the exact inner CanonicalCodecError / DeploymentIdentityError / MerkleCommitmentError on the three delegating variants, and Error::source returns None on all 22 direct variants.
#[test]
fn swarm_locators_error_display_renders_canonical_diagnostics_without_raw_payload_bytes() {
    // Arrange
    let form_a = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let form_b = SwarmLocatorForm::MerkleStreamDeploymentSidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let peer_a = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let peer_b = CandidatePeerForm::GlobalUnicastAdmitted {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let untrusted_token = "SENSITIVE_UNTRUSTED_TOKEN";
    let expected_codec_err = CanonicalCodecError::TruncatedHeader {
        needed_bytes: 2,
        actual_bytes: 0,
    };
    let expected_dep_err = DeploymentIdentityError::ZeroDeploymentId;
    let expected_merkle_err = MerkleCommitmentError::AllZeroMerkleRoot {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let unknown_name_err = SwarmLocatorsError::UnknownIdentifierName {
        domain: SwarmLocatorDomain::DiscoverySource,
        unrecognized_name: String::from(untrusted_token),
    };
    let all_variants = [
        SwarmLocatorsError::CanonicalCodec(expected_codec_err.clone()),
        SwarmLocatorsError::DeploymentIdentity(expected_dep_err.clone()),
        SwarmLocatorsError::MerkleCommitment(expected_merkle_err.clone()),
        SwarmLocatorsError::EmptyCanonicalEncoding,
        SwarmLocatorsError::UnsupportedEncodingVersion { wire_code: 9 },
        unknown_name_err.clone(),
        SwarmLocatorsError::UnknownWireCode {
            domain: SwarmLocatorDomain::LocatorScope,
            wire_code: 99,
        },
        SwarmLocatorsError::LocatorFormMismatch {
            expected_form: form_a,
            actual_form: form_b,
        },
        SwarmLocatorsError::LocatorViewDoesNotMatchForm,
        SwarmLocatorsError::EncodedHeaderTagMismatch,
        SwarmLocatorsError::NonCanonicalReencoding,
        SwarmLocatorsError::AllZeroBtih,
        SwarmLocatorsError::InvalidMagnetUri { byte_length: 17 },
        SwarmLocatorsError::MagnetBtihMismatch,
        SwarmLocatorsError::ForbiddenPeerEndpointInLocator,
        SwarmLocatorsError::NonCanonicalEmptyRelayHint { actual_bytes: 4 },
        SwarmLocatorsError::InvalidRelayHintUri { byte_length: 9 },
        SwarmLocatorsError::CandidatePeerFormMismatch {
            expected_form: peer_a,
            actual_form: peer_b,
        },
        SwarmLocatorsError::CandidatePeerSchemeMismatch {
            expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        },
        SwarmLocatorsError::ZeroPeerPort,
        SwarmLocatorsError::DisallowedPeerIpReachability {
            policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
            actual_reachability: PeerIpReachability::PrivateOrLan,
        },
        SwarmLocatorsError::NonZeroOverlayRelayPort { actual_port: 443 },
        SwarmLocatorsError::InvalidEndpointPayloadLength {
            endpoint_kind: CandidatePeerEndpointKind::Ipv4,
            actual_bytes: 5,
        },
        SwarmLocatorsError::AllZeroOverlayEndpointId,
        SwarmLocatorsError::InvalidOverlayRelayUri { byte_length: 3 },
    ];

    // Act
    let unknown_name_text = unknown_name_err.to_string();
    let rendered: Vec<String> = all_variants.iter().map(ToString::to_string).collect();
    let recovered_codec = all_variants[0]
        .source()
        .and_then(|src| src.downcast_ref::<CanonicalCodecError>());
    let recovered_dep = all_variants[1]
        .source()
        .and_then(|src| src.downcast_ref::<DeploymentIdentityError>());
    let recovered_merkle = all_variants[2]
        .source()
        .and_then(|src| src.downcast_ref::<MerkleCommitmentError>());

    // Assert
    assert_eq!(all_variants.len(), 25);
    assert!(!unknown_name_text.contains(untrusted_token));
    assert!(unknown_name_text.contains("discovery_source"));
    assert!(unknown_name_text.contains("25"));
    assert!(rendered[4].contains('9'));
    assert_eq!(recovered_codec, Some(&expected_codec_err));
    assert_eq!(recovered_dep, Some(&expected_dep_err));
    assert_eq!(recovered_merkle, Some(&expected_merkle_err));
    for (idx, msg) in rendered.iter().enumerate() {
        assert!(!msg.is_empty(), "variant {idx} rendered empty Display text");
        if idx >= 3 {
            assert!(
                all_variants[idx].source().is_none(),
                "variant {idx} unexpectedly exposed Error::source"
            );
        }
    }
} // swarm_locators_error_display_renders_canonical_diagnostics_without_raw_payload_bytes
