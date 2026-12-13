//! Unit tests for closed identifiers, form-descriptor projections and schemas, and [`SwarmLocatorsError`] diagnostics.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::error::Error;

use canonical_codec::field_frame::{ByteLengthBounds, CanonicalCodecError, FieldDescriptor};

use crate::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdentityError,
    ParameterSetDigestConstructorParamsOverrides, build_deployment_id, build_parameter_set_digest,
};
use crate::merkle_commitment::{
    CommitmentSchemeId, MerkleCommitmentError, MerkleRootConstructorParamsOverrides,
    build_merkle_root,
};

use super::{
    BitTorrentV1LocatorViewOverrides, CandidatePeerEndpointKind, CandidatePeerForm,
    CandidatePeerPolicy, DiscoverySourceId, MAX_CANDIDATE_ENDPOINT_PAYLOAD_BYTES,
    MAX_CANDIDATE_PEER_ENCODED_BYTES, MAX_MAGNET_URI_BYTES, MAX_RELAY_HINT_URI_BYTES,
    MAX_SWARM_LOCATOR_ENCODED_BYTES, MIN_CANDIDATE_ENDPOINT_PAYLOAD_BYTES, MIN_MAGNET_URI_BYTES,
    MerkleStreamLocatorViewOverrides, PeerIpReachability, SwarmCodecKind, SwarmLocatorDomain,
    SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorScope,
    SwarmLocatorTargetView, SwarmLocatorsError, build_bit_torrent_v1_locator_view,
    build_merkle_stream_locator_view,
};

fn assert_closed_identifier_domain<T>(
    items: &[T],
    expected_len: usize,
    name_of: fn(T) -> &'static str,
    wire_code_of: fn(T) -> u8,
    admit_name: fn(&str) -> Result<T, SwarmLocatorsError>,
    admit_code: fn(u8) -> Result<T, SwarmLocatorsError>,
) where
    T: Copy
        + std::fmt::Debug
        + PartialEq
        + Eq
        + TryFrom<&'static str, Error = SwarmLocatorsError>
        + TryFrom<u8, Error = SwarmLocatorsError>,
{
    let names: HashSet<&'static str> = items.iter().copied().map(name_of).collect();
    let codes: HashSet<u8> = items.iter().copied().map(wire_code_of).collect();
    assert_eq!(items.len(), expected_len);
    assert_eq!(names.len(), expected_len);
    assert_eq!(codes.len(), expected_len);
    assert!(!codes.contains(&0_u8));
    for &item in items {
        let spelling = name_of(item);
        let code = wire_code_of(item);
        assert_eq!(admit_name(spelling), Ok(item));
        assert_eq!(T::try_from(spelling), Ok(item));
        assert_eq!(admit_code(code), Ok(item));
        assert_eq!(T::try_from(code), Ok(item));
    }
}

const UNKNOWN_IDENTIFIER_TOKEN: &str = "unknown_token";

fn assert_unknown_refusal<T: std::fmt::Debug + PartialEq>(
    name_result: Result<T, SwarmLocatorsError>,
    code_result: Result<T, SwarmLocatorsError>,
    domain: SwarmLocatorDomain,
    bad_code: u8,
) {
    assert_eq!(
        name_result,
        Err(SwarmLocatorsError::UnknownIdentifierName {
            domain,
            unrecognized_name: String::from(UNKNOWN_IDENTIFIER_TOKEN),
        })
    );
    assert_eq!(
        code_result,
        Err(SwarmLocatorsError::UnknownWireCode {
            domain,
            wire_code: bad_code,
        })
    );
}

/// Covers: SW-01, SW-02, XA-01, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: every closed identifier enum exposes exhaustive ALL slices with distinct lowercase snake-case spellings and distinct nonzero wire codes that round-trip try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: ALL slices of SwarmLocatorDomain, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorScope, DiscoverySourceId, CandidatePeerPolicy, CandidatePeerEndpointKind, and PeerIpReachability.
/// Act: project name() and wire_code() for every variant and admit each back through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: variant counts match (8, 2, 2, 3, 5, 3, 3, 4), every domain's spellings and nonzero wire codes are pairwise distinct, and all four admission entrypoints recover the exact variant.
#[test]
fn identifiers_project_distinct_spellings_wire_codes_and_admit_all_known_values() {
    // Arrange
    let domains = SwarmLocatorDomain::ALL;
    let codecs = SwarmCodecKind::ALL;
    let locator_kinds = SwarmLocatorKind::ALL;
    let scopes = SwarmLocatorScope::ALL;
    let sources = DiscoverySourceId::ALL;
    let policies = CandidatePeerPolicy::ALL;
    let endpoint_kinds = CandidatePeerEndpointKind::ALL;
    let reachabilities = PeerIpReachability::ALL;

    // Act
    let counts = [
        domains.len(),
        codecs.len(),
        locator_kinds.len(),
        scopes.len(),
        sources.len(),
        policies.len(),
        endpoint_kinds.len(),
        reachabilities.len(),
    ];

    // Assert
    assert_eq!(counts, [8, 2, 2, 3, 5, 3, 3, 4]);
    assert_closed_identifier_domain(
        &domains,
        8,
        SwarmLocatorDomain::name,
        SwarmLocatorDomain::wire_code,
        SwarmLocatorDomain::try_from_name,
        SwarmLocatorDomain::try_from_wire_code,
    );
    assert_closed_identifier_domain(
        &codecs,
        2,
        SwarmCodecKind::name,
        SwarmCodecKind::wire_code,
        SwarmCodecKind::try_from_name,
        SwarmCodecKind::try_from_wire_code,
    );
    assert_closed_identifier_domain(
        &locator_kinds,
        2,
        SwarmLocatorKind::name,
        SwarmLocatorKind::wire_code,
        SwarmLocatorKind::try_from_name,
        SwarmLocatorKind::try_from_wire_code,
    );
    assert_closed_identifier_domain(
        &scopes,
        3,
        SwarmLocatorScope::name,
        SwarmLocatorScope::wire_code,
        SwarmLocatorScope::try_from_name,
        SwarmLocatorScope::try_from_wire_code,
    );
    assert_closed_identifier_domain(
        &sources,
        5,
        DiscoverySourceId::name,
        DiscoverySourceId::wire_code,
        DiscoverySourceId::try_from_name,
        DiscoverySourceId::try_from_wire_code,
    );
    assert_closed_identifier_domain(
        &policies,
        3,
        CandidatePeerPolicy::name,
        CandidatePeerPolicy::wire_code,
        CandidatePeerPolicy::try_from_name,
        CandidatePeerPolicy::try_from_wire_code,
    );
    assert_closed_identifier_domain(
        &endpoint_kinds,
        3,
        CandidatePeerEndpointKind::name,
        CandidatePeerEndpointKind::wire_code,
        CandidatePeerEndpointKind::try_from_name,
        CandidatePeerEndpointKind::try_from_wire_code,
    );
    assert_closed_identifier_domain(
        &reachabilities,
        4,
        PeerIpReachability::name,
        PeerIpReachability::wire_code,
        PeerIpReachability::try_from_name,
        PeerIpReachability::try_from_wire_code,
    );
} // identifiers_project_distinct_spellings_wire_codes_and_admit_all_known_values

/// Covers: XA-01, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: unrecognized boundary spellings and 0/out-of-range wire codes fail closed with UnknownIdentifierName and UnknownWireCode carrying the exact SwarmLocatorDomain.
/// Arrange: unknown text "unknown_token" and wire codes 0 and 250 across all eight closed identifier enums.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across all eight identifier types.
/// Assert: every call returns Err(SwarmLocatorsError::UnknownIdentifierName) or Err(SwarmLocatorsError::UnknownWireCode) tagged with the owning SwarmLocatorDomain.
#[test]
fn identifiers_refuse_unrecognized_spellings_and_wire_codes_with_typed_domain() {
    // Arrange
    let bad_name = UNKNOWN_IDENTIFIER_TOKEN;

    // Act
    let r_domain_name = SwarmLocatorDomain::try_from(bad_name);
    let r_codec_name = SwarmCodecKind::try_from(bad_name);
    let r_kind_name = SwarmLocatorKind::try_from(bad_name);
    let r_scope_name = SwarmLocatorScope::try_from(bad_name);
    let r_source_name = DiscoverySourceId::try_from(bad_name);
    let r_policy_name = CandidatePeerPolicy::try_from(bad_name);
    let r_ep_name = CandidatePeerEndpointKind::try_from(bad_name);
    let r_reach_name = PeerIpReachability::try_from(bad_name);

    let r_domain_zero = SwarmLocatorDomain::try_from(0_u8);
    let r_codec_oob = SwarmCodecKind::try_from(250_u8);
    let r_kind_zero = SwarmLocatorKind::try_from(0_u8);
    let r_scope_oob = SwarmLocatorScope::try_from(4_u8);
    let r_source_oob = DiscoverySourceId::try_from(6_u8);
    let r_policy_zero = CandidatePeerPolicy::try_from(0_u8);
    let r_ep_oob = CandidatePeerEndpointKind::try_from(4_u8);
    let r_reach_oob = PeerIpReachability::try_from(5_u8);

    // Assert
    assert_unknown_refusal(
        r_domain_name,
        r_domain_zero,
        SwarmLocatorDomain::Domain,
        0_u8,
    );
    assert_unknown_refusal(
        r_codec_name,
        r_codec_oob,
        SwarmLocatorDomain::CodecKind,
        250_u8,
    );
    assert_unknown_refusal(
        r_kind_name,
        r_kind_zero,
        SwarmLocatorDomain::LocatorKind,
        0_u8,
    );
    assert_unknown_refusal(
        r_scope_name,
        r_scope_oob,
        SwarmLocatorDomain::LocatorScope,
        4_u8,
    );
    assert_unknown_refusal(
        r_source_name,
        r_source_oob,
        SwarmLocatorDomain::DiscoverySource,
        6_u8,
    );
    assert_unknown_refusal(
        r_policy_name,
        r_policy_zero,
        SwarmLocatorDomain::CandidatePeerPolicy,
        0_u8,
    );
    assert_unknown_refusal(
        r_ep_name,
        r_ep_oob,
        SwarmLocatorDomain::CandidatePeerEndpointKind,
        4_u8,
    );
    assert_unknown_refusal(
        r_reach_name,
        r_reach_oob,
        SwarmLocatorDomain::PeerIpReachability,
        5_u8,
    );
} // identifiers_refuse_unrecognized_spellings_and_wire_codes_with_typed_domain

/// Covers: SW-01, SW-02, XA-01, BRANCH-FORM-DESCRIPTOR-PROJECTIONS, BRANCH-SWARM-LOCATOR-FORM-SCHEMA, BRANCH-CANDIDATE-PEER-FORM-SCHEMA
/// Contract: SwarmLocatorForm::ALL (24 variants), CandidatePeerForm::ALL (12 variants), SwarmLocatorTargetView, and SwarmLocatorPayloadView project exact closed metadata and validated FieldFrameSchema layouts.
/// Arrange: SwarmLocatorForm::ALL, CandidatePeerForm::ALL, closed identifier ALL arrays, all three SwarmLocatorTargetView variants, and both SwarmLocatorPayloadView variants.
/// Act: collect projected wire-code tuples, inspect direct metadata projections (locator_kind, scope, policy, scheme_id, codec_kind, object_root), and build schema() across every form variant.
/// Assert: SwarmLocatorForm::ALL has 24 distinct wire-code 4-tuples, exact variant projections against SwarmLocatorKind::ALL/SwarmLocatorScope::ALL/CommitmentSchemeId::ALL/SwarmCodecKind::ALL, and 6..=8-field schemas capped at MAX_SWARM_LOCATOR_ENCODED_BYTES; CandidatePeerForm::ALL has 12 distinct wire-code 3-tuples, exact variant projections against CandidatePeerPolicy::ALL/CommitmentSchemeId::ALL/SwarmCodecKind::ALL, and 7-field schemas capped at MAX_CANDIDATE_PEER_ENCODED_BYTES; target and payload views project exact scope, object_root, and locator_kind.
#[test]
fn form_descriptors_and_views_project_closed_metadata_and_validated_schemas() {
    // Arrange
    let locator_forms = SwarmLocatorForm::ALL;
    let peer_forms = CandidatePeerForm::ALL;
    let root = build_merkle_root(MerkleRootConstructorParamsOverrides::default());
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let param_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let target_root_only = SwarmLocatorTargetView::RootOnly { object_root: root };
    let target_ciphertext = SwarmLocatorTargetView::DeploymentCiphertext {
        deployment_id: deployment_id.clone(),
        object_root: root,
    };
    let target_sidecar = SwarmLocatorTargetView::DeploymentSidecar {
        deployment_id,
        parameter_set_digest: param_digest,
        object_root: root,
    };
    let bt_payload = SwarmLocatorPayloadView::BitTorrentV1(build_bit_torrent_v1_locator_view(
        BitTorrentV1LocatorViewOverrides::default(),
    ));
    let ms_payload = SwarmLocatorPayloadView::MerkleStreamNative(build_merkle_stream_locator_view(
        MerkleStreamLocatorViewOverrides::default(),
    ));

    // Act
    let unique_locator_forms: HashSet<[u8; 4]> = locator_forms
        .into_iter()
        .map(|f| {
            [
                f.locator_kind().wire_code(),
                f.scope().wire_code(),
                f.scheme_id().wire_code(),
                f.codec_kind().wire_code(),
            ]
        })
        .collect();
    let unique_peer_forms: HashSet<[u8; 3]> = peer_forms
        .into_iter()
        .map(|f| {
            [
                f.policy().wire_code(),
                f.scheme_id().wire_code(),
                f.codec_kind().wire_code(),
            ]
        })
        .collect();
    let bt_sidecar_schema = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    }
    .schema()
    .expect("BitTorrentV1DeploymentSidecar schema builds");
    let ms_root_schema = SwarmLocatorForm::MerkleStreamRootOnly {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    }
    .schema()
    .expect("MerkleStreamRootOnly schema builds");
    let peer_schema = CandidatePeerForm::GlobalUnicastAdmitted {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    }
    .schema()
    .expect("CandidatePeerForm schema builds");

    // Assert
    assert_eq!(locator_forms.len(), 24);
    assert_eq!(unique_locator_forms.len(), 24);
    assert_eq!(peer_forms.len(), 12);
    assert_eq!(unique_peer_forms.len(), 12);

    let base_scheme = CommitmentSchemeId::ALL[0];
    let base_codec = SwarmCodecKind::ALL[0];
    assert_eq!(
        [
            locator_forms[0],
            locator_forms[4],
            locator_forms[8],
            locator_forms[12],
            locator_forms[16],
            locator_forms[20],
        ],
        [
            SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id: base_scheme,
                codec_kind: base_codec,
            },
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: base_scheme,
                codec_kind: base_codec,
            },
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: base_scheme,
                codec_kind: base_codec,
            },
            SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id: base_scheme,
                codec_kind: base_codec,
            },
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: base_scheme,
                codec_kind: base_codec,
            },
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: base_scheme,
                codec_kind: base_codec,
            },
        ]
    );
    assert_eq!(
        [peer_forms[0], peer_forms[4], peer_forms[8]],
        [
            CandidatePeerForm::ObservedUnfiltered {
                scheme_id: base_scheme,
                codec_kind: base_codec,
            },
            CandidatePeerForm::LocalNetworkAdmitted {
                scheme_id: base_scheme,
                codec_kind: base_codec,
            },
            CandidatePeerForm::GlobalUnicastAdmitted {
                scheme_id: base_scheme,
                codec_kind: base_codec,
            },
        ]
    );
    for (idx, form) in locator_forms.into_iter().enumerate() {
        assert_eq!(form.locator_kind(), SwarmLocatorKind::ALL[idx / 12]);
        assert_eq!(form.scope(), SwarmLocatorScope::ALL[(idx / 4) % 3]);
        assert_eq!(form.scheme_id(), CommitmentSchemeId::ALL[(idx / 2) % 2]);
        assert_eq!(form.codec_kind(), SwarmCodecKind::ALL[idx % 2]);
    }
    for (idx, form) in peer_forms.into_iter().enumerate() {
        assert_eq!(form.policy(), CandidatePeerPolicy::ALL[idx / 4]);
        assert_eq!(form.scheme_id(), CommitmentSchemeId::ALL[(idx / 2) % 2]);
        assert_eq!(form.codec_kind(), SwarmCodecKind::ALL[idx % 2]);
    }

    assert_eq!(target_root_only.scope(), SwarmLocatorScope::RootOnly);
    assert_eq!(target_root_only.object_root(), &root);
    assert_eq!(
        target_ciphertext.scope(),
        SwarmLocatorScope::DeploymentCiphertext
    );
    assert_eq!(target_ciphertext.object_root(), &root);
    assert_eq!(target_sidecar.scope(), SwarmLocatorScope::DeploymentSidecar);
    assert_eq!(target_sidecar.object_root(), &root);
    assert_eq!(bt_payload.locator_kind(), SwarmLocatorKind::BitTorrentV1);
    assert_eq!(
        ms_payload.locator_kind(),
        SwarmLocatorKind::MerkleStreamNative
    );

    assert_eq!(
        bt_sidecar_schema.max_encoded_bytes(),
        MAX_SWARM_LOCATOR_ENCODED_BYTES
    );
    assert_eq!(
        bt_sidecar_schema.descriptors(),
        &[
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes20,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_MAGNET_URI_BYTES,
                max_bytes: MAX_MAGNET_URI_BYTES,
            }),
        ]
    );
    assert_eq!(
        ms_root_schema.descriptors(),
        &[
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_RELAY_HINT_URI_BYTES,
            }),
        ]
    );
    assert_eq!(
        peer_schema.max_encoded_bytes(),
        MAX_CANDIDATE_PEER_ENCODED_BYTES
    );
    assert_eq!(
        peer_schema.descriptors(),
        &[
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_CANDIDATE_ENDPOINT_PAYLOAD_BYTES,
                max_bytes: MAX_CANDIDATE_ENDPOINT_PAYLOAD_BYTES,
            }),
        ]
    );

    for form in locator_forms {
        let schema = form.schema().expect("every SwarmLocatorForm schema builds");
        let expected_target_slots = match form.scope() {
            SwarmLocatorScope::RootOnly => 1_usize,
            SwarmLocatorScope::DeploymentCiphertext => 2_usize,
            SwarmLocatorScope::DeploymentSidecar => 3_usize,
        };
        assert_eq!(schema.max_encoded_bytes(), MAX_SWARM_LOCATOR_ENCODED_BYTES);
        assert_eq!(schema.field_count(), 3 + expected_target_slots + 2);
    }
    for form in peer_forms {
        let schema = form
            .schema()
            .expect("every CandidatePeerForm schema builds");
        assert_eq!(schema.max_encoded_bytes(), MAX_CANDIDATE_PEER_ENCODED_BYTES);
        assert_eq!(schema.field_count(), 7);
    }
} // form_descriptors_and_views_project_closed_metadata_and_validated_schemas

/// Covers: SW-01, SW-02, XA-01, BRANCH-ERROR-DISPLAY-DIAGNOSTIC
/// Contract: SwarmLocatorsError::fmt renders canonical identifier names, wire codes, ports, byte counts, and inner error causes across all 23 variants with zero raw untrusted payload bytes.
/// Arrange: all 23 SwarmLocatorsError variants including UnknownIdentifierName holding "SENSITIVE_UNTRUSTED_TOKEN".
/// Act: format each variant via Display and query std::error::Error::source.
/// Assert: every formatted message is non-empty, UnknownIdentifierName omits "SENSITIVE_UNTRUSTED_TOKEN" while rendering domain spelling and byte length, and Error::source returns Some only on CanonicalCodec, DeploymentIdentity, and MerkleCommitment.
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
    let unknown_name_err = SwarmLocatorsError::UnknownIdentifierName {
        domain: SwarmLocatorDomain::DiscoverySource,
        unrecognized_name: String::from(untrusted_token),
    };
    let all_variants = [
        SwarmLocatorsError::CanonicalCodec(CanonicalCodecError::TruncatedHeader {
            needed_bytes: 2,
            actual_bytes: 0,
        }),
        SwarmLocatorsError::DeploymentIdentity(DeploymentIdentityError::ZeroDeploymentId),
        SwarmLocatorsError::MerkleCommitment(MerkleCommitmentError::AllZeroMerkleRoot {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        }),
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

    // Assert
    assert!(!unknown_name_text.contains(untrusted_token));
    assert!(unknown_name_text.contains("discovery_source"));
    assert!(unknown_name_text.contains("25"));
    assert!(all_variants[0].source().is_some());
    assert!(all_variants[1].source().is_some());
    assert!(all_variants[2].source().is_some());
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
