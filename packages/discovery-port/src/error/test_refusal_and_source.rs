//! Unit tests proving [`DiscoveryRefusalDetail`] discriminant projection, inner error-source delegation, and auxiliary error `Display` and leaf `Error::source`.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_service_settlement,
    build_observed_settlement_outcome, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError,
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpointKind, CandidatePeerPolicy, DiscoverySourceId, PeerIpReachability,
    SwarmCodecKind, SwarmLocatorKind, SwarmLocatorsError,
};

use crate::declaration::{
    DiscoveryCandidatePeerSetForm, DiscoveryDeclarationError, DiscoveryEffectPosture,
    DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm,
    DiscoveryOutputSlot,
};

use super::{
    DiscoveryErrorDomain, DiscoveryErrorIdentifierAdmissionError, DiscoveryReceiptSlotFormMismatch,
    DiscoveryRefusalDetail, DiscoveryRefusalKind, DiscoverySourceAggregationError,
};

/// Covers: SW-02@v2, BRANCH-REFUSAL-DETAIL-KIND@v2
/// Contract: DiscoveryRefusalDetail::kind() maps each of the fifteen closed refusal detail variants (including narrowed ObservedSettlementOutcome on ReplayedFailure) to its unique DiscoveryRefusalKind identifier.
/// Arrange: inline table of all fifteen closed DiscoveryRefusalDetail variants constructed directly from production builders and enum literals.
/// Act: project detail.kind() across all fifteen table rows.
/// Assert: every row's detail.kind() equals its expected DiscoveryRefusalKind and the fifteen projected kinds equal DiscoveryRefusalKind::ALL.
#[test]
fn refusal_detail_kind_projects_every_closed_variant_to_matching_refusal_kind() {
    // Arrange
    let cases = [
        (
            DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: DiscoveryLocatorQueryForm::RootOnly {
                        locator_kind: SwarmLocatorKind::BitTorrentV1,
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::FieldFrame,
                    },
                },
            },
            DiscoveryRefusalKind::ReceiptFormRefusal,
        ),
        (
            DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: DiscoveryIdentifier::Pex,
            },
            DiscoveryRefusalKind::UnselectedIdentifier,
        ),
        (
            DiscoveryRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                ),
            },
            DiscoveryRefusalKind::ReplayedFailure,
        ),
        (
            DiscoveryRefusalDetail::LiveLeaseConflict,
            DiscoveryRefusalKind::LiveLeaseConflict,
        ),
        (
            DiscoveryRefusalDetail::KeyPayloadMismatch,
            DiscoveryRefusalKind::KeyPayloadMismatch,
        ),
        (
            DiscoveryRefusalDetail::AlreadyClaimedSingleUseOutput,
            DiscoveryRefusalKind::AlreadyClaimedSingleUseOutput,
        ),
        (
            DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides::default(),
                ),
                effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
            },
            DiscoveryRefusalKind::UnsupportedResumeEnvelope,
        ),
        (
            DiscoveryRefusalDetail::Declaration(DiscoveryDeclarationError::EmptyQueryLocators),
            DiscoveryRefusalKind::Declaration,
        ),
        (
            DiscoveryRefusalDetail::SwarmLocators(SwarmLocatorsError::EmptyCanonicalEncoding),
            DiscoveryRefusalKind::SwarmLocators,
        ),
        (
            DiscoveryRefusalDetail::SourceAggregation(
                DiscoverySourceAggregationError::EmptySourceFailures,
            ),
            DiscoveryRefusalKind::SourceAggregation,
        ),
        (
            DiscoveryRefusalDetail::QueryObjectRootMismatch {
                expected_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    bytes: Some([0x11_u8; MERKLE_ROOT_BYTE_LENGTH]),
                }),
                actual_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    bytes: Some([0x22_u8; MERKLE_ROOT_BYTE_LENGTH]),
                }),
            },
            DiscoveryRefusalKind::QueryObjectRootMismatch,
        ),
        (
            DiscoveryRefusalDetail::CandidateObjectRootMismatch {
                source: DiscoveryIdentifier::Tracker,
                expected_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    bytes: Some([0x11_u8; MERKLE_ROOT_BYTE_LENGTH]),
                }),
                actual_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    bytes: Some([0x22_u8; MERKLE_ROOT_BYTE_LENGTH]),
                }),
            },
            DiscoveryRefusalKind::CandidateObjectRootMismatch,
        ),
        (
            DiscoveryRefusalDetail::CandidateCommitmentSchemeMismatch {
                source: DiscoveryIdentifier::Dht,
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            DiscoveryRefusalKind::CandidateCommitmentSchemeMismatch,
        ),
        (
            DiscoveryRefusalDetail::CandidateSourceAttributionMismatch {
                expected_source: DiscoveryIdentifier::SeederMap,
                actual_source_id: DiscoverySourceId::Dht,
            },
            DiscoveryRefusalKind::CandidateSourceAttributionMismatch,
        ),
        (
            DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
                source: DiscoveryIdentifier::Local,
                required_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
                endpoint_kind: CandidatePeerEndpointKind::Ipv4,
                ip_reachability: Some(PeerIpReachability::Bogon),
            },
            DiscoveryRefusalKind::DisallowedCandidatePeerEndpoint,
        ),
    ];

    // Act
    let projected_kinds = cases.each_ref().map(|(detail, _)| detail.kind());

    // Assert
    for (detail, expected_kind) in &cases {
        assert_eq!(detail.kind(), *expected_kind);
    }
    assert_eq!(projected_kinds, DiscoveryRefusalKind::ALL);
} // refusal_detail_kind_projects_every_closed_variant_to_matching_refusal_kind

/// Covers: SW-02@v2, BRANCH-REFUSAL-DETAIL-INNER-SOURCE-PRESENT
/// Contract: DiscoveryRefusalDetail::inner_error_source() surfaces Some(inner) on Declaration, SwarmLocators, and SourceAggregation variants with full downcast fidelity.
/// Arrange: Declaration(EmptyConfiguredSources), SwarmLocators(MerkleCommitment(NonCanonicalBlake3RootPadding)), and SourceAggregation(EmptySourceFailures).
/// Act: query inner_error_source() on each variant and downcast by shared reference.
/// Assert: each variant returns Some(inner) downcasting to the exact wrapped typed error, and SwarmLocators' nested Error::source() downcasts to NonCanonicalBlake3RootPadding.
#[test]
fn refusal_detail_inner_error_source_surfaces_wrapped_boundary_and_aggregation_errors() {
    // Arrange
    let declaration_detail =
        DiscoveryRefusalDetail::Declaration(DiscoveryDeclarationError::EmptyConfiguredSources);
    let swarm_detail = DiscoveryRefusalDetail::SwarmLocators(SwarmLocatorsError::MerkleCommitment(
        MerkleCommitmentError::NonCanonicalBlake3RootPadding,
    ));
    let aggregation_detail = DiscoveryRefusalDetail::SourceAggregation(
        DiscoverySourceAggregationError::EmptySourceFailures,
    );

    // Act
    let decl_src = declaration_detail.inner_error_source();
    let swarm_src = swarm_detail.inner_error_source();
    let agg_src = aggregation_detail.inner_error_source();

    // Assert
    assert_eq!(
        decl_src.and_then(|err| err.downcast_ref::<DiscoveryDeclarationError>()),
        Some(&DiscoveryDeclarationError::EmptyConfiguredSources)
    );
    assert_eq!(
        swarm_src.and_then(|err| err.downcast_ref::<SwarmLocatorsError>()),
        Some(&SwarmLocatorsError::MerkleCommitment(
            MerkleCommitmentError::NonCanonicalBlake3RootPadding
        ))
    );
    assert_eq!(
        swarm_src
            .and_then(Error::source)
            .and_then(|nested| nested.downcast_ref::<MerkleCommitmentError>()),
        Some(&MerkleCommitmentError::NonCanonicalBlake3RootPadding)
    );
    assert_eq!(
        agg_src.and_then(|err| err.downcast_ref::<DiscoverySourceAggregationError>()),
        Some(&DiscoverySourceAggregationError::EmptySourceFailures)
    );
} // refusal_detail_inner_error_source_surfaces_wrapped_boundary_and_aggregation_errors

/// Covers: SW-02@v2, BRANCH-REFUSAL-DETAIL-INNER-SOURCE-ABSENT@v2
/// Contract: DiscoveryRefusalDetail::inner_error_source() returns None on all twelve pure data refusal variants (including ReplayedFailure carrying ObservedSettlementOutcome).
/// Arrange: all twelve pure data DiscoveryRefusalDetail variants constructed with production builders and enum literals.
/// Act: evaluate inner_error_source() across all twelve pure data variants.
/// Assert: every variant returns None.
#[test]
fn refusal_detail_inner_error_source_returns_none_for_all_pure_data_variants() {
    // Arrange
    let pure_data_variants = [
        DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::StageCandidatePeerSet {
                slot: DiscoveryOutputSlot::CandidatePeerSet,
                expected_form: DiscoveryCandidatePeerSetForm::LocalNetwork {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                received_form: DiscoveryCandidatePeerSetForm::GlobalUnicast {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
            },
        },
        DiscoveryRefusalDetail::UnselectedIdentifier {
            identifier: DiscoveryIdentifier::Local,
        },
        DiscoveryRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            ),
        },
        DiscoveryRefusalDetail::LiveLeaseConflict,
        DiscoveryRefusalDetail::KeyPayloadMismatch,
        DiscoveryRefusalDetail::AlreadyClaimedSingleUseOutput,
        DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
        },
        DiscoveryRefusalDetail::QueryObjectRootMismatch {
            expected_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: Some([0x31_u8; MERKLE_ROOT_BYTE_LENGTH]),
            }),
            actual_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: Some([0x32_u8; MERKLE_ROOT_BYTE_LENGTH]),
            }),
        },
        DiscoveryRefusalDetail::CandidateObjectRootMismatch {
            source: DiscoveryIdentifier::Dht,
            expected_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: Some([0x31_u8; MERKLE_ROOT_BYTE_LENGTH]),
            }),
            actual_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: Some([0x32_u8; MERKLE_ROOT_BYTE_LENGTH]),
            }),
        },
        DiscoveryRefusalDetail::CandidateCommitmentSchemeMismatch {
            source: DiscoveryIdentifier::Pex,
            expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        },
        DiscoveryRefusalDetail::CandidateSourceAttributionMismatch {
            expected_source: DiscoveryIdentifier::Tracker,
            actual_source_id: DiscoverySourceId::Local,
        },
        DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
            source: DiscoveryIdentifier::SeederMap,
            required_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
            endpoint_kind: CandidatePeerEndpointKind::OverlayRelay,
            ip_reachability: None,
        },
    ];

    // Act
    let sources: Vec<bool> = pure_data_variants
        .iter()
        .map(|detail| detail.inner_error_source().is_none())
        .collect();

    // Assert
    assert_eq!(sources, vec![true; 12]);
} // refusal_detail_inner_error_source_returns_none_for_all_pure_data_variants

/// Covers: SW-02@v2, BRANCH-AUXILIARY-ERROR-DISPLAY-AND-SOURCE@v2
/// Contract: Display::fmt renders canonical snake-case identifier spellings, wire codes, lease-fenced ObservedSettlementOutcome metadata without raw fact bytes, and inner Display diagnostics across DiscoveryErrorIdentifierAdmissionError, DiscoverySourceAggregationError, and DiscoveryRefusalDetail, while leaf Error::source returns None.
/// Arrange: every variant of DiscoveryErrorIdentifierAdmissionError, DiscoverySourceAggregationError, and DiscoveryRefusalDetail (including ReplayedFailure with ObservedSettlementOutcome carrying a canary raw fact byte payload, all three DiscoveryReceiptSlotFormMismatch arms, and Some/None ip_reachability).
/// Act: format each value via Display::fmt and query Error::source() on leaf admission and aggregation error variants.
/// Assert: every formatted message is non-empty, carries canonical snake-case spellings and ObservedSettlementOutcome metadata without raw fact bytes or PascalCase Debug variant names, and leaf Error::source() returns None.
#[test]
fn auxiliary_errors_and_refusal_details_format_canonical_spellings_and_return_none_leaf_source() {
    // Arrange
    let admission_name = DiscoveryErrorIdentifierAdmissionError::IdentifierName {
        domain: DiscoveryErrorDomain::Disposition,
        unrecognized_name: String::from("bad_value"),
    };
    let admission_wire = DiscoveryErrorIdentifierAdmissionError::WireCode {
        domain: DiscoveryErrorDomain::RefusalKind,
        wire_code: 99_u8,
    };
    let agg_empty = DiscoverySourceAggregationError::EmptySourceFailures;
    let agg_nested = DiscoverySourceAggregationError::NestedExhaustedSources {
        member: DiscoveryIdentifier::SeederMap,
    };
    let agg_mismatch = DiscoverySourceAggregationError::MemberKeyMismatch {
        expected_member: DiscoveryIdentifier::Dht,
        actual_member: DiscoveryIdentifier::Tracker,
    };
    let detail_cases = [
        DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                slot: DiscoveryInputSlot::LocatorQuery,
                received_form: DiscoveryLocatorQueryForm::RootOnly {
                    locator_kind: SwarmLocatorKind::BitTorrentV1,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
            },
        },
        DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::MemberCandidateBatch {
                slot: DiscoveryOutputSlot::CandidatePeerSet,
                expected_form: DiscoveryMemberOutputForm::LocalNetwork {
                    source: DiscoveryIdentifier::Local,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                received_form: DiscoveryMemberOutputForm::GlobalUnicast {
                    source: DiscoveryIdentifier::Dht,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            },
        },
        DiscoveryRefusalDetail::ReceiptFormRefusal {
            mismatch: DiscoveryReceiptSlotFormMismatch::StageCandidatePeerSet {
                slot: DiscoveryOutputSlot::CandidatePeerSet,
                expected_form: DiscoveryCandidatePeerSetForm::LocalNetwork {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                received_form: DiscoveryCandidatePeerSetForm::GlobalUnicast {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            },
        },
        DiscoveryRefusalDetail::UnselectedIdentifier {
            identifier: DiscoveryIdentifier::SeederMap,
        },
        DiscoveryRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides {
                    settled_at_unix_millis: Some(1_700_000_002_345),
                    observation: Some(build_observed_service_settlement(
                        ObservedServiceSettlementConstructorParamsOverrides {
                            fact_kind: Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
                            observed_at_unix_millis: Some(1_700_000_001_234),
                            observed_fact_bytes: Some(b"SENSITIVE_RAW_FACT_CANARY".to_vec()),
                        },
                    )),
                    ..Default::default()
                },
            ),
        },
        DiscoveryRefusalDetail::LiveLeaseConflict,
        DiscoveryRefusalDetail::KeyPayloadMismatch,
        DiscoveryRefusalDetail::AlreadyClaimedSingleUseOutput,
        DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
        },
        DiscoveryRefusalDetail::Declaration(DiscoveryDeclarationError::EmptyQueryLocators),
        DiscoveryRefusalDetail::SwarmLocators(SwarmLocatorsError::EmptyCanonicalEncoding),
        DiscoveryRefusalDetail::SourceAggregation(agg_nested),
        DiscoveryRefusalDetail::QueryObjectRootMismatch {
            expected_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: Some([0x41_u8; MERKLE_ROOT_BYTE_LENGTH]),
            }),
            actual_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: Some([0x42_u8; MERKLE_ROOT_BYTE_LENGTH]),
            }),
        },
        DiscoveryRefusalDetail::CandidateObjectRootMismatch {
            source: DiscoveryIdentifier::SeederMap,
            expected_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: Some([0x41_u8; MERKLE_ROOT_BYTE_LENGTH]),
            }),
            actual_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: Some([0x42_u8; MERKLE_ROOT_BYTE_LENGTH]),
            }),
        },
        DiscoveryRefusalDetail::CandidateCommitmentSchemeMismatch {
            source: DiscoveryIdentifier::Dht,
            expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        },
        DiscoveryRefusalDetail::CandidateSourceAttributionMismatch {
            expected_source: DiscoveryIdentifier::SeederMap,
            actual_source_id: DiscoverySourceId::Tracker,
        },
        DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
            source: DiscoveryIdentifier::Local,
            required_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
            endpoint_kind: CandidatePeerEndpointKind::Ipv4,
            ip_reachability: Some(PeerIpReachability::Bogon),
        },
        DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
            source: DiscoveryIdentifier::SeederMap,
            required_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
            endpoint_kind: CandidatePeerEndpointKind::OverlayRelay,
            ip_reachability: None,
        },
    ];

    // Act
    let admission_name_text = admission_name.to_string();
    let admission_wire_text = admission_wire.to_string();
    let agg_empty_text = agg_empty.to_string();
    let agg_nested_text = agg_nested.to_string();
    let agg_mismatch_text = agg_mismatch.to_string();
    let rendered_details: Vec<String> = detail_cases.iter().map(ToString::to_string).collect();

    // Assert
    assert!(admission_name_text.contains("disposition"));
    assert!(admission_name_text.contains("bad_value"));
    assert!(admission_wire_text.contains("refusal_kind"));
    assert!(admission_wire_text.contains("99"));
    assert!(!agg_empty_text.is_empty());
    assert!(agg_nested_text.contains("seeder_map"));
    assert!(!agg_nested_text.contains("SeederMap"));
    assert!(agg_mismatch_text.contains("dht"));
    assert!(agg_mismatch_text.contains("tracker"));
    assert!(admission_name.source().is_none());
    assert!(admission_wire.source().is_none());
    assert!(agg_empty.source().is_none());
    assert!(agg_nested.source().is_none());
    assert!(agg_mismatch.source().is_none());
    let replayed_text = &rendered_details[4];
    assert!(replayed_text.contains("v1"));
    assert!(replayed_text.contains("deadline_elapsed_unfulfilled"));
    assert!(replayed_text.contains("1700000001234"));
    assert!(replayed_text.contains("1700000002345"));
    assert!(!replayed_text.contains("SENSITIVE_RAW_FACT_CANARY"));
    assert!(!replayed_text.contains("DeadlineElapsedUnfulfilled"));
    assert!(!replayed_text.contains("FencingToken"));
    for text in &rendered_details {
        assert!(!text.is_empty());
        assert!(!text.contains("SeederMap"));
    }
} // auxiliary_errors_and_refusal_details_format_canonical_spellings_and_return_none_leaf_source
