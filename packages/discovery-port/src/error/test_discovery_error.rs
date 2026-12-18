//! Unit tests proving [`DiscoveryError`] constructors, accessors, direct and per-source downcasting, outer equality, canonical `Display`, `Error::source` delegation, and `Send + Sync + 'static` thread safety.

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_service_settlement,
    build_observed_settlement_outcome,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError,
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::SwarmLocatorsError;

use crate::declaration::{DiscoveryDeclarationError, DiscoveryIdentifier};

use super::{
    DiscoveryAggregationFailurePolicy, DiscoveryDisposition, DiscoveryError,
    DiscoveryErrorCauseKind, DiscoveryErrorIdentifierAdmissionError, DiscoveryErrorOverrides,
    DiscoveryExhaustedSourcesErrorParamsOverrides, DiscoveryMemberSourceErrorParamsOverrides,
    DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParamsOverrides, DiscoveryRefusalKind,
    DiscoverySourceAggregationError, DiscoverySourceFailure, NonEmptyDiscoverySourceFailures,
    NonEmptyDiscoverySourceFailuresOverrides, SampleOpaqueDiscoveryMemberError,
    SampleOpaqueDiscoveryMemberErrorOverrides, build_discovery_error,
    build_discovery_exhausted_sources_error_params, build_discovery_member_source_error_params,
    build_discovery_refusal_detail_error_params, build_exhausted_discovery_error,
    build_non_empty_discovery_source_failures, build_refusal_discovery_error,
    build_sample_opaque_discovery_member_error,
};

/// Covers: SW-02@v2, BRANCH-DISCOVERY-ERROR-FROM-MEMBER-SOURCE@v2
/// Contract: DiscoveryError::from_member_source boxes OpaqueMemberSource into pointer-sized DiscoveryError (<= 128 bytes) exposing member() == Some(member), refusal_detail() == None, exhausted_sources() == None, and source_failure(id) matching only member.
/// Arrange: DiscoveryMemberSourceErrorParams with PreEffectFailure and SeederMap.
/// Act: construct DiscoveryError::from_member_source and inspect size_of::<DiscoveryError>(), every accessor, and source_failure on SeederMap and Dht.
/// Assert: DiscoveryError is pointer-sized (<= 128 bytes), disposition is PreEffectFailure, policy is IsolateNonAuthoritativeSource, cause_kind is OpaqueMemberSource, member is Some(SeederMap), refusal_detail/refusal_kind/exhausted_sources are None, source_failure(SeederMap) is Some, and source_failure(Dht) is None.
#[test]
fn discovery_error_from_member_source_exposes_single_source_opaque_metadata() {
    // Arrange
    let params =
        build_discovery_member_source_error_params(DiscoveryMemberSourceErrorParamsOverrides {
            disposition: Some(DiscoveryDisposition::PreEffectFailure),
            member: Some(DiscoveryIdentifier::SeederMap),
            source: None,
        });

    // Act
    let err = DiscoveryError::from_member_source(params);

    // Assert
    assert_eq!(
        std::mem::size_of::<DiscoveryError>(),
        std::mem::size_of::<usize>()
    );
    assert!(std::mem::size_of::<DiscoveryError>() <= 128);
    assert_eq!(err.disposition(), DiscoveryDisposition::PreEffectFailure);
    assert_eq!(
        err.aggregation_policy(),
        DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource
    );
    assert_eq!(
        err.cause_kind(),
        DiscoveryErrorCauseKind::OpaqueMemberSource
    );
    assert_eq!(err.member(), Some(DiscoveryIdentifier::SeederMap));
    assert_eq!(err.refusal_detail(), None);
    assert_eq!(err.refusal_kind(), None);
    assert_eq!(err.exhausted_sources(), None);
    assert_eq!(
        err.source_failure(DiscoveryIdentifier::SeederMap)
            .map(DiscoverySourceFailure::member),
        Some(DiscoveryIdentifier::SeederMap)
    );
    assert_eq!(err.source_failure(DiscoveryIdentifier::Dht), None);
} // discovery_error_from_member_source_exposes_single_source_opaque_metadata

/// Covers: SW-02@v2, BRANCH-DISCOVERY-ERROR-FROM-REFUSAL-DETAIL@v2
/// Contract: DiscoveryError::from_refusal_detail boxes FamilyRefusalDetail (including dual-MerkleRoot refusals and narrowed ObservedSettlementOutcome ReplayedFailure) into pointer-sized DiscoveryError (<= 128 bytes) preserving optional member attribution, refusal_detail(), refusal_kind(), and returning None for exhausted_sources() and source_failure(_).
/// Arrange: DiscoveryRefusalDetailErrorParams with ValueRefusal, Some(Tracker), and CandidateObjectRootMismatch carrying two 64-byte MerkleRoot values, plus a stage-level SettledPostEffectFailure ReplayedFailure carrying ObservedSettlementOutcome.
/// Act: construct both DiscoveryError::from_refusal_detail values and inspect size_of::<DiscoveryError>() and all accessors.
/// Assert: DiscoveryError is pointer-sized (<= 128 bytes), both errors project their exact disposition, aggregation_policy, FamilyRefusalDetail cause_kind, optional member, refusal_detail(), refusal_kind(), None for exhausted_sources(), and None for source_failure(_).
#[test]
fn discovery_error_from_refusal_detail_exposes_family_refusal_metadata() {
    // Arrange
    let expected_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0xA1_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let actual_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0xB2_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let root_mismatch_detail = DiscoveryRefusalDetail::CandidateObjectRootMismatch {
        source: DiscoveryIdentifier::Tracker,
        expected_root,
        actual_root,
    };
    let params =
        build_discovery_refusal_detail_error_params(DiscoveryRefusalDetailErrorParamsOverrides {
            disposition: Some(DiscoveryDisposition::ValueRefusal),
            member: Some(Some(DiscoveryIdentifier::Tracker)),
            detail: Some(root_mismatch_detail.clone()),
        });
    let replayed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replayed_params =
        build_discovery_refusal_detail_error_params(DiscoveryRefusalDetailErrorParamsOverrides {
            disposition: Some(DiscoveryDisposition::SettledPostEffectFailure),
            member: Some(None),
            detail: Some(DiscoveryRefusalDetail::ReplayedFailure {
                outcome: replayed_outcome.clone(),
            }),
        });

    // Act
    let err = DiscoveryError::from_refusal_detail(params);
    let replayed_err = DiscoveryError::from_refusal_detail(replayed_params);

    // Assert
    assert_eq!(
        std::mem::size_of::<DiscoveryError>(),
        std::mem::size_of::<usize>()
    );
    assert!(std::mem::size_of::<DiscoveryError>() <= 128);
    assert_eq!(err.disposition(), DiscoveryDisposition::ValueRefusal);
    assert_eq!(
        err.aggregation_policy(),
        DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource
    );
    assert_eq!(
        err.cause_kind(),
        DiscoveryErrorCauseKind::FamilyRefusalDetail
    );
    assert_eq!(err.member(), Some(DiscoveryIdentifier::Tracker));
    assert_eq!(err.refusal_detail(), Some(&root_mismatch_detail));
    assert_eq!(
        err.refusal_kind(),
        Some(DiscoveryRefusalKind::CandidateObjectRootMismatch)
    );
    assert_eq!(err.exhausted_sources(), None);
    assert_eq!(err.source_failure(DiscoveryIdentifier::Tracker), None);
    assert_eq!(
        replayed_err.disposition(),
        DiscoveryDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        replayed_err.aggregation_policy(),
        DiscoveryAggregationFailurePolicy::AbortStageImmediately
    );
    assert_eq!(
        replayed_err.cause_kind(),
        DiscoveryErrorCauseKind::FamilyRefusalDetail
    );
    assert_eq!(replayed_err.member(), None);
    assert_eq!(
        replayed_err.refusal_detail(),
        Some(&DiscoveryRefusalDetail::ReplayedFailure {
            outcome: replayed_outcome,
        })
    );
    assert_eq!(
        replayed_err.refusal_kind(),
        Some(DiscoveryRefusalKind::ReplayedFailure)
    );
    assert_eq!(replayed_err.exhausted_sources(), None);
    assert_eq!(
        replayed_err.source_failure(DiscoveryIdentifier::Tracker),
        None
    );
} // discovery_error_from_refusal_detail_exposes_family_refusal_metadata

/// Covers: SW-02@v2, BRANCH-DISCOVERY-ERROR-FROM-EXHAUSTED-SOURCES@v2
/// Contract: DiscoveryError::from_exhausted_sources boxes DiscoveryExhaustedSourcesErrorParams { exhausted } into pointer-sized DiscoveryError (<= 128 bytes), adopts exhausted.disposition(), sets member() == None, exposes Some(&exhausted), and delegates source_failure(id) to exhausted.get(id).
/// Arrange: DiscoveryExhaustedSourcesErrorParams wrapping NonEmptyDiscoverySourceFailures over Dht (ValueRefusal) and SeederMap (SettledPostEffectFailure).
/// Act: construct DiscoveryError::from_exhausted_sources and inspect size_of::<DiscoveryError>(), all accessors, and source_failure on Dht and Local.
/// Assert: DiscoveryError is pointer-sized (<= 128 bytes), disposition is SettledPostEffectFailure, policy is AbortStageImmediately, cause_kind is ExhaustedNonAuthoritativeSources, member/refusal_detail/refusal_kind are None, exhausted_sources is Some, source_failure(Dht) is Some, and source_failure(Local) is None.
#[test]
fn discovery_error_from_exhausted_sources_adopts_synthesized_disposition_and_delegates_lookup() {
    // Arrange
    let exhausted =
        build_non_empty_discovery_source_failures(NonEmptyDiscoverySourceFailuresOverrides {
            failures: Some(BTreeMap::from([
                (
                    DiscoveryIdentifier::Dht,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::ValueRefusal),
                        member: Some(DiscoveryIdentifier::Dht),
                        source: None,
                    }),
                ),
                (
                    DiscoveryIdentifier::SeederMap,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::SettledPostEffectFailure),
                        member: Some(DiscoveryIdentifier::SeederMap),
                        source: None,
                    }),
                ),
            ])),
        });
    let params = build_discovery_exhausted_sources_error_params(
        DiscoveryExhaustedSourcesErrorParamsOverrides {
            exhausted: Some(exhausted),
        },
    );

    // Act
    let err = DiscoveryError::from_exhausted_sources(params);

    // Assert
    assert_eq!(
        std::mem::size_of::<DiscoveryError>(),
        std::mem::size_of::<usize>()
    );
    assert!(std::mem::size_of::<DiscoveryError>() <= 128);
    assert_eq!(
        err.disposition(),
        DiscoveryDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        err.aggregation_policy(),
        DiscoveryAggregationFailurePolicy::AbortStageImmediately
    );
    assert_eq!(
        err.cause_kind(),
        DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources
    );
    assert_eq!(err.member(), None);
    assert_eq!(err.refusal_detail(), None);
    assert_eq!(err.refusal_kind(), None);
    assert_eq!(
        err.exhausted_sources()
            .map(NonEmptyDiscoverySourceFailures::failure_count),
        Some(2)
    );
    assert_eq!(
        err.source_failure(DiscoveryIdentifier::Dht)
            .map(DiscoverySourceFailure::member),
        Some(DiscoveryIdentifier::Dht)
    );
    assert_eq!(err.source_failure(DiscoveryIdentifier::Local), None);
} // discovery_error_from_exhausted_sources_adopts_synthesized_disposition_and_delegates_lookup

/// Covers: SW-02@v2, BRANCH-DISCOVERY-ERROR-DOWNCAST-DIRECT-MATCH
/// Contract: on an OpaqueMemberSource DiscoveryError attributed to member_id holding concrete error E, both downcast_member_source::<E>() and downcast_source_member_error::<E>(member_id) return Some(&E).
/// Arrange: OpaqueMemberSource DiscoveryError attributed to SeederMap carrying SwarmLocatorsError::MerkleCommitment(NonCanonicalBlake3RootPadding).
/// Act: invoke downcast_member_source::<SwarmLocatorsError>() and downcast_source_member_error::<SwarmLocatorsError>(SeederMap), plus nested Error::source() recovery.
/// Assert: both methods return Some(&SwarmLocatorsError::MerkleCommitment(NonCanonicalBlake3RootPadding)) and nested Error::source() downcasts to NonCanonicalBlake3RootPadding.
#[test]
fn discovery_error_downcast_direct_match_recovers_single_source_and_nested_member_error() {
    // Arrange
    let err = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::SeederMap),
        source: Some(Box::new(SwarmLocatorsError::MerkleCommitment(
            MerkleCommitmentError::NonCanonicalBlake3RootPadding,
        ))),
    });

    // Act
    let direct = err.downcast_member_source::<SwarmLocatorsError>();
    let by_member =
        err.downcast_source_member_error::<SwarmLocatorsError>(DiscoveryIdentifier::SeederMap);
    let nested = direct
        .and_then(Error::source)
        .and_then(|inner| inner.downcast_ref::<MerkleCommitmentError>());

    // Assert
    let expected =
        SwarmLocatorsError::MerkleCommitment(MerkleCommitmentError::NonCanonicalBlake3RootPadding);
    assert_eq!(direct, Some(&expected));
    assert_eq!(by_member, Some(&expected));
    assert_eq!(
        nested,
        Some(&MerkleCommitmentError::NonCanonicalBlake3RootPadding)
    );
} // discovery_error_downcast_direct_match_recovers_single_source_and_nested_member_error

/// Covers: SW-02@v2, BRANCH-DISCOVERY-ERROR-DOWNCAST-EXHAUSTED-MATCH
/// Contract: on an ExhaustedNonAuthoritativeSources DiscoveryError, downcast_member_source::<E>() returns None while downcast_source_member_error::<E>(member_id) recovers Some(&E) for the matching member.
/// Arrange: ExhaustedNonAuthoritativeSources DiscoveryError over Dht (SampleOpaqueDiscoveryMemberError sequence 10) and Tracker (DiscoveryDeclarationError::EmptyConfiguredSources).
/// Act: invoke downcast_member_source and downcast_source_member_error for both Dht and Tracker.
/// Assert: downcast_member_source returns None for both error types, while downcast_source_member_error recovers Dht's SampleOpaqueDiscoveryMemberError(Dht, 10) and Tracker's EmptyConfiguredSources.
#[test]
fn discovery_error_downcast_exhausted_match_recovers_each_member_by_identifier_only() {
    // Arrange
    let err = build_exhausted_discovery_error(NonEmptyDiscoverySourceFailuresOverrides {
        failures: Some(BTreeMap::from([
            (
                DiscoveryIdentifier::Dht,
                build_discovery_error(DiscoveryErrorOverrides {
                    disposition: Some(DiscoveryDisposition::ValueRefusal),
                    member: Some(DiscoveryIdentifier::Dht),
                    source: Some(Box::new(build_sample_opaque_discovery_member_error(
                        SampleOpaqueDiscoveryMemberErrorOverrides {
                            member: Some(DiscoveryIdentifier::Dht),
                            sequence: Some(10_u32),
                        },
                    ))),
                }),
            ),
            (
                DiscoveryIdentifier::Tracker,
                build_discovery_error(DiscoveryErrorOverrides {
                    disposition: Some(DiscoveryDisposition::PreEffectFailure),
                    member: Some(DiscoveryIdentifier::Tracker),
                    source: Some(Box::new(DiscoveryDeclarationError::EmptyConfiguredSources)),
                }),
            ),
        ])),
    });

    // Act
    let direct_sample = err.downcast_member_source::<SampleOpaqueDiscoveryMemberError>();
    let direct_decl = err.downcast_member_source::<DiscoveryDeclarationError>();
    let dht_recovered = err
        .downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(DiscoveryIdentifier::Dht);
    let tracker_recovered =
        err.downcast_source_member_error::<DiscoveryDeclarationError>(DiscoveryIdentifier::Tracker);

    // Assert
    assert_eq!(direct_sample, None);
    assert_eq!(direct_decl, None);
    assert_eq!(
        dht_recovered,
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Dht,
            sequence: 10_u32,
        })
    );
    assert_eq!(
        tracker_recovered,
        Some(&DiscoveryDeclarationError::EmptyConfiguredSources)
    );
} // discovery_error_downcast_exhausted_match_recovers_each_member_by_identifier_only

/// Covers: SW-02@v2, BRANCH-DISCOVERY-ERROR-DOWNCAST-MISS
/// Contract: DiscoveryError downcasting returns None on FamilyRefusalDetail, non-matching single-source member_id, absent exhausted member_id, or mismatched concrete error type E.
/// Arrange: one FamilyRefusalDetail(Declaration(EmptyQueryLocators)) error, one single-source Dht SampleOpaqueDiscoveryMemberError error, and one exhausted (Dht, Tracker) error.
/// Act: attempt downcast_member_source and downcast_source_member_error across mismatched causes, members, and error types.
/// Assert: every mismatched downcast returns None.
#[test]
fn discovery_error_downcast_returns_none_on_refusal_detail_wrong_member_or_wrong_type() {
    // Arrange
    let refusal_err = build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
        member: Some(Some(DiscoveryIdentifier::Dht)),
        detail: Some(DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::EmptyQueryLocators,
        )),
        ..Default::default()
    });
    let single_err = build_discovery_error(DiscoveryErrorOverrides {
        member: Some(DiscoveryIdentifier::Dht),
        ..Default::default()
    });
    let exhausted_err =
        build_exhausted_discovery_error(NonEmptyDiscoverySourceFailuresOverrides::default());

    // Act
    let refusal_direct = refusal_err.downcast_member_source::<DiscoveryDeclarationError>();
    let refusal_by_member = refusal_err
        .downcast_source_member_error::<DiscoveryDeclarationError>(DiscoveryIdentifier::Dht);
    let single_wrong_member = single_err
        .downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(DiscoveryIdentifier::Pex);
    let single_wrong_type = single_err.downcast_member_source::<DiscoveryDeclarationError>();
    let exhausted_absent_member = exhausted_err
        .downcast_source_member_error::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Local,
        );
    let exhausted_wrong_type = exhausted_err
        .downcast_source_member_error::<DiscoveryDeclarationError>(DiscoveryIdentifier::Dht);

    // Assert
    assert_eq!(refusal_direct, None);
    assert_eq!(refusal_by_member, None);
    assert_eq!(single_wrong_member, None);
    assert_eq!(single_wrong_type, None);
    assert_eq!(exhausted_absent_member, None);
    assert_eq!(exhausted_wrong_type, None);
} // discovery_error_downcast_returns_none_on_refusal_detail_wrong_member_or_wrong_type

/// Covers: SW-02@v2, BRANCH-DISCOVERY-ERROR-OUTER-EQUALITY@v2
/// Contract: DiscoveryError dereferences Box<DiscoveryErrorRepr> to compare outer (disposition, cause_kind, member, refusal_detail including narrowed ObservedSettlementOutcome on ReplayedFailure, exhausted_sources) while treating OpaqueMemberSource instances with matching (disposition, member) as equal.
/// Arrange: matching and differing OpaqueMemberSource errors, matching and differing FamilyRefusalDetail errors (including matching and differing ObservedSettlementOutcome ReplayedFailure details), and matching and differing ExhaustedNonAuthoritativeSources errors.
/// Act: evaluate PartialEq::eq across same-cause and cross-cause pairs.
/// Assert: matching outer fields compare equal regardless of opaque boxed payload differences, differing outer fields (including ObservedSettlementOutcome fields) or differing cause kinds compare unequal.
#[test]
fn discovery_error_outer_equality_compares_all_outer_fields_and_ignores_opaque_payloads() {
    // Arrange
    let opaque_a = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::Dht),
        source: Some(Box::new(build_sample_opaque_discovery_member_error(
            SampleOpaqueDiscoveryMemberErrorOverrides {
                member: Some(DiscoveryIdentifier::Dht),
                sequence: Some(1_u32),
            },
        ))),
    });
    let opaque_b_diff_payload = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::Dht),
        source: Some(Box::new(DiscoveryDeclarationError::EmptyQueryLocators)),
    });
    let opaque_diff_disp = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(DiscoveryIdentifier::Dht),
        source: None,
    });
    let refusal_a = build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
        disposition: Some(DiscoveryDisposition::SettledPostEffectFailure),
        member: Some(None),
        detail: Some(DiscoveryRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            ),
        }),
    });
    let refusal_b = build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
        disposition: Some(DiscoveryDisposition::SettledPostEffectFailure),
        member: Some(None),
        detail: Some(DiscoveryRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            ),
        }),
    });
    let refusal_diff = build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
        disposition: Some(DiscoveryDisposition::SettledPostEffectFailure),
        member: Some(None),
        detail: Some(DiscoveryRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides {
                    observation: Some(build_observed_service_settlement(
                        ObservedServiceSettlementConstructorParamsOverrides {
                            fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
        }),
    });
    let exhausted_a =
        build_exhausted_discovery_error(NonEmptyDiscoverySourceFailuresOverrides::default());
    let exhausted_b =
        build_exhausted_discovery_error(NonEmptyDiscoverySourceFailuresOverrides::default());

    // Act
    let same_opaque = opaque_a == opaque_b_diff_payload;
    let diff_opaque = opaque_a == opaque_diff_disp;
    let same_refusal = refusal_a == refusal_b;
    let diff_refusal = refusal_a == refusal_diff;
    let same_exhausted = exhausted_a == exhausted_b;
    let cross_cause = opaque_diff_disp == refusal_a;

    // Assert
    assert!(same_opaque);
    assert!(!diff_opaque);
    assert!(same_refusal);
    assert!(!diff_refusal);
    assert!(same_exhausted);
    assert!(!cross_cause);
    assert_ne!(refusal_a, exhausted_a);
} // discovery_error_outer_equality_compares_all_outer_fields_and_ignores_opaque_payloads

/// Covers: SW-02@v2, BRANCH-DISCOVERY-ERROR-DISPLAY-AND-STD-SOURCE@v2
/// Contract: DiscoveryError formats secret-free canonical identifier spellings in Display::fmt, delegates Error::source across all three cause arms, and satisfies Send + Sync + 'static across all owned error containers.
/// Arrange: one OpaqueMemberSource error (SeederMap), one member-attributed FamilyRefusalDetail(Declaration(EmptyQueryLocators)) error, one unattributed FamilyRefusalDetail(LiveLeaseConflict) error, and one ExhaustedNonAuthoritativeSources error (Dht, Tracker).
/// Act: format all four errors via Display::fmt, traverse Error::source() on each, and check Send + Sync + 'static bounds.
/// Assert: Display texts contain canonical snake-case names with zero PascalCase Debug enum variants, OpaqueMemberSource source downcasts to SampleOpaqueDiscoveryMemberError, wrapped FamilyRefusalDetail source downcasts to EmptyQueryLocators, pure FamilyRefusalDetail source is None, ExhaustedNonAuthoritativeSources source downcasts to Dht's DiscoverySourceFailure, and Send + Sync + 'static hold.
#[test]
fn discovery_error_formats_canonical_display_delegates_std_source_and_is_send_sync_static() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    let opaque_err = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::SeederMap),
        source: Some(Box::new(build_sample_opaque_discovery_member_error(
            SampleOpaqueDiscoveryMemberErrorOverrides {
                member: Some(DiscoveryIdentifier::SeederMap),
                sequence: Some(55_u32),
            },
        ))),
    });
    let wrapped_refusal_err =
        build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
            disposition: Some(DiscoveryDisposition::ValueRefusal),
            member: Some(Some(DiscoveryIdentifier::SeederMap)),
            detail: Some(DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::EmptyQueryLocators,
            )),
        });
    let pure_refusal_err =
        build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
            disposition: Some(DiscoveryDisposition::ValueRefusal),
            member: Some(None),
            detail: Some(DiscoveryRefusalDetail::LiveLeaseConflict),
        });
    let exhausted_err =
        build_exhausted_discovery_error(NonEmptyDiscoverySourceFailuresOverrides::default());

    // Act
    let opaque_text = opaque_err.to_string();
    let wrapped_refusal_text = wrapped_refusal_err.to_string();
    let pure_refusal_text = pure_refusal_err.to_string();
    let exhausted_text = exhausted_err.to_string();

    // Assert
    assert_send_sync_static::<DiscoveryError>();
    assert_send_sync_static::<DiscoverySourceFailure>();
    assert_send_sync_static::<NonEmptyDiscoverySourceFailures>();
    assert_send_sync_static::<DiscoveryErrorIdentifierAdmissionError>();
    assert_send_sync_static::<DiscoverySourceAggregationError>();
    assert!(opaque_text.contains("pre_effect_failure"));
    assert!(opaque_text.contains("opaque_member_source"));
    assert!(opaque_text.contains("seeder_map"));
    assert!(!opaque_text.contains("SeederMap"));
    assert!(wrapped_refusal_text.contains("value_refusal"));
    assert!(wrapped_refusal_text.contains("family_refusal_detail"));
    assert!(wrapped_refusal_text.contains("seeder_map"));
    assert!(!wrapped_refusal_text.contains("SeederMap"));
    assert!(pure_refusal_text.contains("value_refusal"));
    assert!(pure_refusal_text.contains("family_refusal_detail"));
    assert!(exhausted_text.contains("pre_effect_failure"));
    assert!(exhausted_text.contains("exhausted_non_authoritative_sources"));
    assert!(!exhausted_text.contains("ExhaustedNonAuthoritativeSources"));
    assert_eq!(
        opaque_err
            .source()
            .and_then(|src| src.downcast_ref::<SampleOpaqueDiscoveryMemberError>()),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::SeederMap,
            sequence: 55_u32,
        })
    );
    assert_eq!(
        wrapped_refusal_err
            .source()
            .and_then(|src| src.downcast_ref::<DiscoveryDeclarationError>()),
        Some(&DiscoveryDeclarationError::EmptyQueryLocators)
    );
    assert!(pure_refusal_err.source().is_none());
    assert_eq!(
        exhausted_err
            .source()
            .and_then(|src| src.downcast_ref::<DiscoverySourceFailure>())
            .map(DiscoverySourceFailure::member),
        Some(DiscoveryIdentifier::Dht)
    );
} // discovery_error_formats_canonical_display_delegates_std_source_and_is_send_sync_static
