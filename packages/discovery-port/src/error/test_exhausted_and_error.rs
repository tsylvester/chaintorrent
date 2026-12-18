//! Unit tests proving [`NonEmptyDiscoverySourceFailures`] validation, `Ord::max` disposition synthesis, inspection, downcasting, outer equality, and canonical `Display` formatting.

use std::collections::{BTreeMap, BTreeSet};

use crate::declaration::{DiscoveryDeclarationError, DiscoveryIdentifier};

use super::{
    DiscoveryAggregationFailurePolicy, DiscoveryDisposition, DiscoveryErrorOverrides,
    DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParamsOverrides,
    DiscoverySourceAggregationError, DiscoverySourceFailure, DiscoverySourceFailureOverrides,
    NonEmptyDiscoverySourceFailures, NonEmptyDiscoverySourceFailuresConstructorParamsOverrides,
    NonEmptyDiscoverySourceFailuresOverrides, SampleOpaqueDiscoveryMemberError,
    SampleOpaqueDiscoveryMemberErrorOverrides, ValidatedDiscoverySourceFailuresParamsOverrides,
    build_discovery_error, build_discovery_source_failure, build_exhausted_discovery_error,
    build_non_empty_discovery_source_failures,
    build_non_empty_discovery_source_failures_constructor_params, build_refusal_discovery_error,
    build_sample_opaque_discovery_member_error, build_validated_discovery_source_failures_params,
};

/// Covers: SW-02@v2, BRANCH-EXHAUSTED-SOURCES-TRY-NEW-EMPTY
/// Contract: NonEmptyDiscoverySourceFailures::try_new refuses an empty failure map fail-closed with DiscoverySourceAggregationError::EmptySourceFailures.
/// Arrange: NonEmptyDiscoverySourceFailuresConstructorParams with an empty BTreeMap.
/// Act: invoke NonEmptyDiscoverySourceFailures::try_new.
/// Assert: returns Err(DiscoverySourceAggregationError::EmptySourceFailures).
#[test]
fn exhausted_sources_try_new_refuses_empty_failure_map() {
    // Arrange
    let params = build_non_empty_discovery_source_failures_constructor_params(
        NonEmptyDiscoverySourceFailuresConstructorParamsOverrides {
            failures: Some(BTreeMap::new()),
        },
    );

    // Act
    let result = NonEmptyDiscoverySourceFailures::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(DiscoverySourceAggregationError::EmptySourceFailures)
    );
} // exhausted_sources_try_new_refuses_empty_failure_map

/// Covers: SW-02@v2, BRANCH-EXHAUSTED-SOURCES-TRY-NEW-NESTED-EXHAUSTED
/// Contract: NonEmptyDiscoverySourceFailures::try_new refuses nested ExhaustedNonAuthoritativeSources entries in ascending DiscoveryIdentifier order with NestedExhaustedSources { member }.
/// Arrange: BTreeMap containing a valid Local single-source error followed by a nested exhausted-sources DiscoveryError under Pex.
/// Act: invoke NonEmptyDiscoverySourceFailures::try_new.
/// Assert: returns Err(DiscoverySourceAggregationError::NestedExhaustedSources { member: DiscoveryIdentifier::Pex }).
#[test]
fn exhausted_sources_try_new_refuses_nested_exhausted_sources_entry() {
    // Arrange
    let local_err = build_discovery_error(DiscoveryErrorOverrides {
        member: Some(DiscoveryIdentifier::Local),
        ..Default::default()
    });
    let nested_err =
        build_exhausted_discovery_error(NonEmptyDiscoverySourceFailuresOverrides::default());
    let params = build_non_empty_discovery_source_failures_constructor_params(
        NonEmptyDiscoverySourceFailuresConstructorParamsOverrides {
            failures: Some(BTreeMap::from([
                (DiscoveryIdentifier::Local, local_err),
                (DiscoveryIdentifier::Pex, nested_err),
            ])),
        },
    );

    // Act
    let result = NonEmptyDiscoverySourceFailures::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(DiscoverySourceAggregationError::NestedExhaustedSources {
            member: DiscoveryIdentifier::Pex,
        })
    );
} // exhausted_sources_try_new_refuses_nested_exhausted_sources_entry

/// Covers: SW-02@v2, BRANCH-EXHAUSTED-SOURCES-TRY-NEW-MEMBER-KEY-MISMATCH
/// Contract: NonEmptyDiscoverySourceFailures::try_new refuses any single-source entry whose Some(actual_member) disagrees with its BTreeMap key.
/// Arrange: BTreeMap inserting an error attributed to SeederMap under map key Tracker alongside a valid Local entry.
/// Act: invoke NonEmptyDiscoverySourceFailures::try_new.
/// Assert: returns Err(DiscoverySourceAggregationError::MemberKeyMismatch { expected_member: Tracker, actual_member: SeederMap }).
#[test]
fn exhausted_sources_try_new_refuses_mismatched_member_attribution() {
    // Arrange
    let local_err = build_discovery_error(DiscoveryErrorOverrides {
        member: Some(DiscoveryIdentifier::Local),
        ..Default::default()
    });
    let mismatched_err = build_discovery_error(DiscoveryErrorOverrides {
        member: Some(DiscoveryIdentifier::SeederMap),
        ..Default::default()
    });
    let params = build_non_empty_discovery_source_failures_constructor_params(
        NonEmptyDiscoverySourceFailuresConstructorParamsOverrides {
            failures: Some(BTreeMap::from([
                (DiscoveryIdentifier::Local, local_err),
                (DiscoveryIdentifier::Tracker, mismatched_err),
            ])),
        },
    );

    // Act
    let result = NonEmptyDiscoverySourceFailures::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(DiscoverySourceAggregationError::MemberKeyMismatch {
            expected_member: DiscoveryIdentifier::Tracker,
            actual_member: DiscoveryIdentifier::SeederMap,
        })
    );
} // exhausted_sources_try_new_refuses_mismatched_member_attribution

/// Covers: SW-02@v2, BRANCH-EXHAUSTED-SOURCES-TRY-NEW-VALID
/// Contract: NonEmptyDiscoverySourceFailures::try_new admits 1..=MAX_CONFIGURED_DISCOVERY_SOURCES single-source failures (including member == None family refusals), attributes each to its map key, and synthesizes Ord::max disposition.
/// Arrange: three failing sources: Dht (ValueRefusal refusal with member: None), Tracker (SettledPostEffectFailure opaque error), and SeederMap (PreEffectFailure opaque error).
/// Act: construct NonEmptyDiscoverySourceFailures::try_new.
/// Assert: returns Ok with synthesized disposition SettledPostEffectFailure, failure_count 3, and Dht attributed to DiscoveryIdentifier::Dht.
#[test]
fn exhausted_sources_try_new_admits_single_source_entries_and_synthesizes_max_disposition() {
    // Arrange
    let dht_unattributed_refusal =
        build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
            disposition: Some(DiscoveryDisposition::ValueRefusal),
            member: Some(None),
            detail: Some(DiscoveryRefusalDetail::LiveLeaseConflict),
        });
    let tracker_settled = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::SettledPostEffectFailure),
        member: Some(DiscoveryIdentifier::Tracker),
        source: None,
    });
    let seeder_pre_effect = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::SeederMap),
        source: None,
    });
    let params = build_non_empty_discovery_source_failures_constructor_params(
        NonEmptyDiscoverySourceFailuresConstructorParamsOverrides {
            failures: Some(BTreeMap::from([
                (DiscoveryIdentifier::Dht, dht_unattributed_refusal),
                (DiscoveryIdentifier::Tracker, tracker_settled),
                (DiscoveryIdentifier::SeederMap, seeder_pre_effect),
            ])),
        },
    );

    // Act
    let exhausted = NonEmptyDiscoverySourceFailures::try_new(params)
        .expect("three valid single-source entries must succeed");

    // Assert
    assert_eq!(
        exhausted.disposition(),
        DiscoveryDisposition::SettledPostEffectFailure
    );
    assert_eq!(exhausted.failure_count(), 3);
    assert_eq!(
        exhausted
            .get(DiscoveryIdentifier::Dht)
            .map(DiscoverySourceFailure::member),
        Some(DiscoveryIdentifier::Dht)
    );
    assert_eq!(
        exhausted
            .get(DiscoveryIdentifier::Dht)
            .and_then(DiscoverySourceFailure::refusal_detail),
        Some(&DiscoveryRefusalDetail::LiveLeaseConflict)
    );
} // exhausted_sources_try_new_admits_single_source_entries_and_synthesizes_max_disposition

/// Covers: SW-02@v2, BRANCH-EXHAUSTED-SOURCES-INSPECT-AND-DOWNCAST-HIT
/// Contract: NonEmptyDiscoverySourceFailures exposes disposition, aggregation_policy, failure_count, failures, failed_members, minimum_ordered_failure, get(member), and downcast_member_source::<E>(member) on present entries.
/// Arrange: NonEmptyDiscoverySourceFailures containing Pex (ValueRefusal opaque sequence 11) and SeederMap (PreEffectFailure opaque sequence 42).
/// Act: query all inspection accessors and downcast SeederMap's SampleOpaqueDiscoveryMemberError.
/// Assert: disposition is PreEffectFailure, policy is IsolateNonAuthoritativeSource, failure_count is 2, failures keys and failed_members equal {Pex, SeederMap}, minimum_ordered_failure is Pex, and downcast recovers SampleOpaqueDiscoveryMemberError(SeederMap, 42).
#[test]
fn exhausted_sources_inspection_and_downcast_hit_recover_minimum_and_targeted_member_errors() {
    // Arrange
    let pex_err = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(DiscoveryIdentifier::Pex),
        source: Some(Box::new(build_sample_opaque_discovery_member_error(
            SampleOpaqueDiscoveryMemberErrorOverrides {
                member: Some(DiscoveryIdentifier::Pex),
                sequence: Some(11_u32),
            },
        ))),
    });
    let seeder_err = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::SeederMap),
        source: Some(Box::new(build_sample_opaque_discovery_member_error(
            SampleOpaqueDiscoveryMemberErrorOverrides {
                member: Some(DiscoveryIdentifier::SeederMap),
                sequence: Some(42_u32),
            },
        ))),
    });
    let exhausted =
        build_non_empty_discovery_source_failures(NonEmptyDiscoverySourceFailuresOverrides {
            failures: Some(BTreeMap::from([
                (DiscoveryIdentifier::Pex, pex_err),
                (DiscoveryIdentifier::SeederMap, seeder_err),
            ])),
        });

    // Act
    let disposition = exhausted.disposition();
    let policy = exhausted.aggregation_policy();
    let count = exhausted.failure_count();
    let map_len = exhausted.failures().len();
    let members = exhausted.failed_members();
    let minimum_member = exhausted.minimum_ordered_failure().member();
    let present_entry = exhausted.get(DiscoveryIdentifier::SeederMap);
    let downcast = exhausted
        .downcast_member_source::<SampleOpaqueDiscoveryMemberError>(DiscoveryIdentifier::SeederMap);

    // Assert
    assert_eq!(disposition, DiscoveryDisposition::PreEffectFailure);
    assert_eq!(
        policy,
        DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource
    );
    assert_eq!(count, 2);
    assert_eq!(map_len, 2);
    assert_eq!(
        members,
        BTreeSet::from([DiscoveryIdentifier::Pex, DiscoveryIdentifier::SeederMap])
    );
    assert_eq!(minimum_member, DiscoveryIdentifier::Pex);
    assert_eq!(
        present_entry.map(DiscoverySourceFailure::member),
        Some(DiscoveryIdentifier::SeederMap)
    );
    assert_eq!(
        downcast,
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::SeederMap,
            sequence: 42_u32,
        })
    );
} // exhausted_sources_inspection_and_downcast_hit_recover_minimum_and_targeted_member_errors

/// Covers: SW-02@v2, BRANCH-EXHAUSTED-SOURCES-INSPECT-AND-DOWNCAST-MISS
/// Contract: NonEmptyDiscoverySourceFailures returns None on absent members or mismatched downcast types, compares outer maps in PartialEq::eq, and formats canonical spellings in Display::fmt.
/// Arrange: two matching NonEmptyDiscoverySourceFailures instances over (Dht, Tracker) with differing opaque payloads, plus a third differing on Tracker disposition.
/// Act: query get(Local), downcast_member_source on absent Local and wrong type on Dht, compare maps via PartialEq::eq, and format via Display::fmt.
/// Assert: absent get and mismatched downcasts return None, outer maps with matching (member, disposition, cause_kind) compare equal, differing disposition compares unequal, and Display renders canonical snake-case names.
#[test]
fn exhausted_sources_downcast_miss_outer_equality_and_canonical_display_hold() {
    // Arrange
    let first =
        build_non_empty_discovery_source_failures(NonEmptyDiscoverySourceFailuresOverrides {
            failures: Some(BTreeMap::from([
                (
                    DiscoveryIdentifier::Dht,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::ValueRefusal),
                        member: Some(DiscoveryIdentifier::Dht),
                        source: Some(Box::new(build_sample_opaque_discovery_member_error(
                            SampleOpaqueDiscoveryMemberErrorOverrides {
                                member: Some(DiscoveryIdentifier::Dht),
                                sequence: Some(1_u32),
                            },
                        ))),
                    }),
                ),
                (
                    DiscoveryIdentifier::Tracker,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::PreEffectFailure),
                        member: Some(DiscoveryIdentifier::Tracker),
                        source: None,
                    }),
                ),
            ])),
        });
    let second_same_outer =
        build_non_empty_discovery_source_failures(NonEmptyDiscoverySourceFailuresOverrides {
            failures: Some(BTreeMap::from([
                (
                    DiscoveryIdentifier::Dht,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::ValueRefusal),
                        member: Some(DiscoveryIdentifier::Dht),
                        source: Some(Box::new(DiscoveryDeclarationError::EmptyQueryLocators)),
                    }),
                ),
                (
                    DiscoveryIdentifier::Tracker,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::PreEffectFailure),
                        member: Some(DiscoveryIdentifier::Tracker),
                        source: None,
                    }),
                ),
            ])),
        });
    let third_different_disposition =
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
                    DiscoveryIdentifier::Tracker,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::AmbiguousInFlightFailure),
                        member: Some(DiscoveryIdentifier::Tracker),
                        source: None,
                    }),
                ),
            ])),
        });

    // Act
    let absent_get = first.get(DiscoveryIdentifier::Local);
    let absent_downcast = first
        .downcast_member_source::<SampleOpaqueDiscoveryMemberError>(DiscoveryIdentifier::Local);
    let wrong_type_downcast =
        first.downcast_member_source::<DiscoveryDeclarationError>(DiscoveryIdentifier::Dht);
    let rendered = first.to_string();

    // Assert
    assert_eq!(absent_get, None);
    assert_eq!(absent_downcast, None);
    assert_eq!(wrong_type_downcast, None);
    assert_eq!(first, second_same_outer);
    assert_ne!(first, third_different_disposition);
    assert!(rendered.contains("pre_effect_failure"));
    assert!(rendered.contains("dht"));
    assert!(rendered.contains("tracker"));
    assert!(!rendered.contains("PreEffectFailure"));
} // exhausted_sources_downcast_miss_outer_equality_and_canonical_display_hold

/// Covers: SW-02@v2, BRANCH-EXHAUSTED-SOURCES-FROM-SOURCE-FAILURES
/// Contract: NonEmptyDiscoverySourceFailures::from_source_failures infallibly inserts primary under primary.member(), retains first-occurrence attribution per DiscoveryIdentifier across additional, updates minimum_ordered_failure, and folds synthesized_disposition via Ord::max across retained entries only.
/// Arrange: ValidatedDiscoverySourceFailuresParams with primary Tracker (ValueRefusal opaque sequence 101) and additional entries for Local (PreEffectFailure LiveLeaseConflict) and a duplicate Tracker (AmbiguousInFlightFailure opaque sequence 202).
/// Act: invoke NonEmptyDiscoverySourceFailures::from_source_failures.
/// Assert: failure_count is 2, failed_members equals {Local, Tracker}, minimum_ordered_failure is Local, disposition is PreEffectFailure (ignoring the unretained duplicate Tracker entry), and Tracker downcasts to the first-occurrence SampleOpaqueDiscoveryMemberError(Tracker, 101).
#[test]
fn exhausted_sources_from_source_failures_retains_first_occurrence_and_folds_retained_max_disposition()
 {
    // Arrange
    let primary_tracker = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(DiscoveryIdentifier::Tracker),
        source: Some(Box::new(build_sample_opaque_discovery_member_error(
            SampleOpaqueDiscoveryMemberErrorOverrides {
                member: Some(DiscoveryIdentifier::Tracker),
                sequence: Some(101_u32),
            },
        ))),
        refusal_detail: None,
    });
    let additional_local = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::Local),
        refusal_detail: Some(DiscoveryRefusalDetail::LiveLeaseConflict),
        ..Default::default()
    });
    let duplicate_tracker = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        disposition: Some(DiscoveryDisposition::AmbiguousInFlightFailure),
        member: Some(DiscoveryIdentifier::Tracker),
        source: Some(Box::new(build_sample_opaque_discovery_member_error(
            SampleOpaqueDiscoveryMemberErrorOverrides {
                member: Some(DiscoveryIdentifier::Tracker),
                sequence: Some(202_u32),
            },
        ))),
        refusal_detail: None,
    });
    let params = build_validated_discovery_source_failures_params(
        ValidatedDiscoverySourceFailuresParamsOverrides {
            primary: Some(primary_tracker),
            additional: Some(vec![additional_local, duplicate_tracker]),
        },
    );

    // Act
    let exhausted = NonEmptyDiscoverySourceFailures::from_source_failures(params);

    // Assert
    assert_eq!(exhausted.failure_count(), 2);
    assert_eq!(
        exhausted.failed_members(),
        BTreeSet::from([DiscoveryIdentifier::Local, DiscoveryIdentifier::Tracker])
    );
    assert_eq!(
        exhausted.minimum_ordered_failure().member(),
        DiscoveryIdentifier::Local
    );
    assert_eq!(
        exhausted.disposition(),
        DiscoveryDisposition::PreEffectFailure
    );
    assert_eq!(
        exhausted.downcast_member_source::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Tracker
        ),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Tracker,
            sequence: 101_u32,
        })
    );
} // exhausted_sources_from_source_failures_retains_first_occurrence_and_folds_retained_max_disposition
