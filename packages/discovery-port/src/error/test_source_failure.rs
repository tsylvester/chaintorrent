//! Unit tests proving [`DiscoverySourceFailure`] constructors, accessors, opaque member-source downcasting, `Error::source` delegation, outer equality, and canonical `Display` formatting.

use std::error::Error;

use protocol_products::merkle_commitment::MerkleCommitmentError;
use protocol_products::swarm_locators::SwarmLocatorsError;

use crate::declaration::{DiscoveryDeclarationError, DiscoveryIdentifier};

use super::{
    DiscoveryAggregationFailurePolicy, DiscoveryDisposition, DiscoveryErrorCauseKind,
    DiscoveryMemberRefusalErrorParamsOverrides, DiscoveryMemberSourceErrorParamsOverrides,
    DiscoveryRefusalDetail, DiscoverySourceFailure, DiscoverySourceFailureOverrides,
    SampleOpaqueDiscoveryMemberError, SampleOpaqueDiscoveryMemberErrorOverrides,
    build_discovery_member_refusal_error_params, build_discovery_member_source_error_params,
    build_discovery_source_failure, build_sample_opaque_discovery_member_error,
};

/// Covers: SW-02@v2, BRANCH-SOURCE-FAILURE-FROM-MEMBER-SOURCE
/// Contract: DiscoverySourceFailure::from_member_source stores disposition, member, and opaque source and projects OpaqueMemberSource cause metadata with refusal_detail() == None.
/// Arrange: DiscoveryMemberSourceErrorParams with PreEffectFailure, SeederMap, and SampleOpaqueDiscoveryMemberError(SeederMap, 7).
/// Act: construct DiscoverySourceFailure::from_member_source and inspect member(), disposition(), aggregation_policy(), cause_kind(), and refusal_detail().
/// Assert: member is SeederMap, disposition is PreEffectFailure, policy is IsolateNonAuthoritativeSource, cause_kind is OpaqueMemberSource, and refusal_detail is None.
#[test]
fn source_failure_from_member_source_projects_opaque_cause_and_isolation_policy() {
    // Arrange
    let params =
        build_discovery_member_source_error_params(DiscoveryMemberSourceErrorParamsOverrides {
            disposition: Some(DiscoveryDisposition::PreEffectFailure),
            member: Some(DiscoveryIdentifier::SeederMap),
            source: Some(Box::new(build_sample_opaque_discovery_member_error(
                SampleOpaqueDiscoveryMemberErrorOverrides {
                    member: Some(DiscoveryIdentifier::SeederMap),
                    sequence: Some(7_u32),
                },
            ))),
        });

    // Act
    let failure = DiscoverySourceFailure::from_member_source(params);

    // Assert
    assert_eq!(failure.member(), DiscoveryIdentifier::SeederMap);
    assert_eq!(
        failure.disposition(),
        DiscoveryDisposition::PreEffectFailure
    );
    assert_eq!(
        failure.aggregation_policy(),
        DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource
    );
    assert_eq!(
        failure.cause_kind(),
        DiscoveryErrorCauseKind::OpaqueMemberSource
    );
    assert_eq!(failure.refusal_detail(), None);
} // source_failure_from_member_source_projects_opaque_cause_and_isolation_policy

/// Covers: SW-02@v2, BRANCH-SOURCE-FAILURE-FROM-REFUSAL-DETAIL
/// Contract: DiscoverySourceFailure::from_refusal_detail stores disposition, member, and closed DiscoveryRefusalDetail and projects FamilyRefusalDetail metadata with Some(&detail).
/// Arrange: DiscoveryMemberRefusalErrorParams with AmbiguousInFlightFailure, Tracker, and LiveLeaseConflict.
/// Act: construct DiscoverySourceFailure::from_refusal_detail and inspect member(), disposition(), aggregation_policy(), cause_kind(), and refusal_detail().
/// Assert: member is Tracker, disposition is AmbiguousInFlightFailure, policy is AbortStageImmediately, cause_kind is FamilyRefusalDetail, and refusal_detail equals Some(&LiveLeaseConflict).
#[test]
fn source_failure_from_refusal_detail_projects_refusal_cause_and_abort_policy() {
    // Arrange
    let params =
        build_discovery_member_refusal_error_params(DiscoveryMemberRefusalErrorParamsOverrides {
            disposition: Some(DiscoveryDisposition::AmbiguousInFlightFailure),
            member: Some(DiscoveryIdentifier::Tracker),
            detail: Some(DiscoveryRefusalDetail::LiveLeaseConflict),
        });

    // Act
    let failure = DiscoverySourceFailure::from_refusal_detail(params);

    // Assert
    assert_eq!(failure.member(), DiscoveryIdentifier::Tracker);
    assert_eq!(
        failure.disposition(),
        DiscoveryDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        failure.aggregation_policy(),
        DiscoveryAggregationFailurePolicy::AbortStageImmediately
    );
    assert_eq!(
        failure.cause_kind(),
        DiscoveryErrorCauseKind::FamilyRefusalDetail
    );
    assert_eq!(
        failure.refusal_detail(),
        Some(&DiscoveryRefusalDetail::LiveLeaseConflict)
    );
} // source_failure_from_refusal_detail_projects_refusal_cause_and_abort_policy

/// Covers: SW-02@v2, BRANCH-SOURCE-FAILURE-DOWNCAST-MATCH
/// Contract: DiscoverySourceFailure::downcast_member_source::<E>() recovers Some(&E) by reference on matching opaque member errors and Error::source() exposes the underlying error chain including nested sources.
/// Arrange: one opaque SampleOpaqueDiscoveryMemberError(Pex, 19) failure and one opaque SwarmLocatorsError::MerkleCommitment(NonCanonicalBlake3RootPadding) failure.
/// Act: downcast both failures via downcast_member_source and traverse Error::source().
/// Assert: both downcast_member_source calls return Some(&expected), Error::source() downcasts to the outer member error, and nested Error::source() recovers MerkleCommitmentError::NonCanonicalBlake3RootPadding.
#[test]
fn source_failure_downcast_member_source_recovers_matching_opaque_and_nested_errors() {
    // Arrange
    let sample_failure = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::Pex),
        source: Some(Box::new(build_sample_opaque_discovery_member_error(
            SampleOpaqueDiscoveryMemberErrorOverrides {
                member: Some(DiscoveryIdentifier::Pex),
                sequence: Some(19_u32),
            },
        ))),
        refusal_detail: None,
    });
    let nested_failure = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::SeederMap),
        source: Some(Box::new(SwarmLocatorsError::MerkleCommitment(
            MerkleCommitmentError::NonCanonicalBlake3RootPadding,
        ))),
        refusal_detail: None,
    });

    // Act
    let recovered_sample =
        sample_failure.downcast_member_source::<SampleOpaqueDiscoveryMemberError>();
    let sample_std_source = sample_failure.source();
    let recovered_swarm = nested_failure.downcast_member_source::<SwarmLocatorsError>();
    let recovered_nested = nested_failure
        .source()
        .and_then(Error::source)
        .and_then(|err| err.downcast_ref::<MerkleCommitmentError>());

    // Assert
    let expected_sample = SampleOpaqueDiscoveryMemberError {
        member: DiscoveryIdentifier::Pex,
        sequence: 19_u32,
    };
    assert_eq!(recovered_sample, Some(&expected_sample));
    assert_eq!(
        sample_std_source.and_then(|err| err.downcast_ref::<SampleOpaqueDiscoveryMemberError>()),
        Some(&expected_sample)
    );
    assert_eq!(
        recovered_swarm,
        Some(&SwarmLocatorsError::MerkleCommitment(
            MerkleCommitmentError::NonCanonicalBlake3RootPadding
        ))
    );
    assert_eq!(
        recovered_nested,
        Some(&MerkleCommitmentError::NonCanonicalBlake3RootPadding)
    );
} // source_failure_downcast_member_source_recovers_matching_opaque_and_nested_errors

/// Covers: SW-02@v2, BRANCH-SOURCE-FAILURE-DOWNCAST-MISMATCH-OR-REFUSAL
/// Contract: DiscoverySourceFailure::downcast_member_source::<E>() returns None on concrete type mismatch or FamilyRefusalDetail while Error::source() returns Some(source) on opaque mismatch and delegates to inner_error_source() on FamilyRefusalDetail.
/// Arrange: one opaque SampleOpaqueDiscoveryMemberError failure, one FamilyRefusalDetail(Declaration(EmptyQueryLocators)) failure, and one FamilyRefusalDetail(KeyPayloadMismatch) failure.
/// Act: attempt downcast_member_source with non-matching types and inspect Error::source() across all three failures.
/// Assert: downcast_member_source returns None on all three, opaque Error::source() is Some, Declaration refusal Error::source() downcasts to EmptyQueryLocators, and KeyPayloadMismatch refusal Error::source() is None.
#[test]
fn source_failure_downcast_returns_none_on_type_mismatch_or_refusal_and_delegates_std_source() {
    // Arrange
    let opaque_failure = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        member: Some(DiscoveryIdentifier::Dht),
        ..Default::default()
    });
    let wrapped_refusal = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        member: Some(DiscoveryIdentifier::Dht),
        refusal_detail: Some(DiscoveryRefusalDetail::Declaration(
            DiscoveryDeclarationError::EmptyQueryLocators,
        )),
        ..Default::default()
    });
    let pure_refusal = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        member: Some(DiscoveryIdentifier::Dht),
        refusal_detail: Some(DiscoveryRefusalDetail::KeyPayloadMismatch),
        ..Default::default()
    });

    // Act
    let mismatch_downcast = opaque_failure.downcast_member_source::<DiscoveryDeclarationError>();
    let wrapped_downcast = wrapped_refusal.downcast_member_source::<DiscoveryDeclarationError>();
    let pure_downcast = pure_refusal.downcast_member_source::<SampleOpaqueDiscoveryMemberError>();

    // Assert
    assert_eq!(mismatch_downcast, None);
    assert!(opaque_failure.source().is_some());
    assert_eq!(wrapped_downcast, None);
    assert_eq!(
        wrapped_refusal
            .source()
            .and_then(|err| err.downcast_ref::<DiscoveryDeclarationError>()),
        Some(&DiscoveryDeclarationError::EmptyQueryLocators)
    );
    assert_eq!(pure_downcast, None);
    assert!(pure_refusal.source().is_none());
} // source_failure_downcast_returns_none_on_type_mismatch_or_refusal_and_delegates_std_source

/// Covers: SW-02@v2, BRANCH-SOURCE-FAILURE-OUTER-EQUALITY-AND-DISPLAY
/// Contract: DiscoverySourceFailure compares outer (member, disposition, cause_kind, refusal_detail) without inspecting opaque source contents and renders canonical identifier spellings in Display::fmt.
/// Arrange: two opaque Dht PreEffectFailure instances carrying distinct concrete error types, a differing member/disposition opaque failure, two FamilyRefusalDetail instances with matching and differing details.
/// Act: compare pairs with PartialEq::eq and format both cause arms via Display::fmt.
/// Assert: opaque instances with matching (member, disposition) compare equal despite differing boxed types, differing member/disposition/cause_kind/detail compare unequal, and Display renders canonical snake-case names without PascalCase Debug tokens.
#[test]
fn source_failure_implements_outer_equality_and_canonical_display_without_debug_tokens() {
    // Arrange
    let opaque_sample = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::SeederMap),
        source: Some(Box::new(build_sample_opaque_discovery_member_error(
            SampleOpaqueDiscoveryMemberErrorOverrides {
                member: Some(DiscoveryIdentifier::SeederMap),
                sequence: Some(1_u32),
            },
        ))),
        refusal_detail: None,
    });
    let opaque_other_payload = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::SeederMap),
        source: Some(Box::new(DiscoveryDeclarationError::EmptyQueryLocators)),
        refusal_detail: None,
    });
    let opaque_different_member = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::Dht),
        ..Default::default()
    });
    let refusal_live_a = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::SeederMap),
        refusal_detail: Some(DiscoveryRefusalDetail::LiveLeaseConflict),
        ..Default::default()
    });
    let refusal_live_b = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::SeederMap),
        refusal_detail: Some(DiscoveryRefusalDetail::LiveLeaseConflict),
        ..Default::default()
    });
    let refusal_key_mismatch = build_discovery_source_failure(DiscoverySourceFailureOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::SeederMap),
        refusal_detail: Some(DiscoveryRefusalDetail::KeyPayloadMismatch),
        ..Default::default()
    });

    // Act
    let opaque_text = opaque_sample.to_string();
    let refusal_text = refusal_live_a.to_string();

    // Assert
    assert_eq!(opaque_sample, opaque_other_payload);
    assert_ne!(opaque_sample, opaque_different_member);
    assert_ne!(opaque_sample, refusal_live_a);
    assert_eq!(refusal_live_a, refusal_live_b);
    assert_ne!(refusal_live_a, refusal_key_mismatch);
    assert!(opaque_text.contains("seeder_map"));
    assert!(opaque_text.contains("pre_effect_failure"));
    assert!(opaque_text.contains("opaque_member_source"));
    assert!(!opaque_text.contains("SeederMap"));
    assert!(refusal_text.contains("seeder_map"));
    assert!(refusal_text.contains("pre_effect_failure"));
    assert!(!refusal_text.contains("SeederMap"));
} // source_failure_implements_outer_equality_and_canonical_display_without_debug_tokens
