//! Unit tests proving canonical closed-set ordering, identifier spellings, wire codes, boundary admissions, and non-authoritative failure-disposition policies for [`super`].

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    DiscoveryCandidatePeerSetForm, DiscoveryIdentifier, DiscoveryInputSlot,
    DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm, DiscoveryOutputSlot,
};

use super::{
    DiscoveryAggregationFailurePolicy, DiscoveryDisposition, DiscoveryErrorCauseKind,
    DiscoveryErrorDomain, DiscoveryErrorIdentifierAdmissionError, DiscoveryReceiptSlotFormMismatch,
    DiscoveryRefusalKind,
};

/// Covers: SW-02@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL slices on all five closed identifier enums and variant sequences on DiscoveryReceiptSlotFormMismatch order strictly by declaration, wire_code, and declared fields under Ord and BTreeSet.
/// Arrange: ALL slices of the five identifier enums and ordered DiscoveryReceiptSlotFormMismatch values varying by variant and inner form fields.
/// Act: compare adjacent ALL pairs for Ord and wire_code ascent, collect reversed slices into BTreeSet, and sort reversed DiscoveryReceiptSlotFormMismatch sequences via BTreeSet.
/// Assert: every ALL slice is strictly ascending in Ord and wire_code (1..=N), BTreeSet reproduces ALL, and DiscoveryReceiptSlotFormMismatch orders InputLocatorQuery < MemberCandidateBatch < StageCandidatePeerSet and then by inner fields.
#[test]
fn closed_identifiers_and_slot_form_mismatches_follow_canonical_ascending_order() {
    // Arrange
    let input_a = DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
        slot: DiscoveryInputSlot::LocatorQuery,
        received_form: DiscoveryLocatorQueryForm::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
    };
    let input_b = DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
        slot: DiscoveryInputSlot::LocatorQuery,
        received_form: DiscoveryLocatorQueryForm::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
    };
    let member_batch = DiscoveryReceiptSlotFormMismatch::MemberCandidateBatch {
        slot: DiscoveryOutputSlot::CandidatePeerSet,
        expected_form: DiscoveryMemberOutputForm::LocalNetwork {
            source: DiscoveryIdentifier::Local,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        received_form: DiscoveryMemberOutputForm::GlobalUnicast {
            source: DiscoveryIdentifier::Local,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
    };
    let stage_set = DiscoveryReceiptSlotFormMismatch::StageCandidatePeerSet {
        slot: DiscoveryOutputSlot::CandidatePeerSet,
        expected_form: DiscoveryCandidatePeerSetForm::LocalNetwork {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        received_form: DiscoveryCandidatePeerSetForm::GlobalUnicast {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
    };

    // Act
    let domain_set: Vec<DiscoveryErrorDomain> = DiscoveryErrorDomain::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let disposition_set: Vec<DiscoveryDisposition> = DiscoveryDisposition::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let policy_set: Vec<DiscoveryAggregationFailurePolicy> = DiscoveryAggregationFailurePolicy::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cause_set: Vec<DiscoveryErrorCauseKind> = DiscoveryErrorCauseKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let refusal_set: Vec<DiscoveryRefusalKind> = DiscoveryRefusalKind::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mismatch_set: Vec<DiscoveryReceiptSlotFormMismatch> =
        BTreeSet::from([stage_set, member_batch, input_b, input_a])
            .into_iter()
            .collect();

    // Assert
    assert_eq!(domain_set, DiscoveryErrorDomain::ALL);
    assert_eq!(disposition_set, DiscoveryDisposition::ALL);
    assert_eq!(policy_set, DiscoveryAggregationFailurePolicy::ALL);
    assert_eq!(cause_set, DiscoveryErrorCauseKind::ALL);
    assert_eq!(refusal_set, DiscoveryRefusalKind::ALL);
    for pair in DiscoveryErrorDomain::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in DiscoveryDisposition::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in DiscoveryAggregationFailurePolicy::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in DiscoveryErrorCauseKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in DiscoveryRefusalKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    assert_eq!(
        mismatch_set,
        vec![input_a, input_b, member_batch, stage_set]
    );
} // closed_identifiers_and_slot_form_mismatches_follow_canonical_ascending_order

/// Covers: SW-02@v2, BRANCH-IDENTIFIER-SPELLING
/// Contract: every closed variant across DiscoveryErrorDomain, DiscoveryDisposition, DiscoveryAggregationFailurePolicy, DiscoveryErrorCauseKind, and DiscoveryRefusalKind maps via name() and Display::fmt to its exact distinct lowercase snake-case spelling.
/// Arrange: ALL slices of all five owned closed identifier enums.
/// Act: project name() and to_string() across every variant of each ALL slice.
/// Assert: every name() array equals its declared static snake-case sequence without duplicates and every Display string equals name().
#[test]
fn closed_identifiers_render_distinct_canonical_snake_case_spellings_in_name_and_display() {
    // Arrange
    let domain_all = DiscoveryErrorDomain::ALL;
    let disposition_all = DiscoveryDisposition::ALL;
    let policy_all = DiscoveryAggregationFailurePolicy::ALL;
    let cause_all = DiscoveryErrorCauseKind::ALL;
    let refusal_all = DiscoveryRefusalKind::ALL;

    // Act
    let domain_names = domain_all.map(DiscoveryErrorDomain::name);
    let disposition_names = disposition_all.map(DiscoveryDisposition::name);
    let policy_names = policy_all.map(DiscoveryAggregationFailurePolicy::name);
    let cause_names = cause_all.map(DiscoveryErrorCauseKind::name);
    let refusal_names = refusal_all.map(DiscoveryRefusalKind::name);

    // Assert
    assert_eq!(
        domain_names,
        [
            "domain",
            "disposition",
            "aggregation_failure_policy",
            "cause_kind",
            "refusal_kind",
        ]
    );
    assert_eq!(
        disposition_names,
        [
            "value_refusal",
            "pre_effect_failure",
            "settled_post_effect_failure",
            "ambiguous_in_flight_failure",
        ]
    );
    assert_eq!(
        policy_names,
        [
            "isolate_non_authoritative_source",
            "abort_stage_immediately"
        ]
    );
    assert_eq!(
        cause_names,
        [
            "opaque_member_source",
            "family_refusal_detail",
            "exhausted_non_authoritative_sources",
        ]
    );
    assert_eq!(
        refusal_names,
        [
            "receipt_form_refusal",
            "unselected_identifier",
            "replayed_failure",
            "live_lease_conflict",
            "key_payload_mismatch",
            "already_claimed_single_use_output",
            "unsupported_resume_envelope",
            "declaration",
            "swarm_locators",
            "source_aggregation",
            "query_object_root_mismatch",
            "candidate_object_root_mismatch",
            "candidate_commitment_scheme_mismatch",
            "candidate_source_attribution_mismatch",
            "disallowed_candidate_peer_endpoint",
        ]
    );
    assert_eq!(BTreeSet::from(refusal_names).len(), 15);
    for variant in domain_all {
        assert_eq!(variant.to_string(), variant.name());
    }
    for variant in disposition_all {
        assert_eq!(variant.to_string(), variant.name());
    }
    for variant in policy_all {
        assert_eq!(variant.to_string(), variant.name());
    }
    for variant in cause_all {
        assert_eq!(variant.to_string(), variant.name());
    }
    for variant in refusal_all {
        assert_eq!(variant.to_string(), variant.name());
    }
} // closed_identifiers_render_distinct_canonical_snake_case_spellings_in_name_and_display

/// Covers: SW-02@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> admit every declared spelling across all five closed identifier enums into its unique variant.
/// Arrange: independent spelling-to-variant tables for DiscoveryErrorDomain, DiscoveryDisposition, DiscoveryAggregationFailurePolicy, DiscoveryErrorCauseKind, and DiscoveryRefusalKind.
/// Act: admit every declared spelling via both try_from_name and TryFrom<&str>.
/// Assert: every call returns Ok(expected_variant).
#[test]
fn closed_identifiers_admit_every_known_canonical_spelling_via_try_from_name_and_try_from() {
    // Arrange
    let disposition_cases = [
        ("value_refusal", DiscoveryDisposition::ValueRefusal),
        ("pre_effect_failure", DiscoveryDisposition::PreEffectFailure),
        (
            "settled_post_effect_failure",
            DiscoveryDisposition::SettledPostEffectFailure,
        ),
        (
            "ambiguous_in_flight_failure",
            DiscoveryDisposition::AmbiguousInFlightFailure,
        ),
    ];
    let refusal_cases = [
        (
            "receipt_form_refusal",
            DiscoveryRefusalKind::ReceiptFormRefusal,
        ),
        (
            "unselected_identifier",
            DiscoveryRefusalKind::UnselectedIdentifier,
        ),
        ("replayed_failure", DiscoveryRefusalKind::ReplayedFailure),
        (
            "live_lease_conflict",
            DiscoveryRefusalKind::LiveLeaseConflict,
        ),
        (
            "key_payload_mismatch",
            DiscoveryRefusalKind::KeyPayloadMismatch,
        ),
        (
            "already_claimed_single_use_output",
            DiscoveryRefusalKind::AlreadyClaimedSingleUseOutput,
        ),
        (
            "unsupported_resume_envelope",
            DiscoveryRefusalKind::UnsupportedResumeEnvelope,
        ),
        ("declaration", DiscoveryRefusalKind::Declaration),
        ("swarm_locators", DiscoveryRefusalKind::SwarmLocators),
        (
            "source_aggregation",
            DiscoveryRefusalKind::SourceAggregation,
        ),
        (
            "query_object_root_mismatch",
            DiscoveryRefusalKind::QueryObjectRootMismatch,
        ),
        (
            "candidate_object_root_mismatch",
            DiscoveryRefusalKind::CandidateObjectRootMismatch,
        ),
        (
            "candidate_commitment_scheme_mismatch",
            DiscoveryRefusalKind::CandidateCommitmentSchemeMismatch,
        ),
        (
            "candidate_source_attribution_mismatch",
            DiscoveryRefusalKind::CandidateSourceAttributionMismatch,
        ),
        (
            "disallowed_candidate_peer_endpoint",
            DiscoveryRefusalKind::DisallowedCandidatePeerEndpoint,
        ),
    ];

    // Act
    let policy_isolate_by_name =
        DiscoveryAggregationFailurePolicy::try_from_name("isolate_non_authoritative_source");
    let policy_isolate_try_from =
        DiscoveryAggregationFailurePolicy::try_from("isolate_non_authoritative_source");
    let policy_abort_by_name =
        DiscoveryAggregationFailurePolicy::try_from_name("abort_stage_immediately");
    let policy_abort_try_from =
        DiscoveryAggregationFailurePolicy::try_from("abort_stage_immediately");

    // Assert
    assert_eq!(
        policy_isolate_by_name,
        Ok(DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource)
    );
    assert_eq!(
        policy_isolate_try_from,
        Ok(DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource)
    );
    assert_eq!(
        policy_abort_by_name,
        Ok(DiscoveryAggregationFailurePolicy::AbortStageImmediately)
    );
    assert_eq!(
        policy_abort_try_from,
        Ok(DiscoveryAggregationFailurePolicy::AbortStageImmediately)
    );
    for (spelling, expected) in disposition_cases {
        assert_eq!(DiscoveryDisposition::try_from_name(spelling), Ok(expected));
        assert_eq!(DiscoveryDisposition::try_from(spelling), Ok(expected));
    }
    for (spelling, expected) in refusal_cases {
        assert_eq!(DiscoveryRefusalKind::try_from_name(spelling), Ok(expected));
        assert_eq!(DiscoveryRefusalKind::try_from(spelling), Ok(expected));
    }
    for (spelling, expected) in [
        ("domain", DiscoveryErrorDomain::Domain),
        ("disposition", DiscoveryErrorDomain::Disposition),
        (
            "aggregation_failure_policy",
            DiscoveryErrorDomain::AggregationFailurePolicy,
        ),
        ("cause_kind", DiscoveryErrorDomain::CauseKind),
        ("refusal_kind", DiscoveryErrorDomain::RefusalKind),
    ] {
        assert_eq!(DiscoveryErrorDomain::try_from_name(spelling), Ok(expected));
        assert_eq!(DiscoveryErrorDomain::try_from(spelling), Ok(expected));
    }
    for (spelling, expected) in [
        (
            "opaque_member_source",
            DiscoveryErrorCauseKind::OpaqueMemberSource,
        ),
        (
            "family_refusal_detail",
            DiscoveryErrorCauseKind::FamilyRefusalDetail,
        ),
        (
            "exhausted_non_authoritative_sources",
            DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources,
        ),
    ] {
        assert_eq!(
            DiscoveryErrorCauseKind::try_from_name(spelling),
            Ok(expected)
        );
        assert_eq!(DiscoveryErrorCauseKind::try_from(spelling), Ok(expected));
    }
} // closed_identifiers_admit_every_known_canonical_spelling_via_try_from_name_and_try_from

/// Covers: SW-02@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: try_from_name and TryFrom<&str> refuse unknown boundary spellings fail-closed with DiscoveryErrorIdentifierAdmissionError::IdentifierName carrying each target's typed DiscoveryErrorDomain.
/// Arrange: unrecognized boundary strings ("", "VALUE_REFUSAL", "unknown_policy", "mock_cause", "unknown_refusal") across all five identifier enums.
/// Act: attempt boundary admission via try_from_name and TryFrom<&str> on each enum.
/// Assert: every call returns Err(DiscoveryErrorIdentifierAdmissionError::IdentifierName { domain, unrecognized_name }) with exact whole-error equality.
#[test]
fn closed_identifiers_refuse_unknown_spellings_with_typed_error_domain() {
    // Arrange
    let bad_domain = "";
    let bad_disposition = "VALUE_REFUSAL";
    let bad_policy = "unknown_policy";
    let bad_cause = "mock_cause";
    let bad_refusal = "unknown_refusal";

    // Act
    let domain_by_name = DiscoveryErrorDomain::try_from_name(bad_domain);
    let domain_try_from = DiscoveryErrorDomain::try_from(bad_domain);
    let disposition_by_name = DiscoveryDisposition::try_from_name(bad_disposition);
    let disposition_try_from = DiscoveryDisposition::try_from(bad_disposition);
    let policy_by_name = DiscoveryAggregationFailurePolicy::try_from_name(bad_policy);
    let policy_try_from = DiscoveryAggregationFailurePolicy::try_from(bad_policy);
    let cause_by_name = DiscoveryErrorCauseKind::try_from_name(bad_cause);
    let cause_try_from = DiscoveryErrorCauseKind::try_from(bad_cause);
    let refusal_by_name = DiscoveryRefusalKind::try_from_name(bad_refusal);
    let refusal_try_from = DiscoveryRefusalKind::try_from(bad_refusal);

    // Assert
    let expected_domain_err = Err(DiscoveryErrorIdentifierAdmissionError::IdentifierName {
        domain: DiscoveryErrorDomain::Domain,
        unrecognized_name: String::new(),
    });
    let expected_disposition_err = Err(DiscoveryErrorIdentifierAdmissionError::IdentifierName {
        domain: DiscoveryErrorDomain::Disposition,
        unrecognized_name: String::from("VALUE_REFUSAL"),
    });
    let expected_policy_err = Err(DiscoveryErrorIdentifierAdmissionError::IdentifierName {
        domain: DiscoveryErrorDomain::AggregationFailurePolicy,
        unrecognized_name: String::from("unknown_policy"),
    });
    let expected_cause_err = Err(DiscoveryErrorIdentifierAdmissionError::IdentifierName {
        domain: DiscoveryErrorDomain::CauseKind,
        unrecognized_name: String::from("mock_cause"),
    });
    let expected_refusal_err = Err(DiscoveryErrorIdentifierAdmissionError::IdentifierName {
        domain: DiscoveryErrorDomain::RefusalKind,
        unrecognized_name: String::from("unknown_refusal"),
    });
    assert_eq!(domain_by_name, expected_domain_err);
    assert_eq!(domain_try_from, expected_domain_err);
    assert_eq!(disposition_by_name, expected_disposition_err);
    assert_eq!(disposition_try_from, expected_disposition_err);
    assert_eq!(policy_by_name, expected_policy_err);
    assert_eq!(policy_try_from, expected_policy_err);
    assert_eq!(cause_by_name, expected_cause_err);
    assert_eq!(cause_try_from, expected_cause_err);
    assert_eq!(refusal_by_name, expected_refusal_err);
    assert_eq!(refusal_try_from, expected_refusal_err);
} // closed_identifiers_refuse_unknown_spellings_with_typed_error_domain
