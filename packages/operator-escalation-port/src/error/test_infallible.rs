//! Unit tests for [`super::OperatorEscalationReplayDisposition`] and [`super::OperatorEscalationTypedFailure`] (`Debug` secret-free formatting and outer `PartialEq`/`Eq`).

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_fencing_token, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;

use crate::declaration::{
    OperatorEscalationAlertFormDescriptor, OperatorEscalationDeclarationError,
    OperatorEscalationDomain, OperatorEscalationIdentifier, OperatorEscalationInputSlot,
};

use super::{
    OperatorEscalationDisposition, OperatorEscalationReplayDisposition,
    OperatorEscalationTypedFailure,
};

/// Covers: XA-04, BRANCH-REPLAY-DISPOSITION-NAME-AND-WIDENING
/// Contract: OperatorEscalationReplayDisposition::name returns each variant's canonical snake-case spelling and into_disposition widens each variant into its corresponding OperatorEscalationDisposition preserving spelling identity.
/// Arrange: table pairing ValueRefusal and SettledPostEffectFailure with their independent canonical spellings and widened OperatorEscalationDisposition variants.
/// Act: evaluate name() and into_disposition() across every row.
/// Assert: name() matches the independent snake-case literal, into_disposition() matches the widened disposition, and widened.name() equals name().
#[test]
fn replay_disposition_projects_canonical_spellings_and_widens_into_disposition() {
    // Arrange
    let cases = [
        (
            "BRANCH-REPLAY-DISPOSITION-NAME-AND-WIDENING: ValueRefusal",
            OperatorEscalationReplayDisposition::ValueRefusal,
            "value_refusal",
            OperatorEscalationDisposition::ValueRefusal,
        ),
        (
            "BRANCH-REPLAY-DISPOSITION-NAME-AND-WIDENING: SettledPostEffectFailure",
            OperatorEscalationReplayDisposition::SettledPostEffectFailure,
            "settled_post_effect_failure",
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
    ];

    // Act
    let evaluated = cases.map(
        |(case_name, replay_disposition, expected_name, expected_widened)| {
            let actual_name = replay_disposition.name();
            let actual_widened = replay_disposition.into_disposition();
            (
                case_name,
                actual_name,
                actual_widened,
                actual_widened.name(),
                expected_name,
                expected_widened,
            )
        },
    );

    // Assert
    assert_eq!(
        evaluated.len(),
        OperatorEscalationReplayDisposition::ALL.len()
    );
    for (case_name, actual_name, actual_widened, widened_name, expected_name, expected_widened) in
        evaluated
    {
        assert_eq!(actual_name, expected_name, "{case_name} name");
        assert_eq!(
            actual_widened, expected_widened,
            "{case_name} into_disposition"
        );
        assert_eq!(widened_name, actual_name, "{case_name} spelling identity");
    }
} // replay_disposition_projects_canonical_spellings_and_widens_into_disposition

/// Covers: XA-04, BRANCH-TYPED-FAILURE-DEBUG-SECRET-FREE
/// Contract: OperatorEscalationTypedFailure formats MemberSource Debug output with disposition, source rendered as "<opaque_member_source>" without invoking Debug on the boxed error, and member_identifier, while formatting all six refusal arms structurally.
/// Arrange: MemberSource wrapping UnknownIdentifierName carrying "UNTRUSTED_TYPED_FAILURE_DEBUG_PAYLOAD" and all six refusal variants (ReceiptFormRefusal, UnselectedIdentifier, ReplayedFailure, LiveLeaseConflict, KeyPayloadMismatch, AlreadyClaimedSingleUseOutput).
/// Act: format Debug output via format!("{failure:?}") on MemberSource and all six refusal arms.
/// Assert: MemberSource Debug contains "MemberSource", "AmbiguousInFlightFailure", "<opaque_member_source>", and "Ipc" while omitting "UNTRUSTED_TYPED_FAILURE_DEBUG_PAYLOAD", and every refusal arm Debug contains its structural variant and field identifiers.
#[test]
fn typed_failure_formats_member_source_and_every_refusal_variant_secret_free() {
    // Arrange
    let member_failure = OperatorEscalationTypedFailure::MemberSource {
        disposition: OperatorEscalationDisposition::AmbiguousInFlightFailure,
        source: Box::new(OperatorEscalationDeclarationError::UnknownIdentifierName {
            domain: OperatorEscalationDomain::RecoveryAction,
            unrecognized_name: "UNTRUSTED_TYPED_FAILURE_DEBUG_PAYLOAD".to_owned(),
        }),
        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
    };
    let refusal_cases = [
        (
            "BRANCH-TYPED-FAILURE-DEBUG-SECRET-FREE: ReceiptFormRefusal",
            OperatorEscalationTypedFailure::ReceiptFormRefusal {
                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                received_form: OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert,
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
            &[
                "ReceiptFormRefusal",
                "expected_slot",
                "IncidentAlert",
                "received_form",
                "EvmProtocolCompensationAlert",
                "member_identifier",
            ][..],
        ),
        (
            "BRANCH-TYPED-FAILURE-DEBUG-SECRET-FREE: UnselectedIdentifier",
            OperatorEscalationTypedFailure::UnselectedIdentifier {
                identifier: OperatorEscalationIdentifier::Ipc,
            },
            &["UnselectedIdentifier", "identifier", "Ipc"][..],
        ),
        (
            "BRANCH-TYPED-FAILURE-DEBUG-SECRET-FREE: ReplayedFailure",
            OperatorEscalationTypedFailure::ReplayedFailure {
                disposition: OperatorEscalationReplayDisposition::SettledPostEffectFailure,
                outcome: build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                ),
                member_identifier: None,
            },
            &[
                "ReplayedFailure",
                "disposition",
                "SettledPostEffectFailure",
                "outcome",
                "member_identifier",
            ][..],
        ),
        (
            "BRANCH-TYPED-FAILURE-DEBUG-SECRET-FREE: LiveLeaseConflict",
            OperatorEscalationTypedFailure::LiveLeaseConflict {
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
            &["LiveLeaseConflict", "member_identifier", "Ipc"][..],
        ),
        (
            "BRANCH-TYPED-FAILURE-DEBUG-SECRET-FREE: KeyPayloadMismatch",
            OperatorEscalationTypedFailure::KeyPayloadMismatch {
                member_identifier: None,
            },
            &["KeyPayloadMismatch", "member_identifier", "None"][..],
        ),
        (
            "BRANCH-TYPED-FAILURE-DEBUG-SECRET-FREE: AlreadyClaimedSingleUseOutput",
            OperatorEscalationTypedFailure::AlreadyClaimedSingleUseOutput {
                disposition: OperatorEscalationReplayDisposition::ValueRefusal,
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
            &[
                "AlreadyClaimedSingleUseOutput",
                "disposition",
                "ValueRefusal",
                "member_identifier",
            ][..],
        ),
    ];

    // Act
    let member_debug = format!("{member_failure:?}");
    let formatted_refusals = refusal_cases.map(|(case_name, failure, expected_tokens)| {
        (case_name, format!("{failure:?}"), expected_tokens)
    });

    // Assert
    assert_eq!(
        member_debug,
        "MemberSource { disposition: AmbiguousInFlightFailure, source: \"<opaque_member_source>\", member_identifier: Some(Ipc) }"
    );
    assert!(!member_debug.contains("UNTRUSTED_TYPED_FAILURE_DEBUG_PAYLOAD"));
    for (case_name, rendered, expected_tokens) in formatted_refusals {
        for token_str in expected_tokens {
            assert!(
                rendered.contains(token_str),
                "{case_name}: expected `{token_str}` in `{rendered}`"
            );
        }
    }
} // typed_failure_formats_member_source_and_every_refusal_variant_secret_free

/// Covers: XA-04, BRANCH-TYPED-FAILURE-OUTER-EQUALITY
/// Contract: OperatorEscalationTypedFailure::eq compares (disposition, member_identifier) on MemberSource ignoring opaque boxed error payloads, compares matching refusal arms field-by-field, and returns false across all distinct variant pairs.
/// Arrange: MemberSource baseline, outer-equal MemberSource peer with a distinct boxed error, single-field MemberSource variations on disposition and member_identifier, matching and differing pairs across refusal arms, and a 7-element representative array containing one instance of every variant.
/// Act: evaluate PartialEq::eq across MemberSource variations, matching and differing refusal pairs, and all 49 (i, j) variant pairs.
/// Assert: MemberSource baseline equals outer-equal peer and differs from disposition and member_identifier variations, matching refusal pairs compare equal while differing refusal pairs compare unequal, and representative[i] == representative[j] holds exclusively when i == j.
#[test]
fn typed_failure_outer_equality_compares_member_metadata_refusal_fields_and_variant_tags() {
    // Arrange
    let member_base = OperatorEscalationTypedFailure::MemberSource {
        disposition: OperatorEscalationDisposition::PreEffectFailure,
        source: Box::new(OperatorEscalationDeclarationError::EmptyAcceptedAlertForms),
        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
    };
    let member_peer = OperatorEscalationTypedFailure::MemberSource {
        disposition: OperatorEscalationDisposition::PreEffectFailure,
        source: Box::new(SecretWrapperError::EmptyDigestKey),
        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
    };
    let member_diff_disposition = OperatorEscalationTypedFailure::MemberSource {
        disposition: OperatorEscalationDisposition::ValueRefusal,
        source: Box::new(OperatorEscalationDeclarationError::EmptyAcceptedAlertForms),
        member_identifier: Some(OperatorEscalationIdentifier::Ipc),
    };
    let member_diff_identifier = OperatorEscalationTypedFailure::MemberSource {
        disposition: OperatorEscalationDisposition::PreEffectFailure,
        source: Box::new(OperatorEscalationDeclarationError::EmptyAcceptedAlertForms),
        member_identifier: None,
    };
    let alternate_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides {
                    sequence: Some(9_u64),
                },
            )),
            ..ObservedSettlementOutcomeConstructorParamsOverrides::default()
        });
    let matching_pairs = [
        (
            "ReceiptFormRefusal equal",
            OperatorEscalationTypedFailure::ReceiptFormRefusal {
                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                received_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
            OperatorEscalationTypedFailure::ReceiptFormRefusal {
                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                received_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
        ),
        (
            "UnselectedIdentifier equal",
            OperatorEscalationTypedFailure::UnselectedIdentifier {
                identifier: OperatorEscalationIdentifier::Ipc,
            },
            OperatorEscalationTypedFailure::UnselectedIdentifier {
                identifier: OperatorEscalationIdentifier::Ipc,
            },
        ),
        (
            "ReplayedFailure equal",
            OperatorEscalationTypedFailure::ReplayedFailure {
                disposition: OperatorEscalationReplayDisposition::SettledPostEffectFailure,
                outcome: build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                ),
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
            OperatorEscalationTypedFailure::ReplayedFailure {
                disposition: OperatorEscalationReplayDisposition::SettledPostEffectFailure,
                outcome: build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                ),
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
        ),
        (
            "LiveLeaseConflict equal",
            OperatorEscalationTypedFailure::LiveLeaseConflict {
                member_identifier: None,
            },
            OperatorEscalationTypedFailure::LiveLeaseConflict {
                member_identifier: None,
            },
        ),
        (
            "KeyPayloadMismatch equal",
            OperatorEscalationTypedFailure::KeyPayloadMismatch {
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
            OperatorEscalationTypedFailure::KeyPayloadMismatch {
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
        ),
        (
            "AlreadyClaimedSingleUseOutput equal",
            OperatorEscalationTypedFailure::AlreadyClaimedSingleUseOutput {
                disposition: OperatorEscalationReplayDisposition::ValueRefusal,
                member_identifier: None,
            },
            OperatorEscalationTypedFailure::AlreadyClaimedSingleUseOutput {
                disposition: OperatorEscalationReplayDisposition::ValueRefusal,
                member_identifier: None,
            },
        ),
    ];
    let differing_pairs = [
        (
            "ReceiptFormRefusal received_form differs",
            OperatorEscalationTypedFailure::ReceiptFormRefusal {
                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                received_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
                member_identifier: None,
            },
            OperatorEscalationTypedFailure::ReceiptFormRefusal {
                expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                received_form: OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert,
                member_identifier: None,
            },
        ),
        (
            "ReplayedFailure outcome differs",
            OperatorEscalationTypedFailure::ReplayedFailure {
                disposition: OperatorEscalationReplayDisposition::ValueRefusal,
                outcome: build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                ),
                member_identifier: None,
            },
            OperatorEscalationTypedFailure::ReplayedFailure {
                disposition: OperatorEscalationReplayDisposition::ValueRefusal,
                outcome: alternate_outcome,
                member_identifier: None,
            },
        ),
        (
            "LiveLeaseConflict member_identifier differs",
            OperatorEscalationTypedFailure::LiveLeaseConflict {
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
            OperatorEscalationTypedFailure::LiveLeaseConflict {
                member_identifier: None,
            },
        ),
        (
            "KeyPayloadMismatch member_identifier differs",
            OperatorEscalationTypedFailure::KeyPayloadMismatch {
                member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            },
            OperatorEscalationTypedFailure::KeyPayloadMismatch {
                member_identifier: None,
            },
        ),
        (
            "AlreadyClaimedSingleUseOutput disposition differs",
            OperatorEscalationTypedFailure::AlreadyClaimedSingleUseOutput {
                disposition: OperatorEscalationReplayDisposition::ValueRefusal,
                member_identifier: None,
            },
            OperatorEscalationTypedFailure::AlreadyClaimedSingleUseOutput {
                disposition: OperatorEscalationReplayDisposition::SettledPostEffectFailure,
                member_identifier: None,
            },
        ),
    ];
    let representatives = [
        OperatorEscalationTypedFailure::MemberSource {
            disposition: OperatorEscalationDisposition::ValueRefusal,
            source: Box::new(OperatorEscalationDeclarationError::EmptyAcceptedAlertForms),
            member_identifier: None,
        },
        OperatorEscalationTypedFailure::ReceiptFormRefusal {
            expected_slot: OperatorEscalationInputSlot::IncidentAlert,
            received_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            member_identifier: None,
        },
        OperatorEscalationTypedFailure::UnselectedIdentifier {
            identifier: OperatorEscalationIdentifier::Ipc,
        },
        OperatorEscalationTypedFailure::ReplayedFailure {
            disposition: OperatorEscalationReplayDisposition::ValueRefusal,
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            ),
            member_identifier: None,
        },
        OperatorEscalationTypedFailure::LiveLeaseConflict {
            member_identifier: None,
        },
        OperatorEscalationTypedFailure::KeyPayloadMismatch {
            member_identifier: None,
        },
        OperatorEscalationTypedFailure::AlreadyClaimedSingleUseOutput {
            disposition: OperatorEscalationReplayDisposition::ValueRefusal,
            member_identifier: None,
        },
    ];

    // Act
    let member_matches_peer = member_base == member_peer;
    let member_matches_diff_disp = member_base == member_diff_disposition;
    let member_matches_diff_id = member_base == member_diff_identifier;

    // Assert
    assert!(member_matches_peer);
    assert!(!member_matches_diff_disp);
    assert!(!member_matches_diff_id);
    for (case_name, left, right) in &matching_pairs {
        assert_eq!(left, right, "{case_name}");
    }
    for (case_name, left, right) in &differing_pairs {
        assert_ne!(left, right, "{case_name}");
    }
    for (left_idx, left) in representatives.iter().enumerate() {
        for (right_idx, right) in representatives.iter().enumerate() {
            assert_eq!(
                left == right,
                left_idx == right_idx,
                "cross-variant comparison ({left_idx}, {right_idx})"
            );
        }
    }
} // typed_failure_outer_equality_compares_member_metadata_refusal_fields_and_variant_tags
