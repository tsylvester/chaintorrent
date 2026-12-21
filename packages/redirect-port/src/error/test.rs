//! Unit tests for closed-set ordering, identifier admission, disposition narrowings, and receipt-slot mapping in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use crate::declaration::RedirectInputSlot;

use super::interface::{
    RedirectDisposition, RedirectDispositionCustodyNarrowing, RedirectDispositionReplayNarrowing,
    RedirectErrorAdmissionError, RedirectErrorCauseKind, RedirectErrorDomain,
    RedirectPostCustodyDisposition, RedirectPreEffectDisposition, RedirectReceiptSlot,
    RedirectRefusalKind, RedirectReplayDisposition,
};

fn assert_unit_closed_set_order<T>(all: &[T], tag_fn: fn(T) -> u8)
where
    T: Copy + Ord + std::fmt::Debug,
{
    for (index, &item) in all.iter().enumerate() {
        let expected_tag = u8::try_from(index.saturating_add(1))
            .expect("closed-set variant count fits in nonzero u8 tag");
        assert_eq!(tag_fn(item), expected_tag);
    }
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(tag_fn(pair[0]) < tag_fn(pair[1]));
    }
    let ordered: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);
}

fn assert_unit_identifier_admission<T>(
    all: &[T],
    domain: RedirectErrorDomain,
    expected_names: &[&str],
    name_fn: fn(T) -> &'static str,
    tag_fn: fn(T) -> u8,
    from_name_fn: fn(&str) -> Result<T, RedirectErrorAdmissionError>,
    from_tag_fn: fn(u8) -> Result<T, RedirectErrorAdmissionError>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + TryFrom<&'static str, Error = RedirectErrorAdmissionError>
        + TryFrom<u8, Error = RedirectErrorAdmissionError>,
{
    assert_eq!(all.len(), expected_names.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_tags = BTreeSet::new();
    for (&variant, &expected_name) in all.iter().zip(expected_names.iter()) {
        let spelling = name_fn(variant);
        let tag = tag_fn(variant);
        assert_eq!(spelling, expected_name);
        assert!(seen_names.insert(spelling));
        assert!(seen_tags.insert(tag));
        assert_eq!(from_name_fn(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(from_tag_fn(tag), Ok(variant));
        assert_eq!(T::try_from(tag), Ok(variant));
    }
    assert_eq!(
        from_name_fn("unrecognized_boundary_spelling"),
        Err(RedirectErrorAdmissionError::UnrecognizedIdentifierName {
            domain,
            unrecognized_name: "unrecognized_boundary_spelling".to_owned(),
        })
    );
    assert_eq!(
        T::try_from("unrecognized_boundary_spelling"),
        Err(RedirectErrorAdmissionError::UnrecognizedIdentifierName {
            domain,
            unrecognized_name: "unrecognized_boundary_spelling".to_owned(),
        })
    );
    assert_eq!(
        from_tag_fn(0_u8),
        Err(RedirectErrorAdmissionError::OutOfRangeIdentifierTag { domain, tag: 0_u8 })
    );
    assert_eq!(
        T::try_from(0_u8),
        Err(RedirectErrorAdmissionError::OutOfRangeIdentifierTag { domain, tag: 0_u8 })
    );
    let out_of_range_tag =
        u8::try_from(all.len().saturating_add(1)).expect("closed-set length plus one fits in u8");
    assert_eq!(
        from_tag_fn(out_of_range_tag),
        Err(RedirectErrorAdmissionError::OutOfRangeIdentifierTag {
            domain,
            tag: out_of_range_tag,
        })
    );
    assert_eq!(
        T::try_from(out_of_range_tag),
        Err(RedirectErrorAdmissionError::OutOfRangeIdentifierTag {
            domain,
            tag: out_of_range_tag,
        })
    );
}

/// Covers: SI-07, IC-06, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: every unit closed-set identifier orders ALL in strictly ascending derived Ord and nonzero u8 tag order (1..=N), and narrowing sums order deterministically by arm then carried disposition.
/// Arrange: ALL arrays for all eight unit closed sets plus reversed lists of RedirectDispositionCustodyNarrowing and RedirectDispositionReplayNarrowing values.
/// Act: compare adjacent pairs, inspect tags, and sort via BTreeSet insertion.
/// Assert: BTreeSet iteration matches ALL identically with ascending tags 1..=N and both narrowing sums sort in declared arm and variant order.
#[test]
fn closed_set_identifiers_and_narrowings_follow_ascending_ord_and_tag_order() {
    // Arrange
    let custody_variants = [
        RedirectDispositionCustodyNarrowing::PostCustody(
            RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
        ),
        RedirectDispositionCustodyNarrowing::PreEffect(
            RedirectPreEffectDisposition::PreEffectFailure,
        ),
        RedirectDispositionCustodyNarrowing::PostCustody(
            RedirectPostCustodyDisposition::SettledPostEffectFailure,
        ),
        RedirectDispositionCustodyNarrowing::PreEffect(RedirectPreEffectDisposition::ValueRefusal),
    ];
    let replay_variants = [
        RedirectDispositionReplayNarrowing::NonReplay(
            RedirectDisposition::AmbiguousInFlightFailure,
        ),
        RedirectDispositionReplayNarrowing::Replay(
            RedirectReplayDisposition::SettledPostEffectFailure,
        ),
        RedirectDispositionReplayNarrowing::NonReplay(RedirectDisposition::PreEffectFailure),
        RedirectDispositionReplayNarrowing::Replay(RedirectReplayDisposition::ValueRefusal),
    ];

    // Act
    let sorted_custody: Vec<RedirectDispositionCustodyNarrowing> = custody_variants
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_replay: Vec<RedirectDispositionReplayNarrowing> = replay_variants
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_unit_closed_set_order(&RedirectErrorDomain::ALL, RedirectErrorDomain::tag);
    assert_unit_closed_set_order(&RedirectDisposition::ALL, RedirectDisposition::tag);
    assert_unit_closed_set_order(
        &RedirectPreEffectDisposition::ALL,
        RedirectPreEffectDisposition::tag,
    );
    assert_unit_closed_set_order(
        &RedirectPostCustodyDisposition::ALL,
        RedirectPostCustodyDisposition::tag,
    );
    assert_unit_closed_set_order(
        &RedirectReplayDisposition::ALL,
        RedirectReplayDisposition::tag,
    );
    assert_unit_closed_set_order(&RedirectErrorCauseKind::ALL, RedirectErrorCauseKind::tag);
    assert_unit_closed_set_order(&RedirectRefusalKind::ALL, RedirectRefusalKind::tag);
    assert_unit_closed_set_order(&RedirectReceiptSlot::ALL, RedirectReceiptSlot::tag);
    assert_eq!(
        sorted_custody,
        vec![
            RedirectDispositionCustodyNarrowing::PreEffect(
                RedirectPreEffectDisposition::ValueRefusal,
            ),
            RedirectDispositionCustodyNarrowing::PreEffect(
                RedirectPreEffectDisposition::PreEffectFailure,
            ),
            RedirectDispositionCustodyNarrowing::PostCustody(
                RedirectPostCustodyDisposition::SettledPostEffectFailure,
            ),
            RedirectDispositionCustodyNarrowing::PostCustody(
                RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
            ),
        ]
    );
    assert_eq!(
        sorted_replay,
        vec![
            RedirectDispositionReplayNarrowing::Replay(RedirectReplayDisposition::ValueRefusal),
            RedirectDispositionReplayNarrowing::Replay(
                RedirectReplayDisposition::SettledPostEffectFailure,
            ),
            RedirectDispositionReplayNarrowing::NonReplay(RedirectDisposition::PreEffectFailure),
            RedirectDispositionReplayNarrowing::NonReplay(
                RedirectDisposition::AmbiguousInFlightFailure,
            ),
        ]
    );
} // closed_set_identifiers_and_narrowings_follow_ascending_ord_and_tag_order

/// Covers: SI-07, IC-06, XA-04, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG
/// Contract: every unit closed-set identifier maps variants to distinct canonical spellings and nonzero tags, round-trips via from_name/TryFrom<&str> and from_tag/TryFrom<u8>, and refuses unknown names, tag 0, and out-of-range tags under its RedirectErrorDomain.
/// Arrange: canonical spelling tables for all eight unit closed-set identifiers in packages/redirect-port/src/error.
/// Act: evaluate name(), tag(), from_name(), TryFrom<&str>, from_tag(), and TryFrom<u8> across valid and invalid boundary inputs.
/// Assert: every valid spelling and tag admits its exact variant and every unknown name, reserved zero tag, and tag N+1 returns the domain-scoped RedirectErrorAdmissionError.
#[test]
fn unit_closed_set_identifiers_round_trip_and_refuse_invalid_names_and_tags() {
    // Arrange
    let domain_names = [
        "domain",
        "disposition",
        "pre_effect_disposition",
        "post_custody_disposition",
        "replay_disposition",
        "error_cause_kind",
        "refusal_kind",
        "receipt_slot",
    ];
    let disposition_names = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];
    let pre_effect_names = ["value_refusal", "pre_effect_failure"];
    let post_custody_names = ["settled_post_effect_failure", "ambiguous_in_flight_failure"];
    let replay_names = ["value_refusal", "settled_post_effect_failure"];
    let cause_kind_names = ["member_source", "refusal_detail"];
    let refusal_kind_names = [
        "receipt_form_refusal",
        "unselected_identifier",
        "replayed_failure",
        "live_lease_conflict",
        "key_payload_mismatch",
        "already_claimed_single_use_output",
    ];
    let receipt_slot_names = [
        "execution_idempotency_scope",
        "input_scope_target",
        "input_consent_nonce",
        "input_prior_snapshot",
        "output_operation",
        "output_active_scope",
        "output_backup_snapshot",
    ];

    // Act
    let domain_check = || {
        assert_unit_identifier_admission(
            &RedirectErrorDomain::ALL,
            RedirectErrorDomain::Domain,
            &domain_names,
            RedirectErrorDomain::name,
            RedirectErrorDomain::tag,
            RedirectErrorDomain::from_name,
            RedirectErrorDomain::from_tag,
        );
    };
    let disposition_check = || {
        assert_unit_identifier_admission(
            &RedirectDisposition::ALL,
            RedirectErrorDomain::Disposition,
            &disposition_names,
            RedirectDisposition::name,
            RedirectDisposition::tag,
            RedirectDisposition::from_name,
            RedirectDisposition::from_tag,
        );
    };
    let pre_effect_check = || {
        assert_unit_identifier_admission(
            &RedirectPreEffectDisposition::ALL,
            RedirectErrorDomain::PreEffectDisposition,
            &pre_effect_names,
            RedirectPreEffectDisposition::name,
            RedirectPreEffectDisposition::tag,
            RedirectPreEffectDisposition::from_name,
            RedirectPreEffectDisposition::from_tag,
        );
    };
    let post_custody_check = || {
        assert_unit_identifier_admission(
            &RedirectPostCustodyDisposition::ALL,
            RedirectErrorDomain::PostCustodyDisposition,
            &post_custody_names,
            RedirectPostCustodyDisposition::name,
            RedirectPostCustodyDisposition::tag,
            RedirectPostCustodyDisposition::from_name,
            RedirectPostCustodyDisposition::from_tag,
        );
    };
    let replay_check = || {
        assert_unit_identifier_admission(
            &RedirectReplayDisposition::ALL,
            RedirectErrorDomain::ReplayDisposition,
            &replay_names,
            RedirectReplayDisposition::name,
            RedirectReplayDisposition::tag,
            RedirectReplayDisposition::from_name,
            RedirectReplayDisposition::from_tag,
        );
    };
    let cause_kind_check = || {
        assert_unit_identifier_admission(
            &RedirectErrorCauseKind::ALL,
            RedirectErrorDomain::ErrorCauseKind,
            &cause_kind_names,
            RedirectErrorCauseKind::name,
            RedirectErrorCauseKind::tag,
            RedirectErrorCauseKind::from_name,
            RedirectErrorCauseKind::from_tag,
        );
    };
    let refusal_kind_check = || {
        assert_unit_identifier_admission(
            &RedirectRefusalKind::ALL,
            RedirectErrorDomain::RefusalKind,
            &refusal_kind_names,
            RedirectRefusalKind::name,
            RedirectRefusalKind::tag,
            RedirectRefusalKind::from_name,
            RedirectRefusalKind::from_tag,
        );
    };
    let receipt_slot_check = || {
        assert_unit_identifier_admission(
            &RedirectReceiptSlot::ALL,
            RedirectErrorDomain::ReceiptSlot,
            &receipt_slot_names,
            RedirectReceiptSlot::name,
            RedirectReceiptSlot::tag,
            RedirectReceiptSlot::from_name,
            RedirectReceiptSlot::from_tag,
        );
    };

    // Assert
    domain_check();
    disposition_check();
    pre_effect_check();
    post_custody_check();
    replay_check();
    cause_kind_check();
    refusal_kind_check();
    receipt_slot_check();
} // unit_closed_set_identifiers_round_trip_and_refuse_invalid_names_and_tags

/// Covers: SI-07, IC-06, XA-04, BRANCH-DISPOSITION-PRE-EFFECT-PARTITION, BRANCH-DISPOSITION-POST-CUSTODY-PARTITION
/// Contract: RedirectDisposition partitions ValueRefusal and PreEffectFailure as pre-effect (admits_unconsumed_single_use == true) and SettledPostEffectFailure and AmbiguousInFlightFailure as post-custody (admits_unconsumed_single_use == false), with exact round-trip widening.
/// Arrange: all four RedirectDisposition variants paired with expected custody flags and narrowed variants.
/// Act: evaluate admits_unconsumed_single_use, into_custody_narrowing, and into_disposition across every variant.
/// Assert: flags, narrowed arms, spellings, and round-trip widened dispositions match identically.
#[test]
fn disposition_custody_partition_and_narrowed_widenings_round_trip() {
    // Arrange
    let cases = [
        (
            RedirectDisposition::ValueRefusal,
            true,
            RedirectDispositionCustodyNarrowing::PreEffect(
                RedirectPreEffectDisposition::ValueRefusal,
            ),
        ),
        (
            RedirectDisposition::PreEffectFailure,
            true,
            RedirectDispositionCustodyNarrowing::PreEffect(
                RedirectPreEffectDisposition::PreEffectFailure,
            ),
        ),
        (
            RedirectDisposition::SettledPostEffectFailure,
            false,
            RedirectDispositionCustodyNarrowing::PostCustody(
                RedirectPostCustodyDisposition::SettledPostEffectFailure,
            ),
        ),
        (
            RedirectDisposition::AmbiguousInFlightFailure,
            false,
            RedirectDispositionCustodyNarrowing::PostCustody(
                RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
            ),
        ),
    ];

    // Act
    let evaluated: Vec<(
        bool,
        RedirectDispositionCustodyNarrowing,
        &'static str,
        RedirectDisposition,
    )> = cases
        .iter()
        .map(|&(disposition, _, _)| {
            let admits = disposition.admits_unconsumed_single_use();
            let narrowed = disposition.into_custody_narrowing();
            let (narrowed_name, widened) = match narrowed {
                RedirectDispositionCustodyNarrowing::PreEffect(pre) => {
                    (pre.name(), pre.into_disposition())
                }
                RedirectDispositionCustodyNarrowing::PostCustody(post) => {
                    (post.name(), post.into_disposition())
                }
            };
            (admits, narrowed, narrowed_name, widened)
        })
        .collect();

    // Assert
    for (
        (disposition, expected_admits, expected_narrowing),
        (admits, narrowed, narrowed_name, widened),
    ) in cases.into_iter().zip(evaluated)
    {
        assert_eq!(admits, expected_admits);
        assert_eq!(narrowed, expected_narrowing);
        assert_eq!(narrowed_name, disposition.name());
        assert_eq!(widened, disposition);
    }
} // disposition_custody_partition_and_narrowed_widenings_round_trip

/// Covers: IC-06, XA-04, BRANCH-DISPOSITION-REPLAY-ADMITTED, BRANCH-DISPOSITION-REPLAY-DISALLOWED
/// Contract: RedirectDisposition admits ValueRefusal and SettledPostEffectFailure for ReplayedFailure with exact round-trip widening, while rejecting PreEffectFailure and AmbiguousInFlightFailure via NonReplay(self).
/// Arrange: all four RedirectDisposition variants paired with expected replay admission flags and narrowed outcomes.
/// Act: evaluate admits_replayed_failure, into_replay_narrowing, and RedirectReplayDisposition::into_disposition across every variant.
/// Assert: settled dispositions narrow to Replay and round-trip identically while pre-custody and in-flight dispositions return false and NonReplay(self).
#[test]
fn disposition_replay_partition_admits_settled_variants_and_rejects_unsettled_variants() {
    // Arrange
    let cases = [
        (
            RedirectDisposition::ValueRefusal,
            true,
            RedirectDispositionReplayNarrowing::Replay(RedirectReplayDisposition::ValueRefusal),
        ),
        (
            RedirectDisposition::PreEffectFailure,
            false,
            RedirectDispositionReplayNarrowing::NonReplay(RedirectDisposition::PreEffectFailure),
        ),
        (
            RedirectDisposition::SettledPostEffectFailure,
            true,
            RedirectDispositionReplayNarrowing::Replay(
                RedirectReplayDisposition::SettledPostEffectFailure,
            ),
        ),
        (
            RedirectDisposition::AmbiguousInFlightFailure,
            false,
            RedirectDispositionReplayNarrowing::NonReplay(
                RedirectDisposition::AmbiguousInFlightFailure,
            ),
        ),
    ];

    // Act
    let evaluated: Vec<(
        bool,
        RedirectDispositionReplayNarrowing,
        &'static str,
        RedirectDisposition,
    )> = cases
        .iter()
        .map(|&(disposition, _, _)| {
            let admits = disposition.admits_replayed_failure();
            let narrowed = disposition.into_replay_narrowing();
            let (narrowed_name, round_trip) = match narrowed {
                RedirectDispositionReplayNarrowing::Replay(replay) => {
                    (replay.name(), replay.into_disposition())
                }
                RedirectDispositionReplayNarrowing::NonReplay(unchanged) => {
                    (unchanged.name(), unchanged)
                }
            };
            (admits, narrowed, narrowed_name, round_trip)
        })
        .collect();

    // Assert
    for (
        (disposition, expected_admits, expected_narrowing),
        (admits, narrowed, narrowed_name, round_trip),
    ) in cases.into_iter().zip(evaluated)
    {
        assert_eq!(admits, expected_admits);
        assert_eq!(narrowed, expected_narrowing);
        assert_eq!(narrowed_name, disposition.name());
        assert_eq!(round_trip, disposition);
    }
} // disposition_replay_partition_admits_settled_variants_and_rejects_unsettled_variants

/// Covers: IC-06, BRANCH-RECEIPT-SLOT-INPUT-SLOT-ROUND-TRIP, BRANCH-RECEIPT-SLOT-NON-INPUT-NONE
/// Contract: RedirectReceiptSlot::from_input_slot and as_input_slot form a bijection over the three Input* slots and return None for ExecutionIdempotencyScope and all Output* slots.
/// Arrange: all three RedirectInputSlot variants and all four non-input RedirectReceiptSlot variants.
/// Act: map each input slot through from_input_slot and as_input_slot, and invoke as_input_slot on each non-input slot.
/// Assert: every input slot round-trips to Some(slot) with its matching Input* receipt slot, and every execution-key or output slot returns None.
#[test]
fn receipt_slot_round_trips_input_slots_and_returns_none_for_non_input_slots() {
    // Arrange
    let input_pairs = [
        (
            RedirectInputSlot::ScopeTarget,
            RedirectReceiptSlot::InputScopeTarget,
        ),
        (
            RedirectInputSlot::ConsentNonce,
            RedirectReceiptSlot::InputConsentNonce,
        ),
        (
            RedirectInputSlot::PriorSnapshot,
            RedirectReceiptSlot::InputPriorSnapshot,
        ),
    ];
    let non_input_slots = [
        RedirectReceiptSlot::ExecutionIdempotencyScope,
        RedirectReceiptSlot::OutputOperation,
        RedirectReceiptSlot::OutputActiveScope,
        RedirectReceiptSlot::OutputBackupSnapshot,
    ];

    // Act
    let converted_pairs: Vec<(RedirectReceiptSlot, Option<RedirectInputSlot>)> = input_pairs
        .iter()
        .map(|&(input_slot, _)| {
            let converted = RedirectReceiptSlot::from_input_slot(input_slot);
            (converted, converted.as_input_slot())
        })
        .collect();
    let non_input_results: Vec<Option<RedirectInputSlot>> = non_input_slots
        .iter()
        .map(|&slot| slot.as_input_slot())
        .collect();

    // Assert
    for ((input_slot, expected_receipt_slot), (converted, projected)) in
        input_pairs.into_iter().zip(converted_pairs)
    {
        assert_eq!(converted, expected_receipt_slot);
        assert_eq!(projected, Some(input_slot));
    }
    assert_eq!(non_input_results, vec![None, None, None, None]);
} // receipt_slot_round_trips_input_slots_and_returns_none_for_non_input_slots
