//! Unit tests for closed-set canonical ordering, snake-case spellings, nonzero wire codes, boundary admissions, and `PaymentDisposition` classifications in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::fmt::Debug;

use super::{
    PaymentDisposition, PaymentErrorConstructionFailureKind, PaymentErrorDomain,
    PaymentErrorIdentifierError, PaymentReceiptSlot, PaymentRecoveryAction,
    PaymentRefusalDetailKind,
};

struct ClosedSetProbeResult {
    actual_names: Vec<&'static str>,
    actual_codes: Vec<u8>,
    names_round_tripped: bool,
    try_from_name_round_tripped: bool,
    codes_round_tripped: bool,
    try_from_code_round_tripped: bool,
    distinct_variants: bool,
    distinct_names: bool,
    distinct_codes: bool,
    btreeset_matches_all: bool,
    strictly_ascending_ord: bool,
    strictly_ascending_codes: bool,
    unknown_name_res: Result<(), PaymentErrorIdentifierError>,
    zero_code_res: Result<(), PaymentErrorIdentifierError>,
    out_of_range_code_res: Result<(), PaymentErrorIdentifierError>,
    out_of_range_code: u8,
}

fn probe_closed_set_contract<T>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_code_fn: fn(T) -> u8,
    from_name_fn: fn(&str) -> Result<T, PaymentErrorIdentifierError>,
    from_code_fn: fn(u8) -> Result<T, PaymentErrorIdentifierError>,
) -> ClosedSetProbeResult
where
    T: Copy
        + Ord
        + Debug
        + TryFrom<&'static str, Error = PaymentErrorIdentifierError>
        + TryFrom<u8, Error = PaymentErrorIdentifierError>,
{
    let mut actual_names = Vec::with_capacity(all.len());
    let mut actual_codes = Vec::with_capacity(all.len());
    let mut set = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    let mut names_round_tripped = true;
    let mut try_from_name_round_tripped = true;
    let mut codes_round_tripped = true;
    let mut try_from_code_round_tripped = true;
    let mut distinct_variants = true;
    let mut distinct_names = true;
    let mut distinct_codes = true;

    for &variant in all {
        let name = name_fn(variant);
        let code = wire_code_fn(variant);
        actual_names.push(name);
        actual_codes.push(code);
        names_round_tripped &= from_name_fn(name) == Ok(variant);
        try_from_name_round_tripped &= T::try_from(name) == Ok(variant);
        codes_round_tripped &= from_code_fn(code) == Ok(variant);
        try_from_code_round_tripped &= T::try_from(code) == Ok(variant);
        distinct_variants &= set.insert(variant);
        distinct_names &= seen_names.insert(name);
        distinct_codes &= seen_codes.insert(code);
    }

    let ordered: Vec<T> = set.into_iter().collect();
    let btreeset_matches_all = ordered.as_slice() == all;
    let strictly_ascending_ord = all.windows(2).all(|pair| pair[0] < pair[1]);
    let strictly_ascending_codes = all
        .windows(2)
        .all(|pair| wire_code_fn(pair[0]) < wire_code_fn(pair[1]));
    let out_of_range_code = u8::try_from(all.len().checked_add(1).expect("len + 1 fits"))
        .expect("out-of-range wire code fits u8");

    ClosedSetProbeResult {
        actual_names,
        actual_codes,
        names_round_tripped,
        try_from_name_round_tripped,
        codes_round_tripped,
        try_from_code_round_tripped,
        distinct_variants,
        distinct_names,
        distinct_codes,
        btreeset_matches_all,
        strictly_ascending_ord,
        strictly_ascending_codes,
        unknown_name_res: from_name_fn("unrecognized_variant").map(|_| ()),
        zero_code_res: from_code_fn(0_u8).map(|_| ()),
        out_of_range_code_res: from_code_fn(out_of_range_code).map(|_| ()),
        out_of_range_code,
    }
}

fn assert_closed_set_probe(
    probe: &ClosedSetProbeResult,
    domain: PaymentErrorDomain,
    expected_names: &[&'static str],
) {
    let expected_codes: Vec<u8> = (1..=expected_names.len())
        .map(|idx| u8::try_from(idx).expect("closed set wire code fits u8"))
        .collect();
    assert_eq!(probe.actual_names.as_slice(), expected_names, "{domain:?}");
    assert_eq!(probe.actual_codes, expected_codes, "{domain:?}");
    assert!(probe.names_round_tripped, "{domain:?}");
    assert!(probe.try_from_name_round_tripped, "{domain:?}");
    assert!(probe.codes_round_tripped, "{domain:?}");
    assert!(probe.try_from_code_round_tripped, "{domain:?}");
    assert!(probe.distinct_variants, "{domain:?}");
    assert!(probe.distinct_names, "{domain:?}");
    assert!(probe.distinct_codes, "{domain:?}");
    assert!(probe.btreeset_matches_all, "{domain:?}");
    assert!(probe.strictly_ascending_ord, "{domain:?}");
    assert!(probe.strictly_ascending_codes, "{domain:?}");
    assert_eq!(
        probe.unknown_name_res,
        Err(PaymentErrorIdentifierError::UnrecognizedName {
            domain,
            unrecognized_name: "unrecognized_variant".to_owned(),
        }),
        "{domain:?}"
    );
    assert_eq!(
        probe.zero_code_res,
        Err(PaymentErrorIdentifierError::InvalidWireCode {
            domain,
            wire_code: 0_u8,
        }),
        "{domain:?}"
    );
    assert_eq!(
        probe.out_of_range_code_res,
        Err(PaymentErrorIdentifierError::InvalidWireCode {
            domain,
            wire_code: probe.out_of_range_code,
        }),
        "{domain:?}"
    );
}

/// Covers: LC-05, LC-10, RO-02, XA-04, BS28, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: all five error-identifier closed sets expose ALL in strictly ascending Ord and nonzero wire_code order (1..=N), distinct snake-case spellings, known name and wire-code admissions via try_from_* and TryFrom, and fail closed on unknown spellings, 0_u8, and out-of-range wire codes.
/// Arrange: expected canonical snake-case spelling lists for PaymentErrorDomain, PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetailKind, and PaymentRecoveryAction.
/// Act: probe ordering, spellings, wire codes, boundary admissions, and boundary refusals across all five closed-set identifier enums.
/// Assert: every enum matches its exact spellings and 1..=N wire codes, preserves BTreeSet order, round-trips via try_from_* and TryFrom, and returns exact PaymentErrorIdentifierError values on invalid inputs.
#[test]
fn closed_set_identifiers_satisfy_order_spelling_wire_code_and_admission_contracts() {
    // Arrange
    let domain_names = [
        "domain",
        "disposition",
        "receipt_slot",
        "refusal_detail_kind",
        "recovery_action",
    ];
    let disposition_names = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];
    let receipt_slot_names = [
        "input_form",
        "output_form",
        "payment_asset",
        "buyer_principal",
        "seller_principal",
        "entitlement",
        "deployment",
        "interval_transition",
        "delivery_statement",
        "delivery_proof",
        "signed_intent",
        "outcome_envelope",
    ];
    let detail_kind_names = [
        "receipt_form_refusal",
        "unselected_identifier",
        "replayed_failure",
        "live_lease_conflict",
        "key_payload_mismatch",
        "already_claimed_single_use_output",
        "declaration",
    ];
    let recovery_action_names = [
        "fix_input_form",
        "verify_member_selection",
        "inspect_settled_outcome",
        "wait_for_active_lease",
        "use_fresh_idempotency_key",
        "reconcile_in_flight_lease",
        "recover_input_and_retry",
    ];

    // Act
    let domain_probe = probe_closed_set_contract(
        &PaymentErrorDomain::ALL,
        PaymentErrorDomain::name,
        PaymentErrorDomain::wire_code,
        PaymentErrorDomain::try_from_name,
        PaymentErrorDomain::try_from_wire_code,
    );
    let disposition_probe = probe_closed_set_contract(
        &PaymentDisposition::ALL,
        PaymentDisposition::name,
        PaymentDisposition::wire_code,
        PaymentDisposition::try_from_name,
        PaymentDisposition::try_from_wire_code,
    );
    let receipt_slot_probe = probe_closed_set_contract(
        &PaymentReceiptSlot::ALL,
        PaymentReceiptSlot::name,
        PaymentReceiptSlot::wire_code,
        PaymentReceiptSlot::try_from_name,
        PaymentReceiptSlot::try_from_wire_code,
    );
    let detail_kind_probe = probe_closed_set_contract(
        &PaymentRefusalDetailKind::ALL,
        PaymentRefusalDetailKind::name,
        PaymentRefusalDetailKind::wire_code,
        PaymentRefusalDetailKind::try_from_name,
        PaymentRefusalDetailKind::try_from_wire_code,
    );
    let recovery_action_probe = probe_closed_set_contract(
        &PaymentRecoveryAction::ALL,
        PaymentRecoveryAction::name,
        PaymentRecoveryAction::wire_code,
        PaymentRecoveryAction::try_from_name,
        PaymentRecoveryAction::try_from_wire_code,
    );

    // Assert
    assert_closed_set_probe(&domain_probe, PaymentErrorDomain::Domain, &domain_names);
    assert_closed_set_probe(
        &disposition_probe,
        PaymentErrorDomain::Disposition,
        &disposition_names,
    );
    assert_closed_set_probe(
        &receipt_slot_probe,
        PaymentErrorDomain::ReceiptSlot,
        &receipt_slot_names,
    );
    assert_closed_set_probe(
        &detail_kind_probe,
        PaymentErrorDomain::RefusalDetailKind,
        &detail_kind_names,
    );
    assert_closed_set_probe(
        &recovery_action_probe,
        PaymentErrorDomain::RecoveryAction,
        &recovery_action_names,
    );
} // closed_set_identifiers_satisfy_order_spelling_wire_code_and_admission_contracts

/// Covers: LC-05, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord on PaymentErrorConstructionFailureKind ranks variants in declared order and orders equal variants deterministically by carried disposition and detail_kind fields.
/// Arrange: five distinct PaymentErrorConstructionFailureKind values spanning both variants and distinct disposition and detail_kind fields.
/// Act: insert the five values out of order into a BTreeSet<PaymentErrorConstructionFailureKind>.
/// Assert: BTreeSet iteration order matches exact declared variant and field ordering.
#[test]
fn construction_failure_kind_orders_deterministically_across_variants_and_fields() {
    // Arrange
    let disallowed_settled = PaymentErrorConstructionFailureKind::DisallowedUnconsumedInputs {
        disposition: PaymentDisposition::SettledPostEffectFailure,
    };
    let disallowed_ambiguous = PaymentErrorConstructionFailureKind::DisallowedUnconsumedInputs {
        disposition: PaymentDisposition::AmbiguousInFlightFailure,
    };
    let incompatible_value_unselected =
        PaymentErrorConstructionFailureKind::IncompatibleDispositionForDetail {
            disposition: PaymentDisposition::ValueRefusal,
            detail_kind: PaymentRefusalDetailKind::UnselectedIdentifier,
        };
    let incompatible_value_replayed =
        PaymentErrorConstructionFailureKind::IncompatibleDispositionForDetail {
            disposition: PaymentDisposition::ValueRefusal,
            detail_kind: PaymentRefusalDetailKind::ReplayedFailure,
        };
    let incompatible_pre_effect_receipt_form =
        PaymentErrorConstructionFailureKind::IncompatibleDispositionForDetail {
            disposition: PaymentDisposition::PreEffectFailure,
            detail_kind: PaymentRefusalDetailKind::ReceiptFormRefusal,
        };

    // Act
    let ordered: Vec<PaymentErrorConstructionFailureKind> = BTreeSet::from([
        incompatible_pre_effect_receipt_form,
        incompatible_value_replayed,
        incompatible_value_unselected,
        disallowed_ambiguous,
        disallowed_settled,
    ])
    .into_iter()
    .collect();

    // Assert
    assert_eq!(
        ordered,
        vec![
            disallowed_settled,
            disallowed_ambiguous,
            incompatible_value_unselected,
            incompatible_value_replayed,
            incompatible_pre_effect_receipt_form,
        ]
    );
} // construction_failure_kind_orders_deterministically_across_variants_and_fields

/// Covers: LC-05, LC-10, RO-02, XA-04, BS28, BRANCH-DISPOSITION-RECOVERABLE, BRANCH-DISPOSITION-SETTLED-POST-EFFECT, BRANCH-DISPOSITION-AMBIGUOUS-IN-FLIGHT
/// Contract: PaymentDisposition admits unconsumed single-use input recovery solely for ValueRefusal and PreEffectFailure, and requires lease reconciliation solely for AmbiguousInFlightFailure.
/// Arrange: table mapping all four PaymentDisposition variants to expected (admits_unconsumed_input_recovery, requires_reconciliation) pairs.
/// Act: evaluate admits_unconsumed_input_recovery() and requires_reconciliation() on every PaymentDisposition variant.
/// Assert: every variant's observed tuple equals its declared expected tuple.
#[test]
fn payment_disposition_classifies_unconsumed_input_recovery_and_reconciliation() {
    // Arrange
    let cases = [
        // BRANCH-DISPOSITION-RECOVERABLE
        (PaymentDisposition::ValueRefusal, true, false),
        // BRANCH-DISPOSITION-RECOVERABLE
        (PaymentDisposition::PreEffectFailure, true, false),
        // BRANCH-DISPOSITION-SETTLED-POST-EFFECT
        (PaymentDisposition::SettledPostEffectFailure, false, false),
        // BRANCH-DISPOSITION-AMBIGUOUS-IN-FLIGHT
        (PaymentDisposition::AmbiguousInFlightFailure, false, true),
    ];

    // Act
    let observed: Vec<(PaymentDisposition, bool, bool)> = cases
        .iter()
        .map(|&(disposition, _, _)| {
            (
                disposition,
                disposition.admits_unconsumed_input_recovery(),
                disposition.requires_reconciliation(),
            )
        })
        .collect();

    // Assert
    assert_eq!(observed.as_slice(), &cases);
} // payment_disposition_classifies_unconsumed_input_recovery_and_reconciliation
