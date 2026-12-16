//! Unit tests for [`super::SignatureDisposition::admits_single_use_recovery`], [`super::SignatureRefusalDetail::kind`], [`super::SignatureErrorCause::kind`], and canonical closed-set ordering.

use std::collections::BTreeSet;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_observed_service_settlement, build_settlement_outcome_envelope,
};

use crate::declaration::{SignatureIdentifier, SignatureInputSlot};

use super::{
    SignatureCauseKind, SignatureDisposition, SignatureErrorCause, SignatureErrorDomain,
    SignatureRefusalDetail, SignatureRefusalKind, SignatureSafeRecoveryAction,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SampleConcreteError;

impl Display for SampleConcreteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "sample concrete signature failure")
    }
}

impl std::error::Error for SampleConcreteError {}

fn collect_reverse_btree_order<T: Copy + Ord>(all: &[T]) -> Vec<T> {
    let ordered: BTreeSet<T> = all.iter().copied().rev().collect();
    ordered.into_iter().collect()
}

fn assert_strictly_ascending_closed_set<T: Copy + Debug + Ord>(
    all: &[T],
    ordered: &[T],
    wire_code_of: fn(T) -> u8,
) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_code_of(pair[0]) < wire_code_of(pair[1]));
    }
    assert_eq!(ordered, all);
}

/// Covers: CR-03, BRANCH-DISPOSITION-ADMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY
/// Contract: SignatureDisposition::admits_single_use_recovery returns true strictly for ValueRefusal and PreEffectFailure and false for SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: all four closed SignatureDisposition variants.
/// Act: evaluate admits_single_use_recovery() on each variant.
/// Assert: ValueRefusal and PreEffectFailure return true; SettledPostEffectFailure and AmbiguousInFlightFailure return false.
#[test]
fn signature_disposition_gates_single_use_recovery_to_pre_effect_dispositions() {
    // Arrange
    let value_refusal = SignatureDisposition::ValueRefusal;
    let pre_effect = SignatureDisposition::PreEffectFailure;
    let settled_post_effect = SignatureDisposition::SettledPostEffectFailure;
    let ambiguous_in_flight = SignatureDisposition::AmbiguousInFlightFailure;

    // Act
    let value_refusal_admits = value_refusal.admits_single_use_recovery();
    let pre_effect_admits = pre_effect.admits_single_use_recovery();
    let settled_post_effect_admits = settled_post_effect.admits_single_use_recovery();
    let ambiguous_in_flight_admits = ambiguous_in_flight.admits_single_use_recovery();

    // Assert
    assert!(value_refusal_admits);
    assert!(pre_effect_admits);
    assert!(!settled_post_effect_admits);
    assert!(!ambiguous_in_flight_admits);
} // signature_disposition_gates_single_use_recovery_to_pre_effect_dispositions

/// Covers: CR-03, BRANCH-REFUSAL-DETAIL-KIND, BRANCH-CAUSE-KIND
/// Contract: SignatureRefusalDetail::kind projects each of the six refusal variants to its matching SignatureRefusalKind without cloning, and SignatureErrorCause::kind projects MemberSource and RefusalDetail to their matching SignatureCauseKind.
/// Arrange: all six SignatureRefusalDetail variants (with ObservedSettlement on ReplayedFailure) and both SignatureErrorCause variants.
/// Act: evaluate detail.kind() on each SignatureRefusalDetail and cause.kind() on each SignatureErrorCause.
/// Assert: each detail maps to its exact SignatureRefusalKind and each cause maps to its exact SignatureCauseKind.
#[test]
fn refusal_detail_and_error_cause_project_exact_closed_kinds() {
    // Arrange
    let observed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let details = [
        (
            SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::SigningKey,
            },
            SignatureRefusalKind::ReceiptFormRefusal,
        ),
        (
            SignatureRefusalDetail::UnselectedIdentifier {
                identifier: SignatureIdentifier::Ed25519,
            },
            SignatureRefusalKind::UnselectedIdentifier,
        ),
        (
            SignatureRefusalDetail::ReplayedFailure {
                outcome: observed_outcome,
            },
            SignatureRefusalKind::ReplayedFailure,
        ),
        (
            SignatureRefusalDetail::LiveLeaseConflict,
            SignatureRefusalKind::LiveLeaseConflict,
        ),
        (
            SignatureRefusalDetail::KeyPayloadMismatch,
            SignatureRefusalKind::KeyPayloadMismatch,
        ),
        (
            SignatureRefusalDetail::AlreadyClaimedSingleUseOutput,
            SignatureRefusalKind::AlreadyClaimedSingleUseOutput,
        ),
    ];
    let member_cause = SignatureErrorCause::MemberSource(Box::new(SampleConcreteError));
    let refusal_cause =
        SignatureErrorCause::RefusalDetail(SignatureRefusalDetail::LiveLeaseConflict);

    // Act
    let detail_kinds: Vec<(SignatureRefusalKind, SignatureRefusalKind)> = details
        .iter()
        .map(|(detail, expected)| (detail.kind(), *expected))
        .collect();
    let member_cause_kind = member_cause.kind();
    let refusal_cause_kind = refusal_cause.kind();

    // Assert
    for (actual, expected) in detail_kinds {
        assert_eq!(actual, expected);
    }
    assert_eq!(member_cause_kind, SignatureCauseKind::MemberSource);
    assert_eq!(refusal_cause_kind, SignatureCauseKind::RefusalDetail);
} // refusal_detail_and_error_cause_project_exact_closed_kinds

/// Covers: CR-03, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed-set enum in signature-port/error orders strictly ascending over ALL in both Ord and wire_code and sorts reproducibly in BTreeSet.
/// Arrange: ALL slices of SignatureErrorDomain, SignatureDisposition, SignatureRefusalKind, SignatureCauseKind, and SignatureSafeRecoveryAction.
/// Act: verify pairwise Ord and wire_code ordering and reverse-inserted BTreeSet iteration across all five closed-set enums.
/// Assert: every consecutive pair in ALL satisfies left < right and left.wire_code() < right.wire_code(), and every BTreeSet yields ALL in exact declaration order.
#[test]
fn closed_set_error_identifiers_are_strictly_ascending_under_ord_and_wire_code() {
    // Arrange
    let domains = &SignatureErrorDomain::ALL;
    let dispositions = &SignatureDisposition::ALL;
    let refusals = &SignatureRefusalKind::ALL;
    let causes = &SignatureCauseKind::ALL;
    let actions = &SignatureSafeRecoveryAction::ALL;

    // Act
    let ordered_domains = collect_reverse_btree_order(domains);
    let ordered_dispositions = collect_reverse_btree_order(dispositions);
    let ordered_refusals = collect_reverse_btree_order(refusals);
    let ordered_causes = collect_reverse_btree_order(causes);
    let ordered_actions = collect_reverse_btree_order(actions);

    // Assert
    assert_strictly_ascending_closed_set(
        domains,
        &ordered_domains,
        SignatureErrorDomain::wire_code,
    );
    assert_strictly_ascending_closed_set(
        dispositions,
        &ordered_dispositions,
        SignatureDisposition::wire_code,
    );
    assert_strictly_ascending_closed_set(
        refusals,
        &ordered_refusals,
        SignatureRefusalKind::wire_code,
    );
    assert_strictly_ascending_closed_set(causes, &ordered_causes, SignatureCauseKind::wire_code);
    assert_strictly_ascending_closed_set(
        actions,
        &ordered_actions,
        SignatureSafeRecoveryAction::wire_code,
    );
} // closed_set_error_identifiers_are_strictly_ascending_under_ord_and_wire_code
