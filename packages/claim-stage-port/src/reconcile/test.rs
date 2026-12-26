//! Unit tests for closed-set identifiers, ordering, outcome projections, and `test-support` builders/mocks in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};

use crate::declaration::ClaimStageOperation;
use crate::port::ClaimStageOutput;

use super::interface::{
    CLAIM_HANDOVER_OUTCOME_RECORD_BYTES, CLAIM_RECONCILE_OUTCOME_ENCODING_VERSION_V1,
    ClaimStageReconcileDomain, ClaimStageReconcileFailureDisposition,
    ClaimStageReconcileIdentifierError, ClaimStageReconcileOutcome, ClaimStageReconcileOutcomeKind,
    ReconcileClaimStageFn,
};
use super::mock::{
    AlreadySettledClaimOutputOverrides, ClaimStageReconcileDepsOverrides,
    ClaimStageReconcileParamsOverrides, ClaimStageReconcilePayloadOverrides,
    SettledClaimOutputReconciliationOverrides, SettledClaimRefusalReconciliationOverrides,
    build_already_settled_claim_output, build_claim_stage_reconcile_deps,
    build_claim_stage_reconcile_params, build_claim_stage_reconcile_payload,
    build_settled_claim_output_reconciliation, build_settled_claim_refusal_reconciliation,
    mock_reconcile_claim_stage,
};
use super::test_harness::block_on_ready;

/// Covers: XA-03@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL on ClaimStageReconcileDomain, ClaimStageReconcileOutcomeKind, and ClaimStageReconcileFailureDisposition matches BTreeSet iteration order with strictly ascending nonzero wire codes, and ClaimStageReconcileParams and ClaimStageReconcilePayload order deterministically by field order.
/// Arrange: reversed slices of each closed enum's ALL plus pairs of ClaimStageReconcileParams and ClaimStageReconcilePayload differing in single fields.
/// Act: collect into BTreeSet instances and inspect adjacent wire codes and comparisons.
/// Assert: BTreeSet iteration matches ALL verbatim with wire codes 1..=N and params/payload pairs compare strictly in declared field order.
#[test]
fn closed_identifiers_and_params_payload_follow_canonical_ord_and_wire_codes() {
    // Arrange
    let mut reversed_domains = ClaimStageReconcileDomain::ALL;
    reversed_domains.reverse();
    let mut reversed_outcomes = ClaimStageReconcileOutcomeKind::ALL;
    reversed_outcomes.reverse();
    let mut reversed_dispositions = ClaimStageReconcileFailureDisposition::ALL;
    reversed_dispositions.reverse();

    let payload_early = build_claim_stage_reconcile_payload(ClaimStageReconcilePayloadOverrides {
        reconcile_started_at_unix_millis: Some(1_700_000_001_000),
        ..Default::default()
    });
    let payload_late = build_claim_stage_reconcile_payload(ClaimStageReconcilePayloadOverrides {
        reconcile_started_at_unix_millis: Some(1_700_000_002_000),
        ..Default::default()
    });
    let params_alpha = build_claim_stage_reconcile_params(ClaimStageReconcileParamsOverrides {
        store_params: Some(super::test_harness::build_store_params("stage.alpha")),
        ..Default::default()
    });
    let params_zeta = build_claim_stage_reconcile_params(ClaimStageReconcileParamsOverrides {
        store_params: Some(super::test_harness::build_store_params("stage.zeta")),
        ..Default::default()
    });

    // Act
    let ordered_domains: Vec<_> = BTreeSet::from(reversed_domains).into_iter().collect();
    let ordered_outcomes: Vec<_> = BTreeSet::from(reversed_outcomes).into_iter().collect();
    let ordered_dispositions: Vec<_> = BTreeSet::from(reversed_dispositions).into_iter().collect();
    let ordered_payloads: Vec<_> = BTreeSet::from([payload_late.clone(), payload_early.clone()])
        .into_iter()
        .collect();
    let ordered_params: Vec<_> = BTreeSet::from([params_zeta.clone(), params_alpha.clone()])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(CLAIM_RECONCILE_OUTCOME_ENCODING_VERSION_V1, 1_u8);
    assert_eq!(CLAIM_HANDOVER_OUTCOME_RECORD_BYTES, 73_usize);
    assert_eq!(
        ordered_domains.as_slice(),
        ClaimStageReconcileDomain::ALL.as_slice()
    );
    assert_eq!(
        ordered_outcomes.as_slice(),
        ClaimStageReconcileOutcomeKind::ALL.as_slice()
    );
    assert_eq!(
        ordered_dispositions.as_slice(),
        ClaimStageReconcileFailureDisposition::ALL.as_slice()
    );
    assert_eq!(
        ClaimStageReconcileDomain::ALL.map(ClaimStageReconcileDomain::wire_code),
        [1_u8, 2_u8, 3_u8]
    );
    assert_eq!(
        ClaimStageReconcileOutcomeKind::ALL.map(ClaimStageReconcileOutcomeKind::wire_code),
        [1_u8, 2_u8, 3_u8, 4_u8]
    );
    assert_eq!(
        ClaimStageReconcileFailureDisposition::ALL
            .map(ClaimStageReconcileFailureDisposition::wire_code),
        [1_u8, 2_u8, 3_u8, 4_u8, 5_u8]
    );
    assert_eq!(ordered_payloads, vec![payload_early, payload_late]);
    assert_eq!(ordered_params, vec![params_alpha, params_zeta]);
} // closed_identifiers_and_params_payload_follow_canonical_ord_and_wire_codes

/// Covers: XA-03@v3, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE, BRANCH-TRY-FROM-NAME-ADMITTED, BRANCH-TRY-FROM-WIRE-CODE-ADMITTED
/// Contract: every closed variant of ClaimStageReconcileDomain, ClaimStageReconcileOutcomeKind, and ClaimStageReconcileFailureDisposition projects its exact snake-case spelling, nonzero wire code, escalation flag, and round-trips TryFrom<&str> and TryFrom<u8>.
/// Arrange: complete ALL arrays for all three closed enums.
/// Act: evaluate name(), wire_code(), try_from_name(), TryFrom<&str>, try_from_wire_code(), TryFrom<u8>, and requires_operator_escalation().
/// Assert: exact spellings, wire codes, escalation booleans (true solely on OperatorEscalation), and lossless round-trips.
#[test]
fn closed_identifiers_spellings_wire_codes_and_admissions_round_trip() {
    // Arrange
    let expected_domains = [
        (ClaimStageReconcileDomain::Domain, "domain", 1_u8),
        (ClaimStageReconcileDomain::OutcomeKind, "outcome_kind", 2_u8),
        (
            ClaimStageReconcileDomain::FailureDisposition,
            "failure_disposition",
            3_u8,
        ),
    ];
    let expected_outcomes = [
        (
            ClaimStageReconcileOutcomeKind::AlreadySettled,
            "already_settled",
            1_u8,
        ),
        (
            ClaimStageReconcileOutcomeKind::ObservedOutput,
            "observed_output",
            2_u8,
        ),
        (
            ClaimStageReconcileOutcomeKind::ObservedRefusal,
            "observed_refusal",
            3_u8,
        ),
        (
            ClaimStageReconcileOutcomeKind::ReexecutedOutput,
            "reexecuted_output",
            4_u8,
        ),
    ];
    let expected_dispositions = [
        (
            ClaimStageReconcileFailureDisposition::PreDispatchRefusal,
            "pre_dispatch_refusal",
            1_u8,
            false,
        ),
        (
            ClaimStageReconcileFailureDisposition::LiveLeaseDeferral,
            "live_lease_deferral",
            2_u8,
            false,
        ),
        (
            ClaimStageReconcileFailureDisposition::SettledRefusalReplay,
            "settled_refusal_replay",
            3_u8,
            false,
        ),
        (
            ClaimStageReconcileFailureDisposition::TransientRetry,
            "transient_retry",
            4_u8,
            false,
        ),
        (
            ClaimStageReconcileFailureDisposition::OperatorEscalation,
            "operator_escalation",
            5_u8,
            true,
        ),
    ];

    // Act & Assert
    for (variant, expected_name, expected_code) in expected_domains {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(
            ClaimStageReconcileDomain::try_from_name(expected_name),
            Ok(variant)
        );
        assert_eq!(
            ClaimStageReconcileDomain::try_from(expected_name),
            Ok(variant)
        );
        assert_eq!(
            ClaimStageReconcileDomain::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(
            ClaimStageReconcileDomain::try_from(expected_code),
            Ok(variant)
        );
    }
    for (variant, expected_name, expected_code) in expected_outcomes {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(
            ClaimStageReconcileOutcomeKind::try_from_name(expected_name),
            Ok(variant)
        );
        assert_eq!(
            ClaimStageReconcileOutcomeKind::try_from(expected_name),
            Ok(variant)
        );
        assert_eq!(
            ClaimStageReconcileOutcomeKind::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(
            ClaimStageReconcileOutcomeKind::try_from(expected_code),
            Ok(variant)
        );
    }
    for (variant, expected_name, expected_code, expected_escalate) in expected_dispositions {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
        assert_eq!(variant.requires_operator_escalation(), expected_escalate);
        assert_eq!(
            ClaimStageReconcileFailureDisposition::try_from_name(expected_name),
            Ok(variant)
        );
        assert_eq!(
            ClaimStageReconcileFailureDisposition::try_from(expected_name),
            Ok(variant)
        );
        assert_eq!(
            ClaimStageReconcileFailureDisposition::try_from_wire_code(expected_code),
            Ok(variant)
        );
        assert_eq!(
            ClaimStageReconcileFailureDisposition::try_from(expected_code),
            Ok(variant)
        );
    }
} // closed_identifiers_spellings_wire_codes_and_admissions_round_trip

/// Covers: XA-03@v3, BRANCH-TRY-FROM-NAME-UNRECOGNIZED, BRANCH-TRY-FROM-WIRE-CODE-INVALID
/// Contract: unrecognized spellings and zero or out-of-range wire codes fail closed with UnrecognizedName or InvalidWireCode carrying the exact owning ClaimStageReconcileDomain.
/// Arrange: invalid text spellings and invalid wire codes (0_u8 and N+1) across all three closed identifier enums.
/// Act: invoke try_from_name and try_from_wire_code on each closed enum.
/// Assert: each call returns the exact ClaimStageReconcileIdentifierError variant and domain.
#[test]
fn closed_identifiers_refuse_unrecognized_names_and_invalid_wire_codes() {
    // Arrange
    let bad_name = "unknown_reconcile_label";

    // Act
    let domain_name_err = ClaimStageReconcileDomain::try_from_name(bad_name);
    let domain_zero_err = ClaimStageReconcileDomain::try_from_wire_code(0_u8);
    let domain_high_err = ClaimStageReconcileDomain::try_from_wire_code(4_u8);
    let outcome_name_err = ClaimStageReconcileOutcomeKind::try_from_name(bad_name);
    let outcome_zero_err = ClaimStageReconcileOutcomeKind::try_from_wire_code(0_u8);
    let outcome_high_err = ClaimStageReconcileOutcomeKind::try_from_wire_code(5_u8);
    let disp_name_err = ClaimStageReconcileFailureDisposition::try_from_name(bad_name);
    let disp_zero_err = ClaimStageReconcileFailureDisposition::try_from_wire_code(0_u8);
    let disp_high_err = ClaimStageReconcileFailureDisposition::try_from_wire_code(6_u8);

    // Assert
    assert_eq!(
        domain_name_err,
        Err(ClaimStageReconcileIdentifierError::UnrecognizedName {
            domain: ClaimStageReconcileDomain::Domain,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        domain_zero_err,
        Err(ClaimStageReconcileIdentifierError::InvalidWireCode {
            domain: ClaimStageReconcileDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_high_err,
        Err(ClaimStageReconcileIdentifierError::InvalidWireCode {
            domain: ClaimStageReconcileDomain::Domain,
            wire_code: 4_u8,
        })
    );
    assert_eq!(
        outcome_name_err,
        Err(ClaimStageReconcileIdentifierError::UnrecognizedName {
            domain: ClaimStageReconcileDomain::OutcomeKind,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        outcome_zero_err,
        Err(ClaimStageReconcileIdentifierError::InvalidWireCode {
            domain: ClaimStageReconcileDomain::OutcomeKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        outcome_high_err,
        Err(ClaimStageReconcileIdentifierError::InvalidWireCode {
            domain: ClaimStageReconcileDomain::OutcomeKind,
            wire_code: 5_u8,
        })
    );
    assert_eq!(
        disp_name_err,
        Err(ClaimStageReconcileIdentifierError::UnrecognizedName {
            domain: ClaimStageReconcileDomain::FailureDisposition,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        disp_zero_err,
        Err(ClaimStageReconcileIdentifierError::InvalidWireCode {
            domain: ClaimStageReconcileDomain::FailureDisposition,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        disp_high_err,
        Err(ClaimStageReconcileIdentifierError::InvalidWireCode {
            domain: ClaimStageReconcileDomain::FailureDisposition,
            wire_code: 6_u8,
        })
    );
} // closed_identifiers_refuse_unrecognized_names_and_invalid_wire_codes

/// Covers: XA-03@v3, BRANCH-OUTCOME-PROJECTIONS
/// Contract: ClaimStageReconcileOutcome projects kind(), stage_key(), and operation() across AlreadySettled, ObservedOutput, ObservedRefusal, and ReexecutedOutput, and mock_reconcile_claim_stage implements ReconcileClaimStageFn returning AlreadySettled aligned to payload.stage_key and plan operation.
/// Arrange: one ClaimStageReconcileOutcome per closed arm with distinct stage keys and operations, plus mock_reconcile_claim_stage bound to ReconcileClaimStageFn.
/// Act: evaluate kind(), stage_key(), and operation() on every arm and execute mock_reconcile_claim_stage.
/// Assert: every arm projects its exact kind, stage_key, and operation without cloning, and mock_reconcile_claim_stage returns Ok(AlreadySettled) carrying payload.stage_key and plan operation.
#[test]
fn outcome_arms_project_kind_stage_key_operation_and_mock_matches_fn_signature() {
    // Arrange
    let key_a = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_700_000_000_001),
            ..Default::default()
        },
    );
    let key_b = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_700_000_000_002),
            ..Default::default()
        },
    );
    let key_c = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_700_000_000_003),
            ..Default::default()
        },
    );
    let key_d = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_700_000_000_004),
            ..Default::default()
        },
    );
    let already = ClaimStageReconcileOutcome::AlreadySettled(Box::new(
        build_already_settled_claim_output(AlreadySettledClaimOutputOverrides {
            stage_key: Some(key_a),
            operation: Some(ClaimStageOperation::ClaimEscrow),
            ..Default::default()
        }),
    ));
    let observed_out = ClaimStageReconcileOutcome::ObservedOutput(Box::new(
        build_settled_claim_output_reconciliation(SettledClaimOutputReconciliationOverrides {
            stage_key: Some(key_b),
            operation: Some(ClaimStageOperation::AddSidecar),
            output: Some(ClaimStageOutput::AddSidecar(Box::new(
                crate::port::build_added_sidecar_output(Default::default()),
            ))),
            ..Default::default()
        }),
    ));
    let observed_refusal = ClaimStageReconcileOutcome::ObservedRefusal(Box::new(
        build_settled_claim_refusal_reconciliation(SettledClaimRefusalReconciliationOverrides {
            stage_key: Some(key_c),
            operation: Some(ClaimStageOperation::PublishSuccessor),
            ..Default::default()
        }),
    ));
    let reexecuted = ClaimStageReconcileOutcome::ReexecutedOutput(Box::new(
        build_settled_claim_output_reconciliation(SettledClaimOutputReconciliationOverrides {
            stage_key: Some(key_d),
            operation: Some(ClaimStageOperation::RetireParameterSet),
            output: Some(ClaimStageOutput::RetireParameterSet(Box::new(
                crate::port::build_retired_parameter_set_output(Default::default()),
            ))),
            ..Default::default()
        }),
    ));
    let fn_ptr: ReconcileClaimStageFn = mock_reconcile_claim_stage;
    let deps = build_claim_stage_reconcile_deps(ClaimStageReconcileDepsOverrides::default());
    let params = build_claim_stage_reconcile_params(ClaimStageReconcileParamsOverrides::default());
    let payload = build_claim_stage_reconcile_payload(ClaimStageReconcilePayloadOverrides {
        stage_key: Some(key_a),
        ..Default::default()
    });

    // Act
    let mocked = block_on_ready(fn_ptr(&deps, params, payload))
        .expect("mock_reconcile_claim_stage returns Ok(AlreadySettled)");

    // Assert
    assert_eq!(
        already.kind(),
        ClaimStageReconcileOutcomeKind::AlreadySettled
    );
    assert_eq!(already.stage_key(), key_a);
    assert_eq!(already.operation(), ClaimStageOperation::ClaimEscrow);

    assert_eq!(
        observed_out.kind(),
        ClaimStageReconcileOutcomeKind::ObservedOutput
    );
    assert_eq!(observed_out.stage_key(), key_b);
    assert_eq!(observed_out.operation(), ClaimStageOperation::AddSidecar);

    assert_eq!(
        observed_refusal.kind(),
        ClaimStageReconcileOutcomeKind::ObservedRefusal
    );
    assert_eq!(observed_refusal.stage_key(), key_c);
    assert_eq!(
        observed_refusal.operation(),
        ClaimStageOperation::PublishSuccessor
    );

    assert_eq!(
        reexecuted.kind(),
        ClaimStageReconcileOutcomeKind::ReexecutedOutput
    );
    assert_eq!(reexecuted.stage_key(), key_d);
    assert_eq!(
        reexecuted.operation(),
        ClaimStageOperation::RetireParameterSet
    );

    assert_eq!(
        mocked.kind(),
        ClaimStageReconcileOutcomeKind::AlreadySettled
    );
    assert_eq!(mocked.stage_key(), key_a);
    assert_eq!(mocked.operation(), ClaimStageOperation::ClaimEscrow);
} // outcome_arms_project_kind_stage_key_operation_and_mock_matches_fn_signature
