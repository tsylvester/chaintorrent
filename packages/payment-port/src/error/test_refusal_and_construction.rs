//! Unit tests for `PaymentRefusalDetail` kind projection, disposition compatibility matrix, and checked `PaymentError` constructors in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};

use crate::declaration::{
    PaymentDeclarationError, PaymentIdentifier, PaymentLockIdConstructorParamsOverrides,
    PaymentOperationKind, UnconsumedPaymentInputsConstructorParamsOverrides, build_payment_lock_id,
    build_unconsumed_payment_inputs,
};

use super::{
    PaymentDisposition, PaymentError, PaymentErrorConstructionErrorOverrides,
    PaymentErrorConstructionFailureKind, PaymentMemberErrorParamsOverrides, PaymentReceiptSlot,
    PaymentRefusalDetail, PaymentRefusalDetailKind, PaymentRefusalErrorParamsOverrides,
    StubPaymentMemberError, StubPaymentMemberErrorOverrides,
    build_payment_error_construction_error, build_payment_member_error_params,
    build_payment_refusal_error_params, build_stub_payment_member_error,
};

/// Covers: LC-05, LC-10, RO-02, XA-04, BS28, BRANCH-REFUSAL-DETAIL-KIND-PROJECTION, BRANCH-REFUSAL-ADMITS-RECEIPT-FORM, BRANCH-REFUSAL-ADMITS-PRE-EFFECT-ONLY, BRANCH-REFUSAL-ADMITS-RECOVERABLE-ONLY, BRANCH-REFUSAL-ADMITS-SETTLED-POST-EFFECT-ONLY
/// Contract: PaymentRefusalDetail::kind projects each variant to its exact PaymentRefusalDetailKind, and admits_disposition enforces the exact disposition matrix across all seven variants and all four PaymentDisposition values.
/// Arrange: all seven PaymentRefusalDetail variants paired with their expected PaymentRefusalDetailKind and expected 4-element disposition admission table across PaymentDisposition::ALL.
/// Act: project kind() and evaluate both detail.admits_disposition(d) and kind.admits_disposition(d) across PaymentDisposition::ALL for every variant.
/// Assert: projected kind matches expected kind and every disposition admission result matches the declared matrix identically on both detail and kind.
#[test]
fn refusal_detail_kind_projects_every_variant_and_enforces_disposition_matrix() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let cases = [
        // BRANCH-REFUSAL-ADMITS-RECEIPT-FORM
        (
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::PaymentAsset,
            },
            PaymentRefusalDetailKind::ReceiptFormRefusal,
            [true, true, true, true],
        ),
        // BRANCH-REFUSAL-ADMITS-PRE-EFFECT-ONLY
        (
            PaymentRefusalDetail::UnselectedIdentifier {
                identifier: PaymentIdentifier::ContractAsset,
            },
            PaymentRefusalDetailKind::UnselectedIdentifier,
            [false, true, false, false],
        ),
        // BRANCH-REFUSAL-ADMITS-SETTLED-POST-EFFECT-ONLY
        (
            PaymentRefusalDetail::ReplayedFailure { outcome },
            PaymentRefusalDetailKind::ReplayedFailure,
            [false, false, true, false],
        ),
        // BRANCH-REFUSAL-ADMITS-PRE-EFFECT-ONLY
        (
            PaymentRefusalDetail::LiveLeaseConflict,
            PaymentRefusalDetailKind::LiveLeaseConflict,
            [false, true, false, false],
        ),
        // BRANCH-REFUSAL-ADMITS-RECOVERABLE-ONLY
        (
            PaymentRefusalDetail::KeyPayloadMismatch,
            PaymentRefusalDetailKind::KeyPayloadMismatch,
            [true, true, false, false],
        ),
        // BRANCH-REFUSAL-ADMITS-SETTLED-POST-EFFECT-ONLY
        (
            PaymentRefusalDetail::AlreadyClaimedSingleUseOutput,
            PaymentRefusalDetailKind::AlreadyClaimedSingleUseOutput,
            [false, false, true, false],
        ),
        // BRANCH-REFUSAL-ADMITS-RECOVERABLE-ONLY
        (
            PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroPaymentAmount),
            PaymentRefusalDetailKind::Declaration,
            [true, true, false, false],
        ),
    ];

    // Act
    let observed: Vec<(PaymentRefusalDetailKind, [bool; 4], [bool; 4])> = cases
        .iter()
        .map(|(detail, _, _)| {
            let kind = detail.kind();
            let detail_matrix =
                PaymentDisposition::ALL.map(|disposition| detail.admits_disposition(disposition));
            let kind_matrix =
                PaymentDisposition::ALL.map(|disposition| kind.admits_disposition(disposition));
            (kind, detail_matrix, kind_matrix)
        })
        .collect();

    // Assert
    for ((_, expected_kind, expected_matrix), (actual_kind, detail_matrix, kind_matrix)) in
        cases.iter().zip(observed.iter())
    {
        assert_eq!(actual_kind, expected_kind, "{expected_kind:?}");
        assert_eq!(detail_matrix, expected_matrix, "{expected_kind:?}");
        assert_eq!(kind_matrix, expected_matrix, "{expected_kind:?}");
    }
} // refusal_detail_kind_projects_every_variant_and_enforces_disposition_matrix

/// Covers: LC-05, RO-02, XA-04, BRANCH-MEMBER-ERROR-UNCONSUMED-DISALLOWED
/// Contract: PaymentError::try_from_member_source refuses attaching unconsumed single-use inputs to SettledPostEffectFailure or AmbiguousInFlightFailure and returns the exact moved UnconsumedPaymentInputs inside PaymentErrorConstructionError.
/// Arrange: built PaymentMemberErrorParams with SettledPostEffectFailure and AmbiguousInFlightFailure each carrying Some(UnconsumedPaymentInputs).
/// Act: invoke PaymentError::try_from_member_source on each case and extract unconsumed inputs from the returned construction error.
/// Assert: both calls return exact DisallowedUnconsumedInputs construction errors matching build_payment_error_construction_error and preserve the exact UnconsumedPaymentInputs by move.
#[test]
fn try_from_member_source_refuses_unconsumed_inputs_on_post_effect_and_in_flight_dispositions() {
    // Arrange
    let dispositions = [
        PaymentDisposition::SettledPostEffectFailure,
        PaymentDisposition::AmbiguousInFlightFailure,
    ];
    let expected_inputs = build_unconsumed_payment_inputs(
        UnconsumedPaymentInputsConstructorParamsOverrides::default(),
    );

    // Act
    let results: Vec<_> = dispositions
        .into_iter()
        .map(|disposition| {
            let params = build_payment_member_error_params(PaymentMemberErrorParamsOverrides {
                disposition: Some(disposition),
                unconsumed_inputs: Some(Some(build_unconsumed_payment_inputs(
                    UnconsumedPaymentInputsConstructorParamsOverrides::default(),
                ))),
                ..PaymentMemberErrorParamsOverrides::default()
            });
            (disposition, PaymentError::try_from_member_source(params))
        })
        .collect();

    // Assert
    for (disposition, result) in results {
        let err = result.expect_err("post-effect and in-flight member errors must refuse inputs");
        let expected_err =
            build_payment_error_construction_error(PaymentErrorConstructionErrorOverrides {
                kind: Some(
                    PaymentErrorConstructionFailureKind::DisallowedUnconsumedInputs { disposition },
                ),
                unconsumed_inputs: Some(Some(build_unconsumed_payment_inputs(
                    UnconsumedPaymentInputsConstructorParamsOverrides::default(),
                ))),
            });
        assert_eq!(err, expected_err, "{disposition:?}");
        assert_eq!(
            err.kind(),
            PaymentErrorConstructionFailureKind::DisallowedUnconsumedInputs { disposition },
            "{disposition:?}"
        );
        let recovered = err
            .into_unconsumed_inputs()
            .expect("refused construction must return moved unconsumed inputs intact");
        assert_eq!(recovered, expected_inputs, "{disposition:?}");
    }
} // try_from_member_source_refuses_unconsumed_inputs_on_post_effect_and_in_flight_dispositions

/// Covers: LC-05, LC-10, RO-02, XA-04, BS28, BRANCH-MEMBER-ERROR-VALID
/// Contract: PaymentError::try_from_member_source admits ValueRefusal and PreEffectFailure with Some or None unconsumed inputs and admits SettledPostEffectFailure and AmbiguousInFlightFailure with None, moving source and unconsumed inputs unchanged.
/// Arrange: five valid (disposition, has_inputs) cases built via build_payment_member_error_params carrying a StubPaymentMemberError for ContractAsset ReleaseOnDelivery.
/// Act: construct each PaymentError via try_from_member_source, inspect disposition and downcast_member_source, and extract unconsumed inputs.
/// Assert: every case returns Ok(PaymentError) preserving disposition, exact StubPaymentMemberError downcast, and exact moved UnconsumedPaymentInputs presence and value.
#[test]
fn try_from_member_source_admits_recoverable_and_inputless_post_effect_member_errors() {
    // Arrange
    let cases = [
        (PaymentDisposition::ValueRefusal, true),
        (PaymentDisposition::PreEffectFailure, true),
        (PaymentDisposition::PreEffectFailure, false),
        (PaymentDisposition::SettledPostEffectFailure, false),
        (PaymentDisposition::AmbiguousInFlightFailure, false),
    ];
    let expected_stub = build_stub_payment_member_error(StubPaymentMemberErrorOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        operation_kind: Some(PaymentOperationKind::ReleaseOnDelivery),
        detail: Some("contract asset balance shortfall".to_owned()),
    });

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(disposition, with_inputs)| {
            let unconsumed_inputs = if with_inputs {
                Some(build_unconsumed_payment_inputs(
                    UnconsumedPaymentInputsConstructorParamsOverrides::default(),
                ))
            } else {
                None
            };
            let params = build_payment_member_error_params(PaymentMemberErrorParamsOverrides {
                disposition: Some(disposition),
                member_id: Some(Some(PaymentIdentifier::ContractAsset)),
                operation_kind: Some(Some(PaymentOperationKind::ReleaseOnDelivery)),
                source: Some(Box::new(expected_stub.clone())),
                unconsumed_inputs: Some(unconsumed_inputs),
                ..PaymentMemberErrorParamsOverrides::default()
            });
            (
                disposition,
                with_inputs,
                PaymentError::try_from_member_source(params),
            )
        })
        .collect();

    // Assert
    for (disposition, with_inputs, result) in results {
        let error = result.expect("valid member source combination must succeed");
        let case = format!("{disposition:?} with_inputs={with_inputs}");
        assert_eq!(error.disposition(), disposition, "{case}");
        assert_eq!(
            error.downcast_member_source::<StubPaymentMemberError>(),
            Some(&expected_stub),
            "{case}"
        );
        assert_eq!(error.has_unconsumed_inputs(), with_inputs, "{case}");
        let recovered = error.into_unconsumed_inputs();
        if with_inputs {
            assert_eq!(
                recovered,
                Some(build_unconsumed_payment_inputs(
                    UnconsumedPaymentInputsConstructorParamsOverrides::default(),
                )),
                "{case}"
            );
        } else {
            assert_eq!(recovered, None, "{case}");
        }
    }
} // try_from_member_source_admits_recoverable_and_inputless_post_effect_member_errors

/// Covers: LC-05, LC-10, RO-02, BS28, BRANCH-REFUSAL-ERROR-INCOMPATIBLE-DISPOSITION
/// Contract: PaymentError::try_from_refusal_detail refuses incompatible (disposition, detail) pairs before constructing PaymentError while preserving any moved UnconsumedPaymentInputs inside PaymentErrorConstructionError.
/// Arrange: six incompatible (disposition, detail, with_inputs) cases spanning UnselectedIdentifier, LiveLeaseConflict, ReplayedFailure, AlreadyClaimedSingleUseOutput, Declaration, and KeyPayloadMismatch.
/// Act: invoke PaymentError::try_from_refusal_detail on each case and recover unconsumed inputs from the returned construction error.
/// Assert: every case returns exact IncompatibleDispositionForDetail matching build_payment_error_construction_error and returns any supplied UnconsumedPaymentInputs intact by move.
#[test]
fn try_from_refusal_detail_refuses_incompatible_dispositions_preserving_unconsumed_inputs() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            PaymentDisposition::ValueRefusal,
            PaymentRefusalDetail::UnselectedIdentifier {
                identifier: PaymentIdentifier::Native,
            },
            true,
        ),
        (
            PaymentDisposition::SettledPostEffectFailure,
            PaymentRefusalDetail::LiveLeaseConflict,
            true,
        ),
        (
            PaymentDisposition::PreEffectFailure,
            PaymentRefusalDetail::ReplayedFailure { outcome },
            true,
        ),
        (
            PaymentDisposition::AmbiguousInFlightFailure,
            PaymentRefusalDetail::AlreadyClaimedSingleUseOutput,
            false,
        ),
        (
            PaymentDisposition::SettledPostEffectFailure,
            PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroPaymentAmount),
            true,
        ),
        (
            PaymentDisposition::AmbiguousInFlightFailure,
            PaymentRefusalDetail::KeyPayloadMismatch,
            false,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(disposition, detail, with_inputs)| {
            let detail_kind = detail.kind();
            let unconsumed_inputs = if with_inputs {
                Some(build_unconsumed_payment_inputs(
                    UnconsumedPaymentInputsConstructorParamsOverrides::default(),
                ))
            } else {
                None
            };
            let params = build_payment_refusal_error_params(PaymentRefusalErrorParamsOverrides {
                disposition: Some(disposition),
                detail: Some(detail),
                unconsumed_inputs: Some(unconsumed_inputs),
                ..PaymentRefusalErrorParamsOverrides::default()
            });
            (
                disposition,
                detail_kind,
                with_inputs,
                PaymentError::try_from_refusal_detail(params),
            )
        })
        .collect();

    // Assert
    for (disposition, detail_kind, with_inputs, result) in results {
        let err = result.expect_err("incompatible (disposition, detail) pair must be refused");
        let expected_inputs_opt = if with_inputs {
            Some(build_unconsumed_payment_inputs(
                UnconsumedPaymentInputsConstructorParamsOverrides::default(),
            ))
        } else {
            None
        };
        let expected_err =
            build_payment_error_construction_error(PaymentErrorConstructionErrorOverrides {
                kind: Some(
                    PaymentErrorConstructionFailureKind::IncompatibleDispositionForDetail {
                        disposition,
                        detail_kind,
                    },
                ),
                unconsumed_inputs: Some(if with_inputs {
                    Some(build_unconsumed_payment_inputs(
                        UnconsumedPaymentInputsConstructorParamsOverrides::default(),
                    ))
                } else {
                    None
                }),
            });
        assert_eq!(err, expected_err, "{disposition:?} {detail_kind:?}");
        assert_eq!(
            err.into_unconsumed_inputs(),
            expected_inputs_opt,
            "{disposition:?} {detail_kind:?}"
        );
    }
} // try_from_refusal_detail_refuses_incompatible_dispositions_preserving_unconsumed_inputs

/// Covers: LC-05, LC-10, XA-04, BRANCH-REFUSAL-ERROR-UNCONSUMED-DISALLOWED
/// Contract: PaymentError::try_from_refusal_detail refuses attaching unconsumed single-use inputs when disposition is SettledPostEffectFailure or AmbiguousInFlightFailure even for compatible detail kinds, returning the moved inputs inside PaymentErrorConstructionError.
/// Arrange: four compatible post-effect/in-flight refusal cases (ReplayedFailure, AlreadyClaimedSingleUseOutput, settled ReceiptFormRefusal, in-flight ReceiptFormRefusal) each carrying Some(UnconsumedPaymentInputs).
/// Act: invoke PaymentError::try_from_refusal_detail on each case and recover unconsumed inputs from the construction error.
/// Assert: every case returns DisallowedUnconsumedInputs matching build_payment_error_construction_error and yields the exact moved UnconsumedPaymentInputs intact.
#[test]
fn try_from_refusal_detail_refuses_unconsumed_inputs_on_settled_and_in_flight_dispositions() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            PaymentDisposition::SettledPostEffectFailure,
            PaymentRefusalDetail::ReplayedFailure { outcome },
        ),
        (
            PaymentDisposition::SettledPostEffectFailure,
            PaymentRefusalDetail::AlreadyClaimedSingleUseOutput,
        ),
        (
            PaymentDisposition::SettledPostEffectFailure,
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::OutcomeEnvelope,
            },
        ),
        (
            PaymentDisposition::AmbiguousInFlightFailure,
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::OutputForm,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(disposition, detail)| {
            let detail_kind = detail.kind();
            let params = build_payment_refusal_error_params(PaymentRefusalErrorParamsOverrides {
                disposition: Some(disposition),
                detail: Some(detail),
                unconsumed_inputs: Some(Some(build_unconsumed_payment_inputs(
                    UnconsumedPaymentInputsConstructorParamsOverrides::default(),
                ))),
                ..PaymentRefusalErrorParamsOverrides::default()
            });
            (
                disposition,
                detail_kind,
                PaymentError::try_from_refusal_detail(params),
            )
        })
        .collect();

    // Assert
    for (disposition, detail_kind, result) in results {
        let err = result.expect_err("settled/in-flight refusal must refuse unconsumed inputs");
        let expected_err =
            build_payment_error_construction_error(PaymentErrorConstructionErrorOverrides {
                kind: Some(
                    PaymentErrorConstructionFailureKind::DisallowedUnconsumedInputs { disposition },
                ),
                unconsumed_inputs: Some(Some(build_unconsumed_payment_inputs(
                    UnconsumedPaymentInputsConstructorParamsOverrides::default(),
                ))),
            });
        assert_eq!(err, expected_err, "{disposition:?} {detail_kind:?}");
        assert_eq!(
            err.into_unconsumed_inputs(),
            Some(build_unconsumed_payment_inputs(
                UnconsumedPaymentInputsConstructorParamsOverrides::default(),
            )),
            "{disposition:?} {detail_kind:?}"
        );
    }
} // try_from_refusal_detail_refuses_unconsumed_inputs_on_settled_and_in_flight_dispositions

/// Covers: LC-05, LC-10, RO-02, XA-04, BS28, BRANCH-REFUSAL-ERROR-VALID
/// Contract: PaymentError::try_from_refusal_detail constructs PaymentError for every compatible (disposition, detail) pairing with valid unconsumed-input presence.
/// Arrange: valid table spanning ReceiptFormRefusal across all four dispositions, UnselectedIdentifier and LiveLeaseConflict on PreEffectFailure, KeyPayloadMismatch and Declaration on ValueRefusal and PreEffectFailure, and ReplayedFailure and AlreadyClaimedSingleUseOutput on SettledPostEffectFailure with None.
/// Act: construct PaymentError via try_from_refusal_detail on every case with ContractAsset, ReleaseOnDelivery, and a custom PaymentLockId context.
/// Assert: every case returns Ok(PaymentError) with matching disposition, member_id, operation_kind, lock_id, refusal_detail, refusal_detail_kind, has_unconsumed_inputs, and exact moved UnconsumedPaymentInputs.
#[test]
fn try_from_refusal_detail_admits_valid_combinations() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            PaymentDisposition::ValueRefusal,
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::InputForm,
            },
            true,
        ),
        (
            PaymentDisposition::PreEffectFailure,
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::SignedIntent,
            },
            false,
        ),
        (
            PaymentDisposition::SettledPostEffectFailure,
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::OutcomeEnvelope,
            },
            false,
        ),
        (
            PaymentDisposition::AmbiguousInFlightFailure,
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::OutputForm,
            },
            false,
        ),
        (
            PaymentDisposition::PreEffectFailure,
            PaymentRefusalDetail::UnselectedIdentifier {
                identifier: PaymentIdentifier::ContractAsset,
            },
            true,
        ),
        (
            PaymentDisposition::PreEffectFailure,
            PaymentRefusalDetail::LiveLeaseConflict,
            true,
        ),
        (
            PaymentDisposition::ValueRefusal,
            PaymentRefusalDetail::KeyPayloadMismatch,
            true,
        ),
        (
            PaymentDisposition::PreEffectFailure,
            PaymentRefusalDetail::KeyPayloadMismatch,
            false,
        ),
        (
            PaymentDisposition::ValueRefusal,
            PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroPaymentAmount),
            true,
        ),
        (
            PaymentDisposition::PreEffectFailure,
            PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroPaymentLockId),
            false,
        ),
        (
            PaymentDisposition::SettledPostEffectFailure,
            PaymentRefusalDetail::ReplayedFailure { outcome },
            false,
        ),
        (
            PaymentDisposition::SettledPostEffectFailure,
            PaymentRefusalDetail::AlreadyClaimedSingleUseOutput,
            false,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(disposition, detail, with_inputs)| {
            let expected_detail = detail.clone();
            let unconsumed_inputs = if with_inputs {
                Some(build_unconsumed_payment_inputs(
                    UnconsumedPaymentInputsConstructorParamsOverrides::default(),
                ))
            } else {
                None
            };
            let params = build_payment_refusal_error_params(PaymentRefusalErrorParamsOverrides {
                disposition: Some(disposition),
                member_id: Some(Some(PaymentIdentifier::ContractAsset)),
                operation_kind: Some(Some(PaymentOperationKind::ReleaseOnDelivery)),
                lock_id: Some(Some(build_payment_lock_id(
                    PaymentLockIdConstructorParamsOverrides {
                        bytes: Some([0x5A; 64]),
                    },
                ))),
                detail: Some(detail),
                unconsumed_inputs: Some(unconsumed_inputs),
            });
            (
                disposition,
                expected_detail,
                with_inputs,
                PaymentError::try_from_refusal_detail(params),
            )
        })
        .collect();

    // Assert
    for (disposition, expected_detail, with_inputs, result) in results {
        let error = result.expect("compatible refusal combination must construct PaymentError");
        let case = format!("{disposition:?} {:?}", expected_detail.kind());
        assert_eq!(error.disposition(), disposition, "{case}");
        assert_eq!(
            error.member_id(),
            Some(PaymentIdentifier::ContractAsset),
            "{case}"
        );
        assert_eq!(
            error.operation_kind(),
            Some(PaymentOperationKind::ReleaseOnDelivery),
            "{case}"
        );
        assert_eq!(
            error.lock_id(),
            Some(build_payment_lock_id(
                PaymentLockIdConstructorParamsOverrides {
                    bytes: Some([0x5A; 64]),
                }
            )),
            "{case}"
        );
        assert_eq!(error.refusal_detail(), Some(&expected_detail), "{case}");
        assert_eq!(
            error.refusal_detail_kind(),
            Some(expected_detail.kind()),
            "{case}"
        );
        assert_eq!(error.has_unconsumed_inputs(), with_inputs, "{case}");
        assert_eq!(
            error.into_unconsumed_inputs(),
            with_inputs.then(|| build_unconsumed_payment_inputs(
                UnconsumedPaymentInputsConstructorParamsOverrides::default(),
            )),
            "{case}"
        );
    }
} // try_from_refusal_detail_admits_valid_combinations
