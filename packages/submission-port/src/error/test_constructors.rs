//! Unit tests proving boundary fallible constructors (`SubmissionError::from_member_source` and `SubmissionError::from_refusal_detail`) for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_signed_intent_product,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use crate::declaration::{
    SubmissionDeclarationError, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionPaymentClassForm, SubmissionSlotIdentifier,
};

use super::interface::{
    SubmissionDisposition, SubmissionError, SubmissionErrorCauseKind,
    SubmissionErrorConstructionReason, SubmissionRecoveryAction, SubmissionRefusalDetail,
};
use super::mock::{
    SampleSubmissionMemberError, SampleSubmissionMemberErrorOverrides,
    SubmissionErrorConstructionErrorOverrides, SubmissionMemberErrorParamsOverrides,
    SubmissionRefusalErrorParamsOverrides, build_sample_submission_member_error,
    build_submission_error_construction_error, build_submission_member_error_params,
    build_submission_refusal_error_params,
};

/// Covers: XA-04, X33, BRANCH-MEMBER-ERROR-SINGLE-USE-DISALLOWED
/// Contract: `SubmissionError::from_member_source` refuses carrying an unconsumed `SignedIntentProduct` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`, returning the moved intent intact inside `SubmissionErrorConstructionError`.
/// Arrange: member-error params for `SettledPostEffectFailure` and `AmbiguousInFlightFailure` each carrying a freshly built `SignedIntentProduct`.
/// Act: call `SubmissionError::from_member_source` on both invalid parameter sets.
/// Assert: both return whole equal `Err(SubmissionErrorConstructionError)` with `SingleUseInputDisallowedForDisposition { disposition }` and the exact equal `SignedIntentProduct` recovered by move.
#[test]
fn from_member_source_refuses_single_use_intent_on_settled_or_ambiguous_dispositions() {
    // Arrange
    let disallowed = [
        SubmissionDisposition::SettledPostEffectFailure,
        SubmissionDisposition::AmbiguousInFlightFailure,
    ];

    for disposition in disallowed {
        let expected_intent =
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
        let expected_err =
            build_submission_error_construction_error(SubmissionErrorConstructionErrorOverrides {
                reason: Some(
                    SubmissionErrorConstructionReason::SingleUseInputDisallowedForDisposition {
                        disposition,
                    },
                ),
                unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                ))),
            });
        let params = build_submission_member_error_params(SubmissionMemberErrorParamsOverrides {
            disposition: Some(disposition),
            unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });

        // Act
        let result = SubmissionError::from_member_source(params);

        // Assert
        let err = result.expect_err("settled and ambiguous dispositions disallow single-use input");
        assert_eq!(err, expected_err);
        assert_eq!(
            err.unconsumed_signed_intent_form(),
            Some(SignedIntentFormDescriptor::EvmEip712)
        );
        assert_eq!(err.into_unconsumed_signed_intent(), Some(expected_intent));
    }
} // from_member_source_refuses_single_use_intent_on_settled_or_ambiguous_dispositions

/// Covers: XA-04, X33, BRANCH-MEMBER-ERROR-RECOVERY-ACTION-MISMATCH
/// Contract: `SubmissionError::from_member_source` refuses any `SubmissionRecoveryAction` incompatible with `params.disposition`, preserving any moved `SignedIntentProduct`.
/// Arrange: incompatible `(disposition, recovery_action)` pairs including `AmbiguousInFlightFailure` paired with `CorrectInputAndRetry` and `ValueRefusal` paired with `ReconcileInFlightSubmission` carrying a `SignedIntentProduct`.
/// Act: call `SubmissionError::from_member_source`.
/// Assert: returns whole equal `Err(SubmissionErrorConstructionError)` with `RecoveryActionDispositionMismatch { recovery_action, disposition }` and preserves any caller-supplied `SignedIntentProduct`.
#[test]
fn from_member_source_refuses_recovery_action_mismatch_and_preserves_intent() {
    // Arrange
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let expected_value_err =
        build_submission_error_construction_error(SubmissionErrorConstructionErrorOverrides {
            reason: Some(
                SubmissionErrorConstructionReason::RecoveryActionDispositionMismatch {
                    recovery_action: SubmissionRecoveryAction::ReconcileInFlightSubmission,
                    disposition: SubmissionDisposition::ValueRefusal,
                },
            ),
            unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
        });
    let expected_ambiguous_err =
        build_submission_error_construction_error(SubmissionErrorConstructionErrorOverrides {
            reason: Some(
                SubmissionErrorConstructionReason::RecoveryActionDispositionMismatch {
                    recovery_action: SubmissionRecoveryAction::CorrectInputAndRetry,
                    disposition: SubmissionDisposition::AmbiguousInFlightFailure,
                },
            ),
            unconsumed_signed_intent: Some(None),
        });
    let value_params = build_submission_member_error_params(SubmissionMemberErrorParamsOverrides {
        disposition: Some(SubmissionDisposition::ValueRefusal),
        recovery_action: Some(SubmissionRecoveryAction::ReconcileInFlightSubmission),
        unconsumed_signed_intent: Some(Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides::default(),
        ))),
        ..Default::default()
    });
    let ambiguous_params =
        build_submission_member_error_params(SubmissionMemberErrorParamsOverrides {
            disposition: Some(SubmissionDisposition::AmbiguousInFlightFailure),
            recovery_action: Some(SubmissionRecoveryAction::CorrectInputAndRetry),
            unconsumed_signed_intent: Some(None),
            ..Default::default()
        });

    // Act
    let value_err = SubmissionError::from_member_source(value_params)
        .expect_err("ValueRefusal must reject ReconcileInFlightSubmission");
    let ambiguous_err = SubmissionError::from_member_source(ambiguous_params)
        .expect_err("AmbiguousInFlightFailure must reject CorrectInputAndRetry");

    // Assert
    assert_eq!(value_err, expected_value_err);
    assert_eq!(
        value_err.into_unconsumed_signed_intent(),
        Some(expected_intent)
    );
    assert_eq!(ambiguous_err, expected_ambiguous_err);
    assert_eq!(ambiguous_err.into_unconsumed_signed_intent(), None);
} // from_member_source_refuses_recovery_action_mismatch_and_preserves_intent

/// Covers: XA-04, X33, BRANCH-MEMBER-ERROR-VALID
/// Contract: `SubmissionError::from_member_source` constructs `SubmissionError` carrying `Some(identifier)`, unchanged opaque `member_source`, and optional pre-effect `SignedIntentProduct`.
/// Arrange: valid `SubmissionMemberErrorParams` across all 4 `SubmissionDisposition` variants carrying distinct `SampleSubmissionMemberError` labels.
/// Act: call `SubmissionError::from_member_source` for each disposition.
/// Assert: every call returns `Ok(SubmissionError)` with matching disposition, identifier, recovery action, downcastable member source, and expected single-use recovery payload.
#[test]
fn from_member_source_constructs_valid_errors_across_all_dispositions() {
    // Arrange
    let cases = [
        (
            SubmissionDisposition::ValueRefusal,
            SubmissionIdentifier::Paymaster,
            SubmissionRecoveryAction::FundSelfFundedRoute,
            true,
        ),
        (
            SubmissionDisposition::PreEffectFailure,
            SubmissionIdentifier::Relayer,
            SubmissionRecoveryAction::QueueUntilSponsorshipReturns,
            true,
        ),
        (
            SubmissionDisposition::SettledPostEffectFailure,
            SubmissionIdentifier::SelfFunded,
            SubmissionRecoveryAction::InspectObservedSettlement,
            false,
        ),
        (
            SubmissionDisposition::AmbiguousInFlightFailure,
            SubmissionIdentifier::Relayer,
            SubmissionRecoveryAction::ReconcileInFlightSubmission,
            false,
        ),
    ];

    for (disposition, identifier, recovery_action, with_intent) in cases {
        let member = build_sample_submission_member_error(SampleSubmissionMemberErrorOverrides {
            label: Some(format!("adapter-{}", disposition.name())),
        });
        let expected_intent = with_intent.then(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
        });
        let params = build_submission_member_error_params(SubmissionMemberErrorParamsOverrides {
            disposition: Some(disposition),
            identifier: Some(identifier),
            recovery_action: Some(recovery_action),
            member_source: Some(Box::new(member.clone())),
            unconsumed_signed_intent: Some(with_intent.then(|| {
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
            })),
        });

        // Act
        let err = SubmissionError::from_member_source(params)
            .expect("valid member-source params construct SubmissionError");

        // Assert
        assert_eq!(err.disposition(), disposition);
        assert_eq!(err.identifier(), Some(identifier));
        assert_eq!(err.cause_kind(), SubmissionErrorCauseKind::MemberSource);
        assert_eq!(err.recovery_action(), recovery_action);
        assert_eq!(err.refusal_detail(), None);
        assert_eq!(
            err.downcast_member_source::<SampleSubmissionMemberError>(),
            Some(&member)
        );
        assert_eq!(err.has_unconsumed_signed_intent(), with_intent);
        assert_eq!(err.into_unconsumed_signed_intent(), expected_intent);
    }
} // from_member_source_constructs_valid_errors_across_all_dispositions

/// Covers: XA-04, X33, BRANCH-REFUSAL-ERROR-DISPOSITION-MISMATCH, BRANCH-REFUSAL-ERROR-SINGLE-USE-DISALLOWED
/// Contract: `SubmissionError::from_refusal_detail` refuses disallowed `(refusal_detail, disposition)` pairings and refuses single-use `SignedIntentProduct` attachment on settled or ambiguous refusal dispositions, returning the moved intent intact.
/// Arrange: `LiveLeaseConflict` paired with `ValueRefusal`, plus `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, and `AmbiguousInFlightFailure` `LiveLeaseConflict` each carrying an unconsumed `SignedIntentProduct`.
/// Act: invoke `SubmissionError::from_refusal_detail` on each invalid configuration.
/// Assert: returns whole equal `Err(SubmissionErrorConstructionError)` with `RefusalDetailDispositionMismatch` or `SingleUseInputDisallowedForDisposition` and yields the exact preserved `SignedIntentProduct`.
#[test]
fn from_refusal_detail_refuses_disposition_mismatch_and_disallowed_single_use_intent() {
    // Arrange
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let expected_mismatch_err =
        build_submission_error_construction_error(SubmissionErrorConstructionErrorOverrides {
            reason: Some(
                SubmissionErrorConstructionReason::RefusalDetailDispositionMismatch {
                    detail: Box::new(SubmissionRefusalDetail::LiveLeaseConflict),
                    disposition: SubmissionDisposition::ValueRefusal,
                },
            ),
            unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
        });
    let mismatch_params =
        build_submission_refusal_error_params(SubmissionRefusalErrorParamsOverrides {
            disposition: Some(SubmissionDisposition::ValueRefusal),
            refusal_detail: Some(SubmissionRefusalDetail::LiveLeaseConflict),
            unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let single_use_disallowed_params = [
        (
            SubmissionDisposition::SettledPostEffectFailure,
            build_submission_refusal_error_params(SubmissionRefusalErrorParamsOverrides {
                disposition: Some(SubmissionDisposition::SettledPostEffectFailure),
                refusal_detail: Some(SubmissionRefusalDetail::ReplayedFailure {
                    outcome: Box::new(build_observed_settlement_outcome(
                        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                    )),
                }),
                unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                ))),
                ..Default::default()
            }),
        ),
        (
            SubmissionDisposition::SettledPostEffectFailure,
            build_submission_refusal_error_params(SubmissionRefusalErrorParamsOverrides {
                disposition: Some(SubmissionDisposition::SettledPostEffectFailure),
                refusal_detail: Some(SubmissionRefusalDetail::AlreadyClaimedSingleUseOutput),
                unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                ))),
                ..Default::default()
            }),
        ),
        (
            SubmissionDisposition::AmbiguousInFlightFailure,
            build_submission_refusal_error_params(SubmissionRefusalErrorParamsOverrides {
                disposition: Some(SubmissionDisposition::AmbiguousInFlightFailure),
                refusal_detail: Some(SubmissionRefusalDetail::LiveLeaseConflict),
                unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                ))),
                ..Default::default()
            }),
        ),
    ];

    // Act
    let mismatch_err = SubmissionError::from_refusal_detail(mismatch_params)
        .expect_err("LiveLeaseConflict disallows ValueRefusal");
    let single_use_results: Vec<_> = single_use_disallowed_params
        .into_iter()
        .map(|(disposition, params)| {
            (
                disposition,
                SubmissionError::from_refusal_detail(params).expect_err(
                    "settled/ambiguous refusal must reject unconsumed SignedIntentProduct",
                ),
            )
        })
        .collect();

    // Assert
    assert_eq!(mismatch_err, expected_mismatch_err);
    assert_eq!(
        mismatch_err.into_unconsumed_signed_intent(),
        Some(expected_intent)
    );
    for (disposition, err) in single_use_results {
        let expected_err =
            build_submission_error_construction_error(SubmissionErrorConstructionErrorOverrides {
                reason: Some(
                    SubmissionErrorConstructionReason::SingleUseInputDisallowedForDisposition {
                        disposition,
                    },
                ),
                unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                ))),
            });
        let intent_copy =
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
        assert_eq!(err, expected_err);
        assert_eq!(err.into_unconsumed_signed_intent(), Some(intent_copy));
    }
} // from_refusal_detail_refuses_disposition_mismatch_and_disallowed_single_use_intent

/// Covers: LC-13, LC07, RO-01, RO-02, XA-04, X33, BRANCH-REFUSAL-ERROR-UNSELECTED-IDENTIFIER-MISMATCH, BRANCH-REFUSAL-ERROR-DOMAIN-POLICY-INVALID
/// Contract: `SubmissionError::from_refusal_detail` refuses contradictory `UnselectedIdentifier` context and contradictory submission-domain policy refusals while preserving any moved `SignedIntentProduct`.
/// Arrange: mismatched `UnselectedIdentifier` context, `NonzeroPaidSponsorshipRefused` with `ZeroPricedFreePath` and with `SelfFunded`, `UnsponsorableActionRefused` with sponsorable `Grant`, `SponsorshipBudgetOrQuotaRefused` with `SelfFunded`, and `ReplayPolicyRefused` with `IntentCounter`.
/// Act: invoke `SubmissionError::from_refusal_detail` for each invalid refusal detail carrying a `SignedIntentProduct`.
/// Assert: each fails with whole equal `Err(SubmissionErrorConstructionError)` for its exact `SubmissionErrorConstructionReason` variant and returns the preserved `SignedIntentProduct`.
#[test]
fn from_refusal_detail_refuses_unselected_mismatch_and_invalid_domain_policies() {
    // Arrange
    let cases = [
        (
            Some(SubmissionIdentifier::Relayer),
            SubmissionRefusalDetail::UnselectedIdentifier {
                identifier: SubmissionIdentifier::Paymaster,
            },
            SubmissionErrorConstructionReason::UnselectedIdentifierContextMismatch {
                expected_identifier: SubmissionIdentifier::Paymaster,
                actual_identifier: SubmissionIdentifier::Relayer,
            },
        ),
        (
            Some(SubmissionIdentifier::Paymaster),
            SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: SubmissionPaymentClassForm::ZeroPricedFreePath,
            },
            SubmissionErrorConstructionReason::NonzeroPaidRefusalPolicyInvalid {
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: SubmissionPaymentClassForm::ZeroPricedFreePath,
            },
        ),
        (
            Some(SubmissionIdentifier::SelfFunded),
            SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
                funding_mode: SubmissionFundingMode::SelfFunded,
                payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
            },
            SubmissionErrorConstructionReason::NonzeroPaidRefusalPolicyInvalid {
                funding_mode: SubmissionFundingMode::SelfFunded,
                payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
            },
        ),
        (
            Some(SubmissionIdentifier::Paymaster),
            SubmissionRefusalDetail::UnsponsorableActionRefused {
                action_kind: IntentActionKind::Grant,
            },
            SubmissionErrorConstructionReason::UnsponsorableActionIsSponsorable {
                action_kind: IntentActionKind::Grant,
            },
        ),
        (
            Some(SubmissionIdentifier::SelfFunded),
            SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused {
                funding_mode: SubmissionFundingMode::SelfFunded,
            },
            SubmissionErrorConstructionReason::SponsorshipBudgetRefusalRequiresSponsoredMode {
                funding_mode: SubmissionFundingMode::SelfFunded,
            },
        ),
        (
            Some(SubmissionIdentifier::SelfFunded),
            SubmissionRefusalDetail::ReplayPolicyRefused {
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            },
            SubmissionErrorConstructionReason::ReplayPolicyRefusalDisallowsIntentCounter {
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            },
        ),
    ];

    for (identifier, refusal_detail, expected_reason) in cases {
        let expected_intent =
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
        let expected_err =
            build_submission_error_construction_error(SubmissionErrorConstructionErrorOverrides {
                reason: Some(expected_reason),
                unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                ))),
            });
        let params = build_submission_refusal_error_params(SubmissionRefusalErrorParamsOverrides {
            disposition: Some(SubmissionDisposition::ValueRefusal),
            identifier: Some(identifier),
            refusal_detail: Some(refusal_detail),
            unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
        });

        // Act
        let err = SubmissionError::from_refusal_detail(params)
            .expect_err("contradictory context or policy detail must be refused");

        // Assert
        assert_eq!(err, expected_err);
        assert_eq!(err.into_unconsumed_signed_intent(), Some(expected_intent));
    }
} // from_refusal_detail_refuses_unselected_mismatch_and_invalid_domain_policies

/// Covers: LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33, BRANCH-REFUSAL-ERROR-VALID
/// Contract: `SubmissionError::from_refusal_detail` constructs `SubmissionError` with derived `recovery_action` across every valid `SubmissionRefusalDetail` variant (including unattributed and matched `UnselectedIdentifier`).
/// Arrange: all 12 valid `SubmissionRefusalDetail` variants plus unattributed `UnselectedIdentifier`.
/// Act: call `SubmissionError::from_refusal_detail` on each valid parameter set.
/// Assert: each returns `Ok(SubmissionError)` with `RefusalDetail` cause kind, exact detail borrow, independently stated expected `recovery_action`, and expected single-use intent presence.
#[test]
fn from_refusal_detail_constructs_valid_errors_for_all_twelve_details() {
    // Arrange
    let cases = [
        (
            SubmissionDisposition::ValueRefusal,
            Some(SubmissionIdentifier::SelfFunded),
            SubmissionRefusalDetail::ReceiptFormRefusal {
                slot: SubmissionSlotIdentifier::SignedIntent,
            },
            SubmissionRecoveryAction::CorrectInputAndRetry,
            true,
        ),
        (
            SubmissionDisposition::ValueRefusal,
            None,
            SubmissionRefusalDetail::UnselectedIdentifier {
                identifier: SubmissionIdentifier::Paymaster,
            },
            SubmissionRecoveryAction::CorrectInputAndRetry,
            true,
        ),
        (
            SubmissionDisposition::PreEffectFailure,
            Some(SubmissionIdentifier::Relayer),
            SubmissionRefusalDetail::UnselectedIdentifier {
                identifier: SubmissionIdentifier::Relayer,
            },
            SubmissionRecoveryAction::CorrectInputAndRetry,
            true,
        ),
        (
            SubmissionDisposition::SettledPostEffectFailure,
            Some(SubmissionIdentifier::SelfFunded),
            SubmissionRefusalDetail::ReplayedFailure {
                outcome: Box::new(build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                )),
            },
            SubmissionRecoveryAction::InspectObservedSettlement,
            false,
        ),
        (
            SubmissionDisposition::PreEffectFailure,
            None,
            SubmissionRefusalDetail::LiveLeaseConflict,
            SubmissionRecoveryAction::AwaitActiveLeaseResolution,
            true,
        ),
        (
            SubmissionDisposition::AmbiguousInFlightFailure,
            Some(SubmissionIdentifier::Relayer),
            SubmissionRefusalDetail::LiveLeaseConflict,
            SubmissionRecoveryAction::AwaitActiveLeaseResolution,
            false,
        ),
        (
            SubmissionDisposition::ValueRefusal,
            Some(SubmissionIdentifier::SelfFunded),
            SubmissionRefusalDetail::KeyPayloadMismatch,
            SubmissionRecoveryAction::UseFreshIdempotencyKey,
            true,
        ),
        (
            SubmissionDisposition::SettledPostEffectFailure,
            Some(SubmissionIdentifier::Paymaster),
            SubmissionRefusalDetail::AlreadyClaimedSingleUseOutput,
            SubmissionRecoveryAction::UseFreshIdempotencyKey,
            false,
        ),
        (
            SubmissionDisposition::ValueRefusal,
            Some(SubmissionIdentifier::Paymaster),
            SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: SubmissionPaymentClassForm::NonzeroPaidDigest,
            },
            SubmissionRecoveryAction::FundSelfFundedRoute,
            true,
        ),
        (
            SubmissionDisposition::ValueRefusal,
            Some(SubmissionIdentifier::Relayer),
            SubmissionRefusalDetail::UnsponsorableActionRefused {
                action_kind: IntentActionKind::Lock,
            },
            SubmissionRecoveryAction::FundSelfFundedRoute,
            true,
        ),
        (
            SubmissionDisposition::PreEffectFailure,
            Some(SubmissionIdentifier::Paymaster),
            SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused {
                funding_mode: SubmissionFundingMode::Sponsored,
            },
            SubmissionRecoveryAction::QueueUntilSponsorshipReturns,
            true,
        ),
        (
            SubmissionDisposition::ValueRefusal,
            Some(SubmissionIdentifier::SelfFunded),
            SubmissionRefusalDetail::ReplayPolicyRefused {
                replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
            },
            SubmissionRecoveryAction::CorrectInputAndRetry,
            true,
        ),
        (
            SubmissionDisposition::ValueRefusal,
            Some(SubmissionIdentifier::Relayer),
            SubmissionRefusalDetail::TlsProfileRefused {
                form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
            SubmissionRecoveryAction::CorrectInputAndRetry,
            true,
        ),
        (
            SubmissionDisposition::PreEffectFailure,
            None,
            SubmissionRefusalDetail::DeclarationValidation(Box::new(
                SubmissionDeclarationError::ZeroExpiryTimestamp,
            )),
            SubmissionRecoveryAction::CorrectInputAndRetry,
            true,
        ),
    ];

    for (disposition, identifier, detail, expected_action, expects_intent) in cases {
        let params = build_submission_refusal_error_params(SubmissionRefusalErrorParamsOverrides {
            disposition: Some(disposition),
            identifier: Some(identifier),
            refusal_detail: Some(detail.clone()),
            ..Default::default()
        });

        // Act
        let err = SubmissionError::from_refusal_detail(params)
            .expect("valid refusal detail params construct SubmissionError");

        // Assert
        assert_eq!(err.disposition(), disposition);
        assert_eq!(err.identifier(), identifier);
        assert_eq!(err.cause_kind(), SubmissionErrorCauseKind::RefusalDetail);
        assert_eq!(err.recovery_action(), expected_action);
        assert_eq!(err.refusal_detail(), Some(&detail));
        assert_eq!(err.has_unconsumed_signed_intent(), expects_intent);
    }
} // from_refusal_detail_constructs_valid_errors_for_all_twelve_details
