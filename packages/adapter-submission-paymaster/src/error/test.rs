//! Unit tests covering `PaymasterSubmissionErrorKind` classification, `from_typed`, and `try_new` for [`super`].

use chain_forms_port::error::{ChainFormsErrorParamsOverrides, build_chain_forms_error};
use chain_port::error::{ChainErrorOverrides, build_chain_error};
use clock_port::error::{ClockErrorConstructorParamsOverrides, build_clock_error};
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, build_signed_intent_product,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use signature_port::error::{SignatureErrorConstructorParamsOverrides, build_signature_error};
use submission_port::declaration::{
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionOperationKind,
    SubmissionPaymentClassForm,
};
use submission_port::error::{
    AmbiguousInFlightRecoveryAction, PreEffectRecoveryAction, SettledPostEffectRecoveryAction,
    SubmissionDisposition, SubmissionRecoveryAction, ValueRefusalRecoveryAction,
};

use crate::declaration::PaymasterDeclarationError;

use super::{
    PaymasterErrorBuildReason, PaymasterErrorOutcome, PaymasterFailureCategory,
    PaymasterInnerFamily, PaymasterSponsorshipPolicyFault, PaymasterSubmissionError,
    PaymasterSubmissionErrorKind, PaymasterSubmissionErrorParamsOverrides, PaymasterWireFaultKind,
    TypedPaymasterSubmissionErrorParams, TypedPaymasterSubmissionErrorParamsOverrides,
    build_paymaster_error_build_error, build_paymaster_submission_error_params,
    build_typed_paymaster_submission_error_params,
};

// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-PAYMASTER-ERROR-KIND-CATEGORY-AND-INNER-FAMILY
// Contract: PaymasterSubmissionErrorKind::category and inner_family map all nine closed variants exhaustively to their exact PaymasterFailureCategory and Option<PaymasterInnerFamily>.
// Arrange: one instance of every PaymasterSubmissionErrorKind variant.
// Act: evaluate category() and inner_family() on all nine variants.
// Assert: each variant yields its exact (PaymasterFailureCategory, Option<PaymasterInnerFamily>) pair.
#[test]
fn error_kind_maps_category_and_inner_family_exhaustively() {
    // Arrange
    let cases = [
        (
            PaymasterSubmissionErrorKind::Declaration(
                PaymasterDeclarationError::UnsupportedFinalityMode {
                    finality_mode: SubmissionFinalityMode::Terminal,
                },
            ),
            PaymasterFailureCategory::Declaration,
            None,
        ),
        (
            PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::UnsponsorableLockAction,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                action_kind: Some(IntentActionKind::Lock),
                chain_namespace: Some(Caip2ChainNamespace::Eip155),
            },
            PaymasterFailureCategory::SponsorshipPolicy,
            None,
        ),
        (
            PaymasterSubmissionErrorKind::TlsChannelRejected {
                expected_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                zero_rtt_detected: true,
            },
            PaymasterFailureCategory::TlsChannel,
            None,
        ),
        (
            PaymasterSubmissionErrorKind::WireTransport {
                fault: PaymasterWireFaultKind::HttpStatusRejected,
                http_status: Some(502_u16),
                response_bytes: Some(128_usize),
            },
            PaymasterFailureCategory::WireTransport,
            None,
        ),
        (
            PaymasterSubmissionErrorKind::Clock(Box::new(build_clock_error(
                ClockErrorConstructorParamsOverrides::default(),
            ))),
            PaymasterFailureCategory::InnerFamily,
            Some(PaymasterInnerFamily::Clock),
        ),
        (
            PaymasterSubmissionErrorKind::IdempotencyStore(Box::new(
                build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
            )),
            PaymasterFailureCategory::InnerFamily,
            Some(PaymasterInnerFamily::IdempotencyStore),
        ),
        (
            PaymasterSubmissionErrorKind::Signature(Box::new(build_signature_error(
                SignatureErrorConstructorParamsOverrides::default(),
            ))),
            PaymasterFailureCategory::InnerFamily,
            Some(PaymasterInnerFamily::Signature),
        ),
        (
            PaymasterSubmissionErrorKind::ChainForms(Box::new(build_chain_forms_error(
                ChainFormsErrorParamsOverrides::default(),
            ))),
            PaymasterFailureCategory::InnerFamily,
            Some(PaymasterInnerFamily::ChainForms),
        ),
        (
            PaymasterSubmissionErrorKind::Chain(Box::new(build_chain_error(
                ChainErrorOverrides::default(),
            ))),
            PaymasterFailureCategory::InnerFamily,
            Some(PaymasterInnerFamily::Chain),
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|(kind, _, _)| (kind.category(), kind.inner_family()))
        .collect();
    let expected: Vec<_> = cases.iter().map(|(_, cat, inner)| (*cat, *inner)).collect();

    // Assert
    assert_eq!(actual, expected);
}

// Covers: XA-04, X33, BRANCH-PAYMASTER-ERROR-FROM-TYPED-INFALLIBLE
// Contract: PaymasterSubmissionError::from_typed constructs valid errors infallibly across all four PaymasterErrorOutcome arms.
// Arrange: TypedPaymasterSubmissionErrorParams for ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
// Act: call PaymasterSubmissionError::from_typed on each arm.
// Assert: operation, disposition, recovery_action, and has_unconsumed_signed_intent match each arm identically.
#[test]
fn from_typed_constructs_all_four_outcome_arms_infallibly() {
    // Arrange
    let value_params = build_typed_paymaster_submission_error_params(
        TypedPaymasterSubmissionErrorParamsOverrides {
            operation: Some(SubmissionOperationKind::SubmitIntent),
            outcome: Some(PaymasterErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::FundSelfFundedRoute,
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            }),
            ..Default::default()
        },
    );
    let pre_effect_params = build_typed_paymaster_submission_error_params(
        TypedPaymasterSubmissionErrorParamsOverrides {
            operation: Some(SubmissionOperationKind::SubmitIntent),
            outcome: Some(PaymasterErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::QueueUntilSponsorshipReturns,
                unconsumed_signed_intent: None,
            }),
            ..Default::default()
        },
    );
    let settled_params = TypedPaymasterSubmissionErrorParams {
        operation: SubmissionOperationKind::FinalizeProvisional,
        kind: PaymasterSubmissionErrorKind::WireTransport {
            fault: PaymasterWireFaultKind::HttpStatusRejected,
            http_status: Some(409_u16),
            response_bytes: None,
        },
        outcome: PaymasterErrorOutcome::SettledPostEffectFailure {
            recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
        },
    };
    let ambiguous_params = TypedPaymasterSubmissionErrorParams {
        operation: SubmissionOperationKind::SubmitIntent,
        kind: PaymasterSubmissionErrorKind::WireTransport {
            fault: PaymasterWireFaultKind::AmbiguousBroadcastOutcome,
            http_status: None,
            response_bytes: None,
        },
        outcome: PaymasterErrorOutcome::AmbiguousInFlightFailure {
            recovery_action: AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
        },
    };

    // Act
    let value_err = PaymasterSubmissionError::from_typed(value_params);
    let pre_effect_err = PaymasterSubmissionError::from_typed(pre_effect_params);
    let settled_err = PaymasterSubmissionError::from_typed(settled_params);
    let ambiguous_err = PaymasterSubmissionError::from_typed(ambiguous_params);

    // Assert
    assert_eq!(value_err.operation(), SubmissionOperationKind::SubmitIntent);
    assert_eq!(value_err.disposition(), SubmissionDisposition::ValueRefusal);
    assert_eq!(
        value_err.recovery_action(),
        SubmissionRecoveryAction::FundSelfFundedRoute
    );
    assert!(value_err.has_unconsumed_signed_intent());
    assert_eq!(
        pre_effect_err.operation(),
        SubmissionOperationKind::SubmitIntent
    );
    assert_eq!(
        pre_effect_err.disposition(),
        SubmissionDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_effect_err.recovery_action(),
        SubmissionRecoveryAction::QueueUntilSponsorshipReturns
    );
    assert!(!pre_effect_err.has_unconsumed_signed_intent());
    assert_eq!(
        settled_err.operation(),
        SubmissionOperationKind::FinalizeProvisional
    );
    assert_eq!(
        settled_err.disposition(),
        SubmissionDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        settled_err.recovery_action(),
        SubmissionRecoveryAction::InspectObservedSettlement
    );
    assert!(!settled_err.has_unconsumed_signed_intent());
    assert_eq!(
        ambiguous_err.operation(),
        SubmissionOperationKind::SubmitIntent
    );
    assert_eq!(
        ambiguous_err.disposition(),
        SubmissionDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        ambiguous_err.recovery_action(),
        SubmissionRecoveryAction::ReconcileInFlightSubmission
    );
    assert!(!ambiguous_err.has_unconsumed_signed_intent());
}

// Covers: XA-04, X33, BRANCH-PAYMASTER-ERROR-TRY-NEW-SINGLE-USE-DISALLOWED, BRANCH-PAYMASTER-ERROR-TRY-NEW-RECOVERY-ACTION-MISMATCH, BRANCH-PAYMASTER-ERROR-TRY-NEW-VALID
// Contract: try_new refuses single-use input on SettledPostEffectFailure and AmbiguousInFlightFailure returning the moved SignedIntentProduct intact, refuses incompatible recovery actions, and admits valid combinations.
// Arrange: params for settled-with-input, ambiguous-with-input, mismatched recovery action with input, and valid combinations across all four dispositions.
// Act: invoke PaymasterSubmissionError::try_new on each case and extract preserved single-use intents from rejected build errors.
// Assert: rejected cases equal expected PaymasterErrorBuildError with intact SignedIntentProduct recovery, and valid cases return Ok matching from_typed.
#[test]
fn try_new_enforces_single_use_and_recovery_action_invariants() {
    // Arrange
    let settled_with_input =
        build_paymaster_submission_error_params(PaymasterSubmissionErrorParamsOverrides {
            disposition: Some(SubmissionDisposition::SettledPostEffectFailure),
            recovery_action: Some(SubmissionRecoveryAction::InspectObservedSettlement),
            unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let ambiguous_with_input =
        build_paymaster_submission_error_params(PaymasterSubmissionErrorParamsOverrides {
            disposition: Some(SubmissionDisposition::AmbiguousInFlightFailure),
            recovery_action: Some(SubmissionRecoveryAction::ReconcileInFlightSubmission),
            unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let mismatched_action =
        build_paymaster_submission_error_params(PaymasterSubmissionErrorParamsOverrides {
            disposition: Some(SubmissionDisposition::ValueRefusal),
            recovery_action: Some(SubmissionRecoveryAction::ReconcileInFlightSubmission),
            unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        });
    let valid_value =
        build_paymaster_submission_error_params(PaymasterSubmissionErrorParamsOverrides {
            disposition: Some(SubmissionDisposition::ValueRefusal),
            recovery_action: Some(SubmissionRecoveryAction::FundSelfFundedRoute),
            ..Default::default()
        });
    let valid_pre_effect =
        build_paymaster_submission_error_params(PaymasterSubmissionErrorParamsOverrides {
            disposition: Some(SubmissionDisposition::PreEffectFailure),
            recovery_action: Some(SubmissionRecoveryAction::AwaitActiveLeaseResolution),
            ..Default::default()
        });
    let valid_settled =
        build_paymaster_submission_error_params(PaymasterSubmissionErrorParamsOverrides {
            disposition: Some(SubmissionDisposition::SettledPostEffectFailure),
            recovery_action: Some(SubmissionRecoveryAction::InspectObservedSettlement),
            unconsumed_signed_intent: Some(None),
            ..Default::default()
        });
    let valid_ambiguous =
        build_paymaster_submission_error_params(PaymasterSubmissionErrorParamsOverrides {
            disposition: Some(SubmissionDisposition::AmbiguousInFlightFailure),
            recovery_action: Some(SubmissionRecoveryAction::ReconcileInFlightSubmission),
            unconsumed_signed_intent: Some(None),
            ..Default::default()
        });

    // Act
    let settled_res = PaymasterSubmissionError::try_new(settled_with_input);
    let ambiguous_res = PaymasterSubmissionError::try_new(ambiguous_with_input);
    let mismatch_res = PaymasterSubmissionError::try_new(mismatched_action);
    let ok_value = PaymasterSubmissionError::try_new(valid_value);
    let ok_pre = PaymasterSubmissionError::try_new(valid_pre_effect);
    let ok_settled = PaymasterSubmissionError::try_new(valid_settled);
    let ok_ambiguous = PaymasterSubmissionError::try_new(valid_ambiguous);

    // Assert
    assert_eq!(
        settled_res,
        Err(build_paymaster_error_build_error(Default::default()))
    );
    if let Err(build_err) = settled_res {
        assert_eq!(
            build_err.unconsumed_signed_intent_form(),
            Some(SignedIntentFormDescriptor::EvmEip712)
        );
        assert_eq!(
            build_err.into_unconsumed_signed_intent(),
            Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))
        );
    }
    assert_eq!(
        ambiguous_res,
        Err(build_paymaster_error_build_error(
            super::PaymasterErrorBuildErrorOverrides {
                reason: Some(
                    PaymasterErrorBuildReason::SingleUseInputDisallowedForDisposition {
                        disposition: SubmissionDisposition::AmbiguousInFlightFailure,
                    }
                ),
                ..Default::default()
            }
        ))
    );
    assert_eq!(
        mismatch_res,
        Err(build_paymaster_error_build_error(
            super::PaymasterErrorBuildErrorOverrides {
                reason: Some(
                    PaymasterErrorBuildReason::RecoveryActionDispositionMismatch {
                        recovery_action: SubmissionRecoveryAction::ReconcileInFlightSubmission,
                        disposition: SubmissionDisposition::ValueRefusal,
                    }
                ),
                ..Default::default()
            }
        ))
    );
    assert_eq!(
        ok_value,
        Ok(PaymasterSubmissionError::from_typed(
            build_typed_paymaster_submission_error_params(
                TypedPaymasterSubmissionErrorParamsOverrides {
                    outcome: Some(PaymasterErrorOutcome::ValueRefusal {
                        recovery_action: ValueRefusalRecoveryAction::FundSelfFundedRoute,
                        unconsumed_signed_intent: Some(build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        )),
                    }),
                    ..Default::default()
                },
            ),
        ))
    );
    assert_eq!(
        ok_pre,
        Ok(PaymasterSubmissionError::from_typed(
            build_typed_paymaster_submission_error_params(
                TypedPaymasterSubmissionErrorParamsOverrides {
                    outcome: Some(PaymasterErrorOutcome::PreEffectFailure {
                        recovery_action: PreEffectRecoveryAction::AwaitActiveLeaseResolution,
                        unconsumed_signed_intent: Some(build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        )),
                    }),
                    ..Default::default()
                },
            ),
        ))
    );
    assert_eq!(
        ok_settled,
        Ok(PaymasterSubmissionError::from_typed(
            build_typed_paymaster_submission_error_params(
                TypedPaymasterSubmissionErrorParamsOverrides {
                    outcome: Some(PaymasterErrorOutcome::SettledPostEffectFailure {
                        recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
                    }),
                    ..Default::default()
                },
            ),
        ))
    );
    assert_eq!(
        ok_ambiguous,
        Ok(PaymasterSubmissionError::from_typed(
            build_typed_paymaster_submission_error_params(
                TypedPaymasterSubmissionErrorParamsOverrides {
                    outcome: Some(PaymasterErrorOutcome::AmbiguousInFlightFailure {
                        recovery_action:
                            AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
                    }),
                    ..Default::default()
                },
            ),
        ))
    );
}
