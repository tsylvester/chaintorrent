//! Unit tests covering inner-family lifts and infallible `SubmissionError` lifting for [`super`].

use std::error::Error;

use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsErrorCause, ChainFormsErrorParamsOverrides,
    ChainFormsFailureClassification, SampleChainFormsMemberErrorOverrides, build_chain_forms_error,
    build_sample_chain_forms_member_error,
};
use chain_port::error::{
    ChainCauseInput, ChainDisposition, ChainErrorOverrides, SampleChainMemberErrorOverrides,
    build_chain_error, build_sample_chain_member_error,
};
use clock_port::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberErrorOverrides, build_clock_error, build_synthetic_clock_member_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};
use signature_port::error::{
    SignatureDisposition, SignatureErrorCause, SignatureErrorConstructorParamsOverrides,
    build_signature_error,
};
use submission_port::declaration::{
    SubmissionFinalityMode, SubmissionIdentifier, SubmissionOperationKind,
};
use submission_port::error::{
    AmbiguousInFlightRecoveryAction, PreEffectRecoveryAction, SettledPostEffectRecoveryAction,
    SubmissionDisposition, SubmissionError, ValueRefusalRecoveryAction,
};

use crate::declaration::PaymasterDeclarationError;

use super::{
    PaymasterErrorBuildErrorOverrides, PaymasterErrorBuildReason, PaymasterErrorOutcome,
    PaymasterFromChainErrorParamsOverrides, PaymasterFromChainFormsErrorParamsOverrides,
    PaymasterFromClockErrorParamsOverrides, PaymasterFromIdempotencyStoreErrorParamsOverrides,
    PaymasterFromSignatureErrorParamsOverrides, PaymasterInnerFamily, PaymasterSubmissionError,
    PaymasterSubmissionErrorKind, PaymasterSubmissionErrorOverrides, PaymasterWireFaultKind,
    build_paymaster_error_build_error, build_paymaster_from_chain_error_params,
    build_paymaster_from_chain_forms_error_params, build_paymaster_from_clock_error_params,
    build_paymaster_from_idempotency_store_error_params,
    build_paymaster_from_signature_error_params, build_paymaster_submission_error,
};

// Covers: LC-13, XA-04, X33, BRANCH-PAYMASTER-ERROR-LIFT-INNER-PRE-EFFECT, BRANCH-PAYMASTER-ERROR-ACCESSORS-AND-INNER-BORROWS
// Contract: lifting pre-effect inner errors from all five declared inner families preserves each inner error unchanged, maps dispositions 1-to-1, and carries any unconsumed SignedIntentProduct by move.
// Arrange: pre-effect inner-family lift parameter structs for Clock, IdempotencyStore, Signature, ChainForms, and Chain.
// Act: invoke from_clock_error, from_idempotency_store_error, from_signature_error, from_chain_forms_error, and from_chain_error, then inspect inner borrows.
// Assert: each lift returns Ok with matching inner_family, Some(&inner) on the matching accessor, None on all non-matching accessors, and intact unconsumed SignedIntentProduct.
#[test]
fn inner_family_pre_effect_lifts_preserve_inner_errors_and_single_use_intent() {
    // Arrange
    let clock_params =
        build_paymaster_from_clock_error_params(PaymasterFromClockErrorParamsOverrides {
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                ..Default::default()
            })),
            ..Default::default()
        });
    let store_params = build_paymaster_from_idempotency_store_error_params(
        PaymasterFromIdempotencyStoreErrorParamsOverrides {
            source: Some(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides {
                    disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let sig_params =
        build_paymaster_from_signature_error_params(PaymasterFromSignatureErrorParamsOverrides {
            source: Some(build_signature_error(
                SignatureErrorConstructorParamsOverrides {
                    disposition: Some(SignatureDisposition::ValueRefusal),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let forms_params = build_paymaster_from_chain_forms_error_params(
        PaymasterFromChainFormsErrorParamsOverrides::default(),
    );
    let chain_params =
        build_paymaster_from_chain_error_params(PaymasterFromChainErrorParamsOverrides::default());

    // Act
    let clock_err = PaymasterSubmissionError::from_clock_error(clock_params);
    let store_err = PaymasterSubmissionError::from_idempotency_store_error(store_params);
    let sig_err = PaymasterSubmissionError::from_signature_error(sig_params);
    let forms_err = PaymasterSubmissionError::from_chain_forms_error(forms_params);
    let chain_err = PaymasterSubmissionError::from_chain_error(chain_params);

    // Assert
    let expected_clock_inner = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        ..Default::default()
    });
    assert_eq!(
        clock_err,
        Ok(build_paymaster_submission_error(
            PaymasterSubmissionErrorOverrides {
                kind: Some(PaymasterSubmissionErrorKind::Clock(Box::new(
                    build_clock_error(ClockErrorConstructorParamsOverrides {
                        disposition: Some(ClockDisposition::PreEffectFailure),
                        ..Default::default()
                    }),
                ))),
                outcome: Some(PaymasterErrorOutcome::PreEffectFailure {
                    recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                    unconsumed_signed_intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )),
                }),
                ..Default::default()
            },
        ))
    );
    if let Ok(err) = clock_err {
        assert_eq!(err.inner_family(), Some(PaymasterInnerFamily::Clock));
        assert_eq!(err.clock_error(), Some(&expected_clock_inner));
        assert!(err.declaration_error().is_none());
        assert!(err.idempotency_store_error().is_none());
        assert!(err.signature_error().is_none());
        assert!(err.chain_forms_error().is_none());
        assert!(err.chain_error().is_none());
    }
    let expected_store_inner = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
        ..Default::default()
    });
    assert_eq!(
        store_err,
        Ok(build_paymaster_submission_error(
            PaymasterSubmissionErrorOverrides {
                kind: Some(PaymasterSubmissionErrorKind::IdempotencyStore(Box::new(
                    build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                        ..Default::default()
                    }),
                ))),
                outcome: Some(PaymasterErrorOutcome::ValueRefusal {
                    recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                    unconsumed_signed_intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )),
                }),
                ..Default::default()
            },
        ))
    );
    if let Ok(err) = store_err {
        assert_eq!(
            err.inner_family(),
            Some(PaymasterInnerFamily::IdempotencyStore)
        );
        assert_eq!(err.idempotency_store_error(), Some(&expected_store_inner));
        assert!(err.clock_error().is_none());
    }
    let expected_sig_inner = build_signature_error(SignatureErrorConstructorParamsOverrides {
        disposition: Some(SignatureDisposition::ValueRefusal),
        ..Default::default()
    });
    if let Ok(err) = &sig_err {
        assert_eq!(err.inner_family(), Some(PaymasterInnerFamily::Signature));
        assert_eq!(err.signature_error(), Some(&expected_sig_inner));
    }
    assert_eq!(
        sig_err,
        Ok(build_paymaster_submission_error(
            PaymasterSubmissionErrorOverrides {
                kind: Some(PaymasterSubmissionErrorKind::Signature(Box::new(
                    expected_sig_inner,
                ))),
                outcome: Some(PaymasterErrorOutcome::ValueRefusal {
                    recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                    unconsumed_signed_intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )),
                }),
                ..Default::default()
            },
        ))
    );
    let expected_forms_inner = build_chain_forms_error(ChainFormsErrorParamsOverrides::default());
    if let Ok(err) = &forms_err {
        assert_eq!(err.inner_family(), Some(PaymasterInnerFamily::ChainForms));
        assert_eq!(err.chain_forms_error(), Some(&expected_forms_inner));
    }
    assert_eq!(
        forms_err,
        Ok(build_paymaster_submission_error(
            PaymasterSubmissionErrorOverrides {
                kind: Some(PaymasterSubmissionErrorKind::ChainForms(Box::new(
                    expected_forms_inner,
                ))),
                outcome: Some(PaymasterErrorOutcome::ValueRefusal {
                    recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                    unconsumed_signed_intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )),
                }),
                ..Default::default()
            },
        ))
    );
    let expected_chain_inner = build_chain_error(ChainErrorOverrides::default());
    if let Ok(err) = &chain_err {
        assert_eq!(err.inner_family(), Some(PaymasterInnerFamily::Chain));
        assert_eq!(err.chain_error(), Some(&expected_chain_inner));
    }
    assert_eq!(
        chain_err,
        Ok(build_paymaster_submission_error(
            PaymasterSubmissionErrorOverrides {
                kind: Some(PaymasterSubmissionErrorKind::Chain(Box::new(
                    expected_chain_inner,
                ))),
                outcome: Some(PaymasterErrorOutcome::ValueRefusal {
                    recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                    unconsumed_signed_intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )),
                }),
                ..Default::default()
            },
        ))
    );
}

// Covers: XA-04, X33, BRANCH-PAYMASTER-ERROR-LIFT-INNER-POST-EFFECT-WITHOUT-INPUT, BRANCH-PAYMASTER-ERROR-LIFT-INNER-POST-EFFECT-REFUSES-INPUT
// Contract: lifting SettledPostEffectFailure or AmbiguousInFlightFailure inner errors succeeds with unconsumed_signed_intent == None and refuses Some(SignedIntentProduct) while preserving the moved wrapper in PaymasterErrorBuildError.
// Arrange: settled and ambiguous inner errors across Clock, IdempotencyStore, Signature, ChainForms, and Chain with and without unconsumed_signed_intent.
// Act: lift each inner error via its explicit from_*_error constructor.
// Assert: None-input lifts succeed with has_unconsumed_signed_intent() == false; Some-input lifts return Err(SingleUseInputDisallowedForDisposition) with intact SignedIntentProduct.
#[test]
fn inner_family_post_effect_lifts_admit_none_and_refuse_single_use_input() {
    // Arrange
    let clock_settled_ok =
        build_paymaster_from_clock_error_params(PaymasterFromClockErrorParamsOverrides {
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::SettledPostEffectFailure),
                cause: Some(ClockErrorCause::from_member_error(
                    build_synthetic_clock_member_error(
                        SyntheticClockMemberErrorOverrides::default(),
                    ),
                )),
            })),
            unconsumed_signed_intent: Some(None),
            ..Default::default()
        });
    let clock_ambiguous_refused =
        build_paymaster_from_clock_error_params(PaymasterFromClockErrorParamsOverrides {
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                cause: Some(ClockErrorCause::from_member_error(
                    build_synthetic_clock_member_error(
                        SyntheticClockMemberErrorOverrides::default(),
                    ),
                )),
            })),
            ..Default::default()
        });
    let store_ambiguous_ok = build_paymaster_from_idempotency_store_error_params(
        PaymasterFromIdempotencyStoreErrorParamsOverrides {
            source: Some(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides {
                    disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
                    ..Default::default()
                },
            )),
            unconsumed_signed_intent: Some(None),
            ..Default::default()
        },
    );
    let sig_settled_ok =
        build_paymaster_from_signature_error_params(PaymasterFromSignatureErrorParamsOverrides {
            source: Some(build_signature_error(
                SignatureErrorConstructorParamsOverrides {
                    disposition: Some(SignatureDisposition::SettledPostEffectFailure),
                    cause: Some(SignatureErrorCause::MemberSource(Box::new(
                        PaymasterDeclarationError::UnsupportedFinalityMode {
                            finality_mode: SubmissionFinalityMode::Terminal,
                        },
                    ))),
                    unconsumed_signing_material: Some(None),
                    ..Default::default()
                },
            )),
            unconsumed_signed_intent: Some(None),
            ..Default::default()
        });
    let forms_settled_refused = build_paymaster_from_chain_forms_error_params(
        PaymasterFromChainFormsErrorParamsOverrides {
            source: Some(build_chain_forms_error(ChainFormsErrorParamsOverrides {
                classification: Some(ChainFormsFailureClassification::WithoutInputRecovery {
                    disposition: ChainFormsDisposition::SettledPostEffectFailure,
                    cause: ChainFormsErrorCause::from_member_error(
                        build_sample_chain_forms_member_error(
                            SampleChainFormsMemberErrorOverrides::default(),
                        ),
                    ),
                }),
                ..Default::default()
            })),
            ..Default::default()
        },
    );
    let chain_ambiguous_ok =
        build_paymaster_from_chain_error_params(PaymasterFromChainErrorParamsOverrides {
            source: Some(build_chain_error(ChainErrorOverrides {
                disposition: Some(ChainDisposition::AmbiguousInFlightFailure),
                cause: Some(ChainCauseInput::MemberSource(Box::new(
                    build_sample_chain_member_error(SampleChainMemberErrorOverrides::default()),
                ))),
                ..Default::default()
            })),
            unconsumed_signed_intent: Some(None),
            ..Default::default()
        });

    // Act
    let clock_ok = PaymasterSubmissionError::from_clock_error(clock_settled_ok);
    let clock_refused = PaymasterSubmissionError::from_clock_error(clock_ambiguous_refused);
    let store_ok = PaymasterSubmissionError::from_idempotency_store_error(store_ambiguous_ok);
    let sig_ok = PaymasterSubmissionError::from_signature_error(sig_settled_ok);
    let forms_refused = PaymasterSubmissionError::from_chain_forms_error(forms_settled_refused);
    let chain_ok = PaymasterSubmissionError::from_chain_error(chain_ambiguous_ok);

    // Assert
    assert_eq!(
        clock_ok,
        Ok(build_paymaster_submission_error(
            PaymasterSubmissionErrorOverrides {
                kind: Some(PaymasterSubmissionErrorKind::Clock(Box::new(
                    build_clock_error(ClockErrorConstructorParamsOverrides {
                        disposition: Some(ClockDisposition::SettledPostEffectFailure),
                        cause: Some(ClockErrorCause::from_member_error(
                            build_synthetic_clock_member_error(
                                SyntheticClockMemberErrorOverrides::default(),
                            ),
                        )),
                    }),
                ))),
                outcome: Some(PaymasterErrorOutcome::SettledPostEffectFailure {
                    recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
                }),
                ..Default::default()
            },
        ))
    );
    assert_eq!(
        clock_refused,
        Err(build_paymaster_error_build_error(
            PaymasterErrorBuildErrorOverrides {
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
        store_ok,
        Ok(build_paymaster_submission_error(
            PaymasterSubmissionErrorOverrides {
                kind: Some(PaymasterSubmissionErrorKind::IdempotencyStore(Box::new(
                    build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                        disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
                        ..Default::default()
                    }),
                ))),
                outcome: Some(PaymasterErrorOutcome::AmbiguousInFlightFailure {
                    recovery_action: AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
                }),
                ..Default::default()
            },
        ))
    );
    assert_eq!(
        sig_ok,
        Ok(build_paymaster_submission_error(
            PaymasterSubmissionErrorOverrides {
                kind: Some(PaymasterSubmissionErrorKind::Signature(Box::new(
                    build_signature_error(SignatureErrorConstructorParamsOverrides {
                        disposition: Some(SignatureDisposition::SettledPostEffectFailure),
                        cause: Some(SignatureErrorCause::MemberSource(Box::new(
                            PaymasterDeclarationError::UnsupportedFinalityMode {
                                finality_mode: SubmissionFinalityMode::Terminal,
                            },
                        ))),
                        unconsumed_signing_material: Some(None),
                        ..Default::default()
                    }),
                ))),
                outcome: Some(PaymasterErrorOutcome::SettledPostEffectFailure {
                    recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
                }),
                ..Default::default()
            },
        ))
    );
    assert_eq!(
        forms_refused,
        Err(build_paymaster_error_build_error(Default::default()))
    );
    assert_eq!(
        chain_ok,
        Ok(build_paymaster_submission_error(
            PaymasterSubmissionErrorOverrides {
                kind: Some(PaymasterSubmissionErrorKind::Chain(Box::new(
                    build_chain_error(ChainErrorOverrides {
                        disposition: Some(ChainDisposition::AmbiguousInFlightFailure),
                        cause: Some(ChainCauseInput::MemberSource(Box::new(
                            build_sample_chain_member_error(
                                SampleChainMemberErrorOverrides::default(),
                            ),
                        ))),
                        ..Default::default()
                    }),
                ))),
                outcome: Some(PaymasterErrorOutcome::AmbiguousInFlightFailure {
                    recovery_action: AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
                }),
                ..Default::default()
            },
        ))
    );
}

// Covers: LC-13, RO-01, XA-04, X33, BRANCH-PAYMASTER-ERROR-LIFT-TO-SUBMISSION-ERROR
// Contract: into_submission_error and From<PaymasterSubmissionError> for SubmissionError lift all four outcomes infallibly under SubmissionIdentifier::Paymaster with intact downcast_member_source, Error::source chain, and single-use SignedIntentProduct recovery.
// Arrange: four PaymasterSubmissionError instances covering ValueRefusal (with intent), PreEffectFailure (with intent and inner ClockError), SettledPostEffectFailure, and AmbiguousInFlightFailure.
// Act: lift via into_submission_error and SubmissionError::from, downcast member source, inspect source() chain, and extract unconsumed SignedIntentProduct.
// Assert: identifier == Some(Paymaster), downcast recovers &PaymasterSubmissionError (with unconsumed intent split out), inner Error::source chain stays intact, and pre-effect intents are recovered by move.
#[test]
fn into_submission_error_lifts_all_four_arms_with_downcast_and_single_use_recovery() {
    // Arrange
    let value_err = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
        outcome: Some(PaymasterErrorOutcome::ValueRefusal {
            recovery_action: ValueRefusalRecoveryAction::FundSelfFundedRoute,
            unconsumed_signed_intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            )),
        }),
        ..Default::default()
    });
    let pre_effect_clock = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
        kind: Some(PaymasterSubmissionErrorKind::Clock(Box::new(
            build_clock_error(ClockErrorConstructorParamsOverrides::default()),
        ))),
        outcome: Some(PaymasterErrorOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
            unconsumed_signed_intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            )),
        }),
        ..Default::default()
    });
    let settled_err = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
        outcome: Some(PaymasterErrorOutcome::SettledPostEffectFailure {
            recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
        }),
        ..Default::default()
    });
    let ambiguous_err = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
        kind: Some(PaymasterSubmissionErrorKind::WireTransport {
            fault: PaymasterWireFaultKind::AmbiguousBroadcastOutcome,
            http_status: None,
            response_bytes: None,
        }),
        outcome: Some(PaymasterErrorOutcome::AmbiguousInFlightFailure {
            recovery_action: AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
        }),
        ..Default::default()
    });

    // Act
    let lifted_value = value_err.into_submission_error();
    let lifted_pre = SubmissionError::from(pre_effect_clock);
    let lifted_settled = settled_err.into_submission_error();
    let lifted_ambiguous = ambiguous_err.into_submission_error();

    // Assert
    let expected_value_inner =
        build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
            outcome: Some(PaymasterErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::FundSelfFundedRoute,
                unconsumed_signed_intent: None,
            }),
            ..Default::default()
        });
    assert_eq!(
        lifted_value.identifier(),
        Some(SubmissionIdentifier::Paymaster)
    );
    assert_eq!(
        lifted_value.disposition(),
        SubmissionDisposition::ValueRefusal
    );
    assert_eq!(
        lifted_value.downcast_member_source::<PaymasterSubmissionError>(),
        Some(&expected_value_inner)
    );
    assert_eq!(
        lifted_value.into_unconsumed_signed_intent(),
        Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides::default(),
        ))
    );

    let expected_pre_inner = build_paymaster_submission_error(PaymasterSubmissionErrorOverrides {
        kind: Some(PaymasterSubmissionErrorKind::Clock(Box::new(
            build_clock_error(ClockErrorConstructorParamsOverrides::default()),
        ))),
        outcome: Some(PaymasterErrorOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
            unconsumed_signed_intent: None,
        }),
        ..Default::default()
    });
    assert_eq!(
        lifted_pre.identifier(),
        Some(SubmissionIdentifier::Paymaster)
    );
    assert_eq!(
        lifted_pre.disposition(),
        SubmissionDisposition::PreEffectFailure
    );
    assert_eq!(
        lifted_pre.downcast_member_source::<PaymasterSubmissionError>(),
        Some(&expected_pre_inner)
    );
    if let Some(inner) = lifted_pre.downcast_member_source::<PaymasterSubmissionError>() {
        assert_eq!(inner.operation(), SubmissionOperationKind::SubmitIntent);
        assert_eq!(
            inner.kind().inner_family(),
            Some(PaymasterInnerFamily::Clock)
        );
        assert!(inner.source().is_some());
    }
    assert_eq!(
        lifted_pre.into_unconsumed_signed_intent(),
        Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides::default(),
        ))
    );

    assert_eq!(
        lifted_settled.identifier(),
        Some(SubmissionIdentifier::Paymaster)
    );
    assert_eq!(
        lifted_settled.disposition(),
        SubmissionDisposition::SettledPostEffectFailure
    );
    assert!(!lifted_settled.has_unconsumed_signed_intent());

    assert_eq!(
        lifted_ambiguous.identifier(),
        Some(SubmissionIdentifier::Paymaster)
    );
    assert_eq!(
        lifted_ambiguous.disposition(),
        SubmissionDisposition::AmbiguousInFlightFailure
    );
    assert!(!lifted_ambiguous.has_unconsumed_signed_intent());
}
