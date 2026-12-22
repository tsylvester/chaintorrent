//! Unit tests proving outer `PartialEq`/`Eq` (opaque-source independence and test-mode single-use payload comparison) and construction-error traits for [`super`].

use std::error::Error;

use protocol_products::intent_and_voucher_forms::{
    EvmSignedIntentViewOverrides, IntentActionKind, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentView, build_evm_signed_intent_view,
    build_signed_intent_product,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    SubmissionFundingMode, SubmissionIdentifier, SubmissionPaymentClassForm,
    SubmissionSlotIdentifier,
};

use super::interface::{
    SubmissionDisposition, SubmissionErrorConstructionReason, SubmissionErrorDomain,
    SubmissionMemberErrorOutcome, SubmissionRecoveryAction, SubmissionRefusalDetail,
    TypedSubmissionRefusal, ValueRefusalRecoveryAction,
};
use super::mock::{
    SampleSubmissionMemberErrorOverrides, SubmissionErrorConstructionErrorOverrides,
    SubmissionErrorOverrides, SubmissionErrorRecoverySplitOverrides,
    TypedSubmissionRefusalErrorParamsOverrides, build_sample_submission_member_error,
    build_submission_error, build_submission_error_construction_error,
    build_submission_error_recovery_split, build_typed_submission_refusal_error_params,
};

/// Covers: XA-04, X33, BRANCH-ERROR-OUTER-EQUALITY
/// Contract: `PartialEq`/`Eq` on `SubmissionError`, `SubmissionMemberErrorOutcome`, `TypedSubmissionRefusal`, `TypedSubmissionRefusalErrorParams`, and `SubmissionErrorRecoverySplit` ignores opaque member sources, compares refusal details, and compares `SignedIntentProduct` via constant-time equality under `test-support`.
/// Arrange: pairs of `SubmissionError`, `SubmissionMemberErrorOutcome`, `TypedSubmissionRefusalErrorParams`, and `SubmissionErrorRecoverySplit` covering equal values (including distinct opaque member labels) and unequal counterfactuals (distinct refusal details, distinct `SignedIntentProduct` payloads sharing `EvmEip712`, and distinct split errors).
/// Act: evaluate `==` and `!=` across every pair.
/// Assert: member errors with distinct opaque labels compare equal, distinct refusal details and split errors compare unequal, and distinct `SignedIntentProduct` payloads compare unequal under `test-support`.
#[test]
fn outer_equality_ignores_opaque_source_and_checks_single_use_payloads_in_tests() {
    // Arrange
    let member_a = build_submission_error(SubmissionErrorOverrides {
        member_source: Some(Box::new(build_sample_submission_member_error(
            SampleSubmissionMemberErrorOverrides {
                label: Some("member-error-alpha".to_owned()),
            },
        ))),
        unconsumed_signed_intent: Some(Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                    EvmSignedIntentViewOverrides {
                        call_payload: Some(vec![1, 2, 3, 4]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let member_b = build_submission_error(SubmissionErrorOverrides {
        member_source: Some(Box::new(build_sample_submission_member_error(
            SampleSubmissionMemberErrorOverrides {
                label: Some("member-error-beta".to_owned()),
            },
        ))),
        unconsumed_signed_intent: Some(Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                    EvmSignedIntentViewOverrides {
                        call_payload: Some(vec![1, 2, 3, 4]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let member_diff_intent = build_submission_error(SubmissionErrorOverrides {
        member_source: Some(Box::new(build_sample_submission_member_error(
            SampleSubmissionMemberErrorOverrides {
                label: Some("member-error-alpha".to_owned()),
            },
        ))),
        unconsumed_signed_intent: Some(Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                    EvmSignedIntentViewOverrides {
                        call_payload: Some(vec![9, 9, 9, 9]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let refusal_a = build_submission_error(SubmissionErrorOverrides {
        refusal_detail: Some(SubmissionRefusalDetail::ReceiptFormRefusal {
            slot: SubmissionSlotIdentifier::SignedIntent,
        }),
        ..Default::default()
    });
    let refusal_b = build_submission_error(SubmissionErrorOverrides {
        refusal_detail: Some(SubmissionRefusalDetail::ReceiptFormRefusal {
            slot: SubmissionSlotIdentifier::TlsProfile,
        }),
        ..Default::default()
    });
    let outcome_a = SubmissionMemberErrorOutcome::ValueRefusal {
        recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
        unconsumed_signed_intent: Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                    EvmSignedIntentViewOverrides {
                        call_payload: Some(vec![7, 7]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )),
    };
    let outcome_b = SubmissionMemberErrorOutcome::ValueRefusal {
        recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
        unconsumed_signed_intent: Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                    EvmSignedIntentViewOverrides {
                        call_payload: Some(vec![7, 7]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )),
    };
    let outcome_diff = SubmissionMemberErrorOutcome::ValueRefusal {
        recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
        unconsumed_signed_intent: Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                    EvmSignedIntentViewOverrides {
                        call_payload: Some(vec![8, 8]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )),
    };
    let typed_refusal_a =
        build_typed_submission_refusal_error_params(TypedSubmissionRefusalErrorParamsOverrides {
            refusal: Some(TypedSubmissionRefusal::AlreadyClaimedSingleUseOutput {
                identifier: Some(SubmissionIdentifier::SelfFunded),
            }),
        });
    let typed_refusal_b =
        build_typed_submission_refusal_error_params(TypedSubmissionRefusalErrorParamsOverrides {
            refusal: Some(TypedSubmissionRefusal::AlreadyClaimedSingleUseOutput {
                identifier: Some(SubmissionIdentifier::SelfFunded),
            }),
        });
    let typed_refusal_diff =
        build_typed_submission_refusal_error_params(TypedSubmissionRefusalErrorParamsOverrides {
            refusal: Some(TypedSubmissionRefusal::AmbiguousLiveLeaseConflict {
                identifier: Some(SubmissionIdentifier::SelfFunded),
            }),
        });
    let split_a =
        build_submission_error_recovery_split(SubmissionErrorRecoverySplitOverrides::default());
    let split_b =
        build_submission_error_recovery_split(SubmissionErrorRecoverySplitOverrides::default());
    let split_diff_intent =
        build_submission_error_recovery_split(SubmissionErrorRecoverySplitOverrides {
            unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                        EvmSignedIntentViewOverrides {
                            call_payload: Some(vec![5, 5, 5]),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });
    let split_diff_error =
        build_submission_error_recovery_split(SubmissionErrorRecoverySplitOverrides {
            error_without_input: Some(build_submission_error(SubmissionErrorOverrides {
                refusal_detail: Some(SubmissionRefusalDetail::KeyPayloadMismatch),
                unconsumed_signed_intent: Some(None),
                ..Default::default()
            })),
            ..Default::default()
        });

    // Act
    let member_same = member_a == member_b;
    let member_diff = member_a != member_diff_intent;
    let member_vs_refusal = member_a != refusal_a;
    let refusal_diff = refusal_a != refusal_b;
    let outcome_same = outcome_a == outcome_b;
    let outcome_diff_cmp = outcome_a != outcome_diff;
    let typed_same = typed_refusal_a == typed_refusal_b;
    let typed_diff_cmp = typed_refusal_a != typed_refusal_diff;
    let split_same = split_a == split_b;
    let split_diff_intent_cmp = split_a != split_diff_intent;
    let split_diff_error_cmp = split_a != split_diff_error;

    // Assert
    assert!(member_same);
    assert!(member_diff);
    assert!(member_vs_refusal);
    assert!(refusal_diff);
    assert!(outcome_same);
    assert!(outcome_diff_cmp);
    assert!(typed_same);
    assert!(typed_diff_cmp);
    assert!(split_same);
    assert!(split_diff_intent_cmp);
    assert!(split_diff_error_cmp);
} // outer_equality_ignores_opaque_source_and_checks_single_use_payloads_in_tests

/// Covers: LC-13, LC07, RO-01, RO-02, XA-04, X33, BRANCH-CONSTRUCTION-ERROR-ACCESSORS-AND-TRAITS
/// Contract: `SubmissionErrorConstructionReason` formats all 9 variants without secrets and returns `None` from `Error::source`; `SubmissionErrorConstructionError` exposes `reason`, `unconsumed_signed_intent_form`, `into_unconsumed_signed_intent`, secret-free `Debug`/`Display`, `Error::source` returning `Some(&reason)`, and `PartialEq`/`Eq`.
/// Arrange: all 9 `SubmissionErrorConstructionReason` variants plus `SubmissionErrorConstructionError` instances built via `build_submission_error_construction_error` varying `reason`, intent presence, and intent payload.
/// Act: render `Display`/`Debug`, inspect `Error::source`, compare equality across reason and payload variations, inspect form descriptor, and extract the preserved `SignedIntentProduct`.
/// Assert: all 9 reasons format cleanly with `source() == None`, `SubmissionErrorConstructionError::source()` returns `Some(&reason)`, equality matches equal errors and distinguishes reasons, intent presence, and intent payloads, and extraction returns the moved intent.
#[test]
fn construction_reason_and_construction_error_traits_behave_as_specified() {
    // Arrange
    let reasons = [
        SubmissionErrorConstructionReason::UnknownIdentifierName {
            domain: SubmissionErrorDomain::Disposition,
            unrecognized_name: "bogus".to_owned(),
        },
        SubmissionErrorConstructionReason::SingleUseInputDisallowedForDisposition {
            disposition: SubmissionDisposition::SettledPostEffectFailure,
        },
        SubmissionErrorConstructionReason::RefusalDetailDispositionMismatch {
            detail: Box::new(SubmissionRefusalDetail::LiveLeaseConflict),
            disposition: SubmissionDisposition::ValueRefusal,
        },
        SubmissionErrorConstructionReason::RecoveryActionDispositionMismatch {
            recovery_action: SubmissionRecoveryAction::ReconcileInFlightSubmission,
            disposition: SubmissionDisposition::ValueRefusal,
        },
        SubmissionErrorConstructionReason::UnselectedIdentifierContextMismatch {
            expected_identifier: SubmissionIdentifier::Paymaster,
            actual_identifier: SubmissionIdentifier::Relayer,
        },
        SubmissionErrorConstructionReason::NonzeroPaidRefusalPolicyInvalid {
            funding_mode: SubmissionFundingMode::SelfFunded,
            payment_class: SubmissionPaymentClassForm::ZeroPricedFreePath,
        },
        SubmissionErrorConstructionReason::UnsponsorableActionIsSponsorable {
            action_kind: IntentActionKind::Grant,
        },
        SubmissionErrorConstructionReason::SponsorshipBudgetRefusalRequiresSponsoredMode {
            funding_mode: SubmissionFundingMode::SelfFunded,
        },
        SubmissionErrorConstructionReason::ReplayPolicyRefusalDisallowsIntentCounter {
            replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        },
    ];
    let err_a = build_submission_error_construction_error(
        SubmissionErrorConstructionErrorOverrides::default(),
    );
    let err_b = build_submission_error_construction_error(
        SubmissionErrorConstructionErrorOverrides::default(),
    );
    let err_no_intent =
        build_submission_error_construction_error(SubmissionErrorConstructionErrorOverrides {
            unconsumed_signed_intent: Some(None),
            ..Default::default()
        });
    let err_diff_reason =
        build_submission_error_construction_error(SubmissionErrorConstructionErrorOverrides {
            reason: Some(reasons[0].clone()),
            ..Default::default()
        });
    let err_diff_payload =
        build_submission_error_construction_error(SubmissionErrorConstructionErrorOverrides {
            unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                        EvmSignedIntentViewOverrides {
                            call_payload: Some(vec![0xFE, 0xED]),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());

    // Act
    let reason_texts: Vec<String> = reasons.iter().map(ToString::to_string).collect();
    let err_a_dbg = format!("{err_a:?}");
    let err_a_disp = err_a.to_string();
    let err_no_intent_disp = err_no_intent.to_string();
    let err_a_source = err_a
        .source()
        .and_then(|s| s.downcast_ref::<SubmissionErrorConstructionReason>())
        .cloned();
    let err_a_form = err_a.unconsumed_signed_intent_form();
    let same_eq = err_a == err_b;
    let extracted = err_a.into_unconsumed_signed_intent();

    // Assert
    for (reason, text) in reasons.iter().zip(reason_texts.iter()) {
        assert!(!text.is_empty());
        assert!(reason.source().is_none());
    }
    assert!(reason_texts[0].contains("disposition"));
    assert!(reason_texts[0].contains("bogus"));
    assert!(reason_texts[1].contains("settled_post_effect_failure"));
    assert!(reason_texts[2].contains("live_lease_conflict"));
    assert!(reason_texts[3].contains("reconcile_in_flight_submission"));
    assert!(reason_texts[4].contains("paymaster"));
    assert!(reason_texts[4].contains("relayer"));
    assert!(reason_texts[5].contains("self_funded"));
    assert!(reason_texts[6].contains("grant"));
    assert!(reason_texts[7].contains("self_funded"));
    assert!(reason_texts[8].contains("intent_counter"));

    assert_eq!(err_b.reason(), &reasons[1]);
    assert_eq!(err_a_source.as_ref(), Some(&reasons[1]));
    assert_eq!(err_a_form, Some(SignedIntentFormDescriptor::EvmEip712));
    assert!(err_a_dbg.contains("EvmEip712"));
    assert!(err_a_disp.contains("signed_intent_evm_eip712"));
    assert!(!err_no_intent_disp.contains("unconsumed_signed_intent="));
    assert!(same_eq);
    assert_ne!(err_b, err_no_intent);
    assert_ne!(err_b, err_diff_reason);
    assert_ne!(err_b, err_diff_payload);
    assert_eq!(extracted, Some(expected_intent));
} // construction_reason_and_construction_error_traits_behave_as_specified
