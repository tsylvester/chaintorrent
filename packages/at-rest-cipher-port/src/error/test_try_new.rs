//! Unit tests for [`super::AtRestCipherError::new`], [`super::AtRestCipherError::try_new`] validation, refusal reasons, and [`super::AtRestCipherErrorConstructorError`] unconsumed wrapper recovery.

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::declaration::{
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestCustodySubjectOverrides,
    AtRestPlaintextFormDescriptor, AtRestRecoverableInputOverrides, build_at_rest_custody_subject,
    build_at_rest_recoverable_input,
};

use super::{
    AtRestCipherCause, AtRestCipherDisposition, AtRestCipherError,
    AtRestCipherErrorConstructorErrorOverrides, AtRestCipherErrorConstructorParamsOverrides,
    AtRestCipherErrorNewParamsOverrides, AtRestCipherErrorValidationReason,
    AtRestCipherRefusalDetail, AtRestCipherTypedFailure, AtRestLiveRefusalDetail,
    AtRestPostEffectDisposition, AtRestPreEffectDisposition, AtRestReceiptSlot,
    AtRestRecoverableInputDescriptors, SampleAtRestMemberError, SampleAtRestMemberErrorOverrides,
    build_at_rest_cipher_error, build_at_rest_cipher_error_constructor_error,
    build_at_rest_cipher_error_constructor_params, build_at_rest_cipher_error_new_params,
    build_opaque_at_rest_member_source, build_sample_at_rest_member_error,
};

/// Covers: CR-07@v2, BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-WITH-RECOVERABLE-INPUT@v2
/// Contract: AtRestCipherError::try_new refuses recoverable inputs on ReplayedFailure over narrowed ObservedSettlementOutcome, returning the unconsumed single-use wrapper intact inside AtRestCipherErrorConstructorError.
/// Arrange: constructor params pairing ReplayedFailure over an ObservedSettlementOutcome with a move-only SignedIntent recoverable input.
/// Act: invoke AtRestCipherError::try_new and inspect unconsumed_input_descriptors and into_unconsumed_input on the returned constructor error.
/// Assert: constructor error equals the expected ReplayedFailureCannotCarryRecoverableInput error, projects CustodySubject(intent_form), and returns the single-use SignedIntent wrapper intact by move.
#[test]
fn try_new_refuses_replayed_failure_with_recoverable_input_and_returns_wrapper() {
    // Arrange
    let intent_form = AtRestPlaintextFormDescriptor::SignedIntent {
        intent_form: SignedIntentFormDescriptor::EvmEip712,
    };
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let params = build_at_rest_cipher_error_constructor_params(
        AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::ValueRefusal),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::ReplayedFailure {
                    outcome: observed_outcome,
                },
            )),
            recoverable_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    recoverable_input: None,
                    subject: Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(intent_form),
                        },
                    )),
                    pairwise_session_key: None,
                },
            ))),
            ..Default::default()
        },
    );
    let expected_recoverable = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
        recoverable_input: None,
        subject: Some(build_at_rest_custody_subject(
            AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(intent_form),
            },
        )),
        pairwise_session_key: None,
    });
    let expected_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(
                AtRestCipherErrorValidationReason::ReplayedFailureCannotCarryRecoverableInput,
            ),
            unconsumed_input: Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    recoverable_input: None,
                    subject: Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(intent_form),
                        },
                    )),
                    pairwise_session_key: None,
                },
            )),
        });

    // Act
    let actual_err = AtRestCipherError::try_new(params)
        .expect_err("ReplayedFailure carrying recoverable input must be refused");

    // Assert
    assert_eq!(actual_err, expected_err);
    assert_eq!(
        actual_err.reason(),
        &AtRestCipherErrorValidationReason::ReplayedFailureCannotCarryRecoverableInput
    );
    assert_eq!(
        actual_err.unconsumed_input_descriptors(),
        AtRestRecoverableInputDescriptors::CustodySubject(intent_form)
    );
    assert_eq!(actual_err.into_unconsumed_input(), expected_recoverable);
} // try_new_refuses_replayed_failure_with_recoverable_input_and_returns_wrapper

/// Covers: CR-07@v2, BRANCH-ERROR-TRY-NEW-DISPOSITION-FORBIDS-RECOVERABLE-INPUT@v2
/// Contract: AtRestCipherError::try_new refuses recoverable wrappers under SettledPostEffectFailure and AmbiguousInFlightFailure while returning each unconsumed single-use wrapper intact.
/// Arrange: table of SettledPostEffectFailure (AllocatedDeploymentId) and AmbiguousInFlightFailure (ClaimVoucher) constructor parameter rows paired with expected constructor errors and single-use wrappers.
/// Act: invoke AtRestCipherError::try_new for each row and inspect unconsumed_input_descriptors and into_unconsumed_input.
/// Assert: each call fails with RecoverableInputForbiddenForDisposition { disposition } matching whole-error equality, projects CustodySubject(form), and returns the single-use wrapper intact by move.
#[test]
fn try_new_refuses_recoverable_input_for_post_effect_and_ambiguous_dispositions() {
    // Arrange
    let deployment_form = AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
        deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let voucher_form = AtRestPlaintextFormDescriptor::ClaimVoucher {
        voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
    };
    let cases = [
        (
            "settled_post_effect_failure",
            AtRestCipherDisposition::SettledPostEffectFailure,
            deployment_form,
        ),
        (
            "ambiguous_in_flight_failure",
            AtRestCipherDisposition::AmbiguousInFlightFailure,
            voucher_form,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|&(label, disposition, form)| {
            let params = build_at_rest_cipher_error_constructor_params(
                AtRestCipherErrorConstructorParamsOverrides {
                    disposition: Some(disposition),
                    recoverable_input: Some(Some(build_at_rest_recoverable_input(
                        AtRestRecoverableInputOverrides {
                            recoverable_input: None,
                            subject: Some(build_at_rest_custody_subject(
                                AtRestCustodySubjectOverrides {
                                    subject: None,
                                    plaintext_form: Some(form),
                                },
                            )),
                            pairwise_session_key: None,
                        },
                    ))),
                    ..Default::default()
                },
            );
            (label, disposition, form, AtRestCipherError::try_new(params))
        })
        .collect();

    // Assert
    for (label, disposition, form, outcome) in outcomes {
        let actual_err = outcome.expect_err(label);
        let expected_reason =
            AtRestCipherErrorValidationReason::RecoverableInputForbiddenForDisposition {
                disposition,
            };
        let expected_err = build_at_rest_cipher_error_constructor_error(
            AtRestCipherErrorConstructorErrorOverrides {
                reason: Some(expected_reason.clone()),
                unconsumed_input: Some(build_at_rest_recoverable_input(
                    AtRestRecoverableInputOverrides {
                        recoverable_input: None,
                        subject: Some(build_at_rest_custody_subject(
                            AtRestCustodySubjectOverrides {
                                subject: None,
                                plaintext_form: Some(form),
                            },
                        )),
                        pairwise_session_key: None,
                    },
                )),
            },
        );
        assert_eq!(actual_err, expected_err, "{label}");
        assert_eq!(actual_err.reason(), &expected_reason, "{label}");
        assert_eq!(
            actual_err.unconsumed_input_descriptors(),
            AtRestRecoverableInputDescriptors::CustodySubject(form),
            "{label}"
        );
        assert_eq!(
            actual_err.into_unconsumed_input(),
            build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
                recoverable_input: None,
                subject: Some(build_at_rest_custody_subject(
                    AtRestCustodySubjectOverrides {
                        subject: None,
                        plaintext_form: Some(form),
                    },
                )),
                pairwise_session_key: None,
            }),
            "{label}"
        );
    }
} // try_new_refuses_recoverable_input_for_post_effect_and_ambiguous_dispositions

/// Covers: CR-07@v2, BRANCH-ERROR-TRY-NEW-VALID@v2
/// Contract: AtRestCipherError::try_new admits recoverable inputs under ValueRefusal and PreEffectFailure and None recoverable inputs across every disposition including ReplayedFailure over narrowed ObservedSettlementOutcome.
/// Arrange: PreEffectFailure MemberSource params carrying a single-use ClaimVoucher, and SettledPostEffectFailure ReplayedFailure params carrying an ObservedSettlementOutcome without recoverable input.
/// Act: invoke AtRestCipherError::try_new on both valid parameter sets.
/// Assert: both calls return Ok(AtRestCipherError) matching whole outer-plus-wrapper equality, downcast the boxed SampleAtRestMemberError by reference, and recover the unconsumed single-use ClaimVoucher intact.
#[test]
fn try_new_admits_valid_member_source_refusal_detail_and_pre_effect_recoverable_inputs() {
    // Arrange
    let voucher_form = AtRestPlaintextFormDescriptor::ClaimVoucher {
        voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
    };
    let member_error_overrides = SampleAtRestMemberErrorOverrides {
        member_identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
        operation: Some(AtRestCipherOperation::Seal),
        offending_slot: Some(AtRestReceiptSlot::AssociatedDataContext),
    };
    let pre_effect_params = build_at_rest_cipher_error_constructor_params(
        AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::PreEffectFailure),
            operation: Some(AtRestCipherOperation::Seal),
            cause: Some(AtRestCipherCause::MemberSource {
                member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                source: build_opaque_at_rest_member_source(member_error_overrides),
            }),
            recoverable_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    recoverable_input: None,
                    subject: Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(voucher_form),
                        },
                    )),
                    pairwise_session_key: None,
                },
            ))),
        },
    );
    let expected_pre_effect =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::PreEffectFailure),
            operation: Some(AtRestCipherOperation::Seal),
            cause: Some(AtRestCipherCause::MemberSource {
                member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                source: build_opaque_at_rest_member_source(member_error_overrides),
            }),
            recoverable_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    recoverable_input: None,
                    subject: Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(voucher_form),
                        },
                    )),
                    pairwise_session_key: None,
                },
            ))),
        });
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replayed_params = build_at_rest_cipher_error_constructor_params(
        AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::SettledPostEffectFailure),
            operation: Some(AtRestCipherOperation::Erase),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::ReplayedFailure {
                    outcome: observed_outcome.clone(),
                },
            )),
            recoverable_input: Some(None),
        },
    );
    let expected_replayed =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::SettledPostEffectFailure),
            operation: Some(AtRestCipherOperation::Erase),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::ReplayedFailure {
                    outcome: observed_outcome,
                },
            )),
            recoverable_input: Some(None),
        });

    // Act
    let actual_pre_effect = AtRestCipherError::try_new(pre_effect_params)
        .expect("PreEffectFailure with non-empty single-use subject must succeed");
    let actual_replayed = AtRestCipherError::try_new(replayed_params).expect(
        "ReplayedFailure over ObservedSettlementOutcome without recoverable input must succeed",
    );

    // Assert
    assert_eq!(actual_pre_effect, expected_pre_effect);
    assert_eq!(
        actual_pre_effect.downcast_member_source::<SampleAtRestMemberError>(),
        Some(&build_sample_at_rest_member_error(member_error_overrides))
    );
    assert_eq!(
        actual_pre_effect.into_unconsumed_input(),
        Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                recoverable_input: None,
                subject: Some(build_at_rest_custody_subject(
                    AtRestCustodySubjectOverrides {
                        subject: None,
                        plaintext_form: Some(voucher_form),
                    },
                )),
                pairwise_session_key: None,
            }
        ))
    );
    assert_eq!(actual_replayed, expected_replayed);
    assert_eq!(actual_replayed.into_unconsumed_input(), None);
} // try_new_admits_valid_member_source_refusal_detail_and_pre_effect_recoverable_inputs

/// Covers: CR-07@v2, BRANCH-ERROR-NEW-INFALLIBLE
/// Contract: AtRestCipherError::new infallibly maps every closed AtRestCipherTypedFailure arm (PreEffectMember, PostEffectMember, PreEffectRefusal, PostEffectRefusal, ReplayedSettlement) into AtRestCipherError with zero runtime check.
/// Arrange: all five AtRestCipherTypedFailure arms built via build_at_rest_cipher_error_new_params alongside their expected whole AtRestCipherError counterparts.
/// Act: construct all five AtRestCipherError values via AtRestCipherError::new.
/// Assert: each constructed error equals its whole expected AtRestCipherError, preserves downcastable SampleAtRestMemberError on member arms, projects widened live/replayed refusal details on refusal arms, and preserves single-use recoverable input on pre-effect arms while keeping recoverable_input None on post-effect and replayed arms.
#[test]
fn new_constructs_error_infallibly_across_all_five_typed_failure_arms() {
    // Arrange
    let deployment_form = AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
        deployment_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let member_overrides = SampleAtRestMemberErrorOverrides {
        member_identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
        operation: Some(AtRestCipherOperation::Open),
        offending_slot: Some(AtRestReceiptSlot::ClockTimestamp),
    };
    let observed = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let pre_member_params =
        build_at_rest_cipher_error_new_params(AtRestCipherErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Open),
            failure: Some(AtRestCipherTypedFailure::PreEffectMember {
                disposition: AtRestPreEffectDisposition::PreEffectFailure,
                member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                source: build_opaque_at_rest_member_source(member_overrides),
                recoverable_input: Some(build_at_rest_recoverable_input(
                    AtRestRecoverableInputOverrides {
                        recoverable_input: None,
                        subject: Some(build_at_rest_custody_subject(
                            AtRestCustodySubjectOverrides {
                                subject: None,
                                plaintext_form: Some(deployment_form),
                            },
                        )),
                        pairwise_session_key: None,
                    },
                )),
            }),
        });
    let post_member_params =
        build_at_rest_cipher_error_new_params(AtRestCipherErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Erase),
            failure: Some(AtRestCipherTypedFailure::PostEffectMember {
                disposition: AtRestPostEffectDisposition::AmbiguousInFlight,
                member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                source: build_opaque_at_rest_member_source(member_overrides),
            }),
        });
    let pre_refusal_params =
        build_at_rest_cipher_error_new_params(AtRestCipherErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Seal),
            failure: Some(AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::ClockTimestamp,
                },
                recoverable_input: Some(build_at_rest_recoverable_input(Default::default())),
            }),
        });
    let post_refusal_params =
        build_at_rest_cipher_error_new_params(AtRestCipherErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Erase),
            failure: Some(AtRestCipherTypedFailure::PostEffectRefusal {
                disposition: AtRestPostEffectDisposition::SettledPostEffect,
                detail: AtRestLiveRefusalDetail::LiveLeaseConflict,
            }),
        });
    let replayed_params =
        build_at_rest_cipher_error_new_params(AtRestCipherErrorNewParamsOverrides {
            operation: Some(AtRestCipherOperation::Open),
            failure: Some(AtRestCipherTypedFailure::ReplayedSettlement {
                disposition: AtRestCipherDisposition::SettledPostEffectFailure,
                outcome: observed.clone(),
            }),
        });

    // Act
    let pre_member_err = AtRestCipherError::new(pre_member_params);
    let post_member_err = AtRestCipherError::new(post_member_params);
    let pre_refusal_err = AtRestCipherError::new(pre_refusal_params);
    let post_refusal_err = AtRestCipherError::new(post_refusal_params);
    let replayed_err = AtRestCipherError::new(replayed_params);

    // Assert
    assert_eq!(
        pre_member_err.downcast_member_source::<SampleAtRestMemberError>(),
        Some(&build_sample_at_rest_member_error(member_overrides))
    );
    assert_eq!(
        post_member_err.downcast_member_source::<SampleAtRestMemberError>(),
        Some(&build_sample_at_rest_member_error(member_overrides))
    );
    assert!(pre_member_err.has_single_use_recoverable_subject());
    assert_eq!(
        pre_member_err,
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::PreEffectFailure),
            operation: Some(AtRestCipherOperation::Open),
            cause: Some(AtRestCipherCause::MemberSource {
                member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                source: build_opaque_at_rest_member_source(member_overrides),
            }),
            recoverable_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    recoverable_input: None,
                    subject: Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(deployment_form),
                        },
                    )),
                    pairwise_session_key: None,
                },
            ))),
        })
    );
    assert_eq!(
        post_member_err,
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::AmbiguousInFlightFailure),
            operation: Some(AtRestCipherOperation::Erase),
            cause: Some(AtRestCipherCause::MemberSource {
                member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                source: build_opaque_at_rest_member_source(member_overrides),
            }),
            recoverable_input: Some(None),
        })
    );
    assert_eq!(
        pre_refusal_err,
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::ValueRefusal),
            operation: Some(AtRestCipherOperation::Seal),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::ClockTimestamp,
                }
            )),
            recoverable_input: Some(Some(build_at_rest_recoverable_input(Default::default()))),
        })
    );
    assert_eq!(
        post_refusal_err,
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::SettledPostEffectFailure),
            operation: Some(AtRestCipherOperation::Erase),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::LiveLeaseConflict
            )),
            recoverable_input: Some(None),
        })
    );
    assert_eq!(
        replayed_err,
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::SettledPostEffectFailure),
            operation: Some(AtRestCipherOperation::Open),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::ReplayedFailure { outcome: observed }
            )),
            recoverable_input: Some(None),
        })
    );
} // new_constructs_error_infallibly_across_all_five_typed_failure_arms
