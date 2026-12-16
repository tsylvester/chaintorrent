//! Unit tests for [`super::AtRestCipherError::try_new`] validation, refusal reasons, and [`super::AtRestCipherErrorConstructorError`] unconsumed wrapper recovery.

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_observed_service_settlement, build_settlement_outcome_envelope,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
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
    AtRestCipherErrorValidationReason, AtRestCipherRefusalDetail, AtRestReceiptSlot,
    AtRestRecoverableInputDescriptorsOverrides, SampleAtRestMemberError,
    SampleAtRestMemberErrorOverrides, build_at_rest_cipher_error,
    build_at_rest_cipher_error_constructor_error, build_at_rest_cipher_error_constructor_params,
    build_at_rest_recoverable_input_descriptors, build_opaque_at_rest_member_source,
    build_sample_at_rest_member_error,
};

/// Covers: CR-07, BRANCH-ERROR-TRY-NEW-EMPTY-RECOVERABLE-INPUT
/// Contract: AtRestCipherError::try_new refuses an all-None AtRestRecoverableInput ahead of cause and disposition checks with EmptyRecoverableInput and None unconsumed_input.
/// Arrange: constructor params combining an empty AtRestRecoverableInput (subject: None, pairwise_session_key: None) with SettledPostEffectFailure and ReplayedFailure carrying OutputProducts.
/// Act: invoke AtRestCipherError::try_new.
/// Assert: returns Err matching EmptyRecoverableInput whole-error equality with unconsumed_input_descriptors() == None and into_unconsumed_input() == None.
#[test]
fn try_new_refuses_empty_recoverable_input_ahead_of_cause_and_disposition() {
    // Arrange
    let output_products_outcome = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );
    let params = build_at_rest_cipher_error_constructor_params(
        AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::SettledPostEffectFailure),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::ReplayedFailure {
                    outcome: output_products_outcome,
                },
            )),
            recoverable_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(None),
                    pairwise_session_key: Some(None),
                },
            ))),
            ..Default::default()
        },
    );
    let expected_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(AtRestCipherErrorValidationReason::EmptyRecoverableInput),
            unconsumed_input: Some(None),
        });

    // Act
    let actual_err = AtRestCipherError::try_new(params)
        .expect_err("all-None AtRestRecoverableInput must be refused");

    // Assert
    assert_eq!(actual_err, expected_err);
    assert_eq!(
        actual_err.reason(),
        &AtRestCipherErrorValidationReason::EmptyRecoverableInput
    );
    assert_eq!(actual_err.unconsumed_input_descriptors(), None);
    assert_eq!(actual_err.into_unconsumed_input(), None);
} // try_new_refuses_empty_recoverable_input_ahead_of_cause_and_disposition

/// Covers: CR-07, BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-OUTPUT-PRODUCTS
/// Contract: AtRestCipherError::try_new refuses ReplayedFailure carrying OutputProducts while preserving any supplied non-empty recoverable single-use wrapper inside AtRestCipherErrorConstructorError.
/// Arrange: constructor params pairing ReplayedFailure over an OutputProducts SettlementOutcomeEnvelope with a single-use IssuanceSecret recoverable input.
/// Act: invoke AtRestCipherError::try_new and extract into_unconsumed_input from the returned constructor error.
/// Assert: constructor error equals the expected ReplayedFailureCarriesOutputProducts error, projects the IssuanceSecret form descriptor, and returns the single-use wrapper intact by move.
#[test]
fn try_new_refuses_replayed_failure_carrying_output_products_and_preserves_unconsumed_input() {
    // Arrange
    let issuance_form = AtRestPlaintextFormDescriptor::IssuanceSecret {
        issuance_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    };
    let params = build_at_rest_cipher_error_constructor_params(
        AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::ValueRefusal),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::ReplayedFailure {
                    outcome: build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
                    ),
                },
            )),
            recoverable_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(issuance_form),
                        },
                    ))),
                    pairwise_session_key: Some(None),
                },
            ))),
            ..Default::default()
        },
    );
    let expected_recoverable = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
        subject: Some(Some(build_at_rest_custody_subject(
            AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(issuance_form),
            },
        ))),
        pairwise_session_key: Some(None),
    });
    let expected_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(AtRestCipherErrorValidationReason::ReplayedFailureCarriesOutputProducts),
            unconsumed_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(issuance_form),
                        },
                    ))),
                    pairwise_session_key: Some(None),
                },
            ))),
        });

    // Act
    let actual_err = AtRestCipherError::try_new(params)
        .expect_err("ReplayedFailure carrying OutputProducts must be refused");

    // Assert
    assert_eq!(actual_err, expected_err);
    assert_eq!(
        actual_err.reason(),
        &AtRestCipherErrorValidationReason::ReplayedFailureCarriesOutputProducts
    );
    assert_eq!(
        actual_err.unconsumed_input_descriptors(),
        Some(build_at_rest_recoverable_input_descriptors(
            AtRestRecoverableInputDescriptorsOverrides {
                subject_form: Some(Some(issuance_form)),
                pairwise_session_key_form: Some(None),
            }
        ))
    );
    assert_eq!(
        actual_err.into_unconsumed_input(),
        Some(expected_recoverable)
    );
} // try_new_refuses_replayed_failure_carrying_output_products_and_preserves_unconsumed_input

/// Covers: CR-07, BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-WITH-RECOVERABLE-INPUT
/// Contract: AtRestCipherError::try_new refuses non-empty recoverable inputs on ReplayedFailure even when the outcome records ObservedServiceSettlement, returning the unconsumed single-use wrapper inside AtRestCipherErrorConstructorError.
/// Arrange: constructor params pairing ReplayedFailure over an ObservedSettlement envelope with a move-only SignedIntent recoverable input.
/// Act: invoke AtRestCipherError::try_new and extract into_unconsumed_input from the returned constructor error.
/// Assert: constructor error equals the expected ReplayedFailureCannotCarryRecoverableInput error and returns the single-use SignedIntent wrapper intact by move.
#[test]
fn try_new_refuses_replayed_failure_with_recoverable_input_and_returns_wrapper() {
    // Arrange
    let intent_form = AtRestPlaintextFormDescriptor::SignedIntent {
        intent_form: SignedIntentFormDescriptor::EvmEip712,
    };
    let observed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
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
                    subject: Some(Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(intent_form),
                        },
                    ))),
                    pairwise_session_key: Some(None),
                },
            ))),
            ..Default::default()
        },
    );
    let expected_recoverable = build_at_rest_recoverable_input(AtRestRecoverableInputOverrides {
        subject: Some(Some(build_at_rest_custody_subject(
            AtRestCustodySubjectOverrides {
                subject: None,
                plaintext_form: Some(intent_form),
            },
        ))),
        pairwise_session_key: Some(None),
    });
    let expected_err =
        build_at_rest_cipher_error_constructor_error(AtRestCipherErrorConstructorErrorOverrides {
            reason: Some(
                AtRestCipherErrorValidationReason::ReplayedFailureCannotCarryRecoverableInput,
            ),
            unconsumed_input: Some(Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(intent_form),
                        },
                    ))),
                    pairwise_session_key: Some(None),
                },
            ))),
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
        actual_err.into_unconsumed_input(),
        Some(expected_recoverable)
    );
} // try_new_refuses_replayed_failure_with_recoverable_input_and_returns_wrapper

/// Covers: CR-07, BRANCH-ERROR-TRY-NEW-DISPOSITION-FORBIDS-RECOVERABLE-INPUT
/// Contract: AtRestCipherError::try_new refuses non-empty recoverable wrappers under SettledPostEffectFailure and AmbiguousInFlightFailure while returning each unconsumed single-use wrapper intact.
/// Arrange: table of SettledPostEffectFailure (AllocatedDeploymentId) and AmbiguousInFlightFailure (ClaimVoucher) constructor parameter rows paired with expected constructor errors and single-use wrappers.
/// Act: invoke AtRestCipherError::try_new for each row and extract into_unconsumed_input.
/// Assert: each call fails with RecoverableInputForbiddenForDisposition { disposition } matching whole-error equality and returns the single-use wrapper intact by move.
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
                            subject: Some(Some(build_at_rest_custody_subject(
                                AtRestCustodySubjectOverrides {
                                    subject: None,
                                    plaintext_form: Some(form),
                                },
                            ))),
                            pairwise_session_key: Some(None),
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
                unconsumed_input: Some(Some(build_at_rest_recoverable_input(
                    AtRestRecoverableInputOverrides {
                        subject: Some(Some(build_at_rest_custody_subject(
                            AtRestCustodySubjectOverrides {
                                subject: None,
                                plaintext_form: Some(form),
                            },
                        ))),
                        pairwise_session_key: Some(None),
                    },
                ))),
            },
        );
        assert_eq!(actual_err, expected_err, "{label}");
        assert_eq!(actual_err.reason(), &expected_reason, "{label}");
        assert_eq!(
            actual_err.into_unconsumed_input(),
            Some(build_at_rest_recoverable_input(
                AtRestRecoverableInputOverrides {
                    subject: Some(Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(form),
                        },
                    ))),
                    pairwise_session_key: Some(None),
                }
            )),
            "{label}"
        );
    }
} // try_new_refuses_recoverable_input_for_post_effect_and_ambiguous_dispositions

/// Covers: CR-07, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: AtRestCipherError::try_new admits non-empty recoverable inputs under ValueRefusal and PreEffectFailure and None recoverable inputs across every disposition including ReplayedFailure over ObservedServiceSettlement.
/// Arrange: PreEffectFailure MemberSource params carrying a single-use ClaimVoucher, and SettledPostEffectFailure ReplayedFailure params carrying an ObservedSettlement outcome without recoverable input.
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
                    subject: Some(Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(voucher_form),
                        },
                    ))),
                    pairwise_session_key: Some(None),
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
                    subject: Some(Some(build_at_rest_custody_subject(
                        AtRestCustodySubjectOverrides {
                            subject: None,
                            plaintext_form: Some(voucher_form),
                        },
                    ))),
                    pairwise_session_key: Some(None),
                },
            ))),
        });
    let observed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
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
    let actual_replayed = AtRestCipherError::try_new(replayed_params)
        .expect("ReplayedFailure over ObservedSettlement without recoverable input must succeed");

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
                subject: Some(Some(build_at_rest_custody_subject(
                    AtRestCustodySubjectOverrides {
                        subject: None,
                        plaintext_form: Some(voucher_form),
                    },
                ))),
                pairwise_session_key: Some(None),
            }
        ))
    );
    assert_eq!(actual_replayed, expected_replayed);
    assert_eq!(actual_replayed.into_unconsumed_input(), None);
} // try_new_admits_valid_member_source_refusal_detail_and_pre_effect_recoverable_inputs
