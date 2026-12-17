//! Unit tests for [`EnvelopeError::try_new`] invariant refusals and admissions, [`EnvelopeError::new`] infallible construction, [`EnvelopeError`] projections, reference downcasting, and move-only single-use recovery.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementOutcomeConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomeNarrowing,
    SettlementOutcomePayload, build_observed_service_settlement, build_observed_settlement_outcome,
    build_settlement_outcome_envelope,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};

use crate::declaration::{EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeOperation};

use super::{
    EnvelopeCauseKind, EnvelopeDisposition, EnvelopeError, EnvelopeErrorCause,
    EnvelopeErrorConstructionErrorOverrides, EnvelopeErrorConstructorParamsOverrides,
    EnvelopeErrorPartsOverrides, EnvelopeErrorValidationFailure, EnvelopeInfallibleErrorCause,
    EnvelopeInfallibleErrorParams, EnvelopeReceiptRefusalReason, EnvelopeRefusalDetail,
    EnvelopeRefusalKind, EnvelopeSlotFormMismatch, EnvelopeUnconsumedSingleUseInputs,
    SampleEnvelopeMemberError, SampleEnvelopeMemberErrorOverrides, build_envelope_error,
    build_envelope_error_construction_error, build_envelope_error_constructor_params,
    build_envelope_error_parts, build_populated_envelope_unconsumed_single_use_inputs,
    build_sample_envelope_member_error,
};

/// Covers: CR-04@v2, IW-05@v2, BRANCH-ERROR-TRY-NEW-DISPOSITION-FORBIDS-SINGLE-USE
/// Contract: EnvelopeError::try_new refuses populated unconsumed single-use inputs under SettledPostEffectFailure or AmbiguousInFlightFailure with UnconsumedSingleUseDisallowedForDisposition while returning the intact WrapCoinsProduct inside EnvelopeErrorConstructionError.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure constructor params carrying recipient C12MpCat5AssetMlwe and pairwise MlKem1024PairwiseSecretSync WrapCoinsProduct bundles.
/// Act: evaluate EnvelopeError::try_new on both post-effect/in-flight cases and extract the preserved WrapCoinsProduct by move.
/// Assert: both calls return Err matching the whole expected outer EnvelopeErrorConstructionError and recover the exact WrapCoinsProduct by move.
#[test]
fn envelope_error_try_new_refuses_single_use_on_post_effect_or_in_flight_dispositions_preserving_coins()
 {
    // Arrange
    let cases = [
        (
            EnvelopeDisposition::SettledPostEffectFailure,
            WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        ),
        (
            EnvelopeDisposition::AmbiguousInFlightFailure,
            WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
        ),
    ];

    // Act
    // Assert
    for (disposition, form) in cases {
        let params =
            build_envelope_error_constructor_params(EnvelopeErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                unconsumed_single_use_inputs: Some(
                    build_populated_envelope_unconsumed_single_use_inputs(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(form),
                            ..WrapCoinsProductConstructorParamsOverrides::default()
                        },
                    ),
                ),
                ..EnvelopeErrorConstructorParamsOverrides::default()
            });
        let expected_err =
            build_envelope_error_construction_error(EnvelopeErrorConstructionErrorOverrides {
                reason: Some(
                    EnvelopeErrorValidationFailure::UnconsumedSingleUseDisallowedForDisposition {
                        disposition,
                        wrap_coins_form: form,
                    },
                ),
                unconsumed_single_use_inputs: Some(
                    build_populated_envelope_unconsumed_single_use_inputs(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(form),
                            ..WrapCoinsProductConstructorParamsOverrides::default()
                        },
                    ),
                ),
            });
        let expected_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(form),
            ..WrapCoinsProductConstructorParamsOverrides::default()
        });
        let actual_err = EnvelopeError::try_new(params)
            .expect_err("post-effect and in-flight dispositions must refuse single-use recovery");
        assert_eq!(actual_err, expected_err);
        assert_eq!(
            actual_err.into_unconsumed_wrap_coins(),
            Some(expected_coins)
        );
    }
} // envelope_error_try_new_refuses_single_use_on_post_effect_or_in_flight_dispositions_preserving_coins

/// Covers: CR-04@v2, IW-05@v2, BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-FORBIDS-SINGLE-USE
/// Contract: EnvelopeError::try_new refuses populated single-use inputs on ReplayedFailure even when disposition admits pre-effect recovery, preserving the WrapCoinsProduct inside EnvelopeErrorConstructionError.
/// Arrange: ObservedSettlementOutcome inside ReplayedFailure under ValueRefusal with a populated MlKem1024PairwiseSecretSync WrapCoinsProduct.
/// Act: invoke EnvelopeError::try_new and recover the unconsumed WrapCoinsProduct from the returned construction error.
/// Assert: returns Err matching UnconsumedSingleUseDisallowedOnReplayedFailure and preserves the exact WrapCoinsProduct by move.
#[test]
fn envelope_error_try_new_refuses_single_use_on_replayed_failure_preserving_coins() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let params = build_envelope_error_constructor_params(EnvelopeErrorConstructorParamsOverrides {
        disposition: Some(EnvelopeDisposition::ValueRefusal),
        cause: Some(EnvelopeErrorCause::RefusalDetail(
            EnvelopeRefusalDetail::ReplayedFailure { outcome },
        )),
        unconsumed_single_use_inputs: Some(build_populated_envelope_unconsumed_single_use_inputs(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                ..WrapCoinsProductConstructorParamsOverrides::default()
            },
        )),
    });
    let expected_err =
        build_envelope_error_construction_error(EnvelopeErrorConstructionErrorOverrides {
            reason: Some(
                EnvelopeErrorValidationFailure::UnconsumedSingleUseDisallowedOnReplayedFailure {
                    disposition: EnvelopeDisposition::ValueRefusal,
                    wrap_coins_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                },
            ),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        });
    let expected_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        ..WrapCoinsProductConstructorParamsOverrides::default()
    });

    // Act
    let actual_err = EnvelopeError::try_new(params)
        .expect_err("ReplayedFailure must refuse carrying unconsumed single-use inputs");

    // Assert
    assert_eq!(actual_err, expected_err);
    assert_eq!(
        actual_err.into_unconsumed_wrap_coins(),
        Some(expected_coins)
    );
} // envelope_error_try_new_refuses_single_use_on_replayed_failure_preserving_coins

/// Covers: CR-04@v2, IW-05@v2, BRANCH-ERROR-TRY-NEW-VALID@v2, BRANCH-ERROR-RECOVER-SINGLE-USE-AND-PARTS
/// Contract: EnvelopeError::try_new admits valid pre-effect, domain-matched SlotFormMismatch, and ObservedSettlementOutcome ReplayedFailure parameters and returns unconsumed single-use inputs and EnvelopeErrorParts intact by move.
/// Arrange: three valid EnvelopeError instances (PreEffectFailure with C12MpCat5AssetMlwe WrapCoinsProduct, ValueRefusal with domain-matched SlotFormMismatch and MlKem1024PairwiseSecretSync WrapCoinsProduct, and SettledPostEffectFailure with ObservedSettlementOutcome ReplayedFailure).
/// Act: construct all three via EnvelopeError::try_new and consume them via into_unconsumed_single_use_inputs(), into_unconsumed_wrap_coins(), and into_parts().
/// Assert: all three try_new calls succeed; consuming extractors recover the exact WrapCoinsProduct bundles and EnvelopeErrorParts with constant-time equality.
#[test]
fn envelope_error_try_new_admits_valid_errors_and_recovers_single_use_inputs_and_parts() {
    // Arrange
    let pre_effect_err = EnvelopeError::try_new(build_envelope_error_constructor_params(
        EnvelopeErrorConstructorParamsOverrides {
            disposition: Some(EnvelopeDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
            ..EnvelopeErrorConstructorParamsOverrides::default()
        },
    ))
    .expect("PreEffectFailure with recipient wrap coins is valid");

    let valid_slot_reason = EnvelopeReceiptRefusalReason::SlotFormMismatch {
        mismatch: EnvelopeSlotFormMismatch::RecipientPublicKey(
            EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
        ),
        violated_relation: Some(EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra),
    };
    let slot_refusal_err = EnvelopeError::try_new(build_envelope_error_constructor_params(
        EnvelopeErrorConstructorParamsOverrides {
            disposition: Some(EnvelopeDisposition::ValueRefusal),
            cause: Some(EnvelopeErrorCause::RefusalDetail(
                EnvelopeRefusalDetail::ReceiptFormRefusal {
                    reason: valid_slot_reason,
                },
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        },
    ))
    .expect("domain-matched SlotFormMismatch with pairwise wrap coins is valid");

    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replay_cause = EnvelopeErrorCause::RefusalDetail(EnvelopeRefusalDetail::ReplayedFailure {
        outcome: observed_outcome.clone(),
    });
    let replayed_err = EnvelopeError::try_new(build_envelope_error_constructor_params(
        EnvelopeErrorConstructorParamsOverrides {
            disposition: Some(EnvelopeDisposition::SettledPostEffectFailure),
            cause: Some(replay_cause),
            unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::empty()),
        },
    ))
    .expect("ObservedSettlementOutcome ReplayedFailure with empty single-use inputs is valid");

    // Act
    let recovered_bundle = pre_effect_err.into_unconsumed_single_use_inputs();
    let recovered_coins = slot_refusal_err.into_unconsumed_wrap_coins();
    let recovered_parts = replayed_err.into_parts();

    // Assert
    assert_eq!(
        recovered_bundle,
        build_populated_envelope_unconsumed_single_use_inputs(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                ..WrapCoinsProductConstructorParamsOverrides::default()
            }
        )
    );
    assert_eq!(
        recovered_coins,
        Some(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                ..WrapCoinsProductConstructorParamsOverrides::default()
            }
        ))
    );
    let expected_parts = build_envelope_error_parts(EnvelopeErrorPartsOverrides {
        disposition: Some(EnvelopeDisposition::SettledPostEffectFailure),
        cause: Some(EnvelopeErrorCause::RefusalDetail(
            EnvelopeRefusalDetail::ReplayedFailure {
                outcome: observed_outcome,
            },
        )),
        unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::empty()),
    });
    assert_eq!(recovered_parts, expected_parts);
    assert_eq!(
        recovered_parts.unconsumed_single_use_inputs,
        EnvelopeUnconsumedSingleUseInputs::empty()
    );
} // envelope_error_try_new_admits_valid_errors_and_recovers_single_use_inputs_and_parts

/// Covers: CR-04@v2, IW-05@v2, BRANCH-ERROR-INSPECT-AND-DOWNCAST
/// Contract: non-consuming EnvelopeError accessors project disposition, cause, cause_kind, member_source, reference downcasting, refusal_detail, refusal_kind, and single-use presence/form without consuming self.
/// Arrange: one MemberSource EnvelopeError carrying SampleEnvelopeMemberError(DualMlweElgamalBls12_381, Unwrap) with populated AlternativeDDualEntitlement WrapCoinsProduct, and one RefusalDetail EnvelopeError carrying AlreadyClaimedSingleUseOutput.
/// Act: evaluate every non-consuming accessor and downcast_member_source_ref on both EnvelopeError values.
/// Assert: MemberSource error projects PreEffectFailure, MemberSource, Some(&expected_member_err), None for refusal projections, and Some(AlternativeDDualEntitlement); RefusalDetail error projects FamilyRefusal, None for member projections, Some(&AlreadyClaimedSingleUseOutput), and false/None for single-use projections.
#[test]
fn envelope_error_inspects_projections_and_downcasts_opaque_member_source_by_reference() {
    // Arrange
    let expected_member_err =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::DualMlweElgamalBls12_381),
            operation: Some(EnvelopeOperation::Unwrap),
        });
    let member_err = build_envelope_error(EnvelopeErrorConstructorParamsOverrides {
        disposition: Some(EnvelopeDisposition::PreEffectFailure),
        cause: Some(EnvelopeErrorCause::from_member_error(
            expected_member_err.clone(),
        )),
        unconsumed_single_use_inputs: Some(build_populated_envelope_unconsumed_single_use_inputs(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::AlternativeDDualEntitlement),
                ..WrapCoinsProductConstructorParamsOverrides::default()
            },
        )),
    });
    let refusal_err = build_envelope_error(EnvelopeErrorConstructorParamsOverrides {
        disposition: Some(EnvelopeDisposition::ValueRefusal),
        cause: Some(EnvelopeErrorCause::RefusalDetail(
            EnvelopeRefusalDetail::AlreadyClaimedSingleUseOutput,
        )),
        unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::empty()),
    });

    // Act
    // Assert
    assert_eq!(
        member_err.disposition(),
        EnvelopeDisposition::PreEffectFailure
    );
    assert_eq!(
        member_err.cause().cause_kind(),
        EnvelopeCauseKind::MemberSource
    );
    assert_eq!(member_err.cause_kind(), EnvelopeCauseKind::MemberSource);
    assert!(member_err.member_source().is_some());
    assert_eq!(
        member_err.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(
        member_err.downcast_member_source_ref::<EnvelopeErrorValidationFailure>(),
        None
    );
    assert_eq!(member_err.refusal_detail(), None);
    assert_eq!(member_err.refusal_kind(), None);
    assert!(member_err.has_unconsumed_single_use_inputs());
    assert_eq!(
        member_err.unconsumed_wrap_coins_form(),
        Some(WrapCoinsFormDescriptor::AlternativeDDualEntitlement)
    );

    assert_eq!(refusal_err.disposition(), EnvelopeDisposition::ValueRefusal);
    assert_eq!(refusal_err.cause_kind(), EnvelopeCauseKind::FamilyRefusal);
    assert!(refusal_err.member_source().is_none());
    assert_eq!(
        refusal_err.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        None
    );
    assert_eq!(
        refusal_err.refusal_detail(),
        Some(&EnvelopeRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert_eq!(
        refusal_err.refusal_kind(),
        Some(EnvelopeRefusalKind::AlreadyClaimedSingleUseOutput)
    );
    assert!(!refusal_err.has_unconsumed_single_use_inputs());
    assert_eq!(refusal_err.unconsumed_wrap_coins_form(), None);
} // envelope_error_inspects_projections_and_downcasts_opaque_member_source_by_reference

/// Covers: CR-04@v2, IW-05@v2, BRANCH-ERROR-NEW-INFALLIBLE
/// Contract: EnvelopeError::new maps every EnvelopeInfallibleErrorParams arm and every EnvelopeInfallibleErrorCause arm infallibly to an EnvelopeError equal to the Ok value returned by EnvelopeError::try_new for the same disposition, cause, and single-use inputs, preserving opaque member sources and pre-effect WrapCoinsProduct recovery.
/// Arrange: sample member errors, populated recipient and pairwise WrapCoinsProduct bundles, all six EnvelopeInfallibleErrorCause variants, and a SettlementOutcomeEnvelope carrying ObservedSettlement narrowed via into_narrowing() into ObservedSettlementOutcome.
/// Act: construct EnvelopeError values via EnvelopeError::new across ValueRefusal, PreEffectFailure, SettledPostEffectFailure, AmbiguousInFlightFailure, and ReplayedFailure, alongside matching EnvelopeError::try_new baselines.
/// Assert: every EnvelopeError::new value compares outer-equal to its matching EnvelopeError::try_new Ok value, MemberSource arms downcast by reference to SampleEnvelopeMemberError, pre-effect arms recover exact WrapCoinsProduct bundles by move, and post-custody and ReplayedFailure arms yield None for single-use wrap coins.
#[test]
fn envelope_error_new_constructs_infallibly_across_all_params_and_cause_arms_matching_try_new() {
    // Arrange
    let value_member_err = build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
        member: Some(EnvelopeIdentifier::MlweCat5),
        operation: Some(EnvelopeOperation::Wrap),
    });
    let settled_member_err =
        build_sample_envelope_member_error(SampleEnvelopeMemberErrorOverrides {
            member: Some(EnvelopeIdentifier::MlKem1024P384),
            operation: Some(EnvelopeOperation::Unwrap),
        });
    let slot_reason = EnvelopeReceiptRefusalReason::SlotFormMismatch {
        mismatch: EnvelopeSlotFormMismatch::RecipientPublicKey(
            EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
        ),
        violated_relation: Some(EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra),
    };
    let settled_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let SettlementOutcomeNarrowing::ObservedSettlement(narrowed_outcome) =
        settled_envelope.into_narrowing()
    else {
        panic!("ObservedSettlement envelope must narrow to ObservedSettlementOutcome");
    };

    let expected_value_member = EnvelopeError::try_new(build_envelope_error_constructor_params(
        EnvelopeErrorConstructorParamsOverrides {
            disposition: Some(EnvelopeDisposition::ValueRefusal),
            cause: Some(EnvelopeErrorCause::from_member_error(
                value_member_err.clone(),
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        },
    ))
    .expect("valid ValueRefusal MemberSource baseline");
    let expected_pre_effect_receipt = EnvelopeError::try_new(
        build_envelope_error_constructor_params(EnvelopeErrorConstructorParamsOverrides {
            disposition: Some(EnvelopeDisposition::PreEffectFailure),
            cause: Some(EnvelopeErrorCause::RefusalDetail(
                EnvelopeRefusalDetail::ReceiptFormRefusal {
                    reason: slot_reason,
                },
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        }),
    )
    .expect("valid PreEffectFailure ReceiptFormRefusal baseline");
    let expected_settled_member = EnvelopeError::try_new(build_envelope_error_constructor_params(
        EnvelopeErrorConstructorParamsOverrides {
            disposition: Some(EnvelopeDisposition::SettledPostEffectFailure),
            cause: Some(EnvelopeErrorCause::from_member_error(
                settled_member_err.clone(),
            )),
            unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::empty()),
        },
    ))
    .expect("valid SettledPostEffectFailure MemberSource baseline");
    let expected_ambiguous = EnvelopeError::try_new(build_envelope_error_constructor_params(
        EnvelopeErrorConstructorParamsOverrides {
            disposition: Some(EnvelopeDisposition::AmbiguousInFlightFailure),
            cause: Some(EnvelopeErrorCause::RefusalDetail(
                EnvelopeRefusalDetail::LiveLeaseConflict,
            )),
            unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::empty()),
        },
    ))
    .expect("valid AmbiguousInFlightFailure baseline");
    let expected_replayed = EnvelopeError::try_new(build_envelope_error_constructor_params(
        EnvelopeErrorConstructorParamsOverrides {
            disposition: Some(EnvelopeDisposition::SettledPostEffectFailure),
            cause: Some(EnvelopeErrorCause::RefusalDetail(
                EnvelopeRefusalDetail::ReplayedFailure {
                    outcome: narrowed_outcome.clone(),
                },
            )),
            unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::empty()),
        },
    ))
    .expect("valid ReplayedFailure baseline");

    let other_cause_cases = [
        (
            EnvelopeInfallibleErrorCause::UnselectedIdentifier {
                identifier: EnvelopeIdentifier::MlKem1024,
            },
            EnvelopeRefusalDetail::UnselectedIdentifier {
                identifier: EnvelopeIdentifier::MlKem1024,
            },
        ),
        (
            EnvelopeInfallibleErrorCause::LiveLeaseConflict,
            EnvelopeRefusalDetail::LiveLeaseConflict,
        ),
        (
            EnvelopeInfallibleErrorCause::KeyPayloadMismatch,
            EnvelopeRefusalDetail::KeyPayloadMismatch,
        ),
        (
            EnvelopeInfallibleErrorCause::AlreadyClaimedSingleUseOutput,
            EnvelopeRefusalDetail::AlreadyClaimedSingleUseOutput,
        ),
    ];

    // Act
    let actual_value_member = EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
        cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(value_member_err.clone())),
        unconsumed_single_use_inputs: build_populated_envelope_unconsumed_single_use_inputs(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                ..WrapCoinsProductConstructorParamsOverrides::default()
            },
        ),
    });
    let actual_pre_effect_receipt =
        EnvelopeError::new(EnvelopeInfallibleErrorParams::PreEffectFailure {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: slot_reason,
            },
            unconsumed_single_use_inputs: build_populated_envelope_unconsumed_single_use_inputs(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                    ..WrapCoinsProductConstructorParamsOverrides::default()
                },
            ),
        });
    let actual_settled_member =
        EnvelopeError::new(EnvelopeInfallibleErrorParams::SettledPostEffectFailure {
            cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(settled_member_err.clone())),
        });
    let actual_ambiguous =
        EnvelopeError::new(EnvelopeInfallibleErrorParams::AmbiguousInFlightFailure {
            cause: EnvelopeInfallibleErrorCause::LiveLeaseConflict,
        });
    let actual_replayed = EnvelopeError::new(EnvelopeInfallibleErrorParams::ReplayedFailure {
        disposition: EnvelopeDisposition::SettledPostEffectFailure,
        outcome: narrowed_outcome,
    });

    // Assert
    assert_eq!(actual_value_member, expected_value_member);
    assert_eq!(
        actual_value_member.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        Some(&value_member_err)
    );
    assert_eq!(
        actual_value_member.into_unconsumed_wrap_coins(),
        Some(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                ..WrapCoinsProductConstructorParamsOverrides::default()
            }
        ))
    );

    assert_eq!(actual_pre_effect_receipt, expected_pre_effect_receipt);
    assert_eq!(
        actual_pre_effect_receipt.into_unconsumed_wrap_coins(),
        Some(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                ..WrapCoinsProductConstructorParamsOverrides::default()
            }
        ))
    );

    assert_eq!(actual_settled_member, expected_settled_member);
    assert_eq!(
        actual_settled_member.downcast_member_source_ref::<SampleEnvelopeMemberError>(),
        Some(&settled_member_err)
    );
    assert_eq!(actual_settled_member.into_unconsumed_wrap_coins(), None);

    assert_eq!(actual_ambiguous, expected_ambiguous);
    assert_eq!(actual_ambiguous.into_unconsumed_wrap_coins(), None);

    assert_eq!(actual_replayed, expected_replayed);
    assert_eq!(actual_replayed.into_unconsumed_wrap_coins(), None);

    for (infallible_cause, expected_detail) in other_cause_cases {
        let from_new = EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: infallible_cause,
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        });
        let from_try_new = EnvelopeError::try_new(build_envelope_error_constructor_params(
            EnvelopeErrorConstructorParamsOverrides {
                disposition: Some(EnvelopeDisposition::ValueRefusal),
                cause: Some(EnvelopeErrorCause::RefusalDetail(expected_detail)),
                unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::empty()),
            },
        ))
        .expect("valid family refusal baseline");
        assert_eq!(from_new, from_try_new);
    }
} // envelope_error_new_constructs_infallibly_across_all_params_and_cause_arms_matching_try_new
