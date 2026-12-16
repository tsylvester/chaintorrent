//! Unit tests for [`EnvelopeError::try_new`] invariant refusals and admissions, [`EnvelopeError`] projections, reference downcasting, and move-only single-use recovery.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomeKind,
    SettlementOutcomePayload, build_observed_service_settlement, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};

use crate::declaration::{
    EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeOperation,
};

use super::{
    EnvelopeCauseKind, EnvelopeDisposition, EnvelopeError, EnvelopeErrorCause,
    EnvelopeErrorConstructionErrorOverrides, EnvelopeErrorConstructorParamsOverrides,
    EnvelopeErrorPartsOverrides, EnvelopeErrorValidationFailure, EnvelopeReceiptRefusalReason,
    EnvelopeRefusalDetail, EnvelopeRefusalKind, EnvelopeSlotFormDescriptor, EnvelopeSlotFormKind,
    EnvelopeUnconsumedSingleUseInputs, SampleEnvelopeMemberError,
    SampleEnvelopeMemberErrorOverrides, build_envelope_error,
    build_envelope_error_construction_error, build_envelope_error_constructor_params,
    build_envelope_error_parts, build_populated_envelope_unconsumed_single_use_inputs,
    build_sample_envelope_member_error,
};

/// Covers: CR-04, IW-05, BRANCH-ERROR-TRY-NEW-DISPOSITION-FORBIDS-SINGLE-USE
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

/// Covers: CR-04, IW-05, BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-FORBIDS-SINGLE-USE
/// Contract: EnvelopeError::try_new refuses populated single-use inputs on ReplayedFailure even when disposition admits pre-effect recovery, preserving the WrapCoinsProduct inside EnvelopeErrorConstructionError.
/// Arrange: ObservedServiceSettlement outcome envelope inside ReplayedFailure under ValueRefusal with a populated MlKem1024PairwiseSecretSync WrapCoinsProduct.
/// Act: invoke EnvelopeError::try_new and recover the unconsumed WrapCoinsProduct from the returned construction error.
/// Assert: returns Err matching UnconsumedSingleUseDisallowedOnReplayedFailure and preserves the exact WrapCoinsProduct by move.
#[test]
fn envelope_error_try_new_refuses_single_use_on_replayed_failure_preserving_coins() {
    // Arrange
    let observed = build_observed_service_settlement(
        ObservedServiceSettlementConstructorParamsOverrides::default(),
    );
    let outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(observed)),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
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

/// Covers: CR-04, IW-05, BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-OUTPUT-RECORD
/// Contract: EnvelopeError::try_new refuses ReplayedFailure causes carrying committed OutputProducts settlement outcome records with ReplayedFailureRequiresObservedSettlement.
/// Arrange: default OutputProducts SettlementOutcomeEnvelope wrapped in EnvelopeRefusalDetail::ReplayedFailure with empty single-use inputs.
/// Act: invoke EnvelopeError::try_new.
/// Assert: returns Err matching ReplayedFailureRequiresObservedSettlement { actual_kind: OutputProducts } with empty single-use inputs.
#[test]
fn envelope_error_try_new_refuses_output_products_settlement_inside_replayed_failure() {
    // Arrange
    let output_outcome = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );
    let params = build_envelope_error_constructor_params(EnvelopeErrorConstructorParamsOverrides {
        disposition: Some(EnvelopeDisposition::SettledPostEffectFailure),
        cause: Some(EnvelopeErrorCause::RefusalDetail(
            EnvelopeRefusalDetail::ReplayedFailure {
                outcome: output_outcome,
            },
        )),
        unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::empty()),
    });
    let expected_err =
        build_envelope_error_construction_error(EnvelopeErrorConstructionErrorOverrides {
            reason: Some(
                EnvelopeErrorValidationFailure::ReplayedFailureRequiresObservedSettlement {
                    actual_kind: SettlementOutcomeKind::OutputProducts,
                },
            ),
            unconsumed_single_use_inputs: Some(EnvelopeUnconsumedSingleUseInputs::empty()),
        });

    // Act
    let actual_err = EnvelopeError::try_new(params)
        .expect_err("OutputProducts outcome record must not construct ReplayedFailure");

    // Assert
    assert_eq!(actual_err, expected_err);
    assert_eq!(actual_err.into_unconsumed_wrap_coins(), None);
} // envelope_error_try_new_refuses_output_products_settlement_inside_replayed_failure

/// Covers: CR-04, IW-05, BRANCH-ERROR-TRY-NEW-SLOT-FORM-DOMAIN-MISMATCH
/// Contract: EnvelopeError::try_new refuses SlotFormMismatch receipts whose received_form domain does not match expected_slot while preserving unconsumed WrapCoinsProduct inside EnvelopeErrorConstructionError.
/// Arrange: SlotFormMismatch pairing RecipientPublicKey with a SecretFormDescriptor under ValueRefusal and populated BonehBoyenBls12_381AssetElGamal WrapCoinsProduct.
/// Act: invoke EnvelopeError::try_new and recover the unconsumed single-use bundle by move.
/// Assert: returns Err matching SlotFormDomainMismatch { expected_slot: RecipientPublicKey, received_form_kind: Secret } and recovers the exact WrapCoinsProduct.
#[test]
fn envelope_error_try_new_refuses_cross_domain_slot_form_mismatch_preserving_coins() {
    // Arrange
    let cross_domain_reason = EnvelopeReceiptRefusalReason::SlotFormMismatch {
        expected_slot: EnvelopeInputSlot::RecipientPublicKey,
        received_form: EnvelopeSlotFormDescriptor::Secret(
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 32,
            },
        ),
        violated_relation: None,
    };
    let params = build_envelope_error_constructor_params(EnvelopeErrorConstructorParamsOverrides {
        disposition: Some(EnvelopeDisposition::ValueRefusal),
        cause: Some(EnvelopeErrorCause::RefusalDetail(
            EnvelopeRefusalDetail::ReceiptFormRefusal {
                reason: cross_domain_reason,
            },
        )),
        unconsumed_single_use_inputs: Some(build_populated_envelope_unconsumed_single_use_inputs(
            WrapCoinsProductConstructorParamsOverrides::default(),
        )),
    });
    let expected_err =
        build_envelope_error_construction_error(EnvelopeErrorConstructionErrorOverrides {
            reason: Some(EnvelopeErrorValidationFailure::SlotFormDomainMismatch {
                expected_slot: EnvelopeInputSlot::RecipientPublicKey,
                received_form_kind: EnvelopeSlotFormKind::Secret,
            }),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides::default(),
                ),
            ),
        });
    let expected_bundle = build_populated_envelope_unconsumed_single_use_inputs(
        WrapCoinsProductConstructorParamsOverrides::default(),
    );

    // Act
    let actual_err =
        EnvelopeError::try_new(params).expect_err("cross-domain SlotFormMismatch must fail closed");

    // Assert
    assert_eq!(actual_err, expected_err);
    assert_eq!(
        actual_err.into_unconsumed_single_use_inputs(),
        expected_bundle
    );
} // envelope_error_try_new_refuses_cross_domain_slot_form_mismatch_preserving_coins

/// Covers: CR-04, IW-05, BRANCH-ERROR-TRY-NEW-VALID, BRANCH-ERROR-RECOVER-SINGLE-USE-AND-PARTS
/// Contract: EnvelopeError::try_new admits valid pre-effect, domain-matched SlotFormMismatch, and ObservedServiceSettlement ReplayedFailure parameters and returns unconsumed single-use inputs and EnvelopeErrorParts intact by move.
/// Arrange: three valid EnvelopeError instances (PreEffectFailure with C12MpCat5AssetMlwe WrapCoinsProduct, ValueRefusal with domain-matched SlotFormMismatch and MlKem1024PairwiseSecretSync WrapCoinsProduct, and SettledPostEffectFailure with ObservedServiceSettlement ReplayedFailure).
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
        expected_slot: EnvelopeInputSlot::RecipientPublicKey,
        received_form: EnvelopeSlotFormDescriptor::EnvelopePublicKey(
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

    let observed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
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
    .expect("ObservedServiceSettlement ReplayedFailure with empty single-use inputs is valid");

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

/// Covers: CR-04, IW-05, BRANCH-ERROR-INSPECT-AND-DOWNCAST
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
