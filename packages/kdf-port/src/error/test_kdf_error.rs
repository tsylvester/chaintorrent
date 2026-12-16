//! Unit tests for `KdfError::try_new` invariant refusals and valid admissions, suite/wrap projections, and consuming single-use recovery.

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_service_settlement,
    build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, SidecarWrapSuiteIdentifier,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product,
};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;

use crate::declaration::{KdfDomainProfile, KdfIdentifier, KdfInputSlot, KdfOperationMode};

use super::{
    KdfCauseKind, KdfDisposition, KdfError, KdfErrorCause, KdfErrorConstructorParamsOverrides,
    KdfErrorInvariantError, KdfErrorPartsOverrides, KdfErrorTryNewErrorPartsOverrides,
    KdfReceiptFormMismatch, KdfRefusalDetail, KdfRefusalKind, KdfUnconsumedInputs,
    KdfUnconsumedInputsOverrides, KdfUnconsumedKeyInput, SyntheticKdfMemberError,
    SyntheticKdfMemberErrorOverrides, build_kdf_error, build_kdf_error_constructor_params,
    build_kdf_error_parts, build_kdf_error_try_new_error, build_kdf_unconsumed_inputs,
    build_synthetic_kdf_member_error,
};

/// Covers: CR-05, CR-07, BRANCH-KDF-ERROR-MISSING-MEMBER-FOR-OPAQUE-SOURCE
/// Contract: KdfError::try_new refuses OpaqueMemberSource when member is None, returning KdfErrorTryNewError with MissingMemberForOpaqueSource and preserving unconsumed single-use inputs by move.
/// Arrange: KdfErrorConstructorParams carrying OpaqueMemberSource, member: None, and one primary single-use key input, alongside the expected KdfErrorTryNewError and expected KdfUnconsumedInputs.
/// Act: invoke KdfError::try_new and recover unconsumed_inputs via into_unconsumed_inputs().
/// Assert: result equals Err(expected_error) and recovered unconsumed_inputs equals the original single-use inputs under constant-time equality.
#[test]
fn kdf_error_try_new_refuses_missing_member_for_opaque_source_and_returns_unconsumed_inputs() {
    // Arrange
    let params = build_kdf_error_constructor_params(KdfErrorConstructorParamsOverrides {
        member: Some(None),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let expected_error = build_kdf_error_try_new_error(KdfErrorTryNewErrorPartsOverrides {
        reason: Some(KdfErrorInvariantError::MissingMemberForOpaqueSource),
        unconsumed_inputs: None,
    });
    let expected_unconsumed = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default());

    // Act
    let rejected =
        KdfError::try_new(params).expect_err("OpaqueMemberSource without member must be refused");

    // Assert
    assert_eq!(rejected, expected_error);
    let recovered = rejected.into_unconsumed_inputs();
    assert_eq!(recovered, expected_unconsumed);
} // kdf_error_try_new_refuses_missing_member_for_opaque_source_and_returns_unconsumed_inputs

/// Covers: CR-05, CR-07, BRANCH-KDF-ERROR-MEMBER-ON-UNSELECTED-IDENTIFIER
/// Contract: KdfError::try_new refuses FamilyRefusal(UnselectedIdentifier) when member is Some(_), returning MemberPresentOnUnselectedIdentifier and preserving unconsumed single-use inputs by move.
/// Arrange: KdfErrorConstructorParams carrying UnselectedIdentifier { identifier: Blake3Keyed }, member: Some(Kmac256), and one primary single-use key input.
/// Act: invoke KdfError::try_new and recover unconsumed_inputs via into_unconsumed_inputs().
/// Assert: result equals Err(expected_error) with MemberPresentOnUnselectedIdentifier and recovered unconsumed_inputs equals expected_unconsumed.
#[test]
fn kdf_error_try_new_refuses_member_on_unselected_identifier_and_returns_unconsumed_inputs() {
    // Arrange
    let params = build_kdf_error_constructor_params(KdfErrorConstructorParamsOverrides {
        member: Some(Some(KdfIdentifier::Kmac256)),
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::UnselectedIdentifier {
                identifier: KdfIdentifier::Blake3Keyed,
            },
        )),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let expected_error = build_kdf_error_try_new_error(KdfErrorTryNewErrorPartsOverrides {
        reason: Some(
            KdfErrorInvariantError::MemberPresentOnUnselectedIdentifier {
                member: KdfIdentifier::Kmac256,
                unselected: KdfIdentifier::Blake3Keyed,
            },
        ),
        unconsumed_inputs: None,
    });
    let expected_unconsumed = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default());

    // Act
    let rejected = KdfError::try_new(params)
        .expect_err("UnselectedIdentifier with active member must be refused");

    // Assert
    assert_eq!(rejected, expected_error);
    let recovered = rejected.into_unconsumed_inputs();
    assert_eq!(recovered, expected_unconsumed);
} // kdf_error_try_new_refuses_member_on_unselected_identifier_and_returns_unconsumed_inputs

/// Covers: CR-05, CR-07, BRANCH-KDF-ERROR-REPLAYED-FAILURE-OUTPUT-PRODUCTS
/// Contract: KdfError::try_new refuses ReplayedFailure when its SettlementOutcomeEnvelope carries SettlementOutcomeKind::OutputProducts rather than ObservedServiceSettlement, returning unconsumed inputs intact.
/// Arrange: a default OutputProducts SettlementOutcomeEnvelope inside ReplayedFailure with non-empty unconsumed_inputs.
/// Act: invoke KdfError::try_new and recover unconsumed_inputs via into_unconsumed_inputs().
/// Assert: result equals Err(expected_error) with ReplayedFailureCarriesOutputProducts and recovered unconsumed_inputs equals expected_unconsumed.
#[test]
fn kdf_error_try_new_refuses_replayed_failure_carrying_output_products_and_returns_unconsumed_inputs()
 {
    // Arrange
    let output_envelope = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );
    let params = build_kdf_error_constructor_params(KdfErrorConstructorParamsOverrides {
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::ReplayedFailure {
                outcome: output_envelope,
            },
        )),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(
            KdfUnconsumedInputsOverrides::default(),
        )),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let expected_error = build_kdf_error_try_new_error(KdfErrorTryNewErrorPartsOverrides {
        reason: Some(KdfErrorInvariantError::ReplayedFailureCarriesOutputProducts),
        unconsumed_inputs: None,
    });
    let expected_unconsumed = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default());

    // Act
    let rejected = KdfError::try_new(params)
        .expect_err("ReplayedFailure carrying OutputProducts must be refused");

    // Assert
    assert_eq!(rejected, expected_error);
    let recovered = rejected.into_unconsumed_inputs();
    assert_eq!(recovered, expected_unconsumed);
} // kdf_error_try_new_refuses_replayed_failure_carrying_output_products_and_returns_unconsumed_inputs

/// Covers: CR-05, CR-07, BRANCH-KDF-ERROR-UNCONSUMED-FORBIDDEN-FOR-DISPOSITION
/// Contract: KdfError::try_new refuses non-empty unconsumed_inputs on SettledPostEffectFailure and AmbiguousInFlightFailure, returning UnconsumedInputsForbiddenForDisposition and preserving single-use wrappers.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure KdfErrorConstructorParams each carrying non-empty unconsumed_inputs.
/// Act: invoke KdfError::try_new on both post-custody dispositions and recover unconsumed_inputs by move.
/// Assert: each returns Err(expected_error) naming the post-custody disposition and yields intact single-use wrappers.
#[test]
fn kdf_error_try_new_refuses_unconsumed_inputs_on_post_custody_dispositions() {
    // Arrange
    let cases = [
        (
            "settled_post_effect_failure",
            KdfDisposition::SettledPostEffectFailure,
        ),
        (
            "ambiguous_in_flight_failure",
            KdfDisposition::AmbiguousInFlightFailure,
        ),
    ]
    .map(|(case_name, disposition)| {
        let params = build_kdf_error_constructor_params(KdfErrorConstructorParamsOverrides {
            disposition: Some(disposition),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(
                KdfUnconsumedInputsOverrides::default(),
            )),
            ..KdfErrorConstructorParamsOverrides::default()
        });
        let expected_error = build_kdf_error_try_new_error(KdfErrorTryNewErrorPartsOverrides {
            reason: Some(
                KdfErrorInvariantError::UnconsumedInputsForbiddenForDisposition { disposition },
            ),
            unconsumed_inputs: None,
        });
        let expected_unconsumed =
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default());
        (case_name, params, expected_error, expected_unconsumed)
    });

    // Act
    let outcomes = cases.map(|(case_name, params, expected_error, expected_unconsumed)| {
        let rejected = KdfError::try_new(params)
            .expect_err("post-custody disposition must refuse non-empty unconsumed_inputs");
        (case_name, rejected, expected_error, expected_unconsumed)
    });

    // Assert
    for (case_name, rejected, expected_error, expected_unconsumed) in outcomes {
        assert_eq!(rejected, expected_error, "{case_name}");
        assert_eq!(
            rejected.into_unconsumed_inputs(),
            expected_unconsumed,
            "{case_name}"
        );
    }
} // kdf_error_try_new_refuses_unconsumed_inputs_on_post_custody_dispositions

/// Covers: CR-05, CR-07, BRANCH-KDF-ERROR-UNCONSUMED-FORBIDDEN-ON-REPLAYED-FAILURE
/// Contract: KdfError::try_new refuses non-empty unconsumed_inputs on ReplayedFailure even under a pre-effect disposition, returning UnconsumedInputsForbiddenOnReplayedFailure and preserving single-use wrappers.
/// Arrange: ValueRefusal paired with a valid ObservedSettlement ReplayedFailure and non-empty unconsumed_inputs.
/// Act: invoke KdfError::try_new and recover unconsumed_inputs via into_unconsumed_inputs().
/// Assert: returns Err(expected_error) with UnconsumedInputsForbiddenOnReplayedFailure and recovers intact single-use inputs.
#[test]
fn kdf_error_try_new_refuses_unconsumed_inputs_on_replayed_failure() {
    // Arrange
    let observed = build_observed_service_settlement(
        ObservedServiceSettlementConstructorParamsOverrides::default(),
    );
    let observed_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(observed)),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let params = build_kdf_error_constructor_params(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::ValueRefusal),
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::ReplayedFailure {
                outcome: observed_envelope,
            },
        )),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(
            KdfUnconsumedInputsOverrides::default(),
        )),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let expected_error = build_kdf_error_try_new_error(KdfErrorTryNewErrorPartsOverrides {
        reason: Some(KdfErrorInvariantError::UnconsumedInputsForbiddenOnReplayedFailure),
        unconsumed_inputs: None,
    });
    let expected_unconsumed = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default());

    // Act
    let rejected = KdfError::try_new(params)
        .expect_err("ReplayedFailure must refuse non-empty unconsumed_inputs");

    // Assert
    assert_eq!(rejected, expected_error);
    assert_eq!(rejected.into_unconsumed_inputs(), expected_unconsumed);
} // kdf_error_try_new_refuses_unconsumed_inputs_on_replayed_failure

/// Covers: CR-05, CR-07, BRANCH-KDF-ERROR-TRY-NEW-VALID, BRANCH-KDF-ERROR-CONTEXT-AND-SUITE-PROJECTIONS
/// Contract: KdfError::try_new admits valid OpaqueMemberSource and FamilyRefusal configurations and accurately projects disposition, member, suite_kdf_identifier, sidecar_wrap_suite, domain_profile, stage_key, cause metadata, downcast_member_source, and unconsumed_inputs occupancy.
/// Arrange: valid OpaqueMemberSource error (Kmac256), valid UnselectedIdentifier error (Blake3Keyed, member: None), valid ReceiptFormRefusal error (member: None), and valid ReplayedFailure error (ObservedSettlement, empty unconsumed_inputs).
/// Act: construct all four errors via KdfError::try_new and evaluate every projection accessor.
/// Assert: active Kmac256 and unselected Blake3Keyed both resolve suite_kdf_identifier and sidecar_wrap_suite, memberless ReceiptFormRefusal resolves None for suite projections, and cause/downcast/unconsumed accessors return exact values.
#[test]
fn kdf_error_try_new_admits_valid_member_and_family_refusal_configurations() {
    // Arrange
    let expected_stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let expected_member_err = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        member: Some(KdfIdentifier::Kmac256),
        detail_code: Some(777_u16),
    });
    let member_params = build_kdf_error_constructor_params(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::PreEffectFailure),
        member: Some(Some(KdfIdentifier::Kmac256)),
        domain_profile: Some(Some(KdfDomainProfile::AlternativeDDualKem)),
        stage_key: Some(Some(expected_stage_key)),
        cause: Some(KdfErrorCause::OpaqueMemberSource(Box::new(
            expected_member_err.clone(),
        ))),
        unconsumed_inputs: None,
    });

    let unselected_params =
        build_kdf_error_constructor_params(KdfErrorConstructorParamsOverrides {
            disposition: Some(KdfDisposition::ValueRefusal),
            member: None,
            domain_profile: Some(None),
            stage_key: Some(None),
            cause: Some(KdfErrorCause::FamilyRefusal(
                KdfRefusalDetail::UnselectedIdentifier {
                    identifier: KdfIdentifier::Blake3Keyed,
                },
            )),
            unconsumed_inputs: None,
        });

    let memberless_receipt_params =
        build_kdf_error_constructor_params(KdfErrorConstructorParamsOverrides {
            disposition: Some(KdfDisposition::ValueRefusal),
            member: Some(None),
            domain_profile: Some(Some(KdfDomainProfile::AlternativeDDualKem)),
            stage_key: Some(None),
            cause: Some(KdfErrorCause::FamilyRefusal(
                KdfRefusalDetail::ReceiptFormRefusal {
                    expected_slot: KdfInputSlot::SecondaryKey,
                    mismatch: KdfReceiptFormMismatch::MissingSecondaryKey {
                        operation_mode: KdfOperationMode::DualPrfCombine,
                    },
                },
            )),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        });

    let observed = build_observed_service_settlement(
        ObservedServiceSettlementConstructorParamsOverrides::default(),
    );
    let observed_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(observed)),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let replayed_params = build_kdf_error_constructor_params(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::SettledPostEffectFailure),
        member: Some(Some(KdfIdentifier::Kmac256)),
        cause: Some(KdfErrorCause::FamilyRefusal(
            KdfRefusalDetail::ReplayedFailure {
                outcome: observed_envelope,
            },
        )),
        unconsumed_inputs: None,
        ..KdfErrorConstructorParamsOverrides::default()
    });

    // Act
    let member_error = KdfError::try_new(member_params).expect("valid OpaqueMemberSource KdfError");
    let unselected_error =
        KdfError::try_new(unselected_params).expect("valid UnselectedIdentifier KdfError");
    let memberless_error =
        KdfError::try_new(memberless_receipt_params).expect("valid ReceiptFormRefusal KdfError");
    let replayed_error =
        KdfError::try_new(replayed_params).expect("valid ReplayedFailure KdfError");

    // Assert
    assert_eq!(member_error.disposition(), KdfDisposition::PreEffectFailure);
    assert_eq!(member_error.member(), Some(KdfIdentifier::Kmac256));
    assert_eq!(
        member_error.suite_kdf_identifier(),
        Some(SuiteKdfIdentifier::Kmac256)
    );
    assert_eq!(
        member_error.sidecar_wrap_suite(),
        Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1)
    );
    assert_eq!(
        member_error.domain_profile(),
        Some(KdfDomainProfile::AlternativeDDualKem)
    );
    assert_eq!(member_error.stage_key(), Some(&expected_stage_key));
    assert_eq!(
        member_error.cause().kind(),
        KdfCauseKind::OpaqueMemberSource
    );
    assert_eq!(member_error.cause_kind(), KdfCauseKind::OpaqueMemberSource);
    assert_eq!(member_error.refusal_detail(), None);
    assert_eq!(member_error.refusal_kind(), None);
    assert!(member_error.opaque_member_source().is_some());
    assert_eq!(
        member_error.downcast_member_source::<SyntheticKdfMemberError>(),
        Some(&expected_member_err)
    );
    assert!(member_error.has_unconsumed_inputs());
    assert_eq!(member_error.unconsumed_inputs().count(), 1_usize);

    assert_eq!(unselected_error.member(), None);
    assert_eq!(
        unselected_error.suite_kdf_identifier(),
        Some(SuiteKdfIdentifier::Blake3Keyed)
    );
    assert_eq!(
        unselected_error.sidecar_wrap_suite(),
        Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical)
    );
    assert_eq!(unselected_error.domain_profile(), None);
    assert_eq!(unselected_error.stage_key(), None);
    assert_eq!(
        unselected_error.refusal_kind(),
        Some(KdfRefusalKind::UnselectedIdentifier)
    );

    assert_eq!(memberless_error.member(), None);
    assert_eq!(memberless_error.suite_kdf_identifier(), None);
    assert_eq!(memberless_error.sidecar_wrap_suite(), None);
    assert!(!memberless_error.has_unconsumed_inputs());

    assert_eq!(
        replayed_error.refusal_kind(),
        Some(KdfRefusalKind::ReplayedFailure)
    );
    assert!(!replayed_error.has_unconsumed_inputs());
} // kdf_error_try_new_admits_valid_member_and_family_refusal_configurations

/// Covers: CR-05, CR-07, BRANCH-KDF-ERROR-CONSUME-UNCONSUMED-AND-PARTS
/// Contract: into_unconsumed_inputs and into_parts consume KdfError by value and return single-use key inputs and owned error fields by move with zero secret copies.
/// Arrange: two built KdfError instances carrying dual primary and secondary single-use inputs and a SyntheticKdfMemberError cause, plus expected KdfErrorParts built via build_kdf_error_parts.
/// Act: consume the first error via into_unconsumed_inputs() and the second error via into_parts().
/// Assert: recovered KdfUnconsumedInputs and decomposed KdfErrorParts match every expected field and single-use wrapper under constant-time equality.
#[test]
fn kdf_error_into_unconsumed_inputs_and_into_parts_recover_single_use_wrappers_by_move() {
    // Arrange
    let dual_for_first = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: None,
        secondary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            ),
        ))),
    });
    let dual_for_second = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: None,
        secondary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            ),
        ))),
    });
    let expected_dual = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: None,
        secondary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            ),
        ))),
    });
    let expected_member_err = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        member: Some(KdfIdentifier::Kmac256),
        detail_code: Some(909_u16),
    });

    let first_error = build_kdf_error(KdfErrorConstructorParamsOverrides {
        unconsumed_inputs: Some(dual_for_first),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let second_error = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::PreEffectFailure),
        cause: Some(KdfErrorCause::OpaqueMemberSource(Box::new(
            expected_member_err.clone(),
        ))),
        unconsumed_inputs: Some(dual_for_second),
        ..KdfErrorConstructorParamsOverrides::default()
    });
    let expected_parts = build_kdf_error_parts(KdfErrorPartsOverrides {
        disposition: Some(KdfDisposition::PreEffectFailure),
        ..KdfErrorPartsOverrides::default()
    });

    // Act
    let recovered_inputs = first_error.into_unconsumed_inputs();
    let parts = second_error.into_parts();

    // Assert
    assert_eq!(recovered_inputs, expected_dual);
    assert_eq!(parts.disposition, expected_parts.disposition);
    assert_eq!(parts.member, expected_parts.member);
    assert_eq!(parts.domain_profile, expected_parts.domain_profile);
    assert_eq!(parts.stage_key, expected_parts.stage_key);
    assert_eq!(
        parts
            .cause
            .downcast_member_source::<SyntheticKdfMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(parts.unconsumed_inputs, expected_dual);
} // kdf_error_into_unconsumed_inputs_and_into_parts_recover_single_use_wrappers_by_move
