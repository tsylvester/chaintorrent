//! Unit tests proving [`super::IdentityStageError`] family-level refusal constructors, absent member sources, and consuming move-only single-use input recovery.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};

use crate::declaration::{
    IdentityStageIdentifier, IdentityStageInputSlot, IdentityStageOperationKind,
    IdentityStageUnconsumedInputs,
};

use super::interface::{
    IdentityStageDisposition, IdentityStageFailedCapability, IdentityStagePreEffectRefusalDetail,
    IdentityStageRecoveryAction, IdentityStageRefusalDetail,
    IdentityStageSettledOrInFlightRefusalDetail, IdentityStageUnconsumedInputForm,
};
use super::mock::{
    IdentityStagePreEffectRefusalParamsOverrides,
    IdentityStageSettledOrInFlightRefusalParamsOverrides, StubIdentityStageMemberError,
    build_identity_stage_error, build_identity_stage_settled_or_in_flight_refusal_error,
};

struct ObservedRefusal {
    disposition: IdentityStageDisposition,
    capability: IdentityStageFailedCapability,
    action: IdentityStageRecoveryAction,
    detail: Option<IdentityStageRefusalDetail>,
    has_member_source: bool,
    std_source_present: bool,
    downcast: Option<StubIdentityStageMemberError>,
    form: IdentityStageUnconsumedInputForm,
    has_inputs: bool,
    recovered: IdentityStageUnconsumedInputs,
}

/// Covers: IW-01, IW-03, IW-04, IW-05, XA-04, X33, BRANCH-ERROR-PRE-EFFECT-RECEIPT-FORM-REFUSAL, BRANCH-ERROR-PRE-EFFECT-UNSELECTED-IDENTIFIER, BRANCH-ERROR-PRE-EFFECT-KEY-PAYLOAD-MISMATCH, BRANCH-ERROR-PRE-EFFECT-LIVE-LEASE-CONFLICT, BRANCH-ERROR-SOURCE-NONE-ON-REFUSAL-DETAIL, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-PRESENT
/// Contract: IdentityStageError::pre_effect_refusal maps ReceiptFormRefusal, UnselectedIdentifier, KeyPayloadMismatch, and LiveLeaseConflictBeforeCustody to their exact dispositions, capabilities, recovery actions, refusal details, None member source, and intact moved unconsumed single-use inputs.
/// Arrange: four pre-effect refusal errors built directly over all four IdentityStagePreEffectRefusalDetail arms carrying intact SignedIntent or PairwisePairing unconsumed single-use inputs.
/// Act: inspect disposition(), failed_capability(), recovery_action(), refusal_detail(), has_member_source(), Error::source(), downcast_member_source_ref(), unconsumed_input_form(), has_unconsumed_inputs(), and consume via into_unconsumed_inputs().
/// Assert: every arm matches its exact disposition, capability, recovery action, refusal detail, absent member source, non-empty form descriptor, and constant-time equal recovered single-use wrappers.
#[test]
fn pre_effect_refusal_maps_all_four_arms_and_recovers_intact_single_use_inputs() {
    // Arrange
    let presence_descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let cases = [
        (
            "receipt_form_refusal_BRANCH-ERROR-PRE-EFFECT-RECEIPT-FORM-REFUSAL",
            build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides {
                detail: Some(IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                    operation: IdentityStageOperationKind::RotatePqKeyCommitment,
                    expected_slot: IdentityStageInputSlot::PqKeyCommitment,
                }),
                unconsumed_inputs: None,
            }),
            IdentityStageDisposition::ValueRefusal,
            IdentityStageFailedCapability::PqKeyCommitmentRotation,
            IdentityStageRecoveryAction::FixPlanOrReceiptForm,
            IdentityStageRefusalDetail::ReceiptFormRefusal {
                operation: IdentityStageOperationKind::RotatePqKeyCommitment,
                expected_slot: IdentityStageInputSlot::PqKeyCommitment,
            },
            IdentityStageUnconsumedInputForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
            IdentityStageUnconsumedInputs::SignedIntent(Box::new(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
        ),
        (
            "unselected_identifier_BRANCH-ERROR-PRE-EFFECT-UNSELECTED-IDENTIFIER",
            build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides {
                detail: Some(IdentityStagePreEffectRefusalDetail::UnselectedIdentifier {
                    identifier: IdentityStageIdentifier::AccountLifecycle,
                }),
                unconsumed_inputs: None,
            }),
            IdentityStageDisposition::ValueRefusal,
            IdentityStageFailedCapability::StageDispatch,
            IdentityStageRecoveryAction::FixPlanOrReceiptForm,
            IdentityStageRefusalDetail::UnselectedIdentifier {
                identifier: IdentityStageIdentifier::AccountLifecycle,
            },
            IdentityStageUnconsumedInputForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
            IdentityStageUnconsumedInputs::SignedIntent(Box::new(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
        ),
        (
            "key_payload_mismatch_BRANCH-ERROR-PRE-EFFECT-KEY-PAYLOAD-MISMATCH",
            build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides {
                detail: Some(IdentityStagePreEffectRefusalDetail::KeyPayloadMismatch),
                unconsumed_inputs: Some(IdentityStageUnconsumedInputs::PairwisePairing {
                    pairwise_wrap_coins: Box::new(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                            ),
                            view: None,
                        },
                    )),
                    presence_confirmation: build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(presence_descriptor),
                            material: None,
                        },
                    ),
                }),
            }),
            IdentityStageDisposition::ValueRefusal,
            IdentityStageFailedCapability::IdempotencyCustody,
            IdentityStageRecoveryAction::FixPlanOrReceiptForm,
            IdentityStageRefusalDetail::KeyPayloadMismatch,
            IdentityStageUnconsumedInputForm::PairwisePairing {
                pairwise_wrap_coins: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                presence_confirmation: presence_descriptor,
            },
            IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins: Box::new(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        view: None,
                    },
                )),
                presence_confirmation: build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(presence_descriptor),
                        material: None,
                    },
                ),
            },
        ),
        (
            "live_lease_conflict_before_custody_BRANCH-ERROR-PRE-EFFECT-LIVE-LEASE-CONFLICT",
            build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides {
                detail: Some(IdentityStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody),
                unconsumed_inputs: Some(IdentityStageUnconsumedInputs::PairwisePairing {
                    pairwise_wrap_coins: Box::new(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                            ),
                            view: None,
                        },
                    )),
                    presence_confirmation: build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(presence_descriptor),
                            material: None,
                        },
                    ),
                }),
            }),
            IdentityStageDisposition::PreEffectFailure,
            IdentityStageFailedCapability::IdempotencyCustody,
            IdentityStageRecoveryAction::ReconcileInFlightStage,
            IdentityStageRefusalDetail::LiveLeaseConflict,
            IdentityStageUnconsumedInputForm::PairwisePairing {
                pairwise_wrap_coins: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                presence_confirmation: presence_descriptor,
            },
            IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins: Box::new(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        view: None,
                    },
                )),
                presence_confirmation: build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(presence_descriptor),
                        material: None,
                    },
                ),
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(
                case_name,
                error,
                expected_disposition,
                expected_capability,
                expected_action,
                expected_detail,
                expected_form,
                expected_unconsumed,
            )| {
                let observed = ObservedRefusal {
                    disposition: error.disposition(),
                    capability: error.failed_capability(),
                    action: error.recovery_action(),
                    detail: error.refusal_detail().cloned(),
                    has_member_source: error.has_member_source(),
                    std_source_present: error.source().is_some(),
                    downcast: error
                        .downcast_member_source_ref::<StubIdentityStageMemberError>()
                        .cloned(),
                    form: error.unconsumed_input_form(),
                    has_inputs: error.has_unconsumed_inputs(),
                    recovered: error.into_unconsumed_inputs(),
                };
                (
                    case_name,
                    observed,
                    expected_disposition,
                    expected_capability,
                    expected_action,
                    expected_detail,
                    expected_form,
                    expected_unconsumed,
                )
            },
        )
        .collect();

    // Assert
    for (
        case_name,
        observed,
        expected_disposition,
        expected_capability,
        expected_action,
        expected_detail,
        expected_form,
        expected_unconsumed,
    ) in results
    {
        assert_eq!(
            observed.disposition, expected_disposition,
            "case {case_name}"
        );
        assert_eq!(observed.capability, expected_capability, "case {case_name}");
        assert_eq!(observed.action, expected_action, "case {case_name}");
        assert_eq!(observed.detail, Some(expected_detail), "case {case_name}");
        assert!(!observed.has_member_source, "case {case_name}");
        assert!(!observed.std_source_present, "case {case_name}");
        assert!(observed.downcast.is_none(), "case {case_name}");
        assert_eq!(observed.form, expected_form, "case {case_name}");
        assert!(observed.has_inputs, "case {case_name}");
        assert_eq!(observed.recovered, expected_unconsumed, "case {case_name}");
    }
} // pre_effect_refusal_maps_all_four_arms_and_recovers_intact_single_use_inputs

/// Covers: IW-01, IW-02, IW-06, EC-04, XA-04, BRANCH-ERROR-REPLAYED-FAILURE, BRANCH-ERROR-ALREADY-CLAIMED-SINGLE-USE-OUTPUT, BRANCH-ERROR-IN-FLIGHT-LIVE-LEASE-CONFLICT, BRANCH-ERROR-SOURCE-NONE-ON-REFUSAL-DETAIL, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-NONE
/// Contract: IdentityStageError::settled_or_in_flight_refusal maps ReplayedFailure, AlreadyClaimedSingleUseOutput, and LiveLeaseConflictInFlight to their exact dispositions, capabilities, recovery actions, refusal details, None member source, and IdentityStageUnconsumedInputs::None.
/// Arrange: three settled or in-flight refusal errors covering ReplayedFailure with a built ObservedSettlementOutcome, AlreadyClaimedSingleUseOutput, and LiveLeaseConflictInFlight.
/// Act: inspect disposition, capability, recovery action, refusal detail, member-source absence, downcast_member_source_ref(), unconsumed-input form, and consume via into_unconsumed_inputs().
/// Assert: every arm matches its exact disposition, capability, recovery action, refusal detail, absent member source and None downcast, None unconsumed form, has_unconsumed_inputs() == false, and IdentityStageUnconsumedInputs::None.
#[test]
fn settled_or_in_flight_refusal_maps_all_three_arms_with_zero_unconsumed_inputs() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            "replayed_failure_BRANCH-ERROR-REPLAYED-FAILURE",
            build_identity_stage_settled_or_in_flight_refusal_error(
                IdentityStageSettledOrInFlightRefusalParamsOverrides {
                    detail: Some(
                        IdentityStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                            outcome: outcome.clone(),
                        },
                    ),
                    failed_capability: Some(IdentityStageFailedCapability::AuthorityRotation),
                },
            ),
            IdentityStageDisposition::SettledPostEffectFailure,
            IdentityStageFailedCapability::AuthorityRotation,
            IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan,
            IdentityStageRefusalDetail::ReplayedFailure { outcome },
        ),
        (
            "already_claimed_single_use_output_BRANCH-ERROR-ALREADY-CLAIMED-SINGLE-USE-OUTPUT",
            build_identity_stage_settled_or_in_flight_refusal_error(
                IdentityStageSettledOrInFlightRefusalParamsOverrides {
                    detail: Some(
                        IdentityStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput,
                    ),
                    failed_capability: Some(IdentityStageFailedCapability::CustodyInPlaceUpgrade),
                },
            ),
            IdentityStageDisposition::SettledPostEffectFailure,
            IdentityStageFailedCapability::CustodyInPlaceUpgrade,
            IdentityStageRecoveryAction::UseExistingSettledOutput,
            IdentityStageRefusalDetail::AlreadyClaimedSingleUseOutput,
        ),
        (
            "live_lease_conflict_in_flight_BRANCH-ERROR-IN-FLIGHT-LIVE-LEASE-CONFLICT",
            build_identity_stage_settled_or_in_flight_refusal_error(
                IdentityStageSettledOrInFlightRefusalParamsOverrides {
                    detail: Some(
                        IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
                    ),
                    failed_capability: Some(IdentityStageFailedCapability::RevokedDeviceLocalPurge),
                },
            ),
            IdentityStageDisposition::AmbiguousInFlightFailure,
            IdentityStageFailedCapability::RevokedDeviceLocalPurge,
            IdentityStageRecoveryAction::ReconcileInFlightStage,
            IdentityStageRefusalDetail::LiveLeaseConflict,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(
                case_name,
                error,
                expected_disposition,
                expected_capability,
                expected_action,
                expected_detail,
            )| {
                let observed = ObservedRefusal {
                    disposition: error.disposition(),
                    capability: error.failed_capability(),
                    action: error.recovery_action(),
                    detail: error.refusal_detail().cloned(),
                    has_member_source: error.has_member_source(),
                    std_source_present: error.source().is_some(),
                    downcast: error
                        .downcast_member_source_ref::<StubIdentityStageMemberError>()
                        .cloned(),
                    form: error.unconsumed_input_form(),
                    has_inputs: error.has_unconsumed_inputs(),
                    recovered: error.into_unconsumed_inputs(),
                };
                (
                    case_name,
                    observed,
                    expected_disposition,
                    expected_capability,
                    expected_action,
                    expected_detail,
                )
            },
        )
        .collect();

    // Assert
    for (
        case_name,
        observed,
        expected_disposition,
        expected_capability,
        expected_action,
        expected_detail,
    ) in results
    {
        assert_eq!(
            observed.disposition, expected_disposition,
            "case {case_name}"
        );
        assert_eq!(observed.capability, expected_capability, "case {case_name}");
        assert_eq!(observed.action, expected_action, "case {case_name}");
        assert_eq!(observed.detail, Some(expected_detail), "case {case_name}");
        assert!(!observed.has_member_source, "case {case_name}");
        assert!(!observed.std_source_present, "case {case_name}");
        assert!(observed.downcast.is_none(), "case {case_name}");
        assert_eq!(
            observed.form,
            IdentityStageUnconsumedInputForm::None,
            "case {case_name}"
        );
        assert!(!observed.has_inputs, "case {case_name}");
        assert_eq!(
            observed.recovered,
            IdentityStageUnconsumedInputs::None,
            "case {case_name}"
        );
    }
} // settled_or_in_flight_refusal_maps_all_three_arms_with_zero_unconsumed_inputs
