//! Unit tests for all four infallible [`ClaimStageError`] constructors, opaque member-source downcasting, and consuming by-value single-use recovery in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use protocol_products::intent_and_voucher_forms::build_signed_intent_product;

use crate::declaration::{
    ClaimStageIdentifier, ClaimStageInputSlot, ClaimStageOperation, ClaimStageOutputSlot,
};

use super::interface::{
    ClaimStageDisposition, ClaimStageFailedCapability, ClaimStagePostEffectMemberOutcome,
    ClaimStagePreEffectDisposition, ClaimStagePreEffectRecoveryAction,
    ClaimStagePreEffectRefusalDetail, ClaimStageRecoveryAction, ClaimStageRefusalDetail,
    ClaimStageSettledOrInFlightRefusalDetail, ClaimStageSettledRecoveryAction, ClaimStageSlot,
    ClaimStageUnconsumedInputForm, ClaimStageUnconsumedInputs,
};
use super::mock::{
    ClaimStagePostEffectMemberErrorParamsOverrides, ClaimStagePreEffectMemberErrorParamsOverrides,
    ClaimStagePreEffectRefusalParamsOverrides, ClaimStageSettledOrInFlightRefusalParamsOverrides,
    StubClaimStageMemberError, StubClaimStageMemberErrorParamsOverrides,
    build_claim_escrow_unconsumed_inputs, build_claim_stage_error,
    build_claim_stage_post_effect_member_error, build_claim_stage_pre_effect_member_error,
    build_claim_stage_settled_or_in_flight_refusal_error,
    build_publish_successor_unconsumed_inputs, build_replace_credential_unconsumed_inputs,
    build_stub_claim_stage_member_error,
};

#[derive(Debug, PartialEq, Eq)]
struct AlternateSyntheticMemberError {
    code: u32,
}

impl Display for AlternateSyntheticMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "alternate_synthetic_member_error({})", self.code)
    }
}

impl Error for AlternateSyntheticMemberError {}

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, XA-04, X33, BRANCH-ERROR-PRE-EFFECT-RECEIPT-FORM-REFUSAL, BRANCH-ERROR-PRE-EFFECT-UNSELECTED-IDENTIFIER, BRANCH-ERROR-PRE-EFFECT-KEY-PAYLOAD-MISMATCH, BRANCH-ERROR-PRE-EFFECT-LIVE-LEASE-CONFLICT, BRANCH-ERROR-SOURCE-NONE-ON-REFUSAL-DETAIL, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-PRESENT, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-NONE
/// Contract: ClaimStageError::pre_effect_refusal maps all four narrowed pre-effect refusal details to exact disposition, capability, recovery action, refusal detail, source() == None, preserves every moved unconsumed single-use bundle intact, and yields None when no unconsumed inputs are carried.
/// Arrange: four pre-effect refusals carrying ClaimEscrow, SignedIntentOnly, PublishSuccessor, and ReplaceCredential unconsumed single-use bundles, plus a pre-effect receipt refusal carrying ClaimStageUnconsumedInputs::None.
/// Act: construct all five errors via ClaimStageError::pre_effect_refusal (through build_claim_stage_error), inspect accessors and source/downcast, and consume via into_unconsumed_inputs.
/// Assert: disposition, failed_capability, recovery_action, refusal_detail, has_member_source == false, source == None, downcast == None, has_unconsumed_inputs, unconsumed_input_form, and recovered single-use wrappers match contract on every error.
#[test]
fn pre_effect_refusal_maps_all_four_arms_and_recovers_all_populated_bundles() {
    // Arrange
    let expected_escrow = ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(
        build_claim_escrow_unconsumed_inputs(Default::default()),
    ));
    let expected_intent = ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(
        build_signed_intent_product(Default::default()),
    ));
    let expected_successor = ClaimStageUnconsumedInputs::PublishSuccessor(Box::new(
        build_publish_successor_unconsumed_inputs(Default::default()),
    ));
    let expected_replace = ClaimStageUnconsumedInputs::ReplaceCredential(Box::new(
        build_replace_credential_unconsumed_inputs(Default::default()),
    ));

    // Act
    let receipt_err = build_claim_stage_error(ClaimStagePreEffectRefusalParamsOverrides {
        detail: Some(ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation: ClaimStageOperation::AddSidecar,
            expected_slot: ClaimStageSlot::Output(ClaimStageOutputSlot::AddedSidecar),
        }),
        unconsumed_inputs: Some(ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(
            build_claim_escrow_unconsumed_inputs(Default::default()),
        ))),
    });
    let unselected_err = build_claim_stage_error(ClaimStagePreEffectRefusalParamsOverrides {
        detail: Some(ClaimStagePreEffectRefusalDetail::UnselectedIdentifier {
            identifier: ClaimStageIdentifier::EscrowClaim,
        }),
        unconsumed_inputs: Some(ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(
            build_signed_intent_product(Default::default()),
        ))),
    });
    let mismatch_err = build_claim_stage_error(ClaimStagePreEffectRefusalParamsOverrides {
        detail: Some(ClaimStagePreEffectRefusalDetail::KeyPayloadMismatch),
        unconsumed_inputs: Some(ClaimStageUnconsumedInputs::PublishSuccessor(Box::new(
            build_publish_successor_unconsumed_inputs(Default::default()),
        ))),
    });
    let lease_err = build_claim_stage_error(ClaimStagePreEffectRefusalParamsOverrides {
        detail: Some(ClaimStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody),
        unconsumed_inputs: Some(ClaimStageUnconsumedInputs::ReplaceCredential(Box::new(
            build_replace_credential_unconsumed_inputs(Default::default()),
        ))),
    });
    let empty_pre = build_claim_stage_error(ClaimStagePreEffectRefusalParamsOverrides {
        detail: Some(ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation: ClaimStageOperation::RetireParameterSet,
            expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Intent),
        }),
        unconsumed_inputs: Some(ClaimStageUnconsumedInputs::None),
    });

    // Assert
    assert_eq!(
        receipt_err.disposition(),
        ClaimStageDisposition::ValueRefusal
    );
    assert_eq!(
        receipt_err.failed_capability(),
        ClaimStageFailedCapability::SidecarAddition
    );
    assert_eq!(
        receipt_err.recovery_action(),
        ClaimStageRecoveryAction::FixPlanOrReceiptForm
    );
    assert_eq!(
        receipt_err.refusal_detail(),
        Some(&ClaimStageRefusalDetail::ReceiptFormRefusal {
            operation: ClaimStageOperation::AddSidecar,
            expected_slot: ClaimStageSlot::Output(ClaimStageOutputSlot::AddedSidecar),
        })
    );
    assert!(!receipt_err.has_member_source());
    assert!(receipt_err.source().is_none());
    assert!(
        receipt_err
            .downcast_member_source_ref::<StubClaimStageMemberError>()
            .is_none()
    );
    assert!(receipt_err.has_unconsumed_inputs());
    assert_eq!(
        receipt_err.unconsumed_input_form(),
        expected_escrow.form_summary()
    );
    assert_eq!(receipt_err.into_unconsumed_inputs(), expected_escrow);

    assert_eq!(
        unselected_err.disposition(),
        ClaimStageDisposition::ValueRefusal
    );
    assert_eq!(
        unselected_err.failed_capability(),
        ClaimStageFailedCapability::StageDispatch
    );
    assert_eq!(
        unselected_err.recovery_action(),
        ClaimStageRecoveryAction::FixPlanOrReceiptForm
    );
    assert_eq!(
        unselected_err.refusal_detail(),
        Some(&ClaimStageRefusalDetail::UnselectedIdentifier {
            identifier: ClaimStageIdentifier::EscrowClaim,
        })
    );
    assert!(!unselected_err.has_member_source());
    assert!(unselected_err.source().is_none());
    assert!(unselected_err.has_unconsumed_inputs());
    assert_eq!(
        unselected_err.unconsumed_input_form(),
        expected_intent.form_summary()
    );
    assert_eq!(unselected_err.into_unconsumed_inputs(), expected_intent);

    assert_eq!(
        mismatch_err.disposition(),
        ClaimStageDisposition::ValueRefusal
    );
    assert_eq!(
        mismatch_err.failed_capability(),
        ClaimStageFailedCapability::IdempotencyCustody
    );
    assert_eq!(
        mismatch_err.recovery_action(),
        ClaimStageRecoveryAction::FixPlanOrReceiptForm
    );
    assert_eq!(
        mismatch_err.refusal_detail(),
        Some(&ClaimStageRefusalDetail::KeyPayloadMismatch)
    );
    assert!(!mismatch_err.has_member_source());
    assert!(mismatch_err.source().is_none());
    assert!(mismatch_err.has_unconsumed_inputs());
    assert_eq!(
        mismatch_err.unconsumed_input_form(),
        expected_successor.form_summary()
    );
    assert_eq!(mismatch_err.into_unconsumed_inputs(), expected_successor);

    assert_eq!(
        lease_err.disposition(),
        ClaimStageDisposition::PreEffectFailure
    );
    assert_eq!(
        lease_err.failed_capability(),
        ClaimStageFailedCapability::IdempotencyCustody
    );
    assert_eq!(
        lease_err.recovery_action(),
        ClaimStageRecoveryAction::ReconcileInFlightClaim
    );
    assert_eq!(
        lease_err.refusal_detail(),
        Some(&ClaimStageRefusalDetail::LiveLeaseConflict)
    );
    assert!(!lease_err.has_member_source());
    assert!(lease_err.source().is_none());
    assert!(lease_err.has_unconsumed_inputs());
    assert_eq!(
        lease_err.unconsumed_input_form(),
        expected_replace.form_summary()
    );
    assert_eq!(lease_err.into_unconsumed_inputs(), expected_replace);

    assert_eq!(empty_pre.disposition(), ClaimStageDisposition::ValueRefusal);
    assert_eq!(
        empty_pre.failed_capability(),
        ClaimStageFailedCapability::ParameterSetRetirement
    );
    assert!(!empty_pre.has_member_source());
    assert!(empty_pre.source().is_none());
    assert!(!empty_pre.has_unconsumed_inputs());
    assert_eq!(
        empty_pre.unconsumed_input_form(),
        ClaimStageUnconsumedInputForm::None
    );
    assert_eq!(
        empty_pre.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::None
    );
} // pre_effect_refusal_maps_all_four_arms_and_recovers_all_populated_bundles

/// Covers: PC-03, XA-04, X33, BRANCH-ERROR-SETTLED-REPLAYED-FAILURE, BRANCH-ERROR-SETTLED-ALREADY-CLAIMED-OUTPUT, BRANCH-ERROR-IN-FLIGHT-LIVE-LEASE-CONFLICT, BRANCH-ERROR-SOURCE-NONE-ON-REFUSAL-DETAIL, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-NONE
/// Contract: ClaimStageError::settled_or_in_flight_refusal maps ReplayedFailure, AlreadyClaimedSingleUseOutput, and LiveLeaseConflictInFlight to exact dispositions, capabilities, recovery actions, refusal details, source() == None, and ClaimStageUnconsumedInputs::None.
/// Arrange: settled_or_in_flight_refusal parameters for ReplayedFailure, AlreadyClaimedSingleUseOutput, and LiveLeaseConflictInFlight.
/// Act: construct all three errors via build_claim_stage_settled_or_in_flight_refusal_error, inspect metadata and source, and extract unconsumed inputs.
/// Assert: every disposition, failed_capability, recovery_action, refusal_detail, has_unconsumed_inputs == false, unconsumed_input_form == None, and into_unconsumed_inputs == None matches contract.
#[test]
fn settled_or_in_flight_refusal_maps_all_three_arms_with_no_unconsumed_inputs() {
    // Arrange
    let expected_outcome = build_observed_settlement_outcome(Default::default());

    // Act
    let replayed = build_claim_stage_settled_or_in_flight_refusal_error(
        ClaimStageSettledOrInFlightRefusalParamsOverrides {
            detail: Some(ClaimStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                outcome: expected_outcome.clone(),
            }),
            failed_capability: Some(ClaimStageFailedCapability::VoucherNonceSpend),
        },
    );
    let already_claimed = build_claim_stage_settled_or_in_flight_refusal_error(
        ClaimStageSettledOrInFlightRefusalParamsOverrides {
            detail: Some(ClaimStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput),
            failed_capability: Some(ClaimStageFailedCapability::IssuanceSecretHandover),
        },
    );
    let in_flight = build_claim_stage_settled_or_in_flight_refusal_error(
        ClaimStageSettledOrInFlightRefusalParamsOverrides {
            detail: Some(ClaimStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight),
            failed_capability: Some(ClaimStageFailedCapability::IdempotencyCustody),
        },
    );

    // Assert
    assert_eq!(
        replayed.disposition(),
        ClaimStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        replayed.failed_capability(),
        ClaimStageFailedCapability::VoucherNonceSpend
    );
    assert_eq!(
        replayed.recovery_action(),
        ClaimStageRecoveryAction::InspectSettledOutcomeAndReplan
    );
    assert_eq!(
        replayed.refusal_detail(),
        Some(&ClaimStageRefusalDetail::ReplayedFailure {
            outcome: expected_outcome,
        })
    );
    assert!(!replayed.has_member_source());
    assert!(replayed.source().is_none());
    assert!(!replayed.has_unconsumed_inputs());
    assert_eq!(
        replayed.unconsumed_input_form(),
        ClaimStageUnconsumedInputForm::None
    );
    assert_eq!(
        replayed.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::None
    );

    assert_eq!(
        already_claimed.disposition(),
        ClaimStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        already_claimed.failed_capability(),
        ClaimStageFailedCapability::IssuanceSecretHandover
    );
    assert_eq!(
        already_claimed.recovery_action(),
        ClaimStageRecoveryAction::UseExistingSettledOutput
    );
    assert_eq!(
        already_claimed.refusal_detail(),
        Some(&ClaimStageRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert!(!already_claimed.has_unconsumed_inputs());
    assert_eq!(
        already_claimed.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::None
    );

    assert_eq!(
        in_flight.disposition(),
        ClaimStageDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        in_flight.failed_capability(),
        ClaimStageFailedCapability::IdempotencyCustody
    );
    assert_eq!(
        in_flight.recovery_action(),
        ClaimStageRecoveryAction::ReconcileInFlightClaim
    );
    assert_eq!(
        in_flight.refusal_detail(),
        Some(&ClaimStageRefusalDetail::LiveLeaseConflict)
    );
    assert!(!in_flight.has_unconsumed_inputs());
    assert_eq!(
        in_flight.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::None
    );
} // settled_or_in_flight_refusal_maps_all_three_arms_with_no_unconsumed_inputs

/// Covers: PC-03, PC-07, CD-06, XA-04, X33, BRANCH-ERROR-PRE-EFFECT-MEMBER-SOURCE, BRANCH-ERROR-POST-EFFECT-SETTLED-MEMBER-SOURCE, BRANCH-ERROR-POST-EFFECT-AMBIGUOUS-MEMBER-SOURCE, BRANCH-ERROR-SOURCE-MEMBER-DOWNCAST-MATCH, BRANCH-ERROR-SOURCE-MEMBER-DOWNCAST-MISMATCH, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-PRESENT, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-NONE
/// Contract: member-source constructors widen dispositions and recovery actions losslessly, retain opaque member sources intact for Error::source and downcast_member_source_ref matching/mismatching, preserve unconsumed inputs on pre-effect errors, and fix ClaimStageUnconsumedInputs::None on post-effect errors.
/// Arrange: a pre-effect member error carrying StubClaimStageMemberError + ClaimEscrow inputs, a settled post-effect member error carrying StubClaimStageMemberError, and an ambiguous in-flight member error carrying AlternateSyntheticMemberError.
/// Act: construct all three via member-source constructors, inspect metadata, downcast against matching and mismatching error types, and consume via into_unconsumed_inputs.
/// Assert: matching downcast returns the exact member error, mismatching downcast returns None, refusal_detail is None, has_member_source is true, pre-effect recovers intact inputs, and post-effect returns None.
#[test]
fn member_source_constructors_preserve_opaque_source_downcasting_and_recovery_rules() {
    // Arrange
    let expected_stub =
        build_stub_claim_stage_member_error(StubClaimStageMemberErrorParamsOverrides {
            label: Some("voucher_key_revoked".to_owned()),
            detail_code: Some(707_u16),
        });
    let expected_escrow = ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(
        build_claim_escrow_unconsumed_inputs(Default::default()),
    ));
    let pre_err =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::ValueRefusal),
            failed_capability: Some(ClaimStageFailedCapability::ClaimVoucherVerification),
            recovery_action: Some(ClaimStagePreEffectRecoveryAction::RequestFreshClaimVoucher),
            member_source: Some(Box::new(expected_stub.clone())),
            unconsumed_inputs: Some(ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(
                build_claim_escrow_unconsumed_inputs(Default::default()),
            ))),
        });
    let settled_err = build_claim_stage_post_effect_member_error(
        ClaimStagePostEffectMemberErrorParamsOverrides {
            outcome: Some(ClaimStagePostEffectMemberOutcome::SettledPostEffect {
                recovery_action: ClaimStageSettledRecoveryAction::CompleteLiveSetSidecarCoverage,
            }),
            failed_capability: Some(ClaimStageFailedCapability::SidecarAddition),
            member_source: Some(Box::new(expected_stub.clone())),
        },
    );
    let ambiguous_err = build_claim_stage_post_effect_member_error(
        ClaimStagePostEffectMemberErrorParamsOverrides {
            outcome: Some(ClaimStagePostEffectMemberOutcome::AmbiguousInFlight),
            failed_capability: Some(ClaimStageFailedCapability::EscrowClaimSettlement),
            member_source: Some(Box::new(AlternateSyntheticMemberError { code: 909 })),
        },
    );

    // Act
    let pre_matched = pre_err.downcast_member_source_ref::<StubClaimStageMemberError>();
    let pre_mismatched = pre_err.downcast_member_source_ref::<AlternateSyntheticMemberError>();
    let settled_matched = settled_err.downcast_member_source_ref::<StubClaimStageMemberError>();
    let ambiguous_matched =
        ambiguous_err.downcast_member_source_ref::<AlternateSyntheticMemberError>();
    let ambiguous_mismatched =
        ambiguous_err.downcast_member_source_ref::<StubClaimStageMemberError>();

    // Assert
    assert_eq!(pre_err.disposition(), ClaimStageDisposition::ValueRefusal);
    assert_eq!(
        pre_err.failed_capability(),
        ClaimStageFailedCapability::ClaimVoucherVerification
    );
    assert_eq!(
        pre_err.recovery_action(),
        ClaimStageRecoveryAction::RequestFreshClaimVoucher
    );
    assert!(pre_err.refusal_detail().is_none());
    assert!(pre_err.has_member_source());
    assert!(pre_err.source().is_some());
    assert_eq!(pre_matched, Some(&expected_stub));
    assert_eq!(expected_stub.label(), "voucher_key_revoked");
    assert_eq!(expected_stub.detail_code(), 707_u16);
    assert!(pre_mismatched.is_none());
    assert!(pre_err.has_unconsumed_inputs());
    assert_eq!(pre_err.into_unconsumed_inputs(), expected_escrow);

    assert_eq!(
        settled_err.disposition(),
        ClaimStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        settled_err.failed_capability(),
        ClaimStageFailedCapability::SidecarAddition
    );
    assert_eq!(
        settled_err.recovery_action(),
        ClaimStageRecoveryAction::CompleteLiveSetSidecarCoverage
    );
    assert!(settled_err.refusal_detail().is_none());
    assert!(settled_err.has_member_source());
    assert_eq!(settled_matched, Some(&expected_stub));
    assert!(!settled_err.has_unconsumed_inputs());
    assert_eq!(
        settled_err.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::None
    );

    assert_eq!(
        ambiguous_err.disposition(),
        ClaimStageDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        ambiguous_err.failed_capability(),
        ClaimStageFailedCapability::EscrowClaimSettlement
    );
    assert_eq!(
        ambiguous_err.recovery_action(),
        ClaimStageRecoveryAction::ReconcileInFlightClaim
    );
    assert!(ambiguous_err.refusal_detail().is_none());
    assert!(ambiguous_err.has_member_source());
    assert_eq!(
        ambiguous_matched,
        Some(&AlternateSyntheticMemberError { code: 909 })
    );
    assert!(ambiguous_mismatched.is_none());
    assert!(!ambiguous_err.has_unconsumed_inputs());
    assert_eq!(
        ambiguous_err.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::None
    );
} // member_source_constructors_preserve_opaque_source_downcasting_and_recovery_rules
