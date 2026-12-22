//! Unit tests for [`ClaimStageError`] outer equality, secret-free concrete-independent `Display`/`Debug`, and `Send + Sync + 'static` thread safety in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use protocol_products::intent_and_voucher_forms::build_signed_intent_product;

use crate::declaration::{ClaimStageIdentifier, ClaimStageInputSlot, ClaimStageOperation};

use super::interface::{
    BoundedRecoveredPieceGroupKeys, BoundedRecoveredPieceGroupKeysOverflowError, ClaimStageError,
    ClaimStageErrorIdentifierError, ClaimStageFailedCapability, ClaimStagePostEffectMemberOutcome,
    ClaimStagePreEffectDisposition, ClaimStagePreEffectRecoveryAction,
    ClaimStagePreEffectRefusalDetail, ClaimStageSettledOrInFlightRefusalDetail,
    ClaimStageSettledRecoveryAction, ClaimStageSlot, ClaimStageUnconsumedInputs,
};
use super::mock::{
    ClaimStagePostEffectMemberErrorParamsOverrides, ClaimStagePreEffectMemberErrorParamsOverrides,
    ClaimStagePreEffectRefusalParamsOverrides, ClaimStageSettledOrInFlightRefusalParamsOverrides,
    StubClaimStageMemberError, StubClaimStageMemberErrorParamsOverrides, build_claim_stage_error,
    build_claim_stage_post_effect_member_error, build_claim_stage_post_effect_member_error_params,
    build_claim_stage_pre_effect_member_error, build_claim_stage_pre_effect_member_error_params,
    build_claim_stage_pre_effect_refusal_params,
    build_claim_stage_settled_or_in_flight_refusal_error, build_stub_claim_stage_member_error,
};

#[derive(Debug)]
struct DistinctOpaqueMemberError {
    secret_marker: &'static str,
}

impl Display for DistinctOpaqueMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "distinct_opaque_error({})", self.secret_marker)
    }
}

impl Error for DistinctOpaqueMemberError {}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: PC-03, CD-06, XA-04, X33, BRANCH-ERROR-EQ-REFUSAL-DETAIL, BRANCH-ERROR-EQ-OPAQUE-MEMBER-SOURCE, BRANCH-ERROR-EQ-MISMATCH
/// Contract: ClaimStageError outer PartialEq/Eq matches equal RefusalDetail errors and matches MemberSource errors by outer fields + unconsumed_input_form ignoring opaque member source type/fields, while rejecting differences in disposition, capability, recovery action, unconsumed_input_form, cause arm, or refusal detail.
/// Arrange: pairs of matching RefusalDetail errors, matching MemberSource errors with distinct dynamic error types/fields, and errors varying one dimension at a time.
/// Act: evaluate `==` and `!=` across every pair.
/// Assert: matching pairs compare equal (including distinct opaque member sources with identical outer fields) and every single-dimension variation compares unequal.
#[test]
fn error_outer_equality_is_concrete_independent_and_detects_every_outer_mismatch() {
    // Arrange
    let refusal_a = build_claim_stage_error(Default::default());
    let refusal_b = build_claim_stage_error(Default::default());

    let member_a =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::PreEffectFailure),
            failed_capability: Some(ClaimStageFailedCapability::ClaimVoucherVerification),
            recovery_action: Some(ClaimStagePreEffectRecoveryAction::RequestFreshClaimVoucher),
            member_source: Some(Box::new(build_stub_claim_stage_member_error(
                StubClaimStageMemberErrorParamsOverrides {
                    label: Some("member_a".to_owned()),
                    detail_code: Some(1_u16),
                },
            ))),
            unconsumed_inputs: Some(ClaimStageUnconsumedInputs::None),
        });
    let member_b =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::PreEffectFailure),
            failed_capability: Some(ClaimStageFailedCapability::ClaimVoucherVerification),
            recovery_action: Some(ClaimStagePreEffectRecoveryAction::RequestFreshClaimVoucher),
            member_source: Some(Box::new(DistinctOpaqueMemberError {
                secret_marker: "SHOULD_NOT_AFFECT_OUTER_EQ",
            })),
            unconsumed_inputs: Some(ClaimStageUnconsumedInputs::None),
        });

    let diff_disposition =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::ValueRefusal),
            failed_capability: Some(ClaimStageFailedCapability::ClaimVoucherVerification),
            recovery_action: Some(ClaimStagePreEffectRecoveryAction::RequestFreshClaimVoucher),
            unconsumed_inputs: Some(ClaimStageUnconsumedInputs::None),
            ..Default::default()
        });
    let diff_capability =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::PreEffectFailure),
            failed_capability: Some(ClaimStageFailedCapability::VoucherNonceSpend),
            recovery_action: Some(ClaimStagePreEffectRecoveryAction::RequestFreshClaimVoucher),
            unconsumed_inputs: Some(ClaimStageUnconsumedInputs::None),
            ..Default::default()
        });
    let diff_recovery =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::PreEffectFailure),
            failed_capability: Some(ClaimStageFailedCapability::ClaimVoucherVerification),
            recovery_action: Some(ClaimStagePreEffectRecoveryAction::RetryAfterResolvingDependency),
            unconsumed_inputs: Some(ClaimStageUnconsumedInputs::None),
            ..Default::default()
        });
    let diff_unconsumed_form =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::PreEffectFailure),
            failed_capability: Some(ClaimStageFailedCapability::ClaimVoucherVerification),
            recovery_action: Some(ClaimStagePreEffectRecoveryAction::RequestFreshClaimVoucher),
            unconsumed_inputs: Some(ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(
                build_signed_intent_product(Default::default()),
            ))),
            ..Default::default()
        });
    let refusal_same_outer_as_member =
        build_claim_stage_error(ClaimStagePreEffectRefusalParamsOverrides {
            detail: Some(ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: ClaimStageOperation::ClaimEscrow,
                expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Voucher),
            }),
            unconsumed_inputs: Some(ClaimStageUnconsumedInputs::None),
        });
    let member_same_outer_as_refusal =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(ClaimStagePreEffectDisposition::ValueRefusal),
            failed_capability: Some(ClaimStageFailedCapability::EscrowClaimSettlement),
            recovery_action: Some(ClaimStagePreEffectRecoveryAction::FixPlanOrReceiptForm),
            unconsumed_inputs: Some(ClaimStageUnconsumedInputs::None),
            ..Default::default()
        });
    let refusal_diff_slot = build_claim_stage_error(ClaimStagePreEffectRefusalParamsOverrides {
        detail: Some(ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation: ClaimStageOperation::ClaimEscrow,
            expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Intent),
        }),
        unconsumed_inputs: Some(ClaimStageUnconsumedInputs::None),
    });

    // Act
    let refusal_equal = refusal_a == refusal_b;
    let member_equal = member_a == member_b;
    let disposition_differs = member_a != diff_disposition;
    let capability_differs = member_a != diff_capability;
    let recovery_differs = member_a != diff_recovery;
    let unconsumed_form_differs = member_a != diff_unconsumed_form;
    let cause_arm_differs = refusal_same_outer_as_member != member_same_outer_as_refusal;
    let refusal_slot_differs = refusal_same_outer_as_member != refusal_diff_slot;

    // Assert
    assert!(refusal_equal);
    assert!(member_equal);
    assert!(disposition_differs);
    assert!(capability_differs);
    assert!(recovery_differs);
    assert!(unconsumed_form_differs);
    assert!(cause_arm_differs);
    assert!(refusal_slot_differs);
} // error_outer_equality_is_concrete_independent_and_detects_every_outer_mismatch

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, XA-04, X33, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE
/// Contract: Display and Debug on ClaimStageError and constructor params render closed identifier names, safe guidance, unconsumed-input forms, and refusal-detail metadata or <opaque_member_source> without leaking concrete/stub source strings, raw secret bytes, or bypass guidance, and all error types satisfy Send + Sync + 'static.
/// Arrange: ClaimStageError instances covering all six RefusalDetail arms (ReceiptFormRefusal, UnselectedIdentifier, ReplayedFailure, LiveLeaseConflict, KeyPayloadMismatch, AlreadyClaimedSingleUseOutput) and MemberSource (carrying a distinctive canary string that must never appear in Display/Debug), plus move-only constructor param structs.
/// Act: format all errors and constructor params via Display and Debug, and verify Send + Sync + 'static bounds statically.
/// Assert: formatted outputs contain closed names, refusal-detail metadata, guidance, and <opaque_member_source> on member errors, and never contain the opaque source's inner canary string or concrete type name.
#[test]
fn error_display_debug_and_thread_safety_are_secret_free_and_concrete_independent() {
    // Arrange
    assert_send_sync_static::<ClaimStageError>();
    assert_send_sync_static::<ClaimStageErrorIdentifierError>();
    assert_send_sync_static::<BoundedRecoveredPieceGroupKeys>();
    assert_send_sync_static::<BoundedRecoveredPieceGroupKeysOverflowError>();
    assert_send_sync_static::<ClaimStageUnconsumedInputs>();
    assert_send_sync_static::<StubClaimStageMemberError>();

    let opaque_canary = "CANARY_OPAQUE_MEMBER_INTERNAL_SECRET_DO_NOT_LEAK";
    let refusal_receipt = build_claim_stage_error(Default::default());
    let refusal_unselected = build_claim_stage_error(ClaimStagePreEffectRefusalParamsOverrides {
        detail: Some(ClaimStagePreEffectRefusalDetail::UnselectedIdentifier {
            identifier: ClaimStageIdentifier::EscrowClaim,
        }),
        unconsumed_inputs: Some(ClaimStageUnconsumedInputs::None),
    });
    let refusal_mismatch = build_claim_stage_error(ClaimStagePreEffectRefusalParamsOverrides {
        detail: Some(ClaimStagePreEffectRefusalDetail::KeyPayloadMismatch),
        unconsumed_inputs: Some(ClaimStageUnconsumedInputs::None),
    });
    let refusal_lease = build_claim_stage_settled_or_in_flight_refusal_error(
        ClaimStageSettledOrInFlightRefusalParamsOverrides {
            detail: Some(ClaimStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight),
            failed_capability: Some(ClaimStageFailedCapability::IdempotencyCustody),
        },
    );
    let refusal_replayed = build_claim_stage_settled_or_in_flight_refusal_error(Default::default());
    let refusal_claimed = build_claim_stage_settled_or_in_flight_refusal_error(
        ClaimStageSettledOrInFlightRefusalParamsOverrides {
            detail: Some(ClaimStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput),
            failed_capability: Some(ClaimStageFailedCapability::IssuanceSecretHandover),
        },
    );
    let member_pre =
        build_claim_stage_pre_effect_member_error(ClaimStagePreEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(DistinctOpaqueMemberError {
                secret_marker: opaque_canary,
            })),
            ..Default::default()
        });
    let member_post = build_claim_stage_post_effect_member_error(
        ClaimStagePostEffectMemberErrorParamsOverrides {
            outcome: Some(ClaimStagePostEffectMemberOutcome::SettledPostEffect {
                recovery_action: ClaimStageSettledRecoveryAction::InspectSettledOutcomeAndReplan,
            }),
            member_source: Some(Box::new(DistinctOpaqueMemberError {
                secret_marker: opaque_canary,
            })),
            ..Default::default()
        },
    );
    let pre_refusal_params = build_claim_stage_pre_effect_refusal_params(Default::default());
    let pre_member_params = build_claim_stage_pre_effect_member_error_params(
        ClaimStagePreEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(DistinctOpaqueMemberError {
                secret_marker: opaque_canary,
            })),
            ..Default::default()
        },
    );
    let post_member_params = build_claim_stage_post_effect_member_error_params(
        ClaimStagePostEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(DistinctOpaqueMemberError {
                secret_marker: opaque_canary,
            })),
            ..Default::default()
        },
    );

    // Act
    let receipt_display = refusal_receipt.to_string();
    let receipt_debug = format!("{refusal_receipt:?}");
    let unselected_display = refusal_unselected.to_string();
    let unselected_debug = format!("{refusal_unselected:?}");
    let mismatch_display = refusal_mismatch.to_string();
    let mismatch_debug = format!("{refusal_mismatch:?}");
    let lease_display = refusal_lease.to_string();
    let lease_debug = format!("{refusal_lease:?}");
    let replayed_display = refusal_replayed.to_string();
    let replayed_debug = format!("{refusal_replayed:?}");
    let claimed_display = refusal_claimed.to_string();
    let claimed_debug = format!("{refusal_claimed:?}");
    let member_pre_display = member_pre.to_string();
    let member_pre_debug = format!("{member_pre:?}");
    let member_post_display = member_post.to_string();
    let member_post_debug = format!("{member_post:?}");
    let params_debugs = [
        format!("{pre_refusal_params:?}"),
        format!("{pre_member_params:?}"),
        format!("{post_member_params:?}"),
    ];

    // Assert
    assert!(receipt_display.contains("value_refusal"));
    assert!(receipt_display.contains("escrow_claim_settlement"));
    assert!(receipt_display.contains("fix_plan_or_receipt_form"));
    assert!(receipt_display.contains(refusal_receipt.recovery_action().guidance()));
    assert!(receipt_display.contains("voucher"));
    assert!(receipt_debug.contains("ClaimStageError"));
    assert!(receipt_debug.contains("ReceiptFormRefusal"));

    assert!(unselected_display.contains("unselected_identifier"));
    assert!(unselected_display.contains("escrow_claim"));
    assert!(unselected_debug.contains("UnselectedIdentifier"));

    assert!(mismatch_display.contains("key_payload_mismatch"));
    assert!(mismatch_debug.contains("KeyPayloadMismatch"));

    assert!(lease_display.contains("ambiguous_in_flight_failure"));
    assert!(lease_display.contains("live_lease_conflict"));
    assert!(lease_debug.contains("LiveLeaseConflict"));

    assert!(replayed_display.contains("settled_post_effect_failure"));
    assert!(replayed_display.contains("replayed_failure"));
    assert!(replayed_display.contains("v1"));
    assert!(replayed_debug.contains("ReplayedFailure"));

    assert!(claimed_display.contains("already_claimed_single_use_output"));
    assert!(claimed_display.contains("use_existing_settled_output"));
    assert!(claimed_debug.contains("AlreadyClaimedSingleUseOutput"));

    for text in [
        &member_pre_display,
        &member_pre_debug,
        &member_post_display,
        &member_post_debug,
    ] {
        assert!(text.contains("<opaque_member_source>"));
        assert!(!text.contains(opaque_canary));
        assert!(!text.contains("DistinctOpaqueMemberError"));
    }
    for param_debug in &params_debugs {
        assert!(!param_debug.contains(opaque_canary));
        assert!(!param_debug.contains("DistinctOpaqueMemberError"));
    }
} // error_display_debug_and_thread_safety_are_secret_free_and_concrete_independent
