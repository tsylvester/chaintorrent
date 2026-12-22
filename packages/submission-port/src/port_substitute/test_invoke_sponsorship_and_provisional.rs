//! Unit tests covering sponsorship budget/quota exhaustion (`RO-01`, `LC07`) for [`super::super`].

use std::collections::BTreeSet;

use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::declaration::{SubmissionFinalityMode, SubmissionIdentifier};
use crate::error::{
    PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail,
    SponsoredSubmissionFundingMode, SubmissionError, SubmissionRecoveryAction,
    TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
};
use crate::port::{ISubmissionPort, SubmissionPortParams};

use super::super::{
    InspectSubmissionSnapshotParams, InspectSubmissionSnapshotPayload,
    SubmissionPortSubstituteConstructorParamsOverrides, SubmissionSubstituteState,
    TransitionSubmissionStateParams, TransitionSubmissionStatePayload,
    build_submission_port_substitute,
};
use super::fixtures::{
    block_on_test, build_aligned_quota_for_dedup, build_aligned_sponsorship_for_dedup,
    build_base_chain_id, build_base_intent_and_dedup, build_fresh_payload,
    build_sponsored_declaration, build_sponsored_submit_plan, build_valid_tls_profile,
    with_captured_telemetry,
};

/// Covers: LC07, RO-01, X33, BRANCH-INVOKE-SPONSORSHIP-BUDGET-OR-QUOTA-EXHAUSTED
/// Contract: Sponsored SubmitIntent refuses SponsorPoolDepleted, per-submission cost exceeding plan.max_sponsor_units, pool exhaustion, expired/under-cap SponsorshipEnvelope, QuotaAllowance::checked_debit failure, and cumulative grantee-spend exhaustion with PreEffectFailure, SponsorshipBudgetOrQuotaRefused, QueueUntilSponsorshipReturns, intact SignedIntentProduct recovery, zero nonce/budget mutation, and budget setting events.
/// Arrange: Sponsored Paymaster substitutes with bounded budgets and quotas across each exhaustion trigger.
/// Act: invoke SubmitIntent for each exhaustion trigger under with_captured_telemetry.
/// Assert: every trigger returns exact PreEffectFailure SponsorshipBudgetOrQuotaRefused with QueueUntilSponsorshipReturns and intact SignedIntentProduct recovery without consuming nonces or budget, and emits declaration.max_sponsor_units and submission_plan_params.max_sponsor_units setting events.
#[test]
fn invoke_refuses_sponsorship_budget_and_quota_exhaustion_without_mutation() -> Result<(), String> {
    // Arrange
    let decl = build_sponsored_declaration(
        SubmissionIdentifier::Paymaster,
        SubmissionFinalityMode::Terminal,
    );
    let sub =
        build_submission_port_substitute(SubmissionPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl),
            initial_sponsor_budget_units: Some(150),
            units_per_sponsored_submission: Some(100),
            ..Default::default()
        });
    let tls = build_valid_tls_profile();
    let chain = build_base_chain_id();
    let plan_cap_50 =
        build_sponsored_submit_plan(chain.clone(), SubmissionFinalityMode::Terminal, false, 50);
    let plan_with_quota =
        build_sponsored_submit_plan(chain, SubmissionFinalityMode::Terminal, true, 500);
    let expected_err = SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
        refusal: TypedSubmissionRefusal::PreEffect {
            disposition: PreEffectSubmissionDisposition::PreEffectFailure,
            identifier: Some(SubmissionIdentifier::Paymaster),
            detail: PreEffectSubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused {
                funding_mode: SponsoredSubmissionFundingMode::Sponsored,
            },
            unconsumed_signed_intent: None,
        },
    });
    let (intent_1, dedup_1) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 1, 0x11, vec![1])?;
    let (intent_1_expected, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 1, 0x11, vec![1])?;
    let (intent_2, dedup_2) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 2, 0x12, vec![2])?;
    let (intent_2_expected, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 2, 0x12, vec![2])?;
    let (intent_3, dedup_3) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 3, 0x13, vec![3])?;
    let (intent_3_expected, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 3, 0x13, vec![3])?;

    // Act 1 — plan.max_sponsor_units < units_per_sponsored_submission
    let sp_50 = build_aligned_sponsorship_for_dedup(&dedup_1, 50, 1_900_000_600);
    let (cap_res, telemetry) = with_captured_telemetry(|| {
        block_on_test(sub.invoke(
            SubmissionPortParams {
                plan_params: plan_cap_50,
            },
            build_fresh_payload(intent_1, tls.clone(), Some(sp_50), None),
        ))
    });
    let cap_split = cap_res
        .err()
        .ok_or_else(|| "expected plan max_sponsor_units refusal".to_owned())?
        .into_recovery_split();
    assert_eq!(cap_split.error_without_input, expected_err);
    assert_eq!(
        cap_split.error_without_input.recovery_action(),
        SubmissionRecoveryAction::QueueUntilSponsorshipReturns
    );
    let intent_1 = cap_split
        .unconsumed_signed_intent
        .ok_or_else(|| "expected intact intent on plan cap refusal".to_owned())?;
    assert!(telemetry.events.iter().any(|ev| {
        ev.get("setting").map(String::as_str) == Some("submission_plan_params.max_sponsor_units")
    }));
    assert!(telemetry.events.iter().any(|ev| {
        ev.get("setting").map(String::as_str) == Some("declaration.max_sponsor_units")
    }));

    // Act 2 — expired SponsorshipEnvelope
    let expired_sp = build_aligned_sponsorship_for_dedup(&dedup_1, 500, 1_600_000_000);
    let valid_quota = build_aligned_quota_for_dedup(
        &dedup_1,
        500,
        150,
        1_900_000_600,
        BTreeSet::from([IntentActionKind::Grant]),
    );
    let expired_split = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan_with_quota.clone(),
        },
        build_fresh_payload(
            intent_1,
            tls.clone(),
            Some(expired_sp),
            Some(valid_quota.clone()),
        ),
    ))
    .err()
    .ok_or_else(|| "expected expired sponsorship refusal".to_owned())?
    .into_recovery_split();
    assert_eq!(expired_split.error_without_input, expected_err);
    let intent_1 = expired_split
        .unconsumed_signed_intent
        .ok_or_else(|| "expected intact intent on expired sponsorship".to_owned())?;

    // Act 3 — under-cap SponsorshipEnvelope (max_sponsor_units < cost)
    let undercap_sp = build_aligned_sponsorship_for_dedup(&dedup_1, 80, 1_900_000_600);
    let undercap_split = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan_with_quota.clone(),
        },
        build_fresh_payload(
            intent_1,
            tls.clone(),
            Some(undercap_sp),
            Some(valid_quota.clone()),
        ),
    ))
    .err()
    .ok_or_else(|| "expected under-cap sponsorship refusal".to_owned())?
    .into_recovery_split();
    assert_eq!(undercap_split.error_without_input, expected_err);
    let intent_1 = undercap_split
        .unconsumed_signed_intent
        .ok_or_else(|| "expected intact intent on under-cap sponsorship".to_owned())?;

    // Act 4 — QuotaAllowance::checked_debit refusal (remaining_units < cost)
    let low_quota = build_aligned_quota_for_dedup(
        &dedup_1,
        500,
        50,
        1_900_000_600,
        BTreeSet::from([IntentActionKind::Grant]),
    );
    let valid_sp_1 = build_aligned_sponsorship_for_dedup(&dedup_1, 500, 1_900_000_600);
    let low_quota_split = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan_with_quota.clone(),
        },
        build_fresh_payload(
            intent_1,
            tls.clone(),
            Some(valid_sp_1.clone()),
            Some(low_quota),
        ),
    ))
    .err()
    .ok_or_else(|| "expected low quota refusal".to_owned())?
    .into_recovery_split();
    assert_eq!(low_quota_split.error_without_input, expected_err);
    let intent_1 = low_quota_split
        .unconsumed_signed_intent
        .ok_or_else(|| "expected intact intent on low quota".to_owned())?;

    // Act 5 — SponsorPoolDepleted state refuses even when pool balance is 150
    let _ = sub.transition_service_state(
        TransitionSubmissionStateParams {
            target_state: SubmissionSubstituteState::SponsorPoolDepleted,
        },
        TransitionSubmissionStatePayload,
    );
    let depleted_split = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan_with_quota.clone(),
        },
        build_fresh_payload(
            intent_1,
            tls.clone(),
            Some(valid_sp_1.clone()),
            Some(valid_quota.clone()),
        ),
    ))
    .err()
    .ok_or_else(|| "expected SponsorPoolDepleted refusal".to_owned())?
    .into_recovery_split();
    assert_eq!(depleted_split.error_without_input, expected_err);
    let intent_1 = depleted_split
        .unconsumed_signed_intent
        .ok_or_else(|| "expected intact intent on SponsorPoolDepleted".to_owned())?;
    assert_eq!(intent_1, intent_1_expected);

    // Act 6 — Healthy spend of 100 leaves 50 remaining, so second submission exhausts pool, and cumulative grantee-spend blocks when budget is refilled
    let _ = sub.transition_service_state(
        TransitionSubmissionStateParams {
            target_state: SubmissionSubstituteState::Healthy,
        },
        TransitionSubmissionStatePayload,
    );
    let _ = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan_with_quota.clone(),
        },
        build_fresh_payload(
            intent_1,
            tls.clone(),
            Some(valid_sp_1),
            Some(valid_quota.clone()),
        ),
    ))
    .map_err(|e| e.to_string())?;
    let valid_sp_2 = build_aligned_sponsorship_for_dedup(&dedup_2, 500, 1_900_000_600);
    let pool_exhaust_split = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan_with_quota.clone(),
        },
        build_fresh_payload(
            intent_2,
            tls.clone(),
            Some(valid_sp_2),
            Some(valid_quota.clone()),
        ),
    ))
    .err()
    .ok_or_else(|| "expected pool exhaustion on second submission".to_owned())?
    .into_recovery_split();
    assert_eq!(pool_exhaust_split.error_without_input, expected_err);
    assert_eq!(
        pool_exhaust_split.unconsumed_signed_intent,
        Some(intent_2_expected)
    );

    let _ = sub
        .set_remaining_sponsor_budget(
            super::super::SetSponsorBudgetParams {
                remaining_units: 500,
            },
            super::super::SetSponsorBudgetPayload,
        )
        .map_err(|e| e.to_string())?;
    let valid_sp_3 = build_aligned_sponsorship_for_dedup(&dedup_3, 500, 1_900_000_600);
    let cumulative_split = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan_with_quota,
        },
        build_fresh_payload(intent_3, tls, Some(valid_sp_3), Some(valid_quota)),
    ))
    .err()
    .ok_or_else(|| "expected cumulative grantee-spend exhaustion".to_owned())?
    .into_recovery_split();

    // Assert
    assert_eq!(cumulative_split.error_without_input, expected_err);
    assert_eq!(
        cumulative_split.unconsumed_signed_intent,
        Some(intent_3_expected)
    );
    let snap = sub.inspect_snapshot(
        InspectSubmissionSnapshotParams,
        InspectSubmissionSnapshotPayload,
    );
    assert_eq!(snap.consumed_nonce_count, 1);
    assert_eq!(snap.remaining_sponsor_budget_units, 500);
    Ok(())
} // invoke_refuses_sponsorship_budget_and_quota_exhaustion_without_mutation
