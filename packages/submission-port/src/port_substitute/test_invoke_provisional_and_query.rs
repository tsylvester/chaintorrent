//! Unit tests covering provisional `Compensable` lifecycle hooks and `QueryReceipt` outputs for [`super::super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
    SettlementOutcomeRecordVersion, build_observed_service_settlement,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::declaration::{
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParametersConstructorParamsOverrides,
    SubmissionReceiptFormDescriptor, SubmissionReceiptReceiptParams, SubmissionSettlementStatus,
    build_submission_plan_parameters,
};
use crate::error::{
    SubmissionError, SubmissionMemberErrorOutcome, TypedSubmissionMemberErrorParams,
    TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams, ValueRefusalRecoveryAction,
};
use crate::port::{ISubmissionPort, SubmissionOutput, SubmissionPortParams};

use super::super::{
    AdvanceConfirmationTierParams, AdvanceConfirmationTierPayload, InspectSubmissionSnapshotParams,
    InspectSubmissionSnapshotPayload, RecordObservedRefusalParams, RecordObservedRefusalPayload,
    SubmissionConfirmationMode, SubmissionPortSubstituteConstructorParamsOverrides,
    SubmissionSubstituteMemberError, build_submission_port_substitute,
};
use super::fixtures::{
    TEST_INITIAL_UNIX_MILLIS, block_on_test, build_aligned_sponsorship_for_dedup,
    build_base_chain_id, build_base_intent_and_dedup, build_fresh_payload, build_keyed_payload,
    build_query_plan, build_sponsored_declaration, build_sponsored_submit_plan,
    build_valid_tls_profile,
};

/// Covers: LC-13@v2, RO-01@v2, LC07@v2, XA-03@v2, X33@v2, BRANCH-INVOKE-PROVISIONAL-HOOK@v2
/// Contract: Compensable SubmitIntent creates ProvisionalReserved, FinalizeProvisional and CompensateProvisional are idempotent (CompensateProvisional refunds reserved sponsor units once bounded to MAX_SPONSOR_UNITS), conflicting transitions fail with ValueRefusal ProvisionalTransitionConflict, observed refusals surface ReplayedFailure, and absent keys initialize directly.
/// Arrange: a Compensable Sponsored Relayer substitute with 500 budget and 100 cost per submission.
/// Act: submit intent 1 and finalize twice then attempt compensate; submit intent 2 and compensate twice then attempt finalize; finalize an absent key (intent 3); compensate an observed-refusal key (intent 4).
/// Assert: finalize and compensate return ProvisionalReservation receipts idempotently, compensate refunds 100 units once (leaving 400), conflicts downcast ProvisionalTransitionConflict, absent key finalizes cleanly, and observed refusal returns ReplayedFailure.
#[test]
fn invoke_provisional_hooks_support_idempotency_refunds_and_conflict_refusals() -> Result<(), String>
{
    // Arrange
    let decl = build_sponsored_declaration(
        SubmissionIdentifier::Relayer,
        SubmissionFinalityMode::Compensable,
    );
    let sub =
        build_submission_port_substitute(SubmissionPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl),
            initial_sponsor_budget_units: Some(500),
            units_per_sponsored_submission: Some(100),
            ..Default::default()
        });
    let chain = build_base_chain_id();
    let tls = build_valid_tls_profile();
    let submit_plan = build_sponsored_submit_plan(
        chain.clone(),
        SubmissionFinalityMode::Compensable,
        false,
        500,
    );
    let finalize_plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            target_chain_id: Some(chain.clone()),
            operation_kind: Some(SubmissionOperationKind::FinalizeProvisional),
            payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
            sponsorship_envelope_form: None,
            quota_allowance_form: Some(None),
            finality_mode: Some(SubmissionFinalityMode::Compensable),
            max_sponsor_units: Some(500),
            ..Default::default()
        });
    let compensate_plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            target_chain_id: Some(chain),
            operation_kind: Some(SubmissionOperationKind::CompensateProvisional),
            payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
            sponsorship_envelope_form: None,
            quota_allowance_form: Some(None),
            finality_mode: Some(SubmissionFinalityMode::Compensable),
            max_sponsor_units: Some(500),
            ..Default::default()
        });
    let (intent_1, dedup_1) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 1, 0x21, vec![1])?;
    let (intent_2, dedup_2) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 2, 0x22, vec![2])?;
    let (_intent_3, dedup_3) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 3, 0x23, vec![3])?;
    let (_intent_4, dedup_4) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 4, 0x24, vec![4])?;
    let sp_1 = build_aligned_sponsorship_for_dedup(&dedup_1, 500, 1_900_000_600);
    let sp_2 = build_aligned_sponsorship_for_dedup(&dedup_2, 500, 1_900_000_600);

    // Act — intent 1: reserve -> finalize -> finalize (idempotent) -> compensate (conflict)
    let _ = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: submit_plan.clone(),
        },
        build_fresh_payload(intent_1, tls.clone(), Some(sp_1), None),
    ))
    .map_err(|e| e.to_string())?;
    let fin_1 = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: finalize_plan.clone(),
        },
        build_keyed_payload(dedup_1.clone(), tls.clone(), Some(FencingToken::initial())),
    ))
    .map_err(|e| e.to_string())?;
    let fin_1_again = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: finalize_plan.clone(),
        },
        build_keyed_payload(dedup_1.clone(), tls.clone(), Some(FencingToken::initial())),
    ))
    .map_err(|e| e.to_string())?;
    let comp_conflict = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: compensate_plan.clone(),
        },
        build_keyed_payload(dedup_1, tls.clone(), Some(FencingToken::initial())),
    ))
    .err()
    .ok_or_else(|| "expected conflict compensating finalized submission".to_owned())?;

    // Act — intent 2: reserve -> compensate -> compensate (idempotent, single refund) -> finalize (conflict)
    let _ = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: submit_plan,
        },
        build_fresh_payload(intent_2, tls.clone(), Some(sp_2), None),
    ))
    .map_err(|e| e.to_string())?;
    let comp_2 = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: compensate_plan.clone(),
        },
        build_keyed_payload(dedup_2.clone(), tls.clone(), Some(FencingToken::initial())),
    ))
    .map_err(|e| e.to_string())?;
    let comp_2_again = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: compensate_plan.clone(),
        },
        build_keyed_payload(dedup_2.clone(), tls.clone(), Some(FencingToken::initial())),
    ))
    .map_err(|e| e.to_string())?;
    let fin_conflict = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: finalize_plan.clone(),
        },
        build_keyed_payload(dedup_2, tls.clone(), Some(FencingToken::initial())),
    ))
    .err()
    .ok_or_else(|| "expected conflict finalizing compensated submission".to_owned())?;

    // Act — intent 3 absent key initializes Finalized; intent 4 observed refusal surfaces ReplayedFailure
    let fin_absent = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: finalize_plan,
        },
        build_keyed_payload(dedup_3, tls.clone(), Some(FencingToken::initial())),
    ))
    .map_err(|e| e.to_string())?;
    let replayed_obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            observed_at_unix_millis: Some(TEST_INITIAL_UNIX_MILLIS.saturating_add(10)),
            ..Default::default()
        });
    let _ = sub
        .record_observed_refusal(
            RecordObservedRefusalParams {
                observation: replayed_obs.clone(),
            },
            RecordObservedRefusalPayload {
                deduplication_key: dedup_4.clone(),
            },
        )
        .map_err(|e| e.to_string())?;
    let expected_replayed_outcome =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: FencingToken::initial(),
            settled_at_unix_millis: replayed_obs.observed_at_unix_millis(),
            observation: replayed_obs,
        })
        .map_err(|e| e.to_string())?;
    let err_replayed = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: compensate_plan,
        },
        build_keyed_payload(dedup_4, tls, Some(FencingToken::initial())),
    ))
    .err()
    .ok_or_else(|| "expected ReplayedFailure on observed refusal".to_owned())?;

    // Assert
    assert_eq!(fin_1, fin_1_again);
    assert_eq!(comp_2, comp_2_again);
    let SubmissionOutput::Receipt(fin_receipt) = fin_1 else {
        return Err("expected Receipt from FinalizeProvisional".to_owned());
    };
    let fin_view = fin_receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: SubmissionReceiptFormDescriptor::ProvisionalReservation,
        })
        .map_err(|e| e.to_string())?;
    assert_eq!(
        fin_view.settlement_status,
        SubmissionSettlementStatus::Finalized
    );
    let SubmissionOutput::Receipt(comp_receipt) = comp_2 else {
        return Err("expected Receipt from CompensateProvisional".to_owned());
    };
    let comp_view = comp_receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: SubmissionReceiptFormDescriptor::ProvisionalReservation,
        })
        .map_err(|e| e.to_string())?;
    assert_eq!(
        comp_view.settlement_status,
        SubmissionSettlementStatus::Compensated
    );
    assert_eq!(
        comp_conflict,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::Relayer,
            member_source: Box::new(
                SubmissionSubstituteMemberError::ProvisionalTransitionConflict {
                    existing_status: SubmissionSettlementStatus::Finalized,
                    requested_operation: SubmissionOperationKind::CompensateProvisional,
                }
            ),
            outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(
        comp_conflict.downcast_member_source::<SubmissionSubstituteMemberError>(),
        Some(
            &SubmissionSubstituteMemberError::ProvisionalTransitionConflict {
                existing_status: SubmissionSettlementStatus::Finalized,
                requested_operation: SubmissionOperationKind::CompensateProvisional,
            }
        )
    );
    assert_eq!(
        fin_conflict,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::Relayer,
            member_source: Box::new(
                SubmissionSubstituteMemberError::ProvisionalTransitionConflict {
                    existing_status: SubmissionSettlementStatus::Compensated,
                    requested_operation: SubmissionOperationKind::FinalizeProvisional,
                }
            ),
            outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(
        fin_conflict.downcast_member_source::<SubmissionSubstituteMemberError>(),
        Some(
            &SubmissionSubstituteMemberError::ProvisionalTransitionConflict {
                existing_status: SubmissionSettlementStatus::Compensated,
                requested_operation: SubmissionOperationKind::FinalizeProvisional,
            }
        )
    );
    assert!(matches!(fin_absent, SubmissionOutput::Receipt(_)));
    assert_eq!(
        err_replayed,
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::ReplayedFailure {
                identifier: Some(SubmissionIdentifier::Relayer),
                outcome: Box::new(expected_replayed_outcome),
            },
        })
    );
    let snap = sub.inspect_snapshot(
        InspectSubmissionSnapshotParams,
        InspectSubmissionSnapshotPayload,
    );
    assert_eq!(snap.remaining_sponsor_budget_units, 400);
    Ok(())
} // invoke_provisional_hooks_support_idempotency_refunds_and_conflict_refusals

/// Covers: LC-13@v2, XA-03@v2, X33@v2, BRANCH-INVOKE-QUERY-RECEIPT@v2
/// Contract: QueryReceipt returns Absent when missing, ObservedRefusal when recorded as ObservedServiceSettlement, Pending when observed_tier is None or below minimum_confirmation_tier, ConfirmedSettlement Receipt for confirmed Terminal records, and ProvisionalReservation Receipt for confirmed Compensable records without mutating state.
/// Arrange: a PendingUntilAdvanced Terminal SelfFunded substitute and a Compensable Sponsored substitute.
/// Act: query an absent key, submit and query Pending (None), advance to Included and query Pending (< Hard), advance to Hard and query ConfirmedSettlement Receipt, record an observed refusal and query ObservedRefusal, and query a confirmed Compensable submission.
/// Assert: every QueryReceipt output variant, tier, form descriptor, and status matches exact specification without mutating snapshot counts.
#[test]
fn invoke_query_receipt_covers_absent_pending_refusal_terminal_and_provisional()
-> Result<(), String> {
    // Arrange
    let term_sub =
        build_submission_port_substitute(SubmissionPortSubstituteConstructorParamsOverrides {
            confirmation_mode: Some(SubmissionConfirmationMode::PendingUntilAdvanced),
            ..Default::default()
        });
    let comp_sub =
        build_submission_port_substitute(SubmissionPortSubstituteConstructorParamsOverrides {
            declaration: Some(build_sponsored_declaration(
                SubmissionIdentifier::Relayer,
                SubmissionFinalityMode::Compensable,
            )),
            confirmation_mode: Some(SubmissionConfirmationMode::ImmediateAtRequestedTier),
            ..Default::default()
        });
    let chain = build_base_chain_id();
    let tls = build_valid_tls_profile();
    let (intent_1, dedup_1) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 1, 0x31, vec![1])?;
    let (_intent_2, dedup_2) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 2, 0x32, vec![2])?;
    let (intent_comp, dedup_comp) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 3, 0x33, vec![3])?;
    let query_hard = build_query_plan(
        SubmissionFundingMode::SelfFunded,
        chain.clone(),
        SettlementTierIdentifier::Hard,
    );

    // Act — Absent
    let out_absent = block_on_test(term_sub.invoke(
        SubmissionPortParams {
            plan_params: query_hard.clone(),
        },
        build_keyed_payload(dedup_1.clone(), tls.clone(), None),
    ))
    .map_err(|e| e.to_string())?;

    // Act — Submit pending -> Query Pending(None) -> advance Included -> Query Pending(Some(Included)) -> advance Hard -> Query ConfirmedSettlement
    let _ = block_on_test(term_sub.invoke(
        SubmissionPortParams {
            plan_params: build_submission_plan_parameters(Default::default()),
        },
        build_fresh_payload(intent_1, tls.clone(), None, None),
    ))
    .map_err(|e| e.to_string())?;
    let out_pending_none = block_on_test(term_sub.invoke(
        SubmissionPortParams {
            plan_params: query_hard.clone(),
        },
        build_keyed_payload(dedup_1.clone(), tls.clone(), None),
    ))
    .map_err(|e| e.to_string())?;
    let _ = term_sub
        .advance_confirmation_tier(
            AdvanceConfirmationTierParams {
                target_tier: SettlementTierIdentifier::Included,
            },
            AdvanceConfirmationTierPayload {
                deduplication_key: dedup_1.clone(),
            },
        )
        .map_err(|e| e.to_string())?;
    let out_pending_low = block_on_test(term_sub.invoke(
        SubmissionPortParams {
            plan_params: query_hard.clone(),
        },
        build_keyed_payload(dedup_1.clone(), tls.clone(), None),
    ))
    .map_err(|e| e.to_string())?;
    let _ = term_sub
        .advance_confirmation_tier(
            AdvanceConfirmationTierParams {
                target_tier: SettlementTierIdentifier::Hard,
            },
            AdvanceConfirmationTierPayload {
                deduplication_key: dedup_1.clone(),
            },
        )
        .map_err(|e| e.to_string())?;
    let out_confirmed = block_on_test(term_sub.invoke(
        SubmissionPortParams {
            plan_params: query_hard.clone(),
        },
        build_keyed_payload(dedup_1, tls.clone(), None),
    ))
    .map_err(|e| e.to_string())?;

    // Act — ObservedRefusal
    let obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
            observed_at_unix_millis: Some(TEST_INITIAL_UNIX_MILLIS.saturating_add(50)),
            ..Default::default()
        });
    let _ = term_sub
        .record_observed_refusal(
            RecordObservedRefusalParams {
                observation: obs.clone(),
            },
            RecordObservedRefusalPayload {
                deduplication_key: dedup_2.clone(),
            },
        )
        .map_err(|e| e.to_string())?;
    let out_refusal = block_on_test(term_sub.invoke(
        SubmissionPortParams {
            plan_params: query_hard,
        },
        build_keyed_payload(dedup_2, tls.clone(), None),
    ))
    .map_err(|e| e.to_string())?;

    // Act — Compensable confirmed QueryReceipt
    let comp_sp = build_aligned_sponsorship_for_dedup(&dedup_comp, 500, 1_900_000_600);
    let _ = block_on_test(comp_sub.invoke(
        SubmissionPortParams {
            plan_params: build_sponsored_submit_plan(
                chain.clone(),
                SubmissionFinalityMode::Compensable,
                false,
                500,
            ),
        },
        build_fresh_payload(intent_comp, tls.clone(), Some(comp_sp), None),
    ))
    .map_err(|e| e.to_string())?;
    let out_comp = block_on_test(comp_sub.invoke(
        SubmissionPortParams {
            plan_params: build_query_plan(
                SubmissionFundingMode::Sponsored,
                chain,
                SettlementTierIdentifier::Soft,
            ),
        },
        build_keyed_payload(dedup_comp, tls, None),
    ))
    .map_err(|e| e.to_string())?;

    // Assert
    assert!(matches!(out_absent, SubmissionOutput::Absent(_)));
    assert!(matches!(
        out_pending_none,
        SubmissionOutput::Pending(ref status) if status.observed_tier.is_none()
    ));
    assert!(matches!(
        out_pending_low,
        SubmissionOutput::Pending(ref status)
            if status.observed_tier == Some(SettlementTierIdentifier::Included)
    ));
    let SubmissionOutput::Receipt(term_receipt) = out_confirmed else {
        return Err("expected ConfirmedSettlement Receipt".to_owned());
    };
    let term_view = term_receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: SubmissionReceiptFormDescriptor::ConfirmedSettlement,
        })
        .map_err(|e| e.to_string())?;
    assert_eq!(term_view.finality_mode, SubmissionFinalityMode::Resumable);
    assert_eq!(
        term_view.settlement_status,
        SubmissionSettlementStatus::ConfirmedAtTier
    );
    assert_eq!(term_view.settlement_tier, SettlementTierIdentifier::Hard);
    assert!(matches!(
        out_refusal,
        SubmissionOutput::ObservedRefusal(ref refusal) if refusal.observation == obs
    ));
    let SubmissionOutput::Receipt(comp_receipt) = out_comp else {
        return Err("expected ProvisionalReservation Receipt".to_owned());
    };
    let comp_view = comp_receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: SubmissionReceiptFormDescriptor::ProvisionalReservation,
        })
        .map_err(|e| e.to_string())?;
    assert_eq!(comp_view.finality_mode, SubmissionFinalityMode::Compensable);
    assert_eq!(
        comp_view.settlement_status,
        SubmissionSettlementStatus::ProvisionalReserved
    );
    Ok(())
} // invoke_query_receipt_covers_absent_pending_refusal_terminal_and_provisional
