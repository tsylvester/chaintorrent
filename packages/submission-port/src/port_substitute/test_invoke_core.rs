//! Unit tests covering explicit `IntentNonce` replay & stale floor, post-effect revert & ambiguous broadcast, and healthy `SubmitIntent` with `tracing` telemetry for [`super::super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
    SettlementOutcomeRecordVersion, build_observed_service_settlement,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::declaration::{
    SubmissionFingerprintParams, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionOperationKind, SubmissionPlanParametersConstructorParamsOverrides,
    SubmissionReceiptFormDescriptor, SubmissionReceiptReceiptParams, SubmissionSettlementStatus,
    build_submission_plan_parameters,
};
use crate::error::{
    AmbiguousInFlightRecoveryAction, SettledPostEffectRecoveryAction, SubmissionError,
    SubmissionMemberErrorOutcome, TypedSubmissionMemberErrorParams, TypedSubmissionRefusal,
    TypedSubmissionRefusalErrorParams, ValueRefusalRecoveryAction,
};
use crate::port::{ISubmissionPort, SubmissionOutput, SubmissionPortParams};

use super::super::{
    RecordObservedRefusalParams, RecordObservedRefusalPayload, SUBSTITUTE_TX_ID_DIGEST_KEY,
    SubmissionConfirmationMode, SubmissionPortSubstituteConstructorParamsOverrides,
    SubmissionSubstituteMemberError, SubmissionSubstituteState, TransitionSubmissionStateParams,
    TransitionSubmissionStatePayload, build_submission_port_substitute,
};
use super::fixtures::{
    TEST_INITIAL_UNIX_MILLIS, block_on_test, build_base_chain_id, build_base_intent_and_dedup,
    build_fresh_payload, build_keyed_payload, build_pq_chain_id, build_query_plan,
    build_valid_tls_profile, with_captured_telemetry,
};

/// Covers: LC-13, X33, BRANCH-INVOKE-NONCE-REPLAY-OR-STALE-REFUSED
/// Contract: SubmitIntent rejects re-signed/mauled replays with distinct signature bytes at the same explicit IntentNonce, rejects distinct payloads at the same IntentNonce, and enforces enforce_monotonic_nonce_floor against lower stale nonces while returning the unconsumed SignedIntentProduct intact by move.
/// Arrange: a SelfFunded substitute with enforce_monotonic_nonce_floor == true and one with false; intents at nonce 5 (two signatures + distinct payload) and stale nonce 3.
/// Act: submit nonce 5, then submit mutated-signature nonce 5, distinct-payload nonce 5, and stale nonce 3 (both monotonic-true and monotonic-false).
/// Assert: mutated-signature replay sets same_deduplication_key == true, distinct-payload replay sets same_deduplication_key == false, stale nonce returns StaleIntentNonceRefused when monotonic floor is enabled and succeeds when disabled, and every refusal returns the intact SignedIntentProduct.
#[test]
fn invoke_enforces_explicit_intent_nonce_replay_and_monotonic_floor() -> Result<(), String> {
    // Arrange
    let strict_sub = build_submission_port_substitute(Default::default());
    let relaxed_sub =
        build_submission_port_substitute(SubmissionPortSubstituteConstructorParamsOverrides {
            enforce_monotonic_nonce_floor: Some(false),
            ..Default::default()
        });
    let plan = build_submission_plan_parameters(Default::default());
    let tls = build_valid_tls_profile();
    let (intent_5a, dedup_5a) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 5, 0x41, vec![0xAA])?;
    let (intent_5b, dedup_5b) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 5, 0x99, vec![0xAA])?;
    let (expected_5b, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 5, 0x99, vec![0xAA])?;
    let (intent_5_conflict, _) =
        build_base_intent_and_dedup(IntentActionKind::RequestGrants, 5, 0x42, vec![0xBB])?;
    let (expected_5_conflict, _) =
        build_base_intent_and_dedup(IntentActionKind::RequestGrants, 5, 0x42, vec![0xBB])?;
    let (intent_3_strict, dedup_3_strict) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 3, 0x43, vec![0xCC])?;
    let (expected_3_strict, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 3, 0x43, vec![0xCC])?;
    let (intent_5_relaxed, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 5, 0x44, vec![0xAA])?;
    let (intent_3_relaxed, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 3, 0x45, vec![0xCC])?;
    assert_eq!(dedup_5a, dedup_5b);

    // Act
    let _ = block_on_test(strict_sub.invoke(
        SubmissionPortParams {
            plan_params: plan.clone(),
        },
        build_fresh_payload(intent_5a, tls.clone(), None, None),
    ))
    .map_err(|e| e.to_string())?;
    let err_same_dedup = block_on_test(strict_sub.invoke(
        SubmissionPortParams {
            plan_params: plan.clone(),
        },
        build_fresh_payload(intent_5b, tls.clone(), None, None),
    ))
    .err()
    .ok_or_else(|| "expected signature-independent replay refusal".to_owned())?;
    let err_conflict = block_on_test(strict_sub.invoke(
        SubmissionPortParams {
            plan_params: plan.clone(),
        },
        build_fresh_payload(intent_5_conflict, tls.clone(), None, None),
    ))
    .err()
    .ok_or_else(|| "expected conflicting payload replay refusal".to_owned())?;
    let err_stale = block_on_test(strict_sub.invoke(
        SubmissionPortParams {
            plan_params: plan.clone(),
        },
        build_fresh_payload(intent_3_strict, tls.clone(), None, None),
    ))
    .err()
    .ok_or_else(|| "expected stale nonce refusal".to_owned())?;

    let _ = block_on_test(relaxed_sub.invoke(
        SubmissionPortParams {
            plan_params: plan.clone(),
        },
        build_fresh_payload(intent_5_relaxed, tls.clone(), None, None),
    ))
    .map_err(|e| e.to_string())?;
    let relaxed_ok = block_on_test(relaxed_sub.invoke(
        SubmissionPortParams { plan_params: plan },
        build_fresh_payload(intent_3_relaxed, tls, None, None),
    ));

    // Assert
    assert_eq!(
        err_same_dedup.downcast_member_source::<SubmissionSubstituteMemberError>(),
        Some(&SubmissionSubstituteMemberError::IntentNonceReplayRefused {
            intent_nonce: dedup_5a.intent_nonce(),
            same_deduplication_key: true,
        })
    );
    let same_dedup_split = err_same_dedup.into_recovery_split();
    assert_eq!(
        same_dedup_split.error_without_input,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::SelfFunded,
            member_source: Box::new(SubmissionSubstituteMemberError::IntentNonceReplayRefused {
                intent_nonce: dedup_5a.intent_nonce(),
                same_deduplication_key: true,
            }),
            outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(same_dedup_split.unconsumed_signed_intent, Some(expected_5b));

    assert_eq!(
        err_conflict.downcast_member_source::<SubmissionSubstituteMemberError>(),
        Some(&SubmissionSubstituteMemberError::IntentNonceReplayRefused {
            intent_nonce: dedup_5a.intent_nonce(),
            same_deduplication_key: false,
        })
    );
    let conflict_split = err_conflict.into_recovery_split();
    assert_eq!(
        conflict_split.error_without_input,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::SelfFunded,
            member_source: Box::new(SubmissionSubstituteMemberError::IntentNonceReplayRefused {
                intent_nonce: dedup_5a.intent_nonce(),
                same_deduplication_key: false,
            }),
            outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(
        conflict_split.unconsumed_signed_intent,
        Some(expected_5_conflict)
    );

    assert_eq!(
        err_stale.downcast_member_source::<SubmissionSubstituteMemberError>(),
        Some(&SubmissionSubstituteMemberError::StaleIntentNonceRefused {
            presented_nonce: dedup_3_strict.intent_nonce(),
            highest_consumed_nonce: dedup_5a.intent_nonce(),
        })
    );
    let stale_split = err_stale.into_recovery_split();
    assert_eq!(
        stale_split.error_without_input,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::SelfFunded,
            member_source: Box::new(SubmissionSubstituteMemberError::StaleIntentNonceRefused {
                presented_nonce: dedup_3_strict.intent_nonce(),
                highest_consumed_nonce: dedup_5a.intent_nonce(),
            }),
            outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(
        stale_split.unconsumed_signed_intent,
        Some(expected_3_strict)
    );
    assert!(relaxed_ok.is_ok());
    Ok(())
} // invoke_enforces_explicit_intent_nonce_replay_and_monotonic_floor

/// Covers: LC-13, RO-02, XA-03, X33, BRANCH-INVOKE-POST-EFFECT-REVERT-OR-AMBIGUOUS-BROADCAST, BRANCH-INVOKE-SUBMIT-HEALTHY
/// Contract: SettledPostEffectRevert consumes single-use intent and records ObservedServiceSettlement returning SettledPostEffectFailure; AmbiguousBroadcastInFlight consumes single-use intent and records pending entry returning AmbiguousInFlightFailure; Healthy SubmitIntent derives signature-independent tx_or_operation_id, serves ResumeByKey idempotently, replays observed refusals as ReplayedFailure, leaves SelfFunded unaffected by SponsorPoolDepleted, and emits submission_substitute_invoke tracing telemetry.
/// Arrange: a SelfFunded substitute exercised across Healthy, SponsorPoolDepleted, SettledPostEffectRevert, and AmbiguousBroadcastInFlight states.
/// Act: execute Healthy Fresh SubmitIntent (capturing telemetry), Healthy ResumeByKey replay, ResumeByKey against an ObservedRefusal, SponsorPoolDepleted SubmitIntent on SelfFunded, SettledPostEffectRevert SubmitIntent, and AmbiguousBroadcastInFlight SubmitIntent.
/// Assert: receipt tx_or_operation_id matches input_fingerprint under SUBSTITUTE_TX_ID_DIGEST_KEY, ResumeByKey replays receipt idempotently and refuses observed refusals with ReplayedFailure, post-effect failures consume SignedIntentProduct and record expected entries, and telemetry captures submission_substitute_invoke span and outcome event.
#[test]
fn invoke_healthy_submit_and_post_effect_revert_or_ambiguous_states() -> Result<(), String> {
    // Arrange
    let sub =
        build_submission_port_substitute(SubmissionPortSubstituteConstructorParamsOverrides {
            confirmation_mode: Some(SubmissionConfirmationMode::ImmediateAtRequestedTier),
            ..Default::default()
        });
    let plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            minimum_confirmation_tier: Some(SettlementTierIdentifier::Soft),
            ..Default::default()
        });
    let tls = build_valid_tls_profile();
    let (intent_1, dedup_1) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 1, 0x51, vec![1])?;
    let (intent_2, dedup_2) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 2, 0x52, vec![2])?;
    let (intent_3, dedup_3) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 3, 0x53, vec![3])?;
    let (intent_4, dedup_4) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 4, 0x54, vec![4])?;
    let (_intent_5, dedup_5) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 5, 0x55, vec![5])?;
    let expected_tx_id = *dedup_1
        .input_fingerprint(SubmissionFingerprintParams {
            digest_key: SUBSTITUTE_TX_ID_DIGEST_KEY,
        })
        .map_err(|e| e.to_string())?
        .as_bytes();

    // Act — Healthy Fresh + ResumeByKey idempotency + telemetry
    let (fresh_res, telemetry) = with_captured_telemetry(|| {
        block_on_test(sub.invoke(
            SubmissionPortParams {
                plan_params: plan.clone(),
            },
            build_fresh_payload(intent_1, tls.clone(), None, None),
        ))
    });
    let fresh_out = fresh_res.map_err(|e| e.to_string())?;
    let resume_out = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan.clone(),
        },
        build_keyed_payload(dedup_1, tls.clone(), Some(FencingToken::initial())),
    ))
    .map_err(|e| e.to_string())?;

    // Act — ResumeByKey against observed refusal
    let replayed_obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            observed_at_unix_millis: Some(TEST_INITIAL_UNIX_MILLIS.saturating_add(50)),
            ..Default::default()
        });
    let _ = sub
        .record_observed_refusal(
            RecordObservedRefusalParams {
                observation: replayed_obs.clone(),
            },
            RecordObservedRefusalPayload {
                deduplication_key: dedup_5.clone(),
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
    let err_replayed_refusal = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan.clone(),
        },
        build_keyed_payload(dedup_5, tls.clone(), Some(FencingToken::initial())),
    ))
    .err()
    .ok_or_else(|| "expected ReplayedFailure on observed refusal".to_owned())?;

    // Act — SponsorPoolDepleted does not block SelfFunded
    let _ = sub.transition_service_state(
        TransitionSubmissionStateParams {
            target_state: SubmissionSubstituteState::SponsorPoolDepleted,
        },
        TransitionSubmissionStatePayload,
    );
    let sf_during_depletion = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan.clone(),
        },
        build_fresh_payload(intent_2, tls.clone(), None, None),
    ));

    // Act — SettledPostEffectRevert
    let _ = sub.transition_service_state(
        TransitionSubmissionStateParams {
            target_state: SubmissionSubstituteState::SettledPostEffectRevert,
        },
        TransitionSubmissionStatePayload,
    );
    let err_revert = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan.clone(),
        },
        build_fresh_payload(intent_3, tls.clone(), None, None),
    ))
    .err()
    .ok_or_else(|| "expected SettledPostEffectRevert error".to_owned())?;

    // Act — AmbiguousBroadcastInFlight
    let _ = sub.transition_service_state(
        TransitionSubmissionStateParams {
            target_state: SubmissionSubstituteState::AmbiguousBroadcastInFlight,
        },
        TransitionSubmissionStatePayload,
    );
    let err_ambig = block_on_test(sub.invoke(
        SubmissionPortParams { plan_params: plan },
        build_fresh_payload(intent_4, tls.clone(), None, None),
    ))
    .err()
    .ok_or_else(|| "expected AmbiguousBroadcastInFlight error".to_owned())?;

    let query_plan = build_query_plan(
        SubmissionFundingMode::SelfFunded,
        build_base_chain_id(),
        SettlementTierIdentifier::Soft,
    );
    let revert_query = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: query_plan.clone(),
        },
        build_keyed_payload(dedup_3, tls.clone(), None),
    ))
    .map_err(|e| e.to_string())?;
    let ambig_query = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: query_plan,
        },
        build_keyed_payload(dedup_4, tls, None),
    ))
    .map_err(|e| e.to_string())?;

    // Assert
    let SubmissionOutput::Receipt(fresh_receipt) = fresh_out else {
        return Err("expected Receipt output".to_owned());
    };
    let decoded = fresh_receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: SubmissionReceiptFormDescriptor::OnChainCommit,
        })
        .map_err(|e| e.to_string())?;
    assert_eq!(decoded.tx_or_operation_id, expected_tx_id);
    assert_eq!(
        decoded.settlement_status,
        SubmissionSettlementStatus::ConfirmedAtTier
    );
    assert_eq!(decoded.settlement_tier, SettlementTierIdentifier::Soft);
    assert_eq!(resume_out, SubmissionOutput::Receipt(fresh_receipt));
    assert_eq!(
        err_replayed_refusal,
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::ReplayedFailure {
                identifier: Some(SubmissionIdentifier::SelfFunded),
                outcome: Box::new(expected_replayed_outcome),
            },
        })
    );
    assert!(!err_replayed_refusal.has_unconsumed_signed_intent());
    assert!(sf_during_depletion.is_ok());
    assert_eq!(dedup_2.chain_id(), &build_base_chain_id());

    assert_eq!(
        err_revert,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::SelfFunded,
            member_source: Box::new(SubmissionSubstituteMemberError::OnChainExecutionReverted {
                operation_kind: SubmissionOperationKind::SubmitIntent,
            }),
            outcome: SubmissionMemberErrorOutcome::SettledPostEffectFailure {
                recovery_action: SettledPostEffectRecoveryAction::InspectObservedSettlement,
            },
        })
    );
    assert!(!err_revert.has_unconsumed_signed_intent());
    assert_eq!(
        err_revert.downcast_member_source::<SubmissionSubstituteMemberError>(),
        Some(&SubmissionSubstituteMemberError::OnChainExecutionReverted {
            operation_kind: SubmissionOperationKind::SubmitIntent,
        })
    );
    assert!(matches!(revert_query, SubmissionOutput::ObservedRefusal(_)));

    assert_eq!(
        err_ambig,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::SelfFunded,
            member_source: Box::new(SubmissionSubstituteMemberError::BroadcastOutcomeAmbiguous {
                operation_kind: SubmissionOperationKind::SubmitIntent,
            }),
            outcome: SubmissionMemberErrorOutcome::AmbiguousInFlightFailure {
                recovery_action: AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
            },
        })
    );
    assert!(!err_ambig.has_unconsumed_signed_intent());
    assert_eq!(
        err_ambig.downcast_member_source::<SubmissionSubstituteMemberError>(),
        Some(
            &SubmissionSubstituteMemberError::BroadcastOutcomeAmbiguous {
                operation_kind: SubmissionOperationKind::SubmitIntent,
            }
        )
    );
    assert!(matches!(
        ambig_query,
        SubmissionOutput::Pending(ref status) if status.observed_tier.is_none()
    ));
    assert!(telemetry.spans.iter().any(|s| {
        s.name == "submission_substitute_invoke"
            && s.fields.get("member_identifier").map(String::as_str) == Some("self_funded")
            && s.fields.get("operation_kind").map(String::as_str) == Some("submit_intent")
    }));
    assert!(
        telemetry
            .events
            .iter()
            .any(|ev| { ev.get("duration_millis").is_some() })
    );
    assert_eq!(
        build_pq_chain_id().namespace(),
        protocol_products::intent_and_voucher_forms::Caip2ChainNamespace::ChainPq
    );
    Ok(())
} // invoke_healthy_submit_and_post_effect_revert_or_ambiguous_states
