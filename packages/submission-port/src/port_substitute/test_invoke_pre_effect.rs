//! Unit tests covering `ISubmissionPort::invoke` outer pre-effect states, fresh-envelope operation checks, and receipt/TLS/composition validation for [`super::super`].

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, SignedIntentFormDescriptor, SignedIntentReceiptParams,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::{
    SubmissionDeduplicationKey, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionIdentifier, SubmissionOperationKind, SubmissionPaymentClassForm,
    SubmissionPlanParametersConstructorParamsOverrides, SubmissionSlotIdentifier,
    build_submission_plan_parameters,
};
use crate::error::{
    NonzeroPaidPaymentClassForm, PreEffectRecoveryAction, PreEffectSubmissionDisposition,
    PreEffectSubmissionRefusalDetail, SponsoredSubmissionFundingMode, SubmissionError,
    SubmissionMemberErrorOutcome, TypedSubmissionMemberErrorParams, TypedSubmissionRefusal,
    TypedSubmissionRefusalErrorParams, UnsponsorableIntentAction, ValueRefusalRecoveryAction,
};
use crate::port::{ISubmissionPort, SubmissionPortParams};

use super::super::{
    InspectSubmissionSnapshotParams, InspectSubmissionSnapshotPayload,
    SubmissionPortSubstituteConstructorParamsOverrides, SubmissionSubstituteMemberError,
    SubmissionSubstituteState, TransitionSubmissionStateParams, TransitionSubmissionStatePayload,
    build_submission_port_substitute,
};
use super::fixtures::{
    block_on_test, build_aligned_sponsorship_for_dedup, build_base_chain_id,
    build_base_intent_and_dedup, build_fresh_payload, build_keyed_payload,
    build_pq_intent_and_dedup, build_query_plan, build_sponsored_declaration,
    build_sponsored_submit_plan, build_valid_tls_profile, build_zero_rtt_tls_profile,
    with_captured_telemetry,
};

/// Covers: LC-13, RO-02, XA-03, X33, BRANCH-INVOKE-OUTER-PRE-EFFECT-STATE
/// Contract: PreEffectUnavailable, PreEffectPolicyRejected, and DeadlineElapsedBeforeEffect refuse execution ahead of state mutation, return intact move-only SignedIntentProduct on Fresh and None on ResumeByKey, emit submission_plan_params.deadline_millis on deadline elapsed, and box the exact SubmissionSubstituteMemberError.
/// Arrange: a SelfFunded substitute transitioned across the three outer pre-effect states with Fresh and ResumeByKey payloads.
/// Act: invoke ISubmissionPort::invoke in each state under with_captured_telemetry.
/// Assert: each error matches disposition, recovery action, downcast SubmissionSubstituteMemberError, intact SignedIntentProduct recovery, zero state mutation, and deadline setting event.
#[test]
fn invoke_outer_pre_effect_states_preserve_single_use_and_emit_deadline_setting()
-> Result<(), String> {
    // Arrange
    let sub = build_submission_port_substitute(Default::default());
    let plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            deadline_millis: Some(4_500),
            ..Default::default()
        });
    let tls = build_valid_tls_profile();
    let (intent, dedup) = build_base_intent_and_dedup(IntentActionKind::Grant, 1, 0x11, vec![1])?;
    let (expected_intent, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 1, 0x11, vec![1])?;

    // Act
    let _ = sub.transition_service_state(
        TransitionSubmissionStateParams {
            target_state: SubmissionSubstituteState::PreEffectUnavailable,
        },
        TransitionSubmissionStatePayload,
    );
    let err_unavail = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan.clone(),
        },
        build_fresh_payload(intent, tls.clone(), None, None),
    ))
    .err()
    .ok_or_else(|| "expected PreEffectUnavailable error".to_owned())?;
    let unavail_member = err_unavail
        .downcast_member_source::<SubmissionSubstituteMemberError>()
        .copied();
    let unavail_split = err_unavail.into_recovery_split();
    let recovered_1 = unavail_split
        .unconsumed_signed_intent
        .ok_or_else(|| "expected intact signed intent on PreEffectUnavailable".to_owned())?;
    let recovered_1_matches = recovered_1 == expected_intent;

    let _ = sub.transition_service_state(
        TransitionSubmissionStateParams {
            target_state: SubmissionSubstituteState::PreEffectPolicyRejected,
        },
        TransitionSubmissionStatePayload,
    );
    let err_policy = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan.clone(),
        },
        build_fresh_payload(recovered_1, tls.clone(), None, None),
    ))
    .err()
    .ok_or_else(|| "expected PreEffectPolicyRejected error".to_owned())?;
    let policy_member = err_policy
        .downcast_member_source::<SubmissionSubstituteMemberError>()
        .copied();
    let policy_split = err_policy.into_recovery_split();
    let recovered_2 = policy_split
        .unconsumed_signed_intent
        .ok_or_else(|| "expected intact signed intent on PreEffectPolicyRejected".to_owned())?;
    let recovered_2_matches = recovered_2 == expected_intent;

    let _ = sub.transition_service_state(
        TransitionSubmissionStateParams {
            target_state: SubmissionSubstituteState::DeadlineElapsedBeforeEffect,
        },
        TransitionSubmissionStatePayload,
    );
    let (deadline_res, telemetry) = with_captured_telemetry(|| {
        block_on_test(sub.invoke(
            SubmissionPortParams {
                plan_params: plan.clone(),
            },
            build_fresh_payload(recovered_2, tls.clone(), None, None),
        ))
    });
    let err_deadline = deadline_res
        .err()
        .ok_or_else(|| "expected DeadlineElapsedBeforeEffect error".to_owned())?;
    let deadline_member = err_deadline
        .downcast_member_source::<SubmissionSubstituteMemberError>()
        .copied();
    let deadline_split = err_deadline.into_recovery_split();
    let recovered_3 = deadline_split
        .unconsumed_signed_intent
        .ok_or_else(|| "expected intact signed intent on DeadlineElapsedBeforeEffect".to_owned())?;
    let decoded = recovered_3
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: SignedIntentFormDescriptor::EvmEip712,
        })
        .map_err(|e| e.to_string())?;
    let decoded_dedup =
        SubmissionDeduplicationKey::from_signed_intent_view(&decoded).map_err(|e| e.to_string())?;

    let query_plan = build_query_plan(
        SubmissionFundingMode::SelfFunded,
        build_base_chain_id(),
        SettlementTierIdentifier::Soft,
    );
    let err_resume = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: query_plan,
        },
        build_keyed_payload(dedup.clone(), tls, None),
    ))
    .err()
    .ok_or_else(|| "expected DeadlineElapsedBeforeEffect on ResumeByKey".to_owned())?;
    let snap = sub.inspect_snapshot(
        InspectSubmissionSnapshotParams,
        InspectSubmissionSnapshotPayload,
    );

    // Assert
    assert_eq!(
        unavail_member,
        Some(SubmissionSubstituteMemberError::TransportUnavailable {
            operation_kind: SubmissionOperationKind::SubmitIntent,
        })
    );
    assert_eq!(
        unavail_split.error_without_input,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::SelfFunded,
            member_source: Box::new(SubmissionSubstituteMemberError::TransportUnavailable {
                operation_kind: SubmissionOperationKind::SubmitIntent,
            }),
            outcome: SubmissionMemberErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        })
    );
    assert!(recovered_1_matches);
    assert_eq!(
        policy_member,
        Some(SubmissionSubstituteMemberError::PolicyRejected {
            operation_kind: SubmissionOperationKind::SubmitIntent,
        })
    );
    assert_eq!(
        policy_split.error_without_input,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::SelfFunded,
            member_source: Box::new(SubmissionSubstituteMemberError::PolicyRejected {
                operation_kind: SubmissionOperationKind::SubmitIntent,
            }),
            outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: None,
            },
        })
    );
    assert!(recovered_2_matches);
    assert_eq!(
        deadline_member,
        Some(
            SubmissionSubstituteMemberError::DeadlineElapsedBeforeBroadcast {
                operation_kind: SubmissionOperationKind::SubmitIntent,
                deadline_millis: 4_500,
            }
        )
    );
    assert_eq!(
        deadline_split.error_without_input,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::SelfFunded,
            member_source: Box::new(
                SubmissionSubstituteMemberError::DeadlineElapsedBeforeBroadcast {
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                    deadline_millis: 4_500,
                }
            ),
            outcome: SubmissionMemberErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(recovered_3, expected_intent);
    assert_eq!(decoded_dedup, dedup);
    assert!(telemetry.events.iter().any(|ev| {
        ev.get("setting").map(String::as_str) == Some("submission_plan_params.deadline_millis")
    }));
    assert_eq!(
        err_resume,
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::SelfFunded,
            member_source: Box::new(
                SubmissionSubstituteMemberError::DeadlineElapsedBeforeBroadcast {
                    operation_kind: SubmissionOperationKind::QueryReceipt,
                    deadline_millis: 5_000,
                }
            ),
            outcome: SubmissionMemberErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(
        err_resume.downcast_member_source::<SubmissionSubstituteMemberError>(),
        Some(
            &SubmissionSubstituteMemberError::DeadlineElapsedBeforeBroadcast {
                operation_kind: SubmissionOperationKind::QueryReceipt,
                deadline_millis: 5_000,
            }
        )
    );
    assert_eq!(snap.submission_count, 0);
    assert_eq!(snap.consumed_nonce_count, 0);
    Ok(())
} // invoke_outer_pre_effect_states_preserve_single_use_and_emit_deadline_setting

/// Covers: X33, BRANCH-INVOKE-FRESH-DISALLOWED-FOR-OPERATION
/// Contract: presenting a Fresh SignedIntentProduct envelope to QueryReceipt, CompensateProvisional, or FinalizeProvisional fails closed with ValueRefusal ReceiptFormRefusal(SignedIntent) and returns the SignedIntentProduct intact by move.
/// Arrange: a Compensable substitute and Fresh payloads paired with QueryReceipt, CompensateProvisional, and FinalizeProvisional plans.
/// Act: invoke ISubmissionPort::invoke for each non-submission operation using the recovered SignedIntentProduct.
/// Assert: each invocation returns whole-error ValueRefusal ReceiptFormRefusal(SignedIntent) and preserves the exact SignedIntentProduct across all three calls.
#[test]
fn invoke_refuses_fresh_envelope_for_non_submit_operations() -> Result<(), String> {
    // Arrange
    let decl = build_sponsored_declaration(
        SubmissionIdentifier::Relayer,
        SubmissionFinalityMode::Compensable,
    );
    let sub =
        build_submission_port_substitute(SubmissionPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl),
            ..Default::default()
        });
    let tls = build_valid_tls_profile();
    let (mut intent, _dedup) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 10, 0x22, vec![1])?;
    let (expected_intent, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 10, 0x22, vec![1])?;
    let operations = [
        (
            SubmissionOperationKind::QueryReceipt,
            SubmissionFinalityMode::Resumable,
        ),
        (
            SubmissionOperationKind::CompensateProvisional,
            SubmissionFinalityMode::Compensable,
        ),
        (
            SubmissionOperationKind::FinalizeProvisional,
            SubmissionFinalityMode::Compensable,
        ),
    ];

    // Act
    let mut errors = Vec::new();
    for (op_kind, finality) in operations {
        let plan =
            build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
                funding_mode: Some(SubmissionFundingMode::Sponsored),
                target_chain_id: Some(build_base_chain_id()),
                operation_kind: Some(op_kind),
                payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                sponsorship_envelope_form: None,
                quota_allowance_form: Some(None),
                finality_mode: Some(finality),
                max_sponsor_units: Some(500),
                ..Default::default()
            });
        let err = block_on_test(sub.invoke(
            SubmissionPortParams { plan_params: plan },
            build_fresh_payload(intent, tls.clone(), None, None),
        ))
        .err()
        .ok_or_else(|| format!("expected refusal for Fresh on {}", op_kind.name()))?;
        let split = err.into_recovery_split();
        errors.push(split.error_without_input);
        intent = split
            .unconsumed_signed_intent
            .ok_or_else(|| format!("expected recovered intent for {}", op_kind.name()))?;
    }

    // Assert
    let expected_err = SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
        refusal: TypedSubmissionRefusal::PreEffect {
            disposition: PreEffectSubmissionDisposition::ValueRefusal,
            identifier: Some(SubmissionIdentifier::Relayer),
            detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                slot: SubmissionSlotIdentifier::SignedIntent,
            },
            unconsumed_signed_intent: None,
        },
    });
    assert_eq!(errors.len(), operations.len());
    for err in errors {
        assert_eq!(err, expected_err);
    }
    assert_eq!(intent, expected_intent);
    Ok(())
} // invoke_refuses_fresh_envelope_for_non_submit_operations

/// Covers: LC-13, LC07, RO-01, RO-02, XA-11, X33, BRANCH-INVOKE-RECEIPT-TLS-OR-COMPOSITION-REFUSED
/// Contract: receipt-time TLS 0-RTT, payload ceiling, target chain mismatch, unsponsorable action, nonzero-paid-on-sponsored, and sponsorship-envelope misalignment fail closed ahead of state mutation with intact move-only SignedIntentProduct recovery and setting events.
/// Arrange: SelfFunded and Sponsored substitutes with 0-RTT TLS, oversized payload, chain mismatch, Lock on Sponsored, and mismatched SponsorshipEnvelope fixtures.
/// Act: invoke ISubmissionPort::invoke for each invalid case under with_captured_telemetry.
/// Assert: every case returns ValueRefusal with exact refusal detail, returns the intact SignedIntentProduct by move, emits submission_plan_params.max_call_payload_bytes on oversized payload, and mutates zero substitute state.
#[test]
fn invoke_refuses_tls_zero_rtt_payload_ceiling_chain_and_composition_violations()
-> Result<(), String> {
    // Arrange
    let sf_sub = build_submission_port_substitute(Default::default());
    let sp_sub =
        build_submission_port_substitute(SubmissionPortSubstituteConstructorParamsOverrides {
            declaration: Some(build_sponsored_declaration(
                SubmissionIdentifier::Paymaster,
                SubmissionFinalityMode::Terminal,
            )),
            ..Default::default()
        });
    let zero_rtt_tls = build_zero_rtt_tls_profile()?;
    let valid_tls = build_valid_tls_profile();
    let sf_plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            max_call_payload_bytes: Some(4),
            ..Default::default()
        });
    let (intent_zero_rtt, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 1, 0x33, vec![1, 2])?;
    let (expected_zero_rtt, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 1, 0x33, vec![1, 2])?;
    let (intent_oversized, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 2, 0x34, vec![1, 2, 3, 4, 5])?;
    let (expected_oversized, _) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 2, 0x34, vec![1, 2, 3, 4, 5])?;
    let (intent_lock, dedup_lock) =
        build_base_intent_and_dedup(IntentActionKind::Lock, 3, 0x35, vec![1])?;
    let (expected_lock, _) = build_base_intent_and_dedup(IntentActionKind::Lock, 3, 0x35, vec![1])?;
    let (intent_sp, dedup_sp) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 4, 0x36, vec![1])?;
    let (expected_sp, _) = build_base_intent_and_dedup(IntentActionKind::Grant, 4, 0x36, vec![1])?;
    let (_, wrong_dedup) = build_base_intent_and_dedup(IntentActionKind::Grant, 99, 0x37, vec![9])?;
    let wrong_sponsorship = build_aligned_sponsorship_for_dedup(&wrong_dedup, 500, 1_900_000_600);
    let sp_plan = build_sponsored_submit_plan(
        build_base_chain_id(),
        SubmissionFinalityMode::Terminal,
        false,
        500,
    );

    // Act
    let err_tls = block_on_test(sf_sub.invoke(
        SubmissionPortParams {
            plan_params: sf_plan.clone(),
        },
        build_fresh_payload(intent_zero_rtt, zero_rtt_tls, None, None),
    ))
    .err()
    .ok_or_else(|| "expected 0-RTT TLS refusal".to_owned())?;
    let (oversized_res, telemetry) = with_captured_telemetry(|| {
        block_on_test(sf_sub.invoke(
            SubmissionPortParams {
                plan_params: sf_plan.clone(),
            },
            build_fresh_payload(intent_oversized, valid_tls.clone(), None, None),
        ))
    });
    let err_oversized = oversized_res
        .err()
        .ok_or_else(|| "expected oversized payload refusal".to_owned())?;
    let (_, pq_dedup) = build_pq_intent_and_dedup(IntentActionKind::Grant, 5, 0x38)?;
    let err_chain_keyed = block_on_test(sf_sub.invoke(
        SubmissionPortParams {
            plan_params: build_query_plan(
                SubmissionFundingMode::SelfFunded,
                build_base_chain_id(),
                SettlementTierIdentifier::Soft,
            ),
        },
        build_keyed_payload(pq_dedup, valid_tls.clone(), None),
    ))
    .err()
    .ok_or_else(|| "expected keyed chain mismatch refusal".to_owned())?;
    let lock_sponsorship = build_aligned_sponsorship_for_dedup(&dedup_lock, 500, 1_900_000_600);
    let err_lock = block_on_test(sp_sub.invoke(
        SubmissionPortParams {
            plan_params: sp_plan.clone(),
        },
        build_fresh_payload(intent_lock, valid_tls.clone(), Some(lock_sponsorship), None),
    ))
    .err()
    .ok_or_else(|| "expected Lock refusal on Sponsored".to_owned())?;
    let err_paid_on_sp = block_on_test(sp_sub.invoke(
        SubmissionPortParams {
            plan_params: sf_plan,
        },
        build_fresh_payload(intent_sp, valid_tls.clone(), None, None),
    ))
    .err()
    .ok_or_else(|| "expected nonzero paid refusal on Sponsored".to_owned())?;
    let paid_split = err_paid_on_sp.into_recovery_split();
    let recovered_sp = paid_split
        .unconsumed_signed_intent
        .ok_or_else(|| "expected recovered intent after nonzero paid refusal".to_owned())?;
    let err_bad_sponsorship = block_on_test(sp_sub.invoke(
        SubmissionPortParams {
            plan_params: sp_plan,
        },
        build_fresh_payload(recovered_sp, valid_tls, Some(wrong_sponsorship), None),
    ))
    .err()
    .ok_or_else(|| "expected mismatched sponsorship refusal".to_owned())?;

    // Assert
    let tls_split = err_tls.into_recovery_split();
    assert_eq!(
        tls_split.error_without_input,
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::SelfFunded),
                detail: PreEffectSubmissionRefusalDetail::TlsProfileRefused {
                    form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                },
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(tls_split.unconsumed_signed_intent, Some(expected_zero_rtt));

    let oversized_split = err_oversized.into_recovery_split();
    assert_eq!(
        oversized_split.error_without_input,
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::SelfFunded),
                detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SignedIntent,
                },
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(
        oversized_split.unconsumed_signed_intent,
        Some(expected_oversized)
    );
    assert!(telemetry.events.iter().any(|ev| {
        ev.get("setting").map(String::as_str)
            == Some("submission_plan_params.max_call_payload_bytes")
    }));

    assert_eq!(
        err_chain_keyed,
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::SelfFunded),
                detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SignedIntent,
                },
                unconsumed_signed_intent: None,
            },
        })
    );

    let lock_split = err_lock.into_recovery_split();
    assert_eq!(
        lock_split.error_without_input,
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::Paymaster),
                detail: PreEffectSubmissionRefusalDetail::UnsponsorableActionRefused {
                    action_kind: UnsponsorableIntentAction::Lock,
                },
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(lock_split.unconsumed_signed_intent, Some(expected_lock));

    assert_eq!(
        paid_split.error_without_input,
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::Paymaster),
                detail: PreEffectSubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
                    funding_mode: SponsoredSubmissionFundingMode::Sponsored,
                    payment_class: NonzeroPaidPaymentClassForm::Native,
                },
                unconsumed_signed_intent: None,
            },
        })
    );

    let bad_sponsorship_split = err_bad_sponsorship.into_recovery_split();
    assert_eq!(
        bad_sponsorship_split.error_without_input,
        SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
            refusal: TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: Some(SubmissionIdentifier::Paymaster),
                detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
                },
                unconsumed_signed_intent: None,
            },
        })
    );
    assert_eq!(
        bad_sponsorship_split.unconsumed_signed_intent,
        Some(expected_sp)
    );
    assert_eq!(
        sf_sub
            .inspect_snapshot(
                InspectSubmissionSnapshotParams,
                InspectSubmissionSnapshotPayload
            )
            .submission_count,
        0
    );
    assert_eq!(
        sp_sub
            .inspect_snapshot(
                InspectSubmissionSnapshotParams,
                InspectSubmissionSnapshotPayload
            )
            .submission_count,
        0
    );
    assert_eq!(dedup_sp.chain_id(), &build_base_chain_id());
    Ok(())
} // invoke_refuses_tls_zero_rtt_payload_ceiling_chain_and_composition_violations
