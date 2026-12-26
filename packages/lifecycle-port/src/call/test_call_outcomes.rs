//! Unit tests covering [`super::call_lifecycle`] outcome receipt refusal classification, success across `Fresh`/`ResumeByKey`, and cancel safety (`SI-06@v2`, `IC-03@v2`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    build_execution_stage_idempotency_key,
};

use crate::declaration::{
    LifecycleCommandProductConstructorParamsOverrides, LifecycleCommandView,
    LifecycleFamilyInputOverrides, LifecycleInspectionOperation, LifecycleInvocationEnvelope,
    LifecycleLockCommandViewOverrides, LifecycleMemberDeclarationParamsOverrides,
    LifecycleOperationKind, LifecycleOutcomeProductReceiptParams, LifecycleSagaCompletionOperation,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides, build_lifecycle_command_product,
    build_lifecycle_family_input, build_lifecycle_lock_command_view,
    build_lifecycle_member_declaration, build_lifecycle_stage_plan_params,
};
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleRecoveryAction, LifecycleRefusalDetail, LifecycleVerifiedPreCustodyRefusalDetail,
};
use crate::port::{LifecyclePayloadOverrides, build_lifecycle_payload};

use super::test_harness::{
    HarnessLifecyclePort, HarnessMode, HarnessPortFault, build_single_member_deps, poll_ready,
};
use super::{
    LifecycleCallDepsOverrides, LifecycleCallParamsOverrides, LifecycleRegisteredMemberOverrides,
    build_lifecycle_call_deps, build_lifecycle_call_params, build_lifecycle_registered_member,
    call_lifecycle,
};

/// Covers: SI-06@v2, IC-03@v2, BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-INSPECTION@v2, BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-POST-EFFECT@v2
/// Contract: call_lifecycle validates returned LifecycleOutcomeProduct against computed_outcome_form, classifying non-irreversible inspection violations as ValueRefusal on Outcome and irreversible post-effect violations as SettledPostEffectFailure on Outcome (both with unconsumed_authorization: None).
/// Arrange: registered members configured with EmitMalformedOutcome and EmitWrongOutcomeForm, paired with InspectLock (non-irreversible) and InstallService (irreversible) stage plans and Fresh payloads.
/// Act: invoke call_lifecycle for both inspection and irreversible mutation calls against both malformed and wrong-form outcome emitters.
/// Assert: inspection calls fail with whole-equal ValueRefusal ReceiptFormRefusal { expected_slot: Outcome } and SupplyAcceptedLifecycleForm recovery action, and irreversible mutation calls fail with whole-equal SettledPostEffectFailure ReceiptFormRefusal { expected_slot: Outcome } and None unconsumed authorization.
#[test]
fn call_lifecycle_classifies_outcome_receipt_refusals_by_irreversibility()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default());
    let inspect_params = build_lifecycle_call_params(LifecycleCallParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                    operation: LifecycleInspectionOperation::InspectLock,
                }),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mutate_params = build_lifecycle_call_params(LifecycleCallParamsOverrides::default());
    let expected_inspect_err = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Outcome,
            },
            unconsumed_authorization: None,
        },
    });
    let expected_post_effect_err = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PostCustodyRefusal {
            disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Outcome,
            },
        },
    });
    let cases = [
        (
            "BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-INSPECTION / BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-POST-EFFECT: malformed outcome",
            HarnessMode::EmitMalformedOutcome,
            build_lifecycle_payload(LifecyclePayloadOverrides {
                envelope: Some(LifecycleInvocationEnvelope::Fresh(
                    build_lifecycle_family_input(LifecycleFamilyInputOverrides {
                        command: Some(build_lifecycle_command_product(
                            LifecycleCommandProductConstructorParamsOverrides {
                                view: Some(LifecycleCommandView::SingleInstanceLock(
                                    build_lifecycle_lock_command_view(
                                        LifecycleLockCommandViewOverrides {
                                            operation: Some(LifecycleOperationKind::InspectLock),
                                            ..Default::default()
                                        },
                                    ),
                                )),
                                ..Default::default()
                            },
                        )),
                        authorization: Some(None),
                    }),
                )),
                ..Default::default()
            }),
            build_lifecycle_payload(LifecyclePayloadOverrides::default()),
        ),
        (
            "BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-INSPECTION / BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-POST-EFFECT: wrong outcome form",
            HarnessMode::EmitWrongOutcomeForm,
            build_lifecycle_payload(LifecyclePayloadOverrides {
                envelope: Some(LifecycleInvocationEnvelope::Fresh(
                    build_lifecycle_family_input(LifecycleFamilyInputOverrides {
                        command: Some(build_lifecycle_command_product(
                            LifecycleCommandProductConstructorParamsOverrides {
                                view: Some(LifecycleCommandView::SingleInstanceLock(
                                    build_lifecycle_lock_command_view(
                                        LifecycleLockCommandViewOverrides {
                                            operation: Some(LifecycleOperationKind::InspectLock),
                                            ..Default::default()
                                        },
                                    ),
                                )),
                                ..Default::default()
                            },
                        )),
                        authorization: Some(None),
                    }),
                )),
                ..Default::default()
            }),
            build_lifecycle_payload(LifecyclePayloadOverrides::default()),
        ),
    ];

    for (case_name, mode, inspect_payload, mutate_payload) in cases {
        let deps = build_single_member_deps(declaration.clone(), mode);

        // Act
        let Err(inspect_err) = poll_ready(call_lifecycle(&deps, inspect_params, inspect_payload))?
        else {
            return Err(format!("{case_name}: invalid inspection outcome must fail").into());
        };
        let Err(mutate_err) = poll_ready(call_lifecycle(&deps, mutate_params, mutate_payload))?
        else {
            return Err(format!("{case_name}: invalid post-effect outcome must fail").into());
        };

        // Assert
        assert_eq!(inspect_err, expected_inspect_err, "{case_name}");
        assert_eq!(
            inspect_err.recovery_action(),
            LifecycleRecoveryAction::SupplyAcceptedLifecycleForm,
            "{case_name}"
        );
        assert_eq!(mutate_err, expected_post_effect_err, "{case_name}");
        assert_eq!(
            mutate_err.refusal_detail(),
            Some(&LifecycleRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Outcome,
            }),
            "{case_name}"
        );
        assert_eq!(
            mutate_err.into_unconsumed_authorization(),
            None,
            "{case_name}"
        );
    }
    Ok(())
} // call_lifecycle_classifies_outcome_receipt_refusals_by_irreversibility

/// Covers: SI-06@v2, IC-03@v2, BRANCH-CALL-SUCCESS@v2
/// Contract: call_lifecycle dispatches valid Fresh and ResumeByKey calls, verifies emitted LifecycleOutcomeProduct against computed_outcome_form, and performs zero work if dropped before polling.
/// Arrange: a registered Normal member, a Fresh InstallService call, a ResumeByKey FinalizeService call, and an unpolled dropped future.
/// Act: invoke call_lifecycle for Fresh and ResumeByKey, plus drop an unpolled call_lifecycle future.
/// Assert: both polled calls return Ok(LifecycleFamilyOutput) passing decode_receipt against computed_outcome_form, and dropping an unpolled future leaves the port uninvoked.
#[test]
fn call_lifecycle_succeeds_across_fresh_and_resume_with_cancel_safety()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default());
    let deps = build_single_member_deps(declaration.clone(), HarnessMode::Normal);
    let fresh_params = build_lifecycle_call_params(LifecycleCallParamsOverrides::default());
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0xAB_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0xCD_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            ..Default::default()
        },
    );
    let fresh_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        idempotency_key: Some(key),
        ..Default::default()
    });
    let resume_params = build_lifecycle_call_params(LifecycleCallParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
                    operation: LifecycleSagaCompletionOperation::FinalizeService,
                    authorization: LifecycleStageAuthorizationSpec::Absent,
                    crash_repetition_admitted: true,
                }),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let resume_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        idempotency_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                ..Default::default()
            },
        )),
        envelope: Some(LifecycleInvocationEnvelope::ResumeByKey),
    });

    // Act
    let fresh_output = poll_ready(call_lifecycle(&deps, fresh_params, fresh_payload))??;
    let fresh_decoded =
        fresh_output
            .outcome
            .decode_receipt(LifecycleOutcomeProductReceiptParams {
                accepted_form: fresh_params.plan_params.computed_outcome_form(),
            })?;
    let resume_output = poll_ready(call_lifecycle(&deps, resume_params, resume_payload))??;
    let resume_decoded =
        resume_output
            .outcome
            .decode_receipt(LifecycleOutcomeProductReceiptParams {
                accepted_form: resume_params.plan_params.computed_outcome_form(),
            })?;

    let drop_invoke_count = Arc::new(AtomicUsize::new(0));
    let drop_identifier = declaration.identifier();
    let drop_port = Box::new(HarnessLifecyclePort::with_counter(
        declaration.clone(),
        HarnessMode::FixedError(HarnessPortFault::AmbiguousInFlightLiveLease),
        Arc::clone(&drop_invoke_count),
    ));
    let drop_deps = build_lifecycle_call_deps(LifecycleCallDepsOverrides {
        members: Some(BTreeMap::from([(
            drop_identifier,
            build_lifecycle_registered_member(
                drop_port,
                LifecycleRegisteredMemberOverrides {
                    declaration: Some(declaration),
                },
            ),
        )])),
    });
    let unpolled = call_lifecycle(
        &drop_deps,
        fresh_params,
        build_lifecycle_payload(LifecyclePayloadOverrides::default()),
    );
    drop(unpolled);

    // Assert
    assert_eq!(drop_invoke_count.load(Ordering::SeqCst), 0);
    assert_eq!(
        fresh_decoded.form_descriptor(),
        fresh_params.plan_params.computed_outcome_form()
    );
    assert_eq!(
        resume_decoded.form_descriptor(),
        resume_params.plan_params.computed_outcome_form()
    );
    Ok(())
} // call_lifecycle_succeeds_across_fresh_and_resume_with_cancel_safety
