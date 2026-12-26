//! Unit tests for custodied input verification, `CallerFencedLease` re-execution, emitted output verification, and fenced `SettleStageOutcome` completion in [`super`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyPrimitiveError};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use idempotency_store_port::declaration::{
    ClassifiedFencingCheck, FencingCheckFromRecordKeyParams, IdempotencyStoreDeclarationError,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, NamespacedFencingCheck,
    NamespacedRecordKey, NamespacedRecordKeyPartsParams, NonCurrentFencingWitness,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    PostCustodyEmittedOutputRefusalParams, PreCustodyRefusalErrorParams,
    SupersededFencingTokenContext, SupersededTokenFromWitnessParams,
};
use idempotency_store_port::port::build_resumed_in_flight_stage;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, build_single_use_deployment_id,
};

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeyWidthClass,
    build_distinct_wrapping_key_slot_pair,
};
use crate::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PostCustodyMemberErrorParams, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectMemberErrorParams, PreEffectRefusalErrorParams,
    SyntheticCredentialStoreMemberError, build_synthetic_credential_store_member_error,
};
use crate::port::{
    CredentialStoreOutput, CredentialStorePortValidationError, SlotTransitionOperationKind,
    SlotTransitionReceiptParams,
};

use super::engine::reconcile_credential_store;
use super::interface::{
    CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX, CredentialStoreCustodiedSlotViolation,
    CredentialStoreEmittedOutputViolation, CredentialStoreErrorSetupReturn,
    CredentialStoreReconcileError, CustodiedWrapperConformanceContext,
    EmittedOutputVerificationContext, FencedCredentialStoreError, FencedCredentialStoreErrorParams,
};
use super::mock::{
    CredentialStoreReconcilePayloadOverrides, build_credential_store_reconcile_params,
    build_credential_store_reconcile_payload,
};
use super::test_harness::{
    CorruptedIdempotencyStoreFaultProbe, ReconcileUnitTestReturn, ScriptedCredentialStorePort,
    advance_substitute_clock, inspect_substitute_snapshot, invoke_resume_on_substitute,
    make_absent_inspections, make_corrupted_renewed_output, make_corrupted_resumed_response,
    make_default_deps, make_raw_custody_slot, make_substitute, make_wrapping_key_single_use,
    poll_ready, seed_lapsed_stage,
};

/// Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-RECONCILE-INVALID-CUSTODIED-INPUT-COUNT, BRANCH-RECONCILE-CUSTODIED-WRAPPER-CONFORMANCE-FAILED
/// Contract: Mismatched custody cardinality fails with InvalidCustodiedInputs, and wrong slot index, non-RawWrapper variant, or wrong wrapper form fails with CustodiedWrapperConformance without invoking ICredentialStorePort::invoke.
/// Arrange: four pre-effect Absent RotateWrappingKey runs backed by CorruptedIdempotencyStoreFaultProbe emitting (1) 0 custody slots, (2) slot index 2, (3) DeploymentAllocation protocol-product slot, and (4) Bits512 RawWrapper when Bits256 was expected.
/// Act: invoke reconcile_credential_store for all four cases.
/// Assert: exact InvalidCustodiedInputs and CustodiedWrapperConformance violations are returned and zero invoke calls occur.
#[test]
fn custodied_input_count_and_wrapper_conformance_violations_fail_closed() -> ReconcileUnitTestReturn
{
    // Arrange
    let params = build_credential_store_reconcile_params(Default::default());
    let payload = build_credential_store_reconcile_payload(Default::default());
    let stage_key = payload.stage_key.into_stage_idempotency_key();
    let lapsed = FencingToken::initial();
    let active = lapsed.advance()?;
    let granted_at = payload.call_started_at_unix_millis;

    let deployment_slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: 0,
        slot_form: SingleUseCustodySlotForm::DeploymentAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        ),
        value: SingleUseCustodyValue::DeploymentAllocation(build_single_use_deployment_id(
            Default::default(),
        )),
    })
    .map_err(|e| e.reason().clone())?;

    let cred_port = Arc::new(ScriptedCredentialStorePort::new(
        make_absent_inspections(&params, active, 4),
        Vec::new(),
    ));
    let resumed_slots = [
        Vec::new(),
        vec![make_raw_custody_slot(
            2,
            WrappingKeyWidthClass::Bits256,
            0x61,
        )?],
        vec![deployment_slot],
        vec![make_raw_custody_slot(
            0,
            WrappingKeyWidthClass::Bits512,
            0x62,
        )?],
    ];
    let mut store_responses = Vec::with_capacity(resumed_slots.len());
    for slots in resumed_slots {
        store_responses.push(make_corrupted_resumed_response(
            &params, stage_key, lapsed, active, granted_at, slots,
        )?);
    }
    let fault_probe = Arc::new(CorruptedIdempotencyStoreFaultProbe::new_fault_only(
        IdempotencyStoreOperationKind::ResumeStageByKey,
        store_responses,
    ));
    let deps = make_default_deps(cred_port.clone(), fault_probe);
    let expected_errors = [
        (
            "invalid_custodied_input_count",
            CredentialStoreReconcileError::InvalidCustodiedInputs {
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                expected_slots: 1,
                actual_slots: 0,
            },
        ),
        (
            "unexpected_slot_index",
            CredentialStoreReconcileError::CustodiedWrapperConformance(Box::new(
                CustodiedWrapperConformanceContext {
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    expected_width: WrappingKeyWidthClass::Bits256,
                    violation: CredentialStoreCustodiedSlotViolation::UnexpectedSlotIndex {
                        expected_slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
                        actual_slot_index: 2,
                    },
                },
            )),
        ),
        (
            "non_raw_wrapper_custody_form",
            CredentialStoreReconcileError::CustodiedWrapperConformance(Box::new(
                CustodiedWrapperConformanceContext {
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    expected_width: WrappingKeyWidthClass::Bits256,
                    violation: CredentialStoreCustodiedSlotViolation::NonRawWrapperCustodyForm {
                        actual_slot_form: SingleUseCustodySlotForm::DeploymentAllocation(
                            DeploymentIdFormDescriptor::CanonicalBytes64,
                        ),
                    },
                },
            )),
        ),
        (
            "receipt_inspection_mismatch",
            CredentialStoreReconcileError::CustodiedWrapperConformance(Box::new(
                CustodiedWrapperConformanceContext {
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    expected_width: WrappingKeyWidthClass::Bits256,
                    violation: CredentialStoreCustodiedSlotViolation::ReceiptInspection(
                        SingleUseWrapperError::ReceiptFormMismatch {
                            expected_form: WrappingKeyWidthClass::Bits256
                                .single_use_form_descriptor(),
                            actual_form: WrappingKeyWidthClass::Bits512
                                .single_use_form_descriptor(),
                        },
                    ),
                },
            )),
        ),
    ];

    // Act
    let mut actual_results = Vec::with_capacity(expected_errors.len());
    for _ in 0..expected_errors.len() {
        actual_results.push(poll_ready(reconcile_credential_store(
            &deps,
            params.clone(),
            payload,
        ))?);
    }

    // Assert
    for (actual, (case_name, expected_err)) in actual_results.into_iter().zip(expected_errors) {
        assert_eq!(actual, Err(expected_err), "{case_name}");
    }
    assert!(cred_port.invoke_calls.lock().is_ok_and(|v| v.is_empty()));
    Ok(())
} // custodied_input_count_and_wrapper_conformance_violations_fail_closed

/// Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-RECONCILE-INVOKE-VALUE-REFUSAL-SETTLES-NO-EFFECT, BRANCH-RECONCILE-INVOKE-TRANSIENT-OR-POST-CUSTODY-ERROR
/// Contract: ValueRefusal from invoke settles NoEffectObserved in IdempotencyStorePortSubstitute and releases unconsumed single-use inputs via into_unconsumed_inputs, whereas PreEffectFailure and SettledPostEffectFailure leave the substitute unsettled with has_unconsumed_inputs() == false.
/// Arrange: three real lapsed RotateWrappingKey substitutes whose invoke returns (1) ValueRefusal with unconsumed key, (2) PreEffectFailure with unconsumed key, and (3) SettledPostEffectFailure.
/// Act: invoke reconcile_credential_store for each case, check has_unconsumed_inputs(), consume via into_unconsumed_inputs(), and inspect substitute snapshots.
/// Assert: ValueRefusal settles NoEffectObserved (erasing at-rest custody) and returns the intact 32-byte key by move; PreEffectFailure and SettledPostEffectFailure leave at-rest custody active/unsettled and return empty unconsumed inputs.
#[test]
fn invoke_value_refusal_settles_no_effect_and_releases_while_transient_leaves_unsettled()
-> ReconcileUnitTestReturn {
    // Arrange
    let params = build_credential_store_reconcile_params(Default::default());
    let base_payload = build_credential_store_reconcile_payload(Default::default());
    let issued_at = base_payload.stage_key.issued_at_unix_millis();
    let stage_key = base_payload.stage_key.into_stage_idempotency_key();

    let val_store = make_substitute(issued_at);
    let seeded_val = seed_lapsed_stage(&val_store, &params, stage_key, Some(0x7A), 0)?;
    let transient_store = make_substitute(issued_at);
    let _ = seed_lapsed_stage(&transient_store, &params, stage_key, Some(0x7B), 0)?;
    let post_store = make_substitute(issued_at);
    let _ = seed_lapsed_stage(&post_store, &params, stage_key, Some(0x7C), 0)?;

    let active = seeded_val.active_fencing_token;
    let payload =
        build_credential_store_reconcile_payload(CredentialStoreReconcilePayloadOverrides {
            stage_key: Some(base_payload.stage_key),
            call_started_at_unix_millis: Some(seeded_val.granted_at_unix_millis),
            expected_fingerprint: None,
        });
    let expected_member_err = build_synthetic_credential_store_member_error(Default::default());
    let make_val_err = || -> CredentialStoreErrorSetupReturn {
        Ok(CredentialStoreError::new_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                unconsumed_inputs: CredentialStoreUnconsumedInputs {
                    single_use_wrapping_key: Some(make_wrapping_key_single_use(
                        WrappingKeyWidthClass::Bits256,
                        0x7A,
                    )?),
                    secret_material: None,
                },
            },
        ))
    };
    let make_transient_err = || -> CredentialStoreErrorSetupReturn {
        Ok(CredentialStoreError::new_pre_effect_member_source(
            PreEffectMemberErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                member_identifier: CredentialStoreIdentifier::MacosKeychain,
                source: Box::new(expected_member_err.clone()),
                unconsumed_inputs: CredentialStoreUnconsumedInputs {
                    single_use_wrapping_key: Some(make_wrapping_key_single_use(
                        WrappingKeyWidthClass::Bits256,
                        0x7B,
                    )?),
                    secret_material: None,
                },
            },
        ))
    };
    let make_post_err = || {
        CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
            disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
            operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            source: Box::new(expected_member_err.clone()),
        })
    };

    let cred_port = Arc::new(ScriptedCredentialStorePort::new(
        make_absent_inspections(&params, active, 3),
        vec![
            Err(make_val_err()?),
            Err(make_transient_err()?),
            Err(make_post_err()),
        ],
    ));
    let deps_val = make_default_deps(cred_port.clone(), val_store.clone());
    let deps_transient = make_default_deps(cred_port.clone(), transient_store.clone());
    let deps_post = make_default_deps(cred_port, post_store.clone());

    // Act
    let err_val = match poll_ready(reconcile_credential_store(
        &deps_val,
        params.clone(),
        payload,
    ))? {
        Err(e) => e,
        Ok(_) => return Err("expected ValueRefusal error".into()),
    };
    let err_transient = match poll_ready(reconcile_credential_store(
        &deps_transient,
        params.clone(),
        payload,
    ))? {
        Err(e) => e,
        Ok(_) => return Err("expected PreEffectFailure error".into()),
    };
    let err_post = match poll_ready(reconcile_credential_store(&deps_post, params, payload))? {
        Err(e) => e,
        Ok(_) => return Err("expected SettledPostEffectFailure error".into()),
    };

    // Assert
    let expected_unconsumed = CredentialStoreUnconsumedInputs {
        single_use_wrapping_key: Some(make_wrapping_key_single_use(
            WrappingKeyWidthClass::Bits256,
            0x7A,
        )?),
        secret_material: None,
    };
    let wrap_fenced = |error, releasable| {
        CredentialStoreReconcileError::CredentialStore(Box::new(FencedCredentialStoreError::new(
            FencedCredentialStoreErrorParams {
                error,
                unconsumed_inputs_releasable: releasable,
            },
        )))
    };
    assert_eq!(err_val, wrap_fenced(make_val_err()?, true));
    assert_eq!(err_transient, wrap_fenced(make_transient_err()?, false));
    assert_eq!(
        err_transient
            .downcast_credential_store_member_source::<SyntheticCredentialStoreMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(err_post, wrap_fenced(make_post_err(), false));
    assert_eq!(
        err_post.downcast_credential_store_member_source::<SyntheticCredentialStoreMemberError>(),
        Some(&expected_member_err)
    );
    assert!(err_val.has_unconsumed_inputs());
    assert_eq!(err_val.into_unconsumed_inputs(), expected_unconsumed);
    assert!(!err_transient.has_unconsumed_inputs());
    assert!(err_transient.into_unconsumed_inputs().is_empty());
    assert!(!err_post.has_unconsumed_inputs());
    assert!(err_post.into_unconsumed_inputs().is_empty());
    let val_snap = inspect_substitute_snapshot(&val_store);
    let transient_snap = inspect_substitute_snapshot(&transient_store);
    let post_snap = inspect_substitute_snapshot(&post_store);
    assert_eq!(val_snap.active_encrypted_custody_slot_count, 0);
    assert_eq!(val_snap.erased_encrypted_custody_slot_count, 1);
    assert_eq!(transient_snap.active_encrypted_custody_slot_count, 1);
    assert_eq!(transient_snap.erased_encrypted_custody_slot_count, 0);
    assert_eq!(post_snap.active_encrypted_custody_slot_count, 1);
    assert_eq!(post_snap.erased_encrypted_custody_slot_count, 0);
    Ok(())
} // invoke_value_refusal_settles_no_effect_and_releases_while_transient_leaves_unsettled

/// Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-RECONCILE-EMITTED-OUTPUT-VERIFICATION-FAILED, BRANCH-RECONCILE-SETTLE-STORE-ERROR-OR-UNEXPECTED-OUTPUT
/// Contract: Emitted outputs violating slot forms or receipt attribution fail with EmittedOutputVerification without settling, and SettleStageOutcome assembly failures, real SupersededFencingToken store refusals, or unexpected outputs surface OutcomeRecordAssembly, IdempotencyStore, or UnexpectedIdempotencyStoreOutput.
/// Arrange: four real lapsed RotateWrappingKey substitutes: (1) output with wrong width triggering SlotFormConformance, (2) output with wrong member identifier, (3) concurrent lease expiry + rival reclamation during invoke forcing real SupersededFencingToken on SettleStageOutcome, and (4) delegate substitute wrapped by CorruptedIdempotencyStoreFaultProbe returning StageLeaseRenewed on SettleStageOutcome, plus empty witness assembly check.
/// Act: invoke reconcile_credential_store for all four runs, extract_settled_response on the corrupted output, and settle_output_products with empty witness bytes.
/// Assert: exact EmittedOutputVerification, OutcomeRecordAssembly, IdempotencyStore(SupersededFencingToken), and UnexpectedIdempotencyStoreOutput errors are returned.
#[test]
fn emitted_output_verification_and_settle_errors_fail_closed() -> ReconcileUnitTestReturn {
    // Arrange
    let params = build_credential_store_reconcile_params(Default::default());
    let base_payload = build_credential_store_reconcile_payload(Default::default());
    let issued_at = base_payload.stage_key.issued_at_unix_millis();
    let stage_key = base_payload.stage_key.into_stage_idempotency_key();
    let ns = params
        .idempotency_store_params
        .plan_params
        .namespace()
        .clone();
    let lease_ms = params
        .idempotency_store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    let slot_pair = build_distinct_wrapping_key_slot_pair(Default::default());

    let store_width = make_substitute(issued_at);
    let seeded = seed_lapsed_stage(&store_width, &params, stage_key, Some(0x81), 0)?;
    let store_member = make_substitute(issued_at);
    let _ = seed_lapsed_stage(&store_member, &params, stage_key, Some(0x82), 0)?;
    let store_superseded = make_substitute(issued_at);
    let _ = seed_lapsed_stage(&store_superseded, &params, stage_key, Some(0x83), 0)?;
    let store_wrong_delegate = make_substitute(issued_at);
    let _ = seed_lapsed_stage(&store_wrong_delegate, &params, stage_key, Some(0x84), 0)?;

    let active = seeded.active_fencing_token;
    let rival_token = active.advance()?;
    let granted_at = seeded.granted_at_unix_millis;
    let payload =
        build_credential_store_reconcile_payload(CredentialStoreReconcilePayloadOverrides {
            stage_key: Some(base_payload.stage_key),
            call_started_at_unix_millis: Some(granted_at),
            expected_fingerprint: None,
        });
    let make_output = |member_identifier, wrapping_key_width| {
        CredentialStoreOutput::new_slot_transition(SlotTransitionReceiptParams {
            member_identifier,
            holder_principal: params.stage_plan_params.holder_principal().clone(),
            operation: SlotTransitionOperationKind::RotateWrappingKey,
            slot_pair,
            wrapping_key_width,
            settled_fencing_token: active,
        })
    };
    let good_output = make_output(
        CredentialStoreIdentifier::MacosKeychain,
        WrappingKeyWidthClass::Bits256,
    );

    let fencing_check = NamespacedFencingCheck::from_record_key(FencingCheckFromRecordKeyParams {
        record_key: NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
            namespace: ns.clone(),
            key: stage_key,
        }),
        presented_token: active,
        current_grant: rival_token,
    });
    let superseded_witness = match NonCurrentFencingWitness::classify(fencing_check) {
        ClassifiedFencingCheck::RejectedNonCurrent(witness) => witness,
        ClassifiedFencingCheck::AuthoritativeCurrent { .. } => {
            return Err("expected non-current fencing witness for superseded test".into());
        }
    };
    let expected_superseded =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(
                SupersededFencingTokenContext::from_non_current_witness(
                    SupersededTokenFromWitnessParams {
                        witness: superseded_witness,
                    },
                ),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });

    let cred_port = Arc::new(ScriptedCredentialStorePort::new(
        make_absent_inspections(&params, active, 4),
        vec![
            Ok(make_output(
                CredentialStoreIdentifier::MacosKeychain,
                WrappingKeyWidthClass::Bits512,
            )),
            Ok(make_output(
                CredentialStoreIdentifier::WindowsDpapi,
                WrappingKeyWidthClass::Bits256,
            )),
            Ok(good_output.clone()),
            Ok(good_output),
        ],
    ));
    let rival_store = store_superseded.clone();
    let rival_params = params.clone();
    cred_port.push_invoke_hook(None);
    cred_port.push_invoke_hook(None);
    cred_port.push_invoke_hook(Some(Box::new(move || {
        let _ = advance_substitute_clock(&rival_store, lease_ms);
        let _ = invoke_resume_on_substitute(&rival_store, &rival_params, stage_key);
    })));
    cred_port.push_invoke_hook(None);

    let deps_width = make_default_deps(cred_port.clone(), store_width);
    let deps_member = make_default_deps(cred_port.clone(), store_member);
    let deps_superseded = make_default_deps(cred_port.clone(), store_superseded);
    let wrong_out = || make_corrupted_renewed_output(&ns, stage_key, active, granted_at);
    let deps_wrong = make_default_deps(
        cred_port,
        Arc::new(CorruptedIdempotencyStoreFaultProbe::new_with_delegate(
            store_wrong_delegate,
            IdempotencyStoreOperationKind::SettleStageOutcome,
            vec![wrong_out()],
        )),
    );

    // Act
    let r_width = poll_ready(reconcile_credential_store(
        &deps_width,
        params.clone(),
        payload,
    ))?;
    let r_member = poll_ready(reconcile_credential_store(
        &deps_member,
        params.clone(),
        payload,
    ))?;
    let r_settle_err = poll_ready(reconcile_credential_store(
        &deps_superseded,
        params.clone(),
        payload,
    ))?;
    let r_settle_call_unexpected = poll_ready(reconcile_credential_store(
        &deps_wrong,
        params.clone(),
        payload,
    ))?;
    let r_settle_extract_unexpected = super::settlement::extract_settled_response(wrong_out());
    let r_assembly = poll_ready(super::settlement::settle_output_products(
        &deps_width,
        &params,
        &payload,
        &build_resumed_in_flight_stage(Default::default()),
        Vec::new(),
    ))?;

    // Assert
    assert_eq!(
        r_assembly,
        Err(CredentialStoreReconcileError::OutcomeRecordAssembly(
            Box::new(IdempotencyStoreDeclarationError::IdempotencyPrimitive(
                IdempotencyPrimitiveError::EmptyOutcomePayload,
            ))
        ))
    );
    assert_eq!(
        r_width,
        Err(CredentialStoreReconcileError::EmittedOutputVerification(
            Box::new(EmittedOutputVerificationContext {
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                active_fencing_token: active,
                violation: CredentialStoreEmittedOutputViolation::SlotFormConformance(
                    CredentialStorePortValidationError::OutputWrappingKeyWidthMismatch {
                        expected_width: WrappingKeyWidthClass::Bits256,
                        actual_width: WrappingKeyWidthClass::Bits512,
                    }
                ),
            })
        ))
    );
    assert_eq!(
        r_member,
        Err(CredentialStoreReconcileError::EmittedOutputVerification(
            Box::new(EmittedOutputVerificationContext {
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                active_fencing_token: active,
                violation: CredentialStoreEmittedOutputViolation::MemberIdentifierDisagreement {
                    expected_identifier: CredentialStoreIdentifier::MacosKeychain,
                    actual_identifier: CredentialStoreIdentifier::WindowsDpapi,
                },
            })
        ))
    );
    let expected_settle_call_unexpected =
        CredentialStoreReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_post_custody_emitted_output_refusal(
                PostCustodyEmittedOutputRefusalParams {
                    disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    declaration_error: None,
                },
            ),
        ));
    assert_eq!(
        r_settle_err,
        Err(CredentialStoreReconcileError::IdempotencyStore(Box::new(
            expected_superseded
        )))
    );
    assert!(
        r_settle_call_unexpected
            .as_ref()
            .is_err_and(CredentialStoreReconcileError::requires_operator_escalation)
    );
    assert_eq!(
        r_settle_call_unexpected,
        Err(expected_settle_call_unexpected)
    );
    assert_eq!(
        r_settle_extract_unexpected,
        Err(
            CredentialStoreReconcileError::UnexpectedIdempotencyStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                received_operation: IdempotencyStoreOperationKind::RenewStageLease,
            }
        )
    );
    Ok(())
} // emitted_output_verification_and_settle_errors_fail_closed
