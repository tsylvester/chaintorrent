//! Unit tests for store resume errors, unexpected store output variants, settled replay, and reclaimed deduplication checks in [`super::reconcile_custody`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    OutputSlotCustodyMode, SettledOutputSlot, SettledOutputSlotConstructorParams,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, build_fencing_token,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    InputFingerprintRecordOverrides, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleUseCustodySlot,
    SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm, SingleUseCustodyValue,
    build_input_fingerprint_record,
};
use idempotency_store_port::error::{IdempotencyStoreDisposition, IdempotencyStoreRefusalKind};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload, ResumedInFlightStage,
    SettleStageOutcomeRequest, StageLeaseRenewedResponse, StageResumeDecision,
    StageResumedOrReplayResponse,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyInputFormDescriptor, CustodyOperationKind,
    CustodyStagePlanParamsOverrides, DeviceRole, IssuanceCustodyOrigin,
    build_custody_stage_plan_params,
};
use crate::port::{
    CustodyFamilyOutput, ProvisionRootAuthorityResponseOverrides,
    build_provision_root_authority_response,
};

use super::test_support_ports::{
    ScriptedCustodyPort, ScriptedStorePort, SeedStageParams, assert_stage_key_scope,
    poll_ready_future, scripted_reconcile_deps, seed_real_store_stage,
};
use super::{
    CustodyReconcileError, CustodyReconcileParams, CustodyReconcileParamsOverrides,
    CustodyReconcilePayloadOverrides, CustodyReconcileSuccessReturn,
    build_custody_reconcile_params, build_custody_reconcile_payload, reconcile_custody,
};

pub(super) fn build_issuance_and_nonce_slots(
    nonce_bytes: &[u8],
) -> (Vec<SingleUseCustodySlot>, Vec<SingleUseCustodySlotForm>) {
    let issuance_form = IssuanceSecretFormDescriptor::C12MpCat5Asset;
    let issuance_product =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(issuance_form),
            view: None,
        });
    let slot_0 = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: 0,
        slot_form: SingleUseCustodySlotForm::IssuanceSecret(issuance_form),
        value: SingleUseCustodyValue::IssuanceSecret(issuance_product),
    })
    .expect("valid issuance custody slot 0");

    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: nonce_bytes.len(),
    };
    let nonce_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: nonce_form,
        material: SingleUseMaterial::Public(nonce_bytes.to_vec()),
    })
    .expect("valid presence confirmation nonce wrapper");
    let slot_1 = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: 1,
        slot_form: SingleUseCustodySlotForm::RawWrapper(nonce_form),
        value: SingleUseCustodyValue::RawWrapper(nonce_wrapper),
    })
    .expect("valid presence nonce custody slot 1");

    let slot_forms = vec![
        SingleUseCustodySlotForm::IssuanceSecret(issuance_form),
        SingleUseCustodySlotForm::RawWrapper(nonce_form),
    ];
    (vec![slot_0, slot_1], slot_forms)
}

pub(super) fn issuance_reconcile_params() -> CustodyReconcileParams {
    build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        custody_plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
                ..Default::default()
            },
        )),
        ..Default::default()
    })
}

pub(super) fn issuance_input_form() -> CustodyInputFormDescriptor {
    CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
        blob_version: CustodyBlobVersion::V1,
        issuance_origin: IssuanceCustodyOrigin::PublisherSeedDerived,
        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
    }
}

/// Covers: XA-03@v3, BRANCH-RECONCILE-PROPAGATE-RESUME-STORE-ERROR@v3
/// Contract: reconcile_custody propagates ResumeStageByKey store errors unchanged without invoking ICustodyPort.
/// Arrange: real IdempotencyStorePortSubstitute holding a still-live (non-lapsed) stage lease.
/// Act: invoke reconcile_custody against the live lease.
/// Assert: resolves to Err(CustodyReconcileError::IdempotencyStore) with ValueRefusal disposition, Redb member identifier, ResumeStageByKey operation, LiveLeaseConflict refusal kind, and zero ICustodyPort calls.
#[test]
fn propagates_resume_store_error_without_invoking_custody_port() {
    // Arrange
    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());
    let payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides::default());
    assert_stage_key_scope(payload.stage_key, IdempotencyScopeKind::StageExecution);
    let fixture = seed_real_store_stage(SeedStageParams {
        run_key: payload.run_key,
        stage_key: payload.stage_key,
        store_params: params.store_params.clone(),
        expected_outcome_form: payload.expected_outcome_form.clone(),
        custody_slots: Vec::new(),
        deduplication_identity: None,
        advance_past_lease: false,
    });
    let custody_port = ScriptedCustodyPort::from_outcomes(Vec::new());
    let deps = fixture.build_reconcile_deps(Arc::clone(&custody_port), None);

    // Act
    let outcome = poll_ready_future(reconcile_custody(&deps, params, payload));

    // Assert
    match outcome {
        Err(CustodyReconcileError::IdempotencyStore(store_err)) => {
            assert_eq!(
                store_err.disposition(),
                IdempotencyStoreDisposition::ValueRefusal
            );
            assert_eq!(
                store_err.member_identifier(),
                Some(IdempotencyStoreIdentifier::Redb)
            );
            assert_eq!(
                store_err.operation_kind(),
                IdempotencyStoreOperationKind::ResumeStageByKey
            );
            assert_eq!(
                store_err.refusal_kind(),
                Some(IdempotencyStoreRefusalKind::LiveLeaseConflict)
            );
        }
        other => panic!("expected IdempotencyStore(LiveLeaseConflict), got {other:?}"),
    }
    assert_eq!(custody_port.invoke_count(), 0);
} // propagates_resume_store_error_without_invoking_custody_port

/// Covers: XA-03@v3, BRANCH-RECONCILE-UNEXPECTED-STORE-OUTPUT-VARIANT@v3
/// Contract: reconcile_custody's exhaustive 8-arm IdempotencyStoreOutput matchers refuse every non-matching store output variant fail-closed with UnexpectedStoreOutputVariant on ResumeStageByKey and SettleStageOutcome, and live call_idempotency_store rejects mismatched port outputs before ICustodyPort runs.
/// Arrange: a StageLeaseRenewed IdempotencyStoreOutput fed to expect_stage_resumed_or_replay, expect_stage_outcome_settled, and a live ScriptedStorePort wired into reconcile_custody.
/// Act: evaluate both exhaustive output matchers and invoke reconcile_custody against the mismatched ScriptedStorePort.
/// Assert: both matchers return exact UnexpectedStoreOutputVariant { expected_operation, actual_operation }, and live reconcile_custody fails closed with IdempotencyStore(ReceiptFormRefusal) and zero ICustodyPort calls on resume.
#[test]
fn refuses_unexpected_store_output_variant_on_resume_and_settle() {
    // Arrange
    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());
    let payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides::default());
    let ns = params.store_params.plan_params.namespace().clone();
    let unexpected_renewed = || {
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(StageLeaseRenewedResponse {
            output_form: IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace: ns.clone(),
                scope_kind: IdempotencyScopeKind::StageExecution,
            },
            stage_key: payload.stage_key,
            active_fencing_token: FencingToken::initial(),
            renewed_at_unix_millis: payload.reconcile_started_at_unix_millis,
            lease_expires_at_unix_millis: payload
                .reconcile_started_at_unix_millis
                .saturating_add(5_000),
        }))
    };

    let custody_port_1 = ScriptedCustodyPort::from_outcomes(Vec::new());
    let store_port_1 = ScriptedStorePort::from_outcomes(vec![Ok(unexpected_renewed())]);
    let deps_1 = scripted_reconcile_deps(Arc::clone(&custody_port_1), store_port_1);

    let reclaimed_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let reclaimed_output =
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(StageResumedOrReplayResponse {
            output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: ns.clone(),
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: payload.custodied_input_slots.clone(),
                expected_outcome_form: payload.expected_outcome_form.clone(),
            },
            decision: StageResumeDecision::ReclaimedInFlight(Box::new(ResumedInFlightStage {
                stage_key: payload.stage_key,
                active_fencing_token: reclaimed_token,
                previous_lapsed_token: FencingToken::initial(),
                granted_at_unix_millis: payload.reconcile_started_at_unix_millis,
                lease_expires_at_unix_millis: payload
                    .reconcile_started_at_unix_millis
                    .saturating_add(5_000),
                recorded_fingerprint: build_input_fingerprint_record(
                    InputFingerprintRecordOverrides::default(),
                ),
                recorded_deduplication: None,
                in_flight_custody_slots: Vec::new(),
            })),
        }));
    let custody_port_2 =
        ScriptedCustodyPort::from_outcomes(vec![Ok(CustodyFamilyOutput::ProvisionRootAuthority(
            Box::new(build_provision_root_authority_response(
                ProvisionRootAuthorityResponseOverrides::default(),
            )),
        ))]);
    let store_port_2 =
        ScriptedStorePort::from_outcomes(vec![Ok(reclaimed_output), Ok(unexpected_renewed())]);
    let deps_2 = scripted_reconcile_deps(Arc::clone(&custody_port_2), store_port_2);

    // Act
    let resume_match =
        super::dispatch_validation::expect_stage_resumed_or_replay(unexpected_renewed());
    let settle_match =
        super::dispatch_validation::expect_stage_outcome_settled(unexpected_renewed());
    let out_1 = poll_ready_future(reconcile_custody(&deps_1, params.clone(), payload.clone()));
    let out_2 = poll_ready_future(reconcile_custody(&deps_2, params, payload));

    // Assert
    assert_eq!(
        resume_match,
        Err(CustodyReconcileError::UnexpectedStoreOutputVariant {
            expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        })
    );
    assert_eq!(
        settle_match,
        Err(CustodyReconcileError::UnexpectedStoreOutputVariant {
            expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        })
    );
    assert!(matches!(
        out_1,
        Err(CustodyReconcileError::IdempotencyStore(ref err))
            if err.refusal_kind() == Some(IdempotencyStoreRefusalKind::ReceiptFormRefusal)
    ));
    assert_eq!(custody_port_1.invoke_count(), 0);
    assert!(matches!(
        out_2,
        Err(CustodyReconcileError::IdempotencyStore(ref err))
            if err.refusal_kind() == Some(IdempotencyStoreRefusalKind::ReceiptFormRefusal)
    ));
    assert_eq!(custody_port_2.invoke_count(), 1);
} // refuses_unexpected_store_output_variant_on_resume_and_settle

/// Covers: XA-03@v3, IW-02@v3, BRANCH-RECONCILE-ALREADY-SETTLED-REPLAY@v3
/// Contract: reconcile_custody returns AlreadySettledReplay directly without invoking ICustodyPort when ResumeStageByKey observes a settled OutputProducts record.
/// Arrange: real IdempotencyStorePortSubstitute whose stage record is already settled with PublicMultiUse OutputProducts.
/// Act: invoke reconcile_custody against the settled record.
/// Assert: resolves to Ok(AlreadySettledReplay) preserving stage_key, outcome_record, retention_expires_at_unix_millis, and output_slot_statuses with zero ICustodyPort calls.
#[test]
fn returns_already_settled_replay_without_reinvoking_custody_port() {
    // Arrange
    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());
    let payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides::default());
    let fixture = seed_real_store_stage(SeedStageParams {
        run_key: payload.run_key,
        stage_key: payload.stage_key,
        store_params: params.store_params.clone(),
        expected_outcome_form: payload.expected_outcome_form.clone(),
        custody_slots: Vec::new(),
        deduplication_identity: None,
        advance_past_lease: false,
    });
    let slot_decls = match payload.expected_outcome_form.arm_form() {
        IdempotencyOutcomeArmForm::OutputProducts { output_slots } => output_slots.clone(),
        IdempotencyOutcomeArmForm::ObservedSettlement { .. } => {
            panic!("default outcome form must be OutputProducts")
        }
    };
    let settled_at = fixture.current_unix_millis.saturating_add(50);
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.store_params.plan_params.namespace().clone(),
            stage_key: payload.stage_key,
            input_fingerprint: fixture.composite_fingerprint,
            deduplication_identity: None,
            envelope: SettlementOutcomeEnvelope::try_new(
                SettlementOutcomeEnvelopeConstructorParams {
                    record_version: SettlementOutcomeRecordVersion::V1,
                    fencing_token: fixture.initial_token,
                    settled_at_unix_millis: settled_at,
                    payload: SettlementOutcomePayload::OutputProducts {
                        slots: vec![
                            SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                                slot_index: 0,
                                custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                                encoded_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
                            })
                            .expect("valid settled output slot"),
                        ],
                    },
                },
            )
            .expect("valid settlement envelope"),
            output_slot_declarations: slot_decls,
        })
        .expect("valid outcome record");
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: payload.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: payload.expected_outcome_form.clone(),
        observed_fact_kind: None,
    };
    let settle_input_form = settle_slots.to_input_form();
    let _ = poll_ready_future(call_idempotency_store(
        &fixture.store_deps,
        params.store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: payload.run_key,
                call_started_at_unix_millis: settled_at,
            },
            operation_slots: settle_slots,
            store_payload: IdempotencyStorePayload {
                input_form: settle_input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: fixture.initial_token,
                        outcome_record: outcome_record.clone(),
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    ))
    .expect("pre-settling stage record must succeed");

    let custody_port = ScriptedCustodyPort::from_outcomes(Vec::new());
    let deps = fixture.build_reconcile_deps(Arc::clone(&custody_port), None);

    // Act
    let outcome = poll_ready_future(reconcile_custody(&deps, params, payload.clone()));

    // Assert
    match outcome {
        Ok(CustodyReconcileSuccessReturn::AlreadySettledReplay(replay)) => {
            assert_eq!(replay.stage_key, payload.stage_key);
            assert_eq!(replay.outcome_record, outcome_record);
            assert!(replay.retention_expires_at_unix_millis >= settled_at);
            assert_eq!(replay.output_slot_statuses.len(), 1);
        }
        other => panic!("expected AlreadySettledReplay, got {other:?}"),
    }
    assert_eq!(custody_port.invoke_count(), 0);
} // returns_already_settled_replay_without_reinvoking_custody_port

/// Covers: IW-05@v3, XA-03@v3, BRANCH-RECONCILE-REFUSE-RECLAIMED-DEDUPLICATION-MISMATCH@v3
/// Contract: reconcile_custody refuses invoking ICustodyPort when reclaimed recorded_deduplication disagrees with expected_deduplication, keeping durable at-rest custody persisted in the store.
/// Arrange: lapsed StoreErasedRzIssuanceSecret stage recorded with HostResource("custody.dedup.recorded") while payload expects HostResource("custody.dedup.different").
/// Act: invoke reconcile_custody.
/// Assert: resolves to Err(DeduplicationIdentityMismatch { stage_key }), ICustodyPort invoke_count == 0, and store snapshot still holds the unsettled record with encrypted at-rest custody intact.
#[test]
fn refuses_reclaimed_deduplication_mismatch_and_retains_store_custody() {
    // Arrange
    let params = issuance_reconcile_params();
    let (slots, slot_forms) = build_issuance_and_nonce_slots(b"PRESENCE_NONCE_1");
    let recorded_dedup = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource {
            resource_label: "custody.dedup.recorded".to_owned(),
        },
    )
    .expect("valid recorded host dedup");
    let expected_dedup = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource {
            resource_label: "custody.dedup.different".to_owned(),
        },
    )
    .expect("valid different host dedup");
    let mut final_payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
        expected_input_form: Some(issuance_input_form()),
        custodied_input_slots: Some(slot_forms.clone()),
        expected_deduplication: Some(Some(expected_dedup)),
        ..Default::default()
    });
    let fixture = seed_real_store_stage(SeedStageParams {
        run_key: final_payload.run_key,
        stage_key: final_payload.stage_key,
        store_params: params.store_params.clone(),
        expected_outcome_form: final_payload.expected_outcome_form.clone(),
        custody_slots: slots,
        deduplication_identity: Some(recorded_dedup),
        advance_past_lease: true,
    });
    final_payload.reconcile_started_at_unix_millis = fixture.current_unix_millis;
    let expected_stage_key = final_payload.stage_key;
    let custody_port = ScriptedCustodyPort::from_outcomes(Vec::new());
    let deps = fixture.build_reconcile_deps(Arc::clone(&custody_port), None);

    // Act
    let outcome = poll_ready_future(reconcile_custody(
        &deps,
        params.clone(),
        final_payload.clone(),
    ));

    // Assert
    assert_eq!(
        outcome,
        Err(CustodyReconcileError::DeduplicationIdentityMismatch {
            stage_key: Box::new(expected_stage_key),
        })
    );
    assert_eq!(custody_port.invoke_count(), 0);
    let snap = fixture.snapshot();
    assert_eq!(snap.active_encrypted_custody_slot_count, 1);
    assert!(!fixture.is_stage_settled(
        &params.store_params,
        final_payload.run_key,
        final_payload.stage_key,
        slot_forms,
        final_payload.expected_outcome_form,
    ));
} // refuses_reclaimed_deduplication_mismatch_and_retains_store_custody
