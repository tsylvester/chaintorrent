//! Unit tests for `ICustodyPort` error disposition handling (`LiveLeaseConflict`, `NoEffectObserved`, `RevertedOnServiceState`, compound settlement store failure, and `AmbiguousInFlightFailure`) in [`super::reconcile_custody`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    ObservedSettlementFactKind, build_fencing_token,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm, InputFingerprintRecordOverrides,
    build_input_fingerprint_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, RecoveredIssuanceSecretSlot,
    RecoveredRawWrapperSlot, RecoveredSingleUseInputsOverrides, build_idempotency_store_error,
    build_recovered_single_use_inputs,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, ResumedInFlightStage, StageResumeDecision, StageResumedOrReplayResponse,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};

use crate::declaration::{CustodyIdentifier, CustodyOperationKind};
use crate::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, CustodyFailedCapability,
    CustodyRecoveryAction, CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams,
    CustodyUnconsumedSlotSet, PostCustodyDisposition, PreCustodyDisposition,
    PreCustodyRefusalDetail, SampleCustodyMemberError, SampleCustodyMemberErrorOverrides,
    build_opaque_custody_member_error,
};

use super::test_store_and_port::{
    build_issuance_and_nonce_slots, issuance_input_form, issuance_reconcile_params,
};
use super::test_support_ports::{
    ScriptedCustodyPort, ScriptedStorePort, SeedStageParams, poll_ready_future,
    scripted_reconcile_deps, seed_real_store_stage,
};
use super::{
    CustodyEscalationReason, CustodyReconcileError, CustodyReconcileParamsOverrides,
    CustodyReconcilePayloadOverrides, CustodyUnresolvableCause, build_custody_reconcile_params,
    build_custody_reconcile_payload, reconcile_custody,
};

/// Covers: XA-03@v3, BRANCH-RECONCILE-CUSTODY-LIVE-LEASE-CONFLICT@v3
/// Contract: reconcile_custody writes zero settlement record and surfaces CustodyError unchanged when ICustodyPort reports LiveLeaseConflict.
/// Arrange: lapsed stage reclaimed in real IdempotencyStorePortSubstitute and ScriptedCustodyPort returning LiveLeaseConflict.
/// Act: invoke reconcile_custody.
/// Assert: resolves to Err(CustodyLiveLeaseConflict) carrying the exact CustodyError while the store remains unsettled.
#[test]
fn surfaces_custody_live_lease_conflict_without_settling_store() {
    // Arrange
    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());
    let mut payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides::default());
    let fixture = seed_real_store_stage(SeedStageParams {
        run_key: payload.run_key,
        stage_key: payload.stage_key,
        store_params: params.store_params.clone(),
        expected_outcome_form: payload.expected_outcome_form.clone(),
        custody_slots: Vec::new(),
        deduplication_identity: None,
        advance_past_lease: true,
    });
    payload.reconcile_started_at_unix_millis = fixture.current_unix_millis;
    let make_live_err = || {
        CustodyError::new(CustodyErrorInfallibleParams {
            member_identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
            spec: CustodyErrorSpec::PreCustodyRefusal {
                disposition: PreCustodyDisposition::ValueRefusal,
                detail: PreCustodyRefusalDetail::LiveLeaseConflict {
                    key: payload.stage_key,
                    active_fencing_token: build_fencing_token(
                        FencingTokenConstructorParamsOverrides { sequence: Some(5) },
                    ),
                },
                unconsumed_inputs: CustodyUnconsumedInputs::new(
                    CustodyUnconsumedInputsInfallibleParams {
                        slots: CustodyUnconsumedSlotSet::Empty,
                    },
                ),
            },
        })
    };
    let custody_port = ScriptedCustodyPort::from_outcomes(vec![Err(make_live_err())]);
    let deps = fixture.build_reconcile_deps(Arc::clone(&custody_port), None);

    // Act
    let outcome = poll_ready_future(reconcile_custody(&deps, params.clone(), payload.clone()));

    // Assert
    assert_eq!(
        outcome,
        Err(CustodyReconcileError::CustodyLiveLeaseConflict(
            make_live_err()
        ))
    );
    assert_eq!(custody_port.invoke_count(), 1);
    assert_eq!(custody_port.resume_envelope_count(), 1);
    assert!(!fixture.is_stage_settled(
        &params.store_params,
        payload.run_key,
        payload.stage_key,
        Vec::new(),
        payload.expected_outcome_form,
    ));
} // surfaces_custody_live_lease_conflict_without_settling_store

/// Covers: IW-02@v3, IW-04@v3, IW-05@v3, XA-03@v3, BRANCH-RECONCILE-DEFINITIVE-NO-EFFECT-SETTLED@v3
/// Contract: on ValueRefusal or PreEffectFailure from ICustodyPort, reconcile_custody settles NoEffectObserved, erases durable at-rest custody, releases single-use inputs once by move, and preserves opaque member CustodyError.
/// Arrange: lapsed StoreErasedRzIssuanceSecret stage holding a custodied IssuanceSecretProduct and PresenceConfirmationNonce in real IdempotencyStorePortSubstitute, and ScriptedCustodyPort returning PreEffectFailure with SampleCustodyMemberError.
/// Act: invoke reconcile_custody and extract released_single_use_inputs via into_parts().
/// Assert: resolves to Err(DefinitiveNoEffectSettled), store marks stage settled with active_encrypted_custody_slot_count == 0, both single-use inputs are recovered intact, and SampleCustodyMemberError downcasts unchanged.
#[test]
fn settles_no_effect_observed_and_releases_single_use_inputs_on_pre_effect_failure() {
    // Arrange
    let params = issuance_reconcile_params();
    let (slots, slot_forms) = build_issuance_and_nonce_slots(b"NONCE_RELEASED_1");
    let mut payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
        expected_input_form: Some(issuance_input_form()),
        custodied_input_slots: Some(slot_forms.clone()),
        ..Default::default()
    });
    let fixture = seed_real_store_stage(SeedStageParams {
        run_key: payload.run_key,
        stage_key: payload.stage_key,
        store_params: params.store_params.clone(),
        expected_outcome_form: payload.expected_outcome_form.clone(),
        custody_slots: slots,
        deduplication_identity: None,
        advance_past_lease: true,
    });
    payload.reconcile_started_at_unix_millis = fixture.current_unix_millis;
    let make_custody_err = || {
        CustodyError::new(CustodyErrorInfallibleParams {
            member_identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
            spec: CustodyErrorSpec::PreCustodyMemberSource {
                disposition: PreCustodyDisposition::PreEffectFailure,
                failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
                recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                source: build_opaque_custody_member_error(SampleCustodyMemberErrorOverrides {
                    capability: Some(CustodyFailedCapability::WrappingKeyAndUserPresence),
                    generation: Some(17),
                }),
                unconsumed_inputs: CustodyUnconsumedInputs::new(
                    CustodyUnconsumedInputsInfallibleParams {
                        slots: CustodyUnconsumedSlotSet::Empty,
                    },
                ),
            },
        })
    };
    let expected_released = build_recovered_single_use_inputs(RecoveredSingleUseInputsOverrides {
        issuance_secrets: Some(vec![RecoveredIssuanceSecretSlot {
            slot_index: 0,
            slot_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            product: build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            ),
        }]),
        raw_wrappers: Some(vec![RecoveredRawWrapperSlot {
            slot_index: 1,
            slot_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 16,
            },
            wrapper: SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 16,
                },
                material: SingleUseMaterial::Public(b"NONCE_RELEASED_1".to_vec()),
            })
            .expect("valid expected presence nonce wrapper"),
        }]),
        ..Default::default()
    });
    let custody_port = ScriptedCustodyPort::from_outcomes(vec![Err(make_custody_err())]);
    let deps = fixture.build_reconcile_deps(Arc::clone(&custody_port), None);

    // Act
    let outcome = poll_ready_future(reconcile_custody(&deps, params.clone(), payload.clone()));

    // Assert
    let def_err = match outcome {
        Err(CustodyReconcileError::DefinitiveNoEffectSettled(err)) => err,
        other => panic!("expected DefinitiveNoEffectSettled, got {other:?}"),
    };
    let parts = def_err.into_parts();
    assert_eq!(parts.stage_key, payload.stage_key);
    assert_eq!(parts.previous_lapsed_token, fixture.initial_token);
    assert!(parts.settled_fencing_token > parts.previous_lapsed_token);
    assert_eq!(parts.released_single_use_inputs, expected_released);
    assert_eq!(parts.custody_error, make_custody_err());
    assert_eq!(
        parts
            .custody_error
            .downcast_member_source::<SampleCustodyMemberError>(),
        Some(&SampleCustodyMemberError {
            capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
            generation: 17,
        })
    );
    let snap = fixture.snapshot();
    assert_eq!(snap.active_encrypted_custody_slot_count, 0);
    assert!(fixture.is_stage_settled(
        &params.store_params,
        payload.run_key,
        payload.stage_key,
        slot_forms,
        payload.expected_outcome_form,
    ));
} // settles_no_effect_observed_and_releases_single_use_inputs_on_pre_effect_failure

/// Covers: IW-02@v3, IW-04@v3, IW-05@v3, XA-03@v3, BRANCH-RECONCILE-SETTLED-POST-EFFECT-OBSERVED@v3
/// Contract: on SettledPostEffectFailure from ICustodyPort, reconcile_custody settles RevertedOnServiceState, erases durable custody without releasing single-use inputs, and preserves CustodyError unchanged.
/// Arrange: lapsed StoreErasedRzIssuanceSecret stage with custodied slots and ScriptedCustodyPort returning SettledPostEffectFailure.
/// Act: invoke reconcile_custody.
/// Assert: resolves to Err(SettledPostEffectObserved) preserving SampleCustodyMemberError while store marks stage settled and erases encrypted custody.
#[test]
fn settles_reverted_on_service_state_on_settled_post_effect_failure() {
    // Arrange
    let params = issuance_reconcile_params();
    let (slots, slot_forms) = build_issuance_and_nonce_slots(b"NONCE_ERASED_001");
    let mut payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
        expected_input_form: Some(issuance_input_form()),
        custodied_input_slots: Some(slot_forms.clone()),
        ..Default::default()
    });
    let fixture = seed_real_store_stage(SeedStageParams {
        run_key: payload.run_key,
        stage_key: payload.stage_key,
        store_params: params.store_params.clone(),
        expected_outcome_form: payload.expected_outcome_form.clone(),
        custody_slots: slots,
        deduplication_identity: None,
        advance_past_lease: true,
    });
    payload.reconcile_started_at_unix_millis = fixture.current_unix_millis;
    let make_post_err = || {
        CustodyError::new(CustodyErrorInfallibleParams {
            member_identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
            spec: CustodyErrorSpec::PostCustodyMemberSource {
                disposition: PostCustodyDisposition::SettledPostEffect,
                failed_capability: CustodyFailedCapability::InPlaceUpgradeVerification,
                recovery_action: CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade,
                source: build_opaque_custody_member_error(SampleCustodyMemberErrorOverrides {
                    capability: Some(CustodyFailedCapability::InPlaceUpgradeVerification),
                    generation: Some(29),
                }),
            },
        })
    };
    let custody_port = ScriptedCustodyPort::from_outcomes(vec![Err(make_post_err())]);
    let deps = fixture.build_reconcile_deps(Arc::clone(&custody_port), None);

    // Act
    let outcome = poll_ready_future(reconcile_custody(&deps, params.clone(), payload.clone()));

    // Assert
    let post_err = match outcome {
        Err(CustodyReconcileError::SettledPostEffectObserved(err)) => err,
        other => panic!("expected SettledPostEffectObserved, got {other:?}"),
    };
    assert_eq!(post_err.stage_key, payload.stage_key);
    assert_eq!(post_err.previous_lapsed_token, fixture.initial_token);
    assert!(post_err.settled_fencing_token > post_err.previous_lapsed_token);
    assert_eq!(post_err.custody_error, make_post_err());
    assert_eq!(
        post_err
            .custody_error
            .downcast_member_source::<SampleCustodyMemberError>(),
        Some(&SampleCustodyMemberError {
            capability: CustodyFailedCapability::InPlaceUpgradeVerification,
            generation: 29,
        })
    );
    let snap = fixture.snapshot();
    assert_eq!(snap.active_encrypted_custody_slot_count, 0);
    assert!(fixture.is_stage_settled(
        &params.store_params,
        payload.run_key,
        payload.stage_key,
        slot_forms,
        payload.expected_outcome_form,
    ));
} // settles_reverted_on_service_state_on_settled_post_effect_failure

/// Covers: XA-03@v3, BRANCH-RECONCILE-SETTLEMENT-STORE-FAILURE-AFTER-CUSTODY-ERROR@v3
/// Contract: when SettleStageOutcome fails after an ICustodyPort error, reconcile_custody preserves both custody_error and store_error unchanged in SettlementStoreAfterCustodyFailure.
/// Arrange: ScriptedStorePort returning ReclaimedInFlight then PreEffectFailure IdempotencyStoreError, paired with ScriptedCustodyPort returning PreEffectFailure CustodyError.
/// Act: invoke reconcile_custody.
/// Assert: resolves to Err(SettlementStoreAfterCustodyFailure) preserving attempted_fact_kind == NoEffectObserved, exact custody_error, and exact store_error.
#[test]
fn preserves_both_errors_when_settlement_store_fails_after_custody_error() {
    // Arrange
    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());
    let payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides::default());
    let ns = params.store_params.plan_params.namespace().clone();
    let reclaimed_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let reclaimed_output =
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(StageResumedOrReplayResponse {
            output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: ns,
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
    let make_store_failure = || {
        build_idempotency_store_error(IdempotencyStoreErrorOverrides {
            disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            ..Default::default()
        })
    };
    let make_custody_err = || {
        CustodyError::new(CustodyErrorInfallibleParams {
            member_identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
            spec: CustodyErrorSpec::PreCustodyMemberSource {
                disposition: PreCustodyDisposition::PreEffectFailure,
                failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
                recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                source: build_opaque_custody_member_error(SampleCustodyMemberErrorOverrides {
                    capability: Some(CustodyFailedCapability::WrappingKeyAndUserPresence),
                    generation: Some(33),
                }),
                unconsumed_inputs: CustodyUnconsumedInputs::new(
                    CustodyUnconsumedInputsInfallibleParams {
                        slots: CustodyUnconsumedSlotSet::Empty,
                    },
                ),
            },
        })
    };
    let custody_port = ScriptedCustodyPort::from_outcomes(vec![Err(make_custody_err())]);
    let store_port =
        ScriptedStorePort::from_outcomes(vec![Ok(reclaimed_output), Err(make_store_failure())]);
    let deps = scripted_reconcile_deps(custody_port, store_port);

    // Act
    let outcome = poll_ready_future(reconcile_custody(&deps, params, payload.clone()));

    // Assert
    let compound = match outcome {
        Err(CustodyReconcileError::SettlementStoreAfterCustodyFailure(err)) => err,
        other => panic!("expected SettlementStoreAfterCustodyFailure, got {other:?}"),
    };
    assert_eq!(compound.stage_key, payload.stage_key);
    assert_eq!(compound.reclaimed_fencing_token, reclaimed_token);
    assert_eq!(
        compound.attempted_fact_kind,
        ObservedSettlementFactKind::NoEffectObserved
    );
    assert_eq!(compound.custody_error, make_custody_err());
    assert_eq!(
        compound
            .custody_error
            .downcast_member_source::<SampleCustodyMemberError>(),
        Some(&SampleCustodyMemberError {
            capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
            generation: 33,
        })
    );
    assert_eq!(compound.store_error, make_store_failure());
} // preserves_both_errors_when_settlement_store_fails_after_custody_error

/// Covers: XA-03@v3, IW-02@v3, IW-04@v3, BRANCH-RECONCILE-UNRESOLVABLE-AMBIGUOUS-PORT-FAILURE@v3
/// Contract: on AmbiguousInFlightFailure from ICustodyPort, reconcile_custody writes zero settlement record so durable at-rest custody stays persisted and returns UnresolvableInFlight with AmbiguousPortFailure.
/// Arrange: lapsed StoreErasedRzIssuanceSecret stage with custodied slots in real IdempotencyStorePortSubstitute and ScriptedCustodyPort returning AmbiguousInFlightFailure.
/// Act: invoke reconcile_custody.
/// Assert: resolves to Err(UnresolvableInFlight) with escalation_reason() == AmbiguousPortFailure, downcastable SampleCustodyMemberError, and store retaining unsettled custody.
#[test]
fn leaves_custody_unsettled_on_ambiguous_port_failure() {
    // Arrange
    let params = issuance_reconcile_params();
    let (slots, slot_forms) = build_issuance_and_nonce_slots(b"NONCE_AMBIG_0001");
    let mut payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
        expected_input_form: Some(issuance_input_form()),
        custodied_input_slots: Some(slot_forms.clone()),
        ..Default::default()
    });
    let fixture = seed_real_store_stage(SeedStageParams {
        run_key: payload.run_key,
        stage_key: payload.stage_key,
        store_params: params.store_params.clone(),
        expected_outcome_form: payload.expected_outcome_form.clone(),
        custody_slots: slots,
        deduplication_identity: None,
        advance_past_lease: true,
    });
    payload.reconcile_started_at_unix_millis = fixture.current_unix_millis;
    let make_ambiguous_err = || {
        CustodyError::new(CustodyErrorInfallibleParams {
            member_identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
            spec: CustodyErrorSpec::PostCustodyMemberSource {
                disposition: PostCustodyDisposition::AmbiguousInFlight,
                failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
                recovery_action: CustodyRecoveryAction::AwaitActiveLeaseOrReconcileByKey,
                source: build_opaque_custody_member_error(SampleCustodyMemberErrorOverrides {
                    capability: Some(CustodyFailedCapability::WrappingKeyAndUserPresence),
                    generation: Some(55),
                }),
            },
        })
    };
    let custody_port = ScriptedCustodyPort::from_outcomes(vec![Err(make_ambiguous_err())]);
    let deps = fixture.build_reconcile_deps(Arc::clone(&custody_port), None);

    // Act
    let outcome = poll_ready_future(reconcile_custody(&deps, params.clone(), payload.clone()));

    // Assert
    let unres = match outcome {
        Err(CustodyReconcileError::UnresolvableInFlight(err)) => err,
        other => panic!("expected UnresolvableInFlight, got {other:?}"),
    };
    assert_eq!(unres.stage_key, payload.stage_key);
    assert_eq!(unres.previous_lapsed_token, fixture.initial_token);
    assert!(unres.reclaimed_fencing_token > unres.previous_lapsed_token);
    assert_eq!(
        unres.escalation_reason(),
        CustodyEscalationReason::AmbiguousPortFailure
    );
    match &unres.cause {
        CustodyUnresolvableCause::PortAmbiguous(err) => {
            assert_eq!(err, &make_ambiguous_err());
            assert_eq!(
                err.downcast_member_source::<SampleCustodyMemberError>(),
                Some(&SampleCustodyMemberError {
                    capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
                    generation: 55,
                })
            );
        }
        other @ CustodyUnresolvableCause::OutputConformance(_) => {
            panic!("expected PortAmbiguous cause, got {other:?}")
        }
    }
    let snap = fixture.snapshot();
    assert_eq!(snap.active_encrypted_custody_slot_count, 1);
    assert!(!fixture.is_stage_settled(
        &params.store_params,
        payload.run_key,
        payload.stage_key,
        slot_forms,
        payload.expected_outcome_form,
    ));
} // leaves_custody_unsettled_on_ambiguous_port_failure
