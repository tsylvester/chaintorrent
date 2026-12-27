//! Unit tests for `ResumeByKey` fencing, `ReplayedFailure` short-circuiting, and stateful `IdempotencyStorePortSubstitute` lapse/reclamation/settlement.

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_service_settlement,
    build_observed_settlement_outcome,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallParams, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParams, IdempotencyRecordTableKind,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, InputFingerprintRecord,
    InputFingerprintSlot, InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
    SingleSlotInputFingerprintParams,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStorePayload,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;
use resolution_stage_port::declaration::{
    DurableGrantRequestState, ResolutionOperatingMode,
    ResolutionStageExecutionContextConstructorParamsOverrides, ResolutionStageFinalityMode,
    ResolutionStageInputForm, ResolutionStageInvocationEnvelope, ResolutionStageOperationKind,
    ResolutionStageOutput, ResolutionStageOutputForm, ResolutionStagePayloadOverrides,
    ResolutionStagePlanParametersConstructorParamsOverrides, ResolutionStagePortParams,
    ResolutionStageResumeInputOverrides, build_resolution_stage_execution_context,
    build_resolution_stage_payload, build_resolution_stage_plan_parameters,
    build_resolution_stage_resume_input,
};
use resolution_stage_port::error::{ResolutionStageDisposition, ResolutionStageRefusalDetail};
use resolution_stage_port::port::IResolutionStagePort;

use crate::settings::{SettingsConstructorParamsOverrides, build_settings};

use super::interface::{
    HedgedResolutionConstructorParams, HedgedResolutionDeps, HedgedResolutionStage,
};
use super::mock::{
    HedgedResolutionLocalRuntimeConfigOverrides, HedgedResolutionRemoteRuntimeConfigOverrides,
    HedgedResolutionRuntimeConfigOverrides, build_hedged_resolution_local_runtime_config,
    build_hedged_resolution_remote_runtime_config, build_hedged_resolution_runtime_config,
};
use super::test_harness_local::{make_local_deps, run_future};
use super::test_harness_store::{
    make_stateful_store_deps, make_wired_remote_deps, make_wired_stage,
};

pub(super) fn grant_batch_resume_params() -> ResolutionStagePortParams {
    let input_form = ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    ResolutionStagePortParams {
        plan_parameters: build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                finality_mode: Some(ResolutionStageFinalityMode::Compensable),
                ..ResolutionStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        accepted_input_form: input_form,
        expected_output_form: ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            caip2_namespace: Caip2ChainNamespace::Eip155,
            finality_mode: ResolutionStageFinalityMode::Compensable,
            open_request_authorizes_nothing: true,
        },
    }
}

pub(super) fn prefetch_resume_params() -> ResolutionStagePortParams {
    let input_form = ResolutionStageInputForm::PrefetchSetMatch {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        credential_form: CredentialForm::C12MpCat5Asset,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    ResolutionStagePortParams {
        plan_parameters: build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
                finality_mode: Some(ResolutionStageFinalityMode::Compensable),
                ..ResolutionStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        accepted_input_form: input_form,
        expected_output_form: ResolutionStageOutputForm::PrefetchedSetMatch {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            credential_form: CredentialForm::C12MpCat5Asset,
            finality_mode: ResolutionStageFinalityMode::Compensable,
        },
    }
}

pub(super) fn seed_in_flight_lease(
    store_deps: &idempotency_store_port::call::IdempotencyStoreCallDeps,
    store_params: &IdempotencyStoreCallParams,
    run_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    stage_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    input_fingerprint: boundary_wrappers::idempotency_primitives::InputFingerprint,
) -> Result<(), String> {
    let fp_slot_form = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 64_usize,
    };
    let fp_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0_u16,
        slot_form: fp_slot_form,
        slot_digest: boundary_wrappers::secret_wrapper::KeyedDigest {
            bytes: *input_fingerprint.as_bytes(),
        },
    })
    .map_err(|err| format!("fp slot: {err}"))?;
    let fp_record = InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
        composite_fingerprint: input_fingerprint,
        slot: fp_slot,
    });
    let slot_decl =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0_u16,
            custody_mode:
                boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode::PublicMultiUse,
            single_use_custody_form: None,
        })
        .map_err(|err| format!("slot decl: {err}"))?;
    let outcome_form =
        IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
            minimum_record_version:
                boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion::V1,
            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![slot_decl],
            },
        })
        .map_err(|err| format!("outcome form: {err}"))?;
    let op_slots =
        idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: stage_key.scope_kind(),
            fingerprint_slots: vec![fp_slot_form],
            custody_slots: Vec::new(),
            deduplication_form: None,
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        };
    let input_form = op_slots.to_input_form();
    let acquire_params = IdempotencyStoreCallParams {
        identifier: store_params.identifier,
        plan_params: IdempotencyStorePlanParams::from_operations(
            idempotency_store_port::declaration::DerivedTablePlanParams {
                namespace: store_params.plan_params.namespace().clone(),
                timing_policy: store_params.plan_params.timing_policy(),
                primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                additional_tables: std::collections::BTreeSet::new(),
                primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
                additional_operations: std::collections::BTreeSet::new(),
            },
        ),
    };
    let acquire_payload = IdempotencyStoreCallPayload {
        execution_context: idempotency_store_port::call::IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis: 1_700_000_000_000_u64,
        },
        operation_slots: op_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fp_record,
                single_use_custody_inputs: Vec::new(),
                deduplication_identity: None,
                expected_outcome_form: outcome_form,
            })),
        },
    };
    let res = run_future(call_idempotency_store(
        store_deps,
        acquire_params,
        acquire_payload,
    ))?;
    res.map(|_| ()).map_err(|err| format!("seed lease: {err}"))
}

/// Covers: PR-10, PR-11, LC-12, XA-03@v3, BRANCH-INVOKE-RESUME-NON-RECONCILABLE-OPERATION-REFUSED, BRANCH-INVOKE-RESUME-FENCING-TOKEN-CONFLICT, BRANCH-INVOKE-RESUME-REPLAYED-FAILURE-SHORT-CIRCUIT
/// Contract: ResumeByKey refuses non-reconcilable operations, refuses fencing token mismatches with LiveLeaseConflict, and short-circuits recorded ObservedSettlementOutcome with ValueRefusal (NoEffectObserved) or SettledPostEffectFailure (RevertedOnServiceState).
/// Arrange: wired stage plus four ResumeByKey payloads covering ResolvePackage, superseded FencingToken, NoEffectObserved, and RevertedOnServiceState.
/// Act: invoke the stage on all four ResumeByKey payloads.
/// Assert: non-reconcilable returns ReceiptFormRefusal, superseded token returns LiveLeaseConflict, NoEffectObserved returns ValueRefusal ReplayedFailure, and RevertedOnServiceState returns SettledPostEffectFailure ReplayedFailure.
#[test]
fn resume_refuses_non_reconcilable_fencing_conflict_and_short_circuits_replayed_failure()
-> Result<(), String> {
    // Arrange
    let stage = make_wired_stage(true)?;
    let resolve_form = ResolutionStageInputForm::ResolvePackageHedged {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        statement_form:
            protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        hash_card_form:
            protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let non_rec_params = ResolutionStagePortParams {
        plan_parameters: build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                finality_mode: Some(ResolutionStageFinalityMode::Resumable),
                ..ResolutionStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        accepted_input_form: resolve_form,
        expected_output_form: ResolutionStageOutputForm::ResolvedPackageHedged {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            statement_form:
                protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            hash_card_form:
                protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            non_blocking_upstream_serve: true,
        },
    };
    let non_rec_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                fencing_token: Some(Some(FencingToken::initial())),
                ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
            build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
                input_form: Some(resolve_form),
                expected_fencing_token: Some(FencingToken::initial()),
                recorded_settlement: Some(None),
            }),
        )),
    });
    let grant_params = grant_batch_resume_params();
    let advanced_token = FencingToken::initial()
        .advance()
        .map_err(|err| format!("advance token: {err}"))?;
    let conflict_payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                fencing_token: Some(Some(FencingToken::initial())),
                ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
            build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                input_form: Some(grant_params.accepted_input_form),
                expected_fencing_token: Some(advanced_token),
                recorded_settlement: Some(None),
            }),
        )),
    });
    let no_effect_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            observation: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                    ..ObservedServiceSettlementConstructorParamsOverrides::default()
                },
            )),
            ..ObservedSettlementOutcomeConstructorParamsOverrides::default()
        });
    let reverted_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            observation: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
                    ..ObservedServiceSettlementConstructorParamsOverrides::default()
                },
            )),
            ..ObservedSettlementOutcomeConstructorParamsOverrides::default()
        });
    let grant_input_form = grant_params.accepted_input_form;
    let make_recorded_payload = |outcome| {
        build_resolution_stage_payload(ResolutionStagePayloadOverrides {
            execution_context: Some(build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                    fencing_token: Some(Some(FencingToken::initial())),
                    ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
                },
            )),
            envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
                build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                    input_form: Some(grant_input_form),
                    expected_fencing_token: Some(FencingToken::initial()),
                    recorded_settlement: Some(Some(outcome)),
                }),
            )),
        })
    };

    // Act
    let non_rec_res = run_future(stage.invoke(non_rec_params, non_rec_payload))?;
    let conflict_res = run_future(stage.invoke(grant_params.clone(), conflict_payload))?;
    let no_effect_res = run_future(stage.invoke(
        grant_params.clone(),
        make_recorded_payload(no_effect_outcome),
    ))?;
    let reverted_res =
        run_future(stage.invoke(grant_params, make_recorded_payload(reverted_outcome)))?;

    // Assert
    assert!(matches!(
        non_rec_res.as_ref().err().and_then(|e| e.refusal_detail()),
        Some(ResolutionStageRefusalDetail::ReceiptFormRefusal { .. })
    ));
    assert!(matches!(
        conflict_res.as_ref().err().and_then(|e| e.refusal_detail()),
        Some(ResolutionStageRefusalDetail::LiveLeaseConflict)
    ));
    let no_effect_err = no_effect_res
        .err()
        .ok_or_else(|| String::from("expected NoEffectObserved Err"))?;
    assert_eq!(
        no_effect_err.disposition(),
        ResolutionStageDisposition::ValueRefusal
    );
    assert!(matches!(
        no_effect_err.refusal_detail(),
        Some(ResolutionStageRefusalDetail::ReplayedFailure { .. })
    ));
    let reverted_err = reverted_res
        .err()
        .ok_or_else(|| String::from("expected RevertedOnServiceState Err"))?;
    assert_eq!(
        reverted_err.disposition(),
        ResolutionStageDisposition::SettledPostEffectFailure
    );
    assert!(matches!(
        reverted_err.refusal_detail(),
        Some(ResolutionStageRefusalDetail::ReplayedFailure { .. })
    ));
    Ok(())
} // resume_refuses_non_reconcilable_fencing_conflict_and_short_circuits_replayed_failure

/// Covers: PR-10, PR-11, LC-12, XA-03@v3, XA-04, BRANCH-INVOKE-RESUME-STORE-REFUSED-OR-SETTLED-REPLAY, BRANCH-INVOKE-RESUME-RECLAIMED-FENCING-DRIFT, BRANCH-INVOKE-RESUME-SETTLE-OR-COMPLETE
/// Contract: Stateful ResumeByKey refuses live leases with LiveLeaseConflict, refuses mismatched reclaimed fencing tokens, settles lapsed leases under advanced FencingToken, and replays settled OutputProducts idempotently.
/// Arrange: HedgedResolutionStage backed by stateful IdempotencyStorePortSubstitute with a seeded live lease.
/// Act: (1) ResumeByKey while live, (2) advance virtual clock past lease duration and ResumeByKey with stale token (drift), (3) advance clock again and ResumeByKey with matching advanced token to settle, (4) ResumeByKey again to hit SettledReplay.
/// Assert: live returns LiveLeaseConflict, drift returns PreEffectFailure LiveLeaseConflict, settlement returns Ok(EnqueuedGrantRequestBatch(Open)), and replay returns Ok(EnqueuedGrantRequestBatch(Open)).
#[test]
fn resume_stateful_live_conflict_fencing_drift_settle_and_replay() -> Result<(), String> {
    // Arrange
    let (store_deps, store_sub) = make_stateful_store_deps();
    let remote_config = build_hedged_resolution_remote_runtime_config(
        HedgedResolutionRemoteRuntimeConfigOverrides::default(),
    );
    let runtime_config =
        build_hedged_resolution_runtime_config(HedgedResolutionRuntimeConfigOverrides {
            local: Some(build_hedged_resolution_local_runtime_config(
                HedgedResolutionLocalRuntimeConfigOverrides::default(),
            )),
            remote: Some(Some(remote_config.clone())),
        });
    let exec_ctx = build_resolution_stage_execution_context(
        ResolutionStageExecutionContextConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            fencing_token: Some(Some(FencingToken::initial())),
            ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
        },
    );
    let stage_key = exec_ctx.idempotency_key().into_stage_idempotency_key();
    seed_in_flight_lease(
        &store_deps,
        &remote_config.idempotency_store_params,
        remote_config.run_key,
        stage_key,
        exec_ctx.input_fingerprint(),
    )?;
    let stage = HedgedResolutionStage::try_new(HedgedResolutionConstructorParams {
        settings: build_settings(SettingsConstructorParamsOverrides::default()),
        runtime_config,
        deps: HedgedResolutionDeps {
            local: make_local_deps()?,
            remote: Some(make_wired_remote_deps(store_deps)?),
        },
    })
    .map_err(|err| format!("stage try_new: {err}"))?;
    let grant_params = grant_batch_resume_params();
    let grant_input_form = grant_params.accepted_input_form;
    let make_resume_payload = |token| {
        build_resolution_stage_payload(ResolutionStagePayloadOverrides {
            execution_context: Some(build_resolution_stage_execution_context(
                ResolutionStageExecutionContextConstructorParamsOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                    fencing_token: Some(Some(token)),
                    ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
                },
            )),
            envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
                build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                    operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                    input_form: Some(grant_input_form),
                    expected_fencing_token: Some(token),
                    recorded_settlement: Some(None),
                }),
            )),
        })
    };
    let lease_ms = remote_config
        .idempotency_store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis()
        .saturating_add(1_000_u64);
    let token_2 = FencingToken::initial()
        .advance()
        .map_err(|err| format!("advance 2: {err}"))?;
    let token_3 = token_2
        .advance()
        .map_err(|err| format!("advance 3: {err}"))?;

    // Act
    let live_res = run_future(stage.invoke(
        grant_params.clone(),
        make_resume_payload(FencingToken::initial()),
    ))?;
    let _ = store_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: lease_ms,
            },
            AdvanceSubstituteClockPayload {},
        )
        .map_err(|err| format!("advance clock 1: {err}"))?;
    let drift_res = run_future(stage.invoke(
        grant_params.clone(),
        make_resume_payload(FencingToken::initial()),
    ))?;
    let _ = store_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: lease_ms,
            },
            AdvanceSubstituteClockPayload {},
        )
        .map_err(|err| format!("advance clock 2: {err}"))?;
    let settled_res = run_future(stage.invoke(grant_params.clone(), make_resume_payload(token_3)))?;
    let replay_res = run_future(stage.invoke(grant_params, make_resume_payload(token_3)))?;

    // Assert
    assert!(matches!(
        live_res.as_ref().err().and_then(|e| e.refusal_detail()),
        Some(ResolutionStageRefusalDetail::LiveLeaseConflict)
    ));
    let drift_err = drift_res
        .err()
        .ok_or_else(|| String::from("expected drift Err"))?;
    assert_eq!(
        drift_err.disposition(),
        ResolutionStageDisposition::PreEffectFailure
    );
    assert!(matches!(
        drift_err.refusal_detail(),
        Some(ResolutionStageRefusalDetail::LiveLeaseConflict)
    ));
    assert!(matches!(
        settled_res,
        Ok(ResolutionStageOutput::EnqueuedGrantRequestBatch(ref out))
            if out.request_state() == DurableGrantRequestState::Open
    ));
    assert!(matches!(
        replay_res,
        Ok(ResolutionStageOutput::EnqueuedGrantRequestBatch(ref out))
            if out.request_state() == DurableGrantRequestState::Open
    ));
    Ok(())
} // resume_stateful_live_conflict_fencing_drift_settle_and_replay

/// Covers: PR-10, LC-12, XA-03@v3, XA-04, BRANCH-INVOKE-RESUME-STORE-REFUSED-OR-SETTLED-REPLAY
/// Contract: ResumeByKey confines non-refusal IdempotencyStoreError (such as RecordNotFound for an unseeded key) unchanged inside an opaque HedgedResolutionError::IdempotencyStore member source with empty single-use inputs.
/// Arrange: HedgedResolutionStage backed by an empty stateful IdempotencyStorePortSubstitute and an EnqueueGrantRequestBatch ResumeByKey payload.
/// Act: invoke the stage with ResumeByKey for the unseeded key.
/// Assert: returns Err(ResolutionStageError) whose Error::source() downcasts to HedgedResolutionError::IdempotencyStore(_) and whose unconsumed single-use inputs are empty.
#[test]
fn resume_unregistered_key_confines_idempotency_store_opaque_source() -> Result<(), String> {
    // Arrange
    let stage = make_wired_stage(false)?;
    let grant_params = grant_batch_resume_params();
    let payload = build_resolution_stage_payload(ResolutionStagePayloadOverrides {
        execution_context: Some(build_resolution_stage_execution_context(
            ResolutionStageExecutionContextConstructorParamsOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                fencing_token: Some(Some(FencingToken::initial())),
                ..ResolutionStageExecutionContextConstructorParamsOverrides::default()
            },
        )),
        envelope: Some(ResolutionStageInvocationEnvelope::ResumeByKey(
            build_resolution_stage_resume_input(ResolutionStageResumeInputOverrides {
                operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                input_form: Some(grant_params.accepted_input_form),
                expected_fencing_token: Some(FencingToken::initial()),
                recorded_settlement: Some(None),
            }),
        )),
    });

    // Act
    let result = run_future(stage.invoke(grant_params, payload))?;

    // Assert
    let err = result
        .err()
        .ok_or_else(|| String::from("expected RecordNotFound Err"))?;
    let source = std::error::Error::source(&err)
        .and_then(|src| src.downcast_ref::<crate::error::HedgedResolutionError>())
        .ok_or_else(|| String::from("expected opaque HedgedResolutionError source"))?;
    assert!(matches!(
        source,
        crate::error::HedgedResolutionError::IdempotencyStore(_)
    ));
    assert!(err.into_unconsumed_single_use_inputs().is_empty());
    Ok(())
} // resume_unregistered_key_confines_idempotency_store_opaque_source
