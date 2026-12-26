//! Unit tests for settled-replay return and settled-replay integrity refusal branches of [`super::reconcile_seed_host`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode,
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_settled_output_slot, build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParamsOverrides,
    IdempotencyStoreCallPayloadOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_call_params, build_idempotency_store_call_payload,
    build_idempotency_store_registered_member, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespaceConstructorParamsOverrides, IdempotencyOutcomeArmForm,
    IdempotencyOutcomeRecordConstructorParamsOverrides,
    IdempotencyOutcomeRecordFormConstructorParamsOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    OutcomeOutputSlotDeclarationOverrides, build_idempotency_namespace,
    build_idempotency_outcome_record, build_idempotency_outcome_record_form,
    build_input_fingerprint_record, build_outcome_output_slot_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    PostCustodyEmittedOutputRefusalParamsOverrides,
    build_post_custody_emitted_output_refusal_params,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequestOverrides, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayloadOverrides, SettleStageOutcomeRequestOverrides,
    SettledOutputSlotClaimEntry, SettledOutputSlotStatus, SettledStageReplay,
    SettledStageReplayOverrides, StageLeaseRenewedResponseOverrides, StageResumeDecision,
    StageResumedOrReplayResponseOverrides, build_acquire_stage_lease_request,
    build_idempotency_store_payload, build_settle_stage_outcome_request,
    build_settled_stage_replay, build_stage_lease_renewed_response,
    build_stage_resumed_or_replay_response,
};
use idempotency_store_port::port_substitute::build_idempotency_store_port_substitute;

use crate::declaration::SeedHostIdentifier;

use super::interface::{
    SeedHostReconcileError, SeedHostReconcileFailureDisposition, SeedHostReconcileSuccessReturn,
    SeedHostSettledReplayRecord, SeedHostStoreRecordIntegrityError,
    SeedHostStoreRecordIntegrityKind,
};
use super::mock::{
    SeedHostReconcileDepsOverrides, SeedHostReconcileParamsOverrides,
    build_seed_host_reconcile_deps, build_seed_host_reconcile_params,
    build_seed_host_reconcile_payload, build_seed_host_reconcile_registered_member,
};
use super::reconcile_seed_host;
use super::test_harness::{ScriptedSeedHostPort, ScriptedStorePort, TestResult, poll_ready};

/// Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-STORE-SETTLED-REPLAY-INTEGRITY-OR-RETURN@v3
/// Contract: reconcile_seed_host returns AlreadySettledReplay directly without invoking ISeedHostPort when ResumeStageByKey returns a valid matching settled OutputProducts replay, and refuses unexpected store output arms, stage_key mismatch, namespace mismatch, and outcome-form mismatch under StoreRecordIntegrity or EmittedOutputForm.
/// Arrange: one real IdempotencyStorePortSubstitute holding a settled OutputProducts outcome record, plus four ScriptedStorePort responses covering UnexpectedStoreOutputVariant, StageKeyMismatch, NamespaceMismatch, and SettledOutcomeFormMismatch.
/// Act: invoke reconcile_seed_host across the real settled replay and all four corrupted store responses, and extract_resumed_or_replay on an unexpected store variant.
/// Assert: the valid settled replay equals Ok(AlreadySettledReplay(expected_record)) with zero seed-host calls, extract_resumed_or_replay returns UnexpectedStoreOutputVariant, rogue store output equals exact post-custody EmittedOutputForm IdempotencyStoreError, and every corrupted replay returns whole Err(StoreRecordIntegrity) with UnresolvableEscalationRequired.
#[test]
fn reconcile_returns_valid_settled_replay_and_refuses_corrupted_replay_records() -> TestResult {
    // Arrange 1: real settled OutputProducts record in IdempotencyStorePortSubstitute
    let seed_port = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, Vec::new());
    let substitute = Arc::new(build_idempotency_store_port_substitute(Default::default()));
    let deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        substitute.clone(),
                        Default::default(),
                    ),
                )])),
            },
        )),
        seed_hosts: Some(BTreeMap::from([(
            SeedHostIdentifier::Owned,
            build_seed_host_reconcile_registered_member(seed_port.clone(), Default::default()),
        )])),
    });
    let params = build_seed_host_reconcile_params(Default::default());
    let payload = build_seed_host_reconcile_payload(Default::default());
    let fp_record = build_input_fingerprint_record(Default::default());
    let acquire_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        stage_key: Some(payload.stage_key),
        input_fingerprint: Some(fp_record.clone()),
        expected_outcome_form: Some(params.expected_outcome_form.clone()),
        ..Default::default()
    });
    let _ = poll_ready(call_idempotency_store(
        &deps.idempotency_store,
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(params.store_identifier),
            plan_params: Some(params.store_plan_params.clone()),
        }),
        build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: Some(payload.execution_context),
            store_payload: Some(build_idempotency_store_payload(
                IdempotencyStorePayloadOverrides {
                    input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                        acquire_req,
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    ))?;

    let slot_decl = build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
        slot_index: Some(0_u16),
        custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
        single_use_custody_form: Some(None),
    });
    let settled_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        slot_index: Some(0_u16),
        custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
        encoded_bytes: Some(vec![0xCA_u8, 0xFE_u8, 0x01_u8]),
    });
    let settled_at_unix_millis = payload
        .stage_key
        .issued_at_unix_millis()
        .saturating_add(2_000_u64);
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(settled_at_unix_millis),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![settled_slot],
            }),
        });
    let settled_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(params.store_plan_params.namespace().clone()),
            stage_key: Some(payload.stage_key),
            input_fingerprint: Some(fp_record.composite_fingerprint()),
            deduplication_identity: Some(None),
            envelope: Some(envelope),
            output_slot_declarations: Some(vec![slot_decl]),
        });
    let settle_req = build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
        fencing_token: Some(FencingToken::initial()),
        outcome_record: Some(settled_record.clone()),
        ..Default::default()
    });
    let _ = poll_ready(call_idempotency_store(
        &deps.idempotency_store,
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(params.store_identifier),
            plan_params: Some(params.store_plan_params.clone()),
        }),
        build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: Some(payload.execution_context),
            store_payload: Some(build_idempotency_store_payload(
                IdempotencyStorePayloadOverrides {
                    input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                        settle_req,
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    ))?;

    // Act 1
    let replay_success = poll_ready(reconcile_seed_host(&deps, params.clone(), payload))?;

    // Assert 1
    let expected_output_form = payload
        .seed_host_input_form
        .compute_output_form(&params.seed_host_plan_params)?;
    let expected_retention_expires = params
        .store_plan_params
        .timing_policy()
        .retention_expires_at_unix_millis(settled_at_unix_millis)?;
    assert_eq!(
        replay_success,
        SeedHostReconcileSuccessReturn::AlreadySettledReplay(Box::new(
            SeedHostSettledReplayRecord {
                stage_key: payload.stage_key,
                member_id: params.seed_host_identifier,
                store_identifier: params.store_identifier,
                accepted_output_form: expected_output_form,
                settled_replay: SettledStageReplay {
                    outcome_record: settled_record.clone(),
                    retention_expires_at_unix_millis: expected_retention_expires,
                    output_slot_statuses: vec![SettledOutputSlotClaimEntry {
                        declaration: slot_decl,
                        status: SettledOutputSlotStatus::MultiUseAvailable,
                    }],
                },
            }
        ))
    );
    assert!(seed_port.recorded_calls().is_empty());

    // Arrange 2: four corrupted scripted store responses
    let other_stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            stage_identity_digest: Some([0x99_u8; 64]),
            ..Default::default()
        });
    let other_ns = build_idempotency_namespace(IdempotencyNamespaceConstructorParamsOverrides {
        namespace: Some(String::from("stage.foreign.ns")),
    });
    let expected_ns = params.store_plan_params.namespace().clone();
    let scope_kind = payload.stage_key.scope_kind();

    let unexpected_output_a = IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
        build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace: expected_ns.clone(),
                scope_kind,
            }),
            stage_key: Some(payload.stage_key),
            ..Default::default()
        }),
    ));
    let unexpected_output_b = IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
        build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace: expected_ns.clone(),
                scope_kind,
            }),
            stage_key: Some(payload.stage_key),
            ..Default::default()
        }),
    ));
    let wrong_key_replay = build_settled_stage_replay(SettledStageReplayOverrides {
        outcome_record: Some(build_idempotency_outcome_record(
            IdempotencyOutcomeRecordConstructorParamsOverrides {
                namespace: Some(expected_ns.clone()),
                stage_key: Some(other_stage_key),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let wrong_ns_replay = build_settled_stage_replay(SettledStageReplayOverrides {
        outcome_record: Some(build_idempotency_outcome_record(
            IdempotencyOutcomeRecordConstructorParamsOverrides {
                namespace: Some(other_ns),
                stage_key: Some(payload.stage_key),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let wrong_form_slot_decl =
        build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
            slot_index: Some(1_u16),
            custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
            single_use_custody_form: Some(None),
        });
    let two_slot_form = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![slot_decl, wrong_form_slot_decl],
            }),
        },
    );
    let mismatched_form_replay = build_settled_stage_replay(SettledStageReplayOverrides {
        outcome_record: Some(settled_record),
        ..Default::default()
    });

    let rogue_store = ScriptedStorePort::new(vec![Ok(unexpected_output_b)]);
    let rogue_seed = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, Vec::new());
    let rogue_deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        rogue_store.clone(),
                        Default::default(),
                    ),
                )])),
            },
        )),
        seed_hosts: Some(BTreeMap::from([(
            SeedHostIdentifier::Owned,
            build_seed_host_reconcile_registered_member(rogue_seed.clone(), Default::default()),
        )])),
    });
    let expected_rogue_err = SeedHostReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_post_custody_emitted_output_refusal(
            build_post_custody_emitted_output_refusal_params(
                PostCustodyEmittedOutputRefusalParamsOverrides {
                    disposition: Some(IdempotencyStorePostCustodyDisposition::AmbiguousInFlight),
                    operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                    ..Default::default()
                },
            ),
        ),
    ));

    // Act 2
    let defensive_unexpected = super::validation_and_store::extract_resumed_or_replay(
        payload.stage_key,
        unexpected_output_a,
    );
    let rogue_err = poll_ready(reconcile_seed_host(&rogue_deps, params.clone(), payload))
        .err()
        .ok_or("expected EmittedOutputForm refusal on rogue store variant")?;

    // Assert 2
    assert_eq!(
        defensive_unexpected,
        Err(Box::new(SeedHostStoreRecordIntegrityError {
            stage_key: payload.stage_key,
            active_fencing_token: None,
            integrity_kind: SeedHostStoreRecordIntegrityKind::UnexpectedStoreOutputVariant,
            custodied_slot_summaries: Vec::new(),
            boundary_source: None,
        }))
    );
    assert_eq!(
        rogue_err.failure_disposition(),
        SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired
    );
    assert_eq!(rogue_err, expected_rogue_err);
    assert!(rogue_seed.recorded_calls().is_empty());

    // Arrange 3: corrupted SettledReplay responses
    let cases = [
        (
            "stage_key_mismatch",
            IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
                    output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
                        namespace: expected_ns.clone(),
                        scope_kind,
                        custodied_input_slots: Vec::new(),
                        expected_outcome_form: params.expected_outcome_form.clone(),
                    }),
                    decision: Some(StageResumeDecision::SettledReplay(Box::new(
                        wrong_key_replay,
                    ))),
                }),
            )),
            params.clone(),
            SeedHostStoreRecordIntegrityKind::StageKeyMismatch,
        ),
        (
            "namespace_mismatch",
            IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
                    output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
                        namespace: expected_ns.clone(),
                        scope_kind,
                        custodied_input_slots: Vec::new(),
                        expected_outcome_form: params.expected_outcome_form.clone(),
                    }),
                    decision: Some(StageResumeDecision::SettledReplay(Box::new(
                        wrong_ns_replay,
                    ))),
                }),
            )),
            params,
            SeedHostStoreRecordIntegrityKind::NamespaceMismatch,
        ),
        (
            "settled_outcome_form_mismatch",
            IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
                    output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
                        namespace: expected_ns,
                        scope_kind,
                        custodied_input_slots: Vec::new(),
                        expected_outcome_form: two_slot_form.clone(),
                    }),
                    decision: Some(StageResumeDecision::SettledReplay(Box::new(
                        mismatched_form_replay,
                    ))),
                }),
            )),
            build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
                expected_outcome_form: Some(two_slot_form),
                ..Default::default()
            }),
            SeedHostStoreRecordIntegrityKind::SettledOutcomeFormMismatch,
        ),
    ];

    for (case_name, store_output, case_params, expected_kind) in cases {
        let scripted_store = ScriptedStorePort::new(vec![Ok(store_output)]);
        let scripted_seed = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, Vec::new());
        let case_deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
            idempotency_store: Some(build_idempotency_store_call_deps(
                IdempotencyStoreCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        IdempotencyStoreIdentifier::Redb,
                        build_idempotency_store_registered_member(
                            scripted_store.clone(),
                            Default::default(),
                        ),
                    )])),
                },
            )),
            seed_hosts: Some(BTreeMap::from([(
                SeedHostIdentifier::Owned,
                build_seed_host_reconcile_registered_member(
                    scripted_seed.clone(),
                    Default::default(),
                ),
            )])),
        });

        // Act 3
        let outcome = poll_ready(reconcile_seed_host(&case_deps, case_params, payload));

        // Assert 3
        let expected_err = SeedHostReconcileError::StoreRecordIntegrity(Box::new(
            SeedHostStoreRecordIntegrityError {
                stage_key: payload.stage_key,
                active_fencing_token: None,
                integrity_kind: expected_kind,
                custodied_slot_summaries: Vec::new(),
                boundary_source: None,
            },
        ));
        assert_eq!(
            outcome
                .as_ref()
                .err()
                .map(SeedHostReconcileError::failure_disposition),
            Some(SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired),
            "{case_name}"
        );
        assert_eq!(outcome, Err(expected_err), "{case_name}");
        assert!(scripted_seed.recorded_calls().is_empty(), "{case_name}");
    }
    Ok(())
} // reconcile_returns_valid_settled_replay_and_refuses_corrupted_replay_records
