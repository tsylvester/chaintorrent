//! Stateful `IdempotencyStorePortSubstitute` seeding helpers for [`super`] unit tests.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, build_observed_service_settlement,
    build_settlement_outcome_envelope,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreCallParamsOverrides, IdempotencyStoreCallPayloadOverrides,
    build_idempotency_call_execution_context, build_idempotency_store_call_deps,
    build_idempotency_store_call_params, build_idempotency_store_call_payload,
    build_idempotency_store_registered_member, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordConstructorParamsOverrides, IdempotencyOutcomeRecordForm,
    IdempotencyStoreIdentifier, ObservedSettlementOutcomeFormParamsOverrides,
    OutcomeOutputSlotDeclaration, ServiceDeduplicationForm, ServiceDeduplicationIdentity,
    SingleOutputOutcomeFormParamsOverrides, SingleUseCustodySlotConstructorParamsOverrides,
    SingleUseCustodySlotForm, SingleUseCustodyValue, ValidatedDeduplicationIdentityParamsOverrides,
    ValidatedDeduplicationProduct, build_idempotency_outcome_record,
    build_input_fingerprint_record, build_observed_settlement_outcome_form_params,
    build_single_output_outcome_form_params, build_single_use_custody_slot,
    build_valid_outcome_output_slot_params, build_validated_deduplication_identity_params,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequestOverrides, IIdempotencyStorePort, IdempotencyStoreInput,
    IdempotencyStoreOutput, IdempotencyStorePayloadOverrides, SettleStageOutcomeRequestOverrides,
    StageLeaseAcquisitionDecision, build_acquire_stage_lease_request,
    build_idempotency_store_payload, build_settle_stage_outcome_request,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParamsOverrides, IdempotencyStorePortSubstitute,
    build_advance_substitute_clock_params, build_advance_substitute_clock_payload,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, CtMerkle512Root};

use super::interface::{CasReconcileParams, SeededSettlementKind, SeededStageLease};
use super::mock::{CasOutcomeSlotFrameOverrides, build_cas_outcome_slot_frame};
use super::test_harness::{TEST_BASE_UNIX_MILLIS, TEST_LEASE_LAPSED_UNIX_MILLIS, poll_ready};

fn acquire_live_lease(
    substitute: &Arc<IdempotencyStorePortSubstitute>,
    params: &CasReconcileParams,
    run_key: StageIdempotencyKey,
    stage_key: StageIdempotencyKey,
    dedup_root: Option<CtMerkle512Root>,
    ticket: Option<SingleUseWrapper>,
) -> SeededStageLease {
    let fp_record = build_input_fingerprint_record(Default::default());
    let fingerprint = fp_record.composite_fingerprint();
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(
        build_valid_outcome_output_slot_params(Default::default()),
    );
    let expected_outcome_form = IdempotencyOutcomeRecordForm::from_single_output_slot(
        build_single_output_outcome_form_params(SingleOutputOutcomeFormParamsOverrides {
            minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
            output_slot: Some(slot_decl),
        }),
    );
    let deduplication_identity = dedup_root.map(|root| {
        ServiceDeduplicationIdentity::from_validated_product(
            build_validated_deduplication_identity_params(
                ValidatedDeduplicationIdentityParamsOverrides {
                    product: Some(ValidatedDeduplicationProduct::MerkleArtifact {
                        artifact_root: root.into_merkle_root(),
                    }),
                },
            ),
        )
    });
    let deduplication_form = dedup_root.map(|_| ServiceDeduplicationForm::MerkleArtifactRoot {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    });
    let fingerprint_slots: Vec<_> = fp_record
        .slots()
        .iter()
        .map(idempotency_store_port::declaration::InputFingerprintSlot::slot_form)
        .collect();
    let mut custody_slots_forms = Vec::new();
    let mut custody_inputs = Vec::new();
    if let Some(wrapper) = ticket {
        let form = SingleUseCustodySlotForm::RawWrapper(wrapper.form_descriptor());
        custody_slots_forms.push(form);
        custody_inputs.push(build_single_use_custody_slot(
            SingleUseCustodySlotConstructorParamsOverrides {
                slot_index: Some(0),
                slot_form: Some(form),
                value: Some(SingleUseCustodyValue::RawWrapper(wrapper)),
            },
        ));
    }
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots,
        custody_slots: custody_slots_forms,
        deduplication_form,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: dedup_root
            .map(|_| CommitmentSchemeId::CtMerkle512_4kV1),
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let cloned_store = Arc::clone(substitute);
    let shared_store: Arc<dyn IIdempotencyStorePort> = cloned_store;
    let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(shared_store, Default::default()),
        )])),
    });
    let acquire_out = poll_ready(call_idempotency_store(
        &store_deps,
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(params.store_identifier),
            plan_params: Some(params.store_plan_params.clone()),
        }),
        build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    run_key: Some(run_key),
                    call_started_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
                },
            )),
            operation_slots: Some(operation_slots.clone()),
            store_payload: Some(build_idempotency_store_payload(
                IdempotencyStorePayloadOverrides {
                    input_form: Some(operation_slots.to_input_form()),
                    input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                        build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                            stage_key: Some(stage_key),
                            input_fingerprint: Some(fp_record),
                            single_use_custody_inputs: Some(custody_inputs),
                            deduplication_identity: Some(deduplication_identity),
                            expected_outcome_form: Some(expected_outcome_form),
                        }),
                    ))),
                },
            )),
        }),
    ))
    .expect("seeding AcquireStageLease succeeds");
    let fencing_token = match acquire_out {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant.active_fencing_token,
            StageLeaseAcquisitionDecision::SettledReplay(_) => {
                panic!("fresh seed must grant lease")
            }
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            panic!("AcquireStageLease returned unexpected output arm")
        }
    };
    SeededStageLease {
        fingerprint,
        fencing_token,
    }
}

/// Seeds an in-flight stage lease into `substitute` and advances the virtual clock past lease expiry.
pub(super) fn seed_lapsed_stage_lease(
    substitute: &Arc<IdempotencyStorePortSubstitute>,
    params: &CasReconcileParams,
    run_key: StageIdempotencyKey,
    stage_key: StageIdempotencyKey,
    dedup_root: Option<CtMerkle512Root>,
    ticket: Option<SingleUseWrapper>,
) -> SeededStageLease {
    let seeded = acquire_live_lease(substitute, params, run_key, stage_key, dedup_root, ticket);
    substitute
        .advance_virtual_clock(
            build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
                delta_millis: Some(
                    TEST_LEASE_LAPSED_UNIX_MILLIS.saturating_sub(TEST_BASE_UNIX_MILLIS),
                ),
            }),
            build_advance_substitute_clock_payload(Default::default()),
        )
        .expect("advancing substitute clock succeeds");
    seeded
}

/// Seeds a settled `OutputProducts` or `ObservedSettlement` record on a live lease without lapsing it first.
pub(super) fn seed_settled_record_live(
    substitute: &Arc<IdempotencyStorePortSubstitute>,
    params: &CasReconcileParams,
    run_key: StageIdempotencyKey,
    stage_key: StageIdempotencyKey,
    dedup_root: Option<CtMerkle512Root>,
    settlement_kind: SeededSettlementKind<'_>,
) -> InputFingerprint {
    let seeded = acquire_live_lease(substitute, params, run_key, stage_key, dedup_root, None);
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(
        build_valid_outcome_output_slot_params(Default::default()),
    );
    let expected_outcome_form = IdempotencyOutcomeRecordForm::from_single_output_slot(
        build_single_output_outcome_form_params(SingleOutputOutcomeFormParamsOverrides {
            minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
            output_slot: Some(slot_decl),
        }),
    );
    let deduplication_identity = dedup_root.map(|root| {
        ServiceDeduplicationIdentity::from_validated_product(
            build_validated_deduplication_identity_params(
                ValidatedDeduplicationIdentityParamsOverrides {
                    product: Some(ValidatedDeduplicationProduct::MerkleArtifact {
                        artifact_root: root.into_merkle_root(),
                    }),
                },
            ),
        )
    });
    let (envelope, decls, op_slots) = match settlement_kind {
        SeededSettlementKind::Output(cas_output) => {
            let frame = build_cas_outcome_slot_frame(CasOutcomeSlotFrameOverrides {
                cas_output: Some(cas_output.clone()),
            });
            let slot = frame
                .into_settled_output_slot()
                .expect("valid SettledOutputSlot");
            let env = build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    record_version: Some(SettlementOutcomeRecordVersion::V1),
                    fencing_token: Some(seeded.fencing_token),
                    settled_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
                    payload: Some(SettlementOutcomePayload::OutputProducts { slots: vec![slot] }),
                },
            );
            let slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: expected_outcome_form,
                observed_fact_kind: None,
            };
            (env, vec![slot_decl], slots)
        }
        SeededSettlementKind::ObservedFact(fact_kind) => {
            let observed = build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(fact_kind),
                    observed_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
                    observed_fact_bytes: Some(vec![1_u8, 1_u8, 0_u8]),
                },
            );
            let env = build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    record_version: Some(SettlementOutcomeRecordVersion::V1),
                    fencing_token: Some(seeded.fencing_token),
                    settled_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
                    payload: Some(SettlementOutcomePayload::ObservedSettlement(observed)),
                },
            );
            let obs_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
                build_observed_settlement_outcome_form_params(
                    ObservedSettlementOutcomeFormParamsOverrides {
                        minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
                        allowed_fact_kind: Some(Some(fact_kind)),
                    },
                ),
            );
            let slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: obs_form,
                observed_fact_kind: Some(fact_kind),
            };
            (env, Vec::new(), slots)
        }
    };
    let record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(params.store_plan_params.namespace().clone()),
            stage_key: Some(stage_key),
            input_fingerprint: Some(seeded.fingerprint),
            deduplication_identity: Some(deduplication_identity),
            envelope: Some(envelope),
            output_slot_declarations: Some(decls),
        });
    let cloned_store = Arc::clone(substitute);
    let shared_store: Arc<dyn IIdempotencyStorePort> = cloned_store;
    let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(shared_store, Default::default()),
        )])),
    });
    poll_ready(call_idempotency_store(
        &store_deps,
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(params.store_identifier),
            plan_params: Some(params.store_plan_params.clone()),
        }),
        build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    run_key: Some(run_key),
                    call_started_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
                },
            )),
            operation_slots: Some(op_slots.clone()),
            store_payload: Some(build_idempotency_store_payload(
                IdempotencyStorePayloadOverrides {
                    input_form: Some(op_slots.to_input_form()),
                    input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                        build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                            fencing_token: Some(seeded.fencing_token),
                            outcome_record: Some(record),
                            single_use_output_custody: Some(Vec::new()),
                        }),
                    ))),
                },
            )),
        }),
    ))
    .expect("seeding SettleStageOutcome succeeds");
    seeded.fingerprint
}
