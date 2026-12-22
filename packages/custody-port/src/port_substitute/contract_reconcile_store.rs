//! Idempotency-store substitute harness and virtual-clock lease-lapse helper for [`super::contract_checks_faults_and_reconcile`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMember, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyOutcomeRecordFormOverrides,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParamsOverrides, InputFingerprintRecordOverrides, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams, SingleUseCustodySlot, SingleUseCustodySlotForm,
    build_idempotency_namespace, build_idempotency_outcome_record_form,
    build_idempotency_store_plan_params, build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStorePayload,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};

use crate::declaration::CustodyOperationKind;

use super::interface::{
    CUSTODY_PORT_CONTRACT_LEASE_DURATION_MILLIS, CUSTODY_PORT_CONTRACT_RETENTION_DURATION_MILLIS,
    CustodyPortContractCheck, CustodyPortContractError,
};

pub(super) struct ReconcileStoreHarness {
    pub(super) store: IdempotencyStorePortSubstitute,
    pub(super) store_deps: IdempotencyStoreCallDeps,
    pub(super) store_params: IdempotencyStoreCallParams,
}

pub(super) fn build_store_harness(
    initial_unix_millis: u64,
    check: CustodyPortContractCheck,
) -> Result<ReconcileStoreHarness, CustodyPortContractError> {
    let store = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(initial_unix_millis),
            ..Default::default()
        },
    );
    let store_decl = store
        .inspect_snapshot(
            idempotency_store_port::port_substitute::InspectSubstituteSnapshotParams {
                namespace_filter: None,
            },
            idempotency_store_port::port_substitute::InspectSubstituteSnapshotPayload,
        )
        .declaration;
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: Arc::new(store.clone()),
            },
        )]),
    };
    let timing_policy =
        RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: CUSTODY_PORT_CONTRACT_LEASE_DURATION_MILLIS,
            retention_duration_millis: CUSTODY_PORT_CONTRACT_RETENTION_DURATION_MILLIS,
        })
        .map_err(|_| CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        })?;
    let store_params = IdempotencyStoreCallParams {
        identifier: IdempotencyStoreIdentifier::Redb,
        plan_params: build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
            namespace: Some(build_idempotency_namespace(IdempotencyNamespaceOverrides {
                namespace: Some("holder.custody-contract".to_owned()),
            })),
            timing_policy: Some(timing_policy),
            admitted_tables: Some(BTreeSet::from([
                IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            ])),
            admitted_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ])),
        }),
    };
    Ok(ReconcileStoreHarness {
        store,
        store_deps,
        store_params,
    })
}

pub(super) async fn acquire_lapsed_lease(
    harness: &ReconcileStoreHarness,
    run_key: StageIdempotencyKey,
    stage_key: StageIdempotencyKey,
    custody_slots: Vec<SingleUseCustodySlot>,
    check: CustodyPortContractCheck,
) -> Result<u64, CustodyPortContractError> {
    let slot_forms: Vec<SingleUseCustodySlotForm> = custody_slots
        .iter()
        .map(SingleUseCustodySlot::slot_form)
        .collect();
    let expected_outcome_form =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides::default());
    let now = harness
        .store
        .inspect_snapshot(
            idempotency_store_port::port_substitute::InspectSubstituteSnapshotParams {
                namespace_filter: None,
            },
            idempotency_store_port::port_substitute::InspectSubstituteSnapshotPayload,
        )
        .current_unix_millis;
    let fp = build_input_fingerprint_record(InputFingerprintRecordOverrides::default());
    let fingerprint_slots = fp.slots().iter().map(|s| s.slot_form()).collect();
    let op_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots,
        custody_slots: slot_forms,
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = op_slots.to_input_form();
    let payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis: now,
        },
        operation_slots: op_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fp,
                deduplication_identity: None,
                expected_outcome_form,
                single_use_custody_inputs: custody_slots,
            })),
        },
    };
    let _ = call_idempotency_store(&harness.store_deps, harness.store_params.clone(), payload)
        .await
        .map_err(|source| CustodyPortContractError::IdempotencyStoreSetup {
            check,
            source: Box::new(source),
        })?;
    let advanced = harness
        .store
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: CUSTODY_PORT_CONTRACT_LEASE_DURATION_MILLIS
                    .saturating_add(10_000_u64),
            },
            AdvanceSubstituteClockPayload,
        )
        .map_err(|_| CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        })?;
    Ok(advanced.current_unix_millis)
}
