//! Reusable `test-support` producer contract test runner [`run_idempotency_store_producer_contract`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::credential_forms::arb_issuance_secret_product;
use protocol_products::deployment_identity::arb_single_use_deployment_id;
use protocol_products::intent_and_voucher_forms::{
    arb_claim_voucher_product, arb_signed_intent_product,
};

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::declaration::{
    CustodyEligibleProtocolProduct, FencedSagaEscalationParams, IdempotencyNamespaceOverrides,
    IdempotencyRecordTableKind, InitialSagaRunProgressParams, NamespacedSagaRunKey,
    NamespacedSagaRunKeyOverrides, ProtocolProductCustodySlotParams, SagaEscalationState,
    SagaOperatorAlertState, SagaRunProgressRecord, SingleUseCustodySlot, SingleUseCustodySlotForm,
    ValidSagaLifecycleAndEscalation, build_idempotency_namespace, build_namespaced_saga_run_key,
};
use crate::port::{
    CheckpointSagaRunRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    ListLapsedRecordsRequest, PurgeExpiredRecordsRequest, SagaCheckpointTransition,
};

use super::interface::{
    IdempotencyStoreContractKind, IdempotencyStoreContractReport,
    IdempotencyStoreContractRunnerDeps, IdempotencyStoreContractRunnerParams,
    IdempotencyStoreContractRunnerPayload, IdempotencyStoreContractRunnerReturn,
    IdempotencyStoreContractViolation, RunIdempotencyStoreContractFn,
};
use super::interface_contract::InternalContractCaseCountReturn;
use super::mock_contract_types::prepare_fresh_member;
use super::mock_producer_cycles::{
    invoke_and_verify_producer_call, run_observed_settlement_and_replayed_failure_cycle,
    run_output_products_and_claim_cycle,
};

pub(super) use super::mock_producer_fixtures::{
    build_all_five_custody_slots, execution_context_for_seed, plan_params_for_member,
    single_slot_fingerprint, stage_key_for_seed, validated_deduplication_samples,
};

fn run_saga_scan_and_purge_cycle(
    deps: &IdempotencyStoreContractRunnerDeps,
    seed_byte: u8,
) -> InternalContractCaseCountReturn {
    let member = prepare_fresh_member(deps, IdempotencyStoreContractKind::Producer)?;
    let namespace = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("contract.producer.saga".to_owned()),
    });
    let plan_params = plan_params_for_member(&member.declaration, namespace.clone());
    let exec_ctx = execution_context_for_seed(seed_byte);
    let namespaced_run_key: NamespacedSagaRunKey =
        build_namespaced_saga_run_key(NamespacedSagaRunKeyOverrides {
            namespace: Some(namespace),
            run_key: Some(exec_ctx.run_key),
        });
    let initial_record = SagaRunProgressRecord::from_initial_run(InitialSagaRunProgressParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        run_key: namespaced_run_key,
        fencing_token: FencingToken::initial(),
        lifecycle_and_escalation: ValidSagaLifecycleAndEscalation::ExecutingForward {
            escalation_state: SagaEscalationState::Clear,
        },
    });
    let initial_slots = IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
        scope_kind: IdempotencyScopeKind::SagaRun,
        record_version: SettlementOutcomeRecordVersion::V1,
        compensable_stage_count: 0_u16,
    };
    let initial_out = invoke_and_verify_producer_call(
        &member,
        &plan_params,
        exec_ctx,
        initial_slots.clone(),
        IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
            transition: SagaCheckpointTransition::InitialGrant(Box::new(initial_record.clone())),
        })),
    )?;
    let mut cases: u32 = 1;
    let active_saga_token = match &initial_out {
        IdempotencyStoreOutput::SagaRunCheckpointed(resp) => resp.active_fencing_token,
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => FencingToken::initial(),
    };
    let escalated_record =
        SagaRunProgressRecord::from_fenced_escalation(FencedSagaEscalationParams {
            previous_record: initial_record,
            fencing_token: active_saga_token,
            alert_state: SagaOperatorAlertState::PendingOperatorAlert,
        });
    let _fenced_out = invoke_and_verify_producer_call(
        &member,
        &plan_params,
        exec_ctx,
        initial_slots,
        IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
            transition: SagaCheckpointTransition::FencedUpdate(Box::new(escalated_record)),
        })),
    )?;
    cases = cases.saturating_add(1);

    let batch_limit = member
        .declaration
        .max_scan_batch_records()
        .clamp(1_u16, 8_u16);
    for table_kind in IdempotencyRecordTableKind::ALL {
        if member.declaration.supported_tables().contains(&table_kind) {
            let list_slots = IdempotencyStoreOperationSlotForms::ListLapsedRecords {
                table_kind,
                max_records: batch_limit,
            };
            let _list_out = invoke_and_verify_producer_call(
                &member,
                &plan_params,
                exec_ctx,
                list_slots,
                IdempotencyStoreInput::ListLapsedRecords(Box::new(ListLapsedRecordsRequest {
                    table_kind,
                    batch_limit,
                    resume_after_key: None,
                    filter: None,
                })),
            )?;
            cases = cases.saturating_add(1);

            let purge_slots = IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
                table_kind,
                max_records: batch_limit,
            };
            let _purge_out = invoke_and_verify_producer_call(
                &member,
                &plan_params,
                exec_ctx,
                purge_slots,
                IdempotencyStoreInput::PurgeExpiredRecords(PurgeExpiredRecordsRequest {
                    table_kind,
                    batch_limit,
                }),
            )?;
            cases = cases.saturating_add(1);
        }
    }
    Ok(cases)
}

/// Executes the reusable `idempotency-store-port` producer contract suite across deterministic fixtures and seeded `proptest` samples.
pub fn run_idempotency_store_producer_contract(
    deps: &IdempotencyStoreContractRunnerDeps,
    params: IdempotencyStoreContractRunnerParams,
    _payload: IdempotencyStoreContractRunnerPayload,
) -> IdempotencyStoreContractRunnerReturn {
    if params.generated_cases_per_operation == 0 {
        return Err(IdempotencyStoreContractViolation::ZeroGeneratedCasesConfigured);
    }
    let probe_member = prepare_fresh_member(deps, IdempotencyStoreContractKind::Producer)?;
    let member_identifier = probe_member.declaration.identifier();
    let mut verified_case_count: u32 = 0;

    let dedups = validated_deduplication_samples();
    for (idx, slot) in build_all_five_custody_slots().into_iter().enumerate() {
        let dedup = match slot.slot_form() {
            SingleUseCustodySlotForm::SignedIntent(_)
            | SingleUseCustodySlotForm::ClaimVoucher(_) => None,
            SingleUseCustodySlotForm::RawWrapper(_)
            | SingleUseCustodySlotForm::DeploymentAllocation(_)
            | SingleUseCustodySlotForm::IssuanceSecret(_) => idx
                .checked_rem(dedups.len())
                .and_then(|rem| dedups.get(rem))
                .cloned(),
        };
        let seed_byte = u8::try_from(idx.saturating_add(10)).unwrap_or(10_u8);
        let added = run_output_products_and_claim_cycle(deps, idx, Some(slot), dedup, seed_byte)?;
        verified_case_count = verified_case_count.saturating_add(added);
    }
    let multi_use_added =
        run_output_products_and_claim_cycle(deps, 5, None, dedups.first().cloned(), 25_u8)?;
    verified_case_count = verified_case_count.saturating_add(multi_use_added);

    for (idx, slot) in build_all_five_custody_slots().into_iter().enumerate() {
        let seed_byte = u8::try_from(idx.saturating_add(30)).unwrap_or(30_u8);
        let added = run_observed_settlement_and_replayed_failure_cycle(
            deps,
            Some(slot),
            ObservedSettlementFactKind::NoEffectObserved,
            seed_byte,
        )?;
        verified_case_count = verified_case_count.saturating_add(added);
    }
    let reverted_added = run_observed_settlement_and_replayed_failure_cycle(
        deps,
        None,
        ObservedSettlementFactKind::RevertedOnServiceState,
        40_u8,
    )?;
    verified_case_count = verified_case_count.saturating_add(reverted_added);

    let saga_added = run_saga_scan_and_purge_cycle(deps, 50_u8)?;
    verified_case_count = verified_case_count.saturating_add(saga_added);

    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
    );
    let dep_strategy = arb_single_use_deployment_id().boxed();
    let iss_strategy = arb_issuance_secret_product().boxed();
    let intent_strategy = arb_signed_intent_product().boxed();
    let voucher_strategy = arb_claim_voucher_product().boxed();

    for case_idx in 0..params.generated_cases_per_operation {
        let seed_offset = case_idx.checked_rem(200_u16).unwrap_or(0_u16);
        let seed_byte = u8::try_from(seed_offset.saturating_add(55)).unwrap_or(55_u8);
        let arm = case_idx.checked_rem(4_u16).unwrap_or(0_u16);
        let generated_slot = match arm {
            0 => dep_strategy.new_tree(&mut runner).ok().map(|tree| {
                SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                    slot_index: 0_u16,
                    product: CustodyEligibleProtocolProduct::DeploymentAllocation(tree.current()),
                })
            }),
            1 => iss_strategy.new_tree(&mut runner).ok().map(|tree| {
                SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                    slot_index: 0_u16,
                    product: CustodyEligibleProtocolProduct::IssuanceSecret(tree.current()),
                })
            }),
            2 => intent_strategy.new_tree(&mut runner).ok().map(|tree| {
                SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                    slot_index: 0_u16,
                    product: CustodyEligibleProtocolProduct::SignedIntent(tree.current()),
                })
            }),
            _ => voucher_strategy.new_tree(&mut runner).ok().map(|tree| {
                SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                    slot_index: 0_u16,
                    product: CustodyEligibleProtocolProduct::ClaimVoucher(tree.current()),
                })
            }),
        };
        let chain_agnostic_output_kind = match case_idx.checked_rem(3_u16).unwrap_or(0_u16) {
            0 => 0_usize,
            1 => 1_usize,
            _ => 5_usize,
        };
        let added = run_output_products_and_claim_cycle(
            deps,
            chain_agnostic_output_kind,
            generated_slot,
            None,
            seed_byte,
        )?;
        verified_case_count = verified_case_count.saturating_add(added);
        let saga_seeded = run_saga_scan_and_purge_cycle(deps, seed_byte)?;
        verified_case_count = verified_case_count.saturating_add(saga_seeded);
    }

    Ok(IdempotencyStoreContractReport {
        contract_kind: IdempotencyStoreContractKind::Producer,
        member_identifier,
        verified_case_count,
    })
}

const _: RunIdempotencyStoreContractFn = run_idempotency_store_producer_contract;
