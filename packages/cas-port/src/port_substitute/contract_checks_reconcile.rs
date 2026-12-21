//! Port-contract check 7 verifying lapsed-lease `reconcile_cas` over `IdempotencyStorePortSubstitute` (`DirectResume`, `ReranAfterUnknownKey` with custodied `PublicUnscoped` `SingleUseWrapper`, `SettledOutputReplay`, and `NoEffectObserved` release followed by `IdempotencyStoreRefusalKind::ReplayedFailure`).

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementFactKind, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::IdempotencyStoreRefusalKind;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, ResumeStageByKeyRequest,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
};

use crate::call::{CasCallDeps, CasCallParams, CasVerifiedTarballFixture, call_cas};
use crate::declaration::{
    CasEvictionFormDescriptor, CasFinalityMode, CasOperationKind, CasQuotaFormDescriptor,
    CasStagePlanParams,
};
use crate::port::{CasCommitProvenanceInput, CasOperationInput};
use crate::reconcile::{
    CasReconcileDeps, CasReconcileError, CasReconcileExecutionPath, CasReconcileParams,
    CasReconcilePayload, CasReconcileRetryMode, CasReconcileSuccessReturn, reconcile_cas,
};

use super::contract_helpers::{
    advance_subject_clock, block_on_future, fresh_payload, make_commit_input,
    make_contract_stage_key, make_contract_ticket, make_plan, prepare_subject, unpinned_slot,
};
use super::contract_store_harness::{
    SeedStoreLeaseParams, build_store_harness, commit_input_forms, seed_store_lease,
};
use super::interface::{
    CasPortContractCheck, CasPortContractHarnessError, CasPortContractInvariant,
    CasPortContractRunnerDeps, CasPortContractRunnerParams, CasPortContractSubjectScenario,
    CasPortContractViolation,
};

pub(super) fn check_lapsed_lease_reconciliation_and_custody_settlement(
    deps: &CasPortContractRunnerDeps,
    params: CasPortContractRunnerParams,
    fixtures: &[CasVerifiedTarballFixture],
) -> Result<u64, CasPortContractViolation> {
    let check = CasPortContractCheck::LapsedLeaseReconciliationAndCustodySettlement;
    let f1 = &fixtures[0];
    let f2 = fixtures
        .iter()
        .find(|f| f.verified_root != f1.verified_root)
        .unwrap_or(f1);
    let commit_plan: CasStagePlanParams = make_plan(
        CasOperationKind::CommitArtifact,
        Some(CasFinalityMode::Resumable),
        CasQuotaFormDescriptor::UnboundedRetention,
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
    );

    let healthy_subject =
        prepare_subject(deps, params, check, CasPortContractSubjectScenario::Healthy)?;
    let cas_id = healthy_subject.call_member.declaration.identifier();
    let (store_sub, store_call_deps, store_plan_params) = build_store_harness(check, params)?;

    let run_key = make_contract_stage_key(
        check,
        IdempotencyScopeKind::SagaRun,
        params.seed,
        700,
        params.initial_unix_millis,
    )?;
    let direct_key = make_contract_stage_key(
        check,
        IdempotencyScopeKind::StageExecution,
        params.seed,
        701,
        params.initial_unix_millis,
    )?;
    let direct_fp = seed_store_lease(SeedStoreLeaseParams {
        check,
        store_call_deps: &store_call_deps,
        store_plan_params: &store_plan_params,
        run_key,
        stage_key: direct_key,
        now_unix_millis: params.initial_unix_millis,
        dedup_root: f1.verified_root,
        ticket: None,
    })?;

    let call_deps_direct = CasCallDeps {
        members: BTreeMap::from([(cas_id, healthy_subject.call_member)]),
    };
    let _ = block_on_future(call_cas(
        &call_deps_direct,
        CasCallParams {
            identifier: cas_id,
            plan_params: commit_plan,
        },
        fresh_payload(
            direct_key,
            make_commit_input(
                f1,
                CasCommitProvenanceInput::PublicUpstreamIngest,
                unpinned_slot(),
            ),
            None,
        ),
    ))
    .map_err(|source| CasPortContractViolation::UnexpectedCasCallError {
        check,
        operation: CasOperationKind::CommitArtifact,
        source: Box::new(source),
    })?;

    let rerun_key = make_contract_stage_key(
        check,
        IdempotencyScopeKind::StageExecution,
        params.seed,
        702,
        params.initial_unix_millis,
    )?;
    let rerun_ticket = make_contract_ticket(check, b"check7-rerun-custody-ticket")?;
    let rerun_forms = commit_input_forms(f2, Some(&rerun_ticket));
    let rerun_fp = seed_store_lease(SeedStoreLeaseParams {
        check,
        store_call_deps: &store_call_deps,
        store_plan_params: &store_plan_params,
        run_key,
        stage_key: rerun_key,
        now_unix_millis: params.initial_unix_millis,
        dedup_root: f2.verified_root,
        ticket: Some(rerun_ticket),
    })?;

    let lapse_delta = params.lease_duration_millis.saturating_add(1_u64);
    let lapsed_ts = advance_subject_clock(&healthy_subject.clock_driver, check, lapse_delta)?;
    let _ = store_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: lapse_delta,
            },
            AdvanceSubstituteClockPayload,
        )
        .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
            check,
            source: Box::new(CasPortContractHarnessError::StoreSubstituteControl(
                Box::new(err),
            )),
        })?;

    let reconcile_deps = CasReconcileDeps {
        store_call_deps: store_call_deps.clone(),
        cas_members: BTreeMap::from([(cas_id, healthy_subject.reconcile_member)]),
    };
    let reconcile_params = CasReconcileParams {
        cas_identifier: cas_id,
        cas_plan_params: commit_plan,
        store_identifier: IdempotencyStoreIdentifier::Redb,
        store_plan_params: store_plan_params.clone(),
    };

    let direct_out = block_on_future(reconcile_cas(
        &reconcile_deps,
        reconcile_params.clone(),
        CasReconcilePayload {
            run_key,
            stage_key: direct_key,
            observed_at_unix_millis: lapsed_ts,
            input_forms: commit_input_forms(f1, None),
            expected_fingerprint: Some(direct_fp),
            expected_target_root: Some(f1.verified_root),
            retry_mode: CasReconcileRetryMode::KeyOnly,
        },
    ))
    .map_err(
        |source| CasPortContractViolation::UnexpectedReconcileError {
            check,
            source: Box::new(source),
        },
    )?;
    let direct_committed = match direct_out {
        CasReconcileSuccessReturn::ReconciledCommitted(rep)
            if rep.execution_path == CasReconcileExecutionPath::DirectResume =>
        {
            rep.cas_output
        }
        CasReconcileSuccessReturn::ReconciledCommitted(_)
        | CasReconcileSuccessReturn::SettledOutputReplay(_) => {
            return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
                check,
                operation: CasOperationKind::CommitArtifact,
                invariant: CasPortContractInvariant::SettledReplayEquivalence,
            });
        }
    };

    let replay_out = block_on_future(reconcile_cas(
        &reconcile_deps,
        reconcile_params.clone(),
        CasReconcilePayload {
            run_key,
            stage_key: direct_key,
            observed_at_unix_millis: lapsed_ts,
            input_forms: commit_input_forms(f1, None),
            expected_fingerprint: Some(direct_fp),
            expected_target_root: Some(f1.verified_root),
            retry_mode: CasReconcileRetryMode::KeyOnly,
        },
    ))
    .map_err(
        |source| CasPortContractViolation::UnexpectedReconcileError {
            check,
            source: Box::new(source),
        },
    )?;
    match replay_out {
        CasReconcileSuccessReturn::SettledOutputReplay(rep)
            if rep.cas_output == direct_committed => {}
        CasReconcileSuccessReturn::ReconciledCommitted(_)
        | CasReconcileSuccessReturn::SettledOutputReplay(_) => {
            return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
                check,
                operation: CasOperationKind::CommitArtifact,
                invariant: CasPortContractInvariant::SettledReplayEquivalence,
            });
        }
    }

    let rerun_input: CasOperationInput = make_commit_input(
        f2,
        CasCommitProvenanceInput::PublicUpstreamIngest,
        unpinned_slot(),
    );
    let rerun_out = block_on_future(reconcile_cas(
        &reconcile_deps,
        reconcile_params.clone(),
        CasReconcilePayload {
            run_key,
            stage_key: rerun_key,
            observed_at_unix_millis: lapsed_ts,
            input_forms: rerun_forms,
            expected_fingerprint: Some(rerun_fp),
            expected_target_root: Some(f2.verified_root),
            retry_mode: CasReconcileRetryMode::RerunOnUnknownKey(Box::new(rerun_input)),
        },
    ))
    .map_err(
        |source| CasPortContractViolation::UnexpectedReconcileError {
            check,
            source: Box::new(source),
        },
    )?;
    if !matches!(
        rerun_out,
        CasReconcileSuccessReturn::ReconciledCommitted(ref rep)
            if rep.execution_path == CasReconcileExecutionPath::ReranAfterUnknownKey
    ) {
        return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
            check,
            operation: CasOperationKind::CommitArtifact,
            invariant: CasPortContractInvariant::MonotonicFencingAuthority,
        });
    }

    let symlink_subject = prepare_subject(
        deps,
        params,
        check,
        CasPortContractSubjectScenario::SymlinkContaminatedStaging,
    )?;
    let (sym_store_sub, sym_store_deps, sym_store_plan) = build_store_harness(check, params)?;
    let sym_key = make_contract_stage_key(
        check,
        IdempotencyScopeKind::StageExecution,
        params.seed,
        703,
        params.initial_unix_millis,
    )?;
    let expected_sym_ticket = make_contract_ticket(check, b"check7-no-effect-ticket")?;
    let sym_ticket = make_contract_ticket(check, b"check7-no-effect-ticket")?;
    let sym_forms = commit_input_forms(f1, Some(&sym_ticket));
    let sym_fp = seed_store_lease(SeedStoreLeaseParams {
        check,
        store_call_deps: &sym_store_deps,
        store_plan_params: &sym_store_plan,
        run_key,
        stage_key: sym_key,
        now_unix_millis: params.initial_unix_millis,
        dedup_root: f1.verified_root,
        ticket: Some(sym_ticket),
    })?;
    let sym_lapsed_ts = advance_subject_clock(&symlink_subject.clock_driver, check, lapse_delta)?;
    let _ = sym_store_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: lapse_delta,
            },
            AdvanceSubstituteClockPayload,
        )
        .map_err(|err| CasPortContractViolation::IdempotencyStoreHarness {
            check,
            source: Box::new(CasPortContractHarnessError::StoreSubstituteControl(
                Box::new(err),
            )),
        })?;
    let sym_reconcile_deps = CasReconcileDeps {
        store_call_deps: sym_store_deps.clone(),
        cas_members: BTreeMap::from([(cas_id, symlink_subject.reconcile_member)]),
    };
    let sym_reconcile_params = CasReconcileParams {
        cas_identifier: cas_id,
        cas_plan_params: commit_plan,
        store_identifier: IdempotencyStoreIdentifier::Redb,
        store_plan_params: sym_store_plan.clone(),
    };
    let sym_res = block_on_future(reconcile_cas(
        &sym_reconcile_deps,
        sym_reconcile_params,
        CasReconcilePayload {
            run_key,
            stage_key: sym_key,
            observed_at_unix_millis: sym_lapsed_ts,
            input_forms: sym_forms,
            expected_fingerprint: Some(sym_fp),
            expected_target_root: Some(f1.verified_root),
            retry_mode: CasReconcileRetryMode::RerunOnUnknownKey(Box::new(make_commit_input(
                f1,
                CasCommitProvenanceInput::PublicUpstreamIngest,
                unpinned_slot(),
            ))),
        },
    ));
    let sym_err = match sym_res {
        Ok(_) => {
            return Err(CasPortContractViolation::ExpectedRefusalMissing {
                check,
                operation: CasOperationKind::CommitArtifact,
            });
        }
        Err(err) => err,
    };
    let is_no_effect = matches!(
        &sym_err,
        CasReconcileError::SettledCasFailure(settled)
            if settled.observed_fact_kind == ObservedSettlementFactKind::NoEffectObserved
    );
    if !is_no_effect {
        return Err(CasPortContractViolation::UnexpectedReconcileError {
            check,
            source: Box::new(sym_err),
        });
    }
    let released = sym_err.into_unconsumed_single_use_ticket();
    if released != Some(expected_sym_ticket) {
        return Err(CasPortContractViolation::SingleUseTicketRecoveryMismatch {
            check,
            operation: CasOperationKind::CommitArtifact,
        });
    }

    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_decl,
        });
    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: sym_key.scope_kind(),
        custodied_input_slots: Vec::new(),
        expected_outcome_form: expected_outcome_form.clone(),
    };
    let replay_store_res = block_on_future(call_idempotency_store(
        &sym_store_deps,
        IdempotencyStoreCallParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params: sym_store_plan,
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: sym_lapsed_ts,
            },
            operation_slots: resume_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: resume_slots.to_input_form(),
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key: sym_key,
                    expected_fingerprint: Some(sym_fp),
                    expected_outcome_form: Some(expected_outcome_form),
                })),
            },
        },
    ));
    let is_replayed_failure = match replay_store_res {
        Ok(_) => false,
        Err(store_err) => {
            store_err.refusal_kind() == Some(IdempotencyStoreRefusalKind::ReplayedFailure)
        }
    };
    if !is_replayed_failure {
        return Err(CasPortContractViolation::StateOrPolicyInvariantViolation {
            check,
            operation: CasOperationKind::CommitArtifact,
            invariant: CasPortContractInvariant::SettledReplayEquivalence,
        });
    }

    Ok(5)
}
