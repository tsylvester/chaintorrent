//! Synchronous pre-`.await` deterministic `proptest` sample batch preparation for [`super::contract_runner`].

use crate::call::RedirectPortHandle;
use crate::declaration::{
    RedirectBackupPolicy, RedirectMemberDeclaration, RedirectOperationKind, RedirectScope,
    RedirectScopeForm,
};

use super::contract_helpers::{
    PortContractSample, choose_scope_form_for_scope, generate_samples, make_absent_product,
    prepare_subject,
};
use super::interface::{
    RedirectPortContractCheck, RedirectPortContractRunnerDeps, RedirectPortContractRunnerParams,
    RedirectPortContractRunnerPayload, RedirectPortContractViolation,
};

const STREAM_PRIOR_ABSENT: u64 = 0x5245_4450_0001_u64;
const STREAM_PRIOR_PRESENT: u64 = 0x5245_4450_0002_u64;
const STREAM_FINALIZER: u64 = 0x5245_4450_0003_u64;
const STREAM_FAIL_CLOSED: u64 = 0x5245_4450_0004_u64;
const STREAM_FORCE_RESTORE: u64 = 0x5245_4450_0005_u64;
const STREAM_REPLAY: u64 = 0x5245_4450_0006_u64;
const STREAM_MISMATCH: u64 = 0x5245_4450_0007_u64;
const STREAM_RECONCILE: u64 = 0x5245_4450_0008_u64;
const STREAM_ISOLATION: u64 = 0x5245_4450_0009_u64;
const STREAM_REGRESSION_BASE: u64 = 0x5245_4450_1000_u64;

pub(super) struct PrebuiltContractBatches {
    pub(super) initial_declaration: RedirectMemberDeclaration,
    pub(super) fallback_port: RedirectPortHandle,
    pub(super) primary_scope_form: RedirectScopeForm,
    pub(super) regression_batches:
        Vec<(RedirectPortContractCheck, [u8; 32], Vec<PortContractSample>)>,
    pub(super) prior_absent_samples: Vec<PortContractSample>,
    pub(super) prior_present_samples: Vec<PortContractSample>,
    pub(super) finalizer_samples: Vec<PortContractSample>,
    pub(super) fail_closed_samples: Vec<PortContractSample>,
    pub(super) force_restore_samples: Vec<PortContractSample>,
    pub(super) replay_samples: Vec<PortContractSample>,
    pub(super) mismatch_samples: Vec<PortContractSample>,
    pub(super) reconcile_samples: Vec<PortContractSample>,
    pub(super) isolation_sample: PortContractSample,
}

pub(super) fn build_contract_batches(
    deps: &RedirectPortContractRunnerDeps,
    params: RedirectPortContractRunnerParams,
    payload: &RedirectPortContractRunnerPayload,
) -> Result<PrebuiltContractBatches, RedirectPortContractViolation> {
    let initial_subject = prepare_subject(
        deps,
        params.initial_unix_millis,
        Vec::new(),
        RedirectPortContractCheck::BaselineProducerAndConsumer,
    )?;
    let initial_declaration = initial_subject.declaration;
    let fallback_port = initial_subject.port;
    let Some(primary_scope_form) = choose_scope_form_for_scope(
        &initial_declaration,
        RedirectScope::User,
        RedirectBackupPolicy::FailClosedOnConfigDrift,
    )
    .or_else(|| {
        initial_declaration
            .accepted_scopes()
            .first()
            .and_then(|&scope| {
                choose_scope_form_for_scope(
                    &initial_declaration,
                    scope,
                    RedirectBackupPolicy::FailClosedOnConfigDrift,
                )
            })
    }) else {
        return Err(RedirectPortContractViolation::StateInvariantViolation {
            check: RedirectPortContractCheck::BaselineProducerAndConsumer,
            operation: RedirectOperationKind::BackupAndApply,
            detail: "declaration yielded zero compatible scope forms".to_owned(),
        });
    };
    let _ = make_absent_product(
        primary_scope_form.applied_config_root_form,
        RedirectPortContractCheck::PriorAbsentApplyAndRestore,
    )?;

    let mut regression_batches = Vec::with_capacity(payload.regression_cases.len());
    for (idx, case) in payload.regression_cases.iter().enumerate() {
        let tag = STREAM_REGRESSION_BASE.wrapping_add(u64::try_from(idx).unwrap_or(0));
        let samples = generate_samples(
            case.seed,
            tag,
            1,
            &initial_declaration,
            primary_scope_form,
            case.check,
        )?;
        regression_batches.push((case.check, case.seed, samples));
    }

    let prior_absent_samples = generate_samples(
        params.seed,
        STREAM_PRIOR_ABSENT,
        params.sample_count,
        &initial_declaration,
        primary_scope_form,
        RedirectPortContractCheck::PriorAbsentApplyAndRestore,
    )?;
    let prior_present_samples = generate_samples(
        params.seed,
        STREAM_PRIOR_PRESENT,
        params.sample_count,
        &initial_declaration,
        primary_scope_form,
        RedirectPortContractCheck::PriorPresentPassthroughPreservation,
    )?;
    let finalizer_samples = generate_samples(
        params.seed,
        STREAM_FINALIZER,
        params.sample_count,
        &initial_declaration,
        primary_scope_form,
        RedirectPortContractCheck::FinalizerAndPostFinalizeRevert,
    )?;
    let fail_closed_samples = generate_samples(
        params.seed,
        STREAM_FAIL_CLOSED,
        params.sample_count,
        &initial_declaration,
        primary_scope_form,
        RedirectPortContractCheck::FailClosedDriftRefusal,
    )?;
    let force_restore_samples = generate_samples(
        params.seed,
        STREAM_FORCE_RESTORE,
        params.sample_count,
        &initial_declaration,
        primary_scope_form,
        RedirectPortContractCheck::ForceRestoreOverDrift,
    )?;
    let replay_samples = generate_samples(
        params.seed,
        STREAM_REPLAY,
        params.sample_count,
        &initial_declaration,
        primary_scope_form,
        RedirectPortContractCheck::IdempotentResumeByKeyReplay,
    )?;
    let mismatch_samples = generate_samples(
        params.seed,
        STREAM_MISMATCH,
        params.sample_count,
        &initial_declaration,
        primary_scope_form,
        RedirectPortContractCheck::KeyPayloadMismatchAndRecovery,
    )?;
    let reconcile_samples = generate_samples(
        params.seed,
        STREAM_RECONCILE,
        params.sample_count,
        &initial_declaration,
        primary_scope_form,
        RedirectPortContractCheck::LapsedLeaseReconciliation,
    )?;
    let mut isolation_vec = generate_samples(
        params.seed,
        STREAM_ISOLATION,
        1,
        &initial_declaration,
        primary_scope_form,
        RedirectPortContractCheck::MultiScopeIsolation,
    )?;
    let Some(isolation_sample) = isolation_vec.pop() else {
        return Err(RedirectPortContractViolation::StateInvariantViolation {
            check: RedirectPortContractCheck::MultiScopeIsolation,
            operation: RedirectOperationKind::BackupAndApply,
            detail: "isolation sample batch was empty".to_owned(),
        });
    };

    Ok(PrebuiltContractBatches {
        initial_declaration,
        fallback_port,
        primary_scope_form,
        regression_batches,
        prior_absent_samples,
        prior_present_samples,
        finalizer_samples,
        fail_closed_samples,
        force_restore_samples,
        replay_samples,
        mismatch_samples,
        reconcile_samples,
        isolation_sample,
    })
}
