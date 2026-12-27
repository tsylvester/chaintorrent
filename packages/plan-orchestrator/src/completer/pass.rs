//! Core [`reconcile_lapsed_leases`] entrypoint dispatching `SagaRunsBatch`, `StageLeasesBatch`, and `DirectStageReconcile` passes for [`super`].

use idempotency_store_port::declaration::IdempotencyRecordTableKind;
use operator_escalation_port::declaration::CustodiedMaterialSummary;

use crate::error::OrchestratorFailureDisposition;

use super::interface::{
    CompleterDeps, CompleterParams, CompleterPassFuture, CompleterPassReport, CompleterPassReturn,
    CompleterPassTarget, CompleterPayload, CompleterRecordEntry,
};
use super::pass_helpers::{check_drain_deadline, read_wall_clock_millis, validate_preflight};
use super::pass_sweeps::{run_saga_runs_sweep, run_stage_leases_sweep};
use super::stage_dispatch::{StageDispatchContext, dispatch_stage_invocation};

/// Sole background lapsed-lease completion entrypoint across `SagaRuns` and `StageLeasesAndOutcomes` (`XA-03`, `XA-04`, `RO-05`, `XA-10`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-COMPLETER-STAGE-LEASE-DISPATCHED-AND-SETTLED-OR-DEFERRED
/// // Contract: reconcile_lapsed_leases scans an empty StageLeasesAndOutcomes page using clock-port and idempotency-store-port and returns an Ok CompleterPassReport with zero false escalations.
/// // Arrange: ClockPortSubstitute, IdempotencyStorePortSubstitute, OperatorEscalationPortSubstitute, CompleterParams, and an empty StageLeasesBatch payload.
/// // Act: invoke reconcile_lapsed_leases and poll the returned future to completion.
/// // Assert: returns Ok(report) with 0 entries, drain_deadline_reached == false, and completed_at_unix_millis >= started_at_unix_millis.
/// # #[cfg(feature = "test-support")]
/// # fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, SettlementOutcomeRecordVersion,
///     StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
/// };
/// use clock_port::call::{CallClockDeps, WiredClockMember};
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
///     build_clock_declaration,
/// };
/// use clock_port::port_substitute::{
///     ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
/// };
/// use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
/// use idempotency_store_port::declaration::{
///     IdempotencyRecordTableKind, IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
///     IdempotencyStoreOperationKind, IdempotencyStorePlanParamsOverrides,
///     build_idempotency_store_declaration, build_idempotency_store_plan_params,
/// };
/// use idempotency_store_port::port::IIdempotencyStorePort;
/// use idempotency_store_port::port_substitute::{
///     IdempotencyStorePortSubstituteConstructorParamsOverrides,
///     build_idempotency_store_port_substitute,
/// };
/// use operator_escalation_port::call::OperatorEscalationCallDeps;
/// use operator_escalation_port::declaration::OperatorEscalationIdentifier;
/// use operator_escalation_port::port::IOperatorEscalationPort;
/// use operator_escalation_port::port_substitute::build_operator_escalation_port_substitute;
/// use plan_orchestrator::completer::{
///     CompleterDepsOverrides, CompleterParamsOverrides, CompleterPassTarget, CompleterPayload,
///     StageLeasesSweepInputOverrides, build_completer_deps, build_completer_params,
///     build_stage_leases_sweep_input, reconcile_lapsed_leases,
/// };
///
/// // Arrange
/// let clock_decl = build_clock_declaration(ClockDeclarationOverrides {
///     identifier: Some(ClockIdentifier::OsClock),
///     granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
///     accepted_request_forms: Some(BTreeSet::from([
///         ClockRequestForm::WallClockSample,
///         ClockRequestForm::MonotonicSample,
///     ])),
///     ..Default::default()
/// });
/// let clock_deps = CallClockDeps {
///     members: BTreeMap::from([(
///         ClockIdentifier::OsClock,
///         WiredClockMember {
///             declaration: clock_decl.clone(),
///             port: Box::new(build_clock_port_substitute(
///                 ClockPortSubstituteConstructorParamsOverrides {
///                     declaration: Some(clock_decl),
///                     initial_wall_unix_millis: Some(1_700_000_000_000),
///                     ..Default::default()
///                 },
///             )),
///         },
///     )]),
/// };
/// let store_decl = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
///     identifier: Some(IdempotencyStoreIdentifier::Redb),
///     supported_tables: Some(BTreeSet::from(IdempotencyRecordTableKind::ALL)),
///     supported_operations: Some(BTreeSet::from(IdempotencyStoreOperationKind::ALL)),
///     supported_record_versions: Some(BTreeSet::from(SettlementOutcomeRecordVersion::ALL)),
///     ..Default::default()
/// });
/// let store_port: Arc<dyn IIdempotencyStorePort> = Arc::new(
///     build_idempotency_store_port_substitute(
///         IdempotencyStorePortSubstituteConstructorParamsOverrides {
///             declaration: Some(store_decl.clone()),
///             ..Default::default()
///         },
///     ),
/// );
/// let store_deps = IdempotencyStoreCallDeps {
///     members: BTreeMap::from([(
///         IdempotencyStoreIdentifier::Redb,
///         IdempotencyStoreRegisteredMember {
///             declaration: store_decl,
///             port: store_port,
///         },
///     )]),
/// };
/// let esc_port: Arc<dyn IOperatorEscalationPort> = Arc::new(
///     build_operator_escalation_port_substitute(Default::default()),
/// );
/// let esc_deps = OperatorEscalationCallDeps {
///     members: BTreeMap::from([(OperatorEscalationIdentifier::Ipc, esc_port)]),
/// };
/// let deps = build_completer_deps(
///     &clock_deps,
///     &store_deps,
///     &esc_deps,
///     CompleterDepsOverrides::default(),
/// );
/// let store_plan = build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
///     admitted_tables: Some(BTreeSet::from(IdempotencyRecordTableKind::ALL)),
///     admitted_operations: Some(BTreeSet::from(IdempotencyStoreOperationKind::ALL)),
///     ..Default::default()
/// });
/// let params = build_completer_params(CompleterParamsOverrides {
///     completer_run_key: Some(build_stage_idempotency_key(
///         StageIdempotencyKeyConstructorParamsOverrides {
///             scope_kind: Some(IdempotencyScopeKind::SagaRun),
///             ..Default::default()
///         },
///     )),
///     store_plan_params: Some(store_plan),
///     ..Default::default()
/// });
/// let payload = CompleterPayload {
///     target: CompleterPassTarget::StageLeasesBatch(Box::new(build_stage_leases_sweep_input(
///         StageLeasesSweepInputOverrides::default(),
///     ))),
/// };
///
/// // Act
/// let mut fut = reconcile_lapsed_leases(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let report = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("unexpected pending".into()),
/// };
///
/// // Assert
/// assert!(report.entries.is_empty());
/// assert!(!report.drain_deadline_reached);
/// assert!(report.completed_at_unix_millis >= report.started_at_unix_millis);
/// # Ok(())
/// # }
/// # #[cfg(feature = "test-support")]
/// # run().unwrap();
/// ```
pub fn reconcile_lapsed_leases<'a>(
    deps: &'a CompleterDeps<'a>,
    params: CompleterParams,
    payload: CompleterPayload<'a>,
) -> CompleterPassFuture<'a> {
    Box::pin(async move { execute_pass(deps, params, payload).await })
}

async fn execute_pass<'a>(
    deps: &'a CompleterDeps<'a>,
    params: CompleterParams,
    payload: CompleterPayload<'a>,
) -> CompleterPassReturn {
    let target_kind = payload.target.kind();
    validate_preflight(deps, &params, target_kind)?;

    let started_at_unix_millis = read_wall_clock_millis(
        deps.clock,
        params.clock_config,
        params.completer_run_key,
        target_kind,
        OrchestratorFailureDisposition::PreEffectFailure,
    )?;

    let table_kind = match &payload.target {
        CompleterPassTarget::SagaRunsBatch(_) => IdempotencyRecordTableKind::SagaRuns,
        CompleterPassTarget::StageLeasesBatch(_) | CompleterPassTarget::DirectStageReconcile(_) => {
            IdempotencyRecordTableKind::StageLeasesAndOutcomes
        }
    };

    if check_drain_deadline(
        deps,
        &params,
        target_kind,
        OrchestratorFailureDisposition::PreEffectFailure,
    )? {
        let completed_at_unix_millis = read_wall_clock_millis(
            deps.clock,
            params.clock_config,
            params.completer_run_key,
            target_kind,
            OrchestratorFailureDisposition::PreEffectFailure,
        )?;
        return Ok(CompleterPassReport {
            target_kind,
            table_kind,
            completer_run_key: params.completer_run_key,
            started_at_unix_millis,
            completed_at_unix_millis,
            store_observed_at_unix_millis: None,
            next_cursor: None,
            drain_deadline_reached: true,
            entries: Vec::new(),
        });
    }

    let (store_observed_at_unix_millis, next_cursor, drain_deadline_reached, entries) =
        match payload.target {
            CompleterPassTarget::SagaRunsBatch(sweep) => {
                let out =
                    run_saga_runs_sweep(deps, &params, *sweep, started_at_unix_millis).await?;
                (
                    out.store_observed_at_unix_millis,
                    out.next_cursor,
                    out.drain_deadline_reached,
                    out.entries,
                )
            }
            CompleterPassTarget::StageLeasesBatch(sweep) => {
                let out =
                    run_stage_leases_sweep(deps, &params, *sweep, started_at_unix_millis).await?;
                (
                    out.store_observed_at_unix_millis,
                    out.next_cursor,
                    out.drain_deadline_reached,
                    out.entries,
                )
            }
            CompleterPassTarget::DirectStageReconcile(direct) => {
                let family = direct.invocation.family();
                let record_key = direct
                    .invocation
                    .target_stage_key()
                    .unwrap_or(direct.fallback_stage_key);
                let ctx = StageDispatchContext {
                    target_kind,
                    record_key,
                    fencing_token: direct.fallback_fencing_token,
                    input_fingerprint: direct.fallback_input_fingerprint,
                    custodied_material: CustodiedMaterialSummary {
                        custodied_secret_form: None,
                        custodied_single_use_form: None,
                        content_commitment: None,
                    },
                    degraded_dependency_override: direct.degraded_dependency_override,
                    recovery_action_override: direct.recovery_action_override,
                };
                let outcome = dispatch_stage_invocation(
                    deps,
                    &params,
                    direct.invocation,
                    ctx,
                    started_at_unix_millis,
                )
                .await;
                let entry = CompleterRecordEntry {
                    record_key,
                    table_kind,
                    family: Some(family),
                    lapsed_fencing_token: None,
                    outcome,
                };
                (None, None, false, vec![entry])
            }
        };

    let completion_disp = if entries.is_empty() {
        OrchestratorFailureDisposition::PreEffectFailure
    } else {
        OrchestratorFailureDisposition::AmbiguousInFlightFailure
    };
    let completed_at_unix_millis = read_wall_clock_millis(
        deps.clock,
        params.clock_config,
        params.completer_run_key,
        target_kind,
        completion_disp,
    )?;

    Ok(CompleterPassReport {
        target_kind,
        table_kind,
        completer_run_key: params.completer_run_key,
        started_at_unix_millis,
        completed_at_unix_millis,
        store_observed_at_unix_millis,
        next_cursor,
        drain_deadline_reached,
        entries,
    })
}
