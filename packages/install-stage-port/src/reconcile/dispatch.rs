//! Primary lapsed-lease reconciliation entrypoint [`reconcile_install_stage`] and single-key / lapsed-batch orchestration for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, SettlementOutcomeNarrowing,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{IdempotencyStoreCallPayload, call_idempotency_store};
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, IdempotencyOutcomeRecordForm, IdempotencyStoreOperationKind,
    MultiUseOutputCustodyMode, ObservedSettlementOutcomeRecord, OutcomeOutputSlotDeclaration,
    SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::IdempotencyStoreRefusalDetail;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, ResumeStageByKeyRequest, StageResumeDecision,
};
use tracing::Instrument;

use crate::acceptance::InstallStageOutputForms;
use crate::port::{
    InstallStageInvocationEnvelope, InstallStagePortParams, InstallStagePortPayload,
};

use super::batch_scan::execute_lapsed_batch;
use super::instrumentation::{
    emit_error_outcome_event, emit_lease_reclaimed_setting_event, emit_success_outcome_event,
    make_reconcile_span,
};
use super::interface::{
    AlreadySettledFailureEntry, AlreadySettledOutputEntry, EscalationNeededEntry,
    InstallStageEscalationReason, InstallStageReconcileDeps, InstallStageReconcileEntryOutcome,
    InstallStageReconcileError, InstallStageReconcileFuture, InstallStageReconcileMode,
    InstallStageReconcileOutcome, InstallStageReconcileParams, InstallStageReconcilePayload,
    InstallStageReconcileReturn, InstallStageReconcileTarget, LiveLeaseSkippedEntry,
    ReconcileInstallStageFn, RecordAbsentEntry,
};
use super::settlement::{
    ReconcileKeyContext, handle_stage_error, settle_observed_failure, settle_output_products,
    update_latest_timestamp,
};
use super::validation::{
    expect_stage_resumed_or_replay, expected_custody_slot_forms, validate_preflight,
    verify_stage_output_conformance,
};

fn default_resume_expected_outcome_form(
    admitted_outputs: &InstallStageOutputForms,
) -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: admitted_outputs.outcome_record_version,
        output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: 0_u16,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        }),
    })
}

pub(super) async fn reconcile_single_execution_key(
    ctx: &ReconcileKeyContext<'_>,
    execution_key: ExecutionStageIdempotencyKey,
    expected_fingerprint: Option<InputFingerprint>,
    latest_timestamp: &mut Option<u64>,
) -> Result<InstallStageReconcileEntryOutcome, InstallStageReconcileError> {
    let stage_key = execution_key.into_stage_idempotency_key();
    let expected_custody_slots = expected_custody_slot_forms(
        ctx.admitted_outputs,
        &ctx.payload.stage_input_forms,
        execution_key.execution_scope_kind(),
    );
    let expected_outcome_form = default_resume_expected_outcome_form(ctx.admitted_outputs);
    let op_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: expected_custody_slots.clone(),
        expected_outcome_form,
    };
    let resume_payload = IdempotencyStoreCallPayload {
        execution_context: ctx.payload.execution_context,
        operation_slots: op_slots.clone(),
        store_payload: IdempotencyStorePayload {
            input_form: op_slots.to_input_form(),
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key,
                expected_fingerprint,
                expected_outcome_form: None,
            })),
        },
    };
    let resume_resp = match call_idempotency_store(
        &ctx.deps.idempotency_store,
        ctx.params.store_call_params.clone(),
        resume_payload,
    )
    .await
    {
        Ok(output) => expect_stage_resumed_or_replay(output)?,
        Err(store_error) => {
            return Ok(match store_error.refusal_detail() {
                Some(IdempotencyStoreRefusalDetail::ReplayedFailure(observed)) => {
                    update_latest_timestamp(latest_timestamp, observed.settled_at_unix_millis());
                    InstallStageReconcileEntryOutcome::AlreadySettledFailure(Box::new(
                        AlreadySettledFailureEntry {
                            stage_key: execution_key,
                            observed_outcome_record: (**observed).clone(),
                            retention_expires_at_unix_millis: None,
                        },
                    ))
                }
                Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(live)) => {
                    InstallStageReconcileEntryOutcome::LiveLeaseSkipped(LiveLeaseSkippedEntry {
                        stage_key: execution_key,
                        active_fencing_token: Some(live.active_fencing_token()),
                        lease_expires_at_unix_millis: Some(live.lease_expires_at_unix_millis()),
                    })
                }
                Some(IdempotencyStoreRefusalDetail::RecordNotFound(_)) => {
                    InstallStageReconcileEntryOutcome::RecordAbsent(RecordAbsentEntry {
                        stage_key: execution_key,
                    })
                }
                Some(IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)) => {
                    InstallStageReconcileEntryOutcome::EscalationNeeded(Box::new(
                        EscalationNeededEntry {
                            stage_key,
                            reclaimed_fencing_token: None,
                            reason: InstallStageEscalationReason::KeyPayloadMismatch { stage_key },
                        },
                    ))
                }
                Some(
                    IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                    | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                    | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                    | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                    | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                    | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                    | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
                )
                | None => InstallStageReconcileEntryOutcome::EscalationNeeded(Box::new(
                    EscalationNeededEntry {
                        stage_key,
                        reclaimed_fencing_token: None,
                        reason: InstallStageEscalationReason::StoreProtocolError {
                            operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                            source: Box::new(store_error),
                        },
                    },
                )),
            });
        }
    };

    let mut resumed = match resume_resp.decision {
        StageResumeDecision::SettledReplay(settled) => {
            return Ok(
                match ObservedSettlementOutcomeRecord::classify(settled.outcome_record) {
                    ClassifiedOutcomeRecord::OutputProducts(outcome_record) => {
                        update_latest_timestamp(
                            latest_timestamp,
                            outcome_record.settled_at_unix_millis(),
                        );
                        InstallStageReconcileEntryOutcome::AlreadySettledOutput(Box::new(
                            AlreadySettledOutputEntry {
                                stage_key: execution_key,
                                outcome_record: *outcome_record,
                                retention_expires_at_unix_millis: settled
                                    .retention_expires_at_unix_millis,
                                output_slot_statuses: settled.output_slot_statuses,
                            },
                        ))
                    }
                    ClassifiedOutcomeRecord::ObservedSettlement(observed_record) => {
                        update_latest_timestamp(
                            latest_timestamp,
                            observed_record.settled_at_unix_millis(),
                        );
                        InstallStageReconcileEntryOutcome::AlreadySettledFailure(Box::new(
                            AlreadySettledFailureEntry {
                                stage_key: execution_key,
                                observed_outcome_record: *observed_record,
                                retention_expires_at_unix_millis: Some(
                                    settled.retention_expires_at_unix_millis,
                                ),
                            },
                        ))
                    }
                },
            );
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => resumed,
    };

    update_latest_timestamp(latest_timestamp, resumed.granted_at_unix_millis);

    if resumed.active_fencing_token <= resumed.previous_lapsed_token {
        drop(resumed.in_flight_custody_slots);
        return Ok(InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(EscalationNeededEntry {
                stage_key,
                reclaimed_fencing_token: Some(resumed.active_fencing_token),
                reason: InstallStageEscalationReason::NonMonotonicFencingToken {
                    previous_lapsed_token: resumed.previous_lapsed_token,
                    returned_token: resumed.active_fencing_token,
                },
            }),
        ));
    }

    let custody_matches = resumed.in_flight_custody_slots.len() == expected_custody_slots.len()
        && resumed
            .in_flight_custody_slots
            .iter()
            .zip(expected_custody_slots.iter())
            .all(|(slot, expected)| slot.slot_form() == *expected);
    if !custody_matches {
        let actual_slot_count = resumed.in_flight_custody_slots.len();
        drop(resumed.in_flight_custody_slots);
        return Ok(InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(EscalationNeededEntry {
                stage_key,
                reclaimed_fencing_token: Some(resumed.active_fencing_token),
                reason: InstallStageEscalationReason::CustodyFormMismatch {
                    expected_slot_count: expected_custody_slots.len(),
                    actual_slot_count,
                    operating_mode: ctx.admitted_outputs.operating_mode,
                },
            }),
        ));
    }

    emit_lease_reclaimed_setting_event(
        ctx.params
            .stage_acceptance_params
            .stage_params
            .checkpoint_lease_ttl_millis(),
        resumed.previous_lapsed_token,
        resumed.active_fencing_token,
    );
    // Drop temporary decrypted custody wrappers before awaiting IInstallStagePort; durable at-rest custody stays intact until settlement.
    resumed.in_flight_custody_slots.clear();

    let stage_result = ctx
        .registered_member
        .port
        .invoke(
            InstallStagePortParams {
                plan_params: ctx.params.stage_acceptance_params.stage_params,
            },
            InstallStagePortPayload {
                idempotency_key: execution_key,
                reclaimed_fencing_token: Some(resumed.active_fencing_token),
                envelope: InstallStageInvocationEnvelope::ResumeByKey,
            },
        )
        .await;

    match stage_result {
        Ok(output) => {
            if let Err(check) = verify_stage_output_conformance(
                ctx.params.member_id,
                ctx.admitted_outputs,
                execution_key,
                resumed.active_fencing_token,
                &output,
            ) {
                return Ok(InstallStageReconcileEntryOutcome::EscalationNeeded(
                    Box::new(EscalationNeededEntry {
                        stage_key,
                        reclaimed_fencing_token: Some(resumed.active_fencing_token),
                        reason: InstallStageEscalationReason::OutputConformanceRejected { check },
                    }),
                ));
            }
            let envelope_clone = output
                .checkpoint_ledger_receipt
                .settlement_outcome_envelope
                .clone();
            match envelope_clone.into_narrowing() {
                SettlementOutcomeNarrowing::OutputProducts(envelope) => {
                    settle_output_products(
                        ctx,
                        execution_key,
                        &resumed,
                        output,
                        envelope,
                        latest_timestamp,
                    )
                    .await
                }
                SettlementOutcomeNarrowing::ObservedSettlement(observed_outcome) => {
                    settle_observed_failure(
                        ctx,
                        execution_key,
                        &resumed,
                        observed_outcome,
                        latest_timestamp,
                    )
                    .await
                }
            }
        }
        Err(stage_error) => {
            handle_stage_error(ctx, execution_key, &resumed, stage_error, latest_timestamp).await
        }
    }
}

async fn execute_reconcile(
    deps: &InstallStageReconcileDeps,
    params: InstallStageReconcileParams,
    payload: InstallStageReconcilePayload,
) -> InstallStageReconcileReturn {
    let member_id = params.member_id;
    let stage_operation = params.stage_acceptance_params.stage_params.operation();
    let namespace_str = params
        .store_call_params
        .plan_params
        .namespace()
        .as_str()
        .to_owned();
    let mode = payload.target.mode();
    let call_started_at = payload.execution_context.call_started_at_unix_millis;

    let validated = match validate_preflight(deps, &params, &payload) {
        Ok(v) => v,
        Err(error) => {
            emit_error_outcome_event(
                member_id,
                stage_operation,
                &namespace_str,
                mode,
                &error,
                0_u64,
            );
            return Err(error);
        }
    };

    let ctx = ReconcileKeyContext {
        deps,
        params: &params,
        payload: &payload,
        registered_member: validated.registered_member,
        admitted_outputs: &validated.admitted_outputs,
    };

    let mut latest_timestamp: Option<u64> = None;
    let outcome_result: InstallStageReconcileReturn = match &payload.target {
        InstallStageReconcileTarget::SingleKey {
            execution_key,
            expected_fingerprint,
        } => {
            match reconcile_single_execution_key(
                &ctx,
                *execution_key,
                *expected_fingerprint,
                &mut latest_timestamp,
            )
            .await
            {
                Ok(entry) => Ok(InstallStageReconcileOutcome {
                    member_id,
                    operation: ctx.admitted_outputs.operation,
                    namespace: params.store_call_params.plan_params.namespace().clone(),
                    mode: InstallStageReconcileMode::SingleKey,
                    entries: vec![entry],
                    next_cursor: None,
                    observed_at_unix_millis: latest_timestamp,
                }),
                Err(error) => Err(error),
            }
        }
        InstallStageReconcileTarget::LapsedBatch {
            batch_limit,
            resume_after_key,
            filter,
        } => {
            execute_lapsed_batch(
                &ctx,
                *batch_limit,
                *resume_after_key,
                *filter,
                &mut latest_timestamp,
            )
            .await
        }
    };

    match &outcome_result {
        Ok(outcome) => emit_success_outcome_event(outcome, call_started_at),
        Err(error) => {
            let duration_millis = latest_timestamp
                .unwrap_or(0_u64)
                .saturating_sub(call_started_at);
            emit_error_outcome_event(
                member_id,
                stage_operation,
                &namespace_str,
                mode,
                error,
                duration_millis,
            );
        }
    }
    outcome_result
}

/// Sole lapsed-lease reconciliation entrypoint for `install-stage-port` over `idempotency-store-port/call` and `IInstallStagePort`, returning a `Send` future instrumented with `"install_stage_reconcile"` (`XA-03`, `SI-06`, `SI-08`, `SI-14`..`SI-18`, `IC-03`, `IC-06`, `IC-07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, SI-15, IC-07, BRANCH-RECONCILE-UNSELECTED-MEMBER, BRANCH-RECONCILE-INSTRUMENTATION-AND-BOUND-EVENTS
/// // Contract: reconcile_install_stage refuses unselected members ahead of store or port dispatch and returns a Send future.
/// // Arrange: empty InstallStageReconcileDeps alongside valid params and a SingleKey payload.
/// // Act: call reconcile_install_stage and poll the returned Send future to completion.
/// // Assert: resolves to Err(InstallStageReconcileError::UnselectedMember { member_id: Coordinator }).
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, IdempotencyScopeKind,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::call::{
///     IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use install_stage_port::acceptance::{
///     InstallStageAcceptancePlanParams, InstallStageFinalityOrderingContext,
///     InstallStageInputForms,
/// };
/// use install_stage_port::declaration::{
///     IdentityOnboardingMode, InstallControlSurface, InstallOperatingMode, InstallOperationKind,
///     InstallStageFinalityMode, InstallStageIdentifier, InstallStageInnerFamilyKind,
///     InstallStagePlanParams, InstallStagePlanParamsConstructorParams,
///     MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MIN_CHECKPOINT_LEASE_TTL_MILLIS, OnboardingEntrySurface,
///     SwarmClientProvisioningMode,
/// };
/// use install_stage_port::reconcile::{
///     InstallStageReconcileDeps, InstallStageReconcileError, InstallStageReconcileParams,
///     InstallStageReconcilePayload, InstallStageReconcileTarget, reconcile_install_stage,
/// };
///
/// // Arrange
/// let deps = InstallStageReconcileDeps {
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
///     install_stage_members: BTreeMap::new(),
/// };
/// let stage_params = InstallStagePlanParams::try_new(InstallStagePlanParamsConstructorParams {
///     entry_surface: OnboardingEntrySurface::NpmBootstrap,
///     control_surface: InstallControlSurface::Cli,
///     operation: InstallOperationKind::CleanInstall,
///     operating_mode: InstallOperatingMode::FullNetworked,
///     swarm_provisioning: SwarmClientProvisioningMode::OwnedDefault,
///     identity_onboarding: IdentityOnboardingMode::CreateNewIdentity,
///     finality_mode: InstallStageFinalityMode::Compensable,
///     outcome_record_version:
///         boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion::V1,
///     idempotency_scope: ExecutionIdempotencyScopeKind::StageExecution,
///     active_probe_timeout_millis: MIN_ACTIVE_PROBE_TIMEOUT_MILLIS,
///     checkpoint_lease_ttl_millis: MIN_CHECKPOINT_LEASE_TTL_MILLIS,
/// })?;
/// let store_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: "stage.install.reconcile".to_owned(),
///     })?,
///     timing_policy: RetentionAndLeasePolicy::try_new(
///         RetentionAndLeasePolicyConstructorParams {
///             lease_duration_millis: MIN_CHECKPOINT_LEASE_TTL_MILLIS,
///             retention_duration_millis: MIN_CHECKPOINT_LEASE_TTL_MILLIS.saturating_mul(12),
///         },
///     )?,
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
///     additional_operations: BTreeSet::from([IdempotencyStoreOperationKind::SettleStageOutcome]),
/// });
/// let params = InstallStageReconcileParams {
///     member_id: InstallStageIdentifier::Coordinator,
///     stage_acceptance_params: InstallStageAcceptancePlanParams {
///         stage_params,
///         wired_inner_families: InstallStageInnerFamilyKind::ALL.into_iter().collect(),
///         finality_ordering: InstallStageFinalityOrderingContext {
///             has_downstream_or_concurrent_refusal_capable_stage: false,
///             has_non_compensable_upstream_or_concurrent_irreversible_stage: false,
///             finalizer_wired_in_plan: true,
///             compensation_wired_in_plan: true,
///         },
///     },
///     store_call_params: IdempotencyStoreCallParams {
///         identifier: IdempotencyStoreIdentifier::Redb,
///         plan_params: store_plan,
///     },
/// };
/// let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_740_000_000_000,
/// })?;
/// let exec_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_740_000_000_100,
///     },
/// )?;
/// let payload = InstallStageReconcilePayload {
///     execution_context: IdempotencyCallExecutionContext {
///         run_key,
///         call_started_at_unix_millis: 1_740_000_006_000,
///     },
///     stage_input_forms: InstallStageInputForms {
///         slots: BTreeMap::new(),
///     },
///     target: InstallStageReconcileTarget::SingleKey {
///         execution_key: exec_key,
///         expected_fingerprint: None,
///     },
/// };
///
/// // Act
/// let mut fut = reconcile_install_stage(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) else {
///     return Err("reconcile future unexpectedly pending".into());
/// };
///
/// // Assert
/// let Err(err) = outcome else {
///     return Err("reconcile unexpectedly succeeded".into());
/// };
/// assert_eq!(
///     err,
///     InstallStageReconcileError::UnselectedMember {
///         member_id: InstallStageIdentifier::Coordinator,
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn reconcile_install_stage<'a>(
    deps: &'a InstallStageReconcileDeps,
    params: InstallStageReconcileParams,
    payload: InstallStageReconcilePayload,
) -> InstallStageReconcileFuture<'a> {
    let span = make_reconcile_span(&params, &payload);
    Box::pin(execute_reconcile(deps, params, payload).instrument(span))
}

const _: ReconcileInstallStageFn = reconcile_install_stage;
