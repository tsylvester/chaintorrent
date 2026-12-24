//! Lapsed-lease atomic-write filesystem reconciliation entrypoint [`reconcile_filesystem_stage`] and async reconciliation state machine for [`super`].

use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    ResumeStageByKeyRequest, StageResumeDecision,
};
use tracing::Instrument;

use crate::declaration::{
    AtomicTargetReplacementPolicy, StagingTempKeyDescriptor, StagingTempKeyParams,
};
use crate::error::FilesystemDisposition;
use crate::port::{
    FilesystemInvocationEnvelope, FilesystemPortCallParams, FilesystemPortCallPayload,
    FilesystemResumeInput, FilesystemResumeInputParams,
};

use super::interface::{
    FilesystemNoEffectSettlementPolicy, FilesystemReconcileContextError,
    FilesystemReconcileDirective, FilesystemReconcileError, FilesystemSettledReplayOutcome,
    FilesystemTargetProbeState, ReconcileFilesystemStageDeps, ReconcileFilesystemStageFuture,
    ReconcileFilesystemStageParams, ReconcileFilesystemStagePayload,
    ReconcileFilesystemStageReturn, ReconcileFilesystemStageSuccessReturn, ReconcileSettleContext,
    ReconcileTimedOutcome, TargetProbeOutcome, TimedReconcileFailure, TimedReconcileSuccess,
};
use super::probe_and_cleanup::{effective_prior_staging_key, run_optional_target_probe};
use super::settlement::{settle_converged_outcome, settle_no_effect_observed, timed_err};
use super::telemetry_and_framing::{
    emit_deadline_setting_event, emit_err_outcome_event, emit_lease_reclaimed_event,
    emit_ok_outcome_event, store_output_operation,
};
use super::validation_and_framing::validate_reconcile_inputs;

async fn execute_reconcile(
    deps: &ReconcileFilesystemStageDeps,
    params: ReconcileFilesystemStageParams,
    payload: ReconcileFilesystemStagePayload,
) -> ReconcileTimedOutcome {
    let registered = match deps.filesystem_members.get(&params.filesystem_identifier) {
        Some(member) if member.declaration.identifier() == params.filesystem_identifier => member,
        Some(_) | None => {
            return Err(timed_err(
                FilesystemReconcileError::UnselectedFilesystemIdentifier {
                    identifier: params.filesystem_identifier,
                },
                0_u64,
            ));
        }
    };

    let validated = match validate_reconcile_inputs(&registered.declaration, &params, &payload) {
        Ok(v) => v,
        Err(err) => return Err(timed_err(err, 0_u64)),
    };

    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: payload.stage_key.scope_kind(),
        custodied_input_slots: payload.custodied_input_slots.clone(),
        expected_outcome_form: payload.expected_outcome_form.clone(),
    };
    let resume_payload = IdempotencyStorePayload {
        input_form: resume_slots.to_input_form(),
        input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
            stage_key: payload.stage_key,
            expected_fingerprint: payload.optional_expected_fingerprint,
            expected_outcome_form: Some(payload.expected_outcome_form.clone()),
        })),
    };
    let store_output = match call_idempotency_store(
        &deps.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: params.store_identifier,
            plan_params: params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: payload.stage_key,
                call_started_at_unix_millis: payload.reconcile_started_at_unix_millis,
            },
            operation_slots: resume_slots,
            store_payload: resume_payload,
        },
    )
    .await
    {
        Ok(out) => out,
        Err(store_err) => {
            return Err(timed_err(
                FilesystemReconcileError::IdempotencyStore(Box::new(store_err)),
                0_u64,
            ));
        }
    };

    let resumed_stage = match store_output {
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => match resp.decision {
            StageResumeDecision::SettledReplay(settled_replay) => {
                let duration_millis = settled_replay
                    .outcome_record
                    .settled_at_unix_millis()
                    .saturating_sub(payload.reconcile_started_at_unix_millis);
                let outcome = ReconcileFilesystemStageSuccessReturn::AlreadySettledReplay(
                    Box::new(FilesystemSettledReplayOutcome {
                        stage_key: payload.stage_key,
                        output_form: validated.computed_output_form,
                        outcome_record: settled_replay.outcome_record,
                        retention_expires_at_unix_millis: settled_replay
                            .retention_expires_at_unix_millis,
                        output_slot_statuses: settled_replay.output_slot_statuses,
                    }),
                );
                return Ok(TimedReconcileSuccess {
                    outcome,
                    duration_millis,
                });
            }
            StageResumeDecision::ReclaimedInFlight(resumed_stage) => {
                emit_lease_reclaimed_event(
                    params
                        .store_plan_params
                        .timing_policy()
                        .lease_duration_millis(),
                    resumed_stage.previous_lapsed_token,
                    resumed_stage.active_fencing_token,
                );
                if let Some(expected_token) = payload.optional_expected_lapsed_token
                    && expected_token != resumed_stage.previous_lapsed_token
                {
                    let grant_duration = resumed_stage
                        .granted_at_unix_millis
                        .saturating_sub(payload.reconcile_started_at_unix_millis);
                    let actual_lapsed_token = resumed_stage.previous_lapsed_token;
                    drop(resumed_stage);
                    return Err(timed_err(
                        FilesystemReconcileError::ExecutionContext(
                            FilesystemReconcileContextError::ExpectedLapsedTokenMismatch {
                                expected_token,
                                actual_lapsed_token,
                            },
                        ),
                        grant_duration,
                    ));
                }
                *resumed_stage
            }
        },
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            return Err(timed_err(
                FilesystemReconcileError::UnexpectedStoreOutput {
                    expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                    actual_operation: store_output_operation(&other),
                },
                0_u64,
            ));
        }
    };

    let grant_duration = resumed_stage
        .granted_at_unix_millis
        .saturating_sub(payload.reconcile_started_at_unix_millis);
    let derived_prior_staging_key =
        match StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
            idempotency_key: &payload.stage_key,
            fencing_token: resumed_stage.previous_lapsed_token,
        }) {
            Ok(key) => key,
            Err(err) => {
                return Err(timed_err(
                    FilesystemReconcileError::Declaration(err),
                    grant_duration,
                ));
            }
        };
    let prior_staging_key =
        effective_prior_staging_key(&payload.directive, &derived_prior_staging_key);

    let TargetProbeOutcome {
        summary: target_probe,
        short_circuit_output,
    } = match run_optional_target_probe(
        registered,
        &params,
        &payload,
        &validated,
        &prior_staging_key,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return Err(timed_err(err, grant_duration)),
    };

    if let Some(converged_output) = short_circuit_output {
        let settle_ctx = ReconcileSettleContext {
            deps,
            registered,
            params: &params,
            payload: &payload,
            validated: &validated,
            prior_staging_key: &prior_staging_key,
            target_probe,
        };
        return settle_converged_outcome(settle_ctx, resumed_stage, converged_output).await;
    }

    let resume_input = match FilesystemResumeInput::try_new(FilesystemResumeInputParams {
        directive: payload
            .directive
            .clone()
            .into_resume_directive(derived_prior_staging_key),
        target_path: payload.target_path.clone(),
        principal_permission: payload.principal_permission,
        optional_merkle_root: payload.optional_merkle_root.clone(),
    }) {
        Ok(input) => input,
        Err(err) => {
            return Err(timed_err(
                FilesystemReconcileError::FilesystemPortConstruction(err),
                grant_duration,
            ));
        }
    };

    let port_result = registered
        .port
        .invoke(
            FilesystemPortCallParams {
                plan_params: params.stage_plan_params,
            },
            FilesystemPortCallPayload {
                idempotency_key: payload.stage_key,
                optional_fencing_token: Some(resumed_stage.active_fencing_token),
                optional_input_fingerprint: Some(
                    resumed_stage.recorded_fingerprint.composite_fingerprint(),
                ),
                envelope: FilesystemInvocationEnvelope::ResumeByKey(resume_input),
            },
        )
        .await;

    match port_result {
        Ok(filesystem_output) => {
            if filesystem_output.output_form() != validated.computed_output_form {
                return Err(timed_err(
                    FilesystemReconcileError::EmittedFilesystemOutputMismatch {
                        expected_form: Box::new(validated.computed_output_form),
                        actual_form: Box::new(filesystem_output.output_form()),
                    },
                    grant_duration,
                ));
            }
            let settle_ctx = ReconcileSettleContext {
                deps,
                registered,
                params: &params,
                payload: &payload,
                validated: &validated,
                prior_staging_key: &prior_staging_key,
                target_probe,
            };
            settle_converged_outcome(settle_ctx, resumed_stage, filesystem_output).await
        }
        Err(port_error) => {
            let is_create_or_idempotent_match = match &payload.directive {
                FilesystemReconcileDirective::AtomicWrite {
                    replacement_policy, ..
                } => match replacement_policy {
                    AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => true,
                    AtomicTargetReplacementPolicy::ProvisionalBackupSwap => false,
                },
                FilesystemReconcileDirective::EnsureDirectory
                | FilesystemReconcileDirective::FinalizeProvisional { .. }
                | FilesystemReconcileDirective::CompensateProvisional { .. }
                | FilesystemReconcileDirective::RemoveEntry => false,
            };
            let create_or_match_observed_present = is_create_or_idempotent_match
                && target_probe.probe_state == FilesystemTargetProbeState::ObservedPresent;
            let settle_no_effect = port_error.disposition() == FilesystemDisposition::ValueRefusal
                && payload.no_effect_settlement_policy
                    == FilesystemNoEffectSettlementPolicy::SettleObservedNoEffectOnValueRefusal
                && !create_or_match_observed_present;

            if settle_no_effect {
                let settle_ctx = ReconcileSettleContext {
                    deps,
                    registered,
                    params: &params,
                    payload: &payload,
                    validated: &validated,
                    prior_staging_key: &prior_staging_key,
                    target_probe,
                };
                settle_no_effect_observed(settle_ctx, resumed_stage).await
            } else {
                if port_error.disposition() == FilesystemDisposition::AmbiguousInFlightFailure {
                    emit_deadline_setting_event(params.stage_plan_params.call_deadline_millis());
                }
                drop(resumed_stage.in_flight_custody_slots);
                Err(timed_err(
                    FilesystemReconcileError::FilesystemPort(Box::new(port_error)),
                    grant_duration,
                ))
            }
        }
    }
}

/// Reclaims a lapsed in-flight filesystem stage lease under an advancing monotonic `FencingToken`, optionally probes committed target state, converges or promotes interrupted mutations via `IFilesystemPort::invoke` (`ResumeByKey`), cleans up orphaned `.tmp` artifacts when admitted, commits data-only `IdempotencyOutcomeRecord` settlements, and classifies unresolvable post-custody failures for operator escalation.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-RECONCILE-UNSELECTED-FILESYSTEM-MEMBER@v2
/// // Contract: reconcile_filesystem_stage refuses an unselected FilesystemIdentifier ahead of store reclamation or filesystem I/O with PreReclamationRefusal.
/// // Arrange: empty ReconcileFilesystemStageDeps plus default ConfigurationStore reconcile params and payload.
/// // Act: invoke reconcile_filesystem_stage and poll the returned sendable future to completion.
/// // Assert: resolves to Err(UnselectedFilesystemIdentifier { identifier: Os }) whose reconcile_disposition is PreReclamationRefusal and requires_operator_escalation is false.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, OutputSlotCustodyMode,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use filesystem_port::declaration::{
///     FilesystemCrashRepetitionPolicy, FilesystemEffectDeclaration,
///     FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParams, FilesystemFinalityMode,
///     FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlotForms,
///     FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
///     FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
///     PrincipalPermissionFormDescriptor,
/// };
/// use filesystem_port::port::{
///     FilesystemTargetPath, FilesystemTargetPathParams, FilesystemTargetPathSpec,
/// };
/// use filesystem_port::reconcile::{
///     FilesystemNoEffectSettlementPolicy, FilesystemReconcileDirective,
///     FilesystemReconcileDisposition, FilesystemReconcileError, ReconcileFilesystemStageDeps,
///     ReconcileFilesystemStageParams, ReconcileFilesystemStagePayload, reconcile_filesystem_stage,
/// };
/// use idempotency_store_port::call::IdempotencyStoreCallDeps;
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
///     IdempotencyOutcomeRecordFormConstructorParams, IdempotencyRecordTableKind,
///     IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
///     OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
///     RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
/// };
///
/// // Arrange
/// let path_form = FilesystemPathFormDescriptor::RootDirectory {
///     holder_scope: FilesystemHolderScope::ConfigurationStore,
///     includes_same_volume_staging_dir: true,
/// };
/// let finality = FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
///     finality_mode: FilesystemFinalityMode::Resumable,
///     compensable_wiring: None,
///     crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     can_refuse_after_admission: true,
///     refusal_can_follow_effect: false,
/// })?;
/// let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
///     target_path_form: path_form,
///     principal_permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
///     atomic_write_form: None,
///     single_use_input_form: None,
///     merkle_root_form: None,
/// })?;
/// let stage_plan_params = FilesystemStagePlanParams::try_new(
///     FilesystemStagePlanParamsConstructorParams {
///         holder_scope: FilesystemHolderScope::ConfigurationStore,
///         operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
///         expected_input_forms: slots,
///         effect_declaration: FilesystemEffectDeclaration::Irreversible(finality),
///         admits_crash_repetition: true,
///         max_io_bytes: 0,
///         call_deadline_millis: 1_000,
///     },
/// )?;
/// let store_plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: "stage.fs.ensure".to_owned(),
///     })?,
///     timing_policy: RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
///         lease_duration_millis: 5_000,
///         retention_duration_millis: 60_000,
///     })?,
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
///     additional_operations: BTreeSet::from([IdempotencyStoreOperationKind::SettleStageOutcome]),
/// });
/// let deps = ReconcileFilesystemStageDeps {
///     filesystem_members: BTreeMap::new(),
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let params = ReconcileFilesystemStageParams {
///     filesystem_identifier: FilesystemIdentifier::Os,
///     stage_plan_params,
///     optional_target_probe_plan_params: None,
///     optional_staging_cleanup_plan_params: None,
///     store_identifier: IdempotencyStoreIdentifier::Redb,
///     store_plan_params,
/// };
/// let slot_decl = OutcomeOutputSlotDeclaration::try_new(
///     OutcomeOutputSlotDeclarationConstructorParams {
///         slot_index: 0,
///         custody_mode: OutputSlotCustodyMode::PublicMultiUse,
///         single_use_custody_form: None,
///     },
/// )?;
/// let expected_outcome_form = IdempotencyOutcomeRecordForm::try_new(
///     IdempotencyOutcomeRecordFormConstructorParams {
///         minimum_record_version: SettlementOutcomeRecordVersion::V1,
///         arm_form: IdempotencyOutcomeArmForm::OutputProducts {
///             output_slots: vec![slot_decl],
///         },
///     },
/// )?;
/// let payload = ReconcileFilesystemStagePayload {
///     stage_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?,
///     reconcile_started_at_unix_millis: 1_700_000_010_000,
///     directive: FilesystemReconcileDirective::EnsureDirectory,
///     target_path: FilesystemTargetPath::try_new(FilesystemTargetPathParams {
///         spec: FilesystemTargetPathSpec::RootDirectory {
///             holder_scope: FilesystemHolderScope::ConfigurationStore,
///             includes_same_volume_staging_dir: true,
///         },
///     })?,
///     principal_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
///     optional_merkle_root: None,
///     optional_expected_lapsed_token: None,
///     optional_expected_fingerprint: None,
///     custodied_input_slots: Vec::new(),
///     expected_outcome_form,
///     no_effect_settlement_policy:
///         FilesystemNoEffectSettlementPolicy::RetainInFlightForRetryOrEscalation,
/// };
///
/// // Act
/// let mut fut = reconcile_filesystem_stage(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let polled = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// match polled {
///     Poll::Ready(Err(err)) => {
///         assert_eq!(
///             err,
///             FilesystemReconcileError::UnselectedFilesystemIdentifier {
///                 identifier: FilesystemIdentifier::Os,
///             }
///         );
///         assert_eq!(
///             err.reconcile_disposition(),
///             FilesystemReconcileDisposition::PreReclamationRefusal
///         );
///         assert!(!err.requires_operator_escalation());
///     }
///     Poll::Ready(Ok(_)) => return Err("expected UnselectedFilesystemIdentifier".into()),
///     Poll::Pending => return Err("ready future unexpectedly pending".into()),
/// }
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn reconcile_filesystem_stage<'a>(
    deps: &'a ReconcileFilesystemStageDeps,
    params: ReconcileFilesystemStageParams,
    payload: ReconcileFilesystemStagePayload,
) -> ReconcileFilesystemStageFuture<'a> {
    let span = tracing::info_span!(
        "filesystem_stage_reconcile",
        run_key_scope = payload.stage_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.stage_key.issued_at_unix_millis(),
        stage_namespace = params.store_plan_params.namespace().as_str(),
        holder_scope = params.stage_plan_params.holder_scope().name(),
        operation_kind = params.stage_plan_params.operation_kind().name(),
        filesystem_member = params.filesystem_identifier.name(),
        store_member = params.store_identifier.name(),
    );
    Box::pin(
        async move {
            let outcome: ReconcileFilesystemStageReturn =
                match execute_reconcile(deps, params, payload).await {
                    Ok(TimedReconcileSuccess {
                        outcome,
                        duration_millis,
                    }) => {
                        emit_ok_outcome_event(&outcome, duration_millis);
                        Ok(outcome)
                    }
                    Err(TimedReconcileFailure {
                        error,
                        duration_millis,
                    }) => {
                        emit_err_outcome_event(&error, duration_millis);
                        Err(error)
                    }
                };
            outcome
        }
        .instrument(span),
    )
}
