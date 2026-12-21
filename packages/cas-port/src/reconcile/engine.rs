//! Primary four-slot lapsed-lease CAS reconciliation entrypoint [`reconcile_cas`] and direct `"cas_reconcile"` `tracing` instrumentation for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreOperationKind, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams, SingleUseCustodySlotForm,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    ResumeStageByKeyRequest, StageResumeDecision,
};
use tracing::{Instrument, info_span};

use crate::declaration::CasCrashRepetitionBehavior;
use crate::error::{
    CasDisposition, CasDispositionNarrowing, CasPostCustodyDisposition, CasPreEffectDisposition,
    CasRefusalDetail,
};
use crate::port::{CasCallPayload, CasInput, CasInvocationEnvelope, CasPortParams};

use super::interface::{
    CAS_RECONCILE_OUTCOME_SLOT_INDEX, CasReconcileDeps, CasReconcileError,
    CasReconcileExecutionPath, CasReconcileFuture, CasReconcileParams, CasReconcilePayload,
    CasReconcileRetryMode, CasReconcileReturn, CasReconcileSuccessKind,
    CasReconcileUnresolvedCause, TimedCasReconcileOutcome,
};
use super::settlement::{
    SettlementContext, build_unresolved_error, commit_reconstructed_ticket_to_durable_custody,
    settle_committed_output, settle_definitive_cas_failure,
};
use super::telemetry::{emit_error_event, emit_success_event};
use super::validation::{
    store_output_operation_kind, validate_pre_store, validate_reclaimed_in_flight,
    validate_settled_replay,
};

async fn reconcile_cas_inner(
    deps: &CasReconcileDeps,
    params: CasReconcileParams,
    payload: CasReconcilePayload,
) -> CasReconcileReturn {
    let ctx = match validate_pre_store(deps, &params, &payload) {
        Ok(ctx) => ctx,
        Err(error) => {
            emit_error_event(&error, 0, &params);
            return Err(error);
        }
    };

    let record_version = ctx.cas_member.declaration.outcome_record_version();
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: CAS_RECONCILE_OUTCOME_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: record_version,
            output_slot: slot_decl,
        });
    let custodied_input_slots: Vec<SingleUseCustodySlotForm> = payload
        .input_forms
        .single_use_ticket_form
        .into_iter()
        .map(SingleUseCustodySlotForm::RawWrapper)
        .collect();
    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: payload.stage_key.scope_kind(),
        custodied_input_slots,
        expected_outcome_form: expected_outcome_form.clone(),
    };
    let resume_res = call_idempotency_store(
        &deps.store_call_deps,
        IdempotencyStoreCallParams {
            identifier: params.store_identifier,
            plan_params: params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: payload.run_key,
                call_started_at_unix_millis: payload.observed_at_unix_millis,
            },
            operation_slots: resume_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: resume_slots.to_input_form(),
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key: payload.stage_key,
                    expected_fingerprint: payload.expected_fingerprint,
                    expected_outcome_form: Some(expected_outcome_form),
                })),
            },
        },
    )
    .await;

    let decision = match resume_res {
        Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp)) => resp.decision,
        Ok(other) => {
            let error = CasReconcileError::UnexpectedStoreOutputArm {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: store_output_operation_kind(&other),
            };
            emit_error_event(&error, 0, &params);
            return Err(error);
        }
        Err(store_error) => {
            let error = CasReconcileError::IdempotencyStore(Box::new(store_error));
            emit_error_event(&error, 0, &params);
            return Err(error);
        }
    };

    let resumed = match decision {
        StageResumeDecision::SettledReplay(replay) => {
            let outcome = validate_settled_replay(
                &params,
                &payload,
                &ctx.cas_member.declaration,
                ctx.exec_stage_key,
                &ctx.expected_cas_output_forms,
                *replay,
            );
            match &outcome {
                Ok(_) => emit_success_event(
                    CasReconcileSuccessKind::SettledOutputReplay,
                    0,
                    &params,
                    None,
                ),
                Err(error) => emit_error_event(error, 0, &params),
            }
            return outcome;
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => *resumed,
    };

    tracing::info!(
        setting = "timing_policy.lease_duration_millis",
        lease_duration_millis = params
            .store_plan_params
            .timing_policy()
            .lease_duration_millis(),
        previous_lapsed_token = resumed.previous_lapsed_token.sequence(),
        active_fencing_token = resumed.active_fencing_token.sequence(),
        "timing_policy.lease_duration_millis"
    );

    let mut reclaimed = match validate_reclaimed_in_flight(&params, &payload, resumed) {
        Ok(valid) => valid,
        Err(error) => {
            emit_error_event(&error, 0, &params);
            return Err(error);
        }
    };

    let probe_res = ctx
        .cas_member
        .port
        .invoke(
            CasPortParams {
                plan_params: params.cas_plan_params,
            },
            CasCallPayload {
                idempotency_key: payload.stage_key,
                recovery_fencing_token: Some(reclaimed.active_fencing_token),
                envelope: CasInvocationEnvelope::ResumeByKey,
            },
        )
        .await;

    let (execution_path, cas_call_result) = match probe_res {
        Err(probe_err)
            if probe_err.disposition() == CasDisposition::ValueRefusal
                && matches!(
                    probe_err.refusal_detail(),
                    Some(CasRefusalDetail::UnknownResumeKey { .. })
                ) =>
        {
            match &payload.retry_mode {
                CasReconcileRetryMode::RerunOnUnknownKey(operation_input) => {
                    let op_decl = ctx
                        .cas_member
                        .declaration
                        .operation_declaration(params.cas_plan_params.operation);
                    if op_decl.crash_repetition() == CasCrashRepetitionBehavior::MayRepeatAfterCrash
                    {
                        tracing::info!(
                            setting = "plan_params.admit_crash_repetition",
                            admit_crash_repetition = params.cas_plan_params.admit_crash_repetition,
                            cas_operation = params.cas_plan_params.operation.name(),
                            "plan_params.admit_crash_repetition"
                        );
                    }
                    let cas_input = CasInput {
                        operation_input: (**operation_input).clone(),
                        single_use_ticket: reclaimed.reconstructed_ticket.take(),
                    };
                    let rerun_res = ctx
                        .cas_member
                        .port
                        .invoke(
                            CasPortParams {
                                plan_params: params.cas_plan_params,
                            },
                            CasCallPayload {
                                idempotency_key: payload.stage_key,
                                recovery_fencing_token: Some(reclaimed.active_fencing_token),
                                envelope: CasInvocationEnvelope::Fresh(Box::new(cas_input)),
                            },
                        )
                        .await;
                    (CasReconcileExecutionPath::ReranAfterUnknownKey, rerun_res)
                }
                CasReconcileRetryMode::KeyOnly => {
                    (CasReconcileExecutionPath::DirectResume, Err(probe_err))
                }
            }
        }
        other => (CasReconcileExecutionPath::DirectResume, other),
    };

    let timed = match cas_call_result {
        Ok(cas_output) => {
            commit_reconstructed_ticket_to_durable_custody(reclaimed.reconstructed_ticket.take());
            settle_committed_output(
                SettlementContext {
                    deps,
                    params: &params,
                    payload: &payload,
                    pre_store: &ctx,
                    reclaimed: &reclaimed,
                    execution_path,
                },
                cas_output,
            )
            .await
        }
        Err(cas_error) => {
            let is_live_lease = matches!(
                cas_error.refusal_detail(),
                Some(CasRefusalDetail::LiveLeaseConflict)
            );
            match (is_live_lease, cas_error.disposition().into_narrowing()) {
                (true, _)
                | (
                    false,
                    CasDispositionNarrowing::PreEffect(CasPreEffectDisposition::PreEffectFailure)
                    | CasDispositionNarrowing::PostCustody(
                        CasPostCustodyDisposition::AmbiguousInFlightFailure,
                    ),
                ) => {
                    commit_reconstructed_ticket_to_durable_custody(
                        reclaimed.reconstructed_ticket.take(),
                    );
                    let split = cas_error.into_recovery_split();
                    commit_reconstructed_ticket_to_durable_custody(
                        split.unconsumed_single_use_ticket,
                    );
                    let duration_millis = reclaimed
                        .granted_at_unix_millis
                        .saturating_sub(payload.observed_at_unix_millis);
                    TimedCasReconcileOutcome {
                        outcome: Err(build_unresolved_error(
                            ctx.exec_stage_key,
                            &reclaimed,
                            execution_path,
                            CasReconcileUnresolvedCause::CasExecution(Box::new(split.error)),
                        )),
                        duration_millis,
                    }
                }
                (
                    false,
                    CasDispositionNarrowing::PreEffect(CasPreEffectDisposition::ValueRefusal),
                ) => {
                    commit_reconstructed_ticket_to_durable_custody(
                        reclaimed.reconstructed_ticket.take(),
                    );
                    settle_definitive_cas_failure(
                        SettlementContext {
                            deps,
                            params: &params,
                            payload: &payload,
                            pre_store: &ctx,
                            reclaimed: &reclaimed,
                            execution_path,
                        },
                        ObservedSettlementFactKind::NoEffectObserved,
                        cas_error,
                    )
                    .await
                }
                (
                    false,
                    CasDispositionNarrowing::PostCustody(
                        CasPostCustodyDisposition::SettledPostEffectFailure,
                    ),
                ) => {
                    commit_reconstructed_ticket_to_durable_custody(
                        reclaimed.reconstructed_ticket.take(),
                    );
                    settle_definitive_cas_failure(
                        SettlementContext {
                            deps,
                            params: &params,
                            payload: &payload,
                            pre_store: &ctx,
                            reclaimed: &reclaimed,
                            execution_path,
                        },
                        ObservedSettlementFactKind::RevertedOnServiceState,
                        cas_error,
                    )
                    .await
                }
            }
        }
    };

    match &timed.outcome {
        Ok(success) => {
            emit_success_event(
                success.kind(),
                timed.duration_millis,
                &params,
                Some(execution_path),
            );
        }
        Err(error) => {
            emit_error_event(error, timed.duration_millis, &params);
        }
    }
    timed.outcome
}

/// Reclaims a lapsed mutating plaintext CAS stage lease (or replays an already-settled `OutputProducts` record without invoking `ICasPort`), probes or re-runs `ICasPort::invoke` under the reclaimed `FencingToken`, and settles a data-only `IdempotencyOutcomeRecord` (`XA-03`, `PR-04`, `PR-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, PR-04, BRANCH-RECONCILE-UNSELECTED-CAS-MEMBER
/// // Contract: reconcile_cas refuses an unregistered CasIdentifier ahead of store or CAS port calls with UnselectedCasMember.
/// // Arrange: empty CasReconcileDeps paired with valid CommitArtifact CasReconcileParams and CasReconcilePayload.
/// // Act: call reconcile_cas and poll the returned Send CasReconcileFuture synchronously.
/// // Assert: resolves to Err(CasReconcileError::UnselectedCasMember { identifier: Filesystem }) with VerifyPlanAndMemberWiring recovery action.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use cas_port::declaration::{
///     CasCiphertextIsolationForm, CasCommitProvenanceForm, CasEvictionFormDescriptor,
///     CasFinalityMode, CasHitAccessBoundaryForm, CasIdentifier, CasInputSlotForms,
///     CasOperationKind, CasPinFormDescriptor, CasQuotaFormDescriptor, CasStagePlanParams,
///     CasSymlinkPolicyForm,
/// };
/// use cas_port::error::CasRecoveryAction;
/// use cas_port::reconcile::{
///     CasReconcileDeps, CasReconcileError, CasReconcileFailureKind, CasReconcileParams,
///     CasReconcilePayload, CasReconcileRetryMode, reconcile_cas,
/// };
/// use idempotency_store_port::call::IdempotencyStoreCallDeps;
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{
///     MerkleCodecKind, MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
/// };
///
/// // Arrange
/// let deps = CasReconcileDeps {
///     store_call_deps: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
///     cas_members: BTreeMap::new(),
/// };
/// let store_plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: "stage.cas.commit".to_owned(),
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
/// let params = CasReconcileParams {
///     cas_identifier: CasIdentifier::Filesystem,
///     cas_plan_params: CasStagePlanParams {
///         operation: CasOperationKind::CommitArtifact,
///         requested_finality: Some(CasFinalityMode::Compensable),
///         finalizer_wired: true,
///         compensation_wired: true,
///         admit_crash_repetition: false,
///         quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///         eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///         symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
///         ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
///         hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
///         declared_tarball_byte_ceiling: Some(67_108_864),
///     },
///     store_identifier: IdempotencyStoreIdentifier::Redb,
///     store_plan_params,
/// };
/// let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let payload = CasReconcilePayload {
///     run_key,
///     stage_key,
///     observed_at_unix_millis: 1_700_000_010_000,
///     input_forms: CasInputSlotForms {
///         target_root_form: Some(MerkleRootForm::PlaintextPublic {
///             codec_kind: MerkleCodecKind::FieldFrame,
///         }),
///         tarball_outboard_form: Some(MerkleOutboardForm::PlaintextPublic {
///             codec_kind: MerkleCodecKind::FieldFrame,
///         }),
///         tarball_verified_slice_form: Some(MerkleVerifiedSliceForm::PlaintextPublic {
///             codec_kind: MerkleCodecKind::FieldFrame,
///         }),
///         commit_provenance_form: Some(CasCommitProvenanceForm::PublicUpstreamIngest),
///         project_pin_form: Some(CasPinFormDescriptor::Unpinned),
///         single_use_ticket_form: None,
///     },
///     expected_fingerprint: None,
///     expected_target_root: None,
///     retry_mode: CasReconcileRetryMode::KeyOnly,
/// };
///
/// // Act
/// let mut fut = reconcile_cas(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => return Err("expected synchronous resolution".into()),
/// };
///
/// // Assert
/// match outcome {
///     Err(err) => {
///         assert_eq!(err.kind(), CasReconcileFailureKind::UnselectedCasMember);
///         assert_eq!(
///             err.recovery_action(),
///             CasRecoveryAction::VerifyPlanAndMemberWiring
///         );
///         assert!(matches!(
///             err,
///             CasReconcileError::UnselectedCasMember {
///                 identifier: CasIdentifier::Filesystem
///             }
///         ));
///     }
///     Ok(_) => return Err("expected UnselectedCasMember error".into()),
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn reconcile_cas<'a>(
    deps: &'a CasReconcileDeps,
    params: CasReconcileParams,
    payload: CasReconcilePayload,
) -> CasReconcileFuture<'a> {
    let span = info_span!(
        "cas_reconcile",
        run_key_scope = payload.run_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.run_key.issued_at_unix_millis(),
        stage_namespace = params.store_plan_params.namespace().as_str(),
        stage_key_scope = payload.stage_key.scope_kind().name(),
        cas_operation = params.cas_plan_params.operation.name(),
        cas_member = params.cas_identifier.name(),
        store_member = params.store_identifier.name(),
    );
    Box::pin(reconcile_cas_inner(deps, params, payload).instrument(span))
}
