//! Standalone four-slot [`reconcile_redirect`] entrypoint implementing lapsed-lease reclamation, non-mutating host observation, output/observed-state settlement, and `UnappliedOnHost` re-execution for [`super`].

use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::IdempotencyStoreInputForm;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, ResumeStageByKeyRequest, StageResumeDecision,
};
use tracing::Instrument;

use super::engine_helpers::{
    ReclaimedStageContext, custody_slots_conform, expect_resumed_output, validate_pre_store,
};
use super::engine_reclaim::handle_reclaimed_stage;
use super::interface::{
    RedirectOutcomeSlotVersion, RedirectReconcileDeps, RedirectReconcileError,
    RedirectReconcileFuture, RedirectReconcileOutcome, RedirectReconcileParams,
    RedirectReconcilePayload, RedirectReconcileReturn, RedirectReconciledOutput,
    RedirectSettledOutput, RedirectSettledOutputCandidate, RedirectSettledOutputConstructorParams,
};
use super::telemetry::{build_reconcile_span, emit_lease_reclaimed_event, emit_outcome_event};

async fn execute_reconcile(
    deps: &RedirectReconcileDeps,
    params: RedirectReconcileParams,
    payload: RedirectReconcilePayload,
) -> (u64, RedirectReconcileReturn) {
    let started_at = payload.reconcile_started_at_unix_millis;
    let validated = match validate_pre_store(deps, &params, &payload) {
        Ok(v) => v,
        Err(err) => return (started_at, Err(err)),
    };

    let stage_key = payload.idempotency_key.into_stage_idempotency_key();
    let expected_outcome_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let resume_output = match call_idempotency_store(
        &deps.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: params.store_member,
            plan_params: params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: payload.run_key,
                call_started_at_unix_millis: started_at,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: stage_key.scope_kind(),
                custodied_input_slots: validated.expected_custodied_slots.clone(),
                expected_outcome_form: expected_outcome_form.clone(),
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::ResumeStageByKey {
                    scope_kind: stage_key.scope_kind(),
                    custodied_input_slots: validated.expected_custodied_slots.clone(),
                    expected_outcome_form: expected_outcome_form.clone(),
                },
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key,
                    expected_fingerprint: payload.expected_input_fingerprint,
                    expected_outcome_form: Some(expected_outcome_form),
                })),
            },
        },
    )
    .await
    {
        Ok(out) => out,
        Err(store_error) => {
            return (
                started_at,
                Err(RedirectReconcileError::IdempotencyStore(Box::new(
                    store_error,
                ))),
            );
        }
    };

    let response = match expect_resumed_output(resume_output) {
        Ok(resp) => resp,
        Err(err) => return (started_at, Err(err)),
    };

    match response.decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            let active_fencing_token = settled_replay.outcome_record.envelope().fencing_token();
            let settled_at_unix_millis = settled_replay
                .outcome_record
                .envelope()
                .settled_at_unix_millis();
            let retention_expires_at_unix_millis = settled_replay.retention_expires_at_unix_millis;
            let settled_output =
                match RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
                    expected_forms: validated.expected_output_forms,
                    candidate: RedirectSettledOutputCandidate::OutcomeRecord(Box::new(
                        settled_replay.outcome_record,
                    )),
                }) {
                    Ok(out) => out,
                    Err(decode_err) => {
                        return (
                            started_at,
                            Err(RedirectReconcileError::SettledSlotDecode(Box::new(
                                decode_err,
                            ))),
                        );
                    }
                };
            (
                started_at.max(settled_at_unix_millis),
                Ok(RedirectReconcileOutcome::ReplayedOutput(Box::new(
                    RedirectReconciledOutput {
                        output: settled_output.into_output(),
                        active_fencing_token,
                        previous_lapsed_token: None,
                        settled_at_unix_millis,
                        retention_expires_at_unix_millis,
                    },
                ))),
            )
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => {
            let mut resumed = resumed;
            let latest_ts = started_at.max(resumed.granted_at_unix_millis);
            emit_lease_reclaimed_event(
                params
                    .store_plan_params
                    .timing_policy()
                    .lease_duration_millis(),
                resumed.previous_lapsed_token,
                resumed.active_fencing_token,
            );
            if !custody_slots_conform(&validated.expected_custodied_slots, &resumed) {
                let actual_slots = resumed.in_flight_custody_slots.len();
                resumed.in_flight_custody_slots.clear();
                return (
                    latest_ts,
                    Err(RedirectReconcileError::CustodySlotMismatch {
                        expected_slots: validated.expected_custodied_slots.len(),
                        actual_slots,
                    }),
                );
            }
            resumed.in_flight_custody_slots.clear();

            handle_reclaimed_stage(
                ReclaimedStageContext {
                    deps,
                    params: &params,
                    registered_member: validated.registered_member,
                    expected_output_forms: validated.expected_output_forms,
                    expected_custody_count: validated.expected_custodied_slots.len(),
                    stage_key,
                    resumed: &resumed,
                },
                payload,
            )
            .await
        }
    }
}

/// Reclaims a lapsed package-manager redirect lease via `ResumeStageByKey`, observes non-mutating host settlement, commits observed outputs or data-only `ObservedServiceSettlement` facts, or re-executes unapplied transitions under the reclaimed `FencingToken` (`XA-03`, `SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, SI-07, IC-06, BRANCH-RECONCILE-UNSELECTED-REDIRECT-MEMBER
/// // Contract: reconcile_redirect conforms to ReconcileRedirectFn and refuses an unregistered RedirectIdentifier ahead of idempotency-store calls.
/// // Arrange: empty RedirectReconcileDeps, default RedirectReconcileParams targeting RedirectIdentifier::Npm, and a valid RedirectReconcilePayload.
/// // Act: invoke reconcile_redirect through ReconcileRedirectFn and poll the returned Send future to completion.
/// // Assert: resolves to Err(RedirectReconcileError::UnselectedMember { identifier: RedirectIdentifier::Npm }).
/// use std::collections::BTreeMap;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, IdempotencyScopeKind,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::call::IdempotencyStoreCallDeps;
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
///     PrincipalIdView,
/// };
/// use protocol_products::merkle_commitment::MerkleCodecKind;
/// use redirect_port::declaration::{
///     RedirectBackupPolicy, RedirectConsentSlotForm, RedirectFinalityMode, RedirectIdentifier,
///     RedirectInputSlotForms, RedirectLoopbackPort, RedirectLoopbackPortConstructorParams,
///     RedirectOperationKind, RedirectPresentRootForm, RedirectScope, RedirectScopeForm,
///     RedirectScopedBinding, RedirectScopedBindingForm, RedirectStagePlanParams,
/// };
/// use redirect_port::reconcile::{
///     ReconcileRedirectFn, RedirectReconcileDeps, RedirectReconcileError, RedirectReconcileParams,
///     RedirectReconcilePayload, reconcile_redirect,
/// };
///
/// // Arrange
/// let deps = RedirectReconcileDeps {
///     redirect_members: BTreeMap::new(),
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let params = RedirectReconcileParams {
///     redirect_member: RedirectIdentifier::Npm,
///     redirect_plan_params: RedirectStagePlanParams {
///         operation: RedirectOperationKind::BackupAndApply,
///         scope: RedirectScope::User,
///         backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///         finality_mode: RedirectFinalityMode::Compensable,
///         compensation_wired: true,
///         finalizer_wired: true,
///         allow_crash_repetition: false,
///         loopback_port: RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams {
///             port: 4_873,
///         })?,
///     },
///     store_member: IdempotencyStoreIdentifier::Redb,
///     store_plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: "stage.redirect.npm".to_owned(),
///         })?,
///         timing_policy: RetentionAndLeasePolicy::try_new(
///             RetentionAndLeasePolicyConstructorParams {
///                 lease_duration_millis: 5_000,
///                 retention_duration_millis: 60_000,
///             },
///         )?,
///         primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///         additional_tables: std::collections::BTreeSet::new(),
///         primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
///         additional_operations: std::collections::BTreeSet::from([
///             IdempotencyStoreOperationKind::SettleStageOutcome,
///         ]),
///     }),
/// };
/// let scope_form = RedirectScopeForm {
///     member: RedirectIdentifier::Npm,
///     scoped_binding: RedirectScopedBindingForm::User,
///     backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     applied_config_root_form: RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     },
/// };
/// let payload = RedirectReconcilePayload {
///     run_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::SagaRun,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?,
///     reconcile_started_at_unix_millis: 1_700_000_001_000,
///     idempotency_key: ExecutionStageIdempotencyKey::try_new(
///         ExecutionStageIdempotencyKeyConstructorParams {
///             scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///             correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///             stage_identity_digest: [0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///             issued_at_unix_millis: 1_700_000_000_000,
///         },
///     )?,
///     expected_input_fingerprint: None,
///     input_slot_forms: RedirectInputSlotForms {
///         scope_target: scope_form,
///         consent_nonce: RedirectConsentSlotForm::SagaGoverned,
///         prior_snapshot: None,
///     },
///     authorizing_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x44_u8; 20] }),
///     })?,
///     scoped_binding: RedirectScopedBinding::User,
///     prior_snapshot: None,
/// };
///
/// // Act
/// let fn_ptr: ReconcileRedirectFn = reconcile_redirect;
/// let mut fut = fn_ptr(&deps, params, payload);
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
/// let polled = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// match polled {
///     Poll::Ready(Err(RedirectReconcileError::UnselectedMember { identifier })) => {
///         assert_eq!(identifier, RedirectIdentifier::Npm);
///     }
///     Poll::Ready(other) => {
///         return Err(format!("expected UnselectedMember, observed {other:?}").into());
///     }
///     Poll::Pending => {
///         return Err("reconcile_redirect unexpectedly returned Pending".into());
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn reconcile_redirect<'a>(
    deps: &'a RedirectReconcileDeps,
    params: RedirectReconcileParams,
    payload: RedirectReconcilePayload,
) -> RedirectReconcileFuture<'a> {
    let span = build_reconcile_span(&params, &payload);
    let started_at = payload.reconcile_started_at_unix_millis;
    Box::pin(
        async move {
            let (observed_end_unix_millis, result) = execute_reconcile(deps, params, payload).await;
            emit_outcome_event(started_at, observed_end_unix_millis, &result);
            result
        }
        .instrument(span),
    )
}
