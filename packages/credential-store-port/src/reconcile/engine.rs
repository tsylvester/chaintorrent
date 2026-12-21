//! Lapsed-lease wrapping-key reconciliation entrypoint [`reconcile_credential_store`] composing [`idempotency_store_port::call::call_idempotency_store`] with [`crate::port::ICredentialStorePort`].

use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreOperationKind, SingleUseCustodySlotForm,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    ResumeStageByKeyRequest, StageResumeDecision,
};
use tracing::{Instrument, info_span};

use crate::port::{CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload};

use super::framing_and_telemetry::{
    emit_error_outcome_event, emit_lease_reclaimed_event, emit_ok_outcome_event,
    encode_observed_slot_fact, encode_settled_slot_receipt_witness, store_output_operation_kind,
};
use super::interface::{
    CredentialStoreReconcileDeps, CredentialStoreReconcileError, CredentialStoreReconcileFn,
    CredentialStoreReconcileFuture, CredentialStoreReconcileParams,
    CredentialStoreReconcilePayload, CredentialStoreReconcileResolution,
    ExpectedPublicOutputSlotAndForm, FencedCredentialStoreError, FencedCredentialStoreErrorParams,
    IncompatibleSettledOutcomeContext, InternalStageResumeDecisionReturn, PreflightContext,
    SettledObservedConflictContext, SettledObservedFactPair, TimedReconcileExecution,
};
use super::settlement::{
    ReexecutePreEffectContext, reexecute_pre_effect, settle_observed_fact, settle_output_products,
};
use super::validation_and_settlement::{
    ObservationDisposition, build_outcome_from_plan, classify_slot_observation,
    expected_public_output_slot_and_form, validate_preflight, verify_inspection_identity_and_fence,
};

pub(super) fn extract_resumed_or_replay(
    resume_output: IdempotencyStoreOutput,
) -> InternalStageResumeDecisionReturn {
    match resume_output {
        IdempotencyStoreOutput::StageResumedOrReplay(response) => Ok(response.decision),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => Err(
            CredentialStoreReconcileError::UnexpectedIdempotencyStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                received_operation: store_output_operation_kind(&other),
            },
        ),
    }
}

async fn execute_reconcile<'a>(
    deps: &'a CredentialStoreReconcileDeps,
    params: CredentialStoreReconcileParams,
    payload: CredentialStoreReconcilePayload,
    preflight: PreflightContext<'a>,
) -> TimedReconcileExecution {
    let operation_kind = params.stage_plan_params.operation_kind();
    let expected_width = params.stage_plan_params.expected_width();
    let stage_key = payload.stage_key.into_stage_idempotency_key();
    let ExpectedPublicOutputSlotAndForm {
        outcome_form: expected_outcome_form,
        ..
    } = expected_public_output_slot_and_form(params.outcome_record_version);

    let custodied_input_slots = if operation_kind.consumes_single_use_wrapping_key() {
        vec![SingleUseCustodySlotForm::RawWrapper(
            expected_width.single_use_form_descriptor(),
        )]
    } else {
        Vec::new()
    };
    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots,
        expected_outcome_form: expected_outcome_form.clone(),
    };
    let resume_input_form = resume_slots.to_input_form();
    let resume_output = match call_idempotency_store(
        &deps.idempotency_store_deps,
        params.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: payload.call_started_at_unix_millis,
            },
            operation_slots: resume_slots,
            store_payload: IdempotencyStorePayload {
                input_form: resume_input_form,
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key,
                    expected_fingerprint: payload.expected_fingerprint,
                    expected_outcome_form: Some(expected_outcome_form.clone()),
                })),
            },
        },
    )
    .await
    {
        Ok(output) => output,
        Err(err) => {
            return TimedReconcileExecution {
                result: Err(CredentialStoreReconcileError::IdempotencyStore(Box::new(
                    err,
                ))),
                duration_millis: 0_u64,
            };
        }
    };

    let decision = match extract_resumed_or_replay(resume_output) {
        Ok(decision) => decision,
        Err(err) => {
            return TimedReconcileExecution {
                result: Err(err),
                duration_millis: 0_u64,
            };
        }
    };

    let mut resumed = match decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            let record_version = settled_replay.outcome_record.record_version();
            let settled_fencing_token = settled_replay.outcome_record.fencing_token();
            if !preflight
                .member
                .declaration
                .supported_outcome_record_versions()
                .contains(&record_version)
                || !settled_replay
                    .outcome_record
                    .matches_form(&expected_outcome_form)
            {
                return TimedReconcileExecution {
                    result: Err(
                        CredentialStoreReconcileError::IncompatibleSettledOutcomeRecord(Box::new(
                            IncompatibleSettledOutcomeContext {
                                record_version,
                                settled_fencing_token,
                            },
                        )),
                    ),
                    duration_millis: 0_u64,
                };
            }
            let outcome = build_outcome_from_plan(
                &params,
                CredentialStoreReconcileResolution::AlreadySettledReplay,
                settled_fencing_token,
                settled_replay.retention_expires_at_unix_millis,
                None,
            );
            return TimedReconcileExecution {
                result: Ok(outcome),
                duration_millis: 0_u64,
            };
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => resumed,
    };

    emit_lease_reclaimed_event(
        params
            .idempotency_store_params
            .plan_params
            .timing_policy()
            .lease_duration_millis(),
        resumed.previous_lapsed_token,
        resumed.active_fencing_token,
    );
    let grant_duration = resumed
        .granted_at_unix_millis
        .saturating_sub(payload.call_started_at_unix_millis);

    let custody_slots = std::mem::take(&mut resumed.in_flight_custody_slots);

    let inspection = match preflight
        .member
        .port
        .inspect_slot(
            CredentialStoreSlotInspectParams {
                holder_principal: params.stage_plan_params.holder_principal().clone(),
                target_slot_id: params.stage_plan_params.primary_target_slot_id(),
                expected_width,
            },
            CredentialStoreSlotInspectPayload {
                idempotency_key: payload.stage_key,
                fencing_token: resumed.active_fencing_token,
            },
        )
        .await
    {
        Ok(inspection) => inspection,
        Err(keystore_error) => {
            drop(custody_slots);
            return TimedReconcileExecution {
                result: Err(CredentialStoreReconcileError::CredentialStore(Box::new(
                    FencedCredentialStoreError::new(FencedCredentialStoreErrorParams {
                        error: keystore_error,
                        unconsumed_inputs_releasable: false,
                    }),
                ))),
                duration_millis: grant_duration,
            };
        }
    };

    if let Err(err) =
        verify_inspection_identity_and_fence(&params, resumed.active_fencing_token, &inspection)
    {
        drop(custody_slots);
        return TimedReconcileExecution {
            result: Err(err),
            duration_millis: grant_duration,
        };
    }

    match classify_slot_observation(operation_kind, expected_width, inspection.observation()) {
        ObservationDisposition::AlreadyApplied(observed_slot) => {
            drop(custody_slots);
            let tentative_outcome = build_outcome_from_plan(
                &params,
                CredentialStoreReconcileResolution::ObservedAlreadyApplied,
                resumed.active_fencing_token,
                0_u64,
                Some(observed_slot),
            );
            let witness_bytes = encode_settled_slot_receipt_witness(
                params.outcome_record_version,
                tentative_outcome.slot_receipt(),
                resumed.active_fencing_token,
            );
            let settled = match settle_output_products(
                deps,
                &params,
                &payload,
                &resumed,
                witness_bytes,
            )
            .await
            {
                Ok(settled) => settled,
                Err(err) => {
                    return TimedReconcileExecution {
                        result: Err(err),
                        duration_millis: grant_duration,
                    };
                }
            };
            let settled_duration = settled
                .settled_at_unix_millis
                .saturating_sub(payload.call_started_at_unix_millis);
            let outcome = build_outcome_from_plan(
                &params,
                CredentialStoreReconcileResolution::ObservedAlreadyApplied,
                resumed.active_fencing_token,
                settled.retention_expires_at_unix_millis,
                Some(observed_slot),
            );
            TimedReconcileExecution {
                result: Ok(outcome),
                duration_millis: settled_duration,
            }
        }
        ObservationDisposition::Conflict(conflict_reason) => {
            drop(custody_slots);
            let target_slot_id = params.stage_plan_params.primary_target_slot_id();
            let observation = inspection.observation();
            let fact_bytes = encode_observed_slot_fact(
                params.outcome_record_version,
                params.credential_store_identifier,
                operation_kind,
                target_slot_id,
                observation,
            );
            let SettledObservedFactPair {
                settled_response,
                observed_outcome,
            } = match settle_observed_fact(
                deps,
                &params,
                &payload,
                &resumed,
                inspection.settlement_fact_kind(),
                fact_bytes,
            )
            .await
            {
                Ok(pair) => pair,
                Err(err) => {
                    return TimedReconcileExecution {
                        result: Err(err),
                        duration_millis: grant_duration,
                    };
                }
            };
            let settled_duration = settled_response
                .settled_at_unix_millis
                .saturating_sub(payload.call_started_at_unix_millis);
            let retention_expires_at_unix_millis =
                settled_response.retention_expires_at_unix_millis;
            drop(settled_response);
            TimedReconcileExecution {
                result: Err(CredentialStoreReconcileError::SettledObservedConflict(
                    Box::new(SettledObservedConflictContext {
                        conflict_reason,
                        target_slot_id,
                        observation,
                        observed_outcome,
                        settled_fencing_token: resumed.active_fencing_token,
                        retention_expires_at_unix_millis,
                    }),
                )),
                duration_millis: settled_duration,
            }
        }
        ObservationDisposition::PreEffect => {
            reexecute_pre_effect(ReexecutePreEffectContext {
                deps,
                params,
                payload,
                preflight,
                resumed,
                inspection,
                custody_slots,
                grant_duration,
            })
            .await
        }
    }
}

/// Reclaims a lapsed `FencingToken` stage lease across irreversible operating-system wrapping-key operations, inspects non-secret slot state without unwrapping secret bytes, re-executes unapplied mutations under `CallerFencedLease`, and settles data-only `OutputProducts` or `ObservedServiceSettlement` records (`XA-03`, `IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, IW-04, CR-07, BRANCH-RECONCILE-UNSELECTED-MEMBER
/// // Contract: reconcile_credential_store refuses an unselected CredentialStoreIdentifier ahead of any store or keystore call and classifies the error as InspectCallerPreconditions.
/// // Arrange: empty CredentialStoreReconcileDeps paired with valid RotateWrappingKey params for MacosKeychain and a causal ExecutionStageIdempotencyKey payload.
/// // Act: invoke reconcile_credential_store and poll the returned Send future to completion.
/// // Assert: resolves to Err(UnselectedCredentialStoreMember { identifier: MacosKeychain }) with InspectCallerPreconditions and requires_operator_escalation() == false.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     SettlementOutcomeRecordVersion,
/// };
/// use credential_store_port::declaration::{
///     CredentialStoreIdentifier, CredentialStoreStagePlanParams, DistinctWrappingKeySlotPair,
///     DistinctWrappingKeySlotPairParams, SlotTransitionOperationPlan,
///     SlotTransitionStagePlanParams, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId,
///     WrappingKeySlotIdConstructorParams, WrappingKeyWidthClass,
/// };
/// use credential_store_port::reconcile::{
///     CredentialStoreReconcileDeps, CredentialStoreReconcileError,
///     CredentialStoreReconcileParams, CredentialStoreReconcilePayload,
///     CredentialStoreReconcileRecoveryClassification, reconcile_credential_store,
/// };
/// use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let deps = CredentialStoreReconcileDeps {
///     credential_store_members: BTreeMap::new(),
///     idempotency_store_deps: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let origin = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x22_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let target = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x33_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let stage_plan_params =
///     CredentialStoreStagePlanParams::new_slot_transition(SlotTransitionStagePlanParams {
///         holder_principal: principal,
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         operation: SlotTransitionOperationPlan::RotateWrappingKey {
///             slot_pair: DistinctWrappingKeySlotPair::try_new(DistinctWrappingKeySlotPairParams {
///                 origin_slot_id: origin,
///                 target_slot_id: target,
///             })?,
///             expected_width: WrappingKeyWidthClass::Bits256,
///             saga_wiring_present: true,
///         },
///         admits_crash_repetition: true,
///     });
/// let idempotency_store_params = IdempotencyStoreCallParams {
///     identifier: IdempotencyStoreIdentifier::Redb,
///     plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: String::from("stage.credential_store.rotate"),
///         })?,
///         timing_policy: RetentionAndLeasePolicy::try_new(
///             RetentionAndLeasePolicyConstructorParams {
///                 lease_duration_millis: 5_000,
///                 retention_duration_millis: 60_000,
///             },
///         )?,
///         primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///         additional_tables: BTreeSet::new(),
///         primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
///         additional_operations: BTreeSet::from([IdempotencyStoreOperationKind::SettleStageOutcome]),
///     }),
/// };
/// let params = CredentialStoreReconcileParams {
///     credential_store_identifier: CredentialStoreIdentifier::MacosKeychain,
///     stage_plan_params,
///     idempotency_store_params,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
/// };
/// let stage_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x44_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x55_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let payload = CredentialStoreReconcilePayload {
///     stage_key,
///     call_started_at_unix_millis: 1_700_000_001_000,
///     expected_fingerprint: None,
/// };
///
/// // Act
/// let mut fut = reconcile_credential_store(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => return Err("ready future unexpectedly pending".into()),
/// };
///
/// // Assert
/// match outcome {
///     Err(err) => {
///         assert!(matches!(
///             err,
///             CredentialStoreReconcileError::UnselectedCredentialStoreMember {
///                 identifier: CredentialStoreIdentifier::MacosKeychain,
///             }
///         ));
///         assert_eq!(
///             err.recovery_classification(),
///             CredentialStoreReconcileRecoveryClassification::InspectCallerPreconditions
///         );
///         assert!(!err.requires_operator_escalation());
///     }
///     Ok(_) => return Err("expected unselected member error".into()),
/// }
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn reconcile_credential_store<'a>(
    deps: &'a CredentialStoreReconcileDeps,
    params: CredentialStoreReconcileParams,
    payload: CredentialStoreReconcilePayload,
) -> CredentialStoreReconcileFuture<'a> {
    let span = info_span!(
        "credential_store_reconcile",
        run_key_scope = payload.stage_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.stage_key.issued_at_unix_millis(),
        stage_namespace = params
            .idempotency_store_params
            .plan_params
            .namespace()
            .as_str(),
        operation_kind = params.stage_plan_params.operation_kind().name(),
        member_identifier = params.credential_store_identifier.name(),
        idempotency_store_identifier = params.idempotency_store_params.identifier.name(),
    );

    let preflight = match span.in_scope(|| validate_preflight(deps, &params, &payload)) {
        Ok(preflight) => preflight,
        Err(err) => {
            span.in_scope(|| emit_error_outcome_event(&err, 0_u64));
            return Box::pin(std::future::ready(Err(err)));
        }
    };

    Box::pin(
        async move {
            let TimedReconcileExecution {
                result,
                duration_millis,
            } = execute_reconcile(deps, params, payload, preflight).await;
            match &result {
                Ok(outcome) => emit_ok_outcome_event(outcome, duration_millis),
                Err(error) => emit_error_outcome_event(error, duration_millis),
            }
            result
        }
        .instrument(span),
    )
}

const _: CredentialStoreReconcileFn = reconcile_credential_store;
