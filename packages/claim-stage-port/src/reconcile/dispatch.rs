//! Lapsed-lease escrow claim and sidecar-addition reconciliation entrypoint [`reconcile_claim_stage`] and direct workspace `tracing` instrumentation for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, MIN_ISSUED_AT_UNIX_MILLIS,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, ResumeStageByKeyRequest, StageResumeDecision,
};
use tracing::Instrument;

use crate::acceptance::admit_claim_stage_composition;
use crate::port::{
    ClaimStageInvocationEnvelope, ClaimStageObservationParams, ClaimStageObservationPayload,
    ClaimStagePayload, ClaimStagePayloadConstructorParams, ClaimStagePortParams,
    ClaimStageSettlementObservation,
};

use super::encoding::{
    deduplication_matches_recorded, derive_custodied_input_slots, derive_expected_outcome_form,
    expect_stage_resumed_or_replay,
};
use super::interface::{
    AlreadySettledClaimOutput, ClaimStageReconcileDeps, ClaimStageReconcileFuture,
    ClaimStageReconcileOutcome, ClaimStageReconcileParams, ClaimStageReconcilePayload,
    ClaimStageReconcileReturn,
};
use super::interface_error::ClaimStageReconcileError;
use super::interface_identifiers::ClaimStageReconcileOutcomeKind;
use super::settlement::{
    SettleOutputContext, SettleRefusalContext, SettledOutputSource, emit_ok_outcome,
    fail_with_event, settle_verified_output, settle_verified_refusal,
};

async fn run_reconcile_claim_stage(
    deps: &ClaimStageReconcileDeps,
    params: ClaimStageReconcileParams,
    payload: ClaimStageReconcilePayload,
) -> ClaimStageReconcileReturn {
    if payload.reconcile_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return fail_with_event(ClaimStageReconcileError::ZeroStartTimestamp, 0_u64);
    }

    let Some(registered) = deps.claim_members.get(&params.member_id) else {
        return fail_with_event(
            ClaimStageReconcileError::UnselectedMember {
                member_id: params.member_id,
            },
            0_u64,
        );
    };
    if registered.declaration.member_id() != params.member_id {
        return fail_with_event(
            ClaimStageReconcileError::RegisteredMemberMismatch {
                requested_member_id: params.member_id,
                declaration_member_id: registered.declaration.member_id(),
            },
            0_u64,
        );
    }

    let admitted_output_forms = match admit_claim_stage_composition(
        &registered.declaration,
        &params.acceptance_plan_params,
        &params.input_forms,
    ) {
        Ok(forms) => forms,
        Err(refusal) => {
            return fail_with_event(ClaimStageReconcileError::Acceptance(refusal), 0_u64);
        }
    };

    let actual_scope = payload.stage_key.execution_scope_kind();
    if actual_scope != admitted_output_forms.execution_scope {
        return fail_with_event(
            ClaimStageReconcileError::StageKeyScopeMismatch {
                expected_scope: admitted_output_forms.execution_scope,
                actual_scope,
            },
            0_u64,
        );
    }

    let actual_op = payload.deduplication_identity.operation();
    let actual_ns = payload.deduplication_identity.caip2_chain_id().namespace();
    if actual_op != admitted_output_forms.operation
        || actual_ns != admitted_output_forms.caip2_namespace
    {
        return fail_with_event(
            ClaimStageReconcileError::DeduplicationPlanMismatch {
                expected_operation: admitted_output_forms.operation,
                actual_operation: actual_op,
                expected_namespace: admitted_output_forms.caip2_namespace,
                actual_namespace: actual_ns,
            },
            0_u64,
        );
    }

    let stage_key: ExecutionStageIdempotencyKey = payload.stage_key;
    let stage_key_widened = stage_key.into_stage_idempotency_key();
    let custodied_input_slots =
        derive_custodied_input_slots(admitted_output_forms.execution_scope, &params.input_forms);
    let derived_outcome_form = match derive_expected_outcome_form(stage_key, &admitted_output_forms)
    {
        Ok(derived) => derived,
        Err(err) => return fail_with_event(err, 0_u64),
    };

    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key_widened.scope_kind(),
        custodied_input_slots,
        expected_outcome_form: derived_outcome_form.record_form.clone(),
    };
    let resume_input_form = resume_slots.to_input_form();
    let resume_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: payload.run_key,
            call_started_at_unix_millis: payload.reconcile_started_at_unix_millis,
        },
        operation_slots: resume_slots,
        store_payload: IdempotencyStorePayload {
            input_form: resume_input_form,
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key: stage_key_widened,
                expected_fingerprint: payload.expected_fingerprint,
                expected_outcome_form: Some(derived_outcome_form.record_form.clone()),
            })),
        },
    };
    let resume_output = match call_idempotency_store(
        &deps.idempotency_store,
        params.store_params.clone(),
        resume_payload,
    )
    .await
    {
        Ok(out) => out,
        Err(store_error) => {
            return fail_with_event(
                ClaimStageReconcileError::IdempotencyStore(Box::new(store_error)),
                0_u64,
            );
        }
    };
    let resumed_or_replay = match expect_stage_resumed_or_replay(resume_output) {
        Ok(resp) => resp,
        Err(err) => return fail_with_event(err, 0_u64),
    };

    let resumed_stage = match resumed_or_replay.decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            let duration_millis = settled_replay
                .outcome_record
                .settled_at_unix_millis()
                .saturating_sub(payload.reconcile_started_at_unix_millis);
            emit_ok_outcome(
                ClaimStageReconcileOutcomeKind::AlreadySettled,
                duration_millis,
            );
            return Ok(ClaimStageReconcileOutcome::AlreadySettled(Box::new(
                AlreadySettledClaimOutput {
                    stage_key,
                    operation: admitted_output_forms.operation,
                    settled_replay: *settled_replay,
                },
            )));
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => *resumed,
    };

    tracing::info!(
        setting = "timing_policy.lease_duration_millis",
        lease_duration_millis = params
            .store_params
            .plan_params
            .timing_policy()
            .lease_duration_millis(),
        active_fencing_token_sequence = resumed_stage.active_fencing_token.sequence(),
        previous_lapsed_token_sequence = resumed_stage.previous_lapsed_token.sequence(),
        "claim_stage_reconcile reclaimed lapsed lease"
    );

    let active_fencing_token = resumed_stage.active_fencing_token;
    let recorded_fingerprint = resumed_stage.recorded_fingerprint.composite_fingerprint();
    let recorded_deduplication = match resumed_stage.recorded_deduplication {
        Some(recorded) => recorded,
        None => {
            drop(resumed_stage.in_flight_custody_slots);
            return fail_with_event(
                ClaimStageReconcileError::MissingRecordedDeduplication {
                    stage_key: Box::new(stage_key),
                    operation: admitted_output_forms.operation,
                    active_fencing_token,
                },
                0_u64,
            );
        }
    };
    if !deduplication_matches_recorded(
        admitted_output_forms.operation,
        &payload.deduplication_identity,
        &recorded_deduplication,
    ) {
        let recorded_form = recorded_deduplication.form_descriptor();
        drop(resumed_stage.in_flight_custody_slots);
        return fail_with_event(
            ClaimStageReconcileError::RecordedDeduplicationMismatch {
                stage_key: Box::new(stage_key),
                operation: admitted_output_forms.operation,
                recorded_form,
            },
            0_u64,
        );
    }
    drop(resumed_stage.in_flight_custody_slots);

    let observation = match registered
        .port
        .observe_settlement(
            ClaimStageObservationParams {
                plan_params: params.acceptance_plan_params.plan_parameters.clone(),
            },
            ClaimStageObservationPayload {
                idempotency_key: stage_key,
                deduplication_identity: payload.deduplication_identity.clone(),
            },
        )
        .await
    {
        Ok(obs) => obs,
        Err(claim_error) => {
            return fail_with_event(
                ClaimStageReconcileError::ClaimStage(Box::new(claim_error)),
                0_u64,
            );
        }
    };

    match observation {
        ClaimStageSettlementObservation::SettledOutput(observed_output) => {
            settle_verified_output(
                SettleOutputContext {
                    deps,
                    params: &params,
                    payload: &payload,
                    admitted_output_forms: &admitted_output_forms,
                    derived_outcome_form: &derived_outcome_form,
                    stage_key_widened,
                    active_fencing_token,
                    recorded_fingerprint,
                    recorded_deduplication,
                    output_source: SettledOutputSource::Observed,
                },
                *observed_output,
            )
            .await
        }
        ClaimStageSettlementObservation::RefusedOutcome(observed_outcome) => {
            settle_verified_refusal(
                SettleRefusalContext {
                    deps,
                    params: &params,
                    payload: &payload,
                    admitted_output_forms: &admitted_output_forms,
                    stage_key_widened,
                    active_fencing_token,
                    recorded_fingerprint,
                    recorded_deduplication,
                },
                observed_outcome,
            )
            .await
        }
        ClaimStageSettlementObservation::Unrecorded => {
            let resume_claim_payload =
                match ClaimStagePayload::try_new(ClaimStagePayloadConstructorParams {
                    idempotency_key: stage_key,
                    envelope: ClaimStageInvocationEnvelope::ResumeByKey,
                }) {
                    Ok(claim_payload) => claim_payload,
                    Err(claim_error) => {
                        return fail_with_event(
                            ClaimStageReconcileError::ClaimStage(Box::new(claim_error)),
                            0_u64,
                        );
                    }
                };
            let reexecuted_output = match registered
                .port
                .invoke(
                    ClaimStagePortParams {
                        plan_params: params.acceptance_plan_params.plan_parameters.clone(),
                    },
                    resume_claim_payload,
                )
                .await
            {
                Ok(output) => output,
                Err(claim_error) => {
                    return fail_with_event(
                        ClaimStageReconcileError::ClaimStage(Box::new(claim_error)),
                        0_u64,
                    );
                }
            };
            settle_verified_output(
                SettleOutputContext {
                    deps,
                    params: &params,
                    payload: &payload,
                    admitted_output_forms: &admitted_output_forms,
                    derived_outcome_form: &derived_outcome_form,
                    stage_key_widened,
                    active_fencing_token,
                    recorded_fingerprint,
                    recorded_deduplication,
                    output_source: SettledOutputSource::Reexecuted,
                },
                reexecuted_output,
            )
            .await
        }
    }
}

/// Sole lapsed-lease reconciliation entrypoint for `claim-stage-port` across all five claim operations (`XA-03`, `PC-03` to `PC-07`, `CD-06`, `LC-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-RECONCILE-ZERO-START-TIMESTAMP, BRANCH-ERROR-DISPOSITION-PRE-DISPATCH
/// // Contract: reconcile_claim_stage refuses a zero reconcile_started_at_unix_millis ahead of store or port dispatch with ZeroStartTimestamp classifying as PreDispatchRefusal.
/// // Arrange: empty ClaimStageReconcileDeps, valid ClaimStageReconcileParams, and a ClaimStageReconcilePayload with reconcile_started_at_unix_millis = 0.
/// // Act: poll reconcile_claim_stage to Ready.
/// // Assert: returns Err(ClaimStageReconcileError::ZeroStartTimestamp) with PreDispatchRefusal disposition.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, IdempotencyScopeKind,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
/// use claim_stage_port::acceptance::{
///     ClaimStageAcceptancePlanParams, ClaimStageFinalityOrderingContext, ClaimStageInputForms,
/// };
/// use claim_stage_port::declaration::{
///     ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode, ClaimStageIdentifier,
///     ClaimStageInnerCapability, ClaimStageInputFormDescriptor, ClaimStageInputSlot,
///     ClaimStageOperation, ClaimStagePlanParameters, ClaimStagePlanParametersConstructorParams,
///     FirstFinderDependencyPolicy, IssuanceHandoverPolicy, MAX_CLAIM_SET_RECORD_COUNT,
///     MAX_VOUCHER_VALIDITY_WINDOW_SECONDS, MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
///     ParameterSetLifecycleAction, SidecarMutationPolicy, VerifierKeyStatusPolicy,
/// };
/// use claim_stage_port::port::{
///     ClaimStageDeduplicationIdentity, ClaimStageDeduplicationIdentityConstructorParams,
/// };
/// use claim_stage_port::reconcile::{
///     ClaimStageReconcileDeps, ClaimStageReconcileError, ClaimStageReconcileFailureDisposition,
///     ClaimStageReconcileParams, ClaimStageReconcilePayload, reconcile_claim_stage,
/// };
/// use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentActionKind,
///     IntentNonce, IntentNonceConstructorParams, SignedIntentFormDescriptor,
/// };
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
///
/// // Arrange
/// let deps = ClaimStageReconcileDeps {
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
///     claim_members: BTreeMap::new(),
/// };
/// let plan_parameters = ClaimStagePlanParameters::try_new(
///     ClaimStagePlanParametersConstructorParams {
///         operation: ClaimStageOperation::RetireParameterSet,
///         finality_mode: ClaimStageFinalityMode::Terminal,
///         crash_repetition_policy: ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
///         first_finder_dependency: FirstFinderDependencyPolicy::Independent,
///         issuance_handover_policy: IssuanceHandoverPolicy::None,
///         verifier_key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
///         sidecar_mutation_policy: SidecarMutationPolicy::Unchanged,
///         parameter_set_lifecycle_action: ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
///         caip2_namespace: Caip2ChainNamespace::ChainPq,
///         max_claim_set_records: MAX_CLAIM_SET_RECORD_COUNT,
///         live_parameter_set_count: MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
///         max_voucher_validity_window_seconds: MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
/// )?;
/// let store_params = IdempotencyStoreCallParams {
///     identifier: IdempotencyStoreIdentifier::Redb,
///     plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: "stage.claim.doctest".to_owned(),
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
/// let params = ClaimStageReconcileParams {
///     member_id: ClaimStageIdentifier::EscrowClaim,
///     acceptance_plan_params: ClaimStageAcceptancePlanParams {
///         plan_parameters,
///         release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         wired_inner_capabilities: BTreeSet::from([
///             ClaimStageInnerCapability::ChainLedger,
///             ClaimStageInnerCapability::IntentSubmission,
///             ClaimStageInnerCapability::IdempotencyStore,
///         ]),
///         finality_ordering: ClaimStageFinalityOrderingContext {
///             has_downstream_or_concurrent_refusal_capable_stage: false,
///             has_non_compensable_upstream_or_concurrent_irreversible_stage: false,
///             finalizer_wired_in_plan: false,
///             compensation_wired_in_plan: false,
///         },
///         declared_sidecar_count: None,
///     },
///     input_forms: ClaimStageInputForms {
///         slots: BTreeMap::from([(
///             ClaimStageInputSlot::Intent,
///             ClaimStageInputFormDescriptor::Intent {
///                 intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///                 caip2_namespace: Caip2ChainNamespace::ChainPq,
///                 action_kind: IntentActionKind::RetireParameterSet,
///                 replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///                 single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
///             },
///         )]),
///     },
///     store_params,
/// };
/// let payload = ClaimStageReconcilePayload {
///     run_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::SagaRun,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?,
///     stage_key: ExecutionStageIdempotencyKey::try_new(
///         ExecutionStageIdempotencyKeyConstructorParams {
///             scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///             correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///             stage_identity_digest: [0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///             issued_at_unix_millis: 1_700_000_000_000,
///         },
///     )?,
///     deduplication_identity: ClaimStageDeduplicationIdentity::try_new(
///         ClaimStageDeduplicationIdentityConstructorParams {
///             operation: ClaimStageOperation::RetireParameterSet,
///             caip2_chain_id: Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///                 namespace: Caip2ChainNamespace::ChainPq,
///                 chain_id: 512_001,
///             })?,
///             acting_identity: PrincipalId::try_new(PrincipalIdConstructorParams {
///                 form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///                 view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///                     bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///                 }),
///             })?,
///             intent_nonce: IntentNonce::try_new(IntentNonceConstructorParams {
///                 replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///                 counter: 1,
///             })?,
///             voucher_spend: None,
///         },
///     )?,
///     expected_fingerprint: None,
///     reconcile_started_at_unix_millis: 0,
/// };
///
/// // Act
/// let mut fut = reconcile_claim_stage(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let res = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(out) => out,
///     Poll::Pending => return Err("unexpected Pending".into()),
/// };
///
/// // Assert
/// match res {
///     Err(err) => {
///         assert_eq!(err, ClaimStageReconcileError::ZeroStartTimestamp);
///         assert_eq!(
///             err.disposition(),
///             ClaimStageReconcileFailureDisposition::PreDispatchRefusal
///         );
///     }
///     Ok(outcome) => return Err(format!("expected ZeroStartTimestamp, got {outcome:?}").into()),
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn reconcile_claim_stage<'a>(
    deps: &'a ClaimStageReconcileDeps,
    params: ClaimStageReconcileParams,
    payload: ClaimStageReconcilePayload,
) -> ClaimStageReconcileFuture<'a> {
    let span = tracing::info_span!(
        "claim_stage_reconcile",
        run_key_scope = payload.run_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.run_key.issued_at_unix_millis(),
        stage_scope = payload.stage_key.execution_scope_kind().name(),
        stage_namespace = params.store_params.plan_params.namespace().as_str(),
        operation = params
            .acceptance_plan_params
            .plan_parameters
            .operation()
            .name(),
        member_id = params.member_id.name(),
        store_member_id = params.store_params.identifier.name(),
    );
    Box::pin(run_reconcile_claim_stage(deps, params, payload).instrument(span))
}
