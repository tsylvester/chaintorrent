//! Crash-safe lapsed-lease seed-host reconciliation entrypoint [`reconcile_seed_host`] and direct `tracing` span/event instrumentation for [`super`].

use std::sync::Arc;

use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyStoreCallParams, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, ResumeStageByKeyRequest, StageResumeDecision,
};
use tracing::{Instrument, info_span};

use crate::acceptance::{
    SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload, accept_seed_host,
};
use crate::declaration::{
    SeedHostIdentifier, SeedHostInvocationEnvelope, SeedHostOperationKind, SeedHostOutputSlot,
};
use crate::error::SeedHostDisposition;
use crate::port::{SeedHostLeaseContext, SeedHostPortParams, SeedHostPortPayload};

use super::interface::{
    SeedHostReconcileDeps, SeedHostReconcileError, SeedHostReconcileFuture,
    SeedHostReconcileOutputViolationKind, SeedHostReconcileParams, SeedHostReconcilePayload,
    SeedHostReconcileResolutionKind, SeedHostReconcileSuccessReturn,
    SeedHostReconciledInFlightRecord, SeedHostSettledReplayRecord,
    SeedHostStoreRecordIntegrityKind,
};
use super::output_conformance::{OutputConformanceParams, verify_reconciled_output_conformance};
use super::validation_and_store::{
    extract_resumed_or_replay, validate_pre_store_inputs, verify_reclaimed_stage_integrity,
    verify_settled_replay_integrity,
};

fn emit_error_outcome_event(error: &SeedHostReconcileError, duration_millis: u64) {
    let summary = error.instrumentation_summary();
    tracing::warn!(
        outcome = "error",
        duration_millis = duration_millis,
        failure_disposition = summary.failure_disposition.name(),
        error_kind = summary.error_kind.name(),
        requires_operator_escalation = summary.requires_operator_escalation,
        seed_host_member = summary.seed_host_member.map(SeedHostIdentifier::name),
        seed_host_operation = summary.seed_host_operation.map(SeedHostOperationKind::name),
        seed_host_disposition = summary.seed_host_disposition.map(SeedHostDisposition::name),
        store_member = summary
            .store_member
            .map(idempotency_store_port::declaration::IdempotencyStoreIdentifier::name),
        store_disposition = summary
            .store_disposition
            .map(idempotency_store_port::error::IdempotencyStoreDisposition::name),
        store_refusal_kind = summary
            .store_refusal_kind
            .map(idempotency_store_port::error::IdempotencyStoreRefusalKind::name),
        integrity_kind = summary
            .integrity_kind
            .map(SeedHostStoreRecordIntegrityKind::name),
        output_violation_kind = summary
            .output_violation_kind
            .map(SeedHostReconcileOutputViolationKind::name),
        rejected_output_slot = summary.rejected_output_slot.map(SeedHostOutputSlot::name),
        "seed-host reconciliation failed"
    );
}

fn emit_success_outcome_event(
    resolution_kind: SeedHostReconcileResolutionKind,
    duration_millis: u64,
    member_id: SeedHostIdentifier,
    operation: SeedHostOperationKind,
    provisional_on_return: bool,
) {
    tracing::info!(
        outcome = "ok",
        resolution_kind = resolution_kind.name(),
        duration_millis = duration_millis,
        seed_host_member = member_id.name(),
        seed_host_operation = operation.name(),
        provisional_on_return = provisional_on_return,
        "seed-host reconciliation succeeded"
    );
}

/// Reclaims a lapsed in-flight `StageLeasesAndOutcomes` seed-host custody lease (or surfaces an already-settled replay without re-invoking the seed host), executes `ISeedHostPort::invoke` under `Some(SeedHostLeaseContext)` and `ResumeByKey`, and verifies post-invoke output conformance (`XA-03`, `SW-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, SW-03, BRANCH-RECONCILE-UNSELECTED-SEED-HOST
/// // Contract: reconcile_seed_host refuses an unregistered SeedHostIdentifier ahead of store or port invocation with UnselectedMember and CallerOrPlanRefusal.
/// // Arrange: default empty seed_hosts SeedHostReconcileDeps paired with valid Owned SeedHostReconcileParams and SeedHostReconcilePayload.
/// // Act: invoke reconcile_seed_host and poll the returned Send SeedHostReconcileFuture to completion.
/// // Assert: outcome equals Err(UnselectedMember { identifier: Owned, declared_member_id: None }) with CallerOrPlanRefusal.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, OutputSlotCustodyMode,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::call::{
///     IdempotencyCallExecutionContext, IdempotencyStoreCallDeps,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
///     IdempotencyOutcomeRecordFormConstructorParams, IdempotencyRecordTableKind,
///     IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
///     OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
///     RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
/// };
/// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};
/// use seed_host_port::declaration::{
///     SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams, SeedHostEvictionPolicy,
///     SeedHostFinalityMode, SeedHostHoldingKind, SeedHostIdentifier, SeedHostInputForm,
///     SeedHostInputFormConstructorParams, SeedHostObjectRole, SeedHostOperationKind,
///     SeedHostPlanParams, SeedHostPlanParamsConstructorParams, SeedHostQuotaMode,
///     VoluntaryHoldingPolicy,
/// };
/// use seed_host_port::reconcile::{
///     SeedHostReconcileDeps, SeedHostReconcileError, SeedHostReconcileFailureDisposition,
///     SeedHostReconcileParams, SeedHostReconcilePayload, reconcile_seed_host,
/// };
///
/// // Arrange
/// let deps = SeedHostReconcileDeps {
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
///     seed_hosts: BTreeMap::new(),
/// };
/// let quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::Unbounded,
///     max_bytes: None,
/// })?;
/// let seed_host_plan_params =
///     SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
///         operation: SeedHostOperationKind::PinCustody,
///         object_role: Some(SeedHostObjectRole::Ciphertext),
///         commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         merkle_codec_kind: MerkleCodecKind::FieldFrame,
///         swarm_codec_kind: SwarmCodecKind::FieldFrame,
///         emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
///         holding_kind: Some(SeedHostHoldingKind::Obligated),
///         voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
///         capacity_quota: quota,
///         eviction_policy: SeedHostEvictionPolicy::EvictVoluntaryLru,
///         requested_finality: Some(SeedHostFinalityMode::Compensable),
///         admits_crash_repetition: true,
///     })?;
/// let store_plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: String::from("stage.seed_host.pin"),
///     })?,
///     timing_policy: RetentionAndLeasePolicy::try_new(
///         RetentionAndLeasePolicyConstructorParams {
///             lease_duration_millis: 5_000,
///             retention_duration_millis: 60_000,
///         },
///     )?,
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
///     additional_operations: BTreeSet::new(),
/// });
/// let expected_outcome_form = IdempotencyOutcomeRecordForm::try_new(
///     IdempotencyOutcomeRecordFormConstructorParams {
///         minimum_record_version: SettlementOutcomeRecordVersion::V1,
///         arm_form: IdempotencyOutcomeArmForm::OutputProducts {
///             output_slots: vec![OutcomeOutputSlotDeclaration::try_new(
///                 OutcomeOutputSlotDeclarationConstructorParams {
///                     slot_index: 0,
///                     custody_mode: OutputSlotCustodyMode::PublicMultiUse,
///                     single_use_custody_form: None,
///                 },
///             )?],
///         },
///     },
/// )?;
/// let params = SeedHostReconcileParams {
///     seed_host_identifier: SeedHostIdentifier::Owned,
///     seed_host_plan_params,
///     store_identifier: IdempotencyStoreIdentifier::Redb,
///     store_plan_params,
///     expected_outcome_form,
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
/// let seed_host_input_form = SeedHostInputForm::try_new(SeedHostInputFormConstructorParams {
///     target_root_form: Some(MerkleRootForm::Ciphertext {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }),
///     deployment_id_form: None,
///     parameter_set_digest_form: None,
///     piece_geometry_form: Some(PieceGeometryForm::FieldFrame {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         extent_width: ExtentWireWidth::SixtyFour,
///     }),
///     outboard_form: Some(MerkleOutboardForm::Ciphertext {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }),
///     verified_slice_form: None,
///     locator_form: Some(SwarmLocatorForm::BitTorrentV1RootOnly {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::FieldFrame,
///     }),
///     challenge_request_form: None,
///     single_use_ticket_form: None,
/// })?;
/// let payload = SeedHostReconcilePayload {
///     execution_context: IdempotencyCallExecutionContext {
///         run_key,
///         call_started_at_unix_millis: 1_700_000_000_100,
///     },
///     stage_key,
///     seed_host_input_form,
///     expected_fingerprint: None,
/// };
///
/// // Act
/// let mut fut = reconcile_seed_host(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let result = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => return Err("unexpected pending future".into()),
/// };
///
/// // Assert
/// let expected = SeedHostReconcileError::UnselectedMember {
///     identifier: SeedHostIdentifier::Owned,
///     declared_member_id: None,
/// };
/// assert_eq!(
///     result.as_ref().err().map(SeedHostReconcileError::failure_disposition),
///     Some(SeedHostReconcileFailureDisposition::CallerOrPlanRefusal)
/// );
/// assert_eq!(result, Err(expected));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn reconcile_seed_host<'a>(
    deps: &'a SeedHostReconcileDeps,
    params: SeedHostReconcileParams,
    payload: SeedHostReconcilePayload,
) -> SeedHostReconcileFuture<'a> {
    let span = info_span!(
        "seed_host_reconcile",
        run_key_scope = payload.execution_context.run_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.execution_context.run_key.issued_at_unix_millis(),
        stage_namespace = params.store_plan_params.namespace().as_str(),
        stage_key_scope = payload.stage_key.scope_kind().name(),
        stage_key_issued_at_unix_millis = payload.stage_key.issued_at_unix_millis(),
        seed_host_operation = params.seed_host_plan_params.operation().name(),
        member_identifier = params.seed_host_identifier.name(),
        store_member_identifier = params.store_identifier.name(),
    );

    let registered_member = match deps.seed_hosts.get(&params.seed_host_identifier) {
        Some(registered) if registered.declaration.member_id() == params.seed_host_identifier => {
            Ok((registered.declaration.clone(), Arc::clone(&registered.port)))
        }
        Some(registered) => Err(SeedHostReconcileError::UnselectedMember {
            identifier: params.seed_host_identifier,
            declared_member_id: Some(registered.declaration.member_id()),
        }),
        None => Err(SeedHostReconcileError::UnselectedMember {
            identifier: params.seed_host_identifier,
            declared_member_id: None,
        }),
    };

    Box::pin(
        async move {
            let (registered_declaration, registered_port) = match registered_member {
                Ok(pair) => pair,
                Err(err) => {
                    emit_error_outcome_event(&err, 0_u64);
                    return Err(err);
                }
            };

            let custodied_input_slots = match validate_pre_store_inputs(&params, &payload) {
                Ok(slots) => slots,
                Err(validation_err) => {
                    let err = SeedHostReconcileError::Validation(validation_err);
                    emit_error_outcome_event(&err, 0_u64);
                    return Err(err);
                }
            };

            let expected_seed_host_output_form = match accept_seed_host(
                &SeedHostAcceptanceDeps,
                SeedHostAcceptanceParams {
                    declaration: registered_declaration.clone(),
                    plan_params: params.seed_host_plan_params,
                },
                SeedHostAcceptancePayload {
                    input_form: payload.seed_host_input_form,
                },
            ) {
                Ok(form) => form,
                Err(composition_refusal) => {
                    let err = SeedHostReconcileError::Acceptance(composition_refusal);
                    emit_error_outcome_event(&err, 0_u64);
                    return Err(err);
                }
            };

            let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                scope_kind: payload.stage_key.scope_kind(),
                custodied_input_slots: custodied_input_slots.clone(),
                expected_outcome_form: params.expected_outcome_form.clone(),
            };
            let store_input_form = operation_slots.to_input_form();
            let store_payload = IdempotencyStorePayload {
                input_form: store_input_form,
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key: payload.stage_key,
                    expected_fingerprint: payload.expected_fingerprint,
                    expected_outcome_form: Some(params.expected_outcome_form.clone()),
                })),
            };

            let store_output = match call_idempotency_store(
                &deps.idempotency_store,
                IdempotencyStoreCallParams {
                    identifier: params.store_identifier,
                    plan_params: params.store_plan_params.clone(),
                },
                IdempotencyStoreCallPayload {
                    execution_context: payload.execution_context,
                    operation_slots,
                    store_payload,
                },
            )
            .await
            {
                Ok(output) => output,
                Err(store_error) => {
                    let err = SeedHostReconcileError::IdempotencyStore(Box::new(store_error));
                    emit_error_outcome_event(&err, 0_u64);
                    return Err(err);
                }
            };

            let resumed_response = match extract_resumed_or_replay(payload.stage_key, store_output)
            {
                Ok(response) => response,
                Err(integrity_err) => {
                    let err = SeedHostReconcileError::StoreRecordIntegrity(integrity_err);
                    emit_error_outcome_event(&err, 0_u64);
                    return Err(err);
                }
            };

            match resumed_response.decision {
                StageResumeDecision::SettledReplay(settled_replay) => {
                    if let Err(integrity_err) =
                        verify_settled_replay_integrity(&params, &payload, &settled_replay)
                    {
                        let err = SeedHostReconcileError::StoreRecordIntegrity(integrity_err);
                        emit_error_outcome_event(&err, 0_u64);
                        return Err(err);
                    }
                    let duration_millis = settled_replay
                        .outcome_record
                        .settled_at_unix_millis()
                        .saturating_sub(payload.execution_context.call_started_at_unix_millis);
                    emit_success_outcome_event(
                        SeedHostReconcileResolutionKind::AlreadySettledReplay,
                        duration_millis,
                        params.seed_host_identifier,
                        params.seed_host_plan_params.operation(),
                        expected_seed_host_output_form.provisional_on_return(),
                    );
                    Ok(SeedHostReconcileSuccessReturn::AlreadySettledReplay(
                        Box::new(SeedHostSettledReplayRecord {
                            stage_key: payload.stage_key,
                            member_id: params.seed_host_identifier,
                            store_identifier: params.store_identifier,
                            accepted_output_form: expected_seed_host_output_form,
                            settled_replay: *settled_replay,
                        }),
                    ))
                }
                StageResumeDecision::ReclaimedInFlight(resumed_stage) => {
                    let duration_millis = resumed_stage
                        .granted_at_unix_millis
                        .saturating_sub(payload.execution_context.call_started_at_unix_millis);
                    tracing::info!(
                        setting = "store_plan_params.timing_policy.lease_duration_millis",
                        lease_duration_millis = params
                            .store_plan_params
                            .timing_policy()
                            .lease_duration_millis(),
                        active_fencing_token = resumed_stage.active_fencing_token.sequence(),
                        previous_lapsed_token = resumed_stage.previous_lapsed_token.sequence(),
                        lease_expires_at_unix_millis = resumed_stage.lease_expires_at_unix_millis,
                        "reclaimed lapsed seed-host in-flight lease"
                    );

                    let deduplication_identity = match verify_reclaimed_stage_integrity(
                        &params,
                        &payload,
                        &custodied_input_slots,
                        &resumed_stage,
                    ) {
                        Ok(identity) => identity,
                        Err(integrity_err) => {
                            drop(resumed_stage);
                            let err = SeedHostReconcileError::StoreRecordIntegrity(integrity_err);
                            emit_error_outcome_event(&err, duration_millis);
                            return Err(err);
                        }
                    };

                    let reclaimed_fencing_token = resumed_stage.active_fencing_token;
                    let previous_lapsed_token = resumed_stage.previous_lapsed_token;
                    let lease_granted_at_unix_millis = resumed_stage.granted_at_unix_millis;
                    let lease_expires_at_unix_millis = resumed_stage.lease_expires_at_unix_millis;
                    let recorded_fingerprint =
                        resumed_stage.recorded_fingerprint.composite_fingerprint();
                    drop(resumed_stage);

                    let lease_context = SeedHostLeaseContext {
                        fencing_token: reclaimed_fencing_token,
                        deduplication_identity,
                    };

                    let seed_host_output = match registered_port
                        .invoke(
                            SeedHostPortParams {
                                plan_params: params.seed_host_plan_params,
                            },
                            SeedHostPortPayload {
                                idempotency_key: payload.stage_key,
                                lease_context: Some(lease_context),
                                envelope: SeedHostInvocationEnvelope::ResumeByKey,
                            },
                        )
                        .await
                    {
                        Ok(output) => output,
                        Err(seed_host_error) => {
                            let err = SeedHostReconcileError::SeedHostPort {
                                lease_context,
                                source: Box::new(seed_host_error),
                            };
                            emit_error_outcome_event(&err, duration_millis);
                            return Err(err);
                        }
                    };

                    let conformance_params = OutputConformanceParams {
                        stage_key: payload.stage_key,
                        member_id: params.seed_host_identifier,
                        lease_context,
                        authority_scope: registered_declaration.authority_scope(),
                        plan_params: &params.seed_host_plan_params,
                        expected_output_form: &expected_seed_host_output_form,
                    };
                    if let Err(violation) =
                        verify_reconciled_output_conformance(&conformance_params, &seed_host_output)
                    {
                        let err = SeedHostReconcileError::EmittedOutputViolation(violation);
                        emit_error_outcome_event(&err, duration_millis);
                        return Err(err);
                    }

                    emit_success_outcome_event(
                        SeedHostReconcileResolutionKind::ReconciledInFlight,
                        duration_millis,
                        params.seed_host_identifier,
                        params.seed_host_plan_params.operation(),
                        expected_seed_host_output_form.provisional_on_return(),
                    );
                    Ok(SeedHostReconcileSuccessReturn::ReconciledInFlight(
                        Box::new(SeedHostReconciledInFlightRecord {
                            stage_key: payload.stage_key,
                            member_id: params.seed_host_identifier,
                            store_identifier: params.store_identifier,
                            reclaimed_fencing_token,
                            previous_lapsed_token,
                            lease_granted_at_unix_millis,
                            lease_expires_at_unix_millis,
                            deduplication_identity,
                            recorded_fingerprint,
                            accepted_output_form: expected_seed_host_output_form,
                            seed_host_output,
                        }),
                    ))
                }
            }
        }
        .instrument(span),
    )
}
