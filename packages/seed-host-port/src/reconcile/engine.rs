//! Crash-safe lapsed-lease seed-host reconciliation entrypoint [`reconcile_seed_host`] for [`super`].

use std::sync::Arc;

use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyStoreCallParams, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, ResumeStageByKeyRequest, StageResumeDecision,
};

use crate::acceptance::{
    SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload, accept_seed_host,
};
use crate::declaration::SeedHostInvocationEnvelope;
use crate::port::{SeedHostLeaseContext, SeedHostPortParams, SeedHostPortPayload};

use super::interface::{
    SeedHostReconcileDeps, SeedHostReconcileError, SeedHostReconcileFuture,
    SeedHostReconcileParams, SeedHostReconcilePayload, SeedHostReconcileSuccessReturn,
    SeedHostReconciledInFlightRecord, SeedHostSettledReplayRecord,
};
use super::output_conformance::{OutputConformanceParams, verify_reconciled_output_conformance};
use super::validation_and_store::{
    extract_resumed_or_replay, validate_pre_store_inputs, verify_reclaimed_stage_integrity,
    verify_settled_replay_integrity,
};

/// Reclaims a lapsed in-flight `StageLeasesAndOutcomes` seed-host custody lease (or surfaces an already-settled replay without re-invoking the seed host), executes `ISeedHostPort::invoke` under `Some(SeedHostLeaseContext)` and `ResumeByKey`, and verifies post-invoke output conformance (`XA-03`, `SW-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-UNSELECTED-SEED-HOST@v3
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

    Box::pin(async move {
        let (registered_declaration, registered_port) = registered_member?;

        let custodied_input_slots = validate_pre_store_inputs(&params, &payload)
            .map_err(SeedHostReconcileError::Validation)?;

        let expected_seed_host_output_form = accept_seed_host(
            &SeedHostAcceptanceDeps,
            SeedHostAcceptanceParams {
                declaration: registered_declaration.clone(),
                plan_params: params.seed_host_plan_params,
            },
            SeedHostAcceptancePayload {
                input_form: payload.seed_host_input_form,
            },
        )
        .map_err(SeedHostReconcileError::Acceptance)?;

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

        let store_output = call_idempotency_store(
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
        .map_err(|store_error| SeedHostReconcileError::IdempotencyStore(Box::new(store_error)))?;

        let resumed_response = extract_resumed_or_replay(payload.stage_key, store_output)
            .map_err(SeedHostReconcileError::StoreRecordIntegrity)?;

        match resumed_response.decision {
            StageResumeDecision::SettledReplay(settled_replay) => {
                verify_settled_replay_integrity(&params, &payload, &settled_replay)
                    .map_err(SeedHostReconcileError::StoreRecordIntegrity)?;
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
                let deduplication_identity = match verify_reclaimed_stage_integrity(
                    &params,
                    &payload,
                    &custodied_input_slots,
                    &resumed_stage,
                ) {
                    Ok(identity) => identity,
                    Err(integrity_err) => {
                        drop(resumed_stage);
                        return Err(SeedHostReconcileError::StoreRecordIntegrity(integrity_err));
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

                let seed_host_output = registered_port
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
                    .map_err(|seed_host_error| SeedHostReconcileError::SeedHostPort {
                        lease_context,
                        source: Box::new(seed_host_error),
                    })?;

                let conformance_params = OutputConformanceParams {
                    stage_key: payload.stage_key,
                    member_id: params.seed_host_identifier,
                    lease_context,
                    authority_scope: registered_declaration.authority_scope(),
                    plan_params: &params.seed_host_plan_params,
                    expected_output_form: &expected_seed_host_output_form,
                };
                verify_reconciled_output_conformance(&conformance_params, &seed_host_output)
                    .map_err(SeedHostReconcileError::EmittedOutputViolation)?;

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
    })
}
