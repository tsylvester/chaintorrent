//! Lapsed-lease host firewall-rule reconciliation entrypoint [`reconcile_firewall`] over [`crate::port`], [`crate::acceptance`], and [`idempotency_store_port::call`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, SingleOutputOutcomeFormParams, SingleUseCustodySlotForm,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, ResumeStageByKeyRequest, StageResumeDecision,
};
use tracing::Instrument;

use crate::port::{FirewallOutput, FirewallOutputConstructorParams, FirewallOutputVerifyParams};

use super::interface::{
    AdmittedReconcilePreconditions, FirewallContradictoryStateDetail, FirewallReconcileError,
    FirewallReconciliationResolution, FirewallSettledOutcomeSlot,
    FirewallSettledRecordDecodeParams, ReconcileFirewallDeps, ReconcileFirewallFuture,
    ReconcileFirewallParams, ReconcileFirewallPayload, ReconcileFirewallReturn,
    ReconcileFirewallSuccessReturn,
};
use super::reclaim_validation::{
    HostObservationDecision, admit_reconcile_preconditions, classify_host_observation,
    consent_trace_for_output_form, validate_reclaimed_stage,
};
use super::settlement::{
    ObservedSettleInput, OutputProductsSettleInput, ReexecuteLeaseInput,
    compute_optional_output_digest, expect_resumed_or_replay, inspect_host_rule_state,
    outcome_slot_declaration, reexecute_under_reclaimed_lease, settle_observed_fact_record,
    settle_output_products_record,
};
use super::telemetry::{
    ReconcileSpanInput, build_reconcile_span, emit_lease_reclaimed_event,
    emit_reconcile_error_event, emit_reconcile_success_event,
};

async fn run_reconcile_inner(
    deps: &ReconcileFirewallDeps,
    params: &ReconcileFirewallParams,
    payload: &ReconcileFirewallPayload,
    latest_timestamp: &mut Option<u64>,
) -> ReconcileFirewallReturn {
    let AdmittedReconcilePreconditions {
        registered,
        operation,
        finality_mode,
        execution_key,
        principal_form,
        expected_output_form,
    } = admit_reconcile_preconditions(deps, params, payload)?;

    let expected_custody_slot_form = SingleUseCustodySlotForm::RawWrapper(
        payload.custodied_presence_form.single_use_form_descriptor(),
    );
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: outcome_slot_declaration(),
        });
    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: payload.stage_key.scope_kind(),
        custodied_input_slots: vec![expected_custody_slot_form],
        expected_outcome_form: expected_outcome_form.clone(),
    };
    let resume_input_form = resume_slots.to_input_form();
    let resume_out = call_idempotency_store(
        deps.idempotency_store(),
        IdempotencyStoreCallParams {
            identifier: params.store_identifier,
            plan_params: params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: payload.run_key,
                call_started_at_unix_millis: payload.call_started_at_unix_millis,
            },
            operation_slots: resume_slots,
            store_payload: IdempotencyStorePayload {
                input_form: resume_input_form,
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key: payload.stage_key,
                    expected_fingerprint: payload.expected_fingerprint,
                    expected_outcome_form: Some(expected_outcome_form.clone()),
                })),
            },
        },
    )
    .await
    .map_err(|err| FirewallReconcileError::IdempotencyStore(Box::new(err)))?;

    let resumed_or_replay = expect_resumed_or_replay(resume_out)?;

    let resumed_stage = match resumed_or_replay.decision {
        StageResumeDecision::SettledReplay(replay) => {
            let output = FirewallSettledOutcomeSlot::decode_outcome_record(
                FirewallSettledRecordDecodeParams {
                    outcome_record: &replay.outcome_record,
                    expected_output_form,
                },
            )
            .map_err(FirewallReconcileError::OutcomeCodec)?;
            let _ = output
                .verify_against_input_spec(FirewallOutputVerifyParams {
                    rule_spec: &payload.rule_spec,
                    effect_mode: params.firewall_plan_params.effect_mode(),
                })
                .map_err(|err| FirewallReconcileError::PortConstruction(Box::new(err)))?;
            let output_digest =
                compute_optional_output_digest(&output, payload.fingerprint_context.as_ref())?;
            return Ok(ReconcileFirewallSuccessReturn {
                identifier: params.firewall_identifier,
                stage_key: execution_key,
                resolution: FirewallReconciliationResolution::SettledReplay {
                    output: Box::new(output),
                    settled_fencing_token: replay.outcome_record.fencing_token(),
                    retention_expires_at_unix_millis: replay.retention_expires_at_unix_millis,
                },
                output_digest,
            });
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => *resumed,
    };

    emit_lease_reclaimed_event(
        params
            .store_plan_params
            .timing_policy()
            .lease_duration_millis(),
        resumed_stage.previous_lapsed_token,
        resumed_stage.active_fencing_token,
    );
    *latest_timestamp = Some(resumed_stage.granted_at_unix_millis);

    let reclaimed_token = resumed_stage.active_fencing_token;
    let recorded_fingerprint = resumed_stage.recorded_fingerprint.composite_fingerprint();
    let recorded_deduplication = resumed_stage.recorded_deduplication.clone();
    let settled_at_unix_millis = resumed_stage
        .granted_at_unix_millis
        .max(payload.stage_key.issued_at_unix_millis());

    validate_reclaimed_stage(
        resumed_stage,
        &payload.rule_spec,
        &execution_key,
        payload.custodied_presence_form,
        expected_custody_slot_form,
        payload.fingerprint_context.as_ref(),
    )?;

    let observed_output =
        inspect_host_rule_state(registered, params, payload, principal_form).await?;

    match classify_host_observation(operation, finality_mode, observed_output.applied_status()) {
        HostObservationDecision::Contradictory {
            expected_status,
            fact_kind,
        } => {
            let settled = settle_observed_fact_record(ObservedSettleInput {
                deps,
                params,
                payload,
                fencing_token: reclaimed_token,
                recorded_fingerprint,
                recorded_deduplication,
                settled_at_unix_millis,
                finality_mode,
                observed_status: observed_output.applied_status(),
                observed_port_range: observed_output.effective_port_range(),
                fact_kind,
            })
            .await?;
            *latest_timestamp = Some(settled.settled_at_unix_millis);
            Err(FirewallReconcileError::ContradictoryObservedRuleState(
                Box::new(FirewallContradictoryStateDetail {
                    planned_operation: operation,
                    finality_mode,
                    expected_status,
                    observed_status: observed_output.applied_status(),
                    fact_kind,
                    settled_fencing_token: settled.settled_fencing_token,
                    settled_at_unix_millis: settled.settled_at_unix_millis,
                    retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
                }),
            ))
        }
        HostObservationDecision::AlreadySatisfied { target_status } => {
            let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
                rule_label: payload.rule_spec.rule_label().clone(),
                output_form: expected_output_form,
                applied_status: target_status,
                effective_port_range: observed_output.effective_port_range(),
                effective_interface_target: observed_output.effective_interface_target(),
                port_mapping_status: observed_output.port_mapping_status(),
                consent_trace_disposition: consent_trace_for_output_form(expected_output_form),
                authorizing_principal: payload.rule_spec.authorizing_principal().clone(),
                settled_fencing_token: Some(reclaimed_token),
            })
            .map_err(|err| FirewallReconcileError::PortConstruction(Box::new(err)))?;
            let _ = output
                .verify_against_input_spec(FirewallOutputVerifyParams {
                    rule_spec: &payload.rule_spec,
                    effect_mode: params.firewall_plan_params.effect_mode(),
                })
                .map_err(|err| FirewallReconcileError::PortConstruction(Box::new(err)))?;
            let settled = settle_output_products_record(OutputProductsSettleInput {
                deps,
                params,
                payload,
                fencing_token: reclaimed_token,
                recorded_fingerprint,
                recorded_deduplication,
                settled_at_unix_millis,
                expected_outcome_form,
                output: output.clone(),
            })
            .await?;
            *latest_timestamp = Some(settled.settled_at_unix_millis);
            let output_digest =
                compute_optional_output_digest(&output, payload.fingerprint_context.as_ref())?;
            Ok(ReconcileFirewallSuccessReturn {
                identifier: params.firewall_identifier,
                stage_key: execution_key,
                resolution: FirewallReconciliationResolution::ObservedOnHost {
                    output: Box::new(output),
                    reclaimed_fencing_token: settled.settled_fencing_token,
                    settled_at_unix_millis: settled.settled_at_unix_millis,
                    retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
                },
                output_digest,
            })
        }
        HostObservationDecision::NeedsReexecution => {
            reexecute_under_reclaimed_lease(ReexecuteLeaseInput {
                deps,
                registered,
                params,
                payload,
                execution_key,
                principal_form,
                finality_mode,
                reclaimed_token,
                recorded_fingerprint,
                recorded_deduplication,
                settled_at_unix_millis,
                expected_custody_slot_form,
                expected_outcome_form,
                observed_status: observed_output.applied_status(),
                observed_port_range: observed_output.effective_port_range(),
                latest_timestamp,
            })
            .await
        }
    }
}

/// Reconciles a lapsed host firewall stage lease via `idempotency-store-port` (`ResumeStageByKey` / `SettleStageOutcome`) and read-only or reclaimed `IFirewallPort::invoke`, instrumenting every call via `tracing` (`XA-03`, `SI-19`, `ST-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, SI-19, BRANCH-RECONCILE-UNREGISTERED-FIREWALL-MEMBER
/// // Contract: reconcile_firewall refuses an unregistered FirewallIdentifier ahead of store or host port calls with UnregisteredFirewallMember and Clear escalation disposition.
/// // Arrange: a Linux-only ReconcileFirewallDeps registry and ReconcileFirewallParams targeting Macos.
/// // Act: invoke reconcile_firewall and poll the returned Send future to completion.
/// // Assert: returns Err(UnregisteredFirewallMember { identifier: Macos }) classified as FirewallEscalationDisposition::Clear.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::{Future, ready};
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     SettlementOutcomeRecordVersion, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use firewall_port::declaration::{
///     FirewallActiveConsentPolicy, FirewallActivePresenceForm, FirewallConsentPolicy,
///     FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallFinalityMode,
///     FirewallIdentifier, FirewallInterfaceScope, FirewallInterfaceTarget,
///     FirewallInterfaceTargetConstructorParams, FirewallInterfaceTargetKind,
///     FirewallMemberDeclaration, FirewallMemberDeclarationConstructorParams, FirewallOperationKind,
///     FirewallPortMappingPolicy, FirewallPortRange, FirewallPortRangeConstructorParams,
///     FirewallPortSelectionMode, FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope,
///     FirewallRefusalPosture, FirewallRuleBaseForm, FirewallRuleFormDescriptor, FirewallRuleLabel,
///     FirewallRuleLabelConstructorParams, FirewallRuleSpec, FirewallRuleSpecConstructorParams,
///     FirewallStageEffectMode, FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams,
///     FirewallTransportProtocol,
/// };
/// use firewall_port::error::{
///     FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
///     FirewallPreEffectRefusalParams, FirewallReceiptSlot,
/// };
/// use firewall_port::port::{
///     FirewallPortFuture, FirewallPortParams, FirewallPortPayload, IFirewallPort,
/// };
/// use firewall_port::reconcile::{
///     FirewallEscalationDisposition, FirewallReconcileError, FirewallReconcileMember,
///     FirewallReconcileMemberParams, ReconcileFirewallDeps, ReconcileFirewallDepsConstructorParams,
///     ReconcileFirewallParams, ReconcileFirewallPayload, reconcile_firewall,
/// };
/// use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
///     IdempotencyStoreDeclarationConstructorParams, IdempotencyStoreIdentifier,
///     IdempotencyStoreOperationKind, IdempotencyStorePlanParams, LeaseDurationBounds,
///     LeaseDurationBoundsConstructorParams, MAX_LEASE_DURATION_MILLIS,
///     MAX_RETENTION_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS,
///     RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams, RetentionBounds,
///     RetentionBoundsConstructorParams,
/// };
/// use idempotency_store_port::error::{
///     IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
///     IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
/// };
/// use idempotency_store_port::port::{
///     IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
///     IdempotencyStorePortParams,
/// };
/// use protocol_products::deployment_identity::{
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// struct StubFirewallPort;
/// impl IFirewallPort for StubFirewallPort {
///     fn invoke<'a>(&'a self, _p: FirewallPortParams, _pl: FirewallPortPayload) -> FirewallPortFuture<'a> {
///         Box::pin(ready(Err(FirewallError::from_pre_effect_refusal(
///             FirewallPreEffectRefusalParams {
///                 disposition: FirewallPreEffectDisposition::ValueRefusal,
///                 detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
///                     slot: FirewallReceiptSlot::RuleSpec,
///                 },
///                 unconsumed_presence_nonce: None,
///             },
///         ))))
///     }
/// }
///
/// struct StubStorePort;
/// impl IIdempotencyStorePort for StubStorePort {
///     fn invoke<'a>(
///         &'a self,
///         _p: IdempotencyStorePortParams,
///         pl: IdempotencyStorePayload,
///     ) -> IdempotencyStoreCallFuture<'a> {
///         let op = pl.input_form.operation_kind();
///         Box::pin(ready(Err(IdempotencyStoreError::from_pre_custody_refusal(
///             PreCustodyRefusalErrorParams {
///                 disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
///                 operation_kind: op,
///                 member_identifier: Some(IdempotencyStoreIdentifier::Redb),
///                 refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
///                     identifier: IdempotencyStoreIdentifier::Redb,
///                 },
///                 unconsumed_single_use_slots: Vec::new(),
///             },
///         ))))
///     }
/// }
///
/// // Arrange
/// let port_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
///     start_port: 6_881,
///     end_port: 6_881,
/// })?;
/// let base = FirewallRuleBaseForm {
///     platform: FirewallIdentifier::Linux,
///     protocol: FirewallTransportProtocol::TcpAndUdp,
///     port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
///     interface_scope: FirewallInterfaceScope::All,
///     port_mapping: FirewallPortMappingPolicy::On,
///     privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
/// };
/// let apply_form = FirewallRuleFormDescriptor::ApplyConsentedRule {
///     base,
///     consent_policy: FirewallActiveConsentPolicy::Prompt,
/// };
/// let fw_decl = FirewallMemberDeclaration::try_new(FirewallMemberDeclarationConstructorParams {
///     identifier: FirewallIdentifier::Linux,
///     accepted_rule_forms: BTreeSet::from([
///         apply_form,
///         FirewallRuleFormDescriptor::QueryRuleState {
///             base,
///             consent_policy: FirewallConsentPolicy::Prompt,
///         },
///         FirewallRuleFormDescriptor::CompensateRule {
///             base,
///             consent_policy: FirewallConsentPolicy::Prompt,
///         },
///         FirewallRuleFormDescriptor::FinalizeProvisionalRule {
///             base,
///             consent_policy: FirewallActiveConsentPolicy::Prompt,
///         },
///     ]),
///     accepted_presence_forms: BTreeSet::from([
///         FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
///         FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
///     ]),
///     required_cross_slot_relations: BTreeSet::from([
///         FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence,
///     ]),
///     admitted_port_envelope: FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
///         start_port: 1_024,
///         end_port: 65_535,
///     })?,
///     max_explicit_range_ports: 64,
///     supported_finality_modes: BTreeSet::from([FirewallFinalityMode::Compensable]),
///     supported_crash_repetitions: BTreeSet::from([
///         FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
///         FirewallCrashRepetitionBehavior::ReadOnlySafeReplay,
///     ]),
///     refusal_posture: FirewallRefusalPosture::PreEffectRefusalOnly,
/// })?;
/// let store_decl = IdempotencyStoreDeclaration::try_new(
///     IdempotencyStoreDeclarationConstructorParams {
///         identifier: IdempotencyStoreIdentifier::Redb,
///         supported_tables: BTreeSet::from(IdempotencyRecordTableKind::ALL),
///         supported_operations: BTreeSet::from(IdempotencyStoreOperationKind::ALL),
///         supported_record_versions: BTreeSet::from(SettlementOutcomeRecordVersion::ALL),
///         lease_duration_bounds: LeaseDurationBounds::try_new(LeaseDurationBoundsConstructorParams {
///             min_millis: MIN_LEASE_DURATION_MILLIS,
///             max_millis: MAX_LEASE_DURATION_MILLIS,
///         })?,
///         retention_bounds: RetentionBounds::try_new(RetentionBoundsConstructorParams {
///             min_millis: MIN_RETENTION_DURATION_MILLIS,
///             max_millis: MAX_RETENTION_DURATION_MILLIS,
///         })?,
///         max_fingerprint_slots: 8,
///         max_single_use_custody_slots: 8,
///         max_saga_compensable_stages: 16,
///         max_scan_batch_records: 128,
///         enforces_at_rest_secret_encryption: true,
///         can_raise_post_admission_failure: true,
///     },
/// )?;
/// let deps = ReconcileFirewallDeps::try_new(ReconcileFirewallDepsConstructorParams {
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::from([(
///             IdempotencyStoreIdentifier::Redb,
///             IdempotencyStoreRegisteredMember {
///                 declaration: store_decl,
///                 port: Arc::new(StubStorePort),
///             },
///         )]),
///     },
///     firewall_members: BTreeMap::from([(
///         FirewallIdentifier::Linux,
///         FirewallReconcileMember::new(FirewallReconcileMemberParams {
///             declaration: fw_decl,
///             port: Arc::new(StubFirewallPort),
///         }),
///     )]),
/// })?;
/// let fw_plan = FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
///     operation_kind: FirewallOperationKind::ApplyRule,
///     effect_mode: FirewallStageEffectMode::IrreversibleMutation {
///         finality_mode: FirewallFinalityMode::Compensable,
///     },
///     protocol: FirewallTransportProtocol::TcpAndUdp,
///     port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
///     port_range,
///     interface_scope: FirewallInterfaceScope::All,
///     port_mapping: FirewallPortMappingPolicy::On,
///     consent_policy: FirewallConsentPolicy::Prompt,
///     privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
/// })?;
/// let store_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: "firewall.reconcile.doc".to_owned(),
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
/// let rule_spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
///     rule_label: FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
///         label: "chaintorrent.reconcile.doc".to_owned(),
///     })?,
///     rule_form: apply_form,
///     port_range,
///     interface_target: FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams {
///         target: FirewallInterfaceTargetKind::AllInterfaces,
///     })?,
///     authorizing_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///             bytes: [0x55_u8; 20],
///         }),
///     })?,
/// })?;
///
/// // Act
/// let mut fut = reconcile_firewall(
///     &deps,
///     ReconcileFirewallParams {
///         firewall_identifier: FirewallIdentifier::Macos,
///         firewall_plan_params: fw_plan,
///         store_identifier: IdempotencyStoreIdentifier::Redb,
///         store_plan_params: store_plan,
///     },
///     ReconcileFirewallPayload {
///         run_key,
///         stage_key,
///         call_started_at_unix_millis: 1_700_000_006_000,
///         rule_spec,
///         custodied_presence_form: FirewallActivePresenceForm::SingleUsePresenceNonce32,
///         expected_fingerprint: None,
///         fingerprint_context: None,
///     },
/// );
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match Pin::as_mut(&mut fut).poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => return Err("reconcile future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(FirewallReconcileError::UnregisteredFirewallMember {
///         identifier: FirewallIdentifier::Macos,
///     })
/// );
/// if let Err(err) = outcome {
///     assert_eq!(err.escalation_disposition(), FirewallEscalationDisposition::Clear);
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn reconcile_firewall<'a>(
    deps: &'a ReconcileFirewallDeps,
    params: ReconcileFirewallParams,
    payload: ReconcileFirewallPayload,
) -> ReconcileFirewallFuture<'a> {
    let span = build_reconcile_span(ReconcileSpanInput {
        run_key: payload.run_key,
        stage_namespace: params.store_plan_params.namespace().as_str(),
        stage_operation: params.firewall_plan_params.operation_kind(),
        stage_key: payload.stage_key,
        firewall_member: params.firewall_identifier,
        store_member: params.store_identifier,
    });
    Box::pin(
        async move {
            let mut latest_timestamp: Option<u64> = None;
            let result = run_reconcile_inner(deps, &params, &payload, &mut latest_timestamp).await;
            let duration_millis = latest_timestamp.map_or(0_u64, |ts| {
                ts.saturating_sub(payload.call_started_at_unix_millis)
            });
            match &result {
                Ok(success) => emit_reconcile_success_event(success, duration_millis),
                Err(error) => emit_reconcile_error_event(
                    params.firewall_identifier,
                    params.store_identifier,
                    error,
                    duration_millis,
                ),
            }
            result
        }
        .instrument(span),
    )
}
