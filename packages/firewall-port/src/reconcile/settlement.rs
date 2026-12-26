//! Host `QueryRule` inspection, output-digest computation, and fenced `SettleStageOutcome` helpers for [`super::dispatch`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, FencingToken, IdempotencyScopeKind, InputFingerprint,
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreOperationKind, MultiUseOutputCustodyMode,
    ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration,
    ServiceDeduplicationIdentity, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    SettleStageOutcomeRequest,
};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, PrincipalIdReceiptParams};

use crate::declaration::{
    FirewallFinalityMode, FirewallOperationKind, FirewallPortRange,
    FirewallPresenceSlotFormDescriptor, FirewallRuleAppliedStatus, FirewallRuleFormDescriptor,
    FirewallRuleSpec, FirewallRuleSpecConstructorParams, FirewallStageEffectMode,
    FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams,
};
use crate::port::{
    FIREWALL_RULE_OUTCOME_SLOT_INDEX, FirewallInput, FirewallInputParts,
    FirewallInvocationEnvelope, FirewallOutput, FirewallOutputDigestParams,
    FirewallOutputVerifyParams, FirewallPortParams, FirewallPortPayload,
    FirewallStandardPortParams,
};

use super::interface::{
    BoxedStageOutcomeSettledReturn, BoxedStageResumedOrReplayReturn,
    FIREWALL_RECONCILE_QUERY_CHILD_LABEL, FirewallObservedFactEncodeParams, FirewallReconcileError,
    FirewallReconcileFingerprintContext, FirewallReconcileMember, FirewallSettledOutcomeSlot,
    FirewallSettledOutcomeSlotConstructorParams, InspectHostRuleStateReturn,
    OptionalOutputDigestReturn, ReconcileFirewallDeps, ReconcileFirewallParams,
    ReconcileFirewallPayload,
};

const fn store_output_operation(output: &IdempotencyStoreOutput) -> IdempotencyStoreOperationKind {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(_) => {
            IdempotencyStoreOperationKind::AcquireStageLease
        }
        IdempotencyStoreOutput::StageResumedOrReplay(_) => {
            IdempotencyStoreOperationKind::ResumeStageByKey
        }
        IdempotencyStoreOutput::StageLeaseRenewed(_) => {
            IdempotencyStoreOperationKind::RenewStageLease
        }
        IdempotencyStoreOutput::StageOutcomeSettled(_) => {
            IdempotencyStoreOperationKind::SettleStageOutcome
        }
        IdempotencyStoreOutput::SingleUseOutputsClaimed(_) => {
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs
        }
        IdempotencyStoreOutput::SagaRunCheckpointed(_) => {
            IdempotencyStoreOperationKind::CheckpointSagaRun
        }
        IdempotencyStoreOutput::LapsedRecordsListed(_) => {
            IdempotencyStoreOperationKind::ListLapsedRecords
        }
        IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            IdempotencyStoreOperationKind::PurgeExpiredRecords
        }
    }
}

pub(super) fn outcome_slot_declaration() -> OutcomeOutputSlotDeclaration {
    OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: FIREWALL_RULE_OUTCOME_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    })
}

pub(super) fn compute_optional_output_digest(
    output: &FirewallOutput,
    fp_ctx: Option<&FirewallReconcileFingerprintContext>,
) -> OptionalOutputDigestReturn {
    match fp_ctx {
        None => Ok(None),
        Some(ctx) => output
            .keyed_digest(FirewallOutputDigestParams {
                secret: ctx.secret(),
                digest_key: ctx.digest_key(),
                context: ctx.customization(),
            })
            .map(Some)
            .map_err(|err| FirewallReconcileError::PortConstruction(Box::new(err))),
    }
}

pub(super) struct OutputProductsSettleInput<'a> {
    pub(super) deps: &'a ReconcileFirewallDeps,
    pub(super) params: &'a ReconcileFirewallParams,
    pub(super) payload: &'a ReconcileFirewallPayload,
    pub(super) fencing_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) settled_at_unix_millis: u64,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) output: FirewallOutput,
}

pub(super) async fn settle_output_products_record(
    input: OutputProductsSettleInput<'_>,
) -> BoxedStageOutcomeSettledReturn {
    let encoded =
        FirewallSettledOutcomeSlot::try_new(FirewallSettledOutcomeSlotConstructorParams {
            output: input.output,
        })
        .map_err(FirewallReconcileError::OutcomeCodec)?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: input.fencing_token,
        settled_at_unix_millis: input.settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![encoded.into_slot()],
        },
    })
    .map_err(FirewallReconcileError::IdempotencyPrimitive)?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: input.params.store_plan_params.namespace().clone(),
            stage_key: input.payload.stage_key,
            input_fingerprint: input.recorded_fingerprint,
            deduplication_identity: input.recorded_deduplication,
            envelope,
            output_slot_declarations: vec![outcome_slot_declaration()],
        })
        .map_err(|err| FirewallReconcileError::IdempotencyStoreDeclaration(Box::new(err)))?;
    commit_stage_settlement(SettleOutcomeCallInput {
        deps: input.deps,
        params: input.params,
        run_key: input.payload.run_key,
        stage_key: input.payload.stage_key,
        call_started_at_unix_millis: input.payload.call_started_at_unix_millis,
        fencing_token: input.fencing_token,
        outcome_record,
        outcome_form: input.expected_outcome_form,
        observed_fact_kind: None,
    })
    .await
}

pub(super) struct SettleOutcomeCallInput<'a> {
    pub(super) deps: &'a ReconcileFirewallDeps,
    pub(super) params: &'a ReconcileFirewallParams,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) fencing_token: FencingToken,
    pub(super) outcome_record: IdempotencyOutcomeRecord,
    pub(super) outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) observed_fact_kind: Option<ObservedSettlementFactKind>,
}

pub(super) fn expect_resumed_or_replay(
    output: IdempotencyStoreOutput,
) -> BoxedStageResumedOrReplayReturn {
    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => Ok(resp),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(FirewallReconcileError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: store_output_operation(&other),
            })
        }
    }
}

pub(super) fn expect_stage_outcome_settled(
    output: IdempotencyStoreOutput,
) -> BoxedStageOutcomeSettledReturn {
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(settled),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(FirewallReconcileError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: store_output_operation(&other),
            })
        }
    }
}

pub(super) async fn commit_stage_settlement(
    input: SettleOutcomeCallInput<'_>,
) -> BoxedStageOutcomeSettledReturn {
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: input.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: input.outcome_form,
        observed_fact_kind: input.observed_fact_kind,
    };
    let input_form = operation_slots.to_input_form();
    let store_out = call_idempotency_store(
        input.deps.idempotency_store(),
        IdempotencyStoreCallParams {
            identifier: input.params.store_identifier,
            plan_params: input.params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: input.run_key,
                call_started_at_unix_millis: input.call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: input.fencing_token,
                        outcome_record: input.outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| FirewallReconcileError::IdempotencyStore(Box::new(err)))?;
    expect_stage_outcome_settled(store_out)
}

pub(super) struct ObservedSettleInput<'a> {
    pub(super) deps: &'a ReconcileFirewallDeps,
    pub(super) params: &'a ReconcileFirewallParams,
    pub(super) payload: &'a ReconcileFirewallPayload,
    pub(super) fencing_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) settled_at_unix_millis: u64,
    pub(super) finality_mode: FirewallFinalityMode,
    pub(super) observed_status: FirewallRuleAppliedStatus,
    pub(super) observed_port_range: FirewallPortRange,
    pub(super) fact_kind: ObservedSettlementFactKind,
}

pub(super) async fn settle_observed_fact_record(
    input: ObservedSettleInput<'_>,
) -> BoxedStageOutcomeSettledReturn {
    let observed_fact_bytes =
        FirewallSettledOutcomeSlot::encode_observed_fact(FirewallObservedFactEncodeParams {
            planned_operation: input.params.firewall_plan_params.operation_kind(),
            finality_mode: input.finality_mode,
            observed_status: input.observed_status,
            port_range: input.observed_port_range,
            rule_label: input.payload.rule_spec.rule_label().clone(),
        })
        .map_err(FirewallReconcileError::OutcomeCodec)?;
    let observed = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind: input.fact_kind,
        observed_at_unix_millis: input.settled_at_unix_millis,
        observed_fact_bytes,
    })
    .map_err(FirewallReconcileError::IdempotencyPrimitive)?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: input.fencing_token,
        settled_at_unix_millis: input.settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observed),
    })
    .map_err(FirewallReconcileError::IdempotencyPrimitive)?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: input.params.store_plan_params.namespace().clone(),
            stage_key: input.payload.stage_key,
            input_fingerprint: input.recorded_fingerprint,
            deduplication_identity: input.recorded_deduplication,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|err| FirewallReconcileError::IdempotencyStoreDeclaration(Box::new(err)))?;
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(input.fact_kind),
        },
    );
    commit_stage_settlement(SettleOutcomeCallInput {
        deps: input.deps,
        params: input.params,
        run_key: input.payload.run_key,
        stage_key: input.payload.stage_key,
        call_started_at_unix_millis: input.payload.call_started_at_unix_millis,
        fencing_token: input.fencing_token,
        outcome_record,
        outcome_form,
        observed_fact_kind: Some(input.fact_kind),
    })
    .await
}

pub(super) async fn inspect_host_rule_state(
    registered: &FirewallReconcileMember,
    params: &ReconcileFirewallParams,
    payload: &ReconcileFirewallPayload,
    principal_form: PrincipalIdFormDescriptor,
) -> InspectHostRuleStateReturn {
    let required_query_form = FirewallRuleFormDescriptor::QueryRuleState {
        base: payload.rule_spec.rule_form().base(),
        consent_policy: payload.rule_spec.rule_form().consent_policy(),
    };
    if !registered
        .declaration()
        .accepted_rule_forms()
        .contains(&required_query_form)
        || !registered
            .declaration()
            .accepted_presence_forms()
            .contains(&FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery)
    {
        return Err(FirewallReconcileError::QueryFormUnsupportedByMember {
            identifier: params.firewall_identifier,
            required_query_form,
        });
    }
    let query_plan = FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
        operation_kind: FirewallOperationKind::QueryRule,
        effect_mode: FirewallStageEffectMode::ReadOnlyInspection,
        protocol: params.firewall_plan_params.protocol(),
        port_selection_mode: params.firewall_plan_params.port_selection_mode(),
        port_range: params.firewall_plan_params.port_range(),
        interface_scope: params.firewall_plan_params.interface_scope(),
        port_mapping: params.firewall_plan_params.port_mapping(),
        consent_policy: params.firewall_plan_params.consent_policy(),
        privilege_scope: params.firewall_plan_params.privilege_scope(),
    })
    .map_err(|err| FirewallReconcileError::Declaration(Box::new(err)))?;
    let query_spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
        rule_label: payload.rule_spec.rule_label().clone(),
        rule_form: required_query_form,
        port_range: payload.rule_spec.port_range(),
        interface_target: payload.rule_spec.interface_target(),
        authorizing_principal: payload.rule_spec.authorizing_principal().clone(),
    })
    .map_err(|err| FirewallReconcileError::Declaration(Box::new(err)))?;
    let query_key = payload
        .stage_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: FIREWALL_RECONCILE_QUERY_CHILD_LABEL,
            issued_at_unix_millis: payload
                .call_started_at_unix_millis
                .max(payload.stage_key.issued_at_unix_millis()),
        })
        .map_err(FirewallReconcileError::IdempotencyPrimitive)?;
    let observed_output = registered
        .port_ref()
        .invoke(
            FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                plan_params: query_plan,
            }),
            FirewallPortPayload {
                idempotency_key: query_key,
                envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                    FirewallInputParts {
                        rule_spec: query_spec.clone(),
                        presence_authorization: None,
                    },
                )),
            },
        )
        .await
        .map_err(FirewallReconcileError::FirewallQuery)?;
    let _ = observed_output
        .authorizing_principal()
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal_form,
        })
        .map_err(|err| FirewallReconcileError::DeploymentIdentity(Box::new(err)))?;
    let _ = observed_output
        .verify_against_input_spec(FirewallOutputVerifyParams {
            rule_spec: &query_spec,
            effect_mode: FirewallStageEffectMode::ReadOnlyInspection,
        })
        .map_err(|err| FirewallReconcileError::PortConstruction(Box::new(err)))?;
    Ok(observed_output)
}

pub(super) struct ReexecuteLeaseInput<'a> {
    pub(super) deps: &'a ReconcileFirewallDeps,
    pub(super) registered: &'a FirewallReconcileMember,
    pub(super) params: &'a ReconcileFirewallParams,
    pub(super) payload: &'a ReconcileFirewallPayload,
    pub(super) execution_key:
        boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey,
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) finality_mode: FirewallFinalityMode,
    pub(super) reclaimed_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) settled_at_unix_millis: u64,
    pub(super) expected_custody_slot_form:
        idempotency_store_port::declaration::SingleUseCustodySlotForm,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) observed_status: FirewallRuleAppliedStatus,
    pub(super) observed_port_range: FirewallPortRange,
}

pub(super) async fn reexecute_under_reclaimed_lease(
    input: ReexecuteLeaseInput<'_>,
) -> super::interface::ReconcileFirewallReturn {
    let reexec_params = crate::port::FirewallPortParams::try_new(
        crate::port::FirewallPortParamsConstructorParams {
            plan_params: input.params.firewall_plan_params,
            lease_context: crate::port::FirewallPortLeaseContext::ReclaimedLease {
                fencing_token: input.reclaimed_token,
            },
        },
    )
    .map_err(|err| FirewallReconcileError::PortConstruction(Box::new(err)))?;
    let reexec_result = input
        .registered
        .port_ref()
        .invoke(
            reexec_params,
            FirewallPortPayload {
                idempotency_key: input.payload.stage_key,
                envelope: FirewallInvocationEnvelope::ResumeByKey,
            },
        )
        .await;
    match reexec_result {
        Err(port_error) => match port_error.disposition() {
            crate::error::FirewallDisposition::ValueRefusal => {
                let settled = settle_observed_fact_record(ObservedSettleInput {
                    deps: input.deps,
                    params: input.params,
                    payload: input.payload,
                    fencing_token: input.reclaimed_token,
                    recorded_fingerprint: input.recorded_fingerprint,
                    recorded_deduplication: input.recorded_deduplication,
                    settled_at_unix_millis: input.settled_at_unix_millis,
                    finality_mode: input.finality_mode,
                    observed_status: input.observed_status,
                    observed_port_range: input.observed_port_range,
                    fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                })
                .await?;
                let recovered_nonce = super::reclaim_validation::rehydrate_released_presence_nonce(
                    settled.released_unconsumed_inputs,
                    input.payload.custodied_presence_form,
                    input.expected_custody_slot_form,
                )?;
                let reattached =
                    super::reclaim_validation::reattach_presence_nonce(port_error, recovered_nonce);
                Err(FirewallReconcileError::DefinitiveRefusalSettled(Box::new(
                    super::interface::FirewallSettledPortFailure {
                        port_error: reattached,
                        observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                        settled_fencing_token: settled.settled_fencing_token,
                        settled_at_unix_millis: settled.settled_at_unix_millis,
                        retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
                    },
                )))
            }
            crate::error::FirewallDisposition::SettledPostEffectFailure => {
                let settled = settle_observed_fact_record(ObservedSettleInput {
                    deps: input.deps,
                    params: input.params,
                    payload: input.payload,
                    fencing_token: input.reclaimed_token,
                    recorded_fingerprint: input.recorded_fingerprint,
                    recorded_deduplication: input.recorded_deduplication,
                    settled_at_unix_millis: input.settled_at_unix_millis,
                    finality_mode: input.finality_mode,
                    observed_status: input.observed_status,
                    observed_port_range: input.observed_port_range,
                    fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                })
                .await?;
                Err(FirewallReconcileError::PostEffectFailureSettled(Box::new(
                    super::interface::FirewallSettledPortFailure {
                        port_error,
                        observed_fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                        settled_fencing_token: settled.settled_fencing_token,
                        settled_at_unix_millis: settled.settled_at_unix_millis,
                        retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
                    },
                )))
            }
            crate::error::FirewallDisposition::PreEffectFailure => {
                Err(FirewallReconcileError::UnsettledPortFailure(Box::new(
                    super::interface::FirewallUnsettledPortFailure {
                        port_error,
                        reclaimed_fencing_token: input.reclaimed_token,
                        escalation_disposition:
                            super::interface::FirewallEscalationDisposition::RetryAfterLapse,
                    },
                )))
            }
            crate::error::FirewallDisposition::AmbiguousInFlightFailure => {
                Err(FirewallReconcileError::UnsettledPortFailure(Box::new(
                    super::interface::FirewallUnsettledPortFailure {
                        port_error,
                        reclaimed_fencing_token: input.reclaimed_token,
                        escalation_disposition:
                            super::interface::FirewallEscalationDisposition::EscalateToOperator,
                    },
                )))
            }
        },
        Ok(reexecuted_output) => {
            if reexecuted_output.settled_fencing_token() != Some(input.reclaimed_token) {
                return Err(FirewallReconcileError::SettledFencingTokenMismatch {
                    expected_token: input.reclaimed_token,
                    actual_token: reexecuted_output.settled_fencing_token(),
                });
            }
            let _ = reexecuted_output
                .authorizing_principal()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: input.principal_form,
                })
                .map_err(|err| FirewallReconcileError::DeploymentIdentity(Box::new(err)))?;
            let _ = reexecuted_output
                .verify_against_input_spec(FirewallOutputVerifyParams {
                    rule_spec: &input.payload.rule_spec,
                    effect_mode: input.params.firewall_plan_params.effect_mode(),
                })
                .map_err(|err| FirewallReconcileError::PortConstruction(Box::new(err)))?;
            let settled = settle_output_products_record(OutputProductsSettleInput {
                deps: input.deps,
                params: input.params,
                payload: input.payload,
                fencing_token: input.reclaimed_token,
                recorded_fingerprint: input.recorded_fingerprint,
                recorded_deduplication: input.recorded_deduplication,
                settled_at_unix_millis: input.settled_at_unix_millis,
                expected_outcome_form: input.expected_outcome_form,
                output: reexecuted_output.clone(),
            })
            .await?;
            let output_digest = compute_optional_output_digest(
                &reexecuted_output,
                input.payload.fingerprint_context.as_ref(),
            )?;
            Ok(super::interface::ReconcileFirewallSuccessReturn {
                identifier: input.params.firewall_identifier,
                stage_key: input.execution_key,
                resolution:
                    super::interface::FirewallReconciliationResolution::ReexecutedUnderLease {
                        output: Box::new(reexecuted_output),
                        reclaimed_fencing_token: settled.settled_fencing_token,
                        settled_at_unix_millis: settled.settled_at_unix_millis,
                        retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
                    },
                output_digest,
            })
        }
    }
}
