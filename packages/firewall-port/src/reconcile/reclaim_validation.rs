//! Reclaimed-stage validation, host-observation classification, single-use custody rehydration, and nonce reattachment helpers for [`super::dispatch`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, MIN_ISSUED_AT_UNIX_MILLIS, ObservedSettlementFactKind,
    StageIdempotencyKeyNarrowing,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitParams,
};
use idempotency_store_port::declaration::{
    ServiceDeduplicationIdentity, ServiceDeduplicationIdentityConstructorParams,
    SingleUseCustodySlotForm, SingleUseCustodyValue,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use idempotency_store_port::port::ResumedInFlightStage;
use protocol_products::deployment_identity::PrincipalIdReceiptParams;

use crate::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, admit_firewall_composition,
};
use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallActivePresenceForm, FirewallFinalityMode,
    FirewallInputFingerprintParams, FirewallInputForms, FirewallInterfaceTargetKind,
    FirewallOperationKind, FirewallOutputFormDescriptor, FirewallPortSelectionMode,
    FirewallPresenceNonce, FirewallPresenceNonceConstructorParams, FirewallRuleAppliedStatus,
    FirewallRuleSpec, FirewallStageEffectMode,
};
use crate::error::{
    FirewallDisposition, FirewallError, FirewallErrorCause, FirewallPreEffectDisposition,
    FirewallPreEffectMemberParams, FirewallPreEffectRefusalParams, FirewallRefusalDetailNarrowing,
    FirewallReplayedFailureParams,
};
use crate::port::FirewallConsentTraceDisposition;

use super::interface::{
    AdmittedReconcilePreconditions, AdmittedReconcilePreconditionsReturn,
    FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX, FirewallFingerprintMismatchDetail,
    FirewallReconcileError, FirewallReconcileFingerprintContext, FirewallRuleSpecMismatchDetail,
    InternalUnitReturn, ReconcileFirewallDeps, ReconcileFirewallParams, ReconcileFirewallPayload,
    RehydratePresenceNonceReturn,
};

pub(super) fn admit_reconcile_preconditions<'a>(
    deps: &'a ReconcileFirewallDeps,
    params: &ReconcileFirewallParams,
    payload: &ReconcileFirewallPayload,
) -> AdmittedReconcilePreconditionsReturn<'a> {
    let Some(registered) = deps.firewall_member(params.firewall_identifier) else {
        return Err(FirewallReconcileError::UnregisteredFirewallMember {
            identifier: params.firewall_identifier,
        });
    };
    let FirewallStageEffectMode::IrreversibleMutation { finality_mode } =
        params.firewall_plan_params.effect_mode()
    else {
        return Err(FirewallReconcileError::ReadOnlyStageCannotReconcile {
            operation: params.firewall_plan_params.operation_kind(),
        });
    };
    if payload.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(FirewallReconcileError::ZeroCallStartTimestamp);
    }
    let execution_key = match payload.stage_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::SagaRun(stage_key) => {
            return Err(FirewallReconcileError::SagaRunKeyNotStageExecution { stage_key });
        }
        StageIdempotencyKeyNarrowing::Execution(key) => key,
    };
    let operation = params.firewall_plan_params.operation_kind();
    if !operation.admits_execution_scope(execution_key.execution_scope_kind()) {
        return Err(FirewallReconcileError::IncompatibleExecutionScope {
            operation,
            scope: execution_key.execution_scope_kind(),
        });
    }

    let principal_form = payload.rule_spec.authorizing_principal().form_descriptor();
    let expected_rule_form = params
        .firewall_plan_params
        .expected_rule_form(params.firewall_identifier, principal_form);
    let actual_rule_form = payload.rule_spec.rule_form();
    let planned_range = params.firewall_plan_params.port_range();
    let spec_range = payload.rule_spec.port_range();
    let range_matches = match params.firewall_plan_params.port_selection_mode() {
        FirewallPortSelectionMode::Random => spec_range.is_within(planned_range),
        FirewallPortSelectionMode::ExplicitPort | FirewallPortSelectionMode::ExplicitRange => {
            spec_range == planned_range
        }
    };
    if actual_rule_form != expected_rule_form || !range_matches {
        return Err(FirewallReconcileError::RuleSpecPlanMismatch(Box::new(
            FirewallRuleSpecMismatchDetail {
                expected_form: expected_rule_form,
                actual_form: actual_rule_form,
                planned_range,
                spec_range,
            },
        )));
    }
    let _ = payload
        .rule_spec
        .authorizing_principal()
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal_form,
        })
        .map_err(|err| FirewallReconcileError::DeploymentIdentity(Box::new(err)))?;

    let required_reachability = match payload.rule_spec.interface_target().kind() {
        FirewallInterfaceTargetKind::AllInterfaces
        | FirewallInterfaceTargetKind::LoopbackOnly
        | FirewallInterfaceTargetKind::LocalNetworkOnly
        | FirewallInterfaceTargetKind::GlobalUnicastOnly => None,
        FirewallInterfaceTargetKind::SpecificIpv4(ep) => Some(ep.reachability()),
        FirewallInterfaceTargetKind::SpecificIpv6(ep) => Some(ep.reachability()),
    };
    let accepted = admit_firewall_composition(
        &FirewallAcceptanceDeps,
        FirewallAcceptanceParams {
            declaration: registered.declaration().clone(),
            plan_params: params.firewall_plan_params,
            check_mode: FirewallAcceptanceMode::ReceiptCheck,
            required_reachability,
        },
        FirewallAcceptancePayload {
            input_forms: FirewallInputForms {
                rule_spec: actual_rule_form,
                presence_authorization: payload.custodied_presence_form.into_slot_form(),
            },
            expected_principal_form: Some(principal_form),
            presence_single_use_form: Some(
                payload.custodied_presence_form.single_use_form_descriptor(),
            ),
            execution_scope: Some(execution_key.execution_scope_kind()),
        },
    )
    .map_err(|err| FirewallReconcileError::FirewallComposition(Box::new(err)))?;

    Ok(AdmittedReconcilePreconditions {
        registered,
        operation,
        finality_mode,
        execution_key,
        principal_form,
        expected_output_form: accepted.rule_outcome_form,
    })
}

pub(super) enum HostObservationDecision {
    Contradictory {
        expected_status: FirewallRuleAppliedStatus,
        fact_kind: ObservedSettlementFactKind,
    },
    AlreadySatisfied {
        target_status: FirewallRuleAppliedStatus,
    },
    NeedsReexecution,
}

pub(super) const fn classify_host_observation(
    operation: FirewallOperationKind,
    finality_mode: FirewallFinalityMode,
    observed_status: FirewallRuleAppliedStatus,
) -> HostObservationDecision {
    match (operation, finality_mode, observed_status) {
        (
            FirewallOperationKind::ApplyRule,
            FirewallFinalityMode::Compensable,
            FirewallRuleAppliedStatus::CommittedActive,
        ) => HostObservationDecision::Contradictory {
            expected_status: FirewallRuleAppliedStatus::Provisional,
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
        },
        (
            FirewallOperationKind::FinalizeRule,
            FirewallFinalityMode::Compensable,
            FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved,
        )
        | (
            FirewallOperationKind::FinalizeRule,
            FirewallFinalityMode::Resumable,
            FirewallRuleAppliedStatus::Absent
            | FirewallRuleAppliedStatus::Provisional
            | FirewallRuleAppliedStatus::CommittedActive
            | FirewallRuleAppliedStatus::CompensatedRemoved,
        )
        | (
            FirewallOperationKind::QueryRule,
            FirewallFinalityMode::Compensable | FirewallFinalityMode::Resumable,
            FirewallRuleAppliedStatus::Absent
            | FirewallRuleAppliedStatus::Provisional
            | FirewallRuleAppliedStatus::CommittedActive
            | FirewallRuleAppliedStatus::CompensatedRemoved,
        ) => HostObservationDecision::Contradictory {
            expected_status: FirewallRuleAppliedStatus::CommittedActive,
            fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
        },
        (
            FirewallOperationKind::ApplyRule,
            FirewallFinalityMode::Compensable,
            FirewallRuleAppliedStatus::Provisional,
        ) => HostObservationDecision::AlreadySatisfied {
            target_status: FirewallRuleAppliedStatus::Provisional,
        },
        (
            FirewallOperationKind::ApplyRule,
            FirewallFinalityMode::Resumable,
            FirewallRuleAppliedStatus::CommittedActive,
        )
        | (
            FirewallOperationKind::FinalizeRule,
            FirewallFinalityMode::Compensable,
            FirewallRuleAppliedStatus::CommittedActive,
        ) => HostObservationDecision::AlreadySatisfied {
            target_status: FirewallRuleAppliedStatus::CommittedActive,
        },
        (
            FirewallOperationKind::CompensateRule,
            FirewallFinalityMode::Compensable | FirewallFinalityMode::Resumable,
            FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved,
        ) => HostObservationDecision::AlreadySatisfied {
            target_status: FirewallRuleAppliedStatus::CompensatedRemoved,
        },
        (
            FirewallOperationKind::ApplyRule,
            FirewallFinalityMode::Compensable,
            FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved,
        )
        | (
            FirewallOperationKind::ApplyRule,
            FirewallFinalityMode::Resumable,
            FirewallRuleAppliedStatus::Absent
            | FirewallRuleAppliedStatus::Provisional
            | FirewallRuleAppliedStatus::CompensatedRemoved,
        )
        | (
            FirewallOperationKind::FinalizeRule,
            FirewallFinalityMode::Compensable,
            FirewallRuleAppliedStatus::Provisional,
        )
        | (
            FirewallOperationKind::CompensateRule,
            FirewallFinalityMode::Compensable | FirewallFinalityMode::Resumable,
            FirewallRuleAppliedStatus::Provisional | FirewallRuleAppliedStatus::CommittedActive,
        ) => HostObservationDecision::NeedsReexecution,
    }
}

pub(super) const fn consent_trace_for_output_form(
    output_form: FirewallOutputFormDescriptor,
) -> FirewallConsentTraceDisposition {
    match output_form {
        FirewallOutputFormDescriptor::ProvisionalRuleApplied {
            consent_policy: FirewallActiveConsentPolicy::Prompt,
            ..
        }
        | FirewallOutputFormDescriptor::CommittedRuleActive {
            consent_policy: FirewallActiveConsentPolicy::Prompt,
            ..
        } => FirewallConsentTraceDisposition::PromptShownAndApproved,
        FirewallOutputFormDescriptor::ProvisionalRuleApplied {
            consent_policy: FirewallActiveConsentPolicy::PreConsented,
            ..
        }
        | FirewallOutputFormDescriptor::CommittedRuleActive {
            consent_policy: FirewallActiveConsentPolicy::PreConsented,
            ..
        } => FirewallConsentTraceDisposition::PreConsentedApplied,
        FirewallOutputFormDescriptor::ObservedRuleStatus { .. } => {
            FirewallConsentTraceDisposition::ReadOnlyNoPrompt
        }
        FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. } => {
            FirewallConsentTraceDisposition::CompensationNoPrompt
        }
    }
}

pub(super) fn validate_reclaimed_stage(
    resumed: ResumedInFlightStage,
    rule_spec: &FirewallRuleSpec,
    execution_key: &ExecutionStageIdempotencyKey,
    custodied_presence_form: FirewallActivePresenceForm,
    expected_custody_slot_form: SingleUseCustodySlotForm,
    fp_ctx: Option<&FirewallReconcileFingerprintContext>,
) -> InternalUnitReturn {
    if resumed.active_fencing_token <= resumed.previous_lapsed_token {
        return Err(FirewallReconcileError::NonMonotonicReclaimedToken {
            previous_lapsed_token: resumed.previous_lapsed_token,
            active_fencing_token: resumed.active_fencing_token,
        });
    }
    let expected_dedup = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource {
            resource_label: rule_spec.rule_label().as_str().to_owned(),
        },
    )
    .map_err(|err| FirewallReconcileError::IdempotencyStoreDeclaration(Box::new(err)))?;
    if let Some(ref recorded_dedup) = resumed.recorded_deduplication
        && recorded_dedup != &expected_dedup
    {
        return Err(FirewallReconcileError::RecordedDeduplicationMismatch {
            expected_rule_label: rule_spec.rule_label().clone(),
        });
    }

    let mut slots = resumed.in_flight_custody_slots;
    if slots.len() != 1 {
        return Err(FirewallReconcileError::InvalidCustodiedPresenceSlots {
            actual_slot_count: slots.len(),
        });
    }
    let slot = slots.remove(0);
    if slot.slot_index() != FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX {
        return Err(FirewallReconcileError::CustodiedSlotIndexMismatch {
            actual_slot_index: slot.slot_index(),
        });
    }
    if slot.slot_form() != expected_custody_slot_form {
        return Err(FirewallReconcileError::CustodiedSlotFormMismatch {
            expected_form: expected_custody_slot_form,
            actual_form: slot.slot_form(),
        });
    }
    let raw_wrapper = match slot.into_value() {
        SingleUseCustodyValue::RawWrapper(wrapper) => wrapper,
        SingleUseCustodyValue::DeploymentAllocation(p) => {
            return Err(FirewallReconcileError::CustodiedSlotFormMismatch {
                expected_form: expected_custody_slot_form,
                actual_form: SingleUseCustodySlotForm::DeploymentAllocation(p.form_descriptor()),
            });
        }
        SingleUseCustodyValue::IssuanceSecret(p) => {
            return Err(FirewallReconcileError::CustodiedSlotFormMismatch {
                expected_form: expected_custody_slot_form,
                actual_form: SingleUseCustodySlotForm::IssuanceSecret(p.form_descriptor()),
            });
        }
        SingleUseCustodyValue::SignedIntent(p) => {
            return Err(FirewallReconcileError::CustodiedSlotFormMismatch {
                expected_form: expected_custody_slot_form,
                actual_form: SingleUseCustodySlotForm::SignedIntent(p.form_descriptor()),
            });
        }
        SingleUseCustodyValue::ClaimVoucher(p) => {
            return Err(FirewallReconcileError::CustodiedSlotFormMismatch {
                expected_form: expected_custody_slot_form,
                actual_form: SingleUseCustodySlotForm::ClaimVoucher(p.form_descriptor()),
            });
        }
    };
    let inspected_bytes = raw_wrapper
        .inspect_for_receipt(ReceiptInspectionParams {
            accepted_form: custodied_presence_form.single_use_form_descriptor(),
        })
        .map_err(FirewallReconcileError::SingleUseWrapper)?
        .to_vec();
    let presence_nonce = FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
        slot_form: custodied_presence_form.into_slot_form(),
        nonce_bytes: inspected_bytes,
    })
    .map_err(|err| FirewallReconcileError::Declaration(Box::new(err)))?;
    if let Some(ctx) = fp_ctx {
        let computed = rule_spec
            .input_fingerprint(FirewallInputFingerprintParams {
                secret: ctx.secret(),
                digest_key: ctx.digest_key(),
                customization: ctx.customization(),
                execution_key,
                presence_nonce: Some(&presence_nonce),
            })
            .map_err(|err| FirewallReconcileError::Declaration(Box::new(err)))?;
        let recorded = resumed.recorded_fingerprint.composite_fingerprint();
        if recorded.verify_matches(&computed).is_err() {
            return Err(FirewallReconcileError::RecordedFingerprintMismatch(
                Box::new(FirewallFingerprintMismatchDetail { recorded, computed }),
            ));
        }
    }
    Ok(())
}

pub(super) fn rehydrate_released_presence_nonce(
    released: RecoveredSingleUseInputs,
    custodied_presence_form: FirewallActivePresenceForm,
    expected_custody_slot_form: SingleUseCustodySlotForm,
) -> RehydratePresenceNonceReturn {
    let total_count = released
        .raw_wrappers
        .len()
        .saturating_add(released.deployment_allocations.len())
        .saturating_add(released.issuance_secrets.len())
        .saturating_add(released.signed_intents.len())
        .saturating_add(released.claim_vouchers.len());
    if total_count != 1 || released.raw_wrappers.len() != 1 {
        return Err(FirewallReconcileError::InvalidCustodiedPresenceSlots {
            actual_slot_count: total_count,
        });
    }
    let mut raw_wrappers = released.raw_wrappers;
    let raw_slot = raw_wrappers.remove(0);
    if raw_slot.slot_index != FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX {
        return Err(FirewallReconcileError::CustodiedSlotIndexMismatch {
            actual_slot_index: raw_slot.slot_index,
        });
    }
    let actual_form = SingleUseCustodySlotForm::RawWrapper(raw_slot.slot_form);
    if actual_form != expected_custody_slot_form {
        return Err(FirewallReconcileError::CustodiedSlotFormMismatch {
            expected_form: expected_custody_slot_form,
            actual_form,
        });
    }
    let nonce_bytes = raw_slot
        .wrapper
        .expose_for_custody()
        .map_err(FirewallReconcileError::SingleUseWrapper)?
        .to_vec();
    let _receipt = raw_slot
        .wrapper
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .map_err(|commit_err| FirewallReconcileError::SingleUseWrapper(commit_err.reason))?;
    FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
        slot_form: custodied_presence_form.into_slot_form(),
        nonce_bytes,
    })
    .map_err(|err| FirewallReconcileError::Declaration(Box::new(err)))
}

pub(super) fn reattach_presence_nonce(
    port_error: FirewallError,
    recovered_nonce: FirewallPresenceNonce,
) -> FirewallError {
    let parts = port_error.into_parts();
    match parts.cause {
        FirewallErrorCause::MemberSource(member_source) => {
            FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                disposition: FirewallPreEffectDisposition::ValueRefusal,
                member_source,
                unconsumed_presence_nonce: Some(recovered_nonce),
            })
        }
        FirewallErrorCause::RefusalDetail(detail) => match detail.into_narrowing() {
            FirewallRefusalDetailNarrowing::PreEffect(pre_detail) => {
                FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: pre_detail,
                    unconsumed_presence_nonce: Some(recovered_nonce),
                })
            }
            FirewallRefusalDetailNarrowing::ReplayedFailure(outcome) => {
                drop(recovered_nonce);
                FirewallError::from_replayed_failure(FirewallReplayedFailureParams {
                    disposition: FirewallDisposition::ValueRefusal,
                    outcome,
                })
            }
        },
    }
}
