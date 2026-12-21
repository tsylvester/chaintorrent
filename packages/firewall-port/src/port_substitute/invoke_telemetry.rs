//! Direct `tracing` instrumentation spans/events and `ReceiptCheck` composition acceptance helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, StageIdempotencyKey,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, FirewallCompositionRefusal, admit_firewall_composition,
};
use crate::declaration::{
    FirewallActivePresenceForm, FirewallIdentifier, FirewallInputForms, FirewallMemberDeclaration,
    FirewallOperationKind, FirewallStagePlanParams,
};
use crate::error::{FirewallError, FirewallReceiptSlot, FirewallRefusalKind};
use crate::port::{FirewallInvocationEnvelopeKind, FirewallLeaseExecutionMode, FirewallOutput};

use super::interface::FirewallSubstituteState;

pub(super) struct InvokeSpanInput {
    pub(super) identifier: FirewallIdentifier,
    pub(super) operation: FirewallOperationKind,
    pub(super) lease_mode: FirewallLeaseExecutionMode,
    pub(super) envelope_kind: FirewallInvocationEnvelopeKind,
    pub(super) effective_state: FirewallSubstituteState,
    pub(super) idempotency_key: StageIdempotencyKey,
}

pub(super) fn build_invoke_span(input: InvokeSpanInput) -> tracing::Span {
    tracing::info_span!(
        "firewall_port.port_substitute.invoke",
        firewall_member = input.identifier.name(),
        operation = input.operation.name(),
        lease_mode = input.lease_mode.name(),
        envelope_kind = input.envelope_kind.name(),
        effective_state = input.effective_state.name(),
        idempotency_scope = input.idempotency_key.scope_kind().name(),
        issued_at_unix_millis = input.idempotency_key.issued_at_unix_millis(),
        correlation_id = ?input.idempotency_key.correlation_id(),
        stage_identity_digest = ?input.idempotency_key.stage_identity_digest(),
    )
}

pub(super) fn emit_setting_refusal_event(refusal: &FirewallCompositionRefusal) {
    match refusal {
        FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope { .. } => {
            tracing::warn!(
                governed_setting = "declaration.admitted_port_envelope",
                "declaration.admitted_port_envelope"
            );
        }
        FirewallCompositionRefusal::ExplicitPortSpanExceedsMemberMaximum { .. } => {
            tracing::warn!(
                governed_setting = "declaration.max_explicit_range_ports",
                "declaration.max_explicit_range_ports"
            );
        }
        FirewallCompositionRefusal::PlatformMismatch { .. }
        | FirewallCompositionRefusal::PrincipalFormMismatch { .. }
        | FirewallCompositionRefusal::IncompatibleOperationAndEffectMode { .. }
        | FirewallCompositionRefusal::OperationKindMismatch { .. }
        | FirewallCompositionRefusal::ConsentPolicyMismatch { .. }
        | FirewallCompositionRefusal::PrivilegeScopeMismatch { .. }
        | FirewallCompositionRefusal::TransportProtocolMismatch { .. }
        | FirewallCompositionRefusal::PortSelectionModeMismatch { .. }
        | FirewallCompositionRefusal::InterfaceScopeMismatch { .. }
        | FirewallCompositionRefusal::PortMappingPolicyMismatch { .. }
        | FirewallCompositionRefusal::DisallowedInterfaceReachability { .. }
        | FirewallCompositionRefusal::IncompatibleExecutionScope { .. }
        | FirewallCompositionRefusal::UnacceptedRuleForm { .. }
        | FirewallCompositionRefusal::CrossSlotRelationViolation { .. }
        | FirewallCompositionRefusal::UnacceptedPresenceForm { .. }
        | FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot { .. }
        | FirewallCompositionRefusal::PresenceSingleUseFormMismatch { .. }
        | FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope { .. }
        | FirewallCompositionRefusal::UnsupportedFinalityMode { .. }
        | FirewallCompositionRefusal::MissingCompensableCompanionForms { .. }
        | FirewallCompositionRefusal::MissingCompensableSagaWiring { .. }
        | FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage { .. }
        | FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages { .. } => {}
    }
}

pub(super) fn emit_lease_duration_event(lease_duration_millis: u64, token: FencingToken) {
    tracing::info!(
        governed_setting = "timing_policy.lease_duration_millis",
        lease_duration_millis = lease_duration_millis,
        active_fencing_token = token.sequence(),
        "timing_policy.lease_duration_millis"
    );
}

pub(super) fn emit_invoke_outcome_event(
    result: &Result<FirewallOutput, FirewallError>,
    duration_millis: u64,
) {
    match result {
        Ok(output) => {
            tracing::info!(
                outcome = "ok",
                duration_millis = duration_millis,
                output_form = ?output.output_form(),
                applied_status = output.applied_status().name(),
                port_mapping_status = output.port_mapping_status().name(),
                consent_trace = output.consent_trace_disposition().name(),
                settled_fencing_token = output.settled_fencing_token().map(FencingToken::sequence),
                "firewall port substitute invocation completed"
            );
        }
        Err(error) => {
            tracing::warn!(
                outcome = "err",
                duration_millis = duration_millis,
                disposition = error.disposition().name(),
                cause_kind = error.cause_kind().name(),
                refusal_kind = error.refusal_kind().map(FirewallRefusalKind::name),
                refusal_detail = error.refusal_detail().map(tracing::field::debug),
                recovery_action = error.recovery_action().name(),
                "firewall port substitute invocation refused or failed"
            );
        }
    }
}

pub(super) const fn map_composition_refusal_to_slot(
    refusal: &FirewallCompositionRefusal,
) -> FirewallReceiptSlot {
    match refusal {
        FirewallCompositionRefusal::PlatformMismatch { .. }
        | FirewallCompositionRefusal::PrincipalFormMismatch { .. }
        | FirewallCompositionRefusal::OperationKindMismatch { .. }
        | FirewallCompositionRefusal::ConsentPolicyMismatch { .. }
        | FirewallCompositionRefusal::PrivilegeScopeMismatch { .. }
        | FirewallCompositionRefusal::TransportProtocolMismatch { .. }
        | FirewallCompositionRefusal::PortSelectionModeMismatch { .. }
        | FirewallCompositionRefusal::InterfaceScopeMismatch { .. }
        | FirewallCompositionRefusal::PortMappingPolicyMismatch { .. }
        | FirewallCompositionRefusal::DisallowedInterfaceReachability { .. }
        | FirewallCompositionRefusal::UnacceptedRuleForm { .. } => FirewallReceiptSlot::RuleSpec,
        FirewallCompositionRefusal::CrossSlotRelationViolation { .. } => {
            FirewallReceiptSlot::CrossSlotRelation
        }
        FirewallCompositionRefusal::UnacceptedPresenceForm { .. }
        | FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot { .. }
        | FirewallCompositionRefusal::PresenceSingleUseFormMismatch { .. } => {
            FirewallReceiptSlot::PresenceAuthorization
        }
        FirewallCompositionRefusal::IncompatibleOperationAndEffectMode { .. }
        | FirewallCompositionRefusal::IncompatibleExecutionScope { .. }
        | FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope { .. }
        | FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope { .. }
        | FirewallCompositionRefusal::ExplicitPortSpanExceedsMemberMaximum { .. }
        | FirewallCompositionRefusal::UnsupportedFinalityMode { .. }
        | FirewallCompositionRefusal::MissingCompensableCompanionForms { .. }
        | FirewallCompositionRefusal::MissingCompensableSagaWiring { .. }
        | FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage { .. }
        | FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages { .. } => {
            FirewallReceiptSlot::StagePlanParameters
        }
    }
}

const fn refusal_progress_rank(refusal: &FirewallCompositionRefusal) -> u8 {
    match refusal {
        FirewallCompositionRefusal::PlatformMismatch { .. }
        | FirewallCompositionRefusal::PrincipalFormMismatch { .. }
        | FirewallCompositionRefusal::IncompatibleOperationAndEffectMode { .. }
        | FirewallCompositionRefusal::OperationKindMismatch { .. }
        | FirewallCompositionRefusal::ConsentPolicyMismatch { .. }
        | FirewallCompositionRefusal::PrivilegeScopeMismatch { .. }
        | FirewallCompositionRefusal::TransportProtocolMismatch { .. }
        | FirewallCompositionRefusal::PortSelectionModeMismatch { .. }
        | FirewallCompositionRefusal::InterfaceScopeMismatch { .. }
        | FirewallCompositionRefusal::PortMappingPolicyMismatch { .. }
        | FirewallCompositionRefusal::DisallowedInterfaceReachability { .. }
        | FirewallCompositionRefusal::IncompatibleExecutionScope { .. } => 1_u8,
        FirewallCompositionRefusal::UnacceptedRuleForm { .. } => 2_u8,
        FirewallCompositionRefusal::CrossSlotRelationViolation { .. } => 3_u8,
        FirewallCompositionRefusal::UnacceptedPresenceForm { .. }
        | FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot { .. }
        | FirewallCompositionRefusal::PresenceSingleUseFormMismatch { .. } => 4_u8,
        FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope { .. }
        | FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope { .. }
        | FirewallCompositionRefusal::ExplicitPortSpanExceedsMemberMaximum { .. }
        | FirewallCompositionRefusal::UnsupportedFinalityMode { .. }
        | FirewallCompositionRefusal::MissingCompensableCompanionForms { .. }
        | FirewallCompositionRefusal::MissingCompensableSagaWiring { .. }
        | FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage { .. }
        | FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages { .. } => 5_u8,
    }
}

pub(super) fn check_resume_acceptance(
    declaration: &FirewallMemberDeclaration,
    plan_params: FirewallStagePlanParams,
    execution_scope: ExecutionIdempotencyScopeKind,
) -> Option<FirewallReceiptSlot> {
    let mut best_refusal: Option<FirewallCompositionRefusal> = None;
    let identifier = declaration.identifier();
    for principal_form in PrincipalIdFormDescriptor::ALL {
        let rule_spec = plan_params.expected_rule_form(identifier, principal_form);
        for active_presence in FirewallActivePresenceForm::ALL {
            let presence_authorization = active_presence.into_slot_form();
            let check = admit_firewall_composition(
                &FirewallAcceptanceDeps,
                FirewallAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params,
                    check_mode: FirewallAcceptanceMode::ReceiptCheck,
                    required_reachability: None,
                },
                FirewallAcceptancePayload {
                    input_forms: FirewallInputForms {
                        rule_spec,
                        presence_authorization,
                    },
                    expected_principal_form: Some(principal_form),
                    presence_single_use_form: Some(active_presence.single_use_form_descriptor()),
                    execution_scope: Some(execution_scope),
                },
            );
            match check {
                Ok(_) => return None,
                Err(refusal) => {
                    let replace = match &best_refusal {
                        None => true,
                        Some(current) => {
                            refusal_progress_rank(&refusal) > refusal_progress_rank(current)
                        }
                    };
                    if replace {
                        best_refusal = Some(refusal);
                    }
                }
            }
        }
    }
    if let Some(ref refusal) = best_refusal {
        emit_setting_refusal_event(refusal);
    }
    let slot = best_refusal.map_or(FirewallReceiptSlot::StagePlanParameters, |refusal| {
        map_composition_refusal_to_slot(&refusal)
    });
    Some(slot)
}
