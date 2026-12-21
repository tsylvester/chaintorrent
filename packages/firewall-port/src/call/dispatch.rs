//! Sole `firewall-port` family call entrypoint [`invoke_firewall`] enforcing member lookup, payload admission, `ReceiptCheck` composition acceptance, single-use recovery, and `tracing` instrumentation.

use std::time::Instant;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use tracing::Instrument;

use crate::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, FirewallCompositionRefusal, admit_firewall_composition,
};
use crate::declaration::{
    FirewallActivePresenceForm, FirewallInputForms, FirewallInterfaceTargetKind,
    FirewallMemberDeclaration, FirewallStagePlanParams,
};
use crate::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot,
};
use crate::port::{
    FirewallInvocationEnvelope, FirewallPortParams, FirewallPortPayload, FirewallStandardPortParams,
};

use super::interface::{
    FirewallCallDeps, FirewallCallFuture, FirewallCallParams, FirewallCallPayload,
};
use super::telemetry::{
    CallSpanInput, build_call_span, emit_call_error_event, emit_call_success_event,
};

const fn map_composition_refusal_to_slot(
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

fn check_resume_acceptance(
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
    let slot = best_refusal.map_or(FirewallReceiptSlot::StagePlanParameters, |refusal| {
        map_composition_refusal_to_slot(&refusal)
    });
    Some(slot)
}

/// Sole `firewall-port` family call entrypoint enforcing member selection, `StandardExecution` payload admission, `ReceiptCheck` composition acceptance, single-use nonce recovery on pre-effect refusal, and `tracing` instrumentation (`SI-19`, `ST-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// // Contract: invoke_firewall refuses an unregistered FirewallIdentifier ahead of port dispatch with PreEffectFailure and UnselectedIdentifier while recovering any unconsumed FirewallPresenceNonce.
/// // Arrange: a Linux-only FirewallCallDeps registry and a Macos FirewallCallParams carrying a Fresh payload.
/// // Act: invoke invoke_firewall and poll the returned sendable future to completion.
/// // Assert: returns Err with PreEffectFailure, UnselectedIdentifier { identifier: Macos }, and Some recovered presence nonce.
/// use std::collections::BTreeMap;
/// use std::future::{Future, ready};
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use firewall_port::call::{
///     FirewallCallDeps, FirewallCallDepsConstructorParams, FirewallCallParams, FirewallCallPayload,
///     FirewallPortHandle, FirewallRegisteredMember, FirewallRegisteredMemberParams, invoke_firewall,
/// };
/// use firewall_port::declaration::{
///     FIREWALL_PRESENCE_NONCE_BYTES, FirewallActiveConsentPolicy, FirewallConsentPolicy,
///     FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallFinalityMode,
///     FirewallIdentifier, FirewallInterfaceScope, FirewallInterfaceTarget,
///     FirewallInterfaceTargetConstructorParams, FirewallInterfaceTargetKind,
///     FirewallMemberDeclaration, FirewallMemberDeclarationConstructorParams, FirewallOperationKind,
///     FirewallPortMappingPolicy, FirewallPortRange, FirewallPortRangeConstructorParams,
///     FirewallPortSelectionMode, FirewallPresenceNonce, FirewallPresenceNonceConstructorParams,
///     FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRefusalPosture,
///     FirewallRuleBaseForm, FirewallRuleFormDescriptor, FirewallRuleLabel,
///     FirewallRuleLabelConstructorParams, FirewallRuleSpec, FirewallRuleSpecConstructorParams,
///     FirewallStageEffectMode, FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams,
///     FirewallTransportProtocol, MAX_EXPLICIT_FIREWALL_PORT_SPAN, MAX_FIREWALL_PORT,
///     MIN_UNPRIVILEGED_FIREWALL_PORT,
/// };
/// use firewall_port::error::{
///     FirewallDisposition, FirewallError, FirewallPreEffectDisposition,
///     FirewallPreEffectRefusalDetail, FirewallPreEffectRefusalParams, FirewallRefusalDetail,
/// };
/// use firewall_port::port::{
///     FirewallInput, FirewallInputParts, FirewallInvocationEnvelope, FirewallPortFuture,
///     FirewallPortParams, FirewallPortPayload, IFirewallPort,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// struct UnusedPort;
/// impl IFirewallPort for UnusedPort {
///     fn invoke<'a>(&'a self, _p: FirewallPortParams, _pl: FirewallPortPayload) -> FirewallPortFuture<'a> {
///         Box::pin(ready(Err(FirewallError::from_pre_effect_refusal(
///             FirewallPreEffectRefusalParams {
///                 disposition: FirewallPreEffectDisposition::PreEffectFailure,
///                 detail: FirewallPreEffectRefusalDetail::LiveLeaseConflict,
///                 unconsumed_presence_nonce: None,
///             },
///         ))))
///     }
/// }
///
/// // Arrange
/// let base = FirewallRuleBaseForm {
///     platform: FirewallIdentifier::Linux,
///     protocol: FirewallTransportProtocol::TcpAndUdp,
///     port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
///     interface_scope: FirewallInterfaceScope::All,
///     port_mapping: FirewallPortMappingPolicy::On,
///     privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
/// };
/// let range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
///     start_port: 6_881,
///     end_port: 6_881,
/// })?;
/// let declaration = FirewallMemberDeclaration::try_new(FirewallMemberDeclarationConstructorParams {
///     identifier: FirewallIdentifier::Linux,
///     accepted_rule_forms: std::collections::BTreeSet::from([
///         FirewallRuleFormDescriptor::ApplyConsentedRule {
///             base,
///             consent_policy: FirewallActiveConsentPolicy::Prompt,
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
///     accepted_presence_forms: std::collections::BTreeSet::from([
///         FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
///     ]),
///     required_cross_slot_relations: std::collections::BTreeSet::from([
///         FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence,
///     ]),
///     admitted_port_envelope: FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
///         start_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
///         end_port: MAX_FIREWALL_PORT,
///     })?,
///     max_explicit_range_ports: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
///     supported_finality_modes: std::collections::BTreeSet::from([FirewallFinalityMode::Compensable]),
///     supported_crash_repetitions: std::collections::BTreeSet::from([
///         FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
///     ]),
///     refusal_posture: FirewallRefusalPosture::PreEffectRefusalOnly,
/// })?;
/// let port: FirewallPortHandle = Arc::new(UnusedPort);
/// let mut members = BTreeMap::new();
/// members.insert(
///     FirewallIdentifier::Linux,
///     FirewallRegisteredMember::new(FirewallRegisteredMemberParams { declaration, port }),
/// );
/// let deps = FirewallCallDeps::try_new(FirewallCallDepsConstructorParams { members })?;
/// let plan_params = FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
///     operation_kind: FirewallOperationKind::ApplyRule,
///     effect_mode: FirewallStageEffectMode::IrreversibleMutation {
///         finality_mode: FirewallFinalityMode::Compensable,
///     },
///     protocol: FirewallTransportProtocol::TcpAndUdp,
///     port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
///     port_range: range,
///     interface_scope: FirewallInterfaceScope::All,
///     port_mapping: FirewallPortMappingPolicy::On,
///     consent_policy: FirewallConsentPolicy::Prompt,
///     privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
/// })?;
/// let rule_spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
///     rule_label: FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
///         label: "chaintorrent.doctest".to_owned(),
///     })?,
///     rule_form: FirewallRuleFormDescriptor::ApplyConsentedRule {
///         base,
///         consent_policy: FirewallActiveConsentPolicy::Prompt,
///     },
///     port_range: range,
///     interface_target: FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams {
///         target: FirewallInterfaceTargetKind::AllInterfaces,
///     })?,
///     authorizing_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x22_u8; 20] }),
///     })?,
/// })?;
/// let nonce = FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
///     slot_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
///     nonce_bytes: vec![0x5A_u8; FIREWALL_PRESENCE_NONCE_BYTES],
/// })?;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
///
/// // Act
/// let mut fut = invoke_firewall(
///     &deps,
///     FirewallCallParams {
///         identifier: FirewallIdentifier::Macos,
///         plan_params,
///     },
///     FirewallCallPayload {
///         idempotency_key: key,
///         envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(FirewallInputParts {
///             rule_spec,
///             presence_authorization: Some(nonce),
///         })),
///     },
/// );
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(outcome) = Pin::as_mut(&mut fut).poll(&mut cx) else {
///     panic!("expected ready refusal");
/// };
///
/// // Assert
/// assert!(outcome.is_err());
/// if let Err(err) = outcome {
///     assert_eq!(err.disposition(), FirewallDisposition::PreEffectFailure);
///     assert_eq!(
///         err.refusal_detail(),
///         Some(&FirewallRefusalDetail::UnselectedIdentifier {
///             identifier: FirewallIdentifier::Macos,
///         })
///     );
///     assert!(err.into_unconsumed_presence_nonce().is_some());
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn invoke_firewall<'a>(
    deps: &'a FirewallCallDeps,
    params: FirewallCallParams,
    payload: FirewallCallPayload,
) -> FirewallCallFuture<'a> {
    let span = build_call_span(CallSpanInput {
        member_identifier: params.identifier,
        stage_operation: params.plan_params.operation_kind(),
        idempotency_key: payload.idempotency_key,
        envelope_kind: payload.envelope_kind(),
    });
    let registered = deps.member(params.identifier).cloned();

    Box::pin(
        async move {
            let started = Instant::now();
            let Some(registered) = registered else {
                let err = FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    detail: FirewallPreEffectRefusalDetail::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                    unconsumed_presence_nonce: payload.into_unconsumed_presence_nonce(),
                });
                emit_call_error_event(&err, started.elapsed());
                return Err(err);
            };

            let port_params =
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: params.plan_params,
                });
            let admitted = match payload.into_port_payload().admit_for_params(port_params) {
                Ok(admitted) => admitted,
                Err(admission_error) => {
                    emit_call_error_event(&admission_error, started.elapsed());
                    return Err(admission_error);
                }
            };

            match &admitted.envelope {
                FirewallInvocationEnvelope::Fresh(input) => {
                    let required_reachability = match input.rule_spec().interface_target().kind() {
                        FirewallInterfaceTargetKind::SpecificIpv4(endpoint) => {
                            Some(endpoint.reachability())
                        }
                        FirewallInterfaceTargetKind::SpecificIpv6(endpoint) => {
                            Some(endpoint.reachability())
                        }
                        FirewallInterfaceTargetKind::AllInterfaces
                        | FirewallInterfaceTargetKind::LoopbackOnly
                        | FirewallInterfaceTargetKind::LocalNetworkOnly
                        | FirewallInterfaceTargetKind::GlobalUnicastOnly => None,
                    };
                    let acceptance = admit_firewall_composition(
                        &FirewallAcceptanceDeps,
                        FirewallAcceptanceParams {
                            declaration: registered.declaration().clone(),
                            plan_params: params.plan_params,
                            check_mode: FirewallAcceptanceMode::ReceiptCheck,
                            required_reachability,
                        },
                        FirewallAcceptancePayload {
                            input_forms: input.input_forms(),
                            expected_principal_form: Some(
                                input.rule_spec().authorizing_principal().form_descriptor(),
                            ),
                            presence_single_use_form: input.presence_single_use_form_descriptor(),
                            execution_scope: Some(admitted.execution_key.execution_scope_kind()),
                        },
                    );
                    if let Err(composition_refusal) = acceptance {
                        let slot = map_composition_refusal_to_slot(&composition_refusal);
                        let err = FirewallError::from_pre_effect_refusal(
                            FirewallPreEffectRefusalParams {
                                disposition: FirewallPreEffectDisposition::ValueRefusal,
                                detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal { slot },
                                unconsumed_presence_nonce: admitted
                                    .envelope
                                    .into_unconsumed_presence_nonce(),
                            },
                        );
                        emit_call_error_event(&err, started.elapsed());
                        return Err(err);
                    }
                }
                FirewallInvocationEnvelope::ResumeByKey => {
                    if let Some(slot) = check_resume_acceptance(
                        registered.declaration(),
                        params.plan_params,
                        admitted.execution_key.execution_scope_kind(),
                    ) {
                        let err = FirewallError::from_pre_effect_refusal(
                            FirewallPreEffectRefusalParams {
                                disposition: FirewallPreEffectDisposition::ValueRefusal,
                                detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal { slot },
                                unconsumed_presence_nonce: None,
                            },
                        );
                        emit_call_error_event(&err, started.elapsed());
                        return Err(err);
                    }
                }
            }

            let port_payload = FirewallPortPayload {
                idempotency_key: admitted.execution_key.into_stage_idempotency_key(),
                envelope: admitted.envelope,
            };
            match registered
                .port_ref()
                .invoke(admitted.params, port_payload)
                .await
            {
                Ok(output) => {
                    emit_call_success_event(&output, started.elapsed());
                    Ok(output)
                }
                Err(port_error) => {
                    emit_call_error_event(&port_error, started.elapsed());
                    Err(port_error)
                }
            }
        }
        .instrument(span),
    )
}
