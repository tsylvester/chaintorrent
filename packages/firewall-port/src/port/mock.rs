//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    FencingTokenConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides, SingleUseScope,
    SingleUseWrapperError, build_single_use_commit_receipt,
};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};
use protocol_products::swarm_locators::{Ipv4PeerEndpointOverrides, build_ipv4_peer_endpoint};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallActivePresenceForm, FirewallDeclarationError,
    FirewallFinalityMode, FirewallIdentifier, FirewallInterfaceScope, FirewallInterfaceTarget,
    FirewallInterfaceTargetConstructorParamsOverrides, FirewallInterfaceTargetKind,
    FirewallOperationKind, FirewallOutputFormDescriptor, FirewallPortMappingPolicy,
    FirewallPortRange, FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode,
    FirewallPresenceNonce, FirewallPresenceNonceConstructorParamsOverrides,
    FirewallRuleAppliedStatus, FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor,
    FirewallRuleLabel, FirewallRuleLabelConstructorParamsOverrides, FirewallRuleSpec,
    FirewallRuleSpecConstructorParamsOverrides, FirewallStageEffectMode, FirewallStagePlanParams,
    FirewallStagePlanParamsConstructorParamsOverrides, build_firewall_interface_target,
    build_firewall_port_range, build_firewall_presence_nonce, build_firewall_rule_base_form,
    build_firewall_rule_label, build_firewall_rule_spec, build_firewall_stage_plan_params,
};

use super::interface::{
    FirewallAdmittedInvocation, FirewallCommittedInput, FirewallConsentTraceDisposition,
    FirewallInput, FirewallInputCommitError, FirewallInputParts, FirewallInvocationEnvelope,
    FirewallOutput, FirewallOutputConstructorParams, FirewallOutputDigestParams,
    FirewallOutputVerifyParams, FirewallPortInputFingerprintParams, FirewallPortLeaseContext,
    FirewallPortMappingStatus, FirewallPortParams, FirewallPortParamsConstructorParams,
    FirewallPortPayload, FirewallStandardPortParams,
};

const DEFAULT_EXPLICIT_RANGE_START_PORT: u16 = 6_881;
const DEFAULT_EXPLICIT_RANGE_END_PORT: u16 = 6_890;
const DEFAULT_LOOPBACK_IPV4_OCTETS: [u8; 4] = [127, 0, 0, 1];

/// Optional field overrides for [`build_firewall_standard_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallStandardPortParamsOverrides {
    pub plan_params: Option<FirewallStagePlanParams>,
}

/// Builds valid [`FirewallStandardPortParams`].
#[must_use]
pub fn build_firewall_standard_port_params(
    overrides: FirewallStandardPortParamsOverrides,
) -> FirewallStandardPortParams {
    FirewallStandardPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_firewall_stage_plan_params(
                FirewallStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_firewall_port_params_constructor_params`] and [`build_firewall_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallPortParamsConstructorParamsOverrides {
    pub plan_params: Option<FirewallStagePlanParams>,
    pub lease_context: Option<FirewallPortLeaseContext>,
}

/// Builds valid [`FirewallPortParamsConstructorParams`].
#[must_use]
pub fn build_firewall_port_params_constructor_params(
    overrides: FirewallPortParamsConstructorParamsOverrides,
) -> FirewallPortParamsConstructorParams {
    FirewallPortParamsConstructorParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_firewall_stage_plan_params(
                FirewallStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
        lease_context: overrides
            .lease_context
            .unwrap_or(FirewallPortLeaseContext::StandardExecution),
    }
}

/// Builds a real validated [`FirewallPortParams`] via [`FirewallPortParams::try_new`].
#[must_use]
pub fn build_firewall_port_params(
    overrides: FirewallPortParamsConstructorParamsOverrides,
) -> FirewallPortParams {
    FirewallPortParams::try_new(build_firewall_port_params_constructor_params(overrides))
        .expect("built FirewallPortParamsConstructorParams satisfy FirewallPortParams invariants")
}

/// Optional field overrides for [`build_firewall_input_parts`] and [`build_firewall_input`].
#[derive(Debug, Default)]
pub struct FirewallInputPartsOverrides {
    pub rule_spec: Option<FirewallRuleSpec>,
    pub presence_authorization: Option<Option<FirewallPresenceNonce>>,
}

/// Builds valid [`FirewallInputParts`], aligning default `presence_authorization` to `rule_spec.rule_form().performs_irreversible_effect()` when omitted.
#[must_use]
pub fn build_firewall_input_parts(overrides: FirewallInputPartsOverrides) -> FirewallInputParts {
    let rule_spec = overrides.rule_spec.unwrap_or_else(|| {
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default())
    });
    let presence_authorization = overrides.presence_authorization.unwrap_or_else(|| {
        if rule_spec.rule_form().performs_irreversible_effect() {
            Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides::default(),
            ))
        } else {
            None
        }
    });
    FirewallInputParts {
        rule_spec,
        presence_authorization,
    }
}

/// Builds a move-only [`FirewallInput`] via [`FirewallInput::from_parts`].
#[must_use]
pub fn build_firewall_input(overrides: FirewallInputPartsOverrides) -> FirewallInput {
    FirewallInput::from_parts(build_firewall_input_parts(overrides))
}

/// Optional field overrides for [`build_firewall_committed_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallCommittedInputOverrides {
    pub rule_spec: Option<FirewallRuleSpec>,
    pub commit_receipt: Option<Option<SingleUseCommitReceipt>>,
}

/// Builds valid [`FirewallCommittedInput`], aligning default `commit_receipt` to `rule_spec.rule_form().performs_irreversible_effect()` when omitted.
#[must_use]
pub fn build_firewall_committed_input(
    overrides: FirewallCommittedInputOverrides,
) -> FirewallCommittedInput {
    let rule_spec = overrides.rule_spec.unwrap_or_else(|| {
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default())
    });
    let commit_receipt = overrides.commit_receipt.unwrap_or_else(|| {
        if rule_spec.rule_form().performs_irreversible_effect() {
            Some(build_single_use_commit_receipt(
                SingleUseCommitReceiptOverrides {
                    form_descriptor: Some(
                        FirewallActivePresenceForm::SingleUsePresenceNonce32
                            .single_use_form_descriptor(),
                    ),
                    commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
                },
            ))
        } else {
            None
        }
    });
    FirewallCommittedInput {
        rule_spec,
        commit_receipt,
    }
}

/// Optional field overrides for [`build_firewall_input_commit_error`].
#[derive(Default)]
pub struct FirewallInputCommitErrorOverrides {
    pub reason: Option<FirewallDeclarationError>,
    pub unconsumed: Option<FirewallInput>,
}

/// Builds a move-only [`FirewallInputCommitError`] preserving an unconsumed [`FirewallInput`].
#[must_use]
pub fn build_firewall_input_commit_error(
    overrides: FirewallInputCommitErrorOverrides,
) -> FirewallInputCommitError {
    FirewallInputCommitError {
        reason: Box::new(
            overrides
                .reason
                .unwrap_or(FirewallDeclarationError::SingleUseWrapper(
                    SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                        scope: SingleUseScope::Unscoped,
                    },
                )),
        ),
        unconsumed: Box::new(
            overrides
                .unconsumed
                .unwrap_or_else(|| build_firewall_input(FirewallInputPartsOverrides::default())),
        ),
    }
}

/// Optional field overrides for [`build_firewall_port_payload`].
#[derive(Default)]
pub struct FirewallPortPayloadOverrides {
    pub idempotency_key: Option<StageIdempotencyKey>,
    pub envelope: Option<FirewallInvocationEnvelope>,
}

/// Builds a move-only [`FirewallPortPayload`] with a default `StageExecution` key and `Fresh` mutating input.
#[must_use]
pub fn build_firewall_port_payload(overrides: FirewallPortPayloadOverrides) -> FirewallPortPayload {
    FirewallPortPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            FirewallInvocationEnvelope::Fresh(build_firewall_input(
                FirewallInputPartsOverrides::default(),
            ))
        }),
    }
}

fn default_interface_target_for_scope(
    scope: FirewallInterfaceScope,
    port_range: FirewallPortRange,
) -> FirewallInterfaceTarget {
    let target = match scope {
        FirewallInterfaceScope::All => FirewallInterfaceTargetKind::AllInterfaces,
        FirewallInterfaceScope::Loopback => FirewallInterfaceTargetKind::LoopbackOnly,
        FirewallInterfaceScope::LocalNetwork => FirewallInterfaceTargetKind::LocalNetworkOnly,
        FirewallInterfaceScope::GlobalUnicast => FirewallInterfaceTargetKind::GlobalUnicastOnly,
        FirewallInterfaceScope::SpecificEndpoint => FirewallInterfaceTargetKind::SpecificIpv4(
            build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some(DEFAULT_LOOPBACK_IPV4_OCTETS),
                port: Some(port_range.start_port()),
            }),
        ),
    };
    build_firewall_interface_target(FirewallInterfaceTargetConstructorParamsOverrides {
        target: Some(target),
    })
}

/// Optional field overrides for [`build_firewall_admitted_invocation`].
#[derive(Default)]
pub struct FirewallAdmittedInvocationOverrides {
    pub params: Option<FirewallPortParams>,
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    pub envelope: Option<FirewallInvocationEnvelope>,
}

/// Builds a valid move-only [`FirewallAdmittedInvocation`], aligning default `execution_key` and `envelope` to `params`.
#[must_use]
pub fn build_firewall_admitted_invocation(
    overrides: FirewallAdmittedInvocationOverrides,
) -> FirewallAdmittedInvocation {
    let params = overrides.params.unwrap_or_else(|| {
        build_firewall_port_params(FirewallPortParamsConstructorParamsOverrides::default())
    });
    let plan = params.plan_params;
    let default_scope = match plan.operation_kind() {
        FirewallOperationKind::ApplyRule | FirewallOperationKind::QueryRule => {
            ExecutionIdempotencyScopeKind::StageExecution
        }
        FirewallOperationKind::CompensateRule => ExecutionIdempotencyScopeKind::SagaCompensation,
        FirewallOperationKind::FinalizeRule => ExecutionIdempotencyScopeKind::SagaFinalizer,
    };
    let execution_key = overrides.execution_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(default_scope),
                ..Default::default()
            },
        )
    });
    let envelope = overrides
        .envelope
        .unwrap_or_else(|| match params.lease_context {
            FirewallPortLeaseContext::ReclaimedLease { .. } => {
                FirewallInvocationEnvelope::ResumeByKey
            }
            FirewallPortLeaseContext::StandardExecution => {
                let rule_form = plan.expected_rule_form(
                    FirewallIdentifier::Linux,
                    PrincipalIdFormDescriptor::EvmBytes20,
                );
                let port_range = plan.port_range();
                let interface_target =
                    default_interface_target_for_scope(plan.interface_scope(), port_range);
                let rule_spec =
                    build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
                        rule_form: Some(rule_form),
                        port_range: Some(port_range),
                        interface_target: Some(interface_target),
                        ..Default::default()
                    });
                FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        rule_spec: Some(rule_spec),
                        presence_authorization: None,
                    },
                ))
            }
        });
    FirewallAdmittedInvocation {
        params,
        execution_key,
        envelope,
    }
}

/// Optional field overrides for [`build_firewall_output_constructor_params`] and [`build_firewall_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallOutputConstructorParamsOverrides {
    pub rule_label: Option<FirewallRuleLabel>,
    pub output_form: Option<FirewallOutputFormDescriptor>,
    pub applied_status: Option<FirewallRuleAppliedStatus>,
    pub effective_port_range: Option<FirewallPortRange>,
    pub effective_interface_target: Option<FirewallInterfaceTarget>,
    pub port_mapping_status: Option<FirewallPortMappingStatus>,
    pub consent_trace_disposition: Option<FirewallConsentTraceDisposition>,
    pub authorizing_principal: Option<PrincipalId>,
    pub settled_fencing_token: Option<Option<FencingToken>>,
}

/// Builds valid [`FirewallOutputConstructorParams`], aligning omitted status, lease token, range, target, mapping, consent trace, and principal defaults to `output_form`.
#[must_use]
pub fn build_firewall_output_constructor_params(
    overrides: FirewallOutputConstructorParamsOverrides,
) -> FirewallOutputConstructorParams {
    let output_form = overrides.output_form.unwrap_or_else(|| {
        FirewallOutputFormDescriptor::ProvisionalRuleApplied {
            base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default()),
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        }
    });
    let base = output_form.base();
    let applied_status = overrides.applied_status.unwrap_or_else(|| {
        output_form
            .expected_applied_status()
            .unwrap_or(FirewallRuleAppliedStatus::CommittedActive)
    });
    let effective_port_range = overrides.effective_port_range.unwrap_or_else(|| {
        match base.port_selection_mode {
            FirewallPortSelectionMode::Random | FirewallPortSelectionMode::ExplicitPort => {
                build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides::default())
            }
            FirewallPortSelectionMode::ExplicitRange => {
                build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(DEFAULT_EXPLICIT_RANGE_START_PORT),
                    end_port: Some(DEFAULT_EXPLICIT_RANGE_END_PORT),
                })
            }
        }
    });
    let effective_interface_target = overrides.effective_interface_target.unwrap_or_else(|| {
        default_interface_target_for_scope(base.interface_scope, effective_port_range)
    });
    let port_mapping_status =
        overrides
            .port_mapping_status
            .unwrap_or(match (base.port_mapping, applied_status) {
                (
                    FirewallPortMappingPolicy::Off,
                    FirewallRuleAppliedStatus::Absent
                    | FirewallRuleAppliedStatus::Provisional
                    | FirewallRuleAppliedStatus::CommittedActive
                    | FirewallRuleAppliedStatus::CompensatedRemoved,
                ) => FirewallPortMappingStatus::NotRequested,
                (
                    FirewallPortMappingPolicy::On,
                    FirewallRuleAppliedStatus::Provisional
                    | FirewallRuleAppliedStatus::CommittedActive,
                ) => FirewallPortMappingStatus::MappedActive,
                (
                    FirewallPortMappingPolicy::On,
                    FirewallRuleAppliedStatus::Absent
                    | FirewallRuleAppliedStatus::CompensatedRemoved,
                ) => FirewallPortMappingStatus::Unmapped,
            });
    let consent_trace_disposition =
        overrides
            .consent_trace_disposition
            .unwrap_or(match output_form {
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
            });
    let authorizing_principal = overrides.authorizing_principal.unwrap_or_else(|| {
        build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(base.principal_form),
            ..Default::default()
        })
    });
    let settled_fencing_token =
        overrides
            .settled_fencing_token
            .unwrap_or_else(|| match output_form {
                FirewallOutputFormDescriptor::ObservedRuleStatus { .. } => None,
                FirewallOutputFormDescriptor::ProvisionalRuleApplied { .. }
                | FirewallOutputFormDescriptor::CommittedRuleActive { .. }
                | FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. } => Some(
                    build_fencing_token(FencingTokenConstructorParamsOverrides::default()),
                ),
            });
    FirewallOutputConstructorParams {
        rule_label: overrides.rule_label.unwrap_or_else(|| {
            build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides::default())
        }),
        output_form,
        applied_status,
        effective_port_range,
        effective_interface_target,
        port_mapping_status,
        consent_trace_disposition,
        authorizing_principal,
        settled_fencing_token,
    }
}

/// Builds a real validated [`FirewallOutput`] via [`FirewallOutput::try_new`].
#[must_use]
pub fn build_firewall_output(
    overrides: FirewallOutputConstructorParamsOverrides,
) -> FirewallOutput {
    FirewallOutput::try_new(build_firewall_output_constructor_params(overrides))
        .expect("built FirewallOutputConstructorParams satisfy FirewallOutput::try_new invariants")
}

/// Unit overrides struct for [`build_firewall_port_input_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallPortInputFingerprintParamsOverrides;

/// Builds [`FirewallPortInputFingerprintParams`] from handed borrows ahead of `_overrides`.
#[must_use]
pub fn build_firewall_port_input_fingerprint_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    customization: &'a [u8],
    execution_key: &'a ExecutionStageIdempotencyKey,
    _overrides: FirewallPortInputFingerprintParamsOverrides,
) -> FirewallPortInputFingerprintParams<'a> {
    FirewallPortInputFingerprintParams {
        secret,
        digest_key,
        customization,
        execution_key,
    }
}

/// Optional field overrides for [`build_firewall_output_verify_params`] (handed `rule_spec` taken as leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallOutputVerifyParamsOverrides {
    pub effect_mode: Option<FirewallStageEffectMode>,
}

/// Builds [`FirewallOutputVerifyParams`] from handed `rule_spec`, aligning default `effect_mode` to `rule_spec.rule_form()` when omitted.
#[must_use]
pub fn build_firewall_output_verify_params<'a>(
    rule_spec: &'a FirewallRuleSpec,
    overrides: FirewallOutputVerifyParamsOverrides,
) -> FirewallOutputVerifyParams<'a> {
    let default_effect_mode = match rule_spec.rule_form() {
        FirewallRuleFormDescriptor::QueryRuleState { .. } => {
            FirewallStageEffectMode::ReadOnlyInspection
        }
        FirewallRuleFormDescriptor::ApplyConsentedRule { .. }
        | FirewallRuleFormDescriptor::CompensateRule { .. }
        | FirewallRuleFormDescriptor::FinalizeProvisionalRule { .. } => {
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            }
        }
    };
    FirewallOutputVerifyParams {
        rule_spec,
        effect_mode: overrides.effect_mode.unwrap_or(default_effect_mode),
    }
}

/// Unit overrides struct for [`build_firewall_output_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallOutputDigestParamsOverrides;

/// Builds [`FirewallOutputDigestParams`] from handed borrows ahead of `_overrides`.
#[must_use]
pub fn build_firewall_output_digest_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: FirewallOutputDigestParamsOverrides,
) -> FirewallOutputDigestParams<'a> {
    FirewallOutputDigestParams {
        secret,
        digest_key,
        context,
    }
}
