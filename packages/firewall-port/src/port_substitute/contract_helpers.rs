//! Shared fixture selection, key/nonce/spec construction, subject preparation, and virtual clock advancement helpers for [`super::contract_checks`] and [`super::contract_checks_fencing`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use idempotency_store_port::port_substitute::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::swarm_locators::{Ipv4PeerEndpoint, Ipv6PeerEndpoint};

use crate::call::{FirewallCallDeps, FirewallCallDepsConstructorParams, FirewallRegisteredMember};
use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallActivePresenceForm, FirewallInterfaceScope,
    FirewallInterfaceTarget, FirewallInterfaceTargetConstructorParams, FirewallInterfaceTargetKind,
    FirewallMemberDeclaration, FirewallOperationKind, FirewallPortMappingPolicy, FirewallPortRange,
    FirewallPortRangeConstructorParams, FirewallPortSelectionMode, FirewallPresenceNonce,
    FirewallPresenceNonceConstructorParams, FirewallPrivilegeScope, FirewallRuleBaseForm,
    FirewallRuleFormDescriptor, FirewallRuleLabel, FirewallRuleLabelConstructorParams,
    FirewallRuleSpec, FirewallRuleSpecConstructorParams, FirewallStageEffectMode,
    FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams,
    MIN_UNPRIVILEGED_FIREWALL_PORT,
};
use crate::reconcile::{
    FirewallReconcileMember, FirewallReconcileMemberParams, ReconcileFirewallDeps,
    ReconcileFirewallDepsConstructorParams,
};

use super::interface::{
    FirewallClockFailureDetail, FirewallPortContractCheck, FirewallPortContractDeps,
    FirewallPortContractError, FirewallPortContractFailureDetail, FirewallSubjectFailureDetail,
    FirewallSubstituteState, PrepareFirewallContractSubjectParams,
    PrepareFirewallContractSubjectPayload, PreparedFirewallContractSubject,
};

pub(super) struct SelectedRuleTemplate {
    pub(super) base: FirewallRuleBaseForm,
    pub(super) active_consent: FirewallActiveConsentPolicy,
    pub(super) active_presence: FirewallActivePresenceForm,
    pub(super) port_range: FirewallPortRange,
    pub(super) interface_target: FirewallInterfaceTarget,
    pub(super) principal: PrincipalId,
}

pub(super) fn check_failed(
    check: FirewallPortContractCheck,
    msg: impl Into<String>,
) -> FirewallPortContractError {
    FirewallPortContractError::CheckFailed(Box::new(FirewallPortContractFailureDetail {
        check,
        diagnostic: msg.into(),
    }))
}

fn build_principal(
    check: FirewallPortContractCheck,
    form: PrincipalIdFormDescriptor,
) -> Result<PrincipalId, FirewallPortContractError> {
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x2C_u8; 20],
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: [0x2D_u8; 64],
            })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|err| check_failed(check, format!("failed to build principal fixture: {err}")))
}

pub(super) fn select_template(
    check: FirewallPortContractCheck,
    decl: &FirewallMemberDeclaration,
    prefer_mapping_on: bool,
) -> Result<SelectedRuleTemplate, FirewallPortContractError> {
    let active_presence = FirewallActivePresenceForm::ALL
        .into_iter()
        .find(|f| decl.accepted_presence_forms().contains(&f.into_slot_form()))
        .ok_or_else(|| check_failed(check, "declaration admits no active presence nonce form"))?;

    let mut chosen: Option<(FirewallRuleBaseForm, FirewallActiveConsentPolicy)> = None;
    for form in decl.accepted_rule_forms() {
        if let FirewallRuleFormDescriptor::ApplyConsentedRule {
            base,
            consent_policy,
        } = *form
        {
            let matches_pref =
                !prefer_mapping_on || base.port_mapping == FirewallPortMappingPolicy::On;
            if chosen.is_none()
                || (matches_pref && consent_policy == FirewallActiveConsentPolicy::Prompt)
            {
                chosen = Some((base, consent_policy));
                if matches_pref && consent_policy == FirewallActiveConsentPolicy::Prompt {
                    break;
                }
            }
        }
    }
    let (base, active_consent) = chosen
        .ok_or_else(|| check_failed(check, "declaration admits no ApplyConsentedRule form"))?;
    let env = decl.admitted_port_envelope();
    let lower = match base.privilege_scope {
        FirewallPrivilegeScope::UnprivilegedApplicationPrompt => {
            env.start_port().max(MIN_UNPRIVILEGED_FIREWALL_PORT)
        }
        FirewallPrivilegeScope::ElevatedSystemRule => env.start_port(),
    };
    let end = match base.port_selection_mode {
        FirewallPortSelectionMode::ExplicitPort | FirewallPortSelectionMode::Random => lower,
        FirewallPortSelectionMode::ExplicitRange => lower.saturating_add(1).min(env.end_port()),
    };
    let port_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
        start_port: lower,
        end_port: end,
    })
    .map_err(|err| check_failed(check, format!("failed to build port range: {err}")))?;
    let target_kind = match base.interface_scope {
        FirewallInterfaceScope::All => FirewallInterfaceTargetKind::AllInterfaces,
        FirewallInterfaceScope::Loopback => FirewallInterfaceTargetKind::LoopbackOnly,
        FirewallInterfaceScope::LocalNetwork => FirewallInterfaceTargetKind::LocalNetworkOnly,
        FirewallInterfaceScope::GlobalUnicast => FirewallInterfaceTargetKind::GlobalUnicastOnly,
        FirewallInterfaceScope::SpecificEndpoint => {
            if let Ok(t) =
                FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams {
                    target: FirewallInterfaceTargetKind::SpecificIpv4(Ipv4PeerEndpoint {
                        octets: [127, 0, 0, 1],
                        port: lower,
                    }),
                })
            {
                t.kind()
            } else {
                FirewallInterfaceTargetKind::SpecificIpv6(Ipv6PeerEndpoint {
                    octets: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    port: lower,
                })
            }
        }
    };
    let interface_target =
        FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams {
            target: target_kind,
        })
        .map_err(|err| check_failed(check, format!("failed to build interface target: {err}")))?;
    let principal = build_principal(check, base.principal_form)?;
    Ok(SelectedRuleTemplate {
        base,
        active_consent,
        active_presence,
        port_range,
        interface_target,
        principal,
    })
}

pub(super) fn make_call_deps(
    check: FirewallPortContractCheck,
    member: FirewallRegisteredMember,
) -> Result<FirewallCallDeps, FirewallPortContractError> {
    FirewallCallDeps::try_new(FirewallCallDepsConstructorParams {
        members: BTreeMap::from([(member.identifier(), member)]),
    })
    .map_err(|err| check_failed(check, format!("failed to build FirewallCallDeps: {err}")))
}

pub(super) fn make_reconcile_deps(
    check: FirewallPortContractCheck,
    subject: &PreparedFirewallContractSubject,
) -> Result<ReconcileFirewallDeps, FirewallPortContractError> {
    let rec_member = FirewallReconcileMember::new(FirewallReconcileMemberParams {
        declaration: subject.recovery_member.declaration().clone(),
        port: subject.recovery_member.port().clone(),
    });
    ReconcileFirewallDeps::try_new(ReconcileFirewallDepsConstructorParams {
        idempotency_store: subject.idempotency_store.clone(),
        firewall_members: BTreeMap::from([(rec_member.identifier(), rec_member)]),
    })
    .map_err(|err| {
        check_failed(
            check,
            format!("failed to build ReconcileFirewallDeps: {err}"),
        )
    })
}

pub(super) fn make_key(
    check: FirewallPortContractCheck,
    scope_kind: IdempotencyScopeKind,
    tag: u8,
    ts: u64,
) -> Result<StageIdempotencyKey, FirewallPortContractError> {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(0x10); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: ts,
    })
    .map_err(|err| check_failed(check, format!("failed to build StageIdempotencyKey: {err}")))
}

pub(super) fn make_nonce(
    check: FirewallPortContractCheck,
    active_form: FirewallActivePresenceForm,
    fill: u8,
) -> Result<FirewallPresenceNonce, FirewallPortContractError> {
    FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
        slot_form: active_form.into_slot_form(),
        nonce_bytes: vec![fill.max(1_u8); active_form.declared_nonce_bytes()],
    })
    .map_err(|err| {
        check_failed(
            check,
            format!("failed to build FirewallPresenceNonce: {err}"),
        )
    })
}

pub(super) fn make_plan_and_spec(
    check: FirewallPortContractCheck,
    tmpl: &SelectedRuleTemplate,
    operation: FirewallOperationKind,
    effect_mode: FirewallStageEffectMode,
    label_text: &str,
) -> Result<(FirewallStagePlanParams, FirewallRuleSpec), FirewallPortContractError> {
    let consent_policy = tmpl.active_consent.into_consent_policy();
    let plan = FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
        operation_kind: operation,
        effect_mode,
        protocol: tmpl.base.protocol,
        port_selection_mode: tmpl.base.port_selection_mode,
        port_range: tmpl.port_range,
        interface_scope: tmpl.base.interface_scope,
        port_mapping: tmpl.base.port_mapping,
        consent_policy,
        privilege_scope: tmpl.base.privilege_scope,
    })
    .map_err(|err| check_failed(check, format!("failed to build stage plan: {err}")))?;
    let rule_form = match operation {
        FirewallOperationKind::ApplyRule => FirewallRuleFormDescriptor::ApplyConsentedRule {
            base: tmpl.base,
            consent_policy: tmpl.active_consent,
        },
        FirewallOperationKind::QueryRule => FirewallRuleFormDescriptor::QueryRuleState {
            base: tmpl.base,
            consent_policy,
        },
        FirewallOperationKind::CompensateRule => FirewallRuleFormDescriptor::CompensateRule {
            base: tmpl.base,
            consent_policy,
        },
        FirewallOperationKind::FinalizeRule => {
            FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                base: tmpl.base,
                consent_policy: tmpl.active_consent,
            }
        }
    };
    let rule_label = FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
        label: label_text.to_owned(),
    })
    .map_err(|err| check_failed(check, format!("failed to build rule label: {err}")))?;
    let spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
        rule_label,
        rule_form,
        port_range: tmpl.port_range,
        interface_target: tmpl.interface_target,
        authorizing_principal: tmpl.principal.clone(),
    })
    .map_err(|err| check_failed(check, format!("failed to build rule spec: {err}")))?;
    Ok((plan, spec))
}

pub(super) async fn prepare_subject(
    deps: &FirewallPortContractDeps,
    check: FirewallPortContractCheck,
    initial_state: FirewallSubstituteState,
    initial_unix_millis: u64,
) -> Result<PreparedFirewallContractSubject, FirewallPortContractError> {
    deps.subject_factory
        .prepare_firewall_contract_subject(
            PrepareFirewallContractSubjectParams {
                initial_state,
                initial_unix_millis,
            },
            PrepareFirewallContractSubjectPayload,
        )
        .await
        .map_err(|source| {
            FirewallPortContractError::SubjectPreparation(Box::new(FirewallSubjectFailureDetail {
                check,
                requested_state: initial_state,
                source,
            }))
        })
}

pub(super) fn advance_clock(
    subject: &PreparedFirewallContractSubject,
    check: FirewallPortContractCheck,
    delta_millis: u64,
) -> Result<u64, FirewallPortContractError> {
    subject
        .clock_driver
        .advance_subject_clock(
            AdvancePortContractClockParams { delta_millis },
            AdvancePortContractClockPayload,
        )
        .map_err(|source| {
            FirewallPortContractError::ClockAdvancement(Box::new(FirewallClockFailureDetail {
                check,
                delta_millis,
                source,
            }))
        })
}
