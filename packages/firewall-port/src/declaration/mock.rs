//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};

use super::interface::{
    FIREWALL_OUTPUT_INHERITANCE_RULES, FIREWALL_PRESENCE_NONCE_BYTES,
    FIREWALL_PRESENCE_NONCE_WIDE_BYTES, FirewallActiveConsentPolicy, FirewallConsentPolicy,
    FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallDeclarationError,
    FirewallFinalityMode, FirewallIdentifier, FirewallInheritedFormField,
    FirewallInputFingerprintParams, FirewallInputForms, FirewallInputSlot, FirewallInterfaceScope,
    FirewallInterfaceTarget, FirewallInterfaceTargetConstructorParams, FirewallInterfaceTargetKind,
    FirewallMemberDeclaration, FirewallMemberDeclarationConstructorParams, FirewallOperationKind,
    FirewallOutputInheritanceRule, FirewallOutputSlot, FirewallPortMappingPolicy,
    FirewallPortRange, FirewallPortRangeConstructorParams, FirewallPortSelectionMode,
    FirewallPresenceNonce, FirewallPresenceNonceCommitError,
    FirewallPresenceNonceConstructorParams, FirewallPresenceSlotFormDescriptor,
    FirewallPrivilegeScope, FirewallRefusalPosture, FirewallRuleBaseForm, FirewallRuleDigestParams,
    FirewallRuleFormDescriptor, FirewallRuleLabel, FirewallRuleLabelConstructorParams,
    FirewallRuleSpec, FirewallRuleSpecConstructorParams, FirewallStageEffectMode,
    FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams, FirewallTransportProtocol,
    MAX_EXPLICIT_FIREWALL_PORT_SPAN, MAX_FIREWALL_PORT, MIN_UNPRIVILEGED_FIREWALL_PORT,
};

const DEFAULT_RULE_LABEL: &str = "chaintorrent.seeding.rule_1";
const DEFAULT_EXPLICIT_PORT: u16 = 6_881;
const DEFAULT_PRESENCE_NONCE_BYTE: u8 = 0x5A_u8;

/// Optional field overrides for [`build_firewall_rule_base_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallRuleBaseFormOverrides {
    pub platform: Option<FirewallIdentifier>,
    pub protocol: Option<FirewallTransportProtocol>,
    pub port_selection_mode: Option<FirewallPortSelectionMode>,
    pub interface_scope: Option<FirewallInterfaceScope>,
    pub port_mapping: Option<FirewallPortMappingPolicy>,
    pub privilege_scope: Option<FirewallPrivilegeScope>,
    pub principal_form: Option<PrincipalIdFormDescriptor>,
}

/// Builds a valid [`FirewallRuleBaseForm`].
pub fn build_firewall_rule_base_form(
    overrides: FirewallRuleBaseFormOverrides,
) -> FirewallRuleBaseForm {
    FirewallRuleBaseForm {
        platform: overrides.platform.unwrap_or(FirewallIdentifier::Linux),
        protocol: overrides
            .protocol
            .unwrap_or(FirewallTransportProtocol::TcpAndUdp),
        port_selection_mode: overrides
            .port_selection_mode
            .unwrap_or(FirewallPortSelectionMode::ExplicitPort),
        interface_scope: overrides
            .interface_scope
            .unwrap_or(FirewallInterfaceScope::All),
        port_mapping: overrides
            .port_mapping
            .unwrap_or(FirewallPortMappingPolicy::On),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(FirewallPrivilegeScope::UnprivilegedApplicationPrompt),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
    }
}

/// Optional field overrides for [`build_firewall_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallInputFormsOverrides {
    pub rule_spec: Option<FirewallRuleFormDescriptor>,
    pub presence_authorization: Option<FirewallPresenceSlotFormDescriptor>,
}

/// Builds a valid [`FirewallInputForms`] satisfying [`FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence`].
pub fn build_firewall_input_forms(overrides: FirewallInputFormsOverrides) -> FirewallInputForms {
    FirewallInputForms {
        rule_spec: overrides.rule_spec.unwrap_or_else(|| {
            FirewallRuleFormDescriptor::ApplyConsentedRule {
                base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default()),
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            }
        }),
        presence_authorization: overrides
            .presence_authorization
            .unwrap_or(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
    }
}

/// Optional field overrides for [`build_firewall_output_inheritance_rule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallOutputInheritanceRuleOverrides {
    pub output_slot: Option<FirewallOutputSlot>,
    pub inherited_field: Option<FirewallInheritedFormField>,
    pub source_input_slot: Option<FirewallInputSlot>,
}

/// Builds a valid [`FirewallOutputInheritanceRule`].
pub fn build_firewall_output_inheritance_rule(
    overrides: FirewallOutputInheritanceRuleOverrides,
) -> FirewallOutputInheritanceRule {
    let default_rule = FIREWALL_OUTPUT_INHERITANCE_RULES[0];
    FirewallOutputInheritanceRule {
        output_slot: overrides.output_slot.unwrap_or(default_rule.output_slot),
        inherited_field: overrides
            .inherited_field
            .unwrap_or(default_rule.inherited_field),
        source_input_slot: overrides
            .source_input_slot
            .unwrap_or(default_rule.source_input_slot),
    }
}

/// Optional field overrides for [`build_firewall_rule_label_constructor_params`] and [`build_firewall_rule_label`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallRuleLabelConstructorParamsOverrides {
    pub label: Option<String>,
}

/// Builds valid [`FirewallRuleLabelConstructorParams`].
pub fn build_firewall_rule_label_constructor_params(
    overrides: FirewallRuleLabelConstructorParamsOverrides,
) -> FirewallRuleLabelConstructorParams {
    FirewallRuleLabelConstructorParams {
        label: overrides
            .label
            .unwrap_or_else(|| DEFAULT_RULE_LABEL.to_owned()),
    }
}

/// Builds a real validated [`FirewallRuleLabel`] via [`FirewallRuleLabel::try_new`].
pub fn build_firewall_rule_label(
    overrides: FirewallRuleLabelConstructorParamsOverrides,
) -> FirewallRuleLabel {
    FirewallRuleLabel::try_new(build_firewall_rule_label_constructor_params(overrides))
        .expect("built FirewallRuleLabelConstructorParams satisfy FirewallRuleLabel invariants")
}

/// Optional field overrides for [`build_firewall_port_range_constructor_params`] and [`build_firewall_port_range`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallPortRangeConstructorParamsOverrides {
    pub start_port: Option<u16>,
    pub end_port: Option<u16>,
}

/// Builds valid [`FirewallPortRangeConstructorParams`].
pub fn build_firewall_port_range_constructor_params(
    overrides: FirewallPortRangeConstructorParamsOverrides,
) -> FirewallPortRangeConstructorParams {
    FirewallPortRangeConstructorParams {
        start_port: overrides.start_port.unwrap_or(DEFAULT_EXPLICIT_PORT),
        end_port: overrides.end_port.unwrap_or(DEFAULT_EXPLICIT_PORT),
    }
}

/// Builds a real validated [`FirewallPortRange`] via [`FirewallPortRange::try_new`].
pub fn build_firewall_port_range(
    overrides: FirewallPortRangeConstructorParamsOverrides,
) -> FirewallPortRange {
    FirewallPortRange::try_new(build_firewall_port_range_constructor_params(overrides))
        .expect("built FirewallPortRangeConstructorParams satisfy FirewallPortRange invariants")
}

/// Optional field overrides for [`build_firewall_interface_target_constructor_params`] and [`build_firewall_interface_target`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallInterfaceTargetConstructorParamsOverrides {
    pub target: Option<FirewallInterfaceTargetKind>,
}

/// Builds valid [`FirewallInterfaceTargetConstructorParams`].
pub fn build_firewall_interface_target_constructor_params(
    overrides: FirewallInterfaceTargetConstructorParamsOverrides,
) -> FirewallInterfaceTargetConstructorParams {
    FirewallInterfaceTargetConstructorParams {
        target: overrides
            .target
            .unwrap_or(FirewallInterfaceTargetKind::AllInterfaces),
    }
}

/// Builds a real validated [`FirewallInterfaceTarget`] via [`FirewallInterfaceTarget::try_new`].
pub fn build_firewall_interface_target(
    overrides: FirewallInterfaceTargetConstructorParamsOverrides,
) -> FirewallInterfaceTarget {
    FirewallInterfaceTarget::try_new(build_firewall_interface_target_constructor_params(
        overrides,
    ))
    .expect(
        "built FirewallInterfaceTargetConstructorParams satisfy FirewallInterfaceTarget invariants",
    )
}

/// Optional field overrides for [`build_firewall_presence_nonce_constructor_params`] and [`build_firewall_presence_nonce`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallPresenceNonceConstructorParamsOverrides {
    pub slot_form: Option<FirewallPresenceSlotFormDescriptor>,
    pub nonce_bytes: Option<Vec<u8>>,
}

/// Builds valid [`FirewallPresenceNonceConstructorParams`], aligning default byte length to `slot_form` when `nonce_bytes` is omitted.
pub fn build_firewall_presence_nonce_constructor_params(
    overrides: FirewallPresenceNonceConstructorParamsOverrides,
) -> FirewallPresenceNonceConstructorParams {
    let slot_form = overrides
        .slot_form
        .unwrap_or(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32);
    let default_len = match slot_form {
        FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery
        | FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32 => {
            FIREWALL_PRESENCE_NONCE_BYTES
        }
        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64 => {
            FIREWALL_PRESENCE_NONCE_WIDE_BYTES
        }
    };
    FirewallPresenceNonceConstructorParams {
        slot_form,
        nonce_bytes: overrides
            .nonce_bytes
            .unwrap_or_else(|| vec![DEFAULT_PRESENCE_NONCE_BYTE; default_len]),
    }
}

/// Builds a real validated move-only [`FirewallPresenceNonce`] via [`FirewallPresenceNonce::try_new`].
pub fn build_firewall_presence_nonce(
    overrides: FirewallPresenceNonceConstructorParamsOverrides,
) -> FirewallPresenceNonce {
    FirewallPresenceNonce::try_new(build_firewall_presence_nonce_constructor_params(overrides))
        .expect(
            "built FirewallPresenceNonceConstructorParams satisfy FirewallPresenceNonce invariants",
        )
}

/// Optional field overrides for [`build_firewall_presence_nonce_commit_error`].
#[derive(Default)]
pub struct FirewallPresenceNonceCommitErrorOverrides {
    pub reason: Option<FirewallDeclarationError>,
    pub unconsumed: Option<FirewallPresenceNonce>,
}

/// Builds a move-only [`FirewallPresenceNonceCommitError`] preserving an unconsumed [`FirewallPresenceNonce`].
pub fn build_firewall_presence_nonce_commit_error(
    overrides: FirewallPresenceNonceCommitErrorOverrides,
) -> FirewallPresenceNonceCommitError {
    FirewallPresenceNonceCommitError {
        reason: Box::new(
            overrides
                .reason
                .unwrap_or(FirewallDeclarationError::SingleUseWrapper(
                    SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                        scope: SingleUseScope::Unscoped,
                    },
                )),
        ),
        unconsumed:
            overrides.unconsumed.unwrap_or_else(|| {
                build_firewall_presence_nonce(
                    FirewallPresenceNonceConstructorParamsOverrides::default(),
                )
            }),
    }
}

/// Optional field overrides for [`build_firewall_rule_spec_constructor_params`] and [`build_firewall_rule_spec`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallRuleSpecConstructorParamsOverrides {
    pub rule_label: Option<FirewallRuleLabel>,
    pub rule_form: Option<FirewallRuleFormDescriptor>,
    pub port_range: Option<FirewallPortRange>,
    pub interface_target: Option<FirewallInterfaceTarget>,
    pub authorizing_principal: Option<PrincipalId>,
}

/// Builds valid [`FirewallRuleSpecConstructorParams`], aligning default `authorizing_principal` to `rule_form.base().principal_form` when omitted.
pub fn build_firewall_rule_spec_constructor_params(
    overrides: FirewallRuleSpecConstructorParamsOverrides,
) -> FirewallRuleSpecConstructorParams {
    let rule_form =
        overrides
            .rule_form
            .unwrap_or_else(|| FirewallRuleFormDescriptor::ApplyConsentedRule {
                base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default()),
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            });
    let principal_form = rule_form.base().principal_form;
    FirewallRuleSpecConstructorParams {
        rule_label: overrides.rule_label.unwrap_or_else(|| {
            build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides::default())
        }),
        rule_form,
        port_range: overrides.port_range.unwrap_or_else(|| {
            build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides::default())
        }),
        interface_target: overrides.interface_target.unwrap_or_else(|| {
            build_firewall_interface_target(
                FirewallInterfaceTargetConstructorParamsOverrides::default(),
            )
        }),
        authorizing_principal: overrides.authorizing_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(principal_form),
                ..Default::default()
            })
        }),
    }
}

/// Builds a real validated [`FirewallRuleSpec`] via [`FirewallRuleSpec::try_new`].
pub fn build_firewall_rule_spec(
    overrides: FirewallRuleSpecConstructorParamsOverrides,
) -> FirewallRuleSpec {
    FirewallRuleSpec::try_new(build_firewall_rule_spec_constructor_params(overrides))
        .expect("built FirewallRuleSpecConstructorParams satisfy FirewallRuleSpec invariants")
}

/// Unit overrides struct for [`build_firewall_rule_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallRuleDigestParamsOverrides;

/// Builds [`FirewallRuleDigestParams`] from handed borrows ahead of `_overrides`.
pub fn build_firewall_rule_digest_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: FirewallRuleDigestParamsOverrides,
) -> FirewallRuleDigestParams<'a> {
    FirewallRuleDigestParams {
        secret,
        digest_key,
        context,
    }
}

/// Unit overrides struct for [`build_firewall_input_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallInputFingerprintParamsOverrides;

/// Builds [`FirewallInputFingerprintParams`] from handed borrows ahead of `_overrides`.
pub fn build_firewall_input_fingerprint_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    customization: &'a [u8],
    execution_key: &'a ExecutionStageIdempotencyKey,
    presence_nonce: Option<&'a FirewallPresenceNonce>,
    _overrides: FirewallInputFingerprintParamsOverrides,
) -> FirewallInputFingerprintParams<'a> {
    FirewallInputFingerprintParams {
        secret,
        digest_key,
        customization,
        execution_key,
        presence_nonce,
    }
}

/// Optional field overrides for [`build_firewall_stage_plan_params_constructor_params`] and [`build_firewall_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallStagePlanParamsConstructorParamsOverrides {
    pub operation_kind: Option<FirewallOperationKind>,
    pub effect_mode: Option<FirewallStageEffectMode>,
    pub protocol: Option<FirewallTransportProtocol>,
    pub port_selection_mode: Option<FirewallPortSelectionMode>,
    pub port_range: Option<FirewallPortRange>,
    pub interface_scope: Option<FirewallInterfaceScope>,
    pub port_mapping: Option<FirewallPortMappingPolicy>,
    pub consent_policy: Option<FirewallConsentPolicy>,
    pub privilege_scope: Option<FirewallPrivilegeScope>,
}

/// Builds valid [`FirewallStagePlanParamsConstructorParams`].
pub fn build_firewall_stage_plan_params_constructor_params(
    overrides: FirewallStagePlanParamsConstructorParamsOverrides,
) -> FirewallStagePlanParamsConstructorParams {
    FirewallStagePlanParamsConstructorParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(FirewallOperationKind::ApplyRule),
        effect_mode: overrides.effect_mode.unwrap_or(
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
        ),
        protocol: overrides
            .protocol
            .unwrap_or(FirewallTransportProtocol::TcpAndUdp),
        port_selection_mode: overrides
            .port_selection_mode
            .unwrap_or(FirewallPortSelectionMode::ExplicitPort),
        port_range: overrides.port_range.unwrap_or_else(|| {
            build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides::default())
        }),
        interface_scope: overrides
            .interface_scope
            .unwrap_or(FirewallInterfaceScope::All),
        port_mapping: overrides
            .port_mapping
            .unwrap_or(FirewallPortMappingPolicy::On),
        consent_policy: overrides
            .consent_policy
            .unwrap_or(FirewallConsentPolicy::Prompt),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(FirewallPrivilegeScope::UnprivilegedApplicationPrompt),
    }
}

/// Builds a real validated [`FirewallStagePlanParams`] via [`FirewallStagePlanParams::try_new`].
pub fn build_firewall_stage_plan_params(
    overrides: FirewallStagePlanParamsConstructorParamsOverrides,
) -> FirewallStagePlanParams {
    FirewallStagePlanParams::try_new(build_firewall_stage_plan_params_constructor_params(
        overrides,
    ))
    .expect(
        "built FirewallStagePlanParamsConstructorParams satisfy FirewallStagePlanParams invariants",
    )
}

/// Optional field overrides for [`build_firewall_member_declaration_constructor_params`] and [`build_firewall_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallMemberDeclarationConstructorParamsOverrides {
    pub identifier: Option<FirewallIdentifier>,
    pub accepted_rule_forms: Option<BTreeSet<FirewallRuleFormDescriptor>>,
    pub accepted_presence_forms: Option<BTreeSet<FirewallPresenceSlotFormDescriptor>>,
    pub required_cross_slot_relations: Option<BTreeSet<FirewallCrossSlotRelation>>,
    pub admitted_port_envelope: Option<FirewallPortRange>,
    pub max_explicit_range_ports: Option<u16>,
    pub supported_finality_modes: Option<BTreeSet<FirewallFinalityMode>>,
    pub supported_crash_repetitions: Option<BTreeSet<FirewallCrashRepetitionBehavior>>,
    pub refusal_posture: Option<FirewallRefusalPosture>,
}

/// Builds valid [`FirewallMemberDeclarationConstructorParams`].
pub fn build_firewall_member_declaration_constructor_params(
    overrides: FirewallMemberDeclarationConstructorParamsOverrides,
) -> FirewallMemberDeclarationConstructorParams {
    let identifier = overrides.identifier.unwrap_or(FirewallIdentifier::Linux);
    let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        platform: Some(identifier),
        ..Default::default()
    });
    let accepted_rule_forms = overrides.accepted_rule_forms.unwrap_or_else(|| {
        BTreeSet::from([
            FirewallRuleFormDescriptor::ApplyConsentedRule {
                base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            },
            FirewallRuleFormDescriptor::QueryRuleState {
                base,
                consent_policy: FirewallConsentPolicy::Prompt,
            },
            FirewallRuleFormDescriptor::CompensateRule {
                base,
                consent_policy: FirewallConsentPolicy::Prompt,
            },
            FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            },
        ])
    });
    let accepted_presence_forms = overrides.accepted_presence_forms.unwrap_or_else(|| {
        BTreeSet::from([
            FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
            FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
            FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64,
        ])
    });
    let required_cross_slot_relations =
        overrides.required_cross_slot_relations.unwrap_or_else(|| {
            BTreeSet::from([
                FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence,
            ])
        });
    let admitted_port_envelope = overrides.admitted_port_envelope.unwrap_or_else(|| {
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(MIN_UNPRIVILEGED_FIREWALL_PORT),
            end_port: Some(MAX_FIREWALL_PORT),
        })
    });
    let supported_finality_modes = overrides.supported_finality_modes.unwrap_or_else(|| {
        BTreeSet::from([
            FirewallFinalityMode::Compensable,
            FirewallFinalityMode::Resumable,
        ])
    });
    let supported_crash_repetitions = overrides.supported_crash_repetitions.unwrap_or_else(|| {
        BTreeSet::from([
            FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
            FirewallCrashRepetitionBehavior::ReadOnlySafeReplay,
        ])
    });
    FirewallMemberDeclarationConstructorParams {
        identifier,
        accepted_rule_forms,
        accepted_presence_forms,
        required_cross_slot_relations,
        admitted_port_envelope,
        max_explicit_range_ports: overrides
            .max_explicit_range_ports
            .unwrap_or(MAX_EXPLICIT_FIREWALL_PORT_SPAN),
        supported_finality_modes,
        supported_crash_repetitions,
        refusal_posture: overrides
            .refusal_posture
            .unwrap_or(FirewallRefusalPosture::PreEffectRefusalOnly),
    }
}

/// Builds a real validated [`FirewallMemberDeclaration`] via [`FirewallMemberDeclaration::try_new`].
pub fn build_firewall_member_declaration(
    overrides: FirewallMemberDeclarationConstructorParamsOverrides,
) -> FirewallMemberDeclaration {
    FirewallMemberDeclaration::try_new(build_firewall_member_declaration_constructor_params(
        overrides,
    ))
    .expect(
        "built FirewallMemberDeclarationConstructorParams satisfy FirewallMemberDeclaration invariants",
    )
}
