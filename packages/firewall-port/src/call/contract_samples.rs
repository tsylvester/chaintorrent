//! Synchronous `proptest`-backed sample batch generators, accepted-combination enumeration, and provisional-seeding helpers for `test-support` firewall contract runners.

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    MIN_ISSUED_AT_UNIX_MILLIS, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use proptest::collection;
use proptest::prelude::{Strategy, any};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, arb_principal_id_for_form,
};
use protocol_products::swarm_locators::{Ipv4PeerEndpoint, Ipv6PeerEndpoint};

use crate::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, admit_firewall_composition,
};
use crate::declaration::{
    FirewallActivePresenceForm, FirewallFinalityMode, FirewallInputForms, FirewallInterfaceScope,
    FirewallInterfaceTarget, FirewallInterfaceTargetConstructorParams, FirewallInterfaceTargetKind,
    FirewallMemberDeclaration, FirewallOperationKind, FirewallPortRange,
    FirewallPortRangeConstructorParams, FirewallPortSelectionMode,
    FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRuleFormDescriptor,
    FirewallRuleLabel, FirewallRuleLabelConstructorParams, FirewallRuleSpec,
    FirewallRuleSpecConstructorParams, FirewallStageEffectMode, FirewallStagePlanParams,
    FirewallStagePlanParamsConstructorParams, MAX_EXPLICIT_FIREWALL_PORT_SPAN,
    MIN_UNPRIVILEGED_FIREWALL_PORT,
};

use super::interface_contract::{
    AcceptedCombination, FirewallPresenceNonceSample, FirewallProducerRegressionCase,
    InternalAdmissiblePortBounds, InternalInterfaceTargetGenReturn, InternalOptionalPortBounds,
    InternalPlanParamsGenReturn, InternalPresenceSampleGenReturn, InternalPrincipalIdGenReturn,
    InternalProducerSampleBatch, InternalProducerSampleBatchesReturn, InternalRuleLabelGenReturn,
    InternalStageKeyGenReturn,
};

const LABEL_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789._-";

pub(super) fn default_scope_for_operation(
    operation: FirewallOperationKind,
) -> ExecutionIdempotencyScopeKind {
    match operation {
        FirewallOperationKind::ApplyRule | FirewallOperationKind::QueryRule => {
            ExecutionIdempotencyScopeKind::StageExecution
        }
        FirewallOperationKind::CompensateRule => ExecutionIdempotencyScopeKind::SagaCompensation,
        FirewallOperationKind::FinalizeRule => ExecutionIdempotencyScopeKind::SagaFinalizer,
    }
}

pub(super) fn make_stage_key_with_scope(
    scope_kind: IdempotencyScopeKind,
    domain_tag: u8,
    sequence: u64,
) -> InternalStageKeyGenReturn {
    let mut correlation_id = [domain_tag.max(1_u8); CORRELATION_ID_BYTE_LENGTH];
    let seq_bytes = sequence.to_le_bytes();
    for (slot, &byte) in correlation_id.iter_mut().zip(seq_bytes.iter()) {
        *slot = byte ^ domain_tag.max(1_u8);
    }
    if correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
        correlation_id[0] = 1_u8;
    }
    let mut stage_identity_digest = [0xA5_u8 ^ domain_tag; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    for (slot, &byte) in stage_identity_digest.iter_mut().zip(seq_bytes.iter()) {
        *slot = byte ^ 0x5A_u8;
    }
    if stage_identity_digest == [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] {
        stage_identity_digest[0] = 1_u8;
    }
    let issued_at_unix_millis = MIN_ISSUED_AT_UNIX_MILLIS
        .saturating_add(1_700_000_000_000_u64)
        .saturating_add(sequence);
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .map_err(|err| format!("stage key construction failed: {err}"))
}

pub(super) fn make_stage_key_for_operation(
    operation: FirewallOperationKind,
    domain_tag: u8,
    sequence: u64,
) -> InternalStageKeyGenReturn {
    make_stage_key_with_scope(
        default_scope_for_operation(operation).into_scope_kind(),
        domain_tag,
        sequence,
    )
}

pub(super) fn admissible_port_bounds(
    declaration: &FirewallMemberDeclaration,
    privilege_scope: FirewallPrivilegeScope,
) -> InternalOptionalPortBounds {
    let env = declaration.admitted_port_envelope();
    let lower_port = match privilege_scope {
        FirewallPrivilegeScope::UnprivilegedApplicationPrompt => {
            env.start_port().max(MIN_UNPRIVILEGED_FIREWALL_PORT)
        }
        FirewallPrivilegeScope::ElevatedSystemRule => env.start_port(),
    };
    let upper_port = env.end_port();
    if lower_port <= upper_port {
        Some(InternalAdmissiblePortBounds {
            lower_port,
            upper_port,
        })
    } else {
        None
    }
}

pub(super) fn build_admitted_port_range(
    declaration: &FirewallMemberDeclaration,
    privilege_scope: FirewallPrivilegeScope,
    selection_mode: FirewallPortSelectionMode,
    offset: u16,
) -> Option<FirewallPortRange> {
    let bounds = admissible_port_bounds(declaration, privilege_scope)?;
    let lower = bounds.lower_port;
    let upper = bounds.upper_port;
    let span = upper.saturating_sub(lower);
    match selection_mode {
        FirewallPortSelectionMode::ExplicitPort => {
            let port_offset = offset.checked_rem(span.saturating_add(1)).unwrap_or(0_u16);
            let port = lower.saturating_add(port_offset);
            FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: port,
                end_port: port,
            })
            .ok()
        }
        FirewallPortSelectionMode::Random => {
            let start_offset = offset.checked_rem(span.saturating_add(1)).unwrap_or(0_u16);
            let start = lower.saturating_add(start_offset);
            let remaining = upper.saturating_sub(start);
            let width = remaining.min(16_u16);
            let end = start.saturating_add(width);
            FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: start,
                end_port: end,
            })
            .ok()
        }
        FirewallPortSelectionMode::ExplicitRange => {
            let max_span = declaration
                .max_explicit_range_ports()
                .min(MAX_EXPLICIT_FIREWALL_PORT_SPAN);
            if max_span < 2 || span < 1 {
                return None;
            }
            let max_width = max_span.saturating_sub(1).min(span);
            let start_slack = span.saturating_sub(max_width);
            let start_offset = offset
                .checked_rem(start_slack.saturating_add(1))
                .unwrap_or(0_u16);
            let start = lower.saturating_add(start_offset);
            let width_offset = offset.checked_rem(max_width).unwrap_or(0_u16);
            let width = 1_u16.saturating_add(width_offset);
            let end = start.saturating_add(width).min(upper);
            if end <= start {
                return None;
            }
            FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: start,
                end_port: end,
            })
            .ok()
        }
    }
}

pub(super) fn build_interface_target_for_scope(
    scope: FirewallInterfaceScope,
    port: u16,
    use_ipv6: bool,
) -> InternalInterfaceTargetGenReturn {
    let target = match scope {
        FirewallInterfaceScope::All => FirewallInterfaceTargetKind::AllInterfaces,
        FirewallInterfaceScope::Loopback => FirewallInterfaceTargetKind::LoopbackOnly,
        FirewallInterfaceScope::LocalNetwork => FirewallInterfaceTargetKind::LocalNetworkOnly,
        FirewallInterfaceScope::GlobalUnicast => FirewallInterfaceTargetKind::GlobalUnicastOnly,
        FirewallInterfaceScope::SpecificEndpoint => {
            if use_ipv6 {
                let mut octets = [0_u8; 16];
                octets[15] = 1_u8;
                FirewallInterfaceTargetKind::SpecificIpv6(Ipv6PeerEndpoint { octets, port })
            } else {
                FirewallInterfaceTargetKind::SpecificIpv4(Ipv4PeerEndpoint {
                    octets: [127_u8, 0_u8, 0_u8, 1_u8],
                    port,
                })
            }
        }
    };
    FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams { target })
        .map_err(|err| format!("interface target construction failed: {err}"))
}

pub(super) fn build_plan_params_for_rule_form(
    rule_form: FirewallRuleFormDescriptor,
    effect_mode: FirewallStageEffectMode,
    port_range: FirewallPortRange,
) -> InternalPlanParamsGenReturn {
    let base = rule_form.base();
    FirewallStagePlanParams::try_new(FirewallStagePlanParamsConstructorParams {
        operation_kind: rule_form.operation_kind(),
        effect_mode,
        protocol: base.protocol,
        port_selection_mode: base.port_selection_mode,
        port_range,
        interface_scope: base.interface_scope,
        port_mapping: base.port_mapping,
        consent_policy: rule_form.consent_policy(),
        privilege_scope: base.privilege_scope,
    })
    .map_err(|err| format!("stage plan params construction failed: {err}"))
}

/// Enumerates all `(rule_form, presence_form, effect_mode)` combinations passing `ReceiptCheck` admission for `declaration`.
pub(super) fn enumerate_accepted_combinations(
    declaration: &FirewallMemberDeclaration,
) -> Vec<AcceptedCombination> {
    let mut combinations = Vec::new();
    for &rule_form in declaration.accepted_rule_forms() {
        let candidate_effects: Vec<FirewallStageEffectMode> = match rule_form {
            FirewallRuleFormDescriptor::QueryRuleState { .. } => {
                vec![FirewallStageEffectMode::ReadOnlyInspection]
            }
            FirewallRuleFormDescriptor::FinalizeProvisionalRule { .. } => {
                if declaration
                    .supported_finality_modes()
                    .contains(&FirewallFinalityMode::Compensable)
                {
                    vec![FirewallStageEffectMode::IrreversibleMutation {
                        finality_mode: FirewallFinalityMode::Compensable,
                    }]
                } else {
                    Vec::new()
                }
            }
            FirewallRuleFormDescriptor::ApplyConsentedRule { .. }
            | FirewallRuleFormDescriptor::CompensateRule { .. } => declaration
                .supported_finality_modes()
                .iter()
                .map(
                    |&finality_mode| FirewallStageEffectMode::IrreversibleMutation {
                        finality_mode,
                    },
                )
                .collect(),
        };

        let Some(probe_range) = build_admitted_port_range(
            declaration,
            rule_form.base().privilege_scope,
            rule_form.base().port_selection_mode,
            0_u16,
        ) else {
            continue;
        };

        for effect_mode in candidate_effects {
            let Ok(plan_params) =
                build_plan_params_for_rule_form(rule_form, effect_mode, probe_range)
            else {
                continue;
            };
            let exec_scope = default_scope_for_operation(rule_form.operation_kind());
            for &presence_form in declaration.accepted_presence_forms() {
                let admission = admit_firewall_composition(
                    &FirewallAcceptanceDeps,
                    FirewallAcceptanceParams {
                        declaration: declaration.clone(),
                        plan_params,
                        check_mode: FirewallAcceptanceMode::ReceiptCheck,
                        required_reachability: None,
                    },
                    FirewallAcceptancePayload {
                        input_forms: FirewallInputForms {
                            rule_spec: rule_form,
                            presence_authorization: presence_form,
                        },
                        expected_principal_form: Some(rule_form.base().principal_form),
                        presence_single_use_form: presence_form.single_use_form_descriptor(),
                        execution_scope: Some(exec_scope),
                    },
                );
                if admission.is_ok() {
                    combinations.push(AcceptedCombination {
                        rule_form,
                        presence_form,
                        effect_mode,
                    });
                }
            }
        }
    }
    combinations
}

pub(super) fn draw_rule_label(runner: &mut TestRunner) -> InternalRuleLabelGenReturn {
    let strategy = (
        0_usize..36_usize,
        collection::vec(0_usize..LABEL_ALPHABET.len(), 1_usize..=24_usize),
    );
    let tree = strategy
        .new_tree(runner)
        .map_err(|err| format!("rule label proptest generation failed: {err}"))?;
    let (first_idx, rest) = tree.current();
    let mut bytes = Vec::with_capacity(rest.len().saturating_add(1));
    bytes.push(*LABEL_ALPHABET.get(first_idx).unwrap_or(&b'r'));
    for idx in rest {
        bytes.push(*LABEL_ALPHABET.get(idx).unwrap_or(&b'0'));
    }
    let label = String::from_utf8(bytes)
        .map_err(|err| format!("rule label UTF-8 conversion failed: {err}"))?;
    FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams { label })
        .map_err(|err| format!("rule label validation failed: {err}"))
}

pub(super) fn draw_presence_sample(
    runner: &mut TestRunner,
    presence_form: FirewallPresenceSlotFormDescriptor,
) -> InternalPresenceSampleGenReturn {
    let active_form = match presence_form {
        FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery => return Ok(None),
        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32 => {
            FirewallActivePresenceForm::SingleUsePresenceNonce32
        }
        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64 => {
            FirewallActivePresenceForm::SingleUsePresenceNonce64
        }
    };
    let width = active_form.declared_nonce_bytes();
    let tree = collection::vec(any::<u8>(), width)
        .new_tree(runner)
        .map_err(|err| format!("presence nonce proptest generation failed: {err}"))?;
    let mut nonce_bytes = tree.current();
    if nonce_bytes.iter().all(|&byte| byte == 0_u8)
        && let Some(first) = nonce_bytes.first_mut()
    {
        *first = 1_u8;
    }
    Ok(Some(FirewallPresenceNonceSample {
        active_form,
        nonce_bytes,
    }))
}

fn draw_principal_id(
    runner: &mut TestRunner,
    principal_form: PrincipalIdFormDescriptor,
) -> InternalPrincipalIdGenReturn {
    let tree = arb_principal_id_for_form(principal_form)
        .new_tree(runner)
        .map_err(|err| format!("PrincipalId proptest generation failed: {err}"))?;
    Ok(tree.current())
}

/// Synchronously generates deterministic `Send`-safe producer sample batches per accepted combination, dropping all `!Send` `proptest` handles before return.
pub(super) fn generate_producer_sample_batches(
    declaration: &FirewallMemberDeclaration,
    samples_per_form: usize,
    rng_seed: [u8; 32],
) -> InternalProducerSampleBatchesReturn {
    let combinations = enumerate_accepted_combinations(declaration);
    if combinations.is_empty() {
        return Err("member declaration yielded zero accepted combinations".to_owned());
    }
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &rng_seed),
    );
    let mut batches = Vec::with_capacity(combinations.len());
    let mut seq = 1_u64;

    for combination in combinations {
        let mut cases = Vec::with_capacity(samples_per_form);
        for sample_idx in 0..samples_per_form {
            let offset = u16::try_from(sample_idx).unwrap_or(u16::MAX);
            let port_range = build_admitted_port_range(
                declaration,
                combination.rule_form.base().privilege_scope,
                combination.rule_form.base().port_selection_mode,
                offset,
            )
            .ok_or_else(|| "unable to build admitted port range for combination".to_owned())?;
            let plan_params = build_plan_params_for_rule_form(
                combination.rule_form,
                combination.effect_mode,
                port_range,
            )?;
            let rule_label = draw_rule_label(&mut runner)?;
            let use_ipv6 = (sample_idx & 1_usize) == 1_usize;
            let interface_target = build_interface_target_for_scope(
                combination.rule_form.base().interface_scope,
                port_range.start_port(),
                use_ipv6,
            )?;
            let authorizing_principal =
                draw_principal_id(&mut runner, combination.rule_form.base().principal_form)?;
            let rule_spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
                rule_label,
                rule_form: combination.rule_form,
                port_range,
                interface_target,
                authorizing_principal,
            })
            .map_err(|err| format!("rule spec construction failed: {err}"))?;
            let presence_sample = draw_presence_sample(&mut runner, combination.presence_form)?;
            let idempotency_key =
                make_stage_key_for_operation(combination.rule_form.operation_kind(), 0x21_u8, seq)?;
            seq = seq.saturating_add(1);
            cases.push(FirewallProducerRegressionCase {
                plan_params,
                rule_spec,
                presence_sample,
                idempotency_key,
            });
        }
        batches.push(InternalProducerSampleBatch { combination, cases });
    }
    Ok(batches)
}
