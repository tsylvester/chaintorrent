//! Synchronous malformed-`PrincipalId` `proptest` sample generation (with pre-shrunk `ValueTree` chains), provisional companion-rule seeding, and producer case minimization helpers.

use std::collections::BTreeSet;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::arb_malformed_principal_id;

use crate::declaration::{
    FirewallConsentPolicyNarrowing, FirewallFinalityMode, FirewallMemberDeclaration,
    FirewallOperationKind, FirewallRuleFormDescriptor, FirewallRuleLabel,
    FirewallRuleLabelConstructorParams, FirewallRuleSpec, FirewallRuleSpecConstructorParams,
    FirewallStageEffectMode,
};

use super::contract_samples::{
    build_admitted_port_range, build_interface_target_for_scope, build_plan_params_for_rule_form,
    draw_presence_sample, draw_rule_label, enumerate_accepted_combinations,
    make_stage_key_for_operation,
};
use super::interface_contract::{
    FirewallConsumerContractCheck, FirewallConsumerRegressionCase,
    FirewallConsumerRegressionSubject, FirewallPresenceNonceSample, FirewallProducerRegressionCase,
    InternalMalformedPrincipalProbe, InternalMalformedPrincipalProbesReturn,
};

const MAX_MALFORMED_SHRINK_STEPS: usize = 8_usize;

/// Synchronously generates malformed `PrincipalId` consumer probes along with pre-shrunk `ValueTree::simplify()` candidate chains, dropping all `!Send` `proptest` handles before return.
pub(super) fn generate_malformed_principal_cases(
    declaration: &FirewallMemberDeclaration,
    samples_per_form: usize,
    rng_seed: [u8; 32],
) -> InternalMalformedPrincipalProbesReturn {
    let combinations = enumerate_accepted_combinations(declaration);
    if combinations.is_empty() {
        return Err("member declaration yielded zero accepted combinations".to_owned());
    }
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &rng_seed),
    );
    let mut seen_forms = BTreeSet::new();
    let mut selected_combinations = Vec::new();
    for combination in &combinations {
        if seen_forms.insert(combination.rule_form.base().principal_form) {
            selected_combinations.push(*combination);
        }
    }
    let mut out = Vec::new();
    let mut seq = 1_000_u64;

    for combination in selected_combinations {
        let port_range = build_admitted_port_range(
            declaration,
            combination.rule_form.base().privilege_scope,
            combination.rule_form.base().port_selection_mode,
            0_u16,
        )
        .ok_or_else(|| "unable to build port range for malformed principal probe".to_owned())?;
        let plan_params = build_plan_params_for_rule_form(
            combination.rule_form,
            combination.effect_mode,
            port_range,
        )?;
        let interface_target = build_interface_target_for_scope(
            combination.rule_form.base().interface_scope,
            port_range.start_port(),
            false,
        )?;
        for _sample_idx in 0..samples_per_form {
            let rule_label = draw_rule_label(&mut runner)?;
            let presence_sample = draw_presence_sample(&mut runner, combination.presence_form)?;
            let mut tree = arb_malformed_principal_id(combination.rule_form.base().principal_form)
                .new_tree(&mut runner)
                .map_err(|err| {
                    format!("malformed PrincipalId proptest generation failed: {err}")
                })?;
            let primary_principal = tree.current();
            let primary_spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
                rule_label: rule_label.clone(),
                rule_form: combination.rule_form,
                port_range,
                interface_target,
                authorizing_principal: primary_principal,
            })
            .map_err(|err| format!("malformed principal rule spec construction failed: {err}"))?;
            let primary_key =
                make_stage_key_for_operation(combination.rule_form.operation_kind(), 0x43_u8, seq)?;
            seq = seq.saturating_add(1);
            let primary_case = FirewallConsumerRegressionCase {
                check: FirewallConsumerContractCheck::MalformedPrincipalValueRefused,
                subject: FirewallConsumerRegressionSubject::MalformedPrincipalFresh {
                    plan_params,
                    rule_spec: primary_spec,
                    presence_sample: presence_sample.clone(),
                    idempotency_key: primary_key,
                },
            };

            let mut shrinks = Vec::new();
            for _step in 0..MAX_MALFORMED_SHRINK_STEPS {
                if !tree.simplify() {
                    break;
                }
                let shrunk_principal = tree.current();
                if let Ok(shrunk_spec) =
                    FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
                        rule_label: rule_label.clone(),
                        rule_form: combination.rule_form,
                        port_range,
                        interface_target,
                        authorizing_principal: shrunk_principal,
                    })
                    && let Ok(shrunk_key) = make_stage_key_for_operation(
                        combination.rule_form.operation_kind(),
                        0x44_u8,
                        seq,
                    )
                {
                    seq = seq.saturating_add(1);
                    shrinks.push(FirewallConsumerRegressionCase {
                        check: FirewallConsumerContractCheck::MalformedPrincipalValueRefused,
                        subject: FirewallConsumerRegressionSubject::MalformedPrincipalFresh {
                            plan_params,
                            rule_spec: shrunk_spec,
                            presence_sample: presence_sample.clone(),
                            idempotency_key: shrunk_key,
                        },
                    });
                }
            }
            out.push(InternalMalformedPrincipalProbe {
                primary_case,
                shrinks,
            });
        }
    }
    Ok(out)
}

/// Builds a companion provisional `ApplyConsentedRule` (`Compensable`) case ahead of `FinalizeProvisionalRule` or `CompensateRule` when admitted by `declaration`.
pub(super) fn build_provisional_seed_case(
    declaration: &FirewallMemberDeclaration,
    case: &FirewallProducerRegressionCase,
    seed_sequence: u64,
) -> Option<FirewallProducerRegressionCase> {
    let active_consent = match case.rule_spec.rule_form() {
        FirewallRuleFormDescriptor::FinalizeProvisionalRule { consent_policy, .. } => {
            Some(consent_policy)
        }
        FirewallRuleFormDescriptor::CompensateRule { consent_policy, .. } => {
            case.rule_spec.rule_form().active_consent_policy().or({
                match consent_policy.into_narrowing() {
                    FirewallConsentPolicyNarrowing::Active(active) => Some(active),
                    FirewallConsentPolicyNarrowing::Disabled => None,
                }
            })
        }
        FirewallRuleFormDescriptor::ApplyConsentedRule { .. }
        | FirewallRuleFormDescriptor::QueryRuleState { .. } => None,
    }?;
    if !declaration
        .supported_finality_modes()
        .contains(&FirewallFinalityMode::Compensable)
    {
        return None;
    }
    let apply_rule_form = FirewallRuleFormDescriptor::ApplyConsentedRule {
        base: case.rule_spec.rule_form().base(),
        consent_policy: active_consent,
    };
    if !declaration.accepted_rule_forms().contains(&apply_rule_form) {
        return None;
    }
    let apply_effect = FirewallStageEffectMode::IrreversibleMutation {
        finality_mode: FirewallFinalityMode::Compensable,
    };
    let apply_plan = build_plan_params_for_rule_form(
        apply_rule_form,
        apply_effect,
        case.plan_params.port_range(),
    )
    .ok()?;
    let apply_spec = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
        rule_label: case.rule_spec.rule_label().clone(),
        rule_form: apply_rule_form,
        port_range: case.rule_spec.port_range(),
        interface_target: case.rule_spec.interface_target(),
        authorizing_principal: case.rule_spec.authorizing_principal().clone(),
    })
    .ok()?;
    let apply_key =
        make_stage_key_for_operation(FirewallOperationKind::ApplyRule, 0x33_u8, seed_sequence)
            .ok()?;
    Some(FirewallProducerRegressionCase {
        plan_params: apply_plan,
        rule_spec: apply_spec,
        presence_sample: case.presence_sample.clone(),
        idempotency_key: apply_key,
    })
}

/// Builds simpler candidate cases for reducing a failing producer case without holding `!Send` handles across `.await`.
pub(super) fn minimize_producer_candidates(
    failing_case: &FirewallProducerRegressionCase,
) -> Vec<FirewallProducerRegressionCase> {
    let mut candidates = Vec::new();
    let minimal_label = FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
        label: "a".to_owned(),
    })
    .ok();
    let minimal_presence =
        failing_case
            .presence_sample
            .as_ref()
            .map(|sample| FirewallPresenceNonceSample {
                active_form: sample.active_form,
                nonce_bytes: vec![1_u8; sample.active_form.declared_nonce_bytes()],
            });
    if let Some(label) = minimal_label
        && let Ok(spec) = FirewallRuleSpec::try_new(FirewallRuleSpecConstructorParams {
            rule_label: label,
            rule_form: failing_case.rule_spec.rule_form(),
            port_range: failing_case.rule_spec.port_range(),
            interface_target: failing_case.rule_spec.interface_target(),
            authorizing_principal: failing_case.rule_spec.authorizing_principal().clone(),
        })
        && let Ok(key) = make_stage_key_for_operation(
            failing_case.plan_params.operation_kind(),
            0x71_u8,
            9_991_u64,
        )
    {
        candidates.push(FirewallProducerRegressionCase {
            plan_params: failing_case.plan_params,
            rule_spec: spec,
            presence_sample: minimal_presence,
            idempotency_key: key,
        });
    }
    candidates
}
