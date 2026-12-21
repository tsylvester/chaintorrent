//! Boundary-probe case builders for [`super::run_firewall_consumer_contract`] covering all eleven [`FirewallBoundaryProbeKind`] probes at and outside declared bounds.

use crate::declaration::{
    FirewallMemberDeclaration, FirewallPortRange, FirewallPortRangeConstructorParams,
    FirewallPortSelectionMode, FirewallPrivilegeScope, MAX_EXPLICIT_FIREWALL_PORT_SPAN,
    MAX_FIREWALL_PORT, MAX_FIREWALL_RULE_LABEL_BYTES, MIN_FIREWALL_PORT,
    MIN_FIREWALL_RULE_LABEL_BYTES, MIN_UNPRIVILEGED_FIREWALL_PORT,
};
use crate::error::FirewallDisposition;

use super::consumer_probes::{build_spec_with_label, default_presence_sample_for};
use super::contract_samples::{
    admissible_port_bounds, build_admitted_port_range, build_plan_params_for_rule_form,
    make_stage_key_for_operation,
};
use super::interface_contract::{
    AcceptedCombination, FirewallBoundaryProbeKind, FirewallConsumerContractCheck,
    FirewallConsumerRegressionCase, FirewallConsumerRegressionSubject, InternalBoundaryProbeEntry,
    InternalBoundaryProbePushReturn, InternalBoundaryProbesGenReturn,
};

const fn is_single_port_probe_mode(mode: FirewallPortSelectionMode) -> bool {
    match mode {
        FirewallPortSelectionMode::ExplicitPort | FirewallPortSelectionMode::Random => true,
        FirewallPortSelectionMode::ExplicitRange => false,
    }
}

struct BoundaryProbeSpec<'a> {
    probe_kind: FirewallBoundaryProbeKind,
    combo: AcceptedCombination,
    range: FirewallPortRange,
    label_text: String,
    presence_fill: u8,
    target_identifier: Option<crate::declaration::FirewallIdentifier>,
    _marker: std::marker::PhantomData<&'a ()>,
}

fn push_accepted_probe(
    probes: &mut Vec<InternalBoundaryProbeEntry>,
    spec_in: BoundaryProbeSpec<'_>,
    seq: &mut u64,
) -> InternalBoundaryProbePushReturn {
    let Ok(plan) = build_plan_params_for_rule_form(
        spec_in.combo.rule_form,
        spec_in.combo.effect_mode,
        spec_in.range,
    ) else {
        return Ok(());
    };
    let Ok(spec) =
        build_spec_with_label(spec_in.label_text, spec_in.combo.rule_form, spec_in.range)
    else {
        return Ok(());
    };
    *seq = seq.saturating_add(1);
    probes.push(InternalBoundaryProbeEntry {
        probe_kind: spec_in.probe_kind,
        regression_case: FirewallConsumerRegressionCase {
            check: FirewallConsumerContractCheck::AtDeclaredBoundSucceeds,
            subject: FirewallConsumerRegressionSubject::AcceptedFresh {
                plan_params: plan,
                rule_spec: spec,
                presence_sample: default_presence_sample_for(
                    spec_in.combo.presence_form,
                    spec_in.presence_fill,
                ),
                idempotency_key: make_stage_key_for_operation(
                    spec_in.combo.rule_form.operation_kind(),
                    spec_in.presence_fill,
                    *seq,
                )?,
            },
        },
    });
    Ok(())
}

fn push_refusal_probe(
    probes: &mut Vec<InternalBoundaryProbeEntry>,
    spec_in: BoundaryProbeSpec<'_>,
    seq: &mut u64,
) -> InternalBoundaryProbePushReturn {
    let Some(target_identifier) = spec_in.target_identifier else {
        return Ok(());
    };
    let Ok(plan) = build_plan_params_for_rule_form(
        spec_in.combo.rule_form,
        spec_in.combo.effect_mode,
        spec_in.range,
    ) else {
        return Ok(());
    };
    let Ok(spec) =
        build_spec_with_label(spec_in.label_text, spec_in.combo.rule_form, spec_in.range)
    else {
        return Ok(());
    };
    *seq = seq.saturating_add(1);
    probes.push(InternalBoundaryProbeEntry {
        probe_kind: spec_in.probe_kind,
        regression_case: FirewallConsumerRegressionCase {
            check: FirewallConsumerContractCheck::OutsideDeclaredBoundRefused,
            subject: FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
                target_identifier,
                plan_params: plan,
                rule_spec: spec,
                presence_sample: default_presence_sample_for(
                    spec_in.combo.presence_form,
                    spec_in.presence_fill,
                ),
                idempotency_key: make_stage_key_for_operation(
                    spec_in.combo.rule_form.operation_kind(),
                    spec_in.presence_fill,
                    *seq,
                )?,
                expected_disposition: FirewallDisposition::ValueRefusal,
            },
        },
    });
    Ok(())
}

/// Builds boundary probes at and immediately outside declared envelope, unprivileged floor, explicit range, and rule-label bounds across all eleven [`FirewallBoundaryProbeKind`] variants.
pub(super) fn build_boundary_probe_cases(
    declaration: &FirewallMemberDeclaration,
    accepted: &[AcceptedCombination],
) -> InternalBoundaryProbesGenReturn {
    let mut probes = Vec::new();
    let identifier = declaration.identifier();
    let envelope = declaration.admitted_port_envelope();
    let mut seq = 7_000_u64;

    let single_port_combo = accepted
        .iter()
        .copied()
        .find(|c| is_single_port_probe_mode(c.rule_form.base().port_selection_mode));
    let unpriv_single_combo = accepted.iter().copied().find(|c| {
        c.rule_form.base().privilege_scope == FirewallPrivilegeScope::UnprivilegedApplicationPrompt
            && is_single_port_probe_mode(c.rule_form.base().port_selection_mode)
    });
    let range_combo = accepted.iter().copied().find(|c| {
        c.rule_form.base().port_selection_mode == FirewallPortSelectionMode::ExplicitRange
    });

    if let Some(combo) = single_port_combo {
        if let Some(bounds) =
            admissible_port_bounds(declaration, combo.rule_form.base().privilege_scope)
        {
            let lower = bounds.lower_port;
            let upper = bounds.upper_port;
            if lower == envelope.start_port()
                && let Ok(range) = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                    start_port: lower,
                    end_port: lower,
                })
            {
                push_accepted_probe(
                    &mut probes,
                    BoundaryProbeSpec {
                        probe_kind: FirewallBoundaryProbeKind::AdmittedEnvelopeStartPort,
                        combo,
                        range,
                        label_text: "probe.env.start".to_owned(),
                        presence_fill: 0x61_u8,
                        target_identifier: None,
                        _marker: std::marker::PhantomData,
                    },
                    &mut seq,
                )?;
            }
            if upper == envelope.end_port()
                && let Ok(range) = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                    start_port: upper,
                    end_port: upper,
                })
            {
                push_accepted_probe(
                    &mut probes,
                    BoundaryProbeSpec {
                        probe_kind: FirewallBoundaryProbeKind::AdmittedEnvelopeEndPort,
                        combo,
                        range,
                        label_text: "probe.env.end".to_owned(),
                        presence_fill: 0x62_u8,
                        target_identifier: None,
                        _marker: std::marker::PhantomData,
                    },
                    &mut seq,
                )?;
            }
        }
        if envelope.start_port() > MIN_FIREWALL_PORT {
            let below = envelope.start_port().saturating_sub(1);
            if let Ok(range) = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: below,
                end_port: below,
            }) {
                push_refusal_probe(
                    &mut probes,
                    BoundaryProbeSpec {
                        probe_kind: FirewallBoundaryProbeKind::BelowAdmittedEnvelopeStartPort,
                        combo,
                        range,
                        label_text: "probe.env.below".to_owned(),
                        presence_fill: 0x63_u8,
                        target_identifier: Some(identifier),
                        _marker: std::marker::PhantomData,
                    },
                    &mut seq,
                )?;
            }
        }
        if envelope.end_port() < MAX_FIREWALL_PORT {
            let above = envelope.end_port().saturating_add(1);
            if let Ok(range) = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: above,
                end_port: above,
            }) {
                push_refusal_probe(
                    &mut probes,
                    BoundaryProbeSpec {
                        probe_kind: FirewallBoundaryProbeKind::AboveAdmittedEnvelopeEndPort,
                        combo,
                        range,
                        label_text: "probe.env.above".to_owned(),
                        presence_fill: 0x64_u8,
                        target_identifier: Some(identifier),
                        _marker: std::marker::PhantomData,
                    },
                    &mut seq,
                )?;
            }
        }
    }

    if let Some(combo) = unpriv_single_combo {
        if envelope.contains_port(MIN_UNPRIVILEGED_FIREWALL_PORT)
            && let Ok(range) = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
                end_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
            })
        {
            push_accepted_probe(
                &mut probes,
                BoundaryProbeSpec {
                    probe_kind: FirewallBoundaryProbeKind::MinUnprivilegedPortAtBound,
                    combo,
                    range,
                    label_text: "probe.unpriv.at".to_owned(),
                    presence_fill: 0x65_u8,
                    target_identifier: None,
                    _marker: std::marker::PhantomData,
                },
                &mut seq,
            )?;
        }
        let priv_port = MIN_UNPRIVILEGED_FIREWALL_PORT.saturating_sub(1);
        if let Ok(range) = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
            start_port: priv_port,
            end_port: priv_port,
        }) {
            push_refusal_probe(
                &mut probes,
                BoundaryProbeSpec {
                    probe_kind: FirewallBoundaryProbeKind::BelowMinUnprivilegedPort,
                    combo,
                    range,
                    label_text: "probe.unpriv.below".to_owned(),
                    presence_fill: 0x66_u8,
                    target_identifier: Some(identifier),
                    _marker: std::marker::PhantomData,
                },
                &mut seq,
            )?;
        }
    }

    if let Some(combo) = range_combo
        && let Some(bounds) =
            admissible_port_bounds(declaration, combo.rule_form.base().privilege_scope)
    {
        let lower = bounds.lower_port;
        let upper = bounds.upper_port;
        let member_max = declaration.max_explicit_range_ports();
        if upper >= lower.saturating_add(1)
            && member_max >= 2
            && let Ok(range) = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: lower,
                end_port: lower.saturating_add(1),
            })
        {
            push_accepted_probe(
                &mut probes,
                BoundaryProbeSpec {
                    probe_kind: FirewallBoundaryProbeKind::ExplicitRangeMinTwoPorts,
                    combo,
                    range,
                    label_text: "probe.range.min2".to_owned(),
                    presence_fill: 0x67_u8,
                    target_identifier: None,
                    _marker: std::marker::PhantomData,
                },
                &mut seq,
            )?;
        }
        let max_end = lower.saturating_add(member_max.saturating_sub(1));
        if member_max >= 2
            && max_end <= upper
            && let Ok(range) = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: lower,
                end_port: max_end,
            })
        {
            push_accepted_probe(
                &mut probes,
                BoundaryProbeSpec {
                    probe_kind: FirewallBoundaryProbeKind::ExplicitRangeMemberMaxPorts,
                    combo,
                    range,
                    label_text: "probe.range.max".to_owned(),
                    presence_fill: 0x68_u8,
                    target_identifier: None,
                    _marker: std::marker::PhantomData,
                },
                &mut seq,
            )?;
        }
        if member_max < MAX_EXPLICIT_FIREWALL_PORT_SPAN {
            let over_end = lower.saturating_add(member_max);
            if over_end > lower
                && let Ok(range) = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                    start_port: lower,
                    end_port: over_end,
                })
            {
                push_refusal_probe(
                    &mut probes,
                    BoundaryProbeSpec {
                        probe_kind: FirewallBoundaryProbeKind::AboveExplicitRangeMemberMaxPorts,
                        combo,
                        range,
                        label_text: "probe.range.over".to_owned(),
                        presence_fill: 0x69_u8,
                        target_identifier: Some(identifier),
                        _marker: std::marker::PhantomData,
                    },
                    &mut seq,
                )?;
            }
        }
    }

    if let Some(combo) = accepted.first().copied()
        && let Some(range) = build_admitted_port_range(
            declaration,
            combo.rule_form.base().privilege_scope,
            combo.rule_form.base().port_selection_mode,
            0_u16,
        )
    {
        push_accepted_probe(
            &mut probes,
            BoundaryProbeSpec {
                probe_kind: FirewallBoundaryProbeKind::RuleLabelMinLength,
                combo,
                range,
                label_text: "a".repeat(MIN_FIREWALL_RULE_LABEL_BYTES),
                presence_fill: 0x6A_u8,
                target_identifier: None,
                _marker: std::marker::PhantomData,
            },
            &mut seq,
        )?;
        push_accepted_probe(
            &mut probes,
            BoundaryProbeSpec {
                probe_kind: FirewallBoundaryProbeKind::RuleLabelMaxLength,
                combo,
                range,
                label_text: "z".repeat(MAX_FIREWALL_RULE_LABEL_BYTES),
                presence_fill: 0x6B_u8,
                target_identifier: None,
                _marker: std::marker::PhantomData,
            },
            &mut seq,
        )?;
    }

    Ok(probes)
}
