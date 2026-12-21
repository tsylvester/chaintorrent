//! Unit tests for port constants, `IFirewallPort` dyn-compatibility, closed-set ordering, identifier spellings and boundary admission, port-mapping and consent-trace predicates, lease contexts, and [`FirewallPortParams`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::future::Future;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, OutputSlotCustodyMode, build_fencing_token,
};
use boundary_wrappers::secret_wrapper::MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH;

use crate::declaration::{
    FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION, FIREWALL_PRESENCE_DIGEST_CUSTOMIZATION,
    FIREWALL_RULE_DIGEST_CUSTOMIZATION, FirewallActiveConsentPolicy, FirewallConsentPolicy,
    FirewallFinalityMode, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallPortMappingPolicy, FirewallRuleAppliedStatus, FirewallRuleBaseFormOverrides,
    FirewallStageEffectMode, FirewallStagePlanParamsConstructorParamsOverrides,
    build_firewall_rule_base_form, build_firewall_stage_plan_params,
};

use super::interface::{
    FIREWALL_OUTPUT_DIGEST_CUSTOMIZATION, FIREWALL_RULE_OUTCOME_CUSTODY_MODE,
    FIREWALL_RULE_OUTCOME_SLOT_INDEX, FirewallConsentTraceDisposition,
    FirewallInvocationEnvelopeKind, FirewallLeaseExecutionMode, FirewallPortConstructionError,
    FirewallPortDomain, FirewallPortFuture, FirewallPortLeaseContext, FirewallPortMappingStatus,
    FirewallPortParams, FirewallPortReturn, IFirewallPort,
};
use super::mock::{
    FirewallPortParamsConstructorParamsOverrides, FirewallStandardPortParamsOverrides,
    build_firewall_port_params_constructor_params, build_firewall_standard_port_params,
};

const UNKNOWN_PORT_TOKEN: &str = "__unknown_firewall_port_token__";

fn collect_btree_order<T: Copy + Ord>(items: &[T]) -> Vec<T> {
    items
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect()
}

fn assert_unit_identifier<T>(
    all: &[T],
    expected_names: &[&'static str],
    domain: FirewallPortDomain,
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> Result<T, FirewallPortConstructionError>,
) where
    T: Copy + Ord + std::fmt::Debug + TryFrom<&'static str, Error = FirewallPortConstructionError>,
{
    assert_eq!(
        all.len(),
        expected_names.len(),
        "domain {}: variant count mismatch",
        domain.name()
    );
    let mut seen_names = BTreeSet::new();
    for (&variant, &expected_name) in all.iter().zip(expected_names.iter()) {
        let actual_name = name_fn(variant);
        assert_eq!(
            actual_name,
            expected_name,
            "domain {}: unexpected canonical spelling for {:?}",
            domain.name(),
            variant
        );
        assert!(
            seen_names.insert(actual_name),
            "domain {}: duplicate spelling {actual_name}",
            domain.name()
        );
        assert_eq!(
            try_from_name_fn(actual_name),
            Ok(variant),
            "domain {}: try_from_name failed for {actual_name}",
            domain.name()
        );
        assert_eq!(
            T::try_from(actual_name),
            Ok(variant),
            "domain {}: TryFrom<&str> failed for {actual_name}",
            domain.name()
        );
    }
    let expected_err = FirewallPortConstructionError::UnknownIdentifierName {
        domain,
        unrecognized_name: UNKNOWN_PORT_TOKEN.to_owned(),
    };
    assert_eq!(
        try_from_name_fn(UNKNOWN_PORT_TOKEN),
        Err(expected_err.clone()),
        "domain {}: try_from_name must refuse unknown spelling",
        domain.name()
    );
    assert_eq!(
        T::try_from(UNKNOWN_PORT_TOKEN),
        Err(expected_err),
        "domain {}: TryFrom<&str> must refuse unknown spelling",
        domain.name()
    );
}

/// Covers: SI-19, ST-06
/// Contract: port constants hold exact disjoint customization bytes within MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH, slot index 0, PublicMultiUse custody, and dyn-compatible Send+Sync IFirewallPort with Send future.
/// Arrange: port constants, declaration customization constants, and compile-time trait object assertions.
/// Act: inspect constant values and validate dyn-compatibility and Send+Sync bounds on IFirewallPort and FirewallPortFuture.
/// Assert: customization length is 36 and disjoint from declaration tags, slot index is 0, custody mode is PublicMultiUse, and dyn IFirewallPort and FirewallPortFuture satisfy Send/Sync bounds.
#[test]
fn port_constants_and_dyn_trait_bounds_hold() {
    // Arrange
    fn assert_port_trait_object_is_dyn_send_sync<T: ?Sized + Send + Sync>() {}
    fn assert_future_is_send<'a, F: Future<Output = FirewallPortReturn> + Send + 'a>() {}

    // Act
    assert_port_trait_object_is_dyn_send_sync::<dyn IFirewallPort>();
    assert_future_is_send::<FirewallPortFuture<'_>>();

    // Assert
    assert_eq!(
        FIREWALL_OUTPUT_DIGEST_CUSTOMIZATION,
        b"chaintorrent.firewall-port.output.v1"
    );
    assert_eq!(FIREWALL_OUTPUT_DIGEST_CUSTOMIZATION.len(), 36);
    assert!(FIREWALL_OUTPUT_DIGEST_CUSTOMIZATION.len() <= MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH);
    assert_ne!(
        FIREWALL_OUTPUT_DIGEST_CUSTOMIZATION,
        FIREWALL_PRESENCE_DIGEST_CUSTOMIZATION
    );
    assert_ne!(
        FIREWALL_OUTPUT_DIGEST_CUSTOMIZATION,
        FIREWALL_RULE_DIGEST_CUSTOMIZATION
    );
    assert_ne!(
        FIREWALL_OUTPUT_DIGEST_CUSTOMIZATION,
        FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION
    );
    assert_eq!(FIREWALL_RULE_OUTCOME_SLOT_INDEX, 0_u16);
    assert_eq!(
        FIREWALL_RULE_OUTCOME_CUSTODY_MODE,
        OutputSlotCustodyMode::PublicMultiUse
    );
} // port_constants_and_dyn_trait_bounds_hold

/// Covers: SI-19, ST-06, BRANCH-CLOSED-SET-ORDER
/// Contract: every unit closed-set identifier's ALL slice and parameterized FirewallPortLeaseContext samples order strictly ascending under Ord and BTreeSet.
/// Arrange: ALL slices of all five unit identifiers and lease-context samples with ascending FencingToken sequences 1 and 2.
/// Act: insert each sequence into BTreeSet and verify pairwise strict ordering.
/// Assert: BTreeSet iteration order equals declaration order and every consecutive pair satisfies left < right.
#[test]
fn closed_set_identifiers_and_lease_context_order_strictly_ascending() {
    // Arrange
    let token_one =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(1) });
    let token_two =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let lease_samples = [
        FirewallPortLeaseContext::StandardExecution,
        FirewallPortLeaseContext::ReclaimedLease {
            fencing_token: token_one,
        },
        FirewallPortLeaseContext::ReclaimedLease {
            fencing_token: token_two,
        },
    ];

    // Act
    let sorted_domains = collect_btree_order(&FirewallPortDomain::ALL);
    let sorted_envelopes = collect_btree_order(&FirewallInvocationEnvelopeKind::ALL);
    let sorted_lease_modes = collect_btree_order(&FirewallLeaseExecutionMode::ALL);
    let sorted_mapping_statuses = collect_btree_order(&FirewallPortMappingStatus::ALL);
    let sorted_consent_dispositions = collect_btree_order(&FirewallConsentTraceDisposition::ALL);
    let sorted_lease_contexts = collect_btree_order(&lease_samples);

    // Assert
    for (label, sorted, expected) in [
        (
            "FirewallPortDomain",
            collect_btree_order(&FirewallPortDomain::ALL) == FirewallPortDomain::ALL,
            FirewallPortDomain::ALL.windows(2).all(|w| w[0] < w[1]),
        ),
        (
            "FirewallInvocationEnvelopeKind",
            sorted_envelopes.as_slice() == FirewallInvocationEnvelopeKind::ALL,
            FirewallInvocationEnvelopeKind::ALL
                .windows(2)
                .all(|w| w[0] < w[1]),
        ),
        (
            "FirewallLeaseExecutionMode",
            sorted_lease_modes.as_slice() == FirewallLeaseExecutionMode::ALL,
            FirewallLeaseExecutionMode::ALL
                .windows(2)
                .all(|w| w[0] < w[1]),
        ),
        (
            "FirewallPortMappingStatus",
            sorted_mapping_statuses.as_slice() == FirewallPortMappingStatus::ALL,
            FirewallPortMappingStatus::ALL
                .windows(2)
                .all(|w| w[0] < w[1]),
        ),
        (
            "FirewallConsentTraceDisposition",
            sorted_consent_dispositions.as_slice() == FirewallConsentTraceDisposition::ALL,
            FirewallConsentTraceDisposition::ALL
                .windows(2)
                .all(|w| w[0] < w[1]),
        ),
        (
            "FirewallPortLeaseContext",
            sorted_lease_contexts.as_slice() == lease_samples,
            lease_samples.windows(2).all(|w| w[0] < w[1]),
        ),
    ] {
        assert!(
            sorted,
            "{label}: BTreeSet iteration order must match declared slice order"
        );
        assert!(expected, "{label}: adjacent elements must strictly ascend");
    }
    assert_eq!(sorted_domains.as_slice(), &FirewallPortDomain::ALL);
} // closed_set_identifiers_and_lease_context_order_strictly_ascending

/// Covers: SI-19, ST-06, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: every unit closed-set identifier maps each variant to its canonical snake-case spelling, admits known spellings via try_from_name and TryFrom<&str>, and refuses unknown spellings with UnknownIdentifierName carrying its FirewallPortDomain.
/// Arrange: ALL arrays and canonical spelling tables for all five unit closed-set identifiers plus an unrecognized token.
/// Act: evaluate name(), try_from_name(), and TryFrom<&str> on every known spelling and the unknown token.
/// Assert: every canonical spelling round-trips to Ok(variant) and unknown tokens return Err(UnknownIdentifierName) with exact domain and unrecognized_name.
#[test]
fn unit_identifiers_round_trip_canonical_spellings_and_refuse_unknown_names() {
    // Arrange
    let domain_names = [
        "domain",
        "invocation_envelope_kind",
        "lease_execution_mode",
        "port_mapping_status",
        "consent_trace_disposition",
    ];
    let envelope_names = ["fresh", "resume_by_key"];
    let lease_mode_names = ["standard_execution", "reclaimed_lease"];
    let mapping_names = [
        "not_requested",
        "mapped_active",
        "unavailable_fallback",
        "unmapped",
    ];
    let consent_names = [
        "prompt_shown_and_approved",
        "pre_consented_applied",
        "read_only_no_prompt",
        "compensation_no_prompt",
    ];

    // Act
    let unknown_outcomes = [
        FirewallPortDomain::try_from_name(UNKNOWN_PORT_TOKEN).is_err(),
        FirewallInvocationEnvelopeKind::try_from_name(UNKNOWN_PORT_TOKEN).is_err(),
        FirewallLeaseExecutionMode::try_from_name(UNKNOWN_PORT_TOKEN).is_err(),
        FirewallPortMappingStatus::try_from_name(UNKNOWN_PORT_TOKEN).is_err(),
        FirewallConsentTraceDisposition::try_from_name(UNKNOWN_PORT_TOKEN).is_err(),
    ];

    // Assert
    assert_eq!(unknown_outcomes, [true, true, true, true, true]);
    assert_unit_identifier(
        &FirewallPortDomain::ALL,
        &domain_names,
        FirewallPortDomain::Domain,
        FirewallPortDomain::name,
        FirewallPortDomain::try_from_name,
    );
    assert_unit_identifier(
        &FirewallInvocationEnvelopeKind::ALL,
        &envelope_names,
        FirewallPortDomain::InvocationEnvelopeKind,
        FirewallInvocationEnvelopeKind::name,
        FirewallInvocationEnvelopeKind::try_from_name,
    );
    assert_unit_identifier(
        &FirewallLeaseExecutionMode::ALL,
        &lease_mode_names,
        FirewallPortDomain::LeaseExecutionMode,
        FirewallLeaseExecutionMode::name,
        FirewallLeaseExecutionMode::try_from_name,
    );
    assert_unit_identifier(
        &FirewallPortMappingStatus::ALL,
        &mapping_names,
        FirewallPortDomain::PortMappingStatus,
        FirewallPortMappingStatus::name,
        FirewallPortMappingStatus::try_from_name,
    );
    assert_unit_identifier(
        &FirewallConsentTraceDisposition::ALL,
        &consent_names,
        FirewallPortDomain::ConsentTraceDisposition,
        FirewallConsentTraceDisposition::name,
        FirewallConsentTraceDisposition::try_from_name,
    );
} // unit_identifiers_round_trip_canonical_spellings_and_refuse_unknown_names

/// Covers: ST-06, BRANCH-PORT-MAPPING-STATUS-ADMITTED, BRANCH-PORT-MAPPING-STATUS-REFUSED
/// Contract: FirewallPortMappingStatus::is_admitted_for admits exactly NotRequested under Off, MappedActive/UnavailableFallback under On with Provisional/CommittedActive, and Unmapped under On with Absent/CompensatedRemoved, refusing every other combination.
/// Arrange: explicit eight-row independent literal admission table across FirewallPortMappingPolicy::ALL and FirewallRuleAppliedStatus::ALL crossed with FirewallPortMappingStatus::ALL.
/// Act: evaluate status.is_admitted_for(policy, applied_status) for every triple and record admitted and refused counts.
/// Assert: all 32 triples match the ST-06 admission table with 10 admitted and 22 refused combinations.
#[test]
fn port_mapping_status_admission_matches_policy_and_applied_status_matrix() {
    // Arrange
    let off_admitted = &[FirewallPortMappingStatus::NotRequested][..];
    let on_active_admitted = &[
        FirewallPortMappingStatus::MappedActive,
        FirewallPortMappingStatus::UnavailableFallback,
    ][..];
    let on_inactive_admitted = &[FirewallPortMappingStatus::Unmapped][..];
    let admission_rows = [
        (
            FirewallPortMappingPolicy::Off,
            FirewallRuleAppliedStatus::Absent,
            off_admitted,
        ),
        (
            FirewallPortMappingPolicy::Off,
            FirewallRuleAppliedStatus::Provisional,
            off_admitted,
        ),
        (
            FirewallPortMappingPolicy::Off,
            FirewallRuleAppliedStatus::CommittedActive,
            off_admitted,
        ),
        (
            FirewallPortMappingPolicy::Off,
            FirewallRuleAppliedStatus::CompensatedRemoved,
            off_admitted,
        ),
        (
            FirewallPortMappingPolicy::On,
            FirewallRuleAppliedStatus::Absent,
            on_inactive_admitted,
        ),
        (
            FirewallPortMappingPolicy::On,
            FirewallRuleAppliedStatus::Provisional,
            on_active_admitted,
        ),
        (
            FirewallPortMappingPolicy::On,
            FirewallRuleAppliedStatus::CommittedActive,
            on_active_admitted,
        ),
        (
            FirewallPortMappingPolicy::On,
            FirewallRuleAppliedStatus::CompensatedRemoved,
            on_inactive_admitted,
        ),
    ];

    // Act
    let mut evaluated = Vec::with_capacity(32);
    let mut admitted_count = 0_usize;
    let mut refused_count = 0_usize;
    for (policy, applied_status, admitted_list) in admission_rows {
        for &status in &FirewallPortMappingStatus::ALL {
            let actual = status.is_admitted_for(policy, applied_status);
            if actual {
                admitted_count = admitted_count.saturating_add(1);
            } else {
                refused_count = refused_count.saturating_add(1);
            }
            evaluated.push((
                policy,
                applied_status,
                status,
                actual,
                admitted_list.contains(&status),
            ));
        }
    }

    // Assert
    assert_eq!(evaluated.len(), 32);
    for (policy, applied_status, status, actual, expected) in evaluated {
        assert_eq!(
            actual,
            expected,
            "policy={}, applied_status={}, status={}",
            policy.name(),
            applied_status.name(),
            status.name()
        );
    }
    assert_eq!(admitted_count, 10);
    assert_eq!(refused_count, 22);
} // port_mapping_status_admission_matches_policy_and_applied_status_matrix

/// Covers: SI-19, BRANCH-CONSENT-TRACE-DISPOSITION-ADMITTED, BRANCH-CONSENT-TRACE-DISPOSITION-REFUSED
/// Contract: FirewallConsentTraceDisposition::is_admitted_for_output_form admits PromptShownAndApproved on Provisional(Prompt), PromptShownAndApproved/PreConsentedApplied on Committed(Prompt), PreConsentedApplied on PreConsented mutations, ReadOnlyNoPrompt on ObservedRuleStatus, and CompensationNoPrompt on CompensatedRuleRemoved, refusing all other pairs.
/// Arrange: representative FirewallOutputFormDescriptor values covering all four output form variants and consent policies crossed with FirewallConsentTraceDisposition::ALL.
/// Act: evaluate disposition.is_admitted_for_output_form(output_form) on every pair.
/// Assert: every pair matches the SI-19 single-prompt consent-trace matrix with exact admitted and refused counts.
#[test]
fn consent_trace_disposition_admission_matches_output_form_matrix() {
    // Arrange
    let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let output_forms = [
        (
            "provisional_prompt",
            FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            },
            &[FirewallConsentTraceDisposition::PromptShownAndApproved][..],
        ),
        (
            "provisional_pre_consented",
            FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                base,
                consent_policy: FirewallActiveConsentPolicy::PreConsented,
            },
            &[FirewallConsentTraceDisposition::PreConsentedApplied][..],
        ),
        (
            "committed_prompt",
            FirewallOutputFormDescriptor::CommittedRuleActive {
                base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            },
            &[
                FirewallConsentTraceDisposition::PromptShownAndApproved,
                FirewallConsentTraceDisposition::PreConsentedApplied,
            ][..],
        ),
        (
            "committed_pre_consented",
            FirewallOutputFormDescriptor::CommittedRuleActive {
                base,
                consent_policy: FirewallActiveConsentPolicy::PreConsented,
            },
            &[FirewallConsentTraceDisposition::PreConsentedApplied][..],
        ),
        (
            "observed_prompt",
            FirewallOutputFormDescriptor::ObservedRuleStatus {
                base,
                consent_policy: FirewallConsentPolicy::Prompt,
            },
            &[FirewallConsentTraceDisposition::ReadOnlyNoPrompt][..],
        ),
        (
            "observed_disabled",
            FirewallOutputFormDescriptor::ObservedRuleStatus {
                base,
                consent_policy: FirewallConsentPolicy::Disabled,
            },
            &[FirewallConsentTraceDisposition::ReadOnlyNoPrompt][..],
        ),
        (
            "compensated_disabled",
            FirewallOutputFormDescriptor::CompensatedRuleRemoved {
                base,
                consent_policy: FirewallConsentPolicy::Disabled,
            },
            &[FirewallConsentTraceDisposition::CompensationNoPrompt][..],
        ),
    ];

    // Act
    let mut evaluated = Vec::with_capacity(28);
    let mut admitted_count = 0_usize;
    let mut refused_count = 0_usize;
    for (case_name, output_form, admitted_list) in output_forms {
        for &disposition in &FirewallConsentTraceDisposition::ALL {
            let actual = disposition.is_admitted_for_output_form(output_form);
            if actual {
                admitted_count = admitted_count.saturating_add(1);
            } else {
                refused_count = refused_count.saturating_add(1);
            }
            evaluated.push((
                case_name,
                disposition,
                actual,
                admitted_list.contains(&disposition),
            ));
        }
    }

    // Assert
    assert_eq!(evaluated.len(), 28);
    for (case_name, disposition, actual, expected) in evaluated {
        assert_eq!(
            actual,
            expected,
            "case {case_name} with disposition {}",
            disposition.name()
        );
    }
    assert_eq!(admitted_count, 8);
    assert_eq!(refused_count, 20);
} // consent_trace_disposition_admission_matches_output_form_matrix

/// Covers: SI-19, ST-06, BRANCH-LEASE-CONTEXT-STANDARD-PROJECTION, BRANCH-LEASE-CONTEXT-RECLAIMED-PROJECTION, BRANCH-PORT-PARAMS-FROM-STANDARD-EXECUTION, BRANCH-PORT-PARAMS-RECLAIMED-LEASE-ON-READ-ONLY-REFUSED, BRANCH-PORT-PARAMS-TRY-NEW-VALID
/// Contract: FirewallPortLeaseContext projects mode and optional FencingToken; FirewallPortParams::from_standard_execution builds standard params infallibly; FirewallPortParams::try_new admits standard execution for any stage and reclaimed leases for irreversible mutations while refusing reclaimed leases on read-only inspection.
/// Arrange: standard and reclaimed lease contexts, a mutating ApplyRule stage plan, and a read-only QueryRule stage plan.
/// Act: project lease contexts, construct standard params infallibly, and invoke FirewallPortParams::try_new across valid and refused combinations.
/// Assert: projections match exact modes and tokens, valid constructions expose matching getters, and read-only reclaimed lease returns Err(ReclaimedLeaseRequiresIrreversibleEffect).
#[test]
fn lease_context_and_port_params_constructors_enforce_irreversible_lease_invariant() {
    // Arrange
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(7) });
    let standard_ctx = FirewallPortLeaseContext::StandardExecution;
    let reclaimed_ctx = FirewallPortLeaseContext::ReclaimedLease {
        fencing_token: token,
    };
    let apply_plan = build_firewall_stage_plan_params(
        FirewallStagePlanParamsConstructorParamsOverrides::default(),
    );
    let query_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::QueryRule),
            effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
            ..Default::default()
        });
    let standard_input = build_firewall_standard_port_params(FirewallStandardPortParamsOverrides {
        plan_params: Some(query_plan),
    });
    let valid_standard_ctor = build_firewall_port_params_constructor_params(
        FirewallPortParamsConstructorParamsOverrides {
            plan_params: Some(query_plan),
            lease_context: Some(standard_ctx),
        },
    );
    let valid_reclaimed_ctor = build_firewall_port_params_constructor_params(
        FirewallPortParamsConstructorParamsOverrides {
            plan_params: Some(apply_plan),
            lease_context: Some(reclaimed_ctx),
        },
    );
    let invalid_reclaimed_ctor = build_firewall_port_params_constructor_params(
        FirewallPortParamsConstructorParamsOverrides {
            plan_params: Some(query_plan),
            lease_context: Some(reclaimed_ctx),
        },
    );

    // Act
    let from_standard = FirewallPortParams::from_standard_execution(standard_input);
    let standard_res = FirewallPortParams::try_new(valid_standard_ctor);
    let reclaimed_res = FirewallPortParams::try_new(valid_reclaimed_ctor);
    let refused_res = FirewallPortParams::try_new(invalid_reclaimed_ctor);

    // Assert
    assert_eq!(
        standard_ctx.mode(),
        FirewallLeaseExecutionMode::StandardExecution
    );
    assert_eq!(standard_ctx.fencing_token(), None);
    assert_eq!(
        reclaimed_ctx.mode(),
        FirewallLeaseExecutionMode::ReclaimedLease
    );
    assert_eq!(reclaimed_ctx.fencing_token(), Some(token));

    assert_eq!(from_standard.plan_params(), query_plan);
    assert_eq!(from_standard.lease_context(), standard_ctx);
    assert_eq!(
        from_standard.operation_kind(),
        FirewallOperationKind::QueryRule
    );
    assert_eq!(
        from_standard.effect_mode(),
        FirewallStageEffectMode::ReadOnlyInspection
    );

    assert_eq!(standard_res, Ok(from_standard));
    let reclaimed = reclaimed_res.expect("irreversible stage with reclaimed lease must succeed");
    assert_eq!(reclaimed.plan_params(), apply_plan);
    assert_eq!(reclaimed.lease_context(), reclaimed_ctx);
    assert_eq!(reclaimed.operation_kind(), FirewallOperationKind::ApplyRule);
    assert_eq!(
        reclaimed.effect_mode(),
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        }
    );

    assert_eq!(
        refused_res,
        Err(
            FirewallPortConstructionError::ReclaimedLeaseRequiresIrreversibleEffect {
                fencing_token: token,
            }
        )
    );
} // lease_context_and_port_params_constructors_enforce_irreversible_lease_invariant
