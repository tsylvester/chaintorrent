//! Unit tests for closed-set ordering, identifier spellings, boundary admission, consent narrowing, operation semantics, refusal posture, and presence slot forms.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::swarm_locators::{
    Ipv4PeerEndpointOverrides, Ipv6PeerEndpointOverrides, build_ipv4_peer_endpoint,
    build_ipv6_peer_endpoint,
};

use super::interface::{
    FIREWALL_PRESENCE_NONCE_BYTES, FIREWALL_PRESENCE_NONCE_WIDE_BYTES, FirewallActiveConsentPolicy,
    FirewallActivePresenceForm, FirewallConsentPolicy, FirewallConsentPolicyNarrowing,
    FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallDeclarationError,
    FirewallDomain, FirewallFinalityMode, FirewallIdentifier, FirewallInheritedFormField,
    FirewallInputForms, FirewallInputSlot, FirewallInterfaceScope, FirewallInterfaceTargetKind,
    FirewallOperationKind, FirewallOutputFormDescriptor, FirewallOutputInheritanceRule,
    FirewallOutputSlot, FirewallPortMappingPolicy, FirewallPortSelectionMode,
    FirewallPresenceSlotFormDescriptor, FirewallPresenceSlotFormNarrowing, FirewallPrivilegeScope,
    FirewallRefusalPosture, FirewallRuleAppliedStatus, FirewallRuleBaseForm,
    FirewallRuleFormDescriptor, FirewallStageEffectMode, FirewallTransportProtocol,
};
use super::mock::{
    FirewallInputFormsOverrides, FirewallOutputInheritanceRuleOverrides,
    FirewallRuleBaseFormOverrides, build_firewall_input_forms,
    build_firewall_output_inheritance_rule, build_firewall_rule_base_form,
};

const UNKNOWN_FIREWALL_TOKEN: &str = "__unknown_firewall_token__";

fn check_strictly_ascending<T: Copy + Ord + std::fmt::Debug>(
    label: &'static str,
    items: &[T],
) -> Vec<String> {
    let mut failures = Vec::new();
    let sorted: Vec<T> = items
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    if sorted.as_slice() != items {
        failures.push(format!(
            "{label}: BTreeSet order disagreed with slice order"
        ));
    }
    for pair in items.windows(2) {
        if pair[0] >= pair[1] {
            failures.push(format!("{label}: {:?} >= {:?}", pair[0], pair[1]));
        }
    }
    failures
}

fn check_unit_identifier<T>(
    all: &[T],
    expected_names: &[&'static str],
    domain: FirewallDomain,
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> Result<T, FirewallDeclarationError>,
) -> Vec<String>
where
    T: Copy + Ord + std::fmt::Debug + TryFrom<&'static str, Error = FirewallDeclarationError>,
{
    let mut failures = check_strictly_ascending(domain.name(), all);
    let actual_names: Vec<&str> = all.iter().copied().map(name_fn).collect();
    if actual_names.as_slice() != expected_names {
        failures.push(format!(
            "{}: names {:?} != {:?}",
            domain.name(),
            actual_names,
            expected_names
        ));
    }
    for (&variant, &spelling) in all.iter().zip(expected_names.iter()) {
        if try_from_name_fn(spelling) != Ok(variant) || T::try_from(spelling) != Ok(variant) {
            failures.push(format!(
                "{}: admission failed for {spelling:?}",
                domain.name()
            ));
        }
    }
    let expected_err = Err(FirewallDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: UNKNOWN_FIREWALL_TOKEN.to_owned(),
    });
    if try_from_name_fn(UNKNOWN_FIREWALL_TOKEN) != expected_err
        || T::try_from(UNKNOWN_FIREWALL_TOKEN) != expected_err
    {
        failures.push(format!("{}: unknown name refusal mismatch", domain.name()));
    }
    failures
}

/// Covers: SI-19, ST-06, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: every unit closed-set identifier declares ALL in strictly ascending Ord order, maps each variant to its canonical lowercase snake-case spelling, round-trips known names via try_from_name and TryFrom<&str>, and refuses unknown names with its typed FirewallDomain.
/// Arrange: all twenty unit closed-set ALL slices and their declared canonical spelling tables.
/// Act: evaluate Ord/BTreeSet ordering, name() outputs, try_from_name/TryFrom<&str> round-trips, and unknown-name refusals across all twenty unit domains.
/// Assert: zero domain contract failures are collected across all twenty unit domains.
#[test]
fn all_unit_closed_set_identifiers_obey_order_spelling_and_admission_contracts() {
    // Arrange
    let domain_names = [
        "domain",
        "identifier",
        "operation_kind",
        "transport_protocol",
        "port_selection_mode",
        "interface_scope",
        "port_mapping_policy",
        "consent_policy",
        "active_consent_policy",
        "privilege_scope",
        "finality_mode",
        "crash_repetition_behavior",
        "refusal_posture",
        "input_slot",
        "output_slot",
        "presence_slot_form",
        "active_presence_form",
        "cross_slot_relation",
        "inherited_form_field",
        "rule_applied_status",
    ];
    let inherited_names = [
        "platform",
        "protocol",
        "port_selection_mode",
        "interface_scope",
        "port_mapping_policy",
        "consent_policy",
        "privilege_scope",
        "principal_form",
    ];

    macro_rules! check_unit {
        ($ty:ty, $domain:ident, $names:expr) => {
            check_unit_identifier(
                &<$ty>::ALL,
                $names,
                FirewallDomain::$domain,
                <$ty>::name,
                <$ty>::try_from_name,
            )
        };
    }

    // Act
    let failures: Vec<String> = [
        check_unit!(FirewallDomain, Domain, &domain_names),
        check_unit!(
            FirewallIdentifier,
            Identifier,
            &["windows", "macos", "linux"]
        ),
        check_unit!(
            FirewallOperationKind,
            OperationKind,
            &[
                "apply_rule",
                "query_rule",
                "compensate_rule",
                "finalize_rule"
            ]
        ),
        check_unit!(
            FirewallTransportProtocol,
            TransportProtocol,
            &["tcp", "udp", "tcp_and_udp"]
        ),
        check_unit!(
            FirewallPortSelectionMode,
            PortSelectionMode,
            &["random", "explicit_port", "explicit_range"]
        ),
        check_unit!(
            FirewallInterfaceScope,
            InterfaceScope,
            &[
                "all",
                "loopback",
                "local_network",
                "global_unicast",
                "specific_endpoint"
            ]
        ),
        check_unit!(FirewallPortMappingPolicy, PortMappingPolicy, &["on", "off"]),
        check_unit!(
            FirewallConsentPolicy,
            ConsentPolicy,
            &["prompt", "pre_consented", "disabled"]
        ),
        check_unit!(
            FirewallActiveConsentPolicy,
            ActiveConsentPolicy,
            &["prompt", "pre_consented"]
        ),
        check_unit!(
            FirewallPrivilegeScope,
            PrivilegeScope,
            &["unprivileged_application_prompt", "elevated_system_rule"]
        ),
        check_unit!(
            FirewallFinalityMode,
            FinalityMode,
            &["compensable", "resumable"]
        ),
        check_unit!(
            FirewallCrashRepetitionBehavior,
            CrashRepetitionBehavior,
            &["lease_fenced_idempotent", "read_only_safe_replay"]
        ),
        check_unit!(
            FirewallRefusalPosture,
            RefusalPosture,
            &[
                "no_post_admission_refusal",
                "pre_effect_refusal_only",
                "refusal_may_follow_provisional_effect",
            ]
        ),
        check_unit!(
            FirewallInputSlot,
            InputSlot,
            &["rule_spec", "presence_authorization"]
        ),
        check_unit!(FirewallOutputSlot, OutputSlot, &["rule_outcome"]),
        check_unit!(
            FirewallPresenceSlotFormDescriptor,
            PresenceSlotForm,
            &[
                "absent_for_read_only_query",
                "single_use_presence_nonce_32",
                "single_use_presence_nonce_64",
            ]
        ),
        check_unit!(
            FirewallActivePresenceForm,
            ActivePresenceForm,
            &[
                "single_use_presence_nonce_32",
                "single_use_presence_nonce_64"
            ]
        ),
        check_unit!(
            FirewallCrossSlotRelation,
            CrossSlotRelation,
            &["mutation_requires_single_use_presence_and_query_forbids_presence"]
        ),
        check_unit!(
            FirewallInheritedFormField,
            InheritedFormField,
            &inherited_names
        ),
        check_unit!(
            FirewallRuleAppliedStatus,
            RuleAppliedStatus,
            &[
                "absent",
                "provisional",
                "committed_active",
                "compensated_removed"
            ]
        ),
    ]
    .into_iter()
    .flatten()
    .collect();

    // Assert
    assert_eq!(failures, Vec::<String>::new());
} // all_unit_closed_set_identifiers_obey_order_spelling_and_admission_contracts

/// Covers: SI-19, ST-06, BRANCH-CLOSED-SET-ORDER
/// Contract: parameterized closed-set descriptors and bundles order deterministically by declared variant order then declared field order under Ord and BTreeSet.
/// Arrange: ordered sample arrays across FirewallConsentPolicyNarrowing, FirewallPresenceSlotFormNarrowing, FirewallRuleBaseForm, FirewallRuleFormDescriptor, FirewallInputForms, FirewallStageEffectMode, FirewallOutputFormDescriptor, FirewallOutputInheritanceRule, and FirewallInterfaceTargetKind.
/// Act: compare adjacent items and verify BTreeSet iteration matches each array's ascending order.
/// Assert: every parameterized closed-set sequence is strictly ascending under Ord and preserves order in BTreeSet.
#[test]
fn parameterized_closed_sets_have_deterministic_total_order() {
    // Arrange
    let base_win = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        platform: Some(FirewallIdentifier::Windows),
        ..Default::default()
    });
    let base_linux_evm = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        platform: Some(FirewallIdentifier::Linux),
        principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..Default::default()
    });
    let base_linux_proto = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        platform: Some(FirewallIdentifier::Linux),
        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..Default::default()
    });
    let consent_narrowings = [
        FirewallConsentPolicyNarrowing::Active(FirewallActiveConsentPolicy::Prompt),
        FirewallConsentPolicyNarrowing::Active(FirewallActiveConsentPolicy::PreConsented),
        FirewallConsentPolicyNarrowing::Disabled,
    ];
    let presence_narrowings = [
        FirewallPresenceSlotFormNarrowing::Absent,
        FirewallPresenceSlotFormNarrowing::Active(
            FirewallActivePresenceForm::SingleUsePresenceNonce32,
        ),
        FirewallPresenceSlotFormNarrowing::Active(
            FirewallActivePresenceForm::SingleUsePresenceNonce64,
        ),
    ];
    let base_forms: [FirewallRuleBaseForm; 3] = [base_win, base_linux_evm, base_linux_proto];
    let rule_forms = [
        FirewallRuleFormDescriptor::ApplyConsentedRule {
            base: base_win,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        },
        FirewallRuleFormDescriptor::ApplyConsentedRule {
            base: base_win,
            consent_policy: FirewallActiveConsentPolicy::PreConsented,
        },
        FirewallRuleFormDescriptor::QueryRuleState {
            base: base_win,
            consent_policy: FirewallConsentPolicy::Prompt,
        },
        FirewallRuleFormDescriptor::CompensateRule {
            base: base_win,
            consent_policy: FirewallConsentPolicy::Prompt,
        },
        FirewallRuleFormDescriptor::FinalizeProvisionalRule {
            base: base_win,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        },
    ];
    let input_forms: [FirewallInputForms; 2] = [
        build_firewall_input_forms(FirewallInputFormsOverrides {
            rule_spec: Some(rule_forms[0]),
            presence_authorization: Some(
                FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
            ),
        }),
        build_firewall_input_forms(FirewallInputFormsOverrides {
            rule_spec: Some(rule_forms[0]),
            presence_authorization: Some(
                FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64,
            ),
        }),
    ];
    let effect_modes = [
        FirewallStageEffectMode::ReadOnlyInspection,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Resumable,
        },
    ];
    let output_forms = [
        FirewallOutputFormDescriptor::ProvisionalRuleApplied {
            base: base_win,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        },
        FirewallOutputFormDescriptor::ProvisionalRuleApplied {
            base: base_win,
            consent_policy: FirewallActiveConsentPolicy::PreConsented,
        },
        FirewallOutputFormDescriptor::CommittedRuleActive {
            base: base_win,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        },
        FirewallOutputFormDescriptor::ObservedRuleStatus {
            base: base_win,
            consent_policy: FirewallConsentPolicy::Prompt,
        },
        FirewallOutputFormDescriptor::CompensatedRuleRemoved {
            base: base_win,
            consent_policy: FirewallConsentPolicy::Prompt,
        },
    ];
    let inheritance_rules: [FirewallOutputInheritanceRule; 2] = [
        build_firewall_output_inheritance_rule(FirewallOutputInheritanceRuleOverrides {
            inherited_field: Some(FirewallInheritedFormField::Platform),
            ..Default::default()
        }),
        build_firewall_output_inheritance_rule(FirewallOutputInheritanceRuleOverrides {
            inherited_field: Some(FirewallInheritedFormField::Protocol),
            ..Default::default()
        }),
    ];
    let target_kinds = [
        FirewallInterfaceTargetKind::AllInterfaces,
        FirewallInterfaceTargetKind::LoopbackOnly,
        FirewallInterfaceTargetKind::LocalNetworkOnly,
        FirewallInterfaceTargetKind::GlobalUnicastOnly,
        FirewallInterfaceTargetKind::SpecificIpv4(build_ipv4_peer_endpoint(
            Ipv4PeerEndpointOverrides {
                port: Some(6_881),
                ..Default::default()
            },
        )),
        FirewallInterfaceTargetKind::SpecificIpv4(build_ipv4_peer_endpoint(
            Ipv4PeerEndpointOverrides {
                port: Some(6_882),
                ..Default::default()
            },
        )),
        FirewallInterfaceTargetKind::SpecificIpv6(build_ipv6_peer_endpoint(
            Ipv6PeerEndpointOverrides::default(),
        )),
    ];
    // Act
    let failures: Vec<String> = [
        check_strictly_ascending("FirewallConsentPolicyNarrowing", &consent_narrowings),
        check_strictly_ascending("FirewallPresenceSlotFormNarrowing", &presence_narrowings),
        check_strictly_ascending("FirewallRuleBaseForm", &base_forms),
        check_strictly_ascending("FirewallRuleFormDescriptor", &rule_forms),
        check_strictly_ascending("FirewallInputForms", &input_forms),
        check_strictly_ascending("FirewallStageEffectMode", &effect_modes),
        check_strictly_ascending("FirewallOutputFormDescriptor", &output_forms),
        check_strictly_ascending("FirewallOutputInheritanceRule", &inheritance_rules),
        check_strictly_ascending("FirewallInterfaceTargetKind", &target_kinds),
    ]
    .into_iter()
    .flatten()
    .collect();

    // Assert
    assert_eq!(failures, Vec::<String>::new());
} // parameterized_closed_sets_have_deterministic_total_order

/// Covers: SI-19, BRANCH-CONSENT-NARROW-ACTIVE, BRANCH-CONSENT-NARROW-DISABLED, BRANCH-ACTIVE-CONSENT-WIDEN
/// Contract: FirewallConsentPolicy::into_narrowing partitions Prompt and PreConsented into Active and Disabled into Disabled, while FirewallActiveConsentPolicy::into_consent_policy widens losslessly.
/// Arrange: all FirewallConsentPolicy and FirewallActiveConsentPolicy variants.
/// Act: call into_narrowing on each FirewallConsentPolicy and into_consent_policy on each FirewallActiveConsentPolicy.
/// Assert: Prompt and PreConsented narrow to Active and round-trip via into_consent_policy, while Disabled narrows to Disabled.
#[test]
fn consent_policy_narrowing_and_widening_partition_disabled_from_active() {
    // Arrange
    let prompt = FirewallConsentPolicy::Prompt;
    let pre_consented = FirewallConsentPolicy::PreConsented;
    let disabled = FirewallConsentPolicy::Disabled;

    // Act
    let narrowed_prompt = prompt.into_narrowing();
    let narrowed_pre = pre_consented.into_narrowing();
    let narrowed_disabled = disabled.into_narrowing();
    let widened_prompt = FirewallActiveConsentPolicy::Prompt.into_consent_policy();
    let widened_pre = FirewallActiveConsentPolicy::PreConsented.into_consent_policy();

    // Assert
    assert_eq!(
        narrowed_prompt,
        FirewallConsentPolicyNarrowing::Active(FirewallActiveConsentPolicy::Prompt)
    );
    assert_eq!(
        narrowed_pre,
        FirewallConsentPolicyNarrowing::Active(FirewallActiveConsentPolicy::PreConsented)
    );
    assert_eq!(narrowed_disabled, FirewallConsentPolicyNarrowing::Disabled);
    assert_eq!(widened_prompt, FirewallConsentPolicy::Prompt);
    assert_eq!(widened_pre, FirewallConsentPolicy::PreConsented);
} // consent_policy_narrowing_and_widening_partition_disabled_from_active

/// Covers: SI-19, BRANCH-OPERATION-IRREVERSIBLE-MUTATION, BRANCH-OPERATION-READ-ONLY-QUERY, BRANCH-OPERATION-SCOPE-ADMITTED, BRANCH-OPERATION-SCOPE-REFUSED
/// Contract: FirewallOperationKind classifies mutating operations as irreversible and QueryRule as read-only, and admits/refuses exact ExecutionIdempotencyScopeKind pairings.
/// Arrange: all four FirewallOperationKind variants and all four ExecutionIdempotencyScopeKind variants.
/// Act: evaluate performs_irreversible_effect and the 4x4 admits_execution_scope truth matrix.
/// Assert: only QueryRule is non-irreversible and admits_execution_scope matches the declared lifecycle isolation matrix.
#[test]
fn operation_kind_classifies_irreversible_effects_and_execution_scopes() {
    // Arrange
    let scopes = [
        ExecutionIdempotencyScopeKind::StageExecution,
        ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ExecutionIdempotencyScopeKind::SagaCompensation,
        ExecutionIdempotencyScopeKind::SagaFinalizer,
    ];

    // Act
    let effects =
        FirewallOperationKind::ALL.map(FirewallOperationKind::performs_irreversible_effect);
    let matrix =
        FirewallOperationKind::ALL.map(|op| scopes.map(|scope| op.admits_execution_scope(scope)));

    // Assert
    assert_eq!(effects, [true, false, true, true]);
    assert_eq!(
        matrix,
        [
            [true, true, false, false],  // ApplyRule
            [true, true, false, false],  // QueryRule
            [true, true, true, false],   // CompensateRule
            [false, false, false, true], // FinalizeRule
        ]
    );
} // operation_kind_classifies_irreversible_effects_and_execution_scopes

/// Covers: SI-19, BRANCH-REFUSAL-POSTURE-NONE, BRANCH-REFUSAL-POSTURE-PRE-EFFECT, BRANCH-REFUSAL-POSTURE-POST-PROVISIONAL
/// Contract: FirewallRefusalPosture reports post-admission and post-effect refusal capabilities cleanly without representing !can_raise && can_follow.
/// Arrange: all three FirewallRefusalPosture variants.
/// Act: query can_raise_post_admission_refusal and refusal_can_follow_effect on each variant.
/// Assert: NoPostAdmissionRefusal -> (false, false), PreEffectRefusalOnly -> (true, false), RefusalMayFollowProvisionalEffect -> (true, true).
#[test]
fn refusal_posture_projects_post_admission_and_post_effect_flags() {
    // Arrange
    let postures = FirewallRefusalPosture::ALL;

    // Act
    let projections = postures.map(|posture| {
        (
            posture.can_raise_post_admission_refusal(),
            posture.refusal_can_follow_effect(),
        )
    });

    // Assert
    assert_eq!(projections, [(false, false), (true, false), (true, true)]);
} // refusal_posture_projects_post_admission_and_post_effect_flags

/// Covers: SI-19, BRANCH-PRESENCE-FORM-ABSENT, BRANCH-PRESENCE-FORM-SINGLE-USE-NONCE, BRANCH-ACTIVE-PRESENCE-FORM-PROJECTION
/// Contract: FirewallPresenceSlotFormDescriptor narrows AbsentForReadOnlyQuery to Absent and active nonce forms into FirewallActivePresenceForm, projecting exact nonce widths and PublicUnscoped PresenceConfirmationNonce descriptors.
/// Arrange: all FirewallPresenceSlotFormDescriptor and FirewallActivePresenceForm variants.
/// Act: evaluate into_narrowing, declared_nonce_bytes, single_use_form_descriptor, and into_slot_form.
/// Assert: AbsentForReadOnlyQuery yields Absent/None/None while 32- and 64-byte active forms project exact widths, widened slot forms, and SingleUseFormDescriptor::PublicUnscoped.
#[test]
fn presence_slot_forms_narrow_and_project_single_use_descriptors() {
    // Arrange
    let absent = FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery;
    let nonce32 = FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32;
    let nonce64 = FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64;

    // Act
    let absent_proj = (
        absent.into_narrowing(),
        absent.declared_nonce_bytes(),
        absent.single_use_form_descriptor(),
    );
    let nonce32_proj = (
        nonce32.into_narrowing(),
        nonce32.declared_nonce_bytes(),
        nonce32.single_use_form_descriptor(),
    );
    let nonce64_proj = (
        nonce64.into_narrowing(),
        nonce64.declared_nonce_bytes(),
        nonce64.single_use_form_descriptor(),
    );
    let active32 = FirewallActivePresenceForm::SingleUsePresenceNonce32;
    let active64 = FirewallActivePresenceForm::SingleUsePresenceNonce64;

    // Assert
    assert_eq!(
        absent_proj,
        (FirewallPresenceSlotFormNarrowing::Absent, None, None)
    );
    assert_eq!(
        nonce32_proj,
        (
            FirewallPresenceSlotFormNarrowing::Active(active32),
            Some(FIREWALL_PRESENCE_NONCE_BYTES),
            Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: FIREWALL_PRESENCE_NONCE_BYTES,
            }),
        )
    );
    assert_eq!(
        nonce64_proj,
        (
            FirewallPresenceSlotFormNarrowing::Active(active64),
            Some(FIREWALL_PRESENCE_NONCE_WIDE_BYTES),
            Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: FIREWALL_PRESENCE_NONCE_WIDE_BYTES,
            }),
        )
    );
    assert_eq!(active32.into_slot_form(), nonce32);
    assert_eq!(active64.into_slot_form(), nonce64);
    assert_eq!(
        active32.declared_nonce_bytes(),
        FIREWALL_PRESENCE_NONCE_BYTES
    );
    assert_eq!(
        active64.declared_nonce_bytes(),
        FIREWALL_PRESENCE_NONCE_WIDE_BYTES
    );
    assert_eq!(
        active32.single_use_form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: FIREWALL_PRESENCE_NONCE_BYTES,
        }
    );
    assert_eq!(
        active64.single_use_form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: FIREWALL_PRESENCE_NONCE_WIDE_BYTES,
        }
    );
} // presence_slot_forms_narrow_and_project_single_use_descriptors
