//! Unit tests for static macOS [`FirewallMemberDeclaration`] assembly in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use firewall_port::declaration::{
    FIREWALL_OUTPUT_INHERITANCE_RULES, FirewallActiveConsentPolicy, FirewallConsentPolicy,
    FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallDeclarationError,
    FirewallFinalityMode, FirewallIdentifier, FirewallInterfaceScope, FirewallOperationKind,
    FirewallPortMappingPolicy, FirewallPortRangeConstructorParamsOverrides,
    FirewallPortSelectionMode, FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope,
    FirewallRefusalPosture, FirewallRuleFormDescriptor, FirewallTransportProtocol,
    build_firewall_port_range,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::{
    MACOS_FIREWALL_PLATFORM, MacosFirewallBackendMode, MacosFirewallSettingsOverrides,
    build_macos_firewall_settings,
};

use super::declare_macos_firewall_member;
use super::interface::{
    DeclareMacosFirewallMemberFn, MACOS_FIREWALL_ACCEPTED_PRESENCE_FORMS,
    MACOS_FIREWALL_DECLARATION_IDENTIFIER, MACOS_FIREWALL_INNER_FAMILY_SELECTION_COUNT,
    MACOS_FIREWALL_REFUSAL_POSTURE, MACOS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS,
    MACOS_FIREWALL_SUPPORTED_CRASH_REPETITIONS, MACOS_FIREWALL_SUPPORTED_FINALITY_MODES,
    MIN_MACOS_EXPLICIT_RANGE_PORTS,
};
use super::mock::{
    DeclareMacosFirewallMemberDepsOverrides, DeclareMacosFirewallMemberParamsOverrides,
    DeclareMacosFirewallMemberPayloadOverrides, build_declare_macos_firewall_member_deps,
    build_declare_macos_firewall_member_params, build_declare_macos_firewall_member_payload,
    build_macos_firewall_member_declaration,
};

// Covers: SI-19, ST-06, BRANCH-DECLARE-APP-FIREWALL-ONLY
// Contract: ApplicationFirewallOnly settings admit UnprivilegedApplicationPrompt rule forms alone and satisfy macOS declaration identity, inheritance, and inner-family-selection invariants.
// Arrange: validated MacosFirewallSettings with ApplicationFirewallOnly backend mode and default multi-port span.
// Act:     invoke declare_macos_firewall_member via DeclareMacosFirewallMemberFn.
// Assert:  returns Ok(declaration) with Macos identifier, UnprivilegedApplicationPrompt alone across accepted_rule_forms, exact Cartesian form count (1800), inner_family_selection_count 0, and FIREWALL_OUTPUT_INHERITANCE_RULES.
#[test]
fn declare_app_firewall_only_admits_unprivileged_forms_alone()
-> Result<(), FirewallDeclarationError> {
    // Arrange
    let deps = build_declare_macos_firewall_member_deps(
        DeclareMacosFirewallMemberDepsOverrides::default(),
    );
    let params = build_declare_macos_firewall_member_params(
        DeclareMacosFirewallMemberParamsOverrides::default(),
    );
    let settings = build_macos_firewall_settings(MacosFirewallSettingsOverrides {
        backend_mode: Some(MacosFirewallBackendMode::ApplicationFirewallOnly),
        ..MacosFirewallSettingsOverrides::default()
    });
    let expected_envelope = settings.admitted_port_envelope();
    let expected_span = settings.max_explicit_port_span();
    let payload =
        build_declare_macos_firewall_member_payload(DeclareMacosFirewallMemberPayloadOverrides {
            settings: Some(settings),
        });
    let declare_fn: DeclareMacosFirewallMemberFn = declare_macos_firewall_member;

    // Act
    let result = declare_fn(&deps, params, payload);

    // Assert
    let declaration = result?;
    assert_eq!(
        declaration.identifier(),
        MACOS_FIREWALL_DECLARATION_IDENTIFIER
    );
    assert_eq!(declaration.identifier(), FirewallIdentifier::Macos);
    assert_eq!(declaration.admitted_port_envelope(), expected_envelope);
    assert_eq!(declaration.max_explicit_range_ports(), expected_span);
    assert_eq!(
        declaration.inner_family_selection_count(),
        MACOS_FIREWALL_INNER_FAMILY_SELECTION_COUNT
    );
    assert_eq!(
        declaration.output_inheritance_rules(),
        &FIREWALL_OUTPUT_INHERITANCE_RULES
    );

    let privilege_scopes: BTreeSet<FirewallPrivilegeScope> = declaration
        .accepted_rule_forms()
        .iter()
        .map(|form| form.base().privilege_scope)
        .collect();
    assert_eq!(
        privilege_scopes,
        BTreeSet::from([FirewallPrivilegeScope::UnprivilegedApplicationPrompt])
    );

    let protocols: BTreeSet<FirewallTransportProtocol> = declaration
        .accepted_rule_forms()
        .iter()
        .map(|form| form.base().protocol)
        .collect();
    assert_eq!(
        protocols,
        FirewallTransportProtocol::ALL.into_iter().collect()
    );

    let interfaces: BTreeSet<FirewallInterfaceScope> = declaration
        .accepted_rule_forms()
        .iter()
        .map(|form| form.base().interface_scope)
        .collect();
    assert_eq!(
        interfaces,
        FirewallInterfaceScope::ALL.into_iter().collect()
    );

    let port_mappings: BTreeSet<FirewallPortMappingPolicy> = declaration
        .accepted_rule_forms()
        .iter()
        .map(|form| form.base().port_mapping)
        .collect();
    assert_eq!(
        port_mappings,
        FirewallPortMappingPolicy::ALL.into_iter().collect()
    );

    let principal_forms: BTreeSet<PrincipalIdFormDescriptor> = declaration
        .accepted_rule_forms()
        .iter()
        .map(|form| form.base().principal_form)
        .collect();
    assert_eq!(
        principal_forms,
        PrincipalIdFormDescriptor::ALL.into_iter().collect()
    );

    // 3 protocols * 3 port modes * 5 interfaces * 2 mappings * 1 privilege * 2 principals * 10 op/consent forms = 1800
    assert_eq!(declaration.accepted_rule_forms().len(), 1_800);
    Ok(())
}

// Covers: SI-19, ST-06, BRANCH-DECLARE-PF-ANCHOR-WITH-APP-FALLBACK
// Contract: PfAnchorWithAppFallback settings admit both UnprivilegedApplicationPrompt and ElevatedSystemRule privilege scopes.
// Arrange: validated MacosFirewallSettings with PfAnchorWithAppFallback backend mode.
// Act:     invoke declare_macos_firewall_member.
// Assert:  returns Ok(declaration) for FirewallIdentifier::Macos spanning both privilege scopes with exact form count 3600.
#[test]
fn declare_pf_anchor_with_app_fallback_admits_both_privilege_scopes()
-> Result<(), FirewallDeclarationError> {
    // Arrange
    let deps = build_declare_macos_firewall_member_deps(
        DeclareMacosFirewallMemberDepsOverrides::default(),
    );
    let params = build_declare_macos_firewall_member_params(
        DeclareMacosFirewallMemberParamsOverrides::default(),
    );
    let settings = build_macos_firewall_settings(MacosFirewallSettingsOverrides {
        backend_mode: Some(MacosFirewallBackendMode::PfAnchorWithAppFallback),
        ..MacosFirewallSettingsOverrides::default()
    });
    let payload =
        build_declare_macos_firewall_member_payload(DeclareMacosFirewallMemberPayloadOverrides {
            settings: Some(settings),
        });

    // Act
    let result = declare_macos_firewall_member(&deps, params, payload);

    // Assert
    let declaration = result?;
    assert_eq!(declaration.identifier(), FirewallIdentifier::Macos);
    let privilege_scopes: BTreeSet<FirewallPrivilegeScope> = declaration
        .accepted_rule_forms()
        .iter()
        .map(|form| form.base().privilege_scope)
        .collect();
    assert_eq!(
        privilege_scopes,
        FirewallPrivilegeScope::ALL.into_iter().collect()
    );
    assert_eq!(declaration.accepted_rule_forms().len(), 3_600);
    Ok(())
}

// Covers: SI-19, ST-06, BRANCH-DECLARE-PF-ANCHOR-ONLY
// Contract: PfAnchorOnly settings admit ElevatedSystemRule alone and exclude UnprivilegedApplicationPrompt.
// Arrange: validated MacosFirewallSettings with PfAnchorOnly backend mode.
// Act:     invoke declare_macos_firewall_member.
// Assert:  returns Ok(declaration) for FirewallIdentifier::Macos containing ElevatedSystemRule alone with exact form count 1800.
#[test]
fn declare_pf_anchor_only_admits_elevated_system_rule_alone() -> Result<(), FirewallDeclarationError>
{
    // Arrange
    let deps = build_declare_macos_firewall_member_deps(
        DeclareMacosFirewallMemberDepsOverrides::default(),
    );
    let params = build_declare_macos_firewall_member_params(
        DeclareMacosFirewallMemberParamsOverrides::default(),
    );
    let settings = build_macos_firewall_settings(MacosFirewallSettingsOverrides {
        backend_mode: Some(MacosFirewallBackendMode::PfAnchorOnly),
        ..MacosFirewallSettingsOverrides::default()
    });
    let payload =
        build_declare_macos_firewall_member_payload(DeclareMacosFirewallMemberPayloadOverrides {
            settings: Some(settings),
        });

    // Act
    let result = declare_macos_firewall_member(&deps, params, payload);

    // Assert
    let declaration = result?;
    assert_eq!(declaration.identifier(), FirewallIdentifier::Macos);
    let privilege_scopes: BTreeSet<FirewallPrivilegeScope> = declaration
        .accepted_rule_forms()
        .iter()
        .map(|form| form.base().privilege_scope)
        .collect();
    assert_eq!(
        privilege_scopes,
        BTreeSet::from([FirewallPrivilegeScope::ElevatedSystemRule])
    );
    assert_eq!(declaration.accepted_rule_forms().len(), 1_800);
    Ok(())
}

// Covers: ST-06, BRANCH-DECLARE-SINGLE-PORT-SPAN-OMITS-EXPLICIT-RANGE
// Contract: max_explicit_port_span == 1 (including single-port envelope) omits FirewallPortSelectionMode::ExplicitRange and admits Random and ExplicitPort alone.
// Arrange: validated MacosFirewallSettings with single-port envelope 51_000..=51_000 and max_explicit_port_span == 1.
// Act:     invoke declare_macos_firewall_member.
// Assert:  returns Ok(declaration) with max_explicit_range_ports == 1, port selection modes strictly {Random, ExplicitPort}, zero ExplicitRange forms, and exact form count 1200.
#[test]
fn declare_single_port_span_omits_explicit_range() -> Result<(), FirewallDeclarationError> {
    // Arrange
    let deps = build_declare_macos_firewall_member_deps(
        DeclareMacosFirewallMemberDepsOverrides::default(),
    );
    let params = build_declare_macos_firewall_member_params(
        DeclareMacosFirewallMemberParamsOverrides::default(),
    );
    let single_port_envelope =
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(51_000),
            end_port: Some(51_000),
        });
    let settings = build_macos_firewall_settings(MacosFirewallSettingsOverrides {
        admitted_port_envelope: Some(single_port_envelope),
        max_explicit_port_span: Some(1),
        ..MacosFirewallSettingsOverrides::default()
    });
    let payload =
        build_declare_macos_firewall_member_payload(DeclareMacosFirewallMemberPayloadOverrides {
            settings: Some(settings),
        });

    // Act
    let result = declare_macos_firewall_member(&deps, params, payload);

    // Assert
    let declaration = result?;
    assert_eq!(declaration.admitted_port_envelope(), single_port_envelope);
    assert_eq!(declaration.max_explicit_range_ports(), 1);
    let port_modes: BTreeSet<FirewallPortSelectionMode> = declaration
        .accepted_rule_forms()
        .iter()
        .map(|form| form.base().port_selection_mode)
        .collect();
    assert_eq!(
        port_modes,
        BTreeSet::from([
            FirewallPortSelectionMode::Random,
            FirewallPortSelectionMode::ExplicitPort,
        ])
    );
    assert!(
        declaration
            .accepted_rule_forms()
            .iter()
            .all(|form| form.base().port_selection_mode != FirewallPortSelectionMode::ExplicitRange)
    );
    // 3 protocols * 2 port modes * 5 interfaces * 2 mappings * 1 privilege * 2 principals * 10 op/consent forms = 1200
    assert_eq!(declaration.accepted_rule_forms().len(), 1_200);
    Ok(())
}

// Covers: ST-06, BRANCH-DECLARE-MULTI-PORT-SPAN-ADMITS-EXPLICIT-RANGE
// Contract: max_explicit_port_span >= MIN_MACOS_EXPLICIT_RANGE_PORTS (2..=64) admits Random, ExplicitPort, and ExplicitRange within the declared port envelope.
// Arrange: boundary span 2 (MIN_MACOS_EXPLICIT_RANGE_PORTS) and upper ceiling span 64 over unprivileged port envelopes.
// Act:     invoke declare_macos_firewall_member for both boundary configurations.
// Assert:  both return Ok(declaration) admitting all three FirewallPortSelectionMode::ALL variants with matching max_explicit_range_ports and admitted_port_envelope.
#[test]
fn declare_multi_port_span_admits_all_port_selection_modes() -> Result<(), FirewallDeclarationError>
{
    // Arrange
    let deps = build_declare_macos_firewall_member_deps(
        DeclareMacosFirewallMemberDepsOverrides::default(),
    );
    let params = build_declare_macos_firewall_member_params(
        DeclareMacosFirewallMemberParamsOverrides::default(),
    );
    let cases = [
        (
            build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(50_000),
                end_port: Some(50_001),
            }),
            MIN_MACOS_EXPLICIT_RANGE_PORTS,
        ),
        (
            build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(50_000),
                end_port: Some(50_100),
            }),
            64_u16,
        ),
    ];

    for (envelope, span) in cases {
        let settings = build_macos_firewall_settings(MacosFirewallSettingsOverrides {
            admitted_port_envelope: Some(envelope),
            max_explicit_port_span: Some(span),
            ..MacosFirewallSettingsOverrides::default()
        });
        let payload = build_declare_macos_firewall_member_payload(
            DeclareMacosFirewallMemberPayloadOverrides {
                settings: Some(settings),
            },
        );

        // Act
        let result = declare_macos_firewall_member(&deps, params, payload);

        // Assert
        let declaration = result?;
        assert_eq!(declaration.admitted_port_envelope(), envelope);
        assert_eq!(declaration.max_explicit_range_ports(), span);
        let port_modes: BTreeSet<FirewallPortSelectionMode> = declaration
            .accepted_rule_forms()
            .iter()
            .map(|form| form.base().port_selection_mode)
            .collect();
        assert_eq!(
            port_modes,
            FirewallPortSelectionMode::ALL.into_iter().collect()
        );
    }
    Ok(())
}

// Covers: SI-19, ST-06, BRANCH-DECLARE-CONSENT-AND-PRESENCE-INVARIANTS
// Contract: every declaration excludes Disabled consent on ApplyConsentedRule and FinalizeProvisionalRule, includes all FirewallConsentPolicy variants on QueryRuleState and CompensateRule, and binds all fixed macOS presence, cross-slot, finality, crash-repetition, refusal-posture, and platform-parity invariants.
// Arrange: build_macos_firewall_member_declaration with default overrides.
// Act:     inspect all fixed declaration constants, accepted rule forms, presence forms, cross-slot relations, finality modes, crash repetitions, and refusal posture.
// Assert:  fixed constants match firewall-port ALL slices and macOS posture, active presence forms map to SingleUseFormDescriptor::PublicUnscoped(PresenceConfirmationNonce), Apply/Finalize admit Prompt/PreConsented alone, Query/Compensate admit Prompt/PreConsented/Disabled, every rule form targets Macos, and every rule form satisfies the mandatory cross-slot relation against accepted_presence_forms.
#[test]
fn declare_enforces_consent_presence_finality_crash_repetition_and_refusal_invariants() {
    // Arrange
    let declaration =
        build_macos_firewall_member_declaration(MacosFirewallSettingsOverrides::default());

    // Act
    let apply_consents: BTreeSet<FirewallConsentPolicy> = declaration
        .accepted_rule_forms()
        .iter()
        .filter(|form| form.operation_kind() == FirewallOperationKind::ApplyRule)
        .map(|form| form.consent_policy())
        .collect();
    let finalize_consents: BTreeSet<FirewallConsentPolicy> = declaration
        .accepted_rule_forms()
        .iter()
        .filter(|form| form.operation_kind() == FirewallOperationKind::FinalizeRule)
        .map(|form| form.consent_policy())
        .collect();
    let query_consents: BTreeSet<FirewallConsentPolicy> = declaration
        .accepted_rule_forms()
        .iter()
        .filter(|form| form.operation_kind() == FirewallOperationKind::QueryRule)
        .map(|form| form.consent_policy())
        .collect();
    let compensate_consents: BTreeSet<FirewallConsentPolicy> = declaration
        .accepted_rule_forms()
        .iter()
        .filter(|form| form.operation_kind() == FirewallOperationKind::CompensateRule)
        .map(|form| form.consent_policy())
        .collect();

    // Assert
    assert_eq!(
        MACOS_FIREWALL_DECLARATION_IDENTIFIER,
        MACOS_FIREWALL_PLATFORM
    );
    assert_eq!(
        MACOS_FIREWALL_REFUSAL_POSTURE,
        FirewallRefusalPosture::PreEffectRefusalOnly
    );
    assert_eq!(
        MACOS_FIREWALL_SUPPORTED_FINALITY_MODES,
        FirewallFinalityMode::ALL
    );
    assert_eq!(
        MACOS_FIREWALL_SUPPORTED_CRASH_REPETITIONS,
        FirewallCrashRepetitionBehavior::ALL
    );
    assert_eq!(
        MACOS_FIREWALL_ACCEPTED_PRESENCE_FORMS,
        FirewallPresenceSlotFormDescriptor::ALL
    );
    assert_eq!(
        MACOS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS,
        [FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence]
    );
    assert_eq!(MACOS_FIREWALL_INNER_FAMILY_SELECTION_COUNT, 0);
    assert_eq!(MIN_MACOS_EXPLICIT_RANGE_PORTS, 2);

    assert_eq!(
        declaration.accepted_presence_forms(),
        &MACOS_FIREWALL_ACCEPTED_PRESENCE_FORMS.into_iter().collect()
    );
    assert_eq!(
        declaration.required_cross_slot_relations(),
        &MACOS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS
            .into_iter()
            .collect()
    );
    assert_eq!(
        declaration.supported_finality_modes(),
        &MACOS_FIREWALL_SUPPORTED_FINALITY_MODES
            .into_iter()
            .collect()
    );
    assert_eq!(
        declaration.supported_crash_repetitions(),
        &MACOS_FIREWALL_SUPPORTED_CRASH_REPETITIONS
            .into_iter()
            .collect()
    );
    assert_eq!(
        declaration.refusal_posture(),
        MACOS_FIREWALL_REFUSAL_POSTURE
    );

    assert_eq!(
        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32.single_use_form_descriptor(),
        Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 32,
        })
    );
    assert_eq!(
        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64.single_use_form_descriptor(),
        Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 64,
        })
    );

    let active_consents: BTreeSet<FirewallConsentPolicy> = FirewallActiveConsentPolicy::ALL
        .into_iter()
        .map(FirewallActiveConsentPolicy::into_consent_policy)
        .collect();
    let all_consents: BTreeSet<FirewallConsentPolicy> =
        FirewallConsentPolicy::ALL.into_iter().collect();

    assert_eq!(apply_consents, active_consents);
    assert_eq!(finalize_consents, active_consents);
    assert!(!apply_consents.contains(&FirewallConsentPolicy::Disabled));
    assert!(!finalize_consents.contains(&FirewallConsentPolicy::Disabled));
    assert_eq!(query_consents, all_consents);
    assert_eq!(compensate_consents, all_consents);

    let relation =
        FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence;
    for &rule_form in declaration.accepted_rule_forms() {
        assert_eq!(rule_form.base().platform, FirewallIdentifier::Macos);
        let matches_presence = declaration
            .accepted_presence_forms()
            .iter()
            .any(|&presence_form| relation.is_satisfied_by(rule_form, presence_form));
        assert!(matches_presence);
        match rule_form {
            FirewallRuleFormDescriptor::ApplyConsentedRule { .. }
            | FirewallRuleFormDescriptor::FinalizeProvisionalRule { .. }
            | FirewallRuleFormDescriptor::CompensateRule { .. } => {
                assert!(!relation.is_satisfied_by(
                    rule_form,
                    FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery
                ));
            }
            FirewallRuleFormDescriptor::QueryRuleState { .. } => {
                assert!(relation.is_satisfied_by(
                    rule_form,
                    FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery
                ));
                assert!(!relation.is_satisfied_by(
                    rule_form,
                    FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32
                ));
            }
        }
    }
}
