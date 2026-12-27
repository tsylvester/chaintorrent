//! Unit tests covering all static constants, `windows_firewall_declaration` branches, and `test-support` builders for [`super`].

use std::collections::BTreeSet;

use firewall_port::declaration::{
    FIREWALL_OUTPUT_INHERITANCE_RULES, FirewallActiveConsentPolicy, FirewallConsentPolicy,
    FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallFinalityMode,
    FirewallIdentifier, FirewallOperationKind, FirewallPortRangeConstructorParamsOverrides,
    FirewallPortSelectionMode, FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope,
    FirewallRefusalPosture, FirewallRuleFormDescriptor, build_firewall_port_range,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::{
    WINDOWS_FIREWALL_TARGET_PLATFORM, WindowsFirewallSettingsOverrides,
    build_windows_firewall_settings,
};

use super::{
    WINDOWS_FIREWALL_ACCEPTED_PRESENCE_FORMS, WINDOWS_FIREWALL_IDENTIFIER,
    WINDOWS_FIREWALL_INNER_FAMILY_SELECTION_COUNT, WINDOWS_FIREWALL_MIN_EXPLICIT_RANGE_PORTS,
    WINDOWS_FIREWALL_REFUSAL_POSTURE, WINDOWS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS,
    WINDOWS_FIREWALL_SUPPORTED_CRASH_REPETITIONS, WINDOWS_FIREWALL_SUPPORTED_FINALITY_MODES,
    WindowsFirewallDeclarationDepsOverrides, WindowsFirewallDeclarationFn,
    WindowsFirewallDeclarationParamsOverrides, WindowsFirewallDeclarationPayloadOverrides,
    build_windows_firewall_declaration, build_windows_firewall_declaration_deps,
    build_windows_firewall_declaration_params, build_windows_firewall_declaration_payload,
    mock_windows_firewall_declaration, windows_firewall_declaration,
};

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-ACTIVE-CONSENT-FULL-OPERATIONS
/// Contract: Active Prompt consent with max_explicit_range_ports >= 2 yields 720 accepted rule forms across all 4 operations, all 3 port selection modes, and both Stage-1 and Stage-2 principal forms for FirewallIdentifier::Windows.
/// Arrange: Default validated WindowsFirewallSettings (Prompt consent, UnprivilegedApplicationPrompt, max_explicit_range_ports = 16, port envelope 1024..=65535).
/// Act:     Call windows_firewall_declaration with built deps, params, and payload.
/// Assert:  Declaration succeeds with identifier Windows, 720 rule forms (180 per operation, all 3 port modes, both principal forms, Prompt consent, UnprivilegedApplicationPrompt), 3 presence forms, 1 cross-slot relation, 2 finality modes, 2 crash repetitions, PreEffectRefusalOnly posture, 0 inner family selections, matching port envelope and max_explicit_range_ports, and FIREWALL_OUTPUT_INHERITANCE_RULES.
#[test]
fn active_prompt_consent_with_full_port_modes_builds_720_rule_forms() {
    // Arrange
    let deps =
        build_windows_firewall_declaration_deps(WindowsFirewallDeclarationDepsOverrides::default());
    let params = build_windows_firewall_declaration_params(
        WindowsFirewallDeclarationParamsOverrides::default(),
    );
    let settings = build_windows_firewall_settings(WindowsFirewallSettingsOverrides::default());
    let expected_envelope = settings.port_envelope();
    let expected_max_span = settings.max_explicit_range_ports();
    let payload =
        build_windows_firewall_declaration_payload(WindowsFirewallDeclarationPayloadOverrides {
            settings: Some(settings),
        });

    // Act
    let result = windows_firewall_declaration(&deps, params, payload);

    // Assert
    let declaration = result.expect("valid default settings must produce declaration");
    assert_eq!(declaration.identifier(), WINDOWS_FIREWALL_IDENTIFIER);
    assert_eq!(declaration.identifier(), FirewallIdentifier::Windows);
    assert_eq!(declaration.accepted_rule_forms().len(), 720);

    let mut apply_count = 0_usize;
    let mut finalize_count = 0_usize;
    let mut query_count = 0_usize;
    let mut compensate_count = 0_usize;
    let mut port_modes = BTreeSet::new();
    let mut principal_forms = BTreeSet::new();

    for &form in declaration.accepted_rule_forms() {
        let base = form.base();
        assert_eq!(base.platform, FirewallIdentifier::Windows);
        assert_eq!(
            base.privilege_scope,
            FirewallPrivilegeScope::UnprivilegedApplicationPrompt
        );
        let _ = port_modes.insert(base.port_selection_mode);
        let _ = principal_forms.insert(base.principal_form);
        match form {
            FirewallRuleFormDescriptor::ApplyConsentedRule { consent_policy, .. } => {
                assert_eq!(consent_policy, FirewallActiveConsentPolicy::Prompt);
                apply_count += 1;
            }
            FirewallRuleFormDescriptor::FinalizeProvisionalRule { consent_policy, .. } => {
                assert_eq!(consent_policy, FirewallActiveConsentPolicy::Prompt);
                finalize_count += 1;
            }
            FirewallRuleFormDescriptor::QueryRuleState { consent_policy, .. } => {
                assert_eq!(consent_policy, FirewallConsentPolicy::Prompt);
                query_count += 1;
            }
            FirewallRuleFormDescriptor::CompensateRule { consent_policy, .. } => {
                assert_eq!(consent_policy, FirewallConsentPolicy::Prompt);
                compensate_count += 1;
            }
        }
    }

    assert_eq!(apply_count, 180);
    assert_eq!(finalize_count, 180);
    assert_eq!(query_count, 180);
    assert_eq!(compensate_count, 180);
    assert_eq!(
        port_modes,
        FirewallPortSelectionMode::ALL.into_iter().collect()
    );
    assert_eq!(
        principal_forms,
        PrincipalIdFormDescriptor::ALL.into_iter().collect()
    );
    assert_eq!(
        *declaration.accepted_presence_forms(),
        WINDOWS_FIREWALL_ACCEPTED_PRESENCE_FORMS
            .into_iter()
            .collect()
    );
    assert_eq!(
        *declaration.required_cross_slot_relations(),
        WINDOWS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS
            .into_iter()
            .collect()
    );
    assert_eq!(
        *declaration.supported_finality_modes(),
        WINDOWS_FIREWALL_SUPPORTED_FINALITY_MODES
            .into_iter()
            .collect()
    );
    assert_eq!(
        *declaration.supported_crash_repetitions(),
        WINDOWS_FIREWALL_SUPPORTED_CRASH_REPETITIONS
            .into_iter()
            .collect()
    );
    assert_eq!(
        declaration.refusal_posture(),
        WINDOWS_FIREWALL_REFUSAL_POSTURE
    );
    assert_eq!(
        declaration.inner_family_selection_count(),
        WINDOWS_FIREWALL_INNER_FAMILY_SELECTION_COUNT
    );
    assert_eq!(declaration.admitted_port_envelope(), expected_envelope);
    assert_eq!(declaration.max_explicit_range_ports(), expected_max_span);
    assert_eq!(
        declaration.output_inheritance_rules(),
        &FIREWALL_OUTPUT_INHERITANCE_RULES
    );
} // active_prompt_consent_with_full_port_modes_builds_720_rule_forms

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-ACTIVE-CONSENT-FULL-OPERATIONS
/// Contract: Active PreConsented policy with ElevatedSystemRule and max_explicit_range_ports == 2 yields 720 accepted rule forms bound to PreConsented and ElevatedSystemRule.
/// Arrange: Validated WindowsFirewallSettings with PreConsented consent, ElevatedSystemRule privilege scope, port envelope 80..=443, and max_explicit_range_ports = 2.
/// Act:     Call windows_firewall_declaration with built deps, params, and payload.
/// Assert:  Declaration succeeds with 720 rule forms all bound to PreConsented, ElevatedSystemRule, and Windows, with max_explicit_range_ports == 2 and ExplicitRange included.
#[test]
fn active_pre_consented_with_min_explicit_range_boundary_builds_720_rule_forms() {
    // Arrange
    let deps =
        build_windows_firewall_declaration_deps(WindowsFirewallDeclarationDepsOverrides::default());
    let params = build_windows_firewall_declaration_params(
        WindowsFirewallDeclarationParamsOverrides::default(),
    );
    let envelope = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(80_u16),
        end_port: Some(443_u16),
    });
    let settings = build_windows_firewall_settings(WindowsFirewallSettingsOverrides {
        port_envelope: Some(envelope),
        max_explicit_range_ports: Some(WINDOWS_FIREWALL_MIN_EXPLICIT_RANGE_PORTS),
        consent_policy: Some(FirewallConsentPolicy::PreConsented),
        privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule),
        ..Default::default()
    });
    let payload =
        build_windows_firewall_declaration_payload(WindowsFirewallDeclarationPayloadOverrides {
            settings: Some(settings),
        });

    // Act
    let result = windows_firewall_declaration(&deps, params, payload);

    // Assert
    let declaration = result.expect("valid PreConsented settings must produce declaration");
    assert_eq!(declaration.accepted_rule_forms().len(), 720);
    assert_eq!(declaration.max_explicit_range_ports(), 2_u16);
    assert_eq!(declaration.admitted_port_envelope(), envelope);
    assert!(declaration.accepted_rule_forms().iter().all(|form| {
        form.base().platform == FirewallIdentifier::Windows
            && form.base().privilege_scope == FirewallPrivilegeScope::ElevatedSystemRule
            && form.consent_policy() == FirewallConsentPolicy::PreConsented
    }));
    assert!(declaration.accepted_rule_forms().iter().any(|form| {
        form.base().port_selection_mode == FirewallPortSelectionMode::ExplicitRange
    }));
} // active_pre_consented_with_min_explicit_range_boundary_builds_720_rule_forms

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-ACTIVE-CONSENT-SINGLE-PORT-ONLY
/// Contract: Active consent with max_explicit_range_ports == 1 omits ExplicitRange and yields 480 accepted rule forms across all 4 operations.
/// Arrange: Validated WindowsFirewallSettings with Prompt consent, port envelope 6881..=6881, and max_explicit_range_ports = 1.
/// Act:     Call windows_firewall_declaration with built deps, params, and payload.
/// Assert:  Declaration succeeds for Windows with 480 rule forms (120 per operation), zero ExplicitRange forms, only Random and ExplicitPort modes, max_explicit_range_ports == 1, 3 presence forms, and 1 cross-slot relation.
#[test]
fn active_consent_single_port_only_omits_explicit_range_and_builds_480_forms() {
    // Arrange
    let deps =
        build_windows_firewall_declaration_deps(WindowsFirewallDeclarationDepsOverrides::default());
    let params = build_windows_firewall_declaration_params(
        WindowsFirewallDeclarationParamsOverrides::default(),
    );
    let single_port = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(6_881_u16),
        end_port: Some(6_881_u16),
    });
    let settings = build_windows_firewall_settings(WindowsFirewallSettingsOverrides {
        port_envelope: Some(single_port),
        max_explicit_range_ports: Some(1_u16),
        consent_policy: Some(FirewallConsentPolicy::Prompt),
        ..Default::default()
    });
    let payload =
        build_windows_firewall_declaration_payload(WindowsFirewallDeclarationPayloadOverrides {
            settings: Some(settings),
        });

    // Act
    let result = windows_firewall_declaration(&deps, params, payload);

    // Assert
    let declaration = result.expect("valid single-port active settings must produce declaration");
    assert_eq!(declaration.identifier(), FirewallIdentifier::Windows);
    assert_eq!(declaration.accepted_rule_forms().len(), 480);
    assert_eq!(declaration.max_explicit_range_ports(), 1_u16);
    assert_eq!(declaration.accepted_presence_forms().len(), 3);
    assert_eq!(declaration.required_cross_slot_relations().len(), 1);

    let mut operations = [0_usize; 4];
    for &form in declaration.accepted_rule_forms() {
        assert_ne!(
            form.base().port_selection_mode,
            FirewallPortSelectionMode::ExplicitRange
        );
        match form.operation_kind() {
            FirewallOperationKind::ApplyRule => operations[0] += 1,
            FirewallOperationKind::QueryRule => operations[1] += 1,
            FirewallOperationKind::CompensateRule => operations[2] += 1,
            FirewallOperationKind::FinalizeRule => operations[3] += 1,
        }
    }
    assert_eq!(operations, [120, 120, 120, 120]);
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
} // active_consent_single_port_only_omits_explicit_range_and_builds_480_forms

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-DISABLED-CONSENT-FULL-PORT-MODES
/// Contract: Disabled consent with max_explicit_range_ports >= 2 excludes ApplyConsentedRule and FinalizeProvisionalRule and yields 360 QueryRuleState and CompensateRule forms across all 3 port modes.
/// Arrange: Validated WindowsFirewallSettings with Disabled consent and max_explicit_range_ports = 16.
/// Act:     Call windows_firewall_declaration with built deps, params, and payload.
/// Assert:  Declaration succeeds for Windows with 360 rule forms (180 QueryRuleState and 180 CompensateRule, zero ApplyRule/FinalizeRule), all under Disabled consent, all 3 port modes present, 3 presence forms, and 1 cross-slot relation.
#[test]
fn disabled_consent_with_full_port_modes_builds_360_query_and_compensate_forms() {
    // Arrange
    let deps =
        build_windows_firewall_declaration_deps(WindowsFirewallDeclarationDepsOverrides::default());
    let params = build_windows_firewall_declaration_params(
        WindowsFirewallDeclarationParamsOverrides::default(),
    );
    let settings = build_windows_firewall_settings(WindowsFirewallSettingsOverrides {
        consent_policy: Some(FirewallConsentPolicy::Disabled),
        max_explicit_range_ports: Some(16_u16),
        ..Default::default()
    });
    let payload =
        build_windows_firewall_declaration_payload(WindowsFirewallDeclarationPayloadOverrides {
            settings: Some(settings),
        });

    // Act
    let result = windows_firewall_declaration(&deps, params, payload);

    // Assert
    let declaration = result.expect("valid disabled full-port settings must produce declaration");
    assert_eq!(declaration.identifier(), FirewallIdentifier::Windows);
    assert_eq!(declaration.accepted_rule_forms().len(), 360);
    assert_eq!(declaration.accepted_presence_forms().len(), 3);
    assert_eq!(declaration.required_cross_slot_relations().len(), 1);

    let mut query_count = 0_usize;
    let mut compensate_count = 0_usize;
    let mut port_modes = BTreeSet::new();
    for &form in declaration.accepted_rule_forms() {
        let _ = port_modes.insert(form.base().port_selection_mode);
        match form {
            FirewallRuleFormDescriptor::QueryRuleState { consent_policy, .. } => {
                assert_eq!(consent_policy, FirewallConsentPolicy::Disabled);
                query_count += 1;
            }
            FirewallRuleFormDescriptor::CompensateRule { consent_policy, .. } => {
                assert_eq!(consent_policy, FirewallConsentPolicy::Disabled);
                compensate_count += 1;
            }
            FirewallRuleFormDescriptor::ApplyConsentedRule { .. }
            | FirewallRuleFormDescriptor::FinalizeProvisionalRule { .. } => {
                panic!("disabled consent must exclude rule installation and finalization");
            }
        }
    }
    assert_eq!(query_count, 180);
    assert_eq!(compensate_count, 180);
    assert_eq!(
        port_modes,
        FirewallPortSelectionMode::ALL.into_iter().collect()
    );
} // disabled_consent_with_full_port_modes_builds_360_query_and_compensate_forms

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-DISABLED-CONSENT-SINGLE-PORT-ONLY
/// Contract: Disabled consent with max_explicit_range_ports == 1 excludes ApplyConsentedRule, FinalizeProvisionalRule, and ExplicitRange, yielding 240 QueryRuleState and CompensateRule forms.
/// Arrange: Validated WindowsFirewallSettings with Disabled consent, port envelope 7000..=7000, and max_explicit_range_ports = 1.
/// Act:     Call windows_firewall_declaration with built deps, params, and payload.
/// Assert:  Declaration succeeds for Windows with 240 rule forms (120 QueryRuleState and 120 CompensateRule, zero ApplyRule/FinalizeRule, zero ExplicitRange), max_explicit_range_ports == 1, 3 presence forms, and 1 cross-slot relation.
#[test]
fn disabled_consent_single_port_only_builds_240_query_and_compensate_forms() {
    // Arrange
    let deps =
        build_windows_firewall_declaration_deps(WindowsFirewallDeclarationDepsOverrides::default());
    let params = build_windows_firewall_declaration_params(
        WindowsFirewallDeclarationParamsOverrides::default(),
    );
    let single_port = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(7_000_u16),
        end_port: Some(7_000_u16),
    });
    let settings = build_windows_firewall_settings(WindowsFirewallSettingsOverrides {
        port_envelope: Some(single_port),
        max_explicit_range_ports: Some(1_u16),
        consent_policy: Some(FirewallConsentPolicy::Disabled),
        ..Default::default()
    });
    let payload =
        build_windows_firewall_declaration_payload(WindowsFirewallDeclarationPayloadOverrides {
            settings: Some(settings),
        });

    // Act
    let result = windows_firewall_declaration(&deps, params, payload);

    // Assert
    let declaration = result.expect("valid disabled single-port settings must produce declaration");
    assert_eq!(declaration.identifier(), FirewallIdentifier::Windows);
    assert_eq!(declaration.accepted_rule_forms().len(), 240);
    assert_eq!(declaration.max_explicit_range_ports(), 1_u16);
    assert_eq!(declaration.accepted_presence_forms().len(), 3);
    assert_eq!(declaration.required_cross_slot_relations().len(), 1);

    let mut query_count = 0_usize;
    let mut compensate_count = 0_usize;
    for &form in declaration.accepted_rule_forms() {
        assert_ne!(
            form.base().port_selection_mode,
            FirewallPortSelectionMode::ExplicitRange
        );
        match form {
            FirewallRuleFormDescriptor::QueryRuleState { consent_policy, .. } => {
                assert_eq!(consent_policy, FirewallConsentPolicy::Disabled);
                query_count += 1;
            }
            FirewallRuleFormDescriptor::CompensateRule { consent_policy, .. } => {
                assert_eq!(consent_policy, FirewallConsentPolicy::Disabled);
                compensate_count += 1;
            }
            FirewallRuleFormDescriptor::ApplyConsentedRule { .. }
            | FirewallRuleFormDescriptor::FinalizeProvisionalRule { .. } => {
                panic!("disabled consent must exclude rule installation and finalization");
            }
        }
    }
    assert_eq!(query_count, 120);
    assert_eq!(compensate_count, 120);
} // disabled_consent_single_port_only_builds_240_query_and_compensate_forms

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-ACTIVE-CONSENT-FULL-OPERATIONS
/// Contract: Static member-declaration constants hold exact Windows Defender Firewall invariants in strictly ascending Ord order, and test-support builders and mock_windows_firewall_declaration conform to WindowsFirewallDeclarationFn.
/// Arrange: Static constants, WindowsFirewallDeclarationFn pointers for production and mock functions, and default WindowsFirewallSettingsOverrides.
/// Act:     Evaluate constant invariants, invoke both function pointers, and call build_windows_firewall_declaration.
/// Assert:  Constants match declared values and strictly ascending Ord order, mock_windows_firewall_declaration equals windows_firewall_declaration, and build_windows_firewall_declaration equals the Ok declaration.
#[test]
fn static_constants_and_test_support_surface_match_production_contract() {
    // Arrange
    let prod_fn: WindowsFirewallDeclarationFn = windows_firewall_declaration;
    let mock_fn: WindowsFirewallDeclarationFn = mock_windows_firewall_declaration;
    let deps =
        build_windows_firewall_declaration_deps(WindowsFirewallDeclarationDepsOverrides::default());
    let params = build_windows_firewall_declaration_params(
        WindowsFirewallDeclarationParamsOverrides::default(),
    );
    let payload = build_windows_firewall_declaration_payload(
        WindowsFirewallDeclarationPayloadOverrides::default(),
    );

    // Act
    let prod_result = prod_fn(&deps, params, payload.clone());
    let mock_result = mock_fn(&deps, params, payload);
    let built_declaration =
        build_windows_firewall_declaration(WindowsFirewallSettingsOverrides::default());

    // Assert
    assert_eq!(
        WINDOWS_FIREWALL_IDENTIFIER,
        WINDOWS_FIREWALL_TARGET_PLATFORM
    );
    assert_eq!(
        WINDOWS_FIREWALL_ACCEPTED_PRESENCE_FORMS,
        FirewallPresenceSlotFormDescriptor::ALL
    );
    assert_eq!(
        WINDOWS_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS,
        [FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence]
    );
    assert_eq!(
        WINDOWS_FIREWALL_SUPPORTED_FINALITY_MODES,
        [
            FirewallFinalityMode::Compensable,
            FirewallFinalityMode::Resumable,
        ]
    );
    assert!(
        WINDOWS_FIREWALL_SUPPORTED_FINALITY_MODES[0] < WINDOWS_FIREWALL_SUPPORTED_FINALITY_MODES[1]
    );
    assert_eq!(
        WINDOWS_FIREWALL_SUPPORTED_CRASH_REPETITIONS,
        [
            FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
            FirewallCrashRepetitionBehavior::ReadOnlySafeReplay,
        ]
    );
    assert!(
        WINDOWS_FIREWALL_SUPPORTED_CRASH_REPETITIONS[0]
            < WINDOWS_FIREWALL_SUPPORTED_CRASH_REPETITIONS[1]
    );
    assert_eq!(
        WINDOWS_FIREWALL_REFUSAL_POSTURE,
        FirewallRefusalPosture::PreEffectRefusalOnly
    );
    assert_eq!(WINDOWS_FIREWALL_INNER_FAMILY_SELECTION_COUNT, 0);
    assert_eq!(WINDOWS_FIREWALL_MIN_EXPLICIT_RANGE_PORTS, 2_u16);
    assert_eq!(mock_result, prod_result);
    assert_eq!(Ok(built_declaration), prod_result);
} // static_constants_and_test_support_surface_match_production_contract
