//! Unit tests for [`super`] covering member declaration construction, accessors, and error diagnostics.

use std::collections::BTreeSet;
use std::error::Error;

use firewall_port::declaration::{
    FIREWALL_OUTPUT_INHERITANCE_RULES, FirewallConsentPolicy, FirewallDeclarationError,
    FirewallIdentifier, FirewallOperationKind, FirewallPortRange,
    FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode,
    FirewallPresenceSlotFormDescriptor, FirewallRuleFormDescriptor, build_firewall_port_range,
};

use crate::settings::{
    LinuxFirewallBackend, LinuxFirewallSettingsOverrides, build_linux_firewall_settings,
};

use super::{
    LINUX_FIREWALL_ACCEPTED_PRESENCE_FORMS, LINUX_FIREWALL_IDENTIFIER,
    LINUX_FIREWALL_INNER_FAMILY_SELECTION_COUNT, LINUX_FIREWALL_REFUSAL_POSTURE,
    LINUX_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS, LINUX_FIREWALL_SUPPORTED_CRASH_REPETITIONS,
    LINUX_FIREWALL_SUPPORTED_FINALITY_MODES, LinuxFirewallDeclaration,
    LinuxFirewallDeclarationConstructorParams, LinuxFirewallDeclarationConstructorParamsOverrides,
    LinuxFirewallDeclarationDepsOverrides, LinuxFirewallDeclarationError,
    LinuxFirewallDeclarationFn, LinuxFirewallDeclarationOverrides,
    LinuxFirewallDeclarationParamsOverrides, LinuxFirewallDeclarationPayloadOverrides,
    build_linux_firewall_declaration, build_linux_firewall_declaration_constructor_params,
    build_linux_firewall_declaration_deps, build_linux_firewall_declaration_params,
    build_linux_firewall_declaration_payload, declare_linux_firewall_member,
};

fn assert_error_thread_safe<T: Error + Send + Sync + 'static>() {}

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-ACTIVE-CONSENT-FULL-MODES
/// Contract: `LinuxFirewallDeclaration::try_new` and `declare_linux_firewall_member` enumerate 360 Linux rule forms across all 4 operations and all 3 port-selection modes when consent is active (`Prompt` or `PreConsented`) and `max_explicit_range_ports >= 2`.
/// Arrange: `Prompt` and `PreConsented` Linux settings with `max_explicit_range_ports = 16`, plus four-slot entrypoint inputs.
/// Act: invoke `LinuxFirewallDeclaration::try_new` and `declare_linux_firewall_member` through `LinuxFirewallDeclarationFn`.
/// Assert: both succeed with 360 rule forms, exact presence/cross-slot/finality/crash-repetition sets, and `PreEffectRefusalOnly` posture.
#[test]
fn declaration_active_consent_full_modes_enumerates_360_forms() {
    // Arrange
    let prompt_params = build_linux_firewall_declaration_constructor_params(
        LinuxFirewallDeclarationConstructorParamsOverrides::default(),
    );
    let pre_consented_settings = build_linux_firewall_settings(LinuxFirewallSettingsOverrides {
        consent_policy: Some(FirewallConsentPolicy::PreConsented),
        ..Default::default()
    });
    let deps = build_linux_firewall_declaration_deps(LinuxFirewallDeclarationDepsOverrides {});
    let fn_params =
        build_linux_firewall_declaration_params(LinuxFirewallDeclarationParamsOverrides {});
    let payload =
        build_linux_firewall_declaration_payload(LinuxFirewallDeclarationPayloadOverrides {
            settings: Some(pre_consented_settings),
        });
    let entrypoint: LinuxFirewallDeclarationFn = declare_linux_firewall_member;

    // Act
    let prompt_res = LinuxFirewallDeclaration::try_new(prompt_params);
    let pre_res = entrypoint(&deps, fn_params, payload);

    // Assert
    assert!(prompt_res.is_ok());
    assert!(pre_res.is_ok());
    if let (Ok(prompt_decl), Ok(pre_decl)) = (prompt_res, pre_res) {
        let md = prompt_decl.member_declaration();
        assert_eq!(md.identifier(), LINUX_FIREWALL_IDENTIFIER);
        assert_eq!(md.accepted_rule_forms().len(), 360);
        assert_eq!(
            md.accepted_presence_forms(),
            &BTreeSet::from(LINUX_FIREWALL_ACCEPTED_PRESENCE_FORMS)
        );
        assert_eq!(
            md.required_cross_slot_relations(),
            &BTreeSet::from(LINUX_FIREWALL_REQUIRED_CROSS_SLOT_RELATIONS)
        );
        assert_eq!(
            md.supported_finality_modes(),
            &BTreeSet::from(LINUX_FIREWALL_SUPPORTED_FINALITY_MODES)
        );
        assert_eq!(
            md.supported_crash_repetitions(),
            &BTreeSet::from(LINUX_FIREWALL_SUPPORTED_CRASH_REPETITIONS)
        );
        assert_eq!(md.refusal_posture(), LINUX_FIREWALL_REFUSAL_POSTURE);
        assert!(md.accepted_rule_forms().iter().any(|form| {
            matches!(form, FirewallRuleFormDescriptor::ApplyConsentedRule { .. })
                && form.base().port_selection_mode == FirewallPortSelectionMode::ExplicitRange
        }));
        assert_eq!(
            pre_decl.member_declaration().accepted_rule_forms().len(),
            360
        );
        assert!(
            pre_decl
                .member_declaration()
                .accepted_rule_forms()
                .iter()
                .all(|form| form.consent_policy() == FirewallConsentPolicy::PreConsented)
        );
    }
} // declaration_active_consent_full_modes_enumerates_360_forms

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-ACTIVE-CONSENT-SINGLE-PORT-CAP
/// Contract: `LinuxFirewallDeclaration::try_new` omits `ExplicitRange` and enumerates exactly 240 rule forms when consent is active and `max_explicit_range_ports == 1`.
/// Arrange: `Prompt` Linux settings with `max_explicit_range_ports = 1`.
/// Act: invoke `LinuxFirewallDeclaration::try_new`.
/// Assert: succeeds with 240 rule forms, including `Random` and `ExplicitPort` and excluding `ExplicitRange`.
#[test]
fn declaration_active_consent_single_port_cap_enumerates_240_forms() {
    // Arrange
    let settings = build_linux_firewall_settings(LinuxFirewallSettingsOverrides {
        max_explicit_range_ports: Some(1_u16),
        ..Default::default()
    });

    // Act
    let result =
        LinuxFirewallDeclaration::try_new(LinuxFirewallDeclarationConstructorParams { settings });

    // Assert
    assert!(result.is_ok());
    if let Ok(decl) = result {
        let forms = decl.member_declaration().accepted_rule_forms();
        assert_eq!(forms.len(), 240);
        assert!(forms.iter().all(|form| {
            form.base().port_selection_mode != FirewallPortSelectionMode::ExplicitRange
        }));
        assert!(
            forms.iter().any(|form| {
                matches!(form, FirewallRuleFormDescriptor::ApplyConsentedRule { .. })
            })
        );
        assert!(forms.iter().any(|form| {
            matches!(
                form,
                FirewallRuleFormDescriptor::FinalizeProvisionalRule { .. }
            )
        }));
    }
} // declaration_active_consent_single_port_cap_enumerates_240_forms

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-DISABLED-CONSENT
/// Contract: `LinuxFirewallDeclaration::try_new` excludes `ApplyConsentedRule` and `FinalizeProvisionalRule` under `Disabled` consent, emitting 180 forms (`max_explicit_range_ports >= 2`) or 120 forms (`== 1`).
/// Arrange: `Disabled` Linux settings with `max_explicit_range_ports = 16` and with `max_explicit_range_ports = 1`.
/// Act: invoke `LinuxFirewallDeclaration::try_new` on both configurations.
/// Assert: full-cap yields 180 forms, single-port cap yields 120 forms, and neither admits `ApplyRule` or `FinalizeRule`.
#[test]
fn declaration_disabled_consent_excludes_apply_and_finalize_forms() {
    // Arrange
    let full_disabled = build_linux_firewall_settings(LinuxFirewallSettingsOverrides {
        consent_policy: Some(FirewallConsentPolicy::Disabled),
        max_explicit_range_ports: Some(16_u16),
        ..Default::default()
    });
    let single_disabled = build_linux_firewall_settings(LinuxFirewallSettingsOverrides {
        consent_policy: Some(FirewallConsentPolicy::Disabled),
        max_explicit_range_ports: Some(1_u16),
        ..Default::default()
    });

    // Act
    let full_res = LinuxFirewallDeclaration::try_new(LinuxFirewallDeclarationConstructorParams {
        settings: full_disabled,
    });
    let single_res = LinuxFirewallDeclaration::try_new(LinuxFirewallDeclarationConstructorParams {
        settings: single_disabled,
    });

    // Assert
    assert!(full_res.is_ok());
    assert!(single_res.is_ok());
    if let (Ok(full_decl), Ok(single_decl)) = (full_res, single_res) {
        let full_forms = full_decl.member_declaration().accepted_rule_forms();
        let single_forms = single_decl.member_declaration().accepted_rule_forms();
        assert_eq!(full_forms.len(), 180);
        assert_eq!(single_forms.len(), 120);
        for forms in [full_forms, single_forms] {
            assert!(forms.iter().all(|form| {
                matches!(
                    form,
                    FirewallRuleFormDescriptor::QueryRuleState { .. }
                        | FirewallRuleFormDescriptor::CompensateRule { .. }
                )
            }));
        }
    }
} // declaration_disabled_consent_excludes_apply_and_finalize_forms

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-UPSTREAM-REFUSAL
/// Contract: `LinuxFirewallDeclaration::try_new` propagates `FirewallDeclarationError` unchanged when `FirewallMemberDeclaration::try_new` refuses assembled parameters.
/// Arrange: test-built `LinuxFirewallSettings` with out-of-bounds `max_explicit_range_ports = 65`.
/// Act: invoke `LinuxFirewallDeclaration::try_new`.
/// Assert: returns exact `Err(LinuxFirewallDeclarationError::FirewallDeclaration(FirewallDeclarationError::InvalidMaxExplicitRangePorts { .. }))`.
#[test]
fn declaration_propagates_upstream_member_declaration_refusal_unchanged() {
    // Arrange
    let invalid_settings = build_linux_firewall_settings(LinuxFirewallSettingsOverrides {
        max_explicit_range_ports: Some(65_u16),
        ..Default::default()
    });
    let envelope_port_count = invalid_settings.admitted_port_envelope().port_count();

    // Act
    let result = LinuxFirewallDeclaration::try_new(LinuxFirewallDeclarationConstructorParams {
        settings: invalid_settings,
    });

    // Assert
    assert_eq!(
        result,
        Err(LinuxFirewallDeclarationError::FirewallDeclaration(
            FirewallDeclarationError::InvalidMaxExplicitRangePorts {
                max_explicit_range_ports: 65_u16,
                envelope_port_count,
            }
        ))
    );
} // declaration_propagates_upstream_member_declaration_refusal_unchanged

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-ACCESSORS
/// Contract: all `LinuxFirewallDeclaration` getters and `into_member_declaration` return exact projected settings, backend, posture, selection count, inheritance rules, and member declaration.
/// Arrange: validated `LinuxFirewallDeclaration` configured with `LinuxFirewallBackend::Ufw`.
/// Act: invoke all getters and consume via `into_member_declaration`.
/// Assert: every accessor returns its exact expected value and consumed member declaration equals the borrowed one.
#[test]
fn declaration_accessors_project_exact_linux_posture_and_settings() {
    // Arrange
    let settings = build_linux_firewall_settings(LinuxFirewallSettingsOverrides {
        backend: Some(LinuxFirewallBackend::Ufw),
        ..Default::default()
    });
    let decl = build_linux_firewall_declaration(LinuxFirewallDeclarationOverrides {
        settings: Some(settings.clone()),
        ..Default::default()
    });
    let expected_member = decl.member_declaration().clone();

    // Act
    let identifier = decl.identifier();
    let borrowed_settings = decl.settings().clone();
    let backend = decl.backend();
    let refusal_posture = decl.refusal_posture();
    let inner_count = decl.inner_family_selection_count();
    let inheritance_rules = decl.output_inheritance_rules();
    let owned_member = decl.into_member_declaration();

    // Assert
    assert_eq!(identifier, FirewallIdentifier::Linux);
    assert_eq!(borrowed_settings, settings);
    assert_eq!(backend, LinuxFirewallBackend::Ufw);
    assert_eq!(refusal_posture, LINUX_FIREWALL_REFUSAL_POSTURE);
    assert_eq!(inner_count, LINUX_FIREWALL_INNER_FAMILY_SELECTION_COUNT);
    assert_eq!(inheritance_rules, &FIREWALL_OUTPUT_INHERITANCE_RULES);
    assert_eq!(owned_member, expected_member);
} // declaration_accessors_project_exact_linux_posture_and_settings

/// Covers: SI-19, ST-06, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: `LinuxFirewallDeclarationError` is `Send + Sync + 'static`, formats every variant with closed-set spellings and port bounds, delegates `Error::source` on `FirewallDeclaration`, and returns `None` on local variants.
/// Arrange: all four `LinuxFirewallDeclarationError` variants.
/// Act: format each variant via `Display` and inspect `Error::source()`.
/// Assert: Display outputs contain expected names/bounds, `FirewallDeclaration` downcasts to exact inner `FirewallDeclarationError`, and local variants return `None`.
#[test]
fn declaration_error_display_and_source_chain() {
    // Arrange
    assert_error_thread_safe::<LinuxFirewallDeclarationError>();
    let inner = FirewallDeclarationError::ZeroFirewallPort;
    let upstream_err = LinuxFirewallDeclarationError::FirewallDeclaration(inner.clone());
    let rule_err = LinuxFirewallDeclarationError::RuleFormNotAccepted {
        operation: FirewallOperationKind::ApplyRule,
        platform: FirewallIdentifier::Windows,
    };
    let presence_err = LinuxFirewallDeclarationError::PresenceSlotFormNotAccepted {
        operation: FirewallOperationKind::ApplyRule,
        presence_form: FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
    };
    let requested: FirewallPortRange =
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(6_881_u16),
            end_port: Some(6_890_u16),
        });
    let envelope: FirewallPortRange =
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(49_152_u16),
            end_port: Some(65_535_u16),
        });
    let envelope_err = LinuxFirewallDeclarationError::PortRangeOutsideAdmittedEnvelope {
        requested,
        admitted_envelope: envelope,
    };

    // Act
    let upstream_display = upstream_err.to_string();
    let rule_display = rule_err.to_string();
    let presence_display = presence_err.to_string();
    let envelope_display = envelope_err.to_string();

    // Assert
    assert!(upstream_display.contains(&inner.to_string()));
    assert!(rule_display.contains("apply_rule"));
    assert!(rule_display.contains("windows"));
    assert!(presence_display.contains("apply_rule"));
    assert!(presence_display.contains("absent_for_read_only_query"));
    assert!(envelope_display.contains("6881..=6890"));
    assert!(envelope_display.contains("49152..=65535"));

    let delegated = upstream_err
        .source()
        .and_then(|source| source.downcast_ref::<FirewallDeclarationError>());
    assert_eq!(delegated, Some(&inner));
    assert!(rule_err.source().is_none());
    assert!(presence_err.source().is_none());
    assert!(envelope_err.source().is_none());
} // declaration_error_display_and_source_chain
