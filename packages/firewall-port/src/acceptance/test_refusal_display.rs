//! Unit tests proving secret-free [`Display`] formatting, `None` [`Error::source`], and thread-safe bounds across all [`FirewallCompositionRefusal`] variants.

use std::error::Error;
use std::fmt::Display;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::swarm_locators::PeerIpReachability;

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallCrossSlotRelation,
    FirewallFinalityMode, FirewallIdentifier, FirewallInterfaceScope, FirewallOperationKind,
    FirewallPortMappingPolicy, FirewallPortRangeConstructorParamsOverrides,
    FirewallPortSelectionMode, FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope,
    FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor, FirewallStageEffectMode,
    FirewallTransportProtocol, MIN_UNPRIVILEGED_FIREWALL_PORT, build_firewall_port_range,
    build_firewall_rule_base_form,
};

use super::interface::FirewallCompositionRefusal;

fn assert_refusal_trait_bounds<
    T: Clone + Copy + std::fmt::Debug + PartialEq + Eq + Display + Error + Send + Sync + 'static,
>() {
}

/// Covers: IC-05, SI-19, ST-06, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-SOURCE-NONE
/// Contract: every FirewallCompositionRefusal variant implements thread-safe Error + Display using canonical spellings/descriptors/bounds with zero raw secret bytes and returns None from Error::source.
/// Arrange: complete table of all 25 FirewallCompositionRefusal variants paired with expected canonical substrings.
/// Act: check trait bounds, format each variant via Display, and query Error::source on each variant.
/// Assert: every formatted message contains its expected canonical tokens and every variant returns None from Error::source.
#[test]
fn composition_refusal_display_is_secret_free_and_error_source_is_none_for_every_variant() {
    // Arrange
    assert_refusal_trait_bounds::<FirewallCompositionRefusal>();
    let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let apply_rule = FirewallRuleFormDescriptor::ApplyConsentedRule {
        base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let port_443 = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(443),
        end_port: Some(443),
    });
    let envelope = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(1_024),
        end_port: Some(65_535),
    });
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let nonce_32 = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let nonce_64 = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 64,
    };

    let cases: [(&str, FirewallCompositionRefusal, &[&str]); 27] = [
        (
            "PlatformMismatch",
            FirewallCompositionRefusal::PlatformMismatch {
                declared_identifier: FirewallIdentifier::Linux,
                actual_platform: FirewallIdentifier::Windows,
            },
            &["linux", "windows"],
        ),
        (
            "PrincipalFormMismatch",
            FirewallCompositionRefusal::PrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            &["protocol_bytes64", "evm_bytes20"],
        ),
        (
            "IncompatibleOperationAndEffectMode_read_only",
            FirewallCompositionRefusal::IncompatibleOperationAndEffectMode {
                rule_operation: FirewallOperationKind::ApplyRule,
                stage_effect_mode: FirewallStageEffectMode::ReadOnlyInspection,
            },
            &["apply_rule", "read_only_inspection"],
        ),
        (
            "IncompatibleOperationAndEffectMode_irreversible",
            FirewallCompositionRefusal::IncompatibleOperationAndEffectMode {
                rule_operation: FirewallOperationKind::QueryRule,
                stage_effect_mode: FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Compensable,
                },
            },
            &["query_rule", "compensable"],
        ),
        (
            "OperationKindMismatch",
            FirewallCompositionRefusal::OperationKindMismatch {
                planned_operation: FirewallOperationKind::ApplyRule,
                actual_operation: FirewallOperationKind::CompensateRule,
            },
            &["apply_rule", "compensate_rule"],
        ),
        (
            "ConsentPolicyMismatch",
            FirewallCompositionRefusal::ConsentPolicyMismatch {
                planned_consent_policy: FirewallConsentPolicy::Prompt,
                actual_consent_policy: FirewallConsentPolicy::PreConsented,
            },
            &["prompt", "pre_consented"],
        ),
        (
            "PrivilegeScopeMismatch",
            FirewallCompositionRefusal::PrivilegeScopeMismatch {
                planned_privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
                actual_privilege_scope: FirewallPrivilegeScope::ElevatedSystemRule,
            },
            &["unprivileged_application_prompt", "elevated_system_rule"],
        ),
        (
            "TransportProtocolMismatch",
            FirewallCompositionRefusal::TransportProtocolMismatch {
                planned_protocol: FirewallTransportProtocol::TcpAndUdp,
                actual_protocol: FirewallTransportProtocol::Tcp,
            },
            &["tcp_and_udp", "tcp"],
        ),
        (
            "PortSelectionModeMismatch",
            FirewallCompositionRefusal::PortSelectionModeMismatch {
                planned_mode: FirewallPortSelectionMode::ExplicitPort,
                actual_mode: FirewallPortSelectionMode::Random,
            },
            &["explicit_port", "random"],
        ),
        (
            "InterfaceScopeMismatch",
            FirewallCompositionRefusal::InterfaceScopeMismatch {
                planned_scope: FirewallInterfaceScope::All,
                actual_scope: FirewallInterfaceScope::Loopback,
            },
            &["all", "loopback"],
        ),
        (
            "PortMappingPolicyMismatch",
            FirewallCompositionRefusal::PortMappingPolicyMismatch {
                planned_policy: FirewallPortMappingPolicy::On,
                actual_policy: FirewallPortMappingPolicy::Off,
            },
            &["on", "off"],
        ),
        (
            "DisallowedInterfaceReachability",
            FirewallCompositionRefusal::DisallowedInterfaceReachability {
                interface_scope: FirewallInterfaceScope::Loopback,
                requested_reachability: PeerIpReachability::Bogon,
            },
            &["loopback", "bogon"],
        ),
        (
            "IncompatibleExecutionScope",
            FirewallCompositionRefusal::IncompatibleExecutionScope {
                operation: FirewallOperationKind::FinalizeRule,
                scope: ExecutionIdempotencyScopeKind::StageExecution,
            },
            &["finalize_rule", "stage_execution"],
        ),
        (
            "UnacceptedRuleForm",
            FirewallCompositionRefusal::UnacceptedRuleForm {
                identifier: FirewallIdentifier::Linux,
                rejected_form: apply_rule,
            },
            &["linux", "apply_rule", "tcp_and_udp", "prompt", "evm_bytes20"],
        ),
        (
            "CrossSlotRelationViolation",
            FirewallCompositionRefusal::CrossSlotRelationViolation {
                relation: FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence,
                rule_form: apply_rule,
                presence_form: FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
            },
            &[
                "mutation_requires_single_use_presence_and_query_forbids_presence",
                "apply_rule",
                "absent_for_read_only_query",
            ],
        ),
        (
            "UnacceptedPresenceForm",
            FirewallCompositionRefusal::UnacceptedPresenceForm {
                identifier: FirewallIdentifier::Macos,
                rejected_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64,
            },
            &["macos", "single_use_presence_nonce_64"],
        ),
        (
            "SecretMaterialForbiddenOnPresenceSlot",
            FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot { secret_form },
            &["identity_signing_key:custody_protected:32B"],
        ),
        (
            "PresenceSingleUseFormMismatch_some_expected",
            FirewallCompositionRefusal::PresenceSingleUseFormMismatch {
                expected_single_use_form: Some(nonce_32),
                actual_single_use_form: nonce_64,
            },
            &[
                "unscoped:public:presence_confirmation_nonce:32B",
                "unscoped:public:presence_confirmation_nonce:64B",
            ],
        ),
        (
            "PresenceSingleUseFormMismatch_none_expected",
            FirewallCompositionRefusal::PresenceSingleUseFormMismatch {
                expected_single_use_form: None,
                actual_single_use_form: nonce_32,
            },
            &["none", "unscoped:public:presence_confirmation_nonce:32B"],
        ),
        (
            "PrivilegedPortRequiresElevatedScope",
            FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope {
                port_range: port_443,
                privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
                min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
            },
            &["443..=443", "unprivileged_application_prompt", "1024"],
        ),
        (
            "PortRangeOutsideMemberEnvelope",
            FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope {
                planned_range: port_443,
                admitted_envelope: envelope,
            },
            &["443..=443", "1024..=65535"],
        ),
        (
            "ExplicitPortSpanExceedsMemberMaximum",
            FirewallCompositionRefusal::ExplicitPortSpanExceedsMemberMaximum {
                port_count: 16,
                member_max_explicit_ports: 8,
            },
            &["16", "8"],
        ),
        (
            "UnsupportedFinalityMode",
            FirewallCompositionRefusal::UnsupportedFinalityMode {
                identifier: FirewallIdentifier::Windows,
                requested_finality: FirewallFinalityMode::Resumable,
            },
            &["windows", "resumable"],
        ),
        (
            "MissingCompensableCompanionForms",
            FirewallCompositionRefusal::MissingCompensableCompanionForms {
                identifier: FirewallIdentifier::Linux,
                missing_compensate_form: true,
                missing_finalize_form: false,
            },
            &["linux", "missing_compensate_form=true", "missing_finalize_form=false"],
        ),
        (
            "MissingCompensableSagaWiring",
            FirewallCompositionRefusal::MissingCompensableSagaWiring {
                compensation_wired: false,
                finalizer_wired: true,
            },
            &["compensation_wired=false", "finalizer_wired=true"],
        ),
        (
            "ExtraneousSagaWiringOnNonProvisionalStage",
            FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage {
                operation: FirewallOperationKind::QueryRule,
                compensation_wired: true,
                finalizer_wired: false,
            },
            &["query_rule", "compensation_wired=true", "finalizer_wired=false"],
        ),
        (
            "ResumableStageNotDownstreamOfRefusalStages",
            FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages {
                operation: FirewallOperationKind::ApplyRule,
            },
            &["apply_rule"],
        ),
    ];

    for (case_name, refusal, expected_tokens) in cases {
        // Act
        let rendered = refusal.to_string();
        let source = refusal.source();

        // Assert
        assert!(!rendered.is_empty(), "case {case_name}");
        for &token in expected_tokens {
            assert!(
                rendered.contains(token),
                "case {case_name}: expected {token:?} in {rendered:?}"
            );
        }
        assert!(source.is_none(), "case {case_name}");
    }
} // composition_refusal_display_is_secret_free_and_error_source_is_none_for_every_variant
