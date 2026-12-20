//! Unit tests for [`super`] covering error display, error source delegation, and thread safety.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};
use protocol_products::swarm_locators::PeerIpReachability;

use super::interface::{
    FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallDeclarationError,
    FirewallDomain, FirewallFinalityMode, FirewallIdentifier, FirewallInputSlot,
    FirewallInterfaceScope, FirewallOperationKind, FirewallPortSelectionMode,
    FirewallPresenceNonce, FirewallPresenceNonceCommitError, FirewallPresenceSlotFormDescriptor,
    FirewallStageEffectMode, MAX_FIREWALL_RULE_LABEL_BYTES,
};
use super::mock::{FirewallPortRangeConstructorParamsOverrides, build_firewall_port_range};

/// Covers: SI-19, ST-06, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: Display renders every FirewallDeclarationError variant from closed-set names, non-secret numeric bounds, and upstream secret-free Display text.
/// Arrange: representative values of all thirty FirewallDeclarationError variants with non-secret markers and zero raw secret bytes.
/// Act: render each error variant with std::fmt::Display.
/// Assert: every formatted message is non-empty and embeds the expected closed-set spelling or numeric diagnostic.
#[test]
fn declaration_error_display_renders_secret_free_diagnostics_for_all_variants() {
    // Arrange
    let range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(6_881),
        end_port: Some(6_890),
    });
    let cases: [(FirewallDeclarationError, &str); 30] = [
        (
            FirewallDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
            "empty",
        ),
        (
            FirewallDeclarationError::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::Unscoped,
                },
            ),
            "unscoped",
        ),
        (
            FirewallDeclarationError::IdempotencyPrimitive(
                IdempotencyPrimitiveError::ZeroFencingToken,
            ),
            "fencing",
        ),
        (
            FirewallDeclarationError::DeploymentIdentity(
                DeploymentIdentityError::ZeroDeploymentId,
            ),
            "deployment",
        ),
        (
            FirewallDeclarationError::UnknownIdentifierName {
                domain: FirewallDomain::Identifier,
                unrecognized_name: "freebsd".to_owned(),
            },
            "identifier",
        ),
        (FirewallDeclarationError::EmptyRuleLabel, "empty"),
        (
            FirewallDeclarationError::RuleLabelExceedsMaximum {
                actual_bytes: 129,
                max_bytes: MAX_FIREWALL_RULE_LABEL_BYTES,
            },
            "129",
        ),
        (
            FirewallDeclarationError::InvalidRuleLabelSyntax {
                offending_byte: b'-',
                byte_offset: 0,
            },
            "0",
        ),
        (FirewallDeclarationError::ZeroFirewallPort, "0"),
        (
            FirewallDeclarationError::InvertedPortRange {
                start_port: 7_000,
                end_port: 6_000,
            },
            "7000",
        ),
        (
            FirewallDeclarationError::PortRangeCountMismatchForSelectionMode {
                mode: FirewallPortSelectionMode::ExplicitPort,
                port_count: 3,
                max_explicit_span: 64,
            },
            "explicit_port",
        ),
        (
            FirewallDeclarationError::BogonInterfaceEndpointRefused {
                reachability: PeerIpReachability::Bogon,
            },
            "bogon",
        ),
        (
            FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce,
            "absent_for_read_only_query",
        ),
        (
            FirewallDeclarationError::AllZeroPresenceNonce {
                declared_byte_length: 32,
            },
            "32",
        ),
        (
            FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                operation: FirewallOperationKind::FinalizeRule,
                effect_mode: FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Resumable,
                },
            },
            "finalize_rule",
        ),
        (
            FirewallDeclarationError::DisabledConsentPolicyForbidsMutation {
                operation: FirewallOperationKind::ApplyRule,
            },
            "apply_rule",
        ),
        (
            FirewallDeclarationError::InterfaceScopeMismatch {
                expected_scope: FirewallInterfaceScope::Loopback,
                actual_scope: FirewallInterfaceScope::All,
            },
            "loopback",
        ),
        (
            FirewallDeclarationError::SpecificEndpointPortOutsideRange {
                endpoint_port: 9_000,
                range,
            },
            "9000",
        ),
        (
            FirewallDeclarationError::PrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            "evm_bytes20",
        ),
        (
            FirewallDeclarationError::IncompatibleExecutionScope {
                operation: FirewallOperationKind::FinalizeRule,
                scope: boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind::StageExecution,
            },
            "finalize_rule",
        ),
        (
            FirewallDeclarationError::CrossSlotPresenceViolation {
                operation: FirewallOperationKind::ApplyRule,
                presence_form: FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
            },
            "absent_for_read_only_query",
        ),
        (
            FirewallDeclarationError::EmptyAcceptedSlotForms {
                slot: FirewallInputSlot::RuleSpec,
            },
            "rule_spec",
        ),
        (
            FirewallDeclarationError::MissingMandatoryCrossSlotRelation {
                relation: FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence,
            },
            "mutation_requires_single_use_presence_and_query_forbids_presence",
        ),
        (
            FirewallDeclarationError::DeclaredRuleFormPlatformMismatch {
                declared_identifier: FirewallIdentifier::Linux,
                offending_platform: FirewallIdentifier::Macos,
            },
            "macos",
        ),
        (
            FirewallDeclarationError::UnsatisfiableDeclaredCrossSlotForms {
                operation: FirewallOperationKind::ApplyRule,
            },
            "apply_rule",
        ),
        (
            FirewallDeclarationError::InvalidMaxExplicitRangePorts {
                max_explicit_range_ports: 65,
                envelope_port_count: 100,
            },
            "65",
        ),
        (
            FirewallDeclarationError::EmptySupportedFinalityModes,
            "finality",
        ),
        (
            FirewallDeclarationError::FinalizerFormRequiresCompensableFinality,
            "compensable",
        ),
        (
            FirewallDeclarationError::PostEffectRefusalRequiresStrictlyCompensableFinality,
            "compensable",
        ),
        (
            FirewallDeclarationError::MissingRequiredCrashRepetition {
                required: FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
            },
            "lease_fenced_idempotent",
        ),
    ];

    // Act
    let rendered: Vec<(String, &str)> = cases
        .into_iter()
        .map(|(err, expected_token)| (err.to_string(), expected_token))
        .collect();

    // Assert
    for (message, expected_token) in rendered {
        assert!(!message.is_empty());
        assert!(
            message.to_ascii_lowercase().contains(expected_token),
            "expected '{message}' to contain '{expected_token}'"
        );
    }
} // declaration_error_display_renders_secret_free_diagnostics_for_all_variants

/// Covers: SI-19, ST-06, BRANCH-ERROR-SOURCE-DELEGATE
/// Contract: Error::source delegates to the wrapped upstream error reference for SecretWrapper, SingleUseWrapper, IdempotencyPrimitive, and DeploymentIdentity variants.
/// Arrange: one instance of each of the four upstream-wrapping FirewallDeclarationError variants.
/// Act: query std::error::Error::source and downcast to each concrete upstream error type.
/// Assert: every variant returns Some(inner) matching the exact wrapped upstream error by equality.
#[test]
fn declaration_error_source_delegates_to_upstream_errors() {
    // Arrange
    let secret_inner = SecretWrapperError::EmptyDigestKey;
    let single_use_inner = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::Unscoped,
    };
    let idempotency_inner = IdempotencyPrimitiveError::ZeroFencingToken;
    let deployment_inner = DeploymentIdentityError::ZeroDeploymentId;
    let secret_err = FirewallDeclarationError::SecretWrapper(secret_inner);
    let single_use_err = FirewallDeclarationError::SingleUseWrapper(single_use_inner);
    let idempotency_err = FirewallDeclarationError::IdempotencyPrimitive(idempotency_inner);
    let deployment_err = FirewallDeclarationError::DeploymentIdentity(deployment_inner.clone());

    // Act
    let secret_source = secret_err
        .source()
        .and_then(|src| src.downcast_ref::<SecretWrapperError>());
    let single_use_source = single_use_err
        .source()
        .and_then(|src| src.downcast_ref::<SingleUseWrapperError>());
    let idempotency_source = idempotency_err
        .source()
        .and_then(|src| src.downcast_ref::<IdempotencyPrimitiveError>());
    let deployment_source = deployment_err
        .source()
        .and_then(|src| src.downcast_ref::<DeploymentIdentityError>());

    // Assert
    assert_eq!(secret_source, Some(&secret_inner));
    assert_eq!(single_use_source, Some(&single_use_inner));
    assert_eq!(idempotency_source, Some(&idempotency_inner));
    assert_eq!(deployment_source, Some(&deployment_inner));
} // declaration_error_source_delegates_to_upstream_errors

/// Covers: SI-19, ST-06, BRANCH-ERROR-SOURCE-NONE
/// Contract: Error::source returns None on every local FirewallDeclarationError variant and thread-safe Send + Sync + 'static bounds hold on error and single-use types.
/// Arrange: local FirewallDeclarationError variants and compile-time thread-safety bound assertion helper.
/// Act: inspect std::error::Error::source on local error variants and evaluate Send + Sync + 'static bounds.
/// Assert: every local variant yields None and FirewallDeclarationError, FirewallPresenceNonce, and FirewallPresenceNonceCommitError satisfy Send + Sync + 'static.
#[test]
fn declaration_error_source_is_none_for_local_variants_and_types_are_send_sync_static() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    let local_errors = [
        FirewallDeclarationError::EmptyRuleLabel,
        FirewallDeclarationError::ZeroFirewallPort,
        FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce,
        FirewallDeclarationError::EmptySupportedFinalityModes,
        FirewallDeclarationError::FinalizerFormRequiresCompensableFinality,
        FirewallDeclarationError::PostEffectRefusalRequiresStrictlyCompensableFinality,
    ];

    // Act
    assert_send_sync_static::<FirewallDeclarationError>();
    assert_send_sync_static::<FirewallPresenceNonce>();
    assert_send_sync_static::<FirewallPresenceNonceCommitError>();
    let sources: Vec<bool> = local_errors
        .iter()
        .map(|err| err.source().is_none())
        .collect();

    // Assert
    assert!(sources.into_iter().all(|is_none| is_none));
} // declaration_error_source_is_none_for_local_variants_and_types_are_send_sync_static
