//! Unit tests for [`FirewallOutput::keyed_digest`] and [`FirewallPortConstructionError`] `Display` and `Error::source` delegation.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallDeclarationError, FirewallInterfaceScope,
    FirewallInterfaceTargetConstructorParamsOverrides, FirewallOutputFormDescriptor,
    FirewallPortMappingPolicy, FirewallPortRangeConstructorParamsOverrides,
    FirewallPortSelectionMode, FirewallRuleAppliedStatus, FirewallRuleBaseFormOverrides,
    FirewallRuleLabelConstructorParamsOverrides, MAX_FIREWALL_DIGEST_CONTEXT_BYTES,
    build_firewall_interface_target, build_firewall_port_range, build_firewall_rule_base_form,
    build_firewall_rule_label,
};

use super::interface::{
    FirewallConsentTraceDisposition, FirewallPortConstructionError, FirewallPortDomain,
    FirewallPortMappingStatus,
};
use super::mock::{
    FirewallOutputConstructorParamsOverrides, FirewallOutputDigestParamsOverrides,
    build_firewall_output, build_firewall_output_digest_params,
};

const TEST_OUTPUT_DIGEST_KEY: &[u8] = b"firewall-port-output-digest-key-01";
const TEST_OUTPUT_DIGEST_CONTEXT: &[u8] = b"firewall-port-output-context-v1";

/// Covers: SI-19, ST-06, BRANCH-OUTPUT-KEYED-DIGEST-SECRET-REFUSAL, BRANCH-OUTPUT-KEYED-DIGEST-PRINCIPAL-REFUSAL, BRANCH-OUTPUT-KEYED-DIGEST-VALID
/// Contract: FirewallOutput::keyed_digest returns deterministic 64-byte KMAC256 KeyedDigest sensitive to output fields and context, surfacing SecretWrapperError on empty digest key and DeploymentIdentityError on oversized context.
/// Arrange: two FirewallOutput instances differing only in settled_fencing_token, a SecretWrapper, and valid, empty-key, and oversized-context parameters.
/// Act: compute keyed_digest across empty key, oversized context, valid outputs, and altered context.
/// Assert: empty key returns SecretWrapper(EmptyDigestKey), oversized context returns DeploymentIdentity(DigestContextExceedsMaximum), identical inputs yield identical 64-byte digests, and altered token or context yields distinct digests.
#[test]
fn firewall_output_keyed_digest_is_deterministic_sensitive_and_surfaces_refusals() {
    // Arrange
    let output_a = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        settled_fencing_token: Some(Some(build_fencing_token(
            FencingTokenConstructorParamsOverrides { sequence: Some(1) },
        ))),
        ..Default::default()
    });
    let output_b = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        settled_fencing_token: Some(Some(build_fencing_token(
            FencingTokenConstructorParamsOverrides { sequence: Some(2) },
        ))),
        ..Default::default()
    });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let oversized_context = vec![0xAB_u8; MAX_FIREWALL_DIGEST_CONTEXT_BYTES.saturating_add(1)];

    // Act
    let secret_err = output_a.keyed_digest(build_firewall_output_digest_params(
        &secret,
        &[],
        TEST_OUTPUT_DIGEST_CONTEXT,
        FirewallOutputDigestParamsOverrides,
    ));
    let context_err = output_a.keyed_digest(build_firewall_output_digest_params(
        &secret,
        TEST_OUTPUT_DIGEST_KEY,
        &oversized_context,
        FirewallOutputDigestParamsOverrides,
    ));
    let digest_a1 = output_a
        .keyed_digest(build_firewall_output_digest_params(
            &secret,
            TEST_OUTPUT_DIGEST_KEY,
            TEST_OUTPUT_DIGEST_CONTEXT,
            FirewallOutputDigestParamsOverrides,
        ))
        .expect("valid keyed_digest must succeed");
    let digest_a2 = output_a
        .keyed_digest(build_firewall_output_digest_params(
            &secret,
            TEST_OUTPUT_DIGEST_KEY,
            TEST_OUTPUT_DIGEST_CONTEXT,
            FirewallOutputDigestParamsOverrides,
        ))
        .expect("repeated valid keyed_digest must succeed");
    let digest_b = output_b
        .keyed_digest(build_firewall_output_digest_params(
            &secret,
            TEST_OUTPUT_DIGEST_KEY,
            TEST_OUTPUT_DIGEST_CONTEXT,
            FirewallOutputDigestParamsOverrides,
        ))
        .expect("second output keyed_digest must succeed");
    let digest_diff_ctx = output_a
        .keyed_digest(build_firewall_output_digest_params(
            &secret,
            TEST_OUTPUT_DIGEST_KEY,
            b"different-context",
            FirewallOutputDigestParamsOverrides,
        ))
        .expect("altered context keyed_digest must succeed");

    // Assert
    assert_eq!(
        secret_err,
        Err(FirewallPortConstructionError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        context_err,
        Err(FirewallPortConstructionError::DeploymentIdentity(
            DeploymentIdentityError::DigestContextExceedsMaximum {
                actual_bytes: MAX_FIREWALL_DIGEST_CONTEXT_BYTES.saturating_add(1),
                max_bytes: MAX_FIREWALL_DIGEST_CONTEXT_BYTES,
            }
        ))
    );
    assert_eq!(digest_a1.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(digest_a1, digest_a2);
    assert_ne!(digest_a1, digest_b);
    assert_ne!(digest_a1, digest_diff_ctx);
} // firewall_output_keyed_digest_is_deterministic_sensitive_and_surfaces_refusals

/// Covers: SI-19, ST-06, BRANCH-CONSTRUCTION-ERROR-DISPLAY-SECRET-FREE, BRANCH-CONSTRUCTION-ERROR-SOURCE-DELEGATE, BRANCH-CONSTRUCTION-ERROR-SOURCE-NONE
/// Contract: every FirewallPortConstructionError variant formats non-empty secret-free Display text, upstream wrapper variants delegate Error::source to Some(inner) with exact downcast type, and all local variants return None from Error::source.
/// Arrange: one sample of all 18 FirewallPortConstructionError variants (3 upstream delegates and 15 local variants).
/// Act: format each variant via Display and inspect Error::source() on each variant.
/// Assert: every variant produces non-empty Display text, the 3 delegate variants downcast to FirewallDeclarationError, SecretWrapperError, and DeploymentIdentityError respectively, and all 15 local variants return None from Error::source().
#[test]
fn construction_error_display_and_source_delegation_cover_all_variants() {
    // Arrange
    fn assert_error_send_sync_static<T: Error + Send + Sync + 'static>() {}
    assert_error_send_sync_static::<FirewallPortConstructionError>();

    let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let output_form = FirewallOutputFormDescriptor::ProvisionalRuleApplied {
        base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let committed_form = FirewallOutputFormDescriptor::CommittedRuleActive {
        base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides::default());
    let label = build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides::default());
    let target = build_firewall_interface_target(
        FirewallInterfaceTargetConstructorParamsOverrides::default(),
    );
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides::default());

    let decl_err =
        FirewallPortConstructionError::Declaration(FirewallDeclarationError::EmptyRuleLabel);
    let secret_err =
        FirewallPortConstructionError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let identity_err = FirewallPortConstructionError::DeploymentIdentity(
        DeploymentIdentityError::EmptyProductEncoding,
    );

    let local_variants = [
        FirewallPortConstructionError::UnknownIdentifierName {
            domain: FirewallPortDomain::Domain,
            unrecognized_name: "bad_name".to_owned(),
        },
        FirewallPortConstructionError::ReclaimedLeaseRequiresIrreversibleEffect {
            fencing_token: token,
        },
        FirewallPortConstructionError::AppliedStatusMismatch {
            output_form,
            expected_status: FirewallRuleAppliedStatus::Provisional,
            actual_status: FirewallRuleAppliedStatus::Absent,
        },
        FirewallPortConstructionError::UnexpectedFencingTokenOnReadOnlyOutput {
            fencing_token: token,
        },
        FirewallPortConstructionError::MissingSettledFencingToken { output_form },
        FirewallPortConstructionError::OutputInterfaceScopeMismatch {
            expected_scope: FirewallInterfaceScope::All,
            actual_scope: FirewallInterfaceScope::Loopback,
        },
        FirewallPortConstructionError::SpecificEndpointPortOutsideEffectiveRange {
            endpoint_port: 9_999,
            effective_range: range,
        },
        FirewallPortConstructionError::IncompatiblePortMappingStatus {
            policy: FirewallPortMappingPolicy::Off,
            applied_status: FirewallRuleAppliedStatus::Provisional,
            status: FirewallPortMappingStatus::MappedActive,
        },
        FirewallPortConstructionError::IncompatibleConsentTraceDisposition {
            output_form,
            disposition: FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
        },
        FirewallPortConstructionError::OutputPrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        FirewallPortConstructionError::OutputFormMismatch {
            expected_form: committed_form,
            actual_form: output_form,
        },
        FirewallPortConstructionError::OutputRuleLabelMismatch {
            expected_label: label.clone(),
            actual_label: label,
        },
        FirewallPortConstructionError::OutputAuthorizingPrincipalMismatch {
            expected_principal: principal.clone(),
            actual_principal: principal,
        },
        FirewallPortConstructionError::EffectivePortRangeOutsideRequested {
            selection_mode: FirewallPortSelectionMode::ExplicitPort,
            requested_range: range,
            effective_range: range,
        },
        FirewallPortConstructionError::EffectiveInterfaceTargetMismatch {
            selection_mode: FirewallPortSelectionMode::ExplicitPort,
            requested_target: target,
            effective_target: target,
        },
    ];

    // Act
    let decl_rendered = decl_err.to_string();
    let decl_downcast = decl_err
        .source()
        .and_then(|src| src.downcast_ref::<FirewallDeclarationError>());
    let secret_rendered = secret_err.to_string();
    let secret_downcast = secret_err
        .source()
        .and_then(|src| src.downcast_ref::<SecretWrapperError>());
    let identity_rendered = identity_err.to_string();
    let identity_downcast = identity_err
        .source()
        .and_then(|src| src.downcast_ref::<DeploymentIdentityError>());
    let local_outcomes: Vec<(String, bool)> = local_variants
        .iter()
        .map(|variant| (variant.to_string(), variant.source().is_none()))
        .collect();

    // Assert
    assert!(!decl_rendered.is_empty());
    assert_eq!(
        decl_downcast,
        Some(&FirewallDeclarationError::EmptyRuleLabel)
    );
    assert!(!secret_rendered.is_empty());
    assert_eq!(secret_downcast, Some(&SecretWrapperError::EmptyDigestKey));
    assert!(!identity_rendered.is_empty());
    assert_eq!(
        identity_downcast,
        Some(&DeploymentIdentityError::EmptyProductEncoding)
    );

    for (variant, (rendered, source_is_none)) in local_variants.iter().zip(local_outcomes.iter()) {
        assert!(
            !rendered.is_empty(),
            "local variant {variant:?} must render non-empty Display text"
        );
        assert!(
            *source_is_none,
            "local variant {variant:?} must return None from Error::source()"
        );
    }
} // construction_error_display_and_source_delegation_cover_all_variants
