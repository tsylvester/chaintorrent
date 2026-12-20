//! Unit tests for FirewallRuleSpec validation, keyed_digest transcript composition, and input_fingerprint generation.

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    IdempotencyPrimitiveError, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};
use protocol_products::swarm_locators::{Ipv4PeerEndpointOverrides, build_ipv4_peer_endpoint};

use super::interface::{
    FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION, FirewallActiveConsentPolicy, FirewallConsentPolicy,
    FirewallDeclarationError, FirewallInterfaceScope, FirewallInterfaceTargetKind,
    FirewallOperationKind, FirewallPortSelectionMode, FirewallPresenceSlotFormDescriptor,
    FirewallRuleFormDescriptor, FirewallRuleSpec, MAX_EXPLICIT_FIREWALL_PORT_SPAN,
    MAX_FIREWALL_DIGEST_CONTEXT_BYTES,
};
use super::mock::{
    FirewallInputFingerprintParamsOverrides, FirewallInterfaceTargetConstructorParamsOverrides,
    FirewallPortRangeConstructorParamsOverrides, FirewallPresenceNonceConstructorParamsOverrides,
    FirewallRuleBaseFormOverrides, FirewallRuleDigestParamsOverrides,
    FirewallRuleSpecConstructorParamsOverrides, build_firewall_input_fingerprint_params,
    build_firewall_interface_target, build_firewall_port_range, build_firewall_presence_nonce,
    build_firewall_rule_base_form, build_firewall_rule_digest_params, build_firewall_rule_spec,
    build_firewall_rule_spec_constructor_params,
};

/// Covers: SI-19, ST-06, BRANCH-RULE-SPEC-INTERFACE-SCOPE-MISMATCH, BRANCH-RULE-SPEC-PORT-SELECTION-MISMATCH, BRANCH-RULE-SPEC-SPECIFIC-PORT-OUTSIDE-RANGE, BRANCH-RULE-SPEC-PRINCIPAL-FORM-MISMATCH, BRANCH-RULE-SPEC-VALID
/// Contract: FirewallRuleSpec::try_new enforces interface scope parity, port-selection span, specific-endpoint port containment, and authorizing principal form parity, and admits consistent specs.
/// Arrange: mismatched interface scope, mismatched port selection span, specific endpoint port outside range, mismatched principal form, and valid specific-endpoint FirewallRuleSpecConstructorParams.
/// Act: invoke FirewallRuleSpec::try_new on all five parameter bundles and inspect all getters on the admitted spec.
/// Assert: each invalid bundle fails with its exact typed FirewallDeclarationError and the valid spec preserves every field intact.
#[test]
fn rule_spec_try_new_validates_scope_port_range_endpoint_and_principal_parity() {
    // Arrange
    let scope_mismatch_params =
        build_firewall_rule_spec_constructor_params(FirewallRuleSpecConstructorParamsOverrides {
            interface_target: Some(build_firewall_interface_target(
                FirewallInterfaceTargetConstructorParamsOverrides {
                    target: Some(FirewallInterfaceTargetKind::LoopbackOnly),
                },
            )),
            ..Default::default()
        });
    let port_mismatch_params =
        build_firewall_rule_spec_constructor_params(FirewallRuleSpecConstructorParamsOverrides {
            port_range: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(6_881),
                    end_port: Some(6_890),
                },
            )),
            ..Default::default()
        });
    let specific_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        port_selection_mode: Some(FirewallPortSelectionMode::ExplicitRange),
        interface_scope: Some(FirewallInterfaceScope::SpecificEndpoint),
        ..Default::default()
    });
    let specific_form = FirewallRuleFormDescriptor::ApplyConsentedRule {
        base: specific_base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let explicit_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(6_881),
        end_port: Some(6_890),
    });
    let outside_endpoint = build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
        octets: Some([127, 0, 0, 1]),
        port: Some(9_001),
    });
    let outside_port_params =
        build_firewall_rule_spec_constructor_params(FirewallRuleSpecConstructorParamsOverrides {
            rule_form: Some(specific_form),
            port_range: Some(explicit_range),
            interface_target: Some(build_firewall_interface_target(
                FirewallInterfaceTargetConstructorParamsOverrides {
                    target: Some(FirewallInterfaceTargetKind::SpecificIpv4(outside_endpoint)),
                },
            )),
            ..Default::default()
        });
    let principal_mismatch_params =
        build_firewall_rule_spec_constructor_params(FirewallRuleSpecConstructorParamsOverrides {
            authorizing_principal: Some(build_principal_id(
                PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let inside_endpoint = build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
        octets: Some([127, 0, 0, 1]),
        port: Some(6_885),
    });
    let valid_target =
        build_firewall_interface_target(FirewallInterfaceTargetConstructorParamsOverrides {
            target: Some(FirewallInterfaceTargetKind::SpecificIpv4(inside_endpoint)),
        });
    let valid_params =
        build_firewall_rule_spec_constructor_params(FirewallRuleSpecConstructorParamsOverrides {
            rule_form: Some(specific_form),
            port_range: Some(explicit_range),
            interface_target: Some(valid_target),
            ..Default::default()
        });
    let expected_label = valid_params.rule_label.clone();
    let expected_principal = valid_params.authorizing_principal.clone();

    // Act
    let scope_err = FirewallRuleSpec::try_new(scope_mismatch_params);
    let port_err = FirewallRuleSpec::try_new(port_mismatch_params);
    let outside_err = FirewallRuleSpec::try_new(outside_port_params);
    let principal_err = FirewallRuleSpec::try_new(principal_mismatch_params);
    let spec = FirewallRuleSpec::try_new(valid_params).expect("consistent rule spec is valid");

    // Assert
    assert_eq!(
        scope_err,
        Err(FirewallDeclarationError::InterfaceScopeMismatch {
            expected_scope: FirewallInterfaceScope::All,
            actual_scope: FirewallInterfaceScope::Loopback,
        })
    );
    assert_eq!(
        port_err,
        Err(
            FirewallDeclarationError::PortRangeCountMismatchForSelectionMode {
                mode: FirewallPortSelectionMode::ExplicitPort,
                port_count: 10,
                max_explicit_span: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
            }
        )
    );
    assert_eq!(
        outside_err,
        Err(FirewallDeclarationError::SpecificEndpointPortOutsideRange {
            endpoint_port: 9_001,
            range: explicit_range,
        })
    );
    assert_eq!(
        principal_err,
        Err(FirewallDeclarationError::PrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(spec.rule_label(), &expected_label);
    assert_eq!(spec.rule_form(), specific_form);
    assert_eq!(spec.port_range(), explicit_range);
    assert_eq!(spec.interface_target(), valid_target);
    assert_eq!(spec.authorizing_principal(), &expected_principal);
} // rule_spec_try_new_validates_scope_port_range_endpoint_and_principal_parity

/// Covers: SI-19, ST-06, BRANCH-RULE-SPEC-KEYED-DIGEST-SECRET-REFUSAL, BRANCH-RULE-SPEC-KEYED-DIGEST-PRINCIPAL-REFUSAL, BRANCH-RULE-SPEC-KEYED-DIGEST-VALID
/// Contract: FirewallRuleSpec::keyed_digest surfaces SecretWrapperError on bad digest_key, surfaces DeploymentIdentityError on oversized context, and returns deterministic 64-byte digests sensitive to rule fields and context.
/// Arrange: two valid FirewallRuleSpec values differing only in port_range, a built SecretWrapper, an empty key, a 32_769-byte context, and valid digest params.
/// Act: invoke keyed_digest across invalid key, oversized context, identical inputs twice, altered context, and altered rule spec.
/// Assert: invalid calls return exact SecretWrapper and DeploymentIdentity errors; valid calls return deterministic 64-byte digests that change when context or rule fields change.
#[test]
fn rule_spec_keyed_digest_surfaces_upstream_refusals_and_binds_rule_principal_and_context() {
    // Arrange
    let spec_a = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let spec_b = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        port_range: Some(build_firewall_port_range(
            FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(6_882),
                end_port: Some(6_882),
            },
        )),
        ..Default::default()
    });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let over_ctx_len = MAX_FIREWALL_DIGEST_CONTEXT_BYTES.saturating_add(1);
    let over_ctx = vec![0xCC_u8; over_ctx_len];

    // Act
    let bad_key_err = spec_a.keyed_digest(build_firewall_rule_digest_params(
        &secret,
        b"",
        b"ctx",
        FirewallRuleDigestParamsOverrides,
    ));
    let over_ctx_err = spec_a.keyed_digest(build_firewall_rule_digest_params(
        &secret,
        b"rule-digest-key",
        &over_ctx,
        FirewallRuleDigestParamsOverrides,
    ));
    let d_a1 = spec_a
        .keyed_digest(build_firewall_rule_digest_params(
            &secret,
            b"rule-digest-key",
            b"ctx-a",
            FirewallRuleDigestParamsOverrides,
        ))
        .expect("valid rule keyed digest");
    let d_a2 = spec_a
        .keyed_digest(build_firewall_rule_digest_params(
            &secret,
            b"rule-digest-key",
            b"ctx-a",
            FirewallRuleDigestParamsOverrides,
        ))
        .expect("deterministic rule keyed digest");
    let d_ctx_b = spec_a
        .keyed_digest(build_firewall_rule_digest_params(
            &secret,
            b"rule-digest-key",
            b"ctx-b",
            FirewallRuleDigestParamsOverrides,
        ))
        .expect("distinct context rule digest");
    let d_spec_b = spec_b
        .keyed_digest(build_firewall_rule_digest_params(
            &secret,
            b"rule-digest-key",
            b"ctx-a",
            FirewallRuleDigestParamsOverrides,
        ))
        .expect("distinct rule spec digest");

    // Assert
    assert_eq!(
        bad_key_err,
        Err(FirewallDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        over_ctx_err,
        Err(FirewallDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::DigestContextExceedsMaximum {
                actual_bytes: over_ctx_len,
                max_bytes: MAX_FIREWALL_DIGEST_CONTEXT_BYTES,
            }
        ))
    );
    assert_eq!(d_a1.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(d_a1, d_a2);
    assert_ne!(d_a1, d_ctx_b);
    assert_ne!(d_a1, d_spec_b);
} // rule_spec_keyed_digest_surfaces_upstream_refusals_and_binds_rule_principal_and_context

/// Covers: SI-19, ST-06, BRANCH-RULE-SPEC-FINGERPRINT-SCOPE-REFUSAL, BRANCH-RULE-SPEC-FINGERPRINT-PRESENCE-VIOLATION, BRANCH-RULE-SPEC-FINGERPRINT-UPSTREAM-REFUSAL, BRANCH-RULE-SPEC-FINGERPRINT-VALID
/// Contract: FirewallRuleSpec::input_fingerprint refuses incompatible execution scopes, cross-slot presence violations, and upstream digest/customization violations without consuming presence_nonce, and returns deterministic InputFingerprint values on valid mutating and read-only calls.
/// Arrange: an ApplyConsentedRule spec, a QueryRuleState spec, StageExecution and SagaFinalizer keys, a built SecretWrapper, and two distinct FirewallPresenceNonce values.
/// Act: invoke input_fingerprint for scope refusal, missing nonce on mutation, extraneous nonce on query, empty customization, empty digest key, valid mutation (twice + second nonce), and valid read-only query.
/// Assert: every invalid call fails with its exact FirewallDeclarationError; valid calls return deterministic distinct InputFingerprint values and leave presence_nonce inspectable.
#[test]
fn rule_spec_input_fingerprint_enforces_scope_presence_and_upstream_bounds() {
    // Arrange
    let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let apply_spec =
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let query_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(FirewallRuleFormDescriptor::QueryRuleState {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        }),
        ..Default::default()
    });
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..Default::default()
        },
    );
    let finalizer_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        },
    );
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let nonce_a = build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
        nonce_bytes: Some(vec![0x11_u8; 32]),
        ..Default::default()
    });
    let nonce_b = build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
        nonce_bytes: Some(vec![0x22_u8; 32]),
        ..Default::default()
    });

    // Act
    let bad_scope = apply_spec.input_fingerprint(build_firewall_input_fingerprint_params(
        &secret,
        b"fp-key",
        FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION,
        &finalizer_key,
        Some(&nonce_a),
        FirewallInputFingerprintParamsOverrides,
    ));
    let missing_nonce = apply_spec.input_fingerprint(build_firewall_input_fingerprint_params(
        &secret,
        b"fp-key",
        FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION,
        &stage_key,
        None,
        FirewallInputFingerprintParamsOverrides,
    ));
    let extra_nonce = query_spec.input_fingerprint(build_firewall_input_fingerprint_params(
        &secret,
        b"fp-key",
        FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION,
        &stage_key,
        Some(&nonce_a),
        FirewallInputFingerprintParamsOverrides,
    ));
    let empty_key = apply_spec.input_fingerprint(build_firewall_input_fingerprint_params(
        &secret,
        b"",
        FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION,
        &stage_key,
        Some(&nonce_a),
        FirewallInputFingerprintParamsOverrides,
    ));
    let empty_custom = apply_spec.input_fingerprint(build_firewall_input_fingerprint_params(
        &secret,
        b"fp-key",
        b"",
        &stage_key,
        Some(&nonce_a),
        FirewallInputFingerprintParamsOverrides,
    ));
    let fp_apply_a1 = apply_spec
        .input_fingerprint(build_firewall_input_fingerprint_params(
            &secret,
            b"fp-key",
            FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION,
            &stage_key,
            Some(&nonce_a),
            FirewallInputFingerprintParamsOverrides,
        ))
        .expect("valid mutation fingerprint");
    let fp_apply_a2 = apply_spec
        .input_fingerprint(build_firewall_input_fingerprint_params(
            &secret,
            b"fp-key",
            FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION,
            &stage_key,
            Some(&nonce_a),
            FirewallInputFingerprintParamsOverrides,
        ))
        .expect("deterministic mutation fingerprint");
    let fp_apply_b = apply_spec
        .input_fingerprint(build_firewall_input_fingerprint_params(
            &secret,
            b"fp-key",
            FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION,
            &stage_key,
            Some(&nonce_b),
            FirewallInputFingerprintParamsOverrides,
        ))
        .expect("distinct nonce fingerprint");
    let fp_query = query_spec
        .input_fingerprint(build_firewall_input_fingerprint_params(
            &secret,
            b"fp-key",
            FIREWALL_INPUT_FINGERPRINT_CUSTOMIZATION,
            &stage_key,
            None,
            FirewallInputFingerprintParamsOverrides,
        ))
        .expect("valid query fingerprint");
    let nonce_still_intact = nonce_a
        .inspect_for_receipt(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32)
        .is_ok();

    // Assert
    assert_eq!(
        bad_scope,
        Err(FirewallDeclarationError::IncompatibleExecutionScope {
            operation: FirewallOperationKind::ApplyRule,
            scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
        })
    );
    assert_eq!(
        missing_nonce,
        Err(FirewallDeclarationError::CrossSlotPresenceViolation {
            operation: FirewallOperationKind::ApplyRule,
            presence_form: FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
        })
    );
    assert_eq!(
        extra_nonce,
        Err(FirewallDeclarationError::CrossSlotPresenceViolation {
            operation: FirewallOperationKind::QueryRule,
            presence_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
        })
    );
    assert_eq!(
        empty_key,
        Err(FirewallDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        empty_custom,
        Err(FirewallDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::EmptyFingerprintCustomization
        ))
    );
    assert_eq!(fp_apply_a1, fp_apply_a2);
    assert_ne!(fp_apply_a1, fp_apply_b);
    assert_ne!(fp_apply_a1, fp_query);
    assert!(nonce_still_intact);
} // rule_spec_input_fingerprint_enforces_scope_presence_and_upstream_bounds
