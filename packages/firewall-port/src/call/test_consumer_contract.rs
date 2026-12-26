//! Unit tests for [`super::run_firewall_consumer_contract`] across bounds validation, member lookup, sample generation errors, malformed-encoding & nonce-recovery fault detection, and full passing boundary/refusal sweeps.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallActiveConsentPolicy, FirewallActivePresenceForm,
    FirewallConsentPolicy, FirewallDeclarationError, FirewallIdentifier, FirewallInterfaceScope,
    FirewallMemberDeclarationConstructorParamsOverrides,
    FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode,
    FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor, build_firewall_member_declaration,
    build_firewall_port_range, build_firewall_rule_base_form,
};
use crate::error::FirewallDisposition;

use super::interface::{
    FirewallConsumerContractCheck, FirewallConsumerContractError,
    FirewallConsumerRegressionSubject, FirewallPortHandle, MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
    MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM, RunFirewallConsumerContractFn,
};
use super::mock::{
    FirewallCallDepsConstructorParamsOverrides, FirewallConsumerContractDepsOverrides,
    FirewallConsumerContractFailureDetailOverrides, FirewallConsumerContractParamsOverrides,
    FirewallConsumerContractPayloadOverrides, FirewallConsumerRegressionCaseOverrides,
    FirewallPresenceNonceSampleOverrides, FirewallProducerRegressionCaseOverrides,
    FirewallRegisteredMemberParamsOverrides, build_firewall_call_deps,
    build_firewall_consumer_contract_deps, build_firewall_consumer_contract_failure_detail,
    build_firewall_consumer_contract_params, build_firewall_consumer_contract_payload,
    build_firewall_consumer_regression_case, build_firewall_presence_nonce_sample,
    build_firewall_producer_regression_case, build_firewall_registered_member,
};
use super::run_firewall_consumer_contract;
use super::test_harness::{LocalTestFirewallPort, TestPortFaultMode, block_on_ready};

/// Covers: SI-19@v2, ST-06@v2, BRANCH-CONSUMER-CONTRACT-SAMPLE-COUNT-OUT-OF-BOUNDS, BRANCH-CONSUMER-CONTRACT-UNREGISTERED-IDENTIFIER
/// Contract: run_firewall_consumer_contract refuses samples_per_form outside 1..=64 ahead of member lookup and refuses unregistered target identifiers.
/// Arrange: Linux-only FirewallConsumerContractDeps and invalid sample counts 0 and 65 plus unregistered Macos identifier.
/// Act: invoke run_firewall_consumer_contract for each invalid configuration.
/// Assert: 0 and 65 fail with exact SampleCountOutOfBounds and Macos fails with UnregisteredTargetIdentifier(Macos).
#[test]
fn consumer_contract_refuses_out_of_bounds_sample_counts_and_unregistered_identifiers() {
    // Arrange
    let port: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let member =
        build_firewall_registered_member(port, FirewallRegisteredMemberParamsOverrides::default());
    let deps = build_firewall_consumer_contract_deps(
        build_firewall_call_deps(
            BTreeMap::from([(FirewallIdentifier::Linux, member)]),
            FirewallCallDepsConstructorParamsOverrides,
        ),
        FirewallConsumerContractDepsOverrides,
    );
    let runner_fn: RunFirewallConsumerContractFn = run_firewall_consumer_contract;

    // Act
    let zero_err = block_on_ready(runner_fn(
        &deps,
        build_firewall_consumer_contract_params(FirewallConsumerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Macos),
            samples_per_form: Some(0),
            ..Default::default()
        }),
        build_firewall_consumer_contract_payload(
            FirewallConsumerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("zero sample count refused before lookup");

    let over_err = block_on_ready(runner_fn(
        &deps,
        build_firewall_consumer_contract_params(FirewallConsumerContractParamsOverrides {
            samples_per_form: Some(MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM.saturating_add(1)),
            ..Default::default()
        }),
        build_firewall_consumer_contract_payload(
            FirewallConsumerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("oversized sample count refused");

    let unreg_err = block_on_ready(runner_fn(
        &deps,
        build_firewall_consumer_contract_params(FirewallConsumerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Macos),
            samples_per_form: Some(1),
            ..Default::default()
        }),
        build_firewall_consumer_contract_payload(
            FirewallConsumerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("unregistered identifier refused");

    // Assert
    assert_eq!(
        zero_err,
        FirewallConsumerContractError::SampleCountOutOfBounds {
            actual: 0,
            min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
            max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
        }
    );
    assert_eq!(
        over_err,
        FirewallConsumerContractError::SampleCountOutOfBounds {
            actual: 65,
            min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
            max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
        }
    );
    assert_eq!(
        unreg_err,
        FirewallConsumerContractError::UnregisteredTargetIdentifier {
            identifier: FirewallIdentifier::Macos,
        }
    );
} // consumer_contract_refuses_out_of_bounds_sample_counts_and_unregistered_identifiers

/// Covers: SI-19@v2, BRANCH-CONSUMER-CONTRACT-SAMPLE-GENERATION-REFUSED
/// Contract: run_firewall_consumer_contract returns SampleGenerationFailed when a supplied regression fixture fails FirewallPresenceNonceSample::rebuild_nonce.
/// Arrange: healthy Linux consumer deps and a regression case with a short 8-byte Nonce32 sample.
/// Act: run run_firewall_consumer_contract.
/// Assert: returns exact Err(SampleGenerationFailed { detail }) whole error citing ByteLengthMismatch.
#[test]
fn consumer_contract_refuses_invalid_regression_nonce_fixture_generation() {
    // Arrange
    let port: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let member =
        build_firewall_registered_member(port, FirewallRegisteredMemberParamsOverrides::default());
    let deps = build_firewall_consumer_contract_deps(
        build_firewall_call_deps(
            BTreeMap::from([(FirewallIdentifier::Linux, member)]),
            FirewallCallDepsConstructorParamsOverrides,
        ),
        FirewallConsumerContractDepsOverrides,
    );
    let base_case =
        build_firewall_producer_regression_case(FirewallProducerRegressionCaseOverrides::default());
    let bad_case =
        build_firewall_consumer_regression_case(FirewallConsumerRegressionCaseOverrides {
            check: Some(FirewallConsumerContractCheck::AcceptedCombinationSucceeds),
            subject: Some(FirewallConsumerRegressionSubject::AcceptedFresh {
                plan_params: base_case.plan_params,
                rule_spec: base_case.rule_spec,
                presence_sample: Some(build_firewall_presence_nonce_sample(
                    FirewallPresenceNonceSampleOverrides {
                        active_form: Some(FirewallActivePresenceForm::SingleUsePresenceNonce32),
                        nonce_bytes: Some(vec![0x11_u8; 8]),
                    },
                )),
                idempotency_key: base_case.idempotency_key,
            }),
        });
    let expected_err = FirewallConsumerContractError::SampleGenerationFailed {
        detail: format!(
            "failed to rebuild presence nonce fixture: {}",
            FirewallDeclarationError::SingleUseWrapper(SingleUseWrapperError::ByteLengthMismatch {
                declared_byte_length: FIREWALL_PRESENCE_NONCE_BYTES,
                actual_byte_length: 8,
            })
        ),
    };

    // Act
    let err = block_on_ready(run_firewall_consumer_contract(
        &deps,
        build_firewall_consumer_contract_params(FirewallConsumerContractParamsOverrides {
            samples_per_form: Some(1),
            ..Default::default()
        }),
        build_firewall_consumer_contract_payload(FirewallConsumerContractPayloadOverrides {
            regression_cases: Some(vec![bad_case]),
        }),
    ))
    .expect_err("malformed regression nonce sample must fail generation");

    // Assert
    assert_eq!(err, expected_err);
} // consumer_contract_refuses_invalid_regression_nonce_fixture_generation

/// Covers: SI-19@v2, ST-06@v2, BRANCH-CONSUMER-CONTRACT-CHECK-FAILED
/// Contract: run_firewall_consumer_contract fails closed with CheckFailed(MalformedPrincipalValueRefused) when a member accepts corrupt PrincipalId wire bytes or drops unconsumed FirewallPresenceNonce on ValueRefusal, and detects failing persisted regression cases first.
/// Arrange: Linux ports configured with AcceptMalformedPrincipal and DropPresenceNonceOnMalformedRefusal, plus a healthy port given a regression case expecting PreEffectFailure on an accepted fresh call.
/// Act: execute run_firewall_consumer_contract against each configuration.
/// Assert: both faulty ports return CheckFailed(MalformedPrincipalValueRefused) with exact diagnostics, and the failing regression case equals the exact expected CheckFailed whole error ahead of seeded probes.
#[test]
fn consumer_contract_detects_accepted_malformed_principal_and_dropped_nonce_recovery() {
    // Arrange
    let params = build_firewall_consumer_contract_params(FirewallConsumerContractParamsOverrides {
        samples_per_form: Some(1),
        ..Default::default()
    });
    let payload = build_firewall_consumer_contract_payload(
        FirewallConsumerContractPayloadOverrides::default(),
    );

    let accept_bad_port: FirewallPortHandle = LocalTestFirewallPort::new(
        FirewallIdentifier::Linux,
        TestPortFaultMode::AcceptMalformedPrincipal,
    );
    let accept_bad_deps = build_firewall_consumer_contract_deps(
        build_firewall_call_deps(
            BTreeMap::from([(
                FirewallIdentifier::Linux,
                build_firewall_registered_member(
                    accept_bad_port,
                    FirewallRegisteredMemberParamsOverrides::default(),
                ),
            )]),
            FirewallCallDepsConstructorParamsOverrides,
        ),
        FirewallConsumerContractDepsOverrides,
    );

    let drop_nonce_port: FirewallPortHandle = LocalTestFirewallPort::new(
        FirewallIdentifier::Linux,
        TestPortFaultMode::DropPresenceNonceOnMalformedRefusal,
    );
    let drop_nonce_deps = build_firewall_consumer_contract_deps(
        build_firewall_call_deps(
            BTreeMap::from([(
                FirewallIdentifier::Linux,
                build_firewall_registered_member(
                    drop_nonce_port,
                    FirewallRegisteredMemberParamsOverrides::default(),
                ),
            )]),
            FirewallCallDepsConstructorParamsOverrides,
        ),
        FirewallConsumerContractDepsOverrides,
    );

    let healthy_port: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let healthy_deps = build_firewall_consumer_contract_deps(
        build_firewall_call_deps(
            BTreeMap::from([(
                FirewallIdentifier::Linux,
                build_firewall_registered_member(
                    healthy_port,
                    FirewallRegisteredMemberParamsOverrides::default(),
                ),
            )]),
            FirewallCallDepsConstructorParamsOverrides,
        ),
        FirewallConsumerContractDepsOverrides,
    );
    let base_case =
        build_firewall_producer_regression_case(FirewallProducerRegressionCaseOverrides::default());
    let failing_regression =
        build_firewall_consumer_regression_case(FirewallConsumerRegressionCaseOverrides {
            check: Some(FirewallConsumerContractCheck::UnselectedIdentifierRefused),
            subject: Some(FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
                target_identifier: FirewallIdentifier::Linux,
                plan_params: base_case.plan_params,
                rule_spec: base_case.rule_spec,
                presence_sample: Some(build_firewall_presence_nonce_sample(
                    FirewallPresenceNonceSampleOverrides {
                        active_form: Some(FirewallActivePresenceForm::SingleUsePresenceNonce32),
                        nonce_bytes: Some(vec![0x42_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                    },
                )),
                idempotency_key: base_case.idempotency_key,
                expected_disposition: FirewallDisposition::PreEffectFailure,
            }),
        });
    let expected_reg_err = FirewallConsumerContractError::CheckFailed(Box::new(
        build_firewall_consumer_contract_failure_detail(
            FirewallConsumerContractFailureDetailOverrides {
                check: Some(FirewallConsumerContractCheck::UnselectedIdentifierRefused),
                boundary_probe: Some(None),
                regression_case: Some(failing_regression.clone()),
                diagnostic: Some(
                    "expected pre_effect_failure refusal but invocation succeeded".to_owned(),
                ),
            },
        ),
    ));

    // Act
    let accept_bad_err = block_on_ready(run_firewall_consumer_contract(
        &accept_bad_deps,
        params,
        payload.clone(),
    ))
    .expect_err("accepting malformed PrincipalId must fail consumer contract");

    let drop_nonce_err = block_on_ready(run_firewall_consumer_contract(
        &drop_nonce_deps,
        params,
        payload,
    ))
    .expect_err("dropping unconsumed presence nonce on refusal must fail consumer contract");

    let reg_err = block_on_ready(run_firewall_consumer_contract(
        &healthy_deps,
        params,
        build_firewall_consumer_contract_payload(FirewallConsumerContractPayloadOverrides {
            regression_cases: Some(vec![failing_regression]),
        }),
    ))
    .expect_err("failing persisted regression case must fail consumer contract");

    // Assert
    match accept_bad_err {
        FirewallConsumerContractError::CheckFailed(detail) => {
            assert_eq!(
                detail.check,
                FirewallConsumerContractCheck::MalformedPrincipalValueRefused
            );
            assert!(detail.boundary_probe.is_none());
            assert_eq!(
                detail.diagnostic,
                "malformed PrincipalId wire encoding was unexpectedly accepted"
            );
        }
        other @ (FirewallConsumerContractError::SampleCountOutOfBounds { .. }
        | FirewallConsumerContractError::UnregisteredTargetIdentifier { .. }
        | FirewallConsumerContractError::SampleGenerationFailed { .. }) => {
            panic!("expected CheckFailed(MalformedPrincipalValueRefused), got {other:?}");
        }
    }
    match drop_nonce_err {
        FirewallConsumerContractError::CheckFailed(detail) => {
            assert_eq!(
                detail.check,
                FirewallConsumerContractCheck::MalformedPrincipalValueRefused
            );
            assert!(detail.boundary_probe.is_none());
            assert_eq!(
                detail.diagnostic,
                "malformed PrincipalId refusal failed to recover exact unconsumed FirewallPresenceNonce"
            );
        }
        other @ (FirewallConsumerContractError::SampleCountOutOfBounds { .. }
        | FirewallConsumerContractError::UnregisteredTargetIdentifier { .. }
        | FirewallConsumerContractError::SampleGenerationFailed { .. }) => {
            panic!("expected CheckFailed(MalformedPrincipalValueRefused), got {other:?}");
        }
    }
    assert_eq!(reg_err, expected_reg_err);
} // consumer_contract_detects_accepted_malformed_principal_and_dropped_nonce_recovery

/// Covers: SI-19@v2, ST-06@v2, BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS
/// Contract: run_firewall_consumer_contract passes across persisted regression replay, all accepted combinations, unselected identifiers, unaccepted rule/presence/finality descriptors, cross-slot violations, all declared boundary probes (including envelope start/end, below/above envelope, MIN_UNPRIVILEGED_FIREWALL_PORT, below 1024, ExplicitRange min 2 / max / max+1, and RuleLabel min 1 / max 128), malformed PrincipalId encodings, and invalid key/envelope payloads with intact single-use nonce recovery.
/// Arrange: healthy Linux port with multi-form declaration having envelope 1024..=20000 and max_explicit_range_ports = 8, plus two persisted regression cases (AcceptedFresh + ExpectedRefusalFresh for unselected Windows).
/// Act: run run_firewall_consumer_contract.
/// Assert: returns Ok with identifier == Linux, replayed_regression_cases == 2, and strictly positive counts across accepted cases, unaccepted descriptor refusals, boundary probes (>= 11), and malformed value refusals.
#[test]
fn consumer_contract_passes_all_checks_boundary_probes_and_regression_replay() {
    // Arrange
    let base_explicit = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        platform: Some(FirewallIdentifier::Linux),
        port_selection_mode: Some(FirewallPortSelectionMode::ExplicitPort),
        interface_scope: Some(FirewallInterfaceScope::All),
        principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..Default::default()
    });
    let base_range = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        platform: Some(FirewallIdentifier::Linux),
        port_selection_mode: Some(FirewallPortSelectionMode::ExplicitRange),
        interface_scope: Some(FirewallInterfaceScope::LocalNetwork),
        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..Default::default()
    });
    let base_random = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        platform: Some(FirewallIdentifier::Linux),
        port_selection_mode: Some(FirewallPortSelectionMode::Random),
        interface_scope: Some(FirewallInterfaceScope::SpecificEndpoint),
        principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..Default::default()
    });
    let mut accepted_rule_forms = BTreeSet::new();
    for base in [base_explicit, base_range, base_random] {
        accepted_rule_forms.insert(FirewallRuleFormDescriptor::ApplyConsentedRule {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        });
        accepted_rule_forms.insert(FirewallRuleFormDescriptor::QueryRuleState {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        });
        accepted_rule_forms.insert(FirewallRuleFormDescriptor::CompensateRule {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        });
        accepted_rule_forms.insert(FirewallRuleFormDescriptor::FinalizeProvisionalRule {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        });
    }
    let decl =
        build_firewall_member_declaration(FirewallMemberDeclarationConstructorParamsOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            accepted_rule_forms: Some(accepted_rule_forms),
            admitted_port_envelope: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(1_024),
                    end_port: Some(20_000),
                },
            )),
            max_explicit_range_ports: Some(8),
            ..Default::default()
        });
    let port: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let deps = build_firewall_consumer_contract_deps(
        build_firewall_call_deps(
            BTreeMap::from([(
                FirewallIdentifier::Linux,
                build_firewall_registered_member(
                    port,
                    FirewallRegisteredMemberParamsOverrides {
                        declaration: Some(decl),
                    },
                ),
            )]),
            FirewallCallDepsConstructorParamsOverrides,
        ),
        FirewallConsumerContractDepsOverrides,
    );
    let accepted_reg =
        build_firewall_consumer_regression_case(FirewallConsumerRegressionCaseOverrides::default());
    let base =
        build_firewall_producer_regression_case(FirewallProducerRegressionCaseOverrides::default());
    let unselected_reg =
        build_firewall_consumer_regression_case(FirewallConsumerRegressionCaseOverrides {
            check: Some(FirewallConsumerContractCheck::UnselectedIdentifierRefused),
            subject: Some(FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
                target_identifier: FirewallIdentifier::Windows,
                plan_params: base.plan_params,
                rule_spec: base.rule_spec,
                presence_sample: base.presence_sample,
                idempotency_key: base.idempotency_key,
                expected_disposition: FirewallDisposition::PreEffectFailure,
            }),
        });

    // Act
    let report = block_on_ready(run_firewall_consumer_contract(
        &deps,
        build_firewall_consumer_contract_params(FirewallConsumerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            samples_per_form: Some(1),
            ..Default::default()
        }),
        build_firewall_consumer_contract_payload(FirewallConsumerContractPayloadOverrides {
            regression_cases: Some(vec![accepted_reg, unselected_reg]),
        }),
    ))
    .expect("healthy rich member passes full consumer contract");

    // Assert
    assert_eq!(report.identifier, FirewallIdentifier::Linux);
    assert_eq!(report.replayed_regression_cases, 2);
    assert!(report.verified_accepted_cases >= 6);
    assert!(report.verified_unaccepted_descriptor_refusals >= 5);
    assert!(report.verified_boundary_probes >= 11);
    assert!(report.verified_malformed_value_refusals >= 2);
} // consumer_contract_passes_all_checks_boundary_probes_and_regression_replay
