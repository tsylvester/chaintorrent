//! Unit tests for [`super::run_firewall_producer_contract`] across bounds validation, member lookup, sample generation errors, fault detection, regression replay, and full multi-form passing sweeps.

use std::collections::{BTreeMap, BTreeSet};

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, arb_malformed_principal_id,
};

use crate::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallActiveConsentPolicy, FirewallActivePresenceForm,
    FirewallConsentPolicy, FirewallDeclarationError, FirewallIdentifier, FirewallInterfaceScope,
    FirewallMemberDeclarationConstructorParamsOverrides,
    FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode,
    FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor,
    FirewallRuleLabelConstructorParamsOverrides, build_firewall_member_declaration,
    build_firewall_port_range, build_firewall_rule_base_form, build_firewall_rule_label,
};
use crate::port::FirewallPortConstructionError;

use super::interface::{
    FirewallPortHandle, FirewallProducerContractCheck, FirewallProducerContractError,
    MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM, MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
    RunFirewallProducerContractFn,
};
use super::mock::{
    FirewallCallDepsConstructorParamsOverrides, FirewallPresenceNonceSampleOverrides,
    FirewallProducerContractDepsOverrides, FirewallProducerContractFailureDetailOverrides,
    FirewallProducerContractParamsOverrides, FirewallProducerContractPayloadOverrides,
    FirewallProducerRegressionCaseOverrides, FirewallRegisteredMemberParamsOverrides,
    build_firewall_call_deps, build_firewall_presence_nonce_sample,
    build_firewall_producer_contract_deps, build_firewall_producer_contract_failure_detail,
    build_firewall_producer_contract_params, build_firewall_producer_contract_payload,
    build_firewall_producer_regression_case, build_firewall_registered_member,
};
use super::run_firewall_producer_contract;
use super::test_harness::{LocalTestFirewallPort, TestPortFaultMode, block_on_ready};

/// Covers: SI-19@v2, ST-06@v2, BRANCH-PRODUCER-CONTRACT-SAMPLE-COUNT-OUT-OF-BOUNDS, BRANCH-PRODUCER-CONTRACT-UNREGISTERED-IDENTIFIER
/// Contract: run_firewall_producer_contract refuses samples_per_form outside 1..=64 ahead of member lookup and refuses unregistered target identifiers.
/// Arrange: Linux-only FirewallProducerContractDeps and params with samples_per_form 0, 65, and unregistered Windows identifier.
/// Act: execute run_firewall_producer_contract for each invalid configuration.
/// Assert: 0 and 65 return exact SampleCountOutOfBounds(min=1, max=64) and Windows returns UnregisteredTargetIdentifier(Windows).
#[test]
fn producer_contract_refuses_out_of_bounds_sample_counts_and_unregistered_identifiers() {
    // Arrange
    let port: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let member =
        build_firewall_registered_member(port, FirewallRegisteredMemberParamsOverrides::default());
    let call_deps = build_firewall_call_deps(
        BTreeMap::from([(FirewallIdentifier::Linux, member)]),
        FirewallCallDepsConstructorParamsOverrides,
    );
    let deps =
        build_firewall_producer_contract_deps(call_deps, FirewallProducerContractDepsOverrides);
    let runner_fn: RunFirewallProducerContractFn = run_firewall_producer_contract;

    // Act
    let zero_err = block_on_ready(runner_fn(
        &deps,
        build_firewall_producer_contract_params(FirewallProducerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Windows),
            samples_per_form: Some(0),
            ..Default::default()
        }),
        build_firewall_producer_contract_payload(
            FirewallProducerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("zero sample count must fail before member lookup");

    let huge_err = block_on_ready(runner_fn(
        &deps,
        build_firewall_producer_contract_params(FirewallProducerContractParamsOverrides {
            samples_per_form: Some(MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM.saturating_add(1)),
            ..Default::default()
        }),
        build_firewall_producer_contract_payload(
            FirewallProducerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("oversized sample count refused");

    let unreg_err = block_on_ready(runner_fn(
        &deps,
        build_firewall_producer_contract_params(FirewallProducerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Windows),
            samples_per_form: Some(1),
            ..Default::default()
        }),
        build_firewall_producer_contract_payload(
            FirewallProducerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("unregistered identifier refused");

    // Assert
    assert_eq!(
        zero_err,
        FirewallProducerContractError::SampleCountOutOfBounds {
            actual: 0,
            min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
            max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
        }
    );
    assert_eq!(
        huge_err,
        FirewallProducerContractError::SampleCountOutOfBounds {
            actual: 65,
            min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
            max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
        }
    );
    assert_eq!(
        unreg_err,
        FirewallProducerContractError::UnregisteredTargetIdentifier {
            identifier: FirewallIdentifier::Windows,
        }
    );
} // producer_contract_refuses_out_of_bounds_sample_counts_and_unregistered_identifiers

/// Covers: SI-19@v2, BRANCH-PRODUCER-CONTRACT-SAMPLE-GENERATION-REFUSED
/// Contract: run_firewall_producer_contract returns SampleGenerationFailed when a supplied regression case fails FirewallPresenceNonceSample::rebuild_nonce.
/// Arrange: healthy Linux producer deps and a regression case carrying an all-zero 32-byte nonce sample.
/// Act: run run_firewall_producer_contract.
/// Assert: returns exact Err(SampleGenerationFailed { detail }) whole error citing AllZeroPresenceNonce.
#[test]
fn producer_contract_refuses_invalid_regression_nonce_fixture_generation() {
    // Arrange
    let port: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let member =
        build_firewall_registered_member(port, FirewallRegisteredMemberParamsOverrides::default());
    let call_deps = build_firewall_call_deps(
        BTreeMap::from([(FirewallIdentifier::Linux, member)]),
        FirewallCallDepsConstructorParamsOverrides,
    );
    let deps =
        build_firewall_producer_contract_deps(call_deps, FirewallProducerContractDepsOverrides);
    let bad_case =
        build_firewall_producer_regression_case(FirewallProducerRegressionCaseOverrides {
            presence_sample: Some(Some(build_firewall_presence_nonce_sample(
                FirewallPresenceNonceSampleOverrides {
                    active_form: Some(FirewallActivePresenceForm::SingleUsePresenceNonce32),
                    nonce_bytes: Some(vec![0_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                },
            ))),
            ..Default::default()
        });
    let expected_err = FirewallProducerContractError::SampleGenerationFailed {
        detail: format!(
            "failed to rebuild presence nonce fixture: {}",
            FirewallDeclarationError::AllZeroPresenceNonce {
                declared_byte_length: FIREWALL_PRESENCE_NONCE_BYTES,
            }
        ),
    };

    // Act
    let err = block_on_ready(run_firewall_producer_contract(
        &deps,
        build_firewall_producer_contract_params(FirewallProducerContractParamsOverrides {
            samples_per_form: Some(1),
            ..Default::default()
        }),
        build_firewall_producer_contract_payload(FirewallProducerContractPayloadOverrides {
            regression_cases: Some(vec![bad_case]),
        }),
    ))
    .expect_err("all-zero regression nonce must fail generation");

    // Assert
    assert_eq!(err, expected_err);
} // producer_contract_refuses_invalid_regression_nonce_fixture_generation

/// Covers: SI-19@v2, ST-06@v2, BRANCH-PRODUCER-CONTRACT-CHECK-FAILED
/// Contract: run_firewall_producer_contract detects output label conformity violations, corrupt output PrincipalId receipt encodings, and corrupted settled ResumeByKey replays, returning boxed CheckFailed details with minimized seeded cases and exact diagnostics.
/// Arrange: three faulty Linux ports (CorruptOutputLabel on seeded cases, CorruptOutputPrincipal on a persisted regression case, and CorruptResumeByKeyOutput on a persisted regression case).
/// Act: run run_firewall_producer_contract against each faulty port.
/// Assert: seeded CorruptOutputLabel minimizes rule label to "a" under AcceptedFreshConformity, and CorruptOutputPrincipal and CorruptResumeByKeyOutput equal exact CheckFailed whole errors for OutputPrincipalReceiptDecode and SettledResumeByKeyReplay.
#[test]
fn producer_contract_detects_conformity_receipt_decode_and_resume_replay_faults() {
    // Arrange
    let params = build_firewall_producer_contract_params(FirewallProducerContractParamsOverrides {
        samples_per_form: Some(1),
        verify_settled_resume_by_key: Some(true),
        ..Default::default()
    });
    let seeded_payload = build_firewall_producer_contract_payload(
        FirewallProducerContractPayloadOverrides::default(),
    );
    let persisted_case =
        build_firewall_producer_regression_case(FirewallProducerRegressionCaseOverrides::default());
    let persisted_payload =
        build_firewall_producer_contract_payload(FirewallProducerContractPayloadOverrides {
            regression_cases: Some(vec![persisted_case.clone()]),
        });

    let label_port: FirewallPortHandle = LocalTestFirewallPort::new(
        FirewallIdentifier::Linux,
        TestPortFaultMode::CorruptOutputLabel,
    );
    let label_deps = build_firewall_producer_contract_deps(
        build_firewall_call_deps(
            BTreeMap::from([(
                FirewallIdentifier::Linux,
                build_firewall_registered_member(
                    label_port,
                    FirewallRegisteredMemberParamsOverrides::default(),
                ),
            )]),
            FirewallCallDepsConstructorParamsOverrides,
        ),
        FirewallProducerContractDepsOverrides,
    );
    let expected_label_diag = format!(
        "FirewallOutput::verify_against_input_spec failed: {}",
        FirewallPortConstructionError::OutputRuleLabelMismatch {
            expected_label: build_firewall_rule_label(
                FirewallRuleLabelConstructorParamsOverrides {
                    label: Some("a".to_owned()),
                }
            ),
            actual_label: build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
                label: Some("tampered.output.label".to_owned()),
            }),
        }
    );

    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x21_u8; 32]),
    );
    let malformed_principal = arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20)
        .new_tree(&mut runner)
        .expect("malformed PrincipalId sample generates")
        .current();
    let expected_decode_err = malformed_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
        .expect_err("malformed PrincipalId must fail decode_receipt");
    let principal_port: FirewallPortHandle = LocalTestFirewallPort::new(
        FirewallIdentifier::Linux,
        TestPortFaultMode::CorruptOutputPrincipal(malformed_principal),
    );
    let principal_deps = build_firewall_producer_contract_deps(
        build_firewall_call_deps(
            BTreeMap::from([(
                FirewallIdentifier::Linux,
                build_firewall_registered_member(
                    principal_port,
                    FirewallRegisteredMemberParamsOverrides::default(),
                ),
            )]),
            FirewallCallDepsConstructorParamsOverrides,
        ),
        FirewallProducerContractDepsOverrides,
    );
    let expected_principal_err = FirewallProducerContractError::CheckFailed(Box::new(
        build_firewall_producer_contract_failure_detail(
            FirewallProducerContractFailureDetailOverrides {
                check: Some(FirewallProducerContractCheck::OutputPrincipalReceiptDecode),
                regression_case: Some(persisted_case.clone()),
                diagnostic: Some(format!(
                    "output PrincipalId::decode_receipt failed: {expected_decode_err}"
                )),
            },
        ),
    ));

    let resume_port: FirewallPortHandle = LocalTestFirewallPort::new(
        FirewallIdentifier::Linux,
        TestPortFaultMode::CorruptResumeByKeyOutput,
    );
    let resume_deps = build_firewall_producer_contract_deps(
        build_firewall_call_deps(
            BTreeMap::from([(
                FirewallIdentifier::Linux,
                build_firewall_registered_member(
                    resume_port,
                    FirewallRegisteredMemberParamsOverrides::default(),
                ),
            )]),
            FirewallCallDepsConstructorParamsOverrides,
        ),
        FirewallProducerContractDepsOverrides,
    );
    let expected_resume_err = FirewallProducerContractError::CheckFailed(Box::new(
        build_firewall_producer_contract_failure_detail(
            FirewallProducerContractFailureDetailOverrides {
                check: Some(FirewallProducerContractCheck::SettledResumeByKeyReplay),
                regression_case: Some(persisted_case),
                diagnostic: Some(
                    "settled ResumeByKey replay returned FirewallOutput differing from fresh outcome"
                        .to_owned(),
                ),
            },
        ),
    ));

    // Act
    let label_err = block_on_ready(run_firewall_producer_contract(
        &label_deps,
        params,
        seeded_payload,
    ))
    .expect_err("corrupted output label must fail conformity");
    let principal_err = block_on_ready(run_firewall_producer_contract(
        &principal_deps,
        params,
        persisted_payload.clone(),
    ))
    .expect_err("corrupted output PrincipalId must fail check");
    let resume_err = block_on_ready(run_firewall_producer_contract(
        &resume_deps,
        params,
        persisted_payload,
    ))
    .expect_err("corrupted ResumeByKey output must fail replay check");

    // Assert
    match label_err {
        FirewallProducerContractError::CheckFailed(detail) => {
            assert_eq!(
                detail.check,
                FirewallProducerContractCheck::AcceptedFreshConformity
            );
            assert_eq!(detail.regression_case.rule_spec.rule_label().as_str(), "a");
            assert_eq!(detail.diagnostic, expected_label_diag);
        }
        other @ (FirewallProducerContractError::SampleCountOutOfBounds { .. }
        | FirewallProducerContractError::UnregisteredTargetIdentifier { .. }
        | FirewallProducerContractError::SampleGenerationFailed { .. }) => {
            panic!("expected CheckFailed(AcceptedFreshConformity), got {other:?}");
        }
    }
    assert_eq!(principal_err, expected_principal_err);
    assert_eq!(resume_err, expected_resume_err);
} // producer_contract_detects_conformity_receipt_decode_and_resume_replay_faults

/// Covers: SI-19@v2, ST-06@v2, BRANCH-PRODUCER-CONTRACT-ALL-CHECKS-PASS
/// Contract: run_firewall_producer_contract passes across persisted regression replay and rich multi-form declarations covering ExplicitPort, ExplicitRange, Random, SpecificEndpoint, Compensable provisional seeding, Resumable, and both resume-verification settings.
/// Arrange: healthy Linux ports with a multi-form declaration across ExplicitPort/All/EvmBytes20, ExplicitRange/LocalNetwork/ProtocolBytes64, and Random/SpecificEndpoint/EvmBytes20, plus one persisted regression case.
/// Act: execute run_firewall_producer_contract with verify_settled_resume_by_key = true and then with verify_settled_resume_by_key = false.
/// Assert: both succeed with exact identifier, replayed_regression_cases == 1, nonzero combinations and fresh invocations, and verified_resume_replays > 0 when enabled vs 0 when disabled.
#[test]
fn producer_contract_passes_multi_form_declaration_with_regression_replay_and_resume_toggle() {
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
                    start_port: Some(2_000),
                    end_port: Some(20_000),
                },
            )),
            max_explicit_range_ports: Some(16),
            ..Default::default()
        });
    let regression =
        build_firewall_producer_regression_case(FirewallProducerRegressionCaseOverrides::default());

    let port_resume: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let deps_with_resume = build_firewall_producer_contract_deps(
        build_firewall_call_deps(
            BTreeMap::from([(
                FirewallIdentifier::Linux,
                build_firewall_registered_member(
                    port_resume,
                    FirewallRegisteredMemberParamsOverrides {
                        declaration: Some(decl.clone()),
                    },
                ),
            )]),
            FirewallCallDepsConstructorParamsOverrides,
        ),
        FirewallProducerContractDepsOverrides,
    );
    let port_no_resume: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let deps_no_resume = build_firewall_producer_contract_deps(
        build_firewall_call_deps(
            BTreeMap::from([(
                FirewallIdentifier::Linux,
                build_firewall_registered_member(
                    port_no_resume,
                    FirewallRegisteredMemberParamsOverrides {
                        declaration: Some(decl),
                    },
                ),
            )]),
            FirewallCallDepsConstructorParamsOverrides,
        ),
        FirewallProducerContractDepsOverrides,
    );

    // Act
    let ok_resume = block_on_ready(run_firewall_producer_contract(
        &deps_with_resume,
        build_firewall_producer_contract_params(FirewallProducerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            samples_per_form: Some(1),
            verify_settled_resume_by_key: Some(true),
            ..Default::default()
        }),
        build_firewall_producer_contract_payload(FirewallProducerContractPayloadOverrides {
            regression_cases: Some(vec![regression.clone()]),
        }),
    ))
    .expect("healthy rich producer passes with resume replay");

    let ok_no_resume = block_on_ready(run_firewall_producer_contract(
        &deps_no_resume,
        build_firewall_producer_contract_params(FirewallProducerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            samples_per_form: Some(1),
            verify_settled_resume_by_key: Some(false),
            ..Default::default()
        }),
        build_firewall_producer_contract_payload(FirewallProducerContractPayloadOverrides {
            regression_cases: Some(vec![regression]),
        }),
    ))
    .expect("healthy rich producer passes without resume replay");

    // Assert
    assert_eq!(ok_resume.identifier, FirewallIdentifier::Linux);
    assert_eq!(ok_resume.replayed_regression_cases, 1);
    assert!(ok_resume.verified_accepted_combinations >= 6);
    assert!(ok_resume.verified_fresh_invocations >= ok_resume.verified_accepted_combinations);
    assert!(ok_resume.verified_resume_replays > 0);
    assert_eq!(ok_no_resume.replayed_regression_cases, 1);
    assert_eq!(ok_no_resume.verified_resume_replays, 0);
} // producer_contract_passes_multi_form_declaration_with_regression_replay_and_resume_toggle
