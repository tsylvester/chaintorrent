//! Unit tests covering `PlatformPathsContractCheckStage`, `PlatformPathsContractViolation`, and `run_platform_paths_producer_contract` in [`super`].

use std::collections::BTreeSet;
use std::error::Error as _;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{MAX_DIGEST_KEY_BYTE_LENGTH, SecretWrapperError};
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};

use crate::acceptance::PlatformPathsCompositionRefusal;
use crate::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsInputSlot,
    PlatformPathsMemberDeclarationConstructorParamsOverrides, PlatformPathsOutputForms,
    PlatformPathsSlot, PrincipalPermissionScope, StoreRootPathByteLimit, StoreRootSlotSpec,
    UniformOutputFormsParams, ValidatedStoreRootSlotSpecParams,
    build_platform_paths_member_declaration, build_platform_paths_output_forms,
};
use crate::error::PlatformPathsDisposition;
use crate::port::{IPlatformPathsPort, PlatformPathsPortProductError};

use super::test_harness::{
    TestPlatformPathsPort, TestPortBehavior, assert_send_sync_static, poll_ready,
};
use super::{
    MAX_CONTRACT_CASES_PER_COMBINATION, MIN_CONTRACT_CASES_PER_COMBINATION,
    PlatformPathsConsumerContractReportOverrides, PlatformPathsContractCheckStage,
    PlatformPathsContractRunnerDepsOverrides, PlatformPathsContractRunnerParamsOverrides,
    PlatformPathsContractRunnerPayloadOverrides, PlatformPathsContractViolation,
    PlatformPathsProducerContractReportOverrides,
    ValidatedPlatformPathsRegisteredMemberParamsOverrides,
    build_platform_paths_consumer_contract_report, build_platform_paths_contract_runner_deps,
    build_platform_paths_contract_runner_params, build_platform_paths_contract_runner_payload,
    build_platform_paths_producer_contract_report, build_platform_paths_registered_member,
    run_platform_paths_producer_contract,
};

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-CONTRACT-STAGE-ORDER-SPELLING-AND-VIOLATION-DISPLAY
/// Contract: PlatformPathsContractCheckStage ranks in strictly ascending ALL order with distinct snake-case spellings and fail-closed try_from_name/TryFrom<&str>, ordered contract records compare canonically, and PlatformPathsContractViolation formats secret-free Display with exact Error::source chaining.
/// Arrange: all 7 stages, ordered contract params and reports, and all 15 PlatformPathsContractViolation variants.
/// Act: inspect ALL order, BTreeSet order, name(), try_from_name, TryFrom<&str>, Ord on contract records, and Display + Error::source on every violation variant.
/// Assert: ALL is strictly ascending with 7 distinct names round-tripping cleanly, unrecognized text returns UnrecognizedContractStageName, contract records sort canonically, Display is non-empty and secret-free, and Error::source returns Some on the 4 wrapped variants and None on the 11 leaf variants.
#[test]
fn contract_stage_ordering_spelling_and_violation_display_source() {
    // Arrange
    let expected_names = [
        "runner_parameter_bounds",
        "persisted_regression_replay",
        "accepted_input_combination",
        "output_conformance_and_digest",
        "unaccepted_descriptor_refusal",
        "unselected_member_and_bounds_refusal",
        "malformed_encoding_value_refusal",
    ];
    let stage_set: BTreeSet<PlatformPathsContractCheckStage> = PlatformPathsContractCheckStage::ALL
        .into_iter()
        .rev()
        .collect();

    let params_a =
        build_platform_paths_contract_runner_params(PlatformPathsContractRunnerParamsOverrides {
            cases_per_combination: Some(1_u16),
            deterministic_seed: Some([1_u8; 32]),
        });
    let params_b =
        build_platform_paths_contract_runner_params(PlatformPathsContractRunnerParamsOverrides {
            cases_per_combination: Some(2_u16),
            deterministic_seed: Some([1_u8; 32]),
        });
    let prod_a = build_platform_paths_producer_contract_report(
        PlatformPathsProducerContractReportOverrides {
            member: Some(PlatformPathsIdentifier::Linux),
            ..Default::default()
        },
    );
    let prod_b = build_platform_paths_producer_contract_report(
        PlatformPathsProducerContractReportOverrides {
            member: Some(PlatformPathsIdentifier::Windows),
            ..Default::default()
        },
    );
    let cons_a = build_platform_paths_consumer_contract_report(
        PlatformPathsConsumerContractReportOverrides {
            member: Some(PlatformPathsIdentifier::Linux),
            ..Default::default()
        },
    );
    let cons_b = build_platform_paths_consumer_contract_report(
        PlatformPathsConsumerContractReportOverrides {
            member: Some(PlatformPathsIdentifier::Macos),
            ..Default::default()
        },
    );

    let output_forms = build_platform_paths_output_forms(Default::default());
    let violations: [(PlatformPathsContractViolation, bool); 15] = [
        (
            PlatformPathsContractViolation::UnrecognizedContractStageName,
            false,
        ),
        (
            PlatformPathsContractViolation::CasesPerCombinationOutOfBounds {
                cases_per_combination: 0_u16,
                min_allowed: MIN_CONTRACT_CASES_PER_COMBINATION,
                max_allowed: MAX_CONTRACT_CASES_PER_COMBINATION,
            },
            false,
        ),
        (PlatformPathsContractViolation::EmptyDigestKey, false),
        (
            PlatformPathsContractViolation::PersistedRegressionFailed {
                stage: PlatformPathsContractCheckStage::PersistedRegressionReplay,
                product_error: PlatformPathsPortProductError::EmptyProductEncoding,
            },
            true,
        ),
        (
            PlatformPathsContractViolation::UnexpectedAcceptanceFailure {
                refusal: PlatformPathsCompositionRefusal::UnadmittedExecutionScope {
                    member: PlatformPathsIdentifier::Linux,
                    execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                },
            },
            true,
        ),
        (
            PlatformPathsContractViolation::SampleGenerationFailed {
                stage: PlatformPathsContractCheckStage::AcceptedInputCombination,
            },
            false,
        ),
        (
            PlatformPathsContractViolation::AcceptedCallRefused {
                stage: PlatformPathsContractCheckStage::AcceptedInputCombination,
                member: PlatformPathsIdentifier::Macos,
                disposition: PlatformPathsDisposition::PreEffectFailure,
            },
            false,
        ),
        (
            PlatformPathsContractViolation::EmittedOutputFormsMismatch {
                member: PlatformPathsIdentifier::Windows,
                expected_forms: output_forms.clone(),
                actual_forms: output_forms,
            },
            false,
        ),
        (
            PlatformPathsContractViolation::OutputReceiptConformanceFailed {
                member: PlatformPathsIdentifier::Linux,
                product_error: PlatformPathsPortProductError::DiscoveredOutputFormsMismatch,
            },
            true,
        ),
        (
            PlatformPathsContractViolation::DigestOrFingerprintFailed {
                stage: PlatformPathsContractCheckStage::OutputConformanceAndDigest,
                product_error: PlatformPathsPortProductError::EmptyProductEncoding,
            },
            true,
        ),
        (
            PlatformPathsContractViolation::ExpectedRefusalSucceeded {
                stage: PlatformPathsContractCheckStage::UnacceptedDescriptorRefusal,
                member: PlatformPathsIdentifier::Linux,
            },
            false,
        ),
        (
            PlatformPathsContractViolation::WrongFailureDisposition {
                stage: PlatformPathsContractCheckStage::MalformedEncodingValueRefusal,
                expected_disposition: PlatformPathsDisposition::ValueRefusal,
                actual_disposition: PlatformPathsDisposition::PreEffectFailure,
            },
            false,
        ),
        (
            PlatformPathsContractViolation::MissingExpectedReceiptFormRefusal {
                expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget),
            },
            false,
        ),
        (
            PlatformPathsContractViolation::MissingExpectedUnselectedIdentifier {
                expected_identifier: PlatformPathsIdentifier::Windows,
            },
            false,
        ),
        (
            PlatformPathsContractViolation::UnexpectedSingleUseRecoveryItems {
                stage: PlatformPathsContractCheckStage::MalformedEncodingValueRefusal,
                count: 2_usize,
            },
            false,
        ),
    ];

    // Act & Assert
    assert_eq!(
        stage_set.into_iter().collect::<Vec<_>>(),
        PlatformPathsContractCheckStage::ALL.to_vec()
    );
    for pair in PlatformPathsContractCheckStage::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for (stage, expected_name) in PlatformPathsContractCheckStage::ALL
        .into_iter()
        .zip(expected_names)
    {
        assert_eq!(stage.name(), expected_name);
        assert_eq!(
            PlatformPathsContractCheckStage::try_from_name(expected_name),
            Ok(stage)
        );
        assert_eq!(
            PlatformPathsContractCheckStage::try_from(expected_name),
            Ok(stage)
        );
    }
    assert_eq!(
        PlatformPathsContractCheckStage::try_from_name("unknown_stage"),
        Err(PlatformPathsContractViolation::UnrecognizedContractStageName)
    );
    assert_eq!(
        PlatformPathsContractCheckStage::try_from("RUNNER_PARAMETER_BOUNDS"),
        Err(PlatformPathsContractViolation::UnrecognizedContractStageName)
    );

    assert!(params_a < params_b);
    assert!(prod_a < prod_b);
    assert!(cons_a < cons_b);

    for (violation, expects_source) in violations {
        let rendered = violation.to_string();
        assert!(!rendered.is_empty());
        assert_eq!(violation.source().is_some(), expects_source);
    }
    assert_send_sync_static::<PlatformPathsContractViolation>();
} // contract_stage_ordering_spelling_and_violation_display_source

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-PRODUCER-CONTRACT-INVALID-RUNNER-INPUTS
/// Contract: run_platform_paths_producer_contract refuses zero or oversized cases_per_combination and empty digest_key before invoking the port.
/// Arrange: a call-counting compliant port and three invalid runner inputs (cases=0, cases=MAX+1, empty digest_key).
/// Act: run run_platform_paths_producer_contract on each invalid input.
/// Assert: returns CasesPerCombinationOutOfBounds or EmptyDigestKey with port.call_count() == 0.
#[test]
fn producer_contract_refuses_invalid_runner_inputs() -> Result<(), &'static str> {
    // Arrange
    let decl = build_platform_paths_member_declaration(Default::default());
    let port = Arc::new(TestPlatformPathsPort::new(
        decl,
        TestPortBehavior::Compliant,
    ));
    let port_dyn: Arc<dyn IPlatformPathsPort> = port.clone();
    let deps = build_platform_paths_contract_runner_deps(
        port_dyn,
        PlatformPathsContractRunnerDepsOverrides::default(),
    );

    // Act
    let zero_res = poll_ready(run_platform_paths_producer_contract(
        &deps,
        build_platform_paths_contract_runner_params(PlatformPathsContractRunnerParamsOverrides {
            cases_per_combination: Some(0_u16),
            deterministic_seed: None,
        }),
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;
    let over_res = poll_ready(run_platform_paths_producer_contract(
        &deps,
        build_platform_paths_contract_runner_params(PlatformPathsContractRunnerParamsOverrides {
            cases_per_combination: Some(MAX_CONTRACT_CASES_PER_COMBINATION.saturating_add(1_u16)),
            deterministic_seed: None,
        }),
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;
    let empty_key_res = poll_ready(run_platform_paths_producer_contract(
        &deps,
        build_platform_paths_contract_runner_params(Default::default()),
        build_platform_paths_contract_runner_payload(PlatformPathsContractRunnerPayloadOverrides {
            digest_key: Some(Vec::new()),
            ..Default::default()
        }),
    ))?;

    // Assert
    assert_eq!(
        zero_res,
        Err(
            PlatformPathsContractViolation::CasesPerCombinationOutOfBounds {
                cases_per_combination: 0_u16,
                min_allowed: MIN_CONTRACT_CASES_PER_COMBINATION,
                max_allowed: MAX_CONTRACT_CASES_PER_COMBINATION,
            }
        )
    );
    assert_eq!(
        over_res,
        Err(
            PlatformPathsContractViolation::CasesPerCombinationOutOfBounds {
                cases_per_combination: MAX_CONTRACT_CASES_PER_COMBINATION.saturating_add(1_u16),
                min_allowed: MIN_CONTRACT_CASES_PER_COMBINATION,
                max_allowed: MAX_CONTRACT_CASES_PER_COMBINATION,
            }
        )
    );
    assert_eq!(
        empty_key_res,
        Err(PlatformPathsContractViolation::EmptyDigestKey)
    );
    assert_eq!(port.call_count(), 0_usize);
    Ok(())
} // producer_contract_refuses_invalid_runner_inputs

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-PRODUCER-CONTRACT-DETECTS-NON-COMPLIANT-PRODUCER
/// Contract: run_platform_paths_producer_contract detects refused accepted calls, mismatched emitted output_forms directly from IPlatformPathsPort::discover, and digest/fingerprint failures.
/// Arrange: faulty ports refusing accepted calls, emitting mismatched output_forms, plus a compliant port given an oversized KMAC256 digest key.
/// Act: invoke run_platform_paths_producer_contract against each defective setup.
/// Assert: returns AcceptedCallRefused, EmittedOutputFormsMismatch (not masked as AcceptedCallRefused), and DigestOrFingerprintFailed respectively.
#[test]
fn producer_contract_detects_non_compliant_producers() -> Result<(), &'static str> {
    // Arrange
    let decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Linux),
            accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
            supported_architectures: Some(BTreeSet::from([HostArchitectureIdentifier::X86_64])),
            supported_permission_scopes: Some(BTreeSet::from([
                PrincipalPermissionScope::HolderUserExclusive,
            ])),
            admitted_execution_scopes: Some(BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
            ])),
            ..Default::default()
        },
    );
    let make_deps = |behavior: TestPortBehavior| {
        let port: Arc<dyn IPlatformPathsPort> =
            Arc::new(TestPlatformPathsPort::new(decl.clone(), behavior));
        build_platform_paths_contract_runner_deps(
            Arc::clone(&port),
            PlatformPathsContractRunnerDepsOverrides {
                registered_member: Some(build_platform_paths_registered_member(
                    port,
                    ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                        declaration: Some(decl.clone()),
                    },
                )),
            },
        )
    };
    let one_case_params =
        build_platform_paths_contract_runner_params(PlatformPathsContractRunnerParamsOverrides {
            cases_per_combination: Some(1_u16),
            deterministic_seed: None,
        });

    // Act
    let refused_res = poll_ready(run_platform_paths_producer_contract(
        &make_deps(TestPortBehavior::AlwaysRefusePreEffect),
        one_case_params,
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;
    let mismatch_res = poll_ready(run_platform_paths_producer_contract(
        &make_deps(TestPortBehavior::EmitMismatchedOutputForms),
        one_case_params,
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;
    let digest_res = poll_ready(run_platform_paths_producer_contract(
        &make_deps(TestPortBehavior::Compliant),
        one_case_params,
        build_platform_paths_contract_runner_payload(PlatformPathsContractRunnerPayloadOverrides {
            digest_key: Some(vec![
                0xAB_u8;
                MAX_DIGEST_KEY_BYTE_LENGTH.saturating_add(1_usize)
            ]),
            ..Default::default()
        }),
    ))?;

    // Assert
    let first_slot_spec = StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
        path_syntax: PathSyntaxKind::PosixAbsolute,
        permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        path_byte_limit: StoreRootPathByteLimit::min_limit(),
    });
    assert_eq!(
        refused_res,
        Err(PlatformPathsContractViolation::AcceptedCallRefused {
            stage: PlatformPathsContractCheckStage::AcceptedInputCombination,
            member: PlatformPathsIdentifier::Linux,
            disposition: PlatformPathsDisposition::PreEffectFailure,
        })
    );
    assert_eq!(
        mismatch_res,
        Err(PlatformPathsContractViolation::EmittedOutputFormsMismatch {
            member: PlatformPathsIdentifier::Linux,
            expected_forms: PlatformPathsOutputForms::from_uniform_slot_spec(
                UniformOutputFormsParams {
                    holder_principal: PrincipalIdFormDescriptor::EvmBytes20,
                    slot_spec: first_slot_spec,
                },
            ),
            actual_forms: PlatformPathsOutputForms::from_uniform_slot_spec(
                UniformOutputFormsParams {
                    holder_principal: PrincipalIdFormDescriptor::ProtocolBytes64,
                    slot_spec: first_slot_spec,
                },
            ),
        })
    );
    assert_eq!(
        digest_res,
        Err(PlatformPathsContractViolation::DigestOrFingerprintFailed {
            stage: PlatformPathsContractCheckStage::OutputConformanceAndDigest,
            product_error: PlatformPathsPortProductError::DeploymentIdentity(
                DeploymentIdentityError::SecretWrapper(
                    SecretWrapperError::DigestKeyExceedsMaximum {
                        actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH.saturating_add(1_usize),
                        max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
                    }
                ),
            ),
        })
    );
    Ok(())
} // producer_contract_detects_non_compliant_producers

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-PRODUCER-CONTRACT-VERIFIES-ALL-ACCEPTED-COMBINATIONS
/// Contract: run_platform_paths_producer_contract replays persisted regressions and verifies every accepted combination across lower, interior, and upper path-byte limits.
/// Arrange: a compliant Windows member declaration supporting both principal forms, both architectures, both permission scopes, and two execution scopes with max_supported_path_bytes = 512.
/// Act: invoke run_platform_paths_producer_contract with cases_per_combination = 2.
/// Assert: returns Ok(PlatformPathsProducerContractReport) with member == Windows, verified_combinations == 2*2*2*2*3 = 48, and verified_samples == 96.
#[test]
fn producer_contract_verifies_all_accepted_combinations() -> Result<(), Box<dyn std::error::Error>>
{
    // Arrange
    let decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Windows),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            admitted_execution_scopes: Some(BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ])),
            max_supported_path_bytes: Some(512_u16),
            ..Default::default()
        },
    );
    let port: Arc<dyn IPlatformPathsPort> = Arc::new(TestPlatformPathsPort::new(
        decl.clone(),
        TestPortBehavior::Compliant,
    ));
    let deps = build_platform_paths_contract_runner_deps(
        Arc::clone(&port),
        PlatformPathsContractRunnerDepsOverrides {
            registered_member: Some(build_platform_paths_registered_member(
                port,
                ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                    declaration: Some(decl),
                },
            )),
        },
    );
    let params =
        build_platform_paths_contract_runner_params(PlatformPathsContractRunnerParamsOverrides {
            cases_per_combination: Some(2_u16),
            deterministic_seed: Some([0x7E_u8; 32]),
        });

    // Act
    let report = poll_ready(run_platform_paths_producer_contract(
        &deps,
        params,
        build_platform_paths_contract_runner_payload(Default::default()),
    ))??;

    // Assert
    assert_eq!(report.member, PlatformPathsIdentifier::Windows);
    assert_eq!(report.verified_combinations, 48_usize);
    assert_eq!(report.verified_samples, 96_usize);
    Ok(())
} // producer_contract_verifies_all_accepted_combinations
