//! Unit tests covering `run_platform_paths_consumer_contract` invalid inputs, non-compliant consumer detection, and full compliant verification in [`super`].

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsInputSlot,
    PlatformPathsMemberDeclarationConstructorParamsOverrides, PlatformPathsOutputForms,
    PlatformPathsSlot, PrincipalPermissionScope, StoreRootPathByteLimit, StoreRootSlotSpec,
    UniformOutputFormsParams, ValidatedStoreRootSlotSpecParams,
    build_platform_paths_member_declaration,
};
use crate::error::PlatformPathsDisposition;
use crate::port::IPlatformPathsPort;

use super::test_harness::{TestPlatformPathsPort, TestPortBehavior, poll_ready};
use super::{
    MAX_CONTRACT_CASES_PER_COMBINATION, MIN_CONTRACT_CASES_PER_COMBINATION,
    PlatformPathsContractCheckStage, PlatformPathsContractRunnerDepsOverrides,
    PlatformPathsContractRunnerParamsOverrides, PlatformPathsContractRunnerPayloadOverrides,
    PlatformPathsContractViolation, ValidatedPlatformPathsRegisteredMemberParamsOverrides,
    build_platform_paths_contract_runner_deps, build_platform_paths_contract_runner_params,
    build_platform_paths_contract_runner_payload, build_platform_paths_registered_member,
    run_platform_paths_consumer_contract,
};

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-CONSUMER-CONTRACT-INVALID-RUNNER-INPUTS
/// Contract: run_platform_paths_consumer_contract refuses zero or oversized cases_per_combination and empty digest_key before invoking the port.
/// Arrange: a call-counting compliant port and three invalid runner inputs (cases=0, cases=MAX+1, empty digest_key).
/// Act: invoke run_platform_paths_consumer_contract on each invalid input.
/// Assert: returns CasesPerCombinationOutOfBounds or EmptyDigestKey with port.call_count() == 0.
#[test]
fn consumer_contract_refuses_invalid_runner_inputs() -> Result<(), &'static str> {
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
    let zero_res = poll_ready(run_platform_paths_consumer_contract(
        &deps,
        build_platform_paths_contract_runner_params(PlatformPathsContractRunnerParamsOverrides {
            cases_per_combination: Some(0_u16),
            deterministic_seed: None,
        }),
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;
    let over_res = poll_ready(run_platform_paths_consumer_contract(
        &deps,
        build_platform_paths_contract_runner_params(PlatformPathsContractRunnerParamsOverrides {
            cases_per_combination: Some(MAX_CONTRACT_CASES_PER_COMBINATION.saturating_add(1_u16)),
            deterministic_seed: None,
        }),
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;
    let empty_key_res = poll_ready(run_platform_paths_consumer_contract(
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
} // consumer_contract_refuses_invalid_runner_inputs

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-CONSUMER-CONTRACT-DETECTS-NON-COMPLIANT-CONSUMER
/// Contract: run_platform_paths_consumer_contract detects refused accepted calls, mismatched emitted output_forms, unaccepted descriptors accepted by port, malformed encodings accepted by port, wrong failure dispositions, omitted ReceiptFormRefusal details, and non-empty single-use recovery wrappers.
/// Arrange: narrowed Linux member declarations paired with 7 distinct faulty TestPortBehavior variants.
/// Act: invoke run_platform_paths_consumer_contract against each faulty port.
/// Assert: each faulty port triggers its exact corresponding PlatformPathsContractViolation variant.
#[test]
fn consumer_contract_detects_non_compliant_consumers() -> Result<(), &'static str> {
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
            max_supported_path_bytes: Some(256_u16),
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
    let accepted_refused = poll_ready(run_platform_paths_consumer_contract(
        &make_deps(TestPortBehavior::AlwaysRefusePreEffect),
        one_case_params,
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;
    let output_mismatch = poll_ready(run_platform_paths_consumer_contract(
        &make_deps(TestPortBehavior::EmitMismatchedOutputForms),
        one_case_params,
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;
    let descriptor_accepted = poll_ready(run_platform_paths_consumer_contract(
        &make_deps(TestPortBehavior::IgnoreAcceptanceAndReturnValid),
        one_case_params,
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;
    let malformed_accepted = poll_ready(run_platform_paths_consumer_contract(
        &make_deps(TestPortBehavior::IgnoreMalformedAndReturnValid),
        one_case_params,
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;
    let wrong_disposition = poll_ready(run_platform_paths_consumer_contract(
        &make_deps(TestPortBehavior::WrongDispositionOnRefusal),
        one_case_params,
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;
    let missing_receipt_refusal = poll_ready(run_platform_paths_consumer_contract(
        &make_deps(TestPortBehavior::OmitReceiptFormRefusalDetail),
        one_case_params,
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;
    let unexpected_single_use = poll_ready(run_platform_paths_consumer_contract(
        &make_deps(TestPortBehavior::ReturnNonEmptySingleUseRecovery),
        one_case_params,
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;

    // Assert
    let first_slot_spec = StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
        path_syntax: PathSyntaxKind::PosixAbsolute,
        permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        path_byte_limit: StoreRootPathByteLimit::min_limit(),
    });
    assert_eq!(
        accepted_refused,
        Err(PlatformPathsContractViolation::AcceptedCallRefused {
            stage: PlatformPathsContractCheckStage::AcceptedInputCombination,
            member: PlatformPathsIdentifier::Linux,
            disposition: PlatformPathsDisposition::PreEffectFailure,
        })
    );
    assert_eq!(
        output_mismatch,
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
        descriptor_accepted,
        Err(PlatformPathsContractViolation::ExpectedRefusalSucceeded {
            stage: PlatformPathsContractCheckStage::UnacceptedDescriptorRefusal,
            member: PlatformPathsIdentifier::Linux,
        })
    );
    assert_eq!(
        malformed_accepted,
        Err(PlatformPathsContractViolation::ExpectedRefusalSucceeded {
            stage: PlatformPathsContractCheckStage::MalformedEncodingValueRefusal,
            member: PlatformPathsIdentifier::Linux,
        })
    );
    assert_eq!(
        wrong_disposition,
        Err(PlatformPathsContractViolation::WrongFailureDisposition {
            stage: PlatformPathsContractCheckStage::UnacceptedDescriptorRefusal,
            expected_disposition: PlatformPathsDisposition::ValueRefusal,
            actual_disposition: PlatformPathsDisposition::PreEffectFailure,
        })
    );
    assert_eq!(
        missing_receipt_refusal,
        Err(
            PlatformPathsContractViolation::MissingExpectedReceiptFormRefusal {
                expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal),
            }
        )
    );
    assert_eq!(
        unexpected_single_use,
        Err(
            PlatformPathsContractViolation::UnexpectedSingleUseRecoveryItems {
                stage: PlatformPathsContractCheckStage::UnacceptedDescriptorRefusal,
                count: 1_usize,
            }
        )
    );
    Ok(())
} // consumer_contract_detects_non_compliant_consumers

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-CONSUMER-CONTRACT-VERIFIES-BOUNDS-DESCRIPTORS-AND-MALFORMED-REFUSALS
/// Contract: run_platform_paths_consumer_contract verifies accepted combinations, unaccepted closed descriptor variants, cross-slot mismatches, unselected members, out-of-bounds path-byte ceilings, and malformed encodings across compliant members.
/// Arrange: one narrowed Linux declaration (exercising all 5 unaccepted closed sets plus member-max+1) and one full macOS declaration (exercising cross-slot architecture and permission-scope mismatches).
/// Act: invoke run_platform_paths_consumer_contract on both compliant members.
/// Assert: both return Ok(PlatformPathsConsumerContractReport) with strictly positive accepted_samples, refused_unaccepted_descriptors, refused_out_of_bounds_cases, and refused_malformed_encodings.
#[test]
fn consumer_contract_verifies_narrowed_and_full_compliant_members()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let narrow_decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Linux),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
            supported_architectures: Some(BTreeSet::from([HostArchitectureIdentifier::X86_64])),
            supported_permission_scopes: Some(BTreeSet::from([
                PrincipalPermissionScope::HolderUserExclusive,
            ])),
            admitted_execution_scopes: Some(BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
            ])),
            max_supported_path_bytes: Some(256_u16),
            ..Default::default()
        },
    );
    let narrow_port: Arc<dyn IPlatformPathsPort> = Arc::new(TestPlatformPathsPort::new(
        narrow_decl.clone(),
        TestPortBehavior::Compliant,
    ));
    let narrow_deps = build_platform_paths_contract_runner_deps(
        Arc::clone(&narrow_port),
        PlatformPathsContractRunnerDepsOverrides {
            registered_member: Some(build_platform_paths_registered_member(
                narrow_port,
                ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                    declaration: Some(narrow_decl),
                },
            )),
        },
    );

    let full_decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Macos),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            admitted_execution_scopes: Some(BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
            ])),
            ..Default::default()
        },
    );
    let full_port: Arc<dyn IPlatformPathsPort> = Arc::new(TestPlatformPathsPort::new(
        full_decl.clone(),
        TestPortBehavior::Compliant,
    ));
    let full_deps = build_platform_paths_contract_runner_deps(
        Arc::clone(&full_port),
        PlatformPathsContractRunnerDepsOverrides {
            registered_member: Some(build_platform_paths_registered_member(
                full_port,
                ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                    declaration: Some(full_decl),
                },
            )),
        },
    );
    let params =
        build_platform_paths_contract_runner_params(PlatformPathsContractRunnerParamsOverrides {
            cases_per_combination: Some(2_u16),
            deterministic_seed: Some([0x33_u8; 32]),
        });

    // Act
    let narrow_report = poll_ready(run_platform_paths_consumer_contract(
        &narrow_deps,
        params,
        build_platform_paths_contract_runner_payload(Default::default()),
    ))??;
    let full_report = poll_ready(run_platform_paths_consumer_contract(
        &full_deps,
        params,
        build_platform_paths_contract_runner_payload(Default::default()),
    ))??;

    // Assert
    assert_eq!(narrow_report.member, PlatformPathsIdentifier::Linux);
    assert!(narrow_report.accepted_samples > 0_usize);
    assert!(narrow_report.refused_unaccepted_descriptors > 0_usize);
    assert_eq!(narrow_report.refused_out_of_bounds_cases, 5_usize);
    assert!(narrow_report.refused_malformed_encodings > 0_usize);

    assert_eq!(full_report.member, PlatformPathsIdentifier::Macos);
    assert!(full_report.accepted_samples > 0_usize);
    assert!(full_report.refused_unaccepted_descriptors > 0_usize);
    assert_eq!(full_report.refused_out_of_bounds_cases, 4_usize);
    assert!(full_report.refused_malformed_encodings > 0_usize);
    Ok(())
} // consumer_contract_verifies_narrowed_and_full_compliant_members
