//! Unit tests covering repeatability/isolation, outer-refusal/transient-recovery violations, and all-profile end-to-end verification on `run_platform_paths_port_contract` for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::call::{
    PlatformPathsContractRunnerParamsOverrides,
    ValidatedPlatformPathsRegisteredMemberParamsOverrides,
    build_platform_paths_contract_runner_params, build_platform_paths_registered_member,
};
use crate::declaration::{
    HostArchitectureIdentifier, MIN_STORE_ROOT_PATH_BYTES, PlatformPathsIdentifier,
    PlatformPathsMemberDeclarationConstructorParamsOverrides, StoreRootKind,
    build_platform_paths_member_declaration,
};
use crate::error::{
    PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
    PreEffectPlatformPathsDisposition,
};
use crate::port::PlatformPathsPortProductError;

use super::interface::{
    PlatformPathsOuterRefusalScenario, PlatformPathsPortContractStage,
    PlatformPathsPortContractViolation, PlatformPathsPortSubstitute,
    PlatformPathsPortVerificationMode, PlatformPathsSubstituteLayoutProfile,
    PlatformPathsSubstituteServiceState,
};
use super::mock::{
    PlatformPathsPortContractDepsOverrides, PlatformPathsPortContractParamsOverrides,
    PlatformPathsPortSubstituteConstructorParamsOverrides, SubstituteContractDepsParamsOverrides,
    build_platform_paths_port_contract_deps, build_platform_paths_port_contract_params,
    build_platform_paths_port_contract_payload, build_platform_paths_port_substitute,
    build_substitute_contract_deps_params,
};
use super::port_contract::run_platform_paths_port_contract;
use super::test_harness::{DefectiveContractPort, DefectivePortMode, poll_ready};

/// Covers: SI-03, SI-05, ST-02, BRANCH-PORT-CONTRACT-CRASH-REPETITION-OR-ISOLATION-VIOLATION
/// Contract: run_platform_paths_port_contract detects non-deterministic repeat discovery, cross-principal path coincidence, cross-permission-scope path coincidence, and probe call refusals.
/// Arrange: four LiveHostEnvironment deps wrapping DefectiveContractPort in NonDeterministicRepeat, CoincidingAcrossPrincipals, CoincidingAcrossPermissionScopes, and RefuseWhenCorrelationByteDiffers (failing on the salted repeatability probe key).
/// Act: poll run_platform_paths_port_contract on each defective port.
/// Assert: returns exact whole NonDeterministicRepeatDiscovery, CoincidingPathsAcrossDistinctPrincipals, CoincidingPathsAcrossPermissionScopes, and AcceptedProbeCallRefused errors respectively.
#[test]
fn port_contract_detects_non_determinism_isolation_coincidence_and_probe_refusal() {
    // Arrange
    let min_decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
            supported_architectures: Some(BTreeSet::from([HostArchitectureIdentifier::X86_64])),
            max_supported_path_bytes: Some(MIN_STORE_ROOT_PATH_BYTES),
            admitted_execution_scopes: Some(BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
            ])),
            ..Default::default()
        },
    );
    let params =
        build_platform_paths_port_contract_params(PlatformPathsPortContractParamsOverrides {
            verification_mode: Some(PlatformPathsPortVerificationMode::LiveHostEnvironment),
            runner_params: Some(build_platform_paths_contract_runner_params(
                PlatformPathsContractRunnerParamsOverrides {
                    cases_per_combination: Some(1_u16),
                    deterministic_seed: None,
                },
            )),
        });
    let payload = build_platform_paths_port_contract_payload(Default::default());
    let base_byte = payload.runner_payload.base_execution_key.correlation_id()[0];
    let cases = [
        (
            "BRANCH-PORT-CONTRACT-CRASH-REPETITION-OR-ISOLATION-VIOLATION::non_deterministic_repeat",
            build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
                healthy_member: Some(build_platform_paths_registered_member(
                    DefectiveContractPort::new(
                        min_decl.clone(),
                        DefectivePortMode::NonDeterministicRepeat,
                    )
                    .into_port_arc(),
                    ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                        declaration: Some(min_decl.clone()),
                    },
                )),
                refusal_fixtures: Some(BTreeMap::new()),
                transient_recovery_port: Some(None),
            }),
            PlatformPathsPortContractViolation::NonDeterministicRepeatDiscovery {
                member: PlatformPathsIdentifier::Linux,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-CRASH-REPETITION-OR-ISOLATION-VIOLATION::coinciding_across_principals",
            build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
                healthy_member: Some(build_platform_paths_registered_member(
                    DefectiveContractPort::new(
                        min_decl.clone(),
                        DefectivePortMode::CoincidingAcrossPrincipals,
                    )
                    .into_port_arc(),
                    ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                        declaration: Some(min_decl.clone()),
                    },
                )),
                refusal_fixtures: Some(BTreeMap::new()),
                transient_recovery_port: Some(None),
            }),
            PlatformPathsPortContractViolation::CoincidingPathsAcrossDistinctPrincipals {
                member: PlatformPathsIdentifier::Linux,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                left_root: StoreRootKind::Config,
                right_root: StoreRootKind::Config,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-CRASH-REPETITION-OR-ISOLATION-VIOLATION::coinciding_across_permission_scopes",
            build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
                healthy_member: Some(build_platform_paths_registered_member(
                    DefectiveContractPort::new(
                        min_decl.clone(),
                        DefectivePortMode::CoincidingAcrossPermissionScopes,
                    )
                    .into_port_arc(),
                    ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                        declaration: Some(min_decl.clone()),
                    },
                )),
                refusal_fixtures: Some(BTreeMap::new()),
                transient_recovery_port: Some(None),
            }),
            PlatformPathsPortContractViolation::CoincidingPathsAcrossPermissionScopes {
                member: PlatformPathsIdentifier::Linux,
                left_root: StoreRootKind::Config,
                right_root: StoreRootKind::Config,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-CRASH-REPETITION-OR-ISOLATION-VIOLATION::accepted_probe_call_refused",
            build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
                healthy_member: Some(build_platform_paths_registered_member(
                    DefectiveContractPort::new(
                        min_decl.clone(),
                        DefectivePortMode::RefuseWhenCorrelationByteDiffers {
                            baseline_first_byte: base_byte,
                            disposition: PlatformPathsDisposition::PreEffectFailure,
                        },
                    )
                    .into_port_arc(),
                    ValidatedPlatformPathsRegisteredMemberParamsOverrides {
                        declaration: Some(min_decl),
                    },
                )),
                refusal_fixtures: Some(BTreeMap::new()),
                transient_recovery_port: Some(None),
            }),
            PlatformPathsPortContractViolation::AcceptedProbeCallRefused {
                stage: PlatformPathsPortContractStage::CrashRepetitionDeterminism,
                member: PlatformPathsIdentifier::Linux,
                disposition: PlatformPathsDisposition::PreEffectFailure,
            },
        ),
    ];

    // Act
    let actual_results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, deps, expected)| {
            let actual = poll_ready(run_platform_paths_port_contract(
                &deps,
                params,
                payload.clone(),
            ))
            .unwrap()
            .unwrap_err();
            (case_name, actual, expected)
        })
        .collect();

    // Assert
    for (case_name, actual, expected) in actual_results {
        assert_eq!(actual, expected, "case {case_name}");
    }
} // port_contract_detects_non_determinism_isolation_coincidence_and_probe_refusal

/// Covers: SI-03, SI-05, ST-02, BRANCH-PORT-CONTRACT-OUTER-REFUSAL-OR-TRANSIENT-RECOVERY-VIOLATION
/// Contract: run_platform_paths_port_contract catches every outer-edge refusal defect (unexpected success, wrong disposition, missing opaque member source, wrong context, wrong member/key attribution, non-empty single-use recovery) and every transient-recovery defect (refusal and invalid post-retry output).
/// Arrange: a minimal compliant Linux healthy_member paired in LiveHostEnvironment mode across an eight-row case table of defective outer-refusal and transient-recovery fixtures.
/// Act: poll run_platform_paths_port_contract over each defective fixture row.
/// Assert: each row fails closed with its exact PlatformPathsPortContractViolation variant.
#[test]
fn port_contract_detects_every_outer_refusal_and_transient_recovery_violation() {
    // Arrange
    let min_decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
            supported_architectures: Some(BTreeSet::from([HostArchitectureIdentifier::X86_64])),
            max_supported_path_bytes: Some(MIN_STORE_ROOT_PATH_BYTES),
            admitted_execution_scopes: Some(BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
            ])),
            ..Default::default()
        },
    );
    let healthy_member = build_platform_paths_port_substitute(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            declaration: Some(min_decl.clone()),
            ..Default::default()
        },
    )
    .into_registered_member();
    let params =
        build_platform_paths_port_contract_params(PlatformPathsPortContractParamsOverrides {
            verification_mode: Some(PlatformPathsPortVerificationMode::LiveHostEnvironment),
            runner_params: Some(build_platform_paths_contract_runner_params(
                PlatformPathsContractRunnerParamsOverrides {
                    cases_per_combination: Some(1_u16),
                    deterministic_seed: None,
                },
            )),
        });
    let payload = build_platform_paths_port_contract_payload(Default::default());
    let scenario = PlatformPathsOuterRefusalScenario::HostPlatformUnsupported;
    let cases = [
        (
            "BRANCH-PORT-CONTRACT-OUTER-REFUSAL-OR-TRANSIENT-RECOVERY-VIOLATION::outer_refusal_unexpectedly_succeeded",
            build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
                healthy_member: Some(healthy_member.clone()),
                refusal_fixtures: Some(BTreeMap::from([(
                    scenario,
                    build_platform_paths_port_substitute(
                        PlatformPathsPortSubstituteConstructorParamsOverrides {
                            declaration: Some(min_decl.clone()),
                            ..Default::default()
                        },
                    )
                    .into_port_arc(),
                )])),
                transient_recovery_port: Some(None),
            }),
            PlatformPathsPortContractViolation::OuterRefusalUnexpectedlySucceeded {
                scenario,
                member: PlatformPathsIdentifier::Linux,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-OUTER-REFUSAL-OR-TRANSIENT-RECOVERY-VIOLATION::outer_refusal_disposition_mismatch",
            build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
                healthy_member: Some(healthy_member.clone()),
                refusal_fixtures: Some(BTreeMap::from([(
                    scenario,
                    DefectiveContractPort::new(
                        min_decl.clone(),
                        DefectivePortMode::OuterRefusalWrongDisposition {
                            disposition: PreEffectPlatformPathsDisposition::PreEffectFailure,
                            capability: scenario.expected_failed_capability(),
                            action: scenario.expected_recovery_action(),
                        },
                    )
                    .into_port_arc(),
                )])),
                transient_recovery_port: Some(None),
            }),
            PlatformPathsPortContractViolation::OuterRefusalDispositionMismatch {
                scenario,
                expected_disposition: PlatformPathsDisposition::ValueRefusal,
                actual_disposition: PlatformPathsDisposition::PreEffectFailure,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-OUTER-REFUSAL-OR-TRANSIENT-RECOVERY-VIOLATION::outer_refusal_missing_opaque_member_source",
            build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
                healthy_member: Some(healthy_member.clone()),
                refusal_fixtures: Some(BTreeMap::from([(
                    scenario,
                    DefectiveContractPort::new(
                        min_decl.clone(),
                        DefectivePortMode::OuterRefusalMissingMemberSource {
                            disposition: scenario.expected_disposition().into_disposition(),
                            capability: scenario.expected_failed_capability(),
                            action: scenario.expected_recovery_action(),
                        },
                    )
                    .into_port_arc(),
                )])),
                transient_recovery_port: Some(None),
            }),
            PlatformPathsPortContractViolation::OuterRefusalMissingOpaqueMemberSource { scenario },
        ),
        (
            "BRANCH-PORT-CONTRACT-OUTER-REFUSAL-OR-TRANSIENT-RECOVERY-VIOLATION::outer_refusal_context_mismatch",
            build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
                healthy_member: Some(healthy_member.clone()),
                refusal_fixtures: Some(BTreeMap::from([(
                    scenario,
                    DefectiveContractPort::new(
                        min_decl.clone(),
                        DefectivePortMode::OuterRefusalWrongContext {
                            disposition: scenario.expected_disposition(),
                            capability: PlatformPathsFailedCapability::HolderPrincipalScope,
                            action: PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
                        },
                    )
                    .into_port_arc(),
                )])),
                transient_recovery_port: Some(None),
            }),
            PlatformPathsPortContractViolation::OuterRefusalContextMismatch {
                scenario,
                expected_capability:
                    PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
                actual_capability: PlatformPathsFailedCapability::HolderPrincipalScope,
                expected_action: PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
                actual_action: PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-OUTER-REFUSAL-OR-TRANSIENT-RECOVERY-VIOLATION::outer_refusal_attribution_mismatch",
            build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
                healthy_member: Some(healthy_member.clone()),
                refusal_fixtures: Some(BTreeMap::from([(
                    scenario,
                    DefectiveContractPort::new(
                        min_decl.clone(),
                        DefectivePortMode::OuterRefusalWrongAttribution {
                            disposition: scenario.expected_disposition(),
                            capability: scenario.expected_failed_capability(),
                            action: scenario.expected_recovery_action(),
                        },
                    )
                    .into_port_arc(),
                )])),
                transient_recovery_port: Some(None),
            }),
            PlatformPathsPortContractViolation::OuterRefusalMemberOrKeyAttributionMismatch {
                scenario,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-OUTER-REFUSAL-OR-TRANSIENT-RECOVERY-VIOLATION::outer_refusal_unexpected_single_use_recovery",
            build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
                healthy_member: Some(healthy_member.clone()),
                refusal_fixtures: Some(BTreeMap::from([(
                    scenario,
                    DefectiveContractPort::new(
                        min_decl.clone(),
                        DefectivePortMode::OuterRefusalNonEmptySingleUse {
                            disposition: scenario.expected_disposition(),
                            capability: scenario.expected_failed_capability(),
                            action: scenario.expected_recovery_action(),
                        },
                    )
                    .into_port_arc(),
                )])),
                transient_recovery_port: Some(None),
            }),
            PlatformPathsPortContractViolation::OuterRefusalUnexpectedSingleUseRecovery {
                scenario,
                count: 1_usize,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-OUTER-REFUSAL-OR-TRANSIENT-RECOVERY-VIOLATION::transient_recovery_refused",
            build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
                healthy_member: Some(healthy_member.clone()),
                refusal_fixtures: Some(BTreeMap::new()),
                transient_recovery_port: Some(Some(
                    build_platform_paths_port_substitute(
                        PlatformPathsPortSubstituteConstructorParamsOverrides {
                            declaration: Some(min_decl.clone()),
                            initial_service_state: Some(
                                PlatformPathsSubstituteServiceState::OsDirectoryApiUnavailable,
                            ),
                            ..Default::default()
                        },
                    )
                    .into_port_arc(),
                )),
            }),
            PlatformPathsPortContractViolation::TransientRecoveryRefused {
                member: PlatformPathsIdentifier::Linux,
                disposition: PlatformPathsDisposition::PreEffectFailure,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-OUTER-REFUSAL-OR-TRANSIENT-RECOVERY-VIOLATION::transient_recovery_output_invalid",
            build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
                healthy_member: Some(healthy_member),
                refusal_fixtures: Some(BTreeMap::new()),
                transient_recovery_port: Some(Some(
                    DefectiveContractPort::new(min_decl, DefectivePortMode::EmitWrongOutputForms)
                        .into_port_arc(),
                )),
            }),
            PlatformPathsPortContractViolation::TransientRecoveryOutputInvalid {
                member: PlatformPathsIdentifier::Linux,
                product_error: PlatformPathsPortProductError::DiscoveredOutputFormsMismatch,
            },
        ),
    ];

    // Act
    let actual_results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, deps, expected)| {
            let actual = poll_ready(run_platform_paths_port_contract(
                &deps,
                params,
                payload.clone(),
            ))
            .unwrap()
            .unwrap_err();
            (case_name, actual, expected)
        })
        .collect();

    // Assert
    for (case_name, actual, expected) in actual_results {
        assert_eq!(actual, expected, "case {case_name}");
    }
} // port_contract_detects_every_outer_refusal_and_transient_recovery_violation

/// Covers: SI-03, SI-05, ST-02, BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED
/// Contract: run_platform_paths_port_contract succeeds end-to-end across Linux XDG/FHS, macOS Library, Windows drive Known Folders, and Windows UNC share profiles under CompleteDeterministic (with 6 outer-refusal scenarios and 1 transient recovery) and under LiveHostEnvironment with optional empty fault fixtures.
/// Arrange: try_contract_deps_for_profile bundles for all four (member, layout_profile) pairings plus a LiveHostEnvironment bundle with empty refusal_fixtures and None transient_recovery_port.
/// Act: poll run_platform_paths_port_contract across all five configurations.
/// Assert: all four CompleteDeterministic runs return Ok for their respective members with verified_outer_refusal_scenarios == 6, verified_transient_recoveries == 1, and non-zero producer, consumer, repeatability, principal-isolation, and permission-scope counts; LiveHostEnvironment returns Ok for Linux with non-zero repeatability, principal-isolation, and permission-scope counts and 0 outer-refusal and 0 transient-recovery counts.
#[test]
fn port_contract_verifies_all_four_layout_profiles_and_live_host_mode() {
    // Arrange
    let deterministic_bundles = [
        (
            PlatformPathsIdentifier::Linux,
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
        ),
        (
            PlatformPathsIdentifier::Macos,
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
        ),
        (
            PlatformPathsIdentifier::Windows,
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
        ),
        (
            PlatformPathsIdentifier::Windows,
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
        ),
    ]
    .map(|(member, layout_profile)| {
        let deps = PlatformPathsPortSubstitute::try_contract_deps_for_profile(
            build_substitute_contract_deps_params(SubstituteContractDepsParamsOverrides {
                member: Some(member),
                layout_profile: Some(layout_profile),
                call_bounds: None,
            }),
        )
        .unwrap();
        (member, deps)
    });
    let det_params =
        build_platform_paths_port_contract_params(PlatformPathsPortContractParamsOverrides {
            verification_mode: Some(PlatformPathsPortVerificationMode::CompleteDeterministic),
            runner_params: Some(build_platform_paths_contract_runner_params(
                PlatformPathsContractRunnerParamsOverrides {
                    cases_per_combination: Some(1_u16),
                    deterministic_seed: None,
                },
            )),
        });
    let live_params =
        build_platform_paths_port_contract_params(PlatformPathsPortContractParamsOverrides {
            verification_mode: Some(PlatformPathsPortVerificationMode::LiveHostEnvironment),
            runner_params: Some(det_params.runner_params),
        });
    let payload = build_platform_paths_port_contract_payload(Default::default());
    let live_deps =
        build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
            healthy_member: None,
            refusal_fixtures: Some(BTreeMap::new()),
            transient_recovery_port: Some(None),
        });

    // Act
    let deterministic_reports: Vec<_> = deterministic_bundles
        .into_iter()
        .map(|(member, deps)| {
            let report = poll_ready(run_platform_paths_port_contract(
                &deps,
                det_params,
                payload.clone(),
            ))
            .unwrap()
            .unwrap();
            (member, report)
        })
        .collect();
    let live_report = poll_ready(run_platform_paths_port_contract(
        &live_deps,
        live_params,
        payload,
    ))
    .unwrap()
    .unwrap();

    // Assert
    assert_eq!(deterministic_reports.len(), 4_usize);
    for (member, report) in deterministic_reports {
        assert_eq!(report.member, member);
        assert_eq!(
            report.verification_mode,
            PlatformPathsPortVerificationMode::CompleteDeterministic
        );
        assert!(report.producer_report.verified_combinations >= 1_usize);
        assert!(report.producer_report.verified_samples >= 1_usize);
        assert!(report.consumer_report.accepted_samples >= 1_usize);
        assert!(report.verified_repeatability_probes >= 2_usize);
        assert!(report.verified_principal_isolation_pairs >= 2_usize);
        assert!(report.verified_permission_scope_pairs >= 2_usize);
        assert_eq!(report.verified_outer_refusal_scenarios, 6_usize);
        assert_eq!(report.verified_transient_recoveries, 1_usize);
    }
    assert_eq!(live_report.member, PlatformPathsIdentifier::Linux);
    assert_eq!(
        live_report.verification_mode,
        PlatformPathsPortVerificationMode::LiveHostEnvironment
    );
    assert!(live_report.verified_repeatability_probes >= 1_usize);
    assert!(live_report.verified_principal_isolation_pairs >= 1_usize);
    assert!(live_report.verified_permission_scope_pairs >= 1_usize);
    assert_eq!(live_report.verified_outer_refusal_scenarios, 0_usize);
    assert_eq!(live_report.verified_transient_recoveries, 0_usize);
} // port_contract_verifies_all_four_layout_profiles_and_live_host_mode
