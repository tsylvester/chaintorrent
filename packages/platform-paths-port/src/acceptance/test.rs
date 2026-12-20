//! Unit tests covering all 12 `accept_platform_paths` branches, check ordering, member-independence, and test-support surface.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpecOverrides,
    OutputFieldInheritance, PathSyntaxKind, PlatformPathsIdentifier,
    PlatformPathsInputFormsOverrides, PlatformPathsMemberDeclarationConstructorParamsOverrides,
    PlatformPathsPlanParametersConstructorParamsOverrides, PrincipalPermissionScope,
    ST02_STORE_ROOT_COUNT, StoreRootKind, StoreRootPathByteLimitConstructorParamsOverrides,
    build_host_target_spec, build_platform_paths_input_forms,
    build_platform_paths_member_declaration, build_platform_paths_output_forms,
    build_platform_paths_plan_parameters, build_store_root_path_byte_limit,
};

use super::{
    PlatformPathsAcceptanceDepsOverrides, PlatformPathsAcceptanceFn,
    PlatformPathsAcceptanceParamsOverrides, PlatformPathsAcceptancePayloadOverrides,
    PlatformPathsCompositionRefusal, accept_platform_paths, build_platform_paths_acceptance_deps,
    build_platform_paths_acceptance_params, build_platform_paths_acceptance_payload,
    mock_accept_platform_paths,
};

/// Covers: IC-05, SI-03, SI-05, ST-02, BRANCH-ACCEPT-UNADMITTED-EXECUTION-SCOPE, BRANCH-ACCEPT-UNSUPPORTED-HOLDER-PRINCIPAL-FORM, BRANCH-ACCEPT-PLAN-PATH-SYNTAX-MISMATCH, BRANCH-ACCEPT-HOST-TARGET-PATH-SYNTAX-MISMATCH, BRANCH-ACCEPT-UNSUPPORTED-PLAN-ARCHITECTURE, BRANCH-ACCEPT-UNSUPPORTED-HOST-TARGET-ARCHITECTURE, BRANCH-ACCEPT-HOST-TARGET-ARCHITECTURE-MISMATCH, BRANCH-ACCEPT-UNSUPPORTED-PLAN-PERMISSION-SCOPE, BRANCH-ACCEPT-UNSUPPORTED-HOST-TARGET-PERMISSION-SCOPE, BRANCH-ACCEPT-HOST-TARGET-PERMISSION-SCOPE-MISMATCH, BRANCH-ACCEPT-PATH-BYTE-LIMIT-EXCEEDS-MEMBER-MAXIMUM
/// Contract: accept_platform_paths evaluates all 11 refusal branches in documented precedence order and returns the exact PlatformPathsCompositionRefusal for each incompatible execution scope, holder principal, path syntax, architecture, permission scope, and path-byte ceiling.
/// Arrange: an 11-row case table pairing each refusal branch tag and case name with direct builder fixtures carrying only that case's overrides (including precedence traps) and its exact expected PlatformPathsCompositionRefusal.
/// Act: invoke accept_platform_paths(&deps, params, payload) once per table row.
/// Assert: every row returns Err equal to its exact expected PlatformPathsCompositionRefusal, naming the case and branch tag on mismatch.
#[test]
fn accept_platform_paths_refuses_incompatible_compositions() {
    // Arrange
    let deps = build_platform_paths_acceptance_deps(PlatformPathsAcceptanceDepsOverrides {});
    let cases = [
        (
            "unadmitted_execution_scope_precedes_principal_check",
            "BRANCH-ACCEPT-UNADMITTED-EXECUTION-SCOPE",
            build_platform_paths_acceptance_params(PlatformPathsAcceptanceParamsOverrides {
                declaration: Some(build_platform_paths_member_declaration(
                    PlatformPathsMemberDeclarationConstructorParamsOverrides {
                        member: Some(PlatformPathsIdentifier::Linux),
                        accepted_principal_forms: Some(BTreeSet::from([
                            PrincipalIdFormDescriptor::EvmBytes20,
                        ])),
                        admitted_execution_scopes: Some(BTreeSet::from([
                            ExecutionIdempotencyScopeKind::StageExecution,
                        ])),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_platform_paths_acceptance_payload(PlatformPathsAcceptancePayloadOverrides {
                execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                input_forms: Some(build_platform_paths_input_forms(
                    PlatformPathsInputFormsOverrides {
                        holder_principal: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..Default::default()
                    },
                )),
            }),
            PlatformPathsCompositionRefusal::UnadmittedExecutionScope {
                member: PlatformPathsIdentifier::Linux,
                execution_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
            },
        ),
        (
            "unsupported_holder_principal_form_precedes_plan_path_syntax_check",
            "BRANCH-ACCEPT-UNSUPPORTED-HOLDER-PRINCIPAL-FORM",
            build_platform_paths_acceptance_params(PlatformPathsAcceptanceParamsOverrides {
                declaration: Some(build_platform_paths_member_declaration(
                    PlatformPathsMemberDeclarationConstructorParamsOverrides {
                        member: Some(PlatformPathsIdentifier::Macos),
                        accepted_principal_forms: Some(BTreeSet::from([
                            PrincipalIdFormDescriptor::EvmBytes20,
                        ])),
                        ..Default::default()
                    },
                )),
                plan_parameters: Some(build_platform_paths_plan_parameters(
                    PlatformPathsPlanParametersConstructorParamsOverrides {
                        target_path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                        ..Default::default()
                    },
                )),
            }),
            build_platform_paths_acceptance_payload(PlatformPathsAcceptancePayloadOverrides {
                input_forms: Some(build_platform_paths_input_forms(
                    PlatformPathsInputFormsOverrides {
                        holder_principal: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            PlatformPathsCompositionRefusal::UnsupportedHolderPrincipalForm {
                member: PlatformPathsIdentifier::Macos,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "plan_path_syntax_mismatch",
            "BRANCH-ACCEPT-PLAN-PATH-SYNTAX-MISMATCH",
            build_platform_paths_acceptance_params(PlatformPathsAcceptanceParamsOverrides {
                declaration: Some(build_platform_paths_member_declaration(
                    PlatformPathsMemberDeclarationConstructorParamsOverrides {
                        member: Some(PlatformPathsIdentifier::Windows),
                        path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                        ..Default::default()
                    },
                )),
                plan_parameters: Some(build_platform_paths_plan_parameters(
                    PlatformPathsPlanParametersConstructorParamsOverrides {
                        target_path_syntax: Some(PathSyntaxKind::PosixAbsolute),
                        ..Default::default()
                    },
                )),
            }),
            build_platform_paths_acceptance_payload(
                PlatformPathsAcceptancePayloadOverrides::default(),
            ),
            PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch {
                member: PlatformPathsIdentifier::Windows,
                declared_path_syntax: PathSyntaxKind::WindowsAbsolute,
                planned_path_syntax: PathSyntaxKind::PosixAbsolute,
            },
        ),
        (
            "host_target_path_syntax_mismatch",
            "BRANCH-ACCEPT-HOST-TARGET-PATH-SYNTAX-MISMATCH",
            build_platform_paths_acceptance_params(
                PlatformPathsAcceptanceParamsOverrides::default(),
            ),
            build_platform_paths_acceptance_payload(PlatformPathsAcceptancePayloadOverrides {
                input_forms: Some(build_platform_paths_input_forms(
                    PlatformPathsInputFormsOverrides {
                        host_target: Some(HostTargetFormDescriptor::WindowsAbsolute(
                            build_host_target_spec(HostTargetSpecOverrides::default()),
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            PlatformPathsCompositionRefusal::HostTargetPathSyntaxMismatch {
                member: PlatformPathsIdentifier::Linux,
                expected_path_syntax: PathSyntaxKind::PosixAbsolute,
                received_path_syntax: PathSyntaxKind::WindowsAbsolute,
            },
        ),
        (
            "unsupported_plan_architecture",
            "BRANCH-ACCEPT-UNSUPPORTED-PLAN-ARCHITECTURE",
            build_platform_paths_acceptance_params(PlatformPathsAcceptanceParamsOverrides {
                declaration: Some(build_platform_paths_member_declaration(
                    PlatformPathsMemberDeclarationConstructorParamsOverrides {
                        supported_architectures: Some(BTreeSet::from([
                            HostArchitectureIdentifier::X86_64,
                        ])),
                        ..Default::default()
                    },
                )),
                plan_parameters: Some(build_platform_paths_plan_parameters(
                    PlatformPathsPlanParametersConstructorParamsOverrides {
                        target_architecture: Some(HostArchitectureIdentifier::Aarch64),
                        ..Default::default()
                    },
                )),
            }),
            build_platform_paths_acceptance_payload(
                PlatformPathsAcceptancePayloadOverrides::default(),
            ),
            PlatformPathsCompositionRefusal::UnsupportedPlanArchitecture {
                member: PlatformPathsIdentifier::Linux,
                planned_architecture: HostArchitectureIdentifier::Aarch64,
            },
        ),
        (
            "unsupported_host_target_architecture",
            "BRANCH-ACCEPT-UNSUPPORTED-HOST-TARGET-ARCHITECTURE",
            build_platform_paths_acceptance_params(PlatformPathsAcceptanceParamsOverrides {
                declaration: Some(build_platform_paths_member_declaration(
                    PlatformPathsMemberDeclarationConstructorParamsOverrides {
                        member: Some(PlatformPathsIdentifier::Macos),
                        supported_architectures: Some(BTreeSet::from([
                            HostArchitectureIdentifier::Aarch64,
                        ])),
                        ..Default::default()
                    },
                )),
                plan_parameters: Some(build_platform_paths_plan_parameters(
                    PlatformPathsPlanParametersConstructorParamsOverrides {
                        target_architecture: Some(HostArchitectureIdentifier::Aarch64),
                        ..Default::default()
                    },
                )),
            }),
            build_platform_paths_acceptance_payload(PlatformPathsAcceptancePayloadOverrides {
                input_forms: Some(build_platform_paths_input_forms(
                    PlatformPathsInputFormsOverrides {
                        host_target: Some(HostTargetFormDescriptor::PosixAbsolute(
                            build_host_target_spec(HostTargetSpecOverrides {
                                architecture: Some(HostArchitectureIdentifier::X86_64),
                                ..Default::default()
                            }),
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            PlatformPathsCompositionRefusal::UnsupportedHostTargetArchitecture {
                member: PlatformPathsIdentifier::Macos,
                received_architecture: HostArchitectureIdentifier::X86_64,
            },
        ),
        (
            "host_target_architecture_mismatch",
            "BRANCH-ACCEPT-HOST-TARGET-ARCHITECTURE-MISMATCH",
            build_platform_paths_acceptance_params(
                PlatformPathsAcceptanceParamsOverrides::default(),
            ),
            build_platform_paths_acceptance_payload(PlatformPathsAcceptancePayloadOverrides {
                input_forms: Some(build_platform_paths_input_forms(
                    PlatformPathsInputFormsOverrides {
                        host_target: Some(HostTargetFormDescriptor::PosixAbsolute(
                            build_host_target_spec(HostTargetSpecOverrides {
                                architecture: Some(HostArchitectureIdentifier::Aarch64),
                                ..Default::default()
                            }),
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            PlatformPathsCompositionRefusal::HostTargetArchitectureMismatch {
                member: PlatformPathsIdentifier::Linux,
                planned_architecture: HostArchitectureIdentifier::X86_64,
                received_architecture: HostArchitectureIdentifier::Aarch64,
            },
        ),
        (
            "unsupported_plan_permission_scope",
            "BRANCH-ACCEPT-UNSUPPORTED-PLAN-PERMISSION-SCOPE",
            build_platform_paths_acceptance_params(PlatformPathsAcceptanceParamsOverrides {
                declaration: Some(build_platform_paths_member_declaration(
                    PlatformPathsMemberDeclarationConstructorParamsOverrides {
                        supported_permission_scopes: Some(BTreeSet::from([
                            PrincipalPermissionScope::HolderUserExclusive,
                        ])),
                        ..Default::default()
                    },
                )),
                plan_parameters: Some(build_platform_paths_plan_parameters(
                    PlatformPathsPlanParametersConstructorParamsOverrides {
                        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
                        ..Default::default()
                    },
                )),
            }),
            build_platform_paths_acceptance_payload(
                PlatformPathsAcceptancePayloadOverrides::default(),
            ),
            PlatformPathsCompositionRefusal::UnsupportedPlanPermissionScope {
                member: PlatformPathsIdentifier::Linux,
                planned_permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
            },
        ),
        (
            "unsupported_host_target_permission_scope",
            "BRANCH-ACCEPT-UNSUPPORTED-HOST-TARGET-PERMISSION-SCOPE",
            build_platform_paths_acceptance_params(PlatformPathsAcceptanceParamsOverrides {
                declaration: Some(build_platform_paths_member_declaration(
                    PlatformPathsMemberDeclarationConstructorParamsOverrides {
                        member: Some(PlatformPathsIdentifier::Windows),
                        path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                        supported_permission_scopes: Some(BTreeSet::from([
                            PrincipalPermissionScope::ServicePrincipalExclusive,
                        ])),
                        ..Default::default()
                    },
                )),
                plan_parameters: Some(build_platform_paths_plan_parameters(
                    PlatformPathsPlanParametersConstructorParamsOverrides {
                        target_path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
                        ..Default::default()
                    },
                )),
            }),
            build_platform_paths_acceptance_payload(PlatformPathsAcceptancePayloadOverrides {
                input_forms: Some(build_platform_paths_input_forms(
                    PlatformPathsInputFormsOverrides {
                        host_target: Some(HostTargetFormDescriptor::WindowsAbsolute(
                            build_host_target_spec(HostTargetSpecOverrides {
                                permission_scope: Some(
                                    PrincipalPermissionScope::HolderUserExclusive,
                                ),
                                ..Default::default()
                            }),
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            PlatformPathsCompositionRefusal::UnsupportedHostTargetPermissionScope {
                member: PlatformPathsIdentifier::Windows,
                received_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            },
        ),
        (
            "host_target_permission_scope_mismatch",
            "BRANCH-ACCEPT-HOST-TARGET-PERMISSION-SCOPE-MISMATCH",
            build_platform_paths_acceptance_params(
                PlatformPathsAcceptanceParamsOverrides::default(),
            ),
            build_platform_paths_acceptance_payload(PlatformPathsAcceptancePayloadOverrides {
                input_forms: Some(build_platform_paths_input_forms(
                    PlatformPathsInputFormsOverrides {
                        host_target: Some(HostTargetFormDescriptor::PosixAbsolute(
                            build_host_target_spec(HostTargetSpecOverrides {
                                permission_scope: Some(
                                    PrincipalPermissionScope::ServicePrincipalExclusive,
                                ),
                                ..Default::default()
                            }),
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            PlatformPathsCompositionRefusal::HostTargetPermissionScopeMismatch {
                member: PlatformPathsIdentifier::Linux,
                planned_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                received_permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
            },
        ),
        (
            "path_byte_limit_exceeds_member_maximum",
            "BRANCH-ACCEPT-PATH-BYTE-LIMIT-EXCEEDS-MEMBER-MAXIMUM",
            build_platform_paths_acceptance_params(PlatformPathsAcceptanceParamsOverrides {
                declaration: Some(build_platform_paths_member_declaration(
                    PlatformPathsMemberDeclarationConstructorParamsOverrides {
                        member: Some(PlatformPathsIdentifier::Windows),
                        path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                        max_supported_path_bytes: Some(260),
                        ..Default::default()
                    },
                )),
                plan_parameters: Some(build_platform_paths_plan_parameters(
                    PlatformPathsPlanParametersConstructorParamsOverrides {
                        target_path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                        max_path_bytes: Some(261),
                        ..Default::default()
                    },
                )),
            }),
            build_platform_paths_acceptance_payload(PlatformPathsAcceptancePayloadOverrides {
                input_forms: Some(build_platform_paths_input_forms(
                    PlatformPathsInputFormsOverrides {
                        host_target: Some(HostTargetFormDescriptor::WindowsAbsolute(
                            build_host_target_spec(HostTargetSpecOverrides::default()),
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum {
                member: PlatformPathsIdentifier::Windows,
                requested_limit: build_store_root_path_byte_limit(
                    StoreRootPathByteLimitConstructorParamsOverrides {
                        max_path_bytes: Some(261),
                    },
                ),
                member_max_limit: build_store_root_path_byte_limit(
                    StoreRootPathByteLimitConstructorParamsOverrides {
                        max_path_bytes: Some(260),
                    },
                ),
            },
        ),
    ];

    // Act & Assert
    for (case_name, branch_tag, params, payload, expected_refusal) in cases {
        // Act
        let result = accept_platform_paths(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(expected_refusal),
            "case `{case_name}` ({branch_tag})"
        );
    }
} // accept_platform_paths_refuses_incompatible_compositions

/// Covers: IC-05, SI-03, SI-05, ST-02, BRANCH-ACCEPT-VALID-COMPUTE-SIX-STORE-ROOT-OUTPUT-FORMS
/// Contract: default builder inputs satisfy accept_platform_paths and produce the exact six ST-02 store-root output forms and 18 inheritance entries matching mock_accept_platform_paths.
/// Arrange: default PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, and PlatformPathsAcceptancePayload via builders alongside function pointer bindings.
/// Act: invoke accept_platform_paths and mock_accept_platform_paths via PlatformPathsAcceptanceFn.
/// Assert: both return Ok equal to build_platform_paths_output_forms(Default::default()) with 6 store roots and 18 inheritances.
#[test]
fn accept_platform_paths_admits_default_builders_and_matches_function_mock() {
    // Arrange
    let deps = build_platform_paths_acceptance_deps(PlatformPathsAcceptanceDepsOverrides {});
    let params =
        build_platform_paths_acceptance_params(PlatformPathsAcceptanceParamsOverrides::default());
    let payload =
        build_platform_paths_acceptance_payload(PlatformPathsAcceptancePayloadOverrides::default());
    let accept_fn: PlatformPathsAcceptanceFn = accept_platform_paths;
    let mock_fn: PlatformPathsAcceptanceFn = mock_accept_platform_paths;
    let expected_output = build_platform_paths_output_forms(Default::default());

    // Act
    let accepted = accept_fn(&deps, params.clone(), payload).unwrap();
    let mocked = mock_fn(&deps, params, payload).unwrap();

    // Assert
    assert_eq!(accepted, expected_output);
    assert_eq!(mocked, expected_output);
    assert_eq!(accepted.store_roots().len(), ST02_STORE_ROOT_COUNT);
    assert_eq!(accepted.inheritance().len(), 18);
} // accept_platform_paths_admits_default_builders_and_matches_function_mock

/// Covers: IC-05, SI-03, SI-05, ST-02, BRANCH-ACCEPT-VALID-COMPUTE-SIX-STORE-ROOT-OUTPUT-FORMS
/// Contract: accept_platform_paths admits boundary path_byte_limit == max_supported_path_bytes and derives uniform WindowsAbsolute, ServicePrincipalExclusive, ProtocolBytes64 output forms across all six ST-02 store roots without matching on PlatformPathsIdentifier.
/// Arrange: declarations for Linux, Macos, and Windows carrying identical WindowsAbsolute, Aarch64, ServicePrincipalExclusive, ProtocolBytes64, InnerFamilyCall, and 260-byte capabilities alongside a matching 260-byte stage plan and payload.
/// Act: invoke accept_platform_paths once per member identifier in PlatformPathsIdentifier::ALL.
/// Assert: every member succeeds with identical PlatformPathsOutputForms binding ProtocolBytes64, all six ST-02 roots carrying WindowsAbsolute, ServicePrincipalExclusive, and 260 bytes, and complete 18-entry OutputFieldInheritance.
#[test]
fn accept_platform_paths_admits_boundary_ceiling_and_is_member_independent() {
    // Arrange
    let deps = build_platform_paths_acceptance_deps(PlatformPathsAcceptanceDepsOverrides {});
    let plan_parameters = build_platform_paths_plan_parameters(
        PlatformPathsPlanParametersConstructorParamsOverrides {
            target_path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            target_architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
            max_path_bytes: Some(260),
        },
    );
    let payload =
        build_platform_paths_acceptance_payload(PlatformPathsAcceptancePayloadOverrides {
            execution_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            input_forms: Some(build_platform_paths_input_forms(
                PlatformPathsInputFormsOverrides {
                    holder_principal: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    host_target: Some(HostTargetFormDescriptor::WindowsAbsolute(
                        build_host_target_spec(HostTargetSpecOverrides {
                            architecture: Some(HostArchitectureIdentifier::Aarch64),
                            permission_scope: Some(
                                PrincipalPermissionScope::ServicePrincipalExclusive,
                            ),
                        }),
                    )),
                },
            )),
        });
    let expected_inheritances = OutputFieldInheritance::all_store_root_inheritances();

    // Act
    let outputs: Vec<_> = PlatformPathsIdentifier::ALL
        .into_iter()
        .map(|member| {
            let declaration = build_platform_paths_member_declaration(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    member: Some(member),
                    path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                    accepted_principal_forms: Some(BTreeSet::from([
                        PrincipalIdFormDescriptor::ProtocolBytes64,
                    ])),
                    supported_architectures: Some(BTreeSet::from([
                        HostArchitectureIdentifier::Aarch64,
                    ])),
                    supported_permission_scopes: Some(BTreeSet::from([
                        PrincipalPermissionScope::ServicePrincipalExclusive,
                    ])),
                    max_supported_path_bytes: Some(260),
                    admitted_execution_scopes: Some(BTreeSet::from([
                        ExecutionIdempotencyScopeKind::InnerFamilyCall,
                    ])),
                    ..Default::default()
                },
            );
            let params =
                build_platform_paths_acceptance_params(PlatformPathsAcceptanceParamsOverrides {
                    declaration: Some(declaration),
                    plan_parameters: Some(plan_parameters),
                });
            accept_platform_paths(&deps, params, payload).unwrap()
        })
        .collect();

    // Assert
    assert_eq!(outputs.len(), 3);
    assert_eq!(outputs[0], outputs[1]);
    assert_eq!(outputs[1], outputs[2]);
    let output = &outputs[0];
    assert_eq!(
        output.holder_principal(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(output.store_roots().len(), ST02_STORE_ROOT_COUNT);
    for kind in StoreRootKind::ALL {
        let descriptor = output.store_root(kind);
        assert_eq!(descriptor.store_root_kind(), kind);
        assert_eq!(descriptor.path_syntax(), PathSyntaxKind::WindowsAbsolute);
        assert_eq!(
            descriptor.permission_scope(),
            PrincipalPermissionScope::ServicePrincipalExclusive
        );
        assert_eq!(descriptor.max_path_bytes(), 260);
    }
    assert_eq!(output.inheritance(), &expected_inheritances);
} // accept_platform_paths_admits_boundary_ceiling_and_is_member_independent
