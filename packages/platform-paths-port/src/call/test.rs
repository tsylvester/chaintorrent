//! Unit tests covering canonical `Ord`, `PlatformPathsRegisteredMember`, `PlatformPathsCallDeps`, `PlatformPathsCallParams`, `PlatformPathsCallPayload`, and builders for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as _;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};

use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec, PathSyntaxKind,
    PlatformPathsIdentifier, PlatformPathsMemberDeclarationConstructorParamsOverrides,
    PlatformPathsPlanParametersConstructorParamsOverrides, PrincipalPermissionScope,
    build_platform_paths_member_declaration, build_platform_paths_plan_parameters,
};
use crate::port::{
    HostTargetProductConstructorParamsOverrides, IPlatformPathsPort, PlatformPathsCallFuture,
    PlatformPathsDiscoveryInputOverrides, PlatformPathsInvocationEnvelope,
    build_discovered_platform_paths, build_host_target_product,
    build_platform_paths_discovery_input,
};

use super::test_harness::{
    TestPlatformPathsPort, TestPortBehavior, assert_send, assert_send_sync_static, poll_ready,
};
use super::{
    EmptyPlatformPathsCallDepsParams, EmptyPlatformPathsCallDepsParamsOverrides,
    PlatformPathsCallDeps, PlatformPathsCallDepsConstructorParams,
    PlatformPathsCallDepsConstructorParamsOverrides, PlatformPathsCallDepsError,
    PlatformPathsCallFn, PlatformPathsCallParams, PlatformPathsCallParamsOverrides,
    PlatformPathsCallPayload, PlatformPathsCallPayloadOverrides, PlatformPathsConsumerContractFn,
    PlatformPathsConsumerContractFuture, PlatformPathsContractRunnerDepsOverrides,
    PlatformPathsContractRunnerParamsOverrides, PlatformPathsContractRunnerPayloadOverrides,
    PlatformPathsProducerContractFn, PlatformPathsProducerContractFuture,
    PlatformPathsRegisteredMember, SinglePlatformPathsMemberDepsParams,
    SinglePlatformPathsMemberDepsParamsOverrides, ValidatedPlatformPathsRegisteredMemberParams,
    ValidatedPlatformPathsRegisteredMemberParamsOverrides,
    build_empty_platform_paths_call_deps_params, build_platform_paths_call_deps,
    build_platform_paths_call_deps_constructor_params, build_platform_paths_call_params,
    build_platform_paths_call_payload, build_platform_paths_consumer_contract_report,
    build_platform_paths_contract_runner_deps, build_platform_paths_contract_runner_params,
    build_platform_paths_contract_runner_payload, build_platform_paths_producer_contract_report,
    build_platform_paths_registered_member, build_single_platform_paths_member_deps_params,
    build_validated_platform_paths_registered_member_params, call_platform_paths,
    mock_call_platform_paths, mock_run_platform_paths_consumer_contract,
    mock_run_platform_paths_producer_contract, run_platform_paths_consumer_contract,
    run_platform_paths_producer_contract,
};

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-CALL-TYPES-ORDER
/// Contract: EmptyPlatformPathsCallDepsParams, PlatformPathsCallParams, PlatformPathsCallPayload, and PlatformPathsCallDepsError implement deterministic total Ord in declaration field order.
/// Arrange: equal and single-field-differing instances of EmptyPlatformPathsCallDepsParams, PlatformPathsCallParams, PlatformPathsCallPayload, and PlatformPathsCallDepsError.
/// Act: compare pairs with Ord::cmp and insert into BTreeSet.
/// Assert: equal values compare Equal, single-field differences order in declaration order, and BTreeSet iteration follows ascending order.
#[test]
fn call_types_follow_canonical_declaration_order() {
    // Arrange
    let empty_a = build_empty_platform_paths_call_deps_params(
        EmptyPlatformPathsCallDepsParamsOverrides::default(),
    );
    let empty_b = EmptyPlatformPathsCallDepsParams {};

    let params_linux_512 = build_platform_paths_call_params(PlatformPathsCallParamsOverrides {
        identifier: Some(PlatformPathsIdentifier::Linux),
        plan_parameters: Some(build_platform_paths_plan_parameters(
            PlatformPathsPlanParametersConstructorParamsOverrides {
                max_path_bytes: Some(512_u16),
                ..Default::default()
            },
        )),
    });
    let params_linux_1024 = build_platform_paths_call_params(PlatformPathsCallParamsOverrides {
        identifier: Some(PlatformPathsIdentifier::Linux),
        plan_parameters: Some(build_platform_paths_plan_parameters(
            PlatformPathsPlanParametersConstructorParamsOverrides {
                max_path_bytes: Some(1_024_u16),
                ..Default::default()
            },
        )),
    });
    let params_windows = build_platform_paths_call_params(PlatformPathsCallParamsOverrides {
        identifier: Some(PlatformPathsIdentifier::Windows),
        plan_parameters: Some(params_linux_512.plan_parameters),
    });

    let key_stage = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..Default::default()
        },
    );
    let key_inner = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..Default::default()
        },
    );
    let payload_a = build_platform_paths_call_payload(PlatformPathsCallPayloadOverrides {
        execution_key: Some(key_stage),
        envelope: None,
    });
    let payload_b = build_platform_paths_call_payload(PlatformPathsCallPayloadOverrides {
        execution_key: Some(key_inner),
        envelope: Some(payload_a.envelope.clone()),
    });
    let payload_c = build_platform_paths_call_payload(PlatformPathsCallPayloadOverrides {
        execution_key: Some(key_stage),
        envelope: Some(PlatformPathsInvocationEnvelope::Fresh(
            build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
                holder_principal: None,
                host_target: Some(build_host_target_product(
                    HostTargetProductConstructorParamsOverrides {
                        form_descriptor: Some(HostTargetFormDescriptor::WindowsAbsolute(
                            HostTargetSpec {
                                architecture: HostArchitectureIdentifier::X86_64,
                                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                            },
                        )),
                        view: None,
                    },
                )),
            }),
        )),
    });

    let err_a = PlatformPathsCallDepsError::MemberDeclarationIdentifierMismatch {
        map_key: PlatformPathsIdentifier::Linux,
        declared_member: PlatformPathsIdentifier::Macos,
    };
    let err_b = PlatformPathsCallDepsError::MemberDeclarationIdentifierMismatch {
        map_key: PlatformPathsIdentifier::Linux,
        declared_member: PlatformPathsIdentifier::Windows,
    };
    let err_c = PlatformPathsCallDepsError::MemberDeclarationIdentifierMismatch {
        map_key: PlatformPathsIdentifier::Macos,
        declared_member: PlatformPathsIdentifier::Linux,
    };

    // Act
    let params_set: BTreeSet<PlatformPathsCallParams> =
        [params_windows, params_linux_1024, params_linux_512]
            .into_iter()
            .collect();
    let payload_set: BTreeSet<PlatformPathsCallPayload> =
        [payload_b.clone(), payload_c.clone(), payload_a.clone()]
            .into_iter()
            .collect();
    let err_set: BTreeSet<PlatformPathsCallDepsError> = [err_c, err_b, err_a].into_iter().collect();

    // Assert
    assert_eq!(empty_a.cmp(&empty_b), std::cmp::Ordering::Equal);
    assert_eq!(
        params_set.into_iter().collect::<Vec<_>>(),
        vec![params_linux_512, params_linux_1024, params_windows]
    );
    assert_eq!(
        payload_set.into_iter().collect::<Vec<_>>(),
        vec![payload_a, payload_c, payload_b]
    );
    assert_eq!(
        err_set.into_iter().collect::<Vec<_>>(),
        vec![err_a, err_b, err_c]
    );
    assert_send_sync_static::<PlatformPathsCallDepsError>();
} // call_types_follow_canonical_declaration_order

/// Covers: SI-03@v2, BRANCH-REGISTERED-MEMBER-CONSTRUCT-AND-INSPECT
/// Contract: PlatformPathsRegisteredMember::from_validated stores declaration and Arc<dyn IPlatformPathsPort>, projects member/declaration/port/port_arc, and renders metadata-only Debug.
/// Arrange: a macOS member declaration and an Arc<dyn IPlatformPathsPort> test port without Debug.
/// Act: construct PlatformPathsRegisteredMember via from_validated and inspect accessors and Debug output.
/// Assert: member() equals Macos, declaration() matches, port_arc() points to the same Arc, and Debug renders member and declaration metadata.
#[test]
fn registered_member_constructs_and_renders_metadata_only_debug() {
    // Arrange
    let declaration = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Macos),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            ..Default::default()
        },
    );
    let port: Arc<dyn IPlatformPathsPort> = Arc::new(TestPlatformPathsPort::new(
        declaration.clone(),
        TestPortBehavior::Compliant,
    ));
    let params = build_validated_platform_paths_registered_member_params(
        Arc::clone(&port),
        ValidatedPlatformPathsRegisteredMemberParamsOverrides {
            declaration: Some(declaration.clone()),
        },
    );

    // Act
    let registered = PlatformPathsRegisteredMember::from_validated(
        ValidatedPlatformPathsRegisteredMemberParams {
            declaration: params.declaration,
            port: params.port,
        },
    );
    let debug_text = format!("{registered:?}");

    // Assert
    assert_eq!(registered.member(), PlatformPathsIdentifier::Macos);
    assert_eq!(registered.declaration(), &declaration);
    assert!(Arc::ptr_eq(registered.port_arc(), &port));
    assert!(std::ptr::addr_eq(registered.port(), Arc::as_ptr(&port)));
    assert!(debug_text.contains("PlatformPathsRegisteredMember"));
    assert!(debug_text.contains("Macos"));
} // registered_member_constructs_and_renders_metadata_only_debug

/// Covers: SI-03@v2, BRANCH-CALL-DEPS-INFALLIBLE-WIRING, BRANCH-CALL-DEPS-TRY-NEW-VALID
/// Contract: PlatformPathsCallDeps supports infallible from_empty/from_single_member/with_registered_member and fallible try_new over valid aligned maps with ordered accessors and metadata-only Debug.
/// Arrange: Linux and Windows PlatformPathsRegisteredMember values and an aligned BTreeMap.
/// Act: construct PlatformPathsCallDeps via from_empty, from_single_member, with_registered_member, and try_new, and inspect accessors and Debug output.
/// Assert: empty deps is_empty()/len()==0, wired deps expose ascending registered_identifiers, exact get_member lookups, len()==2, try_new succeeds, and Debug renders metadata cleanly.
#[test]
fn call_deps_infallible_wiring_and_try_new_valid_preserve_alignment()
-> Result<(), PlatformPathsCallDepsError> {
    // Arrange
    let linux_decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Linux),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            ..Default::default()
        },
    );
    let win_decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Windows),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            ..Default::default()
        },
    );
    let linux_port: Arc<dyn IPlatformPathsPort> = Arc::new(TestPlatformPathsPort::new(
        linux_decl.clone(),
        TestPortBehavior::Compliant,
    ));
    let win_port: Arc<dyn IPlatformPathsPort> = Arc::new(TestPlatformPathsPort::new(
        win_decl.clone(),
        TestPortBehavior::Compliant,
    ));
    let linux_member = build_platform_paths_registered_member(
        linux_port,
        ValidatedPlatformPathsRegisteredMemberParamsOverrides {
            declaration: Some(linux_decl.clone()),
        },
    );
    let win_member = build_platform_paths_registered_member(
        win_port,
        ValidatedPlatformPathsRegisteredMemberParamsOverrides {
            declaration: Some(win_decl.clone()),
        },
    );

    // Act
    let empty_deps = PlatformPathsCallDeps::from_empty(EmptyPlatformPathsCallDepsParams {});
    let empty_try = PlatformPathsCallDeps::try_new(
        build_platform_paths_call_deps_constructor_params(Default::default()),
    )?;
    let wired = PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
        registered: win_member.clone(),
    })
    .with_registered_member(SinglePlatformPathsMemberDepsParams {
        registered: linux_member.clone(),
    });
    let mut aligned_map = BTreeMap::new();
    aligned_map.insert(PlatformPathsIdentifier::Linux, linux_member);
    aligned_map.insert(PlatformPathsIdentifier::Windows, win_member);
    let validated = PlatformPathsCallDeps::try_new(PlatformPathsCallDepsConstructorParams {
        members: aligned_map,
    })?;
    let debug_text = format!("{wired:?}");

    // Assert
    assert!(empty_deps.is_empty());
    assert_eq!(empty_deps.len(), 0_usize);
    assert!(empty_try.is_empty());
    assert!(!wired.is_empty());
    assert_eq!(wired.len(), 2_usize);
    assert_eq!(wired.members().len(), 2_usize);
    assert_eq!(
        wired
            .registered_identifiers()
            .into_iter()
            .collect::<Vec<_>>(),
        vec![
            PlatformPathsIdentifier::Linux,
            PlatformPathsIdentifier::Windows,
        ]
    );
    assert_eq!(
        wired
            .get_member(PlatformPathsIdentifier::Linux)
            .map(PlatformPathsRegisteredMember::declaration),
        Some(&linux_decl)
    );
    assert_eq!(
        wired
            .get_member(PlatformPathsIdentifier::Windows)
            .map(PlatformPathsRegisteredMember::declaration),
        Some(&win_decl)
    );
    assert!(wired.get_member(PlatformPathsIdentifier::Macos).is_none());
    assert_eq!(
        validated.registered_identifiers(),
        wired.registered_identifiers()
    );
    assert!(debug_text.contains("PlatformPathsCallDeps"));
    assert!(debug_text.contains("Linux"));
    assert!(debug_text.contains("Windows"));
    Ok(())
} // call_deps_infallible_wiring_and_try_new_valid_preserve_alignment

/// Covers: SI-03@v2, BRANCH-CALL-DEPS-TRY-NEW-KEY-MISMATCH
/// Contract: PlatformPathsCallDeps::try_new refuses misaligned map keys in ascending BTreeMap key order, formatting canonical identifier names in Display with None Error::source.
/// Arrange: a BTreeMap with two misaligned entries keyed at Linux (declaring Windows) and Macos (declaring Linux).
/// Act: invoke PlatformPathsCallDeps::try_new and inspect Display and Error::source on the returned error.
/// Assert: returns Err(MemberDeclarationIdentifierMismatch { map_key: Linux, declared_member: Windows }), Display contains "linux" and "windows", and Error::source() is None.
#[test]
fn call_deps_try_new_refuses_lowest_ordered_key_mismatch() {
    // Arrange
    let win_decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Windows),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            ..Default::default()
        },
    );
    let linux_decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Linux),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            ..Default::default()
        },
    );
    let win_member = build_platform_paths_registered_member(
        Arc::new(TestPlatformPathsPort::new(
            win_decl.clone(),
            TestPortBehavior::Compliant,
        )),
        ValidatedPlatformPathsRegisteredMemberParamsOverrides {
            declaration: Some(win_decl),
        },
    );
    let linux_member = build_platform_paths_registered_member(
        Arc::new(TestPlatformPathsPort::new(
            linux_decl.clone(),
            TestPortBehavior::Compliant,
        )),
        ValidatedPlatformPathsRegisteredMemberParamsOverrides {
            declaration: Some(linux_decl),
        },
    );
    let mut bad_map = BTreeMap::new();
    bad_map.insert(PlatformPathsIdentifier::Macos, linux_member);
    bad_map.insert(PlatformPathsIdentifier::Linux, win_member);

    // Act
    let result =
        PlatformPathsCallDeps::try_new(PlatformPathsCallDepsConstructorParams { members: bad_map });

    // Assert
    let Err(err) = result else {
        assert!(result.is_err());
        return;
    };
    assert_eq!(
        err,
        PlatformPathsCallDepsError::MemberDeclarationIdentifierMismatch {
            map_key: PlatformPathsIdentifier::Linux,
            declared_member: PlatformPathsIdentifier::Windows,
        }
    );
    let rendered = err.to_string();
    assert!(rendered.contains("linux"));
    assert!(rendered.contains("windows"));
    assert!(!rendered.contains("Linux"));
    assert!(!rendered.contains("Windows"));
    assert!(err.source().is_none());
} // call_deps_try_new_refuses_lowest_ordered_key_mismatch

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2, BRANCH-CALL-PARAMS-AND-PAYLOAD-PROJECTION
/// Contract: PlatformPathsCallParams::to_port_params and PlatformPathsCallPayload helpers project exact port params, execution scope, discovery input, input forms, and owned port payload.
/// Arrange: a PlatformPathsCallParams and PlatformPathsCallPayload carrying SagaFinalizer execution scope and Fresh discovery input.
/// Act: invoke to_port_params, execution_scope_kind, input, input_forms, and into_port_payload.
/// Assert: every projected value matches the original plan_parameters, execution_key, and envelope without cloning loss.
#[test]
fn call_params_and_payload_project_port_inputs() {
    // Arrange
    let params = build_platform_paths_call_params(PlatformPathsCallParamsOverrides {
        identifier: Some(PlatformPathsIdentifier::Linux),
        plan_parameters: None,
    });
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        },
    );
    let discovery_input = build_platform_paths_discovery_input(Default::default());
    let expected_forms = discovery_input.input_forms();
    let payload = PlatformPathsCallPayload {
        execution_key: key,
        envelope: PlatformPathsInvocationEnvelope::Fresh(discovery_input.clone()),
    };

    // Act
    let port_params = params.to_port_params();
    let scope = payload.execution_scope_kind();
    let borrowed_input = payload.input().clone();
    let forms = payload.input_forms();
    let port_payload = payload.into_port_payload();

    // Assert
    assert_eq!(port_params.plan_parameters, params.plan_parameters);
    assert_eq!(scope, ExecutionIdempotencyScopeKind::SagaFinalizer);
    assert_eq!(borrowed_input, discovery_input);
    assert_eq!(forms, expected_forms);
    assert_eq!(port_payload.execution_key, key);
    assert_eq!(port_payload.input(), &discovery_input);
} // call_params_and_payload_project_port_inputs

/// Covers: SI-03@v2, SI-05@v2, ST-02@v2
/// Contract: production function aliases bind both production entrypoints and test-support function mocks with matching signatures, and builders produce valid instances.
/// Arrange: function pointers typed as PlatformPathsCallFn, PlatformPathsProducerContractFn, and PlatformPathsConsumerContractFn plus default builders.
/// Act: poll mock_call_platform_paths, mock_run_platform_paths_producer_contract, and mock_run_platform_paths_consumer_contract.
/// Assert: all three function mocks resolve to Ok defaults and Send checks hold for all future aliases.
#[test]
fn function_aliases_and_test_support_mocks_bind_cleanly() -> Result<(), &'static str> {
    // Arrange
    let prod_call: PlatformPathsCallFn = call_platform_paths;
    let mock_call: PlatformPathsCallFn = mock_call_platform_paths;
    let prod_producer: PlatformPathsProducerContractFn = run_platform_paths_producer_contract;
    let mock_producer: PlatformPathsProducerContractFn = mock_run_platform_paths_producer_contract;
    let prod_consumer: PlatformPathsConsumerContractFn = run_platform_paths_consumer_contract;
    let mock_consumer: PlatformPathsConsumerContractFn = mock_run_platform_paths_consumer_contract;
    let _ = (prod_call, prod_producer, prod_consumer);

    let decl = build_platform_paths_member_declaration(Default::default());
    let port: Arc<dyn IPlatformPathsPort> = Arc::new(TestPlatformPathsPort::new(
        decl,
        TestPortBehavior::Compliant,
    ));
    let single_params = build_single_platform_paths_member_deps_params(
        Arc::clone(&port),
        SinglePlatformPathsMemberDepsParamsOverrides::default(),
    );
    let mut map = BTreeMap::new();
    map.insert(single_params.registered.member(), single_params.registered);
    let deps = build_platform_paths_call_deps(PlatformPathsCallDepsConstructorParamsOverrides {
        members: Some(map),
    });
    let runner_deps = build_platform_paths_contract_runner_deps(
        port,
        PlatformPathsContractRunnerDepsOverrides::default(),
    );

    // Act
    let call_res = poll_ready(mock_call(
        &deps,
        build_platform_paths_call_params(Default::default()),
        build_platform_paths_call_payload(Default::default()),
    ))?;
    let producer_res = poll_ready(mock_producer(
        &runner_deps,
        build_platform_paths_contract_runner_params(
            PlatformPathsContractRunnerParamsOverrides::default(),
        ),
        build_platform_paths_contract_runner_payload(
            PlatformPathsContractRunnerPayloadOverrides::default(),
        ),
    ))?;
    let consumer_res = poll_ready(mock_consumer(
        &runner_deps,
        build_platform_paths_contract_runner_params(Default::default()),
        build_platform_paths_contract_runner_payload(Default::default()),
    ))?;

    // Assert
    assert_eq!(
        call_res,
        Ok(build_discovered_platform_paths(Default::default()))
    );
    assert_eq!(
        producer_res,
        Ok(build_platform_paths_producer_contract_report(
            Default::default()
        ))
    );
    assert_eq!(
        consumer_res,
        Ok(build_platform_paths_consumer_contract_report(
            Default::default()
        ))
    );
    assert_send::<PlatformPathsCallFuture<'_>>();
    assert_send::<PlatformPathsProducerContractFuture<'_>>();
    assert_send::<PlatformPathsConsumerContractFuture<'_>>();
    Ok(())
} // function_aliases_and_test_support_mocks_bind_cleanly
