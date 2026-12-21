//! Unit tests covering poisoned-mutex recovery, builder default smoke checks, outer-edge host refusal states on `PlatformPathsPortSubstitute::discover`, and deterministic fixture/delegated contract-stage checks on `run_platform_paths_port_contract` for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::call::{
    PlatformPathsContractCheckStage, PlatformPathsContractRunnerParamsOverrides,
    PlatformPathsContractRunnerPayloadOverrides, PlatformPathsContractViolation,
    ValidatedPlatformPathsRegisteredMemberParamsOverrides,
    build_platform_paths_contract_runner_params, build_platform_paths_contract_runner_payload,
    build_platform_paths_registered_member,
};
use crate::declaration::{
    HostArchitectureIdentifier, MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind,
    PlatformPathsCallBoundsConstructorParamsOverrides, PlatformPathsIdentifier,
    PlatformPathsMemberDeclarationConstructorParamsOverrides, PrincipalPermissionScope,
    StoreRootKind, build_platform_paths_call_bounds, build_platform_paths_member_declaration,
};
use crate::error::{
    PlatformPathsDisposition, PlatformPathsErrorCause,
    PlatformPathsErrorConstructorParamsOverrides, PlatformPathsFailedCapability,
    PlatformPathsFailureContextOverrides, PlatformPathsRecoveryAction, build_platform_paths_error,
    build_platform_paths_failure_context,
};
use crate::port::{
    IPlatformPathsPort, build_platform_paths_port_params, build_platform_paths_port_payload,
};

use super::interface::{
    PlatformPathsOuterRefusalFixtureMap, PlatformPathsOuterRefusalScenario,
    PlatformPathsPortContractStage, PlatformPathsPortContractViolation,
    PlatformPathsPortSubstitute, PlatformPathsPortVerificationMode,
    PlatformPathsSubstituteLayoutProfile, PlatformPathsSubstituteMemberError,
    PlatformPathsSubstituteServiceState,
};
use super::mock::{
    PlatformPathsPortContractDepsOverrides, PlatformPathsPortContractParamsOverrides,
    PlatformPathsPortContractPayloadOverrides,
    PlatformPathsPortSubstituteConstructorParamsOverrides,
    PlatformPathsSubstituteLayoutSelectionOverrides, build_platform_paths_port_contract_deps,
    build_platform_paths_port_contract_params, build_platform_paths_port_contract_payload,
    build_platform_paths_port_substitute, build_platform_paths_port_substitute_constructor_params,
    build_platform_paths_substitute_call_record, build_platform_paths_substitute_layout_selection,
    build_platform_paths_substitute_state_snapshot, build_set_repointed_store_roots_params,
    build_substitute_contract_deps_params, build_validated_platform_paths_port_substitute_params,
};
use super::port_contract::run_platform_paths_port_contract;
use super::test_harness::{DefectiveContractPort, DefectivePortMode, assert_send, poll_ready};

/// Covers: SI-03, SI-05, ST-02, BRANCH-SUBSTITUTE-FROM-VALIDATED-AND-INSPECT
/// Contract: PlatformPathsPortSubstitute recovers poisoned Mutex guards via poisoned.into_inner() without panicking across snapshot and state transitions.
/// Arrange: a Healthy PlatformPathsPortSubstitute shared with a worker thread that intentionally panics while holding its internal state lock.
/// Act: join the panicking thread, then invoke snapshot() and transition_service_state() on the substitute.
/// Assert: the panicking worker thread returns Err on join, and snapshot() and transition_service_state() succeed without panicking and preserve Healthy -> OsDirectoryApiUnavailable state transition.
#[test]
fn substitute_recovers_poisoned_mutex_without_panicking() {
    // Arrange
    let substitute = Arc::new(PlatformPathsPortSubstitute::from_validated(
        build_validated_platform_paths_port_substitute_params(Default::default()),
    ));
    let worker_sub = Arc::clone(&substitute);
    let handle = std::thread::spawn(move || {
        let _guard = worker_sub.state.lock().unwrap();
        panic!("intentional test panic to poison substitute mutex");
    });

    // Act
    let join_result = handle.join();
    let recovered_snapshot = substitute.snapshot();
    let prior = substitute
        .transition_service_state(PlatformPathsSubstituteServiceState::OsDirectoryApiUnavailable);
    let updated_snapshot = substitute.snapshot();

    // Assert
    assert!(join_result.is_err());
    assert_eq!(
        recovered_snapshot.service_state,
        PlatformPathsSubstituteServiceState::Healthy
    );
    assert_eq!(prior, PlatformPathsSubstituteServiceState::Healthy);
    assert_eq!(
        updated_snapshot.service_state,
        PlatformPathsSubstituteServiceState::OsDirectoryApiUnavailable
    );
} // substitute_recovers_poisoned_mutex_without_panicking

/// Covers: SI-03, ST-02, BRANCH-SUBSTITUTE-TRY-NEW-VALID
/// Contract: all test-support builders in port_substitute::mock align defaults cleanly without panicking.
/// Arrange: default and syntax-overridden builder overrides across all mock builders.
/// Act: invoke every substitute and snapshot builder and align a Windows layout override automatically.
/// Assert: Windows layout override aligns declaration path_syntax to WindowsAbsolute and layout_profile to WindowsDriveKnownFolders, default layout selection resolves PosixAbsolute to LinuxXdgFhs, default call record carries 1 lookup attempt and Some emitted paths, default snapshot and repointed overrides are empty, and default contract deps params carry retry-enabled bounds.
#[test]
fn mock_builders_construct_syntax_aligned_defaults() {
    // Arrange
    let win_ctor = build_platform_paths_port_substitute_constructor_params(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            layout_profile: Some(PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders),
            ..Default::default()
        },
    );

    // Act
    let sub = build_platform_paths_port_substitute(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            layout_profile: Some(PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders),
            ..Default::default()
        },
    );
    let sel = build_platform_paths_substitute_layout_selection(
        PlatformPathsSubstituteLayoutSelectionOverrides::default(),
    );
    let rec = build_platform_paths_substitute_call_record(Default::default());
    let snap = build_platform_paths_substitute_state_snapshot(Default::default());
    let repoint = build_set_repointed_store_roots_params(Default::default());
    let deps_params = build_substitute_contract_deps_params(Default::default());

    // Assert
    assert_eq!(
        win_ctor.declaration.path_syntax(),
        PathSyntaxKind::WindowsAbsolute
    );
    assert_eq!(
        sub.layout_profile(),
        PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders
    );
    assert_eq!(
        sel.resolve_for_syntax(PathSyntaxKind::PosixAbsolute),
        PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs
    );
    assert_eq!(rec.host_lookup_attempts, 1_u8);
    assert!(rec.emitted_paths.is_some());
    assert!(snap.recorded_calls.is_empty());
    assert!(repoint.repointed_store_roots.is_empty());
    assert!(deps_params.call_bounds.max_retry_attempts() >= 1_u8);
} // mock_builders_construct_syntax_aligned_defaults

/// Covers: SI-03, SI-05, ST-02, BRANCH-PORT-CONTRACT-MISSING-DETERMINISTIC-FIXTURES
/// Contract: under CompleteDeterministic mode, omitting any outer-refusal fixture fails closed with MissingOuterRefusalFixture for the lowest-ordered missing scenario, and omitting transient_recovery_port fails closed with MissingTransientRecoveryFixture.
/// Arrange: deterministic deps missing PrincipalProfileInaccessible and DiscoveryDeadlineElapsed, and deterministic deps with all 6 refusal fixtures but transient_recovery_port == None.
/// Act: poll run_platform_paths_port_contract on both incomplete fixture bundles.
/// Assert: the returned future is Send, and polling returns MissingOuterRefusalFixture { missing_scenario: PrincipalProfileInaccessible } and MissingTransientRecoveryFixture respectively.
#[test]
fn port_contract_refuses_incomplete_deterministic_fixtures_fail_closed() {
    // Arrange
    let refusal_fixtures_missing_two: PlatformPathsOuterRefusalFixtureMap =
        PlatformPathsOuterRefusalScenario::ALL
            .into_iter()
            .filter(|&scenario| {
                scenario != PlatformPathsOuterRefusalScenario::PrincipalProfileInaccessible
                    && scenario != PlatformPathsOuterRefusalScenario::DiscoveryDeadlineElapsed
            })
            .map(|scenario| {
                (
                    scenario,
                    build_platform_paths_port_substitute(Default::default()).into_port_arc(),
                )
            })
            .collect();
    let deps_missing_refusal =
        build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
            refusal_fixtures: Some(refusal_fixtures_missing_two),
            ..Default::default()
        });
    let deps_missing_transient =
        build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
            transient_recovery_port: Some(None),
            ..Default::default()
        });
    let params =
        build_platform_paths_port_contract_params(PlatformPathsPortContractParamsOverrides {
            verification_mode: Some(PlatformPathsPortVerificationMode::CompleteDeterministic),
            runner_params: Some(build_platform_paths_contract_runner_params(
                PlatformPathsContractRunnerParamsOverrides {
                    cases_per_combination: Some(1_u16),
                    deterministic_seed: None,
                },
            )),
        });
    let payload = build_platform_paths_port_contract_payload(Default::default());

    // Act
    let fut_refusal =
        run_platform_paths_port_contract(&deps_missing_refusal, params, payload.clone());
    assert_send(&fut_refusal);
    let err_missing_refusal = poll_ready(fut_refusal).unwrap().unwrap_err();
    let err_missing_transient = poll_ready(run_platform_paths_port_contract(
        &deps_missing_transient,
        params,
        payload,
    ))
    .unwrap()
    .unwrap_err();

    // Assert
    assert_eq!(
        err_missing_refusal,
        PlatformPathsPortContractViolation::MissingOuterRefusalFixture {
            missing_scenario: PlatformPathsOuterRefusalScenario::PrincipalProfileInaccessible,
        }
    );
    assert_eq!(
        err_missing_transient,
        PlatformPathsPortContractViolation::MissingTransientRecoveryFixture
    );
} // port_contract_refuses_incomplete_deterministic_fixtures_fail_closed

/// Covers: SI-03, SI-05, ST-02, BRANCH-PORT-CONTRACT-PRODUCER-OR-CONSUMER-VIOLATION
/// Contract: run_platform_paths_port_contract propagates delegated producer and consumer contract violations under ProducerContract and ConsumerContract stages.
/// Arrange: valid deps paired with empty digest_key (triggering ProducerContract EmptyDigestKey), and a LiveHostEnvironment healthy member that refuses after the 4-call producer sweep completes (triggering ConsumerContract AcceptedCallRefused).
/// Act: poll run_platform_paths_port_contract on both setups.
/// Assert: empty digest_key returns ProducerOrConsumerContract { stage: ProducerContract, violation: EmptyDigestKey }, and post-producer refusal returns exact ProducerOrConsumerContract { stage: ConsumerContract, violation: AcceptedCallRefused { stage: AcceptedInputCombination, member: Linux, disposition: PreEffectFailure } }.
#[test]
fn port_contract_propagates_producer_and_consumer_contract_violations() {
    // Arrange
    let deps = build_platform_paths_port_contract_deps(Default::default());
    let empty_key_payload =
        build_platform_paths_port_contract_payload(PlatformPathsPortContractPayloadOverrides {
            runner_payload: Some(build_platform_paths_contract_runner_payload(
                PlatformPathsContractRunnerPayloadOverrides {
                    digest_key: Some(Vec::new()),
                    ..Default::default()
                },
            )),
        });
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
    let consumer_deps =
        build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
            healthy_member: Some(build_platform_paths_registered_member(
                DefectiveContractPort::new(
                    min_decl.clone(),
                    DefectivePortMode::RefuseAfterCallCount {
                        fail_after: 4_usize,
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

    // Act
    let producer_err = poll_ready(run_platform_paths_port_contract(
        &deps,
        det_params,
        empty_key_payload,
    ))
    .unwrap()
    .unwrap_err();
    let consumer_err = poll_ready(run_platform_paths_port_contract(
        &consumer_deps,
        live_params,
        build_platform_paths_port_contract_payload(Default::default()),
    ))
    .unwrap()
    .unwrap_err();

    // Assert
    assert_eq!(
        producer_err,
        PlatformPathsPortContractViolation::ProducerOrConsumerContract {
            stage: PlatformPathsPortContractStage::ProducerContract,
            violation: PlatformPathsContractViolation::EmptyDigestKey,
        }
    );
    assert_eq!(
        consumer_err,
        PlatformPathsPortContractViolation::ProducerOrConsumerContract {
            stage: PlatformPathsPortContractStage::ConsumerContract,
            violation: PlatformPathsContractViolation::AcceptedCallRefused {
                stage: PlatformPathsContractCheckStage::AcceptedInputCombination,
                member: PlatformPathsIdentifier::Linux,
                disposition: PlatformPathsDisposition::PreEffectFailure,
            },
        }
    );
} // port_contract_propagates_producer_and_consumer_contract_violations

/// Covers: SI-03, SI-05, ST-02, BRANCH-DISCOVER-OUTER-HOST-VALUE-REFUSAL, BRANCH-DISCOVER-OUTER-HOST-PRE-EFFECT-FAILURE
/// Contract: outer-edge service states record 1 host_lookup_attempt and return ValueRefusal or PreEffectFailure carrying the exact downcastable PlatformPathsSubstituteMemberError, context, and empty single-use recovery.
/// Arrange: a Linux substitute configured with deadline_millis 2_750 transitioned through HostPlatformUnsupported, PrincipalProfileInaccessible, HostEnvironmentRootInvalid(CiphertextStore), DiscoveryDeadlineElapsed, and OsDirectoryApiUnavailable.
/// Act: poll IPlatformPathsPort::discover in each state and capture every returned error and the final snapshot.
/// Assert: all five states equal their expected whole outer PlatformPathsError (including store_root == Some(CiphertextStore) on HostEnvironmentRootInvalid), expose Some Error::source() downcasting to the exact PlatformPathsSubstituteMemberError variant, carry zero single-use recovery, and record total_discover_invocations == 5 and total_host_lookup_attempts == 5.
#[test]
fn discover_emits_exact_opaque_member_errors_across_all_five_outer_edge_states() {
    // Arrange
    let substitute = build_platform_paths_port_substitute(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            call_bounds: Some(build_platform_paths_call_bounds(
                PlatformPathsCallBoundsConstructorParamsOverrides {
                    deadline_millis: Some(2_750_u64),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let params = build_platform_paths_port_params(Default::default());
    let payload = build_platform_paths_port_payload(Default::default());
    let cases = [
        (
            "BRANCH-DISCOVER-OUTER-HOST-VALUE-REFUSAL::host_platform_unsupported",
            PlatformPathsSubstituteServiceState::HostPlatformUnsupported,
            PlatformPathsDisposition::ValueRefusal,
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
            None,
            PlatformPathsSubstituteMemberError::HostPlatformUnsupported {
                member: PlatformPathsIdentifier::Linux,
            },
        ),
        (
            "BRANCH-DISCOVER-OUTER-HOST-VALUE-REFUSAL::principal_profile_inaccessible",
            PlatformPathsSubstituteServiceState::PrincipalProfileInaccessible,
            PlatformPathsDisposition::ValueRefusal,
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
            None,
            PlatformPathsSubstituteMemberError::PrincipalProfileInaccessible {
                member: PlatformPathsIdentifier::Linux,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            },
        ),
        (
            "BRANCH-DISCOVER-OUTER-HOST-VALUE-REFUSAL::host_environment_root_invalid",
            PlatformPathsSubstituteServiceState::HostEnvironmentRootInvalid {
                store_root: StoreRootKind::CiphertextStore,
            },
            PlatformPathsDisposition::ValueRefusal,
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            Some(StoreRootKind::CiphertextStore),
            PlatformPathsSubstituteMemberError::HostEnvironmentRootInvalid {
                member: PlatformPathsIdentifier::Linux,
                store_root: StoreRootKind::CiphertextStore,
            },
        ),
        (
            "BRANCH-DISCOVER-OUTER-HOST-PRE-EFFECT-FAILURE::discovery_deadline_elapsed",
            PlatformPathsSubstituteServiceState::DiscoveryDeadlineElapsed,
            PlatformPathsDisposition::PreEffectFailure,
            PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
            PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
            None,
            PlatformPathsSubstituteMemberError::DiscoveryDeadlineElapsed {
                member: PlatformPathsIdentifier::Linux,
                deadline_millis: 2_750_u64,
            },
        ),
        (
            "BRANCH-DISCOVER-OUTER-HOST-PRE-EFFECT-FAILURE::os_directory_api_unavailable",
            PlatformPathsSubstituteServiceState::OsDirectoryApiUnavailable,
            PlatformPathsDisposition::PreEffectFailure,
            PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
            PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
            None,
            PlatformPathsSubstituteMemberError::OsDirectoryApiUnavailable {
                member: PlatformPathsIdentifier::Linux,
            },
        ),
    ];

    // Act
    let mut outcomes = Vec::with_capacity(cases.len());
    for (
        case_name,
        state,
        expected_disp,
        expected_cap,
        expected_act,
        expected_root,
        expected_member_err,
    ) in cases
    {
        let _ = substitute.transition_service_state(state);
        let err = poll_ready(substitute.discover(params, payload.clone()))
            .unwrap()
            .unwrap_err();
        let expected_outer =
            build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
                disposition: Some(expected_disp),
                context: Some(build_platform_paths_failure_context(
                    PlatformPathsFailureContextOverrides {
                        execution_key: Some(Some(payload.execution_key)),
                        member: Some(Some(PlatformPathsIdentifier::Linux)),
                        principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
                        store_root: Some(expected_root),
                        failed_capability: Some(expected_cap),
                        recovery_action: Some(expected_act),
                    },
                )),
                cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                    expected_member_err,
                ))),
                unconsumed_single_use_inputs: Some(Vec::new()),
            });
        outcomes.push((case_name, err, expected_outer, expected_member_err));
    }
    let snapshot = substitute.snapshot();

    // Assert
    for (case_name, err, expected_outer, expected_member_err) in outcomes {
        assert_eq!(err, expected_outer, "case {case_name}");
        assert_eq!(
            err.downcast_member_source::<PlatformPathsSubstituteMemberError>(),
            Some(&expected_member_err),
            "case {case_name}"
        );
        assert!(err.source().is_some(), "case {case_name}");
        assert!(
            err.into_unconsumed_single_use_inputs().is_empty(),
            "case {case_name}"
        );
    }
    assert_eq!(snapshot.total_discover_invocations, 5_u64);
    assert_eq!(snapshot.total_host_lookup_attempts, 5_u64);
} // discover_emits_exact_opaque_member_errors_across_all_five_outer_edge_states
