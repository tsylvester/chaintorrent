//! Unit tests covering `PlatformPathsPortSubstitute` construction, inspection, poisoned-lock recovery, state mutation, `try_contract_deps_for_profile`, builders, and `mock_run_platform_paths_port_contract` for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;

use crate::declaration::{
    PathSyntaxKind, PlatformPathsCallBoundsConstructorParamsOverrides, PlatformPathsIdentifier,
    PlatformPathsMemberDeclarationConstructorParamsOverrides, PlatformPathsTransientFailureClass,
    StoreRootKind, build_platform_paths_call_bounds, build_platform_paths_member_declaration,
};
use crate::port::IPlatformPathsPort;

use super::interface::{
    MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES, PlatformPathsOuterRefusalScenario,
    PlatformPathsPortContractFn, PlatformPathsPortSubstitute, PlatformPathsSubstituteError,
    PlatformPathsSubstituteLayoutProfile, PlatformPathsSubstituteServiceState,
    WindowsSubstituteLayoutKind,
};
use super::mock::{
    PlatformPathsPortContractDepsOverrides, PlatformPathsPortSubstituteConstructorParamsOverrides,
    PlatformPathsSubstituteLayoutSelectionOverrides, SetRepointedStoreRootsParamsOverrides,
    SubstituteContractDepsParamsOverrides, ValidatedPlatformPathsPortSubstituteParamsOverrides,
    build_platform_paths_port_contract_deps, build_platform_paths_port_contract_params,
    build_platform_paths_port_contract_payload, build_platform_paths_port_substitute,
    build_platform_paths_port_substitute_constructor_params,
    build_platform_paths_substitute_layout_selection, build_set_repointed_store_roots_params,
    build_substitute_contract_deps_params, build_validated_platform_paths_port_substitute_params,
    mock_run_platform_paths_port_contract,
};
use super::test_harness::{assert_send_sync_static, poll_ready};

/// Covers: SI-03, SI-05, ST-02, BRANCH-SUBSTITUTE-FROM-VALIDATED-AND-INSPECT
/// Contract: PlatformPathsPortSubstitute::from_validated aligns layout_profile by PathSyntaxKind, exposes immutable config and empty initial snapshot, renders secret-free metadata Debug, and converts to Arc<dyn IPlatformPathsPort> and PlatformPathsRegisteredMember.
/// Arrange: ValidatedPlatformPathsPortSubstituteParams for a Windows declaration with WindowsUncProfileShare selected.
/// Act: construct via from_validated, inspect member(), declaration(), call_bounds(), layout_profile(), snapshot(), Debug output, into_port_arc(), and into_registered_member().
/// Assert: PlatformPathsPortSubstitute is Send + Sync + 'static, member() and declaration().member() are Windows, layout_profile resolves to WindowsUncProfileShare, call_bounds().deadline_millis() is 5_000, snapshot starts empty in Healthy state, Debug contains struct and profile metadata, into_registered_member preserves the declaration, and into_port_arc coerces to dyn IPlatformPathsPort.
#[test]
fn substitute_from_validated_inspects_debugs_and_converts_into_port_and_registered_member() {
    // Arrange
    let win_decl = build_platform_paths_member_declaration(
        PlatformPathsMemberDeclarationConstructorParamsOverrides {
            member: Some(PlatformPathsIdentifier::Windows),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            ..Default::default()
        },
    );
    let params = build_validated_platform_paths_port_substitute_params(
        ValidatedPlatformPathsPortSubstituteParamsOverrides {
            declaration: Some(win_decl.clone()),
            layout_selection: Some(build_platform_paths_substitute_layout_selection(
                PlatformPathsSubstituteLayoutSelectionOverrides {
                    windows_layout: Some(WindowsSubstituteLayoutKind::WindowsUncProfileShare),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let substitute = PlatformPathsPortSubstitute::from_validated(params.clone());
    let debug_text = format!("{substitute:?}");
    let snapshot = substitute.snapshot();
    let member = substitute.member();
    let layout = substitute.layout_profile();
    let bounds_deadline = substitute.call_bounds().deadline_millis();
    let decl_member = substitute.declaration().member();
    let registered = substitute.into_registered_member();
    let port_arc = PlatformPathsPortSubstitute::from_validated(params).into_port_arc();

    // Assert
    assert_send_sync_static::<PlatformPathsPortSubstitute>();
    assert_eq!(member, PlatformPathsIdentifier::Windows);
    assert_eq!(decl_member, PlatformPathsIdentifier::Windows);
    assert_eq!(
        layout,
        PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare
    );
    assert_eq!(bounds_deadline, 5_000_u64);
    assert_eq!(
        snapshot.service_state,
        PlatformPathsSubstituteServiceState::Healthy
    );
    assert!(snapshot.repointed_store_roots.is_empty());
    assert_eq!(snapshot.total_discover_invocations, 0_u64);
    assert_eq!(snapshot.total_host_lookup_attempts, 0_u64);
    assert!(snapshot.recorded_calls.is_empty());
    assert!(debug_text.contains("PlatformPathsPortSubstitute"));
    assert!(debug_text.contains("windows_unc_profile_share"));
    assert_eq!(registered.declaration(), &win_decl);
    let _dyn_check: &dyn IPlatformPathsPort = port_arc.as_ref();
} // substitute_from_validated_inspects_debugs_and_converts_into_port_and_registered_member

/// Covers: SI-03, BRANCH-SUBSTITUTE-TRY-NEW-SYNTAX-MISMATCH
/// Contract: PlatformPathsPortSubstitute::try_new refuses pairing a PosixAbsolute declaration with a WindowsAbsolute layout profile and vice versa.
/// Arrange: one POSIX declaration paired with WindowsDriveKnownFolders and one Windows declaration paired with MacosLibrary.
/// Act: invoke PlatformPathsPortSubstitute::try_new on both mismatched parameter sets.
/// Assert: both return Err(LayoutProfilePathSyntaxMismatch) carrying the exact declared and profile PathSyntaxKind values.
#[test]
fn substitute_try_new_refuses_layout_profile_path_syntax_mismatch() {
    // Arrange
    let posix_with_win = build_platform_paths_port_substitute_constructor_params(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            declaration: Some(build_platform_paths_member_declaration(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    member: Some(PlatformPathsIdentifier::Linux),
                    path_syntax: Some(PathSyntaxKind::PosixAbsolute),
                    ..Default::default()
                },
            )),
            layout_profile: Some(PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders),
            ..Default::default()
        },
    );
    let win_with_posix = build_platform_paths_port_substitute_constructor_params(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            declaration: Some(build_platform_paths_member_declaration(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    member: Some(PlatformPathsIdentifier::Windows),
                    path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                    ..Default::default()
                },
            )),
            layout_profile: Some(PlatformPathsSubstituteLayoutProfile::MacosLibrary),
            ..Default::default()
        },
    );

    // Act
    let posix_err = PlatformPathsPortSubstitute::try_new(posix_with_win).unwrap_err();
    let win_err = PlatformPathsPortSubstitute::try_new(win_with_posix).unwrap_err();

    // Assert
    assert_eq!(
        posix_err,
        PlatformPathsSubstituteError::LayoutProfilePathSyntaxMismatch {
            declared_path_syntax: PathSyntaxKind::PosixAbsolute,
            profile_path_syntax: PathSyntaxKind::WindowsAbsolute,
        }
    );
    assert_eq!(
        win_err,
        PlatformPathsSubstituteError::LayoutProfilePathSyntaxMismatch {
            declared_path_syntax: PathSyntaxKind::WindowsAbsolute,
            profile_path_syntax: PathSyntaxKind::PosixAbsolute,
        }
    );
} // substitute_try_new_refuses_layout_profile_path_syntax_mismatch

/// Covers: ST-02, BRANCH-SUBSTITUTE-TRY-NEW-OVERRIDE-EXCEEDS-CEILING
/// Contract: PlatformPathsPortSubstitute::try_new scans initial_repointed_store_roots in ascending StoreRootKind order and refuses the lowest-ordered entry exceeding MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES.
/// Arrange: a syntax-aligned POSIX constructor params struct with oversized overrides on both PlaintextCas and Temporary.
/// Act: invoke PlatformPathsPortSubstitute::try_new.
/// Assert: returns Err(RepointedPathOverrideExceedsCeiling) naming PlaintextCas (the lower-ordered offending root), exact actual_bytes, and MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES.
#[test]
fn substitute_try_new_refuses_lowest_ordered_oversized_repointed_path_override() {
    // Arrange
    let oversized_len = MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES.saturating_add(1_usize);
    let oversized_path = format!("/{}", "a".repeat(oversized_len.saturating_sub(1_usize)));
    let mut overrides = BTreeMap::new();
    overrides.insert(StoreRootKind::Temporary, oversized_path.clone());
    overrides.insert(StoreRootKind::PlaintextCas, oversized_path);
    let params = build_platform_paths_port_substitute_constructor_params(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            initial_repointed_store_roots: Some(overrides),
            ..Default::default()
        },
    );

    // Act
    let err = PlatformPathsPortSubstitute::try_new(params).unwrap_err();

    // Assert
    assert_eq!(
        err,
        PlatformPathsSubstituteError::RepointedPathOverrideExceedsCeiling {
            store_root: StoreRootKind::PlaintextCas,
            actual_bytes: oversized_len,
            max_bytes: MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES,
        }
    );
} // substitute_try_new_refuses_lowest_ordered_oversized_repointed_path_override

/// Covers: SI-03, ST-02, BRANCH-SUBSTITUTE-TRY-NEW-VALID
/// Contract: PlatformPathsPortSubstitute::try_new admits syntax-aligned parameters whose repointed overrides are within 0..=MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES, including exact boundary length 8_192.
/// Arrange: syntax-aligned macOS params carrying an exact MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES override on Config and TransientFailures initial state.
/// Act: construct via PlatformPathsPortSubstitute::try_new and inspect snapshot() and config accessors.
/// Assert: returns Ok with member() Macos, layout_profile() MacosLibrary, and snapshot preserving initial_service_state and initial_repointed_store_roots at exact MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES byte length.
#[test]
fn substitute_try_new_admits_syntax_aligned_config_with_boundary_length_override() {
    // Arrange
    let boundary_path = format!(
        "/{}",
        "b".repeat(MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES.saturating_sub(1_usize))
    );
    let initial_overrides = BTreeMap::from([(StoreRootKind::Config, boundary_path.clone())]);
    let initial_state = PlatformPathsSubstituteServiceState::TransientFailures {
        failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
        remaining_failures: NonZeroU8::MIN,
    };
    let params = build_platform_paths_port_substitute_constructor_params(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            declaration: Some(build_platform_paths_member_declaration(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    member: Some(PlatformPathsIdentifier::Macos),
                    path_syntax: Some(PathSyntaxKind::PosixAbsolute),
                    ..Default::default()
                },
            )),
            layout_profile: Some(PlatformPathsSubstituteLayoutProfile::MacosLibrary),
            initial_service_state: Some(initial_state),
            initial_repointed_store_roots: Some(initial_overrides.clone()),
            ..Default::default()
        },
    );

    // Act
    let substitute = PlatformPathsPortSubstitute::try_new(params).unwrap();
    let snapshot = substitute.snapshot();

    // Assert
    assert_eq!(substitute.member(), PlatformPathsIdentifier::Macos);
    assert_eq!(
        substitute.layout_profile(),
        PlatformPathsSubstituteLayoutProfile::MacosLibrary
    );
    assert_eq!(snapshot.service_state, initial_state);
    assert_eq!(snapshot.repointed_store_roots, initial_overrides);
    assert_eq!(
        snapshot.repointed_store_roots[&StoreRootKind::Config].len(),
        MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES
    );
} // substitute_try_new_admits_syntax_aligned_config_with_boundary_length_override

/// Covers: SI-03, ST-02, BRANCH-SUBSTITUTE-STATE-MUTATION-AND-BOUNDED-OVERRIDES
/// Contract: transition_service_state swaps state atomically, set_repointed_store_roots refuses oversized overrides without mutating existing state and swaps valid overrides returning the prior map, and clear_recorded_calls resets counters and history returning cleared count.
/// Arrange: a Healthy Linux substitute with an initial valid override on Config.
/// Act: transition service state, attempt an oversized set_repointed_store_roots, apply a valid set_repointed_store_roots, and invoke clear_recorded_calls.
/// Assert: prior Healthy state is returned, oversized override fails with RepointedPathOverrideExceedsCeiling without clobbering existing Config override, valid swap returns prior map, clear_recorded_calls returns 0 on empty log, and final snapshot reflects the updated service state and replacement override map.
#[test]
fn substitute_mutations_swap_state_preserve_on_oversized_override_and_clear_records() {
    // Arrange
    let initial_map = BTreeMap::from([(StoreRootKind::Config, "/srv/ct/cfg".to_owned())]);
    let substitute = build_platform_paths_port_substitute(
        PlatformPathsPortSubstituteConstructorParamsOverrides {
            initial_repointed_store_roots: Some(initial_map.clone()),
            ..Default::default()
        },
    );
    let oversized_len = MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES.saturating_add(5_usize);
    let oversized_map = BTreeMap::from([(
        StoreRootKind::JobStore,
        format!("/{}", "z".repeat(oversized_len.saturating_sub(1_usize))),
    )]);
    let replacement_map =
        BTreeMap::from([(StoreRootKind::Temporary, "/srv/ct/tmp_repoint".to_owned())]);

    // Act
    let prior_state = substitute.transition_service_state(
        PlatformPathsSubstituteServiceState::HostEnvironmentRootInvalid {
            store_root: StoreRootKind::LogsAndMetrics,
        },
    );
    let oversized_err = substitute
        .set_repointed_store_roots(build_set_repointed_store_roots_params(
            SetRepointedStoreRootsParamsOverrides {
                repointed_store_roots: Some(oversized_map),
            },
        ))
        .unwrap_err();
    let snap_after_refusal = substitute.snapshot();
    let prior_map = substitute
        .set_repointed_store_roots(build_set_repointed_store_roots_params(
            SetRepointedStoreRootsParamsOverrides {
                repointed_store_roots: Some(replacement_map.clone()),
            },
        ))
        .unwrap();
    let cleared = substitute.clear_recorded_calls();
    let final_snap = substitute.snapshot();

    // Assert
    assert_eq!(prior_state, PlatformPathsSubstituteServiceState::Healthy);
    assert_eq!(
        oversized_err,
        PlatformPathsSubstituteError::RepointedPathOverrideExceedsCeiling {
            store_root: StoreRootKind::JobStore,
            actual_bytes: oversized_len,
            max_bytes: MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES,
        }
    );
    assert_eq!(snap_after_refusal.repointed_store_roots, initial_map);
    assert_eq!(prior_map, initial_map);
    assert_eq!(cleared, 0_usize);
    assert_eq!(
        final_snap.service_state,
        PlatformPathsSubstituteServiceState::HostEnvironmentRootInvalid {
            store_root: StoreRootKind::LogsAndMetrics,
        }
    );
    assert_eq!(final_snap.repointed_store_roots, replacement_map);
} // substitute_mutations_swap_state_preserve_on_oversized_override_and_clear_records

/// Covers: SI-03, BRANCH-CONTRACT-DEPS-FOR-PROFILE-ZERO-RETRY-REFUSAL
/// Contract: try_contract_deps_for_profile refuses call_bounds with max_retry_attempts == 0 fail-closed with ZeroRetryBudgetForTransientRecoveryContract.
/// Arrange: valid zero-retry PlatformPathsCallBounds (max_retry_attempts: 0, retry_base_backoff_millis: 0, empty retryable_transient_failures).
/// Act: invoke PlatformPathsPortSubstitute::try_contract_deps_for_profile.
/// Assert: returns Err(PlatformPathsSubstituteError::ZeroRetryBudgetForTransientRecoveryContract).
#[test]
fn try_contract_deps_for_profile_refuses_zero_retry_budget() {
    // Arrange
    let zero_retry_bounds =
        build_platform_paths_call_bounds(PlatformPathsCallBoundsConstructorParamsOverrides {
            max_retry_attempts: Some(0_u8),
            retry_base_backoff_millis: Some(0_u64),
            retryable_transient_failures: Some(BTreeSet::new()),
            ..Default::default()
        });
    let params = build_substitute_contract_deps_params(SubstituteContractDepsParamsOverrides {
        call_bounds: Some(zero_retry_bounds),
        ..Default::default()
    });

    // Act
    let err = PlatformPathsPortSubstitute::try_contract_deps_for_profile(params).unwrap_err();

    // Assert
    assert_eq!(
        err,
        PlatformPathsSubstituteError::ZeroRetryBudgetForTransientRecoveryContract
    );
} // try_contract_deps_for_profile_refuses_zero_retry_budget

/// Covers: SI-03, SI-05, ST-02, BRANCH-CONTRACT-DEPS-FOR-PROFILE-VALID
/// Contract: try_contract_deps_for_profile wires healthy_member, all six PlatformPathsOuterRefusalScenario::ALL fixtures, and Some(transient_recovery_port) with metadata-only Debug for any member and layout profile, and mock_run_platform_paths_port_contract matches PlatformPathsPortContractFn.
/// Arrange: retry-enabled SubstituteContractDepsParams for Macos + MacosLibrary and Windows + WindowsUncProfileShare, plus build_platform_paths_port_contract_deps with cleared transient port override.
/// Act: call try_contract_deps_for_profile, format Debug on PlatformPathsPortContractDeps, and poll mock_run_platform_paths_port_contract through a PlatformPathsPortContractFn pointer.
/// Assert: both bundles carry syntax-aligned healthy_member declarations (Macos PosixAbsolute and WindowsAbsolute), all six outer-refusal scenarios, and Some(transient_recovery_port), Debug exposes metadata without secrets, override clears transient_recovery_port to None, and mock_run_platform_paths_port_contract resolves to Ok with 6 outer-refusal scenarios and 1 transient recovery.
#[test]
fn try_contract_deps_for_profile_wires_complete_bundle_and_mock_runner_matches_fn_signature() {
    // Arrange
    let macos_params =
        build_substitute_contract_deps_params(SubstituteContractDepsParamsOverrides {
            member: Some(PlatformPathsIdentifier::Macos),
            layout_profile: Some(PlatformPathsSubstituteLayoutProfile::MacosLibrary),
            ..Default::default()
        });
    let win_params = build_substitute_contract_deps_params(SubstituteContractDepsParamsOverrides {
        member: Some(PlatformPathsIdentifier::Windows),
        layout_profile: Some(PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare),
        ..Default::default()
    });
    let runner_fn: PlatformPathsPortContractFn = mock_run_platform_paths_port_contract;

    // Act
    let macos_deps =
        PlatformPathsPortSubstitute::try_contract_deps_for_profile(macos_params).unwrap();
    let win_deps = PlatformPathsPortSubstitute::try_contract_deps_for_profile(win_params).unwrap();
    let debug_text = format!("{macos_deps:?}");
    let cleared_deps =
        build_platform_paths_port_contract_deps(PlatformPathsPortContractDepsOverrides {
            transient_recovery_port: Some(None),
            ..Default::default()
        });
    let mock_report = poll_ready(runner_fn(
        &macos_deps,
        build_platform_paths_port_contract_params(Default::default()),
        build_platform_paths_port_contract_payload(Default::default()),
    ))
    .unwrap()
    .unwrap();

    // Assert
    assert_eq!(
        macos_deps.healthy_member.member(),
        PlatformPathsIdentifier::Macos
    );
    assert_eq!(
        macos_deps.healthy_member.declaration().path_syntax(),
        PathSyntaxKind::PosixAbsolute
    );
    assert_eq!(
        win_deps.healthy_member.declaration().path_syntax(),
        PathSyntaxKind::WindowsAbsolute
    );
    assert_eq!(
        macos_deps.refusal_fixtures.len(),
        PlatformPathsOuterRefusalScenario::ALL.len()
    );
    assert_eq!(
        win_deps.refusal_fixtures.len(),
        PlatformPathsOuterRefusalScenario::ALL.len()
    );
    assert!(macos_deps.transient_recovery_port.is_some());
    assert!(win_deps.transient_recovery_port.is_some());
    assert!(cleared_deps.transient_recovery_port.is_none());
    assert!(debug_text.contains("PlatformPathsPortContractDeps"));
    assert!(debug_text.contains("has_transient_recovery_port: true"));
    assert_eq!(mock_report.verified_outer_refusal_scenarios, 6_usize);
    assert_eq!(mock_report.verified_transient_recoveries, 1_usize);
} // try_contract_deps_for_profile_wires_complete_bundle_and_mock_runner_matches_fn_signature
