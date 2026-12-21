//! Unit tests covering closed-set ordering, identifier spellings/wire codes/admissions, layout syntax alignment, and outer refusal metadata for [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU8;

use crate::declaration::{
    PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsTransientFailureClass,
};
use crate::error::{
    PlatformPathsFailedCapability, PlatformPathsRecoveryAction, PreEffectPlatformPathsDisposition,
};

use super::interface::{
    PlatformPathsOuterRefusalScenario, PlatformPathsPortContractStage,
    PlatformPathsPortVerificationMode, PlatformPathsSubstituteDomain, PlatformPathsSubstituteError,
    PlatformPathsSubstituteLayoutProfile, PlatformPathsSubstituteMemberError,
    PlatformPathsSubstituteServiceState, PosixSubstituteLayoutKind, WindowsSubstituteLayoutKind,
};
use super::mock::{
    PlatformPathsPortContractParamsOverrides, PlatformPathsPortContractReportOverrides,
    PlatformPathsSubstituteCallRecordOverrides, PlatformPathsSubstituteLayoutSelectionOverrides,
    PlatformPathsSubstituteStateSnapshotOverrides, build_platform_paths_port_contract_params,
    build_platform_paths_port_contract_report, build_platform_paths_substitute_call_record,
    build_platform_paths_substitute_layout_selection,
    build_platform_paths_substitute_state_snapshot,
};

fn verify_identifier_closed_set<T, FName, FCode, FFromName, FFromCode>(
    all: &[T],
    domain: PlatformPathsSubstituteDomain,
    expected_names: &[&'static str],
    name_fn: FName,
    code_fn: FCode,
    from_name_fn: FFromName,
    from_code_fn: FFromCode,
) -> usize
where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = PlatformPathsSubstituteError>
        + TryFrom<u8, Error = PlatformPathsSubstituteError>,
    FName: Fn(T) -> &'static str,
    FCode: Fn(T) -> u8,
    FFromName: Fn(&str) -> Result<T, PlatformPathsSubstituteError>,
    FFromCode: Fn(u8) -> Result<T, PlatformPathsSubstituteError>,
{
    assert_eq!(all.len(), expected_names.len());
    let set: BTreeSet<T> = all.iter().copied().collect();
    let from_set: Vec<T> = set.into_iter().collect();
    assert_eq!(from_set.as_slice(), all);
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(code_fn(pair[0]) < code_fn(pair[1]));
    }
    let mut seen_names = BTreeSet::new();
    for (idx, (&variant, &expected_name)) in all.iter().zip(expected_names.iter()).enumerate() {
        let expected_code =
            u8::try_from(idx.saturating_add(1_usize)).expect("closed-set index fits in u8");
        assert_eq!(name_fn(variant), expected_name);
        assert_eq!(code_fn(variant), expected_code);
        assert!(seen_names.insert(expected_name));
        assert_eq!(from_name_fn(expected_name), Ok(variant));
        assert_eq!(T::try_from(expected_name), Ok(variant));
        assert_eq!(from_code_fn(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
    }
    for bad_name in ["", " ", "UNKNOWN", "LINUX_XDG_FHS", "linux_xdg_fhs "] {
        assert_eq!(
            from_name_fn(bad_name),
            Err(PlatformPathsSubstituteError::UnrecognizedIdentifierName { domain })
        );
        assert_eq!(
            T::try_from(bad_name),
            Err(PlatformPathsSubstituteError::UnrecognizedIdentifierName { domain })
        );
    }
    let above_max =
        u8::try_from(all.len().saturating_add(1_usize)).expect("closed-set length + 1 fits in u8");
    for bad_code in [0_u8, above_max, u8::MAX] {
        assert_eq!(
            from_code_fn(bad_code),
            Err(PlatformPathsSubstituteError::OutOfRangeWireCode {
                domain,
                wire_code: bad_code,
            })
        );
        assert_eq!(
            T::try_from(bad_code),
            Err(PlatformPathsSubstituteError::OutOfRangeWireCode {
                domain,
                wire_code: bad_code,
            })
        );
    }
    all.len()
}

/// Covers: SI-03, SI-05, ST-02, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-ADMIT-NAME-VALID, BRANCH-ADMIT-NAME-UNRECOGNIZED, BRANCH-ADMIT-WIRE-CODE-VALID, BRANCH-ADMIT-WIRE-CODE-OUT-OF-RANGE
/// Contract: all seven wire-coded closed-set identifiers preserve strictly ascending ALL and BTreeSet ordering, map to distinct canonical lowercase snake-case spellings and 1..=N wire codes, admit valid boundary inputs, and refuse invalid text and 0/>N wire codes under their exact domain.
/// Arrange: ALL arrays and independent canonical spelling tables for all seven wire-coded closed-set identifiers.
/// Act: verify ALL vs BTreeSet order, name(), wire_code(), try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs.
/// Assert: ALL and BTreeSet orders match with strictly ascending Ord and 1..=N wire codes across [7, 4, 2, 2, 6, 2, 7] variants, every valid spelling and wire code round-trips identically, and every invalid spelling or 0/>N wire code fails with the exact domain-tagged PlatformPathsSubstituteError.
#[test]
fn closed_set_identifiers_preserve_order_spellings_wire_codes_and_boundary_admissions() {
    // Arrange
    let domain_names = [
        "substitute_domain",
        "layout_profile",
        "posix_layout_kind",
        "windows_layout_kind",
        "outer_refusal_scenario",
        "port_verification_mode",
        "port_contract_stage",
    ];
    let profile_names = [
        "linux_xdg_fhs",
        "macos_library",
        "windows_drive_known_folders",
        "windows_unc_profile_share",
    ];
    let posix_names = ["linux_xdg_fhs", "macos_library"];
    let windows_names = ["windows_drive_known_folders", "windows_unc_profile_share"];
    let scenario_names = [
        "host_platform_unsupported",
        "principal_profile_inaccessible",
        "host_environment_root_invalid",
        "coinciding_or_malformed_host_roots",
        "discovery_deadline_elapsed",
        "os_directory_api_unavailable",
    ];
    let mode_names = ["complete_deterministic", "live_host_environment"];
    let stage_names = [
        "fixture_completeness",
        "producer_contract",
        "consumer_contract",
        "crash_repetition_determinism",
        "principal_and_scope_isolation",
        "outer_edge_refusal_fidelity",
        "transient_retry_recovery",
    ];

    // Act
    let verified_counts = [
        verify_identifier_closed_set(
            &PlatformPathsSubstituteDomain::ALL,
            PlatformPathsSubstituteDomain::SubstituteDomain,
            &domain_names,
            PlatformPathsSubstituteDomain::name,
            PlatformPathsSubstituteDomain::wire_code,
            PlatformPathsSubstituteDomain::try_from_name,
            PlatformPathsSubstituteDomain::try_from_wire_code,
        ),
        verify_identifier_closed_set(
            &PlatformPathsSubstituteLayoutProfile::ALL,
            PlatformPathsSubstituteDomain::LayoutProfile,
            &profile_names,
            PlatformPathsSubstituteLayoutProfile::name,
            PlatformPathsSubstituteLayoutProfile::wire_code,
            PlatformPathsSubstituteLayoutProfile::try_from_name,
            PlatformPathsSubstituteLayoutProfile::try_from_wire_code,
        ),
        verify_identifier_closed_set(
            &PosixSubstituteLayoutKind::ALL,
            PlatformPathsSubstituteDomain::PosixLayoutKind,
            &posix_names,
            PosixSubstituteLayoutKind::name,
            PosixSubstituteLayoutKind::wire_code,
            PosixSubstituteLayoutKind::try_from_name,
            PosixSubstituteLayoutKind::try_from_wire_code,
        ),
        verify_identifier_closed_set(
            &WindowsSubstituteLayoutKind::ALL,
            PlatformPathsSubstituteDomain::WindowsLayoutKind,
            &windows_names,
            WindowsSubstituteLayoutKind::name,
            WindowsSubstituteLayoutKind::wire_code,
            WindowsSubstituteLayoutKind::try_from_name,
            WindowsSubstituteLayoutKind::try_from_wire_code,
        ),
        verify_identifier_closed_set(
            &PlatformPathsOuterRefusalScenario::ALL,
            PlatformPathsSubstituteDomain::OuterRefusalScenario,
            &scenario_names,
            PlatformPathsOuterRefusalScenario::name,
            PlatformPathsOuterRefusalScenario::wire_code,
            PlatformPathsOuterRefusalScenario::try_from_name,
            PlatformPathsOuterRefusalScenario::try_from_wire_code,
        ),
        verify_identifier_closed_set(
            &PlatformPathsPortVerificationMode::ALL,
            PlatformPathsSubstituteDomain::PortVerificationMode,
            &mode_names,
            PlatformPathsPortVerificationMode::name,
            PlatformPathsPortVerificationMode::wire_code,
            PlatformPathsPortVerificationMode::try_from_name,
            PlatformPathsPortVerificationMode::try_from_wire_code,
        ),
        verify_identifier_closed_set(
            &PlatformPathsPortContractStage::ALL,
            PlatformPathsSubstituteDomain::PortContractStage,
            &stage_names,
            PlatformPathsPortContractStage::name,
            PlatformPathsPortContractStage::wire_code,
            PlatformPathsPortContractStage::try_from_name,
            PlatformPathsPortContractStage::try_from_wire_code,
        ),
    ];

    // Assert
    assert_eq!(verified_counts, [7, 4, 2, 2, 6, 2, 7]);
} // closed_set_identifiers_preserve_order_spellings_wire_codes_and_boundary_admissions

/// Covers: SI-03, SI-05, ST-02, BRANCH-CLOSED-SET-ORDER
/// Contract: parameterized ordered enums and structs compare deterministically by variant declaration order then field declaration order.
/// Arrange: pairs of distinct PlatformPathsSubstituteLayoutSelection, PlatformPathsSubstituteServiceState, PlatformPathsSubstituteCallRecord, PlatformPathsSubstituteStateSnapshot, PlatformPathsSubstituteMemberError, PlatformPathsSubstituteError, PlatformPathsPortContractParams, and PlatformPathsPortContractReport values.
/// Act: evaluate strict Ord comparisons across every pair.
/// Assert: every lower-ordered variant or single-field value compares strictly less than its higher-ordered counterpart.
#[test]
fn ordered_composite_types_rank_deterministically_by_variant_and_field_order() {
    // Arrange
    let sel_a = build_platform_paths_substitute_layout_selection(
        PlatformPathsSubstituteLayoutSelectionOverrides {
            posix_layout: Some(PosixSubstituteLayoutKind::LinuxXdgFhs),
            ..Default::default()
        },
    );
    let sel_b = build_platform_paths_substitute_layout_selection(
        PlatformPathsSubstituteLayoutSelectionOverrides {
            posix_layout: Some(PosixSubstituteLayoutKind::MacosLibrary),
            ..Default::default()
        },
    );
    let state_a = PlatformPathsSubstituteServiceState::Healthy;
    let state_b = PlatformPathsSubstituteServiceState::TransientFailures {
        failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
        remaining_failures: NonZeroU8::MIN,
    };
    let state_c = PlatformPathsSubstituteServiceState::OsDirectoryApiUnavailable;
    let rec_a =
        build_platform_paths_substitute_call_record(PlatformPathsSubstituteCallRecordOverrides {
            host_lookup_attempts: Some(0_u8),
            emitted_paths: Some(None),
            ..Default::default()
        });
    let rec_b =
        build_platform_paths_substitute_call_record(PlatformPathsSubstituteCallRecordOverrides {
            host_lookup_attempts: Some(1_u8),
            emitted_paths: Some(None),
            ..Default::default()
        });
    let snap_a = build_platform_paths_substitute_state_snapshot(
        PlatformPathsSubstituteStateSnapshotOverrides {
            total_discover_invocations: Some(1_u64),
            ..Default::default()
        },
    );
    let snap_b = build_platform_paths_substitute_state_snapshot(
        PlatformPathsSubstituteStateSnapshotOverrides {
            total_discover_invocations: Some(2_u64),
            ..Default::default()
        },
    );
    let mem_err_a = PlatformPathsSubstituteMemberError::HostPlatformUnsupported {
        member: PlatformPathsIdentifier::Linux,
    };
    let mem_err_b = PlatformPathsSubstituteMemberError::OsDirectoryApiUnavailable {
        member: PlatformPathsIdentifier::Linux,
    };
    let sub_err_a = PlatformPathsSubstituteError::UnrecognizedIdentifierName {
        domain: PlatformPathsSubstituteDomain::LayoutProfile,
    };
    let sub_err_b = PlatformPathsSubstituteError::ZeroRetryBudgetForTransientRecoveryContract;
    let params_a =
        build_platform_paths_port_contract_params(PlatformPathsPortContractParamsOverrides {
            verification_mode: Some(PlatformPathsPortVerificationMode::CompleteDeterministic),
            ..Default::default()
        });
    let params_b =
        build_platform_paths_port_contract_params(PlatformPathsPortContractParamsOverrides {
            verification_mode: Some(PlatformPathsPortVerificationMode::LiveHostEnvironment),
            ..Default::default()
        });
    let report_a =
        build_platform_paths_port_contract_report(PlatformPathsPortContractReportOverrides {
            member: Some(PlatformPathsIdentifier::Linux),
            ..Default::default()
        });
    let report_b =
        build_platform_paths_port_contract_report(PlatformPathsPortContractReportOverrides {
            member: Some(PlatformPathsIdentifier::Windows),
            ..Default::default()
        });

    // Act
    let comparisons = [
        sel_a < sel_b,
        state_a < state_b,
        state_b < state_c,
        rec_a < rec_b,
        snap_a < snap_b,
        mem_err_a < mem_err_b,
        sub_err_a < sub_err_b,
        params_a < params_b,
        report_a < report_b,
    ];

    // Assert
    assert!(comparisons.into_iter().all(|ordered| ordered));
} // ordered_composite_types_rank_deterministically_by_variant_and_field_order

/// Covers: SI-03, BRANCH-LAYOUT-PROFILE-SYNTAX-AND-SELECTION
/// Contract: layout profiles map exhaustively to PosixAbsolute or WindowsAbsolute, subset layout kinds widen losslessly, and PlatformPathsSubstituteLayoutSelection resolves strictly by PathSyntaxKind.
/// Arrange: all four PlatformPathsSubstituteLayoutProfile variants, both PosixSubstituteLayoutKind variants, both WindowsSubstituteLayoutKind variants, and two PlatformPathsSubstituteLayoutSelection pairs.
/// Act: evaluate path_syntax(), into_layout_profile(), and resolve_for_syntax() for PosixAbsolute and WindowsAbsolute.
/// Assert: LinuxXdgFhs and MacosLibrary map to PosixAbsolute, WindowsDriveKnownFolders and WindowsUncProfileShare map to WindowsAbsolute, subset layout kinds widen to their matching profiles, and resolve_for_syntax selects the matching layout for each PathSyntaxKind.
#[test]
fn layout_profiles_and_selection_align_exhaustively_with_path_syntax() {
    // Arrange
    let linux_and_drive = build_platform_paths_substitute_layout_selection(Default::default());
    let macos_and_unc = build_platform_paths_substitute_layout_selection(
        PlatformPathsSubstituteLayoutSelectionOverrides {
            posix_layout: Some(PosixSubstituteLayoutKind::MacosLibrary),
            windows_layout: Some(WindowsSubstituteLayoutKind::WindowsUncProfileShare),
        },
    );

    // Act
    let syntaxes = PlatformPathsSubstituteLayoutProfile::ALL
        .map(PlatformPathsSubstituteLayoutProfile::path_syntax);
    let posix_widened =
        PosixSubstituteLayoutKind::ALL.map(PosixSubstituteLayoutKind::into_layout_profile);
    let windows_widened =
        WindowsSubstituteLayoutKind::ALL.map(WindowsSubstituteLayoutKind::into_layout_profile);
    let resolved = [
        linux_and_drive.resolve_for_syntax(PathSyntaxKind::PosixAbsolute),
        linux_and_drive.resolve_for_syntax(PathSyntaxKind::WindowsAbsolute),
        macos_and_unc.resolve_for_syntax(PathSyntaxKind::PosixAbsolute),
        macos_and_unc.resolve_for_syntax(PathSyntaxKind::WindowsAbsolute),
    ];

    // Assert
    assert_eq!(
        syntaxes,
        [
            PathSyntaxKind::PosixAbsolute,
            PathSyntaxKind::PosixAbsolute,
            PathSyntaxKind::WindowsAbsolute,
            PathSyntaxKind::WindowsAbsolute,
        ]
    );
    assert_eq!(
        posix_widened,
        [
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
        ]
    );
    assert_eq!(
        windows_widened,
        [
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
        ]
    );
    assert_eq!(
        resolved,
        [
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
        ]
    );
} // layout_profiles_and_selection_align_exhaustively_with_path_syntax

/// Covers: SI-03, SI-05, ST-02, BRANCH-OUTER-SCENARIO-EXPECTED-ERROR-METADATA
/// Contract: every PlatformPathsOuterRefusalScenario variant maps to its exact expected disposition, failed capability, and safe recovery action.
/// Arrange: PlatformPathsOuterRefusalScenario::ALL and an independent expected-metadata table.
/// Act: query expected_disposition(), expected_failed_capability(), and expected_recovery_action() on every variant.
/// Assert: all six scenarios match the exact expected (disposition, capability, recovery_action) tuple.
#[test]
fn outer_refusal_scenarios_map_to_exact_expected_error_metadata() {
    // Arrange
    let expected = [
        (
            PlatformPathsOuterRefusalScenario::HostPlatformUnsupported,
            PreEffectPlatformPathsDisposition::ValueRefusal,
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
        ),
        (
            PlatformPathsOuterRefusalScenario::PrincipalProfileInaccessible,
            PreEffectPlatformPathsDisposition::ValueRefusal,
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
        ),
        (
            PlatformPathsOuterRefusalScenario::HostEnvironmentRootInvalid,
            PreEffectPlatformPathsDisposition::ValueRefusal,
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
        ),
        (
            PlatformPathsOuterRefusalScenario::CoincidingOrMalformedHostRoots,
            PreEffectPlatformPathsDisposition::ValueRefusal,
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
        ),
        (
            PlatformPathsOuterRefusalScenario::DiscoveryDeadlineElapsed,
            PreEffectPlatformPathsDisposition::PreEffectFailure,
            PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
            PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
        ),
        (
            PlatformPathsOuterRefusalScenario::OsDirectoryApiUnavailable,
            PreEffectPlatformPathsDisposition::PreEffectFailure,
            PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
            PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
        ),
    ];

    // Act
    let actual: Vec<_> = PlatformPathsOuterRefusalScenario::ALL
        .into_iter()
        .map(|scenario| {
            (
                scenario,
                scenario.expected_disposition(),
                scenario.expected_failed_capability(),
                scenario.expected_recovery_action(),
            )
        })
        .collect();

    // Assert
    assert_eq!(actual.as_slice(), expected.as_slice());
} // outer_refusal_scenarios_map_to_exact_expected_error_metadata
