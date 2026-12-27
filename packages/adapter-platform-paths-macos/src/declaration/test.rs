//! Unit tests covering static macOS capability constants, `declare_macos_platform_paths_member` branches, and `test-support` builders for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, MAX_STORE_ROOT_PATH_BYTES, MIN_STORE_ROOT_PATH_BYTES,
    PathSyntaxKind, PlatformPathsCallBoundsConstructorParams, PlatformPathsIdentifier,
    PlatformPathsIrreversibilityMode, PlatformPathsMemberDeclaration, PlatformPathsSlotRelation,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, StoreRootKind,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::{
    DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_MACOS_MAX_PATH_BYTES,
    DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS, MacosPlatformPathsSettingsConstructorParamsOverrides,
    build_macos_platform_paths_settings,
};

use super::{
    DeclareMacosPlatformPathsMemberDepsOverrides, DeclareMacosPlatformPathsMemberFn,
    DeclareMacosPlatformPathsMemberParamsOverrides,
    DeclareMacosPlatformPathsMemberPayloadOverrides, MACOS_ACCEPTED_PRINCIPAL_FORMS,
    MACOS_ADMITTED_EXECUTION_SCOPES, MACOS_PLATFORM_PATHS_MEMBER, MACOS_PLATFORM_PATHS_SYNTAX,
    MACOS_SUPPORTED_ARCHITECTURES, MACOS_SUPPORTED_PERMISSION_SCOPES,
    build_declare_macos_platform_paths_member_deps,
    build_declare_macos_platform_paths_member_params,
    build_declare_macos_platform_paths_member_payload,
    build_macos_platform_paths_member_declaration, declare_macos_platform_paths_member,
};

fn assert_common_macos_member_invariants(
    declaration: &PlatformPathsMemberDeclaration,
    expected_max_path_bytes: u16,
    expected_retryable_failures: &BTreeSet<PlatformPathsTransientFailureClass>,
) {
    let expected_principals: BTreeSet<PrincipalIdFormDescriptor> =
        PrincipalIdFormDescriptor::ALL.into_iter().collect();
    let expected_architectures: BTreeSet<HostArchitectureIdentifier> =
        HostArchitectureIdentifier::ALL.into_iter().collect();
    let expected_scopes: BTreeSet<PrincipalPermissionScope> =
        PrincipalPermissionScope::ALL.into_iter().collect();
    let expected_relations: BTreeSet<PlatformPathsSlotRelation> =
        PlatformPathsSlotRelation::ALL.into_iter().collect();
    let expected_exec_scopes: BTreeSet<ExecutionIdempotencyScopeKind> =
        ExecutionIdempotencyScopeKind::ALL.into_iter().collect();

    assert_eq!(declaration.member(), PlatformPathsIdentifier::Macos);
    assert_eq!(declaration.path_syntax(), PathSyntaxKind::PosixAbsolute);
    assert_eq!(declaration.accepted_principal_forms(), &expected_principals);
    assert_eq!(
        declaration.supported_architectures(),
        &expected_architectures
    );
    assert_eq!(declaration.supported_permission_scopes(), &expected_scopes);
    assert_eq!(
        declaration.max_supported_path_bytes().as_u16(),
        expected_max_path_bytes
    );
    assert_eq!(
        declaration.max_supported_path_bytes_u16(),
        expected_max_path_bytes
    );
    assert_eq!(declaration.required_slot_relations(), &expected_relations);
    assert_eq!(
        declaration.admitted_execution_scopes(),
        &expected_exec_scopes
    );
    assert_eq!(
        declaration.retryable_transient_failures(),
        expected_retryable_failures
    );
    assert_eq!(
        declaration.irreversibility_mode(),
        PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly
    );
    assert!(declaration.crash_repetition_safe());
    assert!(declaration.can_raise_post_admission_refusal());
    assert!(!declaration.can_refuse_after_own_effect());
    assert!(!declaration.has_inner_family_selections());
}

// Covers: SI-03, SI-05, ST-02, BRANCH-MACOS-DECLARATION-NO-RETRIES
// Contract: Given admitted macOS settings with zero-retry call bounds, any valid path-byte limit, and optional store-root overrides, declare_macos_platform_paths_member projects all static macOS capabilities, the admitted path-byte limit, and an empty retryable_transient_failures set into PlatformPathsMemberDeclaration.
// Arrange: Two zero-retry macOS settings fixtures — one at MIN_STORE_ROOT_PATH_BYTES with no overrides and one at MAX_STORE_ROOT_PATH_BYTES with distinct canonical macOS store-root overrides — plus fieldless deps and params.
// Act: Invoke declare_macos_platform_paths_member through the DeclareMacosPlatformPathsMemberFn function pointer alias for both fixtures.
// Assert: Both declarations carry Macos, PosixAbsolute, all principal/architecture/permission/slot-relation/execution-scope invariants, the exact admitted path-byte limits, empty retryable_transient_failures, NonIrreversibleReadOnly, and read-only leaf-adapter booleans.
#[test]
fn declare_macos_member_projects_zero_retry_settings_and_path_limits() {
    // Arrange
    let declare_fn: DeclareMacosPlatformPathsMemberFn = declare_macos_platform_paths_member;
    let deps = build_declare_macos_platform_paths_member_deps(
        DeclareMacosPlatformPathsMemberDepsOverrides::default(),
    );
    let params = build_declare_macos_platform_paths_member_params(
        DeclareMacosPlatformPathsMemberParamsOverrides::default(),
    );
    let zero_retry_bounds = PlatformPathsCallBoundsConstructorParams {
        deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
        max_retry_attempts: 0,
        retry_base_backoff_millis: 0,
        retryable_transient_failures: BTreeSet::new(),
    };
    let min_settings =
        build_macos_platform_paths_settings(MacosPlatformPathsSettingsConstructorParamsOverrides {
            max_path_bytes: Some(MIN_STORE_ROOT_PATH_BYTES),
            call_bounds: Some(zero_retry_bounds.clone()),
            ..Default::default()
        });
    let mut overrides_map = BTreeMap::new();
    overrides_map.insert(
        StoreRootKind::Config,
        "/Users/holder/Library/Application Support/ChainTorrent/config".to_owned(),
    );
    overrides_map.insert(
        StoreRootKind::LogsAndMetrics,
        "/Users/holder/Library/Logs/ChainTorrent".to_owned(),
    );
    let max_settings_with_overrides =
        build_macos_platform_paths_settings(MacosPlatformPathsSettingsConstructorParamsOverrides {
            max_path_bytes: Some(MAX_STORE_ROOT_PATH_BYTES),
            call_bounds: Some(zero_retry_bounds),
            store_root_overrides: Some(overrides_map),
            ..Default::default()
        });
    let min_payload = build_declare_macos_platform_paths_member_payload(
        DeclareMacosPlatformPathsMemberPayloadOverrides {
            settings: Some(min_settings),
        },
    );
    let max_payload = build_declare_macos_platform_paths_member_payload(
        DeclareMacosPlatformPathsMemberPayloadOverrides {
            settings: Some(max_settings_with_overrides),
        },
    );

    // Act
    let min_declaration = declare_fn(&deps, params, min_payload);
    let max_declaration = declare_fn(&deps, params, max_payload);

    // Assert
    let empty_failures = BTreeSet::new();
    assert_common_macos_member_invariants(
        &min_declaration,
        MIN_STORE_ROOT_PATH_BYTES,
        &empty_failures,
    );
    assert_common_macos_member_invariants(
        &max_declaration,
        MAX_STORE_ROOT_PATH_BYTES,
        &empty_failures,
    );
} // declare_macos_member_projects_zero_retry_settings_and_path_limits

// Covers: SI-03, SI-05, ST-02, BRANCH-MACOS-DECLARATION-WITH-RETRIES
// Contract: Given admitted macOS settings with retry-enabled call bounds (both a single transient failure subset and all transient failure classes) and optional store-root overrides, declare_macos_platform_paths_member projects all static macOS capabilities, the admitted path-byte limit, and the exact admitted retryable_transient_failures set.
// Arrange: One retry-enabled settings fixture with a single transient failure class (OsEnvironmentLookupBusy) and a store-root override, and one default retry-enabled fixture built through build_macos_platform_paths_member_declaration.
// Act: Invoke declare_macos_platform_paths_member on the subset fixture and build_macos_platform_paths_member_declaration on default overrides.
// Assert: Both declarations carry all macOS capability and leaf-adapter invariants, matching their respective admitted path-byte limits and exact retryable_transient_failures sets.
#[test]
fn declare_macos_member_projects_retry_enabled_settings_and_builder_defaults() {
    // Arrange
    let deps = build_declare_macos_platform_paths_member_deps(
        DeclareMacosPlatformPathsMemberDepsOverrides::default(),
    );
    let params = build_declare_macos_platform_paths_member_params(
        DeclareMacosPlatformPathsMemberParamsOverrides::default(),
    );
    let subset_failures: BTreeSet<PlatformPathsTransientFailureClass> =
        BTreeSet::from([PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy]);
    let mut overrides_map = BTreeMap::new();
    overrides_map.insert(
        StoreRootKind::Temporary,
        "/Users/holder/Library/Caches/ChainTorrent/tmp".to_owned(),
    );
    let subset_settings =
        build_macos_platform_paths_settings(MacosPlatformPathsSettingsConstructorParamsOverrides {
            max_path_bytes: Some(512),
            call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
                max_retry_attempts: 1,
                retry_base_backoff_millis: DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS,
                retryable_transient_failures: subset_failures.clone(),
            }),
            store_root_overrides: Some(overrides_map),
            ..Default::default()
        });
    let subset_payload = build_declare_macos_platform_paths_member_payload(
        DeclareMacosPlatformPathsMemberPayloadOverrides {
            settings: Some(subset_settings),
        },
    );

    // Act
    let subset_declaration = declare_macos_platform_paths_member(&deps, params, subset_payload);
    let default_declaration = build_macos_platform_paths_member_declaration(
        DeclareMacosPlatformPathsMemberPayloadOverrides::default(),
    );

    // Assert
    let all_failures: BTreeSet<PlatformPathsTransientFailureClass> =
        PlatformPathsTransientFailureClass::ALL
            .into_iter()
            .collect();
    assert_common_macos_member_invariants(&subset_declaration, 512, &subset_failures);
    assert_common_macos_member_invariants(
        &default_declaration,
        DEFAULT_MACOS_MAX_PATH_BYTES,
        &all_failures,
    );
} // declare_macos_member_projects_retry_enabled_settings_and_builder_defaults

// Covers: SI-03, SI-05, ST-02
// Contract: Declared static macOS capability constants match the closed macOS member identifier, POSIX absolute syntax, and strictly ascending canonical closed-set slices for principals, architectures, permission scopes, and execution scopes.
// Arrange: Read the six public macOS declaration constants from crate::declaration.
// Act: Compare each constant against its canonical platform_paths_port, protocol_products, and boundary_wrappers closed sets.
// Assert: MACOS_PLATFORM_PATHS_MEMBER is Macos, MACOS_PLATFORM_PATHS_SYNTAX is PosixAbsolute, and all four array constants match their respective ALL slices in exact order.
#[test]
fn static_macos_declaration_constants_match_closed_capability_sets() {
    // Arrange
    let member = MACOS_PLATFORM_PATHS_MEMBER;
    let syntax = MACOS_PLATFORM_PATHS_SYNTAX;
    let principals = MACOS_ACCEPTED_PRINCIPAL_FORMS;
    let architectures = MACOS_SUPPORTED_ARCHITECTURES;
    let permission_scopes = MACOS_SUPPORTED_PERMISSION_SCOPES;
    let execution_scopes = MACOS_ADMITTED_EXECUTION_SCOPES;

    // Act
    let expected_principals = PrincipalIdFormDescriptor::ALL;
    let expected_architectures = HostArchitectureIdentifier::ALL;
    let expected_permission_scopes = PrincipalPermissionScope::ALL;
    let expected_execution_scopes = ExecutionIdempotencyScopeKind::ALL;

    // Assert
    assert_eq!(member, PlatformPathsIdentifier::Macos);
    assert_eq!(syntax, PathSyntaxKind::PosixAbsolute);
    assert_eq!(principals, expected_principals);
    assert_eq!(architectures, expected_architectures);
    assert_eq!(permission_scopes, expected_permission_scopes);
    assert_eq!(execution_scopes, expected_execution_scopes);
} // static_macos_declaration_constants_match_closed_capability_sets
