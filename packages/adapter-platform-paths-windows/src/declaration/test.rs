//! Unit tests for [`super`] covering static Windows member-declaration assembly across zero-retry and retry-enabled admitted settings.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsCallBoundsConstructorParamsOverrides,
    PlatformPathsIdentifier, PlatformPathsIrreversibilityMode, PlatformPathsSlotRelation,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope,
    build_platform_paths_call_bounds_constructor_params,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::{
    WindowsPlatformPathsSettingsConstructorParamsOverrides, build_windows_platform_paths_settings,
};

use super::{
    WINDOWS_PLATFORM_PATHS_ACCEPTED_PRINCIPAL_FORMS,
    WINDOWS_PLATFORM_PATHS_ADMITTED_EXECUTION_SCOPES,
    WINDOWS_PLATFORM_PATHS_CAN_RAISE_POST_ADMISSION_REFUSAL,
    WINDOWS_PLATFORM_PATHS_CAN_REFUSE_AFTER_OWN_EFFECT,
    WINDOWS_PLATFORM_PATHS_CRASH_REPETITION_SAFE,
    WINDOWS_PLATFORM_PATHS_HAS_INNER_FAMILY_SELECTIONS,
    WINDOWS_PLATFORM_PATHS_IRREVERSIBILITY_MODE, WINDOWS_PLATFORM_PATHS_MEMBER,
    WINDOWS_PLATFORM_PATHS_PATH_SYNTAX, WINDOWS_PLATFORM_PATHS_REQUIRED_SLOT_RELATIONS,
    WINDOWS_PLATFORM_PATHS_SUPPORTED_ARCHITECTURES,
    WINDOWS_PLATFORM_PATHS_SUPPORTED_PERMISSION_SCOPES, WindowsPlatformPathsDeclarationFn,
    WindowsPlatformPathsDeclarationPayloadOverrides, build_windows_platform_paths_declaration_deps,
    build_windows_platform_paths_declaration_params,
    build_windows_platform_paths_declaration_payload,
    build_windows_platform_paths_member_declaration,
    mock_windows_platform_paths_member_declaration, windows_platform_paths_member_declaration,
};

/// Covers: SI-03, SI-05, ST-02, BRANCH-WINDOWS-DECL-NO-RETRIES
/// Contract: when admitted settings have max_retry_attempts == 0, windows_platform_paths_member_declaration returns the Windows PlatformPathsMemberDeclaration with WindowsAbsolute syntax, matching path_byte_limit, all fixed sets and read-only leaf posture flags, and an empty retryable_transient_failures set.
/// Arrange: admitted WindowsPlatformPathsSettings with max_path_bytes = 260, max_retry_attempts = 0, retry_base_backoff_millis = 0, and empty retryable_transient_failures wrapped in WindowsPlatformPathsDeclarationPayload.
/// Act:     invoke windows_platform_paths_member_declaration via WindowsPlatformPathsDeclarationFn.
/// Assert:  member is Windows, path_syntax is WindowsAbsolute, accepted_principal_forms is {EvmBytes20, ProtocolBytes64}, supported_architectures is {X86_64, Aarch64}, supported_permission_scopes is {HolderUserExclusive, ServicePrincipalExclusive}, max_supported_path_bytes_u16 is 260, required_slot_relations equals PlatformPathsSlotRelation::ALL, admitted_execution_scopes equals ExecutionIdempotencyScopeKind::ALL, retryable_transient_failures is empty, irreversibility_mode is NonIrreversibleReadOnly, crash_repetition_safe is true, can_raise_post_admission_refusal is true, can_refuse_after_own_effect is false, and has_inner_family_selections is false.
#[test]
fn windows_member_declaration_no_retries_propagates_limit_and_empty_retryable_set() {
    // Arrange
    let deps = build_windows_platform_paths_declaration_deps();
    let params = build_windows_platform_paths_declaration_params();
    let settings = build_windows_platform_paths_settings(
        WindowsPlatformPathsSettingsConstructorParamsOverrides {
            max_path_bytes: Some(260),
            call_bounds: Some(build_platform_paths_call_bounds_constructor_params(
                PlatformPathsCallBoundsConstructorParamsOverrides {
                    max_retry_attempts: Some(0),
                    retry_base_backoff_millis: Some(0),
                    retryable_transient_failures: Some(BTreeSet::new()),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let expected_limit = settings.path_byte_limit();
    let payload = build_windows_platform_paths_declaration_payload(
        WindowsPlatformPathsDeclarationPayloadOverrides {
            settings: Some(settings),
        },
    );
    let func: WindowsPlatformPathsDeclarationFn = windows_platform_paths_member_declaration;

    // Act
    let declaration = func(&deps, params, payload);

    // Assert
    assert_eq!(declaration.member(), PlatformPathsIdentifier::Windows);
    assert_eq!(declaration.path_syntax(), PathSyntaxKind::WindowsAbsolute);
    assert_eq!(
        declaration.accepted_principal_forms(),
        &BTreeSet::from([
            PrincipalIdFormDescriptor::EvmBytes20,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ])
    );
    assert_eq!(
        declaration.supported_architectures(),
        &BTreeSet::from([
            HostArchitectureIdentifier::X86_64,
            HostArchitectureIdentifier::Aarch64,
        ])
    );
    assert_eq!(
        declaration.supported_permission_scopes(),
        &BTreeSet::from([
            PrincipalPermissionScope::HolderUserExclusive,
            PrincipalPermissionScope::ServicePrincipalExclusive,
        ])
    );
    assert_eq!(declaration.max_supported_path_bytes(), expected_limit);
    assert_eq!(declaration.max_supported_path_bytes_u16(), 260);
    assert_eq!(
        declaration.required_slot_relations(),
        &PlatformPathsSlotRelation::ALL.into_iter().collect()
    );
    assert_eq!(
        declaration.admitted_execution_scopes(),
        &ExecutionIdempotencyScopeKind::ALL.into_iter().collect()
    );
    assert!(declaration.retryable_transient_failures().is_empty());
    assert_eq!(
        declaration.irreversibility_mode(),
        PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly
    );
    assert!(declaration.crash_repetition_safe());
    assert!(declaration.can_raise_post_admission_refusal());
    assert!(!declaration.can_refuse_after_own_effect());
    assert!(!declaration.has_inner_family_selections());
} // windows_member_declaration_no_retries_propagates_limit_and_empty_retryable_set

/// Covers: SI-03, SI-05, ST-02, BRANCH-WINDOWS-DECL-WITH-RETRIES
/// Contract: when admitted settings have max_retry_attempts >= 1, windows_platform_paths_member_declaration copies path_byte_limit and the exact non-empty retryable_transient_failures subset verbatim alongside fixed Windows constants.
/// Arrange: admitted WindowsPlatformPathsSettings with max_path_bytes = 1_024, max_retry_attempts = 2, retry_base_backoff_millis = 50, and single-element retryable_transient_failures {OsEnvironmentLookupBusy}.
/// Act:     invoke windows_platform_paths_member_declaration.
/// Assert:  member is Windows, path_syntax is WindowsAbsolute, max_supported_path_bytes_u16 is 1_024, retryable_transient_failures equals {OsEnvironmentLookupBusy} verbatim, and has_inner_family_selections is false.
#[test]
fn windows_member_declaration_with_retries_preserves_subset_and_ceiling() {
    // Arrange
    let deps = build_windows_platform_paths_declaration_deps();
    let params = build_windows_platform_paths_declaration_params();
    let expected_failures =
        BTreeSet::from([PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy]);
    let settings = build_windows_platform_paths_settings(
        WindowsPlatformPathsSettingsConstructorParamsOverrides {
            max_path_bytes: Some(1_024),
            call_bounds: Some(build_platform_paths_call_bounds_constructor_params(
                PlatformPathsCallBoundsConstructorParamsOverrides {
                    max_retry_attempts: Some(2),
                    retry_base_backoff_millis: Some(50),
                    retryable_transient_failures: Some(expected_failures.clone()),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let payload = build_windows_platform_paths_declaration_payload(
        WindowsPlatformPathsDeclarationPayloadOverrides {
            settings: Some(settings),
        },
    );

    // Act
    let declaration = windows_platform_paths_member_declaration(&deps, params, payload);

    // Assert
    assert_eq!(declaration.member(), PlatformPathsIdentifier::Windows);
    assert_eq!(declaration.path_syntax(), PathSyntaxKind::WindowsAbsolute);
    assert_eq!(declaration.max_supported_path_bytes_u16(), 1_024);
    assert_eq!(
        declaration.retryable_transient_failures(),
        &expected_failures
    );
    assert!(!declaration.has_inner_family_selections());
} // windows_member_declaration_with_retries_preserves_subset_and_ceiling

/// Covers: SI-03, SI-05, ST-02, BRANCH-WINDOWS-DECL-WITH-RETRIES
/// Contract: default admitted WindowsPlatformPathsSettings with retries enabled produces a declaration matching build_windows_platform_paths_member_declaration with both transient failure classes and 4_096 byte ceiling.
/// Arrange: default declaration deps, params, and payload from test-support builders.
/// Act:     invoke windows_platform_paths_member_declaration.
/// Assert:  max_supported_path_bytes_u16 is 4_096, retryable_transient_failures contains both OsEnvironmentLookupBusy and PlatformDirectoryApiTemporarilyUnavailable, and result equals build_windows_platform_paths_member_declaration().
#[test]
fn windows_member_declaration_with_default_retries_matches_builder() {
    // Arrange
    let deps = build_windows_platform_paths_declaration_deps();
    let params = build_windows_platform_paths_declaration_params();
    let payload = build_windows_platform_paths_declaration_payload(
        WindowsPlatformPathsDeclarationPayloadOverrides::default(),
    );

    // Act
    let declaration = windows_platform_paths_member_declaration(&deps, params, payload);

    // Assert
    assert_eq!(declaration.max_supported_path_bytes_u16(), 4_096);
    assert_eq!(
        declaration.retryable_transient_failures(),
        &BTreeSet::from([
            PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
            PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable,
        ])
    );
    assert_eq!(
        declaration,
        build_windows_platform_paths_member_declaration()
    );
} // windows_member_declaration_with_default_retries_matches_builder

/// Covers: SI-03, SI-05, ST-02, BRANCH-WINDOWS-DECL-WITH-RETRIES
/// Contract: static Windows declaration constants declare the exact leaf read-only WindowsAbsolute posture and mock_windows_platform_paths_member_declaration conforms to WindowsPlatformPathsDeclarationFn.
/// Arrange: default deps, params, payload, and function pointer binding mock_windows_platform_paths_member_declaration to WindowsPlatformPathsDeclarationFn.
/// Act:     invoke the mock via the production function pointer type.
/// Assert:  all twelve WINDOWS_PLATFORM_PATHS_* constants match their declared values and the mock returns build_windows_platform_paths_member_declaration().
#[test]
fn windows_declaration_constants_and_mock_conform_to_static_posture() {
    // Arrange
    let deps = build_windows_platform_paths_declaration_deps();
    let params = build_windows_platform_paths_declaration_params();
    let payload = build_windows_platform_paths_declaration_payload(
        WindowsPlatformPathsDeclarationPayloadOverrides::default(),
    );
    let mock_fn: WindowsPlatformPathsDeclarationFn = mock_windows_platform_paths_member_declaration;

    // Act
    let mocked = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(
        WINDOWS_PLATFORM_PATHS_MEMBER,
        PlatformPathsIdentifier::Windows
    );
    assert_eq!(
        WINDOWS_PLATFORM_PATHS_PATH_SYNTAX,
        PathSyntaxKind::WindowsAbsolute
    );
    assert_eq!(
        WINDOWS_PLATFORM_PATHS_IRREVERSIBILITY_MODE,
        PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly
    );
    const {
        assert!(WINDOWS_PLATFORM_PATHS_CRASH_REPETITION_SAFE);
        assert!(WINDOWS_PLATFORM_PATHS_CAN_RAISE_POST_ADMISSION_REFUSAL);
        assert!(!WINDOWS_PLATFORM_PATHS_CAN_REFUSE_AFTER_OWN_EFFECT);
        assert!(!WINDOWS_PLATFORM_PATHS_HAS_INNER_FAMILY_SELECTIONS);
    };
    assert_eq!(
        WINDOWS_PLATFORM_PATHS_ACCEPTED_PRINCIPAL_FORMS,
        PrincipalIdFormDescriptor::ALL
    );
    assert_eq!(
        WINDOWS_PLATFORM_PATHS_SUPPORTED_ARCHITECTURES,
        HostArchitectureIdentifier::ALL
    );
    assert_eq!(
        WINDOWS_PLATFORM_PATHS_SUPPORTED_PERMISSION_SCOPES,
        PrincipalPermissionScope::ALL
    );
    assert_eq!(
        WINDOWS_PLATFORM_PATHS_REQUIRED_SLOT_RELATIONS,
        PlatformPathsSlotRelation::ALL
    );
    assert_eq!(
        WINDOWS_PLATFORM_PATHS_ADMITTED_EXECUTION_SCOPES,
        ExecutionIdempotencyScopeKind::ALL
    );
    assert_eq!(mocked, build_windows_platform_paths_member_declaration());
} // windows_declaration_constants_and_mock_conform_to_static_posture
