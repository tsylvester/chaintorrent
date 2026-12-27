//! Unit tests for [`super`] verifying static closed-set ordering invariants and infallible Linux member-declaration projection across zero-retry and retry-enabled settings.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsIdentifier, PlatformPathsIrreversibilityMode, PlatformPathsSlotRelation,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::{
    DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS, LinuxPlatformPathsSettingsConstructorParamsOverrides,
    build_linux_platform_paths_settings,
};

use super::declare_linux_platform_paths_member;
use super::interface::{
    DeclareLinuxPlatformPathsMemberFn, LINUX_ACCEPTED_PRINCIPAL_FORMS,
    LINUX_ADMITTED_EXECUTION_SCOPES, LINUX_CAN_RAISE_POST_ADMISSION_REFUSAL,
    LINUX_CAN_REFUSE_AFTER_OWN_EFFECT, LINUX_CRASH_REPETITION_SAFE,
    LINUX_HAS_INNER_FAMILY_SELECTIONS, LINUX_IRREVERSIBILITY_MODE, LINUX_PATH_SYNTAX,
    LINUX_PLATFORM_PATHS_IDENTIFIER, LINUX_REQUIRED_SLOT_RELATIONS, LINUX_SUPPORTED_ARCHITECTURES,
    LINUX_SUPPORTED_PERMISSION_SCOPES,
};
use super::mock::{
    LinuxPlatformPathsDeclarationDepsOverrides, LinuxPlatformPathsDeclarationParamsOverrides,
    LinuxPlatformPathsDeclarationPayloadOverrides, build_linux_platform_paths_declaration_deps,
    build_linux_platform_paths_declaration_params, build_linux_platform_paths_declaration_payload,
    build_linux_platform_paths_member_declaration, mock_declare_linux_platform_paths_member,
};

/// Covers: SI-03, SI-05, ST-02, BRANCH-CLOSED-SET-ORDER
/// Contract: every static Linux closed-set slice is ordered strictly ascending under derived Ord, ascending nonzero wire_code on wire-coded identifiers, and ascending widened IdempotencyScopeKind::tag on execution scopes, matching BTreeSet iteration order alongside fixed scalar Linux constants.
/// Arrange: all five static Linux closed-set slices and seven scalar Linux declaration constants.
/// Act: collect each slice into a BTreeSet and inspect adjacent Ord, wire_code, and scope-tag pairs.
/// Assert: scalar constants equal their declared Linux values, every BTreeSet iteration matches its slice identically, and every adjacent pair is strictly ascending in Ord and wire_code/tag with nonzero wire codes.
#[test]
fn closed_set_static_slices_preserve_strictly_ascending_ord_wire_code_and_tag_order() {
    // Arrange
    let principal_forms = LINUX_ACCEPTED_PRINCIPAL_FORMS;
    let architectures = LINUX_SUPPORTED_ARCHITECTURES;
    let permission_scopes = LINUX_SUPPORTED_PERMISSION_SCOPES;
    let slot_relations = LINUX_REQUIRED_SLOT_RELATIONS;
    let execution_scopes = LINUX_ADMITTED_EXECUTION_SCOPES;

    // Act
    let principal_set: Vec<PrincipalIdFormDescriptor> = principal_forms
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let arch_set: Vec<HostArchitectureIdentifier> = architectures
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let perm_set: Vec<PrincipalPermissionScope> = permission_scopes
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let rel_set: Vec<PlatformPathsSlotRelation> = slot_relations
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let exec_set: Vec<ExecutionIdempotencyScopeKind> = execution_scopes
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        LINUX_PLATFORM_PATHS_IDENTIFIER,
        PlatformPathsIdentifier::Linux
    );
    assert_eq!(LINUX_PATH_SYNTAX, PathSyntaxKind::PosixAbsolute);
    assert_eq!(
        LINUX_IRREVERSIBILITY_MODE,
        PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly
    );
    const {
        assert!(LINUX_CRASH_REPETITION_SAFE);
        assert!(LINUX_CAN_RAISE_POST_ADMISSION_REFUSAL);
        assert!(!LINUX_CAN_REFUSE_AFTER_OWN_EFFECT);
        assert!(!LINUX_HAS_INNER_FAMILY_SELECTIONS);
    }

    assert_eq!(principal_set.as_slice(), &principal_forms);
    for item in principal_forms {
        assert!(item.wire_code() > 0);
    }
    for pair in principal_forms.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }

    assert_eq!(arch_set.as_slice(), &architectures);
    for item in architectures {
        assert!(item.wire_code() > 0);
    }
    for pair in architectures.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }

    assert_eq!(perm_set.as_slice(), &permission_scopes);
    for item in permission_scopes {
        assert!(item.wire_code() > 0);
    }
    for pair in permission_scopes.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }

    assert_eq!(rel_set.as_slice(), &slot_relations);
    for item in slot_relations {
        assert!(item.wire_code() > 0);
    }
    for pair in slot_relations.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }

    assert_eq!(exec_set.as_slice(), &execution_scopes);
    for pair in execution_scopes.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].into_scope_kind().tag() < pair[1].into_scope_kind().tag());
    }
} // closed_set_static_slices_preserve_strictly_ascending_ord_wire_code_and_tag_order

/// Covers: SI-03, SI-05, ST-02, BRANCH-LINUX-DECLARATION-NO-RETRIES
/// Contract: when settings carry max_retry_attempts == 0 and empty retryable_transient_failures, declare_linux_platform_paths_member returns a Linux PosixAbsolute PlatformPathsMemberDeclaration with matching path_byte_limit, empty retryable_transient_failures, complete closed capability sets, and read-only leaf-adapter invariants.
/// Arrange: validated LinuxPlatformPathsSettings with max_path_bytes 256 and zero-retry call bounds, plus built declaration deps, params, and payload.
/// Act: invoke declare_linux_platform_paths_member through its DeclareLinuxPlatformPathsMemberFn signature.
/// Assert: returned declaration binds Linux, PosixAbsolute, path_byte_limit 256, empty retryable_transient_failures, all PrincipalIdFormDescriptor/HostArchitectureIdentifier/PrincipalPermissionScope/PlatformPathsSlotRelation/ExecutionIdempotencyScopeKind members, NonIrreversibleReadOnly, crash_repetition_safe true, can_raise_post_admission_refusal true, can_refuse_after_own_effect false, and has_inner_family_selections false.
#[test]
fn declare_linux_platform_paths_member_projects_zero_retry_settings() {
    // Arrange
    let settings =
        build_linux_platform_paths_settings(LinuxPlatformPathsSettingsConstructorParamsOverrides {
            max_path_bytes: Some(256),
            call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                deadline_millis: DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS,
                max_retry_attempts: 0,
                retry_base_backoff_millis: 0,
                retryable_transient_failures: BTreeSet::new(),
            }),
            ..LinuxPlatformPathsSettingsConstructorParamsOverrides::default()
        });
    let deps = build_linux_platform_paths_declaration_deps(
        LinuxPlatformPathsDeclarationDepsOverrides::default(),
    );
    let params = build_linux_platform_paths_declaration_params(
        LinuxPlatformPathsDeclarationParamsOverrides::default(),
    );
    let payload = build_linux_platform_paths_declaration_payload(
        &settings,
        LinuxPlatformPathsDeclarationPayloadOverrides::default(),
    );
    let declare_fn: DeclareLinuxPlatformPathsMemberFn = declare_linux_platform_paths_member;

    // Act
    let declaration = declare_fn(&deps, params, payload);

    // Assert
    assert_eq!(declaration.member(), PlatformPathsIdentifier::Linux);
    assert_eq!(declaration.path_syntax(), PathSyntaxKind::PosixAbsolute);
    assert_eq!(
        declaration.max_supported_path_bytes(),
        settings.path_byte_limit()
    );
    assert_eq!(declaration.max_supported_path_bytes_u16(), 256);
    assert!(declaration.retryable_transient_failures().is_empty());
    assert_eq!(
        declaration.accepted_principal_forms(),
        &LINUX_ACCEPTED_PRINCIPAL_FORMS.into_iter().collect()
    );
    assert_eq!(
        declaration.supported_architectures(),
        &LINUX_SUPPORTED_ARCHITECTURES.into_iter().collect()
    );
    assert_eq!(
        declaration.supported_permission_scopes(),
        &LINUX_SUPPORTED_PERMISSION_SCOPES.into_iter().collect()
    );
    assert_eq!(
        declaration.required_slot_relations(),
        &LINUX_REQUIRED_SLOT_RELATIONS.into_iter().collect()
    );
    assert_eq!(
        declaration.admitted_execution_scopes(),
        &LINUX_ADMITTED_EXECUTION_SCOPES.into_iter().collect()
    );
    assert_eq!(
        declaration.irreversibility_mode(),
        PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly
    );
    assert!(declaration.crash_repetition_safe());
    assert!(declaration.can_raise_post_admission_refusal());
    assert!(!declaration.can_refuse_after_own_effect());
    assert!(!declaration.has_inner_family_selections());
} // declare_linux_platform_paths_member_projects_zero_retry_settings

/// Covers: SI-03, SI-05, ST-02, BRANCH-LINUX-DECLARATION-WITH-RETRIES
/// Contract: when settings carry max_retry_attempts >= 1 and a non-empty retryable_transient_failures subset, declare_linux_platform_paths_member returns a Linux PosixAbsolute PlatformPathsMemberDeclaration preserving the admitted path_byte_limit and exact retryable_transient_failures set alongside complete capability sets and read-only leaf-adapter invariants.
/// Arrange: two validated LinuxPlatformPathsSettings fixtures (one single-class subset with max_path_bytes 1_024 and one full-set fixture with default Linux bounds) plus built declaration deps and params.
/// Act: invoke declare_linux_platform_paths_member on each fixture payload.
/// Assert: each returned declaration matches Linux, PosixAbsolute, its exact path_byte_limit, its exact retryable_transient_failures subset, all closed Linux capability sets, NonIrreversibleReadOnly, and leaf-adapter boolean invariants.
#[test]
fn declare_linux_platform_paths_member_projects_retry_enabled_settings() {
    // Arrange
    let single_class_failures: BTreeSet<PlatformPathsTransientFailureClass> =
        [PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy]
            .into_iter()
            .collect();
    let subset_settings =
        build_linux_platform_paths_settings(LinuxPlatformPathsSettingsConstructorParamsOverrides {
            max_path_bytes: Some(1_024),
            call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                deadline_millis: DEFAULT_LINUX_DISCOVERY_DEADLINE_MILLIS,
                max_retry_attempts: 1,
                retry_base_backoff_millis: 25,
                retryable_transient_failures: single_class_failures.clone(),
            }),
            ..LinuxPlatformPathsSettingsConstructorParamsOverrides::default()
        });
    let full_settings = build_linux_platform_paths_settings(
        LinuxPlatformPathsSettingsConstructorParamsOverrides::default(),
    );
    let deps = build_linux_platform_paths_declaration_deps(
        LinuxPlatformPathsDeclarationDepsOverrides::default(),
    );
    let params = build_linux_platform_paths_declaration_params(
        LinuxPlatformPathsDeclarationParamsOverrides::default(),
    );

    // Act
    let subset_declaration = declare_linux_platform_paths_member(
        &deps,
        params,
        build_linux_platform_paths_declaration_payload(
            &subset_settings,
            LinuxPlatformPathsDeclarationPayloadOverrides::default(),
        ),
    );
    let full_declaration = declare_linux_platform_paths_member(
        &deps,
        params,
        build_linux_platform_paths_declaration_payload(
            &full_settings,
            LinuxPlatformPathsDeclarationPayloadOverrides::default(),
        ),
    );

    // Assert
    for (declaration, settings, expected_failures) in [
        (
            &subset_declaration,
            &subset_settings,
            &single_class_failures,
        ),
        (
            &full_declaration,
            &full_settings,
            full_settings.call_bounds().retryable_transient_failures(),
        ),
    ] {
        assert_eq!(declaration.member(), PlatformPathsIdentifier::Linux);
        assert_eq!(declaration.path_syntax(), PathSyntaxKind::PosixAbsolute);
        assert_eq!(
            declaration.max_supported_path_bytes(),
            settings.path_byte_limit()
        );
        assert_eq!(
            declaration.retryable_transient_failures(),
            expected_failures
        );
        assert_eq!(
            declaration.accepted_principal_forms(),
            &LINUX_ACCEPTED_PRINCIPAL_FORMS.into_iter().collect()
        );
        assert_eq!(
            declaration.supported_architectures(),
            &LINUX_SUPPORTED_ARCHITECTURES.into_iter().collect()
        );
        assert_eq!(
            declaration.supported_permission_scopes(),
            &LINUX_SUPPORTED_PERMISSION_SCOPES.into_iter().collect()
        );
        assert_eq!(
            declaration.required_slot_relations(),
            &LINUX_REQUIRED_SLOT_RELATIONS.into_iter().collect()
        );
        assert_eq!(
            declaration.admitted_execution_scopes(),
            &LINUX_ADMITTED_EXECUTION_SCOPES.into_iter().collect()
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
} // declare_linux_platform_paths_member_projects_retry_enabled_settings

/// Covers: SI-03, SI-05, ST-02, BRANCH-LINUX-DECLARATION-WITH-RETRIES
/// Contract: mock_declare_linux_platform_paths_member conforms to DeclareLinuxPlatformPathsMemberFn and returns the default valid Linux PlatformPathsMemberDeclaration built by build_linux_platform_paths_member_declaration.
/// Arrange: built declaration deps, params, and payload bound to default validated LinuxPlatformPathsSettings, and DeclareLinuxPlatformPathsMemberFn pointing to mock_declare_linux_platform_paths_member.
/// Act: invoke mock_declare_linux_platform_paths_member through DeclareLinuxPlatformPathsMemberFn.
/// Assert: returned declaration equals build_linux_platform_paths_member_declaration with default overrides.
#[test]
fn mock_declare_linux_platform_paths_member_conforms_to_signature_and_returns_valid_declaration() {
    // Arrange
    let settings = build_linux_platform_paths_settings(
        LinuxPlatformPathsSettingsConstructorParamsOverrides::default(),
    );
    let deps = build_linux_platform_paths_declaration_deps(
        LinuxPlatformPathsDeclarationDepsOverrides::default(),
    );
    let params = build_linux_platform_paths_declaration_params(
        LinuxPlatformPathsDeclarationParamsOverrides::default(),
    );
    let payload = build_linux_platform_paths_declaration_payload(
        &settings,
        LinuxPlatformPathsDeclarationPayloadOverrides::default(),
    );
    let mock_fn: DeclareLinuxPlatformPathsMemberFn = mock_declare_linux_platform_paths_member;
    let expected = build_linux_platform_paths_member_declaration(
        LinuxPlatformPathsSettingsConstructorParamsOverrides::default(),
    );

    // Act
    let actual = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(actual, expected);
} // mock_declare_linux_platform_paths_member_conforms_to_signature_and_returns_valid_declaration
