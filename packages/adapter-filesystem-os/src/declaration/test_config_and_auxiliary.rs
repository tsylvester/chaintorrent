//! Unit tests proving `PackageManagerConfigScope`, strict auxiliary store scopes, canonical `Ord`, and `test-support` builders and function mock for [`super`].

use std::cmp::Ordering;
use std::collections::BTreeSet;

use filesystem_port::declaration::{
    FilesystemHolderScope, FilesystemIdentifier, PrincipalPermissionFormDescriptor,
};

use crate::settings::{OsFilesystemSettingsOverrides, build_os_filesystem_settings};

use super::declare_os_filesystem;
use super::interface::{
    DeclareOsFilesystemDeps, DeclareOsFilesystemFn, DeclareOsFilesystemParams,
    DeclareOsFilesystemPayload,
};
use super::mock::{
    DeclareOsFilesystemDepsOverrides, DeclareOsFilesystemParamsOverrides,
    DeclareOsFilesystemPayloadOverrides, build_declare_os_filesystem_deps,
    build_declare_os_filesystem_params, build_declare_os_filesystem_payload,
    mock_declare_os_filesystem,
};
use super::test::{
    expected_base_path_forms, expected_finality_declarations, expected_public_multi_use_writes,
    expected_strict_permissions,
};

/// Covers: SI-05, PR-04, BRANCH-DECLARE-PACKAGE-MANAGER-CONFIG-SCOPE
/// Contract: declare_os_filesystem for PackageManagerConfigScope admits 7 base path forms, all 4 permission postures including ProjectConfigReadWrite, 6 public multi-use write forms, 0 single-use forms, and 6 finality declarations.
/// Arrange: PackageManagerConfigScope settings with max_io_bytes 131_072.
/// Act: invoke declare_os_filesystem.
/// Assert: returns Ok with identifier Os, holder_scope PackageManagerConfigScope, exact 7 path forms, all 4 permissions including ProjectConfigReadWrite, exact 6 write forms, empty single-use forms, and 6 finality declarations.
#[test]
fn declare_package_manager_config_scope_admits_project_config_permission_and_six_writes() {
    // Arrange
    let deps = build_declare_os_filesystem_deps(DeclareOsFilesystemDepsOverrides::default());
    let params = build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let max_io_bytes = 131_072_u64;
    let settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::PackageManagerConfigScope),
        max_io_bytes: Some(max_io_bytes),
        ..OsFilesystemSettingsOverrides::default()
    });
    let expected_paths = expected_base_path_forms(FilesystemHolderScope::PackageManagerConfigScope);
    let expected_perms = BTreeSet::from(PrincipalPermissionFormDescriptor::ALL);
    let expected_writes = expected_public_multi_use_writes(
        FilesystemHolderScope::PackageManagerConfigScope,
        &[
            PrincipalPermissionFormDescriptor::FileReadWrite,
            PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
        ],
        None,
        max_io_bytes,
    );

    // Act
    let result = declare_os_filesystem(
        &deps,
        params,
        build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
            settings: Some(settings),
        }),
    );

    // Assert
    assert!(
        result.is_ok(),
        "PackageManagerConfigScope declaration must succeed"
    );
    if let Ok(declaration) = result {
        assert_eq!(declaration.identifier(), FilesystemIdentifier::Os);
        assert_eq!(
            declaration.holder_scope(),
            FilesystemHolderScope::PackageManagerConfigScope
        );
        assert_eq!(declaration.admitted_path_forms().len(), 7);
        assert_eq!(declaration.admitted_path_forms(), &expected_paths);
        assert_eq!(declaration.admitted_permission_forms().len(), 4);
        assert_eq!(declaration.admitted_permission_forms(), &expected_perms);
        assert!(
            declaration
                .admitted_permission_forms()
                .contains(&PrincipalPermissionFormDescriptor::ProjectConfigReadWrite)
        );
        assert_eq!(declaration.admitted_atomic_write_forms().len(), 6);
        assert_eq!(declaration.admitted_atomic_write_forms(), &expected_writes);
        assert!(declaration.admitted_single_use_forms().is_empty());
        assert_eq!(
            declaration.admitted_finality_declarations(),
            &expected_finality_declarations()
        );
    }
} // declare_package_manager_config_scope_admits_project_config_permission_and_six_writes

/// Covers: SI-05, PR-04, BRANCH-DECLARE-STRICT-AUXILIARY-STORE-SCOPES
/// Contract: declare_os_filesystem for IpcEndpointDirectory, LogsAndMetricsStore, TemporaryDirectory, and ServiceLifecycleStore admits 7 base path forms, 3 strict owner-only permissions (excluding ProjectConfigReadWrite), 4 public multi-use write forms, 0 single-use forms, and 6 finality declarations.
/// Arrange: table spanning all four strict auxiliary FilesystemHolderScope variants.
/// Act: invoke declare_os_filesystem for each strict auxiliary scope.
/// Assert: every scope returns Ok with identifier Os, matching holder_scope, exact 7 path forms, 3 strict permissions (ProjectConfigReadWrite absent), 4 public write forms, empty single-use forms, and 6 finality declarations.
#[test]
fn declare_strict_auxiliary_store_scopes_admit_base_paths_strict_permissions_and_four_writes() {
    // Arrange
    let deps = build_declare_os_filesystem_deps(DeclareOsFilesystemDepsOverrides::default());
    let params = build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let auxiliary_scopes = [
        FilesystemHolderScope::IpcEndpointDirectory,
        FilesystemHolderScope::LogsAndMetricsStore,
        FilesystemHolderScope::TemporaryDirectory,
        FilesystemHolderScope::ServiceLifecycleStore,
    ];
    let expected_perms = expected_strict_permissions();
    let expected_finalities = expected_finality_declarations();
    let max_io_bytes = 262_144_u64;

    for holder_scope in auxiliary_scopes {
        let settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
            holder_scope: Some(holder_scope),
            max_io_bytes: Some(max_io_bytes),
            ..OsFilesystemSettingsOverrides::default()
        });
        let expected_paths = expected_base_path_forms(holder_scope);
        let expected_writes = expected_public_multi_use_writes(
            holder_scope,
            &[
                PrincipalPermissionFormDescriptor::FileReadWrite,
                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
            ],
            None,
            max_io_bytes,
        );

        // Act
        let result = declare_os_filesystem(
            &deps,
            params,
            build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
                settings: Some(settings),
            }),
        );

        // Assert
        assert!(result.is_ok(), "strict auxiliary scope must succeed");
        if let Ok(declaration) = result {
            assert_eq!(declaration.identifier(), FilesystemIdentifier::Os);
            assert_eq!(declaration.holder_scope(), holder_scope);
            assert_eq!(declaration.admitted_path_forms().len(), 7);
            assert_eq!(declaration.admitted_path_forms(), &expected_paths);
            assert_eq!(declaration.admitted_permission_forms(), &expected_perms);
            assert!(
                !declaration
                    .admitted_permission_forms()
                    .contains(&PrincipalPermissionFormDescriptor::ProjectConfigReadWrite)
            );
            assert_eq!(declaration.admitted_atomic_write_forms().len(), 4);
            assert_eq!(declaration.admitted_atomic_write_forms(), &expected_writes);
            assert!(declaration.admitted_single_use_forms().is_empty());
            assert_eq!(
                declaration.admitted_finality_declarations(),
                &expected_finalities
            );
        }
    }
} // declare_strict_auxiliary_store_scopes_admit_base_paths_strict_permissions_and_four_writes

/// Covers: SI-05, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord on DeclareOsFilesystemParams orders unit values deterministically as Equal, and derived Ord on DeclareOsFilesystemPayload orders payloads by settings matching OsFilesystemSettings's derived Ord in BTreeSet iteration.
/// Arrange: two DeclareOsFilesystemParams values and three scrambled DeclareOsFilesystemPayload values ordered by holder_scope and max_io_bytes.
/// Act: compare via Ord::cmp and collect into BTreeSet.
/// Assert: params compare Equal with BTreeSet len 1, and payload BTreeSet yields exact ascending settings order matching OsFilesystemSettings::cmp.
#[test]
fn params_and_payload_derive_deterministic_canonical_ordering() {
    // Arrange
    let params_a =
        build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let params_b =
        build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let settings_low = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        max_io_bytes: Some(1_024_u64),
        ..OsFilesystemSettingsOverrides::default()
    });
    let settings_mid = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        max_io_bytes: Some(2_048_u64),
        ..OsFilesystemSettingsOverrides::default()
    });
    let settings_high = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::PackageManagerConfigScope),
        max_io_bytes: Some(1_024_u64),
        ..OsFilesystemSettingsOverrides::default()
    });
    let payload_low = build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
        settings: Some(settings_low.clone()),
    });
    let payload_mid = build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
        settings: Some(settings_mid.clone()),
    });
    let payload_high = build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
        settings: Some(settings_high.clone()),
    });

    // Act
    let params_cmp = params_a.cmp(&params_b);
    let params_set = BTreeSet::from([params_a, params_b]);
    let ordered_payloads: Vec<DeclareOsFilesystemPayload> = BTreeSet::from([
        payload_high.clone(),
        payload_low.clone(),
        payload_mid.clone(),
    ])
    .into_iter()
    .collect();

    // Assert
    assert_eq!(params_cmp, Ordering::Equal);
    assert_eq!(params_set.len(), 1);
    assert_eq!(settings_low.cmp(&settings_mid), Ordering::Less);
    assert_eq!(settings_mid.cmp(&settings_high), Ordering::Less);
    assert_eq!(payload_low.cmp(&payload_mid), Ordering::Less);
    assert_eq!(payload_mid.cmp(&payload_high), Ordering::Less);
    assert_eq!(
        ordered_payloads,
        vec![payload_low, payload_mid, payload_high]
    );
} // params_and_payload_derive_deterministic_canonical_ordering

/// Covers: SI-05, PR-04, BRANCH-TEST-SUPPORT-BUILDERS-AND-MOCK
/// Contract: test-support builders produce valid DeclareOsFilesystemDeps, DeclareOsFilesystemParams, and DeclareOsFilesystemPayload (defaulting via build_os_filesystem_settings and honoring overrides), and mock_declare_os_filesystem implements DeclareOsFilesystemFn returning the built default declaration.
/// Arrange: default builders, overridden payload carrying PackageManagerConfigScope settings, and DeclareOsFilesystemFn function pointers for both declare_os_filesystem and mock_declare_os_filesystem.
/// Act: construct inputs through all three builders and invoke mock_declare_os_filesystem with the overridden payload.
/// Assert: built deps and params equal unit structs, default payload settings match build_os_filesystem_settings default, overridden payload carries overridden PackageManagerConfigScope settings, and mock_declare_os_filesystem returns Ok with identifier Os and the exact default PlaintextCasStore declaration equal to declare_os_filesystem over built defaults.
#[test]
fn test_support_builders_and_mock_construct_valid_inputs_and_default_declaration() {
    // Arrange
    let deps = build_declare_os_filesystem_deps(DeclareOsFilesystemDepsOverrides::default());
    let params = build_declare_os_filesystem_params(DeclareOsFilesystemParamsOverrides::default());
    let default_payload =
        build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides::default());
    let overridden_settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::PackageManagerConfigScope),
        root_directory: None,
        call_deadline_millis: Some(9_000_u64),
        max_io_bytes: Some(4_096_u64),
    });
    let overridden_payload =
        build_declare_os_filesystem_payload(DeclareOsFilesystemPayloadOverrides {
            settings: Some(overridden_settings.clone()),
        });
    let real_fn: DeclareOsFilesystemFn = declare_os_filesystem;
    let mock_fn: DeclareOsFilesystemFn = mock_declare_os_filesystem;

    // Act
    let expected_default = real_fn(&deps, params, default_payload.clone());
    let mock_result = mock_fn(&deps, params, overridden_payload.clone());

    // Assert
    assert_eq!(deps, DeclareOsFilesystemDeps {});
    assert_eq!(params, DeclareOsFilesystemParams {});
    assert_eq!(
        default_payload.settings,
        build_os_filesystem_settings(OsFilesystemSettingsOverrides::default())
    );
    assert_eq!(overridden_payload.settings, overridden_settings);
    assert!(expected_default.is_ok());
    assert_eq!(mock_result, expected_default);
    if let Ok(declaration) = mock_result {
        assert_eq!(declaration.identifier(), FilesystemIdentifier::Os);
        assert_eq!(
            declaration.holder_scope(),
            FilesystemHolderScope::PlaintextCasStore
        );
    }
} // test_support_builders_and_mock_construct_valid_inputs_and_default_declaration
