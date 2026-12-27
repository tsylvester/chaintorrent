//! Unit tests for [`Settings::try_new`] refusal branches and [`InstallSettingsError`] formatting and source chaining.

use std::error::Error;

use install_stage_port::declaration::{
    IdentityOnboardingMode, InstallOperatingMode, InstallStageDeclarationError,
    InstallStoreRootKind, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS,
    MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MIN_CHECKPOINT_LEASE_TTL_MILLIS, StorePermissionScope,
};
use install_stage_port::port::MAX_INSTALL_ARTIFACT_BYTES;

use super::interface::{
    InstallSettingsError, InstallSettingsField, MIN_INSTALL_ARTIFACT_BYTES,
    SETTINGS_SCHEMA_VERSION, ServiceElevationPolicy, Settings,
};
use super::mock::{SettingsConstructorParamsOverrides, build_settings_constructor_params};

/// Covers: IC-04, BRANCH-TRY-NEW-UNSUPPORTED-SCHEMA-VERSION
/// Contract: Settings::try_new refuses zero-initialized or unsupported schema versions ahead of the fold.
/// Arrange: SettingsConstructorParams with schema_version 0 and 2 built from build_settings_constructor_params.
/// Act: call Settings::try_new on each unsupported schema version.
/// Assert: each call returns UnsupportedSchemaVersion with expected_version 1 and the supplied actual_version.
#[test]
fn try_new_refuses_unsupported_schema_version() {
    // Arrange
    let zero_params = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        schema_version: Some(0_u32),
        ..Default::default()
    });
    let future_params = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        schema_version: Some(2_u32),
        ..Default::default()
    });

    // Act
    let zero_res = Settings::try_new(zero_params);
    let future_res = Settings::try_new(future_params);

    // Assert
    assert_eq!(
        zero_res,
        Err(InstallSettingsError::UnsupportedSchemaVersion {
            expected_version: SETTINGS_SCHEMA_VERSION,
            actual_version: 0_u32,
        })
    );
    assert_eq!(
        future_res,
        Err(InstallSettingsError::UnsupportedSchemaVersion {
            expected_version: SETTINGS_SCHEMA_VERSION,
            actual_version: 2_u32,
        })
    );
} // try_new_refuses_unsupported_schema_version

/// Covers: SI-13, IC-08, SI-15, IC-07, SI-04, IC-02, BRANCH-TRY-NEW-PROBE-TIMEOUT-OUT-OF-BOUNDS, BRANCH-TRY-NEW-LEASE-TTL-OUT-OF-BOUNDS, BRANCH-TRY-NEW-ARTIFACT-CEILING-OUT-OF-BOUNDS
/// Contract: Settings::try_new refuses active_probe_timeout_millis, checkpoint_lease_ttl_millis, and max_install_artifact_bytes outside their declared inclusive bounds.
/// Arrange: parameter sets one below minimum and one above maximum for probe timeout, lease TTL, and artifact ceiling.
/// Act: call Settings::try_new on all six out-of-bounds parameter sets.
/// Assert: each call returns the exact out-of-bounds InstallSettingsError variant with actual, min, and max bounds.
#[test]
fn try_new_refuses_out_of_bounds_numeric_ceilings() {
    // Arrange
    let probe_low = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        active_probe_timeout_millis: Some(MIN_ACTIVE_PROBE_TIMEOUT_MILLIS.saturating_sub(1)),
        ..Default::default()
    });
    let probe_high = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        active_probe_timeout_millis: Some(MAX_ACTIVE_PROBE_TIMEOUT_MILLIS.saturating_add(1)),
        ..Default::default()
    });
    let lease_low = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        checkpoint_lease_ttl_millis: Some(MIN_CHECKPOINT_LEASE_TTL_MILLIS.saturating_sub(1)),
        ..Default::default()
    });
    let lease_high = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        checkpoint_lease_ttl_millis: Some(MAX_CHECKPOINT_LEASE_TTL_MILLIS.saturating_add(1)),
        ..Default::default()
    });
    let artifact_zero = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        max_install_artifact_bytes: Some(0_u64),
        ..Default::default()
    });
    let artifact_high = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        max_install_artifact_bytes: Some(MAX_INSTALL_ARTIFACT_BYTES.saturating_add(1)),
        ..Default::default()
    });

    // Act
    let r_probe_low = Settings::try_new(probe_low);
    let r_probe_high = Settings::try_new(probe_high);
    let r_lease_low = Settings::try_new(lease_low);
    let r_lease_high = Settings::try_new(lease_high);
    let r_art_zero = Settings::try_new(artifact_zero);
    let r_art_high = Settings::try_new(artifact_high);

    // Assert
    assert_eq!(
        r_probe_low,
        Err(InstallSettingsError::ActiveProbeTimeoutOutOfBounds {
            actual_millis: 999_u64,
            min_millis: MIN_ACTIVE_PROBE_TIMEOUT_MILLIS,
            max_millis: MAX_ACTIVE_PROBE_TIMEOUT_MILLIS,
        })
    );
    assert_eq!(
        r_probe_high,
        Err(InstallSettingsError::ActiveProbeTimeoutOutOfBounds {
            actual_millis: 300_001_u64,
            min_millis: MIN_ACTIVE_PROBE_TIMEOUT_MILLIS,
            max_millis: MAX_ACTIVE_PROBE_TIMEOUT_MILLIS,
        })
    );
    assert_eq!(
        r_lease_low,
        Err(InstallSettingsError::CheckpointLeaseTtlOutOfBounds {
            actual_millis: 4_999_u64,
            min_millis: MIN_CHECKPOINT_LEASE_TTL_MILLIS,
            max_millis: MAX_CHECKPOINT_LEASE_TTL_MILLIS,
        })
    );
    assert_eq!(
        r_lease_high,
        Err(InstallSettingsError::CheckpointLeaseTtlOutOfBounds {
            actual_millis: 3_600_001_u64,
            min_millis: MIN_CHECKPOINT_LEASE_TTL_MILLIS,
            max_millis: MAX_CHECKPOINT_LEASE_TTL_MILLIS,
        })
    );
    assert_eq!(
        r_art_zero,
        Err(InstallSettingsError::MaxInstallArtifactBytesOutOfBounds {
            actual_bytes: 0_u64,
            min_bytes: MIN_INSTALL_ARTIFACT_BYTES,
            max_bytes: MAX_INSTALL_ARTIFACT_BYTES,
        })
    );
    assert_eq!(
        r_art_high,
        Err(InstallSettingsError::MaxInstallArtifactBytesOutOfBounds {
            actual_bytes: MAX_INSTALL_ARTIFACT_BYTES.saturating_add(1),
            min_bytes: MIN_INSTALL_ARTIFACT_BYTES,
            max_bytes: MAX_INSTALL_ARTIFACT_BYTES,
        })
    );
} // try_new_refuses_out_of_bounds_numeric_ceilings

/// Covers: SI-19, SI-20, BRANCH-TRY-NEW-MODE-IDENTITY-MISMATCH
/// Contract: Settings::try_new refuses CacheOnly paired with identity creation/import and refuses FullNetworked paired with DisabledCacheOnly.
/// Arrange: CacheOnly with CreateNewIdentity, CacheOnly with ImportExistingIdentity, and FullNetworked with DisabledCacheOnly.
/// Act: call Settings::try_new on all three mismatched combinations.
/// Assert: CacheOnly combinations return CacheOnlyForbidsIdentityOnboarding and FullNetworked returns FullNetworkedRequiresIdentityOnboarding.
#[test]
fn try_new_refuses_operating_mode_and_identity_onboarding_mismatch() {
    // Arrange
    let cache_create = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        default_operating_mode: Some(InstallOperatingMode::CacheOnly),
        default_identity_onboarding: Some(IdentityOnboardingMode::CreateNewIdentity),
        ..Default::default()
    });
    let cache_import = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        default_operating_mode: Some(InstallOperatingMode::CacheOnly),
        default_identity_onboarding: Some(IdentityOnboardingMode::ImportExistingIdentity),
        ..Default::default()
    });
    let networked_disabled =
        build_settings_constructor_params(SettingsConstructorParamsOverrides {
            default_operating_mode: Some(InstallOperatingMode::FullNetworked),
            default_identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
            ..Default::default()
        });

    // Act
    let r_cache_create = Settings::try_new(cache_create);
    let r_cache_import = Settings::try_new(cache_import);
    let r_net_disabled = Settings::try_new(networked_disabled);

    // Assert
    assert_eq!(
        r_cache_create,
        Err(InstallSettingsError::CacheOnlyForbidsIdentityOnboarding {
            identity_onboarding: IdentityOnboardingMode::CreateNewIdentity,
        })
    );
    assert_eq!(
        r_cache_import,
        Err(InstallSettingsError::CacheOnlyForbidsIdentityOnboarding {
            identity_onboarding: IdentityOnboardingMode::ImportExistingIdentity,
        })
    );
    assert_eq!(
        r_net_disabled,
        Err(InstallSettingsError::FullNetworkedRequiresIdentityOnboarding)
    );
} // try_new_refuses_operating_mode_and_identity_onboarding_mismatch

/// Covers: SI-05, BRANCH-TRY-NEW-STORE-ROOT-LAYOUT-INVALID, BRANCH-ERROR-SOURCE-DECLARATION
/// Contract: Settings::try_new delegates six-store-root completeness validation to StoreRootLayoutFormDescriptor::try_new and surfaces the declaration error unchanged via Error::source.
/// Arrange: SettingsConstructorParams missing InstallStoreRootKind::Temporary.
/// Act: call Settings::try_new and inspect Error::source() on the returned refusal.
/// Assert: returns InstallSettingsError::Declaration(MissingStoreRoot { missing_root: Temporary }) and Error::source() downcasts to that exact InstallStageDeclarationError.
#[test]
fn try_new_refuses_incomplete_store_root_layout_and_preserves_declaration_source() {
    // Arrange
    let mut params =
        build_settings_constructor_params(SettingsConstructorParamsOverrides::default());
    params.root_scopes.remove(&InstallStoreRootKind::Temporary);
    let expected_inner = InstallStageDeclarationError::MissingStoreRoot {
        missing_root: InstallStoreRootKind::Temporary,
    };

    // Act
    let result = Settings::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(InstallSettingsError::Declaration(expected_inner.clone()))
    );
    if let Err(ref error) = result {
        let source = error.source();
        assert!(source.is_some());
        let downcast = source.and_then(|src| src.downcast_ref::<InstallStageDeclarationError>());
        assert_eq!(downcast, Some(&expected_inner));
    }
} // try_new_refuses_incomplete_store_root_layout_and_preserves_declaration_source

/// Covers: SI-05, SI-06, IC-03, BRANCH-TRY-NEW-USER-ONLY-ELEVATION-SCOPE-CONFLICT
/// Contract: Settings::try_new refuses RequireUserServiceOnly paired with ServicePrincipalScoped on any store root or on ipc_endpoint_scope.
/// Arrange: RequireUserServiceOnly with ServicePrincipalScoped on DurableJob root, and RequireUserServiceOnly with ServicePrincipalScoped on ipc_endpoint_scope.
/// Act: call Settings::try_new on both conflicting configurations.
/// Assert: root conflict names "durable_job" and IPC conflict names "ipc_endpoint_scope".
#[test]
fn try_new_refuses_user_only_elevation_with_service_principal_scope() {
    // Arrange
    let mut root_conflict_params =
        build_settings_constructor_params(SettingsConstructorParamsOverrides {
            service_elevation_policy: Some(ServiceElevationPolicy::RequireUserServiceOnly),
            ..Default::default()
        });
    root_conflict_params.root_scopes.insert(
        InstallStoreRootKind::DurableJob,
        StorePermissionScope::ServicePrincipalScoped,
    );
    let ipc_conflict_params =
        build_settings_constructor_params(SettingsConstructorParamsOverrides {
            service_elevation_policy: Some(ServiceElevationPolicy::RequireUserServiceOnly),
            ipc_endpoint_scope: Some(StorePermissionScope::ServicePrincipalScoped),
            ..Default::default()
        });

    // Act
    let root_res = Settings::try_new(root_conflict_params);
    let ipc_res = Settings::try_new(ipc_conflict_params);

    // Assert
    assert_eq!(
        root_res,
        Err(
            InstallSettingsError::UserOnlyElevationForbidsServicePrincipalScope {
                target: InstallStoreRootKind::DurableJob.name(),
            }
        )
    );
    assert_eq!(
        ipc_res,
        Err(
            InstallSettingsError::UserOnlyElevationForbidsServicePrincipalScope {
                target: InstallSettingsField::IpcEndpointScope.name(),
            }
        )
    );
} // try_new_refuses_user_only_elevation_with_service_principal_scope

/// Covers: XA-01, IC-04, BRANCH-ERROR-DISPLAY-REDACTED, BRANCH-ERROR-SOURCE-DIRECT
/// Contract: every non-Declaration InstallSettingsError variant formats a non-empty redacted Display diagnostic and returns None from Error::source.
/// Arrange: one sample instance of every non-Declaration InstallSettingsError variant.
/// Act: format each variant via Display and call Error::source().
/// Assert: every formatted message is non-empty and every non-Declaration variant returns None from Error::source().
#[test]
fn error_display_formats_all_direct_variants_with_none_source() {
    // Arrange
    let direct_errors = [
        InstallSettingsError::EmptyJsonDocument,
        InstallSettingsError::JsonByteLengthExceedsMaximum {
            actual_bytes: 20_000,
            max_bytes: 16_384,
        },
        InstallSettingsError::InvalidUtf8 { valid_up_to: 3 },
        InstallSettingsError::MalformedJson {
            message: String::from("expected value"),
        },
        InstallSettingsError::JsonDepthExceedsMaximum { max_depth: 4 },
        InstallSettingsError::ExpectedJsonObject,
        InstallSettingsError::UnknownField {
            field_name: String::from("extra"),
        },
        InstallSettingsError::InvalidFieldType {
            field: InstallSettingsField::SchemaVersion,
            expected_type: "u32",
        },
        InstallSettingsError::UnknownIdentifierValue {
            field: InstallSettingsField::ServiceElevationPolicy,
            unrecognized_value: String::from("root"),
        },
        InstallSettingsError::UnknownStoreRootKey {
            unrecognized_key: String::from("bad_root"),
        },
        InstallSettingsError::InvalidStoreRootScopeType {
            root: InstallStoreRootKind::Configuration,
        },
        InstallSettingsError::UnsupportedSchemaVersion {
            expected_version: 1,
            actual_version: 9,
        },
        InstallSettingsError::ActiveProbeTimeoutOutOfBounds {
            actual_millis: 1,
            min_millis: 1_000,
            max_millis: 300_000,
        },
        InstallSettingsError::CheckpointLeaseTtlOutOfBounds {
            actual_millis: 1,
            min_millis: 5_000,
            max_millis: 3_600_000,
        },
        InstallSettingsError::MaxInstallArtifactBytesOutOfBounds {
            actual_bytes: 0,
            min_bytes: 1,
            max_bytes: MAX_INSTALL_ARTIFACT_BYTES,
        },
        InstallSettingsError::CacheOnlyForbidsIdentityOnboarding {
            identity_onboarding: IdentityOnboardingMode::CreateNewIdentity,
        },
        InstallSettingsError::FullNetworkedRequiresIdentityOnboarding,
        InstallSettingsError::UserOnlyElevationForbidsServicePrincipalScope {
            target: InstallSettingsField::IpcEndpointScope.name(),
        },
    ];

    // Act
    let rendered: Vec<(String, bool)> = direct_errors
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    for (message, has_no_source) in rendered {
        assert!(!message.is_empty());
        assert!(has_no_source);
    }
} // error_display_formats_all_direct_variants_with_none_source
