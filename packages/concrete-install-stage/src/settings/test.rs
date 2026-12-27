//! Unit tests for closed-set identifiers, [`Settings::defaults`], valid [`Settings::try_new`] admission, read-only accessors, and policy predicates.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use install_stage_port::declaration::{
    IdentityOnboardingMode, InstallOperatingMode, InstallStoreRootKind,
    MAX_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS,
    MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MIN_CHECKPOINT_LEASE_TTL_MILLIS, MIN_CONFIG_SCHEMA_VERSION,
    ServiceFacilityKind, StorePermissionScope, SwarmClientProvisioningMode,
};
use install_stage_port::port::MAX_INSTALL_ARTIFACT_BYTES;
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;

use super::interface::{
    DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS, DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS,
    DEFAULT_MAX_INSTALL_ARTIFACT_BYTES, InstallSettingsError, InstallSettingsField,
    MIN_INSTALL_ARTIFACT_BYTES, SETTINGS_SCHEMA_VERSION, ServiceElevationPolicy, Settings,
};
use super::mock::{
    SettingsConstructorParamsOverrides, build_settings, build_settings_constructor_params,
};

/// Covers: SI-03, SI-06, IC-03, IC-04, BRANCH-CLOSED-SET-ORDER
/// Contract: ServiceElevationPolicy::ALL and InstallSettingsField::ALL are strictly ascending under derived Ord and match BTreeSet iteration order identically.
/// Arrange: ServiceElevationPolicy::ALL and InstallSettingsField::ALL slices.
/// Act: compare adjacent pairs and collect both arrays into BTreeSet instances.
/// Assert: every adjacent pair satisfies left < right and BTreeSet iteration matches ALL order.
#[test]
fn closed_set_all_arrays_match_strictly_ascending_ord_order() {
    // Arrange
    let policies = ServiceElevationPolicy::ALL;
    let fields = InstallSettingsField::ALL;

    // Act
    let policy_set: BTreeSet<ServiceElevationPolicy> = policies.into_iter().collect();
    let field_set: BTreeSet<InstallSettingsField> = fields.into_iter().collect();
    let policy_sorted: Vec<ServiceElevationPolicy> = policy_set.into_iter().collect();
    let field_sorted: Vec<InstallSettingsField> = field_set.into_iter().collect();

    // Assert
    assert!(policies.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(fields.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(policy_sorted.as_slice(), policies.as_slice());
    assert_eq!(field_sorted.as_slice(), fields.as_slice());
} // closed_set_all_arrays_match_strictly_ascending_ord_order

/// Covers: SI-03, SI-06, IC-03, IC-04, BRANCH-IDENTIFIER-SPELLING
/// Contract: every variant of ServiceElevationPolicy and InstallSettingsField maps to its distinct canonical lowercase snake-case spelling.
/// Arrange: expected spelling tables for ServiceElevationPolicy::ALL and InstallSettingsField::ALL.
/// Act: collect name() across all variants of both enums.
/// Assert: every variant returns its exact canonical spelling with zero duplicates.
#[test]
fn closed_set_identifiers_return_distinct_canonical_spellings() {
    // Arrange
    let expected_policies = [
        (
            ServiceElevationPolicy::PreferUserServiceFallback,
            "prefer_user_service_fallback",
        ),
        (
            ServiceElevationPolicy::RequireUserServiceOnly,
            "require_user_service_only",
        ),
        (
            ServiceElevationPolicy::PreferElevatedSystemService,
            "prefer_elevated_system_service",
        ),
    ];
    let expected_fields = [
        (InstallSettingsField::SchemaVersion, "schema_version"),
        (
            InstallSettingsField::ActiveProbeTimeoutMillis,
            "active_probe_timeout_millis",
        ),
        (
            InstallSettingsField::CheckpointLeaseTtlMillis,
            "checkpoint_lease_ttl_millis",
        ),
        (
            InstallSettingsField::MaxInstallArtifactBytes,
            "max_install_artifact_bytes",
        ),
        (
            InstallSettingsField::ServiceElevationPolicy,
            "service_elevation_policy",
        ),
        (
            InstallSettingsField::DefaultOperatingMode,
            "default_operating_mode",
        ),
        (
            InstallSettingsField::DefaultSwarmProvisioning,
            "default_swarm_provisioning",
        ),
        (
            InstallSettingsField::DefaultIdentityOnboarding,
            "default_identity_onboarding",
        ),
        (
            InstallSettingsField::DefaultReleaseCompatibilitySetForm,
            "default_release_compatibility_set_form",
        ),
        (InstallSettingsField::StoreRootScopes, "store_root_scopes"),
        (InstallSettingsField::IpcEndpointScope, "ipc_endpoint_scope"),
    ];

    // Act
    let policy_names: BTreeSet<&'static str> = ServiceElevationPolicy::ALL
        .into_iter()
        .map(ServiceElevationPolicy::name)
        .collect();
    let field_names: BTreeSet<&'static str> = InstallSettingsField::ALL
        .into_iter()
        .map(InstallSettingsField::name)
        .collect();

    // Assert
    for (variant, expected) in expected_policies {
        assert_eq!(variant.name(), expected);
    }
    for (variant, expected) in expected_fields {
        assert_eq!(variant.name(), expected);
    }
    assert_eq!(policy_names.len(), ServiceElevationPolicy::ALL.len());
    assert_eq!(field_names.len(), InstallSettingsField::ALL.len());
} // closed_set_identifiers_return_distinct_canonical_spellings

/// Covers: SI-06, IC-03, XA-01, IC-04, BRANCH-ELEVATION-POLICY-ADMIT-KNOWN, BRANCH-ELEVATION-POLICY-REFUSE-UNKNOWN, BRANCH-ELEVATION-POLICY-PREDICATES
/// Contract: ServiceElevationPolicy round-trips every known spelling via try_from_name and TryFrom<&str>, refuses unknown spellings with UnknownIdentifierValue, and evaluates permits_elevated_facility and prefers_elevated_facility accurately.
/// Arrange: all ServiceElevationPolicy::ALL variants alongside unrecognized spellings.
/// Act: call try_from_name, TryFrom<&str>, permits_elevated_facility, and prefers_elevated_facility.
/// Assert: every known variant round-trips with exact predicate booleans and every unknown spelling returns UnknownIdentifierValue for ServiceElevationPolicy.
#[test]
fn service_elevation_policy_admits_known_refuses_unknown_and_evaluates_predicates() {
    // Arrange
    let cases = [
        (
            ServiceElevationPolicy::PreferUserServiceFallback,
            true,
            false,
        ),
        (ServiceElevationPolicy::RequireUserServiceOnly, false, false),
        (
            ServiceElevationPolicy::PreferElevatedSystemService,
            true,
            true,
        ),
    ];
    let unknown_names = ["", "PreferUserServiceFallback", "root_only", "user_only "];

    // Act
    let admitted: Vec<_> = cases
        .into_iter()
        .map(|(variant, _, _)| {
            (
                ServiceElevationPolicy::try_from_name(variant.name()),
                ServiceElevationPolicy::try_from(variant.name()),
                variant.permits_elevated_facility(),
                variant.prefers_elevated_facility(),
            )
        })
        .collect();
    let refused: Vec<_> = unknown_names
        .into_iter()
        .map(|bad| (bad, ServiceElevationPolicy::try_from_name(bad)))
        .collect();

    // Assert
    for ((variant, permits, prefers), (by_fn, by_trait, actual_permits, actual_prefers)) in
        cases.into_iter().zip(admitted)
    {
        assert_eq!(by_fn, Ok(variant));
        assert_eq!(by_trait, Ok(variant));
        assert_eq!(actual_permits, permits);
        assert_eq!(actual_prefers, prefers);
    }
    for (bad, outcome) in refused {
        assert_eq!(
            outcome,
            Err(InstallSettingsError::UnknownIdentifierValue {
                field: InstallSettingsField::ServiceElevationPolicy,
                unrecognized_value: bad.to_owned(),
            })
        );
    }
} // service_elevation_policy_admits_known_refuses_unknown_and_evaluates_predicates

/// Covers: SI-05, SI-06, SI-13, SI-15, SI-19, SI-20, IC-02, IC-03, IC-04, IC-07, IC-08, BRANCH-SETTINGS-DEFAULTS, BRANCH-SETTINGS-ACCESSORS
/// Contract: Settings::defaults constructs the baseline Coordinator settings with documented constants, FullNetworked/CreateNewIdentity/DualStage defaults, CurrentPrincipalOnly across all six store roots and IPC, and fixed V1/StageExecution protocol accessors.
/// Arrange: baseline Settings::defaults().
/// Act: read every Settings accessor and verify SETTINGS_SCHEMA_VERSION >= MIN_CONFIG_SCHEMA_VERSION.
/// Assert: every accessor returns its documented default value and all six InstallStoreRootKind::ALL roots carry CurrentPrincipalOnly.
#[test]
fn settings_defaults_exposes_documented_baseline_and_accessors() {
    // Arrange
    let settings = Settings::defaults();

    // Act
    let layout = settings.default_store_root_layout();

    // Assert
    assert!(settings.schema_version() >= MIN_CONFIG_SCHEMA_VERSION);
    assert_eq!(settings.schema_version(), SETTINGS_SCHEMA_VERSION);
    assert_eq!(
        settings.active_probe_timeout_millis(),
        DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS
    );
    assert_eq!(
        settings.checkpoint_lease_ttl_millis(),
        DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS
    );
    assert_eq!(
        settings.max_install_artifact_bytes(),
        DEFAULT_MAX_INSTALL_ARTIFACT_BYTES
    );
    assert_eq!(
        settings.service_elevation_policy(),
        ServiceElevationPolicy::PreferUserServiceFallback
    );
    assert_eq!(
        settings.default_operating_mode(),
        InstallOperatingMode::FullNetworked
    );
    assert_eq!(
        settings.default_swarm_provisioning(),
        SwarmClientProvisioningMode::OwnedDefault
    );
    assert_eq!(
        settings.default_identity_onboarding(),
        IdentityOnboardingMode::CreateNewIdentity
    );
    assert_eq!(
        settings.default_release_compatibility_set_form(),
        ReleaseCompatibilitySetFormDescriptor::DualStage
    );
    assert_eq!(layout.root_scopes().len(), InstallStoreRootKind::ALL.len());
    for root in InstallStoreRootKind::ALL {
        assert_eq!(
            layout.root_scopes().get(&root),
            Some(&StorePermissionScope::CurrentPrincipalOnly)
        );
    }
    assert_eq!(
        layout.ipc_endpoint_scope(),
        StorePermissionScope::CurrentPrincipalOnly
    );
    assert_eq!(
        settings.outcome_record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(
        settings.default_idempotency_scope(),
        ExecutionIdempotencyScopeKind::StageExecution
    );
} // settings_defaults_exposes_documented_baseline_and_accessors

/// Covers: SI-04, SI-05, SI-06, SI-13, SI-15, SI-19, SI-20, IC-02, IC-03, IC-04, IC-07, IC-08, BRANCH-TRY-NEW-VALID, BRANCH-SETTINGS-ADMITS-SERVICE-FACILITY-UNPRIVILEGED, BRANCH-SETTINGS-ADMITS-SERVICE-FACILITY-ELEVATED, BRANCH-SETTINGS-ADMITS-ARTIFACT-BYTE-LENGTH
/// Contract: Settings::try_new admits valid boundary extremes and coherent CacheOnly/FullNetworked configurations, admits unprivileged facilities under every policy, gates elevated facilities by permits_elevated_facility, and enforces 1..=max_install_artifact_bytes.
/// Arrange: a valid RequireUserServiceOnly CacheOnly Settings at minimum numeric bounds and a valid PreferElevatedSystemService Settings at maximum numeric bounds with ServicePrincipalScoped roots.
/// Act: construct both via Settings::try_new and evaluate admits_service_facility across all ServiceFacilityKind::ALL and admits_artifact_byte_length at boundary sizes.
/// Assert: both return Ok with matching accessors, unprivileged facilities are always admitted, elevated facilities are refused solely on RequireUserServiceOnly, and artifact lengths outside 1..=max_install_artifact_bytes are refused.
#[test]
fn try_new_valid_and_policy_predicates_enforce_bounds_and_elevation() {
    // Arrange
    let user_only_params = build_settings_constructor_params(SettingsConstructorParamsOverrides {
        active_probe_timeout_millis: Some(MIN_ACTIVE_PROBE_TIMEOUT_MILLIS),
        checkpoint_lease_ttl_millis: Some(MIN_CHECKPOINT_LEASE_TTL_MILLIS),
        max_install_artifact_bytes: Some(MIN_INSTALL_ARTIFACT_BYTES),
        service_elevation_policy: Some(ServiceElevationPolicy::RequireUserServiceOnly),
        default_operating_mode: Some(InstallOperatingMode::CacheOnly),
        default_identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
        default_release_compatibility_set_form: Some(
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        ),
        ..Default::default()
    });
    let elevated = build_settings(SettingsConstructorParamsOverrides {
        active_probe_timeout_millis: Some(MAX_ACTIVE_PROBE_TIMEOUT_MILLIS),
        checkpoint_lease_ttl_millis: Some(MAX_CHECKPOINT_LEASE_TTL_MILLIS),
        max_install_artifact_bytes: Some(MAX_INSTALL_ARTIFACT_BYTES),
        service_elevation_policy: Some(ServiceElevationPolicy::PreferElevatedSystemService),
        ipc_endpoint_scope: Some(StorePermissionScope::ServicePrincipalScoped),
        ..Default::default()
    });

    // Act
    let user_only = Settings::try_new(user_only_params);

    // Assert
    assert!(user_only.is_ok());
    if let Ok(settings) = user_only {
        assert_eq!(
            settings.active_probe_timeout_millis(),
            MIN_ACTIVE_PROBE_TIMEOUT_MILLIS
        );
        assert_eq!(
            settings.checkpoint_lease_ttl_millis(),
            MIN_CHECKPOINT_LEASE_TTL_MILLIS
        );
        assert_eq!(
            settings.max_install_artifact_bytes(),
            MIN_INSTALL_ARTIFACT_BYTES
        );
        assert!(!settings.admits_artifact_byte_length(0_u64));
        assert!(settings.admits_artifact_byte_length(1_u64));
        assert!(!settings.admits_artifact_byte_length(2_u64));
        for facility in ServiceFacilityKind::ALL {
            assert_eq!(
                settings.admits_service_facility(facility),
                !facility.requires_elevation()
            );
            assert!(elevated.admits_service_facility(facility));
        }
    }
    assert!(elevated.admits_artifact_byte_length(MAX_INSTALL_ARTIFACT_BYTES));
    assert!(!elevated.admits_artifact_byte_length(MAX_INSTALL_ARTIFACT_BYTES.saturating_add(1)));
} // try_new_valid_and_policy_predicates_enforce_bounds_and_elevation
