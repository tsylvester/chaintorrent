//! Unit tests for [`Settings::admit_json_bytes`], [`Settings::admit_json_value`], persisted regression fixtures, and seeded `proptest` valid/malformed configuration generators.

use install_stage_port::declaration::{
    IdentityOnboardingMode, InstallOperatingMode, InstallStoreRootKind,
    MAX_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS,
    MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MIN_CHECKPOINT_LEASE_TTL_MILLIS, StorePermissionScope,
    SwarmClientProvisioningMode,
};
use install_stage_port::port::MAX_INSTALL_ARTIFACT_BYTES;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use serde_json::json;

use super::interface::{
    InstallSettingsError, InstallSettingsField, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MIN_INSTALL_ARTIFACT_BYTES, SETTINGS_SCHEMA_VERSION, ServiceElevationPolicy, Settings,
};
use super::mock::{
    SETTINGS_REGRESSION_CASES, arb_malformed_settings_json_bytes, arb_valid_settings,
    arb_valid_settings_json_bytes,
};

/// Covers: XA-01, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-BYTES-INVALID-UTF8, BRANCH-ADMIT-BYTES-MALFORMED-JSON
/// Contract: Settings::admit_json_bytes refuses empty buffers, oversized buffers above MAX_SETTINGS_JSON_BYTES, invalid UTF-8 sequences, and syntactically malformed JSON ahead of value admission.
/// Arrange: an empty slice, a buffer of MAX_SETTINGS_JSON_BYTES + 1 bytes, a non-UTF-8 byte slice, and a truncated JSON object slice.
/// Act: call Settings::admit_json_bytes on all four buffers.
/// Assert: each buffer returns its exact framing refusal variant (EmptyJsonDocument, JsonByteLengthExceedsMaximum, InvalidUtf8, MalformedJson).
#[test]
fn admit_json_bytes_refuses_empty_oversized_invalid_utf8_and_malformed_json() {
    // Arrange
    let oversized = vec![b' '; MAX_SETTINGS_JSON_BYTES.saturating_add(1)];
    let bad_utf8: &[u8] = b"{\"a\":\xff}";
    let bad_json: &[u8] = b"{\"schema_version\":";

    // Act
    let r_empty = Settings::admit_json_bytes(b"");
    let r_oversized = Settings::admit_json_bytes(&oversized);
    let r_utf8 = Settings::admit_json_bytes(bad_utf8);
    let r_json = Settings::admit_json_bytes(bad_json);

    // Assert
    assert_eq!(r_empty, Err(InstallSettingsError::EmptyJsonDocument));
    assert_eq!(
        r_oversized,
        Err(InstallSettingsError::JsonByteLengthExceedsMaximum {
            actual_bytes: MAX_SETTINGS_JSON_BYTES.saturating_add(1),
            max_bytes: MAX_SETTINGS_JSON_BYTES,
        })
    );
    assert_eq!(
        r_utf8,
        Err(InstallSettingsError::InvalidUtf8 { valid_up_to: 5 })
    );
    assert!(matches!(
        r_json,
        Err(InstallSettingsError::MalformedJson { .. })
    ));
} // admit_json_bytes_refuses_empty_oversized_invalid_utf8_and_malformed_json

/// Covers: XA-01, BRANCH-ADMIT-BYTES-DELEGATES-VALUE, BRANCH-ADMIT-VALUE-VALID
/// Contract: Settings::admit_json_bytes delegates bounded valid UTF-8 JSON to admit_json_value and admits an empty object as Settings::defaults as well as full explicit overrides.
/// Arrange: empty JSON object bytes `{}` and a full explicit settings JSON object overriding every supported field.
/// Act: call Settings::admit_json_bytes on both JSON byte buffers.
/// Assert: `{}` returns Ok(Settings::defaults()) and the explicit document returns Ok with every overridden field and omitted store roots defaulted to CurrentPrincipalOnly.
#[test]
fn admit_json_bytes_delegates_to_value_and_applies_defaults_and_overrides() {
    // Arrange
    let empty_obj = b"{}";
    let full_obj = br#"{
        "schema_version": 1,
        "active_probe_timeout_millis": 2500,
        "checkpoint_lease_ttl_millis": 12000,
        "max_install_artifact_bytes": 4096,
        "service_elevation_policy": "prefer_elevated_system_service",
        "default_operating_mode": "full_networked",
        "default_swarm_provisioning": "optional_third_party_delegated",
        "default_identity_onboarding": "import_existing_identity",
        "default_release_compatibility_set_form": "release_compatibility_set_pq_only",
        "store_root_scopes": {
            "configuration": "service_principal_scoped",
            "durable_job": "service_principal_scoped"
        },
        "ipc_endpoint_scope": "service_principal_scoped"
    }"#;

    // Act
    let defaulted = Settings::admit_json_bytes(empty_obj);
    let overridden = Settings::admit_json_bytes(full_obj);

    // Assert
    assert_eq!(defaulted, Ok(Settings::defaults()));
    assert!(overridden.is_ok());
    if let Ok(settings) = overridden {
        assert_eq!(settings.schema_version(), SETTINGS_SCHEMA_VERSION);
        assert_eq!(settings.active_probe_timeout_millis(), 2_500_u64);
        assert_eq!(settings.checkpoint_lease_ttl_millis(), 12_000_u64);
        assert_eq!(settings.max_install_artifact_bytes(), 4_096_u64);
        assert_eq!(
            settings.service_elevation_policy(),
            ServiceElevationPolicy::PreferElevatedSystemService
        );
        assert_eq!(
            settings.default_operating_mode(),
            InstallOperatingMode::FullNetworked
        );
        assert_eq!(
            settings.default_swarm_provisioning(),
            SwarmClientProvisioningMode::OptionalThirdPartyDelegated
        );
        assert_eq!(
            settings.default_identity_onboarding(),
            IdentityOnboardingMode::ImportExistingIdentity
        );
        assert_eq!(
            settings.default_release_compatibility_set_form(),
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly
        );
        assert_eq!(
            settings
                .default_store_root_layout()
                .root_scopes()
                .get(&InstallStoreRootKind::Configuration),
            Some(&StorePermissionScope::ServicePrincipalScoped)
        );
        assert_eq!(
            settings
                .default_store_root_layout()
                .root_scopes()
                .get(&InstallStoreRootKind::PlaintextCas),
            Some(&StorePermissionScope::CurrentPrincipalOnly)
        );
        assert_eq!(
            settings.default_store_root_layout().ipc_endpoint_scope(),
            StorePermissionScope::ServicePrincipalScoped
        );
    }
} // admit_json_bytes_delegates_to_value_and_applies_defaults_and_overrides

/// Covers: XA-01, BRANCH-ADMIT-VALUE-DEPTH-EXCEEDS-MAXIMUM, BRANCH-ADMIT-VALUE-NON-OBJECT
/// Contract: Settings::admit_json_value refuses JSON documents exceeding MAX_SETTINGS_JSON_DEPTH without recursion and refuses non-object roots.
/// Arrange: deeply nested object and array values at depth 5, plus array, number, string, bool, and null roots.
/// Act: call Settings::admit_json_value on each value.
/// Assert: over-nested values return JsonDepthExceedsMaximum { max_depth: 4 } and non-object roots return ExpectedJsonObject.
#[test]
fn admit_json_value_refuses_over_depth_and_non_object_roots() {
    // Arrange
    let deep_object = json!({"a": {"b": {"c": {"d": 1}}}});
    let deep_array = json!([[[[[]]]]]);
    let non_objects = [
        json!([]),
        json!(42),
        json!("text"),
        json!(true),
        json!(null),
    ];

    // Act
    let r_deep_obj = Settings::admit_json_value(&deep_object);
    let r_deep_arr = Settings::admit_json_value(&deep_array);
    let r_non_objs: Vec<_> = non_objects.iter().map(Settings::admit_json_value).collect();

    // Assert
    assert_eq!(
        r_deep_obj,
        Err(InstallSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        r_deep_arr,
        Err(InstallSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    for outcome in r_non_objs {
        assert_eq!(outcome, Err(InstallSettingsError::ExpectedJsonObject));
    }
} // admit_json_value_refuses_over_depth_and_non_object_roots

/// Covers: XA-01, IC-04, BRANCH-ADMIT-VALUE-UNKNOWN-FIELD, BRANCH-ADMIT-VALUE-INVALID-FIELD-TYPE
/// Contract: Settings::admit_json_value refuses unrecognized top-level keys and refuses wrongly typed or out-of-range numeric field values without coercion.
/// Arrange: JSON objects with an unknown key and with wrong types across u32, u64, string, and object fields.
/// Act: call Settings::admit_json_value on each invalid JSON object.
/// Assert: returns UnknownField for the unrecognized key and InvalidFieldType with the exact InstallSettingsField and expected_type for each wrongly typed field.
#[test]
fn admit_json_value_refuses_unknown_fields_and_invalid_field_types() {
    // Arrange
    let unknown = json!({"unrecognized_option": true});
    let bad_types = [
        (
            json!({"schema_version": "1"}),
            InstallSettingsField::SchemaVersion,
            "u32",
        ),
        (
            json!({"schema_version": 4_294_967_296_u64}),
            InstallSettingsField::SchemaVersion,
            "u32",
        ),
        (
            json!({"active_probe_timeout_millis": -5}),
            InstallSettingsField::ActiveProbeTimeoutMillis,
            "u64",
        ),
        (
            json!({"checkpoint_lease_ttl_millis": 1.5}),
            InstallSettingsField::CheckpointLeaseTtlMillis,
            "u64",
        ),
        (
            json!({"max_install_artifact_bytes": null}),
            InstallSettingsField::MaxInstallArtifactBytes,
            "u64",
        ),
        (
            json!({"service_elevation_policy": 1}),
            InstallSettingsField::ServiceElevationPolicy,
            "string",
        ),
        (
            json!({"default_operating_mode": false}),
            InstallSettingsField::DefaultOperatingMode,
            "string",
        ),
        (
            json!({"default_swarm_provisioning": []}),
            InstallSettingsField::DefaultSwarmProvisioning,
            "string",
        ),
        (
            json!({"default_identity_onboarding": 7}),
            InstallSettingsField::DefaultIdentityOnboarding,
            "string",
        ),
        (
            json!({"default_release_compatibility_set_form": true}),
            InstallSettingsField::DefaultReleaseCompatibilitySetForm,
            "string",
        ),
        (
            json!({"store_root_scopes": []}),
            InstallSettingsField::StoreRootScopes,
            "object",
        ),
        (
            json!({"ipc_endpoint_scope": 9}),
            InstallSettingsField::IpcEndpointScope,
            "string",
        ),
    ];

    // Act
    let r_unknown = Settings::admit_json_value(&unknown);
    let r_bad_types: Vec<_> = bad_types
        .iter()
        .map(|(val, _, _)| Settings::admit_json_value(val))
        .collect();

    // Assert
    assert_eq!(
        r_unknown,
        Err(InstallSettingsError::UnknownField {
            field_name: String::from("unrecognized_option"),
        })
    );
    for ((_, expected_field, expected_type), outcome) in bad_types.into_iter().zip(r_bad_types) {
        assert_eq!(
            outcome,
            Err(InstallSettingsError::InvalidFieldType {
                field: expected_field,
                expected_type,
            })
        );
    }
} // admit_json_value_refuses_unknown_fields_and_invalid_field_types

/// Covers: XA-01, SI-05, IC-04, BRANCH-ADMIT-VALUE-UNKNOWN-IDENTIFIER, BRANCH-ADMIT-VALUE-INVALID-STORE-ROOT-SCOPES
/// Contract: Settings::admit_json_value refuses unrecognized closed identifier spellings across all identifier fields and refuses unknown store-root keys or non-string store-root scope values.
/// Arrange: JSON objects with unknown spellings for every closed identifier field, an unknown store_root_scopes key, and a non-string store_root_scopes value.
/// Act: call Settings::admit_json_value on each invalid JSON object.
/// Assert: returns UnknownIdentifierValue, UnknownStoreRootKey, and InvalidStoreRootScopeType with exact field/root details.
#[test]
fn admit_json_value_refuses_unknown_identifiers_and_invalid_store_root_scopes() {
    // Arrange
    let bad_identifiers = [
        (
            json!({"service_elevation_policy": "elevated_only"}),
            InstallSettingsField::ServiceElevationPolicy,
            "elevated_only",
        ),
        (
            json!({"default_operating_mode": "offline"}),
            InstallSettingsField::DefaultOperatingMode,
            "offline",
        ),
        (
            json!({"default_swarm_provisioning": "custom"}),
            InstallSettingsField::DefaultSwarmProvisioning,
            "custom",
        ),
        (
            json!({"default_identity_onboarding": "anon"}),
            InstallSettingsField::DefaultIdentityOnboarding,
            "anon",
        ),
        (
            json!({"default_release_compatibility_set_form": "legacy"}),
            InstallSettingsField::DefaultReleaseCompatibilitySetForm,
            "legacy",
        ),
        (
            json!({"ipc_endpoint_scope": "world"}),
            InstallSettingsField::IpcEndpointScope,
            "world",
        ),
        (
            json!({"store_root_scopes": {"configuration": "world"}}),
            InstallSettingsField::StoreRootScopes,
            "world",
        ),
    ];
    let bad_root_key = json!({"store_root_scopes": {"unknown_root": "current_principal_only"}});
    let bad_root_type = json!({"store_root_scopes": {"plaintext_cas": 123}});

    // Act
    let r_idents: Vec<_> = bad_identifiers
        .iter()
        .map(|(val, _, _)| Settings::admit_json_value(val))
        .collect();
    let r_key = Settings::admit_json_value(&bad_root_key);
    let r_type = Settings::admit_json_value(&bad_root_type);

    // Assert
    for ((_, field, value), outcome) in bad_identifiers.into_iter().zip(r_idents) {
        assert_eq!(
            outcome,
            Err(InstallSettingsError::UnknownIdentifierValue {
                field,
                unrecognized_value: value.to_owned(),
            })
        );
    }
    assert_eq!(
        r_key,
        Err(InstallSettingsError::UnknownStoreRootKey {
            unrecognized_key: String::from("unknown_root"),
        })
    );
    assert_eq!(
        r_type,
        Err(InstallSettingsError::InvalidStoreRootScopeType {
            root: InstallStoreRootKind::PlaintextCas,
        })
    );
} // admit_json_value_refuses_unknown_identifiers_and_invalid_store_root_scopes

/// Covers: SI-19, SI-20, BRANCH-ADMIT-VALUE-CACHE-ONLY-DEFAULT-IDENTITY
/// Contract: Settings::admit_json_value defaults omitted default_identity_onboarding to DisabledCacheOnly under CacheOnly, while passing explicitly conflicting identity onboarding through to Settings::try_new.
/// Arrange: CacheOnly JSON omitting default_identity_onboarding and CacheOnly JSON explicitly setting CreateNewIdentity.
/// Act: call Settings::admit_json_value on both JSON values.
/// Assert: omitted identity admits with DisabledCacheOnly while explicit CreateNewIdentity fails with CacheOnlyForbidsIdentityOnboarding.
#[test]
fn admit_json_value_defaults_cache_only_identity_and_refuses_explicit_conflict() {
    // Arrange
    let cache_only_omitted = json!({"default_operating_mode": "cache_only"});
    let cache_only_conflict = json!({
        "default_operating_mode": "cache_only",
        "default_identity_onboarding": "create_new_identity"
    });

    // Act
    let admitted = Settings::admit_json_value(&cache_only_omitted);
    let refused = Settings::admit_json_value(&cache_only_conflict);

    // Assert
    assert!(admitted.is_ok());
    if let Ok(settings) = admitted {
        assert_eq!(
            settings.default_operating_mode(),
            InstallOperatingMode::CacheOnly
        );
        assert_eq!(
            settings.default_identity_onboarding(),
            IdentityOnboardingMode::DisabledCacheOnly
        );
    }
    assert_eq!(
        refused,
        Err(InstallSettingsError::CacheOnlyForbidsIdentityOnboarding {
            identity_onboarding: IdentityOnboardingMode::CreateNewIdentity,
        })
    );
} // admit_json_value_defaults_cache_only_identity_and_refuses_explicit_conflict

/// Covers: XA-01, SI-04, SI-05, SI-06, SI-13, SI-15, SI-19, SI-20, IC-02, IC-03, IC-04, IC-07, IC-08, BRANCH-ADMIT-BYTES-DELEGATES-VALUE, BRANCH-ADMIT-VALUE-VALID
/// Contract: persisted regression fixtures all fail closed, every sample from arb_valid_settings_json_bytes and arb_valid_settings preserves all invariants deterministically, and every sample from arb_malformed_settings_json_bytes fails closed.
/// Arrange: SETTINGS_REGRESSION_CASES and a deterministic seeded proptest TestRunner driving 32 samples each of arb_valid_settings_json_bytes, arb_valid_settings, and arb_malformed_settings_json_bytes.
/// Act: replay every persisted regression case and evaluate all seeded valid and malformed strategy samples.
/// Assert: every regression and malformed sample returns Err with non-empty Display, and every valid sample admits deterministically with all post-admission invariants satisfied.
#[test]
fn persisted_regressions_and_seeded_strategies_preserve_all_settings_invariants() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 32,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x42_u8; 32]),
    );
    let valid_bytes_strat = arb_valid_settings_json_bytes();
    let valid_settings_strat = arb_valid_settings();
    let malformed_strat = arb_malformed_settings_json_bytes();

    // Act
    let regression_outcomes: Vec<_> = SETTINGS_REGRESSION_CASES
        .iter()
        .map(|raw| Settings::admit_json_bytes(raw))
        .collect();
    let mut valid_roundtrips = Vec::with_capacity(32);
    let mut valid_objects = Vec::with_capacity(32);
    let mut malformed_outcomes = Vec::with_capacity(32);
    for _ in 0..32_usize {
        if let Ok(tree) = valid_bytes_strat.new_tree(&mut runner) {
            let bytes = tree.current();
            let first = Settings::admit_json_bytes(&bytes);
            let second = Settings::admit_json_bytes(&bytes);
            valid_roundtrips.push((first, second));
        }
        if let Ok(tree) = valid_settings_strat.new_tree(&mut runner) {
            valid_objects.push(tree.current());
        }
        if let Ok(tree) = malformed_strat.new_tree(&mut runner) {
            let bad = tree.current();
            malformed_outcomes.push(Settings::admit_json_bytes(&bad));
        }
    }

    // Assert
    for outcome in regression_outcomes {
        assert!(outcome.is_err());
        if let Err(error) = outcome {
            assert!(!error.to_string().is_empty());
        }
    }
    assert_eq!(valid_roundtrips.len(), 32);
    for (first, second) in valid_roundtrips {
        assert_eq!(first, second);
        assert!(first.is_ok());
    }
    assert_eq!(valid_objects.len(), 32);
    for settings in valid_objects {
        assert_eq!(settings.schema_version(), SETTINGS_SCHEMA_VERSION);
        assert!(
            (MIN_ACTIVE_PROBE_TIMEOUT_MILLIS..=MAX_ACTIVE_PROBE_TIMEOUT_MILLIS)
                .contains(&settings.active_probe_timeout_millis())
        );
        assert!(
            (MIN_CHECKPOINT_LEASE_TTL_MILLIS..=MAX_CHECKPOINT_LEASE_TTL_MILLIS)
                .contains(&settings.checkpoint_lease_ttl_millis())
        );
        assert!(
            (MIN_INSTALL_ARTIFACT_BYTES..=MAX_INSTALL_ARTIFACT_BYTES)
                .contains(&settings.max_install_artifact_bytes())
        );
        assert_eq!(
            settings.default_operating_mode() == InstallOperatingMode::CacheOnly,
            settings.default_identity_onboarding() == IdentityOnboardingMode::DisabledCacheOnly
        );
        assert_eq!(
            settings.default_store_root_layout().root_scopes().len(),
            InstallStoreRootKind::ALL.len()
        );
        if settings.service_elevation_policy() == ServiceElevationPolicy::RequireUserServiceOnly {
            for root in InstallStoreRootKind::ALL {
                assert_eq!(
                    settings
                        .default_store_root_layout()
                        .root_scopes()
                        .get(&root),
                    Some(&StorePermissionScope::CurrentPrincipalOnly)
                );
            }
            assert_eq!(
                settings.default_store_root_layout().ipc_endpoint_scope(),
                StorePermissionScope::CurrentPrincipalOnly
            );
        }
    }
    assert_eq!(malformed_outcomes.len(), 32);
    for outcome in malformed_outcomes {
        assert!(outcome.is_err());
    }
} // persisted_regressions_and_seeded_strategies_preserve_all_settings_invariants
