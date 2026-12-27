//! Unit tests for pre-admission ceilings, root/schema/store-root validation, and authority-scope/quota refusals in [`super`].

use std::collections::BTreeSet;

use seed_host_port::declaration::{
    SeedHostAuthorityScopeOverrides, SeedHostCapacityQuotaOverrides, SeedHostDeclarationError,
    SeedHostDomain, SeedHostHoldingKind, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostQuotaMode, build_seed_host_authority_scope, build_seed_host_capacity_quota,
};
use serde_json::{Map, Value, json};

use super::{
    AdmitOwnedSeedHostSettingsDepsOverrides, AdmitOwnedSeedHostSettingsParamsOverrides,
    MAX_SETTINGS_ARRAY_LEN, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODES,
    MAX_SETTINGS_STRING_BYTES, OwnedSeedHostSettingsDomain, OwnedSeedHostSettingsError,
    OwnedSeedHostSettingsField, admit_owned_seed_host_settings,
    build_admit_owned_seed_host_settings_deps, build_admit_owned_seed_host_settings_params,
};

/// Covers: XA-01, BRANCH-INTAKE-PRE-ADMISSION-CEILING-EXCEEDED
/// Contract: admit_owned_seed_host_settings fails closed prior to field decoding when depth, visited node count, string byte length, or array length exceeds declared ceilings.
/// Arrange: four untrusted JSON documents exceeding depth, node count, string bytes, and array length respectively.
/// Act: pass each document to admit_owned_seed_host_settings.
/// Assert: each returns its exact ceiling refusal variant.
#[test]
fn intake_refuses_pre_admission_structural_ceilings() {
    // Arrange
    let deps =
        build_admit_owned_seed_host_settings_deps(AdmitOwnedSeedHostSettingsDepsOverrides {});
    let params = build_admit_owned_seed_host_settings_params(
        AdmitOwnedSeedHostSettingsParamsOverrides::default(),
    );

    let mut deep = Value::Null;
    for _ in 0..=MAX_SETTINGS_JSON_DEPTH {
        let mut obj = Map::new();
        obj.insert(String::from("n"), deep);
        deep = Value::Object(obj);
    }

    let mut wide_nodes = Vec::new();
    for _ in 0..10 {
        wide_nodes.push(Value::Array(vec![Value::Bool(true); 32]));
    }
    let over_nodes = json!({ "nodes": wide_nodes });

    let over_string = json!({
        "schema_version": "v1",
        "ciphertext_store_root": "x".repeat(MAX_SETTINGS_STRING_BYTES + 1),
    });
    let over_array = json!({
        "schema_version": "v1",
        "ciphertext_store_root": "/var/lib/chaintorrent/ciphertext",
        "schedule_windows": vec![Value::Null; MAX_SETTINGS_ARRAY_LEN + 1],
    });

    // Act
    let depth_res = admit_owned_seed_host_settings(&deps, params.clone(), deep);
    let nodes_res = admit_owned_seed_host_settings(&deps, params.clone(), over_nodes);
    let string_res = admit_owned_seed_host_settings(&deps, params.clone(), over_string);
    let array_res = admit_owned_seed_host_settings(&deps, params, over_array);

    // Assert
    assert_eq!(
        depth_res,
        Err(OwnedSeedHostSettingsError::DocumentDepthExceedsMaximum {
            actual_depth: MAX_SETTINGS_JSON_DEPTH + 1,
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        nodes_res,
        Err(
            OwnedSeedHostSettingsError::DocumentNodeCountExceedsMaximum {
                actual_nodes: MAX_SETTINGS_JSON_NODES + 1,
                max_nodes: MAX_SETTINGS_JSON_NODES,
            }
        )
    );
    assert_eq!(
        string_res,
        Err(OwnedSeedHostSettingsError::DocumentStringExceedsMaximum {
            actual_bytes: MAX_SETTINGS_STRING_BYTES + 1,
            max_bytes: MAX_SETTINGS_STRING_BYTES,
        })
    );
    assert_eq!(
        array_res,
        Err(OwnedSeedHostSettingsError::DocumentArrayExceedsMaximum {
            actual_len: MAX_SETTINGS_ARRAY_LEN + 1,
            max_len: MAX_SETTINGS_ARRAY_LEN,
        })
    );
} // intake_refuses_pre_admission_structural_ceilings

/// Covers: XA-01, BRANCH-INTAKE-NON-OBJECT-OR-UNKNOWN-KEY-REFUSED, BRANCH-INTAKE-SCHEMA-VERSION-REFUSED, BRANCH-INTAKE-STORE-ROOT-REFUSED
/// Contract: admit_owned_seed_host_settings refuses non-object roots, unknown root keys, missing/wrong-type/unknown schema_version, and missing/wrong-type/invalid ciphertext_store_root.
/// Arrange: documents exercising each root, schema_version, and ciphertext_store_root failure mode.
/// Act: pass each document to admit_owned_seed_host_settings.
/// Assert: each returns its exact refusal error variant.
#[test]
fn intake_refuses_non_object_unknown_keys_schema_version_and_store_root() {
    // Arrange
    let deps =
        build_admit_owned_seed_host_settings_deps(AdmitOwnedSeedHostSettingsDepsOverrides {});
    let params = build_admit_owned_seed_host_settings_params(
        AdmitOwnedSeedHostSettingsParamsOverrides::default(),
    );

    // Act
    let non_obj = admit_owned_seed_host_settings(&deps, params.clone(), json!(["not", "object"]));
    let unknown_root = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "disable_merkle_verification": true
        }),
    );
    let nested_key_at_root = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "quota_mode": "unbounded"
        }),
    );
    let missing_ver = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({ "ciphertext_store_root": "/var/lib/ct" }),
    );
    let wrong_ver_type = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({ "schema_version": 1, "ciphertext_store_root": "/var/lib/ct" }),
    );
    let unknown_ver = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({ "schema_version": "v2", "ciphertext_store_root": "/var/lib/ct" }),
    );
    let missing_root =
        admit_owned_seed_host_settings(&deps, params.clone(), json!({ "schema_version": "v1" }));
    let wrong_root_type = admit_owned_seed_host_settings(
        &deps,
        params.clone(),
        json!({ "schema_version": "v1", "ciphertext_store_root": 123 }),
    );
    let invalid_root = admit_owned_seed_host_settings(
        &deps,
        params,
        json!({ "schema_version": "v1", "ciphertext_store_root": "/var/../escape" }),
    );

    // Assert
    assert_eq!(
        non_obj,
        Err(OwnedSeedHostSettingsError::RootDocumentNotObject)
    );
    assert_eq!(
        unknown_root,
        Err(OwnedSeedHostSettingsError::UnknownConfigurationKey {
            key: String::from("disable_merkle_verification"),
        })
    );
    assert_eq!(
        nested_key_at_root,
        Err(OwnedSeedHostSettingsError::UnknownConfigurationKey {
            key: String::from("quota_mode"),
        })
    );
    assert_eq!(
        missing_ver,
        Err(OwnedSeedHostSettingsError::MissingRequiredField {
            field: OwnedSeedHostSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        wrong_ver_type,
        Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
            field: OwnedSeedHostSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        unknown_ver,
        Err(OwnedSeedHostSettingsError::UnknownIdentifierName {
            domain: OwnedSeedHostSettingsDomain::SchemaVersion,
            unrecognized_name: String::from("v2"),
        })
    );
    assert_eq!(
        missing_root,
        Err(OwnedSeedHostSettingsError::MissingRequiredField {
            field: OwnedSeedHostSettingsField::CiphertextStoreRoot,
        })
    );
    assert_eq!(
        wrong_root_type,
        Err(OwnedSeedHostSettingsError::UnexpectedFieldType {
            field: OwnedSeedHostSettingsField::CiphertextStoreRoot,
        })
    );
    assert_eq!(
        invalid_root,
        Err(OwnedSeedHostSettingsError::StoreRootPathContainsParentTraversal)
    );
} // intake_refuses_non_object_unknown_keys_schema_version_and_store_root

/// Covers: SW-05@v2, BRANCH-INTAKE-AUTHORITY-SCOPE-OR-QUOTA-REFUSED
/// Contract: admit_owned_seed_host_settings refuses missing required nested fields, wrong types, unknown nested keys, duplicate scope elements, declaration errors, scope widening, and over-ceiling capacity quotas.
/// Arrange: a bounded holder scope and documents exercising every authority_scope and capacity_quota refusal mode.
/// Act: pass each document to admit_owned_seed_host_settings.
/// Assert: each returns its exact OwnedSeedHostSettingsError variant.
#[test]
fn intake_refuses_invalid_authority_scope_and_capacity_quota() {
    // Arrange
    let deps =
        build_admit_owned_seed_host_settings_deps(AdmitOwnedSeedHostSettingsDepsOverrides {});
    let bounded_holder = build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides {
        admitted_operations: Some(BTreeSet::from([SeedHostOperationKind::InspectArchive])),
        admitted_object_roles: Some(BTreeSet::from([SeedHostObjectRole::Ciphertext])),
        admitted_holding_kinds: Some(BTreeSet::from([SeedHostHoldingKind::Obligated])),
        max_capacity_quota: Some(build_seed_host_capacity_quota(
            SeedHostCapacityQuotaOverrides {
                mode: Some(SeedHostQuotaMode::BoundedBytes),
                max_bytes: Some(Some(10_000)),
            },
        )),
        ..SeedHostAuthorityScopeOverrides::default()
    });
    let bounded_params =
        build_admit_owned_seed_host_settings_params(AdmitOwnedSeedHostSettingsParamsOverrides {
            holder_authority_scope: Some(bounded_holder),
        });
    let full_params = build_admit_owned_seed_host_settings_params(
        AdmitOwnedSeedHostSettingsParamsOverrides::default(),
    );

    // Act
    let missing_quota_mode = admit_owned_seed_host_settings(
        &deps,
        full_params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "capacity_quota": {}
        }),
    );
    let missing_scope_ops = admit_owned_seed_host_settings(
        &deps,
        full_params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "authority_scope": {
                "admitted_object_roles": ["ciphertext"],
                "admitted_holding_kinds": ["obligated"],
                "max_capacity_quota": { "quota_mode": "unbounded" }
            }
        }),
    );
    let unknown_scope_key = admit_owned_seed_host_settings(
        &deps,
        full_params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "authority_scope": {
                "extra": true
            }
        }),
    );
    let duplicate_op = admit_owned_seed_host_settings(
        &deps,
        full_params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "authority_scope": {
                "admitted_operations": ["inspect_archive", "inspect_archive"],
                "admitted_object_roles": ["ciphertext"],
                "admitted_holding_kinds": ["obligated"],
                "max_capacity_quota": { "quota_mode": "unbounded" }
            }
        }),
    );
    let decl_unknown_op = admit_owned_seed_host_settings(
        &deps,
        full_params,
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "authority_scope": {
                "admitted_operations": ["unknown_op"],
                "admitted_object_roles": ["ciphertext"],
                "admitted_holding_kinds": ["obligated"],
                "max_capacity_quota": { "quota_mode": "unbounded" }
            }
        }),
    );
    let widens_scope = admit_owned_seed_host_settings(
        &deps,
        bounded_params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "authority_scope": {
                "admitted_operations": ["pin_custody"],
                "admitted_object_roles": ["ciphertext"],
                "admitted_holding_kinds": ["obligated"],
                "max_capacity_quota": { "quota_mode": "bounded_bytes", "quota_max_bytes": 5000 }
            }
        }),
    );
    let default_quota_exceeds_bounded_holder = admit_owned_seed_host_settings(
        &deps,
        bounded_params.clone(),
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct"
        }),
    );
    let explicit_quota_exceeds_holder = admit_owned_seed_host_settings(
        &deps,
        bounded_params,
        json!({
            "schema_version": "v1",
            "ciphertext_store_root": "/var/lib/ct",
            "capacity_quota": { "quota_mode": "bounded_bytes", "quota_max_bytes": 20000 }
        }),
    );

    // Assert
    assert_eq!(
        missing_quota_mode,
        Err(OwnedSeedHostSettingsError::MissingRequiredField {
            field: OwnedSeedHostSettingsField::QuotaMode,
        })
    );
    assert_eq!(
        missing_scope_ops,
        Err(OwnedSeedHostSettingsError::MissingRequiredField {
            field: OwnedSeedHostSettingsField::AdmittedOperations,
        })
    );
    assert_eq!(
        unknown_scope_key,
        Err(OwnedSeedHostSettingsError::UnknownConfigurationKey {
            key: String::from("extra"),
        })
    );
    assert_eq!(
        duplicate_op,
        Err(OwnedSeedHostSettingsError::DuplicateScopeSetElement {
            field: OwnedSeedHostSettingsField::AdmittedOperations,
        })
    );
    assert_eq!(
        decl_unknown_op,
        Err(OwnedSeedHostSettingsError::Declaration(
            SeedHostDeclarationError::UnknownIdentifierName {
                domain: SeedHostDomain::OperationKind,
                unrecognized_name: String::from("unknown_op"),
            }
        ))
    );
    assert_eq!(
        widens_scope,
        Err(OwnedSeedHostSettingsError::AuthorityScopeWidensGrantedCeiling)
    );
    assert_eq!(
        default_quota_exceeds_bounded_holder,
        Err(OwnedSeedHostSettingsError::CapacityQuotaExceedsAuthorityCeiling)
    );
    assert_eq!(
        explicit_quota_exceeds_holder,
        Err(OwnedSeedHostSettingsError::CapacityQuotaExceedsAuthorityCeiling)
    );
} // intake_refuses_invalid_authority_scope_and_capacity_quota
