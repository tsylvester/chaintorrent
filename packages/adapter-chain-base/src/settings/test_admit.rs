//! Unit tests for `admit_base_chain_settings` pre-parse ceilings, schema/key/type admission, `CAIP-2` chain ID, `R-14` contract pair, `LC-03` pricing policy, `XA-11@v2` TLS profile, `XA-10@v3` retry/deadline, gas-oracle, and function-mock contract.

use std::error::Error;

use chain_port::declaration::ChainDeclarationError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use serde_json::{Value, json};

use super::mock_proptest::base_valid_settings_json_value;
use super::{
    BaseSettingKey, BaseSettingsAdmissionDepsOverrides, BaseSettingsAdmissionParams,
    BaseSettingsAdmissionParamsOverrides, BaseSettingsAdmissionPayload, BaseSettingsRefusal,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_OBJECT_KEYS,
    MAX_SETTINGS_STRING_BYTES, admit_base_chain_settings, build_base_settings_admission_deps,
    build_base_settings_admission_params,
};

/// Covers: XA-01@v2, BRANCH-ADMIT-INVALID-CEILING-PARAMS
/// Contract: admit_base_chain_settings refuses zero or above-hard-ceiling admission params before inspecting payload.
/// Arrange: zero and above-maximum BaseSettingsAdmissionParams for each of the four ceilings.
/// Act: invoke admit_base_chain_settings with an empty RawJsonBytes payload.
/// Assert: each returns Err(BaseSettingsRefusal::InvalidAdmissionCeiling { actual, max_allowed }).
#[test]
fn admit_refuses_zero_and_above_max_admission_ceiling_params() {
    // Arrange
    let deps = build_base_settings_admission_deps(BaseSettingsAdmissionDepsOverrides::default());
    let zero_doc = build_base_settings_admission_params(BaseSettingsAdmissionParamsOverrides {
        max_document_bytes: Some(0),
        ..BaseSettingsAdmissionParamsOverrides::default()
    });
    let high_doc = build_base_settings_admission_params(BaseSettingsAdmissionParamsOverrides {
        max_document_bytes: Some(MAX_SETTINGS_DOCUMENT_BYTES + 1),
        ..BaseSettingsAdmissionParamsOverrides::default()
    });
    let high_depth = build_base_settings_admission_params(BaseSettingsAdmissionParamsOverrides {
        max_json_depth: Some(MAX_SETTINGS_JSON_DEPTH + 1),
        ..BaseSettingsAdmissionParamsOverrides::default()
    });
    let zero_keys = build_base_settings_admission_params(BaseSettingsAdmissionParamsOverrides {
        max_object_keys: Some(0),
        ..BaseSettingsAdmissionParamsOverrides::default()
    });
    let high_str = build_base_settings_admission_params(BaseSettingsAdmissionParamsOverrides {
        max_string_bytes: Some(MAX_SETTINGS_STRING_BYTES + 1),
        ..BaseSettingsAdmissionParamsOverrides::default()
    });

    // Act
    let r1 = admit_base_chain_settings(
        &deps,
        zero_doc,
        BaseSettingsAdmissionPayload::RawJsonBytes(vec![]),
    );
    let r2 = admit_base_chain_settings(
        &deps,
        high_doc,
        BaseSettingsAdmissionPayload::RawJsonBytes(vec![]),
    );
    let r3 = admit_base_chain_settings(
        &deps,
        high_depth,
        BaseSettingsAdmissionPayload::RawJsonBytes(vec![]),
    );
    let r4 = admit_base_chain_settings(
        &deps,
        zero_keys,
        BaseSettingsAdmissionPayload::RawJsonBytes(vec![]),
    );
    let r5 = admit_base_chain_settings(
        &deps,
        high_str,
        BaseSettingsAdmissionPayload::RawJsonBytes(vec![]),
    );

    // Assert
    assert_eq!(
        r1,
        Err(BaseSettingsRefusal::InvalidAdmissionCeiling {
            actual: 0,
            max_allowed: MAX_SETTINGS_DOCUMENT_BYTES,
        })
    );
    assert_eq!(
        r2,
        Err(BaseSettingsRefusal::InvalidAdmissionCeiling {
            actual: MAX_SETTINGS_DOCUMENT_BYTES + 1,
            max_allowed: MAX_SETTINGS_DOCUMENT_BYTES,
        })
    );
    assert_eq!(
        r3,
        Err(BaseSettingsRefusal::InvalidAdmissionCeiling {
            actual: MAX_SETTINGS_JSON_DEPTH + 1,
            max_allowed: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        r4,
        Err(BaseSettingsRefusal::InvalidAdmissionCeiling {
            actual: 0,
            max_allowed: MAX_SETTINGS_OBJECT_KEYS,
        })
    );
    assert_eq!(
        r5,
        Err(BaseSettingsRefusal::InvalidAdmissionCeiling {
            actual: MAX_SETTINGS_STRING_BYTES + 1,
            max_allowed: MAX_SETTINGS_STRING_BYTES,
        })
    );
} // admit_refuses_zero_and_above_max_admission_ceiling_params

/// Covers: XA-01@v2, BRANCH-ADMIT-RAW-BYTES-OVERSIZED-OR-MALFORMED, BRANCH-ADMIT-VALUE-LIMITS-OR-NON-OBJECT-ROOT
/// Contract: admit_base_chain_settings enforces raw byte ceiling before parsing, rejects malformed JSON syntax, and enforces value byte/depth/key-count/string-length ceilings and object root.
/// Arrange: oversized raw bytes, malformed JSON bytes, non-object root, deep JSON, excess-key object, and oversized string.
/// Act: invoke admit_base_chain_settings on each payload.
/// Assert: each returns the exact expected BaseSettingsRefusal variant.
#[test]
fn admit_enforces_pre_parse_byte_syntax_depth_key_string_and_root_ceilings() {
    // Arrange
    let deps = build_base_settings_admission_deps(BaseSettingsAdmissionDepsOverrides::default());
    let params = BaseSettingsAdmissionParams::standard_ceilings();
    let tight_bytes = build_base_settings_admission_params(BaseSettingsAdmissionParamsOverrides {
        max_document_bytes: Some(32),
        ..BaseSettingsAdmissionParamsOverrides::default()
    });
    let oversized_raw = vec![b' '; 33];
    let malformed_raw = b"{not_json".to_vec();
    let mut deep = Value::Bool(true);
    for _ in 0..=MAX_SETTINGS_JSON_DEPTH {
        deep = Value::Array(vec![deep]);
    }
    let mut wide_map = serde_json::Map::new();
    for idx in 0..=MAX_SETTINGS_OBJECT_KEYS {
        wide_map.insert(format!("k{idx}"), Value::Bool(true));
    }
    let long_str = json!({ "schema_version": "x".repeat(MAX_SETTINGS_STRING_BYTES + 1) });

    // Act
    let r_over_raw = admit_base_chain_settings(
        &deps,
        tight_bytes,
        BaseSettingsAdmissionPayload::RawJsonBytes(oversized_raw),
    );
    let r_syntax = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::RawJsonBytes(malformed_raw),
    );
    let r_over_val = admit_base_chain_settings(
        &deps,
        tight_bytes,
        BaseSettingsAdmissionPayload::JsonValue(base_valid_settings_json_value()),
    );
    let r_depth =
        admit_base_chain_settings(&deps, params, BaseSettingsAdmissionPayload::JsonValue(deep));
    let r_keys = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(Value::Object(wide_map)),
    );
    let r_str = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(long_str),
    );
    let r_root = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(json!([1, 2, 3])),
    );

    // Assert
    assert_eq!(
        r_over_raw,
        Err(BaseSettingsRefusal::DocumentExceedsMaxBytes {
            actual_bytes: 33,
            max_bytes: 32,
        })
    );
    assert_eq!(r_syntax, Err(BaseSettingsRefusal::MalformedJsonSyntax));
    assert!(matches!(
        r_over_val,
        Err(BaseSettingsRefusal::DocumentExceedsMaxBytes { max_bytes: 32, .. })
    ));
    assert_eq!(
        r_depth,
        Err(BaseSettingsRefusal::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        r_keys,
        Err(BaseSettingsRefusal::JsonObjectKeysExceedMaximum {
            actual_keys: MAX_SETTINGS_OBJECT_KEYS + 1,
            max_keys: MAX_SETTINGS_OBJECT_KEYS,
        })
    );
    assert_eq!(
        r_str,
        Err(BaseSettingsRefusal::JsonStringExceedsMaximum {
            actual_bytes: MAX_SETTINGS_STRING_BYTES + 1,
            max_bytes: MAX_SETTINGS_STRING_BYTES,
        })
    );
    assert_eq!(r_root, Err(BaseSettingsRefusal::ExpectedJsonObjectRoot));
} // admit_enforces_pre_parse_byte_syntax_depth_key_string_and_root_ceilings

/// Covers: XA-01@v2, BRANCH-ADMIT-UNKNOWN-OR-MISSING-KEY, BRANCH-ADMIT-SCHEMA-VERSION-OR-FIELD-TYPE-REFUSAL
/// Contract: admit_base_chain_settings fails closed on unknown top-level or nested keys, missing required settings, unsupported schema_version, and wrong JSON field types.
/// Arrange: valid JSON mutated with unknown top-level/nested keys, removed required key, unsupported version, and wrong field types.
/// Act: call admit_base_chain_settings on each mutated document.
/// Assert: each returns the exact expected refusal variant.
#[test]
fn admit_refuses_unknown_keys_missing_required_keys_bad_version_and_field_types() {
    // Arrange
    let deps = build_base_settings_admission_deps(BaseSettingsAdmissionDepsOverrides::default());
    let params = BaseSettingsAdmissionParams::standard_ceilings();

    let mut unknown_top = base_valid_settings_json_value();
    unknown_top["extra_flag"] = json!(true);

    let mut unknown_gas = base_valid_settings_json_value();
    unknown_gas["gas_oracle"] = json!({ "unknown_gas_key": 1 });

    let mut unknown_tls = base_valid_settings_json_value();
    unknown_tls["tls_profile"]["unknown_tls_key"] = json!(true);

    let mut missing_reg = base_valid_settings_json_value();
    missing_reg
        .as_object_mut()
        .expect("object")
        .remove("registry_contract");

    let mut bad_ver = base_valid_settings_json_value();
    bad_ver["schema_version"] = json!("v2");

    let mut bad_chain_type = base_valid_settings_json_value();
    bad_chain_type["chain_id"] = json!("8453");

    let mut bad_own_node = base_valid_settings_json_value();
    bad_own_node["prefer_own_node"] = json!("yes");

    // Act
    let r_top = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(unknown_top),
    );
    let r_gas = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(unknown_gas),
    );
    let r_tls = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(unknown_tls),
    );
    let r_missing = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(missing_reg),
    );
    let r_ver = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(bad_ver),
    );
    let r_chain_type = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(bad_chain_type),
    );
    let r_own_node = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(bad_own_node),
    );

    // Assert
    assert_eq!(r_top, Err(BaseSettingsRefusal::UnknownSettingKey));
    assert_eq!(r_gas, Err(BaseSettingsRefusal::UnknownSettingKey));
    assert_eq!(r_tls, Err(BaseSettingsRefusal::UnknownSettingKey));
    assert_eq!(
        r_missing,
        Err(BaseSettingsRefusal::MissingRequiredSetting {
            key: BaseSettingKey::RegistryContract,
        })
    );
    assert_eq!(r_ver, Err(BaseSettingsRefusal::UnsupportedSchemaVersion));
    assert_eq!(
        r_chain_type,
        Err(BaseSettingsRefusal::InvalidFieldType {
            key: BaseSettingKey::ChainId,
        })
    );
    assert_eq!(
        r_own_node,
        Err(BaseSettingsRefusal::InvalidFieldType {
            key: BaseSettingKey::PreferOwnNode,
        })
    );
} // admit_refuses_unknown_keys_missing_required_keys_bad_version_and_field_types

/// Covers: R-14, LC-03, BRANCH-ADMIT-CHAIN-ID-OR-CONTRACTS-REFUSAL, BRANCH-ADMIT-PRICING-POLICY-REFUSAL
/// Contract: admit_base_chain_settings refuses zero chain_id, malformed hex contracts, all-zero contracts, duplicate registry/adapter contracts, and disallowed Stage-1 Base pricing policies.
/// Arrange: valid JSON mutated with chain_id=0, short hex address, all-zero address, identical contracts, and confidential pricing policy.
/// Act: invoke admit_base_chain_settings on each document.
/// Assert: each returns the exact refusal and preserves upstream Error::source where applicable.
#[test]
fn admit_refuses_invalid_chain_id_contracts_and_pricing_policy() {
    // Arrange
    let deps = build_base_settings_admission_deps(BaseSettingsAdmissionDepsOverrides::default());
    let params = BaseSettingsAdmissionParams::standard_ceilings();

    let mut zero_chain = base_valid_settings_json_value();
    zero_chain["chain_id"] = json!(0);

    let mut bad_hex = base_valid_settings_json_value();
    bad_hex["registry_contract"] = json!("0x1234");

    let mut zero_addr = base_valid_settings_json_value();
    zero_addr["registry_contract"] = json!("0x0000000000000000000000000000000000000000");

    let mut dup_pair = base_valid_settings_json_value();
    dup_pair["adapter_registry_contract"] = dup_pair["registry_contract"].clone();

    let mut bad_policy = base_valid_settings_json_value();
    bad_policy["pricing_policy_set"] = json!("confidential_paid");

    // Act
    let r_chain = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(zero_chain),
    );
    let r_hex = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(bad_hex),
    );
    let r_zero = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(zero_addr),
    );
    let r_dup = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(dup_pair),
    );
    let r_policy = admit_base_chain_settings(
        &deps,
        params,
        BaseSettingsAdmissionPayload::JsonValue(bad_policy),
    );

    // Assert
    let chain_err = r_chain.expect_err("zero chain id must fail");
    assert!(matches!(chain_err, BaseSettingsRefusal::InvalidChainId(_)));
    assert!(
        chain_err
            .source()
            .and_then(|s| s.downcast_ref::<IntentAndVoucherFormsError>())
            .is_some()
    );
    assert_eq!(
        r_hex,
        Err(BaseSettingsRefusal::InvalidContractAddressHex {
            key: BaseSettingKey::RegistryContract,
            byte_length: 6,
        })
    );
    let zero_err = r_zero.expect_err("zero address must fail");
    assert!(matches!(
        zero_err,
        BaseSettingsRefusal::InvalidPrincipalAddress(_)
    ));
    assert!(
        zero_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>())
            .is_some()
    );
    let dup_err = r_dup.expect_err("duplicate contract pair must fail");
    assert!(matches!(
        dup_err,
        BaseSettingsRefusal::InvalidContractPair(_)
    ));
    assert!(
        dup_err
            .source()
            .and_then(|s| s.downcast_ref::<ChainDeclarationError>())
            .is_some()
    );
    assert_eq!(
        r_policy,
        Err(BaseSettingsRefusal::DisallowedBasePricingPolicy)
    );
} // admit_refuses_invalid_chain_id_contracts_and_pricing_policy
