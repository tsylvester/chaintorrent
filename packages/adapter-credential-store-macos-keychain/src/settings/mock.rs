//! Test-support builders and shrinking malformed-settings generators for [`super`].

use credential_store_port::declaration::{
    MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
};
use proptest::prelude::{BoxedStrategy, Strategy, any, prop_oneof};
use serde_json::{Map, Value, json};

use super::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_KEYSTORE_NAMESPACE, DEFAULT_MAX_AUTHORIZED_PRINCIPALS,
    DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS, MAX_CALL_DEADLINE_MILLIS,
    MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_NODES, MIN_CALL_DEADLINE_MILLIS,
    MacosKeychainAccessibilityPolicy, MacosKeychainSettings,
    MacosKeychainSettingsConstructorParams, MacosKeychainSettingsField,
    MacosKeychainSettingsSchemaVersion,
};

/// Field overrides for constructing [`MacosKeychainSettingsConstructorParams`], [`MacosKeychainSettings`], and valid settings JSON documents in tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacosKeychainSettingsConstructorParamsOverrides {
    /// Optional override for `schema_version`.
    pub schema_version: Option<MacosKeychainSettingsSchemaVersion>,
    /// Optional override for `keystore_namespace`.
    pub keystore_namespace: Option<String>,
    /// Optional override for `keychain_accessibility`.
    pub keychain_accessibility: Option<MacosKeychainAccessibilityPolicy>,
    /// Optional override for `max_authorized_principals`.
    pub max_authorized_principals: Option<usize>,
    /// Optional override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Optional override for `require_user_presence_for_sensitive_access`.
    pub require_user_presence_for_sensitive_access: Option<bool>,
}

/// Builds a valid [`MacosKeychainSettingsConstructorParams`] from fail-closed defaults with optional field overrides.
pub fn build_macos_keychain_settings_constructor_params(
    overrides: MacosKeychainSettingsConstructorParamsOverrides,
) -> MacosKeychainSettingsConstructorParams {
    MacosKeychainSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(MacosKeychainSettingsSchemaVersion::V1),
        keystore_namespace: overrides
            .keystore_namespace
            .unwrap_or_else(|| DEFAULT_KEYSTORE_NAMESPACE.to_owned()),
        keychain_accessibility: overrides
            .keychain_accessibility
            .unwrap_or(MacosKeychainAccessibilityPolicy::WhenUnlockedThisDeviceOnly),
        max_authorized_principals: overrides
            .max_authorized_principals
            .unwrap_or(DEFAULT_MAX_AUTHORIZED_PRINCIPALS),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        require_user_presence_for_sensitive_access: overrides
            .require_user_presence_for_sensitive_access
            .unwrap_or(DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS),
    }
}

/// Builds a valid [`MacosKeychainSettings`] from fail-closed defaults with optional field overrides.
pub fn build_macos_keychain_settings(
    overrides: MacosKeychainSettingsConstructorParamsOverrides,
) -> MacosKeychainSettings {
    let params = build_macos_keychain_settings_constructor_params(overrides);
    match MacosKeychainSettings::try_new(params) {
        Ok(settings) => settings,
        Err(_) => MacosKeychainSettings {
            schema_version: MacosKeychainSettingsSchemaVersion::V1,
            keystore_namespace: DEFAULT_KEYSTORE_NAMESPACE.to_owned(),
            keychain_accessibility: MacosKeychainAccessibilityPolicy::WhenUnlockedThisDeviceOnly,
            max_authorized_principals: DEFAULT_MAX_AUTHORIZED_PRINCIPALS,
            call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
            require_user_presence_for_sensitive_access:
                DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS,
        },
    }
}

/// Builds a valid JSON object matching [`build_macos_keychain_settings_constructor_params`].
pub fn build_valid_macos_keychain_settings_json(
    overrides: MacosKeychainSettingsConstructorParamsOverrides,
) -> Value {
    let params = build_macos_keychain_settings_constructor_params(overrides);
    let mut object = Map::new();
    object.insert(
        MacosKeychainSettingsField::SchemaVersion.name().to_owned(),
        Value::String(params.schema_version.name().to_owned()),
    );
    object.insert(
        MacosKeychainSettingsField::KeystoreNamespace
            .name()
            .to_owned(),
        Value::String(params.keystore_namespace),
    );
    object.insert(
        MacosKeychainSettingsField::KeychainAccessibility
            .name()
            .to_owned(),
        Value::String(params.keychain_accessibility.name().to_owned()),
    );
    object.insert(
        MacosKeychainSettingsField::MaxAuthorizedPrincipals
            .name()
            .to_owned(),
        json!(params.max_authorized_principals),
    );
    object.insert(
        MacosKeychainSettingsField::CallDeadlineMillis
            .name()
            .to_owned(),
        json!(params.call_deadline_millis),
    );
    object.insert(
        MacosKeychainSettingsField::RequireUserPresenceForSensitiveAccess
            .name()
            .to_owned(),
        Value::Bool(params.require_user_presence_for_sensitive_access),
    );
    Value::Object(object)
}

/// Returns a deterministic seed corpus of malformed macOS Keychain settings byte payloads covering every refusal class.
pub fn malformed_macos_keychain_settings_seed_corpus() -> Vec<Vec<u8>> {
    let oversized_payload = vec![b' '; MAX_SETTINGS_JSON_BYTES.saturating_add(1)];
    let deep_payload = br#"{"schema_version":{"a":{"b":{"c":{"d":1}}}}}"#.to_vec();
    let many_nodes_items = vec!["1"; MAX_SETTINGS_JSON_NODES.saturating_add(1)].join(",");
    let many_nodes_payload = format!(r#"{{"schema_version":[{many_nodes_items}]}}"#).into_bytes();
    let oversized_namespace = "a".repeat(MAX_KEYSTORE_NAMESPACE_LABEL_BYTES.saturating_add(1));
    let oversized_namespace_payload =
        format!(r#"{{"schema_version":"v1","keystore_namespace":"{oversized_namespace}"}}"#)
            .into_bytes();
    let principals_too_large = MAX_HOLDER_SCOPE_PRINCIPALS.saturating_add(1);
    let principals_too_large_payload =
        format!(r#"{{"schema_version":"v1","max_authorized_principals":{principals_too_large}}}"#)
            .into_bytes();
    let deadline_too_small = MIN_CALL_DEADLINE_MILLIS.saturating_sub(1);
    let deadline_too_small_payload =
        format!(r#"{{"schema_version":"v1","call_deadline_millis":{deadline_too_small}}}"#)
            .into_bytes();
    let deadline_too_large = MAX_CALL_DEADLINE_MILLIS.saturating_add(1);
    let deadline_too_large_payload =
        format!(r#"{{"schema_version":"v1","call_deadline_millis":{deadline_too_large}}}"#)
            .into_bytes();

    vec![
        oversized_payload,
        vec![0xFF_u8, 0xFE_u8, b'{'],
        br#"{"schema_version":"#.to_vec(),
        deep_payload,
        many_nodes_payload,
        b"null".to_vec(),
        b"true".to_vec(),
        b"42".to_vec(),
        br#""v1""#.to_vec(),
        b"[]".to_vec(),
        br#"{"schema_version":"v1","unexpected_secret_key":"sentinel-secret-token"}"#.to_vec(),
        b"{}".to_vec(),
        br#"{"schema_version":"v2"}"#.to_vec(),
        br#"{"schema_version":1}"#.to_vec(),
        br#"{"schema_version":"v1","keystore_namespace":123}"#.to_vec(),
        br#"{"schema_version":"v1","keychain_accessibility":false}"#.to_vec(),
        br#"{"schema_version":"v1","max_authorized_principals":"one"}"#.to_vec(),
        br#"{"schema_version":"v1","max_authorized_principals":-1}"#.to_vec(),
        br#"{"schema_version":"v1","call_deadline_millis":"fast"}"#.to_vec(),
        br#"{"schema_version":"v1","call_deadline_millis":-5}"#.to_vec(),
        br#"{"schema_version":"v1","require_user_presence_for_sensitive_access":"yes"}"#.to_vec(),
        br#"{"schema_version":"v1","keystore_namespace":""}"#.to_vec(),
        oversized_namespace_payload,
        br#"{"schema_version":"v1","keystore_namespace":"bad namespace"}"#.to_vec(),
        br#"{"schema_version":"v1","keychain_accessibility":"always"}"#.to_vec(),
        br#"{"schema_version":"v1","max_authorized_principals":0}"#.to_vec(),
        principals_too_large_payload,
        deadline_too_small_payload,
        deadline_too_large_payload,
    ]
}

/// Returns a shrinking `proptest` strategy producing malformed macOS Keychain settings byte payloads across all refusal classes.
pub fn malformed_macos_keychain_settings_bytes_strategy() -> BoxedStrategy<Vec<u8>> {
    let oversized = (1_usize..=128_usize)
        .prop_map(|extra| vec![b' '; MAX_SETTINGS_JSON_BYTES.saturating_add(extra)]);
    let invalid_utf8 = any::<u8>().prop_map(|tail| vec![0xFF_u8, 0xFE_u8, tail]);
    let truncated_json = (0_usize..=8_usize).prop_map(|pad| {
        let mut bytes = br#"{"schema_version":"#.to_vec();
        bytes.extend(std::iter::repeat_n(b' ', pad));
        bytes
    });
    let excessive_depth = (5_usize..=8_usize).prop_map(|depth| {
        let mut s = String::new();
        for _ in 0..depth {
            s.push_str(r#"{"a":"#);
        }
        s.push('1');
        for _ in 0..depth {
            s.push('}');
        }
        s.into_bytes()
    });
    let excessive_nodes = (1_usize..=16_usize).prop_map(|extra| {
        let count = MAX_SETTINGS_JSON_NODES.saturating_add(extra);
        let items = vec!["1"; count].join(",");
        format!(r#"{{"schema_version":[{items}]}}"#).into_bytes()
    });
    let non_object_root = prop_oneof![
        proptest::strategy::Just(b"null".to_vec()),
        proptest::strategy::Just(b"true".to_vec()),
        proptest::strategy::Just(b"false".to_vec()),
        proptest::strategy::Just(b"42".to_vec()),
        proptest::strategy::Just(br#""v1""#.to_vec()),
        proptest::strategy::Just(b"[]".to_vec()),
    ];
    let unknown_field = (1_usize..=24_usize).prop_map(|len| {
        let suffix = "x".repeat(len);
        format!(r#"{{"schema_version":"v1","unknown_{suffix}":true}}"#).into_bytes()
    });
    let missing_schema_version = proptest::strategy::Just(b"{}".to_vec());
    let unsupported_schema =
        (2_u8..=9_u8).prop_map(|ver| format!(r#"{{"schema_version":"v{ver}"}}"#).into_bytes());
    let invalid_field_types = prop_oneof![
        proptest::strategy::Just(br#"{"schema_version":1}"#.to_vec()),
        proptest::strategy::Just(br#"{"schema_version":"v1","keystore_namespace":1}"#.to_vec()),
        proptest::strategy::Just(br#"{"schema_version":"v1","keychain_accessibility":1}"#.to_vec()),
        proptest::strategy::Just(
            br#"{"schema_version":"v1","max_authorized_principals":"1"}"#.to_vec()
        ),
        proptest::strategy::Just(
            br#"{"schema_version":"v1","call_deadline_millis":"5000"}"#.to_vec()
        ),
        proptest::strategy::Just(
            br#"{"schema_version":"v1","require_user_presence_for_sensitive_access":1}"#.to_vec()
        ),
    ];
    let invalid_namespace = prop_oneof![
        proptest::strategy::Just(br#"{"schema_version":"v1","keystore_namespace":""}"#.to_vec()),
        (1_usize..=16_usize).prop_map(|extra| {
            let ns = "n".repeat(MAX_KEYSTORE_NAMESPACE_LABEL_BYTES.saturating_add(extra));
            format!(r#"{{"schema_version":"v1","keystore_namespace":"{ns}"}}"#).into_bytes()
        }),
        proptest::strategy::Just(
            br#"{"schema_version":"v1","keystore_namespace":"has space"}"#.to_vec()
        ),
    ];
    let unsupported_accessibility = prop_oneof![
        proptest::strategy::Just(
            br#"{"schema_version":"v1","keychain_accessibility":"when_unlocked"}"#.to_vec()
        ),
        proptest::strategy::Just(
            br#"{"schema_version":"v1","keychain_accessibility":"after_first_unlock"}"#.to_vec()
        ),
    ];
    let out_of_range_bounds = prop_oneof![
        proptest::strategy::Just(
            br#"{"schema_version":"v1","max_authorized_principals":0}"#.to_vec()
        ),
        (1_usize..=16_usize).prop_map(|extra| {
            let count = MAX_HOLDER_SCOPE_PRINCIPALS.saturating_add(extra);
            format!(r#"{{"schema_version":"v1","max_authorized_principals":{count}}}"#).into_bytes()
        }),
        (0_u64..MIN_CALL_DEADLINE_MILLIS).prop_map(|millis| {
            format!(r#"{{"schema_version":"v1","call_deadline_millis":{millis}}}"#).into_bytes()
        }),
        (1_u64..=1_000_u64).prop_map(|extra| {
            let millis = MAX_CALL_DEADLINE_MILLIS.saturating_add(extra);
            format!(r#"{{"schema_version":"v1","call_deadline_millis":{millis}}}"#).into_bytes()
        }),
    ];

    prop_oneof![
        oversized,
        invalid_utf8,
        truncated_json,
        excessive_depth,
        excessive_nodes,
        non_object_root,
        unknown_field,
        missing_schema_version,
        unsupported_schema,
        invalid_field_types,
        invalid_namespace,
        unsupported_accessibility,
        out_of_range_bounds,
    ]
    .boxed()
}
