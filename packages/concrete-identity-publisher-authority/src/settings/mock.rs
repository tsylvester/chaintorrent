//! Reusable `test-support` owned-object `Overrides` and `build_*` builders, standalone function mock, shrinking malformed-settings `proptest` generators, and persisted regression fixtures for [`super`] (`XA-01`, `IW-01`, `IW-03`, `PC-01`, `S42`).

use std::collections::BTreeSet;

use identity_port::declaration::IdentityIdentifier;
use proptest::collection;
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    MAX_SETTINGS_DOCUMENT_BYTES, PublisherAuthorityIdentitySettings,
    PublisherAuthorityIdentitySettingsDeps, PublisherAuthorityIdentitySettingsError,
    PublisherAuthorityIdentitySettingsFn, PublisherAuthorityIdentitySettingsParams,
    PublisherAuthorityIdentitySettingsRegressionCase, PublisherAuthorityIdentitySettingsReturn,
    SettingsJsonValueKind, SettingsMalformedJsonBytesStrategy, SettingsMalformedJsonValueStrategy,
};

const OVERSIZED_BYTES_MIN_LEN: usize = MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1);
const OVERSIZED_BYTES_MAX_LEN: usize = MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(256);
const OVERSIZED_STRING_MIN_LEN: usize = MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1);
const OVERSIZED_STRING_MAX_LEN: usize = MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(128);

/// Optional field overrides for [`build_publisher_authority_identity_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityIdentitySettingsDepsOverrides {}

/// Builds a valid fieldless [`PublisherAuthorityIdentitySettingsDeps`] value.
#[must_use]
pub const fn build_publisher_authority_identity_settings_deps(
    overrides: PublisherAuthorityIdentitySettingsDepsOverrides,
) -> PublisherAuthorityIdentitySettingsDeps {
    let PublisherAuthorityIdentitySettingsDepsOverrides {} = overrides;
    PublisherAuthorityIdentitySettingsDeps {}
}

/// Optional field overrides for [`build_publisher_authority_identity_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentitySettingsParamsOverrides {
    /// Optional replacement `identity-port` member identifier (defaults to [`IdentityIdentifier::PublisherAuthority`]).
    pub member_identifier: Option<IdentityIdentifier>,
}

/// Builds a valid [`PublisherAuthorityIdentitySettingsParams`] value defaulting to [`IdentityIdentifier::PublisherAuthority`].
#[must_use]
pub fn build_publisher_authority_identity_settings_params(
    overrides: PublisherAuthorityIdentitySettingsParamsOverrides,
) -> PublisherAuthorityIdentitySettingsParams {
    PublisherAuthorityIdentitySettingsParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(IdentityIdentifier::PublisherAuthority),
    }
}

/// Optional field overrides for [`build_publisher_authority_identity_settings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentitySettingsOverrides {}

/// Builds an admitted [`PublisherAuthorityIdentitySettings`] value through [`super::admit_publisher_authority_identity_settings`] over an empty JSON object (`{}`).
#[must_use]
pub fn build_publisher_authority_identity_settings(
    overrides: PublisherAuthorityIdentitySettingsOverrides,
) -> PublisherAuthorityIdentitySettings {
    let PublisherAuthorityIdentitySettingsOverrides {} = overrides;
    let deps = build_publisher_authority_identity_settings_deps(
        PublisherAuthorityIdentitySettingsDepsOverrides::default(),
    );
    let params = build_publisher_authority_identity_settings_params(
        PublisherAuthorityIdentitySettingsParamsOverrides::default(),
    );
    match super::admit_publisher_authority_identity_settings(
        &deps,
        params,
        serde_json::Value::Object(serde_json::Map::new()),
    ) {
        Ok(settings) => settings,
        Err(_) => PublisherAuthorityIdentitySettings {
            member_identifier: IdentityIdentifier::PublisherAuthority,
        },
    }
}

/// Optional field overrides for [`build_publisher_authority_identity_settings_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherAuthorityIdentitySettingsRegressionCaseOverrides {
    /// Optional replacement regression label.
    pub case_name: Option<String>,
    /// Optional replacement raw untrusted byte input.
    pub raw_json_bytes: Option<Vec<u8>>,
    /// Optional replacement expected pre-fold refusal error.
    pub expected_error: Option<PublisherAuthorityIdentitySettingsError>,
}

/// Builds a valid [`PublisherAuthorityIdentitySettingsRegressionCase`] fixture defaulting to a protocol-fixed key refusal case.
#[must_use]
pub fn build_publisher_authority_identity_settings_regression_case(
    overrides: PublisherAuthorityIdentitySettingsRegressionCaseOverrides,
) -> PublisherAuthorityIdentitySettingsRegressionCase {
    PublisherAuthorityIdentitySettingsRegressionCase {
        case_name: overrides
            .case_name
            .unwrap_or_else(|| "protocol_fixed_principal_width_override".to_owned()),
        raw_json_bytes: overrides
            .raw_json_bytes
            .unwrap_or_else(|| br#"{"principal_width_bytes":32}"#.to_vec()),
        expected_error: overrides.expected_error.unwrap_or_else(|| {
            PublisherAuthorityIdentitySettingsError::UnexpectedSettingsKeys {
                unexpected_keys: BTreeSet::from(["principal_width_bytes".to_owned()]),
            }
        }),
    }
}

/// Standalone function mock matching [`PublisherAuthorityIdentitySettingsFn`] with identical signature and zero extra parameters, returning `Ok(build_publisher_authority_identity_settings(Default::default()))`.
pub fn mock_admit_publisher_authority_identity_settings(
    deps: &PublisherAuthorityIdentitySettingsDeps,
    params: PublisherAuthorityIdentitySettingsParams,
    payload: serde_json::Value,
) -> PublisherAuthorityIdentitySettingsReturn {
    let PublisherAuthorityIdentitySettingsDeps {} = *deps;
    let _ = (params, payload);
    Ok(build_publisher_authority_identity_settings(
        PublisherAuthorityIdentitySettingsOverrides::default(),
    ))
}

const _: PublisherAuthorityIdentitySettingsFn = mock_admit_publisher_authority_identity_settings;

/// Persisted regression fixtures replayed by unit tests ahead of seeded `proptest` samples (`XA-01`).
#[must_use]
pub fn persisted_publisher_authority_identity_settings_regression_cases()
-> Vec<PublisherAuthorityIdentitySettingsRegressionCase> {
    vec![
        build_publisher_authority_identity_settings_regression_case(
            PublisherAuthorityIdentitySettingsRegressionCaseOverrides {
                case_name: Some("oversized_raw_json_bytes_one_over_max".to_owned()),
                raw_json_bytes: Some(vec![b' '; OVERSIZED_BYTES_MIN_LEN]),
                expected_error: Some(
                    PublisherAuthorityIdentitySettingsError::SettingsDocumentExceedsMaxBytes {
                        actual_bytes: OVERSIZED_BYTES_MIN_LEN,
                        max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
                    },
                ),
            },
        ),
        build_publisher_authority_identity_settings_regression_case(
            PublisherAuthorityIdentitySettingsRegressionCaseOverrides {
                case_name: Some("invalid_utf8_sequence".to_owned()),
                raw_json_bytes: Some(vec![0xFF_u8, 0xFE_u8, b'{', b'}']),
                expected_error: Some(PublisherAuthorityIdentitySettingsError::InvalidSettingsJson),
            },
        ),
        build_publisher_authority_identity_settings_regression_case(
            PublisherAuthorityIdentitySettingsRegressionCaseOverrides {
                case_name: Some("truncated_json_object_syntax".to_owned()),
                raw_json_bytes: Some(br#"{"unclosed":"#.to_vec()),
                expected_error: Some(PublisherAuthorityIdentitySettingsError::InvalidSettingsJson),
            },
        ),
        build_publisher_authority_identity_settings_regression_case(
            PublisherAuthorityIdentitySettingsRegressionCaseOverrides {
                case_name: Some("null_root_document".to_owned()),
                raw_json_bytes: Some(b"null".to_vec()),
                expected_error: Some(
                    PublisherAuthorityIdentitySettingsError::NonObjectSettingsDocument {
                        actual_kind: SettingsJsonValueKind::Null,
                    },
                ),
            },
        ),
        build_publisher_authority_identity_settings_regression_case(
            PublisherAuthorityIdentitySettingsRegressionCaseOverrides {
                case_name: Some("array_root_document".to_owned()),
                raw_json_bytes: Some(br#"[{"secret":"DO_NOT_ECHO_VALUE"}]"#.to_vec()),
                expected_error: Some(
                    PublisherAuthorityIdentitySettingsError::NonObjectSettingsDocument {
                        actual_kind: SettingsJsonValueKind::Array,
                    },
                ),
            },
        ),
        build_publisher_authority_identity_settings_regression_case(
            PublisherAuthorityIdentitySettingsRegressionCaseOverrides {
                case_name: Some("protocol_fixed_keys_and_did_priv_override".to_owned()),
                raw_json_bytes: Some(
                    br#"{"evm_principal_bytes":20,"chain_pq_principal_bytes":64,"priv":"SENSITIVE_PRIVATE_JWK_MATERIAL"}"#.to_vec(),
                ),
                expected_error: Some(
                    PublisherAuthorityIdentitySettingsError::UnexpectedSettingsKeys {
                        unexpected_keys: BTreeSet::from([
                            "chain_pq_principal_bytes".to_owned(),
                            "evm_principal_bytes".to_owned(),
                            "priv".to_owned(),
                        ]),
                    },
                ),
            },
        ),
    ]
}

fn arb_protocol_fixed_or_arbitrary_key() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("evm_principal_bytes".to_owned()),
        Just("chain_pq_principal_bytes".to_owned()),
        Just("did_profile".to_owned()),
        Just("priv".to_owned()),
        Just("authority_posture".to_owned()),
        Just("".to_owned()),
        "[a-zA-Z0-9_.-]{1,32}",
    ]
}

fn arb_small_json_leaf() -> impl Strategy<Value = serde_json::Value> {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        "[a-zA-Z0-9 _:-]{0,24}".prop_map(serde_json::Value::String),
    ]
}

fn arb_non_object_json_value() -> impl Strategy<Value = serde_json::Value> {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        any::<i64>().prop_map(|n| serde_json::Value::Number(serde_json::Number::from(n))),
        "[a-zA-Z0-9 _:-]{0,32}".prop_map(serde_json::Value::String),
        collection::vec(arb_small_json_leaf(), 0..=4).prop_map(serde_json::Value::Array),
    ]
}

fn arb_non_empty_json_object() -> impl Strategy<Value = serde_json::Value> {
    collection::btree_map(
        arb_protocol_fixed_or_arbitrary_key(),
        arb_small_json_leaf(),
        1..=6,
    )
    .prop_map(|entries| {
        let mut map = serde_json::Map::new();
        for (key, value) in entries {
            map.insert(key, value);
        }
        serde_json::Value::Object(map)
    })
}

fn arb_oversized_json_value() -> impl Strategy<Value = serde_json::Value> {
    (OVERSIZED_STRING_MIN_LEN..=OVERSIZED_STRING_MAX_LEN).prop_map(|len| {
        let mut map = serde_json::Map::new();
        map.insert(
            "oversized".to_owned(),
            serde_json::Value::String("a".repeat(len)),
        );
        serde_json::Value::Object(map)
    })
}

/// Shrinking `proptest` generator producing malformed [`serde_json::Value`] settings documents covering non-object JSON roots, non-empty JSON objects with arbitrary or protocol-fixed key names, and oversized serialized JSON documents (`XA-01`).
pub fn arb_malformed_settings_json_value() -> SettingsMalformedJsonValueStrategy {
    prop_oneof![
        arb_non_object_json_value(),
        arb_non_empty_json_object(),
        arb_oversized_json_value(),
    ]
    .boxed()
}

/// Shrinking `proptest` generator producing malformed raw JSON byte slices covering oversized raw bytes (`> MAX_SETTINGS_DOCUMENT_BYTES`), invalid UTF-8 and malformed JSON syntax, non-object JSON roots, and non-empty JSON objects with arbitrary or protocol-fixed key names (`XA-01`).
pub fn arb_malformed_settings_json_bytes() -> SettingsMalformedJsonBytesStrategy {
    let oversized_raw =
        (OVERSIZED_BYTES_MIN_LEN..=OVERSIZED_BYTES_MAX_LEN).prop_map(|len| vec![b' '; len]);
    let invalid_utf8_or_syntax = prop_oneof![
        Just(vec![0xFF_u8, 0xFE_u8]),
        Just(b"".to_vec()),
        Just(b"{".to_vec()),
        Just(b"{}}".to_vec()),
        Just(br#"{"unterminated":"value"#.to_vec()),
        Just(br#"{"trailing_comma":1,}"#.to_vec()),
    ];
    let serialized_malformed =
        prop_oneof![arb_non_object_json_value(), arb_non_empty_json_object()]
            .prop_map(|value| serde_json::to_vec(&value).unwrap_or_else(|_| b"null".to_vec()));

    prop_oneof![oversized_raw, invalid_utf8_or_syntax, serialized_malformed].boxed()
}
