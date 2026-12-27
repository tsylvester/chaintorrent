//! `test-support` builders, deterministic seeded `proptest` valid-settings generators, shrinking malformed-settings generators, and persisted regression fixtures for [`super`].

use package_host_port::declaration::{
    AliasEvidencePolicy, CanonicalRegistryHostConstructorParamsOverrides,
    MAX_PRE_PARSE_REQUEST_CEILING_BYTES, MIN_PRE_PARSE_REQUEST_CEILING_BYTES,
    PackageHostDeclarationError, PreParseRequestCeilingConstructorParamsOverrides,
    build_canonical_registry_host, build_pre_parse_request_ceiling,
};
use proptest::prelude::{BoxedStrategy, Strategy, any, prop_oneof};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde_json::{Map, Number, Value};

use super::interface::{
    AdmitNpmPackageHostSettingsDeps, AdmitNpmPackageHostSettingsParams,
    DEFAULT_ALIAS_EVIDENCE_POLICY, DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_CANONICAL_REGISTRY_HOST,
    DEFAULT_LOOPBACK_BIND_PORT, DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS,
    DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES, MAX_CALL_DEADLINE_MILLIS,
    MAX_CONCURRENT_LOOPBACK_REQUESTS, MAX_LOOPBACK_BIND_PORT, MAX_SETTINGS_DOCUMENT_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MIN_CALL_DEADLINE_MILLIS, MIN_CONCURRENT_LOOPBACK_REQUESTS,
    MIN_LOOPBACK_BIND_PORT, NpmPackageHostSettings, NpmPackageHostSettingsConstructorParams,
    NpmPackageHostSettingsDomain, NpmPackageHostSettingsError, NpmPackageHostSettingsField,
    NpmPackageHostSettingsSchemaVersion,
};

/// Optional field overrides for [`build_npm_package_host_settings_constructor_params`], [`build_npm_package_host_settings`], and [`build_valid_npm_package_host_settings_json`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct NpmPackageHostSettingsConstructorParamsOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<NpmPackageHostSettingsSchemaVersion>,
    /// Optional replacement loopback bind port.
    pub loopback_bind_port: Option<u16>,
    /// Optional replacement pre-parse request byte ceiling.
    pub pre_parse_request_ceiling_bytes: Option<u32>,
    /// Optional replacement canonical HTTPS registry host origin.
    pub canonical_registry_host: Option<String>,
    /// Optional replacement client-evidence alias policy.
    pub alias_evidence_policy: Option<AliasEvidencePolicy>,
    /// Optional replacement call deadline in milliseconds.
    pub call_deadline_millis: Option<u32>,
    /// Optional replacement maximum concurrent loopback requests.
    pub max_concurrent_loopback_requests: Option<u16>,
}

/// Optional field overrides for [`build_admit_npm_package_host_settings_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitNpmPackageHostSettingsDepsOverrides {}

/// Optional field overrides for [`build_admit_npm_package_host_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdmitNpmPackageHostSettingsParamsOverrides {}

/// Persisted malformed settings document regression case replayed by unit tests (`XA-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmPackageHostSettingsRegressionCase {
    /// Stable descriptive identifier for the persisted regression case.
    pub name: &'static str,
    /// Malformed untrusted JSON payload expected to be refused.
    pub payload: Value,
    /// Exact expected configuration refusal.
    pub expected_error: NpmPackageHostSettingsError,
}

/// Builds valid [`NpmPackageHostSettingsConstructorParams`].
#[must_use]
pub fn build_npm_package_host_settings_constructor_params(
    overrides: NpmPackageHostSettingsConstructorParamsOverrides,
) -> NpmPackageHostSettingsConstructorParams {
    NpmPackageHostSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(NpmPackageHostSettingsSchemaVersion::V1),
        loopback_bind_port: overrides
            .loopback_bind_port
            .unwrap_or(DEFAULT_LOOPBACK_BIND_PORT),
        pre_parse_request_ceiling_bytes: overrides
            .pre_parse_request_ceiling_bytes
            .unwrap_or(DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES),
        canonical_registry_host: overrides
            .canonical_registry_host
            .unwrap_or_else(|| DEFAULT_CANONICAL_REGISTRY_HOST.to_owned()),
        alias_evidence_policy: overrides
            .alias_evidence_policy
            .unwrap_or(DEFAULT_ALIAS_EVIDENCE_POLICY),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        max_concurrent_loopback_requests: overrides
            .max_concurrent_loopback_requests
            .unwrap_or(DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS),
    }
}

/// Builds a valid [`NpmPackageHostSettings`] via [`NpmPackageHostSettings::try_new`].
#[must_use]
pub fn build_npm_package_host_settings(
    overrides: NpmPackageHostSettingsConstructorParamsOverrides,
) -> NpmPackageHostSettings {
    let params = build_npm_package_host_settings_constructor_params(overrides);
    let result = NpmPackageHostSettings::try_new(params);
    assert!(
        result.is_ok(),
        "built NpmPackageHostSettingsConstructorParams must satisfy settings invariants: {result:?}"
    );
    if let Ok(settings) = result {
        settings
    } else {
        NpmPackageHostSettings {
            schema_version: NpmPackageHostSettingsSchemaVersion::V1,
            loopback_bind_port: DEFAULT_LOOPBACK_BIND_PORT,
            pre_parse_request_ceiling: build_pre_parse_request_ceiling(
                PreParseRequestCeilingConstructorParamsOverrides {
                    max_bytes: Some(DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES),
                },
            ),
            canonical_registry_host: build_canonical_registry_host(
                CanonicalRegistryHostConstructorParamsOverrides {
                    origin: Some(DEFAULT_CANONICAL_REGISTRY_HOST.to_owned()),
                },
            ),
            alias_evidence_policy: DEFAULT_ALIAS_EVIDENCE_POLICY,
            call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
            max_concurrent_loopback_requests: DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS,
        }
    }
}

/// Builds fieldless [`AdmitNpmPackageHostSettingsDeps`].
#[must_use]
pub fn build_admit_npm_package_host_settings_deps(
    _overrides: AdmitNpmPackageHostSettingsDepsOverrides,
) -> AdmitNpmPackageHostSettingsDeps {
    AdmitNpmPackageHostSettingsDeps {}
}

/// Builds fieldless [`AdmitNpmPackageHostSettingsParams`].
#[must_use]
pub fn build_admit_npm_package_host_settings_params(
    _overrides: AdmitNpmPackageHostSettingsParamsOverrides,
) -> AdmitNpmPackageHostSettingsParams {
    AdmitNpmPackageHostSettingsParams {}
}

fn insert_field(map: &mut Map<String, Value>, field: NpmPackageHostSettingsField, value: Value) {
    map.insert(field.name().to_owned(), value);
}

fn single_field_object(key: &str, value: Value) -> Value {
    let mut map = Map::new();
    map.insert(key.to_owned(), value);
    Value::Object(map)
}

fn field_object(field: NpmPackageHostSettingsField, value: Value) -> Value {
    single_field_object(field.name(), value)
}

/// Builds a valid [`serde_json::Value`] settings object admitted by [`super::admit_npm_package_host_settings`].
#[must_use]
pub fn build_valid_npm_package_host_settings_json(
    overrides: NpmPackageHostSettingsConstructorParamsOverrides,
) -> Value {
    use NpmPackageHostSettingsField as Field;
    let params = build_npm_package_host_settings_constructor_params(overrides);
    let mut map = Map::new();
    for (field, value) in [
        (
            Field::SchemaVersion,
            Value::String(params.schema_version.name().to_owned()),
        ),
        (
            Field::LoopbackBindPort,
            Value::Number(Number::from(params.loopback_bind_port)),
        ),
        (
            Field::PreParseRequestCeilingBytes,
            Value::Number(Number::from(params.pre_parse_request_ceiling_bytes)),
        ),
        (
            Field::CanonicalRegistryHost,
            Value::String(params.canonical_registry_host),
        ),
        (
            Field::AliasEvidencePolicy,
            Value::String(params.alias_evidence_policy.name().to_owned()),
        ),
        (
            Field::CallDeadlineMillis,
            Value::Number(Number::from(params.call_deadline_millis)),
        ),
        (
            Field::MaxConcurrentLoopbackRequests,
            Value::Number(Number::from(params.max_concurrent_loopback_requests)),
        ),
    ] {
        insert_field(&mut map, field, value);
    }
    Value::Object(map)
}

fn arb_portable_registry_host() -> BoxedStrategy<String> {
    prop_oneof![
        proptest::sample::select(vec![
            DEFAULT_CANONICAL_REGISTRY_HOST.to_owned(),
            "https://npm.pkg.github.com".to_owned(),
            "https://packages.chaintorrent.org".to_owned(),
            "https://a.b".to_owned(),
        ]),
        "[a-z][a-z0-9]{0,8}".prop_map(|label| format!("https://{label}.example.org")),
    ]
    .boxed()
}

fn arb_bounded_u16(min: u16, default: u16, max: u16) -> BoxedStrategy<u16> {
    prop_oneof![proptest::sample::select(vec![min, default, max]), min..=max].boxed()
}

fn arb_bounded_u32(min: u32, default: u32, max: u32) -> BoxedStrategy<u32> {
    prop_oneof![proptest::sample::select(vec![min, default, max]), min..=max].boxed()
}

fn arb_valid_policy() -> BoxedStrategy<AliasEvidencePolicy> {
    proptest::sample::select(vec![
        AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
        AliasEvidencePolicy::SignedStatementOnly,
    ])
    .boxed()
}

/// Returns a `proptest` strategy producing valid `serde_json::Value` settings objects covering `{}` defaults, boundary values, both `AliasEvidencePolicy` variants, and portable HTTPS DNS origins.
pub fn arb_npm_package_host_settings_json() -> BoxedStrategy<Value> {
    use NpmPackageHostSettingsField as Field;
    (
        any::<bool>(),
        proptest::option::of(arb_bounded_u16(
            MIN_LOOPBACK_BIND_PORT,
            DEFAULT_LOOPBACK_BIND_PORT,
            MAX_LOOPBACK_BIND_PORT,
        )),
        proptest::option::of(arb_bounded_u32(
            MIN_PRE_PARSE_REQUEST_CEILING_BYTES,
            DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES,
            MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
        )),
        proptest::option::of(arb_portable_registry_host()),
        proptest::option::of(arb_valid_policy()),
        proptest::option::of(arb_bounded_u32(
            MIN_CALL_DEADLINE_MILLIS,
            DEFAULT_CALL_DEADLINE_MILLIS,
            MAX_CALL_DEADLINE_MILLIS,
        )),
        proptest::option::of(arb_bounded_u16(
            MIN_CONCURRENT_LOOPBACK_REQUESTS,
            DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS,
            MAX_CONCURRENT_LOOPBACK_REQUESTS,
        )),
    )
        .prop_map(
            |(include_version, port, ceiling, host, policy, deadline, concurrency)| {
                let mut map = Map::new();
                let entries = [
                    (
                        Field::SchemaVersion,
                        include_version.then(|| {
                            Value::String(NpmPackageHostSettingsSchemaVersion::V1.name().to_owned())
                        }),
                    ),
                    (
                        Field::LoopbackBindPort,
                        port.map(|p| Value::Number(Number::from(p))),
                    ),
                    (
                        Field::PreParseRequestCeilingBytes,
                        ceiling.map(|c| Value::Number(Number::from(c))),
                    ),
                    (Field::CanonicalRegistryHost, host.map(Value::String)),
                    (
                        Field::AliasEvidencePolicy,
                        policy.map(|pol| Value::String(pol.name().to_owned())),
                    ),
                    (
                        Field::CallDeadlineMillis,
                        deadline.map(|d| Value::Number(Number::from(d))),
                    ),
                    (
                        Field::MaxConcurrentLoopbackRequests,
                        concurrency.map(|m| Value::Number(Number::from(m))),
                    ),
                ];
                for (field, maybe_value) in entries {
                    if let Some(value) = maybe_value {
                        insert_field(&mut map, field, value);
                    }
                }
                Value::Object(map)
            },
        )
        .boxed()
}

/// Generates a deterministic seeded batch of valid `serde_json::Value` settings documents admitted by [`super::admit_npm_package_host_settings`].
#[must_use]
pub fn build_npm_package_host_settings_samples(seed: [u8; 32], sample_count: usize) -> Vec<Value> {
    let mut out = Vec::with_capacity(sample_count);
    let pinned = [
        Value::Object(Map::new()),
        build_valid_npm_package_host_settings_json(
            NpmPackageHostSettingsConstructorParamsOverrides {
                loopback_bind_port: Some(MIN_LOOPBACK_BIND_PORT),
                pre_parse_request_ceiling_bytes: Some(MIN_PRE_PARSE_REQUEST_CEILING_BYTES),
                alias_evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
                call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
                max_concurrent_loopback_requests: Some(MIN_CONCURRENT_LOOPBACK_REQUESTS),
                ..NpmPackageHostSettingsConstructorParamsOverrides::default()
            },
        ),
        build_valid_npm_package_host_settings_json(
            NpmPackageHostSettingsConstructorParamsOverrides {
                loopback_bind_port: Some(MAX_LOOPBACK_BIND_PORT),
                pre_parse_request_ceiling_bytes: Some(MAX_PRE_PARSE_REQUEST_CEILING_BYTES),
                alias_evidence_policy: Some(
                    AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                ),
                call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
                max_concurrent_loopback_requests: Some(MAX_CONCURRENT_LOOPBACK_REQUESTS),
                ..NpmPackageHostSettingsConstructorParamsOverrides::default()
            },
        ),
    ];
    for item in pinned.into_iter().take(sample_count) {
        out.push(item);
    }
    let remaining = sample_count.saturating_sub(out.len());
    let strategy = arb_npm_package_host_settings_json();
    let mut runner = TestRunner::new_with_rng(
        Config {
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    for _ in 0..remaining {
        if let Ok(tree) = strategy.new_tree(&mut runner) {
            out.push(tree.current());
        }
    }
    out
}

/// Returns a shrinking `proptest` strategy producing malformed `serde_json::Value` documents refused by [`super::admit_npm_package_host_settings`] (`XA-01`).
pub fn arb_malformed_npm_package_host_settings_json() -> BoxedStrategy<Value> {
    use NpmPackageHostSettingsField as Field;
    let non_object = prop_oneof![
        proptest::strategy::Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| Value::Number(Number::from(n))),
        "[a-z0-9]{0,16}".prop_map(Value::String),
        proptest::strategy::Just(Value::Array(Vec::new())),
    ];

    let over_depth = proptest::strategy::Just({
        let mut inner = Map::new();
        inner.insert("nested".to_owned(), Value::Bool(true));
        field_object(Field::SchemaVersion, Value::Object(inner))
    });

    let oversized = proptest::strategy::Just(field_object(
        Field::CanonicalRegistryHost,
        Value::String("a".repeat(MAX_SETTINGS_DOCUMENT_BYTES)),
    ));

    let unknown_key = prop_oneof![
        proptest::sample::select(vec![
            "bind_address".to_owned(),
            "skip_alias_evidence".to_owned(),
            "allow_writes".to_owned(),
        ]),
        "extra_[a-z]{1,8}",
    ]
    .prop_map(|k| single_field_object(&k, Value::Bool(true)));

    let bad_schema_version = proptest::sample::select(vec!["v0", "v2", ""])
        .prop_map(|v| field_object(Field::SchemaVersion, Value::String(v.to_owned())));

    let wrong_scalar_type = proptest::sample::select(vec![
        field_object(Field::SchemaVersion, Value::Number(Number::from(1_u64))),
        field_object(Field::LoopbackBindPort, Value::String("48731".to_owned())),
        field_object(Field::LoopbackBindPort, Value::Number(Number::from(-1_i64))),
        field_object(Field::PreParseRequestCeilingBytes, Value::Bool(false)),
        field_object(Field::CanonicalRegistryHost, Value::Null),
        field_object(
            Field::AliasEvidencePolicy,
            Value::Number(Number::from(1_u64)),
        ),
        field_object(Field::CallDeadlineMillis, Value::String("5000".to_owned())),
        field_object(Field::MaxConcurrentLoopbackRequests, Value::Null),
    ]);

    let u32_plus_one = u64::from(u32::MAX).saturating_add(1);
    let integer_overflow = proptest::sample::select(vec![
        field_object(
            Field::LoopbackBindPort,
            Value::Number(Number::from(65_536_u64)),
        ),
        field_object(
            Field::PreParseRequestCeilingBytes,
            Value::Number(Number::from(u32_plus_one)),
        ),
        field_object(
            Field::CallDeadlineMillis,
            Value::Number(Number::from(u32_plus_one)),
        ),
        field_object(
            Field::MaxConcurrentLoopbackRequests,
            Value::Number(Number::from(65_536_u64)),
        ),
    ]);

    let out_of_bounds_port = (0_u16..MIN_LOOPBACK_BIND_PORT)
        .prop_map(|p| field_object(Field::LoopbackBindPort, Value::Number(Number::from(p))));

    let out_of_bounds_ceiling = prop_oneof![
        0_u32..MIN_PRE_PARSE_REQUEST_CEILING_BYTES,
        (MAX_PRE_PARSE_REQUEST_CEILING_BYTES.saturating_add(1))..=131_072_u32,
    ]
    .prop_map(|c| {
        field_object(
            Field::PreParseRequestCeilingBytes,
            Value::Number(Number::from(c)),
        )
    });

    let bad_registry_host = proptest::sample::select(vec![
        "http://registry.npmjs.org",
        "https://127.0.0.1",
        "https://localhost",
        "https://registry.local",
        "https://registry.npmjs.org:443",
    ])
    .prop_map(|h| field_object(Field::CanonicalRegistryHost, Value::String(h.to_owned())));

    let bad_policy = proptest::sample::select(vec!["peer_testimony", "unverified"])
        .prop_map(|p| field_object(Field::AliasEvidencePolicy, Value::String(p.to_owned())));

    let out_of_bounds_deadline = prop_oneof![
        0_u32..MIN_CALL_DEADLINE_MILLIS,
        (MAX_CALL_DEADLINE_MILLIS.saturating_add(1))..=120_000_u32,
    ]
    .prop_map(|d| field_object(Field::CallDeadlineMillis, Value::Number(Number::from(d))));

    let out_of_bounds_concurrency = prop_oneof![
        proptest::strategy::Just(0_u16),
        (MAX_CONCURRENT_LOOPBACK_REQUESTS.saturating_add(1))..=1_024_u16,
    ]
    .prop_map(|m| {
        field_object(
            Field::MaxConcurrentLoopbackRequests,
            Value::Number(Number::from(m)),
        )
    });

    prop_oneof![
        non_object,
        over_depth,
        oversized,
        unknown_key,
        bad_schema_version,
        wrong_scalar_type,
        integer_overflow,
        out_of_bounds_port,
        out_of_bounds_ceiling,
        bad_registry_host,
        bad_policy,
        out_of_bounds_deadline,
        out_of_bounds_concurrency,
    ]
    .boxed()
}

/// Returns persisted malformed settings regression fixtures replayed by the unit tests (`XA-01`).
#[must_use]
pub fn persisted_npm_package_host_settings_regression_cases()
-> Vec<NpmPackageHostSettingsRegressionCase> {
    let mut nested = Map::new();
    nested.insert("inner".to_owned(), Value::Number(Number::from(1_u64)));
    let over_depth_payload = single_field_object("schema_version", Value::Object(nested));

    let oversized_string = "x".repeat(MAX_SETTINGS_DOCUMENT_BYTES);
    let oversized_payload = single_field_object(
        NpmPackageHostSettingsField::CanonicalRegistryHost.name(),
        Value::String(oversized_string),
    );
    let oversized_actual_bytes = serde_json::to_vec(&oversized_payload)
        .map(|bytes| bytes.len())
        .unwrap_or(MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1));

    vec![
        NpmPackageHostSettingsRegressionCase {
            name: "non_object_null_root",
            payload: Value::Null,
            expected_error: NpmPackageHostSettingsError::DocumentNotJsonObject,
        },
        NpmPackageHostSettingsRegressionCase {
            name: "over_depth_nested_object",
            payload: over_depth_payload,
            expected_error: NpmPackageHostSettingsError::DocumentExceedsMaximumDepth {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            },
        },
        NpmPackageHostSettingsRegressionCase {
            name: "oversized_document_bytes",
            payload: oversized_payload,
            expected_error: NpmPackageHostSettingsError::DocumentExceedsMaximumBytes {
                actual_bytes: oversized_actual_bytes,
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
            },
        },
        NpmPackageHostSettingsRegressionCase {
            name: "authority_widening_bind_address_key",
            payload: single_field_object("bind_address", Value::String("0.0.0.0".to_owned())),
            expected_error: NpmPackageHostSettingsError::UnknownSettingsField {
                field_name: "bind_address".to_owned(),
            },
        },
        NpmPackageHostSettingsRegressionCase {
            name: "unsupported_schema_version_v2",
            payload: single_field_object("schema_version", Value::String("v2".to_owned())),
            expected_error: NpmPackageHostSettingsError::UnknownIdentifierName {
                domain: NpmPackageHostSettingsDomain::SchemaVersion,
                unrecognized_name: "v2".to_owned(),
            },
        },
        NpmPackageHostSettingsRegressionCase {
            name: "port_u16_overflow",
            payload: single_field_object(
                "loopback_bind_port",
                Value::Number(Number::from(70_000_u64)),
            ),
            expected_error: NpmPackageHostSettingsError::IntegerOverflow {
                field: NpmPackageHostSettingsField::LoopbackBindPort,
            },
        },
        NpmPackageHostSettingsRegressionCase {
            name: "privileged_port_80",
            payload: single_field_object("loopback_bind_port", Value::Number(Number::from(80_u64))),
            expected_error: NpmPackageHostSettingsError::LoopbackBindPortOutOfBounds {
                attempted_port: 80,
                min_port: MIN_LOOPBACK_BIND_PORT,
                max_port: MAX_LOOPBACK_BIND_PORT,
            },
        },
        NpmPackageHostSettingsRegressionCase {
            name: "loopback_canonical_registry_host",
            payload: single_field_object(
                "canonical_registry_host",
                Value::String("https://127.0.0.1".to_owned()),
            ),
            expected_error: NpmPackageHostSettingsError::PackageHostDeclaration(
                PackageHostDeclarationError::InvalidCanonicalRegistryHost { byte_length: 17 },
            ),
        },
    ]
}
