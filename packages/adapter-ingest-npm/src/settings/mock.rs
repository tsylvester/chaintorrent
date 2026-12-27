//! `test-support` builders, deterministic seeded `proptest` valid-settings generators, shrinking malformed-settings generators, and persisted regression fixtures for [`super`].

use ingest_port::declaration::{
    IngestAttestationSchemePolicy, IngestCallBudget, IngestCallBudgetConstructorParamsOverrides,
    IngestDeclarationError, IngestDomain, MAX_INGEST_DEADLINE_MILLIS, MAX_INGEST_RETRY_ATTEMPTS,
    MAX_INGEST_RETRY_BACKOFF_MILLIS, MAX_UPSTREAM_TARBALL_CEILING_BYTES,
    MIN_INGEST_DEADLINE_MILLIS, MIN_INGEST_RETRY_BACKOFF_MILLIS,
    MIN_UPSTREAM_TARBALL_CEILING_BYTES, UpstreamTarballSizeCeiling,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_ingest_call_budget,
    build_upstream_tarball_size_ceiling,
};
use package_host_port::declaration::{
    CanonicalRegistryHost, CanonicalRegistryHostConstructorParamsOverrides,
    PackageHostDeclarationError, build_canonical_registry_host,
};
use proptest::prelude::{BoxedStrategy, Strategy, any, prop_oneof};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde_json::{Map, Number, Value};

use super::interface::{
    DEFAULT_ATTESTATION_SCHEME_POLICY, DEFAULT_INGEST_BASE_RETRY_BACKOFF_MILLIS,
    DEFAULT_INGEST_DEADLINE_MILLIS, DEFAULT_INGEST_MAX_RETRY_ATTEMPTS,
    DEFAULT_TARBALL_CEILING_BYTES, DEFAULT_UPSTREAM_REGISTRY_URL,
    MAX_NPM_INGEST_SETTINGS_JSON_BYTES, MAX_NPM_INGEST_SETTINGS_JSON_FIELDS, NpmIngestSettings,
    NpmIngestSettingsAdmissionParams, NpmIngestSettingsConstructorParams,
    NpmIngestSettingsDocumentPayload, NpmIngestSettingsError, NpmIngestSettingsField,
    NpmIngestSettingsSchemaVersion,
};

/// Optional field overrides for [`build_npm_ingest_settings_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct NpmIngestSettingsConstructorParamsOverrides {
    /// Optional replacement settings schema version.
    pub schema_version: Option<NpmIngestSettingsSchemaVersion>,
    /// Optional replacement validated canonical HTTPS upstream registry host.
    pub upstream_registry_url: Option<CanonicalRegistryHost>,
    /// Optional replacement validated upstream tarball byte ceiling.
    pub tarball_ceiling: Option<UpstreamTarballSizeCeiling>,
    /// Optional replacement validated ingest call budget.
    pub call_budget: Option<IngestCallBudget>,
    /// Optional replacement attestation signature-scheme policy.
    pub attestation_scheme_policy: Option<IngestAttestationSchemePolicy>,
}

/// Optional field overrides for [`build_npm_ingest_settings`], [`build_valid_npm_ingest_settings_json_value`], and [`build_valid_npm_ingest_settings_json_bytes`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct NpmIngestSettingsOverrides {
    /// Optional replacement settings schema version.
    pub schema_version: Option<NpmIngestSettingsSchemaVersion>,
    /// Optional replacement validated canonical HTTPS upstream registry host.
    pub upstream_registry_url: Option<CanonicalRegistryHost>,
    /// Optional replacement validated upstream tarball byte ceiling.
    pub tarball_ceiling: Option<UpstreamTarballSizeCeiling>,
    /// Optional replacement validated ingest call budget.
    pub call_budget: Option<IngestCallBudget>,
    /// Optional replacement attestation signature-scheme policy.
    pub attestation_scheme_policy: Option<IngestAttestationSchemePolicy>,
}

/// Optional field overrides for [`build_npm_ingest_settings_admission_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NpmIngestSettingsAdmissionParamsOverrides {
    /// Optional replacement pre-parse raw JSON byte ceiling.
    pub max_json_bytes: Option<usize>,
}

/// Persisted malformed settings regression case replayed by unit tests (`XA-01`, `FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmIngestSettingsRegressionCase {
    /// Stable descriptive identifier for the persisted regression case.
    pub name: &'static str,
    /// Pre-parse ceiling parameters used during admission.
    pub params: NpmIngestSettingsAdmissionParams,
    /// Malformed untrusted payload expected to be refused.
    pub payload: NpmIngestSettingsDocumentPayload,
    /// Exact expected configuration refusal.
    pub expected_error: NpmIngestSettingsError,
}

/// Builds valid [`NpmIngestSettingsConstructorParams`].
#[must_use]
pub fn build_npm_ingest_settings_constructor_params(
    overrides: NpmIngestSettingsConstructorParamsOverrides,
) -> NpmIngestSettingsConstructorParams {
    NpmIngestSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(NpmIngestSettingsSchemaVersion::V1),
        upstream_registry_url: overrides.upstream_registry_url.unwrap_or_else(|| {
            build_canonical_registry_host(CanonicalRegistryHostConstructorParamsOverrides {
                origin: Some(DEFAULT_UPSTREAM_REGISTRY_URL.to_owned()),
            })
        }),
        tarball_ceiling: overrides.tarball_ceiling.unwrap_or_else(|| {
            build_upstream_tarball_size_ceiling(
                UpstreamTarballSizeCeilingConstructorParamsOverrides {
                    max_bytes: Some(DEFAULT_TARBALL_CEILING_BYTES),
                },
            )
        }),
        call_budget: overrides.call_budget.unwrap_or_else(|| {
            build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
                deadline_millis: Some(DEFAULT_INGEST_DEADLINE_MILLIS),
                max_attempts: Some(DEFAULT_INGEST_MAX_RETRY_ATTEMPTS),
                base_backoff_millis: Some(DEFAULT_INGEST_BASE_RETRY_BACKOFF_MILLIS),
            })
        }),
        attestation_scheme_policy: overrides
            .attestation_scheme_policy
            .unwrap_or(DEFAULT_ATTESTATION_SCHEME_POLICY),
    }
}

/// Builds a valid [`NpmIngestSettings`] via [`NpmIngestSettings::try_new`].
#[must_use]
pub fn build_npm_ingest_settings(overrides: NpmIngestSettingsOverrides) -> NpmIngestSettings {
    let params =
        build_npm_ingest_settings_constructor_params(NpmIngestSettingsConstructorParamsOverrides {
            schema_version: overrides.schema_version,
            upstream_registry_url: overrides.upstream_registry_url,
            tarball_ceiling: overrides.tarball_ceiling,
            call_budget: overrides.call_budget,
            attestation_scheme_policy: overrides.attestation_scheme_policy,
        });
    let result = NpmIngestSettings::try_new(params);
    assert!(
        result.is_ok(),
        "built NpmIngestSettingsConstructorParams must satisfy settings invariants: {result:?}"
    );
    if let Ok(settings) = result {
        settings
    } else {
        NpmIngestSettings::defaults()
    }
}

/// Builds valid [`NpmIngestSettingsAdmissionParams`].
#[must_use]
pub fn build_npm_ingest_settings_admission_params(
    overrides: NpmIngestSettingsAdmissionParamsOverrides,
) -> NpmIngestSettingsAdmissionParams {
    NpmIngestSettingsAdmissionParams {
        max_json_bytes: overrides
            .max_json_bytes
            .unwrap_or(MAX_NPM_INGEST_SETTINGS_JSON_BYTES),
    }
}

fn insert_field(map: &mut Map<String, Value>, field: NpmIngestSettingsField, value: Value) {
    map.insert(field.name().to_owned(), value);
}

fn v1_base_map() -> Map<String, Value> {
    let mut map = Map::new();
    insert_field(
        &mut map,
        NpmIngestSettingsField::SchemaVersion,
        Value::String(NpmIngestSettingsSchemaVersion::V1.name().to_owned()),
    );
    map
}

fn v1_with_field(field: NpmIngestSettingsField, value: Value) -> Value {
    let mut map = v1_base_map();
    insert_field(&mut map, field, value);
    Value::Object(map)
}

/// Builds a valid [`serde_json::Value`] settings document admitted by [`super::admit_npm_ingest_settings`].
#[must_use]
pub fn build_valid_npm_ingest_settings_json_value(overrides: NpmIngestSettingsOverrides) -> Value {
    let settings = build_npm_ingest_settings(overrides);
    let mut map = Map::new();
    insert_field(
        &mut map,
        NpmIngestSettingsField::SchemaVersion,
        Value::String(settings.schema_version().name().to_owned()),
    );
    insert_field(
        &mut map,
        NpmIngestSettingsField::UpstreamRegistryUrl,
        Value::String(settings.upstream_registry_url().as_str().to_owned()),
    );
    insert_field(
        &mut map,
        NpmIngestSettingsField::TarballCeilingBytes,
        Value::Number(Number::from(settings.tarball_ceiling().max_bytes())),
    );
    insert_field(
        &mut map,
        NpmIngestSettingsField::DeadlineMillis,
        Value::Number(Number::from(settings.call_budget().deadline_millis())),
    );
    insert_field(
        &mut map,
        NpmIngestSettingsField::MaxRetryAttempts,
        Value::Number(Number::from(settings.call_budget().max_attempts())),
    );
    insert_field(
        &mut map,
        NpmIngestSettingsField::BaseRetryBackoffMillis,
        Value::Number(Number::from(settings.call_budget().base_backoff_millis())),
    );
    insert_field(
        &mut map,
        NpmIngestSettingsField::AttestationSchemePolicy,
        Value::String(settings.attestation_scheme_policy().name().to_owned()),
    );
    Value::Object(map)
}

/// Builds valid serialized JSON bytes admitted by [`super::admit_npm_ingest_settings`].
#[must_use]
pub fn build_valid_npm_ingest_settings_json_bytes(
    overrides: NpmIngestSettingsOverrides,
) -> Vec<u8> {
    let value = build_valid_npm_ingest_settings_json_value(overrides);
    serde_json::to_vec(&value).unwrap_or_default()
}

/// Returns a deterministic `proptest` strategy emitting valid `V1` settings documents across omitted-default and explicit-field combinations (`XA-01`, `FF-01`, `PC-02`, `LC08`, `S30`).
pub fn arb_valid_npm_ingest_settings_document() -> BoxedStrategy<Value> {
    let host_strategy = prop_oneof![
        proptest::strategy::Just(None),
        proptest::strategy::Just(Some(DEFAULT_UPSTREAM_REGISTRY_URL.to_owned())),
        proptest::strategy::Just(Some("https://npm.pkg.github.com".to_owned())),
        proptest::strategy::Just(Some("https://registry.yarnpkg.com".to_owned())),
        proptest::strategy::Just(Some("https://mirror-01.packages.example".to_owned())),
    ];
    let ceiling_strategy = prop_oneof![
        proptest::strategy::Just(None),
        (MIN_UPSTREAM_TARBALL_CEILING_BYTES..=MAX_UPSTREAM_TARBALL_CEILING_BYTES).prop_map(Some),
    ];
    let deadline_strategy = prop_oneof![
        proptest::strategy::Just(None),
        (MIN_INGEST_DEADLINE_MILLIS..=MAX_INGEST_DEADLINE_MILLIS).prop_map(Some),
    ];
    let attempts_strategy = prop_oneof![
        proptest::strategy::Just(None),
        (1_u8..=MAX_INGEST_RETRY_ATTEMPTS).prop_map(Some),
    ];
    let backoff_strategy = prop_oneof![
        proptest::strategy::Just(None),
        (MIN_INGEST_RETRY_BACKOFF_MILLIS..=MAX_INGEST_RETRY_BACKOFF_MILLIS).prop_map(Some),
    ];
    let policy_strategy = prop_oneof![
        proptest::strategy::Just(None),
        proptest::strategy::Just(Some(IngestAttestationSchemePolicy::EcdsaP256Only)),
        proptest::strategy::Just(Some(IngestAttestationSchemePolicy::EcdsaP256OrP384)),
    ];

    (
        host_strategy,
        ceiling_strategy,
        deadline_strategy,
        attempts_strategy,
        backoff_strategy,
        policy_strategy,
    )
        .prop_map(|(host, ceiling, deadline, attempts, backoff, policy)| {
            let mut map = v1_base_map();
            if let Some(url) = host {
                insert_field(
                    &mut map,
                    NpmIngestSettingsField::UpstreamRegistryUrl,
                    Value::String(url),
                );
            }
            if let Some(bytes) = ceiling {
                insert_field(
                    &mut map,
                    NpmIngestSettingsField::TarballCeilingBytes,
                    Value::Number(Number::from(bytes)),
                );
            }

            let effective_deadline = deadline.unwrap_or(DEFAULT_INGEST_DEADLINE_MILLIS);
            let effective_attempts = attempts.unwrap_or(DEFAULT_INGEST_MAX_RETRY_ATTEMPTS);
            let effective_backoff = backoff.unwrap_or(DEFAULT_INGEST_BASE_RETRY_BACKOFF_MILLIS);

            let adjusted_backoff =
                if effective_attempts > 1 && effective_backoff > effective_deadline {
                    Some(effective_deadline.min(MAX_INGEST_RETRY_BACKOFF_MILLIS))
                } else {
                    backoff
                };

            if let Some(ms) = deadline {
                insert_field(
                    &mut map,
                    NpmIngestSettingsField::DeadlineMillis,
                    Value::Number(Number::from(ms)),
                );
            }
            if let Some(count) = attempts {
                insert_field(
                    &mut map,
                    NpmIngestSettingsField::MaxRetryAttempts,
                    Value::Number(Number::from(count)),
                );
            }
            if let Some(ms) = adjusted_backoff {
                insert_field(
                    &mut map,
                    NpmIngestSettingsField::BaseRetryBackoffMillis,
                    Value::Number(Number::from(ms)),
                );
            }
            if let Some(scheme_policy) = policy {
                insert_field(
                    &mut map,
                    NpmIngestSettingsField::AttestationSchemePolicy,
                    Value::String(scheme_policy.name().to_owned()),
                );
            }
            Value::Object(map)
        })
        .boxed()
}

/// Builds `count` deterministic seeded valid settings JSON documents using [`arb_valid_npm_ingest_settings_document`].
#[must_use]
pub fn build_valid_npm_ingest_settings_samples(seed: [u8; 32], count: usize) -> Vec<Value> {
    let strategy = arb_valid_npm_ingest_settings_document();
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let mut samples = Vec::with_capacity(count);
    for _ in 0..count {
        if let Ok(tree) = strategy.new_tree(&mut runner) {
            samples.push(tree.current());
        }
    }
    samples
}

fn arb_malformed_root_value() -> BoxedStrategy<Value> {
    prop_oneof![
        proptest::strategy::Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| Value::Number(Number::from(n))),
        ".{0,32}".prop_map(Value::String),
        proptest::strategy::Just(Value::Array(Vec::new())),
    ]
    .boxed()
}

fn arb_malformed_structure_value() -> BoxedStrategy<Value> {
    prop_oneof![
        proptest::strategy::Just(Value::Object(Map::new())),
        proptest::strategy::Just({
            let mut map = v1_base_map();
            map.insert("unknown_extra_key".to_owned(), Value::Bool(true));
            Value::Object(map)
        }),
        proptest::strategy::Just({
            let mut map = v1_base_map();
            insert_field(
                &mut map,
                NpmIngestSettingsField::UpstreamRegistryUrl,
                Value::String(DEFAULT_UPSTREAM_REGISTRY_URL.to_owned()),
            );
            insert_field(
                &mut map,
                NpmIngestSettingsField::TarballCeilingBytes,
                Value::Number(Number::from(DEFAULT_TARBALL_CEILING_BYTES)),
            );
            insert_field(
                &mut map,
                NpmIngestSettingsField::DeadlineMillis,
                Value::Number(Number::from(DEFAULT_INGEST_DEADLINE_MILLIS)),
            );
            insert_field(
                &mut map,
                NpmIngestSettingsField::MaxRetryAttempts,
                Value::Number(Number::from(DEFAULT_INGEST_MAX_RETRY_ATTEMPTS)),
            );
            insert_field(
                &mut map,
                NpmIngestSettingsField::BaseRetryBackoffMillis,
                Value::Number(Number::from(DEFAULT_INGEST_BASE_RETRY_BACKOFF_MILLIS)),
            );
            insert_field(
                &mut map,
                NpmIngestSettingsField::AttestationSchemePolicy,
                Value::String(DEFAULT_ATTESTATION_SCHEME_POLICY.name().to_owned()),
            );
            map.insert("eighth_key".to_owned(), Value::Bool(false));
            Value::Object(map)
        }),
        proptest::strategy::Just(v1_with_field(
            NpmIngestSettingsField::UpstreamRegistryUrl,
            Value::Object(Map::new()),
        )),
        proptest::strategy::Just(v1_with_field(
            NpmIngestSettingsField::TarballCeilingBytes,
            Value::Array(vec![Value::Number(Number::from(1024_u32))]),
        )),
    ]
    .boxed()
}

fn arb_malformed_schema_and_types_value() -> BoxedStrategy<Value> {
    prop_oneof![
        proptest::strategy::Just({
            let mut map = Map::new();
            insert_field(
                &mut map,
                NpmIngestSettingsField::SchemaVersion,
                Value::Number(Number::from(1_u8)),
            );
            Value::Object(map)
        }),
        prop_oneof![
            proptest::strategy::Just("".to_owned()),
            proptest::strategy::Just("v0".to_owned()),
            proptest::strategy::Just("v2".to_owned()),
            proptest::strategy::Just("V1".to_owned()),
        ]
        .prop_map(|bad_ver| {
            let mut map = Map::new();
            insert_field(
                &mut map,
                NpmIngestSettingsField::SchemaVersion,
                Value::String(bad_ver),
            );
            Value::Object(map)
        }),
        proptest::strategy::Just(v1_with_field(
            NpmIngestSettingsField::UpstreamRegistryUrl,
            Value::Number(Number::from(42_u8)),
        )),
        proptest::strategy::Just(v1_with_field(
            NpmIngestSettingsField::AttestationSchemePolicy,
            Value::Bool(true),
        )),
        proptest::strategy::Just(v1_with_field(
            NpmIngestSettingsField::TarballCeilingBytes,
            Value::Number(Number::from(-1_i64)),
        )),
        proptest::strategy::Just(v1_with_field(
            NpmIngestSettingsField::DeadlineMillis,
            Value::String("15000".to_owned()),
        )),
        proptest::strategy::Just(v1_with_field(
            NpmIngestSettingsField::MaxRetryAttempts,
            Value::Null,
        )),
        proptest::strategy::Just(v1_with_field(
            NpmIngestSettingsField::BaseRetryBackoffMillis,
            Value::Bool(false),
        )),
        proptest::strategy::Just(v1_with_field(
            NpmIngestSettingsField::TarballCeilingBytes,
            Value::Number(Number::from(u64::from(u32::MAX).saturating_add(1))),
        )),
        proptest::strategy::Just(v1_with_field(
            NpmIngestSettingsField::MaxRetryAttempts,
            Value::Number(Number::from(256_u64)),
        )),
    ]
    .boxed()
}

fn arb_malformed_domain_value() -> BoxedStrategy<Value> {
    prop_oneof![
        prop_oneof![
            proptest::strategy::Just("http://registry.npmjs.org"),
            proptest::strategy::Just("https://localhost"),
            proptest::strategy::Just("https://127.0.0.1"),
            proptest::strategy::Just("https://registry.npmjs.org:443"),
            proptest::strategy::Just("https://registry.npmjs.org/subpath"),
        ]
        .prop_map(|bad_url| {
            v1_with_field(
                NpmIngestSettingsField::UpstreamRegistryUrl,
                Value::String(bad_url.to_owned()),
            )
        }),
        prop_oneof![
            proptest::strategy::Just(0_u32),
            proptest::strategy::Just(MIN_UPSTREAM_TARBALL_CEILING_BYTES.saturating_sub(1)),
            proptest::strategy::Just(MAX_UPSTREAM_TARBALL_CEILING_BYTES.saturating_add(1)),
        ]
        .prop_map(|bad_ceiling| {
            v1_with_field(
                NpmIngestSettingsField::TarballCeilingBytes,
                Value::Number(Number::from(bad_ceiling)),
            )
        }),
        prop_oneof![
            proptest::strategy::Just(MIN_INGEST_DEADLINE_MILLIS.saturating_sub(1)),
            proptest::strategy::Just(MAX_INGEST_DEADLINE_MILLIS.saturating_add(1)),
        ]
        .prop_map(|bad_deadline| {
            v1_with_field(
                NpmIngestSettingsField::DeadlineMillis,
                Value::Number(Number::from(bad_deadline)),
            )
        }),
        prop_oneof![
            proptest::strategy::Just(0_u8),
            proptest::strategy::Just(MAX_INGEST_RETRY_ATTEMPTS.saturating_add(1)),
        ]
        .prop_map(|bad_attempts| {
            v1_with_field(
                NpmIngestSettingsField::MaxRetryAttempts,
                Value::Number(Number::from(bad_attempts)),
            )
        }),
        prop_oneof![
            proptest::strategy::Just(MIN_INGEST_RETRY_BACKOFF_MILLIS.saturating_sub(1)),
            proptest::strategy::Just(MAX_INGEST_RETRY_BACKOFF_MILLIS.saturating_add(1)),
        ]
        .prop_map(|bad_backoff| {
            v1_with_field(
                NpmIngestSettingsField::BaseRetryBackoffMillis,
                Value::Number(Number::from(bad_backoff)),
            )
        }),
        proptest::strategy::Just({
            let mut map = v1_base_map();
            insert_field(
                &mut map,
                NpmIngestSettingsField::DeadlineMillis,
                Value::Number(Number::from(100_u64)),
            );
            insert_field(
                &mut map,
                NpmIngestSettingsField::MaxRetryAttempts,
                Value::Number(Number::from(2_u8)),
            );
            insert_field(
                &mut map,
                NpmIngestSettingsField::BaseRetryBackoffMillis,
                Value::Number(Number::from(200_u64)),
            );
            Value::Object(map)
        }),
        prop_oneof![
            proptest::strategy::Just("ml_dsa_87"),
            proptest::strategy::Just("ecdsa_p384_only"),
            proptest::strategy::Just("none"),
            proptest::strategy::Just(""),
        ]
        .prop_map(|bad_policy| {
            v1_with_field(
                NpmIngestSettingsField::AttestationSchemePolicy,
                Value::String(bad_policy.to_owned()),
            )
        }),
    ]
    .boxed()
}

/// Returns a shrinking `proptest` strategy emitting malformed [`serde_json::Value`] settings documents refused by [`super::admit_npm_ingest_settings`] (`XA-01`, `FF-01`, `PC-02`, `LC08`, `S30`).
pub fn arb_malformed_npm_ingest_settings_value() -> BoxedStrategy<Value> {
    prop_oneof![
        arb_malformed_root_value(),
        arb_malformed_structure_value(),
        arb_malformed_schema_and_types_value(),
        arb_malformed_domain_value(),
    ]
    .boxed()
}

/// Returns a shrinking `proptest` strategy emitting malformed raw JSON byte buffers refused by [`super::admit_npm_ingest_settings`] (`XA-01`, `FF-01`, `PC-02`, `LC08`, `S30`).
pub fn arb_malformed_npm_ingest_settings_bytes() -> BoxedStrategy<Vec<u8>> {
    prop_oneof![
        proptest::strategy::Just(Vec::new()),
        proptest::strategy::Just(vec![
            b' ';
            MAX_NPM_INGEST_SETTINGS_JSON_BYTES.saturating_add(1)
        ]),
        proptest::strategy::Just(vec![0xFF_u8, 0xFE_u8, 0xFD_u8]),
        proptest::strategy::Just(br#"{"schema_version":"v1""#.to_vec()),
        proptest::strategy::Just(br#"{"schema_version":"v1"} trailing"#.to_vec()),
        arb_malformed_npm_ingest_settings_value()
            .prop_map(|value| serde_json::to_vec(&value).unwrap_or_default()),
    ]
    .boxed()
}

/// Returns persisted malformed settings regression fixtures replayed by unit tests (`XA-01`, `FF-01`, `PC-02`, `LC08`, `S30`).
#[must_use]
pub fn persisted_npm_ingest_settings_regression_cases() -> Vec<NpmIngestSettingsRegressionCase> {
    let default_params = build_npm_ingest_settings_admission_params(
        NpmIngestSettingsAdmissionParamsOverrides::default(),
    );
    let oversized_bytes = vec![b' '; MAX_NPM_INGEST_SETTINGS_JSON_BYTES.saturating_add(1)];

    vec![
        NpmIngestSettingsRegressionCase {
            name: "empty_raw_bytes",
            params: default_params,
            payload: NpmIngestSettingsDocumentPayload::RawJsonBytes {
                raw_bytes: Vec::new(),
            },
            expected_error: NpmIngestSettingsError::EmptySettingsDocument,
        },
        NpmIngestSettingsRegressionCase {
            name: "over_ceiling_raw_bytes",
            params: default_params,
            payload: NpmIngestSettingsDocumentPayload::RawJsonBytes {
                raw_bytes: oversized_bytes,
            },
            expected_error: NpmIngestSettingsError::SettingsDocumentExceedsPreParseCeiling {
                actual_bytes: MAX_NPM_INGEST_SETTINGS_JSON_BYTES.saturating_add(1),
                ceiling_bytes: MAX_NPM_INGEST_SETTINGS_JSON_BYTES,
            },
        },
        NpmIngestSettingsRegressionCase {
            name: "truncated_raw_json",
            params: default_params,
            payload: NpmIngestSettingsDocumentPayload::RawJsonBytes {
                raw_bytes: br#"{"schema_version":"v1""#.to_vec(),
            },
            expected_error: NpmIngestSettingsError::MalformedSettingsJson { byte_length: 22 },
        },
        NpmIngestSettingsRegressionCase {
            name: "non_object_root_array",
            params: default_params,
            payload: NpmIngestSettingsDocumentPayload::JsonValue {
                document: Value::Array(Vec::new()),
            },
            expected_error: NpmIngestSettingsError::SettingsDocumentNotObject,
        },
        NpmIngestSettingsRegressionCase {
            name: "unknown_top_level_key",
            params: default_params,
            payload: NpmIngestSettingsDocumentPayload::JsonValue {
                document: {
                    let mut map = v1_base_map();
                    map.insert("allow_unverified".to_owned(), Value::Bool(true));
                    Value::Object(map)
                },
            },
            expected_error: NpmIngestSettingsError::UnknownSettingField {
                field_name: "allow_unverified".to_owned(),
            },
        },
        NpmIngestSettingsRegressionCase {
            name: "too_many_fields",
            params: default_params,
            payload: NpmIngestSettingsDocumentPayload::JsonValue {
                document: {
                    let mut map = v1_base_map();
                    insert_field(
                        &mut map,
                        NpmIngestSettingsField::UpstreamRegistryUrl,
                        Value::String(DEFAULT_UPSTREAM_REGISTRY_URL.to_owned()),
                    );
                    insert_field(
                        &mut map,
                        NpmIngestSettingsField::TarballCeilingBytes,
                        Value::Number(Number::from(DEFAULT_TARBALL_CEILING_BYTES)),
                    );
                    insert_field(
                        &mut map,
                        NpmIngestSettingsField::DeadlineMillis,
                        Value::Number(Number::from(DEFAULT_INGEST_DEADLINE_MILLIS)),
                    );
                    insert_field(
                        &mut map,
                        NpmIngestSettingsField::MaxRetryAttempts,
                        Value::Number(Number::from(DEFAULT_INGEST_MAX_RETRY_ATTEMPTS)),
                    );
                    insert_field(
                        &mut map,
                        NpmIngestSettingsField::BaseRetryBackoffMillis,
                        Value::Number(Number::from(DEFAULT_INGEST_BASE_RETRY_BACKOFF_MILLIS)),
                    );
                    insert_field(
                        &mut map,
                        NpmIngestSettingsField::AttestationSchemePolicy,
                        Value::String(DEFAULT_ATTESTATION_SCHEME_POLICY.name().to_owned()),
                    );
                    map.insert("extra".to_owned(), Value::Null);
                    Value::Object(map)
                },
            },
            expected_error: NpmIngestSettingsError::TooManySettingsFields {
                actual_count: MAX_NPM_INGEST_SETTINGS_JSON_FIELDS.saturating_add(1),
                max_count: MAX_NPM_INGEST_SETTINGS_JSON_FIELDS,
            },
        },
        NpmIngestSettingsRegressionCase {
            name: "nested_object_forbidden",
            params: default_params,
            payload: NpmIngestSettingsDocumentPayload::JsonValue {
                document: v1_with_field(
                    NpmIngestSettingsField::UpstreamRegistryUrl,
                    Value::Object(Map::new()),
                ),
            },
            expected_error: NpmIngestSettingsError::NestedSettingsValueForbidden {
                field: NpmIngestSettingsField::UpstreamRegistryUrl,
            },
        },
        NpmIngestSettingsRegressionCase {
            name: "missing_schema_version",
            params: default_params,
            payload: NpmIngestSettingsDocumentPayload::JsonValue {
                document: Value::Object(Map::new()),
            },
            expected_error: NpmIngestSettingsError::MissingRequiredField {
                field: NpmIngestSettingsField::SchemaVersion,
            },
        },
        NpmIngestSettingsRegressionCase {
            name: "unsupported_schema_version",
            params: default_params,
            payload: NpmIngestSettingsDocumentPayload::JsonValue {
                document: {
                    let mut map = Map::new();
                    insert_field(
                        &mut map,
                        NpmIngestSettingsField::SchemaVersion,
                        Value::String("v2".to_owned()),
                    );
                    Value::Object(map)
                },
            },
            expected_error: NpmIngestSettingsError::UnsupportedSchemaVersion {
                version_name: "v2".to_owned(),
            },
        },
        NpmIngestSettingsRegressionCase {
            name: "tarball_ceiling_u32_overflow",
            params: default_params,
            payload: NpmIngestSettingsDocumentPayload::JsonValue {
                document: v1_with_field(
                    NpmIngestSettingsField::TarballCeilingBytes,
                    Value::Number(Number::from(u64::from(u32::MAX).saturating_add(1))),
                ),
            },
            expected_error: NpmIngestSettingsError::FieldIntegerOutOfRange {
                field: NpmIngestSettingsField::TarballCeilingBytes,
            },
        },
        NpmIngestSettingsRegressionCase {
            name: "loopback_upstream_registry_url",
            params: default_params,
            payload: NpmIngestSettingsDocumentPayload::JsonValue {
                document: v1_with_field(
                    NpmIngestSettingsField::UpstreamRegistryUrl,
                    Value::String("https://localhost".to_owned()),
                ),
            },
            expected_error: NpmIngestSettingsError::PackageHostDeclaration(
                PackageHostDeclarationError::InvalidCanonicalRegistryHost { byte_length: 17 },
            ),
        },
        NpmIngestSettingsRegressionCase {
            name: "disallowed_attestation_scheme_policy",
            params: default_params,
            payload: NpmIngestSettingsDocumentPayload::JsonValue {
                document: v1_with_field(
                    NpmIngestSettingsField::AttestationSchemePolicy,
                    Value::String("ml_dsa_87".to_owned()),
                ),
            },
            expected_error: NpmIngestSettingsError::IngestDeclaration(
                IngestDeclarationError::UnknownIdentifierName {
                    domain: IngestDomain::AttestationSchemePolicy,
                    unrecognized_name: "ml_dsa_87".to_owned(),
                },
            ),
        },
    ]
}
