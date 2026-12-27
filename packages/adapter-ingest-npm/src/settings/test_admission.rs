//! Unit tests covering every admission and refusal branch of [`super::admit_npm_ingest_settings`].

use std::error::Error;

use ingest_port::declaration::{
    IngestAttestationSchemePolicy, IngestCallBudgetConstructorParamsOverrides,
    IngestDeclarationError, IngestDomain, MAX_INGEST_DEADLINE_MILLIS, MAX_INGEST_RETRY_ATTEMPTS,
    MAX_INGEST_RETRY_BACKOFF_MILLIS, MAX_UPSTREAM_TARBALL_CEILING_BYTES,
    MIN_INGEST_RETRY_BACKOFF_MILLIS, MIN_UPSTREAM_TARBALL_CEILING_BYTES,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_ingest_call_budget,
    build_upstream_tarball_size_ceiling,
};
use package_host_port::declaration::{
    CanonicalRegistryHostConstructorParamsOverrides, PackageHostDeclarationError,
    build_canonical_registry_host,
};
use serde_json::{Map, Number, Value};

use super::{
    MAX_NPM_INGEST_SETTINGS_JSON_BYTES, MAX_NPM_INGEST_SETTINGS_JSON_FIELDS, NpmIngestSettings,
    NpmIngestSettingsAdmissionDeps, NpmIngestSettingsAdmissionParams,
    NpmIngestSettingsAdmissionParamsOverrides, NpmIngestSettingsDocumentPayload,
    NpmIngestSettingsError, NpmIngestSettingsField, NpmIngestSettingsOverrides,
    NpmIngestSettingsSchemaVersion, admit_npm_ingest_settings, build_npm_ingest_settings,
    build_npm_ingest_settings_admission_params, build_valid_npm_ingest_settings_json_bytes,
    build_valid_npm_ingest_settings_json_value,
};

fn admit_json(
    deps: &NpmIngestSettingsAdmissionDeps,
    params: NpmIngestSettingsAdmissionParams,
    document: Value,
) -> Result<NpmIngestSettings, NpmIngestSettingsError> {
    admit_npm_ingest_settings(
        deps,
        params,
        NpmIngestSettingsDocumentPayload::JsonValue { document },
    )
}

fn v1_doc(extra: Vec<(&str, Value)>) -> Value {
    let mut map = Map::new();
    map.insert(
        NpmIngestSettingsField::SchemaVersion.name().to_owned(),
        Value::String(NpmIngestSettingsSchemaVersion::V1.name().to_owned()),
    );
    for (k, v) in extra {
        map.insert(k.to_owned(), v);
    }
    Value::Object(map)
}

/// Covers: XA-01, BRANCH-ADMIT-PRE-PARSE-CEILING-INVALID
/// Contract: admit_npm_ingest_settings refuses zero or over-ceiling max_json_bytes ahead of payload inspection.
/// Arrange: admission params with max_json_bytes == 0 and MAX_NPM_INGEST_SETTINGS_JSON_BYTES + 1.
/// Act: call admit_npm_ingest_settings with both invalid ceilings.
/// Assert: both return InvalidPreParseCeiling carrying attempted_bytes and MAX_NPM_INGEST_SETTINGS_JSON_BYTES.
#[test]
fn admit_refuses_invalid_pre_parse_ceiling() {
    // Arrange
    let deps = NpmIngestSettingsAdmissionDeps {};
    let too_large = MAX_NPM_INGEST_SETTINGS_JSON_BYTES.saturating_add(1);

    // Act
    let zero_outcome = admit_npm_ingest_settings(
        &deps,
        NpmIngestSettingsAdmissionParams { max_json_bytes: 0 },
        NpmIngestSettingsDocumentPayload::RawJsonBytes {
            raw_bytes: Vec::new(),
        },
    );
    let over_outcome = admit_json(
        &deps,
        NpmIngestSettingsAdmissionParams {
            max_json_bytes: too_large,
        },
        v1_doc(Vec::new()),
    );

    // Assert
    assert_eq!(
        zero_outcome,
        Err(NpmIngestSettingsError::InvalidPreParseCeiling {
            attempted_bytes: 0,
            max_bytes: MAX_NPM_INGEST_SETTINGS_JSON_BYTES,
        })
    );
    assert_eq!(
        over_outcome,
        Err(NpmIngestSettingsError::InvalidPreParseCeiling {
            attempted_bytes: too_large,
            max_bytes: MAX_NPM_INGEST_SETTINGS_JSON_BYTES,
        })
    );
} // admit_refuses_invalid_pre_parse_ceiling

/// Covers: XA-01, BRANCH-ADMIT-RAW-BYTES-EMPTY-OVER-CEILING-OR-MALFORMED
/// Contract: admit_npm_ingest_settings refuses empty, oversized, and syntactically invalid raw JSON byte buffers.
/// Arrange: empty buffer, buffer exceeding custom 16-byte ceiling, and truncated JSON bytes.
/// Act: call admit_npm_ingest_settings on each RawJsonBytes payload.
/// Assert: exact EmptySettingsDocument, SettingsDocumentExceedsPreParseCeiling, and MalformedSettingsJson errors.
#[test]
fn admit_refuses_empty_over_ceiling_and_malformed_raw_bytes() {
    // Arrange
    let deps = NpmIngestSettingsAdmissionDeps {};
    let default_params = build_npm_ingest_settings_admission_params(
        NpmIngestSettingsAdmissionParamsOverrides::default(),
    );
    let tight_params =
        build_npm_ingest_settings_admission_params(NpmIngestSettingsAdmissionParamsOverrides {
            max_json_bytes: Some(16),
        });
    let oversized = br#"{"schema_version":"v1"}"#.to_vec();
    let oversized_len = oversized.len();
    let malformed = b"{not-json".to_vec();
    let malformed_len = malformed.len();

    // Act
    let empty_outcome = admit_npm_ingest_settings(
        &deps,
        default_params,
        NpmIngestSettingsDocumentPayload::RawJsonBytes {
            raw_bytes: Vec::new(),
        },
    );
    let oversized_outcome = admit_npm_ingest_settings(
        &deps,
        tight_params,
        NpmIngestSettingsDocumentPayload::RawJsonBytes {
            raw_bytes: oversized,
        },
    );
    let malformed_outcome = admit_npm_ingest_settings(
        &deps,
        default_params,
        NpmIngestSettingsDocumentPayload::RawJsonBytes {
            raw_bytes: malformed,
        },
    );

    // Assert
    assert_eq!(
        empty_outcome,
        Err(NpmIngestSettingsError::EmptySettingsDocument)
    );
    assert_eq!(
        oversized_outcome,
        Err(
            NpmIngestSettingsError::SettingsDocumentExceedsPreParseCeiling {
                actual_bytes: oversized_len,
                ceiling_bytes: 16,
            }
        )
    );
    assert_eq!(
        malformed_outcome,
        Err(NpmIngestSettingsError::MalformedSettingsJson {
            byte_length: malformed_len,
        })
    );
} // admit_refuses_empty_over_ceiling_and_malformed_raw_bytes

/// Covers: XA-01, BRANCH-ADMIT-ROOT-STRUCTURE-OR-UNKNOWN-FIELD-REFUSAL
/// Contract: admit_npm_ingest_settings enforces flat closed-key JSON object shape and refuses non-objects, >7 keys, unknown keys, and nested objects/arrays.
/// Arrange: non-object root, 8-key object, unknown key object, nested object field, and nested array field.
/// Act: call admit_npm_ingest_settings on each payload.
/// Assert: exact SettingsDocumentNotObject, TooManySettingsFields, UnknownSettingField, and NestedSettingsValueForbidden errors.
#[test]
fn admit_refuses_non_object_too_many_fields_unknown_key_and_nested_values() {
    // Arrange
    let deps = NpmIngestSettingsAdmissionDeps {};
    let params = build_npm_ingest_settings_admission_params(
        NpmIngestSettingsAdmissionParamsOverrides::default(),
    );
    let non_objects = [
        Value::Null,
        Value::Bool(true),
        Value::Number(Number::from(1_u8)),
        Value::String("v1".to_owned()),
        Value::Array(Vec::new()),
    ];
    let mut eight_keys = Map::new();
    for field in NpmIngestSettingsField::ALL {
        eight_keys.insert(field.name().to_owned(), Value::Null);
    }
    eight_keys.insert("extra".to_owned(), Value::Null);

    // Act
    let non_object_outcomes: Vec<_> = non_objects
        .into_iter()
        .map(|non_object| admit_json(&deps, params, non_object))
        .collect();
    let too_many_outcome = admit_json(&deps, params, Value::Object(eight_keys));
    let unknown_key_outcome = admit_json(
        &deps,
        params,
        v1_doc(vec![("unknown_key", Value::Bool(false))]),
    );
    let nested_object_outcome = admit_json(
        &deps,
        params,
        v1_doc(vec![("upstream_registry_url", Value::Object(Map::new()))]),
    );
    let nested_array_outcome = admit_json(
        &deps,
        params,
        v1_doc(vec![("deadline_millis", Value::Array(Vec::new()))]),
    );

    // Assert
    for outcome in non_object_outcomes {
        assert_eq!(
            outcome,
            Err(NpmIngestSettingsError::SettingsDocumentNotObject)
        );
    }
    assert_eq!(
        too_many_outcome,
        Err(NpmIngestSettingsError::TooManySettingsFields {
            actual_count: 8,
            max_count: MAX_NPM_INGEST_SETTINGS_JSON_FIELDS,
        })
    );
    assert_eq!(
        unknown_key_outcome,
        Err(NpmIngestSettingsError::UnknownSettingField {
            field_name: "unknown_key".to_owned(),
        })
    );
    assert_eq!(
        nested_object_outcome,
        Err(NpmIngestSettingsError::NestedSettingsValueForbidden {
            field: NpmIngestSettingsField::UpstreamRegistryUrl,
        })
    );
    assert_eq!(
        nested_array_outcome,
        Err(NpmIngestSettingsError::NestedSettingsValueForbidden {
            field: NpmIngestSettingsField::DeadlineMillis,
        })
    );
} // admit_refuses_non_object_too_many_fields_unknown_key_and_nested_values

/// Covers: XA-01, BRANCH-ADMIT-SCHEMA-VERSION-REFUSAL
/// Contract: admit_npm_ingest_settings requires explicit schema_version "v1" and refuses missing, mistyped, or unsupported versions.
/// Arrange: empty object, integer schema_version, and string "v2" schema_version.
/// Act: call admit_npm_ingest_settings on each document.
/// Assert: exact MissingRequiredField, InvalidFieldType, and UnsupportedSchemaVersion errors.
#[test]
fn admit_refuses_missing_mistyped_or_unsupported_schema_version() {
    // Arrange
    let deps = NpmIngestSettingsAdmissionDeps {};
    let params = build_npm_ingest_settings_admission_params(
        NpmIngestSettingsAdmissionParamsOverrides::default(),
    );
    let mut wrong_type = Map::new();
    wrong_type.insert(
        NpmIngestSettingsField::SchemaVersion.name().to_owned(),
        Value::Number(Number::from(1_u8)),
    );
    let mut unsupported = Map::new();
    unsupported.insert(
        NpmIngestSettingsField::SchemaVersion.name().to_owned(),
        Value::String("v2".to_owned()),
    );

    // Act
    let missing_outcome = admit_json(&deps, params, Value::Object(Map::new()));
    let wrong_type_outcome = admit_json(&deps, params, Value::Object(wrong_type));
    let unsupported_outcome = admit_json(&deps, params, Value::Object(unsupported));

    // Assert
    assert_eq!(
        missing_outcome,
        Err(NpmIngestSettingsError::MissingRequiredField {
            field: NpmIngestSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        wrong_type_outcome,
        Err(NpmIngestSettingsError::InvalidFieldType {
            field: NpmIngestSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        unsupported_outcome,
        Err(NpmIngestSettingsError::UnsupportedSchemaVersion {
            version_name: "v2".to_owned(),
        })
    );
} // admit_refuses_missing_mistyped_or_unsupported_schema_version

/// Covers: XA-01, BRANCH-ADMIT-FIELD-TYPE-OR-INTEGER-RANGE-REFUSAL
/// Contract: admit_npm_ingest_settings refuses mistyped scalar fields and unsigned integers overflowing u32/u8 target widths.
/// Arrange: V1 documents with wrong scalar types for every optional field plus u32/u8 overflow values.
/// Act: call admit_npm_ingest_settings on each document.
/// Assert: exact InvalidFieldType and FieldIntegerOutOfRange errors naming the offending field.
#[test]
fn admit_refuses_wrong_scalar_types_and_integer_width_overflows() {
    // Arrange
    let deps = NpmIngestSettingsAdmissionDeps {};
    let params = build_npm_ingest_settings_admission_params(
        NpmIngestSettingsAdmissionParamsOverrides::default(),
    );
    let wrong_type_cases = [
        (
            "upstream_registry_url",
            Value::Number(Number::from(123_u8)),
            NpmIngestSettingsField::UpstreamRegistryUrl,
        ),
        (
            "tarball_ceiling_bytes",
            Value::Number(Number::from(-5_i64)),
            NpmIngestSettingsField::TarballCeilingBytes,
        ),
        (
            "deadline_millis",
            Value::String("15000".to_owned()),
            NpmIngestSettingsField::DeadlineMillis,
        ),
        (
            "max_retry_attempts",
            Value::Bool(true),
            NpmIngestSettingsField::MaxRetryAttempts,
        ),
        (
            "base_retry_backoff_millis",
            Value::Null,
            NpmIngestSettingsField::BaseRetryBackoffMillis,
        ),
        (
            "attestation_scheme_policy",
            Value::Number(Number::from(1_u8)),
            NpmIngestSettingsField::AttestationSchemePolicy,
        ),
    ];

    // Act
    let wrong_type_outcomes: Vec<_> = wrong_type_cases
        .into_iter()
        .map(|(key, bad_value, expected_field)| {
            (
                admit_json(&deps, params, v1_doc(vec![(key, bad_value)])),
                expected_field,
            )
        })
        .collect();
    let tarball_overflow_outcome = admit_json(
        &deps,
        params,
        v1_doc(vec![(
            "tarball_ceiling_bytes",
            Value::Number(Number::from(u64::from(u32::MAX).saturating_add(1))),
        )]),
    );
    let retry_overflow_outcome = admit_json(
        &deps,
        params,
        v1_doc(vec![(
            "max_retry_attempts",
            Value::Number(Number::from(256_u64)),
        )]),
    );

    // Assert
    for (outcome, expected_field) in wrong_type_outcomes {
        assert_eq!(
            outcome,
            Err(NpmIngestSettingsError::InvalidFieldType {
                field: expected_field,
            })
        );
    }
    assert_eq!(
        tarball_overflow_outcome,
        Err(NpmIngestSettingsError::FieldIntegerOutOfRange {
            field: NpmIngestSettingsField::TarballCeilingBytes,
        })
    );
    assert_eq!(
        retry_overflow_outcome,
        Err(NpmIngestSettingsError::FieldIntegerOutOfRange {
            field: NpmIngestSettingsField::MaxRetryAttempts,
        })
    );
} // admit_refuses_wrong_scalar_types_and_integer_width_overflows

/// Covers: XA-01, FF-01, PC-02, LC08, S30, BRANCH-ADMIT-DOMAIN-VALIDATION-REFUSAL, BRANCH-ERROR-SOURCE-DELEGATE
/// Contract: admit_npm_ingest_settings delegates URL, tarball ceiling, call budget, and attestation policy checks and surfaces inner errors via Error::source.
/// Arrange: V1 documents violating CanonicalRegistryHost, UpstreamTarballSizeCeiling, IngestCallBudget, and IngestAttestationSchemePolicy invariants.
/// Act: call admit_npm_ingest_settings on each document and inspect Error::source downcasting.
/// Assert: returns exact PackageHostDeclaration or IngestDeclaration variant whose source() downcasts to the identical inner error.
#[test]
fn admit_delegates_domain_validation_and_wraps_dependency_errors_unchanged() {
    // Arrange
    let deps = NpmIngestSettingsAdmissionDeps {};
    let params = build_npm_ingest_settings_admission_params(
        NpmIngestSettingsAdmissionParamsOverrides::default(),
    );
    let bad_url = "http://registry.npmjs.org";
    let expected_url_err = PackageHostDeclarationError::InvalidCanonicalRegistryHost {
        byte_length: bad_url.len(),
    };
    let expected_ceiling_err = IngestDeclarationError::TarballCeilingOutOfBounds {
        attempted_bytes: 512,
        min_bytes: MIN_UPSTREAM_TARBALL_CEILING_BYTES,
        max_bytes: MAX_UPSTREAM_TARBALL_CEILING_BYTES,
    };
    let expected_budget_err = IngestDeclarationError::RetryBackoffOutOfBounds {
        attempted_millis: 500,
        min_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
        max_millis: MAX_INGEST_RETRY_BACKOFF_MILLIS,
        deadline_millis: 200,
    };
    let expected_policy_err = IngestDeclarationError::UnknownIdentifierName {
        domain: IngestDomain::AttestationSchemePolicy,
        unrecognized_name: "ml_dsa_87".to_owned(),
    };

    // Act
    let url_outcome = admit_json(
        &deps,
        params,
        v1_doc(vec![(
            "upstream_registry_url",
            Value::String(bad_url.to_owned()),
        )]),
    );
    let ceiling_outcome = admit_json(
        &deps,
        params,
        v1_doc(vec![(
            "tarball_ceiling_bytes",
            Value::Number(Number::from(512_u32)),
        )]),
    );
    let budget_outcome = admit_json(
        &deps,
        params,
        v1_doc(vec![
            ("deadline_millis", Value::Number(Number::from(200_u64))),
            ("max_retry_attempts", Value::Number(Number::from(3_u8))),
            (
                "base_retry_backoff_millis",
                Value::Number(Number::from(500_u64)),
            ),
        ]),
    );
    let policy_outcome = admit_json(
        &deps,
        params,
        v1_doc(vec![(
            "attestation_scheme_policy",
            Value::String("ml_dsa_87".to_owned()),
        )]),
    );

    // Assert
    assert_eq!(
        url_outcome,
        Err(NpmIngestSettingsError::PackageHostDeclaration(
            expected_url_err.clone()
        ))
    );
    if let Err(err) = url_outcome {
        let downcast = err
            .source()
            .and_then(|s| s.downcast_ref::<PackageHostDeclarationError>());
        assert_eq!(downcast, Some(&expected_url_err));
    }
    assert_eq!(
        ceiling_outcome,
        Err(NpmIngestSettingsError::IngestDeclaration(
            expected_ceiling_err.clone()
        ))
    );
    if let Err(err) = ceiling_outcome {
        let downcast = err
            .source()
            .and_then(|s| s.downcast_ref::<IngestDeclarationError>());
        assert_eq!(downcast, Some(&expected_ceiling_err));
    }
    assert_eq!(
        budget_outcome,
        Err(NpmIngestSettingsError::IngestDeclaration(
            expected_budget_err
        ))
    );
    assert_eq!(
        policy_outcome,
        Err(NpmIngestSettingsError::IngestDeclaration(
            expected_policy_err
        ))
    );
} // admit_delegates_domain_validation_and_wraps_dependency_errors_unchanged

/// Covers: XA-01, FF-01, PC-02, LC08, S30, BRANCH-ADMIT-SETTINGS-VALID
/// Contract: admit_npm_ingest_settings backfills omitted optional fields from DEFAULT_* constants and seals explicit valid overrides across JsonValue and RawJsonBytes.
/// Arrange: minimal {"schema_version":"v1"} document and fully explicit valid JSON value and bytes.
/// Act: call admit_npm_ingest_settings on both payloads.
/// Assert: minimal document yields NpmIngestSettings::defaults() and explicit document yields matching custom NpmIngestSettings.
#[test]
fn admit_accepts_minimal_defaults_and_explicit_v1_documents() {
    // Arrange
    let deps = NpmIngestSettingsAdmissionDeps {};
    let params = build_npm_ingest_settings_admission_params(
        NpmIngestSettingsAdmissionParamsOverrides::default(),
    );
    let overrides = NpmIngestSettingsOverrides {
        schema_version: Some(NpmIngestSettingsSchemaVersion::V1),
        upstream_registry_url: Some(build_canonical_registry_host(
            CanonicalRegistryHostConstructorParamsOverrides {
                origin: Some("https://registry.yarnpkg.com".to_owned()),
            },
        )),
        tarball_ceiling: Some(build_upstream_tarball_size_ceiling(
            UpstreamTarballSizeCeilingConstructorParamsOverrides {
                max_bytes: Some(65_536),
            },
        )),
        call_budget: Some(build_ingest_call_budget(
            IngestCallBudgetConstructorParamsOverrides {
                deadline_millis: Some(MAX_INGEST_DEADLINE_MILLIS),
                max_attempts: Some(MAX_INGEST_RETRY_ATTEMPTS),
                base_backoff_millis: Some(1_000),
            },
        )),
        attestation_scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256Only),
    };
    let expected = build_npm_ingest_settings(overrides.clone());
    let json_val = build_valid_npm_ingest_settings_json_value(overrides.clone());
    let json_bytes = build_valid_npm_ingest_settings_json_bytes(overrides);

    // Act
    let minimal = admit_json(&deps, params, v1_doc(Vec::new()));
    let explicit_val = admit_json(&deps, params, json_val);
    let explicit_bytes = admit_npm_ingest_settings(
        &deps,
        params,
        NpmIngestSettingsDocumentPayload::RawJsonBytes {
            raw_bytes: json_bytes,
        },
    );

    // Assert
    assert_eq!(minimal, Ok(NpmIngestSettings::defaults()));
    assert_eq!(explicit_val, Ok(expected.clone()));
    assert_eq!(explicit_bytes, Ok(expected));
} // admit_accepts_minimal_defaults_and_explicit_v1_documents
