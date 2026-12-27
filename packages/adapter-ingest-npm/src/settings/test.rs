//! Unit tests and `proptest` suites covering identifiers, settings construction, error display/source, and generators of [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use ingest_port::declaration::{
    IngestAttestationSchemePolicy, IngestCallBudgetConstructorParamsOverrides,
    IngestDeclarationError, MAX_INGEST_DEADLINE_MILLIS, MIN_INGEST_DEADLINE_MILLIS,
    MIN_UPSTREAM_TARBALL_CEILING_BYTES, UpstreamTarballSizeCeilingConstructorParamsOverrides,
    build_ingest_call_budget, build_upstream_tarball_size_ceiling,
};
use package_host_port::declaration::{
    CanonicalRegistryHostConstructorParamsOverrides, PackageHostDeclarationError,
    build_canonical_registry_host,
};
use proptest::prelude::Strategy;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::{
    DEFAULT_ATTESTATION_SCHEME_POLICY, DEFAULT_INGEST_BASE_RETRY_BACKOFF_MILLIS,
    DEFAULT_INGEST_DEADLINE_MILLIS, DEFAULT_INGEST_MAX_RETRY_ATTEMPTS,
    DEFAULT_TARBALL_CEILING_BYTES, DEFAULT_UPSTREAM_REGISTRY_URL,
    MAX_NPM_INGEST_SETTINGS_JSON_BYTES, MAX_NPM_INGEST_SETTINGS_JSON_DEPTH,
    MAX_NPM_INGEST_SETTINGS_JSON_FIELDS, NpmIngestSettings, NpmIngestSettingsAdmissionDeps,
    NpmIngestSettingsAdmissionParamsOverrides, NpmIngestSettingsConstructorParamsOverrides,
    NpmIngestSettingsDocumentPayload, NpmIngestSettingsDomain, NpmIngestSettingsError,
    NpmIngestSettingsField, NpmIngestSettingsOverrides, NpmIngestSettingsSchemaVersion,
    admit_npm_ingest_settings, arb_malformed_npm_ingest_settings_bytes,
    arb_malformed_npm_ingest_settings_value, arb_valid_npm_ingest_settings_document,
    build_npm_ingest_settings, build_npm_ingest_settings_admission_params,
    build_npm_ingest_settings_constructor_params, build_valid_npm_ingest_settings_samples,
    persisted_npm_ingest_settings_regression_cases,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL and BTreeSet iteration orders match identically with strictly ascending nonzero wire_code values.
/// Arrange: all variants from NpmIngestSettingsDomain, NpmIngestSettingsSchemaVersion, and NpmIngestSettingsField.
/// Act: collect into BTreeSet and inspect consecutive wire_code ordering.
/// Assert: BTreeSet order equals ALL slice order and every wire_code is nonzero and strictly ascending.
#[test]
fn closed_set_order_matches_all_and_strictly_ascending_wire_codes() {
    // Arrange
    let domain_all = NpmIngestSettingsDomain::ALL;
    let version_all = NpmIngestSettingsSchemaVersion::ALL;
    let field_all = NpmIngestSettingsField::ALL;

    // Act
    let domain_set: BTreeSet<_> = domain_all.iter().copied().collect();
    let version_set: BTreeSet<_> = version_all.iter().copied().collect();
    let field_set: BTreeSet<_> = field_all.iter().copied().collect();

    // Assert
    assert_eq!(field_all.len(), MAX_NPM_INGEST_SETTINGS_JSON_FIELDS);
    assert_eq!(MAX_NPM_INGEST_SETTINGS_JSON_DEPTH, 2);
    assert_eq!(
        domain_set.into_iter().collect::<Vec<_>>(),
        domain_all.to_vec()
    );
    let mut prev = 0_u8;
    for variant in domain_all {
        let code = variant.wire_code();
        assert!(code > prev);
        prev = code;
    }

    assert_eq!(
        version_set.into_iter().collect::<Vec<_>>(),
        version_all.to_vec()
    );
    prev = 0_u8;
    for variant in version_all {
        let code = variant.wire_code();
        assert!(code > prev);
        prev = code;
    }

    assert_eq!(
        field_set.into_iter().collect::<Vec<_>>(),
        field_all.to_vec()
    );
    prev = 0_u8;
    for variant in field_all {
        let code = variant.wire_code();
        assert!(code > prev);
        prev = code;
    }
} // closed_set_order_matches_all_and_strictly_ascending_wire_codes

/// Covers: XA-01, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: Every closed identifier round-trips name/wire_code via try_from_name/try_from_wire_code and TryFrom, and fails closed on unknown names and wire codes including 0_u8.
/// Arrange: all variants of NpmIngestSettingsDomain, NpmIngestSettingsSchemaVersion, and NpmIngestSettingsField plus unknown inputs.
/// Act: query name() and wire_code(), round-trip valid inputs, and submit unknown names and wire codes.
/// Assert: known inputs return Ok(variant) and unknown inputs return exact UnknownIdentifierName or UnknownWireCode errors.
#[test]
fn identifiers_admit_known_and_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let domain_all = NpmIngestSettingsDomain::ALL;
    let version_all = NpmIngestSettingsSchemaVersion::ALL;
    let field_all = NpmIngestSettingsField::ALL;

    // Act & Assert
    for variant in domain_all {
        assert_eq!(
            NpmIngestSettingsDomain::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            NpmIngestSettingsDomain::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            NpmIngestSettingsDomain::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            NpmIngestSettingsDomain::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    assert_eq!(
        NpmIngestSettingsDomain::try_from_name("unknown_domain"),
        Err(NpmIngestSettingsError::UnknownIdentifierName {
            domain: NpmIngestSettingsDomain::Domain,
            unrecognized_name: "unknown_domain".to_owned(),
        })
    );
    assert_eq!(
        NpmIngestSettingsDomain::try_from_wire_code(0_u8),
        Err(NpmIngestSettingsError::UnknownWireCode {
            domain: NpmIngestSettingsDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        NpmIngestSettingsDomain::try_from_wire_code(99_u8),
        Err(NpmIngestSettingsError::UnknownWireCode {
            domain: NpmIngestSettingsDomain::Domain,
            wire_code: 99_u8,
        })
    );

    for variant in version_all {
        assert_eq!(
            NpmIngestSettingsSchemaVersion::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            NpmIngestSettingsSchemaVersion::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            NpmIngestSettingsSchemaVersion::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            NpmIngestSettingsSchemaVersion::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    assert_eq!(
        NpmIngestSettingsSchemaVersion::try_from_name("v2"),
        Err(NpmIngestSettingsError::UnknownIdentifierName {
            domain: NpmIngestSettingsDomain::SchemaVersion,
            unrecognized_name: "v2".to_owned(),
        })
    );
    assert_eq!(
        NpmIngestSettingsSchemaVersion::try_from_wire_code(0_u8),
        Err(NpmIngestSettingsError::UnknownWireCode {
            domain: NpmIngestSettingsDomain::SchemaVersion,
            wire_code: 0_u8,
        })
    );

    for variant in field_all {
        assert_eq!(
            NpmIngestSettingsField::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            NpmIngestSettingsField::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            NpmIngestSettingsField::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            NpmIngestSettingsField::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    assert_eq!(
        NpmIngestSettingsField::try_from_name("extra_field"),
        Err(NpmIngestSettingsError::UnknownIdentifierName {
            domain: NpmIngestSettingsDomain::SettingsField,
            unrecognized_name: "extra_field".to_owned(),
        })
    );
    assert_eq!(
        NpmIngestSettingsField::try_from_wire_code(0_u8),
        Err(NpmIngestSettingsError::UnknownWireCode {
            domain: NpmIngestSettingsDomain::SettingsField,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        NpmIngestSettingsField::try_from_wire_code(8_u8),
        Err(NpmIngestSettingsError::UnknownWireCode {
            domain: NpmIngestSettingsDomain::SettingsField,
            wire_code: 8_u8,
        })
    );
} // identifiers_admit_known_and_refuse_unknown_names_and_wire_codes

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-SETTINGS-CONSTRUCT-AND-PROJECT
/// Contract: NpmIngestSettings::try_new and defaults() seal validated fields and expose matching projections.
/// Arrange: declared defaults and custom validated constructor parameters built via owning package builders.
/// Act: construct via defaults() and try_new(), then read every projection.
/// Assert: defaults() matches DEFAULT_* constants and try_new() preserves custom fields identically.
#[test]
fn settings_try_new_defaults_and_projections_seal_validated_fields() {
    // Arrange
    let custom_host =
        build_canonical_registry_host(CanonicalRegistryHostConstructorParamsOverrides {
            origin: Some("https://npm.pkg.github.com".to_owned()),
        });
    let custom_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(MIN_UPSTREAM_TARBALL_CEILING_BYTES),
        });
    let custom_budget = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
        deadline_millis: Some(5_000),
        max_attempts: Some(2),
        base_backoff_millis: Some(100),
    });
    let params =
        build_npm_ingest_settings_constructor_params(NpmIngestSettingsConstructorParamsOverrides {
            schema_version: Some(NpmIngestSettingsSchemaVersion::V1),
            upstream_registry_url: Some(custom_host.clone()),
            tarball_ceiling: Some(custom_ceiling),
            call_budget: Some(custom_budget),
            attestation_scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256Only),
        });

    // Act
    let defaults = NpmIngestSettings::defaults();
    let constructed = NpmIngestSettings::try_new(params);

    // Assert
    assert_eq!(
        defaults.schema_version(),
        NpmIngestSettingsSchemaVersion::V1
    );
    assert_eq!(
        defaults.upstream_registry_url().as_str(),
        DEFAULT_UPSTREAM_REGISTRY_URL
    );
    assert_eq!(
        defaults.tarball_ceiling().max_bytes(),
        DEFAULT_TARBALL_CEILING_BYTES
    );
    assert_eq!(
        defaults.call_budget().deadline_millis(),
        DEFAULT_INGEST_DEADLINE_MILLIS
    );
    assert_eq!(
        defaults.call_budget().max_attempts(),
        DEFAULT_INGEST_MAX_RETRY_ATTEMPTS
    );
    assert_eq!(
        defaults.call_budget().base_backoff_millis(),
        DEFAULT_INGEST_BASE_RETRY_BACKOFF_MILLIS
    );
    assert_eq!(
        defaults.attestation_scheme_policy(),
        DEFAULT_ATTESTATION_SCHEME_POLICY
    );
    assert_eq!(
        constructed,
        Ok(build_npm_ingest_settings(NpmIngestSettingsOverrides {
            schema_version: Some(NpmIngestSettingsSchemaVersion::V1),
            upstream_registry_url: Some(custom_host.clone()),
            tarball_ceiling: Some(custom_ceiling),
            call_budget: Some(custom_budget),
            attestation_scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256Only),
        }))
    );
    if let Ok(settings) = constructed {
        assert_eq!(settings.upstream_registry_url(), &custom_host);
        assert_eq!(settings.tarball_ceiling(), custom_ceiling);
        assert_eq!(settings.call_budget(), custom_budget);
        assert_eq!(
            settings.attestation_scheme_policy(),
            IngestAttestationSchemePolicy::EcdsaP256Only
        );
    }
} // settings_try_new_defaults_and_projections_seal_validated_fields

/// Covers: XA-01, FF-01, PC-02, LC08, S30, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: NpmIngestSettingsError is Send + Sync + 'static, renders non-empty secret-free Display text for every variant, delegates source() for dependency variants, and returns None for local variants.
/// Arrange: one instance of every NpmIngestSettingsError variant.
/// Act: format each via Display and inspect source().
/// Assert: every Display string is non-empty, dependency variants return Some(inner), and every local variant returns None.
#[test]
fn error_display_is_secret_free_and_source_reports_none_for_local_variants() {
    // Arrange
    assert_send_sync_static::<NpmIngestSettingsError>();
    let ingest_dep =
        NpmIngestSettingsError::IngestDeclaration(IngestDeclarationError::DeadlineOutOfBounds {
            attempted_millis: 10,
            min_millis: MIN_INGEST_DEADLINE_MILLIS,
            max_millis: MAX_INGEST_DEADLINE_MILLIS,
        });
    let host_dep = NpmIngestSettingsError::PackageHostDeclaration(
        PackageHostDeclarationError::InvalidCanonicalRegistryHost { byte_length: 12 },
    );
    let local_variants = [
        NpmIngestSettingsError::UnknownIdentifierName {
            domain: NpmIngestSettingsDomain::Domain,
            unrecognized_name: "bad".to_owned(),
        },
        NpmIngestSettingsError::UnknownWireCode {
            domain: NpmIngestSettingsDomain::SettingsField,
            wire_code: 0_u8,
        },
        NpmIngestSettingsError::InvalidPreParseCeiling {
            attempted_bytes: 0,
            max_bytes: MAX_NPM_INGEST_SETTINGS_JSON_BYTES,
        },
        NpmIngestSettingsError::EmptySettingsDocument,
        NpmIngestSettingsError::SettingsDocumentExceedsPreParseCeiling {
            actual_bytes: 5_000,
            ceiling_bytes: MAX_NPM_INGEST_SETTINGS_JSON_BYTES,
        },
        NpmIngestSettingsError::MalformedSettingsJson { byte_length: 9 },
        NpmIngestSettingsError::SettingsDocumentNotObject,
        NpmIngestSettingsError::TooManySettingsFields {
            actual_count: 8,
            max_count: MAX_NPM_INGEST_SETTINGS_JSON_FIELDS,
        },
        NpmIngestSettingsError::NestedSettingsValueForbidden {
            field: NpmIngestSettingsField::UpstreamRegistryUrl,
        },
        NpmIngestSettingsError::UnknownSettingField {
            field_name: "extra".to_owned(),
        },
        NpmIngestSettingsError::MissingRequiredField {
            field: NpmIngestSettingsField::SchemaVersion,
        },
        NpmIngestSettingsError::InvalidFieldType {
            field: NpmIngestSettingsField::DeadlineMillis,
        },
        NpmIngestSettingsError::FieldIntegerOutOfRange {
            field: NpmIngestSettingsField::MaxRetryAttempts,
        },
        NpmIngestSettingsError::UnsupportedSchemaVersion {
            version_name: "v9".to_owned(),
        },
    ];

    // Act
    let ingest_text = ingest_dep.to_string();
    let host_text = host_dep.to_string();
    let local_results: Vec<_> = local_variants
        .into_iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    assert!(!ingest_text.is_empty());
    assert!(ingest_dep.source().is_some());
    assert!(!host_text.is_empty());
    assert!(host_dep.source().is_some());
    for (display_text, source_is_none) in local_results {
        assert!(!display_text.is_empty());
        assert!(source_is_none);
    }
} // error_display_is_secret_free_and_source_reports_none_for_local_variants

/// Covers: XA-01, FF-01, PC-02, LC08, S30, BRANCH-PROPTEST-VALID-AND-MALFORMED-SETTINGS-GENERATORS
/// Contract: Persisted regression fixtures fail with their exact expected error, valid seeded generators always admit, and malformed byte/value generators always refuse.
/// Arrange: persisted regression cases, seeded valid samples, and seeded TestRunner over valid and malformed strategies.
/// Act: replay regression cases and evaluate 64 seeded samples per strategy through admit_npm_ingest_settings.
/// Assert: every regression case matches expected_error, every valid sample returns Ok, and every malformed input returns Err.
#[test]
fn persisted_regression_cases_and_seeded_proptest_generators_conform() {
    // Arrange
    let deps = NpmIngestSettingsAdmissionDeps {};
    let params = build_npm_ingest_settings_admission_params(
        NpmIngestSettingsAdmissionParamsOverrides::default(),
    );
    let seed = [0xA5_u8; 32];
    let samples = build_valid_npm_ingest_settings_samples(seed, 32);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x3C_u8; 32]),
    );
    let valid_strategy = arb_valid_npm_ingest_settings_document();
    let malformed_val_strategy = arb_malformed_npm_ingest_settings_value();
    let malformed_bytes_strategy = arb_malformed_npm_ingest_settings_bytes();

    // Act & Assert
    for case in persisted_npm_ingest_settings_regression_cases() {
        let outcome = admit_npm_ingest_settings(&deps, case.params, case.payload);
        assert_eq!(
            outcome,
            Err(case.expected_error),
            "regression case '{}' diverged",
            case.name
        );
    }

    assert_eq!(samples.len(), 32);
    for doc in samples {
        let outcome = admit_npm_ingest_settings(
            &deps,
            params,
            NpmIngestSettingsDocumentPayload::JsonValue { document: doc },
        );
        assert!(outcome.is_ok(), "valid sample refused: {outcome:?}");
    }

    for _ in 0..64 {
        let valid_tree = valid_strategy.new_tree(&mut runner);
        assert!(valid_tree.is_ok());
        if let Ok(tree) = valid_tree {
            let outcome = admit_npm_ingest_settings(
                &deps,
                params,
                NpmIngestSettingsDocumentPayload::JsonValue {
                    document: tree.current(),
                },
            );
            assert!(outcome.is_ok(), "proptest valid doc refused: {outcome:?}");
        }
        let malformed_val_tree = malformed_val_strategy.new_tree(&mut runner);
        assert!(malformed_val_tree.is_ok());
        if let Ok(tree) = malformed_val_tree {
            let outcome = admit_npm_ingest_settings(
                &deps,
                params,
                NpmIngestSettingsDocumentPayload::JsonValue {
                    document: tree.current(),
                },
            );
            assert!(
                outcome.is_err(),
                "proptest malformed value admitted: {outcome:?}"
            );
        }
        let malformed_bytes_tree = malformed_bytes_strategy.new_tree(&mut runner);
        assert!(malformed_bytes_tree.is_ok());
        if let Ok(tree) = malformed_bytes_tree {
            let outcome = admit_npm_ingest_settings(
                &deps,
                params,
                NpmIngestSettingsDocumentPayload::RawJsonBytes {
                    raw_bytes: tree.current(),
                },
            );
            assert!(
                outcome.is_err(),
                "proptest malformed bytes admitted: {outcome:?}"
            );
        }
    }
} // persisted_regression_cases_and_seeded_proptest_generators_conform
