//! Unit tests for closed-set identifiers and `NpmPackageHostSettings::try_new` in [`super`].

use std::collections::BTreeSet;

use package_host_port::declaration::{
    AliasEvidencePolicy, DistTagsTrustClass, MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
    MIN_PRE_PARSE_REQUEST_CEILING_BYTES, MetadataStorePolicy, PackageHostAuthorityScope,
    PackageHostDeclarationError, PackageHostIdentifier, PackageNamespaceIdentifier,
};

use super::{
    MAX_CALL_DEADLINE_MILLIS, MAX_CONCURRENT_LOOPBACK_REQUESTS, MAX_LOOPBACK_BIND_PORT,
    MIN_CALL_DEADLINE_MILLIS, MIN_CONCURRENT_LOOPBACK_REQUESTS, MIN_LOOPBACK_BIND_PORT,
    NpmPackageHostSettings, NpmPackageHostSettingsConstructorParamsOverrides,
    NpmPackageHostSettingsDomain, NpmPackageHostSettingsError, NpmPackageHostSettingsField,
    NpmPackageHostSettingsSchemaVersion, build_npm_package_host_settings_constructor_params,
};

/// Covers: XA-01, BRANCH-SETTINGS-CLOSED-SET-ORDER
/// Contract: closed-set identifiers in `ALL` match `BTreeSet` iteration order with strictly ascending nonzero `wire_code` values.
/// Arrange: all members of `NpmPackageHostSettingsDomain::ALL`, `NpmPackageHostSettingsSchemaVersion::ALL`, and `NpmPackageHostSettingsField::ALL`.
/// Act: insert each `ALL` slice into a `BTreeSet` and collect wire codes.
/// Assert: each `BTreeSet` yields the exact `ALL` sequence and wire codes are strictly ascending and nonzero.
#[test]
fn closed_set_identifiers_follow_canonical_ord_and_ascending_wire_codes() {
    // Arrange
    let domains = NpmPackageHostSettingsDomain::ALL;
    let versions = NpmPackageHostSettingsSchemaVersion::ALL;
    let fields = NpmPackageHostSettingsField::ALL;

    // Act
    let domain_set: BTreeSet<NpmPackageHostSettingsDomain> = domains.into_iter().collect();
    let version_set: BTreeSet<NpmPackageHostSettingsSchemaVersion> = versions.into_iter().collect();
    let field_set: BTreeSet<NpmPackageHostSettingsField> = fields.into_iter().collect();

    // Assert
    assert_eq!(domain_set.into_iter().collect::<Vec<_>>(), domains);
    assert_eq!(version_set.into_iter().collect::<Vec<_>>(), versions);
    assert_eq!(field_set.into_iter().collect::<Vec<_>>(), fields);
    assert_eq!(
        domains.iter().map(|v| v.wire_code()).collect::<Vec<_>>(),
        vec![1_u8, 2_u8, 3_u8]
    );
    assert_eq!(
        versions.iter().map(|v| v.wire_code()).collect::<Vec<_>>(),
        vec![1_u8]
    );
    assert_eq!(
        fields.iter().map(|v| v.wire_code()).collect::<Vec<_>>(),
        vec![1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8]
    );
} // closed_set_identifiers_follow_canonical_ord_and_ascending_wire_codes

/// Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: every closed-set variant round-trips through `name`/`try_from_name`/`TryFrom<&str>` and `wire_code`/`try_from_wire_code`/`TryFrom<u8>`.
/// Arrange: canonical `(variant, spelling, wire_code)` tables for all three closed identifier enums.
/// Act: query `name`/`wire_code` and admit each spelling and wire code via `try_from_*` and `TryFrom`.
/// Assert: exact spelling, nonzero wire code, and round-trip equality for every variant.
#[test]
fn closed_set_identifiers_admit_all_declared_names_and_wire_codes() {
    // Arrange
    let domain_cases = [
        (NpmPackageHostSettingsDomain::Domain, "domain", 1_u8),
        (
            NpmPackageHostSettingsDomain::SchemaVersion,
            "schema_version",
            2_u8,
        ),
        (NpmPackageHostSettingsDomain::Field, "field", 3_u8),
    ];
    let version_cases = [(NpmPackageHostSettingsSchemaVersion::V1, "v1", 1_u8)];
    let field_cases = [
        (
            NpmPackageHostSettingsField::SchemaVersion,
            "schema_version",
            1_u8,
        ),
        (
            NpmPackageHostSettingsField::LoopbackBindPort,
            "loopback_bind_port",
            2_u8,
        ),
        (
            NpmPackageHostSettingsField::PreParseRequestCeilingBytes,
            "pre_parse_request_ceiling_bytes",
            3_u8,
        ),
        (
            NpmPackageHostSettingsField::CanonicalRegistryHost,
            "canonical_registry_host",
            4_u8,
        ),
        (
            NpmPackageHostSettingsField::AliasEvidencePolicy,
            "alias_evidence_policy",
            5_u8,
        ),
        (
            NpmPackageHostSettingsField::CallDeadlineMillis,
            "call_deadline_millis",
            6_u8,
        ),
        (
            NpmPackageHostSettingsField::MaxConcurrentLoopbackRequests,
            "max_concurrent_loopback_requests",
            7_u8,
        ),
    ];

    // Act
    let domain_results: Vec<_> = domain_cases
        .into_iter()
        .map(|(variant, expected_name, expected_code)| {
            (
                variant,
                expected_name,
                expected_code,
                variant.name(),
                variant.wire_code(),
                NpmPackageHostSettingsDomain::try_from_name(expected_name),
                NpmPackageHostSettingsDomain::try_from(expected_name),
                NpmPackageHostSettingsDomain::try_from_wire_code(expected_code),
                NpmPackageHostSettingsDomain::try_from(expected_code),
            )
        })
        .collect();
    let version_results: Vec<_> = version_cases
        .into_iter()
        .map(|(variant, expected_name, expected_code)| {
            (
                variant,
                expected_name,
                expected_code,
                variant.name(),
                variant.wire_code(),
                NpmPackageHostSettingsSchemaVersion::try_from_name(expected_name),
                NpmPackageHostSettingsSchemaVersion::try_from(expected_name),
                NpmPackageHostSettingsSchemaVersion::try_from_wire_code(expected_code),
                NpmPackageHostSettingsSchemaVersion::try_from(expected_code),
            )
        })
        .collect();
    let field_results: Vec<_> = field_cases
        .into_iter()
        .map(|(variant, expected_name, expected_code)| {
            (
                variant,
                expected_name,
                expected_code,
                variant.name(),
                variant.wire_code(),
                NpmPackageHostSettingsField::try_from_name(expected_name),
                NpmPackageHostSettingsField::try_from(expected_name),
                NpmPackageHostSettingsField::try_from_wire_code(expected_code),
                NpmPackageHostSettingsField::try_from(expected_code),
            )
        })
        .collect();

    // Assert
    for (v, name, code, got_name, got_code, by_name, try_name, by_code, try_code) in domain_results
    {
        assert_eq!(got_name, name);
        assert_eq!(got_code, code);
        assert_eq!(by_name, Ok(v));
        assert_eq!(try_name, Ok(v));
        assert_eq!(by_code, Ok(v));
        assert_eq!(try_code, Ok(v));
    }
    for (v, name, code, got_name, got_code, by_name, try_name, by_code, try_code) in version_results
    {
        assert_eq!(got_name, name);
        assert_eq!(got_code, code);
        assert_eq!(by_name, Ok(v));
        assert_eq!(try_name, Ok(v));
        assert_eq!(by_code, Ok(v));
        assert_eq!(try_code, Ok(v));
    }
    for (v, name, code, got_name, got_code, by_name, try_name, by_code, try_code) in field_results {
        assert_eq!(got_name, name);
        assert_eq!(got_code, code);
        assert_eq!(by_name, Ok(v));
        assert_eq!(try_name, Ok(v));
        assert_eq!(by_code, Ok(v));
        assert_eq!(try_code, Ok(v));
    }
} // closed_set_identifiers_admit_all_declared_names_and_wire_codes

/// Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: unrecognized spellings and reserved `0_u8` or out-of-range wire codes fail closed with typed domain refusals.
/// Arrange: unknown spellings (`"unknown"`, `"v2"`, `"bind_address"`) and invalid wire codes (`0_u8`, `99_u8`).
/// Act: call `try_from_name` and `try_from_wire_code` on each closed identifier enum.
/// Assert: each returns the exact `UnknownIdentifierName` or `UnknownWireCode` error naming the target domain.
#[test]
fn closed_set_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_domain_name = "unknown";
    let bad_version_name = "v2";
    let bad_field_name = "bind_address";

    // Act
    let domain_name_err = NpmPackageHostSettingsDomain::try_from_name(bad_domain_name);
    let version_name_err = NpmPackageHostSettingsSchemaVersion::try_from_name(bad_version_name);
    let field_name_err = NpmPackageHostSettingsField::try_from_name(bad_field_name);
    let domain_zero_err = NpmPackageHostSettingsDomain::try_from_wire_code(0_u8);
    let version_high_err = NpmPackageHostSettingsSchemaVersion::try_from_wire_code(99_u8);
    let field_zero_err = NpmPackageHostSettingsField::try_from_wire_code(0_u8);

    // Assert
    assert_eq!(
        domain_name_err,
        Err(NpmPackageHostSettingsError::UnknownIdentifierName {
            domain: NpmPackageHostSettingsDomain::Domain,
            unrecognized_name: bad_domain_name.to_owned(),
        })
    );
    assert_eq!(
        version_name_err,
        Err(NpmPackageHostSettingsError::UnknownIdentifierName {
            domain: NpmPackageHostSettingsDomain::SchemaVersion,
            unrecognized_name: bad_version_name.to_owned(),
        })
    );
    assert_eq!(
        field_name_err,
        Err(NpmPackageHostSettingsError::UnknownIdentifierName {
            domain: NpmPackageHostSettingsDomain::Field,
            unrecognized_name: bad_field_name.to_owned(),
        })
    );
    assert_eq!(
        domain_zero_err,
        Err(NpmPackageHostSettingsError::UnknownWireCode {
            domain: NpmPackageHostSettingsDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        version_high_err,
        Err(NpmPackageHostSettingsError::UnknownWireCode {
            domain: NpmPackageHostSettingsDomain::SchemaVersion,
            wire_code: 99_u8,
        })
    );
    assert_eq!(
        field_zero_err,
        Err(NpmPackageHostSettingsError::UnknownWireCode {
            domain: NpmPackageHostSettingsDomain::Field,
            wire_code: 0_u8,
        })
    );
} // closed_set_identifiers_refuse_unknown_names_and_wire_codes

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-SETTINGS-TRY-NEW-VALID
/// Contract: `NpmPackageHostSettings::try_new` admits in-bounds fields and exposes fixed non-configurable protocol projections.
/// Arrange: valid constructor params at explicit non-default values via `build_npm_package_host_settings_constructor_params`.
/// Act: invoke `NpmPackageHostSettings::try_new` and query every accessor and fixed projection.
/// Assert: `Ok` settings matches all configured values and fixed npm read-only zero-metadata-store projections.
#[test]
fn settings_try_new_admits_valid_params_and_projects_fixed_posture() {
    // Arrange
    let params = build_npm_package_host_settings_constructor_params(
        NpmPackageHostSettingsConstructorParamsOverrides {
            loopback_bind_port: Some(MIN_LOOPBACK_BIND_PORT),
            pre_parse_request_ceiling_bytes: Some(MIN_PRE_PARSE_REQUEST_CEILING_BYTES),
            canonical_registry_host: Some("https://packages.chaintorrent.org".to_owned()),
            alias_evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
            call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
            max_concurrent_loopback_requests: Some(MAX_CONCURRENT_LOOPBACK_REQUESTS),
            ..NpmPackageHostSettingsConstructorParamsOverrides::default()
        },
    );

    // Act
    let result = NpmPackageHostSettings::try_new(params);

    // Assert
    assert!(result.is_ok());
    if let Ok(settings) = result {
        assert_eq!(
            settings.schema_version(),
            NpmPackageHostSettingsSchemaVersion::V1
        );
        assert_eq!(settings.loopback_bind_port(), MIN_LOOPBACK_BIND_PORT);
        assert_eq!(
            settings.pre_parse_request_ceiling().max_bytes(),
            MIN_PRE_PARSE_REQUEST_CEILING_BYTES
        );
        assert_eq!(
            settings.canonical_registry_host().as_str(),
            "https://packages.chaintorrent.org"
        );
        assert_eq!(
            settings.alias_evidence_policy(),
            AliasEvidencePolicy::SignedStatementOnly
        );
        assert_eq!(settings.call_deadline_millis(), MAX_CALL_DEADLINE_MILLIS);
        assert_eq!(
            settings.max_concurrent_loopback_requests(),
            MAX_CONCURRENT_LOOPBACK_REQUESTS
        );
        assert_eq!(settings.member_identifier(), PackageHostIdentifier::Npm);
        assert_eq!(settings.namespace(), PackageNamespaceIdentifier::Npm);
        assert_eq!(
            settings.authority_scope(),
            PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe
        );
        assert_eq!(
            settings.metadata_store_policy(),
            MetadataStorePolicy::ZeroLocalMetadataStore
        );
        assert_eq!(
            settings.dist_tags_trust(),
            DistTagsTrustClass::BestEffortMutableSourceState
        );
    }
} // settings_try_new_admits_valid_params_and_projects_fixed_posture

/// Covers: XA-01, XA-02, PR-01, PR-09, BRANCH-SETTINGS-TRY-NEW-PORT-OUT-OF-BOUNDS, BRANCH-SETTINGS-TRY-NEW-DEADLINE-OUT-OF-BOUNDS, BRANCH-SETTINGS-TRY-NEW-CONCURRENCY-OUT-OF-BOUNDS, BRANCH-SETTINGS-TRY-NEW-DECLARATION-VALUE-REFUSAL
/// Contract: `NpmPackageHostSettings::try_new` refuses out-of-bounds port, deadline, concurrency, pre-parse ceiling, and non-portable registry hosts.
/// Arrange: constructor params violating each bound in turn via `build_npm_package_host_settings_constructor_params`.
/// Act: call `NpmPackageHostSettings::try_new` on each invalid case.
/// Assert: each call returns the exact expected `NpmPackageHostSettingsError` variant and fields.
#[test]
fn settings_try_new_refuses_out_of_bounds_and_declaration_violations() {
    // Arrange
    let cases = [
        (
            build_npm_package_host_settings_constructor_params(
                NpmPackageHostSettingsConstructorParamsOverrides {
                    loopback_bind_port: Some(0_u16),
                    ..NpmPackageHostSettingsConstructorParamsOverrides::default()
                },
            ),
            NpmPackageHostSettingsError::LoopbackBindPortOutOfBounds {
                attempted_port: 0_u16,
                min_port: MIN_LOOPBACK_BIND_PORT,
                max_port: MAX_LOOPBACK_BIND_PORT,
            },
        ),
        (
            build_npm_package_host_settings_constructor_params(
                NpmPackageHostSettingsConstructorParamsOverrides {
                    loopback_bind_port: Some(1_023_u16),
                    ..NpmPackageHostSettingsConstructorParamsOverrides::default()
                },
            ),
            NpmPackageHostSettingsError::LoopbackBindPortOutOfBounds {
                attempted_port: 1_023_u16,
                min_port: MIN_LOOPBACK_BIND_PORT,
                max_port: MAX_LOOPBACK_BIND_PORT,
            },
        ),
        (
            build_npm_package_host_settings_constructor_params(
                NpmPackageHostSettingsConstructorParamsOverrides {
                    call_deadline_millis: Some(99_u32),
                    ..NpmPackageHostSettingsConstructorParamsOverrides::default()
                },
            ),
            NpmPackageHostSettingsError::CallDeadlineOutOfBounds {
                attempted_millis: 99_u32,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            build_npm_package_host_settings_constructor_params(
                NpmPackageHostSettingsConstructorParamsOverrides {
                    call_deadline_millis: Some(60_001_u32),
                    ..NpmPackageHostSettingsConstructorParamsOverrides::default()
                },
            ),
            NpmPackageHostSettingsError::CallDeadlineOutOfBounds {
                attempted_millis: 60_001_u32,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            build_npm_package_host_settings_constructor_params(
                NpmPackageHostSettingsConstructorParamsOverrides {
                    max_concurrent_loopback_requests: Some(0_u16),
                    ..NpmPackageHostSettingsConstructorParamsOverrides::default()
                },
            ),
            NpmPackageHostSettingsError::MaxConcurrentRequestsOutOfBounds {
                attempted_requests: 0_u16,
                min_requests: MIN_CONCURRENT_LOOPBACK_REQUESTS,
                max_requests: MAX_CONCURRENT_LOOPBACK_REQUESTS,
            },
        ),
        (
            build_npm_package_host_settings_constructor_params(
                NpmPackageHostSettingsConstructorParamsOverrides {
                    max_concurrent_loopback_requests: Some(257_u16),
                    ..NpmPackageHostSettingsConstructorParamsOverrides::default()
                },
            ),
            NpmPackageHostSettingsError::MaxConcurrentRequestsOutOfBounds {
                attempted_requests: 257_u16,
                min_requests: MIN_CONCURRENT_LOOPBACK_REQUESTS,
                max_requests: MAX_CONCURRENT_LOOPBACK_REQUESTS,
            },
        ),
        (
            build_npm_package_host_settings_constructor_params(
                NpmPackageHostSettingsConstructorParamsOverrides {
                    pre_parse_request_ceiling_bytes: Some(128_u32),
                    ..NpmPackageHostSettingsConstructorParamsOverrides::default()
                },
            ),
            NpmPackageHostSettingsError::PackageHostDeclaration(
                PackageHostDeclarationError::PreParseCeilingOutOfBounds {
                    attempted_bytes: 128_u32,
                    min_bytes: MIN_PRE_PARSE_REQUEST_CEILING_BYTES,
                    max_bytes: MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
                },
            ),
        ),
        (
            build_npm_package_host_settings_constructor_params(
                NpmPackageHostSettingsConstructorParamsOverrides {
                    canonical_registry_host: Some("https://localhost".to_owned()),
                    ..NpmPackageHostSettingsConstructorParamsOverrides::default()
                },
            ),
            NpmPackageHostSettingsError::PackageHostDeclaration(
                PackageHostDeclarationError::InvalidCanonicalRegistryHost { byte_length: 17 },
            ),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(params, expected_err)| (NpmPackageHostSettings::try_new(params), expected_err))
        .collect();

    // Assert
    for (actual, expected_err) in results {
        assert_eq!(actual, Err(expected_err));
    }
} // settings_try_new_refuses_out_of_bounds_and_declaration_violations
