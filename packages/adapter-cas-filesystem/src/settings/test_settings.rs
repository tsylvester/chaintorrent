//! Unit tests for `FilesystemCasSettings` invariants/defaults and `FilesystemCasSettingsError` `Display`/`Error::source`.

use std::error::Error;
use std::num::NonZeroU64;

use cas_port::declaration::{
    CasCiphertextIsolationForm, CasDeclarationDomain, CasDeclarationError,
    CasEvictionFormDescriptor, CasHitAccessBoundaryForm, CasIdentifier, CasNonZeroQuotaBytesParams,
    CasQuotaBytes, CasQuotaFormDescriptor, CasSymlinkPolicyForm, CasTarballByteLimit,
    CasTarballLimitPresetParams,
};
use proptest::prelude::{ProptestConfig, proptest};

use super::{
    DEFAULT_CAS_CALL_DEADLINE_MILLIS, DEFAULT_CAS_EVICTION_FORM,
    DEFAULT_CAS_MAX_CONCURRENT_COMMITS, DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
    DEFAULT_CAS_QUOTA_FORM, DEFAULT_CAS_STAGING_SUBDIR_NAME, DEFAULT_CAS_TARBALL_LIMIT_PRESET,
    FILESYSTEM_CAS_SETTINGS_REGRESSION_CASES, FilesystemCasDefaultsForRootParamsOverrides,
    FilesystemCasJsonBytesAdmissionParamsOverrides, FilesystemCasJsonExpectedType,
    FilesystemCasJsonValueAdmissionParamsOverrides, FilesystemCasPathRejectionReason,
    FilesystemCasRootPathOverrides, FilesystemCasSettings, FilesystemCasSettingsError,
    FilesystemCasSettingsField, FilesystemCasSettingsParamsOverrides,
    admit_filesystem_cas_settings_json_bytes, admit_filesystem_cas_settings_value,
    build_filesystem_cas_defaults_for_root_params,
    build_filesystem_cas_json_bytes_admission_params,
    build_filesystem_cas_json_value_admission_params, build_filesystem_cas_root_path,
    build_filesystem_cas_settings_params, malformed_filesystem_cas_settings_json_bytes_strategy,
    malformed_filesystem_cas_settings_value_strategy,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: PR-04, PR-05, PR-06, BRANCH-SETTINGS-REJECT-QUOTA-BELOW-TARBALL-CEILING, BRANCH-SETTINGS-TRY-NEW-VALID, BRANCH-SETTINGS-WITH-DEFAULTS-FOR-ROOT
/// Contract: `FilesystemCasSettings::try_new` refuses bounded quotas below `max_tarball_byte_limit`, admits coherent bounded/unbounded settings, and `with_defaults_for_root` populates all declared defaults and fixed policy invariants.
/// Arrange: bounded quota below tarball ceiling, bounded quota equal to tarball ceiling, and a validated root path for defaults.
/// Act: invoke `FilesystemCasSettings::try_new` on both parameter sets and `FilesystemCasSettings::with_defaults_for_root`.
/// Assert: below-ceiling quota returns `BoundedQuotaBelowTarballCeiling`, equal-ceiling succeeds with expected accessors and fixed invariants, and `with_defaults_for_root` matches all declared defaults.
#[test]
fn settings_enforces_quota_vs_tarball_ceiling_and_defaults() {
    // Arrange
    let tarball_limit = CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
        preset: DEFAULT_CAS_TARBALL_LIMIT_PRESET,
    });
    let small_quota = CasQuotaBytes::from_non_zero(CasNonZeroQuotaBytesParams {
        max_retained_bytes: NonZeroU64::MIN,
    });
    let equal_quota = NonZeroU64::new(tarball_limit.get()).map(|nz| {
        CasQuotaBytes::from_non_zero(CasNonZeroQuotaBytesParams {
            max_retained_bytes: nz,
        })
    });
    assert!(equal_quota.is_some());
    let Some(equal_quota) = equal_quota else {
        return;
    };

    let bad_params = build_filesystem_cas_settings_params(FilesystemCasSettingsParamsOverrides {
        quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: small_quota,
        }),
        max_tarball_byte_limit: Some(tarball_limit),
        ..Default::default()
    });
    let good_params = build_filesystem_cas_settings_params(FilesystemCasSettingsParamsOverrides {
        quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: equal_quota,
        }),
        eviction_form: Some(CasEvictionFormDescriptor::RefuseOnQuotaExceeded),
        max_tarball_byte_limit: Some(tarball_limit),
        ..Default::default()
    });
    let custom_root = build_filesystem_cas_root_path(FilesystemCasRootPathOverrides {
        raw: Some("/srv/chaintorrent/cas".to_owned()),
    });
    let defaults_params = build_filesystem_cas_defaults_for_root_params(
        FilesystemCasDefaultsForRootParamsOverrides {
            cas_root_path: Some(custom_root.clone()),
        },
    );

    // Act
    let bad_result = FilesystemCasSettings::try_new(bad_params);
    let good_result = FilesystemCasSettings::try_new(good_params);
    let defaulted = FilesystemCasSettings::with_defaults_for_root(defaults_params);

    // Assert
    assert_eq!(
        bad_result,
        Err(
            FilesystemCasSettingsError::BoundedQuotaBelowTarballCeiling {
                quota_bytes: 1,
                max_tarball_bytes: tarball_limit.get(),
            }
        )
    );
    assert!(good_result.is_ok());
    if let Ok(settings) = good_result {
        assert_eq!(
            settings.quota_form(),
            CasQuotaFormDescriptor::BoundedBytes {
                max_retained_bytes: equal_quota,
            }
        );
        assert_eq!(
            settings.eviction_form(),
            CasEvictionFormDescriptor::RefuseOnQuotaExceeded
        );
        assert_eq!(settings.max_tarball_byte_limit(), tarball_limit);
        assert_eq!(settings.member_identifier(), CasIdentifier::Filesystem);
        assert_eq!(
            settings.symlink_policy(),
            CasSymlinkPolicyForm::ZeroSymlinks
        );
        assert_eq!(
            settings.ciphertext_isolation(),
            CasCiphertextIsolationForm::IndependentFromSeedHostObligations
        );
        assert_eq!(
            settings.hit_access_boundary(),
            CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
        );
    }
    assert_eq!(defaulted.cas_root_path(), &custom_root);
    assert_eq!(
        defaulted.staging_subdir().as_str(),
        DEFAULT_CAS_STAGING_SUBDIR_NAME
    );
    assert_eq!(defaulted.quota_form(), DEFAULT_CAS_QUOTA_FORM);
    assert_eq!(defaulted.eviction_form(), DEFAULT_CAS_EVICTION_FORM);
    assert_eq!(defaulted.max_tarball_byte_limit(), tarball_limit);
    assert_eq!(
        defaulted.call_deadline().as_millis(),
        DEFAULT_CAS_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        defaulted.concurrency_limit().get(),
        DEFAULT_CAS_MAX_CONCURRENT_COMMITS
    );
    assert_eq!(
        defaulted.pin_cardinality_limit().get(),
        DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT
    );
}

/// Covers: XA-01, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: every `FilesystemCasSettingsError` variant formats a non-empty secret-free diagnostic via `Display`, is `Send + Sync + 'static`, and exposes `Some(CasDeclarationError)` on `Declaration` and `None` on all local variants via `Error::source`.
/// Arrange: all sixteen `FilesystemCasSettingsError` variants.
/// Act: format each variant via `to_string()` and inspect `Error::source()`.
/// Assert: every formatted message is non-empty, `Declaration` downcasts to its inner `CasDeclarationError`, every local variant has `source().is_none()`, and `FilesystemCasSettingsError` satisfies `Send + Sync + 'static`.
#[test]
fn settings_error_display_and_source_cover_all_variants() {
    // Arrange
    assert_send_sync_static::<FilesystemCasSettingsError>();
    let inner_decl = CasDeclarationError::UnknownBoundarySpelling {
        domain: CasDeclarationDomain::QuotaMode,
    };
    let variants = [
        FilesystemCasSettingsError::RawJsonExceedsCeiling {
            actual_bytes: 20_000,
            max_bytes: 16_384,
        },
        FilesystemCasSettingsError::MalformedJsonSyntax,
        FilesystemCasSettingsError::JsonDepthExceedsCeiling { max_depth: 4 },
        FilesystemCasSettingsError::UnexpectedJsonType {
            field: None,
            expected: FilesystemCasJsonExpectedType::Object,
        },
        FilesystemCasSettingsError::UnexpectedJsonType {
            field: Some(FilesystemCasSettingsField::CasRootPath),
            expected: FilesystemCasJsonExpectedType::String,
        },
        FilesystemCasSettingsError::UnknownSettingsKey,
        FilesystemCasSettingsError::MissingRequiredField {
            field: FilesystemCasSettingsField::SchemaVersion,
        },
        FilesystemCasSettingsError::UnsupportedSchemaVersion {
            declared_version: 2,
            supported_version: 1,
        },
        FilesystemCasSettingsError::InvalidPath {
            field: FilesystemCasSettingsField::CasRootPath,
            reason: FilesystemCasPathRejectionReason::NotAbsolute,
        },
        FilesystemCasSettingsError::Declaration(inner_decl),
        FilesystemCasSettingsError::UnexpectedMaxRetainedBytesForUnboundedQuota,
        FilesystemCasSettingsError::MissingMaxRetainedBytesForBoundedQuota,
        FilesystemCasSettingsError::BoundedQuotaBelowTarballCeiling {
            quota_bytes: 1024,
            max_tarball_bytes: 2048,
        },
        FilesystemCasSettingsError::CallDeadlineOutOfBounds {
            declared_millis: 50,
            min_millis: 100,
            max_millis: 300_000,
        },
        FilesystemCasSettingsError::ConcurrencyLimitOutOfBounds {
            declared_limit: 0,
            min_limit: 1,
            max_limit: 64,
        },
        FilesystemCasSettingsError::PinCardinalityLimitOutOfBounds {
            declared_limit: 0,
            min_limit: 1,
            max_limit: 65_536,
        },
        FilesystemCasSettingsError::NonCompliantPolicyOverride {
            field: FilesystemCasSettingsField::SymlinkPolicy,
        },
    ];

    for variant in variants {
        // Act
        let formatted = variant.to_string();
        let source = variant.source();

        // Assert
        assert!(!formatted.is_empty());
        if let FilesystemCasSettingsError::Declaration(expected) = variant {
            let recovered = source
                .and_then(|err| err.downcast_ref::<CasDeclarationError>())
                .copied();
            assert_eq!(recovered, Some(expected));
        } else {
            assert!(source.is_none());
        }
    }
}

/// Covers: XA-01, PR-04, PR-05, PR-06, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
/// Contract: every persisted regression fixture in `FILESYSTEM_CAS_SETTINGS_REGRESSION_CASES` is refused by `admit_filesystem_cas_settings_json_bytes` with a non-empty `Display` diagnostic.
/// Arrange: the persisted `FILESYSTEM_CAS_SETTINGS_REGRESSION_CASES` slice.
/// Act: replay each fixture through `admit_filesystem_cas_settings_json_bytes`.
/// Assert: every fixture returns `Err(err)` with `!err.to_string().is_empty()`.
#[test]
fn persisted_regression_cases_are_all_refused() {
    // Arrange
    let cases = FILESYSTEM_CAS_SETTINGS_REGRESSION_CASES;

    for raw_json in cases {
        // Act
        let result = admit_filesystem_cas_settings_json_bytes(
            build_filesystem_cas_json_bytes_admission_params(
                raw_json,
                FilesystemCasJsonBytesAdmissionParamsOverrides::default(),
            ),
        );

        // Assert
        assert!(result.is_err());
        if let Err(err) = result {
            assert!(!err.to_string().is_empty());
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

    /// Covers: XA-01, PR-04, PR-05, PR-06, BRANCH-ADMIT-VALUE-REJECT-DOMAIN-OR-BOUNDS
    /// Contract: every malformed JSON value produced by `malformed_filesystem_cas_settings_value_strategy` is refused by `admit_filesystem_cas_settings_value`.
    /// Arrange: a generated malformed `serde_json::Value`.
    /// Act: call `admit_filesystem_cas_settings_value`.
    /// Assert: admission returns `Err` with a non-empty `Display` diagnostic.
    #[test]
    fn malformed_value_strategy_always_refuses(doc in malformed_filesystem_cas_settings_value_strategy()) {
        // Arrange
        let params = build_filesystem_cas_json_value_admission_params(
            &doc,
            FilesystemCasJsonValueAdmissionParamsOverrides::default(),
        );

        // Act
        let result = admit_filesystem_cas_settings_value(params);

        // Assert
        assert!(result.is_err());
        if let Err(err) = result {
            assert!(!err.to_string().is_empty());
        }
    }

    /// Covers: XA-01, PR-04, PR-05, PR-06, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
    /// Contract: every malformed raw byte buffer produced by `malformed_filesystem_cas_settings_json_bytes_strategy` is refused by `admit_filesystem_cas_settings_json_bytes`.
    /// Arrange: a generated malformed byte vector.
    /// Act: call `admit_filesystem_cas_settings_json_bytes`.
    /// Assert: admission returns `Err` with a non-empty `Display` diagnostic.
    #[test]
    fn malformed_bytes_strategy_always_refuses(raw in malformed_filesystem_cas_settings_json_bytes_strategy()) {
        // Arrange
        let params = build_filesystem_cas_json_bytes_admission_params(
            &raw,
            FilesystemCasJsonBytesAdmissionParamsOverrides::default(),
        );

        // Act
        let result = admit_filesystem_cas_settings_json_bytes(params);

        // Assert
        assert!(result.is_err());
        if let Err(err) = result {
            assert!(!err.to_string().is_empty());
        }
    }
}
