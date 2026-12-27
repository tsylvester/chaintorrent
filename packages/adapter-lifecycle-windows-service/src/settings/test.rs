//! Unit tests covering closed-set identifiers and secret-free `Display`/`Error::source` for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use lifecycle_port::declaration::{
    LifecycleDeclarationDomain, LifecycleDeclarationError, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};

use super::{
    MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES, MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS, MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES,
    MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS, MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
    MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS, WindowsServiceLifecycleSettingsError,
    WindowsServiceSettingsDomain, WindowsServiceSettingsField, WindowsServiceSettingsSchemaVersion,
    WindowsServiceSettingsValueKind,
};

/// Covers: XA-01, BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME
/// Contract: ALL, derived Ord, BTreeSet ordering, canonical name(), and nonzero wire_code() are strictly ascending and distinct across all four closed enums.
/// Arrange: ALL slices for WindowsServiceSettingsDomain, WindowsServiceSettingsSchemaVersion, WindowsServiceSettingsField, and WindowsServiceSettingsValueKind.
/// Act: collect reversed ALL into BTreeSet and inspect wire codes and canonical names.
/// Assert: BTreeSet order matches ALL, wire codes equal 1..=N, and spellings are distinct lowercase snake-case.
#[test]
fn closed_sets_preserve_canonical_order_names_and_wire_codes() {
    // Arrange
    let domains = WindowsServiceSettingsDomain::ALL;
    let versions = WindowsServiceSettingsSchemaVersion::ALL;
    let fields = WindowsServiceSettingsField::ALL;
    let kinds = WindowsServiceSettingsValueKind::ALL;

    // Act
    let domain_set: Vec<_> = domains
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let version_set: Vec<_> = versions
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let field_set: Vec<_> = fields
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let kind_set: Vec<_> = kinds
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domain_set, domains);
    assert_eq!(version_set, versions);
    assert_eq!(field_set, fields);
    assert_eq!(kind_set, kinds);
    assert_eq!(
        domains.map(|v| (v.name(), v.wire_code())),
        [
            ("domain", 1_u8),
            ("schema_version", 2_u8),
            ("setting_field", 3_u8),
            ("value_kind", 4_u8),
        ]
    );
    assert_eq!(versions.map(|v| (v.name(), v.wire_code())), [("v1", 1_u8)]);
    assert_eq!(
        fields.map(|v| (v.name(), v.wire_code())),
        [
            ("schema_version", 1_u8),
            ("service_name_prefix", 2_u8),
            ("lock_root_dir", 3_u8),
            ("allowed_lock_scopes", 4_u8),
            ("default_restart_policy", 5_u8),
            ("lock_lease_ttl_millis", 6_u8),
            ("supervisor_deadline_millis", 7_u8),
            ("scm_shutdown_grace_millis", 8_u8),
            ("max_retry_attempts", 9_u8),
            ("retry_base_backoff_millis", 10_u8),
            ("retry_max_backoff_millis", 11_u8),
        ]
    );
    assert_eq!(
        kinds.map(|v| (v.name(), v.wire_code())),
        [
            ("object", 1_u8),
            ("string", 2_u8),
            ("unsigned_integer", 3_u8),
            ("string_array", 4_u8),
        ]
    );
}

/// Covers: XA-01, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-WIRE-CODE-ADMIT-KNOWN, BRANCH-WIRE-CODE-REFUSE-UNKNOWN
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every declared variant and refuse unknown names and zero/out-of-range wire codes fail-closed.
/// Arrange: every declared variant across all four closed enums plus invalid spellings and reserved/out-of-range wire codes.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on known and unknown inputs.
/// Assert: known inputs round-trip to Ok(variant) and unknown inputs yield exact typed UnknownIdentifierName / UnknownWireCode errors.
#[test]
fn closed_sets_admit_known_and_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_names = ["", "V1", " v1", "v1 ", "unknown_token"];

    // Act
    let domain_zero = WindowsServiceSettingsDomain::try_from_wire_code(0_u8);
    let domain_oob = WindowsServiceSettingsDomain::try_from(5_u8);
    let version_zero = WindowsServiceSettingsSchemaVersion::try_from_wire_code(0_u8);
    let version_oob = WindowsServiceSettingsSchemaVersion::try_from(2_u8);
    let field_zero = WindowsServiceSettingsField::try_from_wire_code(0_u8);
    let field_oob = WindowsServiceSettingsField::try_from(12_u8);
    let kind_zero = WindowsServiceSettingsValueKind::try_from_wire_code(0_u8);
    let kind_oob = WindowsServiceSettingsValueKind::try_from(5_u8);

    // Assert
    for item in WindowsServiceSettingsDomain::ALL {
        assert_eq!(
            WindowsServiceSettingsDomain::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            WindowsServiceSettingsDomain::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            WindowsServiceSettingsDomain::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            WindowsServiceSettingsDomain::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for item in WindowsServiceSettingsSchemaVersion::ALL {
        assert_eq!(
            WindowsServiceSettingsSchemaVersion::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            WindowsServiceSettingsSchemaVersion::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            WindowsServiceSettingsSchemaVersion::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            WindowsServiceSettingsSchemaVersion::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for item in WindowsServiceSettingsField::ALL {
        assert_eq!(
            WindowsServiceSettingsField::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(WindowsServiceSettingsField::try_from(item.name()), Ok(item));
        assert_eq!(
            WindowsServiceSettingsField::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            WindowsServiceSettingsField::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for item in WindowsServiceSettingsValueKind::ALL {
        assert_eq!(
            WindowsServiceSettingsValueKind::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            WindowsServiceSettingsValueKind::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            WindowsServiceSettingsValueKind::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            WindowsServiceSettingsValueKind::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for bad in bad_names {
        assert_eq!(
            WindowsServiceSettingsDomain::try_from_name(bad),
            Err(
                WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
                    domain: WindowsServiceSettingsDomain::Domain,
                }
            )
        );
        assert_eq!(
            WindowsServiceSettingsSchemaVersion::try_from_name(bad),
            Err(
                WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
                    domain: WindowsServiceSettingsDomain::SchemaVersion,
                }
            )
        );
        assert_eq!(
            WindowsServiceSettingsField::try_from_name(bad),
            Err(
                WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
                    domain: WindowsServiceSettingsDomain::SettingField,
                }
            )
        );
        assert_eq!(
            WindowsServiceSettingsValueKind::try_from_name(bad),
            Err(
                WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
                    domain: WindowsServiceSettingsDomain::ValueKind,
                }
            )
        );
    }
    assert_eq!(
        domain_zero,
        Err(WindowsServiceLifecycleSettingsError::UnknownWireCode {
            domain: WindowsServiceSettingsDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_oob,
        Err(WindowsServiceLifecycleSettingsError::UnknownWireCode {
            domain: WindowsServiceSettingsDomain::Domain,
            wire_code: 5_u8,
        })
    );
    assert_eq!(
        version_zero,
        Err(WindowsServiceLifecycleSettingsError::UnknownWireCode {
            domain: WindowsServiceSettingsDomain::SchemaVersion,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        version_oob,
        Err(WindowsServiceLifecycleSettingsError::UnknownWireCode {
            domain: WindowsServiceSettingsDomain::SchemaVersion,
            wire_code: 2_u8,
        })
    );
    assert_eq!(
        field_zero,
        Err(WindowsServiceLifecycleSettingsError::UnknownWireCode {
            domain: WindowsServiceSettingsDomain::SettingField,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        field_oob,
        Err(WindowsServiceLifecycleSettingsError::UnknownWireCode {
            domain: WindowsServiceSettingsDomain::SettingField,
            wire_code: 12_u8,
        })
    );
    assert_eq!(
        kind_zero,
        Err(WindowsServiceLifecycleSettingsError::UnknownWireCode {
            domain: WindowsServiceSettingsDomain::ValueKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        kind_oob,
        Err(WindowsServiceLifecycleSettingsError::UnknownWireCode {
            domain: WindowsServiceSettingsDomain::ValueKind,
            wire_code: 5_u8,
        })
    );
}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: every WindowsServiceLifecycleSettingsError variant formats a non-empty secret-free Display summary and exposes Error::source iff it wraps Declaration(LifecycleDeclarationError).
/// Arrange: one sample of every WindowsServiceLifecycleSettingsError variant including Declaration(inner).
/// Act: render Display via to_string() and inspect std::error::Error::source() with downcast_ref::<LifecycleDeclarationError>().
/// Assert: every Display string is non-empty, Declaration preserves inner source unchanged, and all direct variants return source() == None.
#[test]
fn settings_error_display_and_source_cover_every_variant() {
    // Arrange
    let inner = LifecycleDeclarationError::UnknownIdentifierName {
        domain: LifecycleDeclarationDomain::RestartPolicy,
        unrecognized_name: "bogus".to_owned(),
    };
    let direct_variants = [
        WindowsServiceLifecycleSettingsError::EmptySettingsDocument,
        WindowsServiceLifecycleSettingsError::SettingsDocumentExceedsMaximum {
            actual_bytes: MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES + 1,
            max_bytes: MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES,
        },
        WindowsServiceLifecycleSettingsError::MalformedJsonDocument,
        WindowsServiceLifecycleSettingsError::RootMustBeJsonObject,
        WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
            domain: WindowsServiceSettingsDomain::SettingField,
        },
        WindowsServiceLifecycleSettingsError::UnknownWireCode {
            domain: WindowsServiceSettingsDomain::ValueKind,
            wire_code: 0_u8,
        },
        WindowsServiceLifecycleSettingsError::MissingRequiredField {
            field: WindowsServiceSettingsField::SchemaVersion,
        },
        WindowsServiceLifecycleSettingsError::InvalidFieldType {
            field: WindowsServiceSettingsField::LockRootDir,
            expected: WindowsServiceSettingsValueKind::String,
        },
        WindowsServiceLifecycleSettingsError::IntegerOutOfTypeRange {
            field: WindowsServiceSettingsField::MaxRetryAttempts,
        },
        WindowsServiceLifecycleSettingsError::DuplicateListEntry {
            field: WindowsServiceSettingsField::AllowedLockScopes,
        },
        WindowsServiceLifecycleSettingsError::ServiceNamePrefixExceedsMaximum {
            actual_bytes: 33,
            max_bytes: MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES,
        },
        WindowsServiceLifecycleSettingsError::InvalidWindowsLockRootPath,
        WindowsServiceLifecycleSettingsError::EmptyAllowedLockScopes,
        WindowsServiceLifecycleSettingsError::LockLeaseTtlOutOfRange {
            millis: 1,
            min_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
            max_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS,
        },
        WindowsServiceLifecycleSettingsError::SupervisorDeadlineOutOfRange {
            millis: 1,
            min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
            max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
        },
        WindowsServiceLifecycleSettingsError::ShutdownGraceOutOfRange {
            millis: 1,
            min_millis: MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
            max_millis: MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
        },
        WindowsServiceLifecycleSettingsError::ShutdownGraceExceedsSupervisorDeadline {
            grace_millis: 2_000,
            deadline_millis: 1_000,
        },
        WindowsServiceLifecycleSettingsError::RetryAttemptsOutOfRange {
            attempts: 4,
            max_attempts: MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS,
        },
        WindowsServiceLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries,
        WindowsServiceLifecycleSettingsError::MissingRetryBackoffForRetries {
            field: WindowsServiceSettingsField::RetryBaseBackoffMillis,
        },
        WindowsServiceLifecycleSettingsError::RetryBaseBackoffOutOfRange {
            millis: 1,
            min_millis: MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
        },
        WindowsServiceLifecycleSettingsError::RetryMaxBackoffOutOfRange {
            millis: 9_999,
            min_millis: MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS,
        },
        WindowsServiceLifecycleSettingsError::RetryMaxBackoffPrecedesBase {
            base_millis: 500,
            max_millis: 100,
        },
        WindowsServiceLifecycleSettingsError::RetryMaxBackoffExceedsSupervisorDeadline {
            max_backoff_millis: 2_000,
            deadline_millis: 1_000,
        },
    ];
    let wrapped = WindowsServiceLifecycleSettingsError::Declaration(inner.clone());

    // Act
    let direct_rendered: Vec<(String, bool)> = direct_variants
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();
    let wrapped_rendered = wrapped.to_string();
    let recovered = wrapped
        .source()
        .and_then(|src| src.downcast_ref::<LifecycleDeclarationError>());

    // Assert
    for (rendered, no_source) in direct_rendered {
        assert!(!rendered.is_empty());
        assert!(no_source);
    }
    assert!(!wrapped_rendered.is_empty());
    assert_eq!(recovered, Some(&inner));
}
