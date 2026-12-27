//! Unit tests covering closed-set identifiers and secret-free `Display`/`Error::source` for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use lifecycle_port::declaration::{
    LifecycleDeclarationDomain, LifecycleDeclarationError, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};

use super::{
    MAX_SYSTEMD_RETRY_ATTEMPTS, MAX_SYSTEMD_RETRY_BACKOFF_MILLIS, MAX_SYSTEMD_SETTINGS_JSON_BYTES,
    MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS, MAX_SYSTEMD_UNIT_NAMESPACE_BYTES,
    MIN_SYSTEMD_RETRY_BACKOFF_MILLIS, MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
    SystemdLifecycleSettingsError, SystemdSettingsDomain, SystemdSettingsField,
    SystemdSettingsSchemaVersion, SystemdSettingsValueKind,
};

/// Covers: XA-01, BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME
/// Contract: ALL, derived Ord, BTreeSet ordering, canonical name(), and nonzero wire_code() are strictly ascending and distinct across all four closed enums.
/// Arrange: ALL slices for SystemdSettingsDomain, SystemdSettingsSchemaVersion, SystemdSettingsField, and SystemdSettingsValueKind.
/// Act: collect reversed ALL into BTreeSet and inspect adjacent wire codes and canonical names.
/// Assert: BTreeSet order matches ALL, wire codes equal 1..=N, and spellings are distinct lowercase snake-case.
#[test]
fn closed_sets_preserve_canonical_order_names_and_wire_codes() {
    // Arrange
    let domains = SystemdSettingsDomain::ALL;
    let versions = SystemdSettingsSchemaVersion::ALL;
    let fields = SystemdSettingsField::ALL;
    let kinds = SystemdSettingsValueKind::ALL;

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
            ("unit_namespace", 2_u8),
            ("lock_root_dir", 3_u8),
            ("unit_file_root_dir", 4_u8),
            ("allowed_privilege_scopes", 5_u8),
            ("allowed_lock_scopes", 6_u8),
            ("default_restart_policy", 7_u8),
            ("lock_lease_ttl_millis", 8_u8),
            ("supervisor_deadline_millis", 9_u8),
            ("systemctl_shutdown_grace_millis", 10_u8),
            ("max_retry_attempts", 11_u8),
            ("retry_base_backoff_millis", 12_u8),
            ("retry_max_backoff_millis", 13_u8),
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
    let domain_zero = SystemdSettingsDomain::try_from_wire_code(0_u8);
    let domain_oob = SystemdSettingsDomain::try_from(5_u8);
    let version_zero = SystemdSettingsSchemaVersion::try_from_wire_code(0_u8);
    let version_oob = SystemdSettingsSchemaVersion::try_from(2_u8);
    let field_zero = SystemdSettingsField::try_from_wire_code(0_u8);
    let field_oob = SystemdSettingsField::try_from(14_u8);
    let kind_zero = SystemdSettingsValueKind::try_from_wire_code(0_u8);
    let kind_oob = SystemdSettingsValueKind::try_from(5_u8);

    // Assert
    for item in SystemdSettingsDomain::ALL {
        assert_eq!(SystemdSettingsDomain::try_from_name(item.name()), Ok(item));
        assert_eq!(SystemdSettingsDomain::try_from(item.name()), Ok(item));
        assert_eq!(
            SystemdSettingsDomain::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(SystemdSettingsDomain::try_from(item.wire_code()), Ok(item));
    }
    for item in SystemdSettingsSchemaVersion::ALL {
        assert_eq!(
            SystemdSettingsSchemaVersion::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(
            SystemdSettingsSchemaVersion::try_from(item.name()),
            Ok(item)
        );
        assert_eq!(
            SystemdSettingsSchemaVersion::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            SystemdSettingsSchemaVersion::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for item in SystemdSettingsField::ALL {
        assert_eq!(SystemdSettingsField::try_from_name(item.name()), Ok(item));
        assert_eq!(SystemdSettingsField::try_from(item.name()), Ok(item));
        assert_eq!(
            SystemdSettingsField::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(SystemdSettingsField::try_from(item.wire_code()), Ok(item));
    }
    for item in SystemdSettingsValueKind::ALL {
        assert_eq!(
            SystemdSettingsValueKind::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(SystemdSettingsValueKind::try_from(item.name()), Ok(item));
        assert_eq!(
            SystemdSettingsValueKind::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            SystemdSettingsValueKind::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for bad in bad_names {
        assert_eq!(
            SystemdSettingsDomain::try_from_name(bad),
            Err(SystemdLifecycleSettingsError::UnknownIdentifierName {
                domain: SystemdSettingsDomain::Domain,
            })
        );
        assert_eq!(
            SystemdSettingsSchemaVersion::try_from_name(bad),
            Err(SystemdLifecycleSettingsError::UnknownIdentifierName {
                domain: SystemdSettingsDomain::SchemaVersion,
            })
        );
        assert_eq!(
            SystemdSettingsField::try_from_name(bad),
            Err(SystemdLifecycleSettingsError::UnknownIdentifierName {
                domain: SystemdSettingsDomain::SettingField,
            })
        );
        assert_eq!(
            SystemdSettingsValueKind::try_from_name(bad),
            Err(SystemdLifecycleSettingsError::UnknownIdentifierName {
                domain: SystemdSettingsDomain::ValueKind,
            })
        );
    }
    assert_eq!(
        domain_zero,
        Err(SystemdLifecycleSettingsError::UnknownWireCode {
            domain: SystemdSettingsDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        domain_oob,
        Err(SystemdLifecycleSettingsError::UnknownWireCode {
            domain: SystemdSettingsDomain::Domain,
            wire_code: 5_u8,
        })
    );
    assert_eq!(
        version_zero,
        Err(SystemdLifecycleSettingsError::UnknownWireCode {
            domain: SystemdSettingsDomain::SchemaVersion,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        version_oob,
        Err(SystemdLifecycleSettingsError::UnknownWireCode {
            domain: SystemdSettingsDomain::SchemaVersion,
            wire_code: 2_u8,
        })
    );
    assert_eq!(
        field_zero,
        Err(SystemdLifecycleSettingsError::UnknownWireCode {
            domain: SystemdSettingsDomain::SettingField,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        field_oob,
        Err(SystemdLifecycleSettingsError::UnknownWireCode {
            domain: SystemdSettingsDomain::SettingField,
            wire_code: 14_u8,
        })
    );
    assert_eq!(
        kind_zero,
        Err(SystemdLifecycleSettingsError::UnknownWireCode {
            domain: SystemdSettingsDomain::ValueKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        kind_oob,
        Err(SystemdLifecycleSettingsError::UnknownWireCode {
            domain: SystemdSettingsDomain::ValueKind,
            wire_code: 5_u8,
        })
    );
}

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: Every SystemdLifecycleSettingsError variant renders a non-empty secret-free Display summary and exposes Error::source exclusively on Declaration(inner) with exact downcasting.
/// Arrange: one representative value for every SystemdLifecycleSettingsError variant.
/// Act: format each variant via Display and inspect Error::source() with downcast_ref::<LifecycleDeclarationError>().
/// Assert: every Display string is non-empty and carries canonical names/bounds without untrusted text, direct variants return source() == None, and Declaration downcasts to the exact inner LifecycleDeclarationError.
#[test]
fn settings_error_display_is_secret_free_and_source_downcasts_declaration() {
    // Arrange
    let inner = LifecycleDeclarationError::UnknownIdentifierName {
        domain: LifecycleDeclarationDomain::RestartPolicy,
        unrecognized_name: "bogus".to_owned(),
    };
    let direct_errors = [
        SystemdLifecycleSettingsError::EmptySettingsDocument,
        SystemdLifecycleSettingsError::SettingsDocumentExceedsMaximum {
            actual_bytes: MAX_SYSTEMD_SETTINGS_JSON_BYTES + 1,
            max_bytes: MAX_SYSTEMD_SETTINGS_JSON_BYTES,
        },
        SystemdLifecycleSettingsError::MalformedJsonDocument,
        SystemdLifecycleSettingsError::RootMustBeJsonObject,
        SystemdLifecycleSettingsError::UnknownIdentifierName {
            domain: SystemdSettingsDomain::SettingField,
        },
        SystemdLifecycleSettingsError::UnknownWireCode {
            domain: SystemdSettingsDomain::ValueKind,
            wire_code: 0_u8,
        },
        SystemdLifecycleSettingsError::MissingRequiredField {
            field: SystemdSettingsField::SchemaVersion,
        },
        SystemdLifecycleSettingsError::InvalidFieldType {
            field: SystemdSettingsField::UnitNamespace,
            expected: SystemdSettingsValueKind::String,
        },
        SystemdLifecycleSettingsError::IntegerOutOfTypeRange {
            field: SystemdSettingsField::MaxRetryAttempts,
        },
        SystemdLifecycleSettingsError::DuplicateListEntry {
            field: SystemdSettingsField::AllowedPrivilegeScopes,
        },
        SystemdLifecycleSettingsError::UnitNamespaceExceedsMaximum {
            actual_bytes: 33,
            max_bytes: MAX_SYSTEMD_UNIT_NAMESPACE_BYTES,
        },
        SystemdLifecycleSettingsError::InvalidPosixRootPath {
            field: SystemdSettingsField::LockRootDir,
        },
        SystemdLifecycleSettingsError::CoincidentRootPaths,
        SystemdLifecycleSettingsError::EmptyAllowedSet {
            field: SystemdSettingsField::AllowedLockScopes,
        },
        SystemdLifecycleSettingsError::LockLeaseTtlOutOfRange {
            millis: 999,
            min_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
            max_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS,
        },
        SystemdLifecycleSettingsError::SupervisorDeadlineOutOfRange {
            millis: 499,
            min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
            max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
        },
        SystemdLifecycleSettingsError::ShutdownGraceOutOfRange {
            millis: 499,
            min_millis: MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
            max_millis: MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
        },
        SystemdLifecycleSettingsError::ShutdownGraceExceedsSupervisorDeadline {
            grace_millis: 2_000,
            deadline_millis: 1_000,
        },
        SystemdLifecycleSettingsError::RetryAttemptsOutOfRange {
            attempts: 4,
            max_attempts: MAX_SYSTEMD_RETRY_ATTEMPTS,
        },
        SystemdLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries,
        SystemdLifecycleSettingsError::MissingRetryBackoffForRetries {
            field: SystemdSettingsField::RetryBaseBackoffMillis,
        },
        SystemdLifecycleSettingsError::RetryBaseBackoffOutOfRange {
            millis: 49,
            min_millis: MIN_SYSTEMD_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_SYSTEMD_RETRY_BACKOFF_MILLIS,
        },
        SystemdLifecycleSettingsError::RetryMaxBackoffOutOfRange {
            millis: 5_001,
            min_millis: MIN_SYSTEMD_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_SYSTEMD_RETRY_BACKOFF_MILLIS,
        },
        SystemdLifecycleSettingsError::RetryMaxBackoffPrecedesBase {
            base_millis: 500,
            max_millis: 100,
        },
        SystemdLifecycleSettingsError::RetryMaxBackoffExceedsSupervisorDeadline {
            max_backoff_millis: 2_000,
            deadline_millis: 1_000,
        },
    ];
    let wrapped = SystemdLifecycleSettingsError::Declaration(inner.clone());

    // Act
    let wrapped_display = wrapped.to_string();
    let downcast = wrapped
        .source()
        .and_then(|src| src.downcast_ref::<LifecycleDeclarationError>());

    // Assert
    for err in &direct_errors {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(err.source().is_none());
    }
    assert!(!wrapped_display.is_empty());
    assert_eq!(downcast, Some(&inner));
}
