//! Unit tests for closed wire-coded settings identifiers and privilege-scope admission mapping in [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{LifecyclePrivilegeScope, LifecyclePrivilegeScopeAdmission};

use super::{
    LaunchdDomainTarget, LaunchdRetryBackoffMode, LaunchdSettingField, LaunchdSettingsDomain,
    LaunchdSettingsError, LaunchdSettingsSchemaVersion,
};

/// Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE
/// Contract: all five closed identifiers declare ALL in strictly ascending Ord and 1..=N wire_code order with distinct snake-case spellings.
/// Arrange: reversed ALL slices for all five closed settings enums.
/// Act: collect reversed slices into BTreeSet and project (name(), wire_code()) pairs.
/// Assert: BTreeSet iteration reproduces ALL identically and wire codes are strictly ascending 1..=N.
#[test]
fn closed_set_identifiers_order_spellings_and_wire_codes() {
    // Arrange
    let domains_rev: Vec<_> = LaunchdSettingsDomain::ALL.into_iter().rev().collect();
    let versions_rev: Vec<_> = LaunchdSettingsSchemaVersion::ALL
        .into_iter()
        .rev()
        .collect();
    let targets_rev: Vec<_> = LaunchdDomainTarget::ALL.into_iter().rev().collect();
    let modes_rev: Vec<_> = LaunchdRetryBackoffMode::ALL.into_iter().rev().collect();
    let fields_rev: Vec<_> = LaunchdSettingField::ALL.into_iter().rev().collect();

    // Act
    let domains_sorted: Vec<_> = domains_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let versions_sorted: Vec<_> = versions_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let targets_sorted: Vec<_> = targets_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let modes_sorted: Vec<_> = modes_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let fields_sorted: Vec<_> = fields_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domains_sorted.as_slice(), &LaunchdSettingsDomain::ALL);
    assert_eq!(
        versions_sorted.as_slice(),
        &LaunchdSettingsSchemaVersion::ALL
    );
    assert_eq!(targets_sorted.as_slice(), &LaunchdDomainTarget::ALL);
    assert_eq!(modes_sorted.as_slice(), &LaunchdRetryBackoffMode::ALL);
    assert_eq!(fields_sorted.as_slice(), &LaunchdSettingField::ALL);
    assert_eq!(
        LaunchdSettingsDomain::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("domain", 1_u8),
            ("schema_version", 2_u8),
            ("domain_target", 3_u8),
            ("retry_backoff_mode", 4_u8),
            ("setting_field", 5_u8),
        ]
    );
    assert_eq!(
        LaunchdSettingsSchemaVersion::ALL.map(|v| (v.name(), v.wire_code())),
        [("v1", 1_u8)]
    );
    assert_eq!(
        LaunchdDomainTarget::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("system_daemon", 1_u8),
            ("user_agent", 2_u8),
            ("system_daemon_and_user_agent", 3_u8),
        ]
    );
    assert_eq!(
        LaunchdRetryBackoffMode::ALL.map(|v| (v.name(), v.wire_code())),
        [("bounded_exponential", 1_u8), ("disabled", 2_u8)]
    );
    assert_eq!(
        LaunchdSettingField::ALL.map(|v| (v.name(), v.wire_code())),
        [
            ("schema_version", 1_u8),
            ("domain_target", 2_u8),
            ("label_namespace", 3_u8),
            ("plist_root", 4_u8),
            ("lock_root", 5_u8),
            ("supervisor_deadline_millis", 6_u8),
            ("lock_lease_ttl_millis", 7_u8),
            ("retry_backoff_mode", 8_u8),
            ("retry_max_attempts", 9_u8),
            ("retry_initial_backoff_millis", 10_u8),
            ("retry_max_backoff_millis", 11_u8),
        ]
    );
}

/// Covers: XA-01, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8> round-trip all known members and fail closed on unknown spellings, 0_u8, and out-of-range wire codes.
/// Arrange: every member of all five closed enums plus unknown strings and 0_u8/255_u8 wire codes.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: known inputs return Ok(member); unknown inputs return exact whole-error UnknownIdentifierName or UnknownWireCode.
#[test]
fn closed_set_identifiers_admit_known_and_refuse_unknown_boundaries() {
    // Arrange
    let bad_name = "UNKNOWN_VALUE";
    let zero_code = 0_u8;
    let high_code = 255_u8;

    // Act
    let domain_bad_name = LaunchdSettingsDomain::try_from_name(bad_name);
    let version_bad_name = LaunchdSettingsSchemaVersion::try_from(bad_name);
    let target_bad_name = LaunchdDomainTarget::try_from_name(bad_name);
    let mode_bad_name = LaunchdRetryBackoffMode::try_from_name(bad_name);
    let field_bad_name = LaunchdSettingField::try_from_name(bad_name);
    let domain_zero = LaunchdSettingsDomain::try_from_wire_code(zero_code);
    let version_high = LaunchdSettingsSchemaVersion::try_from(high_code);
    let target_zero = LaunchdDomainTarget::try_from_wire_code(zero_code);
    let mode_high = LaunchdRetryBackoffMode::try_from_wire_code(high_code);
    let field_high = LaunchdSettingField::try_from_wire_code(high_code);

    // Assert
    for v in LaunchdSettingsDomain::ALL {
        assert_eq!(LaunchdSettingsDomain::try_from_name(v.name()), Ok(v));
        assert_eq!(LaunchdSettingsDomain::try_from(v.name()), Ok(v));
        assert_eq!(
            LaunchdSettingsDomain::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(LaunchdSettingsDomain::try_from(v.wire_code()), Ok(v));
    }
    for v in LaunchdSettingsSchemaVersion::ALL {
        assert_eq!(LaunchdSettingsSchemaVersion::try_from_name(v.name()), Ok(v));
        assert_eq!(LaunchdSettingsSchemaVersion::try_from(v.name()), Ok(v));
        assert_eq!(
            LaunchdSettingsSchemaVersion::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(LaunchdSettingsSchemaVersion::try_from(v.wire_code()), Ok(v));
    }
    for v in LaunchdDomainTarget::ALL {
        assert_eq!(LaunchdDomainTarget::try_from_name(v.name()), Ok(v));
        assert_eq!(LaunchdDomainTarget::try_from(v.name()), Ok(v));
        assert_eq!(
            LaunchdDomainTarget::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(LaunchdDomainTarget::try_from(v.wire_code()), Ok(v));
    }
    for v in LaunchdRetryBackoffMode::ALL {
        assert_eq!(LaunchdRetryBackoffMode::try_from_name(v.name()), Ok(v));
        assert_eq!(LaunchdRetryBackoffMode::try_from(v.name()), Ok(v));
        assert_eq!(
            LaunchdRetryBackoffMode::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(LaunchdRetryBackoffMode::try_from(v.wire_code()), Ok(v));
    }
    for v in LaunchdSettingField::ALL {
        assert_eq!(LaunchdSettingField::try_from_name(v.name()), Ok(v));
        assert_eq!(LaunchdSettingField::try_from(v.name()), Ok(v));
        assert_eq!(
            LaunchdSettingField::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(LaunchdSettingField::try_from(v.wire_code()), Ok(v));
    }
    assert_eq!(
        domain_bad_name,
        Err(LaunchdSettingsError::UnknownIdentifierName {
            domain: LaunchdSettingsDomain::Domain,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        version_bad_name,
        Err(LaunchdSettingsError::UnknownIdentifierName {
            domain: LaunchdSettingsDomain::SchemaVersion,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        target_bad_name,
        Err(LaunchdSettingsError::UnknownIdentifierName {
            domain: LaunchdSettingsDomain::DomainTarget,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        mode_bad_name,
        Err(LaunchdSettingsError::UnknownIdentifierName {
            domain: LaunchdSettingsDomain::RetryBackoffMode,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        field_bad_name,
        Err(LaunchdSettingsError::UnknownIdentifierName {
            domain: LaunchdSettingsDomain::SettingField,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        domain_zero,
        Err(LaunchdSettingsError::UnknownWireCode {
            domain: LaunchdSettingsDomain::Domain,
            wire_code: zero_code,
        })
    );
    assert_eq!(
        version_high,
        Err(LaunchdSettingsError::UnknownWireCode {
            domain: LaunchdSettingsDomain::SchemaVersion,
            wire_code: high_code,
        })
    );
    assert_eq!(
        target_zero,
        Err(LaunchdSettingsError::UnknownWireCode {
            domain: LaunchdSettingsDomain::DomainTarget,
            wire_code: zero_code,
        })
    );
    assert_eq!(
        mode_high,
        Err(LaunchdSettingsError::UnknownWireCode {
            domain: LaunchdSettingsDomain::RetryBackoffMode,
            wire_code: high_code,
        })
    );
    assert_eq!(
        field_high,
        Err(LaunchdSettingsError::UnknownWireCode {
            domain: LaunchdSettingsDomain::SettingField,
            wire_code: high_code,
        })
    );
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-DOMAIN-TARGET-PRIVILEGE-MAPPING
/// Contract: LaunchdDomainTarget maps each variant to its exact LifecyclePrivilegeScopeAdmission and admits_privilege_scope predicate.
/// Arrange: all three LaunchdDomainTarget variants and both LifecyclePrivilegeScope variants.
/// Act: evaluate privilege_scope_admission and admits_privilege_scope across every pair.
/// Assert: SystemDaemon admits only SystemElevated, UserAgent admits only UserPersistent, and SystemDaemonAndUserAgent admits both.
#[test]
fn domain_target_maps_privilege_scope_admission_exhaustively() {
    // Arrange
    let sys = LaunchdDomainTarget::SystemDaemon;
    let user = LaunchdDomainTarget::UserAgent;
    let both = LaunchdDomainTarget::SystemDaemonAndUserAgent;

    // Act
    let results = [
        (
            sys.privilege_scope_admission(),
            sys.admits_privilege_scope(LifecyclePrivilegeScope::SystemElevated),
            sys.admits_privilege_scope(LifecyclePrivilegeScope::UserPersistent),
        ),
        (
            user.privilege_scope_admission(),
            user.admits_privilege_scope(LifecyclePrivilegeScope::SystemElevated),
            user.admits_privilege_scope(LifecyclePrivilegeScope::UserPersistent),
        ),
        (
            both.privilege_scope_admission(),
            both.admits_privilege_scope(LifecyclePrivilegeScope::SystemElevated),
            both.admits_privilege_scope(LifecyclePrivilegeScope::UserPersistent),
        ),
    ];

    // Assert
    assert_eq!(
        results,
        [
            (
                LifecyclePrivilegeScopeAdmission::SystemElevatedOnly,
                true,
                false
            ),
            (
                LifecyclePrivilegeScopeAdmission::UserPersistentOnly,
                false,
                true
            ),
            (
                LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent,
                true,
                true
            ),
        ]
    );
}
