//! Unit tests covering closed-set identifier ordering, canonical spellings, nonzero wire codes, and boundary admissions for [`super`].

use std::collections::BTreeSet;

use super::{
    WindowsCallBoundsKey, WindowsOverridePathRejectionReason, WindowsPlatformPathsSettingsDomain,
    WindowsPlatformPathsSettingsError, WindowsSettingsTopLevelKey,
};

/// Covers: XA-01, BRANCH-WINDOWS-SETTINGS-CLOSED-SET-ORDER, BRANCH-WINDOWS-SETTINGS-IDENTIFIER-SPELLING, BRANCH-WINDOWS-SETTINGS-IDENTIFIER-WIRE-CODE
/// Contract: Every closed-set identifier's ALL slice is strictly ascending in Ord and nonzero wire_code (1..=N) with distinct lowercase snake-case spellings matching BTreeSet order.
/// Arrange: ALL slices of WindowsPlatformPathsSettingsDomain, WindowsSettingsTopLevelKey, WindowsCallBoundsKey, and WindowsOverridePathRejectionReason.
/// Act: collect each ALL slice into a BTreeSet and inspect adjacent Ord comparisons, wire_code() values, and name() spellings.
/// Assert: BTreeSet order equals ALL, wire codes are 1..=N, and every name() is distinct lowercase snake_case.
#[test]
fn closed_set_identifiers_follow_canonical_ord_wire_code_and_spelling_invariants() {
    // Arrange
    let domains = WindowsPlatformPathsSettingsDomain::ALL;
    let top_keys = WindowsSettingsTopLevelKey::ALL;
    let call_keys = WindowsCallBoundsKey::ALL;
    let reasons = WindowsOverridePathRejectionReason::ALL;

    // Act
    let domain_set: Vec<_> = domains
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let top_set: Vec<_> = top_keys
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let call_set: Vec<_> = call_keys
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let reason_set: Vec<_> = reasons
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(domain_set.as_slice(), domains.as_slice());
    assert_eq!(top_set.as_slice(), top_keys.as_slice());
    assert_eq!(call_set.as_slice(), call_keys.as_slice());
    assert_eq!(reason_set.as_slice(), reasons.as_slice());

    let expected_domains: [(&str, u8); 4] = [
        ("settings_domain", 1),
        ("top_level_key", 2),
        ("call_bounds_key", 3),
        ("override_path_rejection_reason", 4),
    ];
    for (member, (expected_name, expected_code)) in domains.into_iter().zip(expected_domains) {
        assert_eq!(member.name(), expected_name);
        assert_eq!(member.wire_code(), expected_code);
    }

    let expected_top_keys: [(&str, u8); 4] = [
        ("schema_version", 1),
        ("max_path_bytes", 2),
        ("call_bounds", 3),
        ("store_root_overrides", 4),
    ];
    for (member, (expected_name, expected_code)) in top_keys.into_iter().zip(expected_top_keys) {
        assert_eq!(member.name(), expected_name);
        assert_eq!(member.wire_code(), expected_code);
    }

    let expected_call_keys: [(&str, u8); 4] = [
        ("deadline_millis", 1),
        ("max_retry_attempts", 2),
        ("retry_base_backoff_millis", 3),
        ("retryable_transient_failures", 4),
    ];
    for (member, (expected_name, expected_code)) in call_keys.into_iter().zip(expected_call_keys) {
        assert_eq!(member.name(), expected_name);
        assert_eq!(member.wire_code(), expected_code);
    }

    let expected_reasons: [(&str, u8); 7] = [
        ("empty_path", 1),
        ("not_windows_absolute", 2),
        ("contains_nul_byte", 3),
        ("contains_control_character", 4),
        ("contains_non_canonical_segment", 5),
        ("root_directory_forbidden", 6),
        ("exceeds_path_byte_limit", 7),
    ];
    for (member, (expected_name, expected_code)) in reasons.into_iter().zip(expected_reasons) {
        assert_eq!(member.name(), expected_name);
        assert_eq!(member.wire_code(), expected_code);
    }
} // closed_set_identifiers_follow_canonical_ord_wire_code_and_spelling_invariants

/// Covers: XA-01, BRANCH-WINDOWS-SETTINGS-ADMIT-NAME-VALID, BRANCH-WINDOWS-SETTINGS-ADMIT-WIRE-CODE-VALID
/// Contract: Valid canonical names and 1..=N wire codes round-trip to their exact typed member through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: every member across all four closed-set identifiers.
/// Act: admit each member's name() and wire_code() via both inherent methods and TryFrom impls.
/// Assert: every call returns Ok(member).
#[test]
fn closed_set_identifiers_admit_all_valid_names_and_wire_codes() {
    // Arrange
    let domains = WindowsPlatformPathsSettingsDomain::ALL;
    let top_keys = WindowsSettingsTopLevelKey::ALL;
    let call_keys = WindowsCallBoundsKey::ALL;
    let reasons = WindowsOverridePathRejectionReason::ALL;

    // Act
    let domain_results: Vec<_> = domains
        .into_iter()
        .map(|member| {
            (
                member,
                WindowsPlatformPathsSettingsDomain::try_from_name(member.name()),
                WindowsPlatformPathsSettingsDomain::try_from(member.name()),
                WindowsPlatformPathsSettingsDomain::try_from_wire_code(member.wire_code()),
                WindowsPlatformPathsSettingsDomain::try_from(member.wire_code()),
            )
        })
        .collect();
    let top_results: Vec<_> = top_keys
        .into_iter()
        .map(|member| {
            (
                member,
                WindowsSettingsTopLevelKey::try_from_name(member.name()),
                WindowsSettingsTopLevelKey::try_from(member.name()),
                WindowsSettingsTopLevelKey::try_from_wire_code(member.wire_code()),
                WindowsSettingsTopLevelKey::try_from(member.wire_code()),
            )
        })
        .collect();
    let call_results: Vec<_> = call_keys
        .into_iter()
        .map(|member| {
            (
                member,
                WindowsCallBoundsKey::try_from_name(member.name()),
                WindowsCallBoundsKey::try_from(member.name()),
                WindowsCallBoundsKey::try_from_wire_code(member.wire_code()),
                WindowsCallBoundsKey::try_from(member.wire_code()),
            )
        })
        .collect();
    let reason_results: Vec<_> = reasons
        .into_iter()
        .map(|member| {
            (
                member,
                WindowsOverridePathRejectionReason::try_from_name(member.name()),
                WindowsOverridePathRejectionReason::try_from(member.name()),
                WindowsOverridePathRejectionReason::try_from_wire_code(member.wire_code()),
                WindowsOverridePathRejectionReason::try_from(member.wire_code()),
            )
        })
        .collect();

    // Assert
    for (member, by_name, try_name, by_code, try_code) in domain_results {
        assert_eq!(by_name, Ok(member));
        assert_eq!(try_name, Ok(member));
        assert_eq!(by_code, Ok(member));
        assert_eq!(try_code, Ok(member));
    }
    for (member, by_name, try_name, by_code, try_code) in top_results {
        assert_eq!(by_name, Ok(member));
        assert_eq!(try_name, Ok(member));
        assert_eq!(by_code, Ok(member));
        assert_eq!(try_code, Ok(member));
    }
    for (member, by_name, try_name, by_code, try_code) in call_results {
        assert_eq!(by_name, Ok(member));
        assert_eq!(try_name, Ok(member));
        assert_eq!(by_code, Ok(member));
        assert_eq!(try_code, Ok(member));
    }
    for (member, by_name, try_name, by_code, try_code) in reason_results {
        assert_eq!(by_name, Ok(member));
        assert_eq!(try_name, Ok(member));
        assert_eq!(by_code, Ok(member));
        assert_eq!(try_code, Ok(member));
    }
} // closed_set_identifiers_admit_all_valid_names_and_wire_codes

/// Covers: XA-01, BRANCH-WINDOWS-SETTINGS-ADMIT-NAME-UNKNOWN, BRANCH-WINDOWS-SETTINGS-ADMIT-WIRE-CODE-UNKNOWN
/// Contract: Unrecognized spellings (empty, uppercase, cross-domain, whitespace) and reserved-zero or out-of-range wire codes fail closed with typed domain refusals.
/// Arrange: invalid names ("", "SCHEMA_VERSION", " top_level_key", "empty_path") and invalid wire codes (0_u8, 5_u8, 8_u8, 255_u8).
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across all four identifiers.
/// Assert: every call returns the exact UnknownIdentifierName or UnknownWireCode error carrying the owning domain.
#[test]
fn closed_set_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let bad_names = ["", " ", "SCHEMA_VERSION", " top_level_key", "unknown_value"];
    let bad_four_codes = [0_u8, 5_u8, 255_u8];
    let bad_seven_codes = [0_u8, 8_u8, 255_u8];

    // Act
    let name_results: Vec<_> = bad_names
        .into_iter()
        .map(|bad| {
            (
                WindowsPlatformPathsSettingsDomain::try_from_name(bad),
                WindowsSettingsTopLevelKey::try_from(bad),
                WindowsCallBoundsKey::try_from_name(bad),
                WindowsOverridePathRejectionReason::try_from(bad),
            )
        })
        .collect();
    let four_code_results: Vec<_> = bad_four_codes
        .into_iter()
        .map(|bad_code| {
            (
                bad_code,
                WindowsPlatformPathsSettingsDomain::try_from_wire_code(bad_code),
                WindowsSettingsTopLevelKey::try_from(bad_code),
                WindowsCallBoundsKey::try_from_wire_code(bad_code),
            )
        })
        .collect();
    let seven_code_results: Vec<_> = bad_seven_codes
        .into_iter()
        .map(|bad_code| {
            (
                bad_code,
                WindowsOverridePathRejectionReason::try_from(bad_code),
            )
        })
        .collect();

    // Assert
    for (domain_res, top_res, call_res, reason_res) in name_results {
        assert_eq!(
            domain_res,
            Err(WindowsPlatformPathsSettingsError::UnknownIdentifierName {
                domain: WindowsPlatformPathsSettingsDomain::SettingsDomain,
            })
        );
        assert_eq!(
            top_res,
            Err(WindowsPlatformPathsSettingsError::UnknownIdentifierName {
                domain: WindowsPlatformPathsSettingsDomain::TopLevelKey,
            })
        );
        assert_eq!(
            call_res,
            Err(WindowsPlatformPathsSettingsError::UnknownIdentifierName {
                domain: WindowsPlatformPathsSettingsDomain::CallBoundsKey,
            })
        );
        assert_eq!(
            reason_res,
            Err(WindowsPlatformPathsSettingsError::UnknownIdentifierName {
                domain: WindowsPlatformPathsSettingsDomain::OverridePathRejectionReason,
            })
        );
    }

    for (bad_code, domain_res, top_res, call_res) in four_code_results {
        assert_eq!(
            domain_res,
            Err(WindowsPlatformPathsSettingsError::UnknownWireCode {
                domain: WindowsPlatformPathsSettingsDomain::SettingsDomain,
                wire_code: bad_code,
            })
        );
        assert_eq!(
            top_res,
            Err(WindowsPlatformPathsSettingsError::UnknownWireCode {
                domain: WindowsPlatformPathsSettingsDomain::TopLevelKey,
                wire_code: bad_code,
            })
        );
        assert_eq!(
            call_res,
            Err(WindowsPlatformPathsSettingsError::UnknownWireCode {
                domain: WindowsPlatformPathsSettingsDomain::CallBoundsKey,
                wire_code: bad_code,
            })
        );
    }

    for (bad_code, reason_res) in seven_code_results {
        assert_eq!(
            reason_res,
            Err(WindowsPlatformPathsSettingsError::UnknownWireCode {
                domain: WindowsPlatformPathsSettingsDomain::OverridePathRejectionReason,
                wire_code: bad_code,
            })
        );
    }
} // closed_set_identifiers_refuse_unknown_names_and_wire_codes
