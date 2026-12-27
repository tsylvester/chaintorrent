//! Unit tests for [`super`] covering closed-set ordering and Linux environment-variable boundary admission.

use std::collections::BTreeSet;

use super::interface::{LinuxEnvironmentVariable, LinuxEnvironmentVariableAdmissionError};
use super::mock::{
    LinuxPlatformPathsErrorMappingParamsOverrides, build_linux_platform_paths_error_mapping_params,
};

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: LinuxEnvironmentVariable::ALL is ordered strictly ascending in derived Ord and nonzero wire_code (1_u8..=7_u8) matching BTreeSet order, and LinuxPlatformPathsErrorMappingParams orders None before Some.
/// Arrange: LinuxEnvironmentVariable::ALL and two LinuxPlatformPathsErrorMappingParams built via mock builder with None and Some base_context.
/// Act: collect ALL into a BTreeSet, inspect adjacent Ord and wire_code pairs, and compare the None and Some mapping params.
/// Assert: BTreeSet iteration matches ALL identically, adjacent wire codes ascend strictly from 1_u8 to 7_u8, and None mapping params sort strictly below Some mapping params.
#[test]
fn closed_set_ordering_and_mapping_params_ord_are_canonical() {
    // Arrange
    let all = LinuxEnvironmentVariable::ALL;
    let params_none = build_linux_platform_paths_error_mapping_params(
        LinuxPlatformPathsErrorMappingParamsOverrides {
            base_context: Some(None),
        },
    );
    let params_some = build_linux_platform_paths_error_mapping_params(
        LinuxPlatformPathsErrorMappingParamsOverrides::default(),
    );

    // Act
    let ordered: Vec<LinuxEnvironmentVariable> = all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(all.len(), 7);
    assert_eq!(ordered.as_slice(), &all);
    assert_eq!(all[0].wire_code(), 1_u8);
    assert_eq!(all[6].wire_code(), 7_u8);
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() > 0_u8);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    assert!(params_none < params_some);
    assert!(params_some.base_context.is_some());
} // closed_set_ordering_and_mapping_params_ord_are_canonical

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-ENV-VAR-SPELLING-AND-WIRE-CODE
/// Contract: every LinuxEnvironmentVariable variant maps to its exact distinct canonical snake-case name(), POSIX uppercase env_var_name(), and nonzero wire_code().
/// Arrange: expected table pairing all seven LinuxEnvironmentVariable variants with their canonical name, POSIX env_var_name, and wire_code.
/// Act: query name(), env_var_name(), and wire_code() for every entry and collect into BTreeSets for uniqueness.
/// Assert: every variant returns its exact expected spellings and wire code, and all seven names, env_var_names, and wire_codes are distinct.
#[test]
fn linux_environment_variable_spellings_and_wire_codes_are_distinct() {
    // Arrange
    let expected = [
        (LinuxEnvironmentVariable::Home, "home", "HOME", 1_u8),
        (
            LinuxEnvironmentVariable::XdgConfigHome,
            "xdg_config_home",
            "XDG_CONFIG_HOME",
            2_u8,
        ),
        (
            LinuxEnvironmentVariable::XdgDataHome,
            "xdg_data_home",
            "XDG_DATA_HOME",
            3_u8,
        ),
        (
            LinuxEnvironmentVariable::XdgCacheHome,
            "xdg_cache_home",
            "XDG_CACHE_HOME",
            4_u8,
        ),
        (
            LinuxEnvironmentVariable::XdgStateHome,
            "xdg_state_home",
            "XDG_STATE_HOME",
            5_u8,
        ),
        (
            LinuxEnvironmentVariable::XdgRuntimeDir,
            "xdg_runtime_dir",
            "XDG_RUNTIME_DIR",
            6_u8,
        ),
        (LinuxEnvironmentVariable::Tmpdir, "tmpdir", "TMPDIR", 7_u8),
    ];

    // Act
    let names: BTreeSet<&'static str> = expected.iter().map(|(v, _, _, _)| v.name()).collect();
    let env_names: BTreeSet<&'static str> = expected
        .iter()
        .map(|(v, _, _, _)| v.env_var_name())
        .collect();
    let wire_codes: BTreeSet<u8> = expected.iter().map(|(v, _, _, _)| v.wire_code()).collect();

    // Assert
    for (variant, expected_name, expected_env_name, expected_code) in expected {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.env_var_name(), expected_env_name);
        assert_eq!(variant.wire_code(), expected_code);
    }
    assert_eq!(names.len(), 7);
    assert_eq!(env_names.len(), 7);
    assert_eq!(wire_codes.len(), 7);
} // linux_environment_variable_spellings_and_wire_codes_are_distinct

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-ENV-VAR-ADMIT-NAME-VALID
/// Contract: try_from_name and TryFrom<&str> admit every canonical lowercase snake-case LinuxEnvironmentVariable::name() spelling to its unique variant.
/// Arrange: all seven variants in LinuxEnvironmentVariable::ALL.
/// Act: admit each variant's name() via both try_from_name and TryFrom<&str>.
/// Assert: every admission returns Ok(variant).
#[test]
fn linux_environment_variable_admits_canonical_names_and_try_from_str() {
    // Arrange
    let variants = LinuxEnvironmentVariable::ALL;

    // Act
    let results: Vec<_> = variants
        .into_iter()
        .map(|variant| {
            (
                variant,
                LinuxEnvironmentVariable::try_from_name(variant.name()),
                LinuxEnvironmentVariable::try_from(variant.name()),
            )
        })
        .collect();

    // Assert
    for (variant, direct, via_try_from) in results {
        assert_eq!(direct, Ok(variant));
        assert_eq!(via_try_from, Ok(variant));
    }
} // linux_environment_variable_admits_canonical_names_and_try_from_str

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-ENV-VAR-ADMIT-NAME-UNKNOWN
/// Contract: try_from_name and TryFrom<&str> refuse empty, whitespace-padded, uppercase POSIX, and unrecognized names with UnknownEnvironmentVariableName.
/// Arrange: bounded array of invalid variable-name strings.
/// Act: attempt admission via try_from_name and TryFrom<&str> for each invalid string.
/// Assert: every call returns Err(LinuxEnvironmentVariableAdmissionError::UnknownEnvironmentVariableName).
#[test]
fn linux_environment_variable_refuses_unknown_names() {
    // Arrange
    let invalid_names = ["", " ", "HOME", "XDG_CONFIG_HOME", " home ", "path", "TEMP"];

    // Act
    let results: Vec<_> = invalid_names
        .into_iter()
        .map(|raw| {
            (
                LinuxEnvironmentVariable::try_from_name(raw),
                LinuxEnvironmentVariable::try_from(raw),
            )
        })
        .collect();

    // Assert
    for (direct, via_try_from) in results {
        assert_eq!(
            direct,
            Err(LinuxEnvironmentVariableAdmissionError::UnknownEnvironmentVariableName)
        );
        assert_eq!(
            via_try_from,
            Err(LinuxEnvironmentVariableAdmissionError::UnknownEnvironmentVariableName)
        );
    }
} // linux_environment_variable_refuses_unknown_names

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-ENV-VAR-ADMIT-WIRE-CODE-VALID
/// Contract: try_from_wire_code and TryFrom<u8> admit every nonzero wire code in 1_u8..=7_u8 to its unique LinuxEnvironmentVariable variant.
/// Arrange: all seven variants in LinuxEnvironmentVariable::ALL.
/// Act: admit each variant's wire_code() via both try_from_wire_code and TryFrom<u8>.
/// Assert: every admission returns Ok(variant).
#[test]
fn linux_environment_variable_admits_valid_wire_codes_and_try_from_u8() {
    // Arrange
    let variants = LinuxEnvironmentVariable::ALL;

    // Act
    let results: Vec<_> = variants
        .into_iter()
        .map(|variant| {
            (
                variant,
                LinuxEnvironmentVariable::try_from_wire_code(variant.wire_code()),
                LinuxEnvironmentVariable::try_from(variant.wire_code()),
            )
        })
        .collect();

    // Assert
    for (variant, direct, via_try_from) in results {
        assert_eq!(direct, Ok(variant));
        assert_eq!(via_try_from, Ok(variant));
    }
} // linux_environment_variable_admits_valid_wire_codes_and_try_from_u8

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-ENV-VAR-ADMIT-WIRE-CODE-OUT-OF-RANGE
/// Contract: try_from_wire_code and TryFrom<u8> refuse reserved 0_u8 and any wire code above 7_u8 with OutOfRangeWireCode { wire_code }.
/// Arrange: bounded array of out-of-range wire code bytes including reserved 0_u8, boundary 8_u8, and u8::MAX.
/// Act: attempt admission via try_from_wire_code and TryFrom<u8> for each byte.
/// Assert: every call returns Err(LinuxEnvironmentVariableAdmissionError::OutOfRangeWireCode { wire_code }).
#[test]
fn linux_environment_variable_refuses_reserved_zero_and_out_of_range_wire_codes() {
    // Arrange
    let invalid_codes = [0_u8, 8_u8, 9_u8, 128_u8, u8::MAX];

    // Act
    let results: Vec<_> = invalid_codes
        .into_iter()
        .map(|wire_code| {
            (
                wire_code,
                LinuxEnvironmentVariable::try_from_wire_code(wire_code),
                LinuxEnvironmentVariable::try_from(wire_code),
            )
        })
        .collect();

    // Assert
    for (wire_code, direct, via_try_from) in results {
        assert_eq!(
            direct,
            Err(LinuxEnvironmentVariableAdmissionError::OutOfRangeWireCode { wire_code })
        );
        assert_eq!(
            via_try_from,
            Err(LinuxEnvironmentVariableAdmissionError::OutOfRangeWireCode { wire_code })
        );
    }
} // linux_environment_variable_refuses_reserved_zero_and_out_of_range_wire_codes
