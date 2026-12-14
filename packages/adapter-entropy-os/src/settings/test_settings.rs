//! Unit tests proving [`OsEntropySettings`] construction, draw-bound refusal surfacing, metadata inspection accessors, holder draw-width membership, and monotonic handle-scope narrowing.

use std::error::Error;

use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides,
    EntropyHandleScopeConstructorParamsOverrides, EntropyIdentifier, MAX_ENTROPY_DRAW_BYTE_LENGTH,
    build_entropy_draw_bounds, build_entropy_handle_scope,
};

use super::interface::{
    OS_ENTROPY_MAX_DRAW_BYTE_LENGTH, OS_ENTROPY_MIN_DRAW_BYTE_LENGTH,
    OsEntropyConfigurationRefusal, OsEntropySettings,
};
use super::mock::{
    OsEntropySettingsConstructorParamsOverrides, build_os_entropy_settings,
    build_os_entropy_settings_constructor_params,
};

/// Covers: CR-05, BRANCH-SETTINGS-ZERO-MIN-DRAW-WIDTH, BRANCH-SETTINGS-MAX-DRAW-WIDTH-EXCEEDS-CEILING, BRANCH-SETTINGS-INVERTED-DRAW-BOUNDS
/// Contract: OsEntropySettings::try_new delegates draw-bound validation to EntropyDrawBounds::try_new and surfaces ZeroMinDrawByteLength, MaxDrawByteLengthExceedsFamilyCeiling, and InvertedDrawBounds intact inside OsEntropyConfigurationRefusal::Declaration.
/// Arrange: table of invalid OsEntropySettingsConstructorParams covering min=0, max=4097, and min=128 > max=64.
/// Act: evaluate OsEntropySettings::try_new on each invalid constructor-params row and downcast Error::source.
/// Assert: each row returns Err(OsEntropyConfigurationRefusal::Declaration(expected_inner)) and downcasts Error::source to Some(&expected_inner).
#[test]
fn settings_try_new_refuses_zero_min_ceiling_breach_and_inverted_draw_bounds() {
    // Arrange
    let cases = [
        (
            "BRANCH-SETTINGS-ZERO-MIN-DRAW-WIDTH",
            build_os_entropy_settings_constructor_params(
                OsEntropySettingsConstructorParamsOverrides {
                    min_draw_byte_length: Some(0),
                    ..Default::default()
                },
            ),
            EntropyDeclarationError::ZeroMinDrawByteLength,
        ),
        (
            "BRANCH-SETTINGS-MAX-DRAW-WIDTH-EXCEEDS-CEILING",
            build_os_entropy_settings_constructor_params(
                OsEntropySettingsConstructorParamsOverrides {
                    max_draw_byte_length: Some(4097),
                    ..Default::default()
                },
            ),
            EntropyDeclarationError::MaxDrawByteLengthExceedsFamilyCeiling {
                max_draw_byte_length: 4097,
                ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-SETTINGS-INVERTED-DRAW-BOUNDS",
            build_os_entropy_settings_constructor_params(
                OsEntropySettingsConstructorParamsOverrides {
                    min_draw_byte_length: Some(128),
                    ..Default::default()
                },
            ),
            EntropyDeclarationError::InvertedDrawBounds {
                min_draw_byte_length: 128,
                max_draw_byte_length: 64,
            },
        ),
    ];

    for (case_name, params, expected_inner) in cases {
        // Act
        let result = OsEntropySettings::try_new(params);

        // Assert
        assert_eq!(
            result,
            Err(OsEntropyConfigurationRefusal::Declaration(expected_inner)),
            "{case_name}"
        );
        let recovered = result
            .as_ref()
            .err()
            .and_then(Error::source)
            .and_then(|source| source.downcast_ref::<EntropyDeclarationError>())
            .copied();
        assert_eq!(recovered, Some(expected_inner), "{case_name}");
    }
} // settings_try_new_refuses_zero_min_ceiling_breach_and_inverted_draw_bounds

/// Covers: CR-05, BRANCH-SETTINGS-VALID, BRANCH-SETTINGS-INSPECT-IDENTIFIER, BRANCH-SETTINGS-INSPECT-MEMBER-DRAW-BOUNDS, BRANCH-SETTINGS-INSPECT-HANDLE-SCOPE, BRANCH-SETTINGS-INSPECT-ALLOWED-DRAW-BOUNDS
/// Contract: OsEntropySettings::try_new admits valid holder draw-width intervals within 1..=4096 and exposes EntropyIdentifier::Os, member_draw_bounds (1..=4096), holder-scoped handle_scope, and allowed_draw_bounds.
/// Arrange: table of valid OsEntropySettingsConstructorParams covering boundary singletons [1, 1] and [4096, 4096], full OS domain [1, 4096], and interior sub-interval [24, 96] (distinct from builder default [32, 64]).
/// Act: construct OsEntropySettings::try_new for each row and query identifier, member_draw_bounds, handle_scope, and allowed_draw_bounds.
/// Assert: domain constants equal 1 and 4096, identifier equals EntropyIdentifier::Os, member_draw_bounds spans 1..=4096, allowed_draw_bounds matches the row's independent [min, max] bounds, and handle_scope equals the expected EntropyHandleScope.
#[test]
fn settings_try_new_constructs_holder_scoped_settings_and_exposes_accessors() {
    // Arrange
    let expected_member_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default());
    let cases = [
        (
            "BRANCH-SETTINGS-VALID:min-singleton",
            build_os_entropy_settings_constructor_params(
                OsEntropySettingsConstructorParamsOverrides {
                    min_draw_byte_length: Some(1),
                    max_draw_byte_length: Some(1),
                },
            ),
            1_usize,
            1_usize,
        ),
        (
            "BRANCH-SETTINGS-VALID:max-singleton",
            build_os_entropy_settings_constructor_params(
                OsEntropySettingsConstructorParamsOverrides {
                    min_draw_byte_length: Some(4096),
                    max_draw_byte_length: Some(4096),
                },
            ),
            4096_usize,
            4096_usize,
        ),
        (
            "BRANCH-SETTINGS-VALID:full-domain",
            build_os_entropy_settings_constructor_params(
                OsEntropySettingsConstructorParamsOverrides {
                    min_draw_byte_length: Some(1),
                    max_draw_byte_length: Some(4096),
                },
            ),
            1_usize,
            4096_usize,
        ),
        (
            "BRANCH-SETTINGS-INSPECT-ALLOWED-DRAW-BOUNDS:interior-24-96",
            build_os_entropy_settings_constructor_params(
                OsEntropySettingsConstructorParamsOverrides {
                    min_draw_byte_length: Some(24),
                    max_draw_byte_length: Some(96),
                },
            ),
            24_usize,
            96_usize,
        ),
    ];

    assert_eq!(OS_ENTROPY_MIN_DRAW_BYTE_LENGTH, 1);
    assert_eq!(OS_ENTROPY_MAX_DRAW_BYTE_LENGTH, 4096);

    for (case_name, params, expected_min, expected_max) in cases {
        let expected_holder_bounds =
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(expected_min),
                max_draw_byte_length: Some(expected_max),
            });
        let expected_scope =
            build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
                member_draw_bounds: Some(expected_member_bounds),
                holder_draw_bounds: Some(expected_holder_bounds),
            });

        // Act
        let settings = OsEntropySettings::try_new(params).expect("valid holder draw bounds");

        // Assert
        assert_eq!(settings.identifier(), EntropyIdentifier::Os, "{case_name}");
        assert_eq!(
            settings.member_draw_bounds(),
            expected_member_bounds,
            "{case_name}"
        );
        assert_eq!(settings.handle_scope(), expected_scope, "{case_name}");
        assert_eq!(
            settings.allowed_draw_bounds(),
            expected_holder_bounds,
            "{case_name}"
        );
        assert_eq!(
            settings.allowed_draw_bounds().min_draw_byte_length(),
            expected_min,
            "{case_name}"
        );
        assert_eq!(
            settings.allowed_draw_bounds().max_draw_byte_length(),
            expected_max,
            "{case_name}"
        );
    }
} // settings_try_new_constructs_holder_scoped_settings_and_exposes_accessors

/// Covers: CR-05, BRANCH-SETTINGS-ADMITS-DRAW-WIDTH, BRANCH-SETTINGS-REJECTS-DRAW-WIDTH
/// Contract: OsEntropySettings::admits_draw_byte_length returns true only within the holder's admitted handle_scope and returns false outside it even when draw_byte_length lies inside the wider 1..=4096 OS adapter domain.
/// Arrange: built default OsEntropySettings scoped to 32..=64 and candidate widths spanning inside (32, 48, 64) and outside (0, 1, 31, 65, 4096, 8192).
/// Act: evaluate settings.admits_draw_byte_length on each candidate width.
/// Assert: widths 32, 48, and 64 return true while 0, 1, 31, 65, 4096, and 8192 return false.
#[test]
fn settings_admits_draw_byte_length_enforces_holder_interval_within_wider_os_domain() {
    // Arrange
    let settings =
        build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides::default());
    let cases = [
        (
            "BRANCH-SETTINGS-ADMITS-DRAW-WIDTH:lower-bound",
            32_usize,
            true,
        ),
        ("BRANCH-SETTINGS-ADMITS-DRAW-WIDTH:interior", 48_usize, true),
        (
            "BRANCH-SETTINGS-ADMITS-DRAW-WIDTH:upper-bound",
            64_usize,
            true,
        ),
        ("BRANCH-SETTINGS-REJECTS-DRAW-WIDTH:zero", 0_usize, false),
        (
            "BRANCH-SETTINGS-REJECTS-DRAW-WIDTH:family-min-below-holder",
            1_usize,
            false,
        ),
        (
            "BRANCH-SETTINGS-REJECTS-DRAW-WIDTH:just-below-holder-min",
            31_usize,
            false,
        ),
        (
            "BRANCH-SETTINGS-REJECTS-DRAW-WIDTH:just-above-holder-max",
            65_usize,
            false,
        ),
        (
            "BRANCH-SETTINGS-REJECTS-DRAW-WIDTH:family-max-above-holder",
            4096_usize,
            false,
        ),
        (
            "BRANCH-SETTINGS-REJECTS-DRAW-WIDTH:above-family-ceiling",
            8192_usize,
            false,
        ),
    ];

    for (case_name, candidate_width, expected_admitted) in cases {
        // Act
        let admitted = settings.admits_draw_byte_length(candidate_width);

        // Assert
        assert_eq!(admitted, expected_admitted, "{case_name}");
    }
} // settings_admits_draw_byte_length_enforces_holder_interval_within_wider_os_domain

/// Covers: CR-05, BRANCH-SETTINGS-NARROW-WIDENING-REFUSED, BRANCH-SETTINGS-NARROW-VALID
/// Contract: OsEntropySettings::try_narrow_handle_scope narrows handle_scope monotonically while preserving member_draw_bounds (1..=4096), and refuses any lower or upper widening with HandleScopeExceedsBounds inside OsEntropyConfigurationRefusal::Declaration.
/// Arrange: built default OsEntropySettings (32..=64), valid narrowing sub-intervals ([32, 64], [40, 56], [48, 48]), and widening intervals ([16, 64], [32, 128], [1, 4096]).
/// Act: evaluate try_narrow_handle_scope across all valid narrowing sub-intervals and widening intervals, and downcast Error::source on refusals.
/// Assert: valid narrowings preserve member_draw_bounds (1..=4096) and restrict allowed_draw_bounds (rejecting previously admitted 32 once narrowed to 40..=56); widening attempts return Err(Declaration(HandleScopeExceedsBounds)) with matching Error::source downcast.
#[test]
fn settings_try_narrow_handle_scope_narrows_monotonically_and_refuses_widening() {
    // Arrange
    let base_settings =
        build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides::default());
    let expected_member_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default());
    let valid_cases = [
        (
            "BRANCH-SETTINGS-NARROW-VALID:equal-interval",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(32),
                max_draw_byte_length: Some(64),
            }),
            32_usize,
            true,
        ),
        (
            "BRANCH-SETTINGS-NARROW-VALID:strict-subinterval",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(40),
                max_draw_byte_length: Some(56),
            }),
            32_usize,
            false,
        ),
        (
            "BRANCH-SETTINGS-NARROW-VALID:singleton-subinterval",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(48),
                max_draw_byte_length: Some(48),
            }),
            40_usize,
            false,
        ),
    ];
    let widening_cases = [
        (
            "BRANCH-SETTINGS-NARROW-WIDENING-REFUSED:lower-widened",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(16),
                max_draw_byte_length: Some(64),
            }),
        ),
        (
            "BRANCH-SETTINGS-NARROW-WIDENING-REFUSED:upper-widened",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(32),
                max_draw_byte_length: Some(128),
            }),
        ),
        (
            "BRANCH-SETTINGS-NARROW-WIDENING-REFUSED:both-widened",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default()),
        ),
    ];

    for (case_name, narrower_bounds, probe_width, probe_expected) in valid_cases {
        // Act
        let narrowed = base_settings
            .try_narrow_handle_scope(narrower_bounds)
            .expect("enclosed draw bounds must narrow cleanly");

        // Assert
        assert_eq!(
            narrowed.member_draw_bounds(),
            expected_member_bounds,
            "{case_name}"
        );
        assert_eq!(
            narrowed.allowed_draw_bounds(),
            narrower_bounds,
            "{case_name}"
        );
        assert!(narrowed.admits_draw_byte_length(48), "{case_name}");
        assert_eq!(
            narrowed.admits_draw_byte_length(probe_width),
            probe_expected,
            "{case_name}"
        );
    }

    for (case_name, requested_bounds) in widening_cases {
        let expected_inner = EntropyDeclarationError::HandleScopeExceedsBounds {
            allowed_bounds: base_settings.allowed_draw_bounds(),
            requested_bounds,
        };

        // Act
        let result = base_settings.try_narrow_handle_scope(requested_bounds);

        // Assert
        assert_eq!(
            result,
            Err(OsEntropyConfigurationRefusal::Declaration(expected_inner)),
            "{case_name}"
        );
        let recovered = result
            .as_ref()
            .err()
            .and_then(Error::source)
            .and_then(|source| source.downcast_ref::<EntropyDeclarationError>())
            .copied();
        assert_eq!(recovered, Some(expected_inner), "{case_name}");
    }
} // settings_try_narrow_handle_scope_narrows_monotonically_and_refuses_widening
