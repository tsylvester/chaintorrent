//! Unit tests proving [`OsEntropyDeclaration`] monotonic handle-scope narrowing and draw-form projection.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides,
    EntropyDrawFormDescriptor, EntropyPlanParams, EntropyRequestFormDescriptor,
    build_entropy_draw_bounds,
};

use crate::settings::{
    OS_ENTROPY_MAX_DRAW_BYTE_LENGTH, OsEntropySettingsConstructorParamsOverrides,
    build_os_entropy_settings,
};

use super::interface::{OsEntropyDeclarationError, OsEntropyDeclarationScope};
use super::mock::{
    OsEntropyDeclarationConstructorParamsOverrides, OsEntropyResolvedFormsOverrides,
    build_os_entropy_declaration, build_os_entropy_resolved_forms,
};

/// Covers: CR-05, BRANCH-DECLARATION-NARROW-SETTINGS-WIDENING-REFUSED, BRANCH-DECLARATION-NARROW-SETTINGS-VALID
/// Contract: OsEntropyDeclaration::try_narrow_to_settings narrows handle_scope and scoped_declaration monotonically to settings.allowed_draw_bounds() while preserving 1..=4096 member_declaration, and refuses any lower or upper widening with HandleScopeExceedsBounds inside PortDeclaration.
/// Arrange: default-built OsEntropyDeclaration (32..=64), valid narrower/equal OsEntropySettings ([32, 64], [40, 56], [48, 48]), and widening OsEntropySettings ([16, 64], [32, 128], [1, 4096]).
/// Act: evaluate try_narrow_to_settings across all valid and widening settings cases and downcast Error::source on refusals.
/// Assert: valid narrowings preserve 1..=4096 member_draw_bounds, narrow scoped_declaration and allowed_draw_bounds, admit 48, and match counterfactual probe expectations; widening cases return Err(PortDeclaration(HandleScopeExceedsBounds)) with matching Error::source downcast.
#[test]
fn declaration_try_narrow_to_settings_narrows_monotonically_and_refuses_widening() {
    // Arrange
    let base_declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let expected_member_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default());
    let valid_cases = [
        (
            "BRANCH-DECLARATION-NARROW-SETTINGS-VALID:equal-interval",
            build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
                min_draw_byte_length: Some(32),
                max_draw_byte_length: Some(64),
            }),
            32_usize,
            true,
        ),
        (
            "BRANCH-DECLARATION-NARROW-SETTINGS-VALID:strict-subinterval",
            build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
                min_draw_byte_length: Some(40),
                max_draw_byte_length: Some(56),
            }),
            32_usize,
            false,
        ),
        (
            "BRANCH-DECLARATION-NARROW-SETTINGS-VALID:singleton-subinterval",
            build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
                min_draw_byte_length: Some(48),
                max_draw_byte_length: Some(48),
            }),
            40_usize,
            false,
        ),
    ];
    let widening_cases = [
        (
            "BRANCH-DECLARATION-NARROW-SETTINGS-WIDENING-REFUSED:lower-widened",
            build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
                min_draw_byte_length: Some(16),
                max_draw_byte_length: Some(64),
            }),
        ),
        (
            "BRANCH-DECLARATION-NARROW-SETTINGS-WIDENING-REFUSED:upper-widened",
            build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
                min_draw_byte_length: Some(32),
                max_draw_byte_length: Some(128),
            }),
        ),
        (
            "BRANCH-DECLARATION-NARROW-SETTINGS-WIDENING-REFUSED:both-widened",
            build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
                min_draw_byte_length: Some(1),
                max_draw_byte_length: Some(4096),
            }),
        ),
    ];

    for (case_name, target_settings, probe_width, probe_expected) in valid_cases {
        // Act
        let narrowed = base_declaration
            .try_narrow_to_settings(target_settings)
            .expect("enclosed settings must narrow cleanly");

        // Assert
        assert_eq!(
            narrowed.member_declaration(),
            base_declaration.member_declaration(),
            "{case_name}"
        );
        assert_eq!(
            narrowed.member_draw_bounds(),
            expected_member_bounds,
            "{case_name}"
        );
        assert_eq!(
            narrowed.scoped_declaration().draw_bounds(),
            target_settings.allowed_draw_bounds(),
            "{case_name}"
        );
        assert_eq!(
            narrowed.allowed_draw_bounds(),
            target_settings.allowed_draw_bounds(),
            "{case_name}"
        );
        assert!(narrowed.admits_draw_byte_length(48), "{case_name}");
        assert_eq!(
            narrowed.admits_draw_byte_length(probe_width),
            probe_expected,
            "{case_name}"
        );
    }

    for (case_name, wider_settings) in widening_cases {
        let expected_inner = EntropyDeclarationError::HandleScopeExceedsBounds {
            allowed_bounds: base_declaration.allowed_draw_bounds(),
            requested_bounds: wider_settings.allowed_draw_bounds(),
        };

        // Act
        let result = base_declaration.try_narrow_to_settings(wider_settings);

        // Assert
        assert_eq!(
            result,
            Err(OsEntropyDeclarationError::PortDeclaration(expected_inner)),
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
} // declaration_try_narrow_to_settings_narrows_monotonically_and_refuses_widening

/// Covers: CR-05, BRANCH-DECLARATION-NARROW-BOUNDS-WIDENING-REFUSED, BRANCH-DECLARATION-NARROW-BOUNDS-VALID
/// Contract: OsEntropyDeclaration::try_narrow_draw_bounds narrows handle_scope and scoped_declaration monotonically to narrower_draw_bounds while preserving 1..=4096 member_declaration, and refuses any lower or upper widening with HandleScopeExceedsBounds inside PortDeclaration.
/// Arrange: default-built OsEntropyDeclaration (32..=64), valid narrower/equal EntropyDrawBounds ([32, 64], [36, 60], [52, 52]), and widening EntropyDrawBounds ([31, 64], [32, 65], [1, 4096]).
/// Act: evaluate try_narrow_draw_bounds across all valid and widening draw-bounds cases and downcast Error::source on refusals.
/// Assert: valid narrowings preserve 1..=4096 member_draw_bounds, narrow scoped_declaration and allowed_draw_bounds, admit 52, and match counterfactual probe expectations; widening cases return Err(PortDeclaration(HandleScopeExceedsBounds)) with matching Error::source downcast.
#[test]
fn declaration_try_narrow_draw_bounds_narrows_monotonically_and_refuses_widening() {
    // Arrange
    let base_declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let expected_member_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default());
    let valid_cases = [
        (
            "BRANCH-DECLARATION-NARROW-BOUNDS-VALID:equal-interval",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(32),
                max_draw_byte_length: Some(64),
            }),
            32_usize,
            true,
        ),
        (
            "BRANCH-DECLARATION-NARROW-BOUNDS-VALID:strict-subinterval",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(36),
                max_draw_byte_length: Some(60),
            }),
            32_usize,
            false,
        ),
        (
            "BRANCH-DECLARATION-NARROW-BOUNDS-VALID:singleton-subinterval",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(52),
                max_draw_byte_length: Some(52),
            }),
            36_usize,
            false,
        ),
    ];
    let widening_cases = [
        (
            "BRANCH-DECLARATION-NARROW-BOUNDS-WIDENING-REFUSED:lower-widened-by-one",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(31),
                max_draw_byte_length: Some(64),
            }),
        ),
        (
            "BRANCH-DECLARATION-NARROW-BOUNDS-WIDENING-REFUSED:upper-widened-by-one",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(32),
                max_draw_byte_length: Some(65),
            }),
        ),
        (
            "BRANCH-DECLARATION-NARROW-BOUNDS-WIDENING-REFUSED:both-widened",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default()),
        ),
    ];

    for (case_name, narrower_bounds, probe_width, probe_expected) in valid_cases {
        // Act
        let narrowed = base_declaration
            .try_narrow_draw_bounds(narrower_bounds)
            .expect("enclosed bounds must narrow cleanly");

        // Assert
        assert_eq!(
            narrowed.member_declaration(),
            base_declaration.member_declaration(),
            "{case_name}"
        );
        assert_eq!(
            narrowed.member_draw_bounds(),
            expected_member_bounds,
            "{case_name}"
        );
        assert_eq!(
            narrowed.scoped_declaration().draw_bounds(),
            narrower_bounds,
            "{case_name}"
        );
        assert_eq!(
            narrowed.allowed_draw_bounds(),
            narrower_bounds,
            "{case_name}"
        );
        assert!(narrowed.admits_draw_byte_length(52), "{case_name}");
        assert_eq!(
            narrowed.admits_draw_byte_length(probe_width),
            probe_expected,
            "{case_name}"
        );
    }

    for (case_name, requested_bounds) in widening_cases {
        let expected_inner = EntropyDeclarationError::HandleScopeExceedsBounds {
            allowed_bounds: base_declaration.allowed_draw_bounds(),
            requested_bounds,
        };

        // Act
        let result = base_declaration.try_narrow_draw_bounds(requested_bounds);

        // Assert
        assert_eq!(
            result,
            Err(OsEntropyDeclarationError::PortDeclaration(expected_inner)),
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
} // declaration_try_narrow_draw_bounds_narrows_monotonically_and_refuses_widening

/// Covers: CR-05, BRANCH-RESOLVE-FORMS-ZERO-WIDTH, BRANCH-RESOLVE-FORMS-EXCEEDS-CEILING, BRANCH-RESOLVE-FORMS-OUTSIDE-HANDLE-SCOPE
/// Contract: OsEntropyDeclaration::resolve_draw_forms refuses 0 with ZeroRequestedDrawWidth, >4096 with DrawByteLengthExceedsCeiling prior to handle-scope checks, and widths in 1..=4096 outside allowed_draw_bounds with DrawByteLengthOutsideHandleScope.
/// Arrange: default-built OsEntropyDeclaration scoped to 32..=64 and table of refused draw widths (0, 4097, usize::MAX, 1, 31, 65, 4096).
/// Act: evaluate declaration.resolve_draw_forms on each refused width.
/// Assert: 0 returns ZeroRequestedDrawWidth, 4097 and usize::MAX return DrawByteLengthExceedsCeiling against ceiling 4096, and 1, 31, 65, and 4096 return DrawByteLengthOutsideHandleScope against 32..=64.
#[test]
fn declaration_resolve_draw_forms_refuses_zero_ceiling_breach_and_out_of_scope_widths() {
    // Arrange
    let declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let allowed_bounds = declaration.allowed_draw_bounds();
    let cases = [
        (
            "BRANCH-RESOLVE-FORMS-ZERO-WIDTH:zero",
            0_usize,
            OsEntropyDeclarationError::ZeroRequestedDrawWidth,
        ),
        (
            "BRANCH-RESOLVE-FORMS-EXCEEDS-CEILING:just-above-4096",
            4097_usize,
            OsEntropyDeclarationError::DrawByteLengthExceedsCeiling {
                draw_byte_length: 4097,
                ceiling_byte_length: OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-RESOLVE-FORMS-EXCEEDS-CEILING:usize-max",
            usize::MAX,
            OsEntropyDeclarationError::DrawByteLengthExceedsCeiling {
                draw_byte_length: usize::MAX,
                ceiling_byte_length: OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-RESOLVE-FORMS-OUTSIDE-HANDLE-SCOPE:family-min-below-scope",
            1_usize,
            OsEntropyDeclarationError::DrawByteLengthOutsideHandleScope {
                draw_byte_length: 1,
                allowed_bounds,
            },
        ),
        (
            "BRANCH-RESOLVE-FORMS-OUTSIDE-HANDLE-SCOPE:just-below-scope-min",
            31_usize,
            OsEntropyDeclarationError::DrawByteLengthOutsideHandleScope {
                draw_byte_length: 31,
                allowed_bounds,
            },
        ),
        (
            "BRANCH-RESOLVE-FORMS-OUTSIDE-HANDLE-SCOPE:just-above-scope-max",
            65_usize,
            OsEntropyDeclarationError::DrawByteLengthOutsideHandleScope {
                draw_byte_length: 65,
                allowed_bounds,
            },
        ),
        (
            "BRANCH-RESOLVE-FORMS-OUTSIDE-HANDLE-SCOPE:family-max-above-scope",
            4096_usize,
            OsEntropyDeclarationError::DrawByteLengthOutsideHandleScope {
                draw_byte_length: 4096,
                allowed_bounds,
            },
        ),
    ];

    for (case_name, draw_byte_length, expected_error) in cases {
        // Act
        let result = declaration.resolve_draw_forms(draw_byte_length);

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
    }
} // declaration_resolve_draw_forms_refuses_zero_ceiling_breach_and_out_of_scope_widths

/// Covers: CR-05, BRANCH-RESOLVE-FORMS-VALID
/// Contract: OsEntropyDeclaration::resolve_draw_forms projects EntropyPlanParams, FreshDraw, SecretRandomBytes, raw and 6-byte-framed memory-only SecretFormDescriptor::EntropyDraw descriptors, request_encoding_byte_length 6, and framed_draw_encoding_byte_length for admitted widths.
/// Arrange: FullMemberDomain OsEntropyDeclaration (1..=4096), default-built OsEntropyResolvedForms (32 bytes), and table of valid widths paired with independent expected framed byte lengths ((1, 7), (32, 38), (48, 54), (4096, 4102)).
/// Act: evaluate declaration.resolve_draw_forms across every valid width row.
/// Assert: every projected descriptor, custody class (MemoryOnly), and frame length matches independent literals; width 32 equals default-built OsEntropyResolvedForms while non-default widths do not.
#[test]
fn declaration_resolve_draw_forms_projects_slot_and_memory_only_secret_forms_with_checked_frame_lengths()
 {
    // Arrange
    let declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides {
            scope: Some(OsEntropyDeclarationScope::FullMemberDomain),
        });
    let default_built_forms =
        build_os_entropy_resolved_forms(OsEntropyResolvedFormsOverrides::default());
    let cases = [
        ("BRANCH-RESOLVE-FORMS-VALID:min-1", 1_usize, 7_usize, false),
        (
            "BRANCH-RESOLVE-FORMS-VALID:default-32",
            32_usize,
            38_usize,
            true,
        ),
        (
            "BRANCH-RESOLVE-FORMS-VALID:interior-48",
            48_usize,
            54_usize,
            false,
        ),
        (
            "BRANCH-RESOLVE-FORMS-VALID:max-4096",
            4096_usize,
            4102_usize,
            false,
        ),
    ];

    for (case_name, draw_width, expected_framed_len, matches_default_builder) in cases {
        // Act
        let resolved = declaration
            .resolve_draw_forms(draw_width)
            .expect("admitted width within 1..=4096 must project forms");

        // Assert
        assert_eq!(
            resolved.plan_params,
            EntropyPlanParams {
                draw_byte_length: draw_width,
            },
            "{case_name}"
        );
        assert_eq!(
            resolved.request_form,
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: draw_width,
            },
            "{case_name}"
        );
        assert_eq!(
            resolved.draw_form,
            EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: draw_width,
            },
            "{case_name}"
        );
        assert_eq!(
            resolved.payload_secret_form,
            SecretFormDescriptor::EntropyDraw {
                declared_byte_length: draw_width,
            },
            "{case_name}"
        );
        assert_eq!(
            resolved.payload_secret_form.custody_class(),
            SecretCustodyClass::MemoryOnly,
            "{case_name}"
        );
        assert_eq!(
            resolved.framed_encoding_secret_form,
            SecretFormDescriptor::EntropyDraw {
                declared_byte_length: expected_framed_len,
            },
            "{case_name}"
        );
        assert_eq!(
            resolved.framed_encoding_secret_form.custody_class(),
            SecretCustodyClass::MemoryOnly,
            "{case_name}"
        );
        assert_eq!(resolved.request_encoding_byte_length, 6, "{case_name}");
        assert_eq!(
            resolved.framed_draw_encoding_byte_length, expected_framed_len,
            "{case_name}"
        );
        assert_eq!(
            resolved == default_built_forms,
            matches_default_builder,
            "{case_name}"
        );
    }
} // declaration_resolve_draw_forms_projects_slot_and_memory_only_secret_forms_with_checked_frame_lengths
