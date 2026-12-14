//! Unit tests proving four-slot [`super::declare_os_entropy`] scope delegation and [`OsEntropyDeclarationError`] secret-free diagnostics and [`std::error::Error::source`] downcasting.

use std::error::Error;

use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides, EntropyIdentifier,
    MAX_ENTROPY_DRAW_BYTE_LENGTH, build_entropy_draw_bounds,
};

use crate::settings::{
    DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH, DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH,
    OS_ENTROPY_MAX_DRAW_BYTE_LENGTH, OsEntropySettingsConstructorParamsOverrides,
    build_os_entropy_settings,
};

use super::declare_os_entropy;
use super::interface::{DeclareOsEntropyFn, OsEntropyDeclarationError, OsEntropyDeclarationScope};
use super::mock::{
    DeclareOsEntropyDepsOverrides, DeclareOsEntropyParamsOverrides,
    DeclareOsEntropyPayloadOverrides, DeclareOsEntropySuccessReturnOverrides,
    OsEntropyDeclarationConstructorParamsOverrides, build_declare_os_entropy_deps,
    build_declare_os_entropy_params, build_declare_os_entropy_payload,
    build_declare_os_entropy_success_return, build_os_entropy_declaration, mock_declare_os_entropy,
};

/// Covers: CR-05, BRANCH-DECLARE-OS-ENTROPY-REFUSE-INVALID-SCOPE, BRANCH-DECLARE-OS-ENTROPY-SUCCESS
/// Contract: declare_os_entropy conforms to DeclareOsEntropyFn, refuses invalid ExplicitDrawBounds via PortDeclaration, and returns Ok(DeclareOsEntropySuccessReturn { declaration }) across FullMemberDomain, AdmittedSettings, and valid ExplicitDrawBounds scopes.
/// Arrange: built fieldless deps and payload, DeclareOsEntropyFn pointers for declare_os_entropy and mock_declare_os_entropy, invalid ExplicitDrawBounds table (0..=64, 16..=4097, 96..=24), and valid scope table (FullMemberDomain, AdmittedSettings 20..=80, ExplicitDrawBounds 12..=44).
/// Act: invoke declare_os_entropy across all invalid and valid scope rows and invoke mock_declare_os_entropy on the 12..=44 params.
/// Assert: invalid rows return Err(PortDeclaration(expected_inner)) with matching Error::source downcast, valid rows return Ok(expected_return) preserving 1..=4096 member_draw_bounds and binding the row's allowed_draw_bounds, and mock_declare_os_entropy returns the distinct 32..=64 built default.
#[test]
fn declare_os_entropy_refuses_invalid_explicit_bounds_and_admits_all_valid_scope_variants() {
    // Arrange
    let deps = build_declare_os_entropy_deps(DeclareOsEntropyDepsOverrides::default());
    let payload = build_declare_os_entropy_payload(DeclareOsEntropyPayloadOverrides::default());
    let expected_member_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default());
    let declare_fn: DeclareOsEntropyFn = declare_os_entropy;
    let mock_fn: DeclareOsEntropyFn = mock_declare_os_entropy;
    let invalid_cases = [
        (
            "BRANCH-DECLARE-OS-ENTROPY-REFUSE-INVALID-SCOPE:zero-min",
            build_declare_os_entropy_params(DeclareOsEntropyParamsOverrides {
                scope: Some(OsEntropyDeclarationScope::ExplicitDrawBounds {
                    min_draw_byte_length: 0,
                    max_draw_byte_length: 64,
                }),
            }),
            EntropyDeclarationError::ZeroMinDrawByteLength,
        ),
        (
            "BRANCH-DECLARE-OS-ENTROPY-REFUSE-INVALID-SCOPE:exceeds-ceiling",
            build_declare_os_entropy_params(DeclareOsEntropyParamsOverrides {
                scope: Some(OsEntropyDeclarationScope::ExplicitDrawBounds {
                    min_draw_byte_length: 16,
                    max_draw_byte_length: 4097,
                }),
            }),
            EntropyDeclarationError::MaxDrawByteLengthExceedsFamilyCeiling {
                max_draw_byte_length: 4097,
                ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-DECLARE-OS-ENTROPY-REFUSE-INVALID-SCOPE:inverted",
            build_declare_os_entropy_params(DeclareOsEntropyParamsOverrides {
                scope: Some(OsEntropyDeclarationScope::ExplicitDrawBounds {
                    min_draw_byte_length: 96,
                    max_draw_byte_length: 24,
                }),
            }),
            EntropyDeclarationError::InvertedDrawBounds {
                min_draw_byte_length: 96,
                max_draw_byte_length: 24,
            },
        ),
    ];
    let valid_cases = [
        (
            "BRANCH-DECLARE-OS-ENTROPY-SUCCESS:full-member-domain",
            OsEntropyDeclarationScope::FullMemberDomain,
            1_usize,
            4096_usize,
        ),
        (
            "BRANCH-DECLARE-OS-ENTROPY-SUCCESS:admitted-settings-20-80",
            OsEntropyDeclarationScope::AdmittedSettings {
                settings: build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
                    min_draw_byte_length: Some(20),
                    max_draw_byte_length: Some(80),
                }),
            },
            20_usize,
            80_usize,
        ),
        (
            "BRANCH-DECLARE-OS-ENTROPY-SUCCESS:explicit-bounds-12-44",
            OsEntropyDeclarationScope::ExplicitDrawBounds {
                min_draw_byte_length: 12,
                max_draw_byte_length: 44,
            },
            12_usize,
            44_usize,
        ),
    ];

    for (case_name, invalid_params, expected_inner) in invalid_cases {
        // Act
        let result = declare_fn(&deps, invalid_params, payload);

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

    for (case_name, scope, expected_min, expected_max) in valid_cases {
        let params =
            build_declare_os_entropy_params(DeclareOsEntropyParamsOverrides { scope: Some(scope) });
        let expected_declaration =
            build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides {
                scope: Some(scope),
            });
        let expected_return =
            build_declare_os_entropy_success_return(DeclareOsEntropySuccessReturnOverrides {
                declaration: Some(expected_declaration),
            });
        let expected_allowed_bounds =
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(expected_min),
                max_draw_byte_length: Some(expected_max),
            });

        // Act
        let result = declare_fn(&deps, params, payload);

        // Assert
        assert_eq!(result, Ok(expected_return), "{case_name}");
        let success = result.expect("valid scope must succeed");
        assert_eq!(
            success.declaration.identifier(),
            EntropyIdentifier::Os,
            "{case_name}"
        );
        assert_eq!(
            success.declaration.member_draw_bounds(),
            expected_member_bounds,
            "{case_name}"
        );
        assert_eq!(
            success.declaration.allowed_draw_bounds(),
            expected_allowed_bounds,
            "{case_name}"
        );
    }

    // Act
    let non_default_params = build_declare_os_entropy_params(DeclareOsEntropyParamsOverrides {
        scope: Some(OsEntropyDeclarationScope::ExplicitDrawBounds {
            min_draw_byte_length: 12,
            max_draw_byte_length: 44,
        }),
    });
    let mocked = mock_fn(&deps, non_default_params, payload)
        .expect("function mock returns valid built default");

    // Assert
    assert_eq!(
        mocked
            .declaration
            .allowed_draw_bounds()
            .min_draw_byte_length(),
        DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH
    );
    assert_eq!(
        mocked
            .declaration
            .allowed_draw_bounds()
            .max_draw_byte_length(),
        DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH
    );
} // declare_os_entropy_refuses_invalid_explicit_bounds_and_admits_all_valid_scope_variants

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-05, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECLARATION-ERROR-SOURCE-PORT, BRANCH-DECLARATION-ERROR-SOURCE-LOCAL
/// Contract: OsEntropyDeclarationError is Send + Sync + 'static, formats secret-free diagnostics across all four closed variants, returns None from Error::source on all three local variants, and downcasts Error::source to &EntropyDeclarationError on PortDeclaration.
/// Arrange: PortDeclaration(ZeroMinDrawByteLength) error and local ZeroRequestedDrawWidth, DrawByteLengthExceedsCeiling (5000 vs 4096), and DrawByteLengthOutsideHandleScope (16 vs 32..=64) errors.
/// Act: format each variant via Display and evaluate std::error::Error::source across all four variants.
/// Assert: PortDeclaration Display contains the inner error message and downcasts source() to Some(EntropyDeclarationError::ZeroMinDrawByteLength); all three local variants have source() == None and format their exact non-secret bound facts.
#[test]
fn declaration_error_formats_secret_free_diagnostics_and_exposes_port_declaration_source() {
    // Arrange
    assert_send_sync_static::<OsEntropyDeclarationError>();
    let inner_port_error = EntropyDeclarationError::ZeroMinDrawByteLength;
    let port_error = OsEntropyDeclarationError::PortDeclaration(inner_port_error);
    let allowed_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(64),
    });
    let local_cases = [
        (
            "BRANCH-DECLARATION-ERROR-SOURCE-LOCAL:zero-width",
            OsEntropyDeclarationError::ZeroRequestedDrawWidth,
            &["0"][..],
        ),
        (
            "BRANCH-DECLARATION-ERROR-SOURCE-LOCAL:exceeds-ceiling",
            OsEntropyDeclarationError::DrawByteLengthExceedsCeiling {
                draw_byte_length: 5000,
                ceiling_byte_length: OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
            },
            &["5000", "4096"][..],
        ),
        (
            "BRANCH-DECLARATION-ERROR-SOURCE-LOCAL:outside-handle-scope",
            OsEntropyDeclarationError::DrawByteLengthOutsideHandleScope {
                draw_byte_length: 16,
                allowed_bounds,
            },
            &["16", "32", "64"][..],
        ),
    ];

    // Act
    let port_display = format!("{port_error}");
    let recovered_port_error = port_error
        .source()
        .and_then(|source| source.downcast_ref::<EntropyDeclarationError>())
        .copied();

    // Assert
    assert!(port_display.contains(&inner_port_error.to_string()));
    assert_eq!(recovered_port_error, Some(inner_port_error));
    for (case_name, local_error, expected_substrings) in local_cases {
        let rendered = format!("{local_error}");
        for expected_substring in expected_substrings {
            assert!(
                rendered.contains(expected_substring),
                "{case_name}: {rendered}"
            );
        }
        assert!(local_error.source().is_none(), "{case_name}");
    }
} // declaration_error_formats_secret_free_diagnostics_and_exposes_port_declaration_source
