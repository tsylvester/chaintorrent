//! Unit tests proving [`OsEntropyDeclaration::try_new`] across all closed [`OsEntropyDeclarationScope`] variants, canonical static member metadata constants, [`OsEntropyDeclaration`] inspection accessors, and holder-scoped draw-width membership.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError,
    EntropyDeclarationOrigin, EntropyDrawBoundsConstructorParamsOverrides, EntropyEffectProfile,
    EntropyHandleScopeConstructorParamsOverrides, EntropyIdentifier, EntropyInnerSelections,
    EntropyOutputInheritance, EntropyPostAdmissionFailureCapability, EntropySlotRelation,
    MAX_ENTROPY_DRAW_BYTE_LENGTH, build_entropy_declaration, build_entropy_draw_bounds,
    build_entropy_handle_scope,
};

use crate::settings::{OsEntropySettingsConstructorParamsOverrides, build_os_entropy_settings};

use super::interface::{
    OS_ENTROPY_DECLARATION_PARAMS, OS_ENTROPY_EMITTED_CUSTODY_CLASS,
    OS_ENTROPY_EMITTED_MATERIAL_KIND, OsEntropyDeclaration, OsEntropyDeclarationError,
    OsEntropyDeclarationScope,
};
use super::mock::{
    OsEntropyDeclarationConstructorParamsOverrides, build_os_entropy_declaration,
    build_os_entropy_declaration_constructor_params,
};

/// Covers: CR-05, BRANCH-DECLARATION-NEW-FULL-DOMAIN, BRANCH-DECLARATION-INSPECT-IDENTIFIER, BRANCH-DECLARATION-INSPECT-MEMBER-DECLARATION, BRANCH-DECLARATION-INSPECT-SCOPED-DECLARATION, BRANCH-DECLARATION-INSPECT-BOUNDS-AND-SCOPE, BRANCH-DECLARATION-INSPECT-EMITTED-CUSTODY
/// Contract: OsEntropyDeclaration::try_new with FullMemberDomain binds member_declaration, scoped_declaration, and handle_scope over 1..=4096 and exposes canonical EntropyIdentifier::Os metadata and memory-only EntropyDraw custody.
/// Arrange: constructor params overridden to FullMemberDomain, independent expected full-domain EntropyDeclaration, EntropyDrawBounds (1..=4096), and EntropyHandleScope, plus counterfactual default-built 32..=64 declaration.
/// Act: invoke OsEntropyDeclaration::try_new with FullMemberDomain and query all inspection accessors.
/// Assert: canonical static constants match independent literals, identifier is EntropyIdentifier::Os, member_declaration and scoped_declaration both equal the full 1..=4096 static declaration, member_draw_bounds and allowed_draw_bounds span 1..=4096, handle_scope matches full-domain scope, emitted_material_kind is EntropyDraw, emitted_custody_class is MemoryOnly, and FullMemberDomain differs from counterfactual 32..=64 declaration.
#[test]
fn declaration_try_new_full_member_domain_binds_full_static_bounds_and_metadata() {
    // Arrange
    let params = build_os_entropy_declaration_constructor_params(
        OsEntropyDeclarationConstructorParamsOverrides {
            scope: Some(OsEntropyDeclarationScope::FullMemberDomain),
        },
    );
    let expected_member_declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let expected_full_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default());
    let expected_full_scope =
        build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides::default());
    let counterfactual_interior =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());

    // Act
    let declaration =
        OsEntropyDeclaration::try_new(params).expect("FullMemberDomain must construct cleanly");

    // Assert
    assert_eq!(
        OS_ENTROPY_EMITTED_MATERIAL_KIND,
        SecretMaterialKind::EntropyDraw
    );
    assert_eq!(
        OS_ENTROPY_EMITTED_CUSTODY_CLASS,
        SecretCustodyClass::MemoryOnly
    );
    assert_eq!(
        OS_ENTROPY_DECLARATION_PARAMS.identifier,
        EntropyIdentifier::Os
    );
    assert_eq!(OS_ENTROPY_DECLARATION_PARAMS.min_draw_byte_length, 1);
    assert_eq!(OS_ENTROPY_DECLARATION_PARAMS.max_draw_byte_length, 4096);
    assert_eq!(
        OS_ENTROPY_DECLARATION_PARAMS.slot_relation,
        EntropySlotRelation::RequestWidthMatchesPlanDrawWidth
    );
    assert_eq!(
        OS_ENTROPY_DECLARATION_PARAMS.output_inheritance,
        EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams
    );
    assert_eq!(
        OS_ENTROPY_DECLARATION_PARAMS.inner_selections,
        EntropyInnerSelections::None
    );
    assert_eq!(
        OS_ENTROPY_DECLARATION_PARAMS.effect_profile,
        EntropyEffectProfile::NoIrreversibleEffect
    );
    assert_eq!(
        OS_ENTROPY_DECLARATION_PARAMS.post_admission_failure,
        EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt
    );
    assert_eq!(
        OS_ENTROPY_DECLARATION_PARAMS.origin,
        EntropyDeclarationOrigin::Static
    );
    assert_eq!(declaration.identifier(), EntropyIdentifier::Os);
    assert_eq!(
        declaration.member_declaration(),
        expected_member_declaration
    );
    assert_eq!(
        declaration.scoped_declaration(),
        expected_member_declaration
    );
    assert_eq!(declaration.member_draw_bounds(), expected_full_bounds);
    assert_eq!(declaration.allowed_draw_bounds(), expected_full_bounds);
    assert_eq!(declaration.handle_scope(), expected_full_scope);
    assert_eq!(
        declaration.emitted_material_kind(),
        SecretMaterialKind::EntropyDraw
    );
    assert_eq!(
        declaration.emitted_custody_class(),
        SecretCustodyClass::MemoryOnly
    );
    assert_ne!(declaration, counterfactual_interior);
} // declaration_try_new_full_member_domain_binds_full_static_bounds_and_metadata

/// Covers: CR-05, BRANCH-DECLARATION-NEW-ADMITTED-SETTINGS, BRANCH-DECLARATION-INSPECT-MEMBER-DECLARATION, BRANCH-DECLARATION-INSPECT-SCOPED-DECLARATION, BRANCH-DECLARATION-INSPECT-BOUNDS-AND-SCOPE
/// Contract: OsEntropyDeclaration::try_new with AdmittedSettings preserves full-domain member_declaration (1..=4096) while narrowing scoped_declaration and handle_scope to settings.handle_scope().
/// Arrange: OsEntropySettings built over non-default interior bounds 20..=96 and constructor params carrying AdmittedSettings { settings }.
/// Act: invoke OsEntropyDeclaration::try_new and inspect member_declaration, scoped_declaration, member_draw_bounds, handle_scope, and allowed_draw_bounds.
/// Assert: member_declaration and member_draw_bounds span 1..=4096, scoped_declaration and allowed_draw_bounds span 20..=96, handle_scope equals settings.handle_scope(), and scoped_declaration differs from member_declaration.
#[test]
fn declaration_try_new_admitted_settings_narrows_scoped_declaration_while_preserving_member_domain()
{
    // Arrange
    let settings = build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
        min_draw_byte_length: Some(20),
        max_draw_byte_length: Some(96),
    });
    let params = build_os_entropy_declaration_constructor_params(
        OsEntropyDeclarationConstructorParamsOverrides {
            scope: Some(OsEntropyDeclarationScope::AdmittedSettings { settings }),
        },
    );
    let expected_member_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default());
    let expected_holder_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
            min_draw_byte_length: Some(20),
            max_draw_byte_length: Some(96),
        });
    let expected_scoped_declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(20),
            max_draw_byte_length: Some(96),
            ..Default::default()
        });

    // Act
    let declaration =
        OsEntropyDeclaration::try_new(params).expect("admitted 20..=96 settings must construct");

    // Assert
    assert_eq!(declaration.member_draw_bounds(), expected_member_bounds);
    assert_eq!(
        declaration.member_declaration().draw_bounds(),
        expected_member_bounds
    );
    assert_eq!(
        declaration.scoped_declaration(),
        expected_scoped_declaration
    );
    assert_eq!(declaration.allowed_draw_bounds(), expected_holder_bounds);
    assert_eq!(declaration.handle_scope(), settings.handle_scope());
    assert_ne!(
        declaration.scoped_declaration(),
        declaration.member_declaration()
    );
} // declaration_try_new_admitted_settings_narrows_scoped_declaration_while_preserving_member_domain

/// Covers: CR-05, BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-INVALID
/// Contract: OsEntropyDeclaration::try_new with ExplicitDrawBounds violating 1 <= min <= max <= 4096 surfaces ZeroMinDrawByteLength, MaxDrawByteLengthExceedsFamilyCeiling, and InvertedDrawBounds intact inside OsEntropyDeclarationError::PortDeclaration.
/// Arrange: table of invalid ExplicitDrawBounds constructor params covering 0..=64, 0..=0, 32..=4097, and 128..=64.
/// Act: evaluate OsEntropyDeclaration::try_new on each invalid row and downcast Error::source.
/// Assert: each row returns Err(OsEntropyDeclarationError::PortDeclaration(expected_inner)) and downcasts Error::source to Some(expected_inner).
#[test]
fn declaration_try_new_explicit_draw_bounds_refuses_zero_min_ceiling_breach_and_inverted_intervals()
{
    // Arrange
    let cases = [
        (
            "BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-INVALID:zero-min",
            build_os_entropy_declaration_constructor_params(
                OsEntropyDeclarationConstructorParamsOverrides {
                    scope: Some(OsEntropyDeclarationScope::ExplicitDrawBounds {
                        min_draw_byte_length: 0,
                        max_draw_byte_length: 64,
                    }),
                },
            ),
            EntropyDeclarationError::ZeroMinDrawByteLength,
        ),
        (
            "BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-INVALID:both-zero",
            build_os_entropy_declaration_constructor_params(
                OsEntropyDeclarationConstructorParamsOverrides {
                    scope: Some(OsEntropyDeclarationScope::ExplicitDrawBounds {
                        min_draw_byte_length: 0,
                        max_draw_byte_length: 0,
                    }),
                },
            ),
            EntropyDeclarationError::ZeroMinDrawByteLength,
        ),
        (
            "BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-INVALID:exceeds-ceiling",
            build_os_entropy_declaration_constructor_params(
                OsEntropyDeclarationConstructorParamsOverrides {
                    scope: Some(OsEntropyDeclarationScope::ExplicitDrawBounds {
                        min_draw_byte_length: 32,
                        max_draw_byte_length: 4097,
                    }),
                },
            ),
            EntropyDeclarationError::MaxDrawByteLengthExceedsFamilyCeiling {
                max_draw_byte_length: 4097,
                ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-INVALID:inverted",
            build_os_entropy_declaration_constructor_params(
                OsEntropyDeclarationConstructorParamsOverrides {
                    scope: Some(OsEntropyDeclarationScope::ExplicitDrawBounds {
                        min_draw_byte_length: 128,
                        max_draw_byte_length: 64,
                    }),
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
        let result = OsEntropyDeclaration::try_new(params);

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
} // declaration_try_new_explicit_draw_bounds_refuses_zero_min_ceiling_breach_and_inverted_intervals

/// Covers: CR-05, BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-VALID
/// Contract: OsEntropyDeclaration::try_new with ExplicitDrawBounds satisfying 1 <= min <= max <= 4096 preserves full-domain member_declaration (1..=4096) and narrows scoped_declaration and handle_scope to min..=max.
/// Arrange: table of valid ExplicitDrawBounds constructor params covering singletons [1, 1] and [4096, 4096], full domain [1, 4096], and interior interval [18, 72].
/// Act: construct OsEntropyDeclaration::try_new for each row and inspect member_draw_bounds, scoped_declaration, allowed_draw_bounds, and handle_scope.
/// Assert: member_draw_bounds spans 1..=4096 and scoped_declaration, allowed_draw_bounds, and handle_scope match the row's independent [expected_min, expected_max] interval.
#[test]
fn declaration_try_new_explicit_draw_bounds_admits_boundary_and_interior_intervals() {
    // Arrange
    let expected_member_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default());
    let cases = [
        (
            "BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-VALID:min-singleton",
            build_os_entropy_declaration_constructor_params(
                OsEntropyDeclarationConstructorParamsOverrides {
                    scope: Some(OsEntropyDeclarationScope::ExplicitDrawBounds {
                        min_draw_byte_length: 1,
                        max_draw_byte_length: 1,
                    }),
                },
            ),
            1_usize,
            1_usize,
        ),
        (
            "BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-VALID:max-singleton",
            build_os_entropy_declaration_constructor_params(
                OsEntropyDeclarationConstructorParamsOverrides {
                    scope: Some(OsEntropyDeclarationScope::ExplicitDrawBounds {
                        min_draw_byte_length: 4096,
                        max_draw_byte_length: 4096,
                    }),
                },
            ),
            4096_usize,
            4096_usize,
        ),
        (
            "BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-VALID:full-domain",
            build_os_entropy_declaration_constructor_params(
                OsEntropyDeclarationConstructorParamsOverrides {
                    scope: Some(OsEntropyDeclarationScope::ExplicitDrawBounds {
                        min_draw_byte_length: 1,
                        max_draw_byte_length: 4096,
                    }),
                },
            ),
            1_usize,
            4096_usize,
        ),
        (
            "BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-VALID:interior-18-72",
            build_os_entropy_declaration_constructor_params(
                OsEntropyDeclarationConstructorParamsOverrides {
                    scope: Some(OsEntropyDeclarationScope::ExplicitDrawBounds {
                        min_draw_byte_length: 18,
                        max_draw_byte_length: 72,
                    }),
                },
            ),
            18_usize,
            72_usize,
        ),
    ];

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
        let declaration =
            OsEntropyDeclaration::try_new(params).expect("valid explicit bounds must construct");

        // Assert
        assert_eq!(
            declaration.member_draw_bounds(),
            expected_member_bounds,
            "{case_name}"
        );
        assert_eq!(
            declaration.scoped_declaration().draw_bounds(),
            expected_holder_bounds,
            "{case_name}"
        );
        assert_eq!(
            declaration.allowed_draw_bounds(),
            expected_holder_bounds,
            "{case_name}"
        );
        assert_eq!(declaration.handle_scope(), expected_scope, "{case_name}");
        assert_eq!(
            declaration.allowed_draw_bounds().min_draw_byte_length(),
            expected_min,
            "{case_name}"
        );
        assert_eq!(
            declaration.allowed_draw_bounds().max_draw_byte_length(),
            expected_max,
            "{case_name}"
        );
    }
} // declaration_try_new_explicit_draw_bounds_admits_boundary_and_interior_intervals

/// Covers: CR-05, BRANCH-DECLARATION-ADMITS-DRAW-WIDTH, BRANCH-DECLARATION-REJECTS-DRAW-WIDTH
/// Contract: OsEntropyDeclaration::admits_draw_byte_length returns true only within the active holder handle_scope and returns false outside it even when draw_byte_length lies within the wider 1..=4096 operating-system adapter domain.
/// Arrange: default-built OsEntropyDeclaration scoped to 32..=64 and candidate widths spanning inside (32, 48, 64) and outside (0, 1, 31, 65, 4096, 8192).
/// Act: evaluate declaration.admits_draw_byte_length across every candidate width.
/// Assert: 32, 48, and 64 return true while 0, 1, 31, 65, 4096, and 8192 return false.
#[test]
fn declaration_admits_draw_byte_length_enforces_holder_handle_scope_within_os_domain() {
    // Arrange
    let declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let cases = [
        (
            "BRANCH-DECLARATION-ADMITS-DRAW-WIDTH:lower-bound",
            32_usize,
            true,
        ),
        (
            "BRANCH-DECLARATION-ADMITS-DRAW-WIDTH:interior",
            48_usize,
            true,
        ),
        (
            "BRANCH-DECLARATION-ADMITS-DRAW-WIDTH:upper-bound",
            64_usize,
            true,
        ),
        ("BRANCH-DECLARATION-REJECTS-DRAW-WIDTH:zero", 0_usize, false),
        (
            "BRANCH-DECLARATION-REJECTS-DRAW-WIDTH:family-min-below-holder",
            1_usize,
            false,
        ),
        (
            "BRANCH-DECLARATION-REJECTS-DRAW-WIDTH:just-below-holder-min",
            31_usize,
            false,
        ),
        (
            "BRANCH-DECLARATION-REJECTS-DRAW-WIDTH:just-above-holder-max",
            65_usize,
            false,
        ),
        (
            "BRANCH-DECLARATION-REJECTS-DRAW-WIDTH:family-max-above-holder",
            4096_usize,
            false,
        ),
        (
            "BRANCH-DECLARATION-REJECTS-DRAW-WIDTH:above-family-ceiling",
            8192_usize,
            false,
        ),
    ];

    for (case_name, candidate_width, expected_admitted) in cases {
        // Act
        let admitted = declaration.admits_draw_byte_length(candidate_width);

        // Assert
        assert_eq!(admitted, expected_admitted, "{case_name}");
    }
} // declaration_admits_draw_byte_length_enforces_holder_handle_scope_within_os_domain

/// Covers: CR-05, BRANCH-CLOSED-SET-ORDER
/// Contract: OsEntropyDeclarationScope derives total Ord across FullMemberDomain, AdmittedSettings, and ExplicitDrawBounds and deduplicates deterministically in BTreeSet.
/// Arrange: ascending OsEntropyDeclarationScope samples across all three variants.
/// Act: check adjacent Ord windows and collect reversed samples into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and BTreeSet reproduces the ascending samples.
#[test]
fn declaration_scope_satisfies_canonical_ord_and_btreeset_ordering() {
    use crate::settings::{OsEntropySettingsConstructorParamsOverrides, build_os_entropy_settings};
    use std::collections::BTreeSet;

    // Arrange
    let s1 = build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(32),
    });
    let s2 = build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
    });
    let ascending = [
        OsEntropyDeclarationScope::FullMemberDomain,
        OsEntropyDeclarationScope::AdmittedSettings { settings: s1 },
        OsEntropyDeclarationScope::AdmittedSettings { settings: s2 },
        OsEntropyDeclarationScope::ExplicitDrawBounds {
            min_draw_byte_length: 16,
            max_draw_byte_length: 32,
        },
        OsEntropyDeclarationScope::ExplicitDrawBounds {
            min_draw_byte_length: 16,
            max_draw_byte_length: 64,
        },
    ];

    // Act
    let set: BTreeSet<OsEntropyDeclarationScope> = ascending.iter().rev().copied().collect();

    // Assert
    assert!(ascending.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(set.into_iter().collect::<Vec<_>>(), ascending);
} // declaration_scope_satisfies_canonical_ord_and_btreeset_ordering
