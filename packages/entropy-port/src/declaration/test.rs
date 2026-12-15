//! Unit tests proving member identifier, draw-width interval bounds, holder handle scopes, and form-descriptor branches of [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};

use super::interface::{
    EntropyDeclarationError, EntropyDrawBounds, EntropyHandleScope, EntropyIdentifier,
    MAX_ENTROPY_DRAW_BYTE_LENGTH, MIN_ENTROPY_DRAW_BYTE_LENGTH, RANDOM_BYTES_SLOT_NAME,
    REQUEST_SLOT_NAME,
};
use super::mock::{
    EntropyDrawBoundsConstructorParamsOverrides, EntropyDrawFormDescriptorOverrides,
    EntropyHandleScopeConstructorParamsOverrides, EntropyRequestFormDescriptorOverrides,
    build_entropy_draw_bounds, build_entropy_draw_bounds_constructor_params,
    build_entropy_draw_form_descriptor, build_entropy_handle_scope,
    build_entropy_handle_scope_constructor_params, build_entropy_request_form_descriptor,
};

/// Covers: CR-05, BRANCH-IDENTIFIER-SPELLING
/// Contract: EntropyIdentifier::ALL enumerates only EntropyIdentifier::Os with zero substitute variants and EntropyIdentifier::name returns distinct canonical snake-case spelling "os".
/// Arrange: EntropyIdentifier::ALL and EntropyIdentifier::Os.
/// Act: read EntropyIdentifier::name across every variant in EntropyIdentifier::ALL.
/// Assert: ALL equals [EntropyIdentifier::Os], spelling equals ["os"], and all spellings are distinct.
#[test]
fn identifier_name_returns_canonical_os_spelling_for_all_variants() {
    // Arrange
    let all = EntropyIdentifier::ALL;

    // Act
    let spellings: Vec<&'static str> = all.into_iter().map(EntropyIdentifier::name).collect();

    // Assert
    assert_eq!(all, [EntropyIdentifier::Os]);
    assert_eq!(spellings, vec!["os"]);
    let unique: BTreeSet<&'static str> = spellings.into_iter().collect();
    assert_eq!(unique.len(), 1);
} // identifier_name_returns_canonical_os_spelling_for_all_variants

/// Covers: CR-05, BRANCH-IDENTIFIER-ADMIT-KNOWN-SPELLING
/// Contract: EntropyIdentifier::try_from_name and TryFrom<&str> admit canonical spelling "os" to Ok(EntropyIdentifier::Os).
/// Arrange: canonical boundary string "os" alongside unmapped counterfactual "mock".
/// Act: evaluate try_from_name and TryFrom::try_from on both inputs.
/// Assert: "os" returns Ok(EntropyIdentifier::Os) under both entrypoints while "mock" does not.
#[test]
fn identifier_try_from_name_and_try_from_admit_canonical_os_spelling() {
    // Arrange
    let valid = "os";
    let counterfactual = "mock";

    // Act
    let by_method = EntropyIdentifier::try_from_name(valid);
    let by_trait = EntropyIdentifier::try_from(valid);
    let rejected = EntropyIdentifier::try_from_name(counterfactual);

    // Assert
    assert_eq!(by_method, Ok(EntropyIdentifier::Os));
    assert_eq!(by_trait, Ok(EntropyIdentifier::Os));
    assert_ne!(rejected, Ok(EntropyIdentifier::Os));
} // identifier_try_from_name_and_try_from_admit_canonical_os_spelling

/// Covers: CR-05, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-SPELLING
/// Contract: EntropyIdentifier::try_from_name and TryFrom<&str> refuse empty, non-canonical casing, whitespace-padded, and unrecognized spellings with Err(EntropyDeclarationError::UnknownIdentifierSpelling).
/// Arrange: table of unmapped boundary strings ("", "OS", "Os", " os", "os ", "mock", "substitute", "urandom").
/// Act: call try_from_name and TryFrom::try_from on each unmapped string.
/// Assert: every case returns Err(EntropyDeclarationError::UnknownIdentifierSpelling).
#[test]
fn identifier_try_from_name_refuses_unknown_or_non_canonical_spellings() {
    // Arrange
    let cases = [
        ("BRANCH-IDENTIFIER-REFUSE-UNKNOWN-SPELLING:empty", ""),
        ("BRANCH-IDENTIFIER-REFUSE-UNKNOWN-SPELLING:upper", "OS"),
        ("BRANCH-IDENTIFIER-REFUSE-UNKNOWN-SPELLING:mixed", "Os"),
        (
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-SPELLING:leading-space",
            " os",
        ),
        (
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-SPELLING:trailing-space",
            "os ",
        ),
        ("BRANCH-IDENTIFIER-REFUSE-UNKNOWN-SPELLING:mock", "mock"),
        (
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-SPELLING:substitute",
            "substitute",
        ),
        (
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-SPELLING:urandom",
            "urandom",
        ),
    ];

    for (case_name, input) in cases {
        // Act
        let method_result = EntropyIdentifier::try_from_name(input);
        let trait_result = EntropyIdentifier::try_from(input);

        // Assert
        assert_eq!(
            method_result,
            Err(EntropyDeclarationError::UnknownIdentifierSpelling),
            "{case_name}"
        );
        assert_eq!(
            trait_result,
            Err(EntropyDeclarationError::UnknownIdentifierSpelling),
            "{case_name}"
        );
    }
} // identifier_try_from_name_refuses_unknown_or_non_canonical_spellings

/// Covers: CR-05, BRANCH-IDENTIFIER-DISPLAY
/// Contract: Display on EntropyIdentifier formats the canonical spelling "os".
/// Arrange: EntropyIdentifier::Os.
/// Act: format EntropyIdentifier::Os via std::fmt::Display.
/// Assert: rendered text equals "os".
#[test]
fn identifier_display_writes_canonical_os_spelling() {
    // Arrange
    let identifier = EntropyIdentifier::Os;

    // Act
    let rendered = format!("{identifier}");

    // Assert
    assert_eq!(rendered, "os");
} // identifier_display_writes_canonical_os_spelling

/// Covers: CR-05, BRANCH-DRAW-BOUNDS-ZERO-MINIMUM, BRANCH-DRAW-BOUNDS-MAXIMUM-EXCEEDS-CEILING, BRANCH-DRAW-BOUNDS-INVERTED
/// Contract: EntropyDrawBounds::try_new refuses zero minimum, maximum exceeding MAX_ENTROPY_DRAW_BYTE_LENGTH, and inverted intervals.
/// Arrange: table of invalid EntropyDrawBoundsConstructorParams covering min=0, max=4097, and min=64 > max=32.
/// Act: call EntropyDrawBounds::try_new on each invalid parameter case.
/// Assert: each case returns its exact typed EntropyDeclarationError variant.
#[test]
fn draw_bounds_try_new_refuses_zero_oversized_and_inverted_intervals() {
    // Arrange
    let cases = [
        (
            "BRANCH-DRAW-BOUNDS-ZERO-MINIMUM",
            build_entropy_draw_bounds_constructor_params(
                EntropyDrawBoundsConstructorParamsOverrides {
                    min_draw_byte_length: Some(0),
                    ..Default::default()
                },
            ),
            EntropyDeclarationError::ZeroMinDrawByteLength,
        ),
        (
            "BRANCH-DRAW-BOUNDS-MAXIMUM-EXCEEDS-CEILING",
            build_entropy_draw_bounds_constructor_params(
                EntropyDrawBoundsConstructorParamsOverrides {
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
            "BRANCH-DRAW-BOUNDS-INVERTED",
            build_entropy_draw_bounds_constructor_params(
                EntropyDrawBoundsConstructorParamsOverrides {
                    min_draw_byte_length: Some(64),
                    max_draw_byte_length: Some(32),
                },
            ),
            EntropyDeclarationError::InvertedDrawBounds {
                min_draw_byte_length: 64,
                max_draw_byte_length: 32,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let result = EntropyDrawBounds::try_new(params);

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
    }
} // draw_bounds_try_new_refuses_zero_oversized_and_inverted_intervals

/// Covers: CR-05, BRANCH-DRAW-BOUNDS-VALID, BRANCH-DRAW-BOUNDS-INSPECT
/// Contract: EntropyDrawBounds::try_new admits inclusive intervals within [1, 4096] and exposes exact min and max bounds.
/// Arrange: table of valid constructor params covering [1, 1], [4096, 4096], [1, 4096], and [16, 64].
/// Act: construct EntropyDrawBounds via try_new and read min_draw_byte_length and max_draw_byte_length.
/// Assert: every case returns Ok whose inspected bounds equal the expected independent literals.
#[test]
fn draw_bounds_try_new_admits_valid_intervals_and_inspects_bounds() {
    // Arrange
    let cases = [
        (
            "BRANCH-DRAW-BOUNDS-VALID:min-singleton",
            build_entropy_draw_bounds_constructor_params(
                EntropyDrawBoundsConstructorParamsOverrides {
                    min_draw_byte_length: Some(1),
                    max_draw_byte_length: Some(1),
                },
            ),
            1_usize,
            1_usize,
        ),
        (
            "BRANCH-DRAW-BOUNDS-VALID:max-singleton",
            build_entropy_draw_bounds_constructor_params(
                EntropyDrawBoundsConstructorParamsOverrides {
                    min_draw_byte_length: Some(4096),
                    max_draw_byte_length: Some(4096),
                },
            ),
            4096_usize,
            4096_usize,
        ),
        (
            "BRANCH-DRAW-BOUNDS-VALID:full-family",
            build_entropy_draw_bounds_constructor_params(
                EntropyDrawBoundsConstructorParamsOverrides::default(),
            ),
            MIN_ENTROPY_DRAW_BYTE_LENGTH,
            MAX_ENTROPY_DRAW_BYTE_LENGTH,
        ),
        (
            "BRANCH-DRAW-BOUNDS-INSPECT:interior",
            build_entropy_draw_bounds_constructor_params(
                EntropyDrawBoundsConstructorParamsOverrides {
                    min_draw_byte_length: Some(16),
                    max_draw_byte_length: Some(64),
                },
            ),
            16_usize,
            64_usize,
        ),
    ];

    for (case_name, params, expected_min, expected_max) in cases {
        // Act
        let bounds = EntropyDrawBounds::try_new(params).expect("valid draw bounds");

        // Assert
        assert_eq!(bounds.min_draw_byte_length(), expected_min, "{case_name}");
        assert_eq!(bounds.max_draw_byte_length(), expected_max, "{case_name}");
    }
} // draw_bounds_try_new_admits_valid_intervals_and_inspects_bounds

/// Covers: CR-05, BRANCH-DRAW-BOUNDS-ADMITS-WIDTH, BRANCH-DRAW-BOUNDS-REJECTS-WIDTH
/// Contract: EntropyDrawBounds::admits_draw_byte_length returns true inside [min, max] and false outside [min, max].
/// Arrange: EntropyDrawBounds over [16, 64] alongside interior/boundary widths (16, 32, 64) and outside widths (0, 15, 65, 4096).
/// Act: evaluate admits_draw_byte_length across each candidate width.
/// Assert: widths in [16, 64] return true and widths outside [16, 64] return false.
#[test]
fn draw_bounds_admits_draw_byte_length_discriminates_inside_and_outside_widths() {
    // Arrange
    let bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
    });
    let cases = [
        ("BRANCH-DRAW-BOUNDS-ADMITS-WIDTH:min", 16_usize, true),
        ("BRANCH-DRAW-BOUNDS-ADMITS-WIDTH:interior", 32_usize, true),
        ("BRANCH-DRAW-BOUNDS-ADMITS-WIDTH:max", 64_usize, true),
        ("BRANCH-DRAW-BOUNDS-REJECTS-WIDTH:zero", 0_usize, false),
        (
            "BRANCH-DRAW-BOUNDS-REJECTS-WIDTH:below-min",
            15_usize,
            false,
        ),
        (
            "BRANCH-DRAW-BOUNDS-REJECTS-WIDTH:above-max",
            65_usize,
            false,
        ),
        (
            "BRANCH-DRAW-BOUNDS-REJECTS-WIDTH:ceiling",
            4096_usize,
            false,
        ),
    ];

    for (case_name, width, expected) in cases {
        // Act
        let admitted = bounds.admits_draw_byte_length(width);

        // Assert
        assert_eq!(admitted, expected, "{case_name}");
    }
} // draw_bounds_admits_draw_byte_length_discriminates_inside_and_outside_widths

/// Covers: CR-05, BRANCH-DRAW-BOUNDS-ENCLOSES-SUBINTERVAL, BRANCH-DRAW-BOUNDS-REJECTS-WIDER-INTERVAL
/// Contract: EntropyDrawBounds::encloses returns true for equal or narrower sub-intervals and false when either bound widens.
/// Arrange: outer EntropyDrawBounds [16, 64], sub-intervals ([16, 64], [24, 48], [32, 32]), and wider intervals ([8, 64], [16, 128], [1, 4096]).
/// Act: evaluate outer.encloses(candidate) across every candidate interval.
/// Assert: sub-intervals return true and intervals widening lower, upper, or both bounds return false.
#[test]
fn draw_bounds_encloses_accepts_subintervals_and_rejects_wider_intervals() {
    // Arrange
    let outer = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
    });
    let cases = [
        (
            "BRANCH-DRAW-BOUNDS-ENCLOSES-SUBINTERVAL:equal",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(16),
                max_draw_byte_length: Some(64),
            }),
            true,
        ),
        (
            "BRANCH-DRAW-BOUNDS-ENCLOSES-SUBINTERVAL:strict",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(24),
                max_draw_byte_length: Some(48),
            }),
            true,
        ),
        (
            "BRANCH-DRAW-BOUNDS-ENCLOSES-SUBINTERVAL:singleton",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(32),
                max_draw_byte_length: Some(32),
            }),
            true,
        ),
        (
            "BRANCH-DRAW-BOUNDS-REJECTS-WIDER-INTERVAL:lower-wider",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(8),
                max_draw_byte_length: Some(64),
            }),
            false,
        ),
        (
            "BRANCH-DRAW-BOUNDS-REJECTS-WIDER-INTERVAL:upper-wider",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(16),
                max_draw_byte_length: Some(128),
            }),
            false,
        ),
        (
            "BRANCH-DRAW-BOUNDS-REJECTS-WIDER-INTERVAL:both-wider",
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default()),
            false,
        ),
    ];

    for (case_name, candidate, expected) in cases {
        // Act
        let enclosed = outer.encloses(candidate);

        // Assert
        assert_eq!(enclosed, expected, "{case_name}");
    }
} // draw_bounds_encloses_accepts_subintervals_and_rejects_wider_intervals

/// Covers: CR-05, BRANCH-HANDLE-SCOPE-EXCEEDS-BOUNDS
/// Contract: EntropyHandleScope::try_new refuses holder_draw_bounds widening beyond member_draw_bounds with HandleScopeExceedsBounds.
/// Arrange: member_draw_bounds [16, 128] and holder intervals [8, 64] and [32, 256].
/// Act: evaluate EntropyHandleScope::try_new on each widening parameter set.
/// Assert: both cases return Err(EntropyDeclarationError::HandleScopeExceedsBounds) naming allowed and requested bounds.
#[test]
fn handle_scope_try_new_refuses_holder_bounds_exceeding_member_bounds() {
    // Arrange
    let member_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(128),
    });
    let lower_wider = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(8),
        max_draw_byte_length: Some(64),
    });
    let upper_wider = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(256),
    });
    let cases = [
        (
            "BRANCH-HANDLE-SCOPE-EXCEEDS-BOUNDS:lower",
            build_entropy_handle_scope_constructor_params(
                EntropyHandleScopeConstructorParamsOverrides {
                    member_draw_bounds: Some(member_bounds),
                    holder_draw_bounds: Some(lower_wider),
                },
            ),
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: member_bounds,
                requested_bounds: lower_wider,
            },
        ),
        (
            "BRANCH-HANDLE-SCOPE-EXCEEDS-BOUNDS:upper",
            build_entropy_handle_scope_constructor_params(
                EntropyHandleScopeConstructorParamsOverrides {
                    member_draw_bounds: Some(member_bounds),
                    holder_draw_bounds: Some(upper_wider),
                },
            ),
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: member_bounds,
                requested_bounds: upper_wider,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let result = EntropyHandleScope::try_new(params);

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
    }
} // handle_scope_try_new_refuses_holder_bounds_exceeding_member_bounds

/// Covers: CR-05, BRANCH-HANDLE-SCOPE-VALID, BRANCH-HANDLE-SCOPE-INSPECT-BOUNDS, BRANCH-HANDLE-SCOPE-ADMITS-WIDTH, BRANCH-HANDLE-SCOPE-REJECTS-WIDTH
/// Contract: EntropyHandleScope::try_new stores holder_draw_bounds and admits only widths inside that holder-scoped interval.
/// Arrange: member_draw_bounds [8, 256] and holder_draw_bounds [16, 64] alongside widths 12 (admitted by member, rejected by holder), 16, 32, 64, and 96.
/// Act: construct EntropyHandleScope, read allowed_draw_bounds, and evaluate admits_draw_byte_length on each width.
/// Assert: allowed_draw_bounds equals [16, 64], widths 16/32/64 return true, and widths 12/96 return false.
#[test]
fn handle_scope_enforces_holder_scoped_draw_bounds() {
    // Arrange
    let member_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(8),
        max_draw_byte_length: Some(256),
    });
    let holder_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
    });
    let params = build_entropy_handle_scope_constructor_params(
        EntropyHandleScopeConstructorParamsOverrides {
            member_draw_bounds: Some(member_bounds),
            holder_draw_bounds: Some(holder_bounds),
        },
    );

    // Act
    let scope = EntropyHandleScope::try_new(params).expect("holder bounds enclosed by member");

    // Assert
    assert_eq!(scope.allowed_draw_bounds(), holder_bounds);
    assert!(scope.admits_draw_byte_length(16));
    assert!(scope.admits_draw_byte_length(32));
    assert!(scope.admits_draw_byte_length(64));
    assert!(!scope.admits_draw_byte_length(12));
    assert!(!scope.admits_draw_byte_length(96));
} // handle_scope_enforces_holder_scoped_draw_bounds

/// Covers: CR-05, BRANCH-HANDLE-SCOPE-NARROW-WIDENING-REFUSED, BRANCH-HANDLE-SCOPE-NARROW-VALID
/// Contract: EntropyHandleScope::try_narrow narrows within current allowed_draw_bounds and refuses widening attempts.
/// Arrange: handle scope over [16, 64], valid narrower bounds [32, 32], and widening candidate [16, 128].
/// Act: evaluate scope.try_narrow on [32, 32] and on [16, 128].
/// Assert: [32, 32] returns Ok admitting 32 and rejecting 24; [16, 128] returns Err(HandleScopeExceedsBounds).
#[test]
fn handle_scope_try_narrow_admits_subinterval_and_refuses_widening() {
    // Arrange
    let initial_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
    });
    let scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
        holder_draw_bounds: Some(initial_bounds),
        ..Default::default()
    });
    let narrower = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(32),
    });
    let wider = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(128),
    });

    // Act
    let narrowed = scope
        .try_narrow(narrower)
        .expect("narrower bounds enclosed");
    let widened = scope.try_narrow(wider);

    // Assert
    assert_eq!(narrowed.allowed_draw_bounds(), narrower);
    assert!(narrowed.admits_draw_byte_length(32));
    assert!(!narrowed.admits_draw_byte_length(24));
    assert_eq!(
        widened,
        Err(EntropyDeclarationError::HandleScopeExceedsBounds {
            allowed_bounds: initial_bounds,
            requested_bounds: wider,
        })
    );
} // handle_scope_try_narrow_admits_subinterval_and_refuses_widening

/// Covers: CR-05, BRANCH-REQUEST-FORM-DRAW-BYTE-LENGTH, BRANCH-REQUEST-FORM-DISPLAY
/// Contract: EntropyRequestFormDescriptor extracts draw_byte_length and formats canonical summary entropy_request:fresh_draw:<len>B.
/// Arrange: built FreshDraw request form descriptor overridden to 48 bytes alongside REQUEST_SLOT_NAME and RANDOM_BYTES_SLOT_NAME.
/// Act: read draw_byte_length and format the descriptor via Display.
/// Assert: draw_byte_length equals 48, Display equals "entropy_request:fresh_draw:48B", and slot constants equal "request" and "random_bytes".
#[test]
fn request_form_descriptor_inspects_width_and_renders_canonical_display() {
    // Arrange
    let descriptor = build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
        draw_byte_length: Some(48),
    });

    // Act
    let width = descriptor.draw_byte_length();
    let rendered = format!("{descriptor}");

    // Assert
    assert_eq!(width, 48);
    assert_eq!(rendered, "entropy_request:fresh_draw:48B");
    assert_eq!(REQUEST_SLOT_NAME, "request");
    assert_eq!(RANDOM_BYTES_SLOT_NAME, "random_bytes");
} // request_form_descriptor_inspects_width_and_renders_canonical_display

/// Covers: CR-05, BRANCH-DRAW-FORM-DRAW-BYTE-LENGTH, BRANCH-DRAW-FORM-SECRET-DESCRIPTOR, BRANCH-DRAW-FORM-CUSTODY-CLASS, BRANCH-DRAW-FORM-DISPLAY
/// Contract: EntropyDrawFormDescriptor extracts draw_byte_length, maps to SecretFormDescriptor::EntropyDraw under MemoryOnly custody, and formats entropy_draw:secret_random_bytes:<len>B.
/// Arrange: built SecretRandomBytes draw form descriptor overridden to 64 bytes.
/// Act: evaluate draw_byte_length, secret_form_descriptor, custody_class, and Display formatting.
/// Assert: width equals 64, secret descriptor equals EntropyDraw { declared_byte_length: 64 }, custody class equals MemoryOnly, and Display equals "entropy_draw:secret_random_bytes:64B".
#[test]
fn draw_form_descriptor_maps_to_memory_only_entropy_secret_descriptor_and_display() {
    // Arrange
    let descriptor = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
        draw_byte_length: Some(64),
    });

    // Act
    let width = descriptor.draw_byte_length();
    let secret_descriptor = descriptor.secret_form_descriptor();
    let custody = descriptor.custody_class();
    let rendered = format!("{descriptor}");

    // Assert
    assert_eq!(width, 64);
    assert_eq!(
        secret_descriptor,
        SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 64,
        }
    );
    assert_eq!(custody, SecretCustodyClass::MemoryOnly);
    assert_eq!(rendered, "entropy_draw:secret_random_bytes:64B");
} // draw_form_descriptor_maps_to_memory_only_entropy_secret_descriptor_and_display

/// Covers: CR-05, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier, metadata enum, form descriptor, and per-slot form bundle in declaration derives total Ord matching its ALL slice or ascending draw_byte_length order.
/// Arrange: ALL slices of EntropyIdentifier and all six declaration metadata enums plus ascending width sequences of EntropyRequestFormDescriptor, EntropyDrawFormDescriptor, EntropyInputForms, and EntropyOutputForms.
/// Act: verify strict ascending Ord windows and collect reversed sequences into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and every BTreeSet reproduces canonical ascending order.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    use super::interface::{
        EntropyDeclarationOrigin, EntropyDrawFormDescriptor, EntropyEffectProfile,
        EntropyInnerSelections, EntropyInputForms, EntropyOutputForms, EntropyOutputInheritance,
        EntropyPostAdmissionFailureCapability, EntropyRequestFormDescriptor, EntropySlotRelation,
    };

    fn assert_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
        assert!(all.windows(2).all(|w| w[0] < w[1]));
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange
    let req_forms = [
        EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: 16,
        },
        EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: 32,
        },
        EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: 64,
        },
    ];
    let draw_forms = [
        EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: 16,
        },
        EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: 32,
        },
        EntropyDrawFormDescriptor::SecretRandomBytes {
            draw_byte_length: 64,
        },
    ];
    let input_bundles = req_forms.map(|request| EntropyInputForms { request });
    let output_bundles = draw_forms.map(|random_bytes| EntropyOutputForms { random_bytes });

    // Act / Assert
    assert_ord(&EntropyIdentifier::ALL);
    assert_ord(&EntropySlotRelation::ALL);
    assert_ord(&EntropyOutputInheritance::ALL);
    assert_ord(&EntropyInnerSelections::ALL);
    assert_ord(&EntropyEffectProfile::ALL);
    assert_ord(&EntropyPostAdmissionFailureCapability::ALL);
    assert_ord(&EntropyDeclarationOrigin::ALL);
    assert_ord(&req_forms);
    assert_ord(&draw_forms);
    assert_ord(&input_bundles);
    assert_ord(&output_bundles);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
