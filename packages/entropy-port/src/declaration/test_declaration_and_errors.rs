//! Unit tests proving [`EntropyDeclaration`] construction, metadata inspection, fold predicates, handle-scope narrowing, and [`EntropyDeclarationError`] secret-free formatting and error-source chaining.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};

use super::interface::{
    ENTROPY_DRAW_ENCODING_TAG, ENTROPY_DRAW_HEADER_BYTE_LENGTH,
    ENTROPY_REQUEST_ENCODING_BYTE_LENGTH, ENTROPY_REQUEST_ENCODING_TAG, EntropyDeclaration,
    EntropyDeclarationError, EntropyDeclarationOrigin, EntropyEffectProfile, EntropyIdentifier,
    EntropyInnerSelections, EntropyOutputInheritance, EntropyPostAdmissionFailureCapability,
    EntropySlotRelation, MAX_ENTROPY_DRAW_BYTE_LENGTH,
};
use super::mock::{
    EntropyDeclarationConstructorParamsOverrides, EntropyDrawBoundsConstructorParamsOverrides,
    EntropyDrawFormDescriptorOverrides, EntropyHandleScopeConstructorParamsOverrides,
    EntropyRequestFormDescriptorOverrides, build_entropy_declaration,
    build_entropy_declaration_constructor_params, build_entropy_draw_bounds,
    build_entropy_draw_form_descriptor, build_entropy_handle_scope,
    build_entropy_request_form_descriptor,
};

/// Covers: CR-05, BRANCH-DECLARATION-INVALID-DRAW-BOUNDS
/// Contract: EntropyDeclaration::try_new delegates draw-bound validation to EntropyDrawBounds::try_new and surfaces ZeroMinDrawByteLength, MaxDrawByteLengthExceedsFamilyCeiling, and InvertedDrawBounds unchanged.
/// Arrange: table of invalid EntropyDeclarationConstructorParams covering min=0, max=4097, and min=128 > max=32.
/// Act: evaluate EntropyDeclaration::try_new on each invalid parameter set.
/// Assert: each case returns its exact typed EntropyDeclarationError variant.
#[test]
fn declaration_try_new_refuses_invalid_draw_bounds() {
    // Arrange
    let cases = [
        (
            "BRANCH-DECLARATION-INVALID-DRAW-BOUNDS:zero-min",
            build_entropy_declaration_constructor_params(
                EntropyDeclarationConstructorParamsOverrides {
                    min_draw_byte_length: Some(0),
                    ..Default::default()
                },
            ),
            EntropyDeclarationError::ZeroMinDrawByteLength,
        ),
        (
            "BRANCH-DECLARATION-INVALID-DRAW-BOUNDS:exceeds-ceiling",
            build_entropy_declaration_constructor_params(
                EntropyDeclarationConstructorParamsOverrides {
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
            "BRANCH-DECLARATION-INVALID-DRAW-BOUNDS:inverted",
            build_entropy_declaration_constructor_params(
                EntropyDeclarationConstructorParamsOverrides {
                    min_draw_byte_length: Some(128),
                    max_draw_byte_length: Some(32),
                    ..Default::default()
                },
            ),
            EntropyDeclarationError::InvertedDrawBounds {
                min_draw_byte_length: 128,
                max_draw_byte_length: 32,
            },
        ),
    ];

    for (case_name, params, expected_error) in cases {
        // Act
        let result = EntropyDeclaration::try_new(params);

        // Assert
        assert_eq!(result, Err(expected_error), "{case_name}");
    }
} // declaration_try_new_refuses_invalid_draw_bounds

/// Covers: CR-05, BRANCH-DECLARATION-VALID, BRANCH-DECLARATION-INSPECT-FIELDS, BRANCH-DECLARATION-IRREVERSIBLE-EFFECT-PREDICATE, BRANCH-DECLARATION-POST-ADMISSION-FAILURE-PREDICATE
/// Contract: EntropyDeclaration::try_new constructs a validated declaration exposing all eight typed metadata fields, performs_irreversible_effect() == false, and can_fail_after_admission() == true.
/// Arrange: EntropyDeclarationConstructorParams overridden to draw bounds [16, 128] alongside default full-domain counterfactual bounds [1, 4096].
/// Act: construct EntropyDeclaration via try_new and evaluate all eight inspection accessors and both fold predicates.
/// Assert: every inspected field matches its typed value, draw_bounds equals [16, 128] (not [1, 4096]), performs_irreversible_effect is false, and can_fail_after_admission is true.
#[test]
fn declaration_try_new_binds_metadata_accessors_and_fold_predicates() {
    // Arrange
    let params = build_entropy_declaration_constructor_params(
        EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(16),
            max_draw_byte_length: Some(128),
            ..Default::default()
        },
    );
    let expected_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(128),
    });
    let full_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default());

    // Act
    let declaration = EntropyDeclaration::try_new(params).expect("valid declaration bounds");

    // Assert
    assert_eq!(declaration.identifier(), EntropyIdentifier::Os);
    assert_eq!(declaration.draw_bounds(), expected_bounds);
    assert_ne!(declaration.draw_bounds(), full_bounds);
    assert_eq!(
        declaration.slot_relation(),
        EntropySlotRelation::RequestWidthMatchesPlanDrawWidth
    );
    assert_eq!(
        declaration.output_inheritance(),
        EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams
    );
    assert_eq!(declaration.inner_selections(), EntropyInnerSelections::None);
    assert_eq!(
        declaration.effect_profile(),
        EntropyEffectProfile::NoIrreversibleEffect
    );
    assert_eq!(
        declaration.post_admission_failure(),
        EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt
    );
    assert_eq!(declaration.origin(), EntropyDeclarationOrigin::Static);
    assert!(!declaration.performs_irreversible_effect());
    assert!(declaration.can_fail_after_admission());
} // declaration_try_new_binds_metadata_accessors_and_fold_predicates

/// Covers: CR-05, BRANCH-DECLARATION-WITH-HANDLE-SCOPE-EXCEEDS-BOUNDS, BRANCH-DECLARATION-WITH-HANDLE-SCOPE-VALID
/// Contract: EntropyDeclaration::try_with_handle_scope narrows draw_bounds when enclosed while preserving all member metadata, and refuses widening handle scopes with HandleScopeExceedsBounds.
/// Arrange: declaration bounded to [16, 128], narrower handle scope [32, 64], and widening handle scope [8, 128].
/// Act: evaluate declaration.try_with_handle_scope on both handle scopes.
/// Assert: narrower scope returns Ok preserving all metadata with draw_bounds [32, 64]; wider scope returns Err(HandleScopeExceedsBounds).
#[test]
fn declaration_try_with_handle_scope_narrows_draw_bounds_and_refuses_widening() {
    // Arrange
    let decl_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(128),
    });
    let declaration = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(128),
        ..Default::default()
    });
    let narrower_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(64),
    });
    let narrower_scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
        member_draw_bounds: Some(decl_bounds),
        holder_draw_bounds: Some(narrower_bounds),
    });
    let wider_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(8),
        max_draw_byte_length: Some(128),
    });
    let wider_scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
        holder_draw_bounds: Some(wider_bounds),
        ..Default::default()
    });

    // Act
    let narrowed = declaration
        .try_with_handle_scope(narrower_scope)
        .expect("narrower handle scope enclosed");
    let widened = declaration.try_with_handle_scope(wider_scope);

    // Assert
    assert_eq!(narrowed.identifier(), declaration.identifier());
    assert_eq!(narrowed.draw_bounds(), narrower_bounds);
    assert_eq!(narrowed.slot_relation(), declaration.slot_relation());
    assert_eq!(
        narrowed.output_inheritance(),
        declaration.output_inheritance()
    );
    assert_eq!(narrowed.inner_selections(), declaration.inner_selections());
    assert_eq!(narrowed.effect_profile(), declaration.effect_profile());
    assert_eq!(
        narrowed.post_admission_failure(),
        declaration.post_admission_failure()
    );
    assert_eq!(narrowed.origin(), declaration.origin());
    assert_eq!(
        widened,
        Err(EntropyDeclarationError::HandleScopeExceedsBounds {
            allowed_bounds: decl_bounds,
            requested_bounds: wider_bounds,
        })
    );
} // declaration_try_with_handle_scope_narrows_draw_bounds_and_refuses_widening

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-05, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECLARATION-ERROR-SOURCE-SECRET-WRAPPER, BRANCH-DECLARATION-ERROR-SOURCE-LOCAL
/// Contract: EntropyDeclarationError formats secret-free diagnostics across all 22 variants, exposes Some(&SecretWrapperError) from Error::source on SecretWrapper, and returns None from Error::source on all 21 local variants.
/// Arrange: table of all 21 locally originated EntropyDeclarationError variants with expected diagnostic substrings plus EntropyDeclarationError::SecretWrapper(EmptyDigestKey).
/// Act: format Display and evaluate std::error::Error::source across all 22 variants.
/// Assert: every local variant formats its expected secret-free diagnostic substring and returns source() == None; SecretWrapper formats the inner diagnostic and downcasts source() to &SecretWrapperError::EmptyDigestKey.
#[test]
fn declaration_error_formats_secret_free_diagnostics_and_chains_secret_wrapper_source() {
    // Arrange
    assert_send_sync_static::<EntropyDeclarationError>();
    let allowed = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
    });
    let requested = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(8),
        max_draw_byte_length: Some(128),
    });
    let req_expected =
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
            draw_byte_length: Some(32),
        });
    let req_actual = build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
        draw_byte_length: Some(64),
    });
    let draw_expected = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
        draw_byte_length: Some(32),
    });
    let draw_actual = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
        draw_byte_length: Some(64),
    });
    let local_cases = [
        (
            "UnknownIdentifierSpelling",
            EntropyDeclarationError::UnknownIdentifierSpelling,
            "identifier",
        ),
        (
            "ZeroMinDrawByteLength",
            EntropyDeclarationError::ZeroMinDrawByteLength,
            "1",
        ),
        (
            "MaxDrawByteLengthExceedsFamilyCeiling",
            EntropyDeclarationError::MaxDrawByteLengthExceedsFamilyCeiling {
                max_draw_byte_length: 5000,
                ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
            "5000",
        ),
        (
            "InvertedDrawBounds",
            EntropyDeclarationError::InvertedDrawBounds {
                min_draw_byte_length: 64,
                max_draw_byte_length: 16,
            },
            "64",
        ),
        (
            "HandleScopeExceedsBounds",
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: allowed,
                requested_bounds: requested,
            },
            "128",
        ),
        (
            "ZeroDrawByteLength",
            EntropyDeclarationError::ZeroDrawByteLength,
            "1",
        ),
        (
            "DrawByteLengthExceedsMaximum",
            EntropyDeclarationError::DrawByteLengthExceedsMaximum {
                draw_byte_length: 8192,
                max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
            "8192",
        ),
        (
            "RequestViewWidthMismatch",
            EntropyDeclarationError::RequestViewWidthMismatch {
                descriptor_byte_length: 32,
                view_byte_length: 48,
            },
            "48",
        ),
        (
            "RequestFormMismatch",
            EntropyDeclarationError::RequestFormMismatch {
                expected: req_expected,
                actual: req_actual,
            },
            "entropy_request:fresh_draw:32B",
        ),
        (
            "InvalidRequestEncodingLength",
            EntropyDeclarationError::InvalidRequestEncodingLength {
                expected_byte_length: ENTROPY_REQUEST_ENCODING_BYTE_LENGTH,
                actual_byte_length: 5,
            },
            "5",
        ),
        (
            "InvalidRequestEncodingTag",
            EntropyDeclarationError::InvalidRequestEncodingTag {
                expected_tag: ENTROPY_REQUEST_ENCODING_TAG,
                actual_tag: ENTROPY_DRAW_ENCODING_TAG,
            },
            "225",
        ),
        (
            "UnsupportedRequestEncodingVersion",
            EntropyDeclarationError::UnsupportedRequestEncodingVersion { actual_version: 9 },
            "9",
        ),
        (
            "RequestEncodedWidthMismatch",
            EntropyDeclarationError::RequestEncodedWidthMismatch {
                expected_byte_length: 32,
                encoded_byte_length: 99,
            },
            "99",
        ),
        (
            "UnexpectedSecretMaterialKind",
            EntropyDeclarationError::UnexpectedSecretMaterialKind {
                actual_kind: SecretMaterialKind::WrappingKey,
            },
            "wrapping_key",
        ),
        (
            "DrawViewWidthMismatch",
            EntropyDeclarationError::DrawViewWidthMismatch {
                descriptor_byte_length: 32,
                actual_byte_length: 16,
            },
            "16",
        ),
        (
            "DrawFormMismatch",
            EntropyDeclarationError::DrawFormMismatch {
                expected: draw_expected,
                actual: draw_actual,
            },
            "entropy_draw:secret_random_bytes:32B",
        ),
        (
            "TruncatedDrawEncodingHeader",
            EntropyDeclarationError::TruncatedDrawEncodingHeader {
                actual_byte_length: 4,
                header_byte_length: ENTROPY_DRAW_HEADER_BYTE_LENGTH,
            },
            "4",
        ),
        (
            "InvalidDrawEncodingTag",
            EntropyDeclarationError::InvalidDrawEncodingTag {
                expected_tag: ENTROPY_DRAW_ENCODING_TAG,
                actual_tag: ENTROPY_REQUEST_ENCODING_TAG,
            },
            "224",
        ),
        (
            "UnsupportedDrawEncodingVersion",
            EntropyDeclarationError::UnsupportedDrawEncodingVersion { actual_version: 7 },
            "7",
        ),
        (
            "DrawEncodedWidthMismatch",
            EntropyDeclarationError::DrawEncodedWidthMismatch {
                expected_byte_length: 32,
                encoded_byte_length: 77,
            },
            "77",
        ),
        (
            "InvalidDrawPayloadByteLength",
            EntropyDeclarationError::InvalidDrawPayloadByteLength {
                expected_total_byte_length: 38,
                actual_total_byte_length: 37,
            },
            "37",
        ),
    ];
    let inner_secret_error = SecretWrapperError::EmptyDigestKey;
    let wrapped_secret_error = EntropyDeclarationError::SecretWrapper(inner_secret_error);

    // Act
    let local_results: Vec<_> = local_cases
        .into_iter()
        .map(|(name, err, needle)| (name, format!("{err}"), err.source().is_none(), needle))
        .collect();
    let wrapped_text = format!("{wrapped_secret_error}");
    let recovered_inner = wrapped_secret_error
        .source()
        .and_then(|source| source.downcast_ref::<SecretWrapperError>())
        .copied();

    // Assert
    assert_eq!(local_results.len(), 21);
    for (case_name, message, has_no_source, expected_substring) in local_results {
        assert!(
            message.contains(expected_substring),
            "{case_name}: {message}"
        );
        assert!(has_no_source, "{case_name}");
    }
    assert!(wrapped_text.contains(&inner_secret_error.to_string()));
    assert_eq!(recovered_inner, Some(inner_secret_error));
} // declaration_error_formats_secret_free_diagnostics_and_chains_secret_wrapper_source
