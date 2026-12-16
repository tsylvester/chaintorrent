//! Unit tests for product `keyed_digest` chunk folding and `CipherDeclarationError` / `CipherDeclarationConformanceError` diagnostics and `Error::source` (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError;
use protocol_products::compatibility_suite::CompatibilitySuiteError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::piece_geometry::{CounterLayout, PieceGeometryError};

use super::interface::{
    CipherDeclarationConformanceCheck, CipherDeclarationConformanceError, CipherDeclarationDomain,
    CipherDeclarationError, CipherIvReceiptParams, CipherPublicKeyedDigestParams,
    CipherSingleUseKeyedDigestParams, CipherSliceFormDescriptor, CipherSlicePayloadKind,
    MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES,
};
use super::mock::{
    CipherDeclarationRegressionCaseOverrides, CipherIvProductConstructorParamsOverrides,
    CipherPublicKeyedDigestParamsOverrides, CipherSingleUseKeyedDigestParamsOverrides,
    CipherSliceProductConstructorParamsOverrides, CipherSliceViewOverrides,
    SingleUseCipherIvProductConstructorParamsOverrides, build_cipher_declaration_regression_case,
    build_cipher_iv_product, build_cipher_public_keyed_digest_params,
    build_cipher_single_use_keyed_digest_params, build_cipher_slice_product,
    build_cipher_slice_view, build_single_use_cipher_iv_product,
};

/// Covers: CR-01, BRANCH-PRODUCT-KEYED-DIGEST-BOUNDS-OR-WRAPPER-REFUSAL, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS
/// Contract: `keyed_digest` across `CipherIvProduct`, `SingleUseCipherIvProduct`, and multi-chunk (`> 32 KiB`) `CipherSliceProduct` enforces `32_768`-byte context bounds and wrapper key bounds without consuming single-use wrappers, and produces deterministic domain-separated `64`-byte `KMAC256` digests.
/// Arrange: `SecretWrapper` PRF helper, `CipherIvProduct`, `SingleUseCipherIvProduct`, and a `70_000`-byte (`3`-chunk) `CipherSliceProduct`, plus oversized `32_769`-byte context and empty/oversized `digest_key` slices.
/// Act: evaluate `keyed_digest` across valid parameters, distinct contexts, oversized contexts, and invalid `digest_key` inputs, then verify `SingleUseCipherIvProduct::decode_receipt` still borrows cleanly.
/// Assert: identical inputs match in all `64` bytes, distinct contexts/products produce distinct digests, `SingleUseCipherIvProduct` remains unconsumed for `decode_receipt`, oversized contexts fail with `DigestContextExceedsMaximum`, and empty/oversized keys surface `SecretWrapper` or `SingleUseWrapper` errors unchanged.
#[test]
fn product_keyed_digest_chunks_large_slices_and_enforces_context_and_key_bounds() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let iv_product = build_cipher_iv_product(CipherIvProductConstructorParamsOverrides::default());
    let su_iv = build_single_use_cipher_iv_product(
        SingleUseCipherIvProductConstructorParamsOverrides::default(),
    );
    let large_slice = build_cipher_slice_product(CipherSliceProductConstructorParamsOverrides {
        form_descriptor: Some(CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour),
        view: Some(build_cipher_slice_view(CipherSliceViewOverrides {
            payload_kind: Some(CipherSlicePayloadKind::Ciphertext),
            slice_bytes: Some(vec![0x6B_u8; 70_000]),
            is_final_deployment_slice: Some(true),
            ..CipherSliceViewOverrides::default()
        })),
    });
    let key = b"cipher-declaration-prf-key-01";
    let ctx_a = b"stage-cipher-transcript-a";
    let ctx_b = b"stage-cipher-transcript-b";
    let over_ctx = vec![0xAA_u8; MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES + 1];
    let over_key = vec![0xBB_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1];

    // Act
    let iv_d1 = iv_product
        .keyed_digest(build_cipher_public_keyed_digest_params(
            &secret,
            key,
            ctx_a,
            CipherPublicKeyedDigestParamsOverrides,
        ))
        .expect("CipherIvProduct keyed_digest succeeds");
    let iv_d2 = iv_product
        .keyed_digest(CipherPublicKeyedDigestParams {
            secret: &secret,
            digest_key: key,
            context: ctx_a,
        })
        .expect("second CipherIvProduct keyed_digest succeeds");
    let slice_d1 = large_slice
        .keyed_digest(CipherPublicKeyedDigestParams {
            secret: &secret,
            digest_key: key,
            context: ctx_a,
        })
        .expect("multi-chunk CipherSliceProduct keyed_digest succeeds");
    let slice_d_other = large_slice
        .keyed_digest(CipherPublicKeyedDigestParams {
            secret: &secret,
            digest_key: key,
            context: ctx_b,
        })
        .expect("distinct context CipherSliceProduct keyed_digest succeeds");
    let su_d1 = su_iv
        .keyed_digest(build_cipher_single_use_keyed_digest_params(
            key,
            ctx_a,
            CipherSingleUseKeyedDigestParamsOverrides,
        ))
        .expect("SingleUseCipherIvProduct keyed_digest succeeds");

    let over_ctx_public = large_slice.keyed_digest(CipherPublicKeyedDigestParams {
        secret: &secret,
        digest_key: key,
        context: &over_ctx,
    });
    let over_ctx_su = su_iv.keyed_digest(CipherSingleUseKeyedDigestParams {
        digest_key: key,
        context: &over_ctx,
    });
    let empty_key_public = iv_product.keyed_digest(CipherPublicKeyedDigestParams {
        secret: &secret,
        digest_key: b"",
        context: ctx_a,
    });
    let over_key_su = su_iv.keyed_digest(CipherSingleUseKeyedDigestParams {
        digest_key: &over_key,
        context: ctx_a,
    });
    let su_still_borrows = su_iv.decode_receipt(CipherIvReceiptParams {
        accepted_form: su_iv.form_descriptor(),
    });
    let expected_key_err = SecretWrapperError::DigestKeyExceedsMaximum {
        actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
        max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
    };
    let expected_su_key_err = SingleUseWrapperError::SecretWrapper(expected_key_err);

    // Assert
    assert_eq!(iv_d1.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(iv_d1, iv_d2);
    assert_ne!(iv_d1, slice_d1);
    assert_ne!(slice_d1, slice_d_other);
    assert_ne!(su_d1, iv_d1);
    assert!(su_still_borrows.is_ok());
    assert_eq!(
        over_ctx_public,
        Err(CipherDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        over_ctx_su,
        Err(CipherDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_CIPHER_DECLARATION_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        empty_key_public,
        Err(CipherDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        over_key_su,
        Err(CipherDeclarationError::SingleUseWrapper(
            expected_su_key_err
        ))
    );
} // product_keyed_digest_chunks_large_slices_and_enforces_context_and_key_bounds

/// Covers: CR-01, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// Contract: `CipherDeclarationError` and `CipherDeclarationConformanceError` format secret-free canonical diagnostics and return `Some(inner)` from `Error::source` on wrapped callee errors and `None` on direct variants.
/// Arrange: all six wrapped callee-error variants of `CipherDeclarationError`, representative direct variants, and all five `CipherDeclarationConformanceError` variants.
/// Act: format every error via `Display` and inspect and downcast `std::error::Error::source`.
/// Assert: all six wrapped callee errors return `Some(inner)` downcasting to the exact inner error with non-empty secret-free `Display`, all direct variants return `None`, and conformance error variants return `Some` downcasting to `CipherDeclarationError` on `ValidSampleDecodeFailed`/`WindowConsistencyViolation` and `None` on `NonDeterministicReencode`/`SingleUseRecoveryViolation`/`MalformedSampleAccepted`.
#[test]
fn declaration_and_conformance_errors_format_secret_free_diagnostics_and_preserve_sources() {
    // Arrange
    let inner_secret = SecretWrapperError::EmptyDigestKey;
    let inner_su = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::Unscoped,
    };
    let inner_dep = DeploymentIdentityError::ZeroDeploymentId;
    let inner_geom = PieceGeometryError::ArithmeticOverflow;
    let inner_cap = CapsuleAndKeyFormsError::ZeroPieceGroupKey;
    let inner_suite = CompatibilitySuiteError::ZeroInitializationVector;

    let err_secret = CipherDeclarationError::SecretWrapper(inner_secret);
    let err_su = CipherDeclarationError::SingleUseWrapper(inner_su);
    let err_dep = CipherDeclarationError::DeploymentIdentity(inner_dep.clone());
    let err_geom = CipherDeclarationError::PieceGeometry(inner_geom.clone());
    let err_cap = CipherDeclarationError::CapsuleAndKeyForms(inner_cap.clone());
    let err_suite = CipherDeclarationError::CompatibilitySuite(inner_suite.clone());

    let direct_errors = [
        CipherDeclarationError::UnknownIdentifierName {
            domain: CipherDeclarationDomain::Member,
            unrecognized_name: String::from("chacha20"),
        },
        CipherDeclarationError::UnknownWireCode {
            domain: CipherDeclarationDomain::IvForm,
            wire_code: 0,
        },
        CipherDeclarationError::EmptyProductEncoding,
        CipherDeclarationError::CounterBlockOverflow {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            starting_block_index: u64::MAX,
            block_count: 2,
        },
    ];
    let conf_decode = CipherDeclarationConformanceError::ValidSampleDecodeFailed {
        check: CipherDeclarationConformanceCheck::IvValidRoundTrip,
        minimized_regression: Box::new(build_cipher_declaration_regression_case(
            CipherDeclarationRegressionCaseOverrides::default(),
        )),
        error: CipherDeclarationError::EmptyProductEncoding,
    };
    let conf_reencode = CipherDeclarationConformanceError::NonDeterministicReencode {
        check: CipherDeclarationConformanceCheck::IvValidRoundTrip,
        minimized_regression: Box::new(build_cipher_declaration_regression_case(
            CipherDeclarationRegressionCaseOverrides::default(),
        )),
        first_byte_length: 75,
        second_byte_length: 79,
    };
    let conf_recovery = CipherDeclarationConformanceError::SingleUseRecoveryViolation {
        check: CipherDeclarationConformanceCheck::SingleUseIvValidRoundTrip,
        minimized_regression: Box::new(build_cipher_declaration_regression_case(
            CipherDeclarationRegressionCaseOverrides::default(),
        )),
    };
    let conf_window = CipherDeclarationConformanceError::WindowConsistencyViolation {
        check: CipherDeclarationConformanceCheck::RelatedWindowAndSliceValid,
        minimized_regression: Box::new(build_cipher_declaration_regression_case(
            CipherDeclarationRegressionCaseOverrides::default(),
        )),
        error: CipherDeclarationError::ArithmeticOverflow,
    };
    let conf_malformed = CipherDeclarationConformanceError::MalformedSampleAccepted {
        check: CipherDeclarationConformanceCheck::IvMalformedRefusal,
        minimized_regression: Box::new(build_cipher_declaration_regression_case(
            CipherDeclarationRegressionCaseOverrides::default(),
        )),
    };

    // Act
    let callee_displays = [
        err_secret.to_string(),
        err_su.to_string(),
        err_dep.to_string(),
        err_geom.to_string(),
        err_cap.to_string(),
        err_suite.to_string(),
    ];
    let down_secret = err_secret
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>());
    let down_su = err_su
        .source()
        .and_then(|s| s.downcast_ref::<SingleUseWrapperError>());
    let down_dep = err_dep
        .source()
        .and_then(|s| s.downcast_ref::<DeploymentIdentityError>());
    let down_geom = err_geom
        .source()
        .and_then(|s| s.downcast_ref::<PieceGeometryError>());
    let down_cap = err_cap
        .source()
        .and_then(|s| s.downcast_ref::<CapsuleAndKeyFormsError>());
    let down_suite = err_suite
        .source()
        .and_then(|s| s.downcast_ref::<CompatibilitySuiteError>());

    let direct_displays: Vec<String> = direct_errors.iter().map(ToString::to_string).collect();
    let direct_sources_none = direct_errors.iter().all(|err| err.source().is_none());

    let conf_decode_text = conf_decode.to_string();
    let conf_reencode_text = conf_reencode.to_string();
    let conf_recovery_text = conf_recovery.to_string();
    let conf_window_text = conf_window.to_string();
    let conf_malformed_text = conf_malformed.to_string();
    let down_conf_decode = conf_decode
        .source()
        .and_then(|s| s.downcast_ref::<CipherDeclarationError>());
    let down_conf_window = conf_window
        .source()
        .and_then(|s| s.downcast_ref::<CipherDeclarationError>());

    // Assert
    assert!(callee_displays.iter().all(|text| !text.is_empty()));
    assert_eq!(down_secret, Some(&inner_secret));
    assert_eq!(down_su, Some(&inner_su));
    assert_eq!(down_dep, Some(&inner_dep));
    assert_eq!(down_geom, Some(&inner_geom));
    assert_eq!(down_cap, Some(&inner_cap));
    assert_eq!(down_suite, Some(&inner_suite));
    assert!(direct_displays.iter().all(|text| !text.is_empty()));
    assert!(direct_sources_none);
    assert!(conf_decode_text.contains("iv_valid_round_trip"));
    assert!(conf_reencode_text.contains("iv_valid_round_trip"));
    assert!(conf_recovery_text.contains("single_use_iv_valid_round_trip"));
    assert!(conf_window_text.contains("related_window_and_slice_valid"));
    assert!(conf_malformed_text.contains("iv_malformed_refusal"));
    assert_eq!(
        down_conf_decode,
        Some(&CipherDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        down_conf_window,
        Some(&CipherDeclarationError::ArithmeticOverflow)
    );
    assert!(conf_reencode.source().is_none());
    assert!(conf_recovery.source().is_none());
    assert!(conf_malformed.source().is_none());
} // declaration_and_conformance_errors_format_secret_free_diagnostics_and_preserve_sources
