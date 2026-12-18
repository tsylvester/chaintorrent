//! Unit tests for `AtRestCiphertextProduct`, `AtRestCiphertextView`, `AtRestErasureReceiptProduct`, and `<Product>::keyed_digest`.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperError, build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, ProductKeyedDigestParams,
};
use protocol_products::envelope_and_pop_forms::{AES_256_GCM_NONCE_BYTES, AES_256_GCM_TAG_BYTES};

use super::mock_products::{default_ciphertext_form, default_erasure_receipt_form};
use super::{
    AT_REST_ERASURE_RECEIPT_ENCODED_BYTES, AtRestCipherDeclarationError,
    AtRestCipherSuiteIdentifier, AtRestCiphertextConstructorParams,
    AtRestCiphertextConstructorParamsOverrides, AtRestCiphertextFormDescriptor,
    AtRestCiphertextProduct, AtRestCiphertextReceiptParams, AtRestCiphertextViewOverrides,
    AtRestContextFormDescriptor, AtRestCustodyPurpose, AtRestErasureReason,
    AtRestErasureReceiptConstructorParams, AtRestErasureReceiptFormDescriptor,
    AtRestErasureReceiptProduct, AtRestErasureReceiptReceiptParams,
    AtRestErasureReceiptViewOverrides, AtRestPlaintextFormDescriptor,
    build_at_rest_associated_data_context, build_at_rest_ciphertext_product,
    build_at_rest_ciphertext_view, build_at_rest_erasure_receipt_product,
    build_at_rest_erasure_receipt_view,
};

/// Covers: CR-07@v2, BRANCH-CIPHERTEXT-TRY-NEW-INVALID
/// Contract: AtRestCiphertextProduct::try_new refuses mismatched view descriptors, all-zero custody/key/AAD identifiers, all-zero nonces, all-zero AEAD buffers, and out-of-bounds ciphertext_and_tag lengths.
/// Arrange: default ciphertext view alongside seven mutated views violating form, zero-identifier, zero-nonce, zero-payload, and length bounds.
/// Act: invoke AtRestCiphertextProduct::try_new on each invalid configuration.
/// Assert: each refusal equals its exact AtRestCipherDeclarationError variant.
#[test]
fn ciphertext_try_new_refuses_mismatched_forms_zero_fields_and_wrong_lengths() {
    // Arrange
    let form = default_ciphertext_form();
    let other_form = AtRestCiphertextFormDescriptor::resolve(
        AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        AtRestContextFormDescriptor::HolderKeyringRootPq,
        form.plaintext_form(),
    )
    .expect("pq keyring ciphertext form resolves");

    // Act
    let form_mismatch = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: other_form,
        view: build_at_rest_ciphertext_view(Default::default()),
    });
    let zero_custody = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: form,
        view: build_at_rest_ciphertext_view(AtRestCiphertextViewOverrides {
            ciphertext_custody_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        }),
    });
    let zero_key_slot = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: form,
        view: build_at_rest_ciphertext_view(AtRestCiphertextViewOverrides {
            key_slot_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        }),
    });
    let zero_aad = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: form,
        view: build_at_rest_ciphertext_view(AtRestCiphertextViewOverrides {
            aad_commitment_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        }),
    });
    let zero_nonce = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: form,
        view: build_at_rest_ciphertext_view(AtRestCiphertextViewOverrides {
            nonce: Some([0_u8; AES_256_GCM_NONCE_BYTES]),
            ..Default::default()
        }),
    });
    let zero_payload = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: form,
        view: build_at_rest_ciphertext_view(AtRestCiphertextViewOverrides {
            ciphertext_and_tag: Some(vec![0_u8; 48]),
            ..Default::default()
        }),
    });
    let bad_len = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: form,
        view: build_at_rest_ciphertext_view(AtRestCiphertextViewOverrides {
            ciphertext_and_tag: Some(vec![0xAB_u8; 47]),
            ..Default::default()
        }),
    });

    // Assert
    assert_eq!(
        form_mismatch,
        Err(AtRestCipherDeclarationError::CiphertextFormMismatch {
            expected_form: other_form,
            actual_form: form,
        })
    );
    assert_eq!(
        zero_custody,
        Err(AtRestCipherDeclarationError::ZeroCiphertextCustodyId)
    );
    assert_eq!(
        zero_key_slot,
        Err(AtRestCipherDeclarationError::ZeroWrappingKeySlotId)
    );
    assert_eq!(
        zero_aad,
        Err(AtRestCipherDeclarationError::ZeroAadCommitmentDigest)
    );
    assert_eq!(
        zero_nonce,
        Err(AtRestCipherDeclarationError::ZeroNonceBytes)
    );
    assert_eq!(
        zero_payload,
        Err(AtRestCipherDeclarationError::ZeroCiphertextAndTagBytes)
    );
    assert_eq!(
        bad_len,
        Err(
            AtRestCipherDeclarationError::CiphertextAndTagLengthOutOfBounds {
                min_bytes: 48,
                max_bytes: 48,
                actual_bytes: 47,
            }
        )
    );
} // ciphertext_try_new_refuses_mismatched_forms_zero_fields_and_wrong_lengths

/// Covers: CR-07@v2, BRANCH-CIPHERTEXT-TRY-NEW-VALID, BRANCH-CIPHERTEXT-DECODE-REFUSAL, BRANCH-CIPHERTEXT-DECODE-AND-SLICES-VALID
/// Contract: AtRestCiphertextProduct::try_new frames V1 header + payload, decode_receipt round-trips valid frames and rejects corruptions, and view slice projections split ciphertext and 16-byte authentication tag via checked_sub.
/// Arrange: valid 48-byte AEAD view (32B ciphertext + 16B tag), a truncated manually-constructed 16B view, and corrupt encoded wrappers.
/// Act: encode/decode valid ciphertext, extract ciphertext_payload_bytes and authentication_tag_bytes, and test corrupt decode refusals.
/// Assert: decoded view equals input view, payload slice is 32B, tag array is 16B, 16B truncated view fails slice projection, and corrupt encodings fail decode_receipt.
#[test]
fn ciphertext_round_trips_projects_payload_and_tag_and_rejects_corrupt_wire_frames() {
    // Arrange
    let form = default_ciphertext_form();
    let mut ct_and_tag = vec![0x33_u8; 32];
    ct_and_tag.extend_from_slice(&[0xEE_u8; AES_256_GCM_TAG_BYTES]);
    let expected_view = build_at_rest_ciphertext_view(AtRestCiphertextViewOverrides {
        form_descriptor: Some(form),
        ciphertext_and_tag: Some(ct_and_tag),
        ..Default::default()
    });
    let short_view = build_at_rest_ciphertext_view(AtRestCiphertextViewOverrides {
        form_descriptor: Some(form),
        ciphertext_and_tag: Some(vec![0x11_u8; AES_256_GCM_TAG_BYTES]),
        ..Default::default()
    });

    // Act
    let product = AtRestCiphertextProduct::try_new(AtRestCiphertextConstructorParams {
        form_descriptor: form,
        view: expected_view.clone(),
    })
    .expect("valid ciphertext encodes");
    let decoded = product
        .decode_receipt(AtRestCiphertextReceiptParams {
            accepted_form: form,
        })
        .expect("valid ciphertext decodes");
    let payload_slice = decoded.ciphertext_payload_bytes();
    let tag_bytes = decoded.authentication_tag_bytes();
    let short_payload_err = short_view.ciphertext_payload_bytes();
    let short_tag_err = short_view.authentication_tag_bytes();
    let empty_err = (AtRestCiphertextProduct {
        form_descriptor: form,
        encoding: Vec::new(),
    })
    .decode_receipt(AtRestCiphertextReceiptParams {
        accepted_form: form,
    });
    let mut trailing_enc = product.encoding.clone();
    trailing_enc.push(0x99_u8);
    let trailing_err = (AtRestCiphertextProduct {
        form_descriptor: form,
        encoding: trailing_enc,
    })
    .decode_receipt(AtRestCiphertextReceiptParams {
        accepted_form: form,
    });

    // Assert
    let expected_header_and_body =
        super::AT_REST_CIPHERTEXT_FIXED_HEADER_BYTES + 32 + AES_256_GCM_TAG_BYTES;
    let expected_short_err = AtRestCipherDeclarationError::CiphertextAndTagLengthOutOfBounds {
        min_bytes: super::MIN_AT_REST_CIPHERTEXT_AND_TAG_BYTES,
        max_bytes: super::MIN_AT_REST_CIPHERTEXT_AND_TAG_BYTES,
        actual_bytes: AES_256_GCM_TAG_BYTES,
    };
    assert_eq!(product.form_descriptor(), form);
    assert_eq!(decoded, expected_view);
    assert_eq!(payload_slice, Ok([0x33_u8; 32].as_slice()));
    assert_eq!(tag_bytes, Ok([0xEE_u8; AES_256_GCM_TAG_BYTES]));
    assert_eq!(short_payload_err, Err(expected_short_err.clone()));
    assert_eq!(short_tag_err, Err(expected_short_err));
    assert_eq!(
        empty_err,
        Err(AtRestCipherDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        trailing_err,
        Err(AtRestCipherDeclarationError::TrailingEncodingBytes {
            expected_bytes: expected_header_and_body,
            actual_bytes: expected_header_and_body + 1,
        })
    );
} // ciphertext_round_trips_projects_payload_and_tag_and_rejects_corrupt_wire_frames

/// Covers: CR-07@v2, BRANCH-ERASURE-RECEIPT-TRY-NEW-INVALID, BRANCH-ERASURE-RECEIPT-TRY-NEW-VALID, BRANCH-ERASURE-RECEIPT-DECODE-REFUSAL, BRANCH-ERASURE-RECEIPT-DECODE-VALID
/// Contract: AtRestErasureReceiptProduct::try_new enforces non-zero identifiers, purpose-admitted erasure reasons, and key_material_zeroized == true in a fixed 198-byte V1 frame, and decode_receipt rejects corrupt or unzeroized bytes.
/// Arrange: valid InFlightLeaseEvm erasure receipt view alongside unzeroized, purpose-mismatched, zero-identifier, and corrupt wire variants.
/// Act: invoke try_new and decode_receipt across valid and invalid inputs.
/// Assert: valid product encodes to 198 bytes and round-trips identically, while unzeroized, purpose-mismatched, and corrupt frames return exact errors.
#[test]
fn erasure_receipt_enforces_zeroization_and_purpose_rules_and_round_trips_198_bytes() {
    // Arrange
    let form = default_erasure_receipt_form();
    let other_form = AtRestErasureReceiptFormDescriptor::resolve(
        AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        AtRestContextFormDescriptor::HolderKeyringRootEvm,
    );
    let valid_view = build_at_rest_erasure_receipt_view(Default::default());

    // Act
    let unzeroized_err =
        AtRestErasureReceiptProduct::try_new(AtRestErasureReceiptConstructorParams {
            form_descriptor: form,
            view: build_at_rest_erasure_receipt_view(AtRestErasureReceiptViewOverrides {
                key_material_zeroized: Some(false),
                ..Default::default()
            }),
        });
    let reason_err = AtRestErasureReceiptProduct::try_new(AtRestErasureReceiptConstructorParams {
        form_descriptor: form,
        view: build_at_rest_erasure_receipt_view(AtRestErasureReceiptViewOverrides {
            erasure_reason: Some(AtRestErasureReason::UpgradeRetired),
            ..Default::default()
        }),
    });
    let zero_id_err = AtRestErasureReceiptProduct::try_new(AtRestErasureReceiptConstructorParams {
        form_descriptor: form,
        view: build_at_rest_erasure_receipt_view(AtRestErasureReceiptViewOverrides {
            erased_ciphertext_custody_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        }),
    });
    let product = AtRestErasureReceiptProduct::try_new(AtRestErasureReceiptConstructorParams {
        form_descriptor: form,
        view: valid_view,
    })
    .expect("valid erasure receipt encodes");
    let decoded = product.decode_receipt(AtRestErasureReceiptReceiptParams {
        accepted_form: form,
    });
    let mismatch_decode = product.decode_receipt(AtRestErasureReceiptReceiptParams {
        accepted_form: other_form,
    });
    let mut unzeroized_wire = product.encoding.clone();
    unzeroized_wire[AT_REST_ERASURE_RECEIPT_ENCODED_BYTES - 1] = 0_u8;
    let wire_unzeroized_err = (AtRestErasureReceiptProduct {
        form_descriptor: form,
        encoding: unzeroized_wire,
    })
    .decode_receipt(AtRestErasureReceiptReceiptParams {
        accepted_form: form,
    });

    // Assert
    assert_eq!(
        unzeroized_err,
        Err(AtRestCipherDeclarationError::IncompleteKeyMaterialZeroization)
    );
    assert_eq!(
        reason_err,
        Err(
            AtRestCipherDeclarationError::ErasureReasonIncompatibleWithPurpose {
                erasure_reason: AtRestErasureReason::UpgradeRetired,
                purpose: AtRestCustodyPurpose::InFlightLease,
            }
        )
    );
    assert_eq!(
        zero_id_err,
        Err(AtRestCipherDeclarationError::ZeroCiphertextCustodyId)
    );
    assert_eq!(product.form_descriptor(), form);
    assert_eq!(
        product.encoding.len(),
        AT_REST_ERASURE_RECEIPT_ENCODED_BYTES
    );
    assert_eq!(decoded, Ok(valid_view));
    assert_eq!(
        mismatch_decode,
        Err(AtRestCipherDeclarationError::ErasureReceiptFormMismatch {
            expected_form: other_form,
            actual_form: form,
        })
    );
    assert_eq!(
        wire_unzeroized_err,
        Err(AtRestCipherDeclarationError::IncompleteKeyMaterialZeroization)
    );
} // erasure_receipt_enforces_zeroization_and_purpose_rules_and_round_trips_198_bytes

/// Covers: CR-07@v2, BRANCH-PRODUCT-KEYED-DIGEST-BOUNDS-OR-WRAPPER-REFUSAL, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS
/// Contract: keyed_digest refuses caller contexts > 32_768B and invalid digest keys, and computes deterministic domain-separated 64B KMAC256 digests including chunk-folded >32 KiB ciphertext encodings.
/// Arrange: context, erasure-receipt, and >40 KiB ciphertext products alongside a delegating SecretWrapper, oversized caller context, and empty digest key.
/// Act: evaluate keyed_digest across oversized context, empty key, and valid small and >40 KiB encodings.
/// Assert: oversized context returns DigestContextExceedsMaximum, empty key returns SecretWrapper(EmptyDigestKey), and valid products produce deterministic distinct 64-byte digests.
#[test]
fn product_keyed_digest_enforces_bounds_and_folds_large_encodings_deterministically() {
    // Arrange
    let secret = build_secret_wrapper(Default::default());
    let context_prod = build_at_rest_associated_data_context(Default::default());
    let erasure_prod = build_at_rest_erasure_receipt_product(Default::default());
    let large_pt_form = AtRestPlaintextFormDescriptor::SecretBuffer {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 40_000,
        },
    };
    let large_ct_form = AtRestCiphertextFormDescriptor::resolve(
        AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        AtRestContextFormDescriptor::HolderKeyringRootEvm,
        large_pt_form,
    )
    .expect("large keyring ciphertext form resolves");
    let large_ct = build_at_rest_ciphertext_product(AtRestCiphertextConstructorParamsOverrides {
        form_descriptor: Some(large_ct_form),
        view: Some(build_at_rest_ciphertext_view(
            AtRestCiphertextViewOverrides {
                form_descriptor: Some(large_ct_form),
                ciphertext_and_tag: Some(vec![0x5A_u8; 40_000 + AES_256_GCM_TAG_BYTES]),
                ..Default::default()
            },
        )),
    });
    let oversized_ctx = vec![0x11_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];

    // Act
    let over_err = context_prod.keyed_digest(ProductKeyedDigestParams {
        secret: &secret,
        digest_key: b"prf-key",
        context: &oversized_ctx,
    });
    let empty_key_err = erasure_prod.keyed_digest(ProductKeyedDigestParams {
        secret: &secret,
        digest_key: b"",
        context: b"ctx",
    });
    let ctx_d1 = context_prod
        .keyed_digest(ProductKeyedDigestParams {
            secret: &secret,
            digest_key: b"prf-key",
            context: b"stage-1",
        })
        .expect("context keyed_digest succeeds");
    let er_d1 = erasure_prod
        .keyed_digest(ProductKeyedDigestParams {
            secret: &secret,
            digest_key: b"prf-key",
            context: b"stage-1",
        })
        .expect("erasure keyed_digest succeeds");
    let ct_d1 = large_ct
        .keyed_digest(ProductKeyedDigestParams {
            secret: &secret,
            digest_key: b"prf-key",
            context: &[0x22_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES],
        })
        .expect("chunk-folded large ciphertext keyed_digest succeeds");
    let ct_d2 = large_ct
        .keyed_digest(ProductKeyedDigestParams {
            secret: &secret,
            digest_key: b"prf-key",
            context: &[0x22_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES],
        })
        .expect("second chunk-folded large ciphertext keyed_digest succeeds");

    // Assert
    assert_eq!(
        over_err,
        Err(AtRestCipherDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        empty_key_err,
        Err(AtRestCipherDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_ne!(ctx_d1, er_d1);
    assert_eq!(ct_d1, ct_d2);
} // product_keyed_digest_enforces_bounds_and_folds_large_encodings_deterministically
