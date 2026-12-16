//! Unit tests for `<Product>::keyed_digest` bounds, checked transcript-length overflow protection, multi-chunk `ParameterSetProduct` folding, and cross-product domain separation (`CR-07@v2`, `XA-01@v3`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;

use super::products_parameter_set::{
    checked_public_chunk_dimensions, checked_public_transcript_dimensions,
    checked_secret_transcript_dimensions,
};
use super::{
    AlternativeDParameterSetMaterialViewOverrides, C12MpParameterSetMaterialViewOverrides,
    CredentialFormsError, CredentialProductConstructorParamsOverrides,
    CredentialPublicKeyedDigestParamsOverrides, CredentialSecretKeyedDigestParamsOverrides,
    IssuanceSecretProductConstructorParamsOverrides, MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES,
    MAX_C12_MP_HINT_Z_PUB_BYTES, MAX_C12_MP_MATRIX_A_BYTES, MAX_C12_MP_SYNDROME_U_BYTES,
    MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES, ParameterSetFormDescriptor,
    ParameterSetProductConstructorParamsOverrides, ParameterSetView,
    ReissueWitnessProductConstructorParamsOverrides,
    SingleUseCredentialProductConstructorParamsOverrides,
    build_alternative_d_parameter_set_material_view, build_c12_mp_parameter_set_material_view,
    build_credential_product, build_credential_public_keyed_digest_params,
    build_credential_secret_keyed_digest_params, build_issuance_secret_product,
    build_parameter_set_product, build_reissue_witness_product,
    build_single_use_credential_product,
};

/// Covers: CR-07@v2, XA-01@v3, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX, BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW, BRANCH-PRODUCT-KEYED-DIGEST-WRAPPER-REFUSAL@v2, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS@v3
/// Contract: keyed_digest across all five product wrappers refuses context > MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES, refuses overflowing transcript or chunk dimensions via checked u32::try_from and usize::checked_add, propagates SecretWrapper/SingleUseWrapper key-bound refusals, folds multi-chunk public ParameterSetProduct encodings up to 943_617 B in 32_768 B slices, and produces mutually distinct deterministic 64-byte KMAC256 digests.
/// Arrange: built SecretWrapper, ParameterSetProduct (default BLS12-381, 70_000B C12MpCat5Asset, and full 943_617B MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES AlternativeDDualEntitlement), IssuanceSecretProduct, CredentialProduct, SingleUseCredentialProduct, and ReissueWitnessProduct, overflowing transcript/chunk dimensions, plus exact 32_768B and oversized 32_769B contexts and empty/oversized digest keys.
/// Act: evaluate checked transcript/chunk dimension helpers on overflowing lengths and invoke keyed_digest across all five wrappers under oversized context, empty/oversized keys, and valid key/context parameters.
/// Assert: overflowing dimensions return DigestTranscriptLengthOverflow, 32_769B context returns DigestContextExceedsMaximum, empty/1025B keys return SecretWrapper/SingleUseWrapper errors unchanged, multi-chunk 70_000B C12MpCat5Asset and 943_617B AlternativeDDualEntitlement ParameterSetProduct instances fold deterministically and differ when a trailing byte changes, and all five product wrappers emit 5 mutually distinct 64-byte digests.
#[test]
fn product_keyed_digest_enforces_bounds_overflow_folds_large_encodings_and_separates_products() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let param_bls =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides::default());
    let param_large_a =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
            view: Some(ParameterSetView::C12MpCat5Asset(
                build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
                    matrix_a_bytes: Some(vec![0x21_u8; 70_000]),
                    ..C12MpParameterSetMaterialViewOverrides::default()
                }),
            )),
        });
    let mut altered_matrix = vec![0x21_u8; 70_000];
    altered_matrix[69_999] = 0x22;
    let param_large_b =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
            view: Some(ParameterSetView::C12MpCat5Asset(
                build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
                    matrix_a_bytes: Some(altered_matrix),
                    ..C12MpParameterSetMaterialViewOverrides::default()
                }),
            )),
        });
    let max_alt_matrix_a = vec![0x21_u8; MAX_C12_MP_MATRIX_A_BYTES];
    let mut max_alt_matrix_b = max_alt_matrix_a.clone();
    max_alt_matrix_b[MAX_C12_MP_MATRIX_A_BYTES - 1] = 0x22;
    let max_syndrome = vec![0x32_u8; MAX_C12_MP_SYNDROME_U_BYTES];
    let max_hint = vec![0x43_u8; MAX_C12_MP_HINT_Z_PUB_BYTES];
    let param_max_alt_a =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
            view: Some(ParameterSetView::AlternativeDDualEntitlement(
                build_alternative_d_parameter_set_material_view(
                    AlternativeDParameterSetMaterialViewOverrides {
                        matrix_a_bytes: Some(max_alt_matrix_a),
                        target_syndrome_u_bytes: Some(max_syndrome.clone()),
                        public_hint_z_pub_bytes: Some(max_hint.clone()),
                        ..AlternativeDParameterSetMaterialViewOverrides::default()
                    },
                ),
            )),
        });
    let param_max_alt_b =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
            view: Some(ParameterSetView::AlternativeDDualEntitlement(
                build_alternative_d_parameter_set_material_view(
                    AlternativeDParameterSetMaterialViewOverrides {
                        matrix_a_bytes: Some(max_alt_matrix_b),
                        target_syndrome_u_bytes: Some(max_syndrome),
                        public_hint_z_pub_bytes: Some(max_hint),
                        ..AlternativeDParameterSetMaterialViewOverrides::default()
                    },
                ),
            )),
        });
    let issuance =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides::default());
    let cred = build_credential_product(CredentialProductConstructorParamsOverrides::default());
    let su_cred = build_single_use_credential_product(
        SingleUseCredentialProductConstructorParamsOverrides::default(),
    );
    let witness =
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides::default());

    let valid_key = b"credential-forms-kmac-key";
    let valid_ctx = b"stage-idempotency-ctx";
    let max_ctx = vec![0xAB_u8; MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES];
    let over_ctx = vec![0xAB_u8; MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES + 1];
    let over_key = vec![0xCD_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1];

    // Act
    let secret_overflow_err = checked_secret_transcript_dimensions(16, usize::MAX);
    let public_overflow_err = checked_public_transcript_dimensions(usize::MAX, 64);
    let chunk_overflow_err = checked_public_chunk_dimensions(16, 128, usize::MAX, 32);

    let pub_over_ctx = param_bls.keyed_digest(build_credential_public_keyed_digest_params(
        &secret,
        valid_key,
        &over_ctx,
        CredentialPublicKeyedDigestParamsOverrides,
    ));
    let sec_over_ctx = issuance.keyed_digest(build_credential_secret_keyed_digest_params(
        valid_key,
        &over_ctx,
        CredentialSecretKeyedDigestParamsOverrides,
    ));
    let pub_empty_key = param_bls.keyed_digest(build_credential_public_keyed_digest_params(
        &secret,
        b"",
        valid_ctx,
        CredentialPublicKeyedDigestParamsOverrides,
    ));
    let cred_empty_key = cred.keyed_digest(build_credential_secret_keyed_digest_params(
        b"",
        valid_ctx,
        CredentialSecretKeyedDigestParamsOverrides,
    ));
    let su_over_key = su_cred.keyed_digest(build_credential_secret_keyed_digest_params(
        &over_key,
        valid_ctx,
        CredentialSecretKeyedDigestParamsOverrides,
    ));

    let max_ctx_digest = witness
        .keyed_digest(build_credential_secret_keyed_digest_params(
            valid_key,
            &max_ctx,
            CredentialSecretKeyedDigestParamsOverrides,
        ))
        .expect("exact max context succeeds");

    let pub_params = build_credential_public_keyed_digest_params(
        &secret,
        valid_key,
        valid_ctx,
        CredentialPublicKeyedDigestParamsOverrides,
    );
    let sec_params = build_credential_secret_keyed_digest_params(
        valid_key,
        valid_ctx,
        CredentialSecretKeyedDigestParamsOverrides,
    );

    let d_param = param_bls.keyed_digest(pub_params).expect("param digest");
    let d_issuance = issuance.keyed_digest(sec_params).expect("issuance digest");
    let d_cred = cred.keyed_digest(sec_params).expect("cred digest");
    let d_su_cred = su_cred.keyed_digest(sec_params).expect("su cred digest");
    let d_witness = witness.keyed_digest(sec_params).expect("witness digest");

    let d_large_a1 = param_large_a.keyed_digest(pub_params).expect("large a1");
    let d_large_a2 = param_large_a.keyed_digest(pub_params).expect("large a2");
    let d_large_b = param_large_b.keyed_digest(pub_params).expect("large b");
    let d_max_alt_a1 = param_max_alt_a
        .keyed_digest(pub_params)
        .expect("943_617B max alt a1");
    let d_max_alt_a2 = param_max_alt_a
        .keyed_digest(pub_params)
        .expect("943_617B max alt a2");
    let d_max_alt_b = param_max_alt_b
        .keyed_digest(pub_params)
        .expect("943_617B max alt b");

    // Assert
    assert_eq!(
        secret_overflow_err,
        Err(CredentialFormsError::DigestTranscriptLengthOverflow {
            context_bytes: 16,
            encoding_bytes: usize::MAX,
        })
    );
    assert_eq!(
        public_overflow_err,
        Err(CredentialFormsError::DigestTranscriptLengthOverflow {
            context_bytes: usize::MAX,
            encoding_bytes: 64,
        })
    );
    assert_eq!(
        chunk_overflow_err,
        Err(CredentialFormsError::DigestTranscriptLengthOverflow {
            context_bytes: 16,
            encoding_bytes: 128,
        })
    );
    assert_eq!(
        pub_over_ctx,
        Err(CredentialFormsError::DigestContextExceedsMaximum {
            actual_bytes: MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        sec_over_ctx,
        Err(CredentialFormsError::DigestContextExceedsMaximum {
            actual_bytes: MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        pub_empty_key,
        Err(CredentialFormsError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        cred_empty_key,
        Err(CredentialFormsError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        su_over_key,
        Err(CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            })
        ))
    );
    assert_eq!(max_ctx_digest.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(d_large_a1, d_large_a2);
    assert_ne!(d_large_a1, d_large_b);
    assert_eq!(
        param_max_alt_a.encoding.len(),
        MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES
    );
    assert_eq!(d_max_alt_a1, d_max_alt_a2);
    assert_ne!(d_max_alt_a1, d_max_alt_b);

    let all_five: BTreeSet<_> = [d_param, d_issuance, d_cred, d_su_cred, d_witness]
        .into_iter()
        .collect();
    assert_eq!(all_five.len(), 5);
} // product_keyed_digest_enforces_bounds_overflow_folds_large_encodings_and_separates_products
