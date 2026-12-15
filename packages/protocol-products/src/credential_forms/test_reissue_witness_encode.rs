//! Unit tests for `ReissueWitnessProduct` form encoder (`try_new`) and descriptor reader (`form_descriptor`) (`CR-07@v2`, `CR-08@v2`, `XA-01@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use super::mock::{
    DEFAULT_COSET_R_BYTE, DEFAULT_CREDENTIAL_E_REST_BYTE, DEFAULT_RERANDOM_SCALAR_S_BYTE,
};
use super::{
    BonehBoyenTransferWitnessMaterialViewOverrides, C12MpTransferWitnessMaterialViewOverrides,
    CredentialFormsError, MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
    MAX_C12_MP_CREDENTIAL_E_REST_BYTES, MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
    MIN_C12_MP_CREDENTIAL_E_REST_BYTES, PAIRING_SCALAR_BYTES, ReissueWitnessFormDescriptor,
    ReissueWitnessProduct, ReissueWitnessProductConstructorParamsOverrides, ReissueWitnessView,
    build_boneh_boyen_transfer_witness_material_view, build_c12_mp_transfer_witness_material_view,
    build_reissue_witness_product_constructor_params,
};

/// Covers: CR-07@v2, CR-08@v2, XA-01@v2, BRANCH-REISSUE-WITNESS-ENCODE-FORM-MISMATCH@v2, BRANCH-REISSUE-WITNESS-ENCODE-MATERIAL-KIND-MISMATCH@v2, BRANCH-REISSUE-WITNESS-ENCODE-LENGTH-OUT-OF-BOUNDS@v2, BRANCH-REISSUE-WITNESS-ENCODE-ZERO-COMPONENT@v2, BRANCH-REISSUE-WITNESS-ENCODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: ReissueWitnessProduct::try_new refuses form mismatches, non-ProtocolWitness material kinds, out-of-bounds e_rest/coset/scalar byte widths, and all-zero witness components, and encodes all fourteen valid witness forms with V1 prefix.
/// Arrange: form-mismatched params, DecryptedCredential-wrapped scalar params, under-min coset_perturbation_r, over-max credential_e_rest, and 33-byte scalar params, all-zero coset params, and valid views across all fourteen ReissueWitnessFormDescriptor variants.
/// Act: invoke ReissueWitnessProduct::try_new across every refusal and valid input and inspect form_descriptor().
/// Assert: each invalid input returns its exact typed CredentialFormsError variant and all fourteen valid witness forms succeed with matching form_descriptor().
#[test]
fn reissue_witness_try_new_enforces_form_material_kind_bounds_and_nonzero_components() {
    // Arrange
    let mismatch_params = build_reissue_witness_product_constructor_params(
        ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
            view: Some(ReissueWitnessView::BonehBoyenBn254AssetTransfer(
                build_boneh_boyen_transfer_witness_material_view(
                    BonehBoyenTransferWitnessMaterialViewOverrides::default(),
                ),
            )),
        },
    );
    let wrong_kind_scalar = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: PAIRING_SCALAR_BYTES,
        }),
        secret_bytes: Some(vec![DEFAULT_RERANDOM_SCALAR_S_BYTE; PAIRING_SCALAR_BYTES]),
    });
    let wrong_kind_params = build_reissue_witness_product_constructor_params(
        ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer),
            view: Some(ReissueWitnessView::BonehBoyenBn254AssetTransfer(
                build_boneh_boyen_transfer_witness_material_view(
                    BonehBoyenTransferWitnessMaterialViewOverrides {
                        rerandomization_scalar_s: Some(wrong_kind_scalar),
                        ..BonehBoyenTransferWitnessMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let short_coset_len = MIN_C12_MP_COSET_PERTURBATION_R_BYTES - 1;
    let short_coset_params = build_reissue_witness_product_constructor_params(
        ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer),
            view: Some(ReissueWitnessView::C12MpCat3AssetTransfer(
                build_c12_mp_transfer_witness_material_view(
                    C12MpTransferWitnessMaterialViewOverrides {
                        coset_perturbation_r: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                    declared_byte_length: short_coset_len,
                                }),
                                secret_bytes: Some(vec![DEFAULT_COSET_R_BYTE; short_coset_len]),
                            },
                        )),
                        ..C12MpTransferWitnessMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let long_erest_len = MAX_C12_MP_CREDENTIAL_E_REST_BYTES + 1;
    let long_erest_params = build_reissue_witness_product_constructor_params(
        ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
            view: Some(ReissueWitnessView::C12MpCat5AssetTransfer(
                build_c12_mp_transfer_witness_material_view(
                    C12MpTransferWitnessMaterialViewOverrides {
                        credential_e_rest: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                    declared_byte_length: long_erest_len,
                                }),
                                secret_bytes: Some(vec![
                                    DEFAULT_CREDENTIAL_E_REST_BYTE;
                                    long_erest_len
                                ]),
                            },
                        )),
                        ..C12MpTransferWitnessMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let long_scalar_len = PAIRING_SCALAR_BYTES + 1;
    let long_scalar_params = build_reissue_witness_product_constructor_params(
        ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer),
            view: Some(ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(
                build_boneh_boyen_transfer_witness_material_view(
                    BonehBoyenTransferWitnessMaterialViewOverrides {
                        rerandomization_scalar_s: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                    declared_byte_length: long_scalar_len,
                                }),
                                secret_bytes: Some(vec![
                                    DEFAULT_RERANDOM_SCALAR_S_BYTE;
                                    long_scalar_len
                                ]),
                            },
                        )),
                        ..BonehBoyenTransferWitnessMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let zero_coset_params = build_reissue_witness_product_constructor_params(
        ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
            view: Some(ReissueWitnessView::C12MpCat5AssetTransfer(
                build_c12_mp_transfer_witness_material_view(
                    C12MpTransferWitnessMaterialViewOverrides {
                        coset_perturbation_r: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                    declared_byte_length: MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
                                }),
                                secret_bytes: Some(vec![
                                    0_u8;
                                    MIN_C12_MP_COSET_PERTURBATION_R_BYTES
                                ]),
                            },
                        )),
                        ..C12MpTransferWitnessMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );

    // Act
    let mismatch_err = ReissueWitnessProduct::try_new(mismatch_params);
    let wrong_kind_err = ReissueWitnessProduct::try_new(wrong_kind_params);
    let short_coset_err = ReissueWitnessProduct::try_new(short_coset_params);
    let long_erest_err = ReissueWitnessProduct::try_new(long_erest_params);
    let long_scalar_err = ReissueWitnessProduct::try_new(long_scalar_params);
    let zero_coset_err = ReissueWitnessProduct::try_new(zero_coset_params);
    let valid_outcomes = ReissueWitnessFormDescriptor::ALL.map(|form| {
        (
            form,
            ReissueWitnessProduct::try_new(build_reissue_witness_product_constructor_params(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        )
    });

    // Assert
    assert_eq!(
        mismatch_err,
        Err(CredentialFormsError::ReissueWitnessFormMismatch {
            expected_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            actual_form: ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer,
        })
    );
    assert_eq!(
        wrong_kind_err,
        Err(CredentialFormsError::ReissueWitnessMaterialMismatch {
            expected_kind: SecretMaterialKind::ProtocolWitness,
            actual_kind: SecretMaterialKind::DecryptedCredential,
        })
    );
    assert_eq!(
        short_coset_err,
        Err(CredentialFormsError::ReissueWitnessByteLengthOutOfBounds {
            min_bytes: MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
            max_bytes: MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
            actual_bytes: short_coset_len,
        })
    );
    assert_eq!(
        long_erest_err,
        Err(CredentialFormsError::ReissueWitnessByteLengthOutOfBounds {
            min_bytes: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
            max_bytes: MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
            actual_bytes: long_erest_len,
        })
    );
    assert_eq!(
        long_scalar_err,
        Err(CredentialFormsError::ReissueWitnessByteLengthOutOfBounds {
            min_bytes: PAIRING_SCALAR_BYTES,
            max_bytes: PAIRING_SCALAR_BYTES,
            actual_bytes: long_scalar_len,
        })
    );
    assert_eq!(
        zero_coset_err,
        Err(CredentialFormsError::ZeroReissueWitnessComponent)
    );
    for (expected_form, outcome) in valid_outcomes {
        let product = outcome.expect("valid ReissueWitnessProduct encodes");
        assert_eq!(product.form_descriptor(), expected_form);
    }
} // reissue_witness_try_new_enforces_form_material_kind_bounds_and_nonzero_components
