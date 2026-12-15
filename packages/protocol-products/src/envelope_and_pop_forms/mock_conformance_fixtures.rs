//! Boundary fixtures and per-product round-trip, custody-class, and holder-assisted grant-scope conformance verifiers for [`super::run_envelope_forms_conformance`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::{ReceiptInspectionParams, SingleUseScope};

use super::interface::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, MAX_MLWE_ENVELOPE_CT_KEM_BYTES,
    MAX_MLWE_ENVELOPE_CT_PAY_BYTES, MAX_MLWE_PUBLIC_VECTOR_TB_BYTES, MAX_MLWE_SECRET_KEY_BYTES,
    MAX_MLWE_T1_POP_PROOF_BYTES, MAX_MLWE_WRAP_COINS_BYTES,
    MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES, PopStatementFormDescriptor,
    WrapCoinsFormDescriptor,
};
use super::interface_envelope_and_error::{
    EnvelopeProduct, EnvelopeProductConstructorParams, EnvelopeProductReceiptParams, EnvelopeView,
    WrapCoinsProduct, WrapCoinsProductConstructorParams, WrapCoinsProductReceiptParams,
    WrapCoinsView,
};
use super::interface_error::{
    EnvelopeFormsConformanceCheck, EnvelopeFormsConformanceError, EnvelopeFormsConformanceReturn,
    EnvelopeFormsConformanceSuccessReturn, EnvelopeFormsProductSample, EnvelopeFormsRegressionCase,
};
use super::interface_keys_and_pop::{
    EnvelopePublicKeyProduct, EnvelopePublicKeyProductConstructorParams,
    EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParams, EnvelopeSecretKeyProductReceiptParams,
    EnvelopeSecretKeyView, PopStatementProduct, PopStatementProductConstructorParams,
    PopStatementProductReceiptParams, PopStatementView,
};
use super::mock::{
    DEFAULT_PUBLIC_VECTOR_TB_BYTE, EnvelopePublicKeyProductConstructorParamsOverrides,
    MlweEnvelopePublicKeyViewOverrides, build_envelope_public_key_product,
    build_mlwe_envelope_public_key_view,
};
use super::mock_envelope::{
    DEFAULT_MLWE_CT_KEM_BYTE, DEFAULT_MLWE_CT_PAY_BYTE, DEFAULT_WRAPPED_SECRETS_BYTE,
    EnvelopeProductConstructorParamsOverrides, MlKem1024PairwiseEnvelopeViewOverrides,
    MlweCredentialEnvelopeViewOverrides, build_envelope_product,
    build_ml_kem_1024_pairwise_envelope_view, build_mlwe_credential_envelope_view,
};
use super::mock_pop::{
    DEFAULT_T1_POP_PROOF_BYTE, MlweT1PopStatementViewOverrides,
    PopStatementProductConstructorParamsOverrides, build_mlwe_t1_pop_statement_view,
    build_pop_statement_product,
};
use super::mock_secret_key::{
    DEFAULT_MLWE_SHORT_SECRET_BYTE, EnvelopeSecretKeyProductConstructorParamsOverrides,
    MlweEnvelopeSecretKeyViewOverrides, build_envelope_secret_key_product,
    build_mlwe_envelope_secret_key_view, wrap_recipient_envelope_secret,
};
use super::mock_wrap_coins_and_conformance::{
    DEFAULT_LATTICE_WRAP_COINS_BYTE, MlweWrapCoinsViewOverrides,
    WrapCoinsProductConstructorParamsOverrides, build_mlwe_wrap_coins_view,
    build_wrap_coins_product, wrap_protocol_witness_secret,
};

pub(super) fn in_folder_boundary_cases() -> Vec<EnvelopeFormsRegressionCase> {
    let mut cases = Vec::new();

    for form in EnvelopePublicKeyFormDescriptor::ALL {
        cases.push(EnvelopeFormsRegressionCase {
            check: EnvelopeFormsConformanceCheck::EnvelopePublicKeyValidRoundTrip,
            sample: EnvelopeFormsProductSample::EnvelopePublicKey(
                build_envelope_public_key_product(
                    EnvelopePublicKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: None,
                    },
                ),
            ),
        });
    }
    let mk_cat5_view: fn(super::MlweEnvelopePublicKeyView) -> EnvelopePublicKeyView =
        EnvelopePublicKeyView::ModuleLweCat5Recipient;
    let mk_cat3_view: fn(super::MlweEnvelopePublicKeyView) -> EnvelopePublicKeyView =
        EnvelopePublicKeyView::ModuleLweCat3Recipient;
    for (form, mk_view) in [
        (
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            mk_cat5_view,
        ),
        (
            EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
            mk_cat3_view,
        ),
    ] {
        cases.push(EnvelopeFormsRegressionCase {
            check: EnvelopeFormsConformanceCheck::EnvelopePublicKeyValidRoundTrip,
            sample: EnvelopeFormsProductSample::EnvelopePublicKey(
                build_envelope_public_key_product(
                    EnvelopePublicKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: Some(mk_view(build_mlwe_envelope_public_key_view(
                            MlweEnvelopePublicKeyViewOverrides {
                                public_vector_t_b: Some(vec![
                                    DEFAULT_PUBLIC_VECTOR_TB_BYTE;
                                    MAX_MLWE_PUBLIC_VECTOR_TB_BYTES
                                ]),
                                ..MlweEnvelopePublicKeyViewOverrides::default()
                            },
                        ))),
                    },
                ),
            ),
        });
    }

    for form in EnvelopeSecretKeyFormDescriptor::ALL {
        cases.push(EnvelopeFormsRegressionCase {
            check: EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip,
            sample: EnvelopeFormsProductSample::EnvelopeSecretKey(
                build_envelope_secret_key_product(
                    EnvelopeSecretKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: None,
                    },
                ),
            ),
        });
    }
    for form in [
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
    ] {
        let inner = build_mlwe_envelope_secret_key_view(MlweEnvelopeSecretKeyViewOverrides {
            short_secret_s_b: Some(wrap_recipient_envelope_secret(vec![
                DEFAULT_MLWE_SHORT_SECRET_BYTE;
                MAX_MLWE_SECRET_KEY_BYTES
            ])),
            ..MlweEnvelopeSecretKeyViewOverrides::default()
        });
        let view = if form == EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient {
            EnvelopeSecretKeyView::ModuleLweCat5Recipient(inner)
        } else {
            EnvelopeSecretKeyView::ModuleLweCat3Recipient(inner)
        };
        cases.push(EnvelopeFormsRegressionCase {
            check: EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip,
            sample: EnvelopeFormsProductSample::EnvelopeSecretKey(
                build_envelope_secret_key_product(
                    EnvelopeSecretKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: Some(view),
                    },
                ),
            ),
        });
    }

    for form in PopStatementFormDescriptor::ALL {
        cases.push(EnvelopeFormsRegressionCase {
            check: EnvelopeFormsConformanceCheck::PopStatementValidRoundTrip,
            sample: EnvelopeFormsProductSample::PopStatement(build_pop_statement_product(
                PopStatementProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
    }
    for form in [
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
    ] {
        let inner = build_mlwe_t1_pop_statement_view(MlweT1PopStatementViewOverrides {
            t1_pop_proof_bytes: Some(vec![DEFAULT_T1_POP_PROOF_BYTE; MAX_MLWE_T1_POP_PROOF_BYTES]),
            ..MlweT1PopStatementViewOverrides::default()
        });
        let view = if form == PopStatementFormDescriptor::MlweCat5T1ShortKeyPop {
            PopStatementView::MlweCat5T1ShortKeyPop(inner)
        } else {
            PopStatementView::MlweCat3T1ShortKeyPop(inner)
        };
        cases.push(EnvelopeFormsRegressionCase {
            check: EnvelopeFormsConformanceCheck::PopStatementValidRoundTrip,
            sample: EnvelopeFormsProductSample::PopStatement(build_pop_statement_product(
                PopStatementProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(view),
                },
            )),
        });
    }

    for form in EnvelopeProductFormDescriptor::ALL {
        cases.push(EnvelopeFormsRegressionCase {
            check: EnvelopeFormsConformanceCheck::EnvelopeValidRoundTrip,
            sample: EnvelopeFormsProductSample::Envelope(build_envelope_product(
                EnvelopeProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
    }
    for form in [
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
    ] {
        let inner = build_mlwe_credential_envelope_view(MlweCredentialEnvelopeViewOverrides {
            kem_ciphertext_ct_kem: Some(vec![
                DEFAULT_MLWE_CT_KEM_BYTE;
                MAX_MLWE_ENVELOPE_CT_KEM_BYTES
            ]),
            payload_stream_ct_pay: Some(vec![
                DEFAULT_MLWE_CT_PAY_BYTE;
                MAX_MLWE_ENVELOPE_CT_PAY_BYTES
            ]),
            ..MlweCredentialEnvelopeViewOverrides::default()
        });
        let view = if form == EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe {
            EnvelopeView::C12MpCat5AssetMlwe(inner)
        } else {
            EnvelopeView::C12MpCat3AssetMlwe(inner)
        };
        cases.push(EnvelopeFormsRegressionCase {
            check: EnvelopeFormsConformanceCheck::EnvelopeValidRoundTrip,
            sample: EnvelopeFormsProductSample::Envelope(build_envelope_product(
                EnvelopeProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(view),
                },
            )),
        });
    }
    cases.push(EnvelopeFormsRegressionCase {
        check: EnvelopeFormsConformanceCheck::EnvelopeValidRoundTrip,
        sample: EnvelopeFormsProductSample::Envelope(build_envelope_product(
            EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync),
                view: Some(EnvelopeView::MlKem1024PairwiseSecretSync(
                    build_ml_kem_1024_pairwise_envelope_view(
                        MlKem1024PairwiseEnvelopeViewOverrides {
                            wrapped_envelope_secrets_ciphertext: Some(vec![
                                DEFAULT_WRAPPED_SECRETS_BYTE;
                                MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES
                            ]),
                            ..MlKem1024PairwiseEnvelopeViewOverrides::default()
                        },
                    ),
                )),
            },
        )),
    });

    for form in WrapCoinsFormDescriptor::ALL {
        cases.push(EnvelopeFormsRegressionCase {
            check: EnvelopeFormsConformanceCheck::WrapCoinsValidRoundTrip,
            sample: EnvelopeFormsProductSample::WrapCoins(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });
    }
    for form in [
        WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
    ] {
        let inner = build_mlwe_wrap_coins_view(MlweWrapCoinsViewOverrides {
            lattice_wrap_coins: Some(wrap_protocol_witness_secret(vec![
                DEFAULT_LATTICE_WRAP_COINS_BYTE;
                MAX_MLWE_WRAP_COINS_BYTES
            ])),
            ..MlweWrapCoinsViewOverrides::default()
        });
        let view = if form == WrapCoinsFormDescriptor::C12MpCat5AssetMlwe {
            WrapCoinsView::C12MpCat5AssetMlwe(inner)
        } else {
            WrapCoinsView::C12MpCat3AssetMlwe(inner)
        };
        cases.push(EnvelopeFormsRegressionCase {
            check: EnvelopeFormsConformanceCheck::WrapCoinsValidRoundTrip,
            sample: EnvelopeFormsProductSample::WrapCoins(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(view),
                },
            )),
        });
    }

    cases
}

pub(super) fn verify_public_key_valid(
    check: EnvelopeFormsConformanceCheck,
    product: EnvelopePublicKeyProduct,
) -> EnvelopeFormsConformanceReturn {
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(EnvelopePublicKeyProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(EnvelopeFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::EnvelopePublicKey(product),
                }),
                error,
            });
        }
    };
    let reencoded =
        match EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
            form_descriptor,
            view: decoded,
        }) {
            Ok(p) => p,
            Err(error) => {
                return Err(EnvelopeFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                        check,
                        sample: EnvelopeFormsProductSample::EnvelopePublicKey(product),
                    }),
                    error,
                });
            }
        };
    if product.encoding != reencoded.encoding {
        let first_byte_length = product.encoding.len();
        let second_byte_length = reencoded.encoding.len();
        return Err(EnvelopeFormsConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                check,
                sample: EnvelopeFormsProductSample::EnvelopePublicKey(product),
            }),
            first_byte_length,
            second_byte_length,
        });
    }
    Ok(EnvelopeFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_secret_key_valid(
    check: EnvelopeFormsConformanceCheck,
    product: EnvelopeSecretKeyProduct,
) -> EnvelopeFormsConformanceReturn {
    let form_descriptor = product.form_descriptor();
    let custody_admitted = product.expose_for_custody().is_ok();
    let expected_custody = form_descriptor.custody_class() == SecretCustodyClass::CustodyProtected;
    if custody_admitted != expected_custody {
        return Err(EnvelopeFormsConformanceError::CustodyClassViolation {
            check,
            minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                check,
                sample: EnvelopeFormsProductSample::EnvelopeSecretKey(product),
            }),
        });
    }
    let decoded = match product.decode_receipt(EnvelopeSecretKeyProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(EnvelopeFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::EnvelopeSecretKey(product),
                }),
                error,
            });
        }
    };
    let reencoded =
        match EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
            form_descriptor,
            view: decoded,
        }) {
            Ok(p) => p,
            Err(error) => {
                return Err(EnvelopeFormsConformanceError::ValidSampleDecodeFailed {
                    check,
                    minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                        check,
                        sample: EnvelopeFormsProductSample::EnvelopeSecretKey(product),
                    }),
                    error,
                });
            }
        };
    if product.encoding.expose_secret_bytes() != reencoded.encoding.expose_secret_bytes() {
        let first_byte_length = product.encoding.expose_secret_bytes().len();
        let second_byte_length = reencoded.encoding.expose_secret_bytes().len();
        return Err(EnvelopeFormsConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                check,
                sample: EnvelopeFormsProductSample::EnvelopeSecretKey(product),
            }),
            first_byte_length,
            second_byte_length,
        });
    }
    Ok(EnvelopeFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_pop_statement_valid(
    check: EnvelopeFormsConformanceCheck,
    product: PopStatementProduct,
) -> EnvelopeFormsConformanceReturn {
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(PopStatementProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(EnvelopeFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::PopStatement(product),
                }),
                error,
            });
        }
    };
    let reencoded = match PopStatementProduct::try_new(PopStatementProductConstructorParams {
        form_descriptor,
        view: decoded,
    }) {
        Ok(p) => p,
        Err(error) => {
            return Err(EnvelopeFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::PopStatement(product),
                }),
                error,
            });
        }
    };
    if product.encoding != reencoded.encoding {
        let first_byte_length = product.encoding.len();
        let second_byte_length = reencoded.encoding.len();
        return Err(EnvelopeFormsConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                check,
                sample: EnvelopeFormsProductSample::PopStatement(product),
            }),
            first_byte_length,
            second_byte_length,
        });
    }
    Ok(EnvelopeFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_envelope_valid(
    check: EnvelopeFormsConformanceCheck,
    product: EnvelopeProduct,
) -> EnvelopeFormsConformanceReturn {
    let form_descriptor = product.form_descriptor();
    let decoded = match product.decode_receipt(EnvelopeProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(EnvelopeFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::Envelope(product),
                }),
                error,
            });
        }
    };
    let reencoded = match EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
        form_descriptor,
        view: decoded,
    }) {
        Ok(p) => p,
        Err(error) => {
            return Err(EnvelopeFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::Envelope(product),
                }),
                error,
            });
        }
    };
    if product.encoding != reencoded.encoding {
        let first_byte_length = product.encoding.len();
        let second_byte_length = reencoded.encoding.len();
        return Err(EnvelopeFormsConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                check,
                sample: EnvelopeFormsProductSample::Envelope(product),
            }),
            first_byte_length,
            second_byte_length,
        });
    }
    Ok(EnvelopeFormsConformanceSuccessReturn { cases_verified: 1 })
}

pub(super) fn verify_wrap_coins_valid(
    check: EnvelopeFormsConformanceCheck,
    product: WrapCoinsProduct,
) -> EnvelopeFormsConformanceReturn {
    if product.expose_for_custody().is_ok() {
        return Err(EnvelopeFormsConformanceError::CustodyClassViolation {
            check,
            minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                check,
                sample: EnvelopeFormsProductSample::WrapCoins(product),
            }),
        });
    }
    let form_descriptor = product.form_descriptor();
    let grant_admitted = product.admit_holder_assisted_grant().is_ok();
    let expected_grant = form_descriptor.single_use_scope() == SingleUseScope::AssetScope;
    if grant_admitted != expected_grant {
        return Err(EnvelopeFormsConformanceError::GrantScopeViolation {
            check,
            minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                check,
                sample: EnvelopeFormsProductSample::WrapCoins(product),
            }),
        });
    }
    let decoded = match product.decode_receipt(WrapCoinsProductReceiptParams {
        accepted_form: form_descriptor,
    }) {
        Ok(view) => view,
        Err(error) => {
            return Err(EnvelopeFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::WrapCoins(product),
                }),
                error,
            });
        }
    };
    let reencoded = match WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
        form_descriptor,
        view: decoded,
    }) {
        Ok(p) => p,
        Err(error) => {
            return Err(EnvelopeFormsConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                    check,
                    sample: EnvelopeFormsProductSample::WrapCoins(product),
                }),
                error,
            });
        }
    };
    let orig_bytes = product
        .encoding
        .inspect_for_receipt(ReceiptInspectionParams {
            accepted_form: product.encoding.form_descriptor(),
        })
        .expect("decoded WrapCoinsProduct wrapper inspects cleanly");
    let reenc_bytes = reencoded
        .encoding
        .inspect_for_receipt(ReceiptInspectionParams {
            accepted_form: reencoded.encoding.form_descriptor(),
        })
        .expect("re-encoded WrapCoinsProduct wrapper inspects cleanly");
    if orig_bytes != reenc_bytes {
        let first_byte_length = orig_bytes.len();
        let second_byte_length = reenc_bytes.len();
        return Err(EnvelopeFormsConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: Box::new(EnvelopeFormsRegressionCase {
                check,
                sample: EnvelopeFormsProductSample::WrapCoins(product),
            }),
            first_byte_length,
            second_byte_length,
        });
    }
    Ok(EnvelopeFormsConformanceSuccessReturn { cases_verified: 1 })
}
