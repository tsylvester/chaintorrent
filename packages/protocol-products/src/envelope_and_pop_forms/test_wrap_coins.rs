//! Unit tests for move-only [`WrapCoinsProduct`] encoding (`try_new`), `form_descriptor`, borrow-decoding receipt conformance (`decode_receipt`), memory-only custody refusal (`expose_for_custody`), holder-assisted grant gating (`admit_holder_assisted_grant`), and consuming `commit` / `into_unconsumed` recovery across all nine forms (`CR-04@v2`, `IW-05@v2`, `S32@v2`, `XA-01@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseCommitReceipt,
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapperError, build_single_use_commit_params,
};
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    CredentialForm, CredentialFormsDomain, CredentialFormsError, PAIRING_SCALAR_BYTES,
};
use crate::deployment_identity::DeploymentIdentityError;

use super::mock_malformed::{
    NON_ZERO_BYTES64, ZERO_BYTES64, encode_versioned_raw_evm_frame, prepend_v1_tag,
    wrap_raw_single_use_bytes,
};
use super::mock_secret_key::wrap_ephemeral_pairing_secret;
use super::mock_wrap_coins_and_conformance::wrap_protocol_witness_secret;
use super::{
    ELGAMAL_WRAP_COINS_ENCODED_BYTES, ElGamalWrapCoinsViewOverrides, EnvelopeAlgebraIdentifier,
    EnvelopeFormsDomain, EnvelopeFormsError, MAX_MLWE_WRAP_COINS_BYTES, MIN_MLWE_WRAP_COINS_BYTES,
    MlKem1024PairwiseWrapCoinsViewOverrides, MlweWrapCoinsViewOverrides,
    WrapCoinsCommitErrorOverrides, WrapCoinsFormDescriptor, WrapCoinsProduct,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsProductReceiptParamsOverrides,
    WrapCoinsView, build_elgamal_wrap_coins_view, build_ml_kem_1024_pairwise_wrap_coins_view,
    build_mlwe_wrap_coins_view, build_wrap_coins_commit_error, build_wrap_coins_product,
    build_wrap_coins_product_constructor_params, build_wrap_coins_product_receipt_params,
};

/// Covers: CR-04@v2, IW-05@v2, S32@v2, XA-01@v2, BRANCH-WRAP-COINS-ENCODE-VALID@v2, BRANCH-WRAP-COINS-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR, BRANCH-WRAP-COINS-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY, BRANCH-WRAP-COINS-GRANT-ADMITTED-ASSET-SCOPE@v2, BRANCH-WRAP-COINS-GRANT-REFUSED-NON-ASSET-SCOPE, BRANCH-WRAP-COINS-COMMIT-REFUSED@v2, BRANCH-WRAP-COINS-COMMIT-ERROR-INTO-UNCONSUMED@v2, BRANCH-WRAP-COINS-COMMIT-ERROR-SOURCE, BRANCH-WRAP-COINS-COMMIT-SUCCESS
/// Contract: WrapCoinsProduct::try_new encodes all nine closed WrapCoinsFormDescriptor variants (including Category 5 and Category 3 Module-LWE) with V1 framing, round-trips through non-consuming decode_receipt, always refuses expose_for_custody with MemoryOnlySecretPersistenceRefused, admits admit_holder_assisted_grant only on AssetScope forms, preserves self intact inside WrapCoinsCommitError exposing reason() and Error::source() with constant-time into_unconsumed() equality on every refused commit mode, and emits exact SingleUseCommitReceipt on OutputEmission and AssetScope HolderAssistedGrantEmission.
/// Arrange: valid WrapCoinsProductConstructorParams across all nine WrapCoinsFormDescriptor::ALL variants, plus matching baseline WrapCoinsProduct instances for constant-time into_unconsumed() equality checks.
/// Act: construct each WrapCoinsProduct via try_new, inspect form_descriptor(), decode via decode_receipt(), invoke expose_for_custody() and admit_holder_assisted_grant(), test refused DurableStoreCustody and non-AssetScope HolderAssistedGrantEmission commits inspecting reason() and source() and recovering via into_unconsumed(), and consume via valid commit modes.
/// Assert: every product round-trips its exact WrapCoinsView, refuses persistent custody with exact MemoryOnlySecretPersistenceRefused, matches expected AssetScope vs EntitlementScope/Unscoped grant admission, matches whole WrapCoinsCommitError, reason(), source(), and constant-time recovered product equality on every refusal branch, and matches whole SingleUseCommitReceipt equality on commit success.
#[test]
fn wrap_coins_product_round_trips_gates_custody_and_grant_scope_and_recovers_or_commits_cleanly() {
    // Arrange
    let forms = WrapCoinsFormDescriptor::ALL;

    // Act
    for form in forms {
        let params = build_wrap_coins_product_constructor_params(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        let expected_view = params.view.clone();
        let product = WrapCoinsProduct::try_new(params).expect("valid wrap coins encode");
        let expected_unconsumed =
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            });
        let observed_form = product.form_descriptor();
        let wrapper_form = product.encoding.form_descriptor();
        let decoded = product
            .decode_receipt(build_wrap_coins_product_receipt_params(
                WrapCoinsProductReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("valid wrap coins decode without consuming self");
        let custody_refusal = product.expose_for_custody().map(<[u8]>::to_vec);
        let grant_check = product.admit_holder_assisted_grant();

        let durable_err = product
            .commit(build_single_use_commit_params(
                SingleUseCommitParamsOverrides {
                    mode: Some(SingleUseCommitMode::DurableStoreCustody),
                },
            ))
            .expect_err("memory-only wrap coins refuse durable store custody");
        let expected_durable_reason =
            EnvelopeFormsError::SingleUseWrapper(SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: form.secret_material_kind(),
                },
            ));
        let expected_durable_err = build_wrap_coins_commit_error(WrapCoinsCommitErrorOverrides {
            reason: Some(expected_durable_reason.clone()),
            unconsumed: Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        });

        // Assert
        assert_eq!(observed_form, form);
        assert_eq!(decoded, expected_view);
        assert_eq!(custody_refusal, Err(expected_durable_reason.clone()));
        assert_eq!(durable_err.reason(), &expected_durable_reason);
        assert_eq!(
            durable_err
                .source()
                .and_then(|src| src.downcast_ref::<EnvelopeFormsError>()),
            Some(&expected_durable_reason)
        );
        assert_eq!(durable_err, expected_durable_err);
        let recovered = durable_err.into_unconsumed();
        assert_eq!(recovered, expected_unconsumed);

        if form.single_use_scope() == SingleUseScope::AssetScope {
            assert_eq!(grant_check, Ok(form));
            let grant_receipt = recovered
                .commit(build_single_use_commit_params(
                    SingleUseCommitParamsOverrides {
                        mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
                    },
                ))
                .expect("asset-scoped wrap coins commit under HolderAssistedGrantEmission");
            assert_eq!(
                grant_receipt,
                SingleUseCommitReceipt {
                    form_descriptor: wrapper_form,
                    commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
                }
            );
        } else {
            let expected_scope = form.single_use_scope();
            let expected_grant_reason = EnvelopeFormsError::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: expected_scope,
                },
            );
            assert_eq!(grant_check, Err(expected_grant_reason.clone()));
            let grant_commit_err = recovered
                .commit(build_single_use_commit_params(
                    SingleUseCommitParamsOverrides {
                        mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
                    },
                ))
                .expect_err("non-asset wrap coins refuse HolderAssistedGrantEmission");
            let expected_grant_err = build_wrap_coins_commit_error(WrapCoinsCommitErrorOverrides {
                reason: Some(expected_grant_reason.clone()),
                unconsumed: Some(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: None,
                    },
                )),
            });
            assert_eq!(grant_commit_err.reason(), &expected_grant_reason);
            assert_eq!(
                grant_commit_err
                    .source()
                    .and_then(|src| src.downcast_ref::<EnvelopeFormsError>()),
                Some(&expected_grant_reason)
            );
            assert_eq!(grant_commit_err, expected_grant_err);
            let recovered_again = grant_commit_err.into_unconsumed();
            assert_eq!(recovered_again, expected_unconsumed);
            let output_receipt = recovered_again
                .commit(build_single_use_commit_params(
                    SingleUseCommitParamsOverrides {
                        mode: Some(SingleUseCommitMode::OutputEmission),
                    },
                ))
                .expect("recovered wrap coins commit under OutputEmission");
            assert_eq!(
                output_receipt,
                SingleUseCommitReceipt {
                    form_descriptor: wrapper_form,
                    commit_mode: SingleUseCommitMode::OutputEmission,
                }
            );
        }
    }
} // wrap_coins_product_round_trips_gates_custody_and_grant_scope_and_recovers_or_commits_cleanly

/// Covers: CR-04@v2, IW-05@v2, S32@v2, BRANCH-WRAP-COINS-ENCODE-FORM-MISMATCH@v2, BRANCH-WRAP-COINS-ENCODE-MATERIAL-OR-LENGTH-REFUSAL@v2, BRANCH-WRAP-COINS-ENCODE-ZERO-OR-DUPLICATE-REFUSAL@v2
/// Contract: WrapCoinsProduct::try_new refuses outer descriptor/view mismatches, inner ElGamal CredentialForm mismatches, misclassified SecretMaterialKind wrappers, out-of-bounds wrap-coin byte widths, zero transcript digests or zero coins, and shared ElGamal coins (coin_rho == coin_sigma).
/// Arrange: outer-form mismatch params (C12MpCat5AssetMlwe vs C12MpCat3AssetMlwe), inner CredentialForm mismatch params, EphemeralPairingSecret-wrapped recipient params, 255-byte lattice wrap-coins params, zero pairwise transcript_digest params, zero ElGamal coin_rho params, and duplicate coin_rho == coin_sigma ElGamal params.
/// Act: invoke WrapCoinsProduct::try_new on each invalid input.
/// Assert: each call fails with its exact whole expected EnvelopeFormsError variant.
#[test]
fn wrap_coins_try_new_refuses_mismatch_material_length_zero_and_duplicate_coin_violations() {
    // Arrange
    let outer_mismatch =
        build_wrap_coins_product_constructor_params(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
            view: Some(
                build_wrap_coins_product_constructor_params(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat3AssetMlwe),
                        view: None,
                    },
                )
                .view,
            ),
        });
    let inner_cf_mismatch =
        build_wrap_coins_product_constructor_params(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(WrapCoinsView::BonehBoyenBls12_381AssetElGamal(
                build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
                    ..ElGamalWrapCoinsViewOverrides::default()
                }),
            )),
        });
    let bad_material =
        build_wrap_coins_product_constructor_params(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(WrapCoinsView::C12MpCat5AssetMlwe(
                build_mlwe_wrap_coins_view(MlweWrapCoinsViewOverrides {
                    lattice_wrap_coins: Some(wrap_ephemeral_pairing_secret(vec![
                        0x47_u8;
                        MIN_MLWE_WRAP_COINS_BYTES
                    ])),
                    ..MlweWrapCoinsViewOverrides::default()
                }),
            )),
        });
    let bad_len =
        build_wrap_coins_product_constructor_params(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(WrapCoinsView::C12MpCat3AssetMlwe(
                build_mlwe_wrap_coins_view(MlweWrapCoinsViewOverrides {
                    lattice_wrap_coins: Some(wrap_protocol_witness_secret(vec![
                        0x47_u8;
                        MIN_MLWE_WRAP_COINS_BYTES
                            - 1
                    ])),
                    ..MlweWrapCoinsViewOverrides::default()
                }),
            )),
        });
    let zero_transcript =
        build_wrap_coins_product_constructor_params(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(
                build_ml_kem_1024_pairwise_wrap_coins_view(
                    MlKem1024PairwiseWrapCoinsViewOverrides {
                        transcript_digest: Some(ZERO_BYTES64),
                        hedged_mlkem_coin_m: None,
                    },
                ),
            )),
        });
    let zero_coin =
        build_wrap_coins_product_constructor_params(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(WrapCoinsView::BonehBoyenBls12_381AssetElGamal(
                build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                    coin_rho: Some(wrap_protocol_witness_secret(vec![
                        0_u8;
                        PAIRING_SCALAR_BYTES
                    ])),
                    ..ElGamalWrapCoinsViewOverrides::default()
                }),
            )),
        });
    let dup_coins =
        build_wrap_coins_product_constructor_params(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(WrapCoinsView::BonehBoyenBls12_381AssetElGamal(
                build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                    coin_rho: Some(wrap_protocol_witness_secret(vec![
                        0x58_u8;
                        PAIRING_SCALAR_BYTES
                    ])),
                    coin_sigma: Some(wrap_protocol_witness_secret(vec![
                        0x58_u8;
                        PAIRING_SCALAR_BYTES
                    ])),
                    ..ElGamalWrapCoinsViewOverrides::default()
                }),
            )),
        });

    // Act
    let r_outer = WrapCoinsProduct::try_new(outer_mismatch);
    let r_inner = WrapCoinsProduct::try_new(inner_cf_mismatch);
    let r_mat = WrapCoinsProduct::try_new(bad_material);
    let r_len = WrapCoinsProduct::try_new(bad_len);
    let r_zero_tr = WrapCoinsProduct::try_new(zero_transcript);
    let r_zero_c = WrapCoinsProduct::try_new(zero_coin);
    let r_dup = WrapCoinsProduct::try_new(dup_coins);

    // Assert
    assert_eq!(
        r_outer,
        Err(EnvelopeFormsError::WrapCoinsFormMismatch {
            expected_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            actual_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
        })
    );
    assert_eq!(
        r_inner,
        Err(EnvelopeFormsError::CredentialFormMismatch {
            expected_form: CredentialForm::BonehBoyenBls12_381Asset,
            actual_form: CredentialForm::BonehBoyenBn254Asset,
        })
    );
    assert_eq!(
        r_mat,
        Err(EnvelopeFormsError::WrapCoinsMaterialMismatch {
            expected_kind: SecretMaterialKind::ProtocolWitness,
            actual_kind: SecretMaterialKind::EphemeralPairingSecret,
        })
    );
    assert_eq!(
        r_len,
        Err(EnvelopeFormsError::WrapCoinsByteLengthOutOfBounds {
            min_bytes: MIN_MLWE_WRAP_COINS_BYTES,
            max_bytes: MAX_MLWE_WRAP_COINS_BYTES,
            actual_bytes: MIN_MLWE_WRAP_COINS_BYTES - 1,
        })
    );
    assert_eq!(r_zero_tr, Err(EnvelopeFormsError::ZeroWrapCoinsComponent));
    assert_eq!(r_zero_c, Err(EnvelopeFormsError::ZeroWrapCoinsComponent));
    assert_eq!(r_dup, Err(EnvelopeFormsError::DuplicateElGamalWrapCoins));
} // wrap_coins_try_new_refuses_mismatch_material_length_zero_and_duplicate_coin_violations

/// Covers: CR-04@v2, IW-05@v2, S32@v2, XA-01@v2, BRANCH-WRAP-COINS-DECODE-FORM-OR-WRAPPER-REFUSAL@v2, BRANCH-WRAP-COINS-DECODE-UNSUPPORTED-VERSION, BRANCH-WRAP-COINS-DECODE-CODEC-REFUSAL@v2, BRANCH-WRAP-COINS-DECODE-HEADER-OR-INVARIANT-REFUSAL@v2
/// Contract: WrapCoinsProduct::decode_receipt refuses descriptor mismatches, SingleUseWrapper scope/material mismatches, unsupported leading encoding-version wire bytes, truncated V1-prefixed wire frames inside SingleUseWrapper, unknown or mismatched algebra and CredentialForm wire codes, zero digests/transcripts, all-zero secret coins, and duplicate ElGamal coins without consuming self.
/// Arrange: valid BLS12-381 Asset wrap-coins product decoded under BN254 Asset, EntitlementScoped-wrapped Asset bytes, unsupported version-7 SingleUseWrapper product, V1-prefixed 16-byte truncated SingleUseWrapper product, and V1-prefixed raw ABI frames carrying unknown algebra 0, mismatched algebra 3, unknown CredentialForm 0, mismatched CredentialForm 3, zero ParameterSetDigest, zero coin_sigma, and duplicate coin_rho == coin_sigma.
/// Act: invoke decode_receipt on each malformed WrapCoinsProduct.
/// Assert: each call fails with its exact whole expected EnvelopeFormsError variant.
#[test]
fn wrap_coins_decode_receipt_refuses_form_wrapper_version_codec_header_and_invariant_violations() {
    // Arrange
    let bls_form = WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal;
    let bls_schema = bls_form.schema().expect("schema");
    let valid_bls = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides::default());

    let wrong_scope_wrapper = WrapCoinsProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::EntitlementScope,
            SecretMaterialKind::ProtocolWitness,
            vec![0x11_u8; ELGAMAL_WRAP_COINS_ENCODED_BYTES],
        ),
    };
    let unsupported_ver = WrapCoinsProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            vec![7_u8; ELGAMAL_WRAP_COINS_ENCODED_BYTES],
        ),
    };
    let truncated_16 = WrapCoinsProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            prepend_v1_tag(vec![0xBB_u8; 16]),
        ),
    };

    let base = vec![
        FieldValue::Uint8(EnvelopeAlgebraIdentifier::ElGamalBls12_381.wire_code()),
        FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
        FieldValue::Bytes64(NON_ZERO_BYTES64),
        FieldValue::Bytes32([0x58_u8; PAIRING_SCALAR_BYTES]),
        FieldValue::Bytes32([0x69_u8; PAIRING_SCALAR_BYTES]),
    ];
    let mut f_unk_alg = base.clone();
    f_unk_alg[0] = FieldValue::Uint8(0);
    let mut f_wrong_alg = base.clone();
    f_wrong_alg[0] = FieldValue::Uint8(EnvelopeAlgebraIdentifier::ElGamalBn254.wire_code());
    let mut f_unk_cf = base.clone();
    f_unk_cf[1] = FieldValue::Uint8(0);
    let mut f_wrong_cf = base.clone();
    f_wrong_cf[1] = FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Entitlement.wire_code());
    let mut f_zero_dig = base.clone();
    f_zero_dig[2] = FieldValue::Bytes64(ZERO_BYTES64);
    let mut f_zero_coin = base.clone();
    f_zero_coin[4] = FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES]);
    let mut f_dup = base;
    f_dup[4] = FieldValue::Bytes32([0x58_u8; PAIRING_SCALAR_BYTES]);

    let bls_receipt =
        build_wrap_coins_product_receipt_params(WrapCoinsProductReceiptParamsOverrides {
            accepted_form: Some(bls_form),
        });

    // Act
    let r_form = valid_bls.decode_receipt(build_wrap_coins_product_receipt_params(
        WrapCoinsProductReceiptParamsOverrides {
            accepted_form: Some(WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal),
        },
    ));
    let r_wrap = wrong_scope_wrapper.decode_receipt(bls_receipt);
    let r_ver = unsupported_ver.decode_receipt(bls_receipt);
    let r_trunc = truncated_16.decode_receipt(bls_receipt);
    let r_unk_alg = (WrapCoinsProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            encode_versioned_raw_evm_frame(&bls_schema, f_unk_alg),
        ),
    })
    .decode_receipt(bls_receipt);
    let r_wrong_alg = (WrapCoinsProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            encode_versioned_raw_evm_frame(&bls_schema, f_wrong_alg),
        ),
    })
    .decode_receipt(bls_receipt);
    let r_unk_cf = (WrapCoinsProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            encode_versioned_raw_evm_frame(&bls_schema, f_unk_cf),
        ),
    })
    .decode_receipt(bls_receipt);
    let r_wrong_cf = (WrapCoinsProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            encode_versioned_raw_evm_frame(&bls_schema, f_wrong_cf),
        ),
    })
    .decode_receipt(bls_receipt);
    let r_zero_dig = (WrapCoinsProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            encode_versioned_raw_evm_frame(&bls_schema, f_zero_dig),
        ),
    })
    .decode_receipt(bls_receipt);
    let r_zero_coin = (WrapCoinsProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            encode_versioned_raw_evm_frame(&bls_schema, f_zero_coin),
        ),
    })
    .decode_receipt(bls_receipt);
    let r_dup = (WrapCoinsProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::ProtocolWitness,
            encode_versioned_raw_evm_frame(&bls_schema, f_dup),
        ),
    })
    .decode_receipt(bls_receipt);

    // Assert
    assert_eq!(
        r_form,
        Err(EnvelopeFormsError::WrapCoinsFormMismatch {
            expected_form: WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal,
            actual_form: bls_form,
        })
    );
    let expected_secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: ELGAMAL_WRAP_COINS_ENCODED_BYTES,
    };
    assert_eq!(
        r_wrap,
        Err(EnvelopeFormsError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: expected_secret_form,
                },
                actual_form: SingleUseFormDescriptor::EntitlementScoped {
                    secret_form: expected_secret_form,
                },
            }
        ))
    );
    assert_eq!(
        r_ver,
        Err(EnvelopeFormsError::UnsupportedEncodingVersion { wire_code: 7 })
    );
    assert_eq!(
        r_trunc,
        Err(EnvelopeFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 32,
                remaining_bytes: 16,
            }
        ))
    );
    assert_eq!(
        r_unk_alg,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            wire_code: 0,
        })
    );
    assert_eq!(
        r_wrong_alg,
        Err(EnvelopeFormsError::EnvelopeAlgebraMismatch {
            expected_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            actual_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
        })
    );
    assert_eq!(
        r_unk_cf,
        Err(EnvelopeFormsError::CredentialForms(
            CredentialFormsError::UnknownWireCode {
                domain: CredentialFormsDomain::CredentialForm,
                wire_code: 0,
            }
        ))
    );
    assert_eq!(
        r_wrong_cf,
        Err(EnvelopeFormsError::CredentialFormMismatch {
            expected_form: CredentialForm::BonehBoyenBls12_381Asset,
            actual_form: CredentialForm::BonehBoyenBls12_381Entitlement,
        })
    );
    assert_eq!(
        r_zero_dig,
        Err(EnvelopeFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroParameterSetDigest
        ))
    );
    assert_eq!(r_zero_coin, Err(EnvelopeFormsError::ZeroWrapCoinsComponent));
    assert_eq!(r_dup, Err(EnvelopeFormsError::DuplicateElGamalWrapCoins));
} // wrap_coins_decode_receipt_refuses_form_wrapper_version_codec_header_and_invariant_violations
