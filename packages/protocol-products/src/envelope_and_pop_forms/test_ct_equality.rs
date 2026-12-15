//! Unit tests for `test-support` constant-time equality (`subtle::ConstantTimeEq::ct_eq` and `PartialEq::eq`) across all secret views, secret/single-use products, and `WrapCoinsCommitError` (`CR-04@v2`, `IW-05@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use subtle::ConstantTimeEq;

use crate::credential_forms::{CredentialForm, PAIRING_SCALAR_BYTES};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view, build_parameter_set_digest, build_parameter_set_digest_view,
};

use super::mock::default_initial_pq_anchor;
use super::mock_secret_key::{wrap_ephemeral_pairing_secret, wrap_recipient_envelope_secret};
use super::mock_wrap_coins_and_conformance::wrap_protocol_witness_secret;
use super::{
    ElGamalRecipientSecretKeyViewOverrides, ElGamalWrapCoinsViewOverrides, EnvelopeFormsError,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyView, FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MlKem1024PairwiseSecretKeyViewOverrides,
    MlKem1024PairwiseWrapCoinsViewOverrides, MlweEnvelopeSecretKeyViewOverrides,
    MlweWrapCoinsViewOverrides, WrapCoinsCommitErrorOverrides, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView,
    build_elgamal_recipient_secret_key_view, build_elgamal_wrap_coins_view,
    build_envelope_secret_key_product, build_ml_kem_1024_pairwise_secret_key_view,
    build_ml_kem_1024_pairwise_wrap_coins_view, build_mlwe_envelope_secret_key_view,
    build_mlwe_wrap_coins_view, build_wrap_coins_commit_error, build_wrap_coins_product,
};

/// Covers: CR-04@v2, IW-05@v2, BRANCH-TEST-CT-EQ-MATCH@v2, BRANCH-TEST-CT-EQ-MISMATCH@v2
/// Contract: under test-support, ConstantTimeEq (ct_eq) and PartialEq (==) return Choice(1)/true for matching EnvelopeSecretKeyView, WrapCoinsView, EnvelopeSecretKeyProduct, WrapCoinsProduct, and WrapCoinsCommitError values, and Choice(0)/false when form descriptors (including ModuleLweCat5 vs ModuleLweCat3), suite_ids, PQ anchors, digests, refusal reasons, or secret bytes alone differ.
/// Arrange: matching and differing pairs across recipient (including Cat5 vs Cat3) and pairwise EnvelopeSecretKeyView, recipient (including Cat5 vs Cat3) and pairwise WrapCoinsView, recipient and pairwise EnvelopeSecretKeyProduct, recipient and pairwise WrapCoinsProduct, and WrapCoinsCommitError, including secret-byte-only diffs sharing identical form_descriptor, suite_id, PQ anchor, digest, and refusal reason.
/// Act: evaluate ct_eq and == across every matching and differing pair.
/// Assert: every matching pair returns ct_eq.unwrap_u8() == 1 and == true; every metadata-differing, category-differing, or secret-byte-only differing pair returns ct_eq.unwrap_u8() == 0 and !=.
#[test]
fn test_support_constant_time_equality_matches_identical_and_rejects_secret_byte_or_metadata_diffs()
{
    // Arrange
    let alt_suite = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    });
    let alt_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0xDD_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    });
    let alt_anchor = default_initial_pq_anchor(0xF1);
    let alt_scalar_x = wrap_recipient_envelope_secret(vec![0x19_u8; PAIRING_SCALAR_BYTES]);
    let alt_dk =
        wrap_ephemeral_pairing_secret(vec![0x28_u8; FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES]);
    let alt_coin_rho = wrap_protocol_witness_secret(vec![0x37_u8; PAIRING_SCALAR_BYTES]);
    let alt_coin_m =
        wrap_ephemeral_pairing_secret(vec![0x46_u8; FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES]);

    let sk_view_1 = EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
        build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides::default()),
    );
    let sk_view_2 = EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
        build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides::default()),
    );
    let sk_view_diff_form = EnvelopeSecretKeyView::ElGamalBn254Recipient(
        build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides::default()),
    );
    let sk_view_diff_suite = EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
        build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides {
            suite_id: Some(alt_suite),
            ..ElGamalRecipientSecretKeyViewOverrides::default()
        }),
    );
    let sk_view_diff_secret = EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
        build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides {
            scalar_x: Some(alt_scalar_x),
            ..ElGamalRecipientSecretKeyViewOverrides::default()
        }),
    );

    let pw_sk_view_1 = EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(
        build_ml_kem_1024_pairwise_secret_key_view(
            MlKem1024PairwiseSecretKeyViewOverrides::default(),
        ),
    );
    let pw_sk_view_2 = EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(
        build_ml_kem_1024_pairwise_secret_key_view(
            MlKem1024PairwiseSecretKeyViewOverrides::default(),
        ),
    );
    let pw_sk_view_diff_anchor = EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(
        build_ml_kem_1024_pairwise_secret_key_view(MlKem1024PairwiseSecretKeyViewOverrides {
            reader_pq_key_commitment: Some(alt_anchor),
            decapsulation_key_dk: None,
        }),
    );
    let pw_sk_view_diff_secret = EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(
        build_ml_kem_1024_pairwise_secret_key_view(MlKem1024PairwiseSecretKeyViewOverrides {
            reader_pq_key_commitment: None,
            decapsulation_key_dk: Some(alt_dk),
        }),
    );

    let wc_view_1 = WrapCoinsView::BonehBoyenBls12_381AssetElGamal(build_elgamal_wrap_coins_view(
        ElGamalWrapCoinsViewOverrides::default(),
    ));
    let wc_view_2 = WrapCoinsView::BonehBoyenBls12_381AssetElGamal(build_elgamal_wrap_coins_view(
        ElGamalWrapCoinsViewOverrides::default(),
    ));
    let wc_view_diff_form = WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(
        build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
            ..ElGamalWrapCoinsViewOverrides::default()
        }),
    );
    let wc_view_diff_digest = WrapCoinsView::BonehBoyenBls12_381AssetElGamal(
        build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
            parameter_set_digest: Some(alt_digest),
            ..ElGamalWrapCoinsViewOverrides::default()
        }),
    );
    let wc_view_diff_secret = WrapCoinsView::BonehBoyenBls12_381AssetElGamal(
        build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
            coin_rho: Some(alt_coin_rho.clone()),
            ..ElGamalWrapCoinsViewOverrides::default()
        }),
    );

    let pw_wc_view_1 =
        WrapCoinsView::MlKem1024PairwiseSecretSync(build_ml_kem_1024_pairwise_wrap_coins_view(
            MlKem1024PairwiseWrapCoinsViewOverrides::default(),
        ));
    let pw_wc_view_2 =
        WrapCoinsView::MlKem1024PairwiseSecretSync(build_ml_kem_1024_pairwise_wrap_coins_view(
            MlKem1024PairwiseWrapCoinsViewOverrides::default(),
        ));
    let pw_wc_view_diff_secret = WrapCoinsView::MlKem1024PairwiseSecretSync(
        build_ml_kem_1024_pairwise_wrap_coins_view(MlKem1024PairwiseWrapCoinsViewOverrides {
            transcript_digest: None,
            hedged_mlkem_coin_m: Some(alt_coin_m),
        }),
    );

    let sk_1 = build_envelope_secret_key_product(
        EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
    );
    let sk_2 = sk_1.clone();
    let sk_diff_form =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient),
            view: None,
        });
    let sk_diff_secret =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient),
            view: Some(sk_view_diff_secret.clone()),
        });

    let wc_1 = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides::default());
    let wc_2 = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides::default());
    let wc_diff_form = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: None,
    });
    let wc_diff_secret = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal),
        view: Some(wc_view_diff_secret.clone()),
    });

    let mlwe_cat5_sk_view = EnvelopeSecretKeyView::ModuleLweCat5Recipient(
        build_mlwe_envelope_secret_key_view(MlweEnvelopeSecretKeyViewOverrides::default()),
    );
    let mlwe_cat3_sk_view = EnvelopeSecretKeyView::ModuleLweCat3Recipient(
        build_mlwe_envelope_secret_key_view(MlweEnvelopeSecretKeyViewOverrides::default()),
    );
    let mlwe_cat5_wc_view = WrapCoinsView::C12MpCat5AssetMlwe(build_mlwe_wrap_coins_view(
        MlweWrapCoinsViewOverrides::default(),
    ));
    let mlwe_cat3_wc_view = WrapCoinsView::C12MpCat3AssetMlwe(build_mlwe_wrap_coins_view(
        MlweWrapCoinsViewOverrides::default(),
    ));

    let err_1 = build_wrap_coins_commit_error(WrapCoinsCommitErrorOverrides::default());
    let err_2 = build_wrap_coins_commit_error(WrapCoinsCommitErrorOverrides::default());
    let err_diff_reason = build_wrap_coins_commit_error(WrapCoinsCommitErrorOverrides {
        reason: Some(EnvelopeFormsError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        )),
        unconsumed: None,
    });
    let err_diff_secret = build_wrap_coins_commit_error(WrapCoinsCommitErrorOverrides {
        reason: None,
        unconsumed: Some(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal),
                view: Some(WrapCoinsView::BonehBoyenBls12_381AssetElGamal(
                    build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                        coin_rho: Some(alt_coin_rho),
                        ..ElGamalWrapCoinsViewOverrides::default()
                    }),
                )),
            },
        )),
    });

    // Act
    let matches = [
        sk_view_1.ct_eq(&sk_view_2).unwrap_u8(),
        pw_sk_view_1.ct_eq(&pw_sk_view_2).unwrap_u8(),
        wc_view_1.ct_eq(&wc_view_2).unwrap_u8(),
        pw_wc_view_1.ct_eq(&pw_wc_view_2).unwrap_u8(),
        sk_1.ct_eq(&sk_2).unwrap_u8(),
        wc_1.ct_eq(&wc_2).unwrap_u8(),
        err_1.ct_eq(&err_2).unwrap_u8(),
    ];
    let mismatches = [
        sk_view_1.ct_eq(&sk_view_diff_form).unwrap_u8(),
        sk_view_1.ct_eq(&sk_view_diff_suite).unwrap_u8(),
        sk_view_1.ct_eq(&sk_view_diff_secret).unwrap_u8(),
        sk_view_1.ct_eq(&pw_sk_view_1).unwrap_u8(),
        mlwe_cat5_sk_view.ct_eq(&mlwe_cat3_sk_view).unwrap_u8(),
        pw_sk_view_1.ct_eq(&pw_sk_view_diff_anchor).unwrap_u8(),
        pw_sk_view_1.ct_eq(&pw_sk_view_diff_secret).unwrap_u8(),
        wc_view_1.ct_eq(&wc_view_diff_form).unwrap_u8(),
        wc_view_1.ct_eq(&wc_view_diff_digest).unwrap_u8(),
        wc_view_1.ct_eq(&wc_view_diff_secret).unwrap_u8(),
        wc_view_1.ct_eq(&pw_wc_view_1).unwrap_u8(),
        mlwe_cat5_wc_view.ct_eq(&mlwe_cat3_wc_view).unwrap_u8(),
        pw_wc_view_1.ct_eq(&pw_wc_view_diff_secret).unwrap_u8(),
        sk_1.ct_eq(&sk_diff_form).unwrap_u8(),
        sk_1.ct_eq(&sk_diff_secret).unwrap_u8(),
        wc_1.ct_eq(&wc_diff_form).unwrap_u8(),
        wc_1.ct_eq(&wc_diff_secret).unwrap_u8(),
        err_1.ct_eq(&err_diff_reason).unwrap_u8(),
        err_1.ct_eq(&err_diff_secret).unwrap_u8(),
    ];

    // Assert
    assert_eq!(matches, [1_u8; 7]);
    assert_eq!(sk_view_1, sk_view_2);
    assert_eq!(pw_sk_view_1, pw_sk_view_2);
    assert_eq!(wc_view_1, wc_view_2);
    assert_eq!(pw_wc_view_1, pw_wc_view_2);
    assert_eq!(sk_1, sk_2);
    assert_eq!(wc_1, wc_2);
    assert_eq!(err_1, err_2);

    assert_eq!(mismatches, [0_u8; 19]);
    assert_ne!(mlwe_cat5_sk_view, mlwe_cat3_sk_view);
    assert_ne!(mlwe_cat5_wc_view, mlwe_cat3_wc_view);
    assert_ne!(sk_view_1, sk_view_diff_form);
    assert_ne!(sk_view_1, sk_view_diff_suite);
    assert_ne!(sk_view_1, sk_view_diff_secret);
    assert_ne!(pw_sk_view_1, pw_sk_view_diff_anchor);
    assert_ne!(pw_sk_view_1, pw_sk_view_diff_secret);
    assert_ne!(wc_view_1, wc_view_diff_form);
    assert_ne!(wc_view_1, wc_view_diff_digest);
    assert_ne!(wc_view_1, wc_view_diff_secret);
    assert_ne!(pw_wc_view_1, pw_wc_view_diff_secret);
    assert_ne!(sk_1, sk_diff_form);
    assert_ne!(sk_1, sk_diff_secret);
    assert_ne!(wc_1, wc_diff_form);
    assert_ne!(wc_1, wc_diff_secret);
    assert_ne!(err_1, err_diff_reason);
    assert_ne!(err_1, err_diff_secret);
} // test_support_constant_time_equality_matches_identical_and_rejects_secret_byte_or_metadata_diffs
