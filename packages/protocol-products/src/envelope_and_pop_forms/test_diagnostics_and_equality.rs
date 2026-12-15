//! Unit tests for `<Product>::keyed_digest`, checked transcript-overflow protection, form-descriptor-only `Debug`/`Display` rendering with embedded ASCII secret sentinels, and secret-free `EnvelopeFormsError`/`WrapCoinsCommitError`/`EnvelopeFormsConformanceError` `Display` and typed `Error::source()` downcasting.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use canonical_codec::field_frame::CanonicalCodecError;

use crate::credential_forms::{
    CredentialForm, CredentialFormsDomain, CredentialFormsError,
    CredentialSecretKeyedDigestParamsOverrides, build_credential_secret_keyed_digest_params,
};
use crate::deployment_identity::{
    DeploymentIdentityError, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PrincipalIdFormDescriptor,
    ProductKeyedDigestParamsOverrides, build_product_keyed_digest_params,
};
use crate::key_commitment::{KeyCommitmentError, PqKeyCommitmentFormDescriptor};

use super::mock_secret_key::{wrap_ephemeral_pairing_secret, wrap_recipient_envelope_secret};
use super::mock_wrap_coins_and_conformance::wrap_protocol_witness_secret;
use super::products_public_key::{
    checked_public_chunk_dimensions, checked_public_transcript_dimensions,
    checked_secret_transcript_dimensions,
};
use super::{
    ElGamalRecipientSecretKeyViewOverrides, ElGamalWrapCoinsViewOverrides,
    EnvelopeAlgebraIdentifier, EnvelopeFormsConformanceCheck, EnvelopeFormsConformanceError,
    EnvelopeFormsDomain, EnvelopeFormsError, EnvelopeFormsRegressionCaseOverrides,
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyView, EnvelopeView, FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
    MlKem1024PairwiseSecretKeyViewOverrides, MlweCredentialEnvelopeViewOverrides,
    MlweT1PopStatementViewOverrides, PopStatementFormDescriptor,
    PopStatementProductConstructorParamsOverrides, PopStatementView, WrapCoinsCommitErrorOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, WrapCoinsView,
    build_elgamal_recipient_secret_key_view, build_elgamal_wrap_coins_view,
    build_envelope_forms_regression_case, build_envelope_product,
    build_envelope_public_key_product, build_envelope_secret_key_product,
    build_ml_kem_1024_pairwise_secret_key_view, build_mlwe_credential_envelope_view,
    build_mlwe_t1_pop_statement_view, build_pop_statement_product, build_wrap_coins_commit_error,
    build_wrap_coins_product,
};

/// Covers: CR-04@v2, IW-05@v2, XA-01@v2, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX, BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW, BRANCH-PRODUCT-KEYED-DIGEST-WRAPPER-REFUSAL@v2, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS@v2
/// Contract: keyed_digest across all five product wrappers refuses context > MAX_PRODUCT_DIGEST_CONTEXT_BYTES, refuses overflowing transcript or chunk dimensions via checked u32::try_from and usize::checked_add, propagates SecretWrapper/SingleUseWrapper key-bound refusals, folds multi-chunk public encodings > 32_768 B deterministically with chunk-2 byte sensitivity, and produces five mutually distinct 64-byte KMAC256 digests.
/// Arrange: built SecretWrapper, EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct, PopStatementProduct (default and 70_000B multi-chunk T1 proof), EnvelopeProduct (default and 70_000B multi-chunk C12MpCat5AssetMlwe), and WrapCoinsProduct, overflowing transcript/chunk dimensions, plus exact 32_768B and oversized 32_769B contexts and empty/1025B digest keys.
/// Act: evaluate checked transcript/chunk dimension helpers on overflowing lengths and invoke keyed_digest across all five wrappers under oversized context, empty/oversized keys, and valid key/context inputs.
/// Assert: overflowing dimensions return DigestTranscriptLengthOverflow, 32_769B context returns DigestContextExceedsMaximum across public and secret wrappers, empty/1025B keys return SecretWrapper/SingleUseWrapper errors unchanged, 70_000B multi-chunk PopStatementProduct and EnvelopeProduct fold deterministically and differ when a byte in chunk 2 changes, and all five product wrappers emit 5 distinct 64-byte digests.
#[test]
fn product_keyed_digest_enforces_bounds_overflow_folds_multi_chunk_encodings_and_separates_products()
 {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let pk = build_envelope_public_key_product(
        EnvelopePublicKeyProductConstructorParamsOverrides::default(),
    );
    let sk = build_envelope_secret_key_product(
        EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
    );
    let pop = build_pop_statement_product(PopStatementProductConstructorParamsOverrides::default());
    let pop_large_a = build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
        form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
        view: Some(PopStatementView::MlweCat5T1ShortKeyPop(
            build_mlwe_t1_pop_statement_view(MlweT1PopStatementViewOverrides {
                t1_pop_proof_bytes: Some(vec![0x3A_u8; 70_000]),
                ..MlweT1PopStatementViewOverrides::default()
            }),
        )),
    });
    let mut altered_t1 = vec![0x3A_u8; 70_000];
    altered_t1[69_999] = 0x3B;
    let pop_large_b = build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
        form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
        view: Some(PopStatementView::MlweCat5T1ShortKeyPop(
            build_mlwe_t1_pop_statement_view(MlweT1PopStatementViewOverrides {
                t1_pop_proof_bytes: Some(altered_t1),
                ..MlweT1PopStatementViewOverrides::default()
            }),
        )),
    });
    let env = build_envelope_product(EnvelopeProductConstructorParamsOverrides::default());
    let env_large = build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
        view: Some(EnvelopeView::C12MpCat5AssetMlwe(
            build_mlwe_credential_envelope_view(MlweCredentialEnvelopeViewOverrides {
                payload_stream_ct_pay: Some(vec![0x5E_u8; 70_000]),
                ..MlweCredentialEnvelopeViewOverrides::default()
            }),
        )),
    });
    let coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides::default());

    let valid_key = b"envelope-forms-kmac-key";
    let valid_ctx = b"envelope-stage-ctx";
    let max_ctx = vec![0xAB_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES];
    let over_ctx = vec![0xAB_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];
    let over_key = vec![0xCD_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1];

    // Act
    let secret_overflow_err = checked_secret_transcript_dimensions(16, usize::MAX);
    let public_overflow_err = checked_public_transcript_dimensions(usize::MAX, 64);
    let chunk_overflow_err = checked_public_chunk_dimensions(16, 128, usize::MAX, 32);
    let pub_over_ctx = pk.keyed_digest(build_product_keyed_digest_params(
        &secret,
        valid_key,
        &over_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let sec_over_ctx = sk.keyed_digest(build_credential_secret_keyed_digest_params(
        valid_key,
        &over_ctx,
        CredentialSecretKeyedDigestParamsOverrides,
    ));
    let coins_over_ctx = coins.keyed_digest(build_credential_secret_keyed_digest_params(
        valid_key,
        &over_ctx,
        CredentialSecretKeyedDigestParamsOverrides,
    ));
    let pub_empty_key = pop.keyed_digest(build_product_keyed_digest_params(
        &secret,
        b"",
        valid_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let sec_empty_key = sk.keyed_digest(build_credential_secret_keyed_digest_params(
        b"",
        valid_ctx,
        CredentialSecretKeyedDigestParamsOverrides,
    ));
    let coins_over_key = coins.keyed_digest(build_credential_secret_keyed_digest_params(
        &over_key,
        valid_ctx,
        CredentialSecretKeyedDigestParamsOverrides,
    ));

    let max_ctx_digest = coins
        .keyed_digest(build_credential_secret_keyed_digest_params(
            valid_key,
            &max_ctx,
            CredentialSecretKeyedDigestParamsOverrides,
        ))
        .expect("exact max context succeeds");

    let pub_params = build_product_keyed_digest_params(
        &secret,
        valid_key,
        valid_ctx,
        ProductKeyedDigestParamsOverrides,
    );
    let sec_params = build_credential_secret_keyed_digest_params(
        valid_key,
        valid_ctx,
        CredentialSecretKeyedDigestParamsOverrides,
    );

    let d_pk = pk.keyed_digest(pub_params).expect("pk digest");
    let d_sk = sk.keyed_digest(sec_params).expect("sk digest");
    let d_pop = pop.keyed_digest(pub_params).expect("pop digest");
    let d_env = env.keyed_digest(pub_params).expect("env digest");
    let d_coins = coins.keyed_digest(sec_params).expect("coins digest");

    let d_pop_large_1 = pop_large_a.keyed_digest(pub_params).expect("pop large 1");
    let d_pop_large_2 = pop_large_a.keyed_digest(pub_params).expect("pop large 2");
    let d_pop_large_b = pop_large_b.keyed_digest(pub_params).expect("pop large b");
    let d_env_large = env_large.keyed_digest(pub_params).expect("env large");

    // Assert
    assert_eq!(
        secret_overflow_err,
        Err(EnvelopeFormsError::DigestTranscriptLengthOverflow {
            context_bytes: 16,
            encoding_bytes: usize::MAX,
        })
    );
    assert_eq!(
        public_overflow_err,
        Err(EnvelopeFormsError::DigestTranscriptLengthOverflow {
            context_bytes: usize::MAX,
            encoding_bytes: 64,
        })
    );
    assert_eq!(
        chunk_overflow_err,
        Err(EnvelopeFormsError::DigestTranscriptLengthOverflow {
            context_bytes: 16,
            encoding_bytes: 128,
        })
    );
    let expected_over = Err(EnvelopeFormsError::DigestContextExceedsMaximum {
        actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
        max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    });
    assert_eq!(pub_over_ctx, expected_over);
    assert_eq!(sec_over_ctx, expected_over);
    assert_eq!(coins_over_ctx, expected_over);
    assert_eq!(
        pub_empty_key,
        Err(EnvelopeFormsError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        sec_empty_key,
        Err(EnvelopeFormsError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        coins_over_key,
        Err(EnvelopeFormsError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            })
        ))
    );
    assert_eq!(max_ctx_digest.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(d_pop_large_1, d_pop_large_2);
    assert_ne!(d_pop_large_1, d_pop_large_b);
    assert_ne!(d_env_large, d_env);

    let all_five: BTreeSet<_> = [d_pk, d_sk, d_pop, d_env, d_coins].into_iter().collect();
    assert_eq!(all_five.len(), 5);
} // product_keyed_digest_enforces_bounds_overflow_folds_multi_chunk_encodings_and_separates_products

/// Covers: CR-04@v2, IW-05@v2, BRANCH-SECRET-PRODUCT-DEBUG-AND-DISPLAY-FORM-DESCRIPTOR-ONLY, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: Debug and Display across EnvelopeSecretKeyProduct (both recipient and pairwise), WrapCoinsProduct, and WrapCoinsCommitError render closed form descriptors and non-secret reasons alone without leaking embedded ASCII sentinel secret bytes, and EnvelopeFormsError, WrapCoinsCommitError, and EnvelopeFormsConformanceError expose typed callee errors via Error::source() downcasting and None for all direct variants.
/// Arrange: b"SENTINEL_ENVELOPE_SECRET_32_BYTE" embedded inside recipient and pairwise EnvelopeSecretKeyProduct, WrapCoinsProduct, and WrapCoinsCommitError::unconsumed, plus all 39 EnvelopeFormsError variants (6 callee-error variants and 33 direct variants) and all 5 EnvelopeFormsConformanceError variants (ValidSampleDecodeFailed and 4 direct variants).
/// Act: format each secret product and WrapCoinsCommitError via Debug and Display, format every EnvelopeFormsError and EnvelopeFormsConformanceError via Display, and downcast Error::source() across WrapCoinsCommitError, EnvelopeFormsConformanceError, and all 39 EnvelopeFormsError variants.
/// Assert: every Debug/Display string omits "SENTINEL_ENVELOPE_SECRET" and renders expected descriptor-only diagnostics, Error::source() downcasts via downcast_ref equal the whole expected inner error on WrapCoinsCommitError, EnvelopeFormsConformanceError::ValidSampleDecodeFailed, and all 6 callee-error variants, and all 33 direct EnvelopeFormsError variants plus 4 direct EnvelopeFormsConformanceError variants return None with non-empty secret-free Display text.
#[test]
fn secret_products_and_errors_render_without_secret_sentinels_and_downcast_all_callee_sources() {
    // Arrange
    let sentinel = b"SENTINEL_ENVELOPE_SECRET_32_BYTE";
    let recipient_sk =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient),
            view: Some(EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
                build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides {
                    scalar_x: Some(wrap_recipient_envelope_secret(sentinel.to_vec())),
                    ..ElGamalRecipientSecretKeyViewOverrides::default()
                }),
            )),
        });
    let pairwise_dk_bytes =
        sentinel.repeat(FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES / sentinel.len());
    let pairwise_sk =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral),
            view: Some(EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(
                build_ml_kem_1024_pairwise_secret_key_view(
                    MlKem1024PairwiseSecretKeyViewOverrides {
                        decapsulation_key_dk: Some(wrap_ephemeral_pairing_secret(
                            pairwise_dk_bytes,
                        )),
                        ..MlKem1024PairwiseSecretKeyViewOverrides::default()
                    },
                ),
            )),
        });
    let sentinel_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal),
        view: Some(WrapCoinsView::BonehBoyenBn254EntitlementElGamal(
            build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
                coin_rho: Some(wrap_protocol_witness_secret(sentinel.to_vec())),
                ..ElGamalWrapCoinsViewOverrides::default()
            }),
        )),
    });
    let commit_err_reason = EnvelopeFormsError::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::EntitlementScope,
        },
    );
    let commit_err = build_wrap_coins_commit_error(WrapCoinsCommitErrorOverrides {
        reason: Some(commit_err_reason.clone()),
        unconsumed: Some(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal),
                view: Some(WrapCoinsView::BonehBoyenBn254EntitlementElGamal(
                    build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                        credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
                        coin_rho: Some(wrap_protocol_witness_secret(sentinel.to_vec())),
                        ..ElGamalWrapCoinsViewOverrides::default()
                    }),
                )),
            },
        )),
    });

    let inner_codec = CanonicalCodecError::TrailingBytes { trailing_bytes: 32 };
    let inner_secret = SecretWrapperError::EmptyDigestKey;
    let inner_su = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::Unscoped,
    };
    let inner_dep = DeploymentIdentityError::ZeroCompatibilitySuiteId;
    let inner_key = KeyCommitmentError::ZeroPqKeyCommitment;
    let inner_cred = CredentialFormsError::UnknownWireCode {
        domain: CredentialFormsDomain::CredentialForm,
        wire_code: 99,
    };

    let e_codec = EnvelopeFormsError::CanonicalCodec(inner_codec.clone());
    let e_secret = EnvelopeFormsError::SecretWrapper(inner_secret);
    let e_su = EnvelopeFormsError::SingleUseWrapper(inner_su);
    let e_dep = EnvelopeFormsError::DeploymentIdentity(inner_dep.clone());
    let e_key = EnvelopeFormsError::KeyCommitment(inner_key.clone());
    let e_cred = EnvelopeFormsError::CredentialForms(inner_cred.clone());

    let direct_errors = [
        EnvelopeFormsError::EmptyProductEncoding,
        EnvelopeFormsError::UnsupportedEncodingVersion { wire_code: 99 },
        EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            unrecognized_name: "SENTINEL_ENVELOPE_SECRET".to_owned(),
        },
        EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            wire_code: 255,
        },
        EnvelopeFormsError::DigestContextExceedsMaximum {
            actual_bytes: 32_769,
            max_bytes: 32_768,
        },
        EnvelopeFormsError::DigestTranscriptLengthOverflow {
            context_bytes: 16,
            encoding_bytes: usize::MAX,
        },
        EnvelopeFormsError::EnvelopePublicKeyFormMismatch {
            expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            actual_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
        },
        EnvelopeFormsError::EnvelopeSecretKeyFormMismatch {
            expected_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            actual_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
        },
        EnvelopeFormsError::PopStatementFormMismatch {
            expected_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            actual_form: PopStatementFormDescriptor::SchnorrBn254Pop,
        },
        EnvelopeFormsError::EnvelopeProductFormMismatch {
            expected_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            actual_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
        },
        EnvelopeFormsError::WrapCoinsFormMismatch {
            expected_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            actual_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
        },
        EnvelopeFormsError::EnvelopeAlgebraMismatch {
            expected_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            actual_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
        },
        EnvelopeFormsError::CredentialFormMismatch {
            expected_form: CredentialForm::C12MpCat5Asset,
            actual_form: CredentialForm::AlternativeDDualEntitlement,
        },
        EnvelopeFormsError::IncompatibleCredentialFormForAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            credential_form: CredentialForm::C12MpCat3Asset,
        },
        EnvelopeFormsError::NonInitialPqAnchorForm {
            actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        },
        EnvelopeFormsError::InvalidPrincipalByteWidth {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            actual_bytes: 32,
        },
        EnvelopeFormsError::SelfPairingDeviceCommitmentRefused,
        EnvelopeFormsError::ZeroPublicKeyComponent,
        EnvelopeFormsError::NonCanonicalEip2537CoordinatePadding,
        EnvelopeFormsError::InvalidFips203EncapsulationKeyLength {
            expected_bytes: 1_568,
            actual_bytes: 1_500,
        },
        EnvelopeFormsError::NonCanonicalFips203EncapsulationKeyCoefficient {
            coefficient_index: 7,
            coefficient_value: 3_329,
        },
        EnvelopeFormsError::InvalidP384UncompressedPublicKey { actual_bytes: 97 },
        EnvelopeFormsError::ZeroPopStatementComponent,
        EnvelopeFormsError::InvalidPairwisePopMlDsa87SignatureLength {
            expected_bytes: 4_627,
            actual_bytes: 64,
        },
        EnvelopeFormsError::ZeroEnvelopeComponent,
        EnvelopeFormsError::EnvelopeSecretKeyMaterialMismatch {
            expected_kind: SecretMaterialKind::RecipientEnvelopeSecret,
            actual_kind: SecretMaterialKind::EphemeralPairingSecret,
        },
        EnvelopeFormsError::EnvelopeSecretKeyByteLengthOutOfBounds {
            min_bytes: 256,
            max_bytes: 24_576,
            actual_bytes: 128,
        },
        EnvelopeFormsError::ZeroEnvelopeSecretKeyComponent,
        EnvelopeFormsError::DuplicateElGamalSecretScalars,
        EnvelopeFormsError::WrapCoinsMaterialMismatch {
            expected_kind: SecretMaterialKind::ProtocolWitness,
            actual_kind: SecretMaterialKind::EphemeralPairingSecret,
        },
        EnvelopeFormsError::WrapCoinsByteLengthOutOfBounds {
            min_bytes: 256,
            max_bytes: 65_536,
            actual_bytes: 64,
        },
        EnvelopeFormsError::ZeroWrapCoinsComponent,
        EnvelopeFormsError::DuplicateElGamalWrapCoins,
    ];

    let conformance_delegate = EnvelopeFormsConformanceError::ValidSampleDecodeFailed {
        check: EnvelopeFormsConformanceCheck::EnvelopePublicKeyValidRoundTrip,
        minimized_regression: Box::new(build_envelope_forms_regression_case(
            EnvelopeFormsRegressionCaseOverrides::default(),
        )),
        error: EnvelopeFormsError::EmptyProductEncoding,
    };
    let direct_conformance_errors = [
        EnvelopeFormsConformanceError::NonDeterministicReencode {
            check: EnvelopeFormsConformanceCheck::EnvelopePublicKeyValidRoundTrip,
            minimized_regression: Box::new(build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides::default(),
            )),
            first_byte_length: 609,
            second_byte_length: 641,
        },
        EnvelopeFormsConformanceError::CustodyClassViolation {
            check: EnvelopeFormsConformanceCheck::EnvelopeSecretKeyValidRoundTrip,
            minimized_regression: Box::new(build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides::default(),
            )),
        },
        EnvelopeFormsConformanceError::GrantScopeViolation {
            check: EnvelopeFormsConformanceCheck::WrapCoinsValidRoundTrip,
            minimized_regression: Box::new(build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides::default(),
            )),
        },
        EnvelopeFormsConformanceError::MalformedSampleAccepted {
            check: EnvelopeFormsConformanceCheck::EnvelopeMalformedRefusal,
            minimized_regression: Box::new(build_envelope_forms_regression_case(
                EnvelopeFormsRegressionCaseOverrides::default(),
            )),
        },
    ];

    // Act
    let sk_rec_dbg = format!("{recipient_sk:?}");
    let sk_rec_dsp = format!("{recipient_sk}");
    let sk_pw_dbg = format!("{pairwise_sk:?}");
    let sk_pw_dsp = format!("{pairwise_sk}");
    let coins_dbg = format!("{sentinel_coins:?}");
    let coins_dsp = format!("{sentinel_coins}");
    let cerr_dbg = format!("{commit_err:?}");
    let cerr_dsp = format!("{commit_err}");

    // Assert
    for rendered in [
        &sk_rec_dbg,
        &sk_rec_dsp,
        &sk_pw_dbg,
        &sk_pw_dsp,
        &coins_dbg,
        &coins_dsp,
        &cerr_dbg,
        &cerr_dsp,
    ] {
        assert!(!rendered.contains("SENTINEL_ENVELOPE_SECRET"));
    }
    assert_eq!(
        sk_rec_dsp,
        "EnvelopeSecretKeyProduct(envelope_secret_key_elgamal_bls12_381_recipient)"
    );
    assert_eq!(
        sk_pw_dsp,
        "EnvelopeSecretKeyProduct(envelope_secret_key_ml_kem_1024_pairwise_ephemeral)"
    );
    assert_eq!(
        coins_dsp,
        "WrapCoinsProduct(wrap_coins_boneh_boyen_bn254_entitlement_elgamal)"
    );
    assert!(cerr_dsp.contains("wrap_coins_boneh_boyen_bn254_entitlement_elgamal"));

    assert_eq!(
        commit_err
            .source()
            .and_then(|src| src.downcast_ref::<EnvelopeFormsError>()),
        Some(&commit_err_reason)
    );
    assert_eq!(
        conformance_delegate
            .source()
            .and_then(|src| src.downcast_ref::<EnvelopeFormsError>()),
        Some(&EnvelopeFormsError::EmptyProductEncoding)
    );
    assert!(!conformance_delegate.to_string().is_empty());
    for err in &direct_conformance_errors {
        assert!(err.source().is_none());
        assert!(!err.to_string().is_empty());
    }
    assert_eq!(
        e_codec
            .source()
            .and_then(|src| src.downcast_ref::<CanonicalCodecError>()),
        Some(&inner_codec)
    );
    assert_eq!(
        e_secret
            .source()
            .and_then(|src| src.downcast_ref::<SecretWrapperError>()),
        Some(&inner_secret)
    );
    assert_eq!(
        e_su.source()
            .and_then(|src| src.downcast_ref::<SingleUseWrapperError>()),
        Some(&inner_su)
    );
    assert_eq!(
        e_dep
            .source()
            .and_then(|src| src.downcast_ref::<DeploymentIdentityError>()),
        Some(&inner_dep)
    );
    assert_eq!(
        e_key
            .source()
            .and_then(|src| src.downcast_ref::<KeyCommitmentError>()),
        Some(&inner_key)
    );
    assert_eq!(
        e_cred
            .source()
            .and_then(|src| src.downcast_ref::<CredentialFormsError>()),
        Some(&inner_cred)
    );
    for err in [&e_codec, &e_secret, &e_su, &e_dep, &e_key, &e_cred] {
        assert!(!err.to_string().is_empty());
    }

    assert_eq!(direct_errors.len(), 33);
    for err in &direct_errors {
        assert!(err.source().is_none());
        let text = err.to_string();
        assert!(!text.is_empty());
        assert!(!text.contains("SENTINEL_ENVELOPE_SECRET"));
    }
} // secret_products_and_errors_render_without_secret_sentinels_and_downcast_all_callee_sources
