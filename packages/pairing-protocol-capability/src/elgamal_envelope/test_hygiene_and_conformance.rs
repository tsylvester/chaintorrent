//! Unit tests for secret-redacting `Debug`, zeroize-on-drop `Drop`, `test-support` `ConstantTimeEq`/`PartialEq`, `build_*` builders, and `ElGamalEnvelopeConformanceCheck`.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{
    IPairingCapability, PairingCurveIdentifier, PairingScalarBuilderOverrides, build_pairing_scalar,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyProductConstructorParamsOverrides,
    PopStatementProductConstructorParamsOverrides, build_envelope_public_key_product,
    build_envelope_secret_key_product, build_pop_statement_product,
};
use subtle::ConstantTimeEq;

use super::test_field_math::observed_zeroized_nonzero_scalars;
use super::test_support_hasher::SyntheticScalarHashBackend;
use super::test_support_models::SyntheticPairingBackend;
use super::{
    CrossLibraryElGamalEnvelopeParitySuccessReturnOverrides,
    DecodeCredentialMaterialParamsOverrides, DecodeCredentialMaterialPayloadOverrides,
    DecodeEnvelopeProductParamsOverrides, DecodeEnvelopeProductPayloadOverrides,
    DecodePopProofProductParamsOverrides, DecodePopProofProductPayloadOverrides,
    DecodePublicKeyProductParamsOverrides, DecodePublicKeyProductPayloadOverrides,
    DecodeSecretKeyProductParamsOverrides, DecodeSecretKeyProductPayloadOverrides,
    DecodeWrapCoinsProductParamsOverrides, DecodeWrapCoinsProductPayloadOverrides,
    DeriveRecipientKeypairParamsOverrides, DeriveRecipientKeypairPayloadOverrides,
    ElGamalCiphertextMaterialOverrides, ElGamalClassicalUnwrapOutputOverrides,
    ElGamalClassicalWrapOutputOverrides, ElGamalCredentialMaterialOverrides,
    ElGamalCredentialSource, ElGamalDerivedKeypairOverrides,
    ElGamalEnvelopeCapabilityConstructorParamsOverrides, ElGamalEnvelopeConformanceCheck,
    ElGamalEnvelopeConformanceErrorOverrides, ElGamalEnvelopeConformanceSuccessReturnOverrides,
    ElGamalEnvelopeError, ElGamalEnvelopeIdentifierDomain, ElGamalEnvelopeRegressionCaseOverrides,
    ElGamalEnvelopeSuiteDeclarationOverrides, ElGamalPopContextConstructorParamsOverrides,
    ElGamalPublicKeyMaterialOverrides, ElGamalSecretKeyMaterialOverrides, ElGamalSecretSlot,
    ElGamalWrapCoinsMaterialOverrides, ElGamalWrappedMaterialOutputOverrides,
    IElGamalEnvelopeCapability, ProveSchnorrPopParamsOverrides, ProveSchnorrPopPayloadOverrides,
    SchnorrPopProofMaterialOverrides, SchnorrPopVerifiedOutputOverrides, SecretScalarMaterialInput,
    SuiteDeclarationParamsOverrides, SuiteDeclarationPayloadOverrides,
    UnwrapClassicalEnvelopeParamsOverrides, UnwrapClassicalEnvelopePayloadOverrides,
    UnwrapEnvelopeMaterialParamsOverrides, UnwrapEnvelopeMaterialPayloadOverrides,
    VerifyPopProductsParamsOverrides, VerifyPopProductsPayloadOverrides,
    VerifySchnorrPopParamsOverrides, VerifySchnorrPopPayloadOverrides,
    WrapClassicalCredentialParamsOverrides, WrapClassicalCredentialPayloadOverrides,
    WrapCredentialMaterialParamsOverrides, WrapCredentialMaterialPayloadOverrides,
    build_cross_library_elgamal_envelope_parity_success_return,
    build_decode_credential_material_params, build_decode_credential_material_payload,
    build_decode_envelope_product_params, build_decode_envelope_product_payload,
    build_decode_pop_proof_product_params, build_decode_pop_proof_product_payload,
    build_decode_public_key_product_params, build_decode_public_key_product_payload,
    build_decode_secret_key_product_params, build_decode_secret_key_product_payload,
    build_decode_wrap_coins_product_params, build_decode_wrap_coins_product_payload,
    build_derive_recipient_keypair_params, build_derive_recipient_keypair_payload,
    build_elgamal_ciphertext_material, build_elgamal_classical_unwrap_output,
    build_elgamal_classical_wrap_output, build_elgamal_credential_material,
    build_elgamal_derived_keypair, build_elgamal_envelope_capability,
    build_elgamal_envelope_conformance_error, build_elgamal_envelope_conformance_success_return,
    build_elgamal_envelope_regression_case, build_elgamal_envelope_suite_declaration,
    build_elgamal_pop_context, build_elgamal_public_key_material,
    build_elgamal_secret_key_material, build_elgamal_wrap_coins_material,
    build_elgamal_wrapped_material_output, build_prove_schnorr_pop_params,
    build_prove_schnorr_pop_payload, build_schnorr_pop_proof_material,
    build_schnorr_pop_verified_output, build_suite_declaration_params,
    build_suite_declaration_payload, build_unwrap_classical_envelope_params,
    build_unwrap_classical_envelope_payload, build_unwrap_envelope_material_params,
    build_unwrap_envelope_material_payload, build_verify_pop_products_params,
    build_verify_pop_products_payload, build_verify_schnorr_pop_params,
    build_verify_schnorr_pop_payload, build_wrap_classical_credential_params,
    build_wrap_classical_credential_payload, build_wrap_credential_material_params,
    build_wrap_credential_material_payload,
};

/// Covers: CR-04, LC-08, BRANCH-SECRET-MATERIAL-DEBUG-REDACTED, BRANCH-SECRET-MATERIAL-DROP-ZEROIZE
/// Contract: Debug on all seven secret-bearing structs emits non-secret identifiers and form-descriptor summaries while redacting raw secret scalars, coins, and credential bytes, and dropping ElGamalSecretKeyMaterial and ElGamalWrapCoinsMaterial zeroizes their scalar fields in place.
/// Arrange: BN254 SyntheticPairingBackend and built secret-key, keypair, credential, wrap-coins, wrapped-material, classical-wrap, and classical-unwrap instances planted with recognizable ASCII marker bytes in their SecretWrappers.
/// Act: format all seven structs via std::fmt::Debug, then drop ElGamalSecretKeyMaterial and ElGamalWrapCoinsMaterial while measuring observed_zeroized_nonzero_scalars.
/// Assert: zero Debug string contains the planted ASCII marker or raw point coordinates, and dropping the secret key and wrap coins increments observed_zeroized_nonzero_scalars by at least 4 nonzero scalars.
#[test]
fn secret_bearing_material_redacts_debug_and_zeroizes_scalars_on_drop() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let marker = b"SECRET_SCALAR_32_MARKER_DO_NOT!!".to_vec();
    let cred_a_marker = [b"CRED_POINT_A_64_SECRET_MARKER!!!".as_slice(); 2].concat();
    let cred_b_marker = [b"CRED_POINT_B_128_SECRET_MARKER!!".as_slice(); 4].concat();

    let sk = build_elgamal_secret_key_material(
        &pairing,
        ElGamalSecretKeyMaterialOverrides {
            scalar_x_secret: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(
                        ElGamalSecretSlot::RecipientScalarX.canonical_secret_form(),
                    ),
                    secret_bytes: Some(marker.clone()),
                },
            )),
            ..ElGamalSecretKeyMaterialOverrides::default()
        },
    );
    let kp = build_elgamal_derived_keypair(
        &pairing,
        ElGamalDerivedKeypairOverrides {
            secret_key: Some(sk.clone()),
            ..ElGamalDerivedKeypairOverrides::default()
        },
    );
    let cred = build_elgamal_credential_material(
        &pairing,
        ElGamalCredentialMaterialOverrides {
            point_a_g1_secret: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 64,
                    }),
                    secret_bytes: Some(cred_a_marker),
                },
            )),
            point_b_g2_secret: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 128,
                    }),
                    secret_bytes: Some(cred_b_marker),
                },
            )),
            ..ElGamalCredentialMaterialOverrides::default()
        },
    );
    let coins = build_elgamal_wrap_coins_material(
        &pairing,
        ElGamalWrapCoinsMaterialOverrides {
            coin_rho_secret: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(ElGamalSecretSlot::WrapCoinRho.canonical_secret_form()),
                    secret_bytes: Some(marker),
                },
            )),
            ..ElGamalWrapCoinsMaterialOverrides::default()
        },
    );
    let wrapped_mat = build_elgamal_wrapped_material_output(
        &pairing,
        ElGamalWrappedMaterialOutputOverrides::default(),
    );
    let classical_wrap = build_elgamal_classical_wrap_output(
        &pairing,
        ElGamalClassicalWrapOutputOverrides::default(),
    );
    let classical_unwrap = build_elgamal_classical_unwrap_output(
        &pairing,
        ElGamalClassicalUnwrapOutputOverrides {
            credential: Some(cred.clone()),
            ..ElGamalClassicalUnwrapOutputOverrides::default()
        },
    );

    // Act
    let rendered = [
        format!("{sk:?}"),
        format!("{kp:?}"),
        format!("{cred:?}"),
        format!("{coins:?}"),
        format!("{wrapped_mat:?}"),
        format!("{classical_wrap:?}"),
        format!("{classical_unwrap:?}"),
    ];
    let drop_sk =
        build_elgamal_secret_key_material(&pairing, ElGamalSecretKeyMaterialOverrides::default());
    let drop_coins =
        build_elgamal_wrap_coins_material(&pairing, ElGamalWrapCoinsMaterialOverrides::default());
    let before = observed_zeroized_nonzero_scalars();
    drop(drop_sk);
    drop(drop_coins);
    let after = observed_zeroized_nonzero_scalars();

    // Assert
    for text in &rendered {
        assert!(!text.contains("SECRET_SCALAR"));
        assert!(!text.contains("CRED_POINT"));
        assert!(
            !text.contains("dlog_be") || text.contains("public_key") || text.contains("ciphertext")
        );
    }
    assert!(!rendered[2].contains("dlog_be"));
    assert!(after >= before + 4);
} // secret_bearing_material_redacts_debug_and_zeroizes_scalars_on_drop

/// Covers: CR-04, LC-08, BRANCH-TEST-CT-EQ-MATCH-AND-MISMATCH, BRANCH-TEST-BUILDERS-AND-CONFORMANCE-CHECK-SPELLING
/// Contract: ConstantTimeEq and PartialEq across secret-bearing material/output structs return true when all identifiers, elements, and secret wrappers match and false on any field difference, and every test-support builder and ElGamalEnvelopeConformanceCheck identifier method produces valid instances and canonical spellings.
/// Arrange: BN254 SyntheticPairingBackend, built material and output pairs with targeted single-field mutations, and all ElGamalEnvelopeConformanceCheck::ALL variants.
/// Act: evaluate ct_eq and eq across matching and mutated pairs, invoke all test-support builders, and query ElGamalEnvelopeConformanceCheck::name/try_from_name.
/// Assert: matching pairs yield Choice(1)/true, mutated pairs yield Choice(0)/false, all nine conformance check spellings round-trip and refuse unknown text, and all builders construct valid instances.
#[test]
fn ct_eq_and_builders_and_conformance_check_identifiers_satisfy_contracts() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let hasher = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);

    let sk_a =
        build_elgamal_secret_key_material(&pairing, ElGamalSecretKeyMaterialOverrides::default());
    let sk_b =
        build_elgamal_secret_key_material(&pairing, ElGamalSecretKeyMaterialOverrides::default());
    let alt_scalar =
        build_pairing_scalar(&pairing, PairingScalarBuilderOverrides { seed: Some(99) });
    let sk_diff = build_elgamal_secret_key_material(
        &pairing,
        ElGamalSecretKeyMaterialOverrides {
            scalar_x: Some(alt_scalar),
            ..ElGamalSecretKeyMaterialOverrides::default()
        },
    );

    let cred_a =
        build_elgamal_credential_material(&pairing, ElGamalCredentialMaterialOverrides::default());
    let cred_b =
        build_elgamal_credential_material(&pairing, ElGamalCredentialMaterialOverrides::default());
    let cred_diff = build_elgamal_credential_material(
        &pairing,
        ElGamalCredentialMaterialOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
            ..ElGamalCredentialMaterialOverrides::default()
        },
    );

    let coins_a =
        build_elgamal_wrap_coins_material(&pairing, ElGamalWrapCoinsMaterialOverrides::default());
    let coins_b =
        build_elgamal_wrap_coins_material(&pairing, ElGamalWrapCoinsMaterialOverrides::default());
    let coins_diff = build_elgamal_wrap_coins_material(
        &pairing,
        ElGamalWrapCoinsMaterialOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
            ..ElGamalWrapCoinsMaterialOverrides::default()
        },
    );

    let kp_a = build_elgamal_derived_keypair(&pairing, ElGamalDerivedKeypairOverrides::default());
    let kp_b = build_elgamal_derived_keypair(&pairing, ElGamalDerivedKeypairOverrides::default());
    let w_a = build_elgamal_wrapped_material_output(
        &pairing,
        ElGamalWrappedMaterialOutputOverrides::default(),
    );
    let w_b = build_elgamal_wrapped_material_output(
        &pairing,
        ElGamalWrappedMaterialOutputOverrides::default(),
    );
    let cw_a = build_elgamal_classical_wrap_output(
        &pairing,
        ElGamalClassicalWrapOutputOverrides::default(),
    );
    let cw_b = build_elgamal_classical_wrap_output(
        &pairing,
        ElGamalClassicalWrapOutputOverrides::default(),
    );
    let cu_a = build_elgamal_classical_unwrap_output(
        &pairing,
        ElGamalClassicalUnwrapOutputOverrides::default(),
    );
    let cu_b = build_elgamal_classical_unwrap_output(
        &pairing,
        ElGamalClassicalUnwrapOutputOverrides::default(),
    );

    let pk =
        build_elgamal_public_key_material(&pairing, ElGamalPublicKeyMaterialOverrides::default());
    let pop =
        build_schnorr_pop_proof_material(&pairing, SchnorrPopProofMaterialOverrides::default());
    let ct =
        build_elgamal_ciphertext_material(&pairing, ElGamalCiphertextMaterialOverrides::default());
    let pk_prod =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: None,
        });
    let sk_prod =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: None,
        });
    let pop_prod = build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
        form_descriptor: None,
        view: None,
    });
    let ctx = build_elgamal_pop_context(ElGamalPopContextConstructorParamsOverrides::default());
    let seed_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::RecipientScalarX.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([5_u8]).collect()),
    });
    let seed_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::RecipientScalarY.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([9_u8]).collect()),
    });

    // Act
    let sk_ct_match = bool::from(sk_a.ct_eq(&sk_b));
    let sk_ct_diff = bool::from(sk_a.ct_eq(&sk_diff));
    let cred_ct_match = bool::from(cred_a.ct_eq(&cred_b));
    let cred_ct_diff = bool::from(cred_a.ct_eq(&cred_diff));
    let coins_ct_match = bool::from(coins_a.ct_eq(&coins_b));
    let coins_ct_diff = bool::from(coins_a.ct_eq(&coins_diff));

    let built_suite_decl = build_elgamal_envelope_suite_declaration(
        ElGamalEnvelopeSuiteDeclarationOverrides::default(),
    );
    let built_cap = build_elgamal_envelope_capability(
        pairing,
        hasher,
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );
    let built_suite_params = build_suite_declaration_params(SuiteDeclarationParamsOverrides);
    let built_suite_payload = build_suite_declaration_payload(SuiteDeclarationPayloadOverrides);
    let built_verified =
        build_schnorr_pop_verified_output(SchnorrPopVerifiedOutputOverrides::default());
    let built_derive_params =
        build_derive_recipient_keypair_params(DeriveRecipientKeypairParamsOverrides::default());
    let built_derive_payload = build_derive_recipient_keypair_payload(
        SecretScalarMaterialInput::CanonicalSecret(&seed_a),
        SecretScalarMaterialInput::CanonicalSecret(&seed_b),
        DeriveRecipientKeypairPayloadOverrides,
    );
    let built_dec_pk_params =
        build_decode_public_key_product_params(DecodePublicKeyProductParamsOverrides::default());
    let built_dec_pk_payload =
        build_decode_public_key_product_payload(&pk_prod, DecodePublicKeyProductPayloadOverrides);
    let built_dec_sk_params =
        build_decode_secret_key_product_params(DecodeSecretKeyProductParamsOverrides::default());
    let built_dec_sk_payload = build_decode_secret_key_product_payload::<
        <SyntheticPairingBackend as IPairingCapability>::G1Element,
        <SyntheticPairingBackend as IPairingCapability>::G2Element,
    >(&sk_prod, DecodeSecretKeyProductPayloadOverrides::default());
    let built_dec_pop_params =
        build_decode_pop_proof_product_params(DecodePopProofProductParamsOverrides::default());
    let built_dec_pop_payload =
        build_decode_pop_proof_product_payload(&pop_prod, DecodePopProofProductPayloadOverrides);
    let built_prove_params =
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides::default());
    let built_prove_payload = build_prove_schnorr_pop_payload(
        &pk,
        &sk_a,
        &ctx,
        SecretScalarMaterialInput::CanonicalSecret(&seed_a),
        SecretScalarMaterialInput::CanonicalSecret(&seed_b),
        ProveSchnorrPopPayloadOverrides,
    );
    let built_verify_params =
        build_verify_schnorr_pop_params(VerifySchnorrPopParamsOverrides::default());
    let built_verify_payload =
        build_verify_schnorr_pop_payload(&pk, &ctx, &pop, VerifySchnorrPopPayloadOverrides);
    let built_verify_prod_params =
        build_verify_pop_products_params(VerifyPopProductsParamsOverrides::default());
    let built_verify_prod_payload = build_verify_pop_products_payload(
        &pk_prod,
        &pop_prod,
        &ctx,
        VerifyPopProductsPayloadOverrides,
    );
    let built_dec_cred_params =
        build_decode_credential_material_params(DecodeCredentialMaterialParamsOverrides::default());
    let built_dec_cred_payload = build_decode_credential_material_payload(
        ElGamalCredentialSource::Credential(&cu_a.credential_product),
        DecodeCredentialMaterialPayloadOverrides,
    );
    let built_dec_coins_params =
        build_decode_wrap_coins_product_params(DecodeWrapCoinsProductParamsOverrides::default());
    let built_dec_coins_payload = build_decode_wrap_coins_product_payload(
        &cw_a.wrap_coins_product,
        DecodeWrapCoinsProductPayloadOverrides,
    );
    let built_dec_env_params =
        build_decode_envelope_product_params(DecodeEnvelopeProductParamsOverrides::default());
    let built_dec_env_payload = build_decode_envelope_product_payload(
        &cw_a.envelope_product,
        DecodeEnvelopeProductPayloadOverrides,
    );
    let built_wrap_mat_params =
        build_wrap_credential_material_params(WrapCredentialMaterialParamsOverrides::default());
    let built_wrap_mat_payload = build_wrap_credential_material_payload(
        &pk,
        &cred_a,
        SecretScalarMaterialInput::CanonicalSecret(&seed_a),
        SecretScalarMaterialInput::CanonicalSecret(&seed_b),
        WrapCredentialMaterialPayloadOverrides,
    );
    let built_wrap_cls_params =
        build_wrap_classical_credential_params(WrapClassicalCredentialParamsOverrides::default());
    let built_wrap_cls_payload = build_wrap_classical_credential_payload(
        &pk_prod,
        ElGamalCredentialSource::Credential(&cu_a.credential_product),
        SecretScalarMaterialInput::CanonicalSecret(&seed_a),
        SecretScalarMaterialInput::CanonicalSecret(&seed_b),
        WrapClassicalCredentialPayloadOverrides::default(),
    );
    let built_unwrap_mat_params =
        build_unwrap_envelope_material_params(UnwrapEnvelopeMaterialParamsOverrides::default());
    let built_unwrap_mat_payload =
        build_unwrap_envelope_material_payload(&sk_a, &ct, UnwrapEnvelopeMaterialPayloadOverrides);
    let built_unwrap_cls_params =
        build_unwrap_classical_envelope_params(UnwrapClassicalEnvelopeParamsOverrides::default());
    let built_unwrap_cls_payload = build_unwrap_classical_envelope_payload(
        &sk_prod,
        &cw_a.envelope_product,
        UnwrapClassicalEnvelopePayloadOverrides,
    );
    let built_reg =
        build_elgamal_envelope_regression_case(ElGamalEnvelopeRegressionCaseOverrides::default());
    let built_conf_ok = build_elgamal_envelope_conformance_success_return(
        ElGamalEnvelopeConformanceSuccessReturnOverrides::default(),
    );
    let built_conf_err = build_elgamal_envelope_conformance_error(
        ElGamalEnvelopeConformanceErrorOverrides::default(),
    );
    let built_parity_ok = build_cross_library_elgamal_envelope_parity_success_return(
        CrossLibraryElGamalEnvelopeParitySuccessReturnOverrides::default(),
    );
    let unknown_check = ElGamalEnvelopeConformanceCheck::try_from_name("not_a_check");

    // Assert
    assert!(sk_ct_match);
    assert_eq!(sk_a, sk_b);
    assert!(!sk_ct_diff);
    assert_ne!(sk_a, sk_diff);

    assert!(cred_ct_match);
    assert_eq!(cred_a, cred_b);
    assert!(!cred_ct_diff);
    assert_ne!(cred_a, cred_diff);

    assert!(coins_ct_match);
    assert_eq!(coins_a, coins_b);
    assert!(!coins_ct_diff);
    assert_ne!(coins_a, coins_diff);

    assert_eq!(kp_a, kp_b);
    assert_eq!(w_a, w_b);
    assert_eq!(cw_a, cw_b);
    assert_eq!(cu_a, cu_b);

    assert_eq!(built_suite_decl.curve(), PairingCurveIdentifier::Bn254);
    assert_eq!(
        built_cap.suite_declaration(built_suite_params, built_suite_payload),
        built_suite_decl
    );
    assert_eq!(built_verified.curve, PairingCurveIdentifier::Bn254);
    assert_eq!(
        built_derive_params.envelope_algebra,
        EnvelopeAlgebraIdentifier::ElGamalBn254
    );
    assert_eq!(
        built_derive_payload.scalar_x_seed,
        SecretScalarMaterialInput::CanonicalSecret(&seed_a)
    );
    assert_eq!(
        built_dec_pk_params.expected_algebra,
        EnvelopeAlgebraIdentifier::ElGamalBn254
    );
    assert_eq!(built_dec_pk_payload.public_key_product, &pk_prod);
    assert_eq!(
        built_dec_sk_params.expected_algebra,
        EnvelopeAlgebraIdentifier::ElGamalBn254
    );
    assert!(built_dec_sk_payload.expected_public_key.is_none());
    assert_eq!(
        built_dec_pop_params.expected_algebra,
        EnvelopeAlgebraIdentifier::ElGamalBn254
    );
    assert_eq!(built_dec_pop_payload.pop_statement_product, &pop_prod);
    assert_eq!(
        built_prove_params.envelope_algebra,
        EnvelopeAlgebraIdentifier::ElGamalBn254
    );
    assert_eq!(built_prove_payload.public_key, &pk);
    assert_eq!(
        built_verify_params.envelope_algebra,
        EnvelopeAlgebraIdentifier::ElGamalBn254
    );
    assert_eq!(built_verify_payload.pop_proof, &pop);
    assert_eq!(
        built_verify_prod_params.expected_algebra,
        EnvelopeAlgebraIdentifier::ElGamalBn254
    );
    assert_eq!(built_verify_prod_payload.pop_context, &ctx);
    assert_eq!(
        built_dec_cred_params.expected_credential_form,
        CredentialForm::BonehBoyenBn254Asset
    );
    assert_eq!(
        built_dec_cred_payload.credential_source,
        ElGamalCredentialSource::Credential(&cu_a.credential_product)
    );
    assert_eq!(
        built_dec_coins_params.expected_credential_form,
        CredentialForm::BonehBoyenBn254Asset
    );
    assert_eq!(
        built_dec_coins_payload.wrap_coins_product,
        &cw_a.wrap_coins_product
    );
    assert_eq!(
        built_dec_env_params.expected_credential_form,
        CredentialForm::BonehBoyenBn254Asset
    );
    assert_eq!(
        built_dec_env_payload.envelope_product,
        &cw_a.envelope_product
    );
    assert_eq!(
        built_wrap_mat_params.credential_form,
        CredentialForm::BonehBoyenBn254Asset
    );
    assert_eq!(built_wrap_mat_payload.credential, &cred_a);
    assert_eq!(
        built_wrap_cls_params.credential_form,
        CredentialForm::BonehBoyenBn254Asset
    );
    assert_eq!(
        built_wrap_cls_payload.recipient_public_key_product,
        &pk_prod
    );
    assert_eq!(
        built_unwrap_mat_params.credential_form,
        CredentialForm::BonehBoyenBn254Asset
    );
    assert_eq!(built_unwrap_mat_payload.ciphertext, &ct);
    assert_eq!(
        built_unwrap_cls_params.credential_form,
        CredentialForm::BonehBoyenBn254Asset
    );
    assert_eq!(
        built_unwrap_cls_payload.envelope_product,
        &cw_a.envelope_product
    );
    assert_eq!(built_reg.scalar_x_seed[31], 7);
    assert_eq!(built_conf_ok.cases_verified, 1);
    assert_eq!(
        built_conf_err.failed_check,
        ElGamalEnvelopeConformanceCheck::SuiteDeclarationAdmission
    );
    assert_eq!(built_parity_ok.cases_verified, 2);

    for check in ElGamalEnvelopeConformanceCheck::ALL {
        assert_eq!(
            ElGamalEnvelopeConformanceCheck::try_from_name(check.name()),
            Ok(check)
        );
        assert_eq!(
            ElGamalEnvelopeConformanceCheck::try_from(check.name()),
            Ok(check)
        );
    }
    assert_eq!(
        unknown_check,
        Err(ElGamalEnvelopeError::UnknownIdentifierName {
            domain: ElGamalEnvelopeIdentifierDomain::ConformanceCheck,
            unrecognized_name: String::from("not_a_check"),
        })
    );
} // ct_eq_and_builders_and_conformance_check_identifiers_satisfy_contracts
