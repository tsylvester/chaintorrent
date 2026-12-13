//! Unit tests for `<Product>::keyed_digest`, form-descriptor-only `Debug`/`Display` rendering, and secret-free `CredentialFormsError`/`*CommitError` `Display` and typed `Error::source` downcasting.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use canonical_codec::field_frame::CanonicalCodecError;

use crate::deployment_identity::DeploymentIdentityError;

use super::mock::{
    wrap_decrypted_credential_bytes, wrap_issuance_secret_bytes, wrap_protocol_witness_bytes,
};
use super::{
    AlgebraicCapabilityChoice, BonehBoyenBn254CredentialMaterialViewOverrides,
    BonehBoyenIssuanceSecretMaterialViewOverrides, BonehBoyenTransferWitnessMaterialViewOverrides,
    C12MpParameterSetMaterialViewOverrides, CredentialForm, CredentialFormsDomain,
    CredentialFormsError, CredentialProductConstructorParamsOverrides,
    CredentialProductFormDescriptor, CredentialPublicKeyedDigestParamsOverrides,
    CredentialSecretKeyedDigestParamsOverrides, CredentialView, IdentityScope,
    IssuanceSecretCommitErrorOverrides, IssuanceSecretFormDescriptor,
    IssuanceSecretProductConstructorParamsOverrides, IssuanceSecretView,
    MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES, PAIRING_SCALAR_BYTES, ParameterSetFormDescriptor,
    ParameterSetProductConstructorParamsOverrides, ParameterSetView,
    ReissueWitnessCommitErrorOverrides, ReissueWitnessFormDescriptor,
    ReissueWitnessProductConstructorParamsOverrides, ReissueWitnessView,
    SingleUseCredentialCommitErrorOverrides, SingleUseCredentialProductConstructorParamsOverrides,
    WitnessOrigin, build_boneh_boyen_bn254_credential_material_view,
    build_boneh_boyen_issuance_secret_material_view,
    build_boneh_boyen_transfer_witness_material_view, build_c12_mp_parameter_set_material_view,
    build_credential_product, build_credential_public_keyed_digest_params,
    build_credential_secret_keyed_digest_params, build_issuance_secret_commit_error,
    build_issuance_secret_product, build_parameter_set_product, build_reissue_witness_commit_error,
    build_reissue_witness_product, build_single_use_credential_commit_error,
    build_single_use_credential_product,
};

/// Covers: CR-07, XA-01, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX, BRANCH-PRODUCT-KEYED-DIGEST-WRAPPER-REFUSAL, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS
/// Contract: keyed_digest across all five product wrappers refuses context > MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES, propagates SecretWrapper/SingleUseWrapper key-bound refusals, folds multi-chunk public ParameterSetProduct encodings > 32_768 B, and produces mutually distinct deterministic 64-byte KMAC256 digests.
/// Arrange: built SecretWrapper, ParameterSetProduct (both default BLS12-381 and 70_000B multi-chunk C12MpAsset), IssuanceSecretProduct, CredentialProduct, SingleUseCredentialProduct, and ReissueWitnessProduct, plus exact 32_768B and oversized 32_769B contexts and empty/oversized digest keys.
/// Act: invoke keyed_digest across all five wrappers under oversized context, empty/oversized keys, and valid key/context parameters.
/// Assert: 32_769B context returns DigestContextExceedsMaximum, empty/1025B keys return SecretWrapper/SingleUseWrapper errors unchanged, multi-chunk C12MpAsset ParameterSetProduct folds deterministically and differs when a byte in chunk 2 changes, and all five product wrappers emit 5 mutually distinct 64-byte digests.
#[test]
fn product_keyed_digest_enforces_bounds_folds_large_encodings_and_separates_all_five_products() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let param_bls =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides::default());
    let param_large_a =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::C12MpAsset),
            view: Some(ParameterSetView::C12MpAsset(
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
            form_descriptor: Some(ParameterSetFormDescriptor::C12MpAsset),
            view: Some(ParameterSetView::C12MpAsset(
                build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
                    matrix_a_bytes: Some(altered_matrix),
                    ..C12MpParameterSetMaterialViewOverrides::default()
                }),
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

    // Assert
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

    let all_five: HashSet<_> = [d_param, d_issuance, d_cred, d_su_cred, d_witness]
        .into_iter()
        .collect();
    assert_eq!(all_five.len(), 5);
} // product_keyed_digest_enforces_bounds_folds_large_encodings_and_separates_all_five_products

/// Covers: CR-07, BRANCH-SECRET-PRODUCT-DEBUG-AND-DISPLAY-FORM-DESCRIPTOR-ONLY, BRANCH-ERROR-DISPLAY-AND-SOURCE-SECRET-FREE
/// Contract: Debug and Display across IssuanceSecretProduct, CredentialProduct, SingleUseCredentialProduct, ReissueWitnessProduct, and all three *CommitError types render form descriptors and non-secret reasons alone with zero raw secret bytes, and CredentialFormsError/*CommitError expose typed callee errors via Error::source() and None for direct variants.
/// Arrange: b"SENTINEL_SECRET_32_BYTES_PAYLOAD" secret bytes inside all four secret products (issuance, cred, su_cred, witness) and inside all three *CommitError unconsumed wrappers (issuance_commit_err, cred_commit_err, witness_commit_err), plus all 27 CredentialFormsError variants (4 callee-error variants and 23 direct variants).
/// Act: format each of the four secret products and three *CommitError instances via Debug and Display, format every CredentialFormsError via Display, and downcast std::error::Error::source() across all three *CommitError instances and all 27 CredentialFormsError variants.
/// Assert: every rendered Debug/Display string omits "SENTINEL_SECRET" and names only canonical descriptors/reasons, Error::source() downcasts equal the whole expected SingleUseWrapperError on all three *CommitError instances and the whole expected CanonicalCodecError/SecretWrapperError/SingleUseWrapperError/DeploymentIdentityError on all 4 callee_errors, and all 23 direct CredentialFormsError variants return None with non-empty secret-free Display text.
#[test]
fn secret_products_and_errors_render_form_descriptors_without_secrets_and_expose_error_sources() {
    // Arrange
    let sentinel = b"SENTINEL_SECRET_32_BYTES_PAYLOAD";
    let sentinel_cred_view = CredentialView::BonehBoyenBn254Entitlement(
        build_boneh_boyen_bn254_credential_material_view(
            BonehBoyenBn254CredentialMaterialViewOverrides {
                point_a_g1: Some(wrap_decrypted_credential_bytes(sentinel.repeat(2))),
                ..BonehBoyenBn254CredentialMaterialViewOverrides::default()
            },
        ),
    );
    let sentinel_witness_view = ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(
        build_boneh_boyen_transfer_witness_material_view(
            BonehBoyenTransferWitnessMaterialViewOverrides {
                rerandomization_scalar_s: Some(wrap_protocol_witness_bytes(sentinel.to_vec())),
                ..BonehBoyenTransferWitnessMaterialViewOverrides::default()
            },
        ),
    );

    let issuance = build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
        form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
        view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
            build_boneh_boyen_issuance_secret_material_view(
                BonehBoyenIssuanceSecretMaterialViewOverrides {
                    master_scalar_alpha: Some(wrap_issuance_secret_bytes(sentinel.to_vec())),
                    ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                },
            ),
        )),
    });
    let cred = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Entitlement),
        view: Some(sentinel_cred_view.clone()),
    });
    let su_cred =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Entitlement),
            view: Some(sentinel_cred_view.clone()),
        });
    let witness = build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
        form_descriptor: Some(ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer),
        view: Some(sentinel_witness_view.clone()),
    });

    let issuance_commit_err =
        build_issuance_secret_commit_error(IssuanceSecretCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
                    ),
                    view: Some(IssuanceSecretView::BonehBoyenBls12_381Entitlement(
                        build_boneh_boyen_issuance_secret_material_view(
                            BonehBoyenIssuanceSecretMaterialViewOverrides {
                                master_scalar_alpha: Some(wrap_issuance_secret_bytes(
                                    sentinel.to_vec(),
                                )),
                                ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                            },
                        ),
                    )),
                },
            )),
        });
    let cred_commit_err =
        build_single_use_credential_commit_error(SingleUseCredentialCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
                    ),
                    view: Some(sentinel_cred_view),
                },
            )),
        });
    let witness_commit_err =
        build_reissue_witness_commit_error(ReissueWitnessCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer,
                    ),
                    view: Some(sentinel_witness_view),
                },
            )),
        });

    let codec_callee_err =
        CredentialFormsError::CanonicalCodec(CanonicalCodecError::TrailingBytes {
            trailing_bytes: 4,
        });
    let secret_callee_err = CredentialFormsError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let single_use_callee_err = CredentialFormsError::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::EntitlementScope,
        },
    );
    let deployment_callee_err =
        CredentialFormsError::DeploymentIdentity(DeploymentIdentityError::ZeroParameterSetDigest);
    let callee_errors = [
        &codec_callee_err,
        &secret_callee_err,
        &single_use_callee_err,
        &deployment_callee_err,
    ];
    let direct_errors = [
        CredentialFormsError::UnknownIdentifierName {
            domain: CredentialFormsDomain::CredentialForm,
            unrecognized_name: "bad".to_owned(),
        },
        CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::IdentityScope,
            wire_code: 99,
        },
        CredentialFormsError::UnscopedSingleUseScopeNotAdmitted,
        CredentialFormsError::UnsupportedCapabilityScopeCombination {
            capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            identity_scope: IdentityScope::EntitlementScope,
        },
        CredentialFormsError::DigestContextExceedsMaximum {
            actual_bytes: 40_000,
            max_bytes: MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES,
        },
        CredentialFormsError::ParameterSetFormMismatch {
            expected_form: ParameterSetFormDescriptor::C12MpAsset,
            actual_form: ParameterSetFormDescriptor::BonehBoyenBn254Asset,
        },
        CredentialFormsError::IssuanceSecretFormMismatch {
            expected_form: IssuanceSecretFormDescriptor::C12MpAsset,
            actual_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
        },
        CredentialFormsError::CredentialProductFormMismatch {
            expected_form: CredentialProductFormDescriptor::C12MpAsset,
            actual_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
        },
        CredentialFormsError::ReissueWitnessFormMismatch {
            expected_form: ReissueWitnessFormDescriptor::C12MpAssetMint,
            actual_form: ReissueWitnessFormDescriptor::C12MpAssetTransfer,
        },
        CredentialFormsError::CredentialFormMismatch {
            expected_form: CredentialForm::C12MpAsset,
            actual_form: CredentialForm::BonehBoyenBn254Asset,
        },
        CredentialFormsError::IdentityScopeMismatch {
            expected_scope: IdentityScope::AssetScope,
            actual_scope: IdentityScope::EntitlementScope,
        },
        CredentialFormsError::WitnessOriginMismatch {
            expected_origin: WitnessOrigin::MintIssuance,
            actual_origin: WitnessOrigin::TransferReissue,
        },
        CredentialFormsError::ZeroParameterSetComponent,
        CredentialFormsError::NonCanonicalEip2537CoordinatePadding,
        CredentialFormsError::IssuanceSecretMaterialMismatch {
            expected_kind: SecretMaterialKind::IssuanceSecret,
            actual_kind: SecretMaterialKind::ProtocolWitness,
        },
        CredentialFormsError::IssuanceSecretByteLengthOutOfBounds {
            min_bytes: PAIRING_SCALAR_BYTES,
            max_bytes: PAIRING_SCALAR_BYTES,
            actual_bytes: 16,
        },
        CredentialFormsError::ZeroIssuanceSecretComponent,
        CredentialFormsError::CredentialMaterialMismatch {
            expected_kind: SecretMaterialKind::DecryptedCredential,
            actual_kind: SecretMaterialKind::IssuanceSecret,
        },
        CredentialFormsError::CredentialByteLengthOutOfBounds {
            min_bytes: 64,
            max_bytes: 64,
            actual_bytes: 32,
        },
        CredentialFormsError::ZeroCredentialComponent,
        CredentialFormsError::ReissueWitnessMaterialMismatch {
            expected_kind: SecretMaterialKind::ProtocolWitness,
            actual_kind: SecretMaterialKind::IssuanceSecret,
        },
        CredentialFormsError::ReissueWitnessByteLengthOutOfBounds {
            min_bytes: 32,
            max_bytes: 32,
            actual_bytes: 64,
        },
        CredentialFormsError::ZeroReissueWitnessComponent,
    ];

    // Act
    let issuance_dbg = format!("{issuance:?}");
    let issuance_disp = format!("{issuance}");
    let cred_dbg = format!("{cred:?}");
    let cred_disp = format!("{cred}");
    let su_dbg = format!("{su_cred:?}");
    let su_disp = format!("{su_cred}");
    let wit_dbg = format!("{witness:?}");
    let wit_disp = format!("{witness}");
    let issuance_commit_dbg = format!("{issuance_commit_err:?}");
    let issuance_commit_disp = format!("{issuance_commit_err}");
    let cred_commit_dbg = format!("{cred_commit_err:?}");
    let cred_commit_disp = format!("{cred_commit_err}");
    let witness_commit_dbg = format!("{witness_commit_err:?}");
    let witness_commit_disp = format!("{witness_commit_err}");

    // Assert
    for rendered in [
        &issuance_dbg,
        &issuance_disp,
        &cred_dbg,
        &cred_disp,
        &su_dbg,
        &su_disp,
        &wit_dbg,
        &wit_disp,
        &issuance_commit_dbg,
        &issuance_commit_disp,
        &cred_commit_dbg,
        &cred_commit_disp,
        &witness_commit_dbg,
        &witness_commit_disp,
    ] {
        assert!(!rendered.contains("SENTINEL_SECRET"));
    }
    assert!(issuance_dbg.contains("IssuanceSecretProduct"));
    assert!(issuance_disp.contains("issuance_secret_boneh_boyen_bls12_381_asset"));
    assert!(cred_dbg.contains("CredentialProduct"));
    assert!(cred_disp.contains("credential_boneh_boyen_bn254_entitlement"));
    assert!(su_dbg.contains("SingleUseCredentialProduct"));
    assert!(su_disp.contains("credential_boneh_boyen_bn254_entitlement"));
    assert!(wit_dbg.contains("ReissueWitnessProduct"));
    assert!(wit_disp.contains("reissue_witness_boneh_boyen_bn254_entitlement_transfer"));
    assert!(issuance_commit_dbg.contains("IssuanceSecretCommitError"));
    assert!(issuance_commit_disp.contains("issuance_secret_boneh_boyen_bls12_381_entitlement"));
    assert!(issuance_commit_disp.contains("entitlement_scope"));
    assert!(cred_commit_dbg.contains("SingleUseCredentialCommitError"));
    assert!(cred_commit_disp.contains("credential_boneh_boyen_bn254_entitlement"));
    assert!(cred_commit_disp.contains("entitlement_scope"));
    assert!(witness_commit_dbg.contains("ReissueWitnessCommitError"));
    assert!(witness_commit_disp.contains("reissue_witness_boneh_boyen_bn254_entitlement_transfer"));
    assert!(witness_commit_disp.contains("entitlement_scope"));

    let expected_grant_refusal = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::EntitlementScope,
    };
    assert_eq!(
        issuance_commit_err
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&expected_grant_refusal)
    );
    assert_eq!(
        cred_commit_err
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&expected_grant_refusal)
    );
    assert_eq!(
        witness_commit_err
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&expected_grant_refusal)
    );

    for err in callee_errors {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("SENTINEL_SECRET"));
    }
    assert_eq!(
        codec_callee_err
            .source()
            .and_then(|s| s.downcast_ref::<CanonicalCodecError>()),
        Some(&CanonicalCodecError::TrailingBytes { trailing_bytes: 4 })
    );
    assert_eq!(
        secret_callee_err
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(
        single_use_callee_err
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&expected_grant_refusal)
    );
    assert_eq!(
        deployment_callee_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::ZeroParameterSetDigest)
    );

    for err in &direct_errors {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("SENTINEL_SECRET"));
        assert!(err.source().is_none());
    }
} // secret_products_and_errors_render_form_descriptors_without_secrets_and_expose_error_sources
