//! Unit tests for form-descriptor-only `Debug`/`Display` rendering and secret-free `CredentialFormsError`/`*CommitError` `Display`, `reason`, and typed `Error::source` downcasting (`CR-07@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use canonical_codec::field_frame::CanonicalCodecError;

use crate::deployment_identity::DeploymentIdentityError;

use super::{
    AlgebraicCapabilityChoice, BN254_EIP196_G1_BYTES,
    BonehBoyenBn254CredentialMaterialViewOverrides, BonehBoyenIssuanceSecretMaterialViewOverrides,
    BonehBoyenTransferWitnessMaterialViewOverrides, CredentialForm, CredentialFormsDomain,
    CredentialFormsError, CredentialProductConstructorParamsOverrides,
    CredentialProductFormDescriptor, CredentialView, IdentityScope,
    IssuanceSecretCommitErrorOverrides, IssuanceSecretFormDescriptor,
    IssuanceSecretProductConstructorParamsOverrides, IssuanceSecretView,
    MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES, PAIRING_SCALAR_BYTES, ParameterSetFormDescriptor,
    ReissueWitnessCommitErrorOverrides, ReissueWitnessFormDescriptor,
    ReissueWitnessProductConstructorParamsOverrides, ReissueWitnessView,
    SingleUseCredentialCommitErrorOverrides, SingleUseCredentialProductConstructorParamsOverrides,
    WitnessOrigin, build_boneh_boyen_bn254_credential_material_view,
    build_boneh_boyen_issuance_secret_material_view,
    build_boneh_boyen_transfer_witness_material_view, build_credential_product,
    build_issuance_secret_commit_error, build_issuance_secret_product,
    build_reissue_witness_commit_error, build_reissue_witness_product,
    build_single_use_credential_commit_error, build_single_use_credential_product,
};

/// Covers: CR-07@v2, BRANCH-SECRET-PRODUCT-DEBUG-AND-DISPLAY-FORM-DESCRIPTOR-ONLY, BRANCH-ERROR-DISPLAY-AND-SOURCE-SECRET-FREE@v2, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: Debug and Display across IssuanceSecretProduct, CredentialProduct, SingleUseCredentialProduct, ReissueWitnessProduct, and all three *CommitError types render form descriptors and non-secret reasons alone with zero raw secret bytes, *CommitError::reason and Error::source expose &CredentialFormsError, and CredentialFormsError::source delegates on its 4 callee variants and returns None on all 26 direct variants.
/// Arrange: b"SENTINEL_SECRET_32_BYTES_PAYLOAD" secret bytes inside all four secret products and inside all three *CommitError unconsumed wrappers, plus all 30 CredentialFormsError variants (4 callee-error variants and 26 direct variants).
/// Act: format each of the four secret products and three *CommitError instances via Debug and Display, inspect reason() and downcast Error::source() on all three *CommitError instances, and format and query Error::source() across all 30 CredentialFormsError variants.
/// Assert: every rendered Debug/Display string omits "SENTINEL_SECRET" and names only canonical descriptors/reasons, reason() and Error::source() on all three *CommitError instances equal the whole expected CredentialFormsError, Error::source() downcasts equal the whole expected callee error on all 4 callee variants, and all 26 direct CredentialFormsError variants return None with non-empty secret-free Display text.
#[test]
fn secret_products_and_errors_render_form_descriptors_without_secrets_and_expose_error_sources() {
    // Arrange
    let sentinel = b"SENTINEL_SECRET_32_BYTES_PAYLOAD";
    let sentinel_cred_view = CredentialView::BonehBoyenBn254Entitlement(
        build_boneh_boyen_bn254_credential_material_view(
            BonehBoyenBn254CredentialMaterialViewOverrides {
                point_a_g1: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                            declared_byte_length: BN254_EIP196_G1_BYTES,
                        }),
                        secret_bytes: Some(sentinel.repeat(2)),
                    },
                )),
                ..BonehBoyenBn254CredentialMaterialViewOverrides::default()
            },
        ),
    );
    let sentinel_witness_view = ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(
        build_boneh_boyen_transfer_witness_material_view(
            BonehBoyenTransferWitnessMaterialViewOverrides {
                rerandomization_scalar_s: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                            declared_byte_length: PAIRING_SCALAR_BYTES,
                        }),
                        secret_bytes: Some(sentinel.to_vec()),
                    },
                )),
                ..BonehBoyenTransferWitnessMaterialViewOverrides::default()
            },
        ),
    );

    let issuance = build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
        form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
        view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
            build_boneh_boyen_issuance_secret_material_view(
                BonehBoyenIssuanceSecretMaterialViewOverrides {
                    master_scalar_alpha: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                declared_byte_length: PAIRING_SCALAR_BYTES,
                            }),
                            secret_bytes: Some(sentinel.to_vec()),
                        },
                    )),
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
                                master_scalar_alpha: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SecretFormDescriptor::IssuanceSecret {
                                                declared_byte_length: PAIRING_SCALAR_BYTES,
                                            },
                                        ),
                                        secret_bytes: Some(sentinel.to_vec()),
                                    },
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
        CredentialFormsError::EmptyProductEncoding,
        CredentialFormsError::UnsupportedEncodingVersion { wire_code: 7 },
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
            identity_scope: IdentityScope::Entitlement,
        },
        CredentialFormsError::DigestContextExceedsMaximum {
            actual_bytes: 40_000,
            max_bytes: MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES,
        },
        CredentialFormsError::DigestTranscriptLengthOverflow {
            context_bytes: 32,
            encoding_bytes: usize::MAX,
        },
        CredentialFormsError::ParameterSetFormMismatch {
            expected_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            actual_form: ParameterSetFormDescriptor::BonehBoyenBn254Asset,
        },
        CredentialFormsError::IssuanceSecretFormMismatch {
            expected_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            actual_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Asset,
        },
        CredentialFormsError::CredentialProductFormMismatch {
            expected_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            actual_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
        },
        CredentialFormsError::ReissueWitnessFormMismatch {
            expected_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            actual_form: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
        },
        CredentialFormsError::CredentialFormMismatch {
            expected_form: CredentialForm::C12MpCat5Asset,
            actual_form: CredentialForm::BonehBoyenBn254Asset,
        },
        CredentialFormsError::IdentityScopeMismatch {
            expected_scope: IdentityScope::Asset,
            actual_scope: IdentityScope::Entitlement,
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

    let expected_grant_inner = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::EntitlementScope,
    };
    let expected_commit_reason = CredentialFormsError::SingleUseWrapper(expected_grant_inner);
    assert_eq!(issuance_commit_err.reason(), &expected_commit_reason);
    assert_eq!(cred_commit_err.reason(), &expected_commit_reason);
    assert_eq!(witness_commit_err.reason(), &expected_commit_reason);
    assert_eq!(
        issuance_commit_err
            .source()
            .and_then(|s| s.downcast_ref::<CredentialFormsError>()),
        Some(&expected_commit_reason)
    );
    assert_eq!(
        cred_commit_err
            .source()
            .and_then(|s| s.downcast_ref::<CredentialFormsError>()),
        Some(&expected_commit_reason)
    );
    assert_eq!(
        witness_commit_err
            .source()
            .and_then(|s| s.downcast_ref::<CredentialFormsError>()),
        Some(&expected_commit_reason)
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
        Some(&expected_grant_inner)
    );
    assert_eq!(
        deployment_callee_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::ZeroParameterSetDigest)
    );

    assert_eq!(direct_errors.len(), 26);
    for err in &direct_errors {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("SENTINEL_SECRET"));
        assert!(err.source().is_none());
    }
} // secret_products_and_errors_render_form_descriptors_without_secrets_and_expose_error_sources
