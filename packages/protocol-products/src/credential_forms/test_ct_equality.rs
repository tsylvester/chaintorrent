//! Unit tests for `test-support` constant-time equality (`ct_eq` and `==`) across all secret views, secret products, and `*CommitError` types (`CR-07@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use subtle::ConstantTimeEq;

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, build_parameter_set_digest, build_parameter_set_digest_view,
};

use super::{
    BN254_EIP196_G1_BYTES, BonehBoyenBn254CredentialMaterialViewOverrides,
    BonehBoyenIssuanceSecretMaterialViewOverrides, BonehBoyenTransferWitnessMaterialViewOverrides,
    C12MpIssuanceSecretMaterialViewOverrides, CredentialFormsError,
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor, CredentialView,
    IssuanceSecretCommitErrorOverrides, IssuanceSecretFormDescriptor,
    IssuanceSecretProductConstructorParamsOverrides, IssuanceSecretView, PAIRING_SCALAR_BYTES,
    ReissueWitnessCommitErrorOverrides, ReissueWitnessFormDescriptor,
    ReissueWitnessProductConstructorParamsOverrides, ReissueWitnessView,
    SingleUseCredentialCommitErrorOverrides, SingleUseCredentialProductConstructorParamsOverrides,
    build_boneh_boyen_bn254_credential_material_view,
    build_boneh_boyen_issuance_secret_material_view,
    build_boneh_boyen_transfer_witness_material_view, build_c12_mp_issuance_secret_material_view,
    build_credential_product, build_issuance_secret_commit_error, build_issuance_secret_product,
    build_reissue_witness_commit_error, build_reissue_witness_product,
    build_single_use_credential_commit_error, build_single_use_credential_product,
};

/// Covers: CR-07@v2, BRANCH-TEST-CT-EQ-MATCH, BRANCH-TEST-CT-EQ-MISMATCH
/// Contract: under test-support, ConstantTimeEq (ct_eq) and PartialEq (==) return Choice(1)/true for matching secret views, secret products, and *CommitError values, and Choice(0)/false when form descriptors (including Cat5 vs Cat3), parameter-set digests, refusal reasons, or secret bytes alone differ.
/// Arrange: matching and differing pairs across IssuanceSecretView, CredentialView, ReissueWitnessView, IssuanceSecretProduct, CredentialProduct, SingleUseCredentialProduct, ReissueWitnessProduct, IssuanceSecretCommitError, SingleUseCredentialCommitError, and ReissueWitnessCommitError, including secret-byte-only variations sharing identical form_descriptor, parameter_set_digest, and reason.
/// Act: evaluate ct_eq and == across every matching and differing secret view, secret product, and *CommitError pair.
/// Assert: every matching pair yields Choice::unwrap_u8() == 1 and == true; every form-descriptor, parameter-set-digest, refusal-reason, or secret-byte-only difference yields Choice::unwrap_u8() == 0 and !=.
#[test]
fn test_support_constant_time_equality_matches_identical_and_rejects_differing_secret_values() {
    // Arrange
    let alt_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    });
    let alt_alpha = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: PAIRING_SCALAR_BYTES,
        }),
        secret_bytes: Some(vec![0x12_u8; PAIRING_SCALAR_BYTES]),
    });
    let alt_bn_g1 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: BN254_EIP196_G1_BYTES,
        }),
        secret_bytes: Some(vec![0x34_u8; BN254_EIP196_G1_BYTES]),
    });
    let alt_scalar_s = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: PAIRING_SCALAR_BYTES,
        }),
        secret_bytes: Some(vec![0x56_u8; PAIRING_SCALAR_BYTES]),
    });

    let cat5_iss_view =
        IssuanceSecretView::C12MpCat5Asset(build_c12_mp_issuance_secret_material_view(
            C12MpIssuanceSecretMaterialViewOverrides::default(),
        ));
    let cat3_iss_view =
        IssuanceSecretView::C12MpCat3Asset(build_c12_mp_issuance_secret_material_view(
            C12MpIssuanceSecretMaterialViewOverrides::default(),
        ));

    let view_a1 = IssuanceSecretView::BonehBoyenBls12_381Asset(
        build_boneh_boyen_issuance_secret_material_view(
            BonehBoyenIssuanceSecretMaterialViewOverrides::default(),
        ),
    );
    let view_a2 = IssuanceSecretView::BonehBoyenBls12_381Asset(
        build_boneh_boyen_issuance_secret_material_view(
            BonehBoyenIssuanceSecretMaterialViewOverrides::default(),
        ),
    );
    let view_diff_form = IssuanceSecretView::BonehBoyenBls12_381Entitlement(
        build_boneh_boyen_issuance_secret_material_view(
            BonehBoyenIssuanceSecretMaterialViewOverrides::default(),
        ),
    );
    let view_diff_digest = IssuanceSecretView::BonehBoyenBls12_381Asset(
        build_boneh_boyen_issuance_secret_material_view(
            BonehBoyenIssuanceSecretMaterialViewOverrides {
                parameter_set_digest: Some(alt_digest.clone()),
                ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
            },
        ),
    );
    let view_diff_secret = IssuanceSecretView::BonehBoyenBls12_381Asset(
        build_boneh_boyen_issuance_secret_material_view(
            BonehBoyenIssuanceSecretMaterialViewOverrides {
                master_scalar_alpha: Some(alt_alpha.clone()),
                ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
            },
        ),
    );

    let cred_view_1 =
        CredentialView::BonehBoyenBn254Asset(build_boneh_boyen_bn254_credential_material_view(
            BonehBoyenBn254CredentialMaterialViewOverrides::default(),
        ));
    let cred_view_2 =
        CredentialView::BonehBoyenBn254Asset(build_boneh_boyen_bn254_credential_material_view(
            BonehBoyenBn254CredentialMaterialViewOverrides::default(),
        ));
    let cred_view_diff_form = CredentialView::BonehBoyenBn254Entitlement(
        build_boneh_boyen_bn254_credential_material_view(
            BonehBoyenBn254CredentialMaterialViewOverrides::default(),
        ),
    );
    let cred_view_diff_digest =
        CredentialView::BonehBoyenBn254Asset(build_boneh_boyen_bn254_credential_material_view(
            BonehBoyenBn254CredentialMaterialViewOverrides {
                parameter_set_digest: Some(alt_digest.clone()),
                ..BonehBoyenBn254CredentialMaterialViewOverrides::default()
            },
        ));
    let cred_view_diff_secret =
        CredentialView::BonehBoyenBn254Asset(build_boneh_boyen_bn254_credential_material_view(
            BonehBoyenBn254CredentialMaterialViewOverrides {
                point_a_g1: Some(alt_bn_g1.clone()),
                ..BonehBoyenBn254CredentialMaterialViewOverrides::default()
            },
        ));

    let wit_view_1 = ReissueWitnessView::BonehBoyenBn254AssetTransfer(
        build_boneh_boyen_transfer_witness_material_view(
            BonehBoyenTransferWitnessMaterialViewOverrides::default(),
        ),
    );
    let wit_view_2 = ReissueWitnessView::BonehBoyenBn254AssetTransfer(
        build_boneh_boyen_transfer_witness_material_view(
            BonehBoyenTransferWitnessMaterialViewOverrides::default(),
        ),
    );
    let wit_view_diff_form = ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(
        build_boneh_boyen_transfer_witness_material_view(
            BonehBoyenTransferWitnessMaterialViewOverrides::default(),
        ),
    );
    let wit_view_diff_digest = ReissueWitnessView::BonehBoyenBn254AssetTransfer(
        build_boneh_boyen_transfer_witness_material_view(
            BonehBoyenTransferWitnessMaterialViewOverrides {
                parameter_set_digest: Some(alt_digest),
                ..BonehBoyenTransferWitnessMaterialViewOverrides::default()
            },
        ),
    );
    let wit_view_diff_secret = ReissueWitnessView::BonehBoyenBn254AssetTransfer(
        build_boneh_boyen_transfer_witness_material_view(
            BonehBoyenTransferWitnessMaterialViewOverrides {
                rerandomization_scalar_s: Some(alt_scalar_s.clone()),
                ..BonehBoyenTransferWitnessMaterialViewOverrides::default()
            },
        ),
    );

    let iss_1 =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides::default());
    let iss_2 =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides::default());
    let iss_diff = build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
        form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
        view: None,
    });
    let iss_diff_secret =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
            view: Some(view_diff_secret.clone()),
        });

    let cred_1 = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Asset),
        view: None,
    });
    let cred_2 = cred_1.clone();
    let cred_diff = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBls12_381Asset),
        view: None,
    });
    let cred_diff_secret = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Asset),
        view: Some(cred_view_diff_secret.clone()),
    });

    let su_1 =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Asset),
            view: None,
        });
    let su_2 =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Asset),
            view: None,
        });
    let su_diff =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBls12_381Asset),
            view: None,
        });
    let su_diff_secret =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Asset),
            view: Some(cred_view_diff_secret.clone()),
        });

    let wit_1 = build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
        form_descriptor: Some(ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer),
        view: None,
    });
    let wit_2 = build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
        form_descriptor: Some(ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer),
        view: None,
    });
    let wit_diff = build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
        form_descriptor: Some(ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint),
        view: None,
    });
    let wit_diff_secret =
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer),
            view: Some(wit_view_diff_secret.clone()),
        });

    let err_1 = build_issuance_secret_commit_error(IssuanceSecretCommitErrorOverrides::default());
    let err_2 = build_issuance_secret_commit_error(IssuanceSecretCommitErrorOverrides::default());
    let err_diff_reason = build_issuance_secret_commit_error(IssuanceSecretCommitErrorOverrides {
        reason: Some(CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        )),
        unconsumed: None,
    });
    let err_diff_secret = build_issuance_secret_commit_error(IssuanceSecretCommitErrorOverrides {
        reason: None,
        unconsumed: Some(build_issuance_secret_product(
            IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement),
                view: Some(IssuanceSecretView::BonehBoyenBls12_381Entitlement(
                    build_boneh_boyen_issuance_secret_material_view(
                        BonehBoyenIssuanceSecretMaterialViewOverrides {
                            master_scalar_alpha: Some(alt_alpha),
                            ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
                        },
                    ),
                )),
            },
        )),
    });

    let cred_err_1 =
        build_single_use_credential_commit_error(SingleUseCredentialCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
                    ),
                    view: None,
                },
            )),
        });
    let cred_err_2 =
        build_single_use_credential_commit_error(SingleUseCredentialCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
                    ),
                    view: None,
                },
            )),
        });
    let cred_err_diff_reason =
        build_single_use_credential_commit_error(SingleUseCredentialCommitErrorOverrides {
            reason: Some(CredentialFormsError::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::Unscoped,
                },
            )),
            unconsumed: Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
                    ),
                    view: None,
                },
            )),
        });
    let cred_err_diff_secret =
        build_single_use_credential_commit_error(SingleUseCredentialCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
                    ),
                    view: Some(CredentialView::BonehBoyenBn254Entitlement(
                        build_boneh_boyen_bn254_credential_material_view(
                            BonehBoyenBn254CredentialMaterialViewOverrides {
                                point_a_g1: Some(alt_bn_g1),
                                ..BonehBoyenBn254CredentialMaterialViewOverrides::default()
                            },
                        ),
                    )),
                },
            )),
        });

    let wit_err_1 = build_reissue_witness_commit_error(ReissueWitnessCommitErrorOverrides {
        reason: None,
        unconsumed: Some(build_reissue_witness_product(
            ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(
                    ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer,
                ),
                view: None,
            },
        )),
    });
    let wit_err_2 = build_reissue_witness_commit_error(ReissueWitnessCommitErrorOverrides {
        reason: None,
        unconsumed: Some(build_reissue_witness_product(
            ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(
                    ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer,
                ),
                view: None,
            },
        )),
    });
    let wit_err_diff_reason =
        build_reissue_witness_commit_error(ReissueWitnessCommitErrorOverrides {
            reason: Some(CredentialFormsError::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::Unscoped,
                },
            )),
            unconsumed: Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer,
                    ),
                    view: None,
                },
            )),
        });
    let wit_err_diff_secret =
        build_reissue_witness_commit_error(ReissueWitnessCommitErrorOverrides {
            reason: None,
            unconsumed: Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer,
                    ),
                    view: Some(ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(
                        build_boneh_boyen_transfer_witness_material_view(
                            BonehBoyenTransferWitnessMaterialViewOverrides {
                                rerandomization_scalar_s: Some(alt_scalar_s),
                                ..BonehBoyenTransferWitnessMaterialViewOverrides::default()
                            },
                        ),
                    )),
                },
            )),
        });

    // Act
    let cat5_vs_cat3_iss = cat5_iss_view.ct_eq(&cat3_iss_view).unwrap_u8();
    let view_match = view_a1.ct_eq(&view_a2).unwrap_u8();
    let view_form_mismatch = view_a1.ct_eq(&view_diff_form).unwrap_u8();
    let view_digest_mismatch = view_a1.ct_eq(&view_diff_digest).unwrap_u8();
    let view_secret_mismatch = view_a1.ct_eq(&view_diff_secret).unwrap_u8();

    let cred_view_match = cred_view_1.ct_eq(&cred_view_2).unwrap_u8();
    let cred_view_form_mismatch = cred_view_1.ct_eq(&cred_view_diff_form).unwrap_u8();
    let cred_view_digest_mismatch = cred_view_1.ct_eq(&cred_view_diff_digest).unwrap_u8();
    let cred_view_secret_mismatch = cred_view_1.ct_eq(&cred_view_diff_secret).unwrap_u8();

    let wit_view_match = wit_view_1.ct_eq(&wit_view_2).unwrap_u8();
    let wit_view_form_mismatch = wit_view_1.ct_eq(&wit_view_diff_form).unwrap_u8();
    let wit_view_digest_mismatch = wit_view_1.ct_eq(&wit_view_diff_digest).unwrap_u8();
    let wit_view_secret_mismatch = wit_view_1.ct_eq(&wit_view_diff_secret).unwrap_u8();

    let iss_match = iss_1.ct_eq(&iss_2).unwrap_u8();
    let iss_form_mismatch = iss_1.ct_eq(&iss_diff).unwrap_u8();
    let iss_secret_mismatch = iss_1.ct_eq(&iss_diff_secret).unwrap_u8();

    let cred_match = cred_1.ct_eq(&cred_2).unwrap_u8();
    let cred_form_mismatch = cred_1.ct_eq(&cred_diff).unwrap_u8();
    let cred_secret_mismatch = cred_1.ct_eq(&cred_diff_secret).unwrap_u8();

    let su_match = su_1.ct_eq(&su_2).unwrap_u8();
    let su_form_mismatch = su_1.ct_eq(&su_diff).unwrap_u8();
    let su_secret_mismatch = su_1.ct_eq(&su_diff_secret).unwrap_u8();

    let wit_match = wit_1.ct_eq(&wit_2).unwrap_u8();
    let wit_form_mismatch = wit_1.ct_eq(&wit_diff).unwrap_u8();
    let wit_secret_mismatch = wit_1.ct_eq(&wit_diff_secret).unwrap_u8();

    let err_match = err_1.ct_eq(&err_2).unwrap_u8();
    let err_reason_mismatch = err_1.ct_eq(&err_diff_reason).unwrap_u8();
    let err_secret_mismatch = err_1.ct_eq(&err_diff_secret).unwrap_u8();

    let cred_err_match = cred_err_1.ct_eq(&cred_err_2).unwrap_u8();
    let cred_err_reason_mismatch = cred_err_1.ct_eq(&cred_err_diff_reason).unwrap_u8();
    let cred_err_secret_mismatch = cred_err_1.ct_eq(&cred_err_diff_secret).unwrap_u8();

    let wit_err_match = wit_err_1.ct_eq(&wit_err_2).unwrap_u8();
    let wit_err_reason_mismatch = wit_err_1.ct_eq(&wit_err_diff_reason).unwrap_u8();
    let wit_err_secret_mismatch = wit_err_1.ct_eq(&wit_err_diff_secret).unwrap_u8();

    // Assert
    assert_eq!(cat5_vs_cat3_iss, 0);
    assert_ne!(cat5_iss_view, cat3_iss_view);
    assert_eq!(view_match, 1);
    assert_eq!(view_a1, view_a2);
    assert_eq!(view_form_mismatch, 0);
    assert_ne!(view_a1, view_diff_form);
    assert_eq!(view_digest_mismatch, 0);
    assert_ne!(view_a1, view_diff_digest);
    assert_eq!(view_secret_mismatch, 0);
    assert_ne!(view_a1, view_diff_secret);

    assert_eq!(cred_view_match, 1);
    assert_eq!(cred_view_1, cred_view_2);
    assert_eq!(cred_view_form_mismatch, 0);
    assert_ne!(cred_view_1, cred_view_diff_form);
    assert_eq!(cred_view_digest_mismatch, 0);
    assert_ne!(cred_view_1, cred_view_diff_digest);
    assert_eq!(cred_view_secret_mismatch, 0);
    assert_ne!(cred_view_1, cred_view_diff_secret);

    assert_eq!(wit_view_match, 1);
    assert_eq!(wit_view_1, wit_view_2);
    assert_eq!(wit_view_form_mismatch, 0);
    assert_ne!(wit_view_1, wit_view_diff_form);
    assert_eq!(wit_view_digest_mismatch, 0);
    assert_ne!(wit_view_1, wit_view_diff_digest);
    assert_eq!(wit_view_secret_mismatch, 0);
    assert_ne!(wit_view_1, wit_view_diff_secret);

    assert_eq!(iss_match, 1);
    assert_eq!(iss_1, iss_2);
    assert_eq!(iss_form_mismatch, 0);
    assert_ne!(iss_1, iss_diff);
    assert_eq!(iss_secret_mismatch, 0);
    assert_ne!(iss_1, iss_diff_secret);

    assert_eq!(cred_match, 1);
    assert_eq!(cred_1, cred_2);
    assert_eq!(cred_form_mismatch, 0);
    assert_ne!(cred_1, cred_diff);
    assert_eq!(cred_secret_mismatch, 0);
    assert_ne!(cred_1, cred_diff_secret);

    assert_eq!(su_match, 1);
    assert_eq!(su_1, su_2);
    assert_eq!(su_form_mismatch, 0);
    assert_ne!(su_1, su_diff);
    assert_eq!(su_secret_mismatch, 0);
    assert_ne!(su_1, su_diff_secret);

    assert_eq!(wit_match, 1);
    assert_eq!(wit_1, wit_2);
    assert_eq!(wit_form_mismatch, 0);
    assert_ne!(wit_1, wit_diff);
    assert_eq!(wit_secret_mismatch, 0);
    assert_ne!(wit_1, wit_diff_secret);

    assert_eq!(err_match, 1);
    assert_eq!(err_1, err_2);
    assert_eq!(err_reason_mismatch, 0);
    assert_ne!(err_1, err_diff_reason);
    assert_eq!(err_secret_mismatch, 0);
    assert_ne!(err_1, err_diff_secret);

    assert_eq!(cred_err_match, 1);
    assert_eq!(cred_err_1, cred_err_2);
    assert_eq!(cred_err_reason_mismatch, 0);
    assert_ne!(cred_err_1, cred_err_diff_reason);
    assert_eq!(cred_err_secret_mismatch, 0);
    assert_ne!(cred_err_1, cred_err_diff_secret);

    assert_eq!(wit_err_match, 1);
    assert_eq!(wit_err_1, wit_err_2);
    assert_eq!(wit_err_reason_mismatch, 0);
    assert_ne!(wit_err_1, wit_err_diff_reason);
    assert_eq!(wit_err_secret_mismatch, 0);
    assert_ne!(wit_err_1, wit_err_diff_secret);
} // test_support_constant_time_equality_matches_identical_and_rejects_differing_secret_values
