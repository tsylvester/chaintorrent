//! Unit tests for `IBb1KemCapability::reissue_material`, `reissue`, and `check_credential`.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseScope, SingleUseWrapperError,
};
use pairing_capability::pairing_trait::{
    BN254_G1_EVM_BYTES, DecodeScalarParamsOverrides, DecodeScalarPayloadOverrides,
    EncodeSecretScalarParamsOverrides, IPairingCapability, PairingGroupIdentifier,
    SCALAR_CANONICAL_BYTES, ScalarInspectPayloadOverrides, ScalarUnaryParamsOverrides,
    ScalarUnaryPayloadOverrides, ScalarZeroPolicy, build_decode_scalar_params,
    build_decode_scalar_payload, build_encode_secret_scalar_params, build_scalar_inspect_payload,
    build_scalar_unary_params, build_scalar_unary_payload,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::credential_forms::{
    BonehBoyenBn254CredentialMaterialViewOverrides,
    BonehBoyenBn254ParameterSetMaterialViewOverrides, CredentialFormsError,
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor, CredentialView,
    IdentityScope, ParameterSetFormDescriptor, ParameterSetProductConstructorParamsOverrides,
    ParameterSetProductReceiptParamsOverrides, ParameterSetView,
    SingleUseCredentialProductReceiptParamsOverrides, WitnessOrigin,
    arb_parameter_set_product_for_form, build_boneh_boyen_bn254_credential_material_view,
    build_boneh_boyen_bn254_parameter_set_material_view, build_credential_product,
    build_parameter_set_product, build_parameter_set_product_receipt_params,
    build_single_use_credential_product_receipt_params,
};

use super::test_collaborators::TestCyclicPairingCapability;
use super::test_scalar_hasher::TestPolynomialScalarHasher;
use super::{
    Bb1BindIdentityParamsOverrides, Bb1BindIdentityPayloadOverrides,
    Bb1CheckCredentialParamsOverrides, Bb1CheckCredentialPayloadOverrides, Bb1CoinRole,
    Bb1CredentialRef, Bb1IdentityTarget, Bb1IssueMaterialParamsOverrides,
    Bb1IssueMaterialPayloadOverrides, Bb1IssueParamsOverrides, Bb1IssuePayloadOverrides,
    Bb1KemCapabilityConstructorParamsOverrides, Bb1KemError, Bb1PublicGeneratorsPayload,
    Bb1ReissueMaterialParamsOverrides, Bb1ReissueMaterialPayloadOverrides,
    Bb1ReissueParamsOverrides, Bb1ReissuePayloadOverrides, Bb1ReissuePurpose,
    Bb1SealIssuanceSecretParamsOverrides, Bb1SealIssuanceSecretPayloadOverrides,
    Bb1SetupParamsOverrides, Bb1SetupPayloadOverrides, IBb1KemCapability,
    build_bb1_bind_identity_params, build_bb1_bind_identity_payload,
    build_bb1_check_credential_params, build_bb1_check_credential_payload,
    build_bb1_issue_material_params, build_bb1_issue_material_payload, build_bb1_issue_params,
    build_bb1_issue_payload, build_bb1_kem_capability, build_bb1_reissue_material_params,
    build_bb1_reissue_material_payload, build_bb1_reissue_params, build_bb1_reissue_payload,
    build_bb1_seal_issuance_secret_params, build_bb1_seal_issuance_secret_payload,
    build_bb1_setup_params, build_bb1_setup_payload,
};

/// Covers: CR-08, CD-08, BRANCH-REISSUE-MATERIAL-HOLDER-GRANT-SCOPE-REFUSED, BRANCH-REISSUE-MATERIAL-SLOT-POINT-OR-COIN-REFUSAL, BRANCH-REISSUE-MATERIAL-INVALID-INPUT-CREDENTIAL, BRANCH-REISSUE-MATERIAL-DEGENERATE-CREDENTIAL-POINT, BRANCH-REISSUE-MATERIAL-VALID, BRANCH-REISSUE-HOLDER-GRANT-SCOPE-REFUSED-RECOVERED, BRANCH-REISSUE-PRE-COMMIT-REFUSAL-RECOVERED, BRANCH-REISSUE-COMMIT-AND-EMIT-VALID, BRANCH-CHECK-CREDENTIAL-SLOT-OR-POINT-REFUSAL, BRANCH-CHECK-CREDENTIAL-EQUATION-VERDICT
/// Contract: reissue_material, reissue, and check_credential enforce CD-08 grant scope gating, secret-form/coin-width/digest guards, cross-entitlement non-convertibility, degenerate-point rejection, pre-commit single-use recovery, and pairing equation verdicts across MultiUse, SingleUse, and RawPoints credentials.
/// Arrange: asset and entitlement BN254 parameter sets, distinct entitlement targets, alternate-digest BN254 parameter set sample, issued credentials, short coin s, and degenerate coin s = -r mod order.
/// Act: exercise reissue_material, reissue, and check_credential across all refusal, recovery, grant, transfer, and true/false pairing verdict branches.
/// Assert: entitlement grants and pre-commit coin refusals fail with exact reasons while recovering the unconsumed credential for subsequent SaleTransfer emission, cross-entitlement reissue fails InvalidCredentialPairingEquation, s = -r fails DegenerateCredentialPoint(G2), valid transfer/grant reissues commit under their mode with TransferReissue witness, and check_credential reports exact refusals and boolean verdicts.
#[test]
fn reissue_and_check_credential_enforce_cd08_non_convertibility_and_pairing_verdicts() {
    // Arrange
    let pairing_helper = TestCyclicPairingCapability::healthy_bn254();
    let cap = build_bb1_kem_capability(
        TestCyclicPairingCapability::healthy_bn254(),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemCapabilityConstructorParamsOverrides::default(),
    );
    let asset_form = ParameterSetFormDescriptor::BonehBoyenBn254Asset;
    let ent_form = ParameterSetFormDescriptor::BonehBoyenBn254Entitlement;
    let mut runner = TestRunner::deterministic();
    let alt_ps_sample = arb_parameter_set_product_for_form(asset_form)
        .new_tree(&mut runner)
        .expect("strategy produces sample")
        .current();
    let alt_ps_view = alt_ps_sample
        .decode_receipt(build_parameter_set_product_receipt_params(
            ParameterSetProductReceiptParamsOverrides {
                accepted_form: Some(asset_form),
            },
        ))
        .expect("sample parameter set decodes");

    let entropy_scalar_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: SCALAR_CANONICAL_BYTES,
    };
    let coin_alpha = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(entropy_scalar_form),
        secret_bytes: Some(vec![0x15; SCALAR_CANONICAL_BYTES]),
    });
    let coin_u0 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(entropy_scalar_form),
        secret_bytes: Some(vec![0x16; SCALAR_CANONICAL_BYTES]),
    });
    let coin_u1 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(entropy_scalar_form),
        secret_bytes: Some(vec![0x17; SCALAR_CANONICAL_BYTES]),
    });
    let coin_r = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(entropy_scalar_form),
        secret_bytes: Some(vec![0x18; SCALAR_CANONICAL_BYTES]),
    });
    let coin_s = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(entropy_scalar_form),
        secret_bytes: Some(vec![0x19; SCALAR_CANONICAL_BYTES]),
    });
    let short_coin_s = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 8,
        }),
        secret_bytes: Some(vec![0x45; 8]),
    });
    let setup = cap
        .setup(
            build_bb1_setup_params(Bb1SetupParamsOverrides::default()),
            build_bb1_setup_payload(
                &coin_alpha,
                Bb1PublicGeneratorsPayload::FromSecretCoins {
                    u0_coin: &coin_u0,
                    u1_coin: &coin_u1,
                },
                Bb1SetupPayloadOverrides,
            ),
        )
        .expect("setup succeeds");
    let ps_material = build_boneh_boyen_bn254_parameter_set_material_view(
        BonehBoyenBn254ParameterSetMaterialViewOverrides {
            g1: Some(setup.g1_evm_bytes.clone().try_into().expect("64B")),
            u0: Some(setup.u0_evm_bytes.clone().try_into().expect("64B")),
            u1: Some(setup.u1_evm_bytes.clone().try_into().expect("64B")),
            g2: Some(setup.g2_evm_bytes.clone().try_into().expect("128B")),
            hpub: Some(setup.hpub_evm_bytes.clone().try_into().expect("128B")),
            ..Default::default()
        },
    );
    let asset_ps = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(asset_form),
        view: Some(ParameterSetView::BonehBoyenBn254Asset(ps_material.clone())),
    });
    let ent_ps = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ent_form),
        view: Some(ParameterSetView::BonehBoyenBn254Entitlement(ps_material)),
    });
    let bound_asset = cap
        .bind_identity(
            build_bb1_bind_identity_params(Bb1BindIdentityParamsOverrides::default()),
            build_bb1_bind_identity_payload(
                &asset_ps,
                Bb1IdentityTarget::Asset {
                    asset_id_bytes: b"asset-reissue",
                },
                Bb1BindIdentityPayloadOverrides,
            ),
        )
        .expect("asset bind");
    let [bound_ent_a, bound_ent_b] =
        [b"ent-alpha".as_slice(), b"ent-beta".as_slice()].map(|entitlement_id_bytes| {
            cap.bind_identity(
                build_bb1_bind_identity_params(Bb1BindIdentityParamsOverrides {
                    parameter_set_form: Some(ent_form),
                }),
                build_bb1_bind_identity_payload(
                    &ent_ps,
                    Bb1IdentityTarget::Entitlement {
                        asset_id_bytes: b"asset-reissue",
                        entitlement_id_bytes,
                    },
                    Bb1BindIdentityPayloadOverrides,
                ),
            )
            .expect("entitlement bind")
        });
    let ent_issued_mat = cap
        .issue_material(
            build_bb1_issue_material_params(Bb1IssueMaterialParamsOverrides {
                parameter_set_form: Some(ent_form),
            }),
            build_bb1_issue_material_payload(
                &ent_ps,
                &bound_ent_a,
                &setup.master_scalar_alpha,
                &coin_r,
                Bb1IssueMaterialPayloadOverrides,
            ),
        )
        .expect("entitlement issue_material");

    let r_scalar = pairing_helper
        .decode_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&[0x18; SCALAR_CANONICAL_BYTES]),
            }),
        )
        .expect("canonical r");
    let neg_r_scalar = pairing_helper.scalar_neg(
        build_scalar_unary_params(ScalarUnaryParamsOverrides),
        build_scalar_unary_payload(&r_scalar, ScalarUnaryPayloadOverrides),
    );
    let degenerate_coin_s = pairing_helper
        .encode_secret_scalar(
            build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: SCALAR_CANONICAL_BYTES,
                }),
            }),
            build_scalar_inspect_payload(&neg_r_scalar, ScalarInspectPayloadOverrides),
        )
        .expect("encoded -r coin");
    let ent_sealed = cap
        .seal_issuance_secret(
            build_bb1_seal_issuance_secret_params(Bb1SealIssuanceSecretParamsOverrides {
                parameter_set_form: Some(ent_form),
            }),
            build_bb1_seal_issuance_secret_payload(
                &ent_ps,
                &setup.master_scalar_alpha,
                Bb1SealIssuanceSecretPayloadOverrides,
            ),
        )
        .expect("entitlement seal");
    let ent_issued = cap
        .issue(
            build_bb1_issue_params(Bb1IssueParamsOverrides {
                parameter_set_form: Some(ent_form),
            }),
            build_bb1_issue_payload(
                &ent_ps,
                &bound_ent_a,
                &coin_r,
                Bb1IssuePayloadOverrides {
                    issuance_secret: Some(ent_sealed),
                },
            ),
        )
        .expect("entitlement issue");
    let asset_sealed = cap
        .seal_issuance_secret(
            build_bb1_seal_issuance_secret_params(Bb1SealIssuanceSecretParamsOverrides::default()),
            build_bb1_seal_issuance_secret_payload(
                &asset_ps,
                &setup.master_scalar_alpha,
                Bb1SealIssuanceSecretPayloadOverrides,
            ),
        )
        .expect("asset seal");
    let asset_issued = cap
        .issue(
            build_bb1_issue_params(Bb1IssueParamsOverrides::default()),
            build_bb1_issue_payload(
                &asset_ps,
                &bound_asset,
                &coin_r,
                Bb1IssuePayloadOverrides {
                    issuance_secret: Some(asset_sealed),
                },
            ),
        )
        .expect("asset issue");

    // Act
    let mat_refusal_cases = [
        (
            "CD-08 entitlement grant scope refused",
            Bb1ReissuePurpose::HolderAssistedGrant,
            &bound_ent_a,
            &ent_issued_mat.point_a_g1,
            &coin_s,
            Bb1KemError::HolderAssistedGrantRefusedForScope {
                scope: IdentityScope::Entitlement,
            },
        ),
        (
            "wrong secret form on point_a_g1 refused",
            Bb1ReissuePurpose::SaleTransfer,
            &bound_ent_a,
            &coin_r,
            &coin_s,
            Bb1KemError::SecretFormMismatch {
                expected_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: BN254_G1_EVM_BYTES,
                },
                actual_form: SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: SCALAR_CANONICAL_BYTES,
                },
            },
        ),
        (
            "cross-entitlement reissue refused",
            Bb1ReissuePurpose::SaleTransfer,
            &bound_ent_b,
            &ent_issued_mat.point_a_g1,
            &coin_s,
            Bb1KemError::InvalidCredentialPairingEquation,
        ),
        (
            "degenerate coin s = -r yielding B' == O refused",
            Bb1ReissuePurpose::SaleTransfer,
            &bound_ent_a,
            &ent_issued_mat.point_a_g1,
            &degenerate_coin_s,
            Bb1KemError::DegenerateCredentialPoint {
                group: PairingGroupIdentifier::G2,
            },
        ),
    ];
    let mat_refusal_outcomes: Vec<_> = mat_refusal_cases
        .into_iter()
        .map(
            |(case_name, purpose, bound_ref, point_a, s_coin, expected_err)| {
                let actual = cap.reissue_material(
                    build_bb1_reissue_material_params(Bb1ReissueMaterialParamsOverrides {
                        parameter_set_form: Some(ent_form),
                        purpose: Some(purpose),
                    }),
                    build_bb1_reissue_material_payload(
                        &ent_ps,
                        bound_ref,
                        point_a,
                        &ent_issued_mat.point_b_g2,
                        s_coin,
                        Bb1ReissueMaterialPayloadOverrides,
                    ),
                );
                (case_name, actual, expected_err)
            },
        )
        .collect();
    let valid_reissue_mat = cap
        .reissue_material(
            build_bb1_reissue_material_params(Bb1ReissueMaterialParamsOverrides {
                parameter_set_form: Some(ent_form),
                purpose: Some(Bb1ReissuePurpose::SaleTransfer),
            }),
            build_bb1_reissue_material_payload(
                &ent_ps,
                &bound_ent_a,
                &ent_issued_mat.point_a_g1,
                &ent_issued_mat.point_b_g2,
                &coin_s,
                Bb1ReissueMaterialPayloadOverrides,
            ),
        )
        .expect("valid entitlement SaleTransfer reissue_material");

    let grant_scope_err = cap
        .reissue(
            build_bb1_reissue_params(Bb1ReissueParamsOverrides {
                parameter_set_form: Some(ent_form),
                purpose: Some(Bb1ReissuePurpose::HolderAssistedGrant),
            }),
            build_bb1_reissue_payload(
                &ent_ps,
                &bound_ent_a,
                &coin_s,
                Bb1ReissuePayloadOverrides {
                    credential: Some(ent_issued.credential),
                },
            ),
        )
        .expect_err("entitlement grant refused");
    let grant_scope_reason = grant_scope_err.reason().clone();
    let recovered_ent_cred = grant_scope_err.into_unconsumed_credential();

    let grant_wrapper_err = cap
        .reissue(
            build_bb1_reissue_params(Bb1ReissueParamsOverrides {
                parameter_set_form: Some(asset_form),
                purpose: Some(Bb1ReissuePurpose::HolderAssistedGrant),
            }),
            build_bb1_reissue_payload(
                &asset_ps,
                &bound_asset,
                &coin_s,
                Bb1ReissuePayloadOverrides {
                    credential: Some(recovered_ent_cred),
                },
            ),
        )
        .expect_err(
            "entitlement credential under asset parameter set fails admit_holder_assisted_grant",
        );
    let grant_wrapper_reason = grant_wrapper_err.reason().clone();
    let recovered_ent_cred_2 = grant_wrapper_err.into_unconsumed_credential();

    let pre_commit_err = cap
        .reissue(
            build_bb1_reissue_params(Bb1ReissueParamsOverrides {
                parameter_set_form: Some(ent_form),
                purpose: Some(Bb1ReissuePurpose::SaleTransfer),
            }),
            build_bb1_reissue_payload(
                &ent_ps,
                &bound_ent_a,
                &short_coin_s,
                Bb1ReissuePayloadOverrides {
                    credential: Some(recovered_ent_cred_2),
                },
            ),
        )
        .expect_err("short coin s refuses pre-commit");
    let pre_commit_reason = pre_commit_err.reason().clone();
    let recovered_ent_cred_3 = pre_commit_err.into_unconsumed_credential();

    let ent_reissued = cap
        .reissue(
            build_bb1_reissue_params(Bb1ReissueParamsOverrides {
                parameter_set_form: Some(ent_form),
                purpose: Some(Bb1ReissuePurpose::SaleTransfer),
            }),
            build_bb1_reissue_payload(
                &ent_ps,
                &bound_ent_a,
                &coin_s,
                Bb1ReissuePayloadOverrides {
                    credential: Some(recovered_ent_cred_3),
                },
            ),
        )
        .expect("recovered entitlement credential reissues under SaleTransfer");
    let asset_grant = cap
        .reissue(
            build_bb1_reissue_params(Bb1ReissueParamsOverrides {
                parameter_set_form: Some(asset_form),
                purpose: Some(Bb1ReissuePurpose::HolderAssistedGrant),
            }),
            build_bb1_reissue_payload(
                &asset_ps,
                &bound_asset,
                &coin_s,
                Bb1ReissuePayloadOverrides {
                    credential: Some(asset_issued.credential),
                },
            ),
        )
        .expect("asset HolderAssistedGrant succeeds");

    let decoded_ent_cred = ent_reissued
        .credential
        .decode_receipt(build_single_use_credential_product_receipt_params(
            SingleUseCredentialProductReceiptParamsOverrides {
                accepted_form: Some(CredentialProductFormDescriptor::BonehBoyenBn254Entitlement),
            },
        ))
        .expect("decode reissued credential");
    let multi_use_ent = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Entitlement),
        view: Some(decoded_ent_cred),
    });
    let wrong_digest_multi_use =
        build_credential_product(CredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Asset),
            view: Some(CredentialView::BonehBoyenBn254Asset(
                build_boneh_boyen_bn254_credential_material_view(
                    BonehBoyenBn254CredentialMaterialViewOverrides {
                        parameter_set_digest: Some(alt_ps_view.parameter_set_digest().clone()),
                        point_a_g1: Some(valid_reissue_mat.point_a_g1.clone()),
                        point_b_g2: Some(valid_reissue_mat.point_b_g2.clone()),
                    },
                ),
            )),
        });

    let check_refusal_cases = [
        (
            "raw point_a_g1 wrong secret form refused",
            Bb1CredentialRef::RawPoints {
                point_a_g1: &coin_r,
                point_b_g2: &valid_reissue_mat.point_b_g2,
            },
            Bb1KemError::SecretFormMismatch {
                expected_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: BN254_G1_EVM_BYTES,
                },
                actual_form: entropy_scalar_form,
            },
        ),
        (
            "multi-use digest mismatch refused",
            Bb1CredentialRef::MultiUse(&wrong_digest_multi_use),
            Bb1KemError::ParameterSetDigestMismatch,
        ),
    ];
    let check_refusal_outcomes: Vec<_> = check_refusal_cases
        .into_iter()
        .map(|(case_name, cred_ref, expected_err)| {
            let actual = cap.check_credential(
                build_bb1_check_credential_params(Bb1CheckCredentialParamsOverrides::default()),
                build_bb1_check_credential_payload(
                    &asset_ps,
                    &bound_asset,
                    cred_ref,
                    Bb1CheckCredentialPayloadOverrides,
                ),
            );
            (case_name, actual, expected_err)
        })
        .collect();
    let check_verdict_cases = [
        (
            "valid single-use entitlement credential",
            &bound_ent_a,
            Bb1CredentialRef::SingleUse(&ent_reissued.credential),
            true,
        ),
        (
            "cross-entitlement single-use credential",
            &bound_ent_b,
            Bb1CredentialRef::SingleUse(&ent_reissued.credential),
            false,
        ),
        (
            "valid multi-use entitlement credential",
            &bound_ent_a,
            Bb1CredentialRef::MultiUse(&multi_use_ent),
            true,
        ),
    ];
    let check_verdict_outcomes: Vec<_> = check_verdict_cases
        .into_iter()
        .map(|(case_name, bound_ref, cred_ref, expected_valid)| {
            let verdict = cap
                .check_credential(
                    build_bb1_check_credential_params(Bb1CheckCredentialParamsOverrides {
                        parameter_set_form: Some(
                            ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
                        ),
                    }),
                    build_bb1_check_credential_payload(
                        &ent_ps,
                        bound_ref,
                        cred_ref,
                        Bb1CheckCredentialPayloadOverrides,
                    ),
                )
                .expect("well-formed credential evaluates pairing verdict");
            (case_name, verdict.is_valid, expected_valid)
        })
        .collect();

    // Assert
    for (case_name, actual, expected_err) in mat_refusal_outcomes {
        assert_eq!(actual, Err(expected_err), "{case_name}");
    }
    assert_eq!(
        grant_scope_reason,
        Bb1KemError::HolderAssistedGrantRefusedForScope {
            scope: IdentityScope::Entitlement,
        }
    );
    assert_eq!(
        grant_wrapper_reason,
        Bb1KemError::CredentialForms(CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::EntitlementScope,
            }
        ))
    );
    assert_eq!(
        pre_commit_reason,
        Bb1KemError::InvalidSecretCoinByteLength {
            role: Bb1CoinRole::RerandomizationScalarS,
            actual_bytes: 8,
        }
    );
    assert_eq!(
        ent_reissued.commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        asset_grant.commit_receipt.commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert_eq!(
        asset_grant
            .reissue_witness
            .form_descriptor()
            .witness_origin(),
        WitnessOrigin::TransferReissue
    );
    for (case_name, actual, expected_err) in check_refusal_outcomes {
        assert_eq!(actual, Err(expected_err), "{case_name}");
    }
    for (case_name, actual_valid, expected_valid) in check_verdict_outcomes {
        assert_eq!(actual_valid, expected_valid, "{case_name}");
    }
} // reissue_and_check_credential_enforce_cd08_non_convertibility_and_pairing_verdicts
