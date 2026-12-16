//! Unit tests for `IBb1KemCapability::issue_material` and `issue`.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use pairing_capability::pairing_trait::{
    BN254_G1_EVM_BYTES, BN254_G2_EVM_BYTES, DecodeScalarParamsOverrides,
    DecodeScalarPayloadOverrides, EncodeSecretScalarParamsOverrides, GroupConstantParamsOverrides,
    GroupConstantPayloadOverrides, IPairingCapability, PairingGroupIdentifier,
    SCALAR_CANONICAL_BYTES, ScalarBinaryParamsOverrides, ScalarBinaryPayloadOverrides,
    ScalarInspectPayloadOverrides, ScalarInvertParamsOverrides, ScalarUnaryParamsOverrides,
    ScalarUnaryPayloadOverrides, ScalarZeroPolicy, build_decode_scalar_params,
    build_decode_scalar_payload, build_encode_secret_scalar_params, build_group_constant_params,
    build_group_constant_payload, build_scalar_binary_params, build_scalar_binary_payload,
    build_scalar_inspect_payload, build_scalar_invert_params, build_scalar_unary_params,
    build_scalar_unary_payload,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::credential_forms::{
    BonehBoyenBn254ParameterSetMaterialViewOverrides, CredentialForm, ParameterSetFormDescriptor,
    ParameterSetProductConstructorParamsOverrides, ParameterSetProductReceiptParamsOverrides,
    ParameterSetView, WitnessOrigin, arb_parameter_set_product_for_form,
    build_boneh_boyen_bn254_parameter_set_material_view, build_parameter_set_product,
    build_parameter_set_product_receipt_params,
};

use super::test_collaborators::TestCyclicPairingCapability;
use super::test_scalar_hasher::TestPolynomialScalarHasher;
use super::{
    Bb1BindIdentityParamsOverrides, Bb1BindIdentityPayloadOverrides, Bb1BoundIdentityOverrides,
    Bb1CoinRole, Bb1IdentityTarget, Bb1IssueMaterialParamsOverrides,
    Bb1IssueMaterialPayloadOverrides, Bb1IssueParamsOverrides, Bb1IssuePayloadOverrides,
    Bb1KemCapabilityConstructorParamsOverrides, Bb1KemError, Bb1PublicGeneratorsPayload,
    Bb1SealIssuanceSecretParamsOverrides, Bb1SealIssuanceSecretPayloadOverrides,
    Bb1SetupParamsOverrides, Bb1SetupPayloadOverrides, IBb1KemCapability,
    build_bb1_bind_identity_params, build_bb1_bind_identity_payload, build_bb1_bound_identity,
    build_bb1_issue_material_params, build_bb1_issue_material_payload, build_bb1_issue_params,
    build_bb1_issue_payload, build_bb1_kem_capability, build_bb1_seal_issuance_secret_params,
    build_bb1_seal_issuance_secret_payload, build_bb1_setup_params, build_bb1_setup_payload,
};

/// Covers: CR-08, BRANCH-ISSUE-MATERIAL-SLOT-OR-SECRET-REFUSAL, BRANCH-ISSUE-MATERIAL-DEGENERATE-CREDENTIAL-POINT, BRANCH-ISSUE-MATERIAL-VALID, BRANCH-ISSUE-PRE-COMMIT-REFUSAL-RECOVERED, BRANCH-ISSUE-COMMIT-AND-EMIT-VALID
/// Contract: issue_material and issue enforce slot, coin-width, and public-key guards, refuse degenerate identity credential points, recover unconsumed IssuanceSecretProduct on pre-commit digest mismatch, and commit under OutputEmission on valid issuance.
/// Arrange: valid BN254 setup, parameter sets with matching and mismatched digests, bound identity and mismatched/identity bound-identity overrides, wrong-alpha issuance secret wrapper, 12-byte short coin r, degenerate coin r = (-alpha) * F_I^{-1} mod order, and valid 32-byte coin r.
/// Act: invoke issue_material across form/target/identity-point/public-key/coin-width/degenerate/valid branches and invoke issue across pre-commit ParameterSetDigestMismatch (recovering issuance_secret) followed by valid commit and emission.
/// Assert: every refusal returns its exact Bb1KemError, valid issue_material wraps G1 and G2 points under DecryptedCredential, recovered issuance_secret equals the original sealed product, and subsequent valid issue emits OutputEmission receipt and MintIssuance witness.
#[test]
fn issue_material_and_issue_enforce_guards_reject_degenerate_points_and_recover_unconsumed_secret()
{
    // Arrange
    let pairing_helper = TestCyclicPairingCapability::healthy_bn254();
    let cap = build_bb1_kem_capability(
        TestCyclicPairingCapability::healthy_bn254(),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemCapabilityConstructorParamsOverrides::default(),
    );
    let coin_alpha = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x11; SCALAR_CANONICAL_BYTES]),
    });
    let coin_u0 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x12; SCALAR_CANONICAL_BYTES]),
    });
    let coin_u1 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x13; SCALAR_CANONICAL_BYTES]),
    });
    let coin_r = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x14; SCALAR_CANONICAL_BYTES]),
    });
    let short_coin_r = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 12,
        }),
        secret_bytes: Some(vec![0x34; 12]),
    });
    let wrong_alpha = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x01; SCALAR_CANONICAL_BYTES]),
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
    let g1_arr: [u8; BN254_G1_EVM_BYTES] = setup.g1_evm_bytes.clone().try_into().expect("64B");
    let u0_arr: [u8; BN254_G1_EVM_BYTES] = setup.u0_evm_bytes.clone().try_into().expect("64B");
    let u1_arr: [u8; BN254_G1_EVM_BYTES] = setup.u1_evm_bytes.clone().try_into().expect("64B");
    let g2_arr: [u8; BN254_G2_EVM_BYTES] = setup.g2_evm_bytes.clone().try_into().expect("128B");
    let hpub_arr: [u8; BN254_G2_EVM_BYTES] = setup.hpub_evm_bytes.clone().try_into().expect("128B");
    let ps = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
        view: Some(ParameterSetView::BonehBoyenBn254Asset(
            build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides {
                    g1: Some(g1_arr),
                    u0: Some(u0_arr),
                    u1: Some(u1_arr),
                    g2: Some(g2_arr),
                    hpub: Some(hpub_arr),
                    ..Default::default()
                },
            ),
        )),
    });
    let mut runner = TestRunner::deterministic();
    let alt_ps_sample =
        arb_parameter_set_product_for_form(ParameterSetFormDescriptor::BonehBoyenBn254Asset)
            .new_tree(&mut runner)
            .expect("strategy produces sample")
            .current();
    let alt_ps_view = alt_ps_sample
        .decode_receipt(build_parameter_set_product_receipt_params(
            ParameterSetProductReceiptParamsOverrides {
                accepted_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
            },
        ))
        .expect("sample parameter set decodes");
    let mismatched_digest_ps =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
            view: Some(ParameterSetView::BonehBoyenBn254Asset(
                build_boneh_boyen_bn254_parameter_set_material_view(
                    BonehBoyenBn254ParameterSetMaterialViewOverrides {
                        parameter_set_digest: Some(alt_ps_view.parameter_set_digest().clone()),
                        g1: Some(g1_arr),
                        u0: Some(u0_arr),
                        u1: Some(u1_arr),
                        g2: Some(g2_arr),
                        hpub: Some(hpub_arr),
                    },
                ),
            )),
        });
    let bound = cap
        .bind_identity(
            build_bb1_bind_identity_params(Bb1BindIdentityParamsOverrides::default()),
            build_bb1_bind_identity_payload(
                &ps,
                Bb1IdentityTarget::Asset {
                    asset_id_bytes: b"asset-issue-01",
                },
                Bb1BindIdentityPayloadOverrides,
            ),
        )
        .expect("bind_identity succeeds");

    let wrong_form_bound = build_bb1_bound_identity(
        &pairing_helper,
        Bb1BoundIdentityOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
            ..Default::default()
        },
    );
    let wrong_target_bound = build_bb1_bound_identity(
        &pairing_helper,
        Bb1BoundIdentityOverrides {
            identity_scalar_i: Some(bound.identity_scalar_i.clone()),
            ..Default::default()
        },
    );
    let identity_target_bound = build_bb1_bound_identity(
        &pairing_helper,
        Bb1BoundIdentityOverrides {
            target_point_f_i: Some(pairing_helper.g1_identity(
                build_group_constant_params(GroupConstantParamsOverrides),
                build_group_constant_payload(GroupConstantPayloadOverrides),
            )),
            ..Default::default()
        },
    );

    let alpha_scalar = pairing_helper
        .decode_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&[0x11; SCALAR_CANONICAL_BYTES]),
            }),
        )
        .expect("canonical alpha");
    let neg_alpha = pairing_helper.scalar_neg(
        build_scalar_unary_params(ScalarUnaryParamsOverrides),
        build_scalar_unary_payload(&alpha_scalar, ScalarUnaryPayloadOverrides),
    );
    let f_i_scalar = pairing_helper
        .decode_scalar(
            build_decode_scalar_params(DecodeScalarParamsOverrides {
                zero_policy: Some(ScalarZeroPolicy::Reject),
            }),
            build_decode_scalar_payload(DecodeScalarPayloadOverrides {
                bytes: Some(&bound.target_point_f_i.dlog),
            }),
        )
        .expect("nonzero F_I dlog");
    let inv_f_i = pairing_helper
        .scalar_invert(
            build_scalar_invert_params(ScalarInvertParamsOverrides),
            build_scalar_unary_payload(&f_i_scalar, ScalarUnaryPayloadOverrides),
        )
        .expect("invertible F_I dlog");
    let degenerate_r_scalar = pairing_helper.scalar_mul(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&neg_alpha, &inv_f_i, ScalarBinaryPayloadOverrides),
    );
    let degenerate_coin_r = pairing_helper
        .encode_secret_scalar(
            build_encode_secret_scalar_params(EncodeSecretScalarParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: SCALAR_CANONICAL_BYTES,
                }),
            }),
            build_scalar_inspect_payload(&degenerate_r_scalar, ScalarInspectPayloadOverrides),
        )
        .expect("encoded degenerate coin r");
    let sealed_secret = cap
        .seal_issuance_secret(
            build_bb1_seal_issuance_secret_params(Bb1SealIssuanceSecretParamsOverrides::default()),
            build_bb1_seal_issuance_secret_payload(
                &ps,
                &setup.master_scalar_alpha,
                Bb1SealIssuanceSecretPayloadOverrides,
            ),
        )
        .expect("seal_issuance_secret succeeds");
    let expected_unconsumed = cap
        .seal_issuance_secret(
            build_bb1_seal_issuance_secret_params(Bb1SealIssuanceSecretParamsOverrides::default()),
            build_bb1_seal_issuance_secret_payload(
                &ps,
                &setup.master_scalar_alpha,
                Bb1SealIssuanceSecretPayloadOverrides,
            ),
        )
        .expect("reference sealed issuance secret succeeds");

    // Act
    let refusal_cases = [
        (
            "bound_identity form disagreement refused",
            &wrong_form_bound,
            &setup.master_scalar_alpha,
            &coin_r,
            Bb1KemError::CredentialFormDisagreement {
                expected_form: CredentialForm::BonehBoyenBn254Asset,
                actual_form: CredentialForm::BonehBoyenBn254Entitlement,
            },
        ),
        (
            "bound_identity target point mismatch refused",
            &wrong_target_bound,
            &setup.master_scalar_alpha,
            &coin_r,
            Bb1KemError::BoundIdentityTargetPointMismatch,
        ),
        (
            "identity target point refused",
            &identity_target_bound,
            &setup.master_scalar_alpha,
            &coin_r,
            Bb1KemError::IdentityTargetPointIsIdentity,
        ),
        (
            "issuance secret public-key mismatch refused",
            &bound,
            &wrong_alpha,
            &coin_r,
            Bb1KemError::IssuanceSecretPublicKeyMismatch,
        ),
        (
            "12B issuance coin r refused",
            &bound,
            &setup.master_scalar_alpha,
            &short_coin_r,
            Bb1KemError::InvalidSecretCoinByteLength {
                role: Bb1CoinRole::IssuanceScalarR,
                actual_bytes: 12,
            },
        ),
        (
            "degenerate coin r yielding A == O refused",
            &bound,
            &setup.master_scalar_alpha,
            &degenerate_coin_r,
            Bb1KemError::DegenerateCredentialPoint {
                group: PairingGroupIdentifier::G1,
            },
        ),
    ];
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, target_bound, alpha, r_coin, expected_err)| {
            let actual = cap.issue_material(
                build_bb1_issue_material_params(Bb1IssueMaterialParamsOverrides::default()),
                build_bb1_issue_material_payload(
                    &ps,
                    target_bound,
                    alpha,
                    r_coin,
                    Bb1IssueMaterialPayloadOverrides,
                ),
            );
            (case_name, actual, expected_err)
        })
        .collect();
    let valid_material = cap
        .issue_material(
            build_bb1_issue_material_params(Bb1IssueMaterialParamsOverrides::default()),
            build_bb1_issue_material_payload(
                &ps,
                &bound,
                &setup.master_scalar_alpha,
                &coin_r,
                Bb1IssueMaterialPayloadOverrides,
            ),
        )
        .expect("valid issue_material succeeds");

    let mismatched_digest_issue = cap
        .issue(
            build_bb1_issue_params(Bb1IssueParamsOverrides::default()),
            build_bb1_issue_payload(
                &mismatched_digest_ps,
                &bound,
                &coin_r,
                Bb1IssuePayloadOverrides {
                    issuance_secret: Some(sealed_secret),
                },
            ),
        )
        .expect_err("parameter_set_digest mismatch refuses before committing issuance_secret");
    let refusal_reason = mismatched_digest_issue.reason().clone();
    let recovered_secret = mismatched_digest_issue.into_unconsumed_issuance_secret();
    let recovered_matches_expected = recovered_secret == expected_unconsumed;

    let issued = cap
        .issue(
            build_bb1_issue_params(Bb1IssueParamsOverrides::default()),
            build_bb1_issue_payload(
                &ps,
                &bound,
                &coin_r,
                Bb1IssuePayloadOverrides {
                    issuance_secret: Some(recovered_secret),
                },
            ),
        )
        .expect("recovered issuance_secret commits cleanly on valid retry");

    // Assert
    for (case_name, actual, expected_err) in refusal_outcomes {
        assert_eq!(actual, Err(expected_err), "{case_name}");
    }
    assert_eq!(
        valid_material.point_a_g1.form_descriptor(),
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: BN254_G1_EVM_BYTES,
        }
    );
    assert_eq!(
        valid_material.point_b_g2.form_descriptor(),
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: BN254_G2_EVM_BYTES,
        }
    );
    assert_eq!(refusal_reason, Bb1KemError::ParameterSetDigestMismatch);
    assert!(recovered_matches_expected);
    assert_eq!(
        issued.commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        issued.reissue_witness.form_descriptor().witness_origin(),
        WitnessOrigin::MintIssuance
    );
} // issue_material_and_issue_enforce_guards_reject_degenerate_points_and_recover_unconsumed_secret
