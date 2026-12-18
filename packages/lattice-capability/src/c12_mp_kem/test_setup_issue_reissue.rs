//! Unit tests for [`super::C12MpKemEngine`] construction, `setup` (`ErasedRzLinearHint` & `PlantedBezoutHint`),
//! `reconstruct_a_head`, and `check_credential`.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial, SingleUsePayloadKind,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use protocol_products::credential_forms::CredentialForm;

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, MAX_SAMPLER_SEED_BYTE_LENGTH,
    MIN_SAMPLER_SEED_BYTE_LENGTH, build_discrete_gaussian_engine,
};
use crate::mp12_trapdoor::{
    IMp12TrapdoorCapability, Mp12HintColumnKind, Mp12TrapdoorEngineConstructorParamsOverrides,
    VerifyHintKernelRelationParams, VerifyHintKernelRelationPayload, VerifyTrapdoorRelationParams,
    VerifyTrapdoorRelationPayload, build_mp12_trapdoor_engine,
};
use crate::ntt_ring::{LatticeRingEngineConstructorParamsOverrides, build_lattice_ring_engine};

use super::{
    C12MpCredentialConstructorParamsOverrides, C12MpInvariantBoundsConstructorParamsOverrides,
    C12MpKemEngineConstructorParamsOverrides, C12MpKemError,
    C12MpParameterDescriptorConstructorParamsOverrides,
    C12MpSingleUseCoinErrorConstructorParamsOverrides, CheckCredentialParamsOverrides,
    CheckCredentialPayloadOverrides, IC12MpKemCapability, MAX_CAPSULE_CONTEXT_BYTE_LENGTH,
    ReconstructAHeadParamsOverrides, ReconstructAHeadPayloadOverrides, SetupC12MpParamsOverrides,
    SetupC12MpPayloadOverrides, build_c12_mp_credential, build_c12_mp_invariant_bounds,
    build_c12_mp_kem_engine, build_c12_mp_parameter_descriptor, build_c12_mp_public_parameters,
    build_c12_mp_single_use_coin_error, build_check_credential_params,
    build_check_credential_payload, build_reconstruct_a_head_params,
    build_reconstruct_a_head_payload, build_setup_c12_mp_params, build_setup_c12_mp_payload,
};

/// Covers: CR-08, E93, E94, BRANCH-ENGINE-NEW, BRANCH-SETUP-COIN-OR-BOUNDS-REFUSAL-RECOVERED, BRANCH-SETUP-ERASED-RZ-SUCCESS-COMMITTED, BRANCH-SETUP-PLANTED-BEZOUT-SUCCESS-COMMITTED
/// Contract: C12MpKemEngine::setup commits secret coins to produce verified HNF trapdoors and R_Z-erased or Planted-Bezout kernel hints, and recovers setup_coin unconsumed on non-secret coin, bad seed length, or bad domain/context framing.
/// Arrange: C12MpKemEngine, compact E93 (ErasedRzLinearHint) and E94 (PlantedBezoutHint) descriptors, plus a Public single-use coin, a 16-byte short secret coin, an empty domain_tag, and an oversized transcript_context.
/// Act: invoke setup across valid E93 and E94 descriptors and all 4 pre-effect refusal inputs.
/// Assert: both setup outputs carry their expected hint kinds, satisfy verify_trapdoor_relation and verify_hint_kernel_relation, and emit OutputEmission receipts, while all 4 refusals match whole expected C12MpSingleUseCoinError values and recover setup_coin intact.
#[test]
fn engine_new_and_setup_commit_erased_rz_and_planted_bezout_and_recover_coin_on_refusal() {
    // Arrange
    let ring = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let gaussian = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let trapdoor_verifier = build_mp12_trapdoor_engine(
        ring,
        gaussian,
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let engine = build_c12_mp_kem_engine(
        ring,
        gaussian,
        trapdoor_verifier,
        C12MpKemEngineConstructorParamsOverrides::default(),
    );
    let e93_desc = super::mock_kem_ops::build_compact_e93_cat3_descriptor();
    let e94_desc = super::mock_kem_ops::build_compact_e94_cat3_descriptor();
    let expected_default_setup_coin = super::mock::build_default_secret_coin(0x31);

    let pub_coin =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_pub_coin =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let short_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 16,
    };
    let short_coin = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: short_secret_form,
        }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(short_secret_form),
                secret_bytes: Some(vec![0x55_u8; 16]),
            },
        ))),
    });
    let expected_short_coin =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: short_secret_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(short_secret_form),
                    secret_bytes: Some(vec![0x55_u8; 16]),
                },
            ))),
        });
    let oversized_ctx = vec![0xAA_u8; MAX_CAPSULE_CONTEXT_BYTE_LENGTH + 1];

    // Act
    let out_e93 = engine
        .setup(
            build_setup_c12_mp_params(SetupC12MpParamsOverrides {
                descriptor: Some(e93_desc.clone()),
            }),
            build_setup_c12_mp_payload(SetupC12MpPayloadOverrides::default()),
        )
        .expect("E93 setup succeeds");
    let out_e94 = engine
        .setup(
            build_setup_c12_mp_params(SetupC12MpParamsOverrides {
                descriptor: Some(e94_desc.clone()),
            }),
            build_setup_c12_mp_payload(SetupC12MpPayloadOverrides::default()),
        )
        .expect("E94 setup succeeds");

    let err_pub = engine
        .setup(
            build_setup_c12_mp_params(SetupC12MpParamsOverrides::default()),
            build_setup_c12_mp_payload(SetupC12MpPayloadOverrides {
                setup_coin: Some(pub_coin),
                ..SetupC12MpPayloadOverrides::default()
            }),
        )
        .expect_err("public setup coin must be refused");
    let err_short = engine
        .setup(
            build_setup_c12_mp_params(SetupC12MpParamsOverrides::default()),
            build_setup_c12_mp_payload(SetupC12MpPayloadOverrides {
                setup_coin: Some(short_coin),
                ..SetupC12MpPayloadOverrides::default()
            }),
        )
        .expect_err("short setup coin must be refused");
    let err_empty_tag = engine
        .setup(
            build_setup_c12_mp_params(SetupC12MpParamsOverrides::default()),
            build_setup_c12_mp_payload(SetupC12MpPayloadOverrides {
                domain_tag: Some(b""),
                ..SetupC12MpPayloadOverrides::default()
            }),
        )
        .expect_err("empty domain_tag must be refused");
    let err_big_ctx = engine
        .setup(
            build_setup_c12_mp_params(SetupC12MpParamsOverrides::default()),
            build_setup_c12_mp_payload(SetupC12MpPayloadOverrides {
                transcript_context: Some(&oversized_ctx),
                ..SetupC12MpPayloadOverrides::default()
            }),
        )
        .expect_err("oversized context must be refused");

    // Assert
    assert_eq!(
        out_e93.public_parameters.public_hint().kind(),
        Mp12HintColumnKind::ErasedRzLinearHint
    );
    assert_eq!(
        out_e94.public_parameters.public_hint().kind(),
        Mp12HintColumnKind::PlantedBezoutHint
    );
    assert_eq!(
        out_e93.commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        out_e94.commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        trapdoor_verifier
            .verify_trapdoor_relation(
                VerifyTrapdoorRelationParams,
                VerifyTrapdoorRelationPayload {
                    parity_matrix: out_e93.public_parameters.parity_matrix(),
                    trapdoor: out_e93.issuance_secret.trapdoor(),
                    transcript_context: b"",
                },
            )
            .expect("E93 trapdoor relation valid")
            .verified_columns,
        e93_desc.gadget_descriptor().gadget_columns()
    );
    assert_eq!(
        trapdoor_verifier
            .verify_hint_kernel_relation(
                VerifyHintKernelRelationParams,
                VerifyHintKernelRelationPayload {
                    parity_matrix: out_e93.public_parameters.parity_matrix(),
                    hint_bundle: out_e93.public_parameters.public_hint().as_hint_bundle_ref(),
                },
            )
            .expect("E93 hint kernel relation valid")
            .verified_rows,
        e93_desc.gadget_descriptor().module_rank()
    );
    assert_eq!(
        trapdoor_verifier
            .verify_trapdoor_relation(
                VerifyTrapdoorRelationParams,
                VerifyTrapdoorRelationPayload {
                    parity_matrix: out_e94.public_parameters.parity_matrix(),
                    trapdoor: out_e94.issuance_secret.trapdoor(),
                    transcript_context: b"",
                },
            )
            .expect("E94 trapdoor relation valid")
            .verified_columns,
        e94_desc.gadget_descriptor().gadget_columns()
    );
    assert_eq!(
        trapdoor_verifier
            .verify_hint_kernel_relation(
                VerifyHintKernelRelationParams,
                VerifyHintKernelRelationPayload {
                    parity_matrix: out_e94.public_parameters.parity_matrix(),
                    hint_bundle: out_e94.public_parameters.public_hint().as_hint_bundle_ref(),
                },
            )
            .expect("E94 hint kernel relation valid")
            .verified_rows,
        e94_desc.gadget_descriptor().module_rank()
    );
    assert_eq!(
        err_pub,
        build_c12_mp_single_use_coin_error(C12MpSingleUseCoinErrorConstructorParamsOverrides {
            reason: Some(C12MpKemError::SingleUseCoinNotSecret {
                actual_kind: SingleUsePayloadKind::Public,
            }),
            unconsumed_coin: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides::default(),
            )),
        })
    );
    assert_eq!(err_pub.into_unconsumed_coin(), expected_pub_coin);
    assert_eq!(
        err_short,
        build_c12_mp_single_use_coin_error(C12MpSingleUseCoinErrorConstructorParamsOverrides {
            reason: Some(C12MpKemError::SeedByteLengthOutOfBounds {
                min_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
                max_byte_length: MAX_SAMPLER_SEED_BYTE_LENGTH,
                actual_byte_length: 16,
            }),
            unconsumed_coin: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: short_secret_form,
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(short_secret_form),
                            secret_bytes: Some(vec![0x55_u8; 16]),
                        },
                    ))),
                },
            )),
        })
    );
    assert_eq!(err_short.into_unconsumed_coin(), expected_short_coin);
    assert_eq!(
        err_empty_tag,
        build_c12_mp_single_use_coin_error(C12MpSingleUseCoinErrorConstructorParamsOverrides {
            reason: Some(C12MpKemError::EmptyDomainTag),
            unconsumed_coin: Some(super::mock::build_default_secret_coin(0x31)),
        })
    );
    assert_eq!(
        err_empty_tag.into_unconsumed_coin(),
        expected_default_setup_coin
    );
    assert_eq!(
        err_big_ctx,
        build_c12_mp_single_use_coin_error(C12MpSingleUseCoinErrorConstructorParamsOverrides {
            reason: Some(C12MpKemError::ContextExceedsMaximum {
                max_byte_length: MAX_CAPSULE_CONTEXT_BYTE_LENGTH,
                actual_byte_length: MAX_CAPSULE_CONTEXT_BYTE_LENGTH + 1,
            }),
            unconsumed_coin: Some(super::mock::build_default_secret_coin(0x31)),
        })
    );
    assert_eq!(
        err_big_ctx.into_unconsumed_coin(),
        expected_default_setup_coin
    );
} // engine_new_and_setup_commit_erased_rz_and_planted_bezout_and_recover_coin_on_refusal

/// Covers: CR-08, E93, R09, BRANCH-RECONSTRUCT-AHEAD-DESCRIPTOR-OR-BOUND-REFUSAL, BRANCH-RECONSTRUCT-AHEAD-SUCCESS, BRANCH-CHECK-CREDENTIAL-SYNDROME-OR-NORM-REFUSAL, BRANCH-CHECK-CREDENTIAL-VALID
/// Contract: reconstruct_a_head and check_credential deterministically recover a_head = (u - A_{rest} * e_{rest}) mod^+- p and verify A * e == u (mod p) and norm/invariant ceilings, rejecting descriptor mismatches, excessive a_head_linf, credential L_2, or invariant L_2 norms.
/// Arrange: valid built public parameters and credential, mismatched Cat5 credential, and tightened invariant-bound descriptors failing max_a_head_linf, max_credential_l2_squared, and max_b1_l2_squared.
/// Act: invoke reconstruct_a_head and check_credential across valid and each tightened/mismatched arrangement.
/// Assert: valid credential passes both calls with identical C12MpReconstructedCredential, and each refusal returns exact ParameterDescriptorMismatch, AHeadInfinityBoundExceeded, CredentialNormBoundExceeded, or InvariantNormBoundExceeded.
#[test]
fn reconstruct_a_head_and_check_credential_verify_syndrome_and_reject_bound_violations() {
    // Arrange
    let ring = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let gaussian = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let trapdoor = build_mp12_trapdoor_engine(
        ring,
        gaussian,
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let engine = build_c12_mp_kem_engine(
        ring,
        gaussian,
        trapdoor,
        C12MpKemEngineConstructorParamsOverrides::default(),
    );
    let pp = build_c12_mp_public_parameters(
        super::C12MpPublicParametersConstructorParamsOverrides::default(),
    );
    let cred = build_c12_mp_credential(C12MpCredentialConstructorParamsOverrides::default());
    let cat5_desc =
        super::mock_kem_ops::build_compact_cat5_descriptor(CredentialForm::C12MpCat5Asset);
    let cat5_cred = build_c12_mp_credential(C12MpCredentialConstructorParamsOverrides {
        descriptor: Some(cat5_desc),
        e_rest: None,
    });

    let tight_ahead_inv =
        build_c12_mp_invariant_bounds(C12MpInvariantBoundsConstructorParamsOverrides {
            max_a_head_linf: Some(1),
            ..C12MpInvariantBoundsConstructorParamsOverrides::default()
        });
    let tight_ahead_desc =
        build_c12_mp_parameter_descriptor(C12MpParameterDescriptorConstructorParamsOverrides {
            invariant_bounds: Some(tight_ahead_inv),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        });
    let tight_ahead_pp =
        build_c12_mp_public_parameters(super::C12MpPublicParametersConstructorParamsOverrides {
            descriptor: Some(tight_ahead_desc.clone()),
            parity_matrix: Some(pp.parity_matrix().clone()),
            public_hint: Some(pp.public_hint().clone()),
            target_syndrome_u: Some(pp.target_syndrome_u().to_vec()),
            packed_components: Some(pp.packed_components().clone()),
        });
    let tight_ahead_cred = build_c12_mp_credential(C12MpCredentialConstructorParamsOverrides {
        descriptor: Some(tight_ahead_desc),
        e_rest: Some(cred.e_rest().to_vec()),
    });

    let valid_recon = engine
        .reconstruct_a_head(
            build_reconstruct_a_head_params(ReconstructAHeadParamsOverrides),
            build_reconstruct_a_head_payload(&pp, &cred, ReconstructAHeadPayloadOverrides),
        )
        .expect("valid reconstruct_a_head succeeds")
        .reconstructed;

    let tight_b1_inv =
        build_c12_mp_invariant_bounds(C12MpInvariantBoundsConstructorParamsOverrides {
            max_b1_l2_squared: Some(1),
            ..C12MpInvariantBoundsConstructorParamsOverrides::default()
        });
    let tight_b1_desc =
        build_c12_mp_parameter_descriptor(C12MpParameterDescriptorConstructorParamsOverrides {
            invariant_bounds: Some(tight_b1_inv),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        });
    let tight_b1_pp =
        build_c12_mp_public_parameters(super::C12MpPublicParametersConstructorParamsOverrides {
            descriptor: Some(tight_b1_desc.clone()),
            parity_matrix: Some(pp.parity_matrix().clone()),
            public_hint: Some(pp.public_hint().clone()),
            target_syndrome_u: Some(pp.target_syndrome_u().to_vec()),
            packed_components: Some(pp.packed_components().clone()),
        });
    let tight_b1_cred = build_c12_mp_credential(C12MpCredentialConstructorParamsOverrides {
        descriptor: Some(tight_b1_desc),
        e_rest: Some(cred.e_rest().to_vec()),
    });

    let tight_cred_l2_inv =
        build_c12_mp_invariant_bounds(C12MpInvariantBoundsConstructorParamsOverrides {
            max_credential_linf: Some(2_097_152),
            max_credential_l2_squared: Some(1),
            ..C12MpInvariantBoundsConstructorParamsOverrides::default()
        });
    let tight_cred_l2_desc =
        build_c12_mp_parameter_descriptor(C12MpParameterDescriptorConstructorParamsOverrides {
            invariant_bounds: Some(tight_cred_l2_inv),
            ..C12MpParameterDescriptorConstructorParamsOverrides::default()
        });
    let tight_cred_l2_pp =
        build_c12_mp_public_parameters(super::C12MpPublicParametersConstructorParamsOverrides {
            descriptor: Some(tight_cred_l2_desc.clone()),
            parity_matrix: Some(pp.parity_matrix().clone()),
            public_hint: Some(pp.public_hint().clone()),
            target_syndrome_u: Some(pp.target_syndrome_u().to_vec()),
            packed_components: Some(pp.packed_components().clone()),
        });
    let tight_cred_l2_cred = build_c12_mp_credential(C12MpCredentialConstructorParamsOverrides {
        descriptor: Some(tight_cred_l2_desc),
        e_rest: Some(cred.e_rest().to_vec()),
    });

    // Act
    let checked = engine
        .check_credential(
            build_check_credential_params(CheckCredentialParamsOverrides),
            build_check_credential_payload(&pp, &cred, CheckCredentialPayloadOverrides),
        )
        .expect("valid check_credential succeeds");
    let err_mismatch = engine.reconstruct_a_head(
        build_reconstruct_a_head_params(ReconstructAHeadParamsOverrides),
        build_reconstruct_a_head_payload(&pp, &cat5_cred, ReconstructAHeadPayloadOverrides),
    );
    let err_ahead = engine.reconstruct_a_head(
        build_reconstruct_a_head_params(ReconstructAHeadParamsOverrides),
        build_reconstruct_a_head_payload(
            &tight_ahead_pp,
            &tight_ahead_cred,
            ReconstructAHeadPayloadOverrides,
        ),
    );
    let err_inv = engine.check_credential(
        build_check_credential_params(CheckCredentialParamsOverrides),
        build_check_credential_payload(
            &tight_b1_pp,
            &tight_b1_cred,
            CheckCredentialPayloadOverrides,
        ),
    );
    let err_cred_norm = engine.check_credential(
        build_check_credential_params(CheckCredentialParamsOverrides),
        build_check_credential_payload(
            &tight_cred_l2_pp,
            &tight_cred_l2_cred,
            CheckCredentialPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(checked.reconstructed, valid_recon);
    assert_eq!(
        err_mismatch,
        Err(C12MpKemError::ParameterDescriptorMismatch)
    );
    assert_eq!(
        err_ahead,
        Err(C12MpKemError::AHeadInfinityBoundExceeded { max_a_head_linf: 1 })
    );
    assert_eq!(
        err_inv,
        Err(C12MpKemError::InvariantNormBoundExceeded {
            hint_kind: Mp12HintColumnKind::ErasedRzLinearHint,
        })
    );
    assert_eq!(
        err_cred_norm,
        Err(C12MpKemError::CredentialNormBoundExceeded {
            max_linf: 2_097_152,
            max_l2_squared: 1,
        })
    );
} // reconstruct_a_head_and_check_credential_verify_syndrome_and_reject_bound_violations
