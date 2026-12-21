//! Unit tests proving `prepare_public_parameters`, `prepare_delivery_statement` (capability and inherent
//! entry points), and `extract_delivery_witness` across pure-PQ (`Mint`, `Resale`, `Grant`, `Replacement`),
//! `Alternative D` conjunctive statements, `ErasedRzLinear` and `PlantedBezoutOrthogonal` hint relations,
//! and fail-closed boundary refusals for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::credential_forms::{
    C12MpParameterSetMaterialView, ParameterSetFormDescriptor, ParameterSetProduct,
    ParameterSetProductConstructorParams, ParameterSetView,
};
use protocol_products::delivery_statements::{
    ChainedSchnorrMintStatementViewOverrides, DeliveryPurpose,
    DeliveryStatementCommonContextOverrides, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementFormDescriptor, DeliveryStatementView, UnchainedLnp22StatementViewOverrides,
    VerifierForm, build_chained_schnorr_mint_statement_view,
    build_delivery_statement_common_context, build_delivery_statement_product,
    build_unchained_lnp22_statement_view,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestFormDescriptor, ParameterSetDigestView, build_parameter_set_digest,
};

use crate::ntt_ring::{LatticeRingEngine, LatticeRingEngineConstructorParams};

use super::mock_seeded::{Lnp22VeSeededDeliverySetupBundle, build_seeded_delivery_setup};
use super::{
    DEFAULT_LNP22_VE_TEST_SEED, ExtractDeliveryWitnessParams, ExtractDeliveryWitnessPayload,
    ILnp22VeProverCapability, Lnp22VeHintInvariantKind, Lnp22VeParameterPreset,
    Lnp22VeParameterSet, Lnp22VeProverError, Lnp22VePublicParameters,
    Lnp22VeSeededDeliveryFixtureParams, Lnp22VeWitnessSource, PrepareDeliveryStatementParams,
    PrepareDeliveryStatementPayload, PreparePublicParametersParams, PreparePublicParametersPayload,
    PrepareStatementWithRingDeps, build_default_lnp22_ve_prover_engine,
};

/// Covers: CD-01, CD-02, CR-09, BRANCH-PREPARE-PUBLIC-PARAMETERS-SUCCESS, BRANCH-PREPARE-PUBLIC-PARAMETERS-REFUSAL
/// Contract: prepare_public_parameters deterministically slices A_rest = A[:, m..] and derives Lnp22VePublicParameters across ErasedRzLinear, PlantedBezoutOrthogonal, and Alternative D, refusing parameter-set mismatches and digest discrepancies.
/// Arrange: seeded Cat3 ErasedRzLinear, Cat3 PlantedBezoutOrthogonal, and Cat5 Alternative D fixtures plus mismatched Cat5 parameter set and tampered ParameterSetProduct digest.
/// Act: invoke prepare_public_parameters on valid fixtures (with and without ParameterSetProduct) and on mismatched parameter set / tampered digest inputs.
/// Assert: valid preparations match fixture public_parameters identically, Cat5 parameter set against Cat3 C12-MP returns ParameterSetMismatch, and tampered product digest returns ParameterSetDigestMismatch.
#[test]
fn prepare_public_parameters_derives_deterministic_abdlop_matrix_and_refuses_mismatches() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let cat3_fix = build_seeded_delivery_setup(
        Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        },
        false,
    )
    .setup;
    let bezout_fix = build_seeded_delivery_setup(
        Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Resale,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        },
        true,
    )
    .setup;
    let alt_d_fix = build_seeded_delivery_setup(
        Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat5RegimeB,
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
            purpose: DeliveryPurpose::Resale,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        },
        false,
    )
    .setup;
    let cat5_ps = Lnp22VeParameterSet::from_preset(Lnp22VeParameterPreset::SubgaussianCat5RegimeB)
        .expect("Cat5 preset valid");

    let wrong_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        view: Some(ParameterSetDigestView {
            bytes: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    });
    let packed = cat3_fix.c12_public_parameters.packed_components();
    let bad_ps_product = ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
        form_descriptor: ParameterSetFormDescriptor::C12MpCat3Asset,
        view: ParameterSetView::C12MpCat3Asset(C12MpParameterSetMaterialView {
            parameter_set_digest: wrong_digest,
            matrix_a_bytes: packed.matrix_a_bytes.clone(),
            target_syndrome_u_bytes: packed.target_syndrome_u_bytes.clone(),
            public_hint_z_pub_bytes: packed.public_hint_z_pub_bytes.clone(),
        }),
    })
    .expect("bad digest ParameterSetProduct structurally valid");

    // Act
    let pp_no_prod = engine
        .prepare_public_parameters(
            PreparePublicParametersParams {
                parameters: cat3_fix.parameter_set.clone(),
            },
            PreparePublicParametersPayload {
                c12_public_parameters: &cat3_fix.c12_public_parameters,
                parameter_set_product: None,
            },
        )
        .expect("prepare without product succeeds")
        .public_parameters;
    let pp_bezout = engine
        .prepare_public_parameters(
            PreparePublicParametersParams {
                parameters: bezout_fix.parameter_set.clone(),
            },
            PreparePublicParametersPayload {
                c12_public_parameters: &bezout_fix.c12_public_parameters,
                parameter_set_product: Some(&bezout_fix.parameter_set_product),
            },
        )
        .expect("PlantedBezout prepare succeeds")
        .public_parameters;
    let pp_alt_d = engine
        .prepare_public_parameters(
            PreparePublicParametersParams {
                parameters: alt_d_fix.parameter_set.clone(),
            },
            PreparePublicParametersPayload {
                c12_public_parameters: &alt_d_fix.c12_public_parameters,
                parameter_set_product: Some(&alt_d_fix.parameter_set_product),
            },
        )
        .expect("AltD prepare succeeds")
        .public_parameters;
    let err_ring_mismatch = engine.prepare_public_parameters(
        PreparePublicParametersParams {
            parameters: cat5_ps,
        },
        PreparePublicParametersPayload {
            c12_public_parameters: &cat3_fix.c12_public_parameters,
            parameter_set_product: None,
        },
    );
    let err_hint_mismatch = engine.prepare_public_parameters(
        PreparePublicParametersParams {
            parameters: cat3_fix.parameter_set.clone(),
        },
        PreparePublicParametersPayload {
            c12_public_parameters: &bezout_fix.c12_public_parameters,
            parameter_set_product: None,
        },
    );
    let err_digest_mismatch = engine.prepare_public_parameters(
        PreparePublicParametersParams {
            parameters: cat3_fix.parameter_set,
        },
        PreparePublicParametersPayload {
            c12_public_parameters: &cat3_fix.c12_public_parameters,
            parameter_set_product: Some(&bad_ps_product),
        },
    );

    // Assert
    assert_eq!(pp_no_prod, cat3_fix.public_parameters);
    assert_eq!(
        pp_bezout.public_hint_relation().kind(),
        Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal
    );
    assert_eq!(pp_alt_d, alt_d_fix.public_parameters);
    assert_eq!(
        err_ring_mismatch,
        Err(Lnp22VeProverError::ParameterSetMismatch)
    );
    assert_eq!(
        err_hint_mismatch,
        Err(Lnp22VeProverError::HintInvariantKindMismatch {
            expected_kind: Lnp22VeHintInvariantKind::ErasedRzLinear,
            actual_kind: Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal,
        })
    );
    assert_eq!(
        err_digest_mismatch,
        Err(Lnp22VeProverError::ParameterSetDigestMismatch)
    );
} // prepare_public_parameters_derives_deterministic_abdlop_matrix_and_refuses_mismatches

/// Covers: CD-01, CD-02, CR-09, BRANCH-PREPARE-STATEMENT-SUCCESS, BRANCH-PREPARE-STATEMENT-FORM-OR-RECEIPT-REFUSAL
/// Contract: prepare_delivery_statement and Lnp22VePublicParameters::prepare_delivery_statement produce identical Lnp22VePreparedStatement across UnchainedLnp22 and Alternative D forms and refuse ChainedSchnorr, parameter mismatches, and digest mismatches.
/// Arrange: seeded Cat3 Grant and Cat5 Alternative D Transfer fixtures, standalone LatticeRingEngine, ChainedSchnorr statement product, and mismatched parameter_set_digest statement product.
/// Act: prepare statements via both capability and inherent entry points, then pass ChainedSchnorr, mismatched parameter set, and wrong parameter_set_digest statements.
/// Assert: capability and inherent entry points agree byte-for-byte, Alternative D carries Some(shared_t3_context_digest), ChainedSchnorr returns UnsupportedVerifierForm, wrong parameter set returns ParameterSetMismatch, and wrong digest returns ParameterSetDigestMismatch.
#[test]
fn prepare_delivery_statement_agrees_across_entry_points_and_refuses_non_lattice_or_mismatched_statements()
 {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let ring = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let cat3_grant = build_seeded_delivery_setup(
        Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Grant,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        },
        false,
    )
    .setup;
    let alt_d_transfer = build_seeded_delivery_setup(
        Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat5RegimeB,
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
            purpose: DeliveryPurpose::Resale,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        },
        false,
    )
    .setup;
    let cat5_ps = Lnp22VeParameterSet::from_preset(Lnp22VeParameterPreset::SubgaussianCat5RegimeB)
        .expect("Cat5 preset valid");

    let schnorr_stmt =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: Some(DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides::default(),
                ),
            )),
        });
    let bad_common =
        build_delivery_statement_common_context(DeliveryStatementCommonContextOverrides {
            purpose: Some(DeliveryPurpose::Mint),
            parameter_set_digest: Some(build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides {
                    form_descriptor: Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
                    view: Some(ParameterSetDigestView {
                        bytes: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
                    }),
                },
            )),
            ..DeliveryStatementCommonContextOverrides::default()
        });
    let bad_digest_stmt =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset),
            view: Some(DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(
                build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
                    verifier_form: Some(VerifierForm::Lnp22VeCat3RegimeB),
                    common: Some(bad_common),
                    ..UnchainedLnp22StatementViewOverrides::default()
                }),
            )),
        });

    // Act
    let st_cap = engine
        .prepare_delivery_statement(
            PrepareDeliveryStatementParams {
                parameters: cat3_grant.parameter_set.clone(),
            },
            PrepareDeliveryStatementPayload {
                public_parameters: &cat3_grant.public_parameters,
                statement_product: &cat3_grant.statement_product,
            },
        )
        .expect("capability prepare_delivery_statement succeeds")
        .prepared_statement;
    let st_inh = Lnp22VePublicParameters::prepare_delivery_statement(
        &PrepareStatementWithRingDeps {
            lattice_ring: &ring,
        },
        PrepareDeliveryStatementParams {
            parameters: cat3_grant.parameter_set.clone(),
        },
        PrepareDeliveryStatementPayload {
            public_parameters: &cat3_grant.public_parameters,
            statement_product: &cat3_grant.statement_product,
        },
    )
    .expect("associated four-slot prepare_delivery_statement succeeds")
    .prepared_statement;
    let st_alt_d = engine
        .prepare_delivery_statement(
            PrepareDeliveryStatementParams {
                parameters: alt_d_transfer.parameter_set.clone(),
            },
            PrepareDeliveryStatementPayload {
                public_parameters: &alt_d_transfer.public_parameters,
                statement_product: &alt_d_transfer.statement_product,
            },
        )
        .expect("AltD transfer prepare_delivery_statement succeeds")
        .prepared_statement;

    let err_param_mismatch = engine.prepare_delivery_statement(
        PrepareDeliveryStatementParams {
            parameters: cat5_ps,
        },
        PrepareDeliveryStatementPayload {
            public_parameters: &cat3_grant.public_parameters,
            statement_product: &cat3_grant.statement_product,
        },
    );
    let err_schnorr = engine.prepare_delivery_statement(
        PrepareDeliveryStatementParams {
            parameters: cat3_grant.parameter_set.clone(),
        },
        PrepareDeliveryStatementPayload {
            public_parameters: &cat3_grant.public_parameters,
            statement_product: &schnorr_stmt,
        },
    );
    let err_bad_digest = engine.prepare_delivery_statement(
        PrepareDeliveryStatementParams {
            parameters: cat3_grant.parameter_set,
        },
        PrepareDeliveryStatementPayload {
            public_parameters: &cat3_grant.public_parameters,
            statement_product: &bad_digest_stmt,
        },
    );

    // Assert
    assert_eq!(st_cap, st_inh);
    assert_eq!(st_cap.purpose(), DeliveryPurpose::Grant);
    assert!(st_alt_d.shared_t3_context_digest().is_some());
    assert_eq!(
        err_param_mismatch,
        Err(Lnp22VeProverError::ParameterSetMismatch)
    );
    assert_eq!(
        err_schnorr,
        Err(Lnp22VeProverError::UnsupportedVerifierForm {
            verifier_form: VerifierForm::SchnorrG2Direct,
        })
    );
    assert_eq!(
        err_bad_digest,
        Err(Lnp22VeProverError::ParameterSetDigestMismatch)
    );
} // prepare_delivery_statement_agrees_across_entry_points_and_refuses_non_lattice_or_mismatched_statements

/// Covers: CD-01, CD-02, CR-09, X29, BRANCH-EXTRACT-WITNESS-SUCCESS, BRANCH-EXTRACT-WITNESS-REFUSAL
/// Contract: extract_delivery_witness non-consumingly reconstructs a_head, enforces exact C12-MP L_inf and L_2^2 bounds, and verifies E_n ciphertext reproduction across Mint and Transfer, refusing origin mismatches or wrong wrap coins.
/// Arrange: seeded Mint and Resale fixtures with unconsumed single-use boundary products, plus cross-paired Mint statement with Transfer witness and mismatched wrap coins from a distinct seed.
/// Act: extract witness from valid Mint and Resale boundary products, verify wrappers remain unconsumed, then invoke extract_delivery_witness with mismatched WitnessOrigin and mismatched wrap coins.
/// Assert: valid Mint and Resale extractions match fixture witnesses without consuming products, mismatched origin returns WitnessOriginMismatch, and mismatched wrap coins returns EnvelopeCiphertextWitnessMismatch.
#[test]
fn extract_delivery_witness_reconstructs_ahead_and_refuses_origin_or_ciphertext_mismatch() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let Lnp22VeSeededDeliverySetupBundle {
        setup: mint_fix,
        single_use_inputs: mint_su,
    } = build_seeded_delivery_setup(
        Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        },
        false,
    );
    let Lnp22VeSeededDeliverySetupBundle {
        setup: resale_fix,
        single_use_inputs: resale_su,
    } = build_seeded_delivery_setup(
        Lnp22VeSeededDeliveryFixtureParams {
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            purpose: DeliveryPurpose::Resale,
            seed: DEFAULT_LNP22_VE_TEST_SEED,
            sample_index: 0,
        },
        false,
    );
    let mlwe_params = crate::mlwe_envelope_pop::MlweEnvelopeParameterSet::from_preset(
        Lnp22VeParameterPreset::SubgaussianCat3RegimeB.mlwe_parameter_preset(),
    )
    .expect("mlwe preset valid");
    let mlwe_eng = crate::mlwe_envelope_pop::build_default_mlwe_envelope_pop_engine();
    let alt_coins = super::mock_wire_ops::build_sparse_seeded_wrap_coins(
        &mlwe_params,
        DEFAULT_LNP22_VE_TEST_SEED[0] ^ 1,
    );
    let alt_packed_coins = crate::mlwe_envelope_pop::IMlweEnvelopePopCapability::pack_wrap_coins(
        &mlwe_eng,
        crate::mlwe_envelope_pop::PackWrapCoinsParams {
            parameters: mlwe_params,
        },
        crate::mlwe_envelope_pop::PackWrapCoinsPayload {
            wrap_coins: &alt_coins,
        },
    )
    .expect("pack alt wrap_coins succeeds")
    .lattice_wrap_coins;
    let other_wrap_coins_product =
        protocol_products::envelope_and_pop_forms::WrapCoinsProduct::try_new(
            protocol_products::envelope_and_pop_forms::WrapCoinsProductConstructorParams {
                form_descriptor:
                    protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
                view: protocol_products::envelope_and_pop_forms::WrapCoinsView::C12MpCat3AssetMlwe(
                    protocol_products::envelope_and_pop_forms::MlweWrapCoinsView {
                        parameter_set_digest: build_parameter_set_digest(
                            ParameterSetDigestConstructorParamsOverrides {
                                form_descriptor: Some(
                                    ParameterSetDigestFormDescriptor::CanonicalBytes64,
                                ),
                                view: Some(ParameterSetDigestView {
                                    bytes: *mint_fix.public_parameters.parameter_set_digest(),
                                }),
                            },
                        ),
                        lattice_wrap_coins: alt_packed_coins,
                    },
                ),
            },
        )
        .expect("alt WrapCoinsProduct valid");

    // Act
    let mint_wit = engine
        .extract_delivery_witness(
            ExtractDeliveryWitnessParams {
                parameters: mint_fix.parameter_set.clone(),
            },
            ExtractDeliveryWitnessPayload {
                public_parameters: &mint_fix.public_parameters,
                prepared_statement: &mint_fix.prepared_statement,
                witness_source: Lnp22VeWitnessSource::BoundaryProducts {
                    witness_product: &mint_su.witness_product,
                    wrap_coins_product: &mint_su.wrap_coins_product,
                },
            },
        )
        .expect("mint witness extraction succeeds")
        .witness;
    let resale_wit = engine
        .extract_delivery_witness(
            ExtractDeliveryWitnessParams {
                parameters: resale_fix.parameter_set.clone(),
            },
            ExtractDeliveryWitnessPayload {
                public_parameters: &resale_fix.public_parameters,
                prepared_statement: &resale_fix.prepared_statement,
                witness_source: Lnp22VeWitnessSource::BoundaryProducts {
                    witness_product: &resale_su.witness_product,
                    wrap_coins_product: &resale_su.wrap_coins_product,
                },
            },
        )
        .expect("resale witness extraction succeeds")
        .witness;
    let err_origin = engine.extract_delivery_witness(
        ExtractDeliveryWitnessParams {
            parameters: mint_fix.parameter_set.clone(),
        },
        ExtractDeliveryWitnessPayload {
            public_parameters: &mint_fix.public_parameters,
            prepared_statement: &mint_fix.prepared_statement,
            witness_source: Lnp22VeWitnessSource::BoundaryProducts {
                witness_product: &resale_su.witness_product,
                wrap_coins_product: &mint_su.wrap_coins_product,
            },
        },
    );
    let err_ciphertext = engine.extract_delivery_witness(
        ExtractDeliveryWitnessParams {
            parameters: mint_fix.parameter_set,
        },
        ExtractDeliveryWitnessPayload {
            public_parameters: &mint_fix.public_parameters,
            prepared_statement: &mint_fix.prepared_statement,
            witness_source: Lnp22VeWitnessSource::BoundaryProducts {
                witness_product: &mint_su.witness_product,
                wrap_coins_product: &other_wrap_coins_product,
            },
        },
    );

    // Assert
    assert_eq!(mint_wit, mint_fix.witness);
    assert_eq!(resale_wit, resale_fix.witness);
    assert!(resale_wit.coset_perturbation_r().is_some());
    assert_eq!(
        mint_su
            .witness_product
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .expect("mint witness product remained unconsumed")
            .commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        mint_su
            .wrap_coins_product
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .expect("mint wrap_coins product remained unconsumed")
            .commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        err_origin,
        Err(Lnp22VeProverError::WitnessOriginMismatch {
            expected_origin: protocol_products::credential_forms::WitnessOrigin::MintIssuance,
            actual_origin: protocol_products::credential_forms::WitnessOrigin::TransferReissue,
        })
    );
    assert_eq!(
        err_ciphertext,
        Err(Lnp22VeProverError::EnvelopeCiphertextWitnessMismatch)
    );
} // extract_delivery_witness_reconstructs_ahead_and_refuses_origin_or_ciphertext_mismatch
