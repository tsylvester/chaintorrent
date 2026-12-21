//! Unit tests proving `prove_single_use_delivery` (`CD-08` grant gating, pre-effect move recovery, and
//! committed single-use receipts) for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

use crate::abdlop_commitment::SINGLE_PROTOCOL_EXECUTION_COUNT;
use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;

use super::mock_seeded::{Lnp22VeSeededDeliverySetupBundle, build_seeded_delivery_setup};
use super::{
    DEFAULT_LNP22_VE_TEST_SEED, ILnp22VeProverCapability, Lnp22VeParameterPreset,
    Lnp22VeProverError, Lnp22VeSeededDeliveryFixtureParams, Lnp22VeSingleUseProvingError,
    Lnp22VeSingleUseProvingErrorConstructorParams, ProveSingleUseDeliveryParams,
    ProveSingleUseDeliveryPayload, RecoveredLnp22VeProvingInputs,
    build_default_lnp22_ve_prover_engine,
};

/// Covers: CD-01, CD-02, CR-09, X31, BRANCH-PROVE-SINGLE-USE-PRE-COMMIT-RECOVERY, BRANCH-PROVE-SINGLE-USE-SUCCESS-COMMITTED
/// Contract: prove_single_use_delivery returns all 3 move-only Mint inputs unconsumed when execution_count != 1 and commits recovered inputs under OutputEmission on success.
/// Arrange: seeded Mint setup with move-only single-use inputs and an independent expected unconsumed bundle.
/// Act: attempt prove_single_use_delivery with execution_count = 2 on Mint, extract unconsumed inputs, and prove Mint cleanly.
/// Assert: refusal equals whole expected Lnp22VeSingleUseProvingError (including ConstantTimeEq over all 3 unconsumed wrappers), and Mint commits under OutputEmission.
#[test]
fn prove_single_use_delivery_recovers_and_commits_mint_under_output_emission() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let mint_params = Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        purpose: DeliveryPurpose::Mint,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    };
    let Lnp22VeSeededDeliverySetupBundle {
        setup: mint_fix,
        single_use_inputs: mint_su,
    } = build_seeded_delivery_setup(mint_params, false);
    let expected_mint_su = build_seeded_delivery_setup(mint_params, false).single_use_inputs;
    let expected_refusal =
        Lnp22VeSingleUseProvingError::new(Lnp22VeSingleUseProvingErrorConstructorParams {
            reason: Lnp22VeProverError::ParallelRepetitionForbidden {
                requested_executions: 2,
            },
            unconsumed: RecoveredLnp22VeProvingInputs {
                witness_product: expected_mint_su.witness_product,
                wrap_coins_product: expected_mint_su.wrap_coins_product,
                proving_coin: expected_mint_su.proving_coin,
            },
        });

    // Act
    let mint_refusal = engine
        .prove_single_use_delivery(
            ProveSingleUseDeliveryParams {
                parameters: mint_fix.parameter_set.clone(),
                execution_count: 2,
            },
            ProveSingleUseDeliveryPayload {
                public_parameters: &mint_fix.public_parameters,
                statement_product: &mint_fix.statement_product,
                witness_product: mint_su.witness_product,
                wrap_coins_product: mint_su.wrap_coins_product,
                proving_coin: mint_su.proving_coin,
                transcript_context: &mint_fix.transcript_context,
            },
        )
        .expect_err("execution_count = 2 must fail prior to consuming single-use inputs");
    let refusal_matches_whole_expected = mint_refusal == expected_refusal;
    let mut mint_rec = mint_refusal.into_unconsumed();
    let mut mint_res: Result<super::ProveSingleUseDeliverySuccessReturn, Lnp22VeProverError> =
        Err(Lnp22VeProverError::ProvingRejectionBudgetExhausted { max_trials: 64 });
    for nonce in 0..64_u64 {
        let mut ctx = mint_fix.transcript_context.clone();
        if nonce > 0 {
            ctx.extend_from_slice(&nonce.to_le_bytes());
        }
        match engine.prove_single_use_delivery(
            ProveSingleUseDeliveryParams {
                parameters: mint_fix.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            ProveSingleUseDeliveryPayload {
                public_parameters: &mint_fix.public_parameters,
                statement_product: &mint_fix.statement_product,
                witness_product: mint_rec.witness_product,
                wrap_coins_product: mint_rec.wrap_coins_product,
                proving_coin: mint_rec.proving_coin,
                transcript_context: &ctx,
            },
        ) {
            Ok(ok) => {
                mint_res = Ok(ok);
                break;
            }
            Err(err)
                if matches!(
                    err.reason(),
                    Lnp22VeProverError::ProvingRejectionBudgetExhausted { .. }
                ) =>
            {
                mint_rec = err.into_unconsumed();
            }
            Err(err) => {
                mint_res = Err(err.reason().clone());
                break;
            }
        }
    }
    let mint_ok = mint_res.expect("recovered Mint single-use inputs prove cleanly");

    // Assert
    assert!(refusal_matches_whole_expected);
    assert_eq!(
        mint_ok.witness_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        mint_ok.coin_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
} // prove_single_use_delivery_recovers_and_commits_mint_under_output_emission

/// Covers: CD-01, CD-02, CR-09, BRANCH-PROVE-SINGLE-USE-PRE-COMMIT-RECOVERY, BRANCH-PROVE-SINGLE-USE-SUCCESS-COMMITTED
/// Contract: prove_single_use_delivery refuses EntitlementScoped proving coins on Grant without consuming inputs and commits recovered Grant products under HolderAssistedGrantEmission with an Unscoped proving coin.
/// Arrange: seeded Grant setup with move-only single-use inputs, an EntitlementScoped proving coin, and an independent expected recovery error.
/// Act: attempt Grant with EntitlementScoped coin, extract unconsumed products and commit the unused entitlement coin, then prove Grant with the Unscoped coin.
/// Assert: refusal equals whole expected Lnp22VeSingleUseProvingError, recovered wrappers remain unconsumed, and Grant commits products under HolderAssistedGrantEmission and proving coin under OutputEmission.
#[test]
fn prove_single_use_delivery_gates_and_commits_grant_under_holder_assisted_emission() {
    // Arrange
    let engine = build_default_lnp22_ve_prover_engine();
    let grant_params = Lnp22VeSeededDeliveryFixtureParams {
        preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
        verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        purpose: DeliveryPurpose::Grant,
        seed: DEFAULT_LNP22_VE_TEST_SEED,
        sample_index: 0,
    };
    let Lnp22VeSeededDeliverySetupBundle {
        setup: grant_fix,
        single_use_inputs: grant_su,
    } = build_seeded_delivery_setup(grant_params, false);
    let expected_grant_su = build_seeded_delivery_setup(grant_params, false).single_use_inputs;
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    let make_entitlement_coin = || {
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(DEFAULT_LNP22_VE_TEST_SEED.to_vec()),
                },
            ))),
        })
    };
    let expected_grant_refusal =
        Lnp22VeSingleUseProvingError::new(Lnp22VeSingleUseProvingErrorConstructorParams {
            reason: Lnp22VeProverError::HolderAssistedGrantRefusedForEntitlement {
                purpose: DeliveryPurpose::Grant,
            },
            unconsumed: RecoveredLnp22VeProvingInputs {
                witness_product: expected_grant_su.witness_product,
                wrap_coins_product: expected_grant_su.wrap_coins_product,
                proving_coin: make_entitlement_coin(),
            },
        });

    // Act
    let grant_refusal = engine
        .prove_single_use_delivery(
            ProveSingleUseDeliveryParams {
                parameters: grant_fix.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            ProveSingleUseDeliveryPayload {
                public_parameters: &grant_fix.public_parameters,
                statement_product: &grant_fix.statement_product,
                witness_product: grant_su.witness_product,
                wrap_coins_product: grant_su.wrap_coins_product,
                proving_coin: make_entitlement_coin(),
                transcript_context: &grant_fix.transcript_context,
            },
        )
        .expect_err("EntitlementScoped proving_coin must be refused for Grant");
    let grant_refusal_matches_whole_expected = grant_refusal == expected_grant_refusal;
    let grant_rec = grant_refusal.into_unconsumed();
    let entitlement_coin_receipt = grant_rec
        .proving_coin
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered entitlement coin remained unconsumed");
    let mut grant_witness = grant_rec.witness_product;
    let mut grant_coins = grant_rec.wrap_coins_product;
    let mut grant_proving_coin = grant_su.proving_coin;
    let mut grant_res: Result<super::ProveSingleUseDeliverySuccessReturn, Lnp22VeProverError> =
        Err(Lnp22VeProverError::ProvingRejectionBudgetExhausted { max_trials: 64 });
    for nonce in 0..64_u64 {
        let mut ctx = grant_fix.transcript_context.clone();
        if nonce > 0 {
            ctx.extend_from_slice(&nonce.to_le_bytes());
        }
        match engine.prove_single_use_delivery(
            ProveSingleUseDeliveryParams {
                parameters: grant_fix.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            ProveSingleUseDeliveryPayload {
                public_parameters: &grant_fix.public_parameters,
                statement_product: &grant_fix.statement_product,
                witness_product: grant_witness,
                wrap_coins_product: grant_coins,
                proving_coin: grant_proving_coin,
                transcript_context: &ctx,
            },
        ) {
            Ok(ok) => {
                grant_res = Ok(ok);
                break;
            }
            Err(err)
                if matches!(
                    err.reason(),
                    Lnp22VeProverError::ProvingRejectionBudgetExhausted { .. }
                ) =>
            {
                let rec = err.into_unconsumed();
                grant_witness = rec.witness_product;
                grant_coins = rec.wrap_coins_product;
                grant_proving_coin = rec.proving_coin;
            }
            Err(err) => {
                grant_res = Err(err.reason().clone());
                break;
            }
        }
    }
    let grant_ok =
        grant_res.expect("recovered Grant single-use products prove cleanly with Unscoped coin");

    // Assert
    assert!(grant_refusal_matches_whole_expected);
    assert_eq!(
        entitlement_coin_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        grant_ok.witness_commit_receipt.commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert_eq!(
        grant_ok.wrap_coins_commit_receipt.commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert_eq!(
        grant_ok.coin_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
} // prove_single_use_delivery_gates_and_commits_grant_under_holder_assisted_emission
