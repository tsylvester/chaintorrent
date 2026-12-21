//! Tamper-refusal (`X29`), outer-parallel-repetition refusal (`X31`), `CD-08` grant gating, pre-effect single-use
//! move recovery (`CD-01`, `CD-02`), and secret-redaction checks for [`super::mock_conformance_laws`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::delivery_statements::DeliveryPurpose;

use tiny_keccak::{Hasher, Shake, Xof};

use crate::abdlop_commitment::{
    CSHAKE256_512_DIGEST_BYTES, FiatShamirStage, QromChainingDigest, RejectionSamplingMode,
    SINGLE_PROTOCOL_EXECUTION_COUNT,
};
use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;
use crate::ntt_ring::{
    CyclotomicDegree, RING_DEGREE_PRIMARY, SignedPolynomial, SignedPolynomialConstructorParams,
};

use super::interface::{LNP22_VE_REJECTION_DOMAIN_TAG, Lnp22VeProverError};
use super::interface_containers::{
    Lnp22VeDeliveryWitness, Lnp22VeDeliveryWitnessConstructorParams, Lnp22VeProofTranscript,
    Lnp22VePublicParameters,
};
use super::interface_ops::{
    DecodeProofTranscriptParams, DecodeProofTranscriptPayload, ILnp22VeProverCapability,
    PreparePublicParametersParams, PreparePublicParametersPayload, ProveSingleUseDeliveryParams,
    ProveSingleUseDeliveryPayload, ProveUnchainedDeliveryParams, ProveUnchainedDeliveryPayload,
};
use super::mock_conformance::{Lnp22VeConformanceCheck, Lnp22VeProverConformanceError};
use super::mock_conformance_laws::{law_err, op_err, refusal_err};
use super::mock_seeded::{
    Lnp22VeSeededDeliverySetup, Lnp22VeSeededSingleUseInputs, SeededPresetBase,
};

pub(super) fn verify_tamper_parallel_single_use_and_redaction<C: ILnp22VeProverCapability>(
    capability: &C,
    fixture: &Lnp22VeSeededDeliverySetup,
    su_inputs: Lnp22VeSeededSingleUseInputs,
    seed: [u8; 32],
    sample_index: u64,
) -> Result<Lnp22VeProofTranscript, Lnp22VeProverConformanceError> {
    let preset = fixture.preset;
    let purpose = DeliveryPurpose::Grant;
    let proving_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(seed.to_vec()),
    });

    // Law 6: ZeroOuterParallelRepetitionAndStageOrder (X31)
    match capability.prove_unchained_delivery(
        ProveUnchainedDeliveryParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: 2,
        },
        ProveUnchainedDeliveryPayload {
            public_parameters: &fixture.public_parameters,
            prepared_statement: &fixture.prepared_statement,
            witness: &fixture.witness,
            proving_seed: &proving_seed,
            transcript_context: &fixture.transcript_context,
        },
    ) {
        Err(Lnp22VeProverError::ParallelRepetitionForbidden {
            requested_executions: 2,
        }) => {}
        Err(other) => {
            return Err(refusal_err(
                Lnp22VeConformanceCheck::ZeroOuterParallelRepetitionAndStageOrder,
                preset,
                purpose,
                sample_index,
                Some(other),
            ));
        }
        Ok(_) => {
            return Err(refusal_err(
                Lnp22VeConformanceCheck::ZeroOuterParallelRepetitionAndStageOrder,
                preset,
                purpose,
                sample_index,
                None,
            ));
        }
    }

    let zero_digests = FiatShamirStage::ALL.map(|stage| QromChainingDigest {
        stage,
        bytes: [0_u8; CSHAKE256_512_DIGEST_BYTES],
    });
    let dummy_wire = vec![0xAA_u8; fixture.parameter_set.encoded_proof_byte_length()];
    if capability
        .decode_proof_transcript(
            DecodeProofTranscriptParams {
                parameters: fixture.parameter_set.clone(),
                verifier_form: fixture.prepared_statement.verifier_form(),
                purpose,
            },
            DecodeProofTranscriptPayload {
                round_challenge_digests: zero_digests,
                commitment_and_opening_bytes: &dummy_wire,
            },
        )
        .is_ok()
    {
        return Err(refusal_err(
            Lnp22VeConformanceCheck::ZeroOuterParallelRepetitionAndStageOrder,
            preset,
            purpose,
            sample_index,
            None,
        ));
    }

    // Law 5: ExactZeroSlackNormAndTamperRefusal (X29) — mutate e_rest[0] so syndrome/envelope equation fails:
    let mut bad_erest = fixture.witness.e_rest().to_vec();
    let mut c0 = bad_erest[0].coefficients().to_vec();
    c0[0] = c0[0].saturating_add(1);
    bad_erest[0] = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: CyclotomicDegree::Primary256,
        coefficients: c0,
    })
    .expect("mutated poly valid");
    let tampered_witness =
        Lnp22VeDeliveryWitness::try_new(Lnp22VeDeliveryWitnessConstructorParams {
            parameter_set: fixture.parameter_set.clone(),
            witness_origin: fixture.witness.witness_origin(),
            a_head: fixture.witness.a_head().to_vec(),
            e_rest: bad_erest,
            coset_perturbation_r: fixture.witness.coset_perturbation_r().cloned(),
            b_eph_pos: fixture.witness.b_eph_pos().to_vec(),
            b_eph_neg: fixture.witness.b_eph_neg().to_vec(),
            s_eph: fixture.witness.s_eph().to_vec(),
            r_kem_0: fixture.witness.r_kem_0().to_vec(),
            e_kem_0: fixture.witness.e_kem_0().to_vec(),
            e_kem_1: fixture.witness.e_kem_1().clone(),
            e_str: fixture.witness.e_str().to_vec(),
        })
        .expect("tampered witness structurally valid");
    if capability
        .prove_unchained_delivery(
            ProveUnchainedDeliveryParams {
                parameters: fixture.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            ProveUnchainedDeliveryPayload {
                public_parameters: &fixture.public_parameters,
                prepared_statement: &fixture.prepared_statement,
                witness: &tampered_witness,
                proving_seed: &proving_seed,
                transcript_context: &fixture.transcript_context,
            },
        )
        .is_ok()
    {
        return Err(refusal_err(
            Lnp22VeConformanceCheck::ExactZeroSlackNormAndTamperRefusal,
            preset,
            purpose,
            sample_index,
            None,
        ));
    }

    // Law 7 & Law 8: SingleUsePreEffectMoveRecoveryAndGrantGate + SecretRedactionAndZeroization
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    let marker_bytes = b"SECRET_MARKER_LNP22_CONFORMANCE!".to_vec();
    let entitlement_coin = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::EntitlementScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(marker_bytes),
            },
        ))),
    });
    let grant_refusal = match capability.prove_single_use_delivery(
        ProveSingleUseDeliveryParams {
            parameters: fixture.parameter_set.clone(),
            execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
        },
        ProveSingleUseDeliveryPayload {
            public_parameters: &fixture.public_parameters,
            statement_product: &fixture.statement_product,
            witness_product: su_inputs.witness_product,
            wrap_coins_product: su_inputs.wrap_coins_product,
            proving_coin: entitlement_coin,
            transcript_context: &fixture.transcript_context,
        },
    ) {
        Err(err) => err,
        Ok(_) => {
            return Err(refusal_err(
                Lnp22VeConformanceCheck::SingleUsePreEffectMoveRecoveryAndGrantGate,
                preset,
                purpose,
                sample_index,
                None,
            ));
        }
    };

    let err_debug = format!("{grant_refusal:?}");
    let err_display = format!("{grant_refusal}");
    if err_debug.contains("SECRET_MARKER") || err_display.contains("SECRET_MARKER") {
        return Err(law_err(
            Lnp22VeConformanceCheck::SecretRedactionAndZeroization,
            preset,
            purpose,
            sample_index,
        ));
    }

    let mut marker_poly_coeffs = vec![0_i64; RING_DEGREE_PRIMARY];
    marker_poly_coeffs[0] = 654_321;
    let marker_poly = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: CyclotomicDegree::Primary256,
        coefficients: marker_poly_coeffs,
    })
    .expect("marker poly valid");
    let redact_witness = Lnp22VeDeliveryWitness::try_new(Lnp22VeDeliveryWitnessConstructorParams {
        parameter_set: fixture.parameter_set.clone(),
        witness_origin: fixture.witness.witness_origin(),
        a_head: vec![marker_poly; fixture.parameter_set.module_rank()],
        e_rest: fixture.witness.e_rest().to_vec(),
        coset_perturbation_r: fixture.witness.coset_perturbation_r().cloned(),
        b_eph_pos: fixture.witness.b_eph_pos().to_vec(),
        b_eph_neg: fixture.witness.b_eph_neg().to_vec(),
        s_eph: fixture.witness.s_eph().to_vec(),
        r_kem_0: fixture.witness.r_kem_0().to_vec(),
        e_kem_0: fixture.witness.e_kem_0().to_vec(),
        e_kem_1: fixture.witness.e_kem_1().clone(),
        e_str: fixture.witness.e_str().to_vec(),
    })
    .expect("redaction witness structurally valid");
    if format!("{redact_witness:?}").contains("654321")
        || format!("{redact_witness}").contains("654321")
    {
        return Err(law_err(
            Lnp22VeConformanceCheck::SecretRedactionAndZeroization,
            preset,
            purpose,
            sample_index,
        ));
    }

    let recovered = grant_refusal.into_unconsumed();
    let rec_debug = format!("{recovered:?}");
    let rec_display = format!("{recovered}");
    if rec_debug.contains("SECRET_MARKER") || rec_display.contains("SECRET_MARKER") {
        return Err(law_err(
            Lnp22VeConformanceCheck::SecretRedactionAndZeroization,
            preset,
            purpose,
            sample_index,
        ));
    }
    let _ = recovered
        .proving_coin
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .map_err(|_| {
            law_err(
                Lnp22VeConformanceCheck::SingleUsePreEffectMoveRecoveryAndGrantGate,
                preset,
                purpose,
                sample_index,
            )
        })?;
    let mut cur_witness = recovered.witness_product;
    let mut cur_coins = recovered.wrap_coins_product;
    let mut cur_proving_coin = su_inputs.proving_coin;
    let mut su_ok_opt = None;
    for nonce in 0..64_u64 {
        let mut ctx = fixture.transcript_context.clone();
        if nonce > 0 {
            ctx.extend_from_slice(&nonce.to_le_bytes());
        }
        match capability.prove_single_use_delivery(
            ProveSingleUseDeliveryParams {
                parameters: fixture.parameter_set.clone(),
                execution_count: SINGLE_PROTOCOL_EXECUTION_COUNT,
            },
            ProveSingleUseDeliveryPayload {
                public_parameters: &fixture.public_parameters,
                statement_product: &fixture.statement_product,
                witness_product: cur_witness,
                wrap_coins_product: cur_coins,
                proving_coin: cur_proving_coin,
                transcript_context: &ctx,
            },
        ) {
            Ok(ok) => {
                su_ok_opt = Some(ok);
                break;
            }
            Err(e)
                if matches!(
                    e.reason(),
                    Lnp22VeProverError::ProvingRejectionBudgetExhausted { .. }
                ) =>
            {
                let rec = e.into_unconsumed();
                cur_witness = rec.witness_product;
                cur_coins = rec.wrap_coins_product;
                cur_proving_coin = rec.proving_coin;
            }
            Err(e) => {
                return Err(op_err(
                    Lnp22VeConformanceCheck::SingleUsePreEffectMoveRecoveryAndGrantGate,
                    preset,
                    purpose,
                    sample_index,
                    e.reason().clone(),
                ));
            }
        }
    }
    let su_ok = su_ok_opt.ok_or_else(|| {
        op_err(
            Lnp22VeConformanceCheck::SingleUsePreEffectMoveRecoveryAndGrantGate,
            preset,
            purpose,
            sample_index,
            Lnp22VeProverError::ProvingRejectionBudgetExhausted { max_trials: 64 },
        )
    })?;
    if su_ok.witness_commit_receipt.commit_mode != SingleUseCommitMode::HolderAssistedGrantEmission
        || su_ok.wrap_coins_commit_receipt.commit_mode
            != SingleUseCommitMode::HolderAssistedGrantEmission
    {
        return Err(law_err(
            Lnp22VeConformanceCheck::SingleUsePreEffectMoveRecoveryAndGrantGate,
            preset,
            purpose,
            sample_index,
        ));
    }
    Ok(su_ok.transcript)
}

fn rejection_draw_prefix(
    mode: RejectionSamplingMode,
    width_num: u64,
    stream_counter: u64,
) -> Shake {
    let mut shake = Shake::v256();
    shake.update(b"CT-ABDLOP-REJ-SAMPLE-V1");
    shake.update(&[mode.tag()]);
    let d_u32 = u32::try_from(RING_DEGREE_PRIMARY).unwrap_or(256);
    shake.update(&d_u32.to_be_bytes());
    shake.update(&width_num.to_be_bytes());
    shake.update(&1_u64.to_be_bytes());
    shake.update(&stream_counter.to_be_bytes());
    let tag_len = u32::try_from(LNP22_VE_REJECTION_DOMAIN_TAG.len()).unwrap_or(0);
    shake.update(&tag_len.to_be_bytes());
    shake.update(LNP22_VE_REJECTION_DOMAIN_TAG);
    let seed_len_u32 = u32::try_from(MIN_SAMPLER_SEED_BYTE_LENGTH).unwrap_or(32);
    shake.update(&seed_len_u32.to_be_bytes());
    shake
}

fn finish_rejection_draw(prefix: &Shake, cand_seed: &[u8; 32]) -> u128 {
    let mut shake = prefix.clone();
    shake.update(cand_seed);
    let mut draw_bytes = [0_u8; 16];
    shake.squeeze(&mut draw_bytes);
    u128::from_le_bytes(draw_bytes)
}

/// Returns `base_seed` directly when its `trial_idx == 0` rejection draws already lie well inside the acceptance
/// regions for `(stdev_projection = 1024, stdev_s1 = 8, stdev_s2 = 4096)`, or derives a deterministic `32`-byte
/// seed from `base_seed` that does.
pub(super) fn derive_trial0_lnp22_seed(base_seed: [u8; 32]) -> [u8; 32] {
    let bim_cap = 1_u128.wrapping_shl(126);
    let s1_cap = 1_u128.wrapping_shl(111);
    let s2_cap = 1_u128.wrapping_shl(125);
    let p_s1 = rejection_draw_prefix(RejectionSamplingMode::StandardRej1, 8, 0);
    let p_bim = rejection_draw_prefix(RejectionSamplingMode::BimodalRej0, 1_024, 0);
    let p_s2 = rejection_draw_prefix(RejectionSamplingMode::StandardRej1, 4_096, 1);

    if finish_rejection_draw(&p_s1, &base_seed) < s1_cap
        && finish_rejection_draw(&p_bim, &base_seed) < bim_cap
        && finish_rejection_draw(&p_s2, &base_seed) < s2_cap
    {
        return base_seed;
    }

    let mut cand_seed = base_seed;
    for counter in 0..4_194_304_u64 {
        cand_seed[24..32].copy_from_slice(&counter.to_le_bytes());
        if finish_rejection_draw(&p_s1, &cand_seed) >= s1_cap {
            continue;
        }
        if finish_rejection_draw(&p_bim, &cand_seed) >= bim_cap {
            continue;
        }
        if finish_rejection_draw(&p_s2, &cand_seed) < s2_cap {
            return cand_seed;
        }
    }
    base_seed
}

pub(super) fn verify_and_prepare_public_parameters<C: ILnp22VeProverCapability>(
    capability: &C,
    base: &SeededPresetBase,
    purpose: DeliveryPurpose,
    sample_index: u64,
) -> Result<Lnp22VePublicParameters, Lnp22VeProverConformanceError> {
    let preset = base.preset;
    let ps = &base.parameter_set;
    let pp_some = capability
        .prepare_public_parameters(
            PreparePublicParametersParams {
                parameters: ps.clone(),
            },
            PreparePublicParametersPayload {
                c12_public_parameters: &base.planted.c12_public_parameters,
                parameter_set_product: Some(&base.parameter_set_product),
            },
        )
        .map_err(|e| {
            op_err(
                Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
                preset,
                purpose,
                sample_index,
                e,
            )
        })?
        .public_parameters;
    if pp_some.parameter_set() != ps
        || pp_some.parameter_set_digest() != base.planted.c12_public_parameters.pp_binding_digest()
        || pp_some.target_syndrome_u() != base.planted.c12_public_parameters.target_syndrome_u()
    {
        return Err(law_err(
            Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
            preset,
            purpose,
            sample_index,
        ));
    }
    let pp_none = capability
        .prepare_public_parameters(
            PreparePublicParametersParams {
                parameters: ps.clone(),
            },
            PreparePublicParametersPayload {
                c12_public_parameters: &base.planted.c12_public_parameters,
                parameter_set_product: None,
            },
        )
        .map_err(|e| {
            op_err(
                Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
                preset,
                purpose,
                sample_index,
                e,
            )
        })?
        .public_parameters;
    if pp_some != pp_none {
        return Err(law_err(
            Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
            preset,
            purpose,
            sample_index,
        ));
    }
    drop(pp_none);
    Ok(pp_some)
}
