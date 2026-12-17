//! Conformance law subroutines for `SampleD` / `sample_d_extended`, single-use coin recovery, and `T_0` custody
//! packing invoked by [`super::mock_conformance_laws::verify_all_mp12_laws_for_case`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use crate::discrete_gaussian::{
    GaussianWidthConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH, build_gaussian_width,
};
use crate::ntt_ring::{LatticeRingEngine, LatticeRingEngineConstructorParams};

use super::interface::{Mp12PlantedBezoutHintBundle, Mp12TrapdoorSecret};
use super::interface_ops::{
    CompleteSampleDParams, CompleteSampleDPayload, GenTrapSuccessReturn, IMp12TrapdoorCapability,
    InspectSingleUseTrapdoorSecretParams, InspectSingleUseTrapdoorSecretPayload,
    PackSingleUseTrapdoorSecretParams, PackSingleUseTrapdoorSecretPayload,
    PackTrapdoorSecretParams, PackTrapdoorSecretPayload, SampleDExtendedParams,
    SampleDExtendedPayload, SampleDParams, SampleDPayload, SampleGParams, SampleGPayload,
    SamplePerturbationParams, SamplePerturbationPayload, UnpackTrapdoorSecretParams,
    UnpackTrapdoorSecretPayload,
};
use super::mock::{
    DEFAULT_MP12_DOMAIN_TAG, DEFAULT_MP12_TRANSCRIPT_CONTEXT, schur_target_width_numerator,
};
use super::mock_conformance::{
    Mp12TrapdoorConformanceCheck, Mp12TrapdoorConformanceError,
    Mp12TrapdoorConformanceRegressionCase,
};
use super::mock_conformance_laws::{
    derive_case_seed_bytes, eval_a0_times_signed_vec, eval_extended_times_signed_vec, law_err,
    op_err, refusal_err,
};

fn derive_case_coin(master_seed: &[u8; 32], label: &[u8], sample_index: u64) -> SingleUseWrapper {
    let bytes = derive_case_seed_bytes(master_seed, label, sample_index);
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(bytes.to_vec()),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

pub(super) fn verify_sampling_recovery_and_packing_laws<C: IMp12TrapdoorCapability>(
    capability: &C,
    case: &Mp12TrapdoorConformanceRegressionCase,
    generated: &GenTrapSuccessReturn,
    bezout: &Mp12PlantedBezoutHintBundle,
    master_seed: &[u8; 32],
    sample_index: u64,
) -> Result<(), Mp12TrapdoorConformanceError> {
    let ring_engine = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let parity_matrix = &generated.parity_matrix;
    let trapdoor = &generated.trapdoor;
    let gadget_width = case.gadget_width;
    let seed = &case.seed;
    let syndrome = case.syndrome.as_slice();
    let descriptor = parity_matrix.descriptor();

    // Law 5: SampleDPerturbationAndExtendedPreimageLaws
    let check5 = Mp12TrapdoorConformanceCheck::SampleDPerturbationAndExtendedPreimageLaws;
    let target_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(schur_target_width_numerator(trapdoor, gadget_width)),
        denominator: Some(1),
    });
    let pert_out = capability
        .sample_perturbation(
            SamplePerturbationParams {
                gadget_width,
                target_width,
            },
            SamplePerturbationPayload {
                parity_matrix,
                trapdoor,
                perturbation_coin: derive_case_coin(master_seed, b"pert", sample_index),
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|e| op_err(check5, descriptor, sample_index, e.reason))?;
    let online_out = capability
        .complete_sample_d(
            CompleteSampleDParams,
            CompleteSampleDPayload {
                trapdoor,
                perturbation: pert_out.perturbation,
                syndrome,
                online_coin: derive_case_coin(master_seed, b"online", sample_index),
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|e| op_err(check5, descriptor, sample_index, e.reason))?;
    let direct_out = capability
        .sample_d(
            SampleDParams {
                gadget_width,
                target_width,
            },
            SampleDPayload {
                parity_matrix,
                trapdoor,
                syndrome,
                sampling_coin: derive_case_coin(master_seed, b"direct", sample_index),
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|e| op_err(check5, descriptor, sample_index, e.reason))?;
    let ext_out = capability
        .sample_d_extended(
            SampleDExtendedParams {
                gadget_width,
                target_width,
            },
            SampleDExtendedPayload {
                parity_matrix,
                trapdoor,
                a1_columns: bezout.a1_columns(),
                syndrome,
                sampling_coin: derive_case_coin(master_seed, b"extended", sample_index),
                domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
            },
        )
        .map_err(|e| op_err(check5, descriptor, sample_index, e.reason))?;
    if eval_a0_times_signed_vec(&ring_engine, parity_matrix, &online_out.preimage).as_deref()
        != Some(syndrome)
        || eval_a0_times_signed_vec(&ring_engine, parity_matrix, &direct_out.preimage).as_deref()
            != Some(syndrome)
        || eval_extended_times_signed_vec(
            &ring_engine,
            parity_matrix,
            bezout.a1_columns(),
            &ext_out.extended_preimage,
        )
        .as_deref()
            != Some(syndrome)
    {
        return Err(law_err(check5, descriptor, sample_index));
    }

    // Law 6: SingleUseCoinPreEffectRecoveryAndCommitConsumption
    let check6 = Mp12TrapdoorConformanceCheck::SingleUseCoinPreEffectRecoveryAndCommitConsumption;
    if pert_out.commit_receipt.commit_mode != SingleUseCommitMode::OutputEmission
        || online_out.commit_receipt.commit_mode != SingleUseCommitMode::OutputEmission
        || direct_out.commit_receipt.commit_mode != SingleUseCommitMode::OutputEmission
        || ext_out.commit_receipt.commit_mode != SingleUseCommitMode::OutputEmission
    {
        return Err(law_err(check6, descriptor, sample_index));
    }
    let public_coin = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        }),
        material: Some(SingleUseMaterial::Public(vec![0xAA_u8; 32])),
    });
    let refused_coin_res = capability.sample_d(
        SampleDParams {
            gadget_width,
            target_width,
        },
        SampleDPayload {
            parity_matrix,
            trapdoor,
            syndrome,
            sampling_coin: public_coin,
            domain_tag: DEFAULT_MP12_DOMAIN_TAG,
            transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
        },
    );
    match refused_coin_res {
        Ok(_) => return Err(refusal_err(check6, descriptor, sample_index, None)),
        Err(coin_err) => {
            let recovered_coin = coin_err.into_unconsumed_coin();
            let commit_ok = recovered_coin
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .is_ok();
            if !commit_ok {
                return Err(law_err(check6, descriptor, sample_index));
            }
        }
    }
    let small_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(1),
        denominator: Some(1),
    });
    let sub_smooth_res = capability.sample_g(
        SampleGParams {
            descriptor: descriptor.clone(),
            gadget_width: small_width,
        },
        SampleGPayload {
            syndrome,
            seed,
            domain_tag: DEFAULT_MP12_DOMAIN_TAG,
            transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
        },
    );
    if sub_smooth_res.is_ok() {
        return Err(refusal_err(check6, descriptor, sample_index, None));
    }

    // Law 7: TrapdoorSecretPackingRoundTripAndRedactionSafety
    let check7 = Mp12TrapdoorConformanceCheck::TrapdoorSecretPackingRoundTripAndRedactionSafety;
    let packed: SecretWrapper = capability
        .pack_trapdoor_secret(
            PackTrapdoorSecretParams,
            PackTrapdoorSecretPayload { trapdoor },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .secret_wrapper;
    let unpacked: Mp12TrapdoorSecret = capability
        .unpack_trapdoor_secret(
            UnpackTrapdoorSecretParams {
                expected_descriptor: descriptor.clone(),
            },
            UnpackTrapdoorSecretPayload {
                secret_wrapper: &packed,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .trapdoor;
    let single_use_packed = capability
        .pack_single_use_trapdoor_secret(
            PackSingleUseTrapdoorSecretParams {
                scope: SingleUseScope::AssetScope,
            },
            PackSingleUseTrapdoorSecretPayload { trapdoor },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .single_use_wrapper;
    let accepted_form = single_use_packed.form_descriptor();
    let inspected = capability
        .inspect_single_use_trapdoor_secret(
            InspectSingleUseTrapdoorSecretParams {
                expected_descriptor: descriptor.clone(),
                accepted_form,
            },
            InspectSingleUseTrapdoorSecretPayload {
                single_use_wrapper: &single_use_packed,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .trapdoor;
    let debug_str = format!("{trapdoor:?}");
    let display_str = format!("{trapdoor}");
    if &unpacked != trapdoor
        || &inspected != trapdoor
        || debug_str.contains("r0_rows")
        || display_str.contains("r0_rows")
    {
        return Err(law_err(check7, descriptor, sample_index));
    }

    Ok(())
}
