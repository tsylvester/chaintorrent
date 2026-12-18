//! Per-case law verification subroutines executed by [`super::mock_conformance::run_c12_mp_kem_conformance`]
//! across all `7` [`super::mock_conformance::C12MpKemConformanceCheck`] laws.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use tiny_keccak::{Hasher, Shake, Xof};

use crate::discrete_gaussian::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams, MIN_SAMPLER_SEED_BYTE_LENGTH,
};
use crate::mp12_trapdoor::{
    IMp12TrapdoorCapability, Mp12TrapdoorEngine, Mp12TrapdoorEngineConstructorParams,
    VerifyHintKernelRelationParams, VerifyHintKernelRelationPayload, VerifyTrapdoorRelationParams,
    VerifyTrapdoorRelationPayload,
};
use crate::ntt_ring::{LatticeRingEngine, LatticeRingEngineConstructorParams};

use super::interface::{
    C12MpEvaluatedInvariants, C12MpKemError, C12MpParameterDescriptor, C12MpReissuePurpose,
};
use super::interface_ops::{
    CheckCredentialParams, CheckCredentialPayload, IC12MpKemCapability, IssueCredentialParams,
    IssueCredentialPayload, ReconstructAHeadParams, ReconstructAHeadPayload,
    ReissueCredentialParams, ReissueCredentialPayload, SetupC12MpParams, SetupC12MpPayload,
};
use super::mock_conformance::{
    C12MpKemConformanceCheck, C12MpKemConformanceError, C12MpKemConformanceRegressionCase,
};
use super::mock_conformance_kem_laws::{ConformanceCaseArtifacts, verify_cd08_and_remaining_laws};

pub(super) fn derive_conformance_case_seed(master_seed: &[u8; 32], sample_index: u64) -> [u8; 32] {
    let mut shake = Shake::v256();
    shake.update(b"chaintorrent.lattice_capability.c12_mp_kem.conformance.case.v1");
    shake.update(master_seed);
    shake.update(&sample_index.to_le_bytes());
    let mut out = [0_u8; 32];
    shake.squeeze(&mut out);
    out
}

pub(super) fn derive_coin_from_case(
    case_seed: &[u8; 32],
    label: &[u8],
    counter: u64,
) -> SingleUseWrapper {
    let mut shake = Shake::v256();
    shake.update(b"chaintorrent.lattice_capability.c12_mp_kem.conformance.coin.v1");
    shake.update(case_seed);
    shake.update(label);
    shake.update(&counter.to_le_bytes());
    let mut bytes = vec![0_u8; MIN_SAMPLER_SEED_BYTE_LENGTH];
    shake.squeeze(&mut bytes);
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(bytes),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

pub(super) fn op_err(
    check: C12MpKemConformanceCheck,
    descriptor: &C12MpParameterDescriptor,
    sample_index: u64,
    error: C12MpKemError,
) -> C12MpKemConformanceError {
    C12MpKemConformanceError::OperationFailed {
        check,
        credential_form: descriptor.credential_form(),
        hint_kind: descriptor.hint_kind(),
        modulus: descriptor.gadget_descriptor().ring().modulus(),
        module_rank: descriptor.gadget_descriptor().module_rank(),
        sample_index,
        error,
    }
}

pub(super) fn law_err(
    check: C12MpKemConformanceCheck,
    descriptor: &C12MpParameterDescriptor,
    sample_index: u64,
) -> C12MpKemConformanceError {
    C12MpKemConformanceError::LawViolated {
        check,
        credential_form: descriptor.credential_form(),
        hint_kind: descriptor.hint_kind(),
        modulus: descriptor.gadget_descriptor().ring().modulus(),
        module_rank: descriptor.gadget_descriptor().module_rank(),
        sample_index,
    }
}

pub(super) fn refusal_err(
    check: C12MpKemConformanceCheck,
    descriptor: &C12MpParameterDescriptor,
    sample_index: u64,
    actual_error: Option<C12MpKemError>,
) -> C12MpKemConformanceError {
    C12MpKemConformanceError::RefusalContractBroken {
        check,
        credential_form: descriptor.credential_form(),
        hint_kind: descriptor.hint_kind(),
        modulus: descriptor.gadget_descriptor().ring().modulus(),
        module_rank: descriptor.gadget_descriptor().module_rank(),
        sample_index,
        actual_error,
    }
}

fn exact_invariants_match(lhs: &C12MpEvaluatedInvariants, rhs: &C12MpEvaluatedInvariants) -> bool {
    match (lhs, rhs) {
        (
            C12MpEvaluatedInvariants::ErasedRz {
                phi1: l_phi1,
                phi2: l_phi2,
                phi1_l2_squared: l_p1_sq,
                phi2_l2_squared: l_p2_sq,
                ..
            },
            C12MpEvaluatedInvariants::ErasedRz {
                phi1: r_phi1,
                phi2: r_phi2,
                phi1_l2_squared: r_p1_sq,
                phi2_l2_squared: r_p2_sq,
                ..
            },
        ) => l_phi1 == r_phi1 && l_phi2 == r_phi2 && l_p1_sq == r_p1_sq && l_p2_sq == r_p2_sq,
        (
            C12MpEvaluatedInvariants::PlantedBezout {
                w_perp: l_w,
                w_perp_l2_squared: l_w_sq,
            },
            C12MpEvaluatedInvariants::PlantedBezout {
                w_perp: r_w,
                w_perp_l2_squared: r_w_sq,
            },
        ) => l_w == r_w && l_w_sq == r_w_sq,
        (
            C12MpEvaluatedInvariants::ErasedRz { .. },
            C12MpEvaluatedInvariants::PlantedBezout { .. },
        )
        | (
            C12MpEvaluatedInvariants::PlantedBezout { .. },
            C12MpEvaluatedInvariants::ErasedRz { .. },
        ) => false,
    }
}

pub(super) fn verify_all_conformance_laws_for_case<C: IC12MpKemCapability>(
    capability: &C,
    case: &C12MpKemConformanceRegressionCase,
    sample_index: u64,
) -> Result<usize, C12MpKemConformanceError> {
    let descriptor = &case.descriptor;
    let ring_engine = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let gaussian_engine = DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams);
    let trapdoor_engine = Mp12TrapdoorEngine::new(Mp12TrapdoorEngineConstructorParams {
        ring_capability: ring_engine,
        gaussian_capability: gaussian_engine,
    });

    // Law 1: SetupHintKernelAndRzErasure
    let check1 = C12MpKemConformanceCheck::SetupHintKernelAndRzErasure;
    let setup1 = capability
        .setup(
            SetupC12MpParams {
                descriptor: descriptor.clone(),
            },
            SetupC12MpPayload {
                setup_coin: derive_coin_from_case(&case.seed, b"setup", 0),
                domain_tag: &case.domain_tag,
                transcript_context: &case.transcript_context,
            },
        )
        .map_err(|e| op_err(check1, descriptor, sample_index, e.reason().clone()))?;
    let setup2 = capability
        .setup(
            SetupC12MpParams {
                descriptor: descriptor.clone(),
            },
            SetupC12MpPayload {
                setup_coin: derive_coin_from_case(&case.seed, b"setup", 0),
                domain_tag: &case.domain_tag,
                transcript_context: &case.transcript_context,
            },
        )
        .map_err(|e| op_err(check1, descriptor, sample_index, e.reason().clone()))?;
    let verified_trap = trapdoor_engine
        .verify_trapdoor_relation(
            VerifyTrapdoorRelationParams,
            VerifyTrapdoorRelationPayload {
                parity_matrix: setup1.public_parameters.parity_matrix(),
                trapdoor: setup1.issuance_secret.trapdoor(),
                transcript_context: b"",
            },
        )
        .ok();
    let verified_hint = trapdoor_engine
        .verify_hint_kernel_relation(
            VerifyHintKernelRelationParams,
            VerifyHintKernelRelationPayload {
                parity_matrix: setup1.public_parameters.parity_matrix(),
                hint_bundle: setup1.public_parameters.public_hint().as_hint_bundle_ref(),
            },
        )
        .ok();
    if setup1.public_parameters != setup2.public_parameters
        || setup1.issuance_secret != setup2.issuance_secret
        || setup1.public_parameters.public_hint().kind() != descriptor.hint_kind()
        || setup1.commit_receipt.commit_mode != SingleUseCommitMode::OutputEmission
        || verified_trap.map(|v| v.verified_columns)
            != Some(descriptor.gadget_descriptor().gadget_columns())
        || verified_hint.map(|v| v.verified_rows)
            != Some(descriptor.gadget_descriptor().module_rank())
    {
        return Err(law_err(check1, descriptor, sample_index));
    }

    // Law 2: INuAHeadReconstructionAndCheckCredential
    let check2 = C12MpKemConformanceCheck::INuAHeadReconstructionAndCheckCredential;
    let issued = capability
        .issue(
            IssueCredentialParams,
            IssueCredentialPayload {
                public_parameters: &setup1.public_parameters,
                issuance_secret: &setup1.issuance_secret,
                issuance_coin: derive_coin_from_case(&case.seed, b"issue", 1),
                domain_tag: &case.domain_tag,
                transcript_context: &case.transcript_context,
            },
        )
        .map_err(|e| op_err(check2, descriptor, sample_index, e.reason().clone()))?;
    let recon0 = capability
        .reconstruct_a_head(
            ReconstructAHeadParams,
            ReconstructAHeadPayload {
                public_parameters: &setup1.public_parameters,
                credential: &issued.credential,
            },
        )
        .map_err(|e| op_err(check2, descriptor, sample_index, e))?;
    let checked0 = capability
        .check_credential(
            CheckCredentialParams,
            CheckCredentialPayload {
                public_parameters: &setup1.public_parameters,
                credential: &issued.credential,
            },
        )
        .map_err(|e| op_err(check2, descriptor, sample_index, e))?;
    let expected_e_rest_len = descriptor
        .gadget_descriptor()
        .extended_columns()
        .saturating_sub(descriptor.gadget_descriptor().module_rank());
    if issued.credential.e_rest().len() != expected_e_rest_len
        || recon0.reconstructed != checked0.reconstructed
        || checked0.reconstructed.a_head_linf() > descriptor.invariant_bounds().max_a_head_linf()
        || issued.mint_witness.credential() != &issued.credential
    {
        return Err(law_err(check2, descriptor, sample_index));
    }

    // Law 3: MultiHopCosetReissueExactInvariants
    let check3 = C12MpKemConformanceCheck::MultiHopCosetReissueExactInvariants;
    let scope = setup1.public_parameters.identity_scope();
    let hop1 = capability
        .reissue(
            ReissueCredentialParams {
                identity_scope: scope,
                purpose: C12MpReissuePurpose::TransferOrResale,
            },
            ReissueCredentialPayload {
                public_parameters: &setup1.public_parameters,
                credential: &issued.credential,
                reissue_coin: derive_coin_from_case(&case.seed, b"reissue", 2),
                domain_tag: &case.domain_tag,
                transcript_context: &case.transcript_context,
            },
        )
        .map_err(|e| op_err(check3, descriptor, sample_index, e.reason().clone()))?;
    let hop2 = capability
        .reissue(
            ReissueCredentialParams {
                identity_scope: scope,
                purpose: C12MpReissuePurpose::TransferOrResale,
            },
            ReissueCredentialPayload {
                public_parameters: &setup1.public_parameters,
                credential: &hop1.credential,
                reissue_coin: derive_coin_from_case(&case.seed, b"reissue", 3),
                domain_tag: &case.domain_tag,
                transcript_context: &case.transcript_context,
            },
        )
        .map_err(|e| op_err(check3, descriptor, sample_index, e.reason().clone()))?;
    let checked1 = capability
        .check_credential(
            CheckCredentialParams,
            CheckCredentialPayload {
                public_parameters: &setup1.public_parameters,
                credential: &hop1.credential,
            },
        )
        .map_err(|e| op_err(check3, descriptor, sample_index, e))?;
    let checked2 = capability
        .check_credential(
            CheckCredentialParams,
            CheckCredentialPayload {
                public_parameters: &setup1.public_parameters,
                credential: &hop2.credential,
            },
        )
        .map_err(|e| op_err(check3, descriptor, sample_index, e))?;
    if hop1.credential == issued.credential
        || hop2.credential == hop1.credential
        || !exact_invariants_match(
            checked0.reconstructed.evaluated_invariants(),
            checked1.reconstructed.evaluated_invariants(),
        )
        || !exact_invariants_match(
            checked0.reconstructed.evaluated_invariants(),
            checked2.reconstructed.evaluated_invariants(),
        )
    {
        return Err(law_err(check3, descriptor, sample_index));
    }

    // Law 4..7
    let artifacts = ConformanceCaseArtifacts {
        public_parameters: &setup1.public_parameters,
        issuance_secret: &setup1.issuance_secret,
        issued_credential: &issued.credential,
        mint_witness: &issued.mint_witness,
        hop1_credential: &hop1.credential,
        hop2_credential: &hop2.credential,
        hop2_transfer_witness: &hop2.transfer_witness,
    };
    verify_cd08_and_remaining_laws(capability, case, sample_index, &artifacts)?;

    Ok(C12MpKemConformanceCheck::ALL.len())
}
