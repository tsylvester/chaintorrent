//! Reusable `test-support` builders and `Overrides` structs for [`super`] `Lnp22VeDeliveryWitness`,
//! `Lnp22VeProofTranscript`, `RecoveredLnp22VeProvingInputs`, `Lnp22VeSingleUseProvingError`,
//! `Lnp22VeProverError`, and `Lnp22VeProverEngine`.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::credential_forms::{ReissueWitnessProduct, WitnessOrigin};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::envelope_and_pop_forms::WrapCoinsProduct;

use crate::abdlop_commitment::{
    AbdlopCommitment, AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParamsOverrides,
    AbdlopOpeningResponse, AbdlopRingElement, AbdlopSymmetricChallenge, E84_QROM_STAGE_COUNT,
    IAbdlopCommitmentCapability, QromChainingDigest, build_abdlop_commitment_engine,
};
use crate::discrete_gaussian::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParamsOverrides,
    build_discrete_gaussian_engine,
};
use crate::mlwe_envelope_pop::{
    IMlweEnvelopePopCapability, MlweEnvelopePopEngine,
    MlweEnvelopePopEngineConstructorParamsOverrides, build_mlwe_envelope_pop_engine,
};
use crate::ntt_ring::{
    ILatticeRingCapability, LatticeRingEngine, LatticeRingEngineConstructorParamsOverrides,
    SignedPolynomial, build_lattice_ring_engine,
};

use super::interface::{Lnp22VeParameterSet, Lnp22VeProverError};
use super::interface_containers::{
    Lnp22VeDeliveryWitness, Lnp22VeDeliveryWitnessConstructorParams, Lnp22VeProofTranscript,
    Lnp22VeProofTranscriptConstructorParams, Lnp22VeProverEngine,
    Lnp22VeProverEngineConstructorParams, Lnp22VeSingleUseProvingError,
    Lnp22VeSingleUseProvingErrorConstructorParams, RecoveredLnp22VeProvingInputs,
};
use super::mock::cached_default_cat3_regime_b_fixture;

/// Optional field overrides for [`build_lnp22_ve_delivery_witness_constructor_params`] and
/// [`build_lnp22_ve_delivery_witness`].
#[derive(Clone, Default)]
pub struct Lnp22VeDeliveryWitnessConstructorParamsOverrides {
    /// Optional replacement `parameter_set`.
    pub parameter_set: Option<Lnp22VeParameterSet>,
    /// Optional replacement `witness_origin`.
    pub witness_origin: Option<WitnessOrigin>,
    /// Optional replacement `a_head`.
    pub a_head: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `e_rest`.
    pub e_rest: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `coset_perturbation_r` (outer `Some` overrides the `Option`).
    pub coset_perturbation_r: Option<Option<SignedPolynomial>>,
    /// Optional replacement `b_eph_pos`.
    pub b_eph_pos: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `b_eph_neg`.
    pub b_eph_neg: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `s_eph`.
    pub s_eph: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `r_kem_0`.
    pub r_kem_0: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `e_kem_0`.
    pub e_kem_0: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `e_kem_1`.
    pub e_kem_1: Option<SignedPolynomial>,
    /// Optional replacement `e_str`.
    pub e_str: Option<Vec<SignedPolynomial>>,
}

/// Builds valid [`Lnp22VeDeliveryWitnessConstructorParams`].
pub fn build_lnp22_ve_delivery_witness_constructor_params(
    overrides: Lnp22VeDeliveryWitnessConstructorParamsOverrides,
) -> Lnp22VeDeliveryWitnessConstructorParams {
    let base = &cached_default_cat3_regime_b_fixture().witness;
    Lnp22VeDeliveryWitnessConstructorParams {
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(|| base.parameter_set().clone()),
        witness_origin: overrides
            .witness_origin
            .unwrap_or_else(|| base.witness_origin()),
        a_head: overrides.a_head.unwrap_or_else(|| base.a_head().to_vec()),
        e_rest: overrides.e_rest.unwrap_or_else(|| base.e_rest().to_vec()),
        coset_perturbation_r: overrides
            .coset_perturbation_r
            .unwrap_or_else(|| base.coset_perturbation_r().cloned()),
        b_eph_pos: overrides
            .b_eph_pos
            .unwrap_or_else(|| base.b_eph_pos().to_vec()),
        b_eph_neg: overrides
            .b_eph_neg
            .unwrap_or_else(|| base.b_eph_neg().to_vec()),
        s_eph: overrides.s_eph.unwrap_or_else(|| base.s_eph().to_vec()),
        r_kem_0: overrides.r_kem_0.unwrap_or_else(|| base.r_kem_0().to_vec()),
        e_kem_0: overrides.e_kem_0.unwrap_or_else(|| base.e_kem_0().to_vec()),
        e_kem_1: overrides.e_kem_1.unwrap_or_else(|| base.e_kem_1().clone()),
        e_str: overrides.e_str.unwrap_or_else(|| base.e_str().to_vec()),
    }
}

/// Builds a validated [`Lnp22VeDeliveryWitness`] via [`Lnp22VeDeliveryWitness::try_new`].
pub fn build_lnp22_ve_delivery_witness(
    overrides: Lnp22VeDeliveryWitnessConstructorParamsOverrides,
) -> Lnp22VeDeliveryWitness {
    Lnp22VeDeliveryWitness::try_new(build_lnp22_ve_delivery_witness_constructor_params(
        overrides,
    ))
    .expect("built Lnp22VeDeliveryWitnessConstructorParams satisfy secret witness invariants")
}

/// Optional field overrides for [`build_lnp22_ve_proof_transcript_constructor_params`] and
/// [`build_lnp22_ve_proof_transcript`].
#[derive(Clone, Debug, Default)]
pub struct Lnp22VeProofTranscriptConstructorParamsOverrides {
    /// Optional replacement `parameter_set`.
    pub parameter_set: Option<Lnp22VeParameterSet>,
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `round_challenge_digests`.
    pub round_challenge_digests: Option<[QromChainingDigest; E84_QROM_STAGE_COUNT]>,
    /// Optional replacement `commitment`.
    pub commitment: Option<AbdlopCommitment>,
    /// Optional replacement `projected_response`.
    pub projected_response: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `trace_garbage_evaluations`.
    pub trace_garbage_evaluations: Option<Vec<AbdlopRingElement>>,
    /// Optional replacement `quadratic_mask_difference`.
    pub quadratic_mask_difference: Option<AbdlopRingElement>,
    /// Optional replacement `w_high_in_regime_b` (outer `Some` overrides the `Option`).
    pub w_high_in_regime_b: Option<Option<Vec<AbdlopRingElement>>>,
    /// Optional replacement `opening_response`.
    pub opening_response: Option<AbdlopOpeningResponse>,
    /// Optional replacement `challenge`.
    pub challenge: Option<AbdlopSymmetricChallenge>,
    /// Optional replacement `commitment_and_opening_bytes`.
    pub commitment_and_opening_bytes: Option<Vec<u8>>,
}

/// Builds valid [`Lnp22VeProofTranscriptConstructorParams`].
pub fn build_lnp22_ve_proof_transcript_constructor_params(
    overrides: Lnp22VeProofTranscriptConstructorParamsOverrides,
) -> Lnp22VeProofTranscriptConstructorParams {
    let base = &cached_default_cat3_regime_b_fixture().transcript;
    Lnp22VeProofTranscriptConstructorParams {
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(|| base.parameter_set().clone()),
        verifier_form: overrides
            .verifier_form
            .unwrap_or_else(|| base.verifier_form()),
        purpose: overrides.purpose.unwrap_or_else(|| base.purpose()),
        round_challenge_digests: overrides
            .round_challenge_digests
            .unwrap_or_else(|| *base.round_challenge_digests()),
        commitment: overrides
            .commitment
            .unwrap_or_else(|| base.commitment().clone()),
        projected_response: overrides
            .projected_response
            .unwrap_or_else(|| base.projected_response().to_vec()),
        trace_garbage_evaluations: overrides
            .trace_garbage_evaluations
            .unwrap_or_else(|| base.trace_garbage_evaluations().to_vec()),
        quadratic_mask_difference: overrides
            .quadratic_mask_difference
            .unwrap_or_else(|| base.quadratic_mask_difference().clone()),
        w_high_in_regime_b: overrides
            .w_high_in_regime_b
            .unwrap_or_else(|| base.w_high_in_regime_b().map(<[AbdlopRingElement]>::to_vec)),
        opening_response: overrides
            .opening_response
            .unwrap_or_else(|| base.opening_response().clone()),
        challenge: overrides
            .challenge
            .unwrap_or_else(|| base.challenge().clone()),
        commitment_and_opening_bytes: overrides
            .commitment_and_opening_bytes
            .unwrap_or_else(|| base.commitment_and_opening_bytes().to_vec()),
    }
}

/// Builds a validated [`Lnp22VeProofTranscript`] via [`Lnp22VeProofTranscript::try_new`].
pub fn build_lnp22_ve_proof_transcript(
    overrides: Lnp22VeProofTranscriptConstructorParamsOverrides,
) -> Lnp22VeProofTranscript {
    Lnp22VeProofTranscript::try_new(build_lnp22_ve_proof_transcript_constructor_params(
        overrides,
    ))
    .expect("built Lnp22VeProofTranscriptConstructorParams satisfy transcript invariants")
}

/// Optional overrides for [`build_recovered_lnp22_ve_proving_inputs`] (all three move-only fields are handed in field order).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecoveredLnp22VeProvingInputsOverrides;

/// Builds [`RecoveredLnp22VeProvingInputs`], handing move-only `witness_product`, `wrap_coins_product`, and `proving_coin` ahead of `overrides`.
pub fn build_recovered_lnp22_ve_proving_inputs(
    witness_product: ReissueWitnessProduct,
    wrap_coins_product: WrapCoinsProduct,
    proving_coin: SingleUseWrapper,
    _overrides: RecoveredLnp22VeProvingInputsOverrides,
) -> RecoveredLnp22VeProvingInputs {
    RecoveredLnp22VeProvingInputs {
        witness_product,
        wrap_coins_product,
        proving_coin,
    }
}

/// Optional field overrides for [`build_lnp22_ve_single_use_proving_error_constructor_params`] and
/// [`build_lnp22_ve_single_use_proving_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lnp22VeSingleUseProvingErrorConstructorParamsOverrides {
    /// Optional replacement [`Lnp22VeProverError`] refusal reason (`ParallelRepetitionForbidden { requested_executions: 2 }` by default).
    pub reason: Option<Lnp22VeProverError>,
}

/// Builds valid [`Lnp22VeSingleUseProvingErrorConstructorParams`], handing move-only `unconsumed` ahead of `overrides`.
pub fn build_lnp22_ve_single_use_proving_error_constructor_params(
    unconsumed: RecoveredLnp22VeProvingInputs,
    overrides: Lnp22VeSingleUseProvingErrorConstructorParamsOverrides,
) -> Lnp22VeSingleUseProvingErrorConstructorParams {
    Lnp22VeSingleUseProvingErrorConstructorParams {
        reason: overrides
            .reason
            .unwrap_or(Lnp22VeProverError::ParallelRepetitionForbidden {
                requested_executions: 2,
            }),
        unconsumed,
    }
}

/// Builds a move-only [`Lnp22VeSingleUseProvingError`] via [`Lnp22VeSingleUseProvingError::new`], handing `unconsumed` ahead of `overrides`.
pub fn build_lnp22_ve_single_use_proving_error(
    unconsumed: RecoveredLnp22VeProvingInputs,
    overrides: Lnp22VeSingleUseProvingErrorConstructorParamsOverrides,
) -> Lnp22VeSingleUseProvingError {
    Lnp22VeSingleUseProvingError::new(build_lnp22_ve_single_use_proving_error_constructor_params(
        unconsumed, overrides,
    ))
}

/// Optional field overrides for [`build_lnp22_ve_prover_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lnp22VeProverErrorOverrides {
    /// Optional replacement [`Lnp22VeProverError`] (`ZeroParameterSetDigest` by default).
    pub error: Option<Lnp22VeProverError>,
}

/// Builds a valid [`Lnp22VeProverError`] (`ZeroParameterSetDigest` by default).
pub fn build_lnp22_ve_prover_error(overrides: Lnp22VeProverErrorOverrides) -> Lnp22VeProverError {
    overrides
        .error
        .unwrap_or(Lnp22VeProverError::ZeroParameterSetDigest)
}

/// Optional overrides for [`build_lnp22_ve_prover_engine_constructor_params`] and [`build_lnp22_ve_prover_engine`],
/// implementing [`Default`] by hand without `T: Default` bounds.
pub struct Lnp22VeProverEngineConstructorParamsOverrides<
    R = LatticeRingEngine,
    A = AbdlopCommitmentEngine<R, DiscreteGaussianEngine>,
    E = MlweEnvelopePopEngine<R, DiscreteGaussianEngine, A>,
> {
    /// Optional replacement `lattice_ring`.
    pub lattice_ring: Option<R>,
    /// Optional replacement `abdlop_commitment`.
    pub abdlop_commitment: Option<A>,
    /// Optional replacement `mlwe_envelope_pop`.
    pub mlwe_envelope_pop: Option<E>,
}

impl<R, A, E> Default for Lnp22VeProverEngineConstructorParamsOverrides<R, A, E> {
    fn default() -> Self {
        Self {
            lattice_ring: None,
            abdlop_commitment: None,
            mlwe_envelope_pop: None,
        }
    }
}

/// Builds [`Lnp22VeProverEngineConstructorParams`], handing `lattice_ring`, `abdlop_commitment`, and `mlwe_envelope_pop` in field order ahead of `overrides`.
pub fn build_lnp22_ve_prover_engine_constructor_params<
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
    E: IMlweEnvelopePopCapability,
>(
    lattice_ring: R,
    abdlop_commitment: A,
    mlwe_envelope_pop: E,
    overrides: Lnp22VeProverEngineConstructorParamsOverrides<R, A, E>,
) -> Lnp22VeProverEngineConstructorParams<R, A, E> {
    Lnp22VeProverEngineConstructorParams {
        lattice_ring: overrides.lattice_ring.unwrap_or(lattice_ring),
        abdlop_commitment: overrides.abdlop_commitment.unwrap_or(abdlop_commitment),
        mlwe_envelope_pop: overrides.mlwe_envelope_pop.unwrap_or(mlwe_envelope_pop),
    }
}

/// Builds [`Lnp22VeProverEngine`], handing `lattice_ring`, `abdlop_commitment`, and `mlwe_envelope_pop` in field order ahead of `overrides`.
pub fn build_lnp22_ve_prover_engine<
    R: ILatticeRingCapability,
    A: IAbdlopCommitmentCapability,
    E: IMlweEnvelopePopCapability,
>(
    lattice_ring: R,
    abdlop_commitment: A,
    mlwe_envelope_pop: E,
    overrides: Lnp22VeProverEngineConstructorParamsOverrides<R, A, E>,
) -> Lnp22VeProverEngine<R, A, E> {
    Lnp22VeProverEngine::new(build_lnp22_ve_prover_engine_constructor_params(
        lattice_ring,
        abdlop_commitment,
        mlwe_envelope_pop,
        overrides,
    ))
}

/// Builds the default stateless production [`Lnp22VeProverEngine`] wired over [`LatticeRingEngine`],
/// [`AbdlopCommitmentEngine`], and [`MlweEnvelopePopEngine`].
pub fn build_default_lnp22_ve_prover_engine() -> Lnp22VeProverEngine {
    let ring = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let gauss = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let abdlop = build_abdlop_commitment_engine(
        ring,
        gauss,
        AbdlopCommitmentEngineConstructorParamsOverrides::default(),
    );
    let mlwe = build_mlwe_envelope_pop_engine(
        ring,
        gauss,
        abdlop,
        MlweEnvelopePopEngineConstructorParamsOverrides::default(),
    );
    build_lnp22_ve_prover_engine(
        ring,
        abdlop,
        mlwe,
        Lnp22VeProverEngineConstructorParamsOverrides::default(),
    )
}
