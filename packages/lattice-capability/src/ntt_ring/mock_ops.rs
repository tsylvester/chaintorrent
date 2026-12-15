//! Test-support `Overrides` and `build_*` builders for [`super::LatticeRingEngine`], `R_p` residue/automorphism,
//! and exact signed `Z[X]/(X^d + 1)` operation types.

#![allow(clippy::expect_used)]

use super::interface::{CyclotomicDegree, PrimeRingDescriptor, RingPolynomial, SignedPolynomial};
use super::interface_ops::{
    CenterLiftParams, CenterLiftPayload, CenterLiftSuccessReturn, EmbedSignedParams,
    EmbedSignedPayload, EmbedSignedSuccessReturn, LatticeRingEngine,
    LatticeRingEngineConstructorParams, RingAddModParams, RingAddModPayload,
    RingAddModSuccessReturn, RingConjugateAutomorphismParams, RingConjugateAutomorphismPayload,
    RingConjugateAutomorphismSuccessReturn, RingNegModParams, RingNegModPayload,
    RingNegModSuccessReturn, RingScaleModParams, RingScaleModPayload, RingScaleModSuccessReturn,
    RingSubModParams, RingSubModPayload, RingSubModSuccessReturn, SignedAddParams,
    SignedAddPayload, SignedAddSuccessReturn, SignedConjugateParams, SignedConjugatePayload,
    SignedConjugateSuccessReturn, SignedNegacyclicMulParams, SignedNegacyclicMulPayload,
    SignedNegacyclicMulSuccessReturn, SignedSubParams, SignedSubPayload, SignedSubSuccessReturn,
};
use super::mock::{
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomialConstructorParamsOverrides,
    SignedPolynomialConstructorParamsOverrides, build_prime_ring_descriptor, build_ring_polynomial,
    build_signed_polynomial,
};

/// Optional overrides for [`build_lattice_ring_engine_constructor_params`] and [`build_lattice_ring_engine`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LatticeRingEngineConstructorParamsOverrides;

/// Builds [`LatticeRingEngineConstructorParams`].
pub fn build_lattice_ring_engine_constructor_params(
    _overrides: LatticeRingEngineConstructorParamsOverrides,
) -> LatticeRingEngineConstructorParams {
    LatticeRingEngineConstructorParams
}

/// Builds a real [`LatticeRingEngine`] instance via [`LatticeRingEngine::new`].
pub fn build_lattice_ring_engine(
    overrides: LatticeRingEngineConstructorParamsOverrides,
) -> LatticeRingEngine {
    LatticeRingEngine::new(build_lattice_ring_engine_constructor_params(overrides))
}

/// Optional overrides for [`build_ring_add_mod_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingAddModParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`RingAddModParams`].
pub fn build_ring_add_mod_params(overrides: RingAddModParamsOverrides) -> RingAddModParams {
    RingAddModParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ring_add_mod_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingAddModPayloadOverrides;

/// Builds [`RingAddModPayload`], taking borrowed `lhs` and `rhs` ahead of `overrides`.
pub fn build_ring_add_mod_payload<'a>(
    lhs: &'a RingPolynomial,
    rhs: &'a RingPolynomial,
    _overrides: RingAddModPayloadOverrides,
) -> RingAddModPayload<'a> {
    RingAddModPayload { lhs, rhs }
}

/// Optional overrides for [`build_ring_add_mod_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingAddModSuccessReturnOverrides {
    /// Optional replacement `sum`.
    pub sum: Option<RingPolynomial>,
}

/// Builds [`RingAddModSuccessReturn`].
pub fn build_ring_add_mod_success_return(
    overrides: RingAddModSuccessReturnOverrides,
) -> RingAddModSuccessReturn {
    RingAddModSuccessReturn {
        sum: overrides.sum.unwrap_or_else(|| {
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ring_sub_mod_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingSubModParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`RingSubModParams`].
pub fn build_ring_sub_mod_params(overrides: RingSubModParamsOverrides) -> RingSubModParams {
    RingSubModParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ring_sub_mod_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingSubModPayloadOverrides;

/// Builds [`RingSubModPayload`], taking borrowed `lhs` and `rhs` ahead of `overrides`.
pub fn build_ring_sub_mod_payload<'a>(
    lhs: &'a RingPolynomial,
    rhs: &'a RingPolynomial,
    _overrides: RingSubModPayloadOverrides,
) -> RingSubModPayload<'a> {
    RingSubModPayload { lhs, rhs }
}

/// Optional overrides for [`build_ring_sub_mod_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingSubModSuccessReturnOverrides {
    /// Optional replacement `difference`.
    pub difference: Option<RingPolynomial>,
}

/// Builds [`RingSubModSuccessReturn`].
pub fn build_ring_sub_mod_success_return(
    overrides: RingSubModSuccessReturnOverrides,
) -> RingSubModSuccessReturn {
    RingSubModSuccessReturn {
        difference: overrides.difference.unwrap_or_else(|| {
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ring_neg_mod_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingNegModParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`RingNegModParams`].
pub fn build_ring_neg_mod_params(overrides: RingNegModParamsOverrides) -> RingNegModParams {
    RingNegModParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ring_neg_mod_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingNegModPayloadOverrides;

/// Builds [`RingNegModPayload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_ring_neg_mod_payload<'a>(
    polynomial: &'a RingPolynomial,
    _overrides: RingNegModPayloadOverrides,
) -> RingNegModPayload<'a> {
    RingNegModPayload { polynomial }
}

/// Optional overrides for [`build_ring_neg_mod_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingNegModSuccessReturnOverrides {
    /// Optional replacement `negated`.
    pub negated: Option<RingPolynomial>,
}

/// Builds [`RingNegModSuccessReturn`].
pub fn build_ring_neg_mod_success_return(
    overrides: RingNegModSuccessReturnOverrides,
) -> RingNegModSuccessReturn {
    RingNegModSuccessReturn {
        negated: overrides.negated.unwrap_or_else(|| {
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ring_scale_mod_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingScaleModParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
    /// Optional replacement `scalar`.
    pub scalar: Option<u64>,
}

/// Builds [`RingScaleModParams`].
pub fn build_ring_scale_mod_params(overrides: RingScaleModParamsOverrides) -> RingScaleModParams {
    let ring = overrides.ring.unwrap_or_else(|| {
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
    });
    let scalar = overrides.scalar.unwrap_or(2);
    RingScaleModParams { ring, scalar }
}

/// Optional overrides for [`build_ring_scale_mod_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingScaleModPayloadOverrides;

/// Builds [`RingScaleModPayload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_ring_scale_mod_payload<'a>(
    polynomial: &'a RingPolynomial,
    _overrides: RingScaleModPayloadOverrides,
) -> RingScaleModPayload<'a> {
    RingScaleModPayload { polynomial }
}

/// Optional overrides for [`build_ring_scale_mod_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingScaleModSuccessReturnOverrides {
    /// Optional replacement `scaled`.
    pub scaled: Option<RingPolynomial>,
}

/// Builds [`RingScaleModSuccessReturn`].
pub fn build_ring_scale_mod_success_return(
    overrides: RingScaleModSuccessReturnOverrides,
) -> RingScaleModSuccessReturn {
    RingScaleModSuccessReturn {
        scaled: overrides.scaled.unwrap_or_else(|| {
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ring_conjugate_automorphism_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingConjugateAutomorphismParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`RingConjugateAutomorphismParams`].
pub fn build_ring_conjugate_automorphism_params(
    overrides: RingConjugateAutomorphismParamsOverrides,
) -> RingConjugateAutomorphismParams {
    RingConjugateAutomorphismParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_ring_conjugate_automorphism_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingConjugateAutomorphismPayloadOverrides;

/// Builds [`RingConjugateAutomorphismPayload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_ring_conjugate_automorphism_payload<'a>(
    polynomial: &'a RingPolynomial,
    _overrides: RingConjugateAutomorphismPayloadOverrides,
) -> RingConjugateAutomorphismPayload<'a> {
    RingConjugateAutomorphismPayload { polynomial }
}

/// Optional overrides for [`build_ring_conjugate_automorphism_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingConjugateAutomorphismSuccessReturnOverrides {
    /// Optional replacement `conjugated`.
    pub conjugated: Option<RingPolynomial>,
}

/// Builds [`RingConjugateAutomorphismSuccessReturn`].
pub fn build_ring_conjugate_automorphism_success_return(
    overrides: RingConjugateAutomorphismSuccessReturnOverrides,
) -> RingConjugateAutomorphismSuccessReturn {
    RingConjugateAutomorphismSuccessReturn {
        conjugated: overrides.conjugated.unwrap_or_else(|| {
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_embed_signed_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EmbedSignedParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`EmbedSignedParams`].
pub fn build_embed_signed_params(overrides: EmbedSignedParamsOverrides) -> EmbedSignedParams {
    EmbedSignedParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_embed_signed_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EmbedSignedPayloadOverrides;

/// Builds [`EmbedSignedPayload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_embed_signed_payload<'a>(
    polynomial: &'a SignedPolynomial,
    _overrides: EmbedSignedPayloadOverrides,
) -> EmbedSignedPayload<'a> {
    EmbedSignedPayload { polynomial }
}

/// Optional overrides for [`build_embed_signed_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EmbedSignedSuccessReturnOverrides {
    /// Optional replacement `polynomial`.
    pub polynomial: Option<RingPolynomial>,
}

/// Builds [`EmbedSignedSuccessReturn`].
pub fn build_embed_signed_success_return(
    overrides: EmbedSignedSuccessReturnOverrides,
) -> EmbedSignedSuccessReturn {
    EmbedSignedSuccessReturn {
        polynomial: overrides.polynomial.unwrap_or_else(|| {
            build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_center_lift_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CenterLiftParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
}

/// Builds [`CenterLiftParams`].
pub fn build_center_lift_params(overrides: CenterLiftParamsOverrides) -> CenterLiftParams {
    CenterLiftParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_center_lift_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CenterLiftPayloadOverrides;

/// Builds [`CenterLiftPayload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_center_lift_payload<'a>(
    polynomial: &'a RingPolynomial,
    _overrides: CenterLiftPayloadOverrides,
) -> CenterLiftPayload<'a> {
    CenterLiftPayload { polynomial }
}

/// Optional overrides for [`build_center_lift_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CenterLiftSuccessReturnOverrides {
    /// Optional replacement `centered`.
    pub centered: Option<SignedPolynomial>,
}

/// Builds [`CenterLiftSuccessReturn`].
pub fn build_center_lift_success_return(
    overrides: CenterLiftSuccessReturnOverrides,
) -> CenterLiftSuccessReturn {
    CenterLiftSuccessReturn {
        centered: overrides.centered.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_signed_add_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignedAddParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
}

/// Builds [`SignedAddParams`].
pub fn build_signed_add_params(overrides: SignedAddParamsOverrides) -> SignedAddParams {
    SignedAddParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
    }
}

/// Optional overrides for [`build_signed_add_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignedAddPayloadOverrides;

/// Builds [`SignedAddPayload`], taking borrowed `lhs` and `rhs` ahead of `overrides`.
pub fn build_signed_add_payload<'a>(
    lhs: &'a SignedPolynomial,
    rhs: &'a SignedPolynomial,
    _overrides: SignedAddPayloadOverrides,
) -> SignedAddPayload<'a> {
    SignedAddPayload { lhs, rhs }
}

/// Optional overrides for [`build_signed_add_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedAddSuccessReturnOverrides {
    /// Optional replacement `sum`.
    pub sum: Option<SignedPolynomial>,
}

/// Builds [`SignedAddSuccessReturn`].
pub fn build_signed_add_success_return(
    overrides: SignedAddSuccessReturnOverrides,
) -> SignedAddSuccessReturn {
    SignedAddSuccessReturn {
        sum: overrides.sum.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_signed_sub_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignedSubParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
}

/// Builds [`SignedSubParams`].
pub fn build_signed_sub_params(overrides: SignedSubParamsOverrides) -> SignedSubParams {
    SignedSubParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
    }
}

/// Optional overrides for [`build_signed_sub_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignedSubPayloadOverrides;

/// Builds [`SignedSubPayload`], taking borrowed `lhs` and `rhs` ahead of `overrides`.
pub fn build_signed_sub_payload<'a>(
    lhs: &'a SignedPolynomial,
    rhs: &'a SignedPolynomial,
    _overrides: SignedSubPayloadOverrides,
) -> SignedSubPayload<'a> {
    SignedSubPayload { lhs, rhs }
}

/// Optional overrides for [`build_signed_sub_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedSubSuccessReturnOverrides {
    /// Optional replacement `difference`.
    pub difference: Option<SignedPolynomial>,
}

/// Builds [`SignedSubSuccessReturn`].
pub fn build_signed_sub_success_return(
    overrides: SignedSubSuccessReturnOverrides,
) -> SignedSubSuccessReturn {
    SignedSubSuccessReturn {
        difference: overrides.difference.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_signed_conjugate_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignedConjugateParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
}

/// Builds [`SignedConjugateParams`].
pub fn build_signed_conjugate_params(
    overrides: SignedConjugateParamsOverrides,
) -> SignedConjugateParams {
    SignedConjugateParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
    }
}

/// Optional overrides for [`build_signed_conjugate_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignedConjugatePayloadOverrides;

/// Builds [`SignedConjugatePayload`], taking borrowed `polynomial` ahead of `overrides`.
pub fn build_signed_conjugate_payload<'a>(
    polynomial: &'a SignedPolynomial,
    _overrides: SignedConjugatePayloadOverrides,
) -> SignedConjugatePayload<'a> {
    SignedConjugatePayload { polynomial }
}

/// Optional overrides for [`build_signed_conjugate_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedConjugateSuccessReturnOverrides {
    /// Optional replacement `conjugated`.
    pub conjugated: Option<SignedPolynomial>,
}

/// Builds [`SignedConjugateSuccessReturn`].
pub fn build_signed_conjugate_success_return(
    overrides: SignedConjugateSuccessReturnOverrides,
) -> SignedConjugateSuccessReturn {
    SignedConjugateSuccessReturn {
        conjugated: overrides.conjugated.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default())
        }),
    }
}

/// Optional overrides for [`build_signed_negacyclic_mul_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignedNegacyclicMulParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
}

/// Builds [`SignedNegacyclicMulParams`].
pub fn build_signed_negacyclic_mul_params(
    overrides: SignedNegacyclicMulParamsOverrides,
) -> SignedNegacyclicMulParams {
    SignedNegacyclicMulParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
    }
}

/// Optional overrides for [`build_signed_negacyclic_mul_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignedNegacyclicMulPayloadOverrides;

/// Builds [`SignedNegacyclicMulPayload`], taking borrowed `lhs` and `rhs` ahead of `overrides`.
pub fn build_signed_negacyclic_mul_payload<'a>(
    lhs: &'a SignedPolynomial,
    rhs: &'a SignedPolynomial,
    _overrides: SignedNegacyclicMulPayloadOverrides,
) -> SignedNegacyclicMulPayload<'a> {
    SignedNegacyclicMulPayload { lhs, rhs }
}

/// Optional overrides for [`build_signed_negacyclic_mul_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedNegacyclicMulSuccessReturnOverrides {
    /// Optional replacement `product`.
    pub product: Option<SignedPolynomial>,
}

/// Builds [`SignedNegacyclicMulSuccessReturn`].
pub fn build_signed_negacyclic_mul_success_return(
    overrides: SignedNegacyclicMulSuccessReturnOverrides,
) -> SignedNegacyclicMulSuccessReturn {
    SignedNegacyclicMulSuccessReturn {
        product: overrides.product.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default())
        }),
    }
}
