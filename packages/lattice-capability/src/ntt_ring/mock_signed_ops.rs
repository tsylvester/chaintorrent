//! Test-support `Overrides` and `build_*` builders for exact signed `Z[X]/(X^d + 1)` operation types in [`super`].

#![allow(clippy::expect_used)]

use super::interface::{CyclotomicDegree, SignedPolynomial};
use super::interface_ops::{
    SignedAddParams, SignedAddPayload, SignedAddSuccessReturn, SignedConjugateParams,
    SignedConjugatePayload, SignedConjugateSuccessReturn, SignedNegacyclicInnerProductParams,
    SignedNegacyclicInnerProductPayload, SignedNegacyclicInnerProductSuccessReturn,
    SignedNegacyclicMulParams, SignedNegacyclicMulPayload, SignedNegacyclicMulSuccessReturn,
    SignedSubParams, SignedSubPayload, SignedSubSuccessReturn,
};
use super::mock::{SignedPolynomialConstructorParamsOverrides, build_signed_polynomial};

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

/// Optional overrides for [`build_signed_negacyclic_inner_product_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignedNegacyclicInnerProductParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
}

/// Builds [`SignedNegacyclicInnerProductParams`].
pub fn build_signed_negacyclic_inner_product_params(
    overrides: SignedNegacyclicInnerProductParamsOverrides,
) -> SignedNegacyclicInnerProductParams {
    SignedNegacyclicInnerProductParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
    }
}

/// Optional overrides for [`build_signed_negacyclic_inner_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignedNegacyclicInnerProductPayloadOverrides;

/// Builds [`SignedNegacyclicInnerProductPayload`], taking borrowed `lhs` and `rhs` ahead of `overrides`.
pub fn build_signed_negacyclic_inner_product_payload<'a>(
    lhs: &'a [SignedPolynomial],
    rhs: &'a [SignedPolynomial],
    _overrides: SignedNegacyclicInnerProductPayloadOverrides,
) -> SignedNegacyclicInnerProductPayload<'a> {
    SignedNegacyclicInnerProductPayload { lhs, rhs }
}

/// Optional overrides for [`build_signed_negacyclic_inner_product_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedNegacyclicInnerProductSuccessReturnOverrides {
    /// Optional replacement `inner_product`.
    pub inner_product: Option<SignedPolynomial>,
}

/// Builds [`SignedNegacyclicInnerProductSuccessReturn`].
pub fn build_signed_negacyclic_inner_product_success_return(
    overrides: SignedNegacyclicInnerProductSuccessReturnOverrides,
) -> SignedNegacyclicInnerProductSuccessReturn {
    SignedNegacyclicInnerProductSuccessReturn {
        inner_product: overrides.inner_product.unwrap_or_else(|| {
            build_signed_polynomial(SignedPolynomialConstructorParamsOverrides::default())
        }),
    }
}
