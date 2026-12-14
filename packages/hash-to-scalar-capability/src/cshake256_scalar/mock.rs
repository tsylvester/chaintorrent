//! Test-support owned-object `CShake256ScalarHasherConstructorParamsOverrides` and `build_*` builders for
//! `CShake256ScalarHasherConstructorParams` and `CShake256ScalarHasher`.

use super::interface::{CShake256ScalarHasher, CShake256ScalarHasherConstructorParams};

/// Override fields for `build_cshake256_scalar_hasher_constructor_params` and `build_cshake256_scalar_hasher`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CShake256ScalarHasherConstructorParamsOverrides;

/// Builds `CShake256ScalarHasherConstructorParams`.
#[must_use]
pub fn build_cshake256_scalar_hasher_constructor_params(
    _overrides: CShake256ScalarHasherConstructorParamsOverrides,
) -> CShake256ScalarHasherConstructorParams {
    CShake256ScalarHasherConstructorParams
}

/// Builds a real `CShake256ScalarHasher` instance via `CShake256ScalarHasher::new`.
#[must_use]
pub fn build_cshake256_scalar_hasher(
    overrides: CShake256ScalarHasherConstructorParamsOverrides,
) -> CShake256ScalarHasher {
    CShake256ScalarHasher::new(build_cshake256_scalar_hasher_constructor_params(overrides))
}
