//! Test-support owned-object `Overrides` and `build_*` builders for `Keccak256ScalarHasher`.

use super::interface::{Keccak256ScalarHasher, Keccak256ScalarHasherConstructorParams};

/// Override fields for [`build_keccak256_scalar_hasher_constructor_params`] and [`build_keccak256_scalar_hasher`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Keccak256ScalarHasherConstructorParamsOverrides;

/// Builds [`Keccak256ScalarHasherConstructorParams`].
#[must_use]
pub fn build_keccak256_scalar_hasher_constructor_params(
    _overrides: Keccak256ScalarHasherConstructorParamsOverrides,
) -> Keccak256ScalarHasherConstructorParams {
    Keccak256ScalarHasherConstructorParams
}

/// Builds a real [`Keccak256ScalarHasher`] instance via [`Keccak256ScalarHasher::new`].
#[must_use]
pub fn build_keccak256_scalar_hasher(
    overrides: Keccak256ScalarHasherConstructorParamsOverrides,
) -> Keccak256ScalarHasher {
    Keccak256ScalarHasher::new(build_keccak256_scalar_hasher_constructor_params(overrides))
}
