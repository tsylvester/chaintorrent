//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`].

use kem_port::declaration::{KemInputSlot, KemOperation};

use super::interface::{
    C12MpCat5Error, C12MpCat5ErrorConstructorParams, C12MpCat5ErrorOrigin, C12MpCat5RefusalDetail,
};

/// Optional field overrides for [`build_c12_mp_cat5_error_constructor_params`] and [`build_c12_mp_cat5_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct C12MpCat5ErrorConstructorParamsOverrides {
    /// Optional replacement closed move-only failure origin (defaults to `InputProductReceipt` on `Issue` `ParameterSet`).
    pub origin: Option<C12MpCat5ErrorOrigin>,
}

/// Builds valid move-only [`C12MpCat5ErrorConstructorParams`] defaulting to a secret-free `InputProductReceipt` refusal on `KemOperation::Issue` / `KemInputSlot::ParameterSet`.
#[must_use]
pub fn build_c12_mp_cat5_error_constructor_params(
    overrides: C12MpCat5ErrorConstructorParamsOverrides,
) -> C12MpCat5ErrorConstructorParams {
    C12MpCat5ErrorConstructorParams {
        origin: overrides.origin.unwrap_or(C12MpCat5ErrorOrigin::Refusal(
            C12MpCat5RefusalDetail::InputProductReceipt {
                operation: KemOperation::Issue,
                slot: KemInputSlot::ParameterSet,
            },
        )),
    }
}

/// Builds a real [`C12MpCat5Error`] via [`C12MpCat5Error::new`].
#[must_use]
pub fn build_c12_mp_cat5_error(
    overrides: C12MpCat5ErrorConstructorParamsOverrides,
) -> C12MpCat5Error {
    C12MpCat5Error::new(build_c12_mp_cat5_error_constructor_params(overrides))
}
