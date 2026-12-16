//! Reusable `test-support` builders for [`HashingSliceRangeProduct`] forms, views, constructor parameters, and
//! receipt-decode types.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use super::interface::{
    DecodeHashingSliceRangeParams, DecodeHashingSliceRangeSuccessReturn, HashingSliceRangeForm,
    HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams, HashingSliceRangeView,
};

const DEFAULT_SLICE_MAX_BYTES: u32 = 4_096;

/// Optional field overrides for [`build_hashing_slice_range_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingSliceRangeFormOverrides {
    /// Optional replacement `max_slice_bytes`.
    pub max_slice_bytes: Option<u32>,
}

/// Builds a valid [`HashingSliceRangeForm`] with documented defaults.
pub fn build_hashing_slice_range_form(
    overrides: HashingSliceRangeFormOverrides,
) -> HashingSliceRangeForm {
    HashingSliceRangeForm {
        max_slice_bytes: overrides.max_slice_bytes.unwrap_or(DEFAULT_SLICE_MAX_BYTES),
    }
}

/// Optional field overrides for [`build_hashing_slice_range_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingSliceRangeViewOverrides {
    /// Optional replacement `slice_start`.
    pub slice_start: Option<u64>,
    /// Optional replacement `slice_byte_length`.
    pub slice_byte_length: Option<u32>,
}

/// Builds a valid [`HashingSliceRangeView`] with documented defaults.
pub fn build_hashing_slice_range_view(
    overrides: HashingSliceRangeViewOverrides,
) -> HashingSliceRangeView {
    HashingSliceRangeView {
        slice_start: overrides.slice_start.unwrap_or(0),
        slice_byte_length: overrides.slice_byte_length.unwrap_or(1_024),
    }
}

/// Optional field overrides for [`build_hashing_slice_range_product_constructor_params`] and
/// [`build_hashing_slice_range_product`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingSliceRangeProductConstructorParamsOverrides {
    /// Optional replacement [`HashingSliceRangeForm`].
    pub form: Option<HashingSliceRangeForm>,
    /// Optional replacement [`HashingSliceRangeView`].
    pub view: Option<HashingSliceRangeView>,
}

/// Builds a valid [`HashingSliceRangeProductConstructorParams`] aligned with `form`.
pub fn build_hashing_slice_range_product_constructor_params(
    overrides: HashingSliceRangeProductConstructorParamsOverrides,
) -> HashingSliceRangeProductConstructorParams {
    let form = overrides
        .form
        .unwrap_or_else(|| build_hashing_slice_range_form(Default::default()));
    let view = overrides.view.unwrap_or_else(|| HashingSliceRangeView {
        slice_start: 0,
        slice_byte_length: 1_024_u32.min(form.max_slice_bytes),
    });
    HashingSliceRangeProductConstructorParams { form, view }
}

/// Builds a valid real [`HashingSliceRangeProduct`] via [`HashingSliceRangeProduct::try_new`].
pub fn build_hashing_slice_range_product(
    overrides: HashingSliceRangeProductConstructorParamsOverrides,
) -> HashingSliceRangeProduct {
    HashingSliceRangeProduct::try_new(build_hashing_slice_range_product_constructor_params(
        overrides,
    ))
    .expect("built HashingSliceRangeProductConstructorParams satisfy slice-range invariants")
}

/// Optional field overrides for [`build_decode_hashing_slice_range_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingSliceRangeParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<HashingSliceRangeForm>,
}

/// Builds [`DecodeHashingSliceRangeParams`] with documented defaults.
pub fn build_decode_hashing_slice_range_params(
    overrides: DecodeHashingSliceRangeParamsOverrides,
) -> DecodeHashingSliceRangeParams {
    DecodeHashingSliceRangeParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_hashing_slice_range_form(Default::default())),
    }
}

/// Optional field overrides for [`build_decode_hashing_slice_range_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHashingSliceRangeSuccessReturnOverrides {
    /// Optional replacement [`HashingSliceRangeView`].
    pub view: Option<HashingSliceRangeView>,
}

/// Builds [`DecodeHashingSliceRangeSuccessReturn`] with documented defaults.
pub fn build_decode_hashing_slice_range_success_return(
    overrides: DecodeHashingSliceRangeSuccessReturnOverrides,
) -> DecodeHashingSliceRangeSuccessReturn {
    DecodeHashingSliceRangeSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_hashing_slice_range_view(Default::default())),
    }
}
