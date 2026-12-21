//! Deterministic fixed-order just-out-of-bounds `V1` wire-frame fixture builders for commands and single-use authorizations in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use super::interface::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, MAX_LIFECYCLE_COMMAND_ENCODED_BYTES,
    MAX_LIFECYCLE_DEADLINE_MILLIS, MAX_LIFECYCLE_LEASE_TTL_MILLIS, MAX_LIFECYCLE_UNIT_NAME_BYTES,
    MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};
use super::interface_products::{
    LifecycleAuthorizationView, LifecycleCommandProduct, LifecycleCommandProductConstructorParams,
    LifecycleCommandView, SingleUseLifecycleAuthorizationConstructorParams,
    SingleUseLifecycleAuthorizationProduct,
};
use super::mock_malformed::{authorization_frame_offsets, command_frame_offsets};
use super::mock_products::{
    wrap_untrusted_lifecycle_command_bytes, wrap_untrusted_single_use_lifecycle_authorization_bytes,
};

fn build_unit_name_out_of_bounds_frames(
    base_frame: &[u8],
    unit_len_offset: usize,
    unit_slot_offset: usize,
) -> Vec<Vec<u8>> {
    let mut zero_len = base_frame.to_vec();
    zero_len[unit_len_offset] = 0_u8;
    zero_len[unit_slot_offset..unit_slot_offset + MAX_LIFECYCLE_UNIT_NAME_BYTES].fill(0_u8);

    let mut over_len = base_frame.to_vec();
    over_len[unit_len_offset] = 65_u8;

    let mut traversal = base_frame.to_vec();
    traversal[unit_len_offset] = 4_u8;
    traversal[unit_slot_offset..unit_slot_offset + MAX_LIFECYCLE_UNIT_NAME_BYTES].fill(0_u8);
    traversal[unit_slot_offset..unit_slot_offset + 4].copy_from_slice(b"a..b");

    let mut bad_padding = base_frame.to_vec();
    bad_padding[unit_len_offset] = 1_u8;
    bad_padding[unit_slot_offset..unit_slot_offset + MAX_LIFECYCLE_UNIT_NAME_BYTES].fill(0_u8);
    bad_padding[unit_slot_offset] = b'a';
    bad_padding[unit_slot_offset + 1] = b'x';

    vec![zero_len, over_len, traversal, bad_padding]
}

/// Builds deterministic fixed-order just-out-of-bounds `V1` wire-frame [`LifecycleCommandProduct`] fixtures derived from `base_view`.
#[must_use]
pub fn build_out_of_bounds_lifecycle_command_products(
    base_view: &LifecycleCommandView,
) -> Vec<LifecycleCommandProduct> {
    let form = base_view.form_descriptor();
    let valid = LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
        form_descriptor: form,
        view: base_view.clone(),
    })
    .expect("base_view must encode as a valid LifecycleCommandProduct");
    let base_frame = valid.encoded_bytes();
    let offsets = command_frame_offsets(form);

    let mut frames = build_unit_name_out_of_bounds_frames(
        base_frame,
        offsets.unit_len_offset,
        offsets.unit_slot_offset,
    );

    let mut zero_token = base_frame.to_vec();
    zero_token[offsets.token_offset..offsets.token_offset + 8].fill(0_u8);
    frames.push(zero_token);

    let mut low_dur = base_frame.to_vec();
    let low = if offsets.is_service {
        MIN_LIFECYCLE_DEADLINE_MILLIS - 1
    } else {
        MIN_LIFECYCLE_LEASE_TTL_MILLIS - 1
    };
    low_dur[offsets.duration_offset..offsets.duration_offset + 8]
        .copy_from_slice(&low.to_be_bytes());
    frames.push(low_dur);

    let mut high_dur = base_frame.to_vec();
    let high = if offsets.is_service {
        MAX_LIFECYCLE_DEADLINE_MILLIS + 1
    } else {
        MAX_LIFECYCLE_LEASE_TTL_MILLIS + 1
    };
    high_dur[offsets.duration_offset..offsets.duration_offset + 8]
        .copy_from_slice(&high.to_be_bytes());
    frames.push(high_dur);

    let mut truncated = base_frame.to_vec();
    truncated.pop();
    frames.push(truncated);

    let mut extended = base_frame.to_vec();
    extended.push(0_u8);
    frames.push(extended);

    let mut over_max = base_frame.to_vec();
    over_max.resize(MAX_LIFECYCLE_COMMAND_ENCODED_BYTES + 1, 0_u8);
    frames.push(over_max);

    frames
        .into_iter()
        .map(|frame| wrap_untrusted_lifecycle_command_bytes(form, frame))
        .collect()
}

/// Builds deterministic fixed-order just-out-of-bounds `V1` wire-frame [`SingleUseLifecycleAuthorizationProduct`] fixtures derived from `base_view`.
#[must_use]
pub fn build_out_of_bounds_single_use_lifecycle_authorizations(
    base_view: &LifecycleAuthorizationView,
) -> Vec<SingleUseLifecycleAuthorizationProduct> {
    let form = base_view.form_descriptor();
    let valid = SingleUseLifecycleAuthorizationProduct::try_new(
        SingleUseLifecycleAuthorizationConstructorParams {
            form_descriptor: form,
            view: base_view.clone(),
        },
    )
    .expect("base_view must encode as a valid SingleUseLifecycleAuthorizationProduct");
    let base_frame = valid.encoded_bytes();
    let offsets = authorization_frame_offsets(form);

    let mut frames = build_unit_name_out_of_bounds_frames(
        base_frame,
        offsets.unit_len_offset,
        offsets.unit_slot_offset,
    );

    let mut zero_nonce = base_frame.to_vec();
    zero_nonce[offsets.nonce_offset..offsets.nonce_offset + LIFECYCLE_CONFIRMATION_NONCE_BYTES]
        .fill(0_u8);
    frames.push(zero_nonce);

    let mut zero_token = base_frame.to_vec();
    zero_token[offsets.token_offset..offsets.token_offset + 8].fill(0_u8);
    frames.push(zero_token);

    let mut zero_ts = base_frame.to_vec();
    zero_ts[offsets.ts_offset..offsets.ts_offset + 8].fill(0_u8);
    frames.push(zero_ts);

    let mut truncated = base_frame.to_vec();
    truncated.pop();
    frames.push(truncated);

    let mut extended = base_frame.to_vec();
    extended.push(0_u8);
    frames.push(extended);

    frames
        .into_iter()
        .map(|frame| wrap_untrusted_single_use_lifecycle_authorization_bytes(form, frame))
        .collect()
}
