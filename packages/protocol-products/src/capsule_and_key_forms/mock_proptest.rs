//! Multi-sample seeded `proptest` form builders (`arb_*`) for [`CapsuleProduct`], [`EncapsulatedKeyProduct`], and [`SingleUseEncapsulatedKeyProduct`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES,
};
use crate::deployment_identity::arb_parameter_set_digest;

use super::interface::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, MAX_C12_MP_CAPSULE_C_A_BYTES,
    MAX_C12_MP_CAPSULE_C_U_BYTES, MIN_C12_MP_CAPSULE_C_A_BYTES, MIN_C12_MP_CAPSULE_C_U_BYTES,
};
use super::interface_products::{
    AlternativeDCapsuleMaterialView, BonehBoyenBls12_381CapsuleMaterialView,
    BonehBoyenBn254CapsuleMaterialView, C12MpCapsuleMaterialView, CapsuleProduct,
    CapsuleProductConstructorParams, CapsuleView, EncapsulatedKeyProduct,
    EncapsulatedKeyProductConstructorParams, EncapsulatedKeyView, SingleUseEncapsulatedKeyProduct,
    SingleUseEncapsulatedKeyProductConstructorParams,
};
use super::mock::{
    canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes, wrap_derived_key_bytes,
    wrap_piece_group_key_bytes,
};

pub(super) fn arb_non_zero_fixed_bytes<const N: usize>() -> BoxedStrategy<[u8; N]> {
    let mut low_extreme = [0_u8; N];
    if let Some(last) = low_extreme.last_mut() {
        *last = 1_u8;
    }
    let mut high_bit_extreme = [0_u8; N];
    if let Some(first) = high_bit_extreme.first_mut() {
        *first = 0x80_u8;
    }
    let max_extreme = [u8::MAX; N];
    let interior = (0_usize..N, 1_u8..=u8::MAX, collection::vec(any::<u8>(), N)).prop_map(
        move |(non_zero_idx, non_zero_byte, raw)| {
            let mut arr = [0_u8; N];
            arr.copy_from_slice(&raw);
            arr[non_zero_idx] = non_zero_byte;
            arr
        },
    );
    prop_oneof![
        Just(low_extreme),
        Just(high_bit_extreme),
        Just(max_extreme),
        interior,
    ]
    .boxed()
}

pub(super) fn arb_non_zero_bounded_vec(min_len: usize, max_len: usize) -> BoxedStrategy<Vec<u8>> {
    let len_strategy = if min_len == max_len {
        Just(min_len).boxed()
    } else {
        let min_plus_one = min_len.saturating_add(1).min(max_len);
        let max_minus_one = max_len.saturating_sub(1).max(min_len);
        prop_oneof![
            Just(min_len),
            Just(min_plus_one),
            Just(max_minus_one),
            Just(max_len),
            min_len..=max_len,
        ]
        .boxed()
    };
    (
        len_strategy,
        any::<u8>(),
        any::<usize>(),
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), 1..=32),
    )
        .prop_map(move |(len, fill_byte, pos_seed, non_zero_byte, prefix)| {
            let mut out = vec![fill_byte; len];
            let overlay = prefix.len().min(len);
            out[..overlay].copy_from_slice(&prefix[..overlay]);
            let pos = pos_seed.checked_rem(len).unwrap_or(0);
            out[pos] = non_zero_byte;
            out
        })
        .boxed()
}

pub(super) fn arb_eip2537_g1_bytes() -> BoxedStrategy<[u8; BLS12_381_EIP2537_G1_BYTES]> {
    let low_extreme = canonical_eip2537_g1_bytes(1_u8);
    let high_extreme = canonical_eip2537_g1_bytes(u8::MAX);
    let interior = (
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), BLS12_381_EIP2537_G1_BYTES),
    )
        .prop_map(|(non_zero, raw)| {
            let mut arr = [0_u8; BLS12_381_EIP2537_G1_BYTES];
            arr.copy_from_slice(&raw);
            for word in arr.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
                word[..EIP2537_FP_ZERO_PAD_BYTES].fill(0);
            }
            arr[EIP2537_FP_WORD_BYTES.saturating_sub(1)] = non_zero;
            arr
        });
    prop_oneof![Just(low_extreme), Just(high_extreme), interior].boxed()
}

pub(super) fn arb_eip2537_g2_bytes() -> BoxedStrategy<[u8; BLS12_381_EIP2537_G2_BYTES]> {
    let low_extreme = canonical_eip2537_g2_bytes(1_u8);
    let high_extreme = canonical_eip2537_g2_bytes(u8::MAX);
    let interior = (
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), BLS12_381_EIP2537_G2_BYTES),
    )
        .prop_map(|(non_zero, raw)| {
            let mut arr = [0_u8; BLS12_381_EIP2537_G2_BYTES];
            arr.copy_from_slice(&raw);
            for word in arr.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
                word[..EIP2537_FP_ZERO_PAD_BYTES].fill(0);
            }
            arr[EIP2537_FP_WORD_BYTES.saturating_sub(1)] = non_zero;
            arr
        });
    prop_oneof![Just(low_extreme), Just(high_extreme), interior].boxed()
}

pub(super) fn arb_derived_key_wrapper(byte_length: usize) -> BoxedStrategy<SecretWrapper> {
    arb_non_zero_bounded_vec(byte_length, byte_length)
        .prop_map(wrap_derived_key_bytes)
        .boxed()
}

pub(super) fn arb_piece_group_key_wrapper(byte_length: usize) -> BoxedStrategy<SecretWrapper> {
    arb_non_zero_bounded_vec(byte_length, byte_length)
        .prop_map(wrap_piece_group_key_bytes)
        .boxed()
}

pub(super) fn arb_capsule_view_for_form(
    form_descriptor: CapsuleFormDescriptor,
) -> BoxedStrategy<CapsuleView> {
    match form_descriptor {
        CapsuleFormDescriptor::C12MpCat5Asset => (
            arb_parameter_set_digest(),
            arb_non_zero_bounded_vec(MIN_C12_MP_CAPSULE_C_A_BYTES, MAX_C12_MP_CAPSULE_C_A_BYTES),
            arb_non_zero_bounded_vec(MIN_C12_MP_CAPSULE_C_U_BYTES, MAX_C12_MP_CAPSULE_C_U_BYTES),
        )
            .prop_map(|(digest, c_a_bytes, c_u_bytes)| {
                CapsuleView::C12MpCat5Asset(C12MpCapsuleMaterialView {
                    parameter_set_digest: digest,
                    c_a_bytes,
                    c_u_bytes,
                })
            })
            .boxed(),
        CapsuleFormDescriptor::C12MpCat3Asset => (
            arb_parameter_set_digest(),
            arb_non_zero_bounded_vec(MIN_C12_MP_CAPSULE_C_A_BYTES, MAX_C12_MP_CAPSULE_C_A_BYTES),
            arb_non_zero_bounded_vec(MIN_C12_MP_CAPSULE_C_U_BYTES, MAX_C12_MP_CAPSULE_C_U_BYTES),
        )
            .prop_map(|(digest, c_a_bytes, c_u_bytes)| {
                CapsuleView::C12MpCat3Asset(C12MpCapsuleMaterialView {
                    parameter_set_digest: digest,
                    c_a_bytes,
                    c_u_bytes,
                })
            })
            .boxed(),
        CapsuleFormDescriptor::BonehBoyenBls12_381Asset => (
            arb_parameter_set_digest(),
            arb_eip2537_g2_bytes(),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g1_bytes(),
        )
            .prop_map(|(digest, point_u_g2, point_v_g1, point_w_g1)| {
                CapsuleView::BonehBoyenBls12_381Asset(BonehBoyenBls12_381CapsuleMaterialView {
                    parameter_set_digest: digest,
                    point_u_g2,
                    point_v_g1,
                    point_w_g1,
                })
            })
            .boxed(),
        CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement => (
            arb_parameter_set_digest(),
            arb_eip2537_g2_bytes(),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g1_bytes(),
        )
            .prop_map(|(digest, point_u_g2, point_v_g1, point_w_g1)| {
                CapsuleView::BonehBoyenBls12_381Entitlement(
                    BonehBoyenBls12_381CapsuleMaterialView {
                        parameter_set_digest: digest,
                        point_u_g2,
                        point_v_g1,
                        point_w_g1,
                    },
                )
            })
            .boxed(),
        CapsuleFormDescriptor::BonehBoyenBn254Asset => (
            arb_parameter_set_digest(),
            arb_non_zero_fixed_bytes::<BN254_EIP197_G2_BYTES>(),
            arb_non_zero_fixed_bytes::<BN254_EIP196_G1_BYTES>(),
            arb_non_zero_fixed_bytes::<BN254_EIP196_G1_BYTES>(),
        )
            .prop_map(|(digest, point_u_g2, point_v_g1, point_w_g1)| {
                CapsuleView::BonehBoyenBn254Asset(BonehBoyenBn254CapsuleMaterialView {
                    parameter_set_digest: digest,
                    point_u_g2,
                    point_v_g1,
                    point_w_g1,
                })
            })
            .boxed(),
        CapsuleFormDescriptor::BonehBoyenBn254Entitlement => (
            arb_parameter_set_digest(),
            arb_non_zero_fixed_bytes::<BN254_EIP197_G2_BYTES>(),
            arb_non_zero_fixed_bytes::<BN254_EIP196_G1_BYTES>(),
            arb_non_zero_fixed_bytes::<BN254_EIP196_G1_BYTES>(),
        )
            .prop_map(|(digest, point_u_g2, point_v_g1, point_w_g1)| {
                CapsuleView::BonehBoyenBn254Entitlement(BonehBoyenBn254CapsuleMaterialView {
                    parameter_set_digest: digest,
                    point_u_g2,
                    point_v_g1,
                    point_w_g1,
                })
            })
            .boxed(),
        CapsuleFormDescriptor::AlternativeDDualEntitlement => (
            arb_parameter_set_digest(),
            arb_non_zero_bounded_vec(MIN_C12_MP_CAPSULE_C_A_BYTES, MAX_C12_MP_CAPSULE_C_A_BYTES),
            arb_non_zero_bounded_vec(MIN_C12_MP_CAPSULE_C_U_BYTES, MAX_C12_MP_CAPSULE_C_U_BYTES),
            arb_eip2537_g2_bytes(),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g1_bytes(),
        )
            .prop_map(
                |(digest, c_a_bytes, c_u_bytes, point_u_g2, point_v_g1, point_w_g1)| {
                    CapsuleView::AlternativeDDualEntitlement(AlternativeDCapsuleMaterialView {
                        parameter_set_digest: digest,
                        c_a_bytes,
                        c_u_bytes,
                        point_u_g2,
                        point_v_g1,
                        point_w_g1,
                    })
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder for [`CapsuleProduct`] under `form_descriptor`.
pub fn arb_capsule_product_for_form(
    form_descriptor: CapsuleFormDescriptor,
) -> BoxedStrategy<CapsuleProduct> {
    arb_capsule_view_for_form(form_descriptor)
        .prop_map(move |view| {
            CapsuleProduct::try_new(CapsuleProductConstructorParams {
                form_descriptor,
                view,
            })
            .expect("seeded CapsuleView encodes validly via CapsuleProduct::try_new")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder spanning all closed [`CapsuleFormDescriptor`] variants.
pub fn arb_capsule_product() -> BoxedStrategy<CapsuleProduct> {
    Union::new(
        CapsuleFormDescriptor::ALL
            .into_iter()
            .map(arb_capsule_product_for_form),
    )
    .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`EncapsulatedKeyProduct`] under `form_descriptor`.
pub fn arb_encapsulated_key_product_for_form(
    form_descriptor: EncapsulatedKeyFormDescriptor,
) -> BoxedStrategy<EncapsulatedKeyProduct> {
    let key_len = form_descriptor.key_byte_length();
    (arb_parameter_set_digest(), arb_derived_key_wrapper(key_len))
        .prop_map(move |(parameter_set_digest, key_material)| {
            EncapsulatedKeyProduct::try_new(EncapsulatedKeyProductConstructorParams {
                form_descriptor,
                view: EncapsulatedKeyView {
                    form_descriptor,
                    parameter_set_digest,
                    key_material,
                },
            })
            .expect(
                "seeded EncapsulatedKeyView encodes validly via EncapsulatedKeyProduct::try_new",
            )
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder spanning all closed [`EncapsulatedKeyFormDescriptor`] variants.
pub fn arb_encapsulated_key_product() -> BoxedStrategy<EncapsulatedKeyProduct> {
    Union::new(
        EncapsulatedKeyFormDescriptor::ALL
            .into_iter()
            .map(arb_encapsulated_key_product_for_form),
    )
    .boxed()
}

/// Multi-sample seeded `proptest` form builder for move-only [`SingleUseEncapsulatedKeyProduct`] under `form_descriptor`.
pub fn arb_single_use_encapsulated_key_product_for_form(
    form_descriptor: EncapsulatedKeyFormDescriptor,
) -> BoxedStrategy<SingleUseEncapsulatedKeyProduct> {
    let key_len = form_descriptor.key_byte_length();
    (arb_parameter_set_digest(), arb_derived_key_wrapper(key_len))
        .prop_map(move |(parameter_set_digest, key_material)| {
            SingleUseEncapsulatedKeyProduct::try_new(
                SingleUseEncapsulatedKeyProductConstructorParams {
                    form_descriptor,
                    view: EncapsulatedKeyView {
                        form_descriptor,
                        parameter_set_digest,
                        key_material,
                    },
                },
            )
            .expect("seeded EncapsulatedKeyView encodes validly via SingleUseEncapsulatedKeyProduct::try_new")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder spanning all closed [`EncapsulatedKeyFormDescriptor`] variants for [`SingleUseEncapsulatedKeyProduct`].
pub fn arb_single_use_encapsulated_key_product() -> BoxedStrategy<SingleUseEncapsulatedKeyProduct> {
    Union::new(
        EncapsulatedKeyFormDescriptor::ALL
            .into_iter()
            .map(arb_single_use_encapsulated_key_product_for_form),
    )
    .boxed()
}
