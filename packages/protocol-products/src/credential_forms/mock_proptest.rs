//! Multi-sample seeded `proptest` form builders (`arb_*`) covering every closed `*FormDescriptor` variant, exact boundary extreme, and seeded interior range for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::deployment_identity::arb_parameter_set_digest;

use super::interface::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES,
    IssuanceSecretFormDescriptor, MAX_C12_MP_HINT_Z_PUB_BYTES, MAX_C12_MP_MATRIX_A_BYTES,
    MAX_C12_MP_SYNDROME_U_BYTES, MAX_C12_MP_TRAPDOOR_T0_BYTES, MIN_C12_MP_HINT_Z_PUB_BYTES,
    MIN_C12_MP_MATRIX_A_BYTES, MIN_C12_MP_SYNDROME_U_BYTES, MIN_C12_MP_TRAPDOOR_T0_BYTES,
    PAIRING_SCALAR_BYTES, ParameterSetFormDescriptor,
};
use super::interface_products::{
    AlternativeDIssuanceSecretMaterialView, AlternativeDParameterSetMaterialView,
    BonehBoyenBls12_381ParameterSetMaterialView, BonehBoyenBn254ParameterSetMaterialView,
    BonehBoyenIssuanceSecretMaterialView, C12MpIssuanceSecretMaterialView,
    C12MpParameterSetMaterialView, IssuanceSecretProduct, IssuanceSecretProductConstructorParams,
    IssuanceSecretView, ParameterSetProduct, ParameterSetProductConstructorParams,
    ParameterSetView,
};
use super::mock::{
    canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes, wrap_decrypted_credential_bytes,
    wrap_issuance_secret_bytes, wrap_protocol_witness_bytes,
};

fn arb_non_zero_fixed_bytes<const N: usize>() -> BoxedStrategy<[u8; N]> {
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

fn arb_non_zero_bounded_vec(min_len: usize, max_len: usize) -> BoxedStrategy<Vec<u8>> {
    let len_strategy = if min_len == max_len {
        Just(min_len).boxed()
    } else {
        let min_plus_one = (min_len + 1).min(max_len);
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
            let pos = pos_seed % len;
            out[pos] = non_zero_byte;
            out
        })
        .boxed()
}

fn arb_eip2537_g1_bytes() -> BoxedStrategy<[u8; BLS12_381_EIP2537_G1_BYTES]> {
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
            arr[EIP2537_FP_WORD_BYTES - 1] = non_zero;
            arr
        });
    prop_oneof![Just(low_extreme), Just(high_extreme), interior].boxed()
}

fn arb_eip2537_g2_bytes() -> BoxedStrategy<[u8; BLS12_381_EIP2537_G2_BYTES]> {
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
            arr[EIP2537_FP_WORD_BYTES - 1] = non_zero;
            arr
        });
    prop_oneof![Just(low_extreme), Just(high_extreme), interior].boxed()
}

fn arb_issuance_secret_wrapper(min_len: usize, max_len: usize) -> BoxedStrategy<SecretWrapper> {
    arb_non_zero_bounded_vec(min_len, max_len)
        .prop_map(wrap_issuance_secret_bytes)
        .boxed()
}

pub(super) fn arb_decrypted_credential_wrapper(
    min_len: usize,
    max_len: usize,
) -> BoxedStrategy<SecretWrapper> {
    arb_non_zero_bounded_vec(min_len, max_len)
        .prop_map(wrap_decrypted_credential_bytes)
        .boxed()
}

pub(super) fn arb_eip2537_g1_credential_wrapper() -> BoxedStrategy<SecretWrapper> {
    arb_eip2537_g1_bytes()
        .prop_map(|arr| wrap_decrypted_credential_bytes(arr.to_vec()))
        .boxed()
}

pub(super) fn arb_eip2537_g2_credential_wrapper() -> BoxedStrategy<SecretWrapper> {
    arb_eip2537_g2_bytes()
        .prop_map(|arr| wrap_decrypted_credential_bytes(arr.to_vec()))
        .boxed()
}

pub(super) fn arb_protocol_witness_wrapper(
    min_len: usize,
    max_len: usize,
) -> BoxedStrategy<SecretWrapper> {
    arb_non_zero_bounded_vec(min_len, max_len)
        .prop_map(wrap_protocol_witness_bytes)
        .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`ParameterSetProduct`] under `form_descriptor`.
pub fn arb_parameter_set_product_for_form(
    form_descriptor: ParameterSetFormDescriptor,
) -> BoxedStrategy<ParameterSetProduct> {
    match form_descriptor {
        ParameterSetFormDescriptor::C12MpAsset => (
            arb_parameter_set_digest(),
            arb_non_zero_bounded_vec(MIN_C12_MP_MATRIX_A_BYTES, MAX_C12_MP_MATRIX_A_BYTES),
            arb_non_zero_bounded_vec(MIN_C12_MP_SYNDROME_U_BYTES, MAX_C12_MP_SYNDROME_U_BYTES),
            arb_non_zero_bounded_vec(MIN_C12_MP_HINT_Z_PUB_BYTES, MAX_C12_MP_HINT_Z_PUB_BYTES),
        )
            .prop_map(move |(digest, matrix_a, syndrome_u, hint_z_pub)| {
                ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
                    form_descriptor,
                    view: ParameterSetView::C12MpAsset(C12MpParameterSetMaterialView {
                        parameter_set_digest: digest,
                        matrix_a_bytes: matrix_a,
                        target_syndrome_u_bytes: syndrome_u,
                        public_hint_z_pub_bytes: hint_z_pub,
                    }),
                })
                .expect("seeded C12MpAsset ParameterSetProduct encodes validly")
            })
            .boxed(),
        ParameterSetFormDescriptor::BonehBoyenBls12_381Asset
        | ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement => (
            arb_parameter_set_digest(),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g2_bytes(),
            arb_eip2537_g2_bytes(),
        )
            .prop_map(move |(digest, g1, u0, u1, g2, hpub)| {
                let inner = BonehBoyenBls12_381ParameterSetMaterialView {
                    parameter_set_digest: digest,
                    g1,
                    u0,
                    u1,
                    g2,
                    hpub,
                };
                let view = match form_descriptor {
                    ParameterSetFormDescriptor::BonehBoyenBls12_381Asset => {
                        ParameterSetView::BonehBoyenBls12_381Asset(inner)
                    }
                    _ => ParameterSetView::BonehBoyenBls12_381Entitlement(inner),
                };
                ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .expect("seeded BLS12-381 ParameterSetProduct encodes validly")
            })
            .boxed(),
        ParameterSetFormDescriptor::BonehBoyenBn254Asset
        | ParameterSetFormDescriptor::BonehBoyenBn254Entitlement => (
            arb_parameter_set_digest(),
            arb_non_zero_fixed_bytes::<BN254_EIP196_G1_BYTES>(),
            arb_non_zero_fixed_bytes::<BN254_EIP196_G1_BYTES>(),
            arb_non_zero_fixed_bytes::<BN254_EIP196_G1_BYTES>(),
            arb_non_zero_fixed_bytes::<BN254_EIP197_G2_BYTES>(),
            arb_non_zero_fixed_bytes::<BN254_EIP197_G2_BYTES>(),
        )
            .prop_map(move |(digest, g1, u0, u1, g2, hpub)| {
                let inner = BonehBoyenBn254ParameterSetMaterialView {
                    parameter_set_digest: digest,
                    g1,
                    u0,
                    u1,
                    g2,
                    hpub,
                };
                let view = match form_descriptor {
                    ParameterSetFormDescriptor::BonehBoyenBn254Asset => {
                        ParameterSetView::BonehBoyenBn254Asset(inner)
                    }
                    _ => ParameterSetView::BonehBoyenBn254Entitlement(inner),
                };
                ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .expect("seeded BN254 ParameterSetProduct encodes validly")
            })
            .boxed(),
        ParameterSetFormDescriptor::AlternativeDDualEntitlement => (
            arb_parameter_set_digest(),
            arb_non_zero_bounded_vec(MIN_C12_MP_MATRIX_A_BYTES, MAX_C12_MP_MATRIX_A_BYTES),
            arb_non_zero_bounded_vec(MIN_C12_MP_SYNDROME_U_BYTES, MAX_C12_MP_SYNDROME_U_BYTES),
            arb_non_zero_bounded_vec(MIN_C12_MP_HINT_Z_PUB_BYTES, MAX_C12_MP_HINT_Z_PUB_BYTES),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g1_bytes(),
            arb_eip2537_g2_bytes(),
            arb_eip2537_g2_bytes(),
        )
            .prop_map(
                move |(digest, matrix_a, syndrome_u, hint_z_pub, g1, u0, u1, g2, hpub)| {
                    ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
                        form_descriptor,
                        view: ParameterSetView::AlternativeDDualEntitlement(
                            AlternativeDParameterSetMaterialView {
                                parameter_set_digest: digest,
                                matrix_a_bytes: matrix_a,
                                target_syndrome_u_bytes: syndrome_u,
                                public_hint_z_pub_bytes: hint_z_pub,
                                g1,
                                u0,
                                u1,
                                g2,
                                hpub,
                            },
                        ),
                    })
                    .expect("seeded AlternativeD ParameterSetProduct encodes validly")
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`ParameterSetFormDescriptor`] variant.
pub fn arb_parameter_set_product() -> BoxedStrategy<ParameterSetProduct> {
    let arms: Vec<BoxedStrategy<ParameterSetProduct>> = ParameterSetFormDescriptor::ALL
        .into_iter()
        .map(arb_parameter_set_product_for_form)
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` form builder for [`IssuanceSecretProduct`] under `form_descriptor`.
pub fn arb_issuance_secret_product_for_form(
    form_descriptor: IssuanceSecretFormDescriptor,
) -> BoxedStrategy<IssuanceSecretProduct> {
    match form_descriptor {
        IssuanceSecretFormDescriptor::C12MpAsset => (
            arb_parameter_set_digest(),
            arb_issuance_secret_wrapper(MIN_C12_MP_TRAPDOOR_T0_BYTES, MAX_C12_MP_TRAPDOOR_T0_BYTES),
        )
            .prop_map(move |(digest, trapdoor_t0)| {
                IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
                    form_descriptor,
                    view: IssuanceSecretView::C12MpAsset(C12MpIssuanceSecretMaterialView {
                        parameter_set_digest: digest,
                        trapdoor_t0,
                    }),
                })
                .expect("seeded C12MpAsset IssuanceSecretProduct encodes validly")
            })
            .boxed(),
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset
        | IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement
        | IssuanceSecretFormDescriptor::BonehBoyenBn254Asset
        | IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => (
            arb_parameter_set_digest(),
            arb_issuance_secret_wrapper(PAIRING_SCALAR_BYTES, PAIRING_SCALAR_BYTES),
        )
            .prop_map(move |(digest, master_scalar_alpha)| {
                let inner = BonehBoyenIssuanceSecretMaterialView {
                    parameter_set_digest: digest,
                    master_scalar_alpha,
                };
                let view = match form_descriptor {
                    IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset => {
                        IssuanceSecretView::BonehBoyenBls12_381Asset(inner)
                    }
                    IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement => {
                        IssuanceSecretView::BonehBoyenBls12_381Entitlement(inner)
                    }
                    IssuanceSecretFormDescriptor::BonehBoyenBn254Asset => {
                        IssuanceSecretView::BonehBoyenBn254Asset(inner)
                    }
                    _ => IssuanceSecretView::BonehBoyenBn254Entitlement(inner),
                };
                IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .expect("seeded BonehBoyen IssuanceSecretProduct encodes validly")
            })
            .boxed(),
        IssuanceSecretFormDescriptor::AlternativeDDualEntitlement => (
            arb_parameter_set_digest(),
            arb_issuance_secret_wrapper(MIN_C12_MP_TRAPDOOR_T0_BYTES, MAX_C12_MP_TRAPDOOR_T0_BYTES),
            arb_issuance_secret_wrapper(PAIRING_SCALAR_BYTES, PAIRING_SCALAR_BYTES),
        )
            .prop_map(move |(digest, trapdoor_t0, master_scalar_alpha)| {
                IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
                    form_descriptor,
                    view: IssuanceSecretView::AlternativeDDualEntitlement(
                        AlternativeDIssuanceSecretMaterialView {
                            parameter_set_digest: digest,
                            trapdoor_t0,
                            master_scalar_alpha,
                        },
                    ),
                })
                .expect("seeded AlternativeD IssuanceSecretProduct encodes validly")
            })
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder covering every closed [`IssuanceSecretFormDescriptor`] variant.
pub fn arb_issuance_secret_product() -> BoxedStrategy<IssuanceSecretProduct> {
    let arms: Vec<BoxedStrategy<IssuanceSecretProduct>> = IssuanceSecretFormDescriptor::ALL
        .into_iter()
        .map(arb_issuance_secret_product_for_form)
        .collect();
    Union::new(arms).boxed()
}
