//! Multi-sample seeded `proptest` form builders (`arb_*`) for [`PieceGroupKeyProduct`], [`SingleUsePieceGroupKeyProduct`], [`WrappedPieceGroupKeyProduct`], and [`SidecarEntryProduct`].

#![allow(clippy::expect_used)]

use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::deployment_identity::{arb_deployment_id, arb_parameter_set_digest};
use crate::piece_geometry::{
    CounterLayout, GroupIndex, GroupIndexConstructorParams, MAX_GROUP_INDEX,
};

use super::interface::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    WrappedPieceGroupKeyFormDescriptor,
};
use super::interface_keys_and_error::{
    PieceGroupKeyProduct, PieceGroupKeyProductConstructorParams, PieceGroupKeyView,
    SidecarEntryProduct, SidecarEntryProductConstructorParams, SidecarEntryView,
    SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParams,
    WrappedPieceGroupKeyProduct, WrappedPieceGroupKeyProductConstructorParams,
    WrappedPieceGroupKeyView,
};
use super::mock_proptest::{
    arb_capsule_view_for_form, arb_non_zero_fixed_bytes, arb_piece_group_key_wrapper,
};

fn arb_group_index_value() -> BoxedStrategy<GroupIndex> {
    let raw_index = prop_oneof![
        Just(0_u64),
        Just(1_u64),
        Just(u64::from(u32::MAX)),
        Just(MAX_GROUP_INDEX.saturating_sub(1)),
        Just(MAX_GROUP_INDEX),
        0_u64..=MAX_GROUP_INDEX,
    ];
    raw_index
        .prop_map(|index| {
            GroupIndex::try_new(GroupIndexConstructorParams { index })
                .expect("group index in 0..=MAX_GROUP_INDEX satisfies GroupIndex::try_new")
        })
        .boxed()
}

fn arb_counter_layout() -> BoxedStrategy<CounterLayout> {
    prop_oneof![
        Just(CounterLayout::SixtyFourIvSixtyFour),
        Just(CounterLayout::NinetySixIvThirtyTwo),
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`PieceGroupKeyProduct`] under `form_descriptor`.
pub fn arb_piece_group_key_product_for_form(
    form_descriptor: PieceGroupKeyFormDescriptor,
) -> BoxedStrategy<PieceGroupKeyProduct> {
    let counter_layout = form_descriptor.counter_layout();
    (
        arb_deployment_id(),
        arb_group_index_value(),
        arb_piece_group_key_wrapper(AES_256_PIECE_GROUP_KEY_BYTES),
    )
        .prop_map(move |(deployment_id, group_index, key_material)| {
            PieceGroupKeyProduct::try_new(PieceGroupKeyProductConstructorParams {
                form_descriptor,
                view: PieceGroupKeyView {
                    deployment_id,
                    group_index,
                    counter_layout,
                    key_material,
                },
            })
            .expect("seeded PieceGroupKeyView encodes validly via PieceGroupKeyProduct::try_new")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder spanning all closed [`PieceGroupKeyFormDescriptor`] variants.
pub fn arb_piece_group_key_product() -> BoxedStrategy<PieceGroupKeyProduct> {
    Union::new(
        PieceGroupKeyFormDescriptor::ALL
            .into_iter()
            .map(arb_piece_group_key_product_for_form),
    )
    .boxed()
}

/// Multi-sample seeded `proptest` form builder for move-only [`SingleUsePieceGroupKeyProduct`] under `form_descriptor`.
pub fn arb_single_use_piece_group_key_product_for_form(
    form_descriptor: PieceGroupKeyFormDescriptor,
) -> BoxedStrategy<SingleUsePieceGroupKeyProduct> {
    let counter_layout = form_descriptor.counter_layout();
    (
        arb_deployment_id(),
        arb_group_index_value(),
        arb_piece_group_key_wrapper(AES_256_PIECE_GROUP_KEY_BYTES),
    )
        .prop_map(move |(deployment_id, group_index, key_material)| {
            SingleUsePieceGroupKeyProduct::try_new(
                SingleUsePieceGroupKeyProductConstructorParams {
                    form_descriptor,
                    view: PieceGroupKeyView {
                        deployment_id,
                        group_index,
                        counter_layout,
                        key_material,
                    },
                },
            )
            .expect("seeded PieceGroupKeyView encodes validly via SingleUsePieceGroupKeyProduct::try_new")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder spanning all closed [`PieceGroupKeyFormDescriptor`] variants for [`SingleUsePieceGroupKeyProduct`].
pub fn arb_single_use_piece_group_key_product() -> BoxedStrategy<SingleUsePieceGroupKeyProduct> {
    Union::new(
        PieceGroupKeyFormDescriptor::ALL
            .into_iter()
            .map(arb_single_use_piece_group_key_product_for_form),
    )
    .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`WrappedPieceGroupKeyProduct`] under `form_descriptor`.
pub fn arb_wrapped_piece_group_key_product_for_form(
    form_descriptor: WrappedPieceGroupKeyFormDescriptor,
) -> BoxedStrategy<WrappedPieceGroupKeyProduct> {
    let wrap_suite = form_descriptor.wrap_suite();
    let counter_layout = form_descriptor.counter_layout();
    (
        arb_deployment_id(),
        arb_parameter_set_digest(),
        arb_group_index_value(),
        arb_non_zero_fixed_bytes::<AES_256_PIECE_GROUP_KEY_BYTES>(),
    )
        .prop_map(
            move |(deployment_id, parameter_set_digest, group_index, wrapped_key_bytes)| {
                WrappedPieceGroupKeyProduct::try_new(WrappedPieceGroupKeyProductConstructorParams {
                    form_descriptor,
                    view: WrappedPieceGroupKeyView {
                        wrap_suite,
                        counter_layout,
                        deployment_id,
                        parameter_set_digest,
                        group_index,
                        wrapped_key_bytes,
                    },
                })
                .expect(
                    "seeded WrappedPieceGroupKeyView encodes validly via WrappedPieceGroupKeyProduct::try_new",
                )
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` form builder spanning all closed [`WrappedPieceGroupKeyFormDescriptor`] variants.
pub fn arb_wrapped_piece_group_key_product() -> BoxedStrategy<WrappedPieceGroupKeyProduct> {
    Union::new(
        WrappedPieceGroupKeyFormDescriptor::ALL
            .into_iter()
            .map(arb_wrapped_piece_group_key_product_for_form),
    )
    .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`SidecarEntryProduct`] under `form_descriptor`.
pub fn arb_sidecar_entry_product_for_form(
    form_descriptor: SidecarEntryFormDescriptor,
) -> BoxedStrategy<SidecarEntryProduct> {
    let wrap_suite = form_descriptor.wrap_suite();
    let capsule_form = form_descriptor.capsule_form();
    (
        arb_counter_layout(),
        arb_deployment_id(),
        arb_group_index_value(),
        arb_capsule_view_for_form(capsule_form),
        arb_non_zero_fixed_bytes::<AES_256_PIECE_GROUP_KEY_BYTES>(),
    )
        .prop_map(
            move |(counter_layout, deployment_id, group_index, capsule, wrapped_key_bytes)| {
                SidecarEntryProduct::try_new(SidecarEntryProductConstructorParams {
                    form_descriptor,
                    view: SidecarEntryView {
                        wrap_suite,
                        counter_layout,
                        deployment_id,
                        group_index,
                        capsule,
                        wrapped_key_bytes,
                    },
                })
                .expect("seeded SidecarEntryView encodes validly via SidecarEntryProduct::try_new")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` form builder spanning all eleven closed [`SidecarEntryFormDescriptor`] variants.
pub fn arb_sidecar_entry_product() -> BoxedStrategy<SidecarEntryProduct> {
    Union::new(
        SidecarEntryFormDescriptor::ALL
            .into_iter()
            .map(arb_sidecar_entry_product_for_form),
    )
    .boxed()
}
