//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_piece_group_key_product`, `arb_malformed_single_use_piece_group_key_product`, `arb_malformed_wrapped_piece_group_key_product`, and `arb_malformed_sidecar_entry_product`).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use canonical_codec::evm_abi::{MalformedEvmAbiStrategyParams, arb_malformed_evm_abi_bytes};
use canonical_codec::field_frame::FieldValue;
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::strategy::Union;

use crate::piece_geometry::{CounterLayout, MAX_GROUP_INDEX};

use super::interface::{
    AES_256_PIECE_GROUP_KEY_BYTES, CapsuleFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarEntryFormDescriptor, WrappedPieceGroupKeyFormDescriptor,
};
use super::interface_keys_and_error::{
    PieceGroupKeyProduct, SidecarEntryProduct, SingleUsePieceGroupKeyProduct,
    WrappedPieceGroupKeyProduct,
};
use super::mock::{
    DEFAULT_BLS_G2_U_BYTE, DEFAULT_PIECE_GROUP_KEY_BYTE, DEFAULT_WRAPPED_KEY_BYTE,
    canonical_eip2537_g2_bytes,
};
use super::mock_keys_and_sidecar::{
    PieceGroupKeyProductConstructorParamsOverrides, SidecarEntryProductConstructorParamsOverrides,
    WrappedPieceGroupKeyProductConstructorParamsOverrides, build_piece_group_key_product,
    build_sidecar_entry_product, build_wrapped_piece_group_key_product,
};
use super::mock_malformed::{
    NON_ZERO_DEPLOYMENT_BYTES, NON_ZERO_DIGEST_BYTES, ZERO_BYTES64, capsule_valid_tail_fields,
    encode_raw_evm_frame, mismatched_counter_layout_code, mismatched_credential_form_code,
    mismatched_identity_scope_code, mismatched_wrap_suite_code, non_canonical_eip2537_vec,
    non_empty_evm_wire_corruption_strategy, wrap_raw_secret_bytes, wrap_raw_single_use_bytes,
};

struct CorruptSecretWireArms {
    canonical_bytes: Vec<u8>,
    wire_arms: Vec<BoxedStrategy<Vec<u8>>>,
}

fn piece_group_key_corrupt_wire_arms(
    form_descriptor: PieceGroupKeyFormDescriptor,
) -> CorruptSecretWireArms {
    let schema = form_descriptor
        .schema()
        .expect("PieceGroupKeyFormDescriptor::schema succeeds");
    let seed_product =
        build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let canonical_bytes = seed_product.encoding.expose_secret_bytes().to_vec();
    let layout = form_descriptor.counter_layout();
    let valid_key = [DEFAULT_PIECE_GROUP_KEY_BYTE; AES_256_PIECE_GROUP_KEY_BYTES];
    let zero_key = [0_u8; AES_256_PIECE_GROUP_KEY_BYTES];

    let wire_arms = vec![
        non_empty_evm_wire_corruption_strategy(schema.clone(), canonical_bytes.clone()),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(0_u8),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(mismatched_counter_layout_code(layout)),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(layout.wire_code()),
                FieldValue::Bytes64(ZERO_BYTES64),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(layout.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Uint64(MAX_GROUP_INDEX + 1),
                FieldValue::Bytes32(valid_key),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(layout.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(zero_key),
            ],
        ))
        .boxed(),
    ];
    CorruptSecretWireArms {
        canonical_bytes,
        wire_arms,
    }
}

/// Shrinking malformed-encoding `proptest` generator for [`PieceGroupKeyProduct`] under `form_descriptor`.
pub fn arb_malformed_piece_group_key_product(
    form_descriptor: PieceGroupKeyFormDescriptor,
) -> BoxedStrategy<PieceGroupKeyProduct> {
    let built = piece_group_key_corrupt_wire_arms(form_descriptor);
    let wrong_material_arm = Just(PieceGroupKeyProduct {
        form_descriptor,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::DerivedKeyMaterial,
            built.canonical_bytes,
        ),
    })
    .boxed();
    let corrupt_wire_products = Union::new(built.wire_arms)
        .prop_map(move |wire| PieceGroupKeyProduct {
            form_descriptor,
            encoding: wrap_raw_secret_bytes(SecretMaterialKind::PieceGroupKey, wire),
        })
        .boxed();
    Union::new(vec![wrong_material_arm, corrupt_wire_products]).boxed()
}

/// Shrinking malformed-encoding `proptest` generator for move-only [`SingleUsePieceGroupKeyProduct`] under `form_descriptor`.
pub fn arb_malformed_single_use_piece_group_key_product(
    form_descriptor: PieceGroupKeyFormDescriptor,
) -> BoxedStrategy<SingleUsePieceGroupKeyProduct> {
    let built = piece_group_key_corrupt_wire_arms(form_descriptor);
    let canonical_for_kind = built.canonical_bytes.clone();
    let wrong_material_arm = Just(canonical_for_kind)
        .prop_map(move |bytes| SingleUsePieceGroupKeyProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                SingleUseScope::Unscoped,
                SecretMaterialKind::DerivedKeyMaterial,
                bytes,
            ),
        })
        .boxed();
    let wrong_scope_arm = Just(built.canonical_bytes)
        .prop_map(move |bytes| SingleUsePieceGroupKeyProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                SingleUseScope::AssetScope,
                SecretMaterialKind::PieceGroupKey,
                bytes,
            ),
        })
        .boxed();
    let corrupt_wire_products = Union::new(built.wire_arms)
        .prop_map(move |wire| SingleUsePieceGroupKeyProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                SingleUseScope::Unscoped,
                SecretMaterialKind::PieceGroupKey,
                wire,
            ),
        })
        .boxed();
    Union::new(vec![
        wrong_material_arm,
        wrong_scope_arm,
        corrupt_wire_products,
    ])
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`WrappedPieceGroupKeyProduct`] under `form_descriptor`.
pub fn arb_malformed_wrapped_piece_group_key_product(
    form_descriptor: WrappedPieceGroupKeyFormDescriptor,
) -> BoxedStrategy<WrappedPieceGroupKeyProduct> {
    let schema = form_descriptor
        .schema()
        .expect("WrappedPieceGroupKeyFormDescriptor::schema succeeds");
    let seed_product = build_wrapped_piece_group_key_product(
        WrappedPieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        },
    );
    let suite = form_descriptor.wrap_suite();
    let layout = form_descriptor.counter_layout();
    let valid_key = [DEFAULT_WRAPPED_KEY_BYTE; AES_256_PIECE_GROUP_KEY_BYTES];
    let zero_key = [0_u8; AES_256_PIECE_GROUP_KEY_BYTES];

    let arms: Vec<BoxedStrategy<Vec<u8>>> = vec![
        arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema: schema.clone(),
            canonical_bytes: seed_product.encoding,
        }),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(0_u8),
                FieldValue::Uint8(layout.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(mismatched_wrap_suite_code(suite)),
                FieldValue::Uint8(layout.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(suite.wire_code()),
                FieldValue::Uint8(0_u8),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(suite.wire_code()),
                FieldValue::Uint8(mismatched_counter_layout_code(layout)),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(suite.wire_code()),
                FieldValue::Uint8(layout.wire_code()),
                FieldValue::Bytes64(ZERO_BYTES64),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(suite.wire_code()),
                FieldValue::Uint8(layout.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(ZERO_BYTES64),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(suite.wire_code()),
                FieldValue::Uint8(layout.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(MAX_GROUP_INDEX + 1),
                FieldValue::Bytes32(valid_key),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(suite.wire_code()),
                FieldValue::Uint8(layout.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(zero_key),
            ],
        ))
        .boxed(),
    ];

    Union::new(arms)
        .prop_map(move |encoding| WrappedPieceGroupKeyProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}

pub(super) struct SidecarHeaderSeed {
    pub(super) cf_code: u8,
    pub(super) scope_code: u8,
    pub(super) suite_code: u8,
    pub(super) layout_code: u8,
    pub(super) deployment_bytes: [u8; 64],
    pub(super) digest_bytes: [u8; 64],
    pub(super) group_index: u64,
    pub(super) wrapped_key_bytes: [u8; AES_256_PIECE_GROUP_KEY_BYTES],
}

pub(super) fn build_sidecar_fields(
    header: SidecarHeaderSeed,
    tail: Vec<FieldValue>,
) -> Vec<FieldValue> {
    let mut fields = Vec::with_capacity(8 + tail.len());
    fields.push(FieldValue::Uint8(header.cf_code));
    fields.push(FieldValue::Uint8(header.scope_code));
    fields.push(FieldValue::Uint8(header.suite_code));
    fields.push(FieldValue::Uint8(header.layout_code));
    fields.push(FieldValue::Bytes64(header.deployment_bytes));
    fields.push(FieldValue::Bytes64(header.digest_bytes));
    fields.push(FieldValue::Uint64(header.group_index));
    fields.push(FieldValue::Bytes32(header.wrapped_key_bytes));
    fields.extend(tail);
    fields
}

/// Shrinking malformed-encoding `proptest` generator for [`SidecarEntryProduct`] under `form_descriptor`.
pub fn arb_malformed_sidecar_entry_product(
    form_descriptor: SidecarEntryFormDescriptor,
) -> BoxedStrategy<SidecarEntryProduct> {
    let schema = form_descriptor
        .schema()
        .expect("SidecarEntryFormDescriptor::schema succeeds");
    let seed_product = build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let cf = form_descriptor.credential_form();
    let scope = form_descriptor.identity_scope();
    let suite = form_descriptor.wrap_suite();
    let layout_code = CounterLayout::AesCtr64Iv64Block.wire_code();
    let valid_key = [DEFAULT_WRAPPED_KEY_BYTE; AES_256_PIECE_GROUP_KEY_BYTES];
    let zero_key = [0_u8; AES_256_PIECE_GROUP_KEY_BYTES];
    let capsule_form = form_descriptor.capsule_form();
    let valid_tail = capsule_valid_tail_fields(capsule_form);

    let mut zero_tail = valid_tail.clone();
    if let Some(FieldValue::Bytes(first)) = zero_tail.first_mut() {
        first.fill(0);
    }

    let valid_header = || SidecarHeaderSeed {
        cf_code: cf.wire_code(),
        scope_code: scope.wire_code(),
        suite_code: suite.wire_code(),
        layout_code,
        deployment_bytes: NON_ZERO_DEPLOYMENT_BYTES,
        digest_bytes: NON_ZERO_DIGEST_BYTES,
        group_index: 0,
        wrapped_key_bytes: valid_key,
    };

    let mut arms: Vec<BoxedStrategy<Vec<u8>>> = vec![
        arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema: schema.clone(),
            canonical_bytes: seed_product.encoding,
        }),
        Just(encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    cf_code: 0_u8,
                    ..valid_header()
                },
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    cf_code: mismatched_credential_form_code(cf),
                    ..valid_header()
                },
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    scope_code: 0_u8,
                    ..valid_header()
                },
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    scope_code: mismatched_identity_scope_code(scope),
                    ..valid_header()
                },
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    suite_code: 0_u8,
                    ..valid_header()
                },
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    suite_code: mismatched_wrap_suite_code(suite),
                    ..valid_header()
                },
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    layout_code: 0_u8,
                    ..valid_header()
                },
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    deployment_bytes: ZERO_BYTES64,
                    ..valid_header()
                },
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    digest_bytes: ZERO_BYTES64,
                    ..valid_header()
                },
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    group_index: MAX_GROUP_INDEX + 1,
                    ..valid_header()
                },
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    wrapped_key_bytes: zero_key,
                    ..valid_header()
                },
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(valid_header(), zero_tail),
        ))
        .boxed(),
    ];

    if matches!(
        capsule_form,
        CapsuleFormDescriptor::BonehBoyenBls12_381Asset
            | CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement
            | CapsuleFormDescriptor::AlternativeDDualEntitlement
    ) {
        let g2_slot_idx = match capsule_form {
            CapsuleFormDescriptor::AlternativeDDualEntitlement => 2_usize,
            _ => 0_usize,
        };
        let schema_for_pad = schema;
        let tail_for_pad = valid_tail;
        arms.push(
            non_canonical_eip2537_vec(canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_U_BYTE).to_vec())
                .prop_map(move |dirty_g2| {
                    let mut mutated_tail = tail_for_pad.clone();
                    mutated_tail[g2_slot_idx] = FieldValue::Bytes(dirty_g2);
                    encode_raw_evm_frame(
                        &schema_for_pad,
                        build_sidecar_fields(
                            SidecarHeaderSeed {
                                cf_code: cf.wire_code(),
                                scope_code: scope.wire_code(),
                                suite_code: suite.wire_code(),
                                layout_code,
                                deployment_bytes: NON_ZERO_DEPLOYMENT_BYTES,
                                digest_bytes: NON_ZERO_DIGEST_BYTES,
                                group_index: 0,
                                wrapped_key_bytes: valid_key,
                            },
                            mutated_tail,
                        ),
                    )
                })
                .boxed(),
        );
    }

    Union::new(arms)
        .prop_map(move |encoding| SidecarEntryProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}
