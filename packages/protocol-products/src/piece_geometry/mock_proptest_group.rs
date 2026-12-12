//! Test-support `proptest` multi-sample seeded form builders, persisted minimal regression fixtures, and shrinking
//! malformed-encoding generators for `GroupIndexProduct`.

#![allow(clippy::expect_used)]

use canonical_codec::evm_abi::{
    EvmAbiCodec, EvmAbiCodecConstructorParams, MalformedEvmAbiStrategyParams,
    arb_malformed_evm_abi_bytes,
};
use canonical_codec::field_frame::{
    EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame, FieldFrameCodec,
    FieldFrameCodecConstructorParams, FieldFrameConstructorParams, FieldFrameSchema,
    FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
    MalformedFrameStrategyParams, arb_malformed_frame_bytes,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::sample::select;
use proptest::strategy::Union;

use super::interface::{
    EncodeGroupIndexParams, ExtentWireWidth, GROUP_INDEX_MAX_ENCODED_BYTES, GroupIndex,
    GroupIndexConstructorParams, GroupIndexForm, GroupIndexProduct, GroupIndexView,
    MAX_GROUP_INDEX, PIECE_GEOMETRY_MAX_ENCODED_BYTES, PieceGeometryWireEncoding,
};

pub(super) fn piece_geometry_schema(extent_width: ExtentWireWidth) -> FieldFrameSchema {
    let extent_descriptor = match extent_width {
        ExtentWireWidth::Uint64 => FieldDescriptor::Uint64,
        ExtentWireWidth::Uint256 => FieldDescriptor::Uint256,
    };
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint32,
            extent_descriptor,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
        ],
        max_encoded_bytes: PIECE_GEOMETRY_MAX_ENCODED_BYTES,
    })
    .expect("6-field PieceGeometry schema is valid")
}

pub(super) fn encode_raw_frame(
    wire_encoding: PieceGeometryWireEncoding,
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> Vec<u8> {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("domain-test frame fields satisfy FieldFrame bounds");
    match wire_encoding {
        PieceGeometryWireEncoding::FieldFrame => {
            FieldFrameCodec::new(FieldFrameCodecConstructorParams)
                .encode_frame(
                    EncodeFrameParams { schema },
                    EncodeFramePayload { frame: &frame },
                )
                .expect("frame encodes canonically via FieldFrameCodec")
                .bytes
        }
        PieceGeometryWireEncoding::EvmAbi => {
            EvmAbiCodec::new(EvmAbiCodecConstructorParams)
                .encode_frame(
                    EncodeFrameParams { schema },
                    EncodeFramePayload { frame: &frame },
                )
                .expect("frame encodes canonically via EvmAbiCodec")
                .bytes
        }
    }
}

fn group_index_schema() -> FieldFrameSchema {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![FieldDescriptor::Uint64],
        max_encoded_bytes: GROUP_INDEX_MAX_ENCODED_BYTES,
    })
    .expect("1-field Uint64 GroupIndex schema is valid")
}

/// Strategy parameters for `arb_malformed_group_index_product`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MalformedGroupIndexStrategyParams {
    /// Closed form descriptor attached to every emitted malformed `GroupIndexProduct`.
    pub form: GroupIndexForm,
}

/// Multi-sample seeded `proptest` builder emitting valid `GroupIndexProduct` values for `form`.
pub fn arb_group_index_product(form: GroupIndexForm) -> BoxedStrategy<GroupIndexProduct> {
    let index_strategy = prop_oneof![
        Just(0_u64),
        Just(1_u64),
        Just(u64::from(u32::MAX)),
        Just(MAX_GROUP_INDEX - 1),
        Just(MAX_GROUP_INDEX),
        0_u64..=MAX_GROUP_INDEX,
    ];
    index_strategy
        .prop_map(move |index| {
            let group_index = GroupIndex::try_new(GroupIndexConstructorParams { index })
                .expect("index in 0..=MAX_GROUP_INDEX constructs valid GroupIndex");
            GroupIndexProduct::encode(EncodeGroupIndexParams {
                form,
                view: GroupIndexView { group_index },
            })
            .expect("valid GroupIndexView encodes under GroupIndexForm")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` builder sampling across every closed form in `GroupIndexForm::ALL`.
pub fn arb_any_group_index_product() -> BoxedStrategy<GroupIndexProduct> {
    Union::new(GroupIndexForm::ALL.into_iter().map(arb_group_index_product)).boxed()
}

/// Deterministic persisted minimal regression fixtures for `GroupIndexProduct` under `form`, replayed ahead of
/// seeded `proptest` samples.
pub fn malformed_group_index_regression_fixtures(form: GroupIndexForm) -> Vec<GroupIndexProduct> {
    let schema = group_index_schema();
    let wire_encoding = form.wire_encoding();
    let canonical_zero =
        encode_raw_frame(wire_encoding, schema.clone(), vec![FieldValue::Uint64(0)]);
    let mut raw_encodings: Vec<Vec<u8>> =
        vec![Vec::new(), vec![0_u8; GROUP_INDEX_MAX_ENCODED_BYTES + 1]];
    match wire_encoding {
        PieceGeometryWireEncoding::FieldFrame => {
            raw_encodings.push(vec![0x00]);
            raw_encodings.push(canonical_zero[..10].to_vec());
            raw_encodings.push(vec![0x00, 0x02, 0x05, 0, 0, 0, 0, 0, 0, 0, 0]);
            raw_encodings.push(vec![0x00, 0x01, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0]);
            raw_encodings.push(vec![0x00, 0x01, 0x01, 0x00]);
            let mut trailing = canonical_zero;
            trailing.push(0x00);
            raw_encodings.push(trailing);
        }
        PieceGeometryWireEncoding::EvmAbi => {
            raw_encodings.push(vec![0_u8; 16]);
            raw_encodings.push(vec![0_u8; 31]);
            let mut dirty_high = canonical_zero.clone();
            dirty_high[0] = 0x01;
            raw_encodings.push(dirty_high);
            let mut dirty_boundary = canonical_zero;
            dirty_boundary[23] = 0x01;
            raw_encodings.push(dirty_boundary);
        }
    }
    for invalid_index in [MAX_GROUP_INDEX + 1, u64::MAX] {
        raw_encodings.push(encode_raw_frame(
            wire_encoding,
            schema.clone(),
            vec![FieldValue::Uint64(invalid_index)],
        ));
    }
    raw_encodings
        .into_iter()
        .map(|encoding| GroupIndexProduct { form, encoding })
        .collect()
}

/// Shrinking malformed-encoding `proptest` generator emitting wire-corrupt and domain-invalid `GroupIndexProduct`
/// wrappers under `params.form`.
pub fn arb_malformed_group_index_product(
    params: MalformedGroupIndexStrategyParams,
) -> BoxedStrategy<GroupIndexProduct> {
    let form = params.form;
    let wire_encoding = form.wire_encoding();
    let schema = group_index_schema();
    let canonical_seed =
        encode_raw_frame(wire_encoding, schema.clone(), vec![FieldValue::Uint64(42)]);

    let regression_arm = select(malformed_group_index_regression_fixtures(form)).boxed();
    let wire_arm = match wire_encoding {
        PieceGeometryWireEncoding::FieldFrame => {
            arb_malformed_frame_bytes(MalformedFrameStrategyParams {
                schema: schema.clone(),
                canonical_bytes: canonical_seed,
            })
        }
        PieceGeometryWireEncoding::EvmAbi => {
            arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
                schema: schema.clone(),
                canonical_bytes: canonical_seed,
            })
        }
    }
    .prop_map(move |encoding| GroupIndexProduct { form, encoding })
    .boxed();

    let domain_invalid_arm = prop_oneof![
        Just(MAX_GROUP_INDEX + 1),
        Just(u64::MAX),
        (MAX_GROUP_INDEX + 1)..=u64::MAX,
    ]
    .prop_map(move |invalid_index| {
        let encoding = encode_raw_frame(
            wire_encoding,
            group_index_schema(),
            vec![FieldValue::Uint64(invalid_index)],
        );
        GroupIndexProduct { form, encoding }
    })
    .boxed();

    prop_oneof![regression_arm, wire_arm, domain_invalid_arm].boxed()
}
