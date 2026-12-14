//! External `criterion` microbenchmark over the public and `test-support` surface of
//! `hash_to_scalar_capability::keccak256_scalar` across `Bn254` and `Bls12381` raw-byte and structured-frame
//! workloads.

use std::hint::black_box;

use canonical_codec::field_frame::{
    ByteLengthBoundsOverrides, FieldDescriptor, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldValue, build_byte_length_bounds,
    build_field_frame, build_field_frame_schema,
};
use criterion::Criterion;
use hash_to_scalar_capability::keccak256_scalar::{
    Keccak256ScalarHasherConstructorParamsOverrides, build_keccak256_scalar_hasher,
};
use hash_to_scalar_capability::scalar_hash_trait::{
    HashBytesToScalarParamsOverrides, HashBytesToScalarPayloadOverrides,
    HashFrameToScalarParamsOverrides, HashFrameToScalarPayloadOverrides, IHashToScalarCapability,
    ScalarFieldModulusId, ScalarHashDomainTagConstructorParamsOverrides,
    build_hash_bytes_to_scalar_params, build_hash_bytes_to_scalar_payload,
    build_hash_frame_to_scalar_params, build_hash_frame_to_scalar_payload,
    build_scalar_hash_domain_tag,
};

fn bench_keccak256_raw_bytes(criterion: &mut Criterion) {
    let hasher = build_keccak256_scalar_hasher(Keccak256ScalarHasherConstructorParamsOverrides);
    let domain_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some(String::from("chaintorrent/v1/bench/keccak256-scalar/raw")),
    });
    let raw_payload_bytes = [0xA5_u8; 256];
    let mut group = criterion.benchmark_group("keccak256_scalar_raw_bytes");

    for modulus_id in ScalarFieldModulusId::ALL {
        let base_params = build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
            modulus_id: Some(modulus_id),
            domain_tag: Some(domain_tag.clone()),
        });
        group.bench_function(modulus_id.name(), |bencher| {
            bencher.iter(|| {
                let payload = build_hash_bytes_to_scalar_payload(
                    black_box(&raw_payload_bytes),
                    HashBytesToScalarPayloadOverrides,
                );
                black_box(hasher.hash_bytes_to_scalar(black_box(base_params.clone()), payload))
            });
        });
    }

    group.finish();
}

fn bench_keccak256_structured_frame(criterion: &mut Criterion) {
    let hasher = build_keccak256_scalar_hasher(Keccak256ScalarHasherConstructorParamsOverrides);
    let domain_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some(String::from("chaintorrent/v1/bench/keccak256-scalar/frame")),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes32,
            FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(0),
                max_bytes: Some(128),
            })),
        ]),
        max_encoded_bytes: Some(512),
    });
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(true),
            FieldValue::Uint64(0x0102_0304_0506_0708),
            FieldValue::Bytes32([0x5C_u8; 32]),
            FieldValue::Bytes(vec![0x7E_u8; 64]),
        ]),
    });
    let mut group = criterion.benchmark_group("keccak256_scalar_structured_frame");

    for modulus_id in ScalarFieldModulusId::ALL {
        let base_params = build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
            modulus_id: Some(modulus_id),
            domain_tag: Some(domain_tag.clone()),
        });
        group.bench_function(modulus_id.name(), |bencher| {
            bencher.iter(|| {
                let payload = build_hash_frame_to_scalar_payload(
                    black_box(&schema),
                    black_box(&frame),
                    HashFrameToScalarPayloadOverrides,
                );
                black_box(hasher.hash_frame_to_scalar(black_box(base_params.clone()), payload))
            });
        });
    }

    group.finish();
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    bench_keccak256_raw_bytes(&mut criterion);
    bench_keccak256_structured_frame(&mut criterion);
    criterion.final_summary();
}
