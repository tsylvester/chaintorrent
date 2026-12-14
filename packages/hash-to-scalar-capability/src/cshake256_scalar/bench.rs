//! External `criterion` microbenchmark for `CShake256ScalarHasher` across `ScalarFieldModulusId::Bn254` and
//! `ScalarFieldModulusId::Bls12381` raw-byte and structured-frame workloads over the public and `test-support`
//! surface.

use std::hint::black_box;

use canonical_codec::field_frame::{
    ByteLengthBoundsOverrides, FieldDescriptor, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldValue, build_byte_length_bounds,
    build_field_frame, build_field_frame_schema,
};
use criterion::{Criterion, criterion_group, criterion_main};
use hash_to_scalar_capability::cshake256_scalar::{
    CShake256ScalarHasherConstructorParamsOverrides, build_cshake256_scalar_hasher,
};
use hash_to_scalar_capability::scalar_hash_trait::{
    HashBytesToScalarParamsOverrides, HashBytesToScalarPayloadOverrides,
    HashFrameToScalarParamsOverrides, HashFrameToScalarPayloadOverrides, IHashToScalarCapability,
    ScalarFieldModulusId, ScalarHashDomainTagConstructorParamsOverrides,
    build_hash_bytes_to_scalar_params, build_hash_bytes_to_scalar_payload,
    build_hash_frame_to_scalar_params, build_hash_frame_to_scalar_payload,
    build_scalar_hash_domain_tag,
};

fn bench_cshake256_scalar_raw_bytes(c: &mut Criterion) {
    let hasher = build_cshake256_scalar_hasher(CShake256ScalarHasherConstructorParamsOverrides);
    let domain_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some(String::from("chaintorrent/bench/cshake256-scalar/raw/v1")),
    });
    let raw_payload = [0xA5_u8; 64];

    let mut group = c.benchmark_group("cshake256_scalar_raw_bytes");
    for modulus_id in ScalarFieldModulusId::ALL {
        let params = build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
            modulus_id: Some(modulus_id),
            domain_tag: Some(domain_tag.clone()),
        });
        group.bench_function(modulus_id.name(), |b| {
            b.iter(|| {
                let payload = build_hash_bytes_to_scalar_payload(
                    black_box(&raw_payload),
                    HashBytesToScalarPayloadOverrides,
                );
                black_box(hasher.hash_bytes_to_scalar(black_box(params.clone()), payload))
            });
        });
    }
    group.finish();
}

fn bench_cshake256_scalar_structured_frame(c: &mut Criterion) {
    let hasher = build_cshake256_scalar_hasher(CShake256ScalarHasherConstructorParamsOverrides);
    let domain_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some(String::from("chaintorrent/bench/cshake256-scalar/frame/v1")),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes32,
            FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(0),
                max_bytes: Some(64),
            })),
        ]),
        max_encoded_bytes: Some(512),
    });
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(true),
            FieldValue::Uint64(0x0102_0304_0506_0708),
            FieldValue::Bytes32([0x5C_u8; 32]),
            FieldValue::Bytes(vec![0x3A_u8; 48]),
        ]),
    });

    let mut group = c.benchmark_group("cshake256_scalar_structured_frame");
    for modulus_id in ScalarFieldModulusId::ALL {
        let params = build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
            modulus_id: Some(modulus_id),
            domain_tag: Some(domain_tag.clone()),
        });
        group.bench_function(modulus_id.name(), |b| {
            b.iter(|| {
                let payload = build_hash_frame_to_scalar_payload(
                    black_box(&schema),
                    black_box(&frame),
                    HashFrameToScalarPayloadOverrides,
                );
                black_box(hasher.hash_frame_to_scalar(black_box(params.clone()), payload))
            });
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_cshake256_scalar_raw_bytes,
    bench_cshake256_scalar_structured_frame
);
criterion_main!(benches);
