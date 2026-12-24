//! Deterministic `criterion` microbenchmarks (`E93`) exercising checked-overflow `AES-256-CTR`
//! (`64`-bit IV ‖ `64`-bit big-endian counter) `16 KiB` (`CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES`)
//! and `4 MiB` (`PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES` / `AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES`)
//! aligned piece-group encryption and decryption throughput strictly over the public and
//! `test-support` surface of `concrete-cipher-aes-256-ctr` and `cipher-port`.

use std::collections::BTreeMap;
use std::hint::black_box;

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use cipher_port::call::{CipherCallDeps, CipherCallParams, call_cipher};
use cipher_port::declaration::{
    CipherIdentifier, CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvProduct,
    CipherIvProductConstructorParams, CipherIvView, CipherKeyCustodyMode, CipherOperation,
    CipherPlanParams, CipherSliceFormDescriptor, CipherSlicePayloadKind, CipherSliceProduct,
    CipherSliceProductConstructorParams, CipherSliceView,
};
use cipher_port::port::{
    CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherPortPayload,
};
use concrete_cipher_aes_256_ctr::concrete::{
    Aes256CtrConcreteOverrides, build_aes_256_ctr_port_handle,
};
use concrete_cipher_aes_256_ctr::declaration::{
    AES_256_CTR_COUNTER_LAYOUT, AES_256_CTR_KEY_BYTES, AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES,
    AES_256_CTR_MEMBER_IDENTIFIER,
};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, PieceGroupKeyProduct, PieceGroupKeyProductConstructorParams,
    PieceGroupKeyView,
};
use protocol_products::compatibility_suite::{PayloadCipherIv, PayloadCipherIvConstructorParams};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams,
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, EncodePieceGeometryParams, ExtentWireWidth,
    GroupIndex, GroupIndexConstructorParams, MIN_PIECE_SIZE_BYTES,
    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams,
    PieceGeometryForm, PieceGeometryProduct, PieceGeometryView, PieceGroupSize,
    PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
};

struct SliceBenchFixture {
    deps: CipherCallDeps,
    idempotency_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    piece_geometry: PieceGeometryProduct,
    iv_product: CipherIvProduct,
    key_product: PieceGroupKeyProduct,
    plaintext_slice: CipherSliceProduct,
    ciphertext_slice: CipherSliceProduct,
}

fn deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|idx| {
            let mixed = idx
                .wrapping_mul(131)
                .wrapping_add(usize::from(seed).wrapping_mul(17))
                .wrapping_add(idx >> 8);
            u8::try_from(mixed & 0xFF).unwrap_or(0)
        })
        .collect()
}

fn build_fixture(group_size_bytes: u32, seed: u8) -> Option<SliceBenchFixture> {
    let member = build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default());
    let deps = CipherCallDeps {
        members: BTreeMap::from([(AES_256_CTR_MEMBER_IDENTIFIER, member)]),
    };
    let idempotency_key = build_stage_idempotency_key(Default::default());
    let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [seed; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .ok()?;
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size: PieceSize::try_new(PieceSizeConstructorParams {
            bytes: MIN_PIECE_SIZE_BYTES,
        })
        .ok()?,
        piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
            bytes: group_size_bytes,
        })
        .ok()?,
        addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
            counter_layout: AES_256_CTR_COUNTER_LAYOUT,
            total_bytes: u128::from(group_size_bytes),
        })
        .ok()?,
    })
    .ok()?;
    let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: PieceGeometryForm::FieldFrame {
            counter_layout: AES_256_CTR_COUNTER_LAYOUT,
            extent_width: ExtentWireWidth::SixtyFour,
        },
        view: PieceGeometryView { geometry },
    })
    .ok()?;
    let iv_product = CipherIvProduct::try_new(CipherIvProductConstructorParams {
        form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
        view: CipherIvView {
            deployment_id: deployment_id.clone(),
            initialization_vector: PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
                counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                bytes: &[0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, seed],
            })
            .ok()?,
        },
    })
    .ok()?;
    let group_zero = GroupIndex::try_new(GroupIndexConstructorParams { index: 0 }).ok()?;
    let key_product = PieceGroupKeyProduct::try_new(PieceGroupKeyProductConstructorParams {
        form_descriptor: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        view: PieceGroupKeyView {
            deployment_id: deployment_id.clone(),
            group_index: group_zero,
            counter_layout: AES_256_CTR_COUNTER_LAYOUT,
            key_material: SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: AES_256_CTR_KEY_BYTES,
                },
                secret_bytes: deterministic_bytes(AES_256_CTR_KEY_BYTES, seed),
            })
            .ok()?,
        },
    })
    .ok()?;
    let slice_len = usize::try_from(group_size_bytes).ok()?;
    let plaintext_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
        view: CipherSliceView {
            payload_kind: CipherSlicePayloadKind::Plaintext,
            counter_layout: AES_256_CTR_COUNTER_LAYOUT,
            deployment_id,
            group_index: group_zero,
            group_byte_offset: 0,
            starting_block_index: 0,
            is_final_deployment_slice: true,
            slice_bytes: deterministic_bytes(slice_len, seed.wrapping_add(1)),
        },
    })
    .ok()?;

    let encrypted = call_cipher(
        &deps,
        CipherCallParams {
            identifier: CipherIdentifier::Aes256Ctr,
            plan_params: CipherPlanParams {
                operation: CipherOperation::Encrypt,
                counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
            },
        },
        CipherPortPayload {
            idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: piece_geometry.clone(),
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(iv_product.clone()),
                piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
                input_slice: plaintext_slice.clone(),
            })),
        },
    )
    .ok()?;

    Some(SliceBenchFixture {
        deps,
        idempotency_key,
        piece_geometry,
        iv_product,
        key_product,
        plaintext_slice,
        ciphertext_slice: encrypted.output_slice,
    })
}

fn bench_aes_256_ctr_piece_groups(c: &mut Criterion) {
    assert_eq!(
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES
    );

    let fixture_16k_opt = build_fixture(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, 0x11);
    assert!(
        fixture_16k_opt.is_some(),
        "16 KiB benchmark fixture construction failed"
    );
    let Some(fixture_16k) = fixture_16k_opt else {
        return;
    };
    let fixture_4m_opt = build_fixture(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, 0x22);
    assert!(
        fixture_4m_opt.is_some(),
        "4 MiB benchmark fixture construction failed"
    );
    let Some(fixture_4m) = fixture_4m_opt else {
        return;
    };

    let enc_params = CipherCallParams {
        identifier: CipherIdentifier::Aes256Ctr,
        plan_params: CipherPlanParams {
            operation: CipherOperation::Encrypt,
            counter_layout: AES_256_CTR_COUNTER_LAYOUT,
            iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
            key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
        },
    };
    let dec_params = CipherCallParams {
        identifier: CipherIdentifier::Aes256Ctr,
        plan_params: CipherPlanParams {
            operation: CipherOperation::Decrypt,
            counter_layout: AES_256_CTR_COUNTER_LAYOUT,
            iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
            key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
        },
    };

    let mut group = c.benchmark_group("aes_256_ctr_64_64_piece_groups");

    group.throughput(Throughput::Bytes(u64::from(
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    )));
    group.bench_function("encrypt_16kib_aligned_group", |b| {
        b.iter(|| {
            let output = call_cipher(
                &fixture_16k.deps,
                enc_params,
                CipherPortPayload {
                    idempotency_key: fixture_16k.idempotency_key,
                    envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                        piece_geometry: fixture_16k.piece_geometry.clone(),
                        initialization_vector: CipherIvSlotInput::MultiUseDeployment(
                            fixture_16k.iv_product.clone(),
                        ),
                        piece_group_key: CipherKeySlotInput::MultiUseInMemory(
                            fixture_16k.key_product.clone(),
                        ),
                        input_slice: fixture_16k.plaintext_slice.clone(),
                    })),
                },
            );
            assert!(output.is_ok());
            let _ = black_box(output);
        });
    });

    group.bench_function("decrypt_16kib_aligned_group", |b| {
        b.iter(|| {
            let output = call_cipher(
                &fixture_16k.deps,
                dec_params,
                CipherPortPayload {
                    idempotency_key: fixture_16k.idempotency_key,
                    envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                        piece_geometry: fixture_16k.piece_geometry.clone(),
                        initialization_vector: CipherIvSlotInput::MultiUseDeployment(
                            fixture_16k.iv_product.clone(),
                        ),
                        piece_group_key: CipherKeySlotInput::MultiUseInMemory(
                            fixture_16k.key_product.clone(),
                        ),
                        input_slice: fixture_16k.ciphertext_slice.clone(),
                    })),
                },
            );
            assert!(output.is_ok());
            let _ = black_box(output);
        });
    });

    group.throughput(Throughput::Bytes(u64::from(
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    )));
    group.bench_function("encrypt_4mib_aligned_group", |b| {
        b.iter(|| {
            let output = call_cipher(
                &fixture_4m.deps,
                enc_params,
                CipherPortPayload {
                    idempotency_key: fixture_4m.idempotency_key,
                    envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                        piece_geometry: fixture_4m.piece_geometry.clone(),
                        initialization_vector: CipherIvSlotInput::MultiUseDeployment(
                            fixture_4m.iv_product.clone(),
                        ),
                        piece_group_key: CipherKeySlotInput::MultiUseInMemory(
                            fixture_4m.key_product.clone(),
                        ),
                        input_slice: fixture_4m.plaintext_slice.clone(),
                    })),
                },
            );
            assert!(output.is_ok());
            let _ = black_box(output);
        });
    });

    group.bench_function("decrypt_4mib_aligned_group", |b| {
        b.iter(|| {
            let output = call_cipher(
                &fixture_4m.deps,
                dec_params,
                CipherPortPayload {
                    idempotency_key: fixture_4m.idempotency_key,
                    envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                        piece_geometry: fixture_4m.piece_geometry.clone(),
                        initialization_vector: CipherIvSlotInput::MultiUseDeployment(
                            fixture_4m.iv_product.clone(),
                        ),
                        piece_group_key: CipherKeySlotInput::MultiUseInMemory(
                            fixture_4m.key_product.clone(),
                        ),
                        input_slice: fixture_4m.ciphertext_slice.clone(),
                    })),
                },
            );
            assert!(output.is_ok());
            let _ = black_box(output);
        });
    });

    group.finish();
}

criterion_group!(aes_256_ctr_benches, bench_aes_256_ctr_piece_groups);
criterion_main!(aes_256_ctr_benches);
