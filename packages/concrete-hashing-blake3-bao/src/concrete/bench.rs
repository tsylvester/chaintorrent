//! Deterministic `criterion` microbenchmarks (`E93`) exercising classical `BLAKE3`/`Bao`
//! `1 KiB`-leaf verified-streaming Merkle, slice proof, custody-challenge, `DigestBytes64`, and
//! `ExpandXof` throughput and latency strictly over the public and `test-support` surface of
//! `concrete-hashing-blake3-bao` via `hashing_port::call::call_hashing`.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::hint::black_box;

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use concrete_hashing_blake3_bao::concrete::{
    ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingParams,
    ConstructBlake3BaoHashingPayload, construct_blake3_bao_hashing,
};
use concrete_hashing_blake3_bao::settings::{
    AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, admit_blake3_bao_settings,
};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use hashing_port::call::{HashingCallDeps, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingCustomizationMode, HashingDigestSourceInput,
    HashingDomainTag, HashingDomainTagConstructorParams, HashingIdentifier, HashingInput,
    HashingOutput, HashingSecurityTier, HashingSliceRangeForm, HashingSliceRangeProduct,
    HashingSliceRangeProductConstructorParams, HashingSliceRangeView, HashingStagePlanParams,
    HashingXofOutputTarget,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, DecodeMerkleRootParams, LeafGeometryParams,
    MerkleCodecKind, MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeRequestView,
    MerkleCustodyChallengeView, MerkleRootForm, MerkleRootView,
};

const SIXTEEN_KIB_BYTES: usize = 16_384;
const SIXTEEN_KIB_U32: u32 = 16_384;
const SIXTEEN_KIB_U64: u64 = 16_384;
const ONE_MIB_BYTES: usize = 1_048_576;
const ONE_MIB_U32: u32 = 1_048_576;
const ONE_MIB_U64: u64 = 1_048_576;

fn deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|idx| {
            let mixed = idx
                .wrapping_mul(131)
                .wrapping_add(usize::from(seed).wrapping_mul(17))
                .wrapping_add(idx >> 8);
            u8::try_from(mixed & 0xFF).expect("masked byte fits u8")
        })
        .collect()
}

fn build_call_deps() -> HashingCallDeps {
    let settings = admit_blake3_bao_settings(
        &AdmitBlake3BaoSettingsDeps {},
        AdmitBlake3BaoSettingsParams {},
        serde_json::json!({}),
    )
    .expect("empty settings admitted")
    .settings;
    let member = construct_blake3_bao_hashing(
        &ConstructBlake3BaoHashingDeps {},
        ConstructBlake3BaoHashingParams {},
        ConstructBlake3BaoHashingPayload { settings },
    )
    .expect("BLAKE3/Bao hashing member constructed")
    .member;
    HashingCallDeps {
        members: BTreeMap::from([(HashingIdentifier::Blake3Bao, member)]),
    }
}

fn make_byte_input(
    input_role: HashingByteInputRole,
    max_payload_bytes: u32,
    payload_bytes: Vec<u8>,
) -> HashingByteInputProduct {
    HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role,
            max_payload_bytes,
        },
        view: HashingByteInputView {
            input_role,
            payload_bytes,
        },
    })
    .expect("valid benchmark byte input")
}

fn bench_commit_merkle(c: &mut Criterion) {
    let deps = build_call_deps();
    let key = build_stage_idempotency_key(Default::default());
    let payload_16k = make_byte_input(
        HashingByteInputRole::EncryptedPayload,
        SIXTEEN_KIB_U32,
        deterministic_bytes(SIXTEEN_KIB_BYTES, 0x11),
    );
    let payload_1m = make_byte_input(
        HashingByteInputRole::EncryptedPayload,
        ONE_MIB_U32,
        deterministic_bytes(ONE_MIB_BYTES, 0x22),
    );
    let target_root_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };

    let mut group = c.benchmark_group("blake3_bao_commit_merkle");

    group.throughput(Throughput::Bytes(SIXTEEN_KIB_U64));
    group.bench_function("16kib_ciphertext_with_outboard", |b| {
        b.iter(|| {
            let output = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::Blake3Bao,
                    plan_params: HashingStagePlanParams::CommitMerkle {
                        target_root_form,
                        emit_outboard: true,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                        payload_bytes: payload_16k.clone(),
                        verification_secret: None,
                    }),
                },
            )
            .expect("16 KiB Ciphertext CommitMerkle succeeds");
            black_box(output);
        });
    });

    group.throughput(Throughput::Bytes(ONE_MIB_U64));
    group.bench_function("1mib_ciphertext_with_outboard", |b| {
        b.iter(|| {
            let output = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::Blake3Bao,
                    plan_params: HashingStagePlanParams::CommitMerkle {
                        target_root_form,
                        emit_outboard: true,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                        payload_bytes: payload_1m.clone(),
                        verification_secret: None,
                    }),
                },
            )
            .expect("1 MiB Ciphertext CommitMerkle succeeds");
            black_box(output);
        });
    });

    group.finish();
}

fn bench_slice_extract_and_verify(c: &mut Criterion) {
    let deps = build_call_deps();
    let key = build_stage_idempotency_key(Default::default());
    let payload_1m = make_byte_input(
        HashingByteInputRole::EncryptedPayload,
        ONE_MIB_U32,
        deterministic_bytes(ONE_MIB_BYTES, 0x33),
    );
    let ct_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let HashingOutput::CommitMerkle {
        root,
        outboard: Some(outboard),
    } = call_hashing(
        &deps,
        HashingCallParams {
            identifier: HashingIdentifier::Blake3Bao,
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form: ct_form,
                emit_outboard: true,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                payload_bytes: payload_1m.clone(),
                verification_secret: None,
            }),
        },
    )
    .expect("setup 1 MiB CommitMerkle succeeds")
    else {
        unreachable!("CommitMerkle with emit_outboard returns outboard");
    };
    let range_16k = HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
        form: HashingSliceRangeForm {
            max_slice_bytes: SIXTEEN_KIB_U32,
        },
        view: HashingSliceRangeView {
            slice_start: 131_072,
            slice_byte_length: SIXTEEN_KIB_U32,
        },
    })
    .expect("valid 16 KiB slice range");
    let HashingOutput::ExtractVerifiedSlice { verified_slice } = call_hashing(
        &deps,
        HashingCallParams {
            identifier: HashingIdentifier::Blake3Bao,
            plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                max_slice_bytes: SIXTEEN_KIB_U32,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                object_bytes: payload_1m.clone(),
                outboard: outboard.clone(),
                slice_range: range_16k.clone(),
                verification_secret: None,
            }),
        },
    )
    .expect("setup 16 KiB ExtractVerifiedSlice succeeds") else {
        unreachable!("ExtractVerifiedSlice returns verified_slice");
    };

    let mut group = c.benchmark_group("blake3_bao_verified_slice");
    group.throughput(Throughput::Bytes(SIXTEEN_KIB_U64));

    group.bench_function("extract_16kib_from_1mib", |b| {
        b.iter(|| {
            let output = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::Blake3Bao,
                    plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                        max_slice_bytes: SIXTEEN_KIB_U32,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(
                        HashingInput::ExtractVerifiedSlice {
                            object_bytes: payload_1m.clone(),
                            outboard: outboard.clone(),
                            slice_range: range_16k.clone(),
                            verification_secret: None,
                        },
                    ),
                },
            )
            .expect("ExtractVerifiedSlice succeeds");
            black_box(output);
        });
    });

    group.bench_function("verify_16kib_from_1mib", |b| {
        b.iter(|| {
            let output = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::Blake3Bao,
                    plan_params: HashingStagePlanParams::VerifySliceProof {
                        max_slice_bytes: SIXTEEN_KIB_U32,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                        expected_root: root.clone(),
                        candidate_slice: verified_slice.clone(),
                        verification_secret: None,
                    }),
                },
            )
            .expect("VerifySliceProof succeeds");
            black_box(output);
        });
    });

    group.finish();
}

fn bench_custody_answer_and_audit(c: &mut Criterion) {
    let deps = build_call_deps();
    let key = build_stage_idempotency_key(Default::default());
    let payload_1m = make_byte_input(
        HashingByteInputRole::EncryptedPayload,
        ONE_MIB_U32,
        deterministic_bytes(ONE_MIB_BYTES, 0x44),
    );
    let ct_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let HashingOutput::CommitMerkle {
        root: root_prod,
        outboard: Some(outboard),
    } = call_hashing(
        &deps,
        HashingCallParams {
            identifier: HashingIdentifier::Blake3Bao,
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form: ct_form,
                emit_outboard: true,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                payload_bytes: payload_1m.clone(),
                verification_secret: None,
            }),
        },
    )
    .expect("setup CommitMerkle succeeds")
    else {
        unreachable!("CommitMerkle emits outboard");
    };
    let MerkleRootView::Ciphertext { root, .. } = root_prod
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: ct_form,
        })
        .expect("root decodes")
        .view
    else {
        unreachable!("Ciphertext root view");
    };
    let challenged_leaf_index = 513_u64;
    let expected_leaf_byte_length = CommitmentSchemeId::Blake3Bao1k
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length: ONE_MIB_U64,
            leaf_index: challenged_leaf_index,
        })
        .expect("leaf 513 valid");
    let challenge_request =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: MerkleCustodyChallengeForm::Request {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                challenge_nonce: [0x5A_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
                target_root: root,
                total_byte_length: ONE_MIB_U64,
                challenged_leaf_index,
                expected_leaf_byte_length,
            }),
        })
        .expect("valid custody challenge request");
    let HashingOutput::AnswerCustodyChallenge { audit_packet } = call_hashing(
        &deps,
        HashingCallParams {
            identifier: HashingIdentifier::Blake3Bao,
            plan_params: HashingStagePlanParams::AnswerCustodyChallenge {
                output_codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::AnswerCustodyChallenge {
                object_bytes: payload_1m.clone(),
                outboard: Some(outboard.clone()),
                challenge_request: challenge_request.clone(),
                verification_secret: None,
            }),
        },
    )
    .expect("setup AnswerCustodyChallenge succeeds") else {
        unreachable!("AnswerCustodyChallenge emits audit packet");
    };

    let mut group = c.benchmark_group("blake3_bao_custody_challenge");
    group.throughput(Throughput::Bytes(1_024));

    group.bench_function("answer_1kib_leaf_from_1mib", |b| {
        b.iter(|| {
            let output = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::Blake3Bao,
                    plan_params: HashingStagePlanParams::AnswerCustodyChallenge {
                        output_codec_kind: MerkleCodecKind::FieldFrame,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(
                        HashingInput::AnswerCustodyChallenge {
                            object_bytes: payload_1m.clone(),
                            outboard: Some(outboard.clone()),
                            challenge_request: challenge_request.clone(),
                            verification_secret: None,
                        },
                    ),
                },
            )
            .expect("AnswerCustodyChallenge succeeds");
            black_box(output);
        });
    });

    group.bench_function("audit_1kib_leaf_from_1mib", |b| {
        b.iter(|| {
            let output = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::Blake3Bao,
                    plan_params: HashingStagePlanParams::AuditCustodyResponse,
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(
                        HashingInput::AuditCustodyResponse {
                            challenge_request: challenge_request.clone(),
                            audit_packet: audit_packet.clone(),
                            verification_secret: None,
                        },
                    ),
                },
            )
            .expect("AuditCustodyResponse succeeds");
            black_box(output);
        });
    });

    group.finish();
}

fn bench_digest_and_xof(c: &mut Criterion) {
    let deps = build_call_deps();
    let key = build_stage_idempotency_key(Default::default());
    let msg_16k = make_byte_input(
        HashingByteInputRole::DomainMessage,
        SIXTEEN_KIB_U32,
        deterministic_bytes(SIXTEEN_KIB_BYTES, 0x77),
    );
    let uncustomized = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::Uncustomized,
        tag_bytes: Vec::new(),
    })
    .expect("uncustomized tag");
    let separated = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: b"chaintorrent.bench.blake3_bao.v1".to_vec(),
    })
    .expect("domain separated tag");

    let mut group = c.benchmark_group("blake3_bao_digest_and_xof");
    group.throughput(Throughput::Bytes(SIXTEEN_KIB_U64));

    group.bench_function("digest_bytes64_16kib_uncustomized", |b| {
        b.iter(|| {
            let output = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::Blake3Bao,
                    plan_params: HashingStagePlanParams::DigestBytes64 {
                        expected_security_tier: HashingSecurityTier::Classical128,
                        domain_tag: uncustomized.clone(),
                        secret_output_form: None,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::PublicBytes(msg_16k.clone()),
                    }),
                },
            )
            .expect("DigestBytes64 succeeds");
            black_box(output);
        });
    });

    group.bench_function("expand_xof_4kib_from_16kib_domain_separated", |b| {
        b.iter(|| {
            let output = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::Blake3Bao,
                    plan_params: HashingStagePlanParams::ExpandXof {
                        expected_security_tier: HashingSecurityTier::Classical128,
                        domain_tag: separated.clone(),
                        output_target: HashingXofOutputTarget::PublicBytes {
                            output_byte_length: 4_096,
                        },
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                        public_prefix: None,
                        source: HashingDigestSourceInput::PublicBytes(msg_16k.clone()),
                    }),
                },
            )
            .expect("ExpandXof succeeds");
            black_box(output);
        });
    });

    group.finish();
}

criterion_group!(
    blake3_bao_benches,
    bench_commit_merkle,
    bench_slice_extract_and_verify,
    bench_custody_answer_and_audit,
    bench_digest_and_xof
);
criterion_main!(blake3_bao_benches);
