//! Deterministic `criterion` microbenchmarks (`E93`) exercising `CT-MERKLE-512-4K-V1` over the public and
//! `test-support` surface of `concrete-hashing-ct-merkle` via `hashing_port::call::call_hashing`.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;

const FOUR_MIB_BYTES: usize = 4_194_304;
const FOUR_MIB_BYTES_U32: u32 = 4_194_304;
const TWO_MIB_BYTES: usize = 2_097_152;
const TWO_MIB_BYTES_U32: u32 = 2_097_152;
const TWO_MIB_BYTES_U64: u64 = 2_097_152;

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
};
use concrete_hashing_ct_merkle::declaration::CT_MERKLE_VERIFICATION_SECRET_BYTES;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use hashing_port::call::{HashingCallDeps, HashingCallMember, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingCustomizationMode, HashingDigestSourceInput,
    HashingDomainTag, HashingDomainTagConstructorParams, HashingIdentifier, HashingInput,
    HashingOutput, HashingSecurityTier, HashingSliceRangeForm, HashingSliceRangeProduct,
    HashingSliceRangeProductConstructorParams, HashingSliceRangeView, HashingStagePlanParams,
    HashingXofOutputTarget,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload, SharedHashingPort};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, DecodeMerkleRootParams, MerkleCodecKind,
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeRequestView,
    MerkleCustodyChallengeView, MerkleRootForm, MerkleRootView, MerkleVerificationSecretForm,
    MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParams,
    MerkleVerificationSecretView,
};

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
    let concrete = build_ct_merkle_hashing_concrete(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    );
    let declaration = concrete.member_declaration().clone();
    let port: SharedHashingPort = Arc::new(concrete);
    HashingCallDeps {
        members: BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            HashingCallMember { declaration, port },
        )]),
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

fn make_keyed_secret(seed: u8) -> MerkleVerificationSecretProduct {
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
        }),
        secret_bytes: Some(deterministic_bytes(
            CT_MERKLE_VERIFICATION_SECRET_BYTES,
            seed,
        )),
    });
    MerkleVerificationSecretProduct::try_new(MerkleVerificationSecretProductConstructorParams {
        form: MerkleVerificationSecretForm {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        view: MerkleVerificationSecretView {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            verification_secret: secret,
        },
    })
    .expect("valid benchmark verification secret")
}

fn bench_commit_merkle(c: &mut Criterion) {
    let deps = build_call_deps();
    let key = build_stage_idempotency_key(Default::default());

    let leaf_4k = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        4_096,
        deterministic_bytes(4_096, 0x11),
    );
    let multi_64k = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        65_536,
        deterministic_bytes(65_536, 0x22),
    );
    let keyed_secret = make_keyed_secret(0x33);

    let mut group = c.benchmark_group("ct_merkle_commit_merkle");

    group.throughput(Throughput::Bytes(4_096));
    group.bench_function("4k_leaf_public_cshake256_512", |b| {
        b.iter(|| {
            let output = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::CtMerkle,
                    plan_params: HashingStagePlanParams::CommitMerkle {
                        target_root_form: MerkleRootForm::PlaintextPublic {
                            codec_kind: MerkleCodecKind::FieldFrame,
                        },
                        emit_outboard: true,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                        payload_bytes: leaf_4k.clone(),
                        verification_secret: None,
                    }),
                },
            )
            .expect("4 KiB public CommitMerkle must succeed");
            black_box(output);
        });
    });

    group.throughput(Throughput::Bytes(65_536));
    group.bench_function("64k_multi_leaf_public_outboard", |b| {
        b.iter(|| {
            let output = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::CtMerkle,
                    plan_params: HashingStagePlanParams::CommitMerkle {
                        target_root_form: MerkleRootForm::PlaintextPublic {
                            codec_kind: MerkleCodecKind::FieldFrame,
                        },
                        emit_outboard: true,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                        payload_bytes: multi_64k.clone(),
                        verification_secret: None,
                    }),
                },
            )
            .expect("64 KiB public CommitMerkle must succeed");
            black_box(output);
        });
    });

    group.bench_function("64k_multi_leaf_keyed_kmac256_outboard", |b| {
        b.iter(|| {
            let output = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::CtMerkle,
                    plan_params: HashingStagePlanParams::CommitMerkle {
                        target_root_form: MerkleRootForm::PlaintextKeyed {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: MerkleCodecKind::FieldFrame,
                        },
                        emit_outboard: true,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                        payload_bytes: multi_64k.clone(),
                        verification_secret: Some(keyed_secret.clone()),
                    }),
                },
            )
            .expect("64 KiB keyed CommitMerkle must succeed");
            black_box(output);
        });
    });

    group.finish();
}

fn bench_verified_slice_16k_in_4mib(c: &mut Criterion) {
    let deps = build_call_deps();
    let key = build_stage_idempotency_key(Default::default());
    let four_mib_input = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        FOUR_MIB_BYTES_U32,
        deterministic_bytes(FOUR_MIB_BYTES, 0x44),
    );
    let commit_out = call_hashing(
        &deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                emit_outboard: true,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                payload_bytes: four_mib_input.clone(),
                verification_secret: None,
            }),
        },
    )
    .expect("4 MiB setup commit");
    let (root, outboard) = match commit_out {
        HashingOutput::CommitMerkle {
            root,
            outboard: Some(outboard),
        } => (root, outboard),
        HashingOutput::CommitMerkle { outboard: None, .. }
        | HashingOutput::ExtractVerifiedSlice { .. }
        | HashingOutput::VerifySliceProof { .. }
        | HashingOutput::AnswerCustodyChallenge { .. }
        | HashingOutput::AuditCustodyResponse { .. }
        | HashingOutput::DigestBytes64 { .. }
        | HashingOutput::ExpandXof { .. } => {
            return;
        }
    };
    let slice_range =
        HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
            form: HashingSliceRangeForm {
                max_slice_bytes: 16_384,
            },
            view: HashingSliceRangeView {
                slice_start: 65_536,
                slice_byte_length: 16_384,
            },
        })
        .expect("valid 16 KiB slice range");
    let extract_out = call_hashing(
        &deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                max_slice_bytes: 16_384,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                object_bytes: four_mib_input.clone(),
                outboard: outboard.clone(),
                slice_range: slice_range.clone(),
                verification_secret: None,
            }),
        },
    )
    .expect("16 KiB setup extract");
    let verified_slice = match extract_out {
        HashingOutput::ExtractVerifiedSlice { verified_slice } => verified_slice,
        HashingOutput::CommitMerkle { .. }
        | HashingOutput::VerifySliceProof { .. }
        | HashingOutput::AnswerCustodyChallenge { .. }
        | HashingOutput::AuditCustodyResponse { .. }
        | HashingOutput::DigestBytes64 { .. }
        | HashingOutput::ExpandXof { .. } => {
            return;
        }
    };

    let mut group = c.benchmark_group("ct_merkle_verified_slice_16k_4mib");
    group.throughput(Throughput::Bytes(16_384));

    group.bench_function("extract_verified_slice_16k_in_4mib", |b| {
        b.iter(|| {
            let out = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::CtMerkle,
                    plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                        max_slice_bytes: 16_384,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(
                        HashingInput::ExtractVerifiedSlice {
                            object_bytes: four_mib_input.clone(),
                            outboard: outboard.clone(),
                            slice_range: slice_range.clone(),
                            verification_secret: None,
                        },
                    ),
                },
            )
            .expect("ExtractVerifiedSlice must succeed");
            black_box(out);
        });
    });

    group.bench_function("verify_slice_proof_16k_in_4mib", |b| {
        b.iter(|| {
            let out = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::CtMerkle,
                    plan_params: HashingStagePlanParams::VerifySliceProof {
                        max_slice_bytes: 16_384,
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
            .expect("VerifySliceProof must succeed");
            black_box(out);
        });
    });

    group.finish();
}

fn bench_custody_challenge_5256b_9_level(c: &mut Criterion) {
    let deps = build_call_deps();
    let key = build_stage_idempotency_key(Default::default());
    let two_mib_input = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        TWO_MIB_BYTES_U32,
        deterministic_bytes(TWO_MIB_BYTES, 0x55),
    );
    let root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let commit_out = call_hashing(
        &deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form: root_form,
                emit_outboard: true,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                payload_bytes: two_mib_input.clone(),
                verification_secret: None,
            }),
        },
    )
    .expect("2 MiB setup commit");
    let (root, outboard) = match commit_out {
        HashingOutput::CommitMerkle {
            root,
            outboard: Some(outboard),
        } => (root, outboard),
        HashingOutput::CommitMerkle { outboard: None, .. }
        | HashingOutput::ExtractVerifiedSlice { .. }
        | HashingOutput::VerifySliceProof { .. }
        | HashingOutput::AnswerCustodyChallenge { .. }
        | HashingOutput::AuditCustodyResponse { .. }
        | HashingOutput::DigestBytes64 { .. }
        | HashingOutput::ExpandXof { .. } => {
            return;
        }
    };
    let decoded_root = root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: root_form,
        })
        .expect("decode root");
    let raw_root = match decoded_root.view {
        MerkleRootView::PlaintextPublic { root } => root,
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => {
            return;
        }
    };
    let challenge_request =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: MerkleCustodyChallengeForm::Request {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                challenge_nonce: [0x66_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
                target_root: raw_root,
                total_byte_length: TWO_MIB_BYTES_U64,
                challenged_leaf_index: 257,
                expected_leaf_byte_length: 4_096,
            }),
        })
        .expect("valid 9-level challenge request");
    let answer_out = call_hashing(
        &deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::AnswerCustodyChallenge {
                output_codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::AnswerCustodyChallenge {
                object_bytes: two_mib_input.clone(),
                outboard: Some(outboard.clone()),
                challenge_request: challenge_request.clone(),
                verification_secret: None,
            }),
        },
    )
    .expect("9-level setup answer");
    let audit_packet = match answer_out {
        HashingOutput::AnswerCustodyChallenge { audit_packet } => audit_packet,
        HashingOutput::CommitMerkle { .. }
        | HashingOutput::ExtractVerifiedSlice { .. }
        | HashingOutput::VerifySliceProof { .. }
        | HashingOutput::AuditCustodyResponse { .. }
        | HashingOutput::DigestBytes64 { .. }
        | HashingOutput::ExpandXof { .. } => {
            return;
        }
    };

    let mut group = c.benchmark_group("ct_merkle_custody_5256b_9_level");
    group.throughput(Throughput::Bytes(5_256));

    group.bench_function("answer_custody_challenge_5256b_9_level", |b| {
        b.iter(|| {
            let out = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::CtMerkle,
                    plan_params: HashingStagePlanParams::AnswerCustodyChallenge {
                        output_codec_kind: MerkleCodecKind::FieldFrame,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(
                        HashingInput::AnswerCustodyChallenge {
                            object_bytes: two_mib_input.clone(),
                            outboard: Some(outboard.clone()),
                            challenge_request: challenge_request.clone(),
                            verification_secret: None,
                        },
                    ),
                },
            )
            .expect("AnswerCustodyChallenge must succeed");
            black_box(out);
        });
    });

    group.bench_function("audit_custody_response_5256b_9_level", |b| {
        b.iter(|| {
            let out = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::CtMerkle,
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
            .expect("AuditCustodyResponse must succeed");
            black_box(out);
        });
    });

    group.finish();
}

fn bench_digest_and_xof(c: &mut Criterion) {
    let deps = build_call_deps();
    let key = build_stage_idempotency_key(Default::default());
    let input_4k = make_byte_input(
        HashingByteInputRole::DomainMessage,
        4_096,
        deterministic_bytes(4_096, 0x77),
    );
    let cshake_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: b"ct.bench.digest.v1".to_vec(),
    })
    .expect("valid cSHAKE tag");
    let shake_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::Uncustomized,
        tag_bytes: Vec::new(),
    })
    .expect("valid SHAKE tag");

    let mut group = c.benchmark_group("ct_merkle_digest_and_xof");
    group.throughput(Throughput::Bytes(4_096));

    group.bench_function("digest_bytes64_cshake256_4k", |b| {
        b.iter(|| {
            let out = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::CtMerkle,
                    plan_params: HashingStagePlanParams::DigestBytes64 {
                        expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                        domain_tag: cshake_tag.clone(),
                        secret_output_form: None,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                        public_prefix: None,
                        source: HashingDigestSourceInput::PublicBytes(input_4k.clone()),
                    }),
                },
            )
            .expect("DigestBytes64 must succeed");
            black_box(out);
        });
    });

    group.bench_function("expand_xof_shake256_4k_to_256b", |b| {
        b.iter(|| {
            let out = call_hashing(
                &deps,
                HashingCallParams {
                    identifier: HashingIdentifier::CtMerkle,
                    plan_params: HashingStagePlanParams::ExpandXof {
                        expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                        domain_tag: shake_tag.clone(),
                        output_target: HashingXofOutputTarget::PublicBytes {
                            output_byte_length: 256,
                        },
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                        public_prefix: None,
                        source: HashingDigestSourceInput::PublicBytes(input_4k.clone()),
                    }),
                },
            )
            .expect("ExpandXof must succeed");
            black_box(out);
        });
    });

    group.finish();
}

criterion_group!(
    concrete_benches,
    bench_commit_merkle,
    bench_verified_slice_16k_in_4mib,
    bench_custody_challenge_5256b_9_level,
    bench_digest_and_xof
);
criterion_main!(concrete_benches);
