//! Multi-sample deterministic seeded `proptest` form builders and sample-batch emitters for output single-family
//! boundary products.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, LeafGeometryParams,
    MAX_VERIFIED_SLICE_BYTES, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};

use super::interface::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingBytes64DigestForm, HashingBytes64DigestProduct,
    HashingBytes64DigestProductConstructorParams, HashingBytes64DigestView,
    HashingCustodyAuditOutcomeForm, HashingCustodyAuditOutcomeProduct,
    HashingCustodyAuditOutcomeProductConstructorParams, HashingCustodyAuditOutcomeView,
    HashingSecretXofOutputForm, HashingSecretXofOutputProduct,
    HashingSecretXofOutputProductConstructorParams, HashingSecretXofOutputView,
    HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingVerifiedBytesProductConstructorParams, HashingVerifiedBytesView, HashingXofOutputForm,
    HashingXofOutputProduct, HashingXofOutputProductConstructorParams, HashingXofOutputView,
    MAX_HASHING_SECRET_XOF_OUTPUT_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
};
use super::mock_proptest::{
    HashingFormSampleParams, append_seeded_samples, synthesize_patterned_bytes,
};

fn build_root_from_fill(scheme_id: CommitmentSchemeId, fill: u8) -> MerkleRoot {
    let non_zero = if fill == 0 { 0x5A_u8 } else { fill };
    let bytes = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [non_zero; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut buf = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            buf[..32].fill(non_zero);
            buf
        }
    };
    MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
        .expect("non-zero canonical root bytes satisfy scheme_id invariants")
}

fn build_verified_view(
    form: HashingVerifiedBytesForm,
    root: MerkleRoot,
    total_byte_length: u64,
    slice_start: u64,
    verified_bytes: Vec<u8>,
) -> HashingVerifiedBytesView {
    match form {
        HashingVerifiedBytesForm::PlaintextPublic { .. } => {
            HashingVerifiedBytesView::PlaintextPublic {
                root,
                total_byte_length,
                slice_start,
                verified_bytes,
            }
        }
        HashingVerifiedBytesForm::PlaintextKeyed { scheme_id, .. } => {
            HashingVerifiedBytesView::PlaintextKeyed {
                scheme_id,
                root,
                total_byte_length,
                slice_start,
                verified_bytes,
            }
        }
        HashingVerifiedBytesForm::Ciphertext { scheme_id, .. } => {
            HashingVerifiedBytesView::Ciphertext {
                scheme_id,
                root,
                total_byte_length,
                slice_start,
                verified_bytes,
            }
        }
        HashingVerifiedBytesForm::Sidecar { scheme_id, .. } => HashingVerifiedBytesView::Sidecar {
            scheme_id,
            root,
            total_byte_length,
            slice_start,
            verified_bytes,
        },
    }
}

/// Seeded `proptest` strategy emitting valid [`HashingVerifiedBytesProduct`] instances for `form`, covering `0`-byte
/// root-leaf, `1`-byte, leaf, ceiling, end-of-object, and interior slice geometries.
pub fn arb_hashing_verified_bytes_product(
    form: HashingVerifiedBytesForm,
) -> BoxedStrategy<HashingVerifiedBytesProduct> {
    let scheme_id = form.scheme_id();
    let max_slice = usize::try_from(form.max_slice_bytes())
        .unwrap_or(MAX_VERIFIED_SLICE_BYTES)
        .min(MAX_VERIFIED_SLICE_BYTES);
    if max_slice == 0 {
        return (1_u8..=u8::MAX)
            .prop_map(move |fill| {
                let root = build_root_from_fill(scheme_id, fill);
                HashingVerifiedBytesProduct::try_new(HashingVerifiedBytesProductConstructorParams {
                    form,
                    view: build_verified_view(form, root, 0, 0, Vec::new()),
                })
                .expect("0-byte verified-bytes product satisfies max_slice_bytes == 0")
            })
            .boxed();
    }
    let cap = max_slice.min(16_384);
    let leaf = scheme_id.leaf_byte_length().min(cap).max(1);
    let case_strategy = prop_oneof![
        Just((0_u64, 0_u64, 0_usize)),
        Just((1_u64, 0_u64, 1_usize)),
        Just((u64::try_from(leaf).unwrap_or(1), 0_u64, leaf)),
        Just((u64::try_from(cap).unwrap_or(1) + 512, 512_u64, cap)),
        (1_usize..=cap, 0_u64..=8_192_u64, 0_u64..=8_192_u64).prop_map(|(len, start, extra)| {
            let len_u64 = u64::try_from(len).unwrap_or(1);
            let total = start + len_u64 + extra;
            (total, start, len)
        }),
    ];
    (
        case_strategy,
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), 1..=16),
    )
        .prop_map(move |((total, start, len), fill, pattern)| {
            let root = build_root_from_fill(scheme_id, fill);
            let verified_bytes = synthesize_patterned_bytes(&pattern, len);
            HashingVerifiedBytesProduct::try_new(HashingVerifiedBytesProductConstructorParams {
                form,
                view: build_verified_view(form, root, total, start, verified_bytes),
            })
            .expect("arb_hashing_verified_bytes_product sample satisfies form bounds")
        })
        .boxed()
}

/// Emits deterministic boundary samples (`0`-byte root-leaf, `1`-byte, leaf, and `form.max_slice_bytes()`) followed by
/// seeded `proptest` interior instances for `form`.
pub fn build_hashing_verified_bytes_form_samples(
    form: HashingVerifiedBytesForm,
    params: HashingFormSampleParams,
) -> Vec<HashingVerifiedBytesProduct> {
    let scheme_id = form.scheme_id();
    let root = build_root_from_fill(scheme_id, 0x6B);
    let max_slice = usize::try_from(form.max_slice_bytes())
        .unwrap_or(MAX_VERIFIED_SLICE_BYTES)
        .min(MAX_VERIFIED_SLICE_BYTES);
    let mut samples = vec![
        HashingVerifiedBytesProduct::try_new(HashingVerifiedBytesProductConstructorParams {
            form,
            view: build_verified_view(form, root, 0, 0, Vec::new()),
        })
        .expect("0-byte verified-bytes boundary sample is valid"),
    ];
    if max_slice > 0 {
        let leaf = scheme_id.leaf_byte_length().min(max_slice).max(1);
        let mut lengths = vec![1_usize, leaf, max_slice];
        lengths.sort_unstable();
        lengths.dedup();
        for len in lengths {
            let len_u64 = u64::try_from(len).unwrap_or(1);
            samples.push(
                HashingVerifiedBytesProduct::try_new(
                    HashingVerifiedBytesProductConstructorParams {
                        form,
                        view: build_verified_view(
                            form,
                            root,
                            len_u64 + 128,
                            128,
                            synthesize_patterned_bytes(b"verified-sample", len),
                        ),
                    },
                )
                .expect("non-empty verified-bytes boundary sample is valid"),
            );
        }
    }
    append_seeded_samples(
        &mut samples,
        arb_hashing_verified_bytes_product(form),
        params,
    );
    samples
}

/// Seeded `proptest` strategy emitting valid [`HashingCustodyAuditOutcomeProduct`] instances for `form`, covering
/// `0`-byte root-leaf, `1`-byte, single-leaf, multi-leaf partial tail, and `9`-level `512`-leaf trees.
pub fn arb_hashing_custody_audit_outcome_product(
    form: HashingCustodyAuditOutcomeForm,
) -> BoxedStrategy<HashingCustodyAuditOutcomeProduct> {
    let scheme_id = form.scheme_id;
    let leaf_u64 = u64::try_from(scheme_id.leaf_byte_length()).unwrap_or(4_096);
    let geom_strategy = prop_oneof![
        Just((0_u64, 0_u64)),
        Just((1_u64, 0_u64)),
        Just((leaf_u64, 0_u64)),
        Just((leaf_u64 * 4 + 137, 4_u64)),
        Just((leaf_u64 * 512, 511_u64)),
        (1_u64..=(leaf_u64 * 512)).prop_flat_map(move |total| {
            let count = scheme_id.total_leaf_count(total);
            (0_u64..count).prop_map(move |idx| (total, idx))
        }),
    ];
    (geom_strategy, 1_u8..=u8::MAX, 1_u8..=u8::MAX)
        .prop_map(
            move |((total_byte_length, challenged_leaf_index), nonce_fill, root_fill)| {
                let verified_leaf_byte_length = scheme_id
                    .expected_leaf_byte_length(LeafGeometryParams {
                        total_byte_length,
                        leaf_index: challenged_leaf_index,
                    })
                    .expect(
                        "challenged_leaf_index < total_leaf_count has a valid leaf byte length",
                    );
                let target_root = build_root_from_fill(scheme_id, root_fill);
                HashingCustodyAuditOutcomeProduct::try_new(
                    HashingCustodyAuditOutcomeProductConstructorParams {
                        form,
                        view: HashingCustodyAuditOutcomeView {
                            scheme_id,
                            challenge_nonce: [nonce_fill; CUSTODY_CHALLENGE_NONCE_BYTES],
                            target_root,
                            total_byte_length,
                            challenged_leaf_index,
                            verified_leaf_byte_length,
                        },
                    },
                )
                .expect("arb_hashing_custody_audit_outcome_product sample satisfies leaf geometry")
            },
        )
        .boxed()
}

/// Emits deterministic boundary samples (`0`-byte root-leaf, `1`-byte, full leaf, partial tail leaf, and `512`-leaf
/// tree) followed by seeded `proptest` interior instances for `form`.
pub fn build_hashing_custody_audit_outcome_form_samples(
    form: HashingCustodyAuditOutcomeForm,
    params: HashingFormSampleParams,
) -> Vec<HashingCustodyAuditOutcomeProduct> {
    let scheme_id = form.scheme_id;
    let leaf_u64 = u64::try_from(scheme_id.leaf_byte_length()).unwrap_or(4_096);
    let target_root = build_root_from_fill(scheme_id, 0x73);
    let boundary_pairs = [
        (0_u64, 0_u64),
        (1_u64, 0_u64),
        (leaf_u64, 0_u64),
        (leaf_u64 * 3 + 19, 3_u64),
        (leaf_u64 * 512, 511_u64),
    ];
    let mut samples: Vec<HashingCustodyAuditOutcomeProduct> = boundary_pairs
        .into_iter()
        .map(|(total_byte_length, challenged_leaf_index)| {
            let verified_leaf_byte_length = scheme_id
                .expected_leaf_byte_length(LeafGeometryParams {
                    total_byte_length,
                    leaf_index: challenged_leaf_index,
                })
                .expect("boundary challenged_leaf_index has a valid leaf length");
            HashingCustodyAuditOutcomeProduct::try_new(
                HashingCustodyAuditOutcomeProductConstructorParams {
                    form,
                    view: HashingCustodyAuditOutcomeView {
                        scheme_id,
                        challenge_nonce: [0xC4_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
                        target_root,
                        total_byte_length,
                        challenged_leaf_index,
                        verified_leaf_byte_length,
                    },
                },
            )
            .expect("boundary custody-audit outcome sample is valid")
        })
        .collect();
    append_seeded_samples(
        &mut samples,
        arb_hashing_custody_audit_outcome_product(form),
        params,
    );
    samples
}

/// Seeded `proptest` strategy emitting valid [`HashingBytes64DigestProduct`] instances for `form`.
pub fn arb_hashing_bytes64_digest_product(
    form: HashingBytes64DigestForm,
) -> BoxedStrategy<HashingBytes64DigestProduct> {
    collection::vec(any::<u8>(), 1..=64)
        .prop_map(move |pattern| {
            let vec_bytes = synthesize_patterned_bytes(&pattern, BYTES64_DIGEST_BYTE_LENGTH);
            let mut digest_bytes = [0_u8; BYTES64_DIGEST_BYTE_LENGTH];
            digest_bytes.copy_from_slice(&vec_bytes);
            HashingBytes64DigestProduct::try_new(HashingBytes64DigestProductConstructorParams {
                form,
                view: HashingBytes64DigestView {
                    security_tier: form.security_tier,
                    customization_mode: form.customization_mode,
                    digest_bytes,
                },
            })
            .expect("arb_hashing_bytes64_digest_product view matches form")
        })
        .boxed()
}

/// Emits deterministic boundary `64`-byte digests (`[0x00; 64]`, `[0x55; 64]`, `[0xFF; 64]`) followed by seeded
/// `proptest` samples for `form`.
pub fn build_hashing_bytes64_digest_form_samples(
    form: HashingBytes64DigestForm,
    params: HashingFormSampleParams,
) -> Vec<HashingBytes64DigestProduct> {
    let mut samples: Vec<HashingBytes64DigestProduct> = [0x00_u8, 0x55_u8, 0xFF_u8]
        .into_iter()
        .map(|fill| {
            HashingBytes64DigestProduct::try_new(HashingBytes64DigestProductConstructorParams {
                form,
                view: HashingBytes64DigestView {
                    security_tier: form.security_tier,
                    customization_mode: form.customization_mode,
                    digest_bytes: [fill; BYTES64_DIGEST_BYTE_LENGTH],
                },
            })
            .expect("boundary bytes64 digest sample matches form")
        })
        .collect();
    append_seeded_samples(
        &mut samples,
        arb_hashing_bytes64_digest_product(form),
        params,
    );
    samples
}

/// Seeded `proptest` strategy emitting valid [`HashingXofOutputProduct`] instances for `form`.
pub fn arb_hashing_xof_output_product(
    form: HashingXofOutputForm,
) -> BoxedStrategy<HashingXofOutputProduct> {
    let len = usize::try_from(form.output_byte_length)
        .unwrap_or(1)
        .clamp(1, MAX_HASHING_XOF_OUTPUT_BYTES);
    collection::vec(any::<u8>(), 1..=32)
        .prop_map(move |pattern| {
            HashingXofOutputProduct::try_new(HashingXofOutputProductConstructorParams {
                form,
                view: HashingXofOutputView {
                    security_tier: form.security_tier,
                    customization_mode: form.customization_mode,
                    output_bytes: synthesize_patterned_bytes(&pattern, len),
                },
            })
            .expect("arb_hashing_xof_output_product output_bytes matches form.output_byte_length")
        })
        .boxed()
}

/// Emits deterministic boundary fill patterns followed by seeded `proptest` samples for `form`.
pub fn build_hashing_xof_output_form_samples(
    form: HashingXofOutputForm,
    params: HashingFormSampleParams,
) -> Vec<HashingXofOutputProduct> {
    let len = usize::try_from(form.output_byte_length)
        .unwrap_or(1)
        .clamp(1, MAX_HASHING_XOF_OUTPUT_BYTES);
    let mut samples: Vec<HashingXofOutputProduct> = [0x00_u8, 0x6A_u8, 0xFF_u8]
        .into_iter()
        .map(|fill| {
            HashingXofOutputProduct::try_new(HashingXofOutputProductConstructorParams {
                form,
                view: HashingXofOutputView {
                    security_tier: form.security_tier,
                    customization_mode: form.customization_mode,
                    output_bytes: vec![fill; len],
                },
            })
            .expect("boundary XOF output sample matches form")
        })
        .collect();
    append_seeded_samples(&mut samples, arb_hashing_xof_output_product(form), params);
    samples
}

/// Seeded `proptest` strategy emitting valid [`HashingSecretXofOutputProduct`] instances for `form`.
pub fn arb_hashing_secret_xof_output_product(
    form: HashingSecretXofOutputForm,
) -> BoxedStrategy<HashingSecretXofOutputProduct> {
    let declared = form
        .output_secret_form
        .declared_byte_length()
        .clamp(1, MAX_HASHING_SECRET_XOF_OUTPUT_BYTES);
    collection::vec(any::<u8>(), 1..=32)
        .prop_map(move |pattern| {
            let output_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(form.output_secret_form),
                secret_bytes: Some(synthesize_patterned_bytes(&pattern, declared)),
            });
            HashingSecretXofOutputProduct::try_new(HashingSecretXofOutputProductConstructorParams {
                form,
                view: HashingSecretXofOutputView {
                    security_tier: form.security_tier,
                    customization_mode: form.customization_mode,
                    output_secret,
                },
            })
            .expect("arb_hashing_secret_xof_output_product secret matches form.output_secret_form")
        })
        .boxed()
}

/// Emits deterministic boundary fill patterns followed by seeded `proptest` samples for `form`.
pub fn build_hashing_secret_xof_output_form_samples(
    form: HashingSecretXofOutputForm,
    params: HashingFormSampleParams,
) -> Vec<HashingSecretXofOutputProduct> {
    let declared = form
        .output_secret_form
        .declared_byte_length()
        .clamp(1, MAX_HASHING_SECRET_XOF_OUTPUT_BYTES);
    let mut samples: Vec<HashingSecretXofOutputProduct> = [0x01_u8, 0x9B_u8, 0xFF_u8]
        .into_iter()
        .map(|fill| {
            let output_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(form.output_secret_form),
                secret_bytes: Some(vec![fill; declared]),
            });
            HashingSecretXofOutputProduct::try_new(HashingSecretXofOutputProductConstructorParams {
                form,
                view: HashingSecretXofOutputView {
                    security_tier: form.security_tier,
                    customization_mode: form.customization_mode,
                    output_secret,
                },
            })
            .expect("boundary secret-XOF sample matches form")
        })
        .collect();
    append_seeded_samples(
        &mut samples,
        arb_hashing_secret_xof_output_product(form),
        params,
    );
    samples
}
