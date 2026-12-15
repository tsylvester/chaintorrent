//! Seeded `proptest` byte-array, bounded-vector, and common-context group strategies for [`super::mock_proptest_statements`] and [`super::mock_proptest_proofs`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementId, EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor,
    EntitlementIdView, EvmBytes20PrincipalViewOverrides, EvmUint256EntitlementViewOverrides,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementViewOverrides, ProtocolBytes64PrincipalViewOverrides,
    build_compatibility_suite_id, build_compatibility_suite_id_view, build_entitlement_id,
    build_evm_bytes20_principal_view, build_evm_uint256_entitlement_view,
    build_parameter_set_digest, build_parameter_set_digest_view, build_principal_id,
    build_protocol_bytes64_entitlement_view, build_protocol_bytes64_principal_view,
};
use crate::envelope_and_pop_forms::{
    MAX_MLWE_ENVELOPE_CT_KEM_BYTES, MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
    MAX_MLWE_PUBLIC_VECTOR_TB_BYTES, MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
    MIN_MLWE_ENVELOPE_CT_PAY_BYTES, MIN_MLWE_PUBLIC_VECTOR_TB_BYTES, MLWE_MATRIX_SEED_B_BYTES,
};
use crate::key_commitment::{
    InitialPqKeyCommitmentViewOverrides, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
    build_initial_pq_key_commitment_view, build_pq_key_commitment,
};
use crate::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParamsOverrides,
    build_merkle_root,
};

use super::interface::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, FixedBytesStrategy, RawBytesStrategy,
};
use super::interface_products::DeliveryStatementCommonContext;
use super::mock_helpers::build_interval_with_value;

pub(super) fn arb_non_zero_fixed_bytes<const N: usize>() -> FixedBytesStrategy<N> {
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
        move |(idx, non_zero, raw)| {
            let mut arr = [0_u8; N];
            arr.copy_from_slice(&raw);
            arr[idx] = non_zero;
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

pub(super) fn arb_non_zero_bounded_vec(min_len: usize, max_len: usize) -> RawBytesStrategy {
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
            out[pos_seed % len] = non_zero_byte;
            out
        })
        .boxed()
}

pub(super) fn arb_admitted_purpose_for_statement(
    form: DeliveryStatementFormDescriptor,
) -> BoxedStrategy<DeliveryPurpose> {
    let admitted: Vec<DeliveryPurpose> = DeliveryPurpose::ALL
        .into_iter()
        .filter(|&purpose| form.admits_purpose(purpose))
        .collect();
    Union::new(admitted.into_iter().map(|purpose| Just(purpose).boxed())).boxed()
}

fn arb_merkle_root_sample() -> BoxedStrategy<MerkleRoot> {
    (
        any::<bool>(),
        arb_non_zero_fixed_bytes::<MERKLE_ROOT_BYTE_LENGTH>(),
    )
        .prop_map(|(use_ct512, mut raw)| {
            let scheme_id = if use_ct512 {
                CommitmentSchemeId::CtMerkle512_4kV1
            } else {
                raw[32..].fill(0);
                if raw[..32] == [0_u8; 32] {
                    raw[0] = 0x5A;
                }
                CommitmentSchemeId::Blake3Bao1k
            };
            build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(scheme_id),
                bytes: Some(raw),
            })
        })
        .boxed()
}

#[derive(Clone, Debug)]
pub(super) struct SeededStatementHeaderGroup {
    pub(super) use_protocol_bytes64: bool,
    pub(super) suite_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) param_digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) chain_id: u64,
    pub(super) expiry_unix_seconds: u64,
    pub(super) interval_seed: u64,
    pub(super) allow_same_principal_when_optional: bool,
}

#[derive(Clone, Debug)]
pub(super) struct SeededStatementMaterialGroup {
    pub(super) asset_root: MerkleRoot,
    pub(super) pq_commitment_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) contract_seed: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) author_seed: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) recipient_seed: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) source_ent_seed: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) target_ent_seed: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) prev_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

#[derive(Clone, Debug)]
pub(super) struct SeededEmbeddedSubframeGroup {
    pub(super) author_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
    pub(super) recipient_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
    pub(super) author_tb: Vec<u8>,
    pub(super) recipient_tb: Vec<u8>,
    pub(super) prev_ct_kem: Vec<u8>,
    pub(super) new_ct_kem: Vec<u8>,
    pub(super) prev_ct_pay: Vec<u8>,
    pub(super) new_ct_pay: Vec<u8>,
    pub(super) curve_fill_a: u8,
    pub(super) curve_fill_b: u8,
}

pub(super) fn arb_statement_header_group() -> BoxedStrategy<SeededStatementHeaderGroup> {
    let chain_strategy = prop_oneof![Just(1_u64), Just(u64::MAX), 1_u64..=u64::MAX].boxed();
    let expiry_strategy = prop_oneof![Just(1_u64), Just(u64::MAX), 1_u64..=u64::MAX].boxed();
    let interval_strategy = prop_oneof![
        Just(0_u64),
        Just(1_u64),
        Just(u64::MAX - 1),
        0_u64..=(u64::MAX - 1),
    ]
    .boxed();
    (
        any::<bool>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        chain_strategy,
        expiry_strategy,
        interval_strategy,
        any::<bool>(),
    )
        .prop_map(
            |(
                use_protocol_bytes64,
                suite_bytes,
                param_digest_bytes,
                chain_id,
                expiry_unix_seconds,
                interval_seed,
                allow_same_principal_when_optional,
            )| SeededStatementHeaderGroup {
                use_protocol_bytes64,
                suite_bytes,
                param_digest_bytes,
                chain_id,
                expiry_unix_seconds,
                interval_seed,
                allow_same_principal_when_optional,
            },
        )
        .boxed()
}

pub(super) fn arb_statement_material_group() -> BoxedStrategy<SeededStatementMaterialGroup> {
    (
        arb_merkle_root_sample(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        arb_non_zero_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(),
    )
        .prop_map(
            |(
                asset_root,
                pq_commitment_bytes,
                contract_seed,
                author_seed,
                recipient_seed,
                source_ent_seed,
                target_ent_seed,
                prev_envelope_digest,
            )| SeededStatementMaterialGroup {
                asset_root,
                pq_commitment_bytes,
                contract_seed,
                author_seed,
                recipient_seed,
                source_ent_seed,
                target_ent_seed,
                prev_envelope_digest,
            },
        )
        .boxed()
}

pub(super) fn arb_embedded_subframe_group() -> BoxedStrategy<SeededEmbeddedSubframeGroup> {
    (
        arb_non_zero_fixed_bytes::<MLWE_MATRIX_SEED_B_BYTES>(),
        arb_non_zero_fixed_bytes::<MLWE_MATRIX_SEED_B_BYTES>(),
        arb_non_zero_bounded_vec(
            MIN_MLWE_PUBLIC_VECTOR_TB_BYTES,
            MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
        ),
        arb_non_zero_bounded_vec(
            MIN_MLWE_PUBLIC_VECTOR_TB_BYTES,
            MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
        ),
        arb_non_zero_bounded_vec(
            MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
            MAX_MLWE_ENVELOPE_CT_KEM_BYTES,
        ),
        arb_non_zero_bounded_vec(
            MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
            MAX_MLWE_ENVELOPE_CT_KEM_BYTES,
        ),
        arb_non_zero_bounded_vec(
            MIN_MLWE_ENVELOPE_CT_PAY_BYTES,
            MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
        ),
        arb_non_zero_bounded_vec(
            MIN_MLWE_ENVELOPE_CT_PAY_BYTES,
            MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
        ),
        1_u8..=u8::MAX,
        1_u8..=u8::MAX,
    )
        .prop_map(
            |(
                author_seed_b,
                recipient_seed_b,
                author_tb,
                recipient_tb,
                prev_ct_kem,
                new_ct_kem,
                prev_ct_pay,
                new_ct_pay,
                curve_fill_a,
                curve_fill_b,
            )| SeededEmbeddedSubframeGroup {
                author_seed_b,
                recipient_seed_b,
                author_tb,
                recipient_tb,
                prev_ct_kem,
                new_ct_kem,
                prev_ct_pay,
                new_ct_pay,
                curve_fill_a,
                curve_fill_b,
            },
        )
        .boxed()
}

fn make_non_zero_evm_principal(seed: &[u8; BYTES64_IDENTIFIER_BYTES], tag: u8) -> PrincipalId {
    let mut bytes = [0_u8; EVM_PRINCIPAL_ID_BYTES];
    bytes.copy_from_slice(&seed[..EVM_PRINCIPAL_ID_BYTES]);
    bytes[0] = tag.max(1);
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some(bytes),
            }),
        )),
    })
}

fn make_non_zero_proto_principal(seed: &[u8; BYTES64_IDENTIFIER_BYTES], tag: u8) -> PrincipalId {
    let mut bytes = *seed;
    bytes[0] = tag.max(1);
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some(bytes),
            }),
        )),
    })
}

fn make_non_zero_evm_entitlement(seed: &[u8; BYTES64_IDENTIFIER_BYTES], tag: u8) -> EntitlementId {
    let mut bytes = [0_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES];
    bytes.copy_from_slice(&seed[..EVM_UINT256_ENTITLEMENT_ID_BYTES]);
    bytes[0] = tag.max(1);
    build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        form_descriptor: Some(EntitlementIdFormDescriptor::EvmUint256),
        view: Some(EntitlementIdView::EvmUint256(
            build_evm_uint256_entitlement_view(EvmUint256EntitlementViewOverrides {
                bytes: Some(bytes),
            }),
        )),
    })
}

fn make_non_zero_proto_entitlement(
    seed: &[u8; BYTES64_IDENTIFIER_BYTES],
    tag: u8,
) -> EntitlementId {
    let mut bytes = *seed;
    bytes[0] = tag.max(1);
    build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
        view: Some(EntitlementIdView::ProtocolBytes64(
            build_protocol_bytes64_entitlement_view(ProtocolBytes64EntitlementViewOverrides {
                bytes: Some(bytes),
            }),
        )),
    })
}

pub(super) fn assemble_common_context(
    purpose: DeliveryPurpose,
    hdr: &SeededStatementHeaderGroup,
    mat: &SeededStatementMaterialGroup,
) -> DeliveryStatementCommonContext {
    let suite_id = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some(hdr.suite_bytes),
            },
        )),
    });
    let parameter_set_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_parameter_set_digest_view(
                ParameterSetDigestViewOverrides {
                    bytes: Some(hdr.param_digest_bytes),
                },
            )),
        });
    let recipient_tag =
        if !purpose.requires_distinct_principals() && hdr.allow_same_principal_when_optional {
            0x21
        } else {
            0x22
        };
    let entitlement_contract = if hdr.use_protocol_bytes64 {
        make_non_zero_proto_principal(&mat.contract_seed, 0x11)
    } else {
        make_non_zero_evm_principal(&mat.contract_seed, 0x11)
    };
    let author_principal = if hdr.use_protocol_bytes64 {
        make_non_zero_proto_principal(&mat.author_seed, 0x21)
    } else {
        make_non_zero_evm_principal(&mat.author_seed, 0x21)
    };
    let recipient_principal = if recipient_tag == 0x21 {
        author_principal.clone()
    } else if hdr.use_protocol_bytes64 {
        make_non_zero_proto_principal(&mat.recipient_seed, 0x22)
    } else {
        make_non_zero_evm_principal(&mat.recipient_seed, 0x22)
    };
    let source_entitlement = if hdr.use_protocol_bytes64 {
        make_non_zero_proto_entitlement(&mat.source_ent_seed, 0x31)
    } else {
        make_non_zero_evm_entitlement(&mat.source_ent_seed, 0x31)
    };
    let target_entitlement = if purpose.requires_distinct_entitlements() {
        if hdr.use_protocol_bytes64 {
            make_non_zero_proto_entitlement(&mat.target_ent_seed, 0x32)
        } else {
            make_non_zero_evm_entitlement(&mat.target_ent_seed, 0x32)
        }
    } else {
        source_entitlement.clone()
    };
    let old_val = match purpose {
        DeliveryPurpose::Mint => 0,
        DeliveryPurpose::Grant => hdr.interval_seed,
        DeliveryPurpose::Resale | DeliveryPurpose::Replacement => {
            hdr.interval_seed.min(u64::MAX - 1)
        }
    };
    let new_val = match purpose {
        DeliveryPurpose::Mint | DeliveryPurpose::Grant => 0,
        DeliveryPurpose::Resale | DeliveryPurpose::Replacement => old_val + 1,
    };
    let recipient_pq_key_commitment =
        build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            view: Some(PqKeyCommitmentView::InitialAnchor(
                build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    commitment: Some(mat.pq_commitment_bytes),
                }),
            )),
        });

    DeliveryStatementCommonContext {
        purpose,
        suite_id,
        chain_id: hdr.chain_id,
        entitlement_contract,
        asset_root: mat.asset_root,
        parameter_set_digest,
        source_entitlement,
        target_entitlement,
        old_interval: build_interval_with_value(old_val),
        new_interval: build_interval_with_value(new_val),
        author_principal,
        recipient_principal,
        recipient_pq_key_commitment,
        expiry_unix_seconds: hdr.expiry_unix_seconds,
    }
}
