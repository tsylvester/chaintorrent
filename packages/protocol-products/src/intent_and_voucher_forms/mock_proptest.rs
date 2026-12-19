//! Multi-sample seeded `proptest` `CAIP-2` chain-ID strategies and valid-form builders covering every closed [`SignedIntentFormDescriptor`] and [`ClaimVoucherFormDescriptor`] variant, boundary extreme, and interior range.

#![allow(clippy::expect_used)]

use std::num::NonZeroU64;

use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::sample;

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use crate::key_commitment::{
    ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams};

use super::identifiers::signature_byte_bounds_for_scheme;
use super::interface::{
    Bytes20Strategy, Bytes32Strategy, Bytes64Strategy, ClaimProofClassIdentifier,
    ClaimVoucherFormDescriptor, ClassicalSchemeSignatureSample, ClassicalSchemeSignatureStrategy,
    DistinctBytes20Pair, DistinctBytes20PairStrategy, DistinctBytes64Pair,
    DistinctBytes64PairStrategy, EIP712_HASH_BYTES, IntentActionKind, IntentNonce,
    IntentNonceConstructorParams, MAX_INTENT_CALL_PAYLOAD_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES,
    RawEncodingStrategy, SignedIntentFormDescriptor, VoucherNonce, VoucherNonceConstructorParams,
    VoucherValidityWindowSample, VoucherValidityWindowStrategy,
};
use super::interface_caip2::{
    Caip2ChainId, Caip2ChainNamespace, ChainPqCaip2ChainId, Eip155Caip2ChainId,
    ValidatedCaip2ChainIdParams, ValidatedChainPqCaip2ChainIdParams,
    ValidatedEip155Caip2ChainIdParams,
};
use super::interface_error::{
    Caip2ChainIdStrategy, ChainPqCaip2ChainIdStrategy, ClaimVoucherProductStrategy,
    Eip155Caip2ChainIdStrategy, SignedIntentProductStrategy,
};
use super::interface_products::{
    BaseDualSignedClaimVoucherView, ClaimVoucherConstructorParams, ClaimVoucherProduct,
    ClaimVoucherView, EvmSignedIntentView, PqClaimVoucherView, PqSignedIntentView,
    SignedIntentConstructorParams, SignedIntentProduct, SignedIntentView,
};

fn arb_caip2_nonzero_chain_id() -> BoxedStrategy<NonZeroU64> {
    prop_oneof![
        Just(1_u64),
        Just(2_u64),
        Just(9_u64),
        Just(10_u64),
        Just(u64::MAX),
        3_u64..u64::MAX,
    ]
    .prop_map(|chain_id| NonZeroU64::new(chain_id).expect("generated chain_id >= 1 is non-zero"))
    .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`Caip2ChainId`] spanning both [`Caip2ChainNamespace::ALL`] variants, multi-digit numeric boundary extremes (`1`, `2`, `9`, `10`, `u64::MAX`), and interior chain IDs via infallible [`Caip2ChainId::from_validated`] (`BS32@v3`, `XA-01@v3`).
pub fn arb_caip2_chain_id() -> Caip2ChainIdStrategy {
    (
        sample::select(Caip2ChainNamespace::ALL.to_vec()),
        arb_caip2_nonzero_chain_id(),
    )
        .prop_map(|(namespace, chain_id)| {
            Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams {
                namespace,
                chain_id,
            })
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`Eip155Caip2ChainId`] spanning boundary extremes (`1`, `2`, `9`, `10`, `u64::MAX`) and interior chain IDs via infallible [`Eip155Caip2ChainId::from_validated`] (`BS32@v3`, `XA-01@v3`).
pub fn arb_eip155_caip2_chain_id() -> Eip155Caip2ChainIdStrategy {
    arb_caip2_nonzero_chain_id()
        .prop_map(|chain_id| {
            Eip155Caip2ChainId::from_validated(ValidatedEip155Caip2ChainIdParams { chain_id })
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`ChainPqCaip2ChainId`] spanning boundary extremes (`1`, `2`, `9`, `10`, `u64::MAX`) and interior chain IDs via infallible [`ChainPqCaip2ChainId::from_validated`] (`BS32@v3`, `XA-01@v3`).
pub fn arb_chain_pq_caip2_chain_id() -> ChainPqCaip2ChainIdStrategy {
    arb_caip2_nonzero_chain_id()
        .prop_map(|chain_id| {
            ChainPqCaip2ChainId::from_validated(ValidatedChainPqCaip2ChainIdParams { chain_id })
        })
        .boxed()
}

fn arb_non_zero_bytes20() -> Bytes20Strategy {
    prop_oneof![
        Just({
            let mut b = [0_u8; EVM_PRINCIPAL_ID_BYTES];
            b[EVM_PRINCIPAL_ID_BYTES - 1] = 1;
            b
        }),
        Just([0xFF_u8; EVM_PRINCIPAL_ID_BYTES]),
        (1_u8..=u8::MAX, 0_u8..=u8::MAX).prop_map(|(lead, fill)| {
            let mut out = [fill; EVM_PRINCIPAL_ID_BYTES];
            out[0] = lead;
            out
        }),
    ]
    .boxed()
}

fn arb_non_zero_bytes32() -> Bytes32Strategy {
    prop_oneof![
        Just({
            let mut b = [0_u8; EIP712_HASH_BYTES];
            b[EIP712_HASH_BYTES - 1] = 1;
            b
        }),
        Just([0xFF_u8; EIP712_HASH_BYTES]),
        (1_u8..=u8::MAX, 0_u8..=u8::MAX).prop_map(|(lead, fill)| {
            let mut out = [fill; EIP712_HASH_BYTES];
            out[0] = lead;
            out
        }),
    ]
    .boxed()
}

fn arb_non_zero_bytes64() -> Bytes64Strategy {
    prop_oneof![
        Just({
            let mut b = [0_u8; BYTES64_IDENTIFIER_BYTES];
            b[BYTES64_IDENTIFIER_BYTES - 1] = 1;
            b
        }),
        Just([0xFF_u8; BYTES64_IDENTIFIER_BYTES]),
        (1_u8..=u8::MAX, 0_u8..=u8::MAX).prop_map(|(lead, fill)| {
            let mut out = [fill; BYTES64_IDENTIFIER_BYTES];
            out[0] = lead;
            out
        }),
    ]
    .boxed()
}

fn arb_non_zero_u64() -> BoxedStrategy<u64> {
    prop_oneof![Just(1_u64), Just(u64::MAX), 2_u64..u64::MAX].boxed()
}

fn arb_intent_nonce() -> BoxedStrategy<IntentNonce> {
    prop_oneof![Just(0_u64), Just(1_u64), Just(u64::MAX), 2_u64..u64::MAX]
        .prop_map(|counter| {
            IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                counter,
            })
            .expect("IntentCounter mode admits every u64 counter")
        })
        .boxed()
}

fn arb_voucher_nonce() -> BoxedStrategy<VoucherNonce> {
    arb_non_zero_u64()
        .prop_map(|nonce| {
            VoucherNonce::try_new(VoucherNonceConstructorParams {
                replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                nonce,
            })
            .expect("VoucherIdentifier mode admits every non-zero u64 nonce")
        })
        .boxed()
}

fn arb_call_payload() -> RawEncodingStrategy {
    (
        prop_oneof![
            Just(MIN_INTENT_CALL_PAYLOAD_BYTES),
            Just(31_usize),
            Just(32_usize),
            Just(33_usize),
            2_usize..=256_usize,
            Just(MAX_INTENT_CALL_PAYLOAD_BYTES),
        ],
        1_u8..=u8::MAX,
    )
        .prop_map(|(len, fill)| vec![fill; len])
        .boxed()
}

fn arb_signature_for_scheme(scheme_id: SignatureSchemeId) -> RawEncodingStrategy {
    let bounds = signature_byte_bounds_for_scheme(scheme_id);
    (bounds.min_bytes..=bounds.max_bytes, 1_u8..=u8::MAX)
        .prop_map(|(len, fill)| vec![fill; len])
        .boxed()
}

/// Multi-sample seeded `proptest` valid-form builder for [`SignedIntentProduct`] under `form_descriptor`.
pub fn arb_signed_intent_product_for_form(
    form_descriptor: SignedIntentFormDescriptor,
) -> SignedIntentProductStrategy {
    match form_descriptor {
        SignedIntentFormDescriptor::EvmEip712 => (
            (
                arb_non_zero_u64(),
                arb_non_zero_bytes20(),
                arb_non_zero_bytes20(),
                sample::select(IntentActionKind::ALL.to_vec()),
                arb_intent_nonce(),
                arb_non_zero_u64(),
            ),
            (
                arb_non_zero_bytes32(),
                arb_non_zero_bytes32(),
                arb_call_payload(),
                sample::select(SignatureSchemeId::ALL.to_vec())
                    .prop_flat_map(|scheme| (Just(scheme), arb_signature_for_scheme(scheme))),
                arb_non_zero_bytes64(),
            ),
        )
            .prop_map(
                |(
                    (
                        chain_id,
                        target_contract,
                        acting_identity,
                        action_kind,
                        intent_nonce,
                        expires_at_unix_seconds,
                    ),
                    (
                        eip712_domain_separator,
                        eip712_struct_hash,
                        call_payload,
                        (signer_scheme, signature_bytes),
                        signer_key_commitment,
                    ),
                )| {
                    SignedIntentProduct::try_new(SignedIntentConstructorParams {
                        form_descriptor: SignedIntentFormDescriptor::EvmEip712,
                        view: SignedIntentView::EvmEip712(EvmSignedIntentView {
                            chain_id,
                            target_contract,
                            acting_identity,
                            action_kind,
                            intent_nonce,
                            expires_at_unix_seconds,
                            eip712_domain_separator,
                            eip712_struct_hash,
                            call_payload,
                            signer_scheme,
                            signer_key_commitment,
                            signature_bytes,
                        }),
                    })
                    .expect("valid EvmEip712 strategy satisfies SignedIntentProduct::try_new")
                },
            )
            .boxed(),
        SignedIntentFormDescriptor::PqNativeMlDsa87 => (
            (
                arb_non_zero_u64(),
                arb_non_zero_bytes64(),
                arb_non_zero_bytes64(),
                sample::select(IntentActionKind::ALL.to_vec()),
                arb_intent_nonce(),
                arb_non_zero_u64(),
            ),
            (
                arb_non_zero_bytes64(),
                arb_call_payload(),
                arb_non_zero_bytes64(),
                arb_signature_for_scheme(SignatureSchemeId::MlDsa87),
            ),
        )
            .prop_map(
                |(
                    (
                        chain_id,
                        target_contract,
                        acting_identity,
                        action_kind,
                        intent_nonce,
                        expires_at_unix_seconds,
                    ),
                    (unsigned_intent_digest, call_payload, signer_key_commitment, signature_bytes),
                )| {
                    SignedIntentProduct::try_new(SignedIntentConstructorParams {
                        form_descriptor: SignedIntentFormDescriptor::PqNativeMlDsa87,
                        view: SignedIntentView::PqNativeMlDsa87(PqSignedIntentView {
                            chain_id,
                            target_contract,
                            acting_identity,
                            action_kind,
                            intent_nonce,
                            expires_at_unix_seconds,
                            unsigned_intent_digest,
                            call_payload,
                            signer_scheme: SignatureSchemeId::MlDsa87,
                            signer_key_commitment,
                            signature_bytes,
                        }),
                    })
                    .expect("valid PqNativeMlDsa87 strategy satisfies SignedIntentProduct::try_new")
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` valid-form builder spanning every closed [`SignedIntentFormDescriptor`] variant.
pub fn arb_signed_intent_product() -> SignedIntentProductStrategy {
    prop_oneof![
        arb_signed_intent_product_for_form(SignedIntentFormDescriptor::EvmEip712),
        arb_signed_intent_product_for_form(SignedIntentFormDescriptor::PqNativeMlDsa87),
    ]
    .boxed()
}

fn arb_distinct_bytes20_pair() -> DistinctBytes20PairStrategy {
    (arb_non_zero_bytes20(), arb_non_zero_bytes20())
        .prop_map(|(registry_contract, mut claimant_identity)| {
            if claimant_identity == registry_contract {
                claimant_identity[0] = if registry_contract[0] == u8::MAX {
                    1
                } else {
                    registry_contract[0].saturating_add(1)
                };
            }
            DistinctBytes20Pair {
                registry_contract,
                claimant_identity,
            }
        })
        .boxed()
}

fn arb_distinct_bytes64_pair() -> DistinctBytes64PairStrategy {
    (arb_non_zero_bytes64(), arb_non_zero_bytes64())
        .prop_map(|(first, mut second)| {
            if second == first {
                second[0] = if first[0] == u8::MAX {
                    1
                } else {
                    first[0].saturating_add(1)
                };
            }
            DistinctBytes64Pair { first, second }
        })
        .boxed()
}

fn arb_validity_window() -> VoucherValidityWindowStrategy {
    prop_oneof![
        Just(VoucherValidityWindowSample {
            issued_at_unix_seconds: 1_u64,
            expires_at_unix_seconds: 2_u64,
        }),
        Just(VoucherValidityWindowSample {
            issued_at_unix_seconds: u64::MAX - 1,
            expires_at_unix_seconds: u64::MAX,
        }),
        (1_u64..(u64::MAX / 2), 1_u64..86_400_u64).prop_map(|(issued, delta)| {
            VoucherValidityWindowSample {
                issued_at_unix_seconds: issued,
                expires_at_unix_seconds: issued.saturating_add(delta),
            }
        }),
    ]
    .boxed()
}

fn arb_ct_merkle_512_root() -> BoxedStrategy<MerkleRoot> {
    arb_non_zero_bytes64()
        .prop_map(|bytes| {
            MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                bytes,
            })
            .expect("non-zero 64-byte root satisfies CtMerkle512_4kV1 MerkleRoot::try_new")
        })
        .boxed()
}

fn arb_classical_scheme_and_signature() -> ClassicalSchemeSignatureStrategy {
    let classical_schemes = vec![
        SignatureSchemeId::Ed25519,
        SignatureSchemeId::Secp256k1,
        SignatureSchemeId::EcdsaP256,
        SignatureSchemeId::EcdsaP384,
    ];
    sample::select(classical_schemes)
        .prop_flat_map(|scheme_id| {
            arb_signature_for_scheme(scheme_id).prop_map(move |signature_bytes| {
                ClassicalSchemeSignatureSample {
                    scheme_id,
                    signature_bytes,
                }
            })
        })
        .boxed()
}

/// Multi-sample seeded `proptest` valid-form builder for [`ClaimVoucherProduct`] under `form_descriptor`.
pub fn arb_claim_voucher_product_for_form(
    form_descriptor: ClaimVoucherFormDescriptor,
) -> ClaimVoucherProductStrategy {
    match form_descriptor {
        ClaimVoucherFormDescriptor::BaseDualSigned => (
            (
                arb_non_zero_u64(),
                arb_distinct_bytes20_pair(),
                arb_voucher_nonce(),
                arb_non_zero_bytes64(),
                arb_non_zero_bytes64(),
                arb_non_zero_bytes64(),
            ),
            (
                sample::select(ClaimProofClassIdentifier::ALL.to_vec()),
                arb_ct_merkle_512_root(),
                arb_validity_window(),
                arb_distinct_bytes64_pair(),
                (1_u8..=u8::MAX).prop_map(|fill| vec![fill; ML_DSA_87_SIGNATURE_BYTES]),
                arb_non_zero_bytes64(),
                arb_classical_scheme_and_signature(),
            ),
        )
            .prop_map(
                |(
                    (
                        chain_id,
                        DistinctBytes20Pair {
                            registry_contract,
                            claimant_identity,
                        },
                        voucher_nonce,
                        verifier_key_id,
                        claimant_pq_commitment,
                        claimant_param_set_digest,
                    ),
                    (
                        proof_class,
                        claim_set_root,
                        VoucherValidityWindowSample {
                            issued_at_unix_seconds,
                            expires_at_unix_seconds,
                        },
                        DistinctBytes64Pair {
                            first: pq_verifier_key_commitment,
                            second: classical_verifier_key_commitment,
                        },
                        mldsa87_signature,
                        classical_verifier_key_id,
                        ClassicalSchemeSignatureSample {
                            scheme_id: classical_verifier_scheme,
                            signature_bytes: classical_signature,
                        },
                    ),
                )| {
                    ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
                        form_descriptor: ClaimVoucherFormDescriptor::BaseDualSigned,
                        view: ClaimVoucherView::BaseDualSigned(BaseDualSignedClaimVoucherView {
                            chain_id,
                            registry_contract,
                            voucher_nonce,
                            verifier_key_id,
                            claimant_identity,
                            claimant_pq_commitment,
                            claimant_param_set_digest,
                            proof_class,
                            claim_set_root,
                            issued_at_unix_seconds,
                            expires_at_unix_seconds,
                            pq_verifier_scheme: SignatureSchemeId::MlDsa87,
                            pq_verifier_key_commitment,
                            mldsa87_signature,
                            classical_verifier_key_id,
                            classical_verifier_scheme,
                            classical_verifier_key_commitment,
                            classical_signature,
                        }),
                    })
                    .expect("valid BaseDualSigned strategy satisfies ClaimVoucherProduct::try_new")
                },
            )
            .boxed(),
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => (
            (
                arb_non_zero_u64(),
                arb_distinct_bytes64_pair(),
                arb_voucher_nonce(),
                arb_non_zero_bytes64(),
                arb_non_zero_bytes64(),
                arb_non_zero_bytes64(),
            ),
            (
                sample::select(ClaimProofClassIdentifier::ALL.to_vec()),
                arb_ct_merkle_512_root(),
                arb_validity_window(),
                arb_non_zero_bytes64(),
                (1_u8..=u8::MAX).prop_map(|fill| vec![fill; ML_DSA_87_SIGNATURE_BYTES]),
            ),
        )
            .prop_map(
                |(
                    (
                        chain_id,
                        DistinctBytes64Pair {
                            first: registry_contract,
                            second: claimant_identity,
                        },
                        voucher_nonce,
                        verifier_key_id,
                        claimant_pq_commitment,
                        claimant_param_set_digest,
                    ),
                    (
                        proof_class,
                        claim_set_root,
                        VoucherValidityWindowSample {
                            issued_at_unix_seconds,
                            expires_at_unix_seconds,
                        },
                        pq_verifier_key_commitment,
                        mldsa87_signature,
                    ),
                )| {
                    ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
                        form_descriptor: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                        view: ClaimVoucherView::PqPureMlDsa87(PqClaimVoucherView {
                            chain_id,
                            registry_contract,
                            voucher_nonce,
                            verifier_key_id,
                            claimant_identity,
                            claimant_pq_commitment,
                            claimant_param_set_digest,
                            proof_class,
                            claim_set_root,
                            issued_at_unix_seconds,
                            expires_at_unix_seconds,
                            pq_verifier_scheme: SignatureSchemeId::MlDsa87,
                            pq_verifier_key_commitment,
                            mldsa87_signature,
                        }),
                    })
                    .expect("valid PqPureMlDsa87 strategy satisfies ClaimVoucherProduct::try_new")
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` valid-form builder spanning every closed [`ClaimVoucherFormDescriptor`] variant.
pub fn arb_claim_voucher_product() -> ClaimVoucherProductStrategy {
    prop_oneof![
        arb_claim_voucher_product_for_form(ClaimVoucherFormDescriptor::BaseDualSigned),
        arb_claim_voucher_product_for_form(ClaimVoucherFormDescriptor::PqPureMlDsa87),
    ]
    .boxed()
}
