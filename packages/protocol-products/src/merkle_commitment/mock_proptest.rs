//! Multi-sample deterministic seeded `proptest` product-form builders and boundary+interior sample-batch emitters
//! for [`MerkleRootProduct`], [`MerkleVerificationSecretProduct`], and [`MerkleOutboardProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
    MerkleRootConstructorParams, VERIFICATION_SECRET_BYTE_LENGTH,
};
use super::interface_products::{
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct, MerkleOutboardForm,
    MerkleOutboardProduct, MerkleRootForm, MerkleRootProduct, MerkleRootProductConstructorParams,
    MerkleRootView, MerkleVerificationSecretForm, MerkleVerificationSecretProduct,
    MerkleVerificationSecretProductConstructorParams, MerkleVerificationSecretView,
};
use super::mock::{
    MerkleVerificationSecretProductConstructorParamsOverrides,
    build_merkle_verification_secret_product, build_verification_secret_wrapper_with_bytes,
    canonical_root_for_scheme,
};
use super::mock_streaming::{
    MerkleCustodyChallengeProductConstructorParamsOverrides,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides,
    build_merkle_custody_challenge_product, build_merkle_outboard_product,
    build_merkle_outboard_view,
};

const DEFAULT_SAMPLE_SEED: [u8; 32] = [0x4D_u8; 32];

/// Deterministic seeded sample-batch parameters for `build_*_form_samples`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MerkleFormSampleParams {
    /// Number of seeded `proptest` interior instances appended after deterministic boundary cases.
    pub seeded_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` sample generation.
    pub seed: [u8; 32],
}

/// Optional field overrides for [`build_merkle_form_sample_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MerkleFormSampleParamsOverrides {
    /// Optional replacement `seeded_cases`.
    pub seeded_cases: Option<u32>,
    /// Optional replacement `32`-byte `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`MerkleFormSampleParams`] with documented defaults (`4` seeded cases).
pub fn build_merkle_form_sample_params(
    overrides: MerkleFormSampleParamsOverrides,
) -> MerkleFormSampleParams {
    MerkleFormSampleParams {
        seeded_cases: overrides.seeded_cases.unwrap_or(4),
        seed: overrides.seed.unwrap_or(DEFAULT_SAMPLE_SEED),
    }
}

/// Strategy parameters for relational `(Request, AuditPacket)` custody-challenge generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RelatedCustodyChallengeStrategyParams {
    /// Commitment scheme shared by the paired challenge request and audit packet.
    pub scheme_id: CommitmentSchemeId,
    /// Canonical wire codec kind for the `Request` product.
    pub request_codec_kind: MerkleCodecKind,
    /// Canonical wire codec kind for the `AuditPacket` product.
    pub audit_packet_codec_kind: MerkleCodecKind,
}

/// Optional field overrides for [`build_related_custody_challenge_strategy_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RelatedCustodyChallengeStrategyParamsOverrides {
    /// Optional replacement [`CommitmentSchemeId`].
    pub scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement `request_codec_kind`.
    pub request_codec_kind: Option<MerkleCodecKind>,
    /// Optional replacement `audit_packet_codec_kind`.
    pub audit_packet_codec_kind: Option<MerkleCodecKind>,
}

/// Builds [`RelatedCustodyChallengeStrategyParams`] with documented defaults.
pub fn build_related_custody_challenge_strategy_params(
    overrides: RelatedCustodyChallengeStrategyParamsOverrides,
) -> RelatedCustodyChallengeStrategyParams {
    RelatedCustodyChallengeStrategyParams {
        scheme_id: overrides
            .scheme_id
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        request_codec_kind: overrides
            .request_codec_kind
            .unwrap_or(MerkleCodecKind::FieldFrame),
        audit_packet_codec_kind: overrides
            .audit_packet_codec_kind
            .unwrap_or(MerkleCodecKind::FieldFrame),
    }
}

/// Paired `Request` and `AuditPacket` [`MerkleCustodyChallengeProduct`] instances for relational receipt verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelatedMerkleCustodyChallengePair {
    /// Challenge `Request`-phase product.
    pub request: MerkleCustodyChallengeProduct,
    /// Challenge `AuditPacket`-phase product paired with `request`.
    pub audit_packet: MerkleCustodyChallengeProduct,
}

/// Optional field overrides for [`build_related_merkle_custody_challenge_pair`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelatedMerkleCustodyChallengePairOverrides {
    /// Optional replacement `request`.
    pub request: Option<MerkleCustodyChallengeProduct>,
    /// Optional replacement `audit_packet`.
    pub audit_packet: Option<MerkleCustodyChallengeProduct>,
}

/// Builds a matching valid [`RelatedMerkleCustodyChallengePair`] with documented defaults.
pub fn build_related_merkle_custody_challenge_pair(
    overrides: RelatedMerkleCustodyChallengePairOverrides,
) -> RelatedMerkleCustodyChallengePair {
    let scheme_id = CommitmentSchemeId::CtMerkle512_4kV1;
    let request = overrides.request.unwrap_or_else(|| {
        build_merkle_custody_challenge_product(
            MerkleCustodyChallengeProductConstructorParamsOverrides {
                form: Some(MerkleCustodyChallengeForm::Request {
                    scheme_id,
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: None,
            },
        )
    });
    let audit_packet = overrides.audit_packet.unwrap_or_else(|| {
        build_merkle_custody_challenge_product(
            MerkleCustodyChallengeProductConstructorParamsOverrides {
                form: Some(MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id,
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: None,
            },
        )
    });
    RelatedMerkleCustodyChallengePair {
        request,
        audit_packet,
    }
}

pub(super) fn draw_seeded_samples<T: std::fmt::Debug>(
    strategy: &BoxedStrategy<T>,
    params: MerkleFormSampleParams,
) -> Vec<T> {
    let count = usize::try_from(params.seeded_cases).expect("u32 seeded_cases fits in usize");
    let config = Config {
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("valid product-form strategy builds seeded value tree");
        out.push(tree.current());
    }
    out
}

pub(super) fn arb_merkle_root_for_scheme(
    scheme_id: CommitmentSchemeId,
) -> BoxedStrategy<MerkleRoot> {
    let mut min_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    min_bytes[0] = 1;
    let max_bytes = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [0xFF_u8; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut arr = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            arr[..32].fill(0xFF_u8);
            arr
        }
    };
    let random_arm = (any::<[u8; 32]>(), any::<[u8; 32]>()).prop_map(move |(mut lo, hi)| {
        if lo == [0_u8; 32] && (scheme_id == CommitmentSchemeId::Blake3Bao1k || hi == [0_u8; 32]) {
            lo[0] = 1;
        }
        let mut combined = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
        combined[..32].copy_from_slice(&lo);
        if scheme_id == CommitmentSchemeId::CtMerkle512_4kV1 {
            combined[32..].copy_from_slice(&hi);
        }
        combined
    });
    prop_oneof![Just(min_bytes), Just(max_bytes), random_arm]
        .prop_map(move |bytes| {
            MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
                .expect("generated root bytes satisfy canonical non-zero scheme rules")
        })
        .boxed()
}

fn root_product_with_root(form: MerkleRootForm, root: MerkleRoot) -> MerkleRootProduct {
    let view = match form {
        MerkleRootForm::PlaintextPublic { .. } => MerkleRootView::PlaintextPublic { root },
        MerkleRootForm::PlaintextKeyed { scheme_id, .. } => {
            MerkleRootView::PlaintextKeyed { scheme_id, root }
        }
        MerkleRootForm::PlaintextAbsent { .. } => MerkleRootView::PlaintextAbsent,
        MerkleRootForm::Ciphertext { scheme_id, .. } => {
            MerkleRootView::Ciphertext { scheme_id, root }
        }
        MerkleRootForm::Sidecar { scheme_id, .. } => MerkleRootView::Sidecar { scheme_id, root },
        MerkleRootForm::ClaimSet { .. } => MerkleRootView::ClaimSet { root },
    };
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams { form, view })
        .expect("matching root view encodes into MerkleRootProduct")
}

/// Composes a `proptest` strategy emitting valid [`MerkleRootProduct`] instances for `form`.
pub fn arb_merkle_root_product(form: MerkleRootForm) -> BoxedStrategy<MerkleRootProduct> {
    match form.scheme_id() {
        None => Just(
            MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
                form,
                view: MerkleRootView::PlaintextAbsent,
            })
            .expect("PlaintextAbsent encodes into MerkleRootProduct"),
        )
        .boxed(),
        Some(scheme_id) => arb_merkle_root_for_scheme(scheme_id)
            .prop_map(move |root| root_product_with_root(form, root))
            .boxed(),
    }
}

/// Emits deterministic boundary plus seeded interior [`MerkleRootProduct`] samples for `form`.
pub fn build_merkle_root_form_samples(
    form: MerkleRootForm,
    params: MerkleFormSampleParams,
) -> Vec<MerkleRootProduct> {
    let mut samples = Vec::new();
    match form.scheme_id() {
        None => {
            samples.push(
                MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
                    form,
                    view: MerkleRootView::PlaintextAbsent,
                })
                .expect("PlaintextAbsent sample encodes"),
            );
        }
        Some(scheme_id) => {
            samples.push(root_product_with_root(
                form,
                canonical_root_for_scheme(scheme_id, 0x01),
            ));
            samples.push(root_product_with_root(
                form,
                canonical_root_for_scheme(scheme_id, 0xFF),
            ));
        }
    }
    let strategy = arb_merkle_root_product(form);
    samples.extend(draw_seeded_samples(&strategy, params));
    samples
}

/// Composes a `proptest` strategy emitting valid [`MerkleVerificationSecretProduct`] instances for `form`.
pub fn arb_merkle_verification_secret_product(
    form: MerkleVerificationSecretForm,
) -> BoxedStrategy<MerkleVerificationSecretProduct> {
    let mut min_key = [0_u8; VERIFICATION_SECRET_BYTE_LENGTH];
    min_key[VERIFICATION_SECRET_BYTE_LENGTH - 1] = 1;
    let max_key = [0xFF_u8; VERIFICATION_SECRET_BYTE_LENGTH];
    let random_key = any::<[u8; VERIFICATION_SECRET_BYTE_LENGTH]>().prop_map(|mut k| {
        if k == [0_u8; VERIFICATION_SECRET_BYTE_LENGTH] {
            k[0] = 1;
        }
        k
    });
    prop_oneof![Just(min_key), Just(max_key), random_key]
        .prop_map(move |key_bytes| {
            MerkleVerificationSecretProduct::try_new(
                MerkleVerificationSecretProductConstructorParams {
                    form,
                    view: MerkleVerificationSecretView {
                        scheme_id: form.scheme_id,
                        verification_secret: build_verification_secret_wrapper_with_bytes(
                            key_bytes,
                        ),
                    },
                },
            )
            .expect(
                "non-zero 32-byte VerificationSecret encodes into MerkleVerificationSecretProduct",
            )
        })
        .boxed()
}

/// Emits deterministic boundary plus seeded interior [`MerkleVerificationSecretProduct`] samples for `form`.
pub fn build_merkle_verification_secret_form_samples(
    form: MerkleVerificationSecretForm,
    params: MerkleFormSampleParams,
) -> Vec<MerkleVerificationSecretProduct> {
    let mut min_key = [0_u8; VERIFICATION_SECRET_BYTE_LENGTH];
    min_key[0] = 1;
    let max_key = [0xFF_u8; VERIFICATION_SECRET_BYTE_LENGTH];
    let mut samples = vec![
        build_merkle_verification_secret_product(
            MerkleVerificationSecretProductConstructorParamsOverrides {
                form: Some(form),
                view: Some(MerkleVerificationSecretView {
                    scheme_id: form.scheme_id,
                    verification_secret: build_verification_secret_wrapper_with_bytes(min_key),
                }),
            },
        ),
        build_merkle_verification_secret_product(
            MerkleVerificationSecretProductConstructorParamsOverrides {
                form: Some(form),
                view: Some(MerkleVerificationSecretView {
                    scheme_id: form.scheme_id,
                    verification_secret: build_verification_secret_wrapper_with_bytes(max_key),
                }),
            },
        ),
    ];
    let strategy = arb_merkle_verification_secret_product(form);
    samples.extend(draw_seeded_samples(&strategy, params));
    samples
}

/// Composes a `proptest` strategy emitting valid [`MerkleOutboardProduct`] instances for `form`.
pub fn arb_merkle_outboard_product(
    form: MerkleOutboardForm,
) -> BoxedStrategy<MerkleOutboardProduct> {
    let scheme_id = form.scheme_id();
    let leaf_u64 = u64::try_from(scheme_id.leaf_byte_length()).expect("leaf bytes fit in u64");
    let lengths = prop_oneof![
        Just(0_u64),
        Just(1_u64),
        Just(leaf_u64),
        Just(leaf_u64 + 1),
        Just(leaf_u64 * 2 + 19),
        1_u64..=(leaf_u64 * 16),
    ];
    (arb_merkle_root_for_scheme(scheme_id), lengths, any::<u8>())
        .prop_map(move |(root, total_byte_length, fill)| {
            let mut outboard_bytes = super::mock_streaming::synthesize_outboard_bytes(
                scheme_id,
                total_byte_length,
                fill,
            );
            outboard_bytes[..8].copy_from_slice(&total_byte_length.to_le_bytes());
            build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
                form: Some(form),
                view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                    scheme_id: Some(scheme_id),
                    disclosure_mode: Some(form.disclosure_mode()),
                    root: Some(root),
                    total_byte_length: Some(total_byte_length),
                    outboard_bytes: Some(outboard_bytes),
                })),
            })
        })
        .boxed()
}

/// Emits deterministic boundary plus seeded interior [`MerkleOutboardProduct`] samples for `form`.
pub fn build_merkle_outboard_form_samples(
    form: MerkleOutboardForm,
    params: MerkleFormSampleParams,
) -> Vec<MerkleOutboardProduct> {
    let scheme_id = form.scheme_id();
    let leaf_u64 = u64::try_from(scheme_id.leaf_byte_length()).expect("leaf bytes fit in u64");
    let boundary_lengths = [0_u64, 1_u64, leaf_u64, leaf_u64 + 1, leaf_u64 * 2 + 19];
    let mut samples: Vec<MerkleOutboardProduct> = boundary_lengths
        .into_iter()
        .map(|total_byte_length| {
            build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
                form: Some(form),
                view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                    scheme_id: Some(scheme_id),
                    disclosure_mode: Some(form.disclosure_mode()),
                    total_byte_length: Some(total_byte_length),
                    ..Default::default()
                })),
            })
        })
        .collect();
    let strategy = arb_merkle_outboard_product(form);
    samples.extend(draw_seeded_samples(&strategy, params));
    samples
}
