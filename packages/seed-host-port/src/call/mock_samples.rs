//! Synchronous `Send`-safe `proptest` sample pre-generation and deterministic move-only single-use stage ticket reconstruction for [`super::run_seed_host_producer_contract`] and [`super::run_seed_host_consumer_contract`].

#![allow(clippy::expect_used)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdFormDescriptor, ParameterSetDigest, ParameterSetDigestFormDescriptor,
    SingleUseDeploymentId, arb_deployment_id, arb_malformed_deployment_id,
    arb_malformed_parameter_set_digest, arb_malformed_single_use_deployment_id,
    arb_parameter_set_digest, arb_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm,
    MerkleCustodyChallengeProduct, MerkleOutboardForm, MerkleOutboardProduct, MerkleRootForm,
    MerkleRootProduct, MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    arb_malformed_merkle_custody_challenge_product, arb_malformed_merkle_outboard_product,
    arb_malformed_merkle_root_product, arb_malformed_merkle_verified_slice_product,
    arb_merkle_custody_challenge_product, arb_merkle_outboard_product, arb_merkle_root_product,
    arb_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    MalformedPieceGeometryStrategyParams, PieceGeometryForm, PieceGeometryProduct,
    arb_malformed_piece_geometry_product, arb_piece_geometry_product,
    malformed_piece_geometry_regression_fixtures,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorProduct, SwarmLocatorScope,
    arb_malformed_swarm_locator_product_for_form, arb_swarm_locator_product_for_form,
};

use crate::declaration::SeedHostDeclaration;

pub(super) struct PregeneratedProducerCase {
    pub(super) deployment_id: DeploymentId,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) object_bytes: Vec<u8>,
    pub(super) challenge_nonce: [u8; CUSTODY_CHALLENGE_NONCE_BYTES],
    pub(super) geometry_template: Option<PieceGeometryProduct>,
    pub(super) locator_template: SwarmLocatorProduct,
    pub(super) ticket_seed: [u8; 32],
}

pub(super) struct PregeneratedMalformedBatch {
    pub(super) malformed_roots_ciphertext: Vec<MerkleRootProduct>,
    pub(super) malformed_roots_sidecar: Vec<MerkleRootProduct>,
    pub(super) malformed_deployments: Vec<DeploymentId>,
    pub(super) malformed_parameter_digests: Vec<ParameterSetDigest>,
    pub(super) malformed_geometries: Vec<PieceGeometryProduct>,
    pub(super) malformed_outboards: Vec<MerkleOutboardProduct>,
    pub(super) malformed_slices: Vec<MerkleVerifiedSliceProduct>,
    pub(super) malformed_challenges: Vec<MerkleCustodyChallengeProduct>,
    pub(super) malformed_locators_root_only: Vec<SwarmLocatorProduct>,
    pub(super) malformed_locators_ciphertext: Vec<SwarmLocatorProduct>,
    pub(super) malformed_locators_sidecar: Vec<SwarmLocatorProduct>,
    pub(super) malformed_single_use_deployments: Vec<SingleUseDeploymentId>,
    pub(super) ticket_seeds: Vec<[u8; 32]>,
}

fn new_seeded_runner(seed: [u8; 32]) -> TestRunner {
    let config = Config {
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
    TestRunner::new_with_rng(config, rng)
}

fn draw_n<T: std::fmt::Debug>(
    runner: &mut TestRunner,
    strategy: &BoxedStrategy<T>,
    count: usize,
) -> Vec<T> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tree = strategy
            .new_tree(runner)
            .expect("proptest strategy constructs seeded value tree");
        out.push(tree.current());
    }
    out
}

pub(super) fn select_swarm_locator_form(
    locator_kind: SwarmLocatorKind,
    scope: SwarmLocatorScope,
    scheme_id: CommitmentSchemeId,
    codec_kind: SwarmCodecKind,
) -> SwarmLocatorForm {
    match (locator_kind, scope) {
        (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::RootOnly) => {
            SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id,
                codec_kind,
            }
        }
        (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentCiphertext) => {
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id,
                codec_kind,
            }
        }
        (SwarmLocatorKind::BitTorrentV1, SwarmLocatorScope::DeploymentSidecar) => {
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id,
                codec_kind,
            }
        }
        (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::RootOnly) => {
            SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id,
                codec_kind,
            }
        }
        (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentCiphertext) => {
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id,
                codec_kind,
            }
        }
        (SwarmLocatorKind::MerkleStreamNative, SwarmLocatorScope::DeploymentSidecar) => {
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id,
                codec_kind,
            }
        }
    }
}

pub(super) fn pregenerate_producer_cases(
    declaration: &SeedHostDeclaration,
    proptest_cases: u32,
    deterministic_seed: [u8; 32],
) -> Vec<PregeneratedProducerCase> {
    let count = usize::try_from(proptest_cases).unwrap_or(1);
    let mut runner = new_seeded_runner(deterministic_seed);

    let scheme_id = declaration
        .authority_scope()
        .admitted_commitment_schemes()
        .iter()
        .next()
        .copied()
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let merkle_codec = declaration
        .accepted_merkle_codecs()
        .iter()
        .next()
        .copied()
        .unwrap_or(MerkleCodecKind::FieldFrame);
    let swarm_codec = declaration
        .accepted_swarm_codecs()
        .iter()
        .next()
        .copied()
        .unwrap_or(SwarmCodecKind::FieldFrame);
    let locator_kind = declaration
        .accepted_locator_kinds()
        .iter()
        .next()
        .copied()
        .unwrap_or(SwarmLocatorKind::BitTorrentV1);
    let geom_form = declaration
        .accepted_piece_geometry_forms()
        .iter()
        .next()
        .copied();

    // Exercise valid proptest product-form strategies across all four protocol-products folders synchronously before .await.
    let _ = draw_n(
        &mut runner,
        &arb_merkle_root_product(MerkleRootForm::Ciphertext {
            scheme_id,
            codec_kind: merkle_codec,
        }),
        1,
    );
    let _ = draw_n(
        &mut runner,
        &arb_merkle_outboard_product(MerkleOutboardForm::Ciphertext {
            scheme_id,
            codec_kind: merkle_codec,
        }),
        1,
    );
    let _ = draw_n(
        &mut runner,
        &arb_merkle_verified_slice_product(MerkleVerifiedSliceForm::Ciphertext {
            scheme_id,
            codec_kind: merkle_codec,
        }),
        1,
    );
    let _ = draw_n(
        &mut runner,
        &arb_merkle_custody_challenge_product(MerkleCustodyChallengeForm::Request {
            scheme_id,
            codec_kind: merkle_codec,
        }),
        1,
    );
    let _ = draw_n(&mut runner, &arb_single_use_deployment_id(), 1);

    let deployments = draw_n(&mut runner, &arb_deployment_id(), count);
    let digests = draw_n(&mut runner, &arb_parameter_set_digest(), count);
    let loc_form = select_swarm_locator_form(
        locator_kind,
        SwarmLocatorScope::RootOnly,
        scheme_id,
        swarm_codec,
    );
    let locators = draw_n(
        &mut runner,
        &arb_swarm_locator_product_for_form(loc_form),
        count,
    );
    let geometries: Vec<Option<PieceGeometryProduct>> = match geom_form {
        Some(gf) => draw_n(&mut runner, &arb_piece_geometry_product(gf), count)
            .into_iter()
            .map(Some)
            .collect(),
        None => vec![None; count],
    };

    let bytes_strategy: BoxedStrategy<Vec<u8>> = prop_oneof![
        Just(Vec::new()),
        Just(vec![0x11_u8; 1]),
        Just(vec![0x22_u8; 1_024]),
        Just(vec![0x33_u8; 4_096]),
        Just(vec![0x44_u8; 4_097]),
        collection::vec(any::<u8>(), 16..=8_192),
    ]
    .boxed();
    let nonce_strategy: BoxedStrategy<[u8; CUSTODY_CHALLENGE_NONCE_BYTES]> =
        any::<[u8; CUSTODY_CHALLENGE_NONCE_BYTES]>()
            .prop_map(|mut arr| {
                if arr == [0_u8; CUSTODY_CHALLENGE_NONCE_BYTES] {
                    arr[0] = 0x7E_u8;
                }
                arr
            })
            .boxed();
    let seed_strategy: BoxedStrategy<[u8; 32]> = any::<[u8; 32]>()
        .prop_map(|mut s| {
            if s == [0_u8; 32] {
                s[0] = 0x91_u8;
            }
            s
        })
        .boxed();

    let payloads = draw_n(&mut runner, &bytes_strategy, count);
    let nonces = draw_n(&mut runner, &nonce_strategy, count);
    let ticket_seeds = draw_n(&mut runner, &seed_strategy, count);

    let mut cases = Vec::with_capacity(count);
    for idx in 0..count {
        cases.push(PregeneratedProducerCase {
            deployment_id: deployments[idx].clone(),
            parameter_set_digest: digests[idx].clone(),
            object_bytes: payloads[idx].clone(),
            challenge_nonce: nonces[idx],
            geometry_template: geometries[idx].clone(),
            locator_template: locators[idx].clone(),
            ticket_seed: ticket_seeds[idx],
        });
    }
    cases
}

pub(super) fn pregenerate_malformed_batch(
    declaration: &SeedHostDeclaration,
    proptest_cases: u32,
    deterministic_seed: [u8; 32],
) -> PregeneratedMalformedBatch {
    let count = usize::try_from(proptest_cases).unwrap_or(1);
    let mut runner = new_seeded_runner(deterministic_seed);

    let scheme_id = declaration
        .authority_scope()
        .admitted_commitment_schemes()
        .iter()
        .next()
        .copied()
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let merkle_codec = declaration
        .accepted_merkle_codecs()
        .iter()
        .next()
        .copied()
        .unwrap_or(MerkleCodecKind::FieldFrame);
    let swarm_codec = declaration
        .accepted_swarm_codecs()
        .iter()
        .next()
        .copied()
        .unwrap_or(SwarmCodecKind::FieldFrame);
    let locator_kind = declaration
        .accepted_locator_kinds()
        .iter()
        .next()
        .copied()
        .unwrap_or(SwarmLocatorKind::BitTorrentV1);
    let geom_form = declaration
        .accepted_piece_geometry_forms()
        .iter()
        .next()
        .copied()
        .unwrap_or(PieceGeometryForm::ALL[0]);

    let malformed_roots_ciphertext = draw_n(
        &mut runner,
        &arb_malformed_merkle_root_product(MerkleRootForm::Ciphertext {
            scheme_id,
            codec_kind: merkle_codec,
        }),
        count,
    );
    let malformed_roots_sidecar = draw_n(
        &mut runner,
        &arb_malformed_merkle_root_product(MerkleRootForm::Sidecar {
            scheme_id,
            codec_kind: merkle_codec,
        }),
        count,
    );
    let malformed_deployments = draw_n(
        &mut runner,
        &arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
        count,
    );
    let malformed_parameter_digests = draw_n(
        &mut runner,
        &arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        count,
    );
    let mut malformed_geometries = malformed_piece_geometry_regression_fixtures(geom_form);
    malformed_geometries.extend(draw_n(
        &mut runner,
        &arb_malformed_piece_geometry_product(MalformedPieceGeometryStrategyParams {
            form: geom_form,
        }),
        count,
    ));
    let malformed_outboards = draw_n(
        &mut runner,
        &arb_malformed_merkle_outboard_product(MerkleOutboardForm::Ciphertext {
            scheme_id,
            codec_kind: merkle_codec,
        }),
        count,
    );
    let malformed_slices = draw_n(
        &mut runner,
        &arb_malformed_merkle_verified_slice_product(MerkleVerifiedSliceForm::Ciphertext {
            scheme_id,
            codec_kind: merkle_codec,
        }),
        count,
    );
    let malformed_challenges = draw_n(
        &mut runner,
        &arb_malformed_merkle_custody_challenge_product(MerkleCustodyChallengeForm::Request {
            scheme_id,
            codec_kind: merkle_codec,
        }),
        count,
    );
    let malformed_locators_root_only = draw_n(
        &mut runner,
        &arb_malformed_swarm_locator_product_for_form(select_swarm_locator_form(
            locator_kind,
            SwarmLocatorScope::RootOnly,
            scheme_id,
            swarm_codec,
        )),
        count,
    );
    let malformed_locators_ciphertext = draw_n(
        &mut runner,
        &arb_malformed_swarm_locator_product_for_form(select_swarm_locator_form(
            locator_kind,
            SwarmLocatorScope::DeploymentCiphertext,
            scheme_id,
            swarm_codec,
        )),
        count,
    );
    let malformed_locators_sidecar = draw_n(
        &mut runner,
        &arb_malformed_swarm_locator_product_for_form(select_swarm_locator_form(
            locator_kind,
            SwarmLocatorScope::DeploymentSidecar,
            scheme_id,
            swarm_codec,
        )),
        count,
    );
    let malformed_single_use_deployments = draw_n(
        &mut runner,
        &arb_malformed_single_use_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
        count.saturating_add(6),
    );
    let seed_strategy: BoxedStrategy<[u8; 32]> = any::<[u8; 32]>()
        .prop_map(|mut s| {
            if s == [0_u8; 32] {
                s[0] = 0x5C_u8;
            }
            s
        })
        .boxed();
    let ticket_seeds = draw_n(&mut runner, &seed_strategy, count.saturating_add(4));

    PregeneratedMalformedBatch {
        malformed_roots_ciphertext,
        malformed_roots_sidecar,
        malformed_deployments,
        malformed_parameter_digests,
        malformed_geometries,
        malformed_outboards,
        malformed_slices,
        malformed_challenges,
        malformed_locators_root_only,
        malformed_locators_ciphertext,
        malformed_locators_sidecar,
        malformed_single_use_deployments,
        ticket_seeds,
    }
}
