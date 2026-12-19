//! Shared deterministic `proptest` seed derivation, async-safe `ValueTree` path replay, related multi-homed query construction, and conflicting-root locator generation for [`super`] contract test runners.

#![allow(clippy::expect_used)]

use proptest::prelude::BoxedStrategy;
use proptest::strategy::Strategy;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorScope,
    SwarmLocatorTargetView, SwarmLocatorView,
};

use crate::declaration::{
    DiscoveryIdentifier, DiscoveryLocatorQuery, DiscoveryLocatorQueryConstructorParams,
    DiscoveryLocatorQueryForm, MAX_DISCOVERY_LOCATORS_PER_QUERY,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ShrinkReplayStep {
    Simplify,
    Complicate,
}

pub(super) fn derive_case_seed(
    domain_byte: u8,
    member: DiscoveryIdentifier,
    group_index: u32,
    case_index: u32,
) -> [u8; 32] {
    let mut seed = [0x4D_u8; 32];
    seed[0] = domain_byte;
    seed[1] = member.wire_code();
    seed[4..8].copy_from_slice(&group_index.to_le_bytes());
    seed[8..12].copy_from_slice(&case_index.to_le_bytes());
    seed
}

pub(super) fn sample_at_shrink_path<T, F>(
    case_seed: [u8; 32],
    source_file: &'static str,
    make_strategy: &F,
    steps: &[ShrinkReplayStep],
) -> Option<T>
where
    T: std::fmt::Debug,
    F: Fn() -> BoxedStrategy<T>,
{
    let config = Config {
        cases: 1,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(source_file),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &case_seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    let mut tree = make_strategy().new_tree(&mut runner).ok()?;
    for &step in steps {
        match step {
            ShrinkReplayStep::Simplify => {
                if !tree.simplify() {
                    return None;
                }
            }
            ShrinkReplayStep::Complicate => {
                if !tree.complicate() {
                    return None;
                }
            }
        }
    }
    Some(tree.current())
}

pub(super) fn build_related_multi_homed_query(
    query_form: DiscoveryLocatorQueryForm,
    primary_locator: &SwarmLocatorProduct,
    primary_view: &SwarmLocatorView,
    desired_count: usize,
) -> Option<DiscoveryLocatorQuery> {
    if desired_count <= 1 || desired_count > MAX_DISCOVERY_LOCATORS_PER_QUERY {
        return None;
    }
    let primary_form = query_form.swarm_locator_form();
    let alt_codec = match primary_form.codec_kind() {
        SwarmCodecKind::FieldFrame => SwarmCodecKind::EvmAbi,
        SwarmCodecKind::EvmAbi => SwarmCodecKind::FieldFrame,
    };
    let secondary_ms_form = match primary_form.scope() {
        SwarmLocatorScope::RootOnly => SwarmLocatorForm::MerkleStreamRootOnly {
            scheme_id: primary_form.scheme_id(),
            codec_kind: alt_codec,
        },
        SwarmLocatorScope::DeploymentCiphertext => {
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: primary_form.scheme_id(),
                codec_kind: alt_codec,
            }
        }
        SwarmLocatorScope::DeploymentSidecar => SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: primary_form.scheme_id(),
            codec_kind: alt_codec,
        },
    };

    let mut locators = Vec::with_capacity(desired_count);
    locators.push(primary_locator.clone());
    for index in 1..desired_count {
        let hint_uri = format!("iroh://relay-{index}.chaintorrent.example");
        let secondary_view = SwarmLocatorView {
            target: primary_view.target.clone(),
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: Some(hint_uri),
            }),
        };
        let secondary = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form: secondary_ms_form,
            view: secondary_view,
        })
        .ok()?;
        locators.push(secondary);
    }
    DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
        query_form,
        locators,
    })
    .ok()
}

pub(super) fn build_conflicting_root_locator(
    locator_form: SwarmLocatorForm,
    primary_view: &SwarmLocatorView,
) -> SwarmLocatorProduct {
    let primary_root = primary_view.target.object_root();
    let mut alt_bytes = *primary_root.as_bytes();
    alt_bytes[0] ^= 0x01_u8;
    if alt_bytes == [0_u8; MERKLE_ROOT_BYTE_LENGTH]
        || (locator_form.scheme_id() == CommitmentSchemeId::Blake3Bao1k
            && alt_bytes[..32] == [0_u8; 32])
    {
        alt_bytes[1] = 0x01_u8;
    }
    if locator_form.scheme_id() == CommitmentSchemeId::Blake3Bao1k {
        alt_bytes[32..].fill(0_u8);
    }
    let conflicting_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: locator_form.scheme_id(),
        bytes: alt_bytes,
    })
    .expect("flipped non-zero MerkleRoot bytes satisfy scheme invariants");
    let conflicting_target = match &primary_view.target {
        SwarmLocatorTargetView::RootOnly { .. } => SwarmLocatorTargetView::RootOnly {
            object_root: conflicting_root,
        },
        SwarmLocatorTargetView::DeploymentCiphertext { deployment_id, .. } => {
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root: conflicting_root,
            }
        }
        SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id,
            parameter_set_digest,
            ..
        } => SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id: deployment_id.clone(),
            parameter_set_digest: parameter_set_digest.clone(),
            object_root: conflicting_root,
        },
    };
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: locator_form,
        view: SwarmLocatorView {
            target: conflicting_target,
            addressing: primary_view.addressing.clone(),
        },
    })
    .expect("conflicting-root SwarmLocatorView encodes cleanly")
}
