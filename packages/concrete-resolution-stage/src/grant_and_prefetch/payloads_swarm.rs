//! Production inner-port payload builders for discovery and transport calls inside [`super`].

use std::collections::BTreeSet;
use std::fmt::Write as _;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use discovery_port::call::{DiscoveryCallParams, DiscoveryCallPayload};
use discovery_port::declaration::{
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryForm, SingleDiscoveryLocatorQueryParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, EncodePieceGeometryParams,
    PieceGeometry, PieceGeometryConstructorParams, PieceGeometryProduct, PieceGeometryView,
    PieceGroupSize, PieceGroupSizeConstructorParams, PieceIndex, PieceIndexConstructorParams,
    PieceSize, PieceSizeConstructorParams,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, MerkleStreamLocatorView, SwarmCodecKind,
    SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};
use resolution_stage_port::declaration::ResolutionOperatingMode;
use transport_port::call::{TransportCallParams, TransportCallPayload};
use transport_port::declaration::{
    PieceAcquisitionEnvelopeConstructorParams, PieceAcquisitionSelection,
    PieceAcquisitionTransferEnvelope, SwarmObjectIdentity, SwarmObjectTarget,
    SwarmObjectTargetConstructorParams, TransportExecutionContext, TransportObjectKind,
    TransportTransferEnvelope,
};

use crate::error::HedgedResolutionError;

use super::payloads_local::mode_mismatch_err;

fn default_hedged_err() -> HedgedResolutionError {
    mode_mismatch_err(ResolutionOperatingMode::DefaultHedged)
}

fn format_magnet_uri(btih: [u8; BTIH_V1_BYTE_LENGTH]) -> String {
    let mut uri = String::from("magnet:?xt=urn:btih:");
    for byte in btih {
        let _ = write!(&mut uri, "{byte:02x}");
    }
    uri
}

/// Builds a `DiscoveryCallPayload` querying configured swarm discovery sources for `target_root`.
pub(super) fn build_discovery_payload(
    target_root: CtMerkle512Root,
    deployment_id: Option<DeploymentId>,
    discovery_params: &DiscoveryCallParams,
    idempotency_key: StageIdempotencyKey,
) -> Result<DiscoveryCallPayload, HedgedResolutionError> {
    let resolved_deployment_id = match deployment_id {
        Some(id) => id,
        None => DeploymentId::try_new(DeploymentIdConstructorParams {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            view: DeploymentIdView {
                bytes: target_root.to_bytes(),
            },
        })
        .map_err(|_| default_hedged_err())?,
    };
    let query_form = discovery_params
        .declarations
        .values()
        .fold(None::<BTreeSet<DiscoveryLocatorQueryForm>>, |acc, decl| {
            let forms = decl.accepted_query_forms();
            Some(match acc {
                None => forms.clone(),
                Some(prev) => prev.intersection(forms).copied().collect(),
            })
        })
        .and_then(|common| common.into_iter().next())
        .unwrap_or_else(|| {
            DiscoveryLocatorQueryForm::from_swarm_locator_form(
                SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: discovery_params.stage_plan.output_codec_kind(),
                },
            )
        });
    let locator = build_locator_for_query_form(target_root, resolved_deployment_id, query_form)?;
    let query =
        DiscoveryLocatorQuery::from_single_locator(SingleDiscoveryLocatorQueryParams { locator });
    Ok(DiscoveryCallPayload {
        invocation: DiscoveryInvocationPayload {
            idempotency_key,
            envelope: DiscoveryInvocationEnvelope::Fresh(query),
        },
        existing_peer_set: None,
    })
}

/// Builds a `TransportCallPayload` for `AcquireVerifiedPieces`.
pub(super) fn build_transport_acquire_payload(
    target_root: CtMerkle512Root,
    transport_params: &TransportCallParams,
    idempotency_key: StageIdempotencyKey,
) -> Result<TransportCallPayload, HedgedResolutionError> {
    let plan = transport_params.plan_params;
    let target_form = plan.target_form();
    let root_product = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::Ciphertext {
            scheme_id: target_form.commitment_scheme_id,
            codec_kind: target_form.merkle_codec_kind,
        },
        view: MerkleRootView::Ciphertext {
            scheme_id: target_form.commitment_scheme_id,
            root: target_root.into_merkle_root(),
        },
    })
    .map_err(|_| default_hedged_err())?;
    let geom_form = target_form.geometry_form;
    let piece_size = PieceSize::try_new(PieceSizeConstructorParams { bytes: 16_384_u32 })
        .map_err(|_| default_hedged_err())?;
    let piece_group_size =
        PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: 16_384_u32 })
            .map_err(|_| default_hedged_err())?;
    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: geom_form.counter_layout(),
        total_bytes: 16_384_u128,
    })
    .map_err(|_| default_hedged_err())?;
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .map_err(|_| default_hedged_err())?;
    let geometry_product = PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: geom_form,
        view: PieceGeometryView { geometry },
    })
    .map_err(|_| default_hedged_err())?;
    let dep_id = DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: target_root.to_bytes(),
        },
    })
    .map_err(|_| default_hedged_err())?;
    let identity = match target_form.object_kind {
        TransportObjectKind::RootScopedCiphertext => SwarmObjectIdentity::RootScopedCiphertext,
        TransportObjectKind::DeploymentCiphertext => SwarmObjectIdentity::DeploymentCiphertext {
            deployment_id: dep_id,
        },
        TransportObjectKind::HeaderSidecar => {
            let parameter_set_digest =
                ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                    form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    view: ParameterSetDigestView {
                        bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
                    },
                })
                .map_err(|_| default_hedged_err())?;
            SwarmObjectIdentity::HeaderSidecar {
                deployment_id: dep_id,
                parameter_set_digest,
            }
        }
    };
    let target = SwarmObjectTarget::try_new(SwarmObjectTargetConstructorParams {
        form: target_form,
        identity,
        object_root: root_product,
        piece_geometry: geometry_product,
    })
    .map_err(|_| default_hedged_err())?;
    let locator = build_locator_for_target(&target, plan.locator_kind(), plan.swarm_codec_kind())?;
    let piece_index = PieceIndex::try_new(PieceIndexConstructorParams { index: 0_u64 })
        .map_err(|_| default_hedged_err())?;
    let acquire =
        PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
            form: plan.expected_input_form(),
            target,
            locators: vec![locator],
            selection: PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![piece_index],
            },
            candidate_peers: Vec::new(),
        })
        .map_err(|_| default_hedged_err())?;
    Ok(TransportCallPayload {
        execution_context: TransportExecutionContext { idempotency_key },
        envelope: TransportTransferEnvelope::AcquireVerifiedPieces(acquire),
    })
}

fn build_locator_for_query_form(
    root: CtMerkle512Root,
    deployment_id: DeploymentId,
    query_form: DiscoveryLocatorQueryForm,
) -> Result<SwarmLocatorProduct, HedgedResolutionError> {
    let root_bytes = root.to_bytes();
    let mut btih = [0_u8; BTIH_V1_BYTE_LENGTH];
    btih.copy_from_slice(&root_bytes[..BTIH_V1_BYTE_LENGTH]);
    let object_root = match query_form.scheme_id() {
        CommitmentSchemeId::CtMerkle512_4kV1 => root.into_merkle_root(),
        CommitmentSchemeId::Blake3Bao1k => {
            let mut b = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            b[..32].copy_from_slice(&root_bytes[..32]);
            MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                bytes: b,
            })
            .map_err(|_| default_hedged_err())?
        }
    };
    let target = match query_form {
        DiscoveryLocatorQueryForm::RootOnly { .. } => {
            SwarmLocatorTargetView::RootOnly { object_root }
        }
        DiscoveryLocatorQueryForm::DeploymentCiphertext { .. } => {
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id,
                object_root,
            }
        }
        DiscoveryLocatorQueryForm::DeploymentSidecar { .. } => {
            let parameter_set_digest =
                ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                    form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    view: ParameterSetDigestView {
                        bytes: [0x53_u8; BYTES64_IDENTIFIER_BYTES],
                    },
                })
                .map_err(|_| default_hedged_err())?;
            SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id,
                parameter_set_digest,
                object_root,
            }
        }
    };
    let addressing = match query_form.locator_kind() {
        SwarmLocatorKind::BitTorrentV1 => {
            SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih,
                magnet_uri: format_magnet_uri(btih),
            })
        }
        SwarmLocatorKind::MerkleStreamNative => {
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            })
        }
    };
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: query_form.swarm_locator_form(),
        view: SwarmLocatorView { target, addressing },
    })
    .map_err(|_| default_hedged_err())
}

fn build_locator_for_target(
    target: &SwarmObjectTarget,
    locator_kind: SwarmLocatorKind,
    codec_kind: SwarmCodecKind,
) -> Result<SwarmLocatorProduct, HedgedResolutionError> {
    let scheme_id = target.form().commitment_scheme_id;
    let root = target.decoded_root();
    let mut btih = [0_u8; BTIH_V1_BYTE_LENGTH];
    btih.copy_from_slice(&root.to_bytes()[..BTIH_V1_BYTE_LENGTH]);
    let (form, locator_target) = match (locator_kind, target.identity()) {
        (SwarmLocatorKind::BitTorrentV1, SwarmObjectIdentity::RootScopedCiphertext) => (
            SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id,
                codec_kind,
            },
            SwarmLocatorTargetView::RootOnly { object_root: root },
        ),
        (
            SwarmLocatorKind::BitTorrentV1,
            SwarmObjectIdentity::DeploymentCiphertext { deployment_id },
        ) => (
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id,
                codec_kind,
            },
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root: root,
            },
        ),
        (
            SwarmLocatorKind::BitTorrentV1,
            SwarmObjectIdentity::HeaderSidecar {
                deployment_id,
                parameter_set_digest,
            },
        ) => (
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id,
                codec_kind,
            },
            SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: deployment_id.clone(),
                parameter_set_digest: parameter_set_digest.clone(),
                object_root: root,
            },
        ),
        (SwarmLocatorKind::MerkleStreamNative, SwarmObjectIdentity::RootScopedCiphertext) => (
            SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id,
                codec_kind,
            },
            SwarmLocatorTargetView::RootOnly { object_root: root },
        ),
        (
            SwarmLocatorKind::MerkleStreamNative,
            SwarmObjectIdentity::DeploymentCiphertext { deployment_id },
        ) => (
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id,
                codec_kind,
            },
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root: root,
            },
        ),
        (
            SwarmLocatorKind::MerkleStreamNative,
            SwarmObjectIdentity::HeaderSidecar {
                deployment_id,
                parameter_set_digest,
            },
        ) => (
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id,
                codec_kind,
            },
            SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id: deployment_id.clone(),
                parameter_set_digest: parameter_set_digest.clone(),
                object_root: root,
            },
        ),
    };
    let addressing = match locator_kind {
        SwarmLocatorKind::BitTorrentV1 => {
            SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih,
                magnet_uri: format_magnet_uri(btih),
            })
        }
        SwarmLocatorKind::MerkleStreamNative => {
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            })
        }
    };
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form,
        view: SwarmLocatorView {
            target: locator_target,
            addressing,
        },
    })
    .map_err(|_| default_hedged_err())
}
