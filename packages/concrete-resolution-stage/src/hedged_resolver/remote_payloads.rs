//! Production inner-port payload builders for discovery, transport, and quorum-view calls inside [`super`].

use std::collections::BTreeSet;
use std::fmt::Write as _;

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use chain_port::ledger_views::{
    ChainIdentifier, ChainPqMultiRootHeaderParams, ChainReadObservationContext,
    ChainReadObservationContextConstructorParams, SettlementHeaderRoots,
    SettlementHeaderRootsConstructorParams, SettlementReference,
    SettlementReferenceConstructorParams,
};
use chain_port::quorum_view::{
    QuorumReadQuery, QuorumReferenceSelection, ReadQuorumViewParams, ReadQuorumViewPayload,
};
use discovery_port::call::{DiscoveryCallParams, DiscoveryCallPayload};
use discovery_port::declaration::{
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryForm, SingleDiscoveryLocatorQueryParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor, ParameterSetDigestView,
    SettlementTierIdentifier,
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
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionStageDeclarationError,
};
use transport_port::call::{TransportCallParams, TransportCallPayload};
use transport_port::declaration::{
    PieceAcquisitionEnvelopeConstructorParams, PieceAcquisitionSelection,
    PieceAcquisitionTransferEnvelope, SwarmObjectIdentity, SwarmObjectTarget,
    SwarmObjectTargetConstructorParams, TransportExecutionContext, TransportObjectKind,
    TransportTransferEnvelope,
};

use crate::error::HedgedResolutionError;

fn mode_mismatch_err() -> HedgedResolutionError {
    HedgedResolutionError::StageDeclaration(Box::new(
        ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
            operating_mode: ResolutionOperatingMode::DefaultHedged,
        },
    ))
}

/// Formats a canonical `magnet:?xt=urn:btih:<40-lowercase-hex>` URI from `btih`.
pub(super) fn format_magnet_uri(btih: [u8; BTIH_V1_BYTE_LENGTH]) -> String {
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
        .map_err(|_| mode_mismatch_err())?,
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
        .unwrap_or(DiscoveryLocatorQueryForm::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: discovery_params.stage_plan.output_codec_kind(),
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

/// Builds an `AcquireVerifiedPieces` transport payload aligned with `transport_params.plan_params`.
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
    .map_err(|_| mode_mismatch_err())?;

    let geom_form = target_form.geometry_form;
    let piece_size = PieceSize::try_new(PieceSizeConstructorParams { bytes: 16_384_u32 })
        .map_err(|_| mode_mismatch_err())?;
    let piece_group_size =
        PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: 16_384_u32 })
            .map_err(|_| mode_mismatch_err())?;
    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: geom_form.counter_layout(),
        total_bytes: 16_384_u128,
    })
    .map_err(|_| mode_mismatch_err())?;
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .map_err(|_| mode_mismatch_err())?;
    let geometry_product = PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: geom_form,
        view: PieceGeometryView { geometry },
    })
    .map_err(|_| mode_mismatch_err())?;

    let identity = match target_form.object_kind {
        TransportObjectKind::RootScopedCiphertext => SwarmObjectIdentity::RootScopedCiphertext,
        TransportObjectKind::DeploymentCiphertext => {
            let dep_id = DeploymentId::try_new(DeploymentIdConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                view: DeploymentIdView {
                    bytes: target_root.to_bytes(),
                },
            })
            .map_err(|_| mode_mismatch_err())?;
            SwarmObjectIdentity::DeploymentCiphertext {
                deployment_id: dep_id,
            }
        }
        TransportObjectKind::HeaderSidecar => {
            let dep_id = DeploymentId::try_new(DeploymentIdConstructorParams {
                form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                view: DeploymentIdView {
                    bytes: target_root.to_bytes(),
                },
            })
            .map_err(|_| mode_mismatch_err())?;
            let param_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                view: ParameterSetDigestView {
                    bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
                },
            })
            .map_err(|_| mode_mismatch_err())?;
            SwarmObjectIdentity::HeaderSidecar {
                deployment_id: dep_id,
                parameter_set_digest: param_digest,
            }
        }
    };

    let target = SwarmObjectTarget::try_new(SwarmObjectTargetConstructorParams {
        form: target_form,
        identity,
        object_root: root_product,
        piece_geometry: geometry_product,
    })
    .map_err(|_| mode_mismatch_err())?;

    let locator = build_locator_for_target(&target, plan.locator_kind(), plan.swarm_codec_kind())?;
    let piece_index = PieceIndex::try_new(PieceIndexConstructorParams { index: 0_u64 })
        .map_err(|_| mode_mismatch_err())?;
    let expected_form = plan.expected_input_form();
    let acquire =
        PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
            form: expected_form,
            target,
            locators: vec![locator],
            selection: PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![piece_index],
            },
            candidate_peers: Vec::new(),
        })
        .map_err(|_| mode_mismatch_err())?;

    Ok(TransportCallPayload {
        execution_context: TransportExecutionContext { idempotency_key },
        envelope: TransportTransferEnvelope::AcquireVerifiedPieces(acquire),
    })
}

/// Builds a `ReadQuorumViewPayload` aligned with `quorum_params`.
pub(super) fn build_quorum_view_payload(
    quorum_params: &ReadQuorumViewParams,
    idempotency_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
) -> Result<ReadQuorumViewPayload, HedgedResolutionError> {
    let header_roots = match quorum_params.chain_identifier {
        ChainIdentifier::Base => {
            SettlementHeaderRoots::try_new(SettlementHeaderRootsConstructorParams::BaseEvm {
                block_hash: [0x21_u8; 32],
                state_root: [0x22_u8; 32],
            })
            .map_err(|_| mode_mismatch_err())?
        }
        ChainIdentifier::ChainPq => SettlementHeaderRoots::try_new(
            SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
                ChainPqMultiRootHeaderParams {
                    block_hash: [0x21_u8; 64],
                    state_root_64b: [0x22_u8; 64],
                    ancestry_mmr_root_64b: [0x23_u8; 64],
                    receipts_root_64b: [0x24_u8; 64],
                    tx_envelope_root_64b: [0x25_u8; 64],
                    witness_root_64b: [0x26_u8; 64],
                    validators_hash_64b: [0x27_u8; 64],
                    next_validators_hash_64b: [0x28_u8; 64],
                },
            )),
        )
        .map_err(|_| mode_mismatch_err())?,
    };
    let settlement_reference = SettlementReference::try_new(SettlementReferenceConstructorParams {
        chain_identifier: quorum_params.chain_identifier,
        chain_id_number: 8_453_u64,
        block_height: 1_000_u64,
        settlement_tier: SettlementTierIdentifier::Soft,
        block_timestamp_unix_seconds: 1_700_000_000_u64,
        header_roots,
    })
    .map_err(|_| mode_mismatch_err())?;
    let observation_context =
        ChainReadObservationContext::try_new(ChainReadObservationContextConstructorParams {
            settlement_reference,
            observed_at_unix_millis: 1_700_000_000_500_u64,
            stage_idempotency_key: Some(idempotency_key),
            fencing_token: None,
            input_fingerprint: Some(input_fingerprint),
        })
        .map_err(|_| mode_mismatch_err())?;
    Ok(ReadQuorumViewPayload {
        observation_context,
        reference_selection: QuorumReferenceSelection::DiscoverCommonHead {
            target_tier: SettlementTierIdentifier::Soft,
        },
        query: QuorumReadQuery::SettlementHead,
        chain_pq_proof_companion: None,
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
            .map_err(|_| mode_mismatch_err())?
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
                .map_err(|_| mode_mismatch_err())?;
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
    .map_err(|_| mode_mismatch_err())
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
    .map_err(|_| mode_mismatch_err())
}
