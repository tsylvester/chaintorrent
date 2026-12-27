//! Pure target, outboard, piece-batch payload, swarm-locator, and candidate-peer synthesis helpers for [`super::run_transport_port_contract`] (`SW-01`, `EC-02`).

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    build_deployment_id, build_deployment_id_view, build_parameter_set_digest,
    build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, LeafGeometryParams, MAX_VERIFIED_SLICE_BYTES, MERKLE_ROOT_BYTE_LENGTH,
    MerkleOutboardProduct, MerkleOutboardProductConstructorParams, MerkleOutboardView, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootProduct, MerkleRootProductConstructorParams,
    MerkleRootView, MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParams,
    MerkleVerifiedSliceView, SliceGeometryParams,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, EncodePieceGeometryParams,
    MIN_PIECE_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams, PieceGeometryProduct,
    PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams, PieceIndex,
    PieceIndexConstructorParams, PieceSize, PieceSizeConstructorParams, ResolvePieceSpanParams,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, CandidatePeerDeduplicationKey,
    CandidatePeerEndpoint, CandidatePeerForm, CandidatePeerPolicy, CandidatePeerProduct,
    CandidatePeerProductConstructorParams, CandidatePeerView, DiscoverySourceId,
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorTargetView,
    SwarmLocatorView,
};

use crate::declaration::{
    MAX_TRANSPORT_CANDIDATE_PEERS, RootToLocatorTranslationEnvelope,
    RootToLocatorTranslationEnvelopeConstructorParams, SwarmObjectIdentity, SwarmObjectTarget,
    SwarmObjectTargetConstructorParams, SwarmObjectTargetOverrides, TransportDeclarationError,
    TransportObjectKind, TransportObjectTargetForm, TransportStagePlanParams,
    TransportTransferEnvelope, ValidateSwarmObjectTargetParams, VerifiedPieceBatchPayload,
    VerifiedTransportPiece, VerifiedTransportPieceConstructorParams, build_swarm_object_target,
};

use super::interface::{
    InternalOutboardReturn, InternalSwarmLocatorReturn, InternalTargetReturn,
    InternalVerifiedPayloadReturn, TransportPortContractPhase,
};
use super::interface_violation::TransportPortContractViolation;

pub(super) fn synthesize_contract_target(
    target_form: TransportObjectTargetForm,
    root_fill_byte: u8,
    identity_fill_byte: u8,
    piece_count: u64,
    phase: TransportPortContractPhase,
) -> InternalTargetReturn {
    let map_decl = |error: TransportDeclarationError| {
        TransportPortContractViolation::PortOutputValidationFailed {
            phase,
            error: Box::new(error),
        }
    };
    let safe_root_fill = if root_fill_byte == 0 {
        1_u8
    } else {
        root_fill_byte
    };
    let safe_id_fill = if identity_fill_byte == 0 {
        1_u8
    } else {
        identity_fill_byte
    };
    let mut root_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    match target_form.commitment_scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => {
            root_bytes = [safe_root_fill; MERKLE_ROOT_BYTE_LENGTH];
        }
        CommitmentSchemeId::Blake3Bao1k => {
            for slot in root_bytes.iter_mut().take(32) {
                *slot = safe_root_fill;
            }
        }
    }
    let root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: target_form.commitment_scheme_id,
        bytes: root_bytes,
    })
    .map_err(|err| map_decl(TransportDeclarationError::MerkleCommitment(err)))?;
    let root_view = match target_form.object_kind {
        TransportObjectKind::DeploymentCiphertext | TransportObjectKind::RootScopedCiphertext => {
            MerkleRootView::Ciphertext {
                scheme_id: target_form.commitment_scheme_id,
                root,
            }
        }
        TransportObjectKind::HeaderSidecar => MerkleRootView::Sidecar {
            scheme_id: target_form.commitment_scheme_id,
            root,
        },
    };
    let object_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: target_form.merkle_root_form(),
        view: root_view,
    })
    .map_err(|err| map_decl(TransportDeclarationError::MerkleCommitment(err)))?;

    let total_bytes = u128::from(piece_count)
        .checked_mul(u128::from(MIN_PIECE_SIZE_BYTES))
        .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
    let piece_size = PieceSize::try_new(PieceSizeConstructorParams {
        bytes: MIN_PIECE_SIZE_BYTES,
    })
    .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;
    let piece_group_size = PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
        bytes: MIN_PIECE_SIZE_BYTES,
    })
    .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;
    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: target_form.geometry_form.counter_layout(),
        total_bytes,
    })
    .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;
    let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: target_form.geometry_form,
        view: PieceGeometryView { geometry },
    })
    .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;

    let identity = match target_form.object_kind {
        TransportObjectKind::DeploymentCiphertext => SwarmObjectIdentity::DeploymentCiphertext {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides {
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some([safe_id_fill; BYTES64_IDENTIFIER_BYTES]),
                })),
                ..Default::default()
            }),
        },
        TransportObjectKind::HeaderSidecar => SwarmObjectIdentity::HeaderSidecar {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides {
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some([safe_id_fill; BYTES64_IDENTIFIER_BYTES]),
                })),
                ..Default::default()
            }),
            parameter_set_digest: build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides {
                    view: Some(build_parameter_set_digest_view(
                        ParameterSetDigestViewOverrides {
                            bytes: Some(
                                [safe_id_fill.wrapping_add(1_u8).max(1_u8);
                                    BYTES64_IDENTIFIER_BYTES],
                            ),
                        },
                    )),
                    ..Default::default()
                },
            ),
        },
        TransportObjectKind::RootScopedCiphertext => SwarmObjectIdentity::RootScopedCiphertext,
    };

    SwarmObjectTarget::try_new(SwarmObjectTargetConstructorParams {
        form: target_form,
        identity,
        object_root,
        piece_geometry,
    })
    .map_err(map_decl)
}

pub(super) fn synthesize_contract_outboard(
    target: &SwarmObjectTarget,
    phase: TransportPortContractPhase,
) -> InternalOutboardReturn {
    let map_decl = |error: TransportDeclarationError| {
        TransportPortContractViolation::PortOutputValidationFailed {
            phase,
            error: Box::new(error),
        }
    };
    let outboard_form = target.form().merkle_outboard_form();
    let scheme_id = outboard_form.scheme_id();
    let expected_len = scheme_id
        .expected_outboard_byte_length(target.total_byte_length())
        .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
    let mut outboard_bytes = vec![0x71_u8; expected_len];
    if let Some(prefix) = outboard_bytes.get_mut(..8) {
        prefix.copy_from_slice(&target.total_byte_length().to_le_bytes());
    }
    MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
        form: outboard_form,
        view: MerkleOutboardView {
            scheme_id,
            disclosure_mode: outboard_form.disclosure_mode(),
            root: target.decoded_root(),
            total_byte_length: target.total_byte_length(),
            outboard_bytes,
        },
    })
    .map_err(|err| map_decl(TransportDeclarationError::MerkleCommitment(err)))
}

pub(super) fn synthesize_contract_payload(
    target: &SwarmObjectTarget,
    selected_indices: Option<&[PieceIndex]>,
    payload_fill_seed: u8,
    phase: TransportPortContractPhase,
) -> InternalVerifiedPayloadReturn {
    let map_decl = |error: TransportDeclarationError| {
        TransportPortContractViolation::PortOutputValidationFailed {
            phase,
            error: Box::new(error),
        }
    };
    let slice_form = target.form().merkle_verified_slice_form();
    let scheme_id = slice_form.scheme_id();
    if target.piece_count() == 0 {
        let proof_len = scheme_id
            .expected_slice_proof_byte_length(SliceGeometryParams {
                total_byte_length: 0,
                first_leaf_index: 0,
                last_leaf_index: 0,
            })
            .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
        let mut proof_bytes = vec![0x63_u8; proof_len];
        if let Some(prefix) = proof_bytes.get_mut(..8) {
            prefix.copy_from_slice(&0_u64.to_le_bytes());
        }
        let root_leaf_slice =
            MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                form: slice_form,
                view: MerkleVerifiedSliceView {
                    scheme_id,
                    disclosure_mode: slice_form.disclosure_mode(),
                    root: target.decoded_root(),
                    total_byte_length: 0,
                    slice_start: 0,
                    first_leaf_index: 0,
                    spanned_leaf_count: 1,
                    final_leaf_byte_length: 0,
                    proof_bytes,
                    slice_bytes: Vec::new(),
                    leading_leaf_prefix_bytes: Vec::new(),
                    trailing_leaf_suffix_bytes: Vec::new(),
                },
            })
            .map_err(|err| map_decl(TransportDeclarationError::MerkleCommitment(err)))?;
        return Ok(VerifiedPieceBatchPayload::EmptyObjectRootLeaf { root_leaf_slice });
    }

    let target_view = target
        .validate_receipt(ValidateSwarmObjectTargetParams {
            accepted_form: target.form(),
        })
        .map_err(map_decl)?;
    let indices: Vec<PieceIndex> = match selected_indices {
        Some(explicit) => explicit.to_vec(),
        None => {
            let mut all = Vec::new();
            let mut idx_u64: u64 = 0;
            while idx_u64 < target.piece_count() {
                all.push(
                    PieceIndex::try_new(PieceIndexConstructorParams { index: idx_u64 })
                        .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?,
                );
                idx_u64 = idx_u64.checked_add(1).ok_or_else(|| {
                    map_decl(TransportDeclarationError::CheckedArithmeticOverflow)
                })?;
            }
            all
        }
    };

    let leaf_bytes_u64 = u64::try_from(scheme_id.leaf_byte_length())
        .map_err(|_| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
    let total_byte_length = target.total_byte_length();
    let mut pieces = Vec::with_capacity(indices.len());

    for piece_index in indices {
        let span = target_view
            .geometry
            .resolve_piece(ResolvePieceSpanParams { piece_index })
            .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;
        let piece_offset = u64::try_from(span.byte_offset)
            .map_err(|_| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
        let total_piece_bytes = usize::try_from(span.byte_length)
            .map_err(|_| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
        let piece_fill = payload_fill_seed
            .wrapping_add(u8::try_from(piece_index.index() & 0xFF_u64).unwrap_or(0_u8));
        let mut verified_slices = Vec::new();
        let mut cursor_bytes: usize = 0;
        while cursor_bytes < total_piece_bytes {
            let remaining = total_piece_bytes
                .checked_sub(cursor_bytes)
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let chunk_len = if cursor_bytes == 0
                && total_piece_bytes > 17
                && total_piece_bytes <= MAX_VERIFIED_SLICE_BYTES
                && leaf_bytes_u64 > 17
            {
                17
            } else {
                remaining.min(MAX_VERIFIED_SLICE_BYTES)
            };
            let cursor_u64 = u64::try_from(cursor_bytes)
                .map_err(|_| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let chunk_u64 = u64::try_from(chunk_len)
                .map_err(|_| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let slice_start = piece_offset
                .checked_add(cursor_u64)
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let slice_end = slice_start
                .checked_add(chunk_u64)
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let first_leaf_index = slice_start
                .checked_div(leaf_bytes_u64)
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let last_byte = slice_end
                .checked_sub(1)
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let last_leaf_index = last_byte
                .checked_div(leaf_bytes_u64)
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let spanned_u64 = last_leaf_index
                .checked_sub(first_leaf_index)
                .and_then(|diff| diff.checked_add(1))
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let spanned_leaf_count = u32::try_from(spanned_u64)
                .map_err(|_| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let final_leaf_byte_length = scheme_id
                .expected_leaf_byte_length(LeafGeometryParams {
                    total_byte_length,
                    leaf_index: last_leaf_index,
                })
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let proof_len = scheme_id
                .expected_slice_proof_byte_length(SliceGeometryParams {
                    total_byte_length,
                    first_leaf_index,
                    last_leaf_index,
                })
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let first_leaf_start = first_leaf_index
                .checked_mul(leaf_bytes_u64)
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let leading_len_u64 = slice_start
                .checked_sub(first_leaf_start)
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let leading_len = usize::try_from(leading_len_u64)
                .map_err(|_| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let last_leaf_end = last_leaf_index
                .checked_mul(leaf_bytes_u64)
                .and_then(|start| start.checked_add(u64::from(final_leaf_byte_length)))
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let trailing_len_u64 = last_leaf_end
                .checked_sub(slice_end)
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let trailing_len = usize::try_from(trailing_len_u64)
                .map_err(|_| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
            let mut proof_bytes = vec![0x63_u8; proof_len];
            if let Some(prefix) = proof_bytes.get_mut(..8) {
                prefix.copy_from_slice(&total_byte_length.to_le_bytes());
            }
            let slice =
                MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                    form: slice_form,
                    view: MerkleVerifiedSliceView {
                        scheme_id,
                        disclosure_mode: slice_form.disclosure_mode(),
                        root: target.decoded_root(),
                        total_byte_length,
                        slice_start,
                        first_leaf_index,
                        spanned_leaf_count,
                        final_leaf_byte_length,
                        proof_bytes,
                        slice_bytes: vec![piece_fill; chunk_len],
                        leading_leaf_prefix_bytes: vec![piece_fill; leading_len],
                        trailing_leaf_suffix_bytes: vec![piece_fill; trailing_len],
                    },
                })
                .map_err(|err| map_decl(TransportDeclarationError::MerkleCommitment(err)))?;
            verified_slices.push(slice);
            cursor_bytes = cursor_bytes
                .checked_add(chunk_len)
                .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
        }
        pieces.push(
            VerifiedTransportPiece::try_new(VerifiedTransportPieceConstructorParams {
                expected_target_form: target.form(),
                target: target.clone(),
                piece_index,
                verified_slices,
            })
            .map_err(map_decl)?,
        );
    }

    Ok(VerifiedPieceBatchPayload::Pieces { pieces })
}

pub(super) fn build_contract_locator(
    target: &SwarmObjectTarget,
    locator_kind: SwarmLocatorKind,
    swarm_codec_kind: SwarmCodecKind,
    btih_fill: u8,
    relay_hint_uri: Option<String>,
    phase: TransportPortContractPhase,
) -> InternalSwarmLocatorReturn {
    let target_view = match target.identity() {
        SwarmObjectIdentity::RootScopedCiphertext => SwarmLocatorTargetView::RootOnly {
            object_root: target.decoded_root(),
        },
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root: target.decoded_root(),
            }
        }
        SwarmObjectIdentity::HeaderSidecar {
            deployment_id,
            parameter_set_digest,
        } => SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id: deployment_id.clone(),
            parameter_set_digest: parameter_set_digest.clone(),
            object_root: target.decoded_root(),
        },
    };
    let addressing = match locator_kind {
        SwarmLocatorKind::BitTorrentV1 => {
            let fill = if btih_fill == 0 { 1_u8 } else { btih_fill };
            let btih = [fill; BTIH_V1_BYTE_LENGTH];
            let hex_pair = format!("{fill:02x}");
            SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih,
                magnet_uri: format!(
                    "magnet:?xt=urn:btih:{}",
                    hex_pair.repeat(BTIH_V1_BYTE_LENGTH)
                ),
            })
        }
        SwarmLocatorKind::MerkleStreamNative => {
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView { relay_hint_uri })
        }
    };
    let form = target
        .form()
        .expected_swarm_locator_form(locator_kind, swarm_codec_kind);
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form,
        view: SwarmLocatorView {
            target: target_view,
            addressing,
        },
    })
    .map_err(
        |err| TransportPortContractViolation::PortOutputValidationFailed {
            phase,
            error: Box::new(TransportDeclarationError::SwarmLocators(err)),
        },
    )
}

pub(super) fn encode_contract_seed_peers(
    target: &SwarmObjectTarget,
    policy: Option<CandidatePeerPolicy>,
    swarm_codec_kind: SwarmCodecKind,
    seed_endpoints: &[CandidatePeerEndpoint],
) -> Vec<CandidatePeerProduct> {
    let peer_form = match policy {
        Some(CandidatePeerPolicy::LocalNetworkAdmitted) => {
            CandidatePeerForm::LocalNetworkAdmitted {
                scheme_id: target.form().commitment_scheme_id,
                codec_kind: swarm_codec_kind,
            }
        }
        Some(CandidatePeerPolicy::GlobalUnicastAdmitted) | None => {
            CandidatePeerForm::GlobalUnicastAdmitted {
                scheme_id: target.form().commitment_scheme_id,
                codec_kind: swarm_codec_kind,
            }
        }
        Some(CandidatePeerPolicy::ObservedUnfiltered) => return Vec::new(),
    };
    let object_root = target.decoded_root();
    let mut seen = BTreeSet::new();
    let mut peers = Vec::new();
    for endpoint in seed_endpoints {
        if peers.len() >= MAX_TRANSPORT_CANDIDATE_PEERS {
            break;
        }
        let key = CandidatePeerDeduplicationKey {
            object_root,
            endpoint: endpoint.clone(),
        };
        if !seen.insert(key) {
            continue;
        }
        if let Ok(product) = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
            form: peer_form,
            view: CandidatePeerView {
                source_id: DiscoverySourceId::Local,
                object_root,
                endpoint: endpoint.clone(),
            },
        }) {
            peers.push(product);
        }
    }
    peers
}

pub(super) fn build_lightweight_translation_samples(
    translate_plan: TransportStagePlanParams,
    phase: TransportPortContractPhase,
) -> Result<[TransportTransferEnvelope; 2], TransportPortContractViolation> {
    let map_decl = |error: TransportDeclarationError| {
        TransportPortContractViolation::PortOutputValidationFailed {
            phase,
            error: Box::new(error),
        }
    };
    let target_form = translate_plan.target_form();
    let base = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(target_form),
        ..Default::default()
    });
    let mk_target = |piece_count: u64| -> InternalTargetReturn {
        let total_bytes = u128::from(piece_count)
            .checked_mul(u128::from(MIN_PIECE_SIZE_BYTES))
            .ok_or_else(|| map_decl(TransportDeclarationError::CheckedArithmeticOverflow))?;
        let piece_size = PieceSize::try_new(PieceSizeConstructorParams {
            bytes: MIN_PIECE_SIZE_BYTES,
        })
        .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;
        let piece_group_size = PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
            bytes: MIN_PIECE_SIZE_BYTES,
        })
        .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;
        let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
            counter_layout: target_form.geometry_form.counter_layout(),
            total_bytes,
        })
        .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;
        let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
            piece_size,
            piece_group_size,
            addressable_extent,
        })
        .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;
        let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
            form: target_form.geometry_form,
            view: PieceGeometryView { geometry },
        })
        .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;
        SwarmObjectTarget::try_new(SwarmObjectTargetConstructorParams {
            form: target_form,
            identity: base.identity().clone(),
            object_root: base.object_root_product().clone(),
            piece_geometry,
        })
        .map_err(map_decl)
    };
    let empty_t = mk_target(0)?;
    let single_t = mk_target(1)?;
    let single_hint = match translate_plan.locator_kind() {
        SwarmLocatorKind::BitTorrentV1 => None,
        SwarmLocatorKind::MerkleStreamNative => Some(String::from("iroh://a.b")),
    };
    let mk_env = |target: SwarmObjectTarget, fill: u8, relay_hint_uri: Option<String>| {
        let outboard = synthesize_contract_outboard(&target, phase)?;
        let verified_payload = synthesize_contract_payload(&target, None, fill, phase)?;
        let req = RootToLocatorTranslationEnvelope::try_new(
            RootToLocatorTranslationEnvelopeConstructorParams {
                form: translate_plan.expected_input_form(),
                target,
                outboard,
                verified_payload,
                relay_hint_uri,
            },
        )
        .map_err(map_decl)?;
        Ok(TransportTransferEnvelope::TranslateRootToLocator(req))
    };
    Ok([
        mk_env(empty_t, 0x11_u8, None)?,
        mk_env(single_t, 0x22_u8, single_hint)?,
    ])
}
