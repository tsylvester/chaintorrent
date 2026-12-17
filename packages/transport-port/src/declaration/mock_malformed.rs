//! Shrinking malformed and out-of-bound `proptest` generators and persisted minimal regression fixtures for
//! [`SwarmObjectTarget`] and [`TransportTransferEnvelope`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::strategy::Union;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, arb_malformed_deployment_id,
    arb_malformed_parameter_set_digest, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    MerkleOutboardProduct, MerkleRootConstructorParamsOverrides, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, arb_malformed_merkle_root_product,
    build_merkle_root, build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
    EncodePieceGeometryParams, ExtentWireWidth, MalformedPieceGeometryStrategyParams,
    PieceGeometry, PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct,
    PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams,
    PieceIndexConstructorParamsOverrides, PieceSize, PieceSizeConstructorParams,
    arb_malformed_piece_geometry_product, build_piece_index,
};
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, CandidatePeerProduct, DiscoverySourceId,
    SwarmCodecKind, SwarmLocatorKind, SwarmLocatorProduct,
};

use super::interface::{
    MAX_TRANSPORT_CANDIDATE_PEERS, MAX_TRANSPORT_LOCATOR_SET_COUNT,
    TransportLocatorTranslationForm, TransportObjectKind, TransportObjectTargetForm,
    TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
};
use super::interface_envelopes::{
    ObjectSeedingTransferEnvelope, PieceAcquisitionSelection, PieceAcquisitionTransferEnvelope,
    RootToLocatorTranslationEnvelope, TransportFamilyOutput, TransportTransferEnvelope,
    VerifiedPieceAcquisitionOutput, VerifiedSeedStagingOutput,
};
use super::interface_products::{
    SwarmObjectIdentity, SwarmObjectTarget, TransportLocatorTranslationProduct,
    VerifiedPieceBatchPayload, VerifiedTransportPiece,
};
use super::mock::{
    SwarmObjectTargetOverrides, build_candidate_peer_for_target, build_locator_for_target,
    build_swarm_object_target, default_identity_for_kind,
};
use super::mock_proptest::encode_geometry_for_form;

pub use super::mock_malformed_envelopes::{
    arb_malformed_transport_transfer_envelope, arb_malformed_transport_transfer_envelope_for_form,
};

pub(super) fn raw_translate_env(
    form: TransportTransferEnvelopeForm,
    target: SwarmObjectTarget,
    outboard: MerkleOutboardProduct,
    verified_payload: VerifiedPieceBatchPayload,
    relay_hint_uri: Option<String>,
) -> TransportTransferEnvelope {
    TransportTransferEnvelope::TranslateRootToLocator(RootToLocatorTranslationEnvelope {
        form,
        target,
        outboard,
        verified_payload,
        relay_hint_uri,
    })
}

pub(super) fn raw_acquire_env(
    form: TransportTransferEnvelopeForm,
    target: SwarmObjectTarget,
    locators: Vec<SwarmLocatorProduct>,
    selection: PieceAcquisitionSelection,
    candidate_peers: Vec<CandidatePeerProduct>,
) -> TransportTransferEnvelope {
    TransportTransferEnvelope::AcquireVerifiedPieces(PieceAcquisitionTransferEnvelope {
        form,
        target,
        locators,
        selection,
        candidate_peers,
    })
}

pub(super) fn raw_seed_env(
    form: TransportTransferEnvelopeForm,
    target: SwarmObjectTarget,
    locators: Vec<SwarmLocatorProduct>,
    outboard: MerkleOutboardProduct,
    verified_payload: VerifiedPieceBatchPayload,
    candidate_peers: Vec<CandidatePeerProduct>,
) -> TransportTransferEnvelope {
    TransportTransferEnvelope::StageVerifiedObjectForSeeding(ObjectSeedingTransferEnvelope {
        form,
        target,
        locators,
        outboard,
        verified_payload,
        candidate_peers,
    })
}

pub(super) fn admitted_or_global_peer_form(
    target_form: TransportObjectTargetForm,
    codec_kind: SwarmCodecKind,
    policy: CandidatePeerPolicy,
) -> CandidatePeerForm {
    match policy {
        CandidatePeerPolicy::LocalNetworkAdmitted => CandidatePeerForm::LocalNetworkAdmitted {
            scheme_id: target_form.commitment_scheme_id,
            codec_kind,
        },
        CandidatePeerPolicy::GlobalUnicastAdmitted | CandidatePeerPolicy::ObservedUnfiltered => {
            CandidatePeerForm::GlobalUnicastAdmitted {
                scheme_id: target_form.commitment_scheme_id,
                codec_kind,
            }
        }
    }
}

pub(super) fn build_nine_locators(
    target: &SwarmObjectTarget,
    locator_kind: SwarmLocatorKind,
    codec_kind: SwarmCodecKind,
) -> Vec<SwarmLocatorProduct> {
    (1_u8..=u8::try_from(MAX_TRANSPORT_LOCATOR_SET_COUNT + 1).expect("9 fits u8"))
        .map(|tag| build_locator_for_target(target, locator_kind, codec_kind, tag))
        .collect()
}

pub(super) fn build_over_max_peers(
    target: &SwarmObjectTarget,
    policy: CandidatePeerPolicy,
    codec_kind: SwarmCodecKind,
) -> Vec<CandidatePeerProduct> {
    (1_u16..=u16::try_from(MAX_TRANSPORT_CANDIDATE_PEERS + 1).expect("257 fits u16"))
        .map(|port| {
            build_candidate_peer_for_target(
                target,
                policy,
                codec_kind,
                port,
                DiscoverySourceId::Dht,
            )
        })
        .collect()
}

pub(super) fn all_transfer_envelope_forms() -> Vec<TransportTransferEnvelopeForm> {
    let mut forms = Vec::with_capacity(2_688);
    for target_form in TransportObjectTargetForm::ALL {
        for locator_kind in SwarmLocatorKind::ALL {
            for swarm_codec_kind in SwarmCodecKind::ALL {
                forms.push(TransportTransferEnvelopeForm::TranslateRootToLocator {
                    target_form,
                    emitted_locator_kind: locator_kind,
                    emitted_swarm_codec_kind: swarm_codec_kind,
                });
                for candidate_peer_policy in CandidatePeerPolicy::ALL {
                    forms.push(TransportTransferEnvelopeForm::AcquireVerifiedPieces {
                        target_form,
                        accepted_locator_kind: locator_kind,
                        swarm_codec_kind,
                        candidate_peer_policy,
                    });
                    forms.push(
                        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
                            target_form,
                            locator_kind,
                            swarm_codec_kind,
                            candidate_peer_policy,
                        },
                    );
                }
            }
        }
    }
    forms
}

pub(super) fn raw_translate_out(
    form: TransportLocatorTranslationForm,
    target: SwarmObjectTarget,
    locator: SwarmLocatorProduct,
) -> TransportFamilyOutput {
    TransportFamilyOutput::LocatorTranslated(TransportLocatorTranslationProduct {
        form,
        target,
        locator,
    })
}

pub(super) fn raw_acq_out(
    form: TransportVerifiedOutputForm,
    target: SwarmObjectTarget,
    active_locator: SwarmLocatorProduct,
    verified_payload: VerifiedPieceBatchPayload,
    remaining_unfetched_piece_count: u64,
) -> TransportFamilyOutput {
    TransportFamilyOutput::VerifiedPiecesAcquired(VerifiedPieceAcquisitionOutput {
        form,
        target,
        active_locator,
        verified_payload,
        remaining_unfetched_piece_count,
    })
}

pub(super) fn raw_seed_out(
    form: TransportVerifiedOutputForm,
    target: SwarmObjectTarget,
    registered_locators: Vec<SwarmLocatorProduct>,
    staged_piece_count: u64,
    complete_object_staged: bool,
) -> TransportFamilyOutput {
    TransportFamilyOutput::ObjectStagedForSeeding(VerifiedSeedStagingOutput {
        form,
        target,
        registered_locators,
        staged_piece_count,
        complete_object_staged,
    })
}

pub(super) const fn flip_locator_kind(kind: SwarmLocatorKind) -> SwarmLocatorKind {
    match kind {
        SwarmLocatorKind::BitTorrentV1 => SwarmLocatorKind::MerkleStreamNative,
        SwarmLocatorKind::MerkleStreamNative => SwarmLocatorKind::BitTorrentV1,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EnvelopeLocatorAndCodec {
    pub(super) locator_kind: SwarmLocatorKind,
    pub(super) swarm_codec_kind: SwarmCodecKind,
}

pub(super) const fn envelope_locator_and_codec(
    form: TransportTransferEnvelopeForm,
) -> EnvelopeLocatorAndCodec {
    match form {
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            emitted_locator_kind,
            emitted_swarm_codec_kind,
            ..
        } => EnvelopeLocatorAndCodec {
            locator_kind: emitted_locator_kind,
            swarm_codec_kind: emitted_swarm_codec_kind,
        },
        TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            accepted_locator_kind,
            swarm_codec_kind,
            ..
        } => EnvelopeLocatorAndCodec {
            locator_kind: accepted_locator_kind,
            swarm_codec_kind,
        },
        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            locator_kind,
            swarm_codec_kind,
            ..
        } => EnvelopeLocatorAndCodec {
            locator_kind,
            swarm_codec_kind,
        },
    }
}

pub(super) fn find_unrequested_locator_for_target(
    target: &SwarmObjectTarget,
    locator_kind: SwarmLocatorKind,
    swarm_codec_kind: SwarmCodecKind,
    requested: &[SwarmLocatorProduct],
) -> SwarmLocatorProduct {
    for tag in 1_u8..=32_u8 {
        let candidate = build_locator_for_target(target, locator_kind, swarm_codec_kind, tag);
        if !requested.contains(&candidate) {
            return candidate;
        }
    }
    build_locator_for_target(target, locator_kind, swarm_codec_kind, 0xFE)
}

const OVERSIZED_PIECE_BYTES: u32 = 33_554_432;

pub(super) fn raw_target_with_overrides(
    base: &SwarmObjectTarget,
    identity: SwarmObjectIdentity,
    object_root_product: MerkleRootProduct,
    piece_geometry_product: PieceGeometryProduct,
) -> SwarmObjectTarget {
    SwarmObjectTarget {
        form: base.form(),
        identity,
        object_root_product,
        piece_geometry_product,
        decoded_root: base.decoded_root(),
        total_byte_length: base.total_byte_length(),
        piece_size_bytes: base.piece_size_bytes(),
        piece_count: base.piece_count(),
    }
}

pub(super) fn encode_geometry_u128_for_form(
    geometry_form: PieceGeometryForm,
    piece_bytes: u32,
    total_bytes: u128,
) -> PieceGeometryProduct {
    let piece_size = PieceSize::try_new(PieceSizeConstructorParams { bytes: piece_bytes })
        .expect("piece_bytes is a valid power-of-two CAN piece width");
    let piece_group_size =
        PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: piece_bytes })
            .expect("group_bytes equals valid piece_bytes");
    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: geometry_form.counter_layout(),
        total_bytes,
    })
    .expect("total_bytes fits counter_layout 256-bit ceiling");
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .expect("piece, group, and u128 extent form valid PieceGeometry");
    PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: geometry_form,
        view: PieceGeometryView { geometry },
    })
    .expect("valid u128 PieceGeometry encodes under TwoFiftySix PieceGeometryForm")
}

pub(super) fn alternate_root_target(base: &SwarmObjectTarget, fill_byte: u8) -> SwarmObjectTarget {
    let scheme_id = base.form().commitment_scheme_id;
    let mut root_bytes = [0_u8; 64];
    match scheme_id {
        protocol_products::merkle_commitment::CommitmentSchemeId::CtMerkle512_4kV1 => {
            root_bytes.fill(fill_byte);
        }
        protocol_products::merkle_commitment::CommitmentSchemeId::Blake3Bao1k => {
            root_bytes[..32].fill(fill_byte);
        }
    }
    let alt_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(scheme_id),
        bytes: Some(root_bytes),
    });
    let view = match base.form().object_kind.merkle_object_role() {
        protocol_products::merkle_commitment::MerkleObjectRole::Sidecar => {
            MerkleRootView::Sidecar {
                scheme_id,
                root: alt_root,
            }
        }
        protocol_products::merkle_commitment::MerkleObjectRole::Ciphertext
        | protocol_products::merkle_commitment::MerkleObjectRole::Plaintext
        | protocol_products::merkle_commitment::MerkleObjectRole::ClaimSet => {
            MerkleRootView::Ciphertext {
                scheme_id,
                root: alt_root,
            }
        }
    };
    let alt_root_product = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(base.form().merkle_root_form()),
        view: Some(view),
    });
    build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(base.form()),
        identity: Some(base.identity().clone()),
        object_root: Some(alt_root_product),
        piece_geometry: Some(base.piece_geometry_product().clone()),
    })
}

pub(super) fn raw_piece_with_slices(
    target: &SwarmObjectTarget,
    piece_index_u64: u64,
    verified_slices: Vec<protocol_products::merkle_commitment::MerkleVerifiedSliceProduct>,
) -> VerifiedTransportPiece {
    VerifiedTransportPiece {
        target_form: target.form(),
        object_root: target.decoded_root(),
        total_byte_length: target.total_byte_length(),
        piece_index: build_piece_index(PieceIndexConstructorParamsOverrides {
            index: Some(piece_index_u64),
        }),
        piece_byte_offset: piece_index_u64 * u64::from(target.piece_size_bytes()),
        piece_byte_length: target.piece_size_bytes(),
        verified_slices,
    }
}

/// Shrinking malformed and out-of-bound `proptest` generator emitting [`SwarmObjectTarget`] instances under valid
/// `form` that fail [`SwarmObjectTarget::validate_receipt`].
pub fn arb_malformed_swarm_object_target_for_form(
    form: TransportObjectTargetForm,
) -> BoxedStrategy<SwarmObjectTarget> {
    let base = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(form),
        ..Default::default()
    });
    let mut arms: Vec<BoxedStrategy<SwarmObjectTarget>> = Vec::new();

    let mismatched_identity = match form.object_kind {
        TransportObjectKind::RootScopedCiphertext => {
            default_identity_for_kind(TransportObjectKind::DeploymentCiphertext)
        }
        TransportObjectKind::DeploymentCiphertext | TransportObjectKind::HeaderSidecar => {
            SwarmObjectIdentity::RootScopedCiphertext
        }
    };
    arms.push(
        Just(raw_target_with_overrides(
            &base,
            mismatched_identity,
            base.object_root_product().clone(),
            base.piece_geometry_product().clone(),
        ))
        .boxed(),
    );

    match form.object_kind {
        TransportObjectKind::DeploymentCiphertext => {
            let base_dep = base.clone();
            arms.push(
                arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
                    .prop_map(move |deployment_id| {
                        raw_target_with_overrides(
                            &base_dep,
                            SwarmObjectIdentity::DeploymentCiphertext { deployment_id },
                            base_dep.object_root_product().clone(),
                            base_dep.piece_geometry_product().clone(),
                        )
                    })
                    .boxed(),
            );
        }
        TransportObjectKind::HeaderSidecar => {
            let base_dep = base.clone();
            arms.push(
                arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
                    .prop_map(move |deployment_id| {
                        raw_target_with_overrides(
                            &base_dep,
                            SwarmObjectIdentity::HeaderSidecar {
                                deployment_id,
                                parameter_set_digest: build_parameter_set_digest(
                                    Default::default(),
                                ),
                            },
                            base_dep.object_root_product().clone(),
                            base_dep.piece_geometry_product().clone(),
                        )
                    })
                    .boxed(),
            );
            let base_param = base.clone();
            arms.push(
                arb_malformed_parameter_set_digest(
                    ParameterSetDigestFormDescriptor::CanonicalBytes64,
                )
                .prop_map(move |parameter_set_digest| {
                    raw_target_with_overrides(
                        &base_param,
                        SwarmObjectIdentity::HeaderSidecar {
                            deployment_id: build_deployment_id(Default::default()),
                            parameter_set_digest,
                        },
                        base_param.object_root_product().clone(),
                        base_param.piece_geometry_product().clone(),
                    )
                })
                .boxed(),
            );
        }
        TransportObjectKind::RootScopedCiphertext => {}
    }

    let base_root = base.clone();
    arms.push(
        arb_malformed_merkle_root_product(form.merkle_root_form())
            .prop_map(move |bad_root| {
                raw_target_with_overrides(
                    &base_root,
                    base_root.identity().clone(),
                    bad_root,
                    base_root.piece_geometry_product().clone(),
                )
            })
            .boxed(),
    );

    let base_geom = base.clone();
    arms.push(
        arb_malformed_piece_geometry_product(MalformedPieceGeometryStrategyParams {
            form: form.geometry_form,
        })
        .prop_map(move |bad_geom| {
            raw_target_with_overrides(
                &base_geom,
                base_geom.identity().clone(),
                base_geom.object_root_product().clone(),
                bad_geom,
            )
        })
        .boxed(),
    );

    let oversized_piece_geom = encode_geometry_for_form(
        form.geometry_form,
        OVERSIZED_PIECE_BYTES,
        OVERSIZED_PIECE_BYTES,
        u64::from(OVERSIZED_PIECE_BYTES),
    );
    arms.push(
        Just(raw_target_with_overrides(
            &base,
            base.identity().clone(),
            base.object_root_product().clone(),
            oversized_piece_geom,
        ))
        .boxed(),
    );

    if form.geometry_form.counter_layout() == CounterLayout::SixtyFourIvSixtyFour
        && form.geometry_form.extent_width() == ExtentWireWidth::TwoFiftySix
    {
        let over_u64_floor = u128::from(u64::MAX) + 1_u128;
        let over_u64_cap = over_u64_floor + 1_048_576_u128;
        let base_wide = base.clone();
        arms.push(
            (over_u64_floor..=over_u64_cap)
                .prop_map(move |total_bytes| {
                    let over_geom =
                        encode_geometry_u128_for_form(form.geometry_form, 1_048_576, total_bytes);
                    raw_target_with_overrides(
                        &base_wide,
                        base_wide.identity().clone(),
                        base_wide.object_root_product().clone(),
                        over_geom,
                    )
                })
                .boxed(),
        );
    }

    Union::new(arms).boxed()
}
