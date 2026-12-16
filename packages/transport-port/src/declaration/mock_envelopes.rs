//! Reusable `test-support` builders for [`RootToLocatorTranslationEnvelope`] and [`PieceAcquisitionTransferEnvelope`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::merkle_commitment::{MerkleOutboardProduct, MerkleOutboardView};
use protocol_products::piece_geometry::{PieceIndexConstructorParamsOverrides, build_piece_index};
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, CandidatePeerProduct, CandidatePeerView, SwarmCodecKind, SwarmLocatorKind,
    SwarmLocatorProduct, SwarmLocatorView,
};

use super::interface::TransportTransferEnvelopeForm;
use super::interface_envelopes::{
    PieceAcquisitionEnvelopeConstructorParams, PieceAcquisitionEnvelopeView,
    PieceAcquisitionSelection, PieceAcquisitionTransferEnvelope, RootToLocatorTranslationEnvelope,
    RootToLocatorTranslationEnvelopeConstructorParams, RootToLocatorTranslationEnvelopeView,
    ValidatePieceAcquisitionEnvelopeParams, ValidateRootToLocatorEnvelopeParams,
};
use super::interface_products::{
    SwarmObjectTarget, SwarmObjectTargetView, VerifiedPieceBatchPayload,
    VerifiedPieceBatchPayloadView,
};
use super::mock::{
    SwarmObjectTargetOverrides, build_candidate_peer_for_target, build_complete_payload_for_target,
    build_locator_for_target, build_outboard_for_target, build_swarm_object_target,
    build_transport_object_target_form,
};

const DEFAULT_MERKLE_RELAY_HINT: &str = "https://relay.chaintorrent.example:443";

fn default_translation_envelope_form() -> TransportTransferEnvelopeForm {
    TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form: build_transport_object_target_form(Default::default()),
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    }
}

/// Optional field overrides for [`build_root_to_locator_translation_envelope_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootToLocatorTranslationEnvelopeConstructorParamsOverrides {
    /// Optional replacement [`TransportTransferEnvelopeForm`].
    pub form: Option<TransportTransferEnvelopeForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement [`MerkleOutboardProduct`].
    pub outboard: Option<MerkleOutboardProduct>,
    /// Optional replacement [`VerifiedPieceBatchPayload`].
    pub verified_payload: Option<VerifiedPieceBatchPayload>,
    /// Optional replacement `Option<String>` relay hint URI.
    pub relay_hint_uri: Option<Option<String>>,
}

/// Builds valid [`RootToLocatorTranslationEnvelopeConstructorParams`].
pub fn build_root_to_locator_translation_envelope_constructor_params(
    overrides: RootToLocatorTranslationEnvelopeConstructorParamsOverrides,
) -> RootToLocatorTranslationEnvelopeConstructorParams {
    let target = match (&overrides.target, overrides.form) {
        (Some(target), _) => target.clone(),
        (None, Some(form)) => build_swarm_object_target(SwarmObjectTargetOverrides {
            form: Some(form.target_form()),
            ..Default::default()
        }),
        (None, None) => build_swarm_object_target(Default::default()),
    };
    let form = overrides
        .form
        .unwrap_or(TransportTransferEnvelopeForm::TranslateRootToLocator {
            target_form: target.form(),
            emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
            emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
        });
    let default_hint = match form {
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            emitted_locator_kind: SwarmLocatorKind::MerkleStreamNative,
            ..
        } => Some(String::from(DEFAULT_MERKLE_RELAY_HINT)),
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
            ..
        }
        | TransportTransferEnvelopeForm::AcquireVerifiedPieces { .. }
        | TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding { .. } => None,
    };
    let outboard = overrides
        .outboard
        .unwrap_or_else(|| build_outboard_for_target(&target));
    let verified_payload = overrides
        .verified_payload
        .unwrap_or_else(|| build_complete_payload_for_target(&target));
    let relay_hint_uri = overrides.relay_hint_uri.unwrap_or(default_hint);
    RootToLocatorTranslationEnvelopeConstructorParams {
        form,
        target,
        outboard,
        verified_payload,
        relay_hint_uri,
    }
}

/// Optional field overrides for [`build_root_to_locator_translation_envelope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootToLocatorTranslationEnvelopeOverrides {
    /// Optional replacement [`TransportTransferEnvelopeForm`].
    pub form: Option<TransportTransferEnvelopeForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement [`MerkleOutboardProduct`].
    pub outboard: Option<MerkleOutboardProduct>,
    /// Optional replacement [`VerifiedPieceBatchPayload`].
    pub verified_payload: Option<VerifiedPieceBatchPayload>,
    /// Optional replacement `Option<String>` relay hint URI.
    pub relay_hint_uri: Option<Option<String>>,
}

/// Builds a valid real [`RootToLocatorTranslationEnvelope`] via [`RootToLocatorTranslationEnvelope::try_new`].
pub fn build_root_to_locator_translation_envelope(
    overrides: RootToLocatorTranslationEnvelopeOverrides,
) -> RootToLocatorTranslationEnvelope {
    RootToLocatorTranslationEnvelope::try_new(
        build_root_to_locator_translation_envelope_constructor_params(
            RootToLocatorTranslationEnvelopeConstructorParamsOverrides {
                form: overrides.form,
                target: overrides.target,
                outboard: overrides.outboard,
                verified_payload: overrides.verified_payload,
                relay_hint_uri: overrides.relay_hint_uri,
            },
        ),
    )
    .expect(
        "built RootToLocatorTranslationEnvelopeConstructorParams satisfy translation invariants",
    )
}

/// Optional field overrides for [`build_validate_root_to_locator_envelope_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateRootToLocatorEnvelopeParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<TransportTransferEnvelopeForm>,
}

/// Builds [`ValidateRootToLocatorEnvelopeParams`] with documented defaults.
pub fn build_validate_root_to_locator_envelope_params(
    overrides: ValidateRootToLocatorEnvelopeParamsOverrides,
) -> ValidateRootToLocatorEnvelopeParams {
    ValidateRootToLocatorEnvelopeParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_translation_envelope_form),
    }
}

/// Optional field overrides for [`build_root_to_locator_translation_envelope_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootToLocatorTranslationEnvelopeViewOverrides {
    /// Optional replacement [`TransportTransferEnvelopeForm`].
    pub form: Option<TransportTransferEnvelopeForm>,
    /// Optional replacement [`SwarmObjectTargetView`].
    pub target: Option<SwarmObjectTargetView>,
    /// Optional replacement [`MerkleOutboardView`].
    pub outboard: Option<MerkleOutboardView>,
    /// Optional replacement [`VerifiedPieceBatchPayloadView`].
    pub verified_payload: Option<VerifiedPieceBatchPayloadView>,
    /// Optional replacement `Option<String>` relay hint URI.
    pub relay_hint_uri: Option<Option<String>>,
}

/// Builds a valid [`RootToLocatorTranslationEnvelopeView`].
pub fn build_root_to_locator_translation_envelope_view(
    overrides: RootToLocatorTranslationEnvelopeViewOverrides,
) -> RootToLocatorTranslationEnvelopeView {
    let default_env = build_root_to_locator_translation_envelope(Default::default());
    let default_view = default_env
        .validate_receipt(ValidateRootToLocatorEnvelopeParams {
            accepted_form: default_env.form(),
        })
        .expect("default translation envelope validates cleanly");
    RootToLocatorTranslationEnvelopeView {
        form: overrides.form.unwrap_or(default_view.form),
        target: overrides.target.unwrap_or(default_view.target),
        outboard: overrides.outboard.unwrap_or(default_view.outboard),
        verified_payload: overrides
            .verified_payload
            .unwrap_or(default_view.verified_payload),
        relay_hint_uri: overrides
            .relay_hint_uri
            .unwrap_or(default_view.relay_hint_uri),
    }
}

fn default_acquisition_envelope_form() -> TransportTransferEnvelopeForm {
    TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form: build_transport_object_target_form(Default::default()),
        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
    }
}

/// Optional field overrides for [`build_piece_acquisition_envelope_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PieceAcquisitionEnvelopeConstructorParamsOverrides {
    /// Optional replacement [`TransportTransferEnvelopeForm`].
    pub form: Option<TransportTransferEnvelopeForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement `Vec<SwarmLocatorProduct>`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement [`PieceAcquisitionSelection`].
    pub selection: Option<PieceAcquisitionSelection>,
    /// Optional replacement `Vec<CandidatePeerProduct>`.
    pub candidate_peers: Option<Vec<CandidatePeerProduct>>,
}

/// Builds valid [`PieceAcquisitionEnvelopeConstructorParams`].
pub fn build_piece_acquisition_envelope_constructor_params(
    overrides: PieceAcquisitionEnvelopeConstructorParamsOverrides,
) -> PieceAcquisitionEnvelopeConstructorParams {
    let target = match (&overrides.target, overrides.form) {
        (Some(target), _) => target.clone(),
        (None, Some(form)) => build_swarm_object_target(SwarmObjectTargetOverrides {
            form: Some(form.target_form()),
            ..Default::default()
        }),
        (None, None) => build_swarm_object_target(Default::default()),
    };
    let form = overrides
        .form
        .unwrap_or(TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form: target.form(),
            accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
            candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
        });
    let (locator_kind, codec_kind, peer_policy) = match form {
        TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            accepted_locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
            ..
        } => (
            accepted_locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
        ),
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            emitted_locator_kind,
            emitted_swarm_codec_kind,
            ..
        } => (
            emitted_locator_kind,
            emitted_swarm_codec_kind,
            CandidatePeerPolicy::GlobalUnicastAdmitted,
        ),
        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
            ..
        } => (locator_kind, swarm_codec_kind, candidate_peer_policy),
    };
    let locators = overrides.locators.unwrap_or_else(|| {
        vec![build_locator_for_target(
            &target,
            locator_kind,
            codec_kind,
            0x3A,
        )]
    });
    let selection = overrides.selection.unwrap_or_else(|| {
        if target.piece_count() == 0 {
            PieceAcquisitionSelection::EmptyObjectRootLeaf
        } else {
            PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![build_piece_index(PieceIndexConstructorParamsOverrides {
                    index: Some(0),
                })],
            }
        }
    });
    let candidate_peers = overrides.candidate_peers.unwrap_or_else(|| {
        vec![build_candidate_peer_for_target(
            &target,
            peer_policy,
            codec_kind,
            6_881,
            protocol_products::swarm_locators::DiscoverySourceId::Dht,
        )]
    });
    PieceAcquisitionEnvelopeConstructorParams {
        form,
        target,
        locators,
        selection,
        candidate_peers,
    }
}

/// Optional field overrides for [`build_piece_acquisition_transfer_envelope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PieceAcquisitionTransferEnvelopeOverrides {
    /// Optional replacement [`TransportTransferEnvelopeForm`].
    pub form: Option<TransportTransferEnvelopeForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement `Vec<SwarmLocatorProduct>`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement [`PieceAcquisitionSelection`].
    pub selection: Option<PieceAcquisitionSelection>,
    /// Optional replacement `Vec<CandidatePeerProduct>`.
    pub candidate_peers: Option<Vec<CandidatePeerProduct>>,
}

/// Builds a valid real [`PieceAcquisitionTransferEnvelope`] via [`PieceAcquisitionTransferEnvelope::try_new`].
pub fn build_piece_acquisition_transfer_envelope(
    overrides: PieceAcquisitionTransferEnvelopeOverrides,
) -> PieceAcquisitionTransferEnvelope {
    PieceAcquisitionTransferEnvelope::try_new(build_piece_acquisition_envelope_constructor_params(
        PieceAcquisitionEnvelopeConstructorParamsOverrides {
            form: overrides.form,
            target: overrides.target,
            locators: overrides.locators,
            selection: overrides.selection,
            candidate_peers: overrides.candidate_peers,
        },
    ))
    .expect("built PieceAcquisitionEnvelopeConstructorParams satisfy acquisition invariants")
}

/// Optional field overrides for [`build_validate_piece_acquisition_envelope_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatePieceAcquisitionEnvelopeParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<TransportTransferEnvelopeForm>,
}

/// Builds [`ValidatePieceAcquisitionEnvelopeParams`] with documented defaults.
pub fn build_validate_piece_acquisition_envelope_params(
    overrides: ValidatePieceAcquisitionEnvelopeParamsOverrides,
) -> ValidatePieceAcquisitionEnvelopeParams {
    ValidatePieceAcquisitionEnvelopeParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_acquisition_envelope_form),
    }
}

/// Optional field overrides for [`build_piece_acquisition_envelope_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PieceAcquisitionEnvelopeViewOverrides {
    /// Optional replacement [`TransportTransferEnvelopeForm`].
    pub form: Option<TransportTransferEnvelopeForm>,
    /// Optional replacement [`SwarmObjectTargetView`].
    pub target: Option<SwarmObjectTargetView>,
    /// Optional replacement `Vec<SwarmLocatorView>`.
    pub locators: Option<Vec<SwarmLocatorView>>,
    /// Optional replacement [`PieceAcquisitionSelection`].
    pub selection: Option<PieceAcquisitionSelection>,
    /// Optional replacement `Vec<CandidatePeerView>`.
    pub candidate_peers: Option<Vec<CandidatePeerView>>,
}

/// Builds a valid [`PieceAcquisitionEnvelopeView`].
pub fn build_piece_acquisition_envelope_view(
    overrides: PieceAcquisitionEnvelopeViewOverrides,
) -> PieceAcquisitionEnvelopeView {
    let default_env = build_piece_acquisition_transfer_envelope(Default::default());
    let default_view = default_env
        .validate_receipt(ValidatePieceAcquisitionEnvelopeParams {
            accepted_form: default_env.form(),
        })
        .expect("default acquisition envelope validates cleanly");
    PieceAcquisitionEnvelopeView {
        form: overrides.form.unwrap_or(default_view.form),
        target: overrides.target.unwrap_or(default_view.target),
        locators: overrides.locators.unwrap_or(default_view.locators),
        selection: overrides.selection.unwrap_or(default_view.selection),
        candidate_peers: overrides
            .candidate_peers
            .unwrap_or(default_view.candidate_peers),
    }
}
