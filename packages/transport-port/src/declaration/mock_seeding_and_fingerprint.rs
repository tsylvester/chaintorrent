//! Reusable `test-support` builders for [`ObjectSeedingTransferEnvelope`], [`ValidateTransportTransferEnvelopeParams`], and [`TransportFingerprintParams`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::merkle_commitment::{
    DecodeMerkleOutboardParams, MerkleOutboardProduct, MerkleOutboardView,
};
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, CandidatePeerProduct, CandidatePeerView, DecodeCandidatePeerParams,
    DecodeSwarmLocatorParams, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorProduct,
    SwarmLocatorView,
};

use super::interface::TransportTransferEnvelopeForm;
use super::interface_envelopes::{
    ObjectSeedingEnvelopeConstructorParams, ObjectSeedingEnvelopeView,
    ObjectSeedingTransferEnvelope, TransportFingerprintParams, ValidateObjectSeedingEnvelopeParams,
    ValidateTransportTransferEnvelopeParams,
};
use super::interface_products::{
    SwarmObjectTarget, SwarmObjectTargetView, ValidateSwarmObjectTargetParams,
    ValidateVerifiedPieceBatchParams, VerifiedPieceBatchPayload, VerifiedPieceBatchPayloadView,
};
use super::mock::{
    SwarmObjectTargetOverrides, build_candidate_peer_for_target, build_complete_payload_for_target,
    build_locator_for_target, build_outboard_for_target, build_swarm_object_target,
    build_transport_object_target_form,
};

fn default_translation_envelope_form() -> TransportTransferEnvelopeForm {
    TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form: build_transport_object_target_form(Default::default()),
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    }
}

fn default_seeding_envelope_form() -> TransportTransferEnvelopeForm {
    TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
        target_form: build_transport_object_target_form(Default::default()),
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
    }
}

/// Optional field overrides for [`build_object_seeding_envelope_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectSeedingEnvelopeConstructorParamsOverrides {
    /// Optional replacement [`TransportTransferEnvelopeForm`].
    pub form: Option<TransportTransferEnvelopeForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement `Vec<SwarmLocatorProduct>`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement [`MerkleOutboardProduct`].
    pub outboard: Option<MerkleOutboardProduct>,
    /// Optional replacement [`VerifiedPieceBatchPayload`].
    pub verified_payload: Option<VerifiedPieceBatchPayload>,
    /// Optional replacement `Vec<CandidatePeerProduct>`.
    pub candidate_peers: Option<Vec<CandidatePeerProduct>>,
}

/// Builds valid [`ObjectSeedingEnvelopeConstructorParams`].
pub fn build_object_seeding_envelope_constructor_params(
    overrides: ObjectSeedingEnvelopeConstructorParamsOverrides,
) -> ObjectSeedingEnvelopeConstructorParams {
    let target = match (&overrides.target, overrides.form) {
        (Some(target), _) => target.clone(),
        (None, Some(form)) => build_swarm_object_target(SwarmObjectTargetOverrides {
            form: Some(form.target_form()),
            ..Default::default()
        }),
        (None, None) => build_swarm_object_target(Default::default()),
    };
    let form = overrides.form.unwrap_or(
        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            target_form: target.form(),
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            swarm_codec_kind: SwarmCodecKind::FieldFrame,
            candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
        },
    );
    let (locator_kind, codec_kind, peer_policy) = match form {
        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
            ..
        } => (locator_kind, swarm_codec_kind, candidate_peer_policy),
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            emitted_locator_kind,
            emitted_swarm_codec_kind,
            ..
        } => (
            emitted_locator_kind,
            emitted_swarm_codec_kind,
            CandidatePeerPolicy::GlobalUnicastAdmitted,
        ),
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
    };
    let locators = overrides.locators.unwrap_or_else(|| {
        vec![build_locator_for_target(
            &target,
            locator_kind,
            codec_kind,
            0x3A,
        )]
    });
    let outboard = overrides
        .outboard
        .unwrap_or_else(|| build_outboard_for_target(&target));
    let verified_payload = overrides
        .verified_payload
        .unwrap_or_else(|| build_complete_payload_for_target(&target));
    let candidate_peers = overrides.candidate_peers.unwrap_or_else(|| {
        vec![build_candidate_peer_for_target(
            &target,
            peer_policy,
            codec_kind,
            6_881,
            protocol_products::swarm_locators::DiscoverySourceId::Dht,
        )]
    });
    ObjectSeedingEnvelopeConstructorParams {
        form,
        target,
        locators,
        outboard,
        verified_payload,
        candidate_peers,
    }
}

/// Optional field overrides for [`build_object_seeding_transfer_envelope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectSeedingTransferEnvelopeOverrides {
    /// Optional replacement [`TransportTransferEnvelopeForm`].
    pub form: Option<TransportTransferEnvelopeForm>,
    /// Optional replacement [`SwarmObjectTarget`].
    pub target: Option<SwarmObjectTarget>,
    /// Optional replacement `Vec<SwarmLocatorProduct>`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement [`MerkleOutboardProduct`].
    pub outboard: Option<MerkleOutboardProduct>,
    /// Optional replacement [`VerifiedPieceBatchPayload`].
    pub verified_payload: Option<VerifiedPieceBatchPayload>,
    /// Optional replacement `Vec<CandidatePeerProduct>`.
    pub candidate_peers: Option<Vec<CandidatePeerProduct>>,
}

/// Builds a valid real [`ObjectSeedingTransferEnvelope`] via [`ObjectSeedingTransferEnvelope::try_new`].
pub fn build_object_seeding_transfer_envelope(
    overrides: ObjectSeedingTransferEnvelopeOverrides,
) -> ObjectSeedingTransferEnvelope {
    ObjectSeedingTransferEnvelope::try_new(build_object_seeding_envelope_constructor_params(
        ObjectSeedingEnvelopeConstructorParamsOverrides {
            form: overrides.form,
            target: overrides.target,
            locators: overrides.locators,
            outboard: overrides.outboard,
            verified_payload: overrides.verified_payload,
            candidate_peers: overrides.candidate_peers,
        },
    ))
    .expect("built ObjectSeedingEnvelopeConstructorParams satisfy seeding envelope invariants")
}

/// Optional field overrides for [`build_validate_object_seeding_envelope_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateObjectSeedingEnvelopeParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<TransportTransferEnvelopeForm>,
}

/// Builds [`ValidateObjectSeedingEnvelopeParams`] with documented defaults.
pub fn build_validate_object_seeding_envelope_params(
    overrides: ValidateObjectSeedingEnvelopeParamsOverrides,
) -> ValidateObjectSeedingEnvelopeParams {
    ValidateObjectSeedingEnvelopeParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_seeding_envelope_form),
    }
}

/// Optional field overrides for [`build_object_seeding_envelope_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectSeedingEnvelopeViewOverrides {
    /// Optional replacement [`TransportTransferEnvelopeForm`].
    pub form: Option<TransportTransferEnvelopeForm>,
    /// Optional replacement [`SwarmObjectTargetView`].
    pub target: Option<SwarmObjectTargetView>,
    /// Optional replacement `Vec<SwarmLocatorView>`.
    pub locators: Option<Vec<SwarmLocatorView>>,
    /// Optional replacement [`MerkleOutboardView`].
    pub outboard: Option<MerkleOutboardView>,
    /// Optional replacement [`VerifiedPieceBatchPayloadView`].
    pub verified_payload: Option<VerifiedPieceBatchPayloadView>,
    /// Optional replacement `Vec<CandidatePeerView>`.
    pub candidate_peers: Option<Vec<CandidatePeerView>>,
}

/// Builds a valid [`ObjectSeedingEnvelopeView`].
pub fn build_object_seeding_envelope_view(
    overrides: ObjectSeedingEnvelopeViewOverrides,
) -> ObjectSeedingEnvelopeView {
    let default_env = build_object_seeding_transfer_envelope(Default::default());
    let target_view = default_env
        .target()
        .validate_receipt(ValidateSwarmObjectTargetParams {
            accepted_form: default_env.target().form(),
        })
        .expect("default seeding target validates cleanly");
    let locators: Vec<SwarmLocatorView> = default_env
        .locators()
        .iter()
        .map(|loc| {
            loc.decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: default_env.form().locator_form(),
            })
            .expect("default seeding locator decodes cleanly")
            .view
        })
        .collect();
    let outboard = default_env
        .outboard()
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: default_env.target().form().merkle_outboard_form(),
        })
        .expect("default seeding outboard decodes cleanly")
        .view;
    let verified_payload = default_env
        .verified_payload()
        .validate_for_target(ValidateVerifiedPieceBatchParams {
            target: default_env.target(),
            expected_target_form: default_env.target().form(),
        })
        .expect("default seeding payload validates cleanly");
    let peer_form = default_env
        .form()
        .candidate_peer_form()
        .expect("seeding envelope carries candidate peer form");
    let candidate_peers: Vec<CandidatePeerView> = default_env
        .candidate_peers()
        .iter()
        .map(|peer| {
            peer.decode_receipt(DecodeCandidatePeerParams {
                accepted_form: peer_form,
            })
            .expect("default seeding candidate peer decodes cleanly")
            .view
        })
        .collect();
    ObjectSeedingEnvelopeView {
        form: overrides.form.unwrap_or_else(|| default_env.form()),
        target: overrides.target.unwrap_or(target_view),
        locators: overrides.locators.unwrap_or(locators),
        outboard: overrides.outboard.unwrap_or(outboard),
        verified_payload: overrides.verified_payload.unwrap_or(verified_payload),
        candidate_peers: overrides.candidate_peers.unwrap_or(candidate_peers),
    }
}

/// Optional field overrides for [`build_validate_transport_transfer_envelope_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateTransportTransferEnvelopeParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<TransportTransferEnvelopeForm>,
}

/// Builds [`ValidateTransportTransferEnvelopeParams`] with documented defaults.
pub fn build_validate_transport_transfer_envelope_params(
    overrides: ValidateTransportTransferEnvelopeParamsOverrides,
) -> ValidateTransportTransferEnvelopeParams {
    ValidateTransportTransferEnvelopeParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(default_translation_envelope_form),
    }
}

/// Optional field overrides for [`build_transport_fingerprint_params`] (both borrow fields are handed ahead of `overrides`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TransportFingerprintParamsOverrides;

/// Builds [`TransportFingerprintParams`] taking handed `digest_key` and `secret_context` ahead of `overrides`.
pub fn build_transport_fingerprint_params<'a>(
    digest_key: &'a [u8],
    secret_context: Option<&'a SecretWrapper>,
    _overrides: TransportFingerprintParamsOverrides,
) -> TransportFingerprintParams<'a> {
    TransportFingerprintParams {
        digest_key,
        secret_context,
    }
}
