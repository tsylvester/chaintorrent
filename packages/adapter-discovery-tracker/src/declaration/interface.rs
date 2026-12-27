//! Static HTTP/UDP tracker member-declaration constants and four-slot declaration-producer
//! signature types for [`super`].

use discovery_port::declaration::{
    DiscoveryCrashRepetition, DiscoveryDeclaration, DiscoveryEffectPosture, DiscoveryIdentifier,
    DiscoveryLocatorQueryForm,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::settings::TrackerDiscoverySettings;

/// Static discovery member identifier for the HTTP/UDP tracker adapter (`DiscoveryIdentifier::Tracker`).
pub const TRACKER_DISCOVERY_IDENTIFIER: DiscoveryIdentifier = DiscoveryIdentifier::Tracker;

/// Static candidate-peer emission policy for wire-observed HTTP/UDP tracker announce peers (`CandidatePeerPolicy::ObservedUnfiltered`).
pub const TRACKER_EMISSION_POLICY: CandidatePeerPolicy = CandidatePeerPolicy::ObservedUnfiltered;

/// Static effect posture for read-only HTTP/UDP tracker announce queries (`DiscoveryEffectPosture::ReadOnlyNonIrreversible`).
pub const TRACKER_EFFECT_POSTURE: DiscoveryEffectPosture =
    DiscoveryEffectPosture::ReadOnlyNonIrreversible;

/// Static crash-repetition posture for idempotent HTTP/UDP tracker announce retries (`DiscoveryCrashRepetition::SafeIdempotentRetry`).
pub const TRACKER_CRASH_REPETITION: DiscoveryCrashRepetition =
    DiscoveryCrashRepetition::SafeIdempotentRetry;

/// Primary accepted locator query form anchoring [`TRACKER_ACCEPTED_QUERY_FORMS`].
pub const TRACKER_PRIMARY_ACCEPTED_QUERY_FORM: DiscoveryLocatorQueryForm =
    DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

/// Complete ordered array of all `12` [`SwarmLocatorKind::BitTorrentV1`] variants of
/// [`DiscoveryLocatorQueryForm`] accepted by HTTP/UDP tracker announces in strictly ascending
/// `Ord` order, excluding all `12` [`SwarmLocatorKind::MerkleStreamNative`] variants.
pub const TRACKER_ACCEPTED_QUERY_FORMS: [DiscoveryLocatorQueryForm; 12] = [
    DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    },
    DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    },
    DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    },
    DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    },
    DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    },
    DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    },
    DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    },
    DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    },
    DiscoveryLocatorQueryForm::DeploymentSidecar {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    },
    DiscoveryLocatorQueryForm::DeploymentSidecar {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    },
    DiscoveryLocatorQueryForm::DeploymentSidecar {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    },
    DiscoveryLocatorQueryForm::DeploymentSidecar {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
    },
];

/// Primary canonical wire encoding supported on emitted candidate-peer batches (`SwarmCodecKind::FieldFrame`).
pub const TRACKER_PRIMARY_OUTPUT_CODEC: SwarmCodecKind = SwarmCodecKind::FieldFrame;

/// Complete array of canonical wire encodings supported on emitted candidate-peer batches (`FieldFrame` and `EvmAbi`).
pub const TRACKER_SUPPORTED_OUTPUT_CODECS: [SwarmCodecKind; 2] = SwarmCodecKind::ALL;

const _: () = assert!(TRACKER_ACCEPTED_QUERY_FORMS.len() == 12);
const _: () = assert!(TRACKER_SUPPORTED_OUTPUT_CODECS.len() == SwarmCodecKind::ALL.len());

/// Fieldless collaborator slot for [`super::build_tracker_discovery_declaration`] because pure
/// pre-fold static declaration construction invokes zero injected ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TrackerDiscoveryDeclarationDeps {}

/// Fieldless caller-parameter slot for [`super::build_tracker_discovery_declaration`] because all
/// tracker identity, query-form, policy, codec, and posture declarations are fixed static constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TrackerDiscoveryDeclarationParams {}

/// Payload slot for [`super::build_tracker_discovery_declaration`] carrying admitted
/// [`TrackerDiscoverySettings`] so the declared per-query candidate ceiling derives strictly from
/// validated `DiscoveryPerSourceCandidateLimit` (`1..=256`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TrackerDiscoveryDeclarationPayload {
    /// Admitted HTTP/UDP tracker discovery settings from [`crate::settings`].
    pub settings: TrackerDiscoverySettings,
}

/// Infallible total return alias for [`super::build_tracker_discovery_declaration`].
pub type TrackerDiscoveryDeclarationReturn = DiscoveryDeclaration;

/// Standalone four-slot function signature implemented by [`super::build_tracker_discovery_declaration`].
pub type TrackerDiscoveryDeclarationFn = fn(
    &TrackerDiscoveryDeclarationDeps,
    TrackerDiscoveryDeclarationParams,
    TrackerDiscoveryDeclarationPayload,
) -> TrackerDiscoveryDeclarationReturn;
