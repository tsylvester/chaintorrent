//! Static PEX member-declaration constants and standalone four-slot declaration-producer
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

use crate::settings::PexDiscoverySettings;

/// Fixed discovery member identifier for peer-exchange (PEX) discovery (`DiscoveryIdentifier::Pex`,
/// mapping bijectively to `DiscoverySourceId::Pex`).
pub const PEX_DISCOVERY_IDENTIFIER: DiscoveryIdentifier = DiscoveryIdentifier::Pex;

/// Fixed member emission policy for wire-observed BEP-11 peer-exchange endpoints
/// (`CandidatePeerPolicy::ObservedUnfiltered`), delegating bogon and reachability admission to
/// `discovery-port`.
pub const PEX_EMISSION_POLICY: CandidatePeerPolicy = CandidatePeerPolicy::ObservedUnfiltered;

/// Fixed effect posture for read-only PEX observation (`DiscoveryEffectPosture::ReadOnlyNonIrreversible`).
pub const PEX_EFFECT_POSTURE: DiscoveryEffectPosture =
    DiscoveryEffectPosture::ReadOnlyNonIrreversible;

/// Fixed crash-repetition posture for read-only PEX observation under `StageIdempotencyKey`
/// (`DiscoveryCrashRepetition::SafeIdempotentRetry`).
pub const PEX_CRASH_REPETITION: DiscoveryCrashRepetition =
    DiscoveryCrashRepetition::SafeIdempotentRetry;

/// Primary accepted locator query form anchoring the non-empty PEX accepted query-form set.
pub const PEX_PRIMARY_ACCEPTED_QUERY_FORM: DiscoveryLocatorQueryForm =
    DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

/// All `12` `SwarmLocatorKind::BitTorrentV1` variants of [`DiscoveryLocatorQueryForm`] in strictly
/// ascending `Ord` order, excluding all `12` `SwarmLocatorKind::MerkleStreamNative` variants
/// because BEP-11 peer exchange (`ut_pex`) addresses swarms exclusively by `20`-byte SHA-1
/// BitTorrent v1 infohash.
pub const PEX_ACCEPTED_QUERY_FORMS: [DiscoveryLocatorQueryForm; 12] = [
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

/// Primary canonical output codec supported on emitted `CandidatePeerProduct` batches
/// (`SwarmCodecKind::FieldFrame`).
pub const PEX_PRIMARY_OUTPUT_CODEC: SwarmCodecKind = SwarmCodecKind::FieldFrame;

/// All canonical output codecs supported by `adapter-discovery-pex` (`FieldFrame` and `EvmAbi`).
pub const PEX_SUPPORTED_OUTPUT_CODECS: [SwarmCodecKind; 2] = SwarmCodecKind::ALL;

/// Fieldless collaborator slot for [`super::build_pex_discovery_declaration`] because pure pre-fold
/// static declaration construction invokes zero injected ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PexDiscoveryDeclarationDeps {}

/// Fieldless caller-parameter slot for [`super::build_pex_discovery_declaration`] because all PEX
/// identity, query-form, policy, codec, and posture declarations are fixed static constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PexDiscoveryDeclarationParams {}

/// Payload slot for [`super::build_pex_discovery_declaration`] carrying admitted
/// [`PexDiscoverySettings`] so `max_candidates_per_query` derives strictly from validated
/// `DiscoveryPerSourceCandidateLimit` (`1..=256`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PexDiscoveryDeclarationPayload {
    /// Admitted pre-fold PEX discovery settings.
    pub settings: PexDiscoverySettings,
}

/// Infallible total return alias for [`super::build_pex_discovery_declaration`].
pub type PexDiscoveryDeclarationReturn = DiscoveryDeclaration;

/// Standalone four-slot function signature implemented by [`super::build_pex_discovery_declaration`].
pub type PexDiscoveryDeclarationFn = fn(
    &PexDiscoveryDeclarationDeps,
    PexDiscoveryDeclarationParams,
    PexDiscoveryDeclarationPayload,
) -> PexDiscoveryDeclarationReturn;
