//! Static Layer-2 `seeder_map` member-declaration constants, inner `chain-port` alignment
//! constants, and four-slot declaration-producer signature types for [`super`].

use chain_port::declaration::{ChainCrashRepetitionPolicy, ChainEffectPosture, ChainOperation};
use chain_port::ledger_views::ChainIdentifier;
use discovery_port::declaration::{
    DeploymentScopedLocatorForm, DiscoveryCrashRepetition, DiscoveryDeclaration,
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryLocatorQueryForm,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpointKind, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind,
};

use crate::settings::SeederMapDiscoverySettings;

/// Fixed discovery member identifier for Layer-2 `seeder_map` (`DiscoveryIdentifier::SeederMap`),
/// mapping bijectively to `DiscoverySourceId::SeederMap` (`SW-02@v2`, `BS16@v2`).
pub const SEEDER_MAP_DISCOVERY_IDENTIFIER: DiscoveryIdentifier = DiscoveryIdentifier::SeederMap;

/// Canonical `DeploymentId` form descriptor (`CanonicalBytes64`) binding authenticated on-chain
/// `Deployment.locators` queries to registry-assigned `64`-byte `DeploymentId` records (`BS20@v2`).
pub const SEEDER_MAP_DEPLOYMENT_ID_FORM: DeploymentIdFormDescriptor =
    DeploymentIdFormDescriptor::CanonicalBytes64;

/// Inner `chain-port` operation aligned with Layer-2 `seeder_map` `Deployment.locators` reads (`BS20@v2`).
pub const SEEDER_MAP_INNER_CHAIN_OPERATION: ChainOperation =
    ChainOperation::ReadDeploymentAndLocators;

/// Inner `chain-port` effect posture confirming read-only external ledger views (`SW-02@v2`).
pub const SEEDER_MAP_INNER_CHAIN_EFFECT_POSTURE: ChainEffectPosture =
    ChainEffectPosture::ReadOnlyExternalView;

/// Inner `chain-port` crash-repetition policy confirming idempotent read-only queries (`SW-02@v2`).
pub const SEEDER_MAP_INNER_CHAIN_CRASH_REPETITION: ChainCrashRepetitionPolicy =
    ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery;

/// Settlement chains supported by Layer-2 `seeder_map` (`Base` and `ChainPq`), both exposing
/// read-only `DeploymentLocatorsView` records with `CanonicalBytes64` deployment IDs (`BS16@v2`, `BS20@v2`).
pub const SEEDER_MAP_SUPPORTED_CHAIN_IDENTIFIERS: [ChainIdentifier; 2] = ChainIdentifier::ALL;

/// Member peer-emission policy (`ObservedUnfiltered`) so `discovery-port` applies stage-configured
/// reachability filtering centrally without aborting batch decodes (`SW-02@v2`, `BS16@v2`).
pub const SEEDER_MAP_EMISSION_POLICY: CandidatePeerPolicy = CandidatePeerPolicy::ObservedUnfiltered;

/// Discovery effect posture confirming zero irreversible side effects (`SW-02@v2`).
pub const SEEDER_MAP_EFFECT_POSTURE: DiscoveryEffectPosture =
    DiscoveryEffectPosture::ReadOnlyNonIrreversible;

/// Discovery crash-repetition posture confirming safe idempotent retries under
/// [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`] (`SW-02@v2`).
pub const SEEDER_MAP_CRASH_REPETITION: DiscoveryCrashRepetition =
    DiscoveryCrashRepetition::SafeIdempotentRetry;

/// Primary deployment-scoped chain locator form anchoring `SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS` (`BS20@v2`).
pub const SEEDER_MAP_PRIMARY_CHAIN_LOCATOR_FORM: DeploymentScopedLocatorForm =
    DeploymentScopedLocatorForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };

/// All `16` deployment-scoped `DeploymentScopedLocatorForm` variants in strictly ascending `Ord`
/// order, excluding `RootOnly` forms by type (`BS20@v2`, `BX09`, `BX12`).
pub const SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS: [DeploymentScopedLocatorForm; 16] =
    DeploymentScopedLocatorForm::ALL;

/// Primary deployment-scoped query form anchoring `SEEDER_MAP_ACCEPTED_QUERY_FORMS` (`BS20@v2`).
pub const SEEDER_MAP_PRIMARY_ACCEPTED_QUERY_FORM: DiscoveryLocatorQueryForm =
    SEEDER_MAP_PRIMARY_CHAIN_LOCATOR_FORM.to_discovery_query_form();

/// All `16` deployment-scoped `DiscoveryLocatorQueryForm` variants (`DeploymentCiphertext` and
/// `DeploymentSidecar`) in strictly ascending `Ord` order, excluding all `8` `RootOnly` variants
/// (`BS16@v2`, `BS20@v2`, `BX09`, `BX12`).
pub const SEEDER_MAP_ACCEPTED_QUERY_FORMS: [DiscoveryLocatorQueryForm; 16] = [
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[0].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[1].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[2].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[3].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[4].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[5].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[6].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[7].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[8].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[9].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[10].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[11].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[12].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[13].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[14].to_discovery_query_form(),
    SEEDER_MAP_EXPECTED_CHAIN_LOCATOR_FORMS[15].to_discovery_query_form(),
];

/// Supported candidate-peer endpoint kinds restricted strictly to off-chain `OverlayRelay`
/// `64`-byte `EndpointId` commitments, excluding Layer-1 raw `ip:port` literals (`BX09`) and
/// static seeder snapshots (`BX12`, `BS16@v2`).
pub const SEEDER_MAP_SUPPORTED_ENDPOINT_KINDS: [CandidatePeerEndpointKind; 1] =
    [CandidatePeerEndpointKind::OverlayRelay];

/// Primary canonical output wire codec (`FieldFrame`) on emitted candidate-peer batches (`SW-02@v2`).
pub const SEEDER_MAP_PRIMARY_OUTPUT_CODEC: SwarmCodecKind = SwarmCodecKind::FieldFrame;

/// All canonical output wire codecs (`FieldFrame` and `EvmAbi`) supported on emitted
/// `CandidatePeerProduct` batches (`SW-02@v2`).
pub const SEEDER_MAP_SUPPORTED_OUTPUT_CODECS: [SwarmCodecKind; 2] = SwarmCodecKind::ALL;

/// Fieldless collaborator slot for [`super::build_seeder_map_discovery_declaration`]; pure
/// pre-fold static declaration construction invokes zero injected ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeederMapDiscoveryDeclarationDeps {}

/// Fieldless caller-parameter slot for [`super::build_seeder_map_discovery_declaration`]; all
/// `seeder_map` identity, query-form, endpoint-kind, inner chain-read alignment, policy, codec,
/// and posture declarations are fixed static constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeederMapDiscoveryDeclarationParams {}

/// Payload carrying admitted [`SeederMapDiscoverySettings`] from [`crate::settings`] so declared
/// `minimum_settlement_tier` and `max_candidates_per_query` derive strictly from validated
/// pre-fold settings (`SW-02@v2`, `BS16@v2`, `BS20@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeederMapDiscoveryDeclarationPayload {
    /// Admitted Layer-2 `seeder_map` discovery settings.
    pub settings: SeederMapDiscoverySettings,
}

/// Infallible total return type of [`super::build_seeder_map_discovery_declaration`].
pub type SeederMapDiscoveryDeclarationReturn = DiscoveryDeclaration;

/// Standalone four-slot declaration-producer function signature implemented by
/// [`super::build_seeder_map_discovery_declaration`].
pub type SeederMapDiscoveryDeclarationFn = fn(
    &SeederMapDiscoveryDeclarationDeps,
    SeederMapDiscoveryDeclarationParams,
    SeederMapDiscoveryDeclarationPayload,
) -> SeederMapDiscoveryDeclarationReturn;
