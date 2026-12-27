//! Public telemetry constants, pure deployment-locator validation types, off-chain Layer-2
//! overlay-relay resolver trait and runtime handle, and [`SeederMapDiscoveryAdapter`] surface
//! for [`super`].

use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::pin::Pin;

use chain_port::call::{ChainCallDeps, ChainEndpointOrdinal};
use chain_port::declaration::{ChainStagePlanParams, ReadDeploymentAndLocatorsInputForms};
use chain_port::ledger_views::{ChainIdentifier, DeploymentLedgerRecordView};
use clock_port::call::CallClockDeps;
use clock_port::declaration::{ClockAuthorityScope, ClockIdentifier, RetryBackoffBounds};
use discovery_port::declaration::DiscoveryDeclaration;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{CandidatePeerEndpoint, SwarmLocatorProduct};

use crate::error::SeederMapDiscoveryError;
use crate::settings::SeederMapDiscoverySettings;

/// Direct `tracing` target for Layer-2 `seeder_map` discovery spans and structured events (`RO-04`, `RO-05@v2`).
pub const SEEDER_MAP_TELEMETRY_TARGET: &str = "adapter_discovery_seeder_map::adapter";

/// Direct `tracing` span name entered synchronously around `IDiscoveryPort::invoke` (`RO-04`, `RO-05@v2`).
pub const SEEDER_MAP_INVOKE_SPAN_NAME: &str = "discovery_seeder_map_invoke";

/// Fieldless collaborator slot for [`super::validate_chain_deployment_locators`]; pure locator verification calls zero injected ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ValidateChainDeploymentLocatorsDeps {}

/// Target deployment identity, object root, optional sidecar digest, and locator cap for [`super::validate_chain_deployment_locators`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValidateChainDeploymentLocatorsParams {
    /// Expected registry-assigned state-locked `DeploymentId` (`BS20@v2`).
    pub expected_deployment_id: DeploymentId,
    /// Expected authenticated `64`-byte target `MerkleRoot`.
    pub expected_object_root: MerkleRoot,
    /// Optional live `ParameterSetDigest` selecting `sidecar_locators` when `Some`, or `ciphertext_locators` when `None`.
    pub expected_parameter_set_digest: Option<ParameterSetDigest>,
    /// Inclusive per-query cap (`1..=16`) bounding validated `Deployment.locators` entries.
    pub max_deployment_locators_per_query: u8,
}

/// Borrowed chain-returned [`DeploymentLedgerRecordView`] payload for [`super::validate_chain_deployment_locators`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidateChainDeploymentLocatorsPayload<'a> {
    /// Chain-returned `Deployment` record holding `DeploymentLocatorsView`.
    pub deployment: &'a DeploymentLedgerRecordView,
}

/// Bounded receipt-decoded deployment-scoped [`SwarmLocatorProduct`] hints returned by [`super::validate_chain_deployment_locators`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedChainDeploymentLocators {
    /// `1..=max_deployment_locators_per_query` validated deployment-scoped locator hints in chain observation order.
    pub locators: Vec<SwarmLocatorProduct>,
    /// `true` when additional chain locators beyond `max_deployment_locators_per_query` were capped.
    pub truncated: bool,
}

/// Two-arm return alias for [`super::validate_chain_deployment_locators`].
pub type ValidateChainDeploymentLocatorsReturn =
    Result<ValidatedChainDeploymentLocators, SeederMapDiscoveryError>;

/// Standalone four-slot function-pointer signature for [`super::validate_chain_deployment_locators`].
pub type ValidateChainDeploymentLocatorsFn = for<'a> fn(
    &ValidateChainDeploymentLocatorsDeps,
    ValidateChainDeploymentLocatorsParams,
    ValidateChainDeploymentLocatorsPayload<'a>,
) -> ValidateChainDeploymentLocatorsReturn;

/// Per-call candidate ceiling and remaining deadline budget for [`ISeederMapOverlayResolver::resolve_overlay_peers`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeederMapOverlayResolveParams {
    /// Maximum candidate `OverlayRelay` peer endpoints requested for this query.
    pub max_candidates: usize,
    /// Remaining per-query operational deadline budget in milliseconds.
    pub remaining_deadline_millis: u64,
}

/// Authenticated deployment-scoped `Deployment.locators` hints passed to [`ISeederMapOverlayResolver::resolve_overlay_peers`] (`BS20@v2`, `BX09`, `BX12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeederMapOverlayResolvePayload {
    /// Authenticated registry-assigned `DeploymentId`.
    pub deployment_id: DeploymentId,
    /// Optional live `ParameterSetDigest` when resolving a sidecar swarm.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Authenticated `64`-byte target `MerkleRoot`.
    pub object_root: MerkleRoot,
    /// Receipt-decoded deployment-scoped `SwarmLocatorProduct` hints from on-chain `Deployment.locators`.
    pub authenticated_locators: Vec<SwarmLocatorProduct>,
}

/// Direct two-arm return alias for [`ISeederMapOverlayResolver::resolve_overlay_peers`].
pub type SeederMapOverlayResolveReturn =
    Result<Vec<CandidatePeerEndpoint>, SeederMapDiscoveryError>;

/// Heap-allocated sendable future returned by [`ISeederMapOverlayResolver::resolve_overlay_peers`].
pub type SeederMapOverlayResolveFuture<'a> =
    Pin<Box<dyn Future<Output = SeederMapOverlayResolveReturn> + Send + 'a>>;

/// Cohesive `dyn`-compatible off-chain Layer-2 overlay-relay resolver port (`BS16@v2`, `BX09`, `BX12`).
pub trait ISeederMapOverlayResolver: Send + Sync {
    /// Resolves dynamic Layer-2 `CandidatePeerEndpoint::OverlayRelay` `64`-byte `512`-bit `EndpointId` commitments from authenticated on-chain `Deployment.locators` hints.
    fn resolve_overlay_peers<'a>(
        &'a self,
        params: SeederMapOverlayResolveParams,
        payload: SeederMapOverlayResolvePayload,
    ) -> SeederMapOverlayResolveFuture<'a>;
}

/// Uniquely owned dynamically dispatchable [`ISeederMapOverlayResolver`] handle (zero `Arc`, zero `Rc`).
pub type SeederMapOverlayResolverHandle = Box<dyn ISeederMapOverlayResolver>;

/// Pure configured Layer-2 overlay-directory relay URIs for [`OverlaySeederMapResolver::new`] (`BX12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlaySeederMapResolverParams {
    /// Configured Layer-2 overlay-directory relay URIs with zero static seeder-peer snapshots or live sockets.
    pub overlay_relay_uris: Vec<String>,
}

/// Private runtime Layer-2 overlay-relay resolver emitting dynamic `OverlayRelay` `64`-byte `EndpointId` commitments (`BS16@v2`, `BX09`, `BX12`).
#[derive(Debug)]
pub struct OverlaySeederMapResolver {
    pub(super) overlay_relay_uris: Vec<String>,
}

/// Constructor parameters for [`SeederMapDiscoveryAdapter::try_new`].
pub struct SeederMapDiscoveryAdapterConstructorParams {
    /// Admitted Layer-2 `seeder_map` discovery settings from [`crate::settings`].
    pub settings: SeederMapDiscoverySettings,
    /// Target settlement chain member (`Base` or `ChainPq`).
    pub chain_identifier: ChainIdentifier,
    /// Target zero-based registered RPC endpoint ordinal within `chain_deps`.
    pub chain_endpoint_ordinal: ChainEndpointOrdinal,
    /// Fold-admitted stage plan for `ChainOperation::CurrentSettlementReference`.
    pub current_reference_plan_params: ChainStagePlanParams,
    /// Fold-admitted stage plan for `ChainOperation::ReadDeploymentAndLocators`.
    pub deployment_locators_plan_params: ChainStagePlanParams,
    /// Fold-admitted input form bundle for `ChainOperation::ReadDeploymentAndLocators`.
    pub deployment_locators_input_forms: ReadDeploymentAndLocatorsInputForms,
    /// Private endpoint-indexed read-only `chain-port` dependency table.
    pub chain_deps: ChainCallDeps,
    /// Selected production `clock-port` member identifier.
    pub clock_identifier: ClockIdentifier,
    /// Uniquely owned holder-scoped `clock-port` dependency table.
    pub clock_deps: CallClockDeps,
    /// Uniquely owned off-chain Layer-2 overlay-relay resolver handle.
    pub overlay_resolver: SeederMapOverlayResolverHandle,
}

impl Debug for SeederMapDiscoveryAdapterConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeederMapDiscoveryAdapterConstructorParams")
            .field("settings", &self.settings)
            .field("chain_identifier", &self.chain_identifier)
            .field("chain_endpoint_ordinal", &self.chain_endpoint_ordinal)
            .field(
                "current_reference_plan_params",
                &self.current_reference_plan_params,
            )
            .field(
                "deployment_locators_plan_params",
                &self.deployment_locators_plan_params,
            )
            .field(
                "deployment_locators_input_forms",
                &self.deployment_locators_input_forms,
            )
            .field("chain_deps", &self.chain_deps)
            .field("clock_identifier", &self.clock_identifier)
            .field("clock_deps", &self.clock_deps)
            .field("overlay_resolver", &"Box<dyn ISeederMapOverlayResolver>")
            .finish()
    }
}

/// Two-arm return alias for [`SeederMapDiscoveryAdapter::try_new`].
pub type SeederMapDiscoveryAdapterConstructReturn =
    Result<SeederMapDiscoveryAdapter, SeederMapDiscoveryError>;

/// Layer-2 `seeder_map` `IDiscoveryPort` process-boundary adapter (`SW-02@v3`, `BS16@v2`, `BS20@v2`, `BX09`, `BX12`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
pub struct SeederMapDiscoveryAdapter {
    pub(super) settings: SeederMapDiscoverySettings,
    pub(super) declaration: DiscoveryDeclaration,
    pub(super) chain_identifier: ChainIdentifier,
    pub(super) chain_endpoint_ordinal: ChainEndpointOrdinal,
    pub(super) current_reference_plan_params: ChainStagePlanParams,
    pub(super) deployment_locators_plan_params: ChainStagePlanParams,
    pub(super) deployment_locators_input_forms: ReadDeploymentAndLocatorsInputForms,
    pub(super) chain_deps: ChainCallDeps,
    pub(super) clock_identifier: ClockIdentifier,
    pub(super) clock_deps: CallClockDeps,
    pub(super) retry_backoff_bounds: Option<RetryBackoffBounds>,
    pub(super) required_clock_scope: ClockAuthorityScope,
    pub(super) overlay_resolver: SeederMapOverlayResolverHandle,
}
