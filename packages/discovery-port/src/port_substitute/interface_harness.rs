//! Cohesive `dyn`-compatible [`IDiscoveryPortContractHarness`] trait and four-slot [`super::run_discovery_port_contract`] parameter, payload, outcome, error, and future types for [`super`].

use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::SwarmLocatorView;

use crate::acceptance::SeederMapChainServiceForms;
use crate::call::{
    DiscoveryConsumerRegressionCase, DiscoveryContractSeedQuery, DiscoveryProducerRegressionCase,
    IDiscoveryContractFixture,
};
use crate::declaration::{
    DiscoveryDeclaration, DiscoveryIdentifier, DiscoveryLocatorQuery, DiscoveryStagePlanParams,
};
use crate::error::DiscoveryError;
use crate::port::IDiscoveryPort;

use super::interface::{
    DiscoveryBoundedEndpointBatch, DiscoveryOuterEdgeFault, DiscoveryPortContractCheck,
};

/// Closed stateful scenario transition applied through [`IDiscoveryPortContractHarness::apply_scenario`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryPortContractScenario {
    /// Clears tracked state and restores the adapter/substitute to healthy `Available` posture.
    ResetAvailable,
    /// Seeds an empty swarm entry for `object_root` under `Available` posture.
    EmptySwarm {
        /// Target swarm-object [`MerkleRoot`].
        object_root: MerkleRoot,
    },
    /// Seeds an announced swarm entry carrying `endpoints` for `object_root` under `Available` posture.
    AnnouncedSwarm {
        /// Target swarm-object [`MerkleRoot`].
        object_root: MerkleRoot,
        /// Ordered non-empty candidate peer endpoints to announce for `object_root`.
        endpoints: DiscoveryBoundedEndpointBatch,
    },
    /// Transitions the adapter/substitute into an explicit [`DiscoveryOuterEdgeFault`] state.
    OuterEdgeFault(DiscoveryOuterEdgeFault),
}

/// Control and stage-plan parameters supplied to [`IDiscoveryPortContractHarness::apply_scenario`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApplyDiscoveryPortContractScenarioParams {
    /// Static [`DiscoveryDeclaration`] of the member port under test.
    pub declaration: DiscoveryDeclaration,
    /// Validated [`DiscoveryStagePlanParams`] governing the active scenario probe.
    pub stage_plan: DiscoveryStagePlanParams,
}

/// Scenario transition and optional accepted query context passed to [`IDiscoveryPortContractHarness::apply_scenario`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyDiscoveryPortContractScenarioPayload {
    /// Closed [`DiscoveryPortContractScenario`] transition to apply.
    pub scenario: DiscoveryPortContractScenario,
    /// Optional validated [`DiscoveryContractSeedQuery`] supplying deployment-scoped `BS20` locators on `SeederMap`.
    pub seed_query: Option<DiscoveryContractSeedQuery>,
}

/// Data-only outcome returned by [`IDiscoveryPortContractHarness::apply_scenario`] (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApplyDiscoveryPortContractScenarioSuccessReturn {
    /// `true` when the requested scenario transition was applied.
    pub applied: bool,
}

/// Two-arm return alias for [`IDiscoveryPortContractHarness::apply_scenario`] (`SW-02`).
pub type ApplyDiscoveryPortContractScenarioReturn =
    Result<ApplyDiscoveryPortContractScenarioSuccessReturn, DiscoveryError>;

/// Cohesive `dyn`-compatible port-contract scenario-control harness implemented by [`super::DiscoveryPortSubstitute`] and adapter test harnesses (`SW-02`).
pub trait IDiscoveryPortContractHarness: Send + Sync {
    /// Applies a closed stateful or outer-edge fault [`DiscoveryPortContractScenario`] transition ahead of port-contract probes.
    fn apply_scenario(
        &self,
        params: ApplyDiscoveryPortContractScenarioParams,
        payload: ApplyDiscoveryPortContractScenarioPayload,
    ) -> ApplyDiscoveryPortContractScenarioReturn;
}

/// Injected dynamically dispatchable collaborators for [`super::run_discovery_port_contract`] (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-SUBSTITUTE-NEW-IN-STATE, BRANCH-PORT-CONTRACT-SUCCESS
/// // Contract: DiscoveryPortSubstitute implements IDiscoveryPort, IDiscoveryContractFixture, and IDiscoveryPortContractHarness and passes run_discovery_port_contract end to end.
/// // Arrange: a Dht DiscoveryPortSubstitute initialized in Available state wrapped in DiscoveryPortContractDeps with DiscoveryPortContractParams and DiscoveryPortContractPayload.
/// // Act: invoke run_discovery_port_contract and poll the sendable future to completion.
/// // Assert: run_discovery_port_contract resolves Ok with conserved total_cases_verified across producer, consumer, and stateful/resilience checks.
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use discovery_port::call::IDiscoveryContractFixture;
/// use discovery_port::port::IDiscoveryPort;
/// use discovery_port::port_substitute::{
///     DiscoveryPortContractDeps, DiscoveryPortContractParamsOverrides,
///     DiscoveryPortContractPayloadOverrides, DiscoveryPortSubstitute,
///     DiscoveryPortSubstituteStateParams, DiscoverySubstituteServiceState,
///     IDiscoveryPortContractHarness, build_discovery_port_contract_params,
///     build_discovery_port_contract_payload, run_discovery_port_contract,
/// };
///
/// // Arrange
/// let params = build_discovery_port_contract_params(DiscoveryPortContractParamsOverrides {
///     cases_per_accepted_form: Some(1),
///     ..DiscoveryPortContractParamsOverrides::default()
/// });
/// let substitute = Arc::new(DiscoveryPortSubstitute::new_in_state(
///     DiscoveryPortSubstituteStateParams {
///         declaration: params.declaration.clone(),
///         initial_state: DiscoverySubstituteServiceState::Available,
///     },
/// ));
/// let port_arc = Arc::clone(&substitute);
/// let fixture_arc = Arc::clone(&substitute);
/// let port: Arc<dyn IDiscoveryPort> = port_arc;
/// let fixture: Arc<dyn IDiscoveryContractFixture> = fixture_arc;
/// let harness: Arc<dyn IDiscoveryPortContractHarness> = substitute;
/// let deps = DiscoveryPortContractDeps {
///     port,
///     fixture,
///     harness,
/// };
/// let payload =
///     build_discovery_port_contract_payload(DiscoveryPortContractPayloadOverrides::default());
///
/// // Act
/// let mut fut = run_discovery_port_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut resolved = None;
/// for _ in 0..512_usize {
///     if let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) {
///         resolved = Some(outcome);
///         break;
///     }
/// }
/// let summary = resolved.expect("port contract resolves")?;
///
/// // Assert
/// assert!(summary.producer_cases_verified > 0);
/// assert!(summary.consumer_cases_verified > 0);
/// assert!(summary.stateful_and_resilience_cases_verified > 0);
/// assert_eq!(
///     summary.total_cases_verified,
///     summary.producer_cases_verified
///         + summary.consumer_cases_verified
///         + summary.stateful_and_resilience_cases_verified
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct DiscoveryPortContractDeps {
    /// Dynamically dispatchable discovery member port under test.
    pub port: Arc<dyn IDiscoveryPort>,
    /// Dynamically dispatchable contract fixture seeding backing adapter state for producer/consumer sweeps.
    pub fixture: Arc<dyn IDiscoveryContractFixture>,
    /// Dynamically dispatchable port-contract scenario harness driving stateful and outer-edge fault transitions.
    pub harness: Arc<dyn IDiscoveryPortContractHarness>,
}

impl Debug for DiscoveryPortContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryPortContractDeps")
            .field("port", &"Arc<dyn IDiscoveryPort>")
            .field("fixture", &"Arc<dyn IDiscoveryContractFixture>")
            .field("harness", &"Arc<dyn IDiscoveryPortContractHarness>")
            .finish()
    }
}

/// Static declaration, optional `seeder_map` chain-service form summary, and sample budget parameters for [`super::run_discovery_port_contract`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPortContractParams {
    /// Static [`DiscoveryDeclaration`] of the member port under test.
    pub declaration: DiscoveryDeclaration,
    /// Optional `Deployment.locators` chain-service form summary evaluated when `declaration` carries `SeederMapChainLocators`.
    pub seeder_map_chain_service: Option<SeederMapChainServiceForms>,
    /// Seeded `proptest` case count passed to producer and consumer sweeps per accepted form.
    pub cases_per_accepted_form: u32,
}

/// Per-run idempotency key and persisted producer/consumer regression cases for [`super::run_discovery_port_contract`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryPortContractPayload {
    /// Validated [`StageIdempotencyKey`] supplied across contract runner probes.
    pub idempotency_key: StageIdempotencyKey,
    /// Persisted [`DiscoveryProducerRegressionCase`] fixtures replayed ahead of generated producer samples.
    pub producer_regressions: Vec<DiscoveryProducerRegressionCase>,
    /// Persisted [`DiscoveryConsumerRegressionCase`] fixtures replayed ahead of generated consumer samples.
    pub consumer_regressions: Vec<DiscoveryConsumerRegressionCase>,
}

/// Conserved verified case-count summary returned on [`super::run_discovery_port_contract`] success (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPortContractSuccessReturn {
    /// Cases verified during [`DiscoveryPortContractCheck::ProducerConformance`].
    pub producer_cases_verified: usize,
    /// Cases verified during [`DiscoveryPortContractCheck::ConsumerAndBoundaryRefusals`].
    pub consumer_cases_verified: usize,
    /// Cases verified across stateful swarm, outer-edge fault, and non-authoritative sibling resilience checks.
    pub stateful_and_resilience_cases_verified: usize,
    /// Checked sum of `producer_cases_verified + consumer_cases_verified + stateful_and_resilience_cases_verified`.
    pub total_cases_verified: usize,
}

/// Uniquely owned thread-safe violation error returned by [`super::run_discovery_port_contract`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryPortContractError {
    /// Port-contract stage that detected the violation.
    pub failed_check: DiscoveryPortContractCheck,
    /// Evaluated [`DiscoveryIdentifier`] whose port or harness violated the check.
    pub member: DiscoveryIdentifier,
    /// Secret-free diagnostic message carrying zero `Debug` output and zero raw payload bytes.
    pub diagnostic: String,
}

/// Two-arm return alias for [`super::run_discovery_port_contract`] (`SW-02`).
pub type DiscoveryPortContractReturn =
    Result<DiscoveryPortContractSuccessReturn, DiscoveryPortContractError>;

/// Heap-allocated sendable future returned by [`super::run_discovery_port_contract`] (`SW-02`).
pub type DiscoveryPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = DiscoveryPortContractReturn> + Send + 'a>>;

/// Four-slot function-pointer signature for [`super::run_discovery_port_contract`] (`SW-02`).
pub type DiscoveryPortContractFn = for<'a> fn(
    &'a DiscoveryPortContractDeps,
    DiscoveryPortContractParams,
    DiscoveryPortContractPayload,
) -> DiscoveryPortContractFuture<'a>;

pub(super) struct InternalRootQueryPair {
    pub(super) query: DiscoveryLocatorQuery,
    pub(super) primary_locator_view: SwarmLocatorView,
}

pub(super) type InternalDistinctRootReturn = Result<MerkleRoot, DiscoveryPortContractError>;
pub(super) type InternalRootQueryPairReturn =
    Result<InternalRootQueryPair, DiscoveryPortContractError>;
pub(super) type InternalSiblingDeclarationReturn =
    Result<DiscoveryDeclaration, DiscoveryPortContractError>;
pub(super) type InternalStagePlanReturn =
    Result<DiscoveryStagePlanParams, DiscoveryPortContractError>;
pub(super) type InternalPortContractCountReturn = Result<usize, DiscoveryPortContractError>;
pub(super) type InternalPortContractStepReturn = Result<(), DiscoveryPortContractError>;
