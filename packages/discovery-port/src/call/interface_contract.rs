//! `test-support` contract-fixture seeding trait and four-slot producer and consumer contract-runner types for [`super`].

use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorProduct, SwarmLocatorView};

use crate::acceptance::SeederMapChainServiceForms;
use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryDeclaration, DiscoveryIdentifier, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm, DiscoveryStagePlanParams,
};
use crate::error::DiscoveryError;
use crate::port::IDiscoveryPort;

/// Validated query context handed to [`IDiscoveryContractFixture::seed_query`] ahead of an accepted discovery query (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryContractSeedQuery {
    /// Accepted single- or multi-homed [`DiscoveryLocatorQuery`] under test.
    pub query: DiscoveryLocatorQuery,
    /// Decoded typed view of `query.locators()[0]`.
    pub primary_locator_view: SwarmLocatorView,
    /// Authenticated `64`-byte target [`MerkleRoot`] shared across `query.locators()`.
    pub expected_object_root: MerkleRoot,
    /// Computed [`DiscoveryMemberOutputForm`] expected on emitted [`DiscoveryMemberCandidateBatch`](crate::declaration::DiscoveryMemberCandidateBatch) responses.
    pub expected_member_output_form: DiscoveryMemberOutputForm,
}

/// Control and stage-plan parameters passed to [`IDiscoveryContractFixture::seed_query`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedDiscoveryContractQueryParams {
    /// Evaluated static [`DiscoveryDeclaration`] of the member under test.
    pub declaration: DiscoveryDeclaration,
    /// Admitted [`DiscoveryStagePlanParams`] governing the contract probe.
    pub stage_plan: DiscoveryStagePlanParams,
}

/// Optional accepted query-seeding payload passed to [`IDiscoveryContractFixture::seed_query`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedDiscoveryContractQueryPayload {
    /// `Some(_)` when seeding backing fixture state ahead of an accepted query; `None` on unaccepted, unselected, `ResumeByKey`, and malformed refusal probes.
    pub seed_query: Option<DiscoveryContractSeedQuery>,
}

/// Data-only seeding outcome returned by [`IDiscoveryContractFixture::seed_query`] (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedDiscoveryContractQuerySuccessReturn {
    /// `true` when backing fixture state was seeded for an accepted query (`payload.seed_query.is_some()`).
    pub seeded: bool,
}

/// Two-arm return alias for [`IDiscoveryContractFixture::seed_query`] (`SW-02`).
pub type SeedDiscoveryContractQueryReturn =
    Result<SeedDiscoveryContractQuerySuccessReturn, DiscoveryError>;

/// Cohesive `dyn`-compatible contract-runner fixture-seeding trait (`SW-02`).
pub trait IDiscoveryContractFixture: Send + Sync {
    /// Seeds or resets backing fixture state for an upcoming accepted or refused discovery contract probe.
    fn seed_query(
        &self,
        params: SeedDiscoveryContractQueryParams,
        payload: SeedDiscoveryContractQueryPayload,
    ) -> SeedDiscoveryContractQueryReturn;
}

/// Stateless no-op [`IDiscoveryContractFixture`] implementation returning `seeded: payload.seed_query.is_some()` (`SW-02`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NoopDiscoveryContractFixture;

impl IDiscoveryContractFixture for NoopDiscoveryContractFixture {
    fn seed_query(
        &self,
        _params: SeedDiscoveryContractQueryParams,
        payload: SeedDiscoveryContractQueryPayload,
    ) -> SeedDiscoveryContractQueryReturn {
        Ok(SeedDiscoveryContractQuerySuccessReturn {
            seeded: payload.seed_query.is_some(),
        })
    }
}

/// Closed check identifier naming each producer-contract obligation verified by [`super::run_discovery_producer_contract`] (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryProducerContractCheck {
    /// Pre-run and query-receipt `accept_discovery` admission check (`"pre_run_acceptance"`).
    PreRunAcceptance,
    /// Fixture query seeding and `IDiscoveryPort::invoke` execution check (`"port_invoke_succeeded"`).
    PortInvokeSucceeded,
    /// Pre-decode `MemberBatchReceipt` `accept_discovery` admission check (`"batch_receipt_accepted"`).
    BatchReceiptAccepted,
    /// Per-candidate `CandidatePeerProduct::decode_receipt` conformance check (`"candidate_receipt_decoded"`).
    CandidateReceiptDecoded,
    /// Per-candidate `(DiscoverySourceId, MerkleRoot)` attribution check (`"source_and_root_attribution"`).
    SourceAndRootAttribution,
    /// End-to-end `call_discovery` (`SingleMember` and `ConfiguredStageSources`) `DiscoveryCandidatePeerSet` conformance check (`"family_call_output_conformance"`).
    FamilyCallOutputConformance,
}

/// Persisted producer-contract regression fixture replayed ahead of newly generated samples (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryProducerRegressionCase {
    /// Accepted primary [`DiscoveryLocatorQueryForm`] under test.
    pub query_form: DiscoveryLocatorQueryForm,
    /// Supported output [`SwarmCodecKind`] under test.
    pub output_codec_kind: SwarmCodecKind,
    /// Stage [`DiscoveryAdmittedPeerPolicy`] under test.
    pub admitted_peer_policy: DiscoveryAdmittedPeerPolicy,
    /// Validated single- or multi-homed [`DiscoveryLocatorQuery`] under test.
    pub query: DiscoveryLocatorQuery,
}

/// Collaborator dependencies slot for [`super::run_discovery_producer_contract`] (`SW-02`).
#[derive(Clone)]
pub struct DiscoveryProducerContractDeps {
    /// Dynamically dispatchable discovery member port under test.
    pub port: Arc<dyn IDiscoveryPort>,
    /// Dynamically dispatchable contract fixture seeding backing adapter state.
    pub fixture: Arc<dyn IDiscoveryContractFixture>,
}

impl Debug for DiscoveryProducerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryProducerContractDeps")
            .field("port", &"Arc<dyn IDiscoveryPort>")
            .field("fixture", &"Arc<dyn IDiscoveryContractFixture>")
            .finish()
    }
}

/// Static declaration, optional chain-service form summary, and seeded sample count parameters for [`super::run_discovery_producer_contract`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryProducerContractParams {
    /// Static [`DiscoveryDeclaration`] of the member port under test.
    pub declaration: DiscoveryDeclaration,
    /// Optional `Deployment.locators` chain-service form summary evaluated when `declaration` carries `SeederMapChainLocators`.
    pub seeder_map_chain_service: Option<SeederMapChainServiceForms>,
    /// Seeded `proptest` case count evaluated per accepted `(query_form, output_codec_kind, admitted_peer_policy)` combination.
    pub cases_per_accepted_form: u32,
}

/// Per-run idempotency key and persisted regression cases entering [`super::run_discovery_producer_contract`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryProducerContractPayload {
    /// Validated [`StageIdempotencyKey`] supplied to port and family-call invocations.
    pub idempotency_key: StageIdempotencyKey,
    /// Persisted [`DiscoveryProducerRegressionCase`] fixtures replayed ahead of newly generated samples.
    pub regression_cases: Vec<DiscoveryProducerRegressionCase>,
}

/// Verified case count returned on producer-contract success (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryProducerContractSuccessReturn {
    /// Total replayed, boundary, multi-homed, and seeded producer-contract cases verified via checked addition.
    pub cases_verified: usize,
}

/// Uniquely owned thread-safe violation error returned by [`super::run_discovery_producer_contract`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryProducerContractError {
    /// Producer-contract check that detected the violation.
    pub failed_check: DiscoveryProducerContractCheck,
    /// Evaluated [`DiscoveryIdentifier`] whose adapter violated the check.
    pub member: DiscoveryIdentifier,
    /// Minimal shrunk or replayed [`DiscoveryProducerRegressionCase`] reproducing the failure when tied to a query case.
    pub regression_case: Option<DiscoveryProducerRegressionCase>,
    /// Secret-free diagnostic description carrying zero `Debug` output and zero raw payload bytes.
    pub diagnostic: String,
}

/// Two-arm return alias for [`super::run_discovery_producer_contract`] (`SW-02`).
pub type DiscoveryProducerContractReturn =
    Result<DiscoveryProducerContractSuccessReturn, DiscoveryProducerContractError>;

/// Heap-allocated sendable future returned by [`super::run_discovery_producer_contract`] (`SW-02`).
pub type DiscoveryProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = DiscoveryProducerContractReturn> + Send + 'a>>;

/// Four-slot function-pointer signature for [`super::run_discovery_producer_contract`] (`SW-02`).
pub type DiscoveryProducerContractFn = for<'a> fn(
    &'a DiscoveryProducerContractDeps,
    DiscoveryProducerContractParams,
    DiscoveryProducerContractPayload,
) -> DiscoveryProducerContractFuture<'a>;

/// Private unit step return alias for [`super::run_discovery_producer_contract`].
pub(super) type InternalProducerStepReturn = Result<(), DiscoveryProducerContractError>;

/// Private checked count return alias for [`super::run_discovery_producer_contract`].
pub(super) type InternalProducerCountReturn = Result<usize, DiscoveryProducerContractError>;

/// Closed check identifier naming each consumer-contract and bounded-refusal obligation verified by [`super::run_discovery_consumer_contract`] (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryConsumerContractCheck {
    /// Accepted single- and related multi-homed locator tuples succeed (`"accepted_forms_succeed"`).
    AcceptedFormsSucceed,
    /// Unaccepted `DiscoveryLocatorQueryForm::ALL` and `SwarmCodecKind::ALL` variants fail with `ValueRefusal` (`"unaccepted_descriptor_refusal"`).
    UnacceptedDescriptorRefusal,
    /// Unselected `DiscoveryIdentifier::ALL`, `ResumeByKey`, and disallowed `IdempotencyScopeKind` probes fail with `ValueRefusal` (`"unselected_member_and_resume_guard"`).
    UnselectedMemberAndResumeGuard,
    /// Exact at-bound acceptance and just-outside-bound refusal checks pass across all declared bounds (`"declared_boundary_extremes"`).
    DeclaredBoundaryExtremes,
    /// Shrinking malformed `SwarmLocatorProduct` encodings under accepted descriptors fail with `ValueRefusal` (`"malformed_locator_value_refusal"`).
    MalformedLocatorValueRefusal,
    /// Multi-homed locator tuples carrying distinct `MerkleRoot` values fail with `ValueRefusal` (`"divergent_multi_homed_root_rejected"`).
    DivergentMultiHomedRootRejected,
}

/// Closed regression subject carried by [`DiscoveryConsumerRegressionCase`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DiscoveryConsumerRegressionSubject {
    /// Accepted single- or multi-homed locator query expected to succeed.
    AcceptedQuery {
        /// Accepted primary [`DiscoveryLocatorQueryForm`].
        query_form: DiscoveryLocatorQueryForm,
        /// Supported output [`SwarmCodecKind`].
        output_codec_kind: SwarmCodecKind,
        /// Validated [`DiscoveryLocatorQuery`] expected to succeed.
        query: DiscoveryLocatorQuery,
    },
    /// Malformed [`SwarmLocatorProduct`] wrapped under an accepted descriptor expected to fail with `ValueRefusal`.
    MalformedLocator {
        /// Accepted primary [`DiscoveryLocatorQueryForm`].
        query_form: DiscoveryLocatorQueryForm,
        /// Supported output [`SwarmCodecKind`].
        output_codec_kind: SwarmCodecKind,
        /// Corrupt [`SwarmLocatorProduct`] carrying `query_form.swarm_locator_form()`.
        malformed_locator: SwarmLocatorProduct,
    },
    /// Multi-homed locator pair committing to conflicting [`MerkleRoot`] values expected to fail with `ValueRefusal`.
    DivergentRootTuple {
        /// Accepted primary [`DiscoveryLocatorQueryForm`].
        query_form: DiscoveryLocatorQueryForm,
        /// Supported output [`SwarmCodecKind`].
        output_codec_kind: SwarmCodecKind,
        /// Valid primary [`SwarmLocatorProduct`].
        primary_locator: SwarmLocatorProduct,
        /// Valid secondary [`SwarmLocatorProduct`] carrying a distinct [`MerkleRoot`].
        conflicting_locator: SwarmLocatorProduct,
    },
}

/// Persisted consumer-contract regression fixture replayed ahead of newly generated samples (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryConsumerRegressionCase {
    /// Regression subject replayed under its corresponding consumer-contract check.
    pub subject: DiscoveryConsumerRegressionSubject,
}

/// Collaborator dependencies slot for [`super::run_discovery_consumer_contract`] (`SW-02`).
#[derive(Clone)]
pub struct DiscoveryConsumerContractDeps {
    /// Dynamically dispatchable discovery member port under test.
    pub port: Arc<dyn IDiscoveryPort>,
    /// Dynamically dispatchable contract fixture seeding backing adapter state.
    pub fixture: Arc<dyn IDiscoveryContractFixture>,
}

impl Debug for DiscoveryConsumerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryConsumerContractDeps")
            .field("port", &"Arc<dyn IDiscoveryPort>")
            .field("fixture", &"Arc<dyn IDiscoveryContractFixture>")
            .finish()
    }
}

/// Static declaration, optional chain-service form summary, and seeded sample count parameters for [`super::run_discovery_consumer_contract`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryConsumerContractParams {
    /// Static [`DiscoveryDeclaration`] of the member port under test.
    pub declaration: DiscoveryDeclaration,
    /// Optional `Deployment.locators` chain-service form summary evaluated when `declaration` carries `SeederMapChainLocators`.
    pub seeder_map_chain_service: Option<SeederMapChainServiceForms>,
    /// Seeded `proptest` case count evaluated per accepted form across accepted, malformed, and divergent-root checks.
    pub cases_per_accepted_form: u32,
}

/// Per-run idempotency key and persisted regression cases entering [`super::run_discovery_consumer_contract`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryConsumerContractPayload {
    /// Validated [`StageIdempotencyKey`] supplied to port and family-call invocations.
    pub idempotency_key: StageIdempotencyKey,
    /// Persisted [`DiscoveryConsumerRegressionCase`] fixtures replayed ahead of newly generated samples.
    pub regression_cases: Vec<DiscoveryConsumerRegressionCase>,
}

/// Verified case count returned on consumer-contract success (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryConsumerContractSuccessReturn {
    /// Total replayed, accepted, refusal, boundary-extreme, malformed, and divergent-root cases verified via checked addition.
    pub cases_verified: usize,
}

/// Uniquely owned thread-safe violation error returned by [`super::run_discovery_consumer_contract`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryConsumerContractError {
    /// Consumer-contract check that detected the violation.
    pub failed_check: DiscoveryConsumerContractCheck,
    /// Evaluated [`DiscoveryIdentifier`] whose adapter violated the check.
    pub member: DiscoveryIdentifier,
    /// Minimal shrunk or replayed [`DiscoveryConsumerRegressionCase`] reproducing the failure when tied to a subject.
    pub regression_case: Option<DiscoveryConsumerRegressionCase>,
    /// Secret-free diagnostic description carrying zero `Debug` output and zero raw payload bytes.
    pub diagnostic: String,
}

/// Two-arm return alias for [`super::run_discovery_consumer_contract`] (`SW-02`).
pub type DiscoveryConsumerContractReturn =
    Result<DiscoveryConsumerContractSuccessReturn, DiscoveryConsumerContractError>;

/// Heap-allocated sendable future returned by [`super::run_discovery_consumer_contract`] (`SW-02`).
pub type DiscoveryConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = DiscoveryConsumerContractReturn> + Send + 'a>>;

/// Four-slot function-pointer signature for [`super::run_discovery_consumer_contract`] (`SW-02`).
pub type DiscoveryConsumerContractFn = for<'a> fn(
    &'a DiscoveryConsumerContractDeps,
    DiscoveryConsumerContractParams,
    DiscoveryConsumerContractPayload,
) -> DiscoveryConsumerContractFuture<'a>;

/// Private unit step return alias for [`super::run_discovery_consumer_contract`].
pub(super) type InternalConsumerStepReturn = Result<(), DiscoveryConsumerContractError>;

/// Private checked count return alias for [`super::run_discovery_consumer_contract`].
pub(super) type InternalConsumerCountReturn = Result<usize, DiscoveryConsumerContractError>;
