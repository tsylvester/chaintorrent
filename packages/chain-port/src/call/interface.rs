//! Public constants, closed domain identifier, bounded endpoint ordinal, private `IChainPort` dependency table, four-slot `call_chain` signature types, and dependency-wiring error surface for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use protocol_products::deployment_identity::{
    CompatibilitySuiteId, DeploymentId, EntitlementId, IntervalIndex, PrincipalId,
    SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::{
    ChainInputForms, ChainMemberDeclaration, ChainStagePlanParams, ResourceEstimationInputForm,
};
use crate::error::ChainError;
use crate::ledger_views::{
    ArchiveEnvelopeLookupKey, AttemptContext, AuthorizationEvaluationBatchRequest, ChainIdentifier,
    ChainReadObservationContext, SettlementReference, VerifiedChainProofBundle,
};
use crate::port::{
    AssetLedgerQueryTarget, CurrentSettlementReferenceOutput, EstimateFeeAndResourcesOutput,
    EvaluateAuthorizationBatchOutput, EvaluateAuthorizationOutput, IChainPort,
    InspectReferenceTierOutput, ReadAccountAndEnvelopeKeysOutput,
    ReadAssetSupplyAndParameterSetsOutput, ReadDeploymentAndLocatorsOutput,
    ReadEntitlementTransitionsAndLocksOutput, ReadGrantRequestsBatchOutput,
    ReceiptEventFilterQuery, RecoverArchiveEnvelopeOutput, ResourceEstimationTarget,
    StateProofSlotQuery, VerifyStateAndEventProofsOutput,
};

/// Canonical zero-based endpoint ordinal index for single-endpoint reads (`0_u8`).
pub const PRIMARY_CHAIN_ENDPOINT_INDEX: u8 = 0_u8;

/// Inclusive per-chain RPC endpoint table ceiling inside [`ChainCallDeps`] bounding `2`-of-`3` multi-operator quorum fan-out (`16_u8`, `XA-06`).
pub const MAX_CONFIGURED_ENDPOINTS_PER_CHAIN: u8 = 16_u8;

/// Fixed direct workspace `tracing` target emitting secret-free identifier and form-descriptor span and outcome telemetry (`XA-06`).
pub const CHAIN_CALL_SPAN_TARGET: &str = "chaintorrent::chain_port::call";

/// Closed identifier naming every wire-coded closed-set domain in [`super`] for typed boundary refusals (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainCallDomain {
    /// Domain identifier set itself (`"call_domain"`, wire code `1_u8`).
    Domain,
    /// Contract runner suite identifier set (`"contract_runner_suite"`, wire code `2_u8`).
    RunnerSuite,
    /// Contract verification category identifier set (`"contract_verification_category"`, wire code `3_u8`).
    VerificationCategory,
}

/// Two-arm boundary admission return type for [`ChainCallDomain`].
pub type ChainCallDomainAdmissionReturn = Result<ChainCallDomain, ChainCallDepsBuildError>;

/// Boundary constructor parameters for [`ChainEndpointOrdinal::try_new`] (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainEndpointOrdinalConstructorParams {
    /// Candidate zero-based endpoint ordinal strictly below [`MAX_CONFIGURED_ENDPOINTS_PER_CHAIN`].
    pub ordinal: u8,
}

/// Validated zero-based per-chain RPC endpoint ordinal bounded strictly below [`MAX_CONFIGURED_ENDPOINTS_PER_CHAIN`] (`0_u8..16_u8`, `XA-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-06, BRANCH-ENDPOINT-ORDINAL-VALID-AND-PRIMARY, BRANCH-ENDPOINT-ORDINAL-OUT-OF-BOUNDS
/// // Contract: ChainEndpointOrdinal::try_new admits ordinals strictly below MAX_CONFIGURED_ENDPOINTS_PER_CHAIN and refuses out-of-range ordinals with OrdinalExceedsCeiling.
/// // Arrange: PRIMARY_CHAIN_ENDPOINT_INDEX (0) and MAX_CONFIGURED_ENDPOINTS_PER_CHAIN (16).
/// // Act: construct both via ChainEndpointOrdinal::try_new and project index() and as_usize() on the primary ordinal.
/// // Assert: primary ordinal projects (0, 0) while 16 returns Err(OrdinalExceedsCeiling { supplied_ordinal: 16, max_ordinal: 15 }).
/// use chain_port::call::{
///     ChainCallDepsBuildError, ChainEndpointOrdinal, ChainEndpointOrdinalConstructorParams,
///     MAX_CONFIGURED_ENDPOINTS_PER_CHAIN, PRIMARY_CHAIN_ENDPOINT_INDEX,
/// };
///
/// // Arrange
/// let primary_params = ChainEndpointOrdinalConstructorParams {
///     ordinal: PRIMARY_CHAIN_ENDPOINT_INDEX,
/// };
/// let too_large_params = ChainEndpointOrdinalConstructorParams {
///     ordinal: MAX_CONFIGURED_ENDPOINTS_PER_CHAIN,
/// };
///
/// // Act
/// let primary = ChainEndpointOrdinal::try_new(primary_params)?;
/// let rejected = ChainEndpointOrdinal::try_new(too_large_params);
///
/// // Assert
/// assert_eq!(primary.index(), 0_u8);
/// assert_eq!(primary.as_usize(), 0);
/// assert_eq!(
///     rejected,
///     Err(ChainCallDepsBuildError::OrdinalExceedsCeiling {
///         supplied_ordinal: 16_u8,
///         max_ordinal: 15_u8,
///     })
/// );
/// # Ok::<(), ChainCallDepsBuildError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainEndpointOrdinal {
    pub(super) ordinal: u8,
}

/// Two-arm boundary constructor return type for [`ChainEndpointOrdinal::try_new`].
pub type ChainEndpointOrdinalReturn = Result<ChainEndpointOrdinal, ChainCallDepsBuildError>;

/// Boundary constructor parameters for [`ChainRegisteredEndpoint::try_new`] keeping `port` private inside [`ChainRegisteredEndpoint`] (`XA-06`).
pub struct ChainRegisteredEndpointConstructorParams {
    /// Validated zero-based per-chain endpoint ordinal.
    pub endpoint_ordinal: ChainEndpointOrdinal,
    /// Pre-fold validated member declaration admitting at least one post-admission operation.
    pub declaration: ChainMemberDeclaration,
    /// Constructed `dyn`-compatible [`IChainPort`] handle held privately after registration.
    pub port: Arc<dyn IChainPort>,
}

/// Validated post-admission endpoint registration binding a [`ChainEndpointOrdinal`], [`ChainMemberDeclaration`], and strictly private `Arc<dyn IChainPort>` handle (`XA-06`).
#[derive(Clone)]
pub struct ChainRegisteredEndpoint {
    pub(super) endpoint_ordinal: ChainEndpointOrdinal,
    pub(super) declaration: ChainMemberDeclaration,
    pub(super) port: Arc<dyn IChainPort>,
}

/// Two-arm boundary constructor return type for [`ChainRegisteredEndpoint::try_new`].
pub type ChainRegisteredEndpointTryNewReturn =
    Result<ChainRegisteredEndpoint, ChainCallDepsBuildError>;

/// Boundary constructor parameters for [`ChainCallDeps::try_new`] (`XA-06`).
#[derive(Clone, Debug)]
pub struct ChainCallDepsConstructorParams {
    /// Non-empty set of registered per-chain endpoints with contiguous zero-based ordinals and uniform chain/contract bindings.
    pub endpoints: Vec<ChainRegisteredEndpoint>,
}

/// Private endpoint-indexed [`IChainPort`] dependency table enforcing exclusive post-admission invocation through [`super::call_chain`] (`XA-06`).
#[derive(Clone)]
pub struct ChainCallDeps {
    pub(super) endpoints_by_chain: BTreeMap<ChainIdentifier, Vec<ChainRegisteredEndpoint>>,
}

/// Two-arm boundary constructor return type for [`ChainCallDeps::try_new`].
pub type ChainCallDepsTryNewReturn = Result<ChainCallDeps, ChainCallDepsBuildError>;

/// Secret-free, uniquely owned boundary construction and identifier-admission error for [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChainCallDepsBuildError {
    /// Boundary text matched no canonical spelling in `domain` without retaining untrusted text.
    UnknownDomainSpelling {
        /// Closed identifier domain that refused the spelling.
        domain: ChainCallDomain,
    },
    /// Boundary `u8` wire tag was reserved `0_u8` or outside `domain`'s declared nonzero range.
    UnrecognizedWireTag {
        /// Closed identifier domain that refused `wire_code`.
        domain: ChainCallDomain,
        /// Rejected wire code.
        wire_code: u8,
    },
    /// Supplied endpoint ordinal met or exceeded [`MAX_CONFIGURED_ENDPOINTS_PER_CHAIN`].
    OrdinalExceedsCeiling {
        /// Out-of-bounds supplied ordinal.
        supplied_ordinal: u8,
        /// Inclusive maximum valid ordinal (`15_u8`).
        max_ordinal: u8,
    },
    /// Registered endpoint declaration's `access_scope()` admitted no post-admission `ChainOperation`.
    PreFoldOnlyAccessScopeRejected {
        /// Chain member of the rejected endpoint declaration.
        chain: ChainIdentifier,
        /// Endpoint ordinal of the rejected registration.
        endpoint_ordinal: ChainEndpointOrdinal,
    },
    /// [`ChainCallDeps::try_new`] received an empty endpoint list.
    EmptyEndpointTable,
    /// Endpoints registered for `chain` exceeded [`MAX_CONFIGURED_ENDPOINTS_PER_CHAIN`].
    ChainEndpointLimitExceeded {
        /// Chain member exceeding the configured endpoint ceiling.
        chain: ChainIdentifier,
        /// Actual supplied endpoint count for `chain`.
        actual_count: usize,
        /// Inclusive maximum endpoints per chain (`16_u8`).
        max_count: u8,
    },
    /// Endpoints for `chain` contained a gap or duplicate in zero-based ascending ordinal order (`0..count`).
    NonContiguousOrdinalSequence {
        /// Chain member with non-contiguous ordinals.
        chain: ChainIdentifier,
        /// Expected zero-based ascending ordinal.
        expected_ordinal: u8,
        /// Conflicting actual ordinal encountered.
        actual_ordinal: u8,
    },
    /// Multi-endpoint registration for `chain` disagreed with ordinal `0` in `caip2_chain_id`, `registry_contract`, or `adapter_registry_contract`.
    MismatchedEndpointChainBinding {
        /// Chain member with divergent endpoint bindings.
        chain: ChainIdentifier,
        /// First endpoint ordinal disagreeing with ordinal `0`.
        offending_ordinal: ChainEndpointOrdinal,
    },
}

/// Stage call parameters addressing a registered `(identifier, endpoint_ordinal)` alongside fold-admitted `plan_params` and `input_forms` (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainCallParams {
    /// Target chain member (`Base` or `ChainPq`).
    pub identifier: ChainIdentifier,
    /// Target zero-based endpoint ordinal within `identifier`'s configured pool.
    pub endpoint_ordinal: ChainEndpointOrdinal,
    /// Fold-admitted stage plan parameters.
    pub plan_params: ChainStagePlanParams,
    /// Closed operation input form descriptors checked ahead of byte decoding.
    pub input_forms: ChainInputForms,
}

/// Closed twelve-operation post-admission call input sum matching [`IChainPort`] (`LC-01`..`LC-13`, `FF-04`, `CD-04`, `LI-01`, `R10`, `BS20`, `BS36`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ChainCallInput<'a> {
    /// Latest monotonic settlement reference satisfying `target_tier` (`LC-04`).
    CurrentSettlementReference {
        /// Requested minimum settlement finality tier.
        target_tier: SettlementTierIdentifier,
    },
    /// Pricing-tier floor, `τ_soft` freshness, `Hard` destruction, and reorg inspection (`LC-04`).
    InspectReferenceTier {
        /// Previously observed settlement checkpoint being inspected.
        checkpoint: SettlementReference,
        /// Non-zero observation Unix timestamp in seconds.
        observed_now_unix_seconds: u64,
    },
    /// Single zero-gas `BS36` authorization attempt evaluation.
    EvaluateAuthorization {
        /// Consensus snapshot reference for authorization evaluation.
        reference: SettlementReference,
        /// Complete per-attempt authorization context (`BS36`).
        attempt_context: AttemptContext,
    },
    /// Bounded `1..=256` zero-gas `BS36` authorization batch evaluation.
    EvaluateAuthorizationBatch {
        /// Single-snapshot paginated batch evaluation request.
        batch_request: AuthorizationEvaluationBatchRequest,
    },
    /// State-locked deployment record, `LI-01` terms, pricing policy, and `BS20` locators read.
    ReadDeploymentAndLocators {
        /// Consensus snapshot reference for deployment lookup.
        reference: SettlementReference,
        /// Registry-assigned state-locked `DeploymentId` (`FF-04`).
        deployment_id: DeploymentId,
    },
    /// Asset authority, unbounded supply (`R10`), parameter sets, escrow, and append-only alias read.
    ReadAssetSupplyAndParameterSets {
        /// Consensus snapshot reference for asset lookup.
        reference: SettlementReference,
        /// Canonical asset root or printable-ASCII alias lookup selector.
        query: AssetLedgerQueryTarget,
    },
    /// Single-asset entitlement interval, `CAIP-19` payment locks, and delivery-only transitions read (`LC-02`, `LC-05`, `LC-10`, `LC-11`).
    ReadEntitlementTransitionsAndLocks {
        /// Consensus snapshot reference for entitlement lookup.
        reference: SettlementReference,
        /// Single-asset entitlement contract principal (`LC-02`).
        entitlement_contract: PrincipalId,
        /// Target entitlement identifier.
        entitlement_id: EntitlementId,
        /// Optional target interval filter.
        target_interval: Option<IntervalIndex>,
    },
    /// Bounded `0..=256` durable zero-authority grant-request batch read (`LC-06`, `LC-12`).
    ReadGrantRequestsBatch {
        /// Whether fulfilled/withdrawn closed grant requests are included alongside open requests.
        include_closed_requests: bool,
        /// Consensus snapshot reference for grant-request lookup.
        reference: SettlementReference,
        /// Target asset Merkle root.
        asset_root: MerkleRoot,
        /// Optional requester principal filter.
        requester_filter: Option<PrincipalId>,
        /// Zero-based pagination offset.
        page_offset: u32,
        /// Maximum page size (`1..=256`).
        max_page_items: u16,
    },
    /// Account device signers, Day-1 `ML-DSA-87` anchor, DID anchor, and PoP-verified recipient envelope keys read (`LC-01`, `LC-08`, `LC-13`).
    ReadAccountAndEnvelopeKeys {
        /// Optional compatibility-suite filter narrowing returned envelope keys.
        suite_filter: Option<CompatibilitySuiteId>,
        /// Consensus snapshot reference for account lookup.
        reference: SettlementReference,
        /// Target account principal.
        account_principal: PrincipalId,
    },
    /// `Base` receipt-event or `< 4 KiB` `Chain_PQ` `CT-JMT-512` state and `receipts_root_64B` event proof verification (`LC-06`, `LC-12`, `BS36`).
    VerifyStateAndEventProofs {
        /// Consensus snapshot reference whose header roots anchor proof verification.
        reference: SettlementReference,
        /// `Chain_PQ` `CT-JMT-512` state-slot proof queries (empty on `Base`).
        state_slot_queries: Vec<StateProofSlotQuery>,
        /// Indexed receipt-event log filter queries.
        event_log_queries: Vec<ReceiptEventFilterQuery>,
        /// Optional caller-supplied `< 4 KiB` `Chain_PQ` proof bundle.
        supplied_proof_bundle: Option<VerifiedChainProofBundle>,
    },
    /// Settled recipient-delivery encrypted credential envelope `E_n` archive recovery (`CD-04`, `LC-05`, `LC-06`, `LC-11`).
    RecoverArchiveEnvelope {
        /// Optional minimum settlement snapshot reference flooring archive recovery.
        minimum_reference: Option<SettlementReference>,
        /// Chain-aligned `(entitlement_contract, entitlement_id, interval_index)` lookup key.
        lookup_key: ArchiveEnvelopeLookupKey,
    },
    /// Non-consuming fee, `Chain_PQ` three-dimensional vector metering, and sponsorship-allowance estimation (`LC-05`, `LC-07`, `LC-10`, `LC-13`).
    EstimateFeeAndResources {
        /// Declared estimation target input form expected on `target`.
        input_form: ResourceEstimationInputForm,
        /// Whether the target settlement is priced (forbidding sponsorship evaluation when `true`).
        is_priced_settlement: bool,
        /// Consensus snapshot reference at which fees or resources are estimated.
        reference: SettlementReference,
        /// Borrow-capable target leaving any borrowed single-use wrapper unconsumed.
        target: ResourceEstimationTarget<'a>,
    },
}

/// Borrow-preserving invocation envelope distinguishing fresh post-admission reads from refused key-only resumption (`XA-06`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ChainInvocationEnvelope<'a> {
    /// Fresh post-admission read-only operation input boxed to bound enum stack delta.
    Fresh(Box<ChainCallInput<'a>>),
    /// Key-only resumption probe refused on read-only `chain-port` (`performs_irreversible_effect == false`).
    ResumeByKey,
}

/// Four-slot call payload pairing read-path observation context with [`ChainInvocationEnvelope`] (`XA-06`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ChainCallPayload<'a> {
    /// Read-path observation context carrying snapshot reference, timestamp, and optional correlation/fencing/fingerprint metadata.
    pub observation_context: ChainReadObservationContext,
    /// Fresh operation input or key-only resume probe.
    pub envelope: ChainInvocationEnvelope<'a>,
}

/// Closed twelve-operation post-admission output sum matching [`IChainPort`] (`LC-01`..`LC-13`, `FF-04`, `CD-04`, `LI-01`, `R10`, `BS20`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainCallOutput {
    /// Verified output of [`IChainPort::current_settlement_reference`].
    CurrentSettlementReference(CurrentSettlementReferenceOutput),
    /// Verified output of [`IChainPort::inspect_reference_tier`].
    InspectReferenceTier(InspectReferenceTierOutput),
    /// Verified output of [`IChainPort::evaluate_authorization`].
    EvaluateAuthorization(EvaluateAuthorizationOutput),
    /// Verified output of [`IChainPort::evaluate_authorization_batch`].
    EvaluateAuthorizationBatch(EvaluateAuthorizationBatchOutput),
    /// Verified output of [`IChainPort::read_deployment_and_locators`].
    ReadDeploymentAndLocators(ReadDeploymentAndLocatorsOutput),
    /// Verified output of [`IChainPort::read_asset_supply_and_parameter_sets`].
    ReadAssetSupplyAndParameterSets(ReadAssetSupplyAndParameterSetsOutput),
    /// Verified output of [`IChainPort::read_entitlement_transitions_and_locks`].
    ReadEntitlementTransitionsAndLocks(ReadEntitlementTransitionsAndLocksOutput),
    /// Verified output of [`IChainPort::read_grant_requests_batch`].
    ReadGrantRequestsBatch(ReadGrantRequestsBatchOutput),
    /// Verified output of [`IChainPort::read_account_and_envelope_keys`].
    ReadAccountAndEnvelopeKeys(ReadAccountAndEnvelopeKeysOutput),
    /// Verified output of [`IChainPort::verify_state_and_event_proofs`].
    VerifyStateAndEventProofs(VerifyStateAndEventProofsOutput),
    /// Verified output of [`IChainPort::recover_archive_envelope`].
    RecoverArchiveEnvelope(RecoverArchiveEnvelopeOutput),
    /// Verified output of [`IChainPort::estimate_fee_and_resources`].
    EstimateFeeAndResources(EstimateFeeAndResourcesOutput),
}

/// Direct two-arm return type of [`super::call_chain`] with zero per-function wrapper struct.
pub type ChainCallReturn = Result<ChainCallOutput, ChainError>;

/// Heap-allocated `Send` future returned by [`super::call_chain`].
pub type ChainCallFuture<'a> = Pin<Box<dyn Future<Output = ChainCallReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature implemented by [`super::call_chain`].
pub type CallChainFn =
    for<'a> fn(&'a ChainCallDeps, ChainCallParams, ChainCallPayload<'a>) -> ChainCallFuture<'a>;

/// Package-internal boxed error check return alias avoiding large-error stack frames across synchronous pre-dispatch and post-dispatch checks.
pub(super) type InternalCheckResult<T> = Result<T, Box<ChainError>>;
