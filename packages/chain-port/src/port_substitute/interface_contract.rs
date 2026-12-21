//! Reusable four-slot [`super::run_chain_port_contract`] signature types, metadata-only [`ChainPortContractDeps`], [`ChainPortContractSummary`], and secret-free [`ChainPortContractFailure`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use protocol_products::deployment_identity::{
    CompatibilitySuiteId, DeploymentId, EntitlementId, IntervalIndex, PrincipalId,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{ClaimVoucherProduct, SignedIntentProduct};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::acceptance::ChainCompositionRefusal;
use crate::call::ChainCallDepsBuildError;
use crate::declaration::ChainOperation;
use crate::error::ChainDisposition;
use crate::ledger_views::{
    ArchiveEnvelopeLookupKey, AttemptContext, AuthorizationEvaluationBatchRequest, ChainIdentifier,
    ChainReadObservationContext, SettlementReference, VerifiedChainProofBundle,
};
use crate::port::{
    AssetLedgerQueryTarget, IChainPort, ReadServiceDeclarationParams,
    ReadServiceDeclarationPayload, ReceiptEventFilterQuery, StateProofSlotQuery,
};

use super::interface::{ChainPortScenarioSlot, ChainPortVerificationProfile};

pub(super) type InternalContractStepReturn = Result<(), ChainPortContractFailure>;

/// Collaborator struct for [`super::run_chain_port_contract`] typed strictly by `Arc<dyn IChainPort>` with zero concrete or substitute types (`XA-06`).
#[derive(Clone)]
pub struct ChainPortContractDeps {
    /// Healthy active `IChainPort` handle exercised across pre-fold discovery and all twelve post-admission operations.
    pub active_port: Arc<dyn IChainPort>,
    /// Scenario-keyed `IChainPort` handles exercising pre-fold refusals, transport faults, least-authority scope, `EC-08` lifecycle, and `XA-06` quorum edge cases.
    pub scenario_ports: BTreeMap<ChainPortScenarioSlot, Arc<dyn IChainPort>>,
}

/// Verification target chain, profile, and required scenario set for [`super::run_chain_port_contract`] (`XA-06`, `EC-08`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPortContractParams {
    /// Expected chain member (`Base` or `ChainPq`) verified across the contract run.
    pub expected_chain: ChainIdentifier,
    /// Profile selecting full-matrix vs caller-scoped live-service scenario verification.
    pub verification_profile: ChainPortVerificationProfile,
    /// Scenario slots required under `LiveServiceSubset` (ignored in favor of `ChainPortScenarioSlot::ALL` under `DeterministicFullMatrix`).
    pub required_scenarios: BTreeSet<ChainPortScenarioSlot>,
}

/// Chain-matched pre-fold, post-admission, single-use borrow, `EC-08`, and `XA-06` probe fixtures consumed by [`super::run_chain_port_contract`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ChainPortContractPayload {
    /// Pre-fold `read_service_declaration` parameters matched to `expected_chain`.
    pub pre_fold_params: ReadServiceDeclarationParams,
    /// Pre-fold `read_service_declaration` payload matched to `expected_chain`.
    pub pre_fold_payload: ReadServiceDeclarationPayload,
    /// Post-admission read observation context.
    pub observation_context: ChainReadObservationContext,
    /// Active canonical settlement reference used for the twelve post-admission read operations.
    pub active_reference: SettlementReference,
    /// Monotonic Unix timestamp in seconds for tier-freshness inspection.
    pub observed_now_unix_seconds: u64,
    /// Target minimum settlement tier queried via `CurrentSettlementReference`.
    pub target_tier: SettlementTierIdentifier,
    /// Single-attempt authorization context evaluated at `active_reference`.
    pub attempt_context: AttemptContext,
    /// Paginated batch authorization request evaluated at `active_reference`.
    pub batch_request: AuthorizationEvaluationBatchRequest,
    /// State-locked `DeploymentId` queried via `ReadDeploymentAndLocators`.
    pub deployment_id: DeploymentId,
    /// Asset root or alias query evaluated via `ReadAssetSupplyAndParameterSets`.
    pub asset_query: AssetLedgerQueryTarget,
    /// Single-asset entitlement contract queried via `ReadEntitlementTransitionsAndLocks`.
    pub entitlement_contract: PrincipalId,
    /// Entitlement identifier queried via `ReadEntitlementTransitionsAndLocks`.
    pub entitlement_id: EntitlementId,
    /// Optional interval index filter for `ReadEntitlementTransitionsAndLocks`.
    pub target_interval: Option<IntervalIndex>,
    /// Target asset root queried via `ReadGrantRequestsBatch`.
    pub grant_asset_root: MerkleRoot,
    /// Optional requester principal filter for `ReadGrantRequestsBatch`.
    pub grant_requester_filter: Option<PrincipalId>,
    /// Whether closed grant requests are included in `ReadGrantRequestsBatch`.
    pub grant_include_closed: bool,
    /// Zero-based pagination offset for `ReadGrantRequestsBatch`.
    pub grant_page_offset: u32,
    /// Maximum items per page for `ReadGrantRequestsBatch` (`1..=256`).
    pub grant_max_page_items: u16,
    /// Account principal queried via `ReadAccountAndEnvelopeKeys`.
    pub account_principal: PrincipalId,
    /// Optional compatibility-suite filter for `ReadAccountAndEnvelopeKeys`.
    pub account_suite_filter: Option<CompatibilitySuiteId>,
    /// `CT-JMT-512` state-slot proof queries (`ChainPq`; empty on `Base`).
    pub proof_state_slot_queries: Vec<StateProofSlotQuery>,
    /// Indexed receipt-event log filter queries.
    pub proof_event_log_queries: Vec<ReceiptEventFilterQuery>,
    /// Optional supplied `< 4 KiB` `ChainPq` proof bundle (`None` on `Base`).
    pub proof_supplied_bundle: Option<VerifiedChainProofBundle>,
    /// Optional minimum reference floor for `RecoverArchiveEnvelope`.
    pub archive_minimum_reference: Option<SettlementReference>,
    /// Chain-aligned archive `E_n` lookup key.
    pub archive_lookup_key: ArchiveEnvelopeLookupKey,
    /// Whether `EstimateFeeAndResources` targets a priced settlement.
    pub estimate_is_priced_settlement: bool,
    /// Move-only `SignedIntentProduct` borrowed by shared reference and re-decoded afterward to verify unconsumed custody.
    pub estimate_signed_intent: SignedIntentProduct,
    /// Move-only `ClaimVoucherProduct` borrowed by shared reference and re-decoded afterward to verify unconsumed custody.
    pub estimate_claim_voucher: ClaimVoucherProduct,
    /// Disallowed contract principal used to verify `NarrowedHolderScope` least-authority rejection.
    pub narrowed_scope_rejected_contract: PrincipalId,
    /// `Included`-tier reference for `IncludedTierPending`.
    pub included_tier_reference: SettlementReference,
    /// `Included`-tier attempt context expecting `PendingSettlement`.
    pub included_tier_attempt: AttemptContext,
    /// `Soft`-tier reference for `SoftTierTransferStop` (`EC-08`).
    pub soft_tier_transfer_reference: SettlementReference,
    /// `Soft`-tier attempt context expecting pre-`Hard` denial without `Hard` destruction (`EC-08`).
    pub soft_tier_transfer_attempt: AttemptContext,
    /// `Hard`-tier reference for `HardTierTransferDestroy` (`EC-08`).
    pub hard_tier_transfer_reference: SettlementReference,
    /// `Hard`-tier attempt context expecting finalized denial and `hard_destruction_reference` (`EC-08`).
    pub hard_tier_transfer_attempt: AttemptContext,
    /// `Settled`-tier reference verifying monotonic `Included -> Soft -> Hard -> Settled` progression.
    pub settled_tier_reference: SettlementReference,
    /// Superseded pre-`Hard` checkpoint verified under `PreHardReorgSupersession` (`EC-08`, `XA-06`).
    pub pre_hard_reorg_checkpoint: SettlementReference,
    /// Attempt context bound to a revoked device signer expecting `HandshakeKeyNotAdmitted` (`EC-08`).
    pub revoked_device_attempt: AttemptContext,
    /// Stale checkpoint exceeding `τ_soft` verified under `StaleBeyondTauSoftNode` (`XA-06`).
    pub stale_checkpoint: SettlementReference,
    /// Observation Unix timestamp in seconds making `stale_checkpoint` strictly older than `τ_soft`.
    pub stale_observed_now_unix_seconds: u64,
    /// Settlement reference probed under `DivergentOrInvalidProofNode` (`XA-06`).
    pub divergent_reference: SettlementReference,
    /// Attempt context whose evaluation diverges from canonical `active_port` at `divergent_reference` (`XA-06`).
    pub divergent_attempt: AttemptContext,
    /// State-slot queries probing `< 4 KiB` `Chain_PQ` proof corruption under `DivergentOrInvalidProofNode` (`XA-06`).
    pub divergent_proof_state_slot_queries: Vec<StateProofSlotQuery>,
    /// Event-log queries probing proof verification under `DivergentOrInvalidProofNode` (`XA-06`).
    pub divergent_proof_event_log_queries: Vec<ReceiptEventFilterQuery>,
}

/// Verified check counts returned upon successful completion of [`super::run_chain_port_contract`] (`XA-06`, `EC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPortContractSummary {
    /// Verified chain member (`Base` or `ChainPq`).
    pub chain_identifier: ChainIdentifier,
    /// Count of verified pre-fold declaration checks.
    pub pre_fold_checks_verified: usize,
    /// Count of verified post-admission `IChainPort` + `call_chain` operations.
    pub post_admission_operations_verified: usize,
    /// Count of verified `ChainPortScenarioSlot` ports.
    pub scenario_slots_verified: usize,
    /// Count of verified idempotent read replays.
    pub idempotent_replays_verified: usize,
}

/// Secret-free diagnostic failure (`< 128` B, `Send + Sync + 'static`, zero `Arc`/`Rc` or secrets) returned by [`super::run_chain_port_contract`] (`XA-06`, `EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainPortContractFailure {
    /// A scenario slot required by `verification_profile` / `required_scenarios` was absent from `deps.scenario_ports`.
    MissingScenarioPort {
        /// Missing required scenario slot.
        slot: ChainPortScenarioSlot,
    },
    /// Pre-fold `read_service_declaration` returned an unexpected Ok/Err outcome or chain mismatch.
    PreFoldDeclarationUnexpectedOutcome {
        /// `None` for `deps.active_port`, or `Some(slot)` for a scenario port.
        slot: Option<ChainPortScenarioSlot>,
    },
    /// Wiring `deps.active_port` into `ChainRegisteredEndpoint` and `ChainCallDeps` failed.
    CallDepsWiringRejected {
        /// Underlying `chain-port/call` dependency-wiring build error.
        source: ChainCallDepsBuildError,
    },
    /// Pre-decode `accept_chain` refused the declaration or operation input forms.
    AcceptanceCheckFailed {
        /// Operation whose acceptance check failed.
        operation: ChainOperation,
        /// Boxed underlying `ChainCompositionRefusal` (bounding enum size strictly below `128` B).
        source: Box<ChainCompositionRefusal>,
    },
    /// A post-admission operation failed on `deps.active_port` or `call_chain`.
    PostAdmissionOperationFailed {
        /// Failing post-admission operation.
        operation: ChainOperation,
        /// Surfaced `ChainDisposition`.
        disposition: ChainDisposition,
    },
    /// Repeating a read-only operation produced a differing output.
    IdempotentReadReplayDrift {
        /// Operation whose repeated read drifted.
        operation: ChainOperation,
    },
    /// Re-decoding a borrowed `SignedIntentProduct` or `ClaimVoucherProduct` after `EstimateFeeAndResources` failed.
    BorrowedSingleUseCustodyCorrupted {
        /// Operation (`EstimateFeeAndResources`) where borrowed custody broke.
        operation: ChainOperation,
    },
    /// A configured scenario port failed to satisfy its expected `XA-06` or `EC-08` contract outcome.
    ScenarioExpectationViolated {
        /// Scenario slot whose expectation failed.
        slot: ChainPortScenarioSlot,
        /// Operation that observed the unexpected outcome.
        operation: ChainOperation,
    },
    /// Checked summary counter addition overflowed `usize`.
    CounterOverflow,
}

/// Direct two-arm return type of [`super::run_chain_port_contract`] with zero per-function return wrapper structs.
pub type ChainPortContractReturn = Result<ChainPortContractSummary, ChainPortContractFailure>;

/// Heap-allocated `Send` future type returned by [`super::run_chain_port_contract`].
pub type ChainPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = ChainPortContractReturn> + Send + 'a>>;

/// Four-slot standalone function-pointer signature implemented by [`super::run_chain_port_contract`] and [`super::mock_run_chain_port_contract`].
pub type RunChainPortContractFn = for<'a> fn(
    &'a ChainPortContractDeps,
    ChainPortContractParams,
    ChainPortContractPayload,
) -> ChainPortContractFuture<'a>;
