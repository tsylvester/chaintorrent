//! Public constants, closed wire-coded identifiers, reference-selection and query types, and four-slot `read_quorum_view` signature types for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use clock_port::call::CallClockDeps;
use clock_port::declaration::{ClockIdentifier, ClockStagePlanParams};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, DeploymentId, EntitlementId, IntervalIndex, PrincipalId,
    SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::call::{ChainCallDeps, ChainEndpointOrdinal};
use crate::declaration::{ChainInputForms, ChainStagePlanParams};
use crate::ledger_views::{
    ArchiveEnvelopeLookupKey, AttemptContext, ChainIdentifier, ChainReadObservationContext,
    SettlementReference, VerifiedChainProofBundle,
};
use crate::port::{
    AssetLedgerQueryTarget, CurrentSettlementReferenceOutput, EvaluateAuthorizationBatchOutput,
    EvaluateAuthorizationOutput, InspectReferenceTierOutput, ReadAccountAndEnvelopeKeysOutput,
    ReadAssetSupplyAndParameterSetsOutput, ReadDeploymentAndLocatorsOutput,
    ReadEntitlementTransitionsAndLocksOutput, ReadGrantRequestsBatchOutput,
    ReceiptEventFilterQuery, RecoverArchiveEnvelopeOutput, StateProofSlotQuery,
    VerifyStateAndEventProofsOutput,
};

#[cfg(any(test, feature = "test-support"))]
pub(super) use super::interface_error::MockQueryOutputAndProofs;
pub(super) use super::interface_error::{
    BackwardClockRegressionDetail, BoxedSendFuture, BoxedSendFutureVec, ExtractedReorgReplacement,
    InternalQuorumResult, InvalidPqProofTargetSummary, LicenseWindowClampedExpiredDetail,
    QuorumViewError, QuorumViewValidationError, ValidateChainPqProofOutputReturn,
};
#[cfg(test)]
pub(super) use super::interface_error::{
    BuiltClockTestDeps, BuiltQuorumCallPair, BuiltQuorumTestDeps,
};

/// Fixed Unix second-to-millisecond scaling factor (`1_000_u64`) used exclusively with checked arithmetic so sub-second staleness overruns round upward to whole ceiling seconds (`XA-06`).
pub const MILLIS_PER_SECOND: u64 = 1_000_u64;

/// Fixed direct workspace `tracing` target emitting secret-free identifier and form-descriptor span and outcome telemetry (`XA-06`, `BS36`).
pub const CHAIN_QUORUM_VIEW_SPAN_TARGET: &str = "chaintorrent::chain_port::quorum_view";

/// Closed identifier naming every wire-coded closed-set domain in [`super`] for typed boundary refusals (`1_u8..=4_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-06, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: QuorumViewDomain maps all four variants to distinct lowercase snake-case spellings and ascending 1..=4 u8 wire codes and round-trips through boundary admissions.
/// // Arrange: QuorumViewDomain::ALL across Domain, ReferenceMode, QueryKind, and EndpointDisposition.
/// // Act: round-trip each variant through try_from_name and try_from_wire_code and collect wire_code() values.
/// // Assert: every variant round-trips identically and emits ascending nonzero wire codes [1, 2, 3, 4].
/// use chain_port::quorum_view::{QuorumViewDomain, QuorumViewValidationError};
///
/// // Arrange
/// let all = QuorumViewDomain::ALL;
///
/// // Act
/// let mut codes = Vec::new();
/// for variant in all {
///     let by_name = QuorumViewDomain::try_from_name(variant.name())?;
///     let by_code = QuorumViewDomain::try_from_wire_code(variant.wire_code())?;
///     assert_eq!(by_name, variant);
///     assert_eq!(by_code, variant);
///     codes.push(variant.wire_code());
/// }
///
/// // Assert
/// assert_eq!(codes, vec![1_u8, 2_u8, 3_u8, 4_u8]);
/// # Ok::<(), QuorumViewValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuorumViewDomain {
    /// Domain identifier set itself (`"quorum_view_domain"`, wire code `1_u8`).
    Domain,
    /// Reference-selection mode identifier set (`"quorum_reference_mode"`, wire code `2_u8`).
    ReferenceMode,
    /// Reference-pinned quorum query-kind identifier set (`"quorum_query_kind"`, wire code `3_u8`).
    QueryKind,
    /// Per-endpoint participation disposition identifier set (`"quorum_endpoint_disposition"`, wire code `4_u8`).
    EndpointDisposition,
}

/// Two-arm boundary admission return type for [`QuorumViewDomain`].
pub type QuorumViewDomainAdmissionReturn = Result<QuorumViewDomain, QuorumViewValidationError>;

/// Closed identifier distinguishing automatic multi-endpoint canonical head convergence from caller-pinned checkpoint evaluation (`1_u8..=2_u8`, `XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuorumReferenceMode {
    /// Automatic multi-endpoint canonical head discovery at a common ancestor height (`"discover_common_head"`, wire code `1_u8`).
    DiscoverCommonHead,
    /// Caller-pinned checkpoint evaluation at a specific [`SettlementReference`] (`"pinned_checkpoint"`, wire code `2_u8`).
    PinnedCheckpoint,
}

/// Two-arm boundary admission return type for [`QuorumReferenceMode`].
pub type QuorumReferenceModeAdmissionReturn =
    Result<QuorumReferenceMode, QuorumViewValidationError>;

/// Closed identifier naming all eleven reference-pinned read-only quorum queries aligned bijectively with post-admission [`crate::declaration::ChainOperation`] (`1_u8..=11_u8`, `XA-06`, `BS36`).
///
/// # Examples
///
/// ```
/// // Covers: XA-06, BS36, BRANCH-QUERY-AND-REFERENCE-PROJECTIONS
/// // Contract: QuorumQueryKind projects bijectively onto the eleven reference-pinned ChainOperation variants, refuses pre-fold ReadServiceDeclaration and EstimateFeeAndResources, and flags Chain_PQ proof companions strictly on state/authorization/archive views.
/// // Arrange: QuorumQueryKind::SingleAuthorization, QuorumQueryKind::SettlementHead, and ChainOperation::EstimateFeeAndResources.
/// // Act: convert SingleAuthorization to/from ChainOperation, attempt from_chain_operation on EstimateFeeAndResources, and inspect requires_chain_pq_proof_companion across Base and ChainPq.
/// // Assert: SingleAuthorization maps to EvaluateAuthorization, EstimateFeeAndResources returns DisallowedNonQuorumOperation, and only ChainPq state/authorization/archive views require a proof companion.
/// use chain_port::declaration::ChainOperation;
/// use chain_port::ledger_views::ChainIdentifier;
/// use chain_port::quorum_view::{QuorumQueryKind, QuorumViewValidationError};
///
/// // Arrange
/// let auth = QuorumQueryKind::SingleAuthorization;
/// let head = QuorumQueryKind::SettlementHead;
///
/// // Act
/// let op = auth.into_chain_operation();
/// let round_tripped = QuorumQueryKind::from_chain_operation(op)?;
/// let disallowed = QuorumQueryKind::from_chain_operation(ChainOperation::EstimateFeeAndResources);
///
/// // Assert
/// assert_eq!(op, ChainOperation::EvaluateAuthorization);
/// assert_eq!(round_tripped, auth);
/// assert_eq!(
///     disallowed,
///     Err(QuorumViewValidationError::DisallowedNonQuorumOperation {
///         operation: ChainOperation::EstimateFeeAndResources,
///     })
/// );
/// assert!(auth.requires_chain_pq_proof_companion(ChainIdentifier::ChainPq));
/// assert!(!auth.requires_chain_pq_proof_companion(ChainIdentifier::Base));
/// assert!(!head.requires_chain_pq_proof_companion(ChainIdentifier::ChainPq));
/// # Ok::<(), QuorumViewValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuorumQueryKind {
    /// Current canonical settlement head (`"current_settlement_reference"`, wire code `1_u8`).
    SettlementHead,
    /// Checkpoint settlement-tier and reorg inspection (`"inspect_reference_tier"`, wire code `2_u8`).
    ReferenceTierInspection,
    /// Single zero-gas `BS36` authorization attempt evaluation (`"evaluate_authorization"`, wire code `3_u8`).
    SingleAuthorization,
    /// Paginated zero-gas `BS36` authorization batch evaluation (`"evaluate_authorization_batch"`, wire code `4_u8`).
    AuthorizationBatch,
    /// Deployment record, terms, pricing, and swarm locators read (`"read_deployment_and_locators"`, wire code `5_u8`).
    DeploymentAndLocators,
    /// Asset supply, parameter sets, escrow, and alias read (`"read_asset_supply_and_parameter_sets"`, wire code `6_u8`).
    AssetSupplyAndParameterSets,
    /// Single-asset entitlement interval, payment locks, and transitions read (`"read_entitlement_transitions_and_locks"`, wire code `7_u8`).
    EntitlementTransitionsAndLocks,
    /// Paginated zero-authority durable grant-request batch read (`"read_grant_requests_batch"`, wire code `8_u8`).
    GrantRequestsBatch,
    /// Account device signers, `ML-DSA-87` anchor, DID anchor, and envelope keys read (`"read_account_and_envelope_keys"`, wire code `9_u8`).
    AccountAndEnvelopeKeys,
    /// State and receipt-event proof verification (`"verify_state_and_event_proofs"`, wire code `10_u8`).
    StateAndEventProofs,
    /// Settled recipient-delivery encrypted credential envelope archive recovery (`"recover_archive_envelope"`, wire code `11_u8`).
    ArchiveEnvelopeRecovery,
}

/// Two-arm boundary admission return type for [`QuorumQueryKind`].
pub type QuorumQueryKindAdmissionReturn = Result<QuorumQueryKind, QuorumViewValidationError>;

/// Closed identifier classifying each configured RPC endpoint's participation outcome during `2`-of-`3` quorum aggregation (`1_u8..=6_u8`, `XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuorumEndpointDisposition {
    /// Endpoint confirmed and returned identical canonical state at the agreed reference (`"agreed_at_reference"`, wire code `1_u8`).
    AgreedAtReference,
    /// Endpoint lagged behind the target reference or target finality tier and was treated as non-disagreeing (`"lagging_behind_reference"`, wire code `2_u8`).
    LaggingBehindReference,
    /// Endpoint failed with transport/pre-effect unavailability (`"transport_unreachable"`, wire code `3_u8`).
    TransportUnreachable,
    /// Endpoint reported that the candidate reference was superseded by a chain reorganization (`"superseded_by_reorg"`, wire code `4_u8`).
    SupersededByReorg,
    /// Endpoint failed `Chain_PQ` `CT-JMT-512` state or `receipts_root_64B` event-log proof verification against committed header roots (`"invalid_header_proof"`, wire code `5_u8`).
    InvalidHeaderProof,
    /// Endpoint returned conflicting state at the identical settlement reference (`"dissenting_view_at_reference"`, wire code `6_u8`).
    DissentingViewAtReference,
}

/// Two-arm boundary admission return type for [`QuorumEndpointDisposition`].
pub type QuorumEndpointDispositionAdmissionReturn =
    Result<QuorumEndpointDisposition, QuorumViewValidationError>;

/// Closed reference-selection strategy choosing either automatic multi-endpoint common-head convergence or a caller-pinned checkpoint (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuorumReferenceSelection {
    /// Discover the highest canonical [`SettlementReference`] reachable by at least `REQUIRED_QUORUM_AGREEMENT_COUNT` endpoints at `target_tier`.
    DiscoverCommonHead {
        /// Minimum settlement finality tier required for discovered candidate heads.
        target_tier: SettlementTierIdentifier,
    },
    /// Evaluate the quorum view against the caller-pinned [`SettlementReference`] (boxed to bound enum variant stack delta).
    PinnedCheckpoint {
        /// Caller-pinned canonical checkpoint reference.
        reference: Box<SettlementReference>,
    },
}

/// Companion `< 4 KiB` `Chain_PQ` `CT-JMT-512` state-proof and/or `receipts_root_64B` event-log proof query pairing state, authorization, and archive views with header-proof verification (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainPqProofCompanion {
    /// Fold-admitted stage plan parameters targeting `ChainOperation::VerifyStateAndEventProofs` on `Chain_PQ`.
    pub proof_plan_params: ChainStagePlanParams,
    /// Closed input form descriptors targeting `ChainOperation::VerifyStateAndEventProofs` on `Chain_PQ`.
    pub proof_input_forms: ChainInputForms,
    /// `CT-JMT-512` `ct_getProof` state-slot queries verified against `state_root_64b`.
    pub state_slot_queries: Vec<StateProofSlotQuery>,
    /// `receipts_root_64B` event-log filter queries verified against `receipts_root_64b`.
    pub event_log_queries: Vec<ReceiptEventFilterQuery>,
    /// Optional caller-supplied `< 4 KiB` `Chain_PQ` proof bundle checked against committed header roots.
    pub supplied_proof_bundle: Option<VerifiedChainProofBundle>,
}

/// Closed eleven-variant reference-pinned quorum read query bound to the discovered or pinned canonical [`SettlementReference`] during fan-out (`XA-06`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuorumReadQuery {
    /// Discover and confirm the canonical settlement head reference.
    SettlementHead,
    /// Inspect finality tier, `τ_soft` freshness, `Hard` destruction, and reorg status at the reference.
    ReferenceTierInspection,
    /// Evaluate one zero-gas `BS36` authorization attempt context at the reference.
    SingleAuthorization {
        /// Complete per-attempt `BS36` authorization context.
        attempt_context: AttemptContext,
    },
    /// Evaluate `1..=MAX_AUTHORIZATION_BATCH_PAGE_ITEMS` zero-gas `BS36` authorization contexts with integer-offset pagination.
    AuthorizationBatch {
        /// Uniform-chain per-attempt `BS36` authorization contexts.
        contexts: Vec<AttemptContext>,
        /// Zero-based pagination offset.
        page_offset: u32,
        /// Per-page evaluation ceiling (`1..=256`).
        max_page_items: u16,
    },
    /// Read deployment record, `LI-01` terms, pricing policy, and transport-independent swarm locators.
    DeploymentAndLocators {
        /// State-locked registry `DeploymentId`.
        deployment_id: DeploymentId,
    },
    /// Read asset authority, supply, parameter sets, escrow, and append-only aliases.
    AssetSupplyAndParameterSets {
        /// Canonical asset Merkle-root or alias-key selector.
        target: AssetLedgerQueryTarget,
    },
    /// Read single-asset entitlement interval, payment locks, and delivery-only transitions.
    EntitlementTransitionsAndLocks {
        /// Single-asset entitlement contract principal.
        entitlement_contract: PrincipalId,
        /// Target entitlement identifier.
        entitlement_id: EntitlementId,
        /// Optional interval filter.
        target_interval: Option<IntervalIndex>,
    },
    /// Read bounded zero-authority durable grant requests with zero-based integer-offset pagination.
    GrantRequestsBatch {
        /// Whether fulfilled, cancelled, or expired requests are included alongside open requests.
        include_closed_requests: bool,
        /// Target asset Merkle root.
        asset_root: MerkleRoot,
        /// Optional requester principal filter.
        requester_filter: Option<PrincipalId>,
        /// Zero-based pagination offset.
        page_offset: u32,
        /// Maximum page size (`1..=256`).
        max_page_items: u16,
    },
    /// Read account device signers, `ML-DSA-87` anchor, DID anchor, and PoP-verified recipient envelope keys.
    AccountAndEnvelopeKeys {
        /// Optional compatibility-suite filter narrowing returned envelope keys.
        suite_filter: Option<CompatibilitySuiteId>,
        /// Target account principal.
        account_principal: PrincipalId,
    },
    /// Verify `Base` receipt-event filters or `< 4 KiB` `Chain_PQ` `CT-JMT-512` state and `receipts_root_64B` event proofs.
    StateAndEventProofs {
        /// `CT-JMT-512` state-slot proof queries (empty on `Base`).
        state_slot_queries: Vec<StateProofSlotQuery>,
        /// Indexed receipt-event log filter queries.
        event_log_queries: Vec<ReceiptEventFilterQuery>,
        /// Optional caller-supplied `< 4 KiB` `Chain_PQ` proof bundle.
        supplied_proof_bundle: Option<VerifiedChainProofBundle>,
    },
    /// Recover a settled recipient-delivery encrypted credential envelope `E_n` from archive history.
    ArchiveEnvelopeRecovery {
        /// Chain-aligned `(entitlement_contract, entitlement_id, interval_index)` archive lookup key.
        lookup_key: ArchiveEnvelopeLookupKey,
    },
}

/// Closed eleven-variant verified quorum output aligned bijectively with [`QuorumQueryKind`] (`XA-06`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuorumVerifiedOutput {
    /// Verified canonical settlement head reference.
    SettlementHead(CurrentSettlementReferenceOutput),
    /// Verified checkpoint tier, `Hard` destruction, and reorg inspection output.
    ReferenceTierInspection(InspectReferenceTierOutput),
    /// Verified single zero-gas `BS36` authorization evaluation.
    SingleAuthorization(EvaluateAuthorizationOutput),
    /// Verified paginated zero-gas `BS36` authorization batch page.
    AuthorizationBatch(EvaluateAuthorizationBatchOutput),
    /// Verified deployment record, terms, pricing policy, and swarm locators.
    DeploymentAndLocators(ReadDeploymentAndLocatorsOutput),
    /// Verified asset supply, parameter sets, escrow, and alias state.
    AssetSupplyAndParameterSets(ReadAssetSupplyAndParameterSetsOutput),
    /// Verified single-asset entitlement interval, payment lock, and transitions.
    EntitlementTransitionsAndLocks(ReadEntitlementTransitionsAndLocksOutput),
    /// Verified paginated zero-authority grant-request batch page.
    GrantRequestsBatch(ReadGrantRequestsBatchOutput),
    /// Verified account signers, anchors, and PoP-verified envelope keys.
    AccountAndEnvelopeKeys(ReadAccountAndEnvelopeKeysOutput),
    /// Verified `Base` receipt-event or `Chain_PQ` `< 4 KiB` state/event proof outcome.
    StateAndEventProofs(VerifyStateAndEventProofsOutput),
    /// Verified recovered recipient-delivery archive `E_n` credential envelope.
    ArchiveEnvelopeRecovery(RecoverArchiveEnvelopeOutput),
}

/// Per-endpoint participation record capturing exact disposition and observed head height (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QuorumEndpointObservation {
    /// Zero-based configured endpoint ordinal (`0..configured_endpoint_count`).
    pub endpoint_ordinal: ChainEndpointOrdinal,
    /// Final disposition classified for `endpoint_ordinal`.
    pub disposition: QuorumEndpointDisposition,
    /// Canonical head block height reported by `endpoint_ordinal` when reachable during head discovery.
    pub observed_head_height: Option<u64>,
}

/// Verified `clock_port` `τ_soft` freshness evidence and `P15`-clamped view expiry deadline (`XA-06`, `BS36`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QuorumFreshnessEvidence {
    /// Canonical reference block timestamp scaled to Unix milliseconds (`block_timestamp_unix_seconds * 1_000`).
    pub anchor_unix_millis: u64,
    /// Wall-clock Unix timestamp in milliseconds sampled by `clock_port`.
    pub evaluated_unix_millis: u64,
    /// Monotonic timestamp in milliseconds sampled by `clock_port`.
    pub evaluated_monotonic_millis: u64,
    /// Non-regressing elapsed reference age in milliseconds (`evaluated_unix_millis - anchor_unix_millis`).
    pub observed_age_millis: u64,
    /// Ceiling-rounded elapsed reference age in whole seconds.
    pub observed_age_seconds: u64,
    /// Stricter effective `τ_soft` freshness window in seconds after clamping plan, clock, and view bounds.
    pub effective_tau_soft_seconds: u32,
    /// Stricter effective freshness window in milliseconds (`effective_tau_soft_seconds * 1_000`).
    pub effective_window_millis: u64,
    /// `P15`-clamped view expiration deadline in Unix milliseconds.
    pub view_expires_at_unix_millis: u64,
}

/// Collaborator table for [`super::read_quorum_view`] holding only the `ChainCallDeps` and `CallClockDeps` tables invoked across its branches (`XA-06`).
#[derive(Debug)]
pub struct ReadQuorumViewDeps {
    /// Private endpoint-indexed `IChainPort` dependency table from [`crate::call`].
    pub chain_deps: ChainCallDeps,
    /// Holder-scoped `IClockPort` dependency table from [`clock_port::call`].
    pub clock_deps: CallClockDeps,
}

/// Fold-admitted stage configuration parameters for [`super::read_quorum_view`] (`XA-06`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadQuorumViewParams {
    /// Target chain member (`Base` or `ChainPq`).
    pub chain_identifier: ChainIdentifier,
    /// Fold-admitted stage plan parameters for the primary quorum operation.
    pub plan_params: ChainStagePlanParams,
    /// Closed operation input form descriptors checked ahead of byte decoding.
    pub input_forms: ChainInputForms,
    /// Selected production clock member identifier from [`clock_port::declaration`].
    pub clock_identifier: ClockIdentifier,
    /// Fold-admitted clock stage plan parameters requiring `ClockRequestForm::FreshnessWindowCheck`.
    pub clock_plan_params: ClockStagePlanParams,
    /// Caller-declared `τ_soft` freshness ceiling in seconds (`1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`).
    pub tau_soft_seconds: u32,
}

/// Per-run invocation payload for [`super::read_quorum_view`] (`XA-06`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadQuorumViewPayload {
    /// Read-path observation context carrying a non-`SagaRun` [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`].
    pub observation_context: ChainReadObservationContext,
    /// Automatic common-head convergence or caller-pinned checkpoint selection.
    pub reference_selection: QuorumReferenceSelection,
    /// Reference-pinned quorum read query.
    pub query: QuorumReadQuery,
    /// Required `< 4 KiB` `Chain_PQ` header-proof companion on `Chain_PQ` state, authorization, and archive views (`None` otherwise).
    pub chain_pq_proof_companion: Option<ChainPqProofCompanion>,
}

/// Verified `2`-of-`3` quorum read outcome binding agreed reference, endpoint participation, `τ_soft` freshness evidence, optional `Chain_PQ` proof bundle, and verified ledger output (`XA-06`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadQuorumViewSuccessReturn {
    /// Verified target chain member (`Base` or `ChainPq`).
    pub chain_identifier: ChainIdentifier,
    /// Canonical `SettlementReference` agreed by at least `REQUIRED_QUORUM_AGREEMENT_COUNT` endpoints.
    pub agreed_reference: SettlementReference,
    /// Total configured independent RPC endpoints for `chain_identifier` (`>= 3`).
    pub configured_endpoint_count: u8,
    /// Count of reachable endpoints observed during quorum evaluation (`<= configured_endpoint_count`).
    pub reachable_endpoint_count: u8,
    /// Distinct `>= REQUIRED_QUORUM_AGREEMENT_COUNT` agreeing endpoint ordinals in canonical `BTreeSet` order.
    pub agreeing_ordinals: BTreeSet<ChainEndpointOrdinal>,
    /// Per-endpoint observations across all configured endpoints in strictly ascending ordinal order (`0..configured_endpoint_count`).
    pub endpoint_observations: Vec<QuorumEndpointObservation>,
    /// Verified `clock_port` `τ_soft` freshness evidence and `P15`-clamped view expiry deadline.
    pub freshness: QuorumFreshnessEvidence,
    /// Verified `< 4 KiB` `Chain_PQ` `CT-JMT-512` / `receipts_root_64B` proof bundle when `Chain_PQ` proofs apply (`None` otherwise).
    pub verified_chain_pq_proofs: Option<VerifiedChainProofBundle>,
    /// Verified quorum ledger output matching the requested query.
    pub verified_output: QuorumVerifiedOutput,
}

/// Direct two-arm return type of [`super::read_quorum_view`].
pub type ReadQuorumViewReturn = Result<ReadQuorumViewSuccessReturn, QuorumViewError>;

/// Heap-allocated `Send` future returned by [`super::read_quorum_view`].
pub type ReadQuorumViewFuture<'a> = Pin<Box<dyn Future<Output = ReadQuorumViewReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature implemented by [`super::read_quorum_view`].
pub type ReadQuorumViewFn = for<'a> fn(
    &'a ReadQuorumViewDeps,
    ReadQuorumViewParams,
    ReadQuorumViewPayload,
) -> ReadQuorumViewFuture<'a>;
