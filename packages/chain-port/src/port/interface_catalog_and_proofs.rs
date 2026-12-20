//! Deployment, locator, asset-supply, entitlement-transition, grant-request, account-key, proof-verification, archive-recovery, and borrow-capable resource-estimation boundary types for [`super`].

use protocol_products::delivery_statements::{DeliveryProofProduct, DeliveryStatementProduct};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, DeploymentId, EntitlementId, IntervalIndex,
    PrincipalId,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ClaimVoucherProduct, IntentActionKind, IntentNonce, SignedIntentProduct,
};
use protocol_products::merkle_commitment::{MerkleRoot, MerkleRootProduct};

use crate::declaration::{ChainStagePlanParams, ResourceEstimationInputForm};
use crate::ledger_views::{
    ArchiveEnvelopeLookupKey, AssetLedgerStateView, BaseSettlementReference, ChainAccountStateView,
    ChainReadObservationContext, ChainResourceEstimate, DeploymentLedgerRecordView,
    EntitlementIntervalStateView, EntitlementTransitionRecordView, GrantRequestBatchPageView,
    PaymentLockStateView, RecoveredArchiveEnvelope, SettlementReference, VerifiedChainProofBundle,
};

/// Parameter struct for [`super::IChainPort::read_deployment_and_locators`] (`LC-01`, `LC-03`, `LC-09`, `FF-04`, `LI-01`, `BS20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadDeploymentAndLocatorsParams {
    /// Fold-admitted stage plan parameters for `ReadDeploymentAndLocators`.
    pub plan_params: ChainStagePlanParams,
}

/// Payload struct for [`super::IChainPort::read_deployment_and_locators`] (`LC-01`, `LC-03`, `LC-09`, `FF-04`, `LI-01`, `BS20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadDeploymentAndLocatorsPayload {
    /// Read-path observation context carrying snapshot, timestamp, and optional correlation/fencing/fingerprint tags.
    pub observation_context: ChainReadObservationContext,
    /// Consensus snapshot reference at which the deployment record is read.
    pub reference: SettlementReference,
    /// Registry-assigned state-locked `DeploymentId` (`FF-04`).
    pub deployment_id: DeploymentId,
}

/// Output struct for [`super::IChainPort::read_deployment_and_locators`] (`LC-01`, `LC-03`, `LC-09`, `FF-04`, `LI-01`, `BS20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadDeploymentAndLocatorsOutput {
    /// Read-only deployment record binding hash card, `LI-01` terms, pricing policy, and magnet-sufficient locators.
    pub deployment: DeploymentLedgerRecordView,
}

/// Closed selector targeting an asset ledger lookup either by [`MerkleRoot`] or by opaque registry alias key (`LC-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssetLedgerQueryTarget {
    /// Direct lookup by canonical `asset_root` with optional receipt-checked [`MerkleRootProduct`].
    AssetRoot {
        /// Canonical asset Merkle root.
        asset_root: MerkleRoot,
        /// Optional receipt-checked Merkle root product wrapper.
        root_product: Option<MerkleRootProduct>,
    },
    /// Lookup by append-only printable-ASCII namespace and opaque version key (`LC-01`).
    AliasKey {
        /// Printable-ASCII registry namespace (`1..=128` bytes).
        namespace: String,
        /// Uninterpreted opaque version key (`1..=256` bytes).
        opaque_version_key: Vec<u8>,
    },
}

/// Parameter struct for [`super::IChainPort::read_asset_supply_and_parameter_sets`] (`LC-01`, `LC-03`, `LC-07`, `LC-08`, `LC-09`, `FF-04`, `R10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadAssetSupplyAndParameterSetsParams {
    /// Fold-admitted stage plan parameters for `ReadAssetSupplyAndParameterSets`.
    pub plan_params: ChainStagePlanParams,
}

/// Payload struct for [`super::IChainPort::read_asset_supply_and_parameter_sets`] (`LC-01`, `LC-03`, `LC-07`, `LC-08`, `LC-09`, `FF-04`, `R10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadAssetSupplyAndParameterSetsPayload {
    /// Read-path observation context carrying snapshot, timestamp, and optional correlation/fencing/fingerprint tags.
    pub observation_context: ChainReadObservationContext,
    /// Consensus snapshot reference at which asset state is read.
    pub reference: SettlementReference,
    /// Asset lookup selector by canonical root or append-only alias key.
    pub query: AssetLedgerQueryTarget,
}

/// Output struct for [`super::IChainPort::read_asset_supply_and_parameter_sets`] (`LC-01`, `LC-03`, `LC-07`, `LC-08`, `LC-09`, `FF-04`, `R10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadAssetSupplyAndParameterSetsOutput {
    /// Snapshot of alias bindings, escrow/claim posture, unbounded supply, and live/retired parameter sets.
    pub asset_state: AssetLedgerStateView,
    /// State-locked `DeploymentId`s registered for this asset (`FF-04`).
    pub registered_deployments: Vec<DeploymentId>,
}

/// Parameter struct for [`super::IChainPort::read_entitlement_transitions_and_locks`] (`LC-01`, `LC-02`, `LC-05`, `LC-10`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadEntitlementTransitionsAndLocksParams {
    /// Fold-admitted stage plan parameters for `ReadEntitlementTransitionsAndLocks`.
    pub plan_params: ChainStagePlanParams,
}

/// Payload struct for [`super::IChainPort::read_entitlement_transitions_and_locks`] (`LC-01`, `LC-02`, `LC-05`, `LC-10`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadEntitlementTransitionsAndLocksPayload {
    /// Read-path observation context carrying snapshot, timestamp, and optional correlation/fencing/fingerprint tags.
    pub observation_context: ChainReadObservationContext,
    /// Consensus snapshot reference at which entitlement state is read.
    pub reference: SettlementReference,
    /// Single-asset entitlement contract principal (`LC-02`).
    pub entitlement_contract: PrincipalId,
    /// Entitlement identifier bound to `entitlement_contract`.
    pub entitlement_id: EntitlementId,
    /// Optional target interval filter.
    pub target_interval: Option<IntervalIndex>,
}

/// Output struct for [`super::IChainPort::read_entitlement_transitions_and_locks`] (`LC-01`, `LC-02`, `LC-05`, `LC-10`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadEntitlementTransitionsAndLocksOutput {
    /// Single-asset bearer interval state with non-zero `recorded_envelope_digest` (`LC-02`, `LC-11`).
    pub interval_state: EntitlementIntervalStateView,
    /// Active or latest `CAIP-19` payment lock state (`LC-05`, `LC-09`, `LC-10`).
    pub active_or_latest_lock: Option<PaymentLockStateView>,
    /// Delivery-only reentrancy-guarded transition records (`LC-05`, `LC-11`).
    pub transitions: Vec<EntitlementTransitionRecordView>,
}

/// Parameter struct for [`super::IChainPort::read_grant_requests_batch`] (`LC-06`, `LC-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadGrantRequestsBatchParams {
    /// Fold-admitted stage plan parameters for `ReadGrantRequestsBatch`.
    pub plan_params: ChainStagePlanParams,
    /// Whether closed (fulfilled, cancelled, or expired) grant requests are included alongside open requests.
    pub include_closed_requests: bool,
}

/// Payload struct for [`super::IChainPort::read_grant_requests_batch`] (`LC-06`, `LC-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadGrantRequestsBatchPayload {
    /// Read-path observation context carrying snapshot, timestamp, and optional correlation/fencing/fingerprint tags.
    pub observation_context: ChainReadObservationContext,
    /// Consensus snapshot reference at which grant requests are read.
    pub reference: SettlementReference,
    /// Target asset Merkle root (`LC-12`).
    pub asset_root: MerkleRoot,
    /// Optional requester principal filter.
    pub requester_filter: Option<PrincipalId>,
    /// Zero-based pagination offset.
    pub page_offset: u32,
    /// Maximum grant-request records requested on this page (`1..=256`).
    pub max_page_items: u16,
}

/// Output struct for [`super::IChainPort::read_grant_requests_batch`] (`LC-06`, `LC-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadGrantRequestsBatchOutput {
    /// Paginated durable grant-request page conferring zero decryption authority (`LC-12`).
    pub page: GrantRequestBatchPageView,
}

/// Parameter struct for [`super::IChainPort::read_account_and_envelope_keys`] (`LC-01`, `LC-08`, `LC-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadAccountAndEnvelopeKeysParams {
    /// Fold-admitted stage plan parameters for `ReadAccountAndEnvelopeKeys`.
    pub plan_params: ChainStagePlanParams,
    /// Optional compatibility-suite filter narrowing returned registered envelope keys.
    pub suite_filter: Option<CompatibilitySuiteId>,
}

/// Payload struct for [`super::IChainPort::read_account_and_envelope_keys`] (`LC-01`, `LC-08`, `LC-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadAccountAndEnvelopeKeysPayload {
    /// Read-path observation context carrying snapshot, timestamp, and optional correlation/fencing/fingerprint tags.
    pub observation_context: ChainReadObservationContext,
    /// Consensus snapshot reference at which account state is read.
    pub reference: SettlementReference,
    /// Target account principal (`20`-byte `Base` or `64`-byte `Chain_PQ`).
    pub account_principal: PrincipalId,
}

/// Output struct for [`super::IChainPort::read_account_and_envelope_keys`] (`LC-01`, `LC-08`, `LC-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadAccountAndEnvelopeKeysOutput {
    /// Validated device-signer registry, Day-1 `ML-DSA-87` anchor, DID anchor, and PoP-verified recipient envelope keys.
    pub account_state: ChainAccountStateView,
}

/// Supporting state-slot proof query for [`super::IChainPort::verify_state_and_event_proofs`] (`LC-06`, `LC-12`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StateProofSlotQuery {
    /// Target account or contract principal whose storage slot is queried.
    pub account_principal: PrincipalId,
    /// `64`-byte `CT-JMT-512` storage slot key.
    pub storage_slot_key_64b: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Supporting receipt-event filter query for [`super::IChainPort::verify_state_and_event_proofs`] (`LC-06`, `LC-12`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReceiptEventFilterQuery {
    /// Emitting contract principal (`20`-byte `Base` or `64`-byte `Chain_PQ`).
    pub emitting_contract: PrincipalId,
    /// `1..=MAX_RECEIPT_EVENT_TOPICS` `64`-byte indexed event topics (`32`-byte EVM topics zero-padded on `Base`).
    pub topic_filters: Vec<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Closed chain-aligned proof-verification outcome returned by [`super::IChainPort::verify_state_and_event_proofs`] (`LC-06`, `LC-12`, `BS36`).
///
/// # Examples
///
/// ```
/// // Covers: LC-06, LC-12, BS36, BRANCH-PROOF-OUTCOME-BASE-RECEIPT-EVENTS, BRANCH-PROOF-OUTCOME-CHAIN-PQ-BUNDLE
/// // Contract: ChainProofVerificationOutcome projects ChainIdentifier, SettlementReference, and Option<&VerifiedChainProofBundle> cleanly across BaseReceiptEvents and ChainPqBundle with zero wildcard arms.
/// // Arrange: a Base BaseSettlementReference with matched_event_count 3 and a Chain_PQ VerifiedChainProofBundle constructed via production try_new constructors.
/// // Act: construct ChainProofVerificationOutcome::BaseReceiptEvents and ChainProofVerificationOutcome::ChainPqBundle and call chain_identifier(), settlement_reference(), and chain_pq_bundle().
/// // Assert: BaseReceiptEvents projects (ChainIdentifier::Base, widened Base SettlementReference, None), and ChainPqBundle projects (ChainIdentifier::ChainPq, bundle.settlement_reference(), Some(&bundle)).
/// use chain_port::ledger_views::{
///     ChainIdentifier, ChainLedgerViewError, ChainPqMultiRootHeaderParams, CtJmtStateProofPacket,
///     CtJmtStateProofPacketConstructorParams, SettlementHeaderRoots,
///     SettlementHeaderRootsConstructorParams, SettlementReference,
///     SettlementReferenceChainNarrowing, SettlementReferenceConstructorParams,
///     VerifiedChainProofBundle, VerifiedChainProofBundleConstructorParams,
/// };
/// use chain_port::port::ChainProofVerificationOutcome;
/// use protocol_products::deployment_identity::{
///     PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
///     ProtocolBytes64PrincipalView, SettlementTierIdentifier,
/// };
///
/// // Arrange
/// let base_roots = SettlementHeaderRoots::try_new(
///     SettlementHeaderRootsConstructorParams::BaseEvm {
///         block_hash: [0x11_u8; 32],
///         state_root: [0x22_u8; 32],
///     },
/// )?;
/// let base_settlement_ref = SettlementReference::try_new(SettlementReferenceConstructorParams {
///     chain_identifier: ChainIdentifier::Base,
///     chain_id_number: 8_453,
///     block_height: 120,
///     settlement_tier: SettlementTierIdentifier::Soft,
///     block_timestamp_unix_seconds: 1_700_000_000,
///     header_roots: base_roots,
/// })?;
/// let base_ref = match base_settlement_ref.into_chain_narrowing() {
///     SettlementReferenceChainNarrowing::Base(narrowed) => narrowed,
///     SettlementReferenceChainNarrowing::ChainPq(_) => {
///         return Err(ChainLedgerViewError::ZeroChainIdNumber);
///     }
/// };
/// let pq_roots = SettlementHeaderRoots::try_new(
///     SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
///         ChainPqMultiRootHeaderParams {
///             block_hash: [0x11_u8; 64],
///             state_root_64b: [0x12_u8; 64],
///             ancestry_mmr_root_64b: [0x13_u8; 64],
///             receipts_root_64b: [0x14_u8; 64],
///             tx_envelope_root_64b: [0x15_u8; 64],
///             witness_root_64b: [0x16_u8; 64],
///             validators_hash_64b: [0x17_u8; 64],
///             next_validators_hash_64b: [0x18_u8; 64],
///         },
///     )),
/// )?;
/// let pq_ref = SettlementReference::try_new(SettlementReferenceConstructorParams {
///     chain_identifier: ChainIdentifier::ChainPq,
///     chain_id_number: 9_001,
///     block_height: 240,
///     settlement_tier: SettlementTierIdentifier::Hard,
///     block_timestamp_unix_seconds: 1_700_000_120,
///     header_roots: pq_roots,
/// })?;
/// let target_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x55_u8; 64],
///     }),
/// })
/// .map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let state_packet = CtJmtStateProofPacket::try_new(CtJmtStateProofPacketConstructorParams {
///     settlement_reference: pq_ref,
///     target_principal_64b: target_principal,
///     slot_key_64b: [0x66_u8; 64],
///     is_inclusion: true,
///     proved_leaf_value_64b: Some([0x77_u8; 64]),
///     ancestry_mmr_peak_bytes: vec![0xAA_u8; 64],
///     jmt_proof_bytes: vec![0xBB_u8; 128],
/// })?;
/// let pq_bundle = VerifiedChainProofBundle::try_new(VerifiedChainProofBundleConstructorParams {
///     settlement_reference: pq_ref,
///     state_proofs: vec![state_packet],
///     event_proofs: Vec::new(),
/// })?;
/// let base_outcome = ChainProofVerificationOutcome::BaseReceiptEvents {
///     settlement_reference: base_ref,
///     matched_event_count: 3,
/// };
/// let pq_outcome = ChainProofVerificationOutcome::ChainPqBundle(pq_bundle.clone());
///
/// // Act
/// let base_chain = base_outcome.chain_identifier();
/// let base_settlement = base_outcome.settlement_reference();
/// let base_bundle = base_outcome.chain_pq_bundle();
/// let pq_chain = pq_outcome.chain_identifier();
/// let pq_settlement = pq_outcome.settlement_reference();
/// let pq_bundle_ref = pq_outcome.chain_pq_bundle();
///
/// // Assert
/// assert_eq!(base_chain, ChainIdentifier::Base);
/// assert_eq!(base_settlement, base_ref.into_settlement_reference());
/// assert_eq!(base_bundle, None);
/// assert_eq!(pq_chain, ChainIdentifier::ChainPq);
/// assert_eq!(pq_settlement, *pq_bundle.settlement_reference());
/// assert_eq!(pq_bundle_ref, Some(&pq_bundle));
/// # Ok::<(), ChainLedgerViewError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ChainProofVerificationOutcome {
    /// `ChainIdentifier::Base` receipt-event filter verification outcome where `CT-JMT-512` proofs do not apply.
    BaseReceiptEvents {
        /// Narrowed `Base` settlement reference verified against the filtered events.
        settlement_reference: BaseSettlementReference,
        /// Count of verified matching `Base` receipt events.
        matched_event_count: u32,
    },
    /// `ChainIdentifier::ChainPq` verified `< 4 KiB` `CT-JMT-512` state and `receipts_root_64B` event-log proof bundle.
    ChainPqBundle(VerifiedChainProofBundle),
}

/// Parameter struct for [`super::IChainPort::verify_state_and_event_proofs`] (`LC-06`, `LC-12`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifyStateAndEventProofsParams {
    /// Fold-admitted stage plan parameters for `VerifyStateAndEventProofs`.
    pub plan_params: ChainStagePlanParams,
}

/// Payload struct for [`super::IChainPort::verify_state_and_event_proofs`] (`LC-06`, `LC-12`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifyStateAndEventProofsPayload {
    /// Read-path observation context carrying snapshot, timestamp, and optional correlation/fencing/fingerprint tags.
    pub observation_context: ChainReadObservationContext,
    /// Consensus snapshot reference whose header roots anchor the verified proofs.
    pub reference: SettlementReference,
    /// `CT-JMT-512` state-slot proof queries (`Chain_PQ`; empty on `Base`).
    pub state_slot_queries: Vec<StateProofSlotQuery>,
    /// Indexed receipt-event log filter queries.
    pub event_log_queries: Vec<ReceiptEventFilterQuery>,
    /// Optional caller-supplied `< 4 KiB` `Chain_PQ` proof bundle to verify against `reference`.
    pub supplied_proof_bundle: Option<VerifiedChainProofBundle>,
}

/// Output struct for [`super::IChainPort::verify_state_and_event_proofs`] (`LC-06`, `LC-12`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifyStateAndEventProofsOutput {
    /// Closed chain-aligned proof verification outcome (`BaseReceiptEvents` or `ChainPqBundle`).
    pub verification: ChainProofVerificationOutcome,
}

/// Parameter struct for [`super::IChainPort::recover_archive_envelope`] (`CD-04`, `LC-05`, `LC-06`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoverArchiveEnvelopeParams {
    /// Fold-admitted stage plan parameters for `RecoverArchiveEnvelope` (gated by `permits_archive_history_reads`).
    pub plan_params: ChainStagePlanParams,
}

/// Payload struct for [`super::IChainPort::recover_archive_envelope`] (`CD-04`, `LC-05`, `LC-06`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoverArchiveEnvelopePayload {
    /// Read-path observation context carrying snapshot, timestamp, and optional correlation/fencing/fingerprint tags.
    pub observation_context: ChainReadObservationContext,
    /// Optional minimum settlement snapshot reference flooring archive recovery.
    pub minimum_reference: Option<SettlementReference>,
    /// Chain-aligned `(entitlement_contract, entitlement_id, interval_index)` archive lookup key.
    pub lookup_key: ArchiveEnvelopeLookupKey,
}

/// Output struct for [`super::IChainPort::recover_archive_envelope`] (`CD-04`, `LC-05`, `LC-06`, `LC-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoverArchiveEnvelopeOutput {
    /// Recovered recipient-delivery credential envelope `E_n` verified against `recorded_envelope_digest`.
    pub recovered_envelope: RecoveredArchiveEnvelope,
}

/// Borrow-capable resource-estimation target inspecting single-use artifacts by shared reference without consuming custody (`LC-05`, `LC-07`, `LC-10`, `LC-13`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ResourceEstimationTarget<'a> {
    /// Unsigned intent call parameters ahead of user signing.
    UnsignedIntentCall {
        /// Canonical intent action kind.
        action_kind: IntentActionKind,
        /// Target `CAIP-2` chain identifier.
        caip2_chain_id: Caip2ChainId,
        /// Acting principal (`20`-byte `Base` or `64`-byte `Chain_PQ`).
        acting_principal: PrincipalId,
        /// Target contract principal.
        target_contract: PrincipalId,
        /// Explicit replay-preventing `IntentNonce`.
        intent_nonce: IntentNonce,
        /// Bounded unsigned intent call payload bytes.
        call_payload_bytes: Vec<u8>,
    },
    /// Delivery statement and proof pair for delivery-settlement estimation (`LC-05`).
    DeliveryStatementBundle {
        /// Canonical delivery intent action kind.
        action_kind: IntentActionKind,
        /// Receipt-checked delivery statement product.
        statement: DeliveryStatementProduct,
        /// Receipt-checked delivery proof product.
        proof: DeliveryProofProduct,
    },
    /// Shared borrow of an unconsumed [`SignedIntentProduct`] preserving [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] custody.
    SignedIntentBorrow {
        /// Borrowed signed intent product inspected without consumption.
        signed_intent: &'a SignedIntentProduct,
    },
    /// Shared borrow of an unconsumed [`ClaimVoucherProduct`] preserving [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] custody.
    ClaimVoucherBorrow {
        /// Borrowed claim voucher product inspected without consumption.
        claim_voucher: &'a ClaimVoucherProduct,
    },
}

/// Parameter struct for [`super::IChainPort::estimate_fee_and_resources`] (`LC-05`, `LC-07`, `LC-10`, `LC-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EstimateFeeAndResourcesParams {
    /// Fold-admitted stage plan parameters for `EstimateFeeAndResources`.
    pub plan_params: ChainStagePlanParams,
    /// Declared input form expected on `payload.target`.
    pub input_form: ResourceEstimationInputForm,
    /// Whether the target settlement is priced (gating sponsorship refusal on priced claims).
    pub is_priced_settlement: bool,
}

/// Payload struct for [`super::IChainPort::estimate_fee_and_resources`] (`LC-05`, `LC-07`, `LC-10`, `LC-13`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EstimateFeeAndResourcesPayload<'a> {
    /// Read-path observation context carrying snapshot, timestamp, and optional correlation/fencing/fingerprint tags.
    pub observation_context: ChainReadObservationContext,
    /// Consensus snapshot reference at which fees or three-dimensional vector resources are estimated.
    pub reference: SettlementReference,
    /// Borrow-capable target inspected without consuming single-use custody.
    pub target: ResourceEstimationTarget<'a>,
}

/// Output struct for [`super::IChainPort::estimate_fee_and_resources`] (`LC-05`, `LC-07`, `LC-10`, `LC-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EstimateFeeAndResourcesOutput {
    /// Validated `Base` fee ceiling or `Chain_PQ` three-dimensional vector resource estimate plus optional sponsorship cap evaluation.
    pub resource_estimate: ChainResourceEstimate,
}
