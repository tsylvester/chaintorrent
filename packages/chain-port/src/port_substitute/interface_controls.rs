//! Stateful `(params, payload)` control-method parameter, payload, success-return, and two-arm return types for [`super::ChainPortSubstitute`] (`XA-06`, `EC-08`).

use std::collections::BTreeMap;

use protocol_products::deployment_identity::PrincipalId;
use protocol_products::key_commitment::HandshakeKeyCommitment;
use protocol_products::merkle_commitment::MerkleRoot;

use crate::ledger_views::{
    AuthorizationItemEvaluation, ChainAccountStateView, ChainIdentifier, ChainResourceEstimate,
    DeploymentLedgerRecordView, RecoveredArchiveEnvelope, ReferenceTierInspectionView,
    SettlementReference,
};
use crate::port::ChainProofVerificationOutcome;

use super::interface::{
    ChainSubstituteEndpointHealth, ChainSubstituteError, ChainSubstituteTransferStage,
};
use super::interface_state::{
    ChainSubstituteActivePosture, ChainSubstituteAliasKey, ChainSubstituteAssetEntry,
    ChainSubstituteBatchPageEntry, ChainSubstituteEntitlementViewsEntry,
    ChainSubstituteGrantPageEntry,
};

/// Parameter struct for [`super::ChainPortSubstitute::configure_endpoint_posture`] (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConfigureEndpointPostureParams {
    /// Expected chain member targeted by the posture change.
    pub expected_chain: ChainIdentifier,
}

/// Payload struct for [`super::ChainPortSubstitute::configure_endpoint_posture`] (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigureEndpointPosturePayload {
    /// Candidate replacement endpoint posture validated against the substitute's chain and capabilities.
    pub posture: ChainSubstituteActivePosture,
}

/// Success return struct for [`super::ChainPortSubstitute::configure_endpoint_posture`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConfigureEndpointPostureSuccessReturn {
    /// Newly active endpoint health posture after atomic update.
    pub active_health: ChainSubstituteEndpointHealth,
}

/// Two-arm return type for [`super::ChainPortSubstitute::configure_endpoint_posture`].
pub type ConfigureEndpointPostureReturn =
    Result<ConfigureEndpointPostureSuccessReturn, ChainSubstituteError>;

/// Parameter struct for [`super::ChainPortSubstitute::advance_tier_or_reorg`] (`XA-06`, `EC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdvanceTierOrReorgParams {
    /// Expected chain member targeted by the timeline progression or reorganization.
    pub expected_chain: ChainIdentifier,
}

/// Closed two-arm payload for [`super::ChainPortSubstitute::advance_tier_or_reorg`] (`XA-06`, `EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdvanceTierOrReorgPayload {
    /// Monotonically advance a canonical settlement-tier head (`Included`, `Soft`, `Hard`, or `Settled`).
    AdvanceCanonicalHead {
        /// New canonical settlement reference advancing its tier monotonically.
        new_head: SettlementReference,
        /// Canonical inspection view whose `read_reference()` equals `new_head`.
        canonical_inspection: ReferenceTierInspectionView,
    },
    /// Supersede a `PreHardSettlementTier` (`Included` or `Soft`) reference via reorganization and roll back pre-`Hard` outbound transfers.
    SupersedePreHardReference {
        /// Superseded `Included` or `Soft` reference (`Hard`/`Settled` refused).
        superseded_reference: SettlementReference,
        /// Inspection view whose `read_reference()` equals `superseded_reference`.
        superseded_inspection: ReferenceTierInspectionView,
        /// Optional distinct same-chain, same-`chain_id_number` replacement head (boxed to bound variant stack delta).
        replacement_head: Option<Box<SettlementReference>>,
        /// Optional canonical inspection matching `replacement_head` when supplied (boxed to bound variant stack delta).
        replacement_inspection: Option<Box<ReferenceTierInspectionView>>,
    },
}

/// Success return struct for [`super::ChainPortSubstitute::advance_tier_or_reorg`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdvanceTierOrReorgSuccessReturn {
    /// Updated canonical head reference (or superseded reference when an unreplaced reorg was recorded).
    pub active_tier_head: SettlementReference,
    /// Number of pre-`Hard` `ObservedPreHardStop` outbound transfers rolled back to `RolledBackByPreHardReorg`.
    pub rolled_back_transfer_count: usize,
    /// Whether this transition recorded a pre-`Hard` reorganization entry.
    pub recorded_reorg: bool,
}

/// Two-arm return type for [`super::ChainPortSubstitute::advance_tier_or_reorg`].
pub type AdvanceTierOrReorgReturn = Result<AdvanceTierOrReorgSuccessReturn, ChainSubstituteError>;

/// Parameter struct for [`super::ChainPortSubstitute::apply_entitlement_or_device_lifecycle`] (`EC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ApplyLifecycleTransitionParams {
    /// Expected chain member targeted by the lifecycle transition.
    pub expected_chain: ChainIdentifier,
}

/// Closed three-arm `EC-08` entitlement transfer and device-revocation payload for [`super::ChainPortSubstitute::apply_entitlement_or_device_lifecycle`] (`EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyLifecycleTransitionPayload {
    /// Observe an outbound transfer at `Included` or `Soft` halting decryption attempts without premature destruction (`EC-08`).
    ObservePreHardOutboundTransfer {
        /// Pre-`Hard` (`Included` or `Soft`) reference where outbound transfer was observed.
        observed_at_reference: SettlementReference,
        /// Denied evaluation (`PrincipalNotCurrentHolder` or `StaleOrMismatchedInterval`) at `observed_at_reference`.
        denied_evaluation: Box<AuthorizationItemEvaluation>,
        /// Optional updated batch page reflecting the pre-`Hard` transfer stop.
        updated_batch_page: Option<Box<ChainSubstituteBatchPageEntry>>,
        /// Optional updated entitlement view reflecting the pending outbound transfer.
        updated_entitlement_views: Option<Box<ChainSubstituteEntitlementViewsEntry>>,
    },
    /// Finalize an outbound transfer at `Hard` or `Settled` locking irreversible credential destruction (`EC-08`).
    FinalizeOutboundTransferAtHard {
        /// `Hard` or `Settled` reference where transfer finalized.
        observed_at_reference: SettlementReference,
        /// `Hard` or `Settled` destruction reference surfaced via `ReferenceTierInspectionView::hard_destruction_reference`.
        hard_destruction_reference: Box<SettlementReference>,
        /// Optional updated canonical inspection carrying `Some(hard_destruction_reference)`.
        updated_canonical_inspection: Option<Box<ReferenceTierInspectionView>>,
        /// Denied evaluation (`PrincipalNotCurrentHolder` or `StaleOrMismatchedInterval`) at `observed_at_reference`.
        denied_evaluation: Box<AuthorizationItemEvaluation>,
        /// Optional updated batch page reflecting finalized destruction.
        updated_batch_page: Option<Box<ChainSubstituteBatchPageEntry>>,
        /// Optional updated entitlement view reflecting the finalized holder transition.
        updated_entitlement_views: Option<Box<ChainSubstituteEntitlementViewsEntry>>,
    },
    /// Revoke an account device signer (`!is_currently_active()`, `revoked_at_unix_seconds().is_some()`) denying future attempts via `HandshakeKeyNotAdmitted` (`EC-08`).
    RevokeAccountDeviceSigner {
        /// Updated account state containing the revoked `AccountDeviceSignerEntry`.
        account_state: Box<ChainAccountStateView>,
        /// Revoked device signer's handshake key commitment.
        revoked_handshake_key: HandshakeKeyCommitment,
        /// Optional explicit `Denied { reason: HandshakeKeyNotAdmitted, .. }` evaluation to upsert.
        denied_evaluation: Option<Box<AuthorizationItemEvaluation>>,
    },
}

/// Success return struct for [`super::ChainPortSubstitute::apply_entitlement_or_device_lifecycle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyLifecycleTransitionSuccessReturn {
    /// Active `EC-08` outbound-transfer stage when an entitlement lifecycle transition ran.
    pub active_transfer_stage: Option<ChainSubstituteTransferStage>,
    /// Revoked handshake key commitment when `RevokeAccountDeviceSigner` ran.
    pub revoked_handshake_key: Option<HandshakeKeyCommitment>,
    /// Count of in-memory ledger records inserted or updated by this transition.
    pub updated_record_count: usize,
}

/// Two-arm return type for [`super::ChainPortSubstitute::apply_entitlement_or_device_lifecycle`].
pub type ApplyLifecycleTransitionReturn =
    Result<ApplyLifecycleTransitionSuccessReturn, ChainSubstituteError>;

/// Parameter struct for [`super::ChainPortSubstitute::upsert_ledger_records`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UpsertLedgerRecordsParams {
    /// Expected chain member targeted by the ledger upsert batch.
    pub expected_chain: ChainIdentifier,
}

/// Bounded multi-table upsert payload for [`super::ChainPortSubstitute::upsert_ledger_records`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpsertLedgerRecordsPayload {
    /// Single-attempt authorization evaluations to insert or replace by `AttemptContext`.
    pub authorization_evaluations: Vec<AuthorizationItemEvaluation>,
    /// Authorization batch pages to insert or replace by `AuthorizationEvaluationBatchRequest`.
    pub authorization_batch_pages: Vec<ChainSubstituteBatchPageEntry>,
    /// Deployment and locator records to insert or replace by `(settlement_reference, deployment_id)`.
    pub deployments: Vec<DeploymentLedgerRecordView>,
    /// Asset supply and parameter-set records to insert or replace by `MerkleRoot`.
    pub assets_by_root: BTreeMap<MerkleRoot, ChainSubstituteAssetEntry>,
    /// Append-only alias bindings whose target `MerkleRoot` must exist in `assets_by_root`.
    pub aliases_to_root: BTreeMap<ChainSubstituteAliasKey, MerkleRoot>,
    /// Entitlement interval, lock, and transition views to insert or replace.
    pub entitlement_views: Vec<ChainSubstituteEntitlementViewsEntry>,
    /// Zero-authority grant-request batch pages to insert or replace.
    pub grant_request_pages: Vec<ChainSubstituteGrantPageEntry>,
    /// Account device-signer and PoP envelope-key views to insert or replace by `PrincipalId`.
    pub accounts_by_principal: BTreeMap<PrincipalId, ChainAccountStateView>,
    /// Chain-aligned proof verification outcomes (`BaseReceiptEvents` on `Base`, `ChainPqBundle` on `ChainPq`) to insert or replace.
    pub proof_verifications: Vec<ChainProofVerificationOutcome>,
    /// Recovered recipient-delivery archive `E_n` envelopes to insert or replace by `ArchiveEnvelopeLookupKey`.
    pub archive_envelopes: Vec<RecoveredArchiveEnvelope>,
    /// Chain fee and vector resource estimates to insert or replace by `SettlementReference`.
    pub resource_estimates: Vec<ChainResourceEstimate>,
}

/// Success return struct for [`super::ChainPortSubstitute::upsert_ledger_records`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UpsertLedgerRecordsSuccessReturn {
    /// Total count of records inserted or updated across all tables in the batch.
    pub upserted_record_count: usize,
}

/// Two-arm return type for [`super::ChainPortSubstitute::upsert_ledger_records`].
pub type UpsertLedgerRecordsReturn = Result<UpsertLedgerRecordsSuccessReturn, ChainSubstituteError>;
