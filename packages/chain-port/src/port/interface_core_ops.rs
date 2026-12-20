//! Pre-fold service-declaration, settlement-reference, tier-inspection, and zero-gas authorization boundary parameter, payload, and output structs for [`super`].

use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, ReleaseCompatibilitySetProduct,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::Caip2ChainId;
use protocol_products::key_commitment::{TlsProfileDescriptor, TlsProfileDescriptorFormDescriptor};

use crate::declaration::{ChainAccessScope, ChainMemberDeclaration, ChainStagePlanParams};
use crate::ledger_views::{
    AttemptContext, AuthorizationBatchPageView, AuthorizationEvaluationBatchRequest,
    AuthorizationItemEvaluation, ChainIdentifier, ChainReadObservationContext,
    ReferenceTierInspectionView, SettlementReference,
};

/// Parameter struct for [`super::IChainPort::read_service_declaration`] (`ChainOperation::ReadServiceDeclaration`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadServiceDeclarationParams {
    /// Expected chain member (`Base` vs `ChainPq`).
    pub expected_chain: ChainIdentifier,
    /// Least-authority access scope required by the caller.
    pub required_access_scope: ChainAccessScope,
    /// Admitted release compatibility set form descriptor.
    pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
    /// Expected TLS transport profile form descriptor.
    pub expected_tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Minimum target settlement finality tier for the observed head.
    pub target_minimum_tier: SettlementTierIdentifier,
}

/// Payload struct for [`super::IChainPort::read_service_declaration`] (`ChainOperation::ReadServiceDeclaration`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadServiceDeclarationPayload {
    /// Expected `CAIP-2` `<namespace>:<chain_id>` chain identifier.
    pub expected_caip2_chain_id: Caip2ChainId,
    /// Optional release compatibility set product checked pre-fold.
    pub release_compatibility_set: Option<ReleaseCompatibilitySetProduct>,
    /// Optional active TLS profile descriptor observed at the endpoint.
    pub active_tls_profile: Option<TlsProfileDescriptor>,
    /// Non-zero observation Unix timestamp in seconds.
    pub observed_now_unix_seconds: u64,
}

/// Output struct for [`super::IChainPort::read_service_declaration`] (`ChainOperation::ReadServiceDeclaration`, `LC-01`, `LC-03`, `LC-06`, `LC-09`, `LC-11`, `FF-04`, `LI-01`, `R10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadServiceDeclarationOutput {
    /// Validated member capability declaration bound to `expected_chain`.
    pub member_declaration: ChainMemberDeclaration,
    /// Live monotonic settlement head reference observed during pre-fold discovery.
    pub observed_head_reference: SettlementReference,
}

/// Parameter struct for [`super::IChainPort::current_settlement_reference`] (`ChainOperation::CurrentSettlementReference`, `LC-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentSettlementReferenceParams {
    /// Fold-admitted stage plan parameters for `CurrentSettlementReference`.
    pub plan_params: ChainStagePlanParams,
    /// Target minimum settlement finality tier (`Included`, `Soft`, `Hard`, or `Settled`).
    pub target_tier: SettlementTierIdentifier,
}

/// Payload struct for [`super::IChainPort::current_settlement_reference`] (`ChainOperation::CurrentSettlementReference`, `LC-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentSettlementReferencePayload {
    /// Read-path observation context carrying snapshot, timestamp, and optional correlation/fencing/fingerprint tags.
    pub observation_context: ChainReadObservationContext,
}

/// Output struct for [`super::IChainPort::current_settlement_reference`] (`ChainOperation::CurrentSettlementReference`, `LC-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentSettlementReferenceOutput {
    /// Latest monotonic settlement reference satisfying `target_tier`.
    pub reference: SettlementReference,
}

/// Parameter struct for [`super::IChainPort::inspect_reference_tier`] (`ChainOperation::InspectReferenceTier`, `LC-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectReferenceTierParams {
    /// Fold-admitted stage plan parameters for `InspectReferenceTier`.
    pub plan_params: ChainStagePlanParams,
}

/// Payload struct for [`super::IChainPort::inspect_reference_tier`] (`ChainOperation::InspectReferenceTier`, `LC-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectReferenceTierPayload {
    /// Read-path observation context carrying snapshot, timestamp, and optional correlation/fencing/fingerprint tags.
    pub observation_context: ChainReadObservationContext,
    /// Previously observed settlement checkpoint being inspected for tier, freshness, or reorg status.
    pub checkpoint: SettlementReference,
    /// Non-zero observation Unix timestamp in seconds.
    pub observed_now_unix_seconds: u64,
}

/// Output struct for [`super::IChainPort::inspect_reference_tier`] (`ChainOperation::InspectReferenceTier`, `LC-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectReferenceTierOutput {
    /// Validated tier-floor, `τ_soft` freshness, and `Hard` destruction inspection view.
    pub inspection: ReferenceTierInspectionView,
    /// Replacement canonical reference when `checkpoint` was superseded by a pre-`Hard` reorganization.
    pub replacement_reference: Option<SettlementReference>,
}

/// Parameter struct for [`super::IChainPort::evaluate_authorization`] (`ChainOperation::EvaluateAuthorization`, `LC-02`, `LC-04`, `LC-06`, `LC-11`, `LC-12`, `LC-13`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluateAuthorizationParams {
    /// Fold-admitted stage plan parameters for `EvaluateAuthorization`.
    pub plan_params: ChainStagePlanParams,
}

/// Payload struct for [`super::IChainPort::evaluate_authorization`] (`ChainOperation::EvaluateAuthorization`, `LC-02`, `LC-04`, `LC-06`, `LC-11`, `LC-12`, `LC-13`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluateAuthorizationPayload {
    /// Read-path observation context carrying snapshot, timestamp, and optional correlation/fencing/fingerprint tags.
    pub observation_context: ChainReadObservationContext,
    /// Consensus snapshot reference at which the authorization attempt is evaluated.
    pub reference: SettlementReference,
    /// Complete zero-gas per-attempt authorization context (`BS36`).
    pub attempt_context: AttemptContext,
}

/// Output struct for [`super::IChainPort::evaluate_authorization`] (`ChainOperation::EvaluateAuthorization`, `LC-02`, `LC-04`, `LC-06`, `LC-11`, `LC-12`, `LC-13`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluateAuthorizationOutput {
    /// Zero-gas three-state (`Authorized`, `PendingSettlement`, or `Denied`) evaluation preserving `AttemptContext`.
    pub evaluation: AuthorizationItemEvaluation,
}

/// Parameter struct for [`super::IChainPort::evaluate_authorization_batch`] (`ChainOperation::EvaluateAuthorizationBatch`, `LC-02`, `LC-04`, `LC-06`, `LC-11`, `LC-12`, `LC-13`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluateAuthorizationBatchParams {
    /// Fold-admitted stage plan parameters for `EvaluateAuthorizationBatch`.
    pub plan_params: ChainStagePlanParams,
}

/// Payload struct for [`super::IChainPort::evaluate_authorization_batch`] (`ChainOperation::EvaluateAuthorizationBatch`, `LC-02`, `LC-04`, `LC-06`, `LC-11`, `LC-12`, `LC-13`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluateAuthorizationBatchPayload {
    /// Read-path observation context carrying snapshot, timestamp, and optional correlation/fencing/fingerprint tags.
    pub observation_context: ChainReadObservationContext,
    /// Bounded `1..=256` single-snapshot batch evaluation request.
    pub batch_request: AuthorizationEvaluationBatchRequest,
}

/// Output struct for [`super::IChainPort::evaluate_authorization_batch`] (`ChainOperation::EvaluateAuthorizationBatch`, `LC-02`, `LC-04`, `LC-06`, `LC-11`, `LC-12`, `LC-13`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluateAuthorizationBatchOutput {
    /// Paginated zero-gas `BS36` batch evaluation page with optional `< 4 KiB` `Chain_PQ` `CT-JMT-512` state proof.
    pub page: AuthorizationBatchPageView,
}
