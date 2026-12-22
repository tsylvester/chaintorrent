//! Execution context, move-only single-use recovery carriers, fresh/resume inputs, and call envelopes.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementOutcome,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardProduct, ReleaseCompatibilitySetProduct,
};
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest, PrincipalId};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, SignedIntentProduct};
use protocol_products::merkle_commitment::CtMerkle512Root;
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::{
    GrantRequestAssetDisposition, HealthProbeComponent, OutageAliasEvidenceKind,
    PrefetchDeferralConstraint, ResolutionStageIdentifier, ResolutionStageOperationKind,
    SetMatchStatus,
};
use super::interface_forms_and_policies::{
    ResolutionStageInputForm, ResolutionStageOutputForm, ResolutionStagePlanParameters,
};
use super::interface_outputs_and_error::ResolutionStageDeclarationError;

/// Constructor parameters for [`ResolutionStageExecutionContext::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResolutionStageExecutionContextConstructorParams {
    /// Active stage operation kind.
    pub operation_kind: ResolutionStageOperationKind,
    /// Stage execution idempotency key.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Authoritative fencing token (`Some` required whenever `operation_kind.requires_reconciliation_on_lease_lapse()`).
    pub fencing_token: Option<FencingToken>,
    /// Secret-safe keyed input fingerprint detecting `KeyPayloadMismatch`.
    pub input_fingerprint: InputFingerprint,
    /// Additive durable settlement outcome record version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Two-arm return type for [`ResolutionStageExecutionContext::try_new`].
pub type ResolutionStageExecutionContextTryNewReturn =
    Result<ResolutionStageExecutionContext, ResolutionStageDeclarationError>;

/// Validated execution context carrying idempotency, lease fencing, and outcome record metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResolutionStageExecutionContext {
    pub(super) operation_kind: ResolutionStageOperationKind,
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) fencing_token: Option<FencingToken>,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Input parameters for [`ResolutionStageUnconsumedSingleUseInputs::from_signed_intents`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ResolutionStageUnconsumedSignedIntentsParams {
    /// Unconsumed move-only signed intent products returned on pre-effect refusal or failure.
    pub signed_intents: Vec<SignedIntentProduct>,
}

/// Input parameters for [`ResolutionStageUnconsumedSingleUseInputs::from_parts`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ResolutionStageUnconsumedSingleUseInputsParams {
    /// Unconsumed move-only signed intent products.
    pub signed_intents: Vec<SignedIntentProduct>,
    /// Unconsumed move-only generic single-use wrappers.
    pub extra_single_use: Vec<SingleUseWrapper>,
}

/// Named owned extraction parts returned by [`ResolutionStageUnconsumedSingleUseInputs::into_parts`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ResolutionStageUnconsumedSingleUseInputsParts {
    /// Extracted intact move-only signed intent products.
    pub signed_intents: Vec<SignedIntentProduct>,
    /// Extracted intact move-only generic single-use wrappers.
    pub extra_single_use: Vec<SingleUseWrapper>,
}

/// Move-only carrier returning all unconsumed single-use inputs on `ValueRefusal` and `PreEffectFailure` (`XA-04`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ResolutionStageUnconsumedSingleUseInputs {
    pub(super) signed_intents: Vec<SignedIntentProduct>,
    pub(super) extra_single_use: Vec<SingleUseWrapper>,
}

/// Fresh input payload for `ResolvePackage` (`PR-03`, `PR-06`–`PR-08`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvePackageInput {
    /// Declared input form descriptor (`ResolvePackageCacheOnly` or `ResolvePackageHedged`).
    pub input_form: ResolutionStageInputForm,
    /// Optional expected universal plaintext `CtMerkle512Root`.
    pub expected_asset_root: Option<CtMerkle512Root>,
    /// Optional validated deployment hash-card product.
    pub hash_card: Option<DeploymentHashCardProduct>,
    /// Optional validated release compatibility set product.
    pub release_set: Option<ReleaseCompatibilitySetProduct>,
    /// Optional requester principal identifier.
    pub requester_principal: Option<PrincipalId>,
    /// Whether the upstream ingest source is currently reachable.
    pub ingest_available: bool,
}

/// Fresh input payload for zero-metadata-store outage packument synthesis (`PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SynthesizeOutagePackumentInput {
    /// Declared input form descriptor (`SynthesizeOutagePackument`).
    pub input_form: ResolutionStageInputForm,
    /// Ordered candidate asset roots ranked by client alias priority (`1..=MAX_OUTAGE_PACKUMENT_VERSIONS`).
    pub candidate_roots: Vec<CtMerkle512Root>,
    /// Client-side alias disambiguation evidence kind.
    pub evidence_kind: OutageAliasEvidenceKind,
    /// Decrypted deployment hash cards inspected during outage synthesis.
    pub decrypted_hash_cards: Vec<DeploymentHashCardProduct>,
}

/// Single asset classification entry inside [`EnqueueGrantRequestBatchInput`] (`PR-10`, `LC-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRequestBatchEntry {
    /// Universal plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Optional deployment identifier if present on ledger.
    pub deployment_id: Option<DeploymentId>,
    /// Optional active parameter set digest.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional deployment authority posture.
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Whether the asset carries a non-zero price.
    pub is_priced: bool,
    /// Typed `PR-10` asset disposition.
    pub disposition: GrantRequestAssetDisposition,
}

/// Move-only fresh input payload for batched sponsored grant-request enqueue (`PR-10`, `LC-12`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EnqueueGrantRequestBatchInput {
    /// Declared input form descriptor (`EnqueueGrantRequestBatch`).
    pub input_form: ResolutionStageInputForm,
    /// Requester principal identifier.
    pub requester_principal: PrincipalId,
    /// Target `CAIP-2` chain identifier.
    pub caip2_chain_id: Caip2ChainId,
    /// Ordered per-asset batch entries (`1..=MAX_GRANT_REQUEST_BATCH_SIZE`).
    pub asset_entries: Vec<GrantRequestBatchEntry>,
    /// Move-only single-use signed intents backing sponsored submission.
    pub signed_intents: Vec<SignedIntentProduct>,
}

/// Fresh input payload for background `SET_MATCH` ciphertext and sidecar prefetch (`PR-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefetchSetMatchInput {
    /// Declared input form descriptor (`PrefetchSetMatch`).
    pub input_form: ResolutionStageInputForm,
    /// Universal plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Deployment identifier targeted for ciphertext and sidecar prefetch.
    pub deployment_id: DeploymentId,
    /// Optional parameter set digest currently held locally.
    pub held_parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional parameter set digest granted on chain.
    pub granted_parameter_set_digest: Option<ParameterSetDigest>,
    /// Ordered ciphertext swarm locators.
    pub ciphertext_locators: Vec<SwarmLocatorProduct>,
    /// Ordered per-parameter-set sidecar swarm locators.
    pub sidecar_locators: Vec<SwarmLocatorProduct>,
    /// Active deferral constraints currently governing prefetch.
    pub active_constraints: BTreeSet<PrefetchDeferralConstraint>,
    /// Current `SET_MATCH` alignment status.
    pub set_match_status: SetMatchStatus,
}

/// Fresh input payload for per-project independence and active readiness evaluation (`PR-12`, `SI-13`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluateIndependenceHealthInput {
    /// Declared input form descriptor (`EvaluateIndependenceHealth`).
    pub input_form: ResolutionStageInputForm,
    /// Ordered set of project lockfile asset roots (`0..=MAX_PROJECT_INDEPENDENCE_ASSETS`).
    pub asset_roots: BTreeSet<CtMerkle512Root>,
    /// Non-empty ordered set of active readiness probe components.
    pub probe_components: BTreeSet<HealthProbeComponent>,
}

/// Move-only fresh input sum enumerating all five `resolution-stage-port` operations.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ResolutionStageFreshInput {
    /// Package tarball resolution input.
    ResolvePackage(ResolvePackageInput),
    /// Outage packument synthesis input.
    SynthesizeOutagePackument(SynthesizeOutagePackumentInput),
    /// Batched grant-request enqueue input carrying move-only signed intents.
    EnqueueGrantRequestBatch(EnqueueGrantRequestBatchInput),
    /// `SET_MATCH` background prefetch input.
    PrefetchSetMatch(PrefetchSetMatchInput),
    /// Per-project independence and active readiness probe input.
    EvaluateIndependenceHealth(EvaluateIndependenceHealthInput),
}

/// Key-based resume input payload for lease-fenced reconciliation and idempotent replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionStageResumeInput {
    /// Resumed stage operation kind.
    pub operation_kind: ResolutionStageOperationKind,
    /// Declared input form descriptor of the resumed execution.
    pub input_form: ResolutionStageInputForm,
    /// Authoritative fencing token expected for the resumed lease.
    pub expected_fencing_token: FencingToken,
    /// Optional observed external-service settlement outcome recorded before resume.
    pub recorded_settlement: Option<ObservedSettlementOutcome>,
}

/// Move-only invocation envelope separating fresh execution from `ResumeByKey` replay.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ResolutionStageInvocationEnvelope {
    /// Fresh stage invocation carrying owned single-use inputs when applicable.
    Fresh(Box<ResolutionStageFreshInput>),
    /// Key-based resume invocation carrying expected fencing token and optional observed settlement.
    ResumeByKey(ResolutionStageResumeInput),
}

/// Port-level call parameters shared between `port` and `call`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionStagePortParams {
    /// Validated stage plan parameters.
    pub plan_parameters: ResolutionStagePlanParameters,
    /// Accepted input form descriptor computed from plan and declaration.
    pub accepted_input_form: ResolutionStageInputForm,
    /// Expected output form descriptor computed from plan and declaration.
    pub expected_output_form: ResolutionStageOutputForm,
}

/// Family call parameters pairing the closed member identifier with [`ResolutionStagePortParams`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionStageCallParams {
    /// Selected family member identifier.
    pub member_id: ResolutionStageIdentifier,
    /// Validated port parameters.
    pub port_params: ResolutionStagePortParams,
}

/// Move-only boundary payload pairing [`ResolutionStageExecutionContext`] with [`ResolutionStageInvocationEnvelope`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ResolutionStagePayload {
    /// Validated execution context.
    pub execution_context: ResolutionStageExecutionContext,
    /// Fresh or key-resumed invocation envelope.
    pub envelope: ResolutionStageInvocationEnvelope,
}
