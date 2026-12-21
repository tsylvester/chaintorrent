//! `#[cfg(any(test, feature = "test-support"))]` closed contract-runner identifiers, owned seeded call samples, regression fixtures, secret-free failure error, and four-slot producer and consumer contract runner signatures for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use proptest::prelude::BoxedStrategy;
use protocol_products::delivery_statements::{DeliveryProofProduct, DeliveryStatementProduct};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, DeploymentId, EntitlementId, IntervalIndex, PrincipalId,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ClaimVoucherProduct, IntentActionKind, IntentNonce, SignedIntentProduct,
};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::acceptance::ChainCompositionRefusal;
use crate::declaration::{
    ChainInputForms, ChainOperation, ChainOutputSlot, ChainStagePlanParams,
    ResourceEstimationInputForm,
};
use crate::error::{ChainDisposition, ChainReceiptSlot};
use crate::ledger_views::{
    ArchiveEnvelopeLookupKey, AttemptContext, AuthorizationEvaluationBatchRequest, ChainIdentifier,
    ChainReadObservationContext, SettlementReference, VerifiedChainProofBundle,
};
use crate::port::{AssetLedgerQueryTarget, ReceiptEventFilterQuery, StateProofSlotQuery};

use super::interface::{ChainCallDeps, ChainCallDepsBuildError, ChainEndpointOrdinal};

/// Closed contract-runner suite identifier (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainContractRunnerSuite {
    /// Producer-side output-form and receipt-conformance suite (`"producer_emission"`, wire code `1_u8`).
    ProducerEmission,
    /// Consumer-side accepted-form, unaccepted-descriptor, boundary-pair, and malformed-encoding suite (`"consumer_boundary"`, wire code `2_u8`).
    ConsumerBoundary,
}

/// Two-arm boundary admission return type for [`ChainContractRunnerSuite`].
pub type ChainContractRunnerSuiteAdmissionReturn =
    Result<ChainContractRunnerSuite, ChainCallDepsBuildError>;

/// Closed consumer and producer verification category identifier (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainContractVerificationCategory {
    /// Valid accepted form execution (`"accepted_form_execution"`, wire code `1_u8`).
    AcceptedFormExecution,
    /// Unaccepted closed descriptor variant rejection (`"unaccepted_descriptor_rejection"`, wire code `2_u8`).
    UnacceptedDescriptorRejection,
    /// Exact declared inclusive bound pass (`"declared_bound_inclusive_pass"`, wire code `3_u8`).
    DeclaredBoundInclusivePass,
    /// Adjacent out-of-bounds value rejection (`"out_of_bounds_adjacent_rejection"`, wire code `4_u8`).
    OutOfBoundsAdjacentRejection,
    /// Malformed canonical encoding `ValueRefusal` rejection (`"malformed_encoding_value_refusal"`, wire code `5_u8`).
    MalformedEncodingValueRefusal,
}

/// Two-arm boundary admission return type for [`ChainContractVerificationCategory`].
pub type ChainContractVerificationCategoryAdmissionReturn =
    Result<ChainContractVerificationCategory, ChainCallDepsBuildError>;

/// Secret-free, uniquely owned failure error returned by `run_chain_producer_contract` and `run_chain_consumer_contract`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainContractFailure {
    /// Caller supplied an empty `covered_operations` set.
    EmptyOperationCoverage,
    /// Caller included pre-fold [`ChainOperation::ReadServiceDeclaration`] in post-admission `covered_operations`.
    PreFoldOperationDisallowed {
        /// Disallowed pre-fold operation.
        operation: ChainOperation,
    },
    /// Caller supplied `seeded_cases_per_operation == 0`.
    ZeroSeededCaseCount,
    /// Target `(identifier, endpoint_ordinal)` is not registered inside `deps.call_deps`.
    UnconfiguredTargetEndpoint {
        /// Unconfigured chain identifier.
        identifier: ChainIdentifier,
        /// Unconfigured endpoint ordinal.
        endpoint_ordinal: ChainEndpointOrdinal,
    },
    /// Pre-decode `accept_chain` failed while computing expected output forms for a generated valid sample.
    AcceptanceComputationFailed {
        /// Target post-admission operation.
        operation: ChainOperation,
        /// Underlying [`ChainCompositionRefusal`] surfaced via `Error::source`.
        refusal: ChainCompositionRefusal,
    },
    /// Valid or exact-bound accepted sample was unexpectedly refused by `call_chain`.
    AcceptedSampleRejected {
        /// Verification category under which the accepted sample failed.
        category: ChainContractVerificationCategory,
        /// Failing operation.
        operation: ChainOperation,
        /// Actual [`ChainDisposition`] returned by `call_chain`.
        disposition: ChainDisposition,
    },
    /// Emitted [`super::interface::ChainCallOutput`] violated `accept_chain`'s computed output forms or owning `decode_receipt` conformance.
    EmittedOutputViolatedForm {
        /// Operation whose output violated conformance.
        operation: ChainOperation,
        /// Failing output slot.
        output_slot: ChainOutputSlot,
    },
    /// An unaccepted closed form-descriptor variant was permitted instead of refused.
    UnacceptedDescriptorPermitted {
        /// Operation permitting the unaccepted descriptor.
        operation: ChainOperation,
        /// Slot where the unaccepted descriptor was injected.
        slot: ChainReceiptSlot,
    },
    /// An adjacent out-of-bounds value was permitted instead of refused.
    BoundaryViolationPermitted {
        /// Operation permitting the out-of-bounds input.
        operation: ChainOperation,
        /// Slot where the out-of-bounds value was injected.
        slot: ChainReceiptSlot,
    },
    /// A malformed canonical encoding either succeeded or failed with a disposition other than `ValueRefusal`.
    MalformedSampleMisclassified {
        /// Operation misclassifying the malformed encoding.
        operation: ChainOperation,
        /// `None` when the malformed sample succeeded, or `Some(disposition)` when a non-`ValueRefusal` disposition was returned.
        actual_disposition: Option<ChainDisposition>,
    },
}

/// Owned counterpart of `ResourceEstimationTarget` from [`crate::port`] storing move-only single-use products so shared borrows can be materialized at call time without consuming custody.
#[derive(Debug, PartialEq, Eq)]
pub enum OwnedResourceEstimationTarget {
    /// Unsigned intent call parameters ahead of signing.
    UnsignedIntentCall {
        /// Canonical intent action kind.
        action_kind: IntentActionKind,
        /// Target `CAIP-2` chain identifier.
        caip2_chain_id: Caip2ChainId,
        /// Acting principal.
        acting_principal: PrincipalId,
        /// Target contract principal.
        target_contract: PrincipalId,
        /// Explicit replay-preventing `IntentNonce`.
        intent_nonce: IntentNonce,
        /// Bounded call payload bytes.
        call_payload_bytes: Vec<u8>,
    },
    /// Delivery statement and proof pair for settlement estimation.
    DeliveryStatementBundle {
        /// Canonical delivery intent action kind.
        action_kind: IntentActionKind,
        /// Delivery statement product.
        statement: DeliveryStatementProduct,
        /// Delivery proof product.
        proof: DeliveryProofProduct,
    },
    /// Owned [`SignedIntentProduct`] borrowed as `&SignedIntentProduct` during `call_chain`.
    SignedIntentOwned {
        /// Owned move-only signed intent product.
        signed_intent: SignedIntentProduct,
    },
    /// Owned [`ClaimVoucherProduct`] borrowed as `&ClaimVoucherProduct` during `call_chain`.
    ClaimVoucherOwned {
        /// Owned move-only claim voucher product.
        claim_voucher: ClaimVoucherProduct,
    },
}

/// Owned twelve-operation post-admission call input sum materializing borrowed [`super::interface::ChainCallInput`] frames at invocation time.
#[derive(Debug, PartialEq, Eq)]
pub enum OwnedChainCallInput {
    /// Owned input for `CurrentSettlementReference`.
    CurrentSettlementReference {
        /// Target minimum settlement finality tier.
        target_tier: SettlementTierIdentifier,
    },
    /// Owned input for `InspectReferenceTier`.
    InspectReferenceTier {
        /// Previously observed settlement checkpoint.
        checkpoint: SettlementReference,
        /// Observation Unix timestamp in seconds.
        observed_now_unix_seconds: u64,
    },
    /// Owned input for `EvaluateAuthorization`.
    EvaluateAuthorization {
        /// Consensus snapshot reference.
        reference: SettlementReference,
        /// Complete per-attempt authorization context.
        attempt_context: AttemptContext,
    },
    /// Owned input for `EvaluateAuthorizationBatch`.
    EvaluateAuthorizationBatch {
        /// Single-snapshot paginated batch request.
        batch_request: AuthorizationEvaluationBatchRequest,
    },
    /// Owned input for `ReadDeploymentAndLocators`.
    ReadDeploymentAndLocators {
        /// Consensus snapshot reference.
        reference: SettlementReference,
        /// Registry-assigned `DeploymentId`.
        deployment_id: DeploymentId,
    },
    /// Owned input for `ReadAssetSupplyAndParameterSets`.
    ReadAssetSupplyAndParameterSets {
        /// Consensus snapshot reference.
        reference: SettlementReference,
        /// Asset root or alias lookup target.
        query: AssetLedgerQueryTarget,
    },
    /// Owned input for `ReadEntitlementTransitionsAndLocks`.
    ReadEntitlementTransitionsAndLocks {
        /// Consensus snapshot reference.
        reference: SettlementReference,
        /// Single-asset entitlement contract principal.
        entitlement_contract: PrincipalId,
        /// Entitlement identifier.
        entitlement_id: EntitlementId,
        /// Optional target interval filter.
        target_interval: Option<IntervalIndex>,
    },
    /// Owned input for `ReadGrantRequestsBatch`.
    ReadGrantRequestsBatch {
        /// Whether closed grant requests are included.
        include_closed_requests: bool,
        /// Consensus snapshot reference.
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
    /// Owned input for `ReadAccountAndEnvelopeKeys`.
    ReadAccountAndEnvelopeKeys {
        /// Optional compatibility-suite filter.
        suite_filter: Option<CompatibilitySuiteId>,
        /// Consensus snapshot reference.
        reference: SettlementReference,
        /// Target account principal.
        account_principal: PrincipalId,
    },
    /// Owned input for `VerifyStateAndEventProofs`.
    VerifyStateAndEventProofs {
        /// Consensus snapshot reference.
        reference: SettlementReference,
        /// `CT-JMT-512` state-slot proof queries.
        state_slot_queries: Vec<StateProofSlotQuery>,
        /// Indexed receipt-event log filter queries.
        event_log_queries: Vec<ReceiptEventFilterQuery>,
        /// Optional caller-supplied `< 4 KiB` proof bundle.
        supplied_proof_bundle: Option<VerifiedChainProofBundle>,
    },
    /// Owned input for `RecoverArchiveEnvelope`.
    RecoverArchiveEnvelope {
        /// Optional minimum settlement snapshot reference.
        minimum_reference: Option<SettlementReference>,
        /// Chain-aligned archive lookup key.
        lookup_key: ArchiveEnvelopeLookupKey,
    },
    /// Owned input for `EstimateFeeAndResources` storing move-only single-use products for borrow-only invocation.
    EstimateFeeAndResources {
        /// Declared target input form.
        input_form: ResourceEstimationInputForm,
        /// Whether the target settlement is priced.
        is_priced_settlement: bool,
        /// Consensus snapshot reference.
        reference: SettlementReference,
        /// Owned estimation target materialized by shared borrow at invocation time.
        target: OwnedResourceEstimationTarget,
    },
}

/// Owned generated call sample pairing stage plan, input forms, observation context, and borrow-materializable call input.
#[derive(Debug, PartialEq, Eq)]
pub struct OwnedChainCallSample {
    /// Target chain member (`Base` or `ChainPq`).
    pub identifier: ChainIdentifier,
    /// Stage plan parameters aligned with `identifier` and `input`.
    pub plan_params: ChainStagePlanParams,
    /// Input form descriptors aligned with `identifier` and `input`.
    pub input_forms: ChainInputForms,
    /// Read-path observation context aligned with `identifier`.
    pub observation_context: ChainReadObservationContext,
    /// Owned post-admission call input (preserving single-use `SignedIntentProduct` / `ClaimVoucherProduct` custody).
    pub input: OwnedChainCallInput,
}

/// Named `proptest` boxed strategy type alias yielding [`OwnedChainCallSample`] values.
pub type ChainCallSampleStrategy = BoxedStrategy<OwnedChainCallSample>;

/// Cloneable minimal persisted regression fixture replayed ahead of seeded `proptest` generation in producer and consumer contract runners.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainCallRegressionFixture {
    /// Target chain member (`Base` or `ChainPq`).
    pub identifier: ChainIdentifier,
    /// Target post-admission `ChainOperation`.
    pub operation: ChainOperation,
    /// Verification category this regression fixture exercises.
    pub category: ChainContractVerificationCategory,
    /// Deterministic `32`-byte replay seed reproducing this minimal regression sample.
    pub seed: [u8; 32],
}

/// Collaborator struct for `run_chain_producer_contract` holding constructed [`ChainCallDeps`].
#[derive(Clone, Debug)]
pub struct ChainProducerContractDeps {
    /// Registered `chain-port` dependency table exercised exclusively through [`super::call_chain`].
    pub call_deps: ChainCallDeps,
}

/// Parameters for `run_chain_producer_contract`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainProducerContractParams {
    /// Target chain member (`Base` or `ChainPq`).
    pub identifier: ChainIdentifier,
    /// Target registered endpoint ordinal within `call_deps`.
    pub endpoint_ordinal: ChainEndpointOrdinal,
    /// Non-empty set of post-admission operations covered by this contract run.
    pub covered_operations: BTreeSet<ChainOperation>,
    /// Positive number of seeded valid samples verified per covered operation.
    pub seeded_cases_per_operation: u16,
    /// Deterministic `32`-byte RNG seed governing seeded sample generation.
    pub deterministic_seed: [u8; 32],
}

/// Payload for `run_chain_producer_contract` carrying persisted regression fixtures replayed ahead of seeded generation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainProducerContractPayload {
    /// Minimal persisted regression fixtures replayed ahead of seeded generation.
    pub regression_fixtures: Vec<ChainCallRegressionFixture>,
}

/// Success summary returned by `run_chain_producer_contract`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainProducerContractSummary {
    /// Verified chain member (`Base` or `ChainPq`).
    pub identifier: ChainIdentifier,
    /// Count of covered operations verified.
    pub operations_verified: usize,
    /// Total count of emitted outputs verified against `accept_chain` and owning `decode_receipt` checks.
    pub emitted_outputs_verified: usize,
}

/// Direct two-arm return type of `run_chain_producer_contract`.
pub type ChainProducerContractReturn = Result<ChainProducerContractSummary, ChainContractFailure>;

/// Heap-allocated `Send` future returned by `run_chain_producer_contract`.
pub type ChainProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = ChainProducerContractReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature for `run_chain_producer_contract`.
pub type RunChainProducerContractFn = for<'a> fn(
    &'a ChainProducerContractDeps,
    ChainProducerContractParams,
    ChainProducerContractPayload,
) -> ChainProducerContractFuture<'a>;

/// Collaborator struct for `run_chain_consumer_contract` holding constructed [`ChainCallDeps`].
#[derive(Clone, Debug)]
pub struct ChainConsumerContractDeps {
    /// Registered `chain-port` dependency table exercised exclusively through [`super::call_chain`].
    pub call_deps: ChainCallDeps,
}

/// Parameters for `run_chain_consumer_contract`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainConsumerContractParams {
    /// Target chain member (`Base` or `ChainPq`).
    pub identifier: ChainIdentifier,
    /// Target registered endpoint ordinal within `call_deps`.
    pub endpoint_ordinal: ChainEndpointOrdinal,
    /// Non-empty set of post-admission operations covered by this contract run.
    pub covered_operations: BTreeSet<ChainOperation>,
    /// Positive number of seeded cases verified per covered operation.
    pub seeded_cases_per_operation: u16,
    /// Deterministic `32`-byte RNG seed governing seeded sample generation.
    pub deterministic_seed: [u8; 32],
}

/// Payload for `run_chain_consumer_contract` carrying persisted regression fixtures replayed ahead of seeded generation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainConsumerContractPayload {
    /// Minimal persisted regression fixtures replayed ahead of seeded generation.
    pub regression_fixtures: Vec<ChainCallRegressionFixture>,
}

/// Success summary returned by `run_chain_consumer_contract`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainConsumerContractSummary {
    /// Verified chain member (`Base` or `ChainPq`).
    pub identifier: ChainIdentifier,
    /// Total accepted valid and exact-bound cases verified.
    pub accepted_cases_verified: usize,
    /// Total unaccepted closed form-descriptor refusals verified.
    pub descriptor_refusals_verified: usize,
    /// Total inclusive-bound + adjacent out-of-bounds pairs verified.
    pub boundary_pairs_verified: usize,
    /// Total malformed-encoding `ValueRefusal` cases verified.
    pub malformed_value_refusals_verified: usize,
}

/// Direct two-arm return type of `run_chain_consumer_contract`.
pub type ChainConsumerContractReturn = Result<ChainConsumerContractSummary, ChainContractFailure>;

/// Heap-allocated `Send` future returned by `run_chain_consumer_contract`.
pub type ChainConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = ChainConsumerContractReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature for `run_chain_consumer_contract`.
pub type RunChainConsumerContractFn = for<'a> fn(
    &'a ChainConsumerContractDeps,
    ChainConsumerContractParams,
    ChainConsumerContractPayload,
) -> ChainConsumerContractFuture<'a>;

/// Package-internal boxed step return alias for `run_chain_producer_contract` and `run_chain_consumer_contract`.
pub(super) type BoxedContractStepReturn = Result<(), Box<ChainContractFailure>>;

/// Deterministic seeded consumer-contract batch pairing a covered post-admission [`ChainOperation`] with generated valid and malformed samples.
pub(super) struct SeededConsumerOperationBatch {
    pub(super) operation: ChainOperation,
    pub(super) valid_samples: Vec<OwnedChainCallSample>,
    pub(super) malformed_samples: Vec<OwnedChainCallSample>,
}
