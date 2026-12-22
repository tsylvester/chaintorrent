//! Public `#[cfg(any(test, feature = "test-support"))]` producer-contract and consumer-contract identifiers, parameter/payload/return types, signature aliases, and uniquely owned secret-free error surface for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use protocol_products::capsule_and_key_forms::SidecarEntryProduct;
use protocol_products::compatibility_suite::{
    CompatibilityStatementProduct, DeploymentHashCardProduct, ReleaseCompatibilitySetProduct,
};
use protocol_products::credential_forms::ParameterSetProduct;
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, EnvelopeSecretKeyProduct};
use protocol_products::merkle_commitment::{
    MerkleOutboardProduct, MerkleRootProduct, MerkleVerificationSecretProduct,
    MerkleVerifiedSliceProduct,
};
use protocol_products::piece_geometry::{GroupIndexProduct, PieceGeometryProduct};
use protocol_products::swarm_locators::SwarmLocatorProduct;

use crate::acceptance::ConsumptionStageCompositionRefusal;
use crate::declaration::{
    AttemptContext, ConsumptionInputSlot, ConsumptionOperationKind,
    ConsumptionStageExecutionContext, ConsumptionStageIdentifier,
    ConsumptionStageMemberDeclaration, ConsumptionStagePayload, ConsumptionStagePlanParams,
};
use crate::error::{ConsumptionStageDisposition, ConsumptionStageRefusalDetail};

use super::interface::ConsumptionStageCallDeps;

/// Inclusive minimum seeded `proptest` malformed-encoding sample budget per input slot (`1`).
pub const MIN_CONTRACT_SAMPLES_PER_SLOT: u16 = 1_u16;

/// Inclusive maximum seeded `proptest` malformed-encoding sample budget per input slot (`64`).
pub const MAX_CONTRACT_SAMPLES_PER_SLOT: u16 = 64_u16;

/// Closed identifier naming every producer-contract and consumer-contract check executed by [`super::run_consumption_stage_producer_contract`] and [`super::run_consumption_stage_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionStageContractCheck {
    /// Verifies submitted cases cover every operation in `declaration.accepted_operations()` (`"accepted_operation_coverage"`).
    AcceptedOperationCoverage,
    /// Verifies each producer case is admitted by `admit_consumption_stage_composition` (`"producer_acceptance_admission"`).
    ProducerAcceptanceAdmission,
    /// Verifies each producer output conforms to receipt decoders and computed `ConsumptionOutputFormDescriptor` (`"producer_output_form_conformance"`).
    ProducerOutputFormConformance,
    /// Verifies producer output diagnostics leak zero `MemoryOnly` secret material (`"producer_secret_free_diagnostics"`).
    ProducerSecretFreeDiagnostics,
    /// Verifies every accepted consumer case succeeds through `call_consumption_stage` (`"consumer_accepted_case_execution"`).
    ConsumerAcceptedCaseExecution,
    /// Verifies every unaccepted closed descriptor variant is refused by acceptance (`"consumer_unaccepted_variant_refusal"`).
    ConsumerUnacceptedVariantRefusal,
    /// Verifies every declared bound holds at the bound and refuses one step outside it (`"consumer_declared_bound_enforcement"`).
    ConsumerDeclaredBoundEnforcement,
    /// Verifies every seeded malformed-encoding sample yields `ConsumptionStageDisposition::ValueRefusal` (`"consumer_malformed_encoding_value_refusal"`).
    ConsumerMalformedEncodingValueRefusal,
    /// Verifies every pre-effect refusal returns exact `MemoryOnly` single-use inputs by move under constant-time equality (`"consumer_single_use_move_recovery"`).
    ConsumerSingleUseMoveRecovery,
    /// Verifies operation-mismatch and `Q17g` pairwise-algebra probes yield `ValueRefusal` (`"consumer_operation_mismatch_and_pairwise_refusal"`).
    ConsumerOperationMismatchAndPairwiseRefusal,
}

/// Closed identifier naming every output-conformance and diagnostic-secrecy defect detected by [`super::run_consumption_stage_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionStageConformanceDefect {
    /// `AttemptAuthorizationOutput::page_offset` disagreed with `AuthorizeAttemptInput::page_offset` (`"authorization_page_offset_mismatch"`).
    AuthorizationPageOffsetMismatch,
    /// `AttemptAuthorizationOutput::results.len()` exceeded `page_limit` or `plan_params.max_batch_size()` (`"authorization_result_count_exceeds_limit"`).
    AuthorizationResultCountExceedsLimit,
    /// `AttemptAuthorizationOutput::results` disagreed in length or 1-to-1 context order with `AuthorizeAttemptInput::attempt_contexts` (`"authorization_context_binding_mismatch"`).
    AuthorizationContextBindingMismatch,
    /// `AuthorizationDecisionKind::Authorized` was emitted without `QuorumAgreed` and `AdmittedWithinFreshnessWindow` (`"authorized_decision_without_agreed_quorum_or_fresh_device"`).
    AuthorizedDecisionWithoutAgreedQuorumOrFreshDevice,
    /// `AuthorizationDecisionKind::Authorized` was emitted with `observed_tier` absent or below `authorization_form.min_settlement_tier()` (`"authorized_decision_below_minimum_tier"`).
    AuthorizedDecisionBelowMinimumTier,
    /// `DecryptedPieceGroupOutput::deployment_id` failed `DeploymentId::decode_receipt` (`"decrypt_deployment_id_receipt_invalid"`).
    DecryptDeploymentIdReceiptInvalid,
    /// `DecryptedPieceGroupOutput::deployment_id` or `group_index` disagreed with `AttemptContext` (`"decrypt_deployment_or_group_binding_mismatch"`).
    DecryptDeploymentOrGroupBindingMismatch,
    /// `DecryptedPieceGroupOutput::decrypted_piece_range_count` disagreed with `UnwrapAndDecryptGroupInput::piece_range_count` (`"decrypt_piece_range_count_mismatch"`).
    DecryptPieceRangeCountMismatch,
    /// `DecryptedPieceGroupOutput::plaintext` disclosure mode disagreed with computed `DecryptedPlaintextOutputForm` (`"decrypt_plaintext_disclosure_mode_mismatch"`).
    DecryptPlaintextDisclosureModeMismatch,
    /// `DecryptedPlaintextOutput` verified slice failed `MerkleVerifiedSliceProduct::decode_receipt` (`"decrypt_plaintext_slice_receipt_invalid"`).
    DecryptPlaintextSliceReceiptInvalid,
    /// `DecryptedPlaintextOutput` verified root disagreed with slice root, `AttemptContext::asset_root`, or input `plaintext_root` (`"decrypt_plaintext_root_binding_mismatch"`).
    DecryptPlaintextRootBindingMismatch,
    /// `IntervalZeroizationOutput::action()` disagreed with `IntervalZeroizationAction::resolve_for_transfer_tier` (`"interval_zeroization_action_mismatch"`).
    IntervalZeroizationActionMismatch,
    /// `IntervalZeroizationOutput` retained single-use forms disagreed with caller `live_single_use_inputs` (`"interval_retained_single_use_forms_mismatch"`).
    IntervalRetainedSingleUseFormsMismatch,
    /// Raw bytes of a carried `MemoryOnly` single-use secret appeared in diagnostic output (`"secret_material_leaked_in_diagnostics"`).
    SecretMaterialLeakedInDiagnostics,
}

/// Shared collaborator struct handed to [`super::run_consumption_stage_producer_contract`] and [`super::run_consumption_stage_consumer_contract`].
pub struct ConsumptionStageContractDeps<'a> {
    /// Registered `consumption-stage-port` call collaborator map exercised through [`super::call_consumption_stage`].
    pub call_deps: &'a ConsumptionStageCallDeps,
    /// Static non-irreversible member declaration validated through [`crate::acceptance::admit_consumption_stage_composition`].
    pub declaration: &'a ConsumptionStageMemberDeclaration,
}

/// Move-only single contract execution case pairing fold-admitted [`ConsumptionStagePlanParams`] with move-only [`ConsumptionStagePayload`].
pub struct ConsumptionStageProducerCase {
    /// Fold-admitted plan parameters for this case.
    pub plan_params: ConsumptionStagePlanParams,
    /// Move-only invocation payload for this case.
    pub payload: ConsumptionStagePayload,
}

/// Parameters for [`super::run_consumption_stage_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsumptionStageProducerContractParams {
    /// Closed `consumption-stage-port` member identifier under test.
    pub identifier: ConsumptionStageIdentifier,
}

/// Move-only payload carrying the cases verified by [`super::run_consumption_stage_producer_contract`].
pub struct ConsumptionStageProducerContractPayload {
    /// Non-empty list of producer cases covering every operation in `declaration.accepted_operations()`.
    pub cases: Vec<ConsumptionStageProducerCase>,
}

/// Success summary returned directly by [`super::run_consumption_stage_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumptionStageProducerContractSuccessReturn {
    /// Total number of producer cases admitted, executed, and verified.
    pub cases_verified: usize,
    /// Ordered set of verified [`ConsumptionOperationKind`] operations.
    pub verified_operations: BTreeSet<ConsumptionOperationKind>,
}

/// Direct two-arm return alias for [`super::run_consumption_stage_producer_contract`].
pub type ConsumptionStageProducerContractReturn =
    Result<ConsumptionStageProducerContractSuccessReturn, ConsumptionStageContractError>;

/// Heap-allocated `Send` future alias returned by [`super::run_consumption_stage_producer_contract`].
pub type ConsumptionStageProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = ConsumptionStageProducerContractReturn> + Send + 'a>>;

/// Named function-pointer signature alias for [`super::run_consumption_stage_producer_contract`].
pub type ConsumptionStageProducerContractFn =
    for<'a> fn(
        &'a ConsumptionStageContractDeps<'a>,
        ConsumptionStageProducerContractParams,
        ConsumptionStageProducerContractPayload,
    ) -> ConsumptionStageProducerContractFuture<'a>;

/// Cloneable non-single-use baseline template for `UnwrapCredentialAndDecryptGroup` consumer-contract malformed-encoding, bound, and pairwise probes (`CR-07`).
#[derive(Clone)]
pub struct ConsumptionStageConsumerBaselineUnwrap {
    /// Fold-admitted `UnwrapCredentialAndDecryptGroup` plan parameters.
    pub plan_params: ConsumptionStagePlanParams,
    /// Per-run non-`SagaRun` correlation context.
    pub execution_context: ConsumptionStageExecutionContext,
    /// Validated per-attempt authorization context.
    pub attempt_context: AttemptContext,
    /// Deployment hash-card product.
    pub hash_card: DeploymentHashCardProduct,
    /// Compatibility-statement product.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Release compatibility-set product.
    pub release_compatibility_set: ReleaseCompatibilitySetProduct,
    /// Piece-geometry product.
    pub piece_geometry: PieceGeometryProduct,
    /// Target group-index product.
    pub group_index: GroupIndexProduct,
    /// Ciphertext Merkle verified-slice product.
    pub ciphertext_slice: MerkleVerifiedSliceProduct,
    /// Sidecar Merkle verified-slice product.
    pub sidecar_slice: MerkleVerifiedSliceProduct,
    /// Option C1 plaintext Merkle root product.
    pub plaintext_root: MerkleRootProduct,
    /// Optional Option C1 plaintext Bao outboard product.
    pub plaintext_outboard: Option<MerkleOutboardProduct>,
    /// Optional keyed-disclosure Merkle verification-secret product.
    pub verification_secret: Option<MerkleVerificationSecretProduct>,
    /// Deployment ciphertext swarm-locator product.
    pub ciphertext_locator: SwarmLocatorProduct,
    /// Deployment sidecar swarm-locator product.
    pub sidecar_locator: SwarmLocatorProduct,
    /// Credential-KEM parameter-set product.
    pub parameter_set: ParameterSetProduct,
    /// Recipient credential-envelope product.
    pub envelope: EnvelopeProduct,
    /// Recipient envelope secret-key product.
    pub envelope_secret_key: EnvelopeSecretKeyProduct,
    /// Header-sidecar entry product.
    pub sidecar_entry: SidecarEntryProduct,
    /// Valid seekable piece-range count (`1..=MAX_DECRYPT_PIECE_RANGE_COUNT`).
    pub piece_range_count: u32,
}

/// Parameters for [`super::run_consumption_stage_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConsumptionStageConsumerContractParams {
    /// Closed `consumption-stage-port` member identifier under test.
    pub identifier: ConsumptionStageIdentifier,
    /// Deterministic PRNG seed governing `proptest` malformed-encoding probes and canary secret generation.
    pub seed: u64,
    /// Number of seeded malformed-encoding samples executed per input slot (`MIN_CONTRACT_SAMPLES_PER_SLOT..=MAX_CONTRACT_SAMPLES_PER_SLOT`).
    pub malformed_samples_per_slot: u16,
}

/// Move-only payload carrying accepted cases and optional unwrap baseline template for [`super::run_consumption_stage_consumer_contract`].
pub struct ConsumptionStageConsumerContractPayload {
    /// Non-empty list of accepted cases covering every operation in `declaration.accepted_operations()`.
    pub accepted_cases: Vec<ConsumptionStageProducerCase>,
    /// Required cloneable unwrap baseline when `declaration.accepted_operations()` contains `UnwrapCredentialAndDecryptGroup`.
    pub baseline_unwrap: Option<ConsumptionStageConsumerBaselineUnwrap>,
}

/// Success summary returned directly by [`super::run_consumption_stage_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumptionStageConsumerContractSuccessReturn {
    /// Number of accepted cases verified to succeed through `call_consumption_stage`.
    pub accepted_cases_verified: usize,
    /// Number of unaccepted closed descriptor variants verified to be refused by acceptance.
    pub unaccepted_variants_refused: usize,
    /// Number of declared bound checks verified at the bound and one step outside it.
    pub bound_checks_verified: usize,
    /// Number of seeded malformed-encoding samples verified to return `ValueRefusal`.
    pub malformed_samples_refused: usize,
    /// Number of single-use move recoveries verified under constant-time equality (`CR-07`).
    pub single_use_recoveries_verified: usize,
}

/// Direct two-arm return alias for [`super::run_consumption_stage_consumer_contract`].
pub type ConsumptionStageConsumerContractReturn =
    Result<ConsumptionStageConsumerContractSuccessReturn, ConsumptionStageContractError>;

/// Heap-allocated `Send` future alias returned by [`super::run_consumption_stage_consumer_contract`].
pub type ConsumptionStageConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = ConsumptionStageConsumerContractReturn> + Send + 'a>>;

/// Named function-pointer signature alias for [`super::run_consumption_stage_consumer_contract`].
pub type ConsumptionStageConsumerContractFn =
    for<'a> fn(
        &'a ConsumptionStageContractDeps<'a>,
        ConsumptionStageConsumerContractParams,
        ConsumptionStageConsumerContractPayload,
    ) -> ConsumptionStageConsumerContractFuture<'a>;

/// Uniquely owned secret-free contract error returned by [`super::run_consumption_stage_producer_contract`] and [`super::run_consumption_stage_consumer_contract`] (`CR-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsumptionStageContractError {
    /// Contract runner received an empty case list.
    EmptyContractCases,
    /// Consumer contract sample count fell outside `MIN_CONTRACT_SAMPLES_PER_SLOT..=MAX_CONTRACT_SAMPLES_PER_SLOT`.
    InvalidSampleCount {
        /// Supplied sample count per slot.
        actual_samples: u16,
        /// Inclusive minimum admitted samples per slot.
        min_samples: u16,
        /// Inclusive maximum admitted samples per slot.
        max_samples: u16,
    },
    /// Submitted cases omitted an operation admitted by `declaration.accepted_operations()`.
    MissingAcceptedOperationCoverage {
        /// Lowest uncovered operation in ascending derived `Ord` order.
        missing_operation: ConsumptionOperationKind,
    },
    /// Declaration admits `UnwrapCredentialAndDecryptGroup` but `payload.baseline_unwrap` was `None`.
    MissingBaselineUnwrapForConsumerContract,
    /// Requested member identifier was absent from `call_deps.members` or disagreed with `declaration.identifier()`.
    UnselectedContractIdentifier {
        /// Rejected member identifier.
        identifier: ConsumptionStageIdentifier,
    },
    /// Producer case at `case_index` was rejected by [`crate::acceptance::admit_consumption_stage_composition`].
    ProducerInputRejectedByAcceptance {
        /// Zero-based index of the rejected producer case.
        case_index: usize,
        /// Exact composition refusal returned by acceptance.
        refusal: ConsumptionStageCompositionRefusal,
    },
    /// Consumer baseline unwrap template was rejected by [`crate::acceptance::admit_consumption_stage_composition`].
    ConsumerBaselineRejectedByAcceptance {
        /// Exact composition refusal returned by acceptance.
        refusal: ConsumptionStageCompositionRefusal,
    },
    /// Admitted producer case at `case_index` failed when invoked through [`super::call_consumption_stage`].
    ProducerCallFailed {
        /// Zero-based index of the failing producer case.
        case_index: usize,
        /// Concrete-independent disposition returned by `call_consumption_stage`.
        disposition: ConsumptionStageDisposition,
        /// Cloned family refusal detail when present.
        refusal_detail: Option<ConsumptionStageRefusalDetail>,
        /// Whether the error carried an opaque member source.
        has_member_source: bool,
    },
    /// Producer output at `case_index` belonged to a different operation arm than planned.
    ProducerOutputOperationMismatch {
        /// Zero-based index of the mismatched producer case.
        case_index: usize,
        /// Expected consumption operation kind.
        expected_operation: ConsumptionOperationKind,
    },
    /// Producer output at `case_index` violated output-form conformance or secret-free diagnostic rules.
    ProducerOutputConformanceViolation {
        /// Zero-based index of the violating producer case.
        case_index: usize,
        /// Contract check that detected the violation.
        check: ConsumptionStageContractCheck,
        /// Exact conformance or diagnostic defect detected.
        defect: ConsumptionStageConformanceDefect,
    },
    /// Accepted consumer case at `case_index` failed when invoked through [`super::call_consumption_stage`].
    ConsumerAcceptedCaseFailed {
        /// Zero-based index of the failing accepted consumer case.
        case_index: usize,
        /// Concrete-independent disposition returned by `call_consumption_stage`.
        disposition: ConsumptionStageDisposition,
        /// Cloned family refusal detail when present.
        refusal_detail: Option<ConsumptionStageRefusalDetail>,
        /// Whether the error carried an opaque member source.
        has_member_source: bool,
    },
    /// An unaccepted closed descriptor variant was erroneously admitted by acceptance.
    UnacceptedVariantAdmitted {
        /// Contract check that detected the admission.
        check: ConsumptionStageContractCheck,
        /// Input slot whose unaccepted variant was admitted.
        slot: ConsumptionInputSlot,
    },
    /// Acceptance refused a configuration lying exactly at a declared bound.
    DeclaredBoundAdmittanceViolation {
        /// Contract check that detected the bound failure.
        check: ConsumptionStageContractCheck,
        /// Input slot associated with the declared bound.
        slot: ConsumptionInputSlot,
    },
    /// Acceptance or `call_consumption_stage` admitted a configuration lying one step outside a declared bound.
    DeclaredBoundRefusalViolation {
        /// Contract check that detected the bound breach.
        check: ConsumptionStageContractCheck,
        /// Input slot associated with the declared bound.
        slot: ConsumptionInputSlot,
    },
    /// A seeded malformed-encoding probe unexpectedly returned `Ok(_)`.
    MalformedEncodingAccepted {
        /// Input slot carrying the malformed product.
        slot: ConsumptionInputSlot,
        /// Zero-based sample index of the accepted malformed probe.
        sample_index: u16,
    },
    /// A seeded malformed-encoding probe returned an error disposition other than `ValueRefusal`.
    MalformedEncodingWrongDisposition {
        /// Input slot carrying the malformed product.
        slot: ConsumptionInputSlot,
        /// Zero-based sample index of the probe.
        sample_index: u16,
        /// Actual non-`ValueRefusal` disposition returned.
        actual_disposition: ConsumptionStageDisposition,
    },
    /// A pre-effect refusal dropped, reordered, or altered carried `MemoryOnly` single-use decrypt inputs (`CR-07`).
    SingleUseMoveRecoveryViolation {
        /// Input slot being probed when move recovery failed.
        slot: ConsumptionInputSlot,
        /// Expected number of recovered single-use inputs.
        expected_count: usize,
        /// Actual number of recovered single-use inputs (or mismatched count).
        actual_count: usize,
    },
    /// Diagnostic `Debug` or `Display` text leaked raw bytes of a carried `MemoryOnly` single-use secret (`CR-07`).
    DiagnosticSecretLeakDetected {
        /// Contract check that detected the leak.
        check: ConsumptionStageContractCheck,
    },
    /// An operation-mismatch or `Q17g` pairwise-envelope probe was accepted or returned a non-`ValueRefusal` disposition.
    OperationMismatchOrPairwiseAccepted {
        /// Input slot associated with the breached probe.
        slot: ConsumptionInputSlot,
    },
}
