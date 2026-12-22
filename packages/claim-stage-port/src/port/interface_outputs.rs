//! Validated stage outputs, settlement-observation sum, named `Send`-future aliases, and dynamically dispatchable [`IClaimStagePort`] trait for [`super`] (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, ObservedSettlementOutcome, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion,
};
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::DeploymentHashCardProduct;
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofProduct, DeliveryPurpose, DeliveryStatementProduct,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, DeploymentId, EntitlementId, IntervalIndex,
    ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{EnvelopeAlgebraIdentifier, EnvelopeProduct};
use protocol_products::intent_and_voucher_forms::{ClaimVoucherFormDescriptor, VoucherNonce};
use protocol_products::merkle_commitment::MerkleRootProduct;
use protocol_products::piece_geometry::PieceGeometryProduct;
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorProduct};

use crate::declaration::{
    IssuanceHandoverPolicy, ParameterSetLifecycleAction, SidecarMutationPolicy,
};
use crate::error::ClaimStageError;

use super::interface_error::ClaimStagePortValidationError;
use super::interface_inputs::ClaimStagePayload;
use super::interface_values::{
    ClaimStageObservationParams, ClaimStageObservationPayload, ClaimStagePortParams,
};

/// Constructor parameters for [`ClaimAuthorityReceiptOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimAuthorityReceiptOutputConstructorParams {
    /// Settled `CT-CLAIM-VOUCHER-V1` wire form.
    pub voucher_form: ClaimVoucherFormDescriptor,
    /// Explicit spent `VoucherNonce` (`PC-03`, `X33`).
    pub spent_voucher_nonce: VoucherNonce,
    /// Non-zero `64`-byte verifier key identifier (`PC-07`).
    pub verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Claimant principal aligned with `voucher_form.principal_form()`.
    pub claimant_principal: PrincipalId,
    /// Newly registered claimant parameter-set form descriptor.
    pub claimant_parameter_set_form: ParameterSetFormDescriptor,
    /// Newly registered claimant parameter-set digest.
    pub claimant_parameter_set_digest: ParameterSetDigest,
    /// Bound compatibility suite identifier.
    pub compatibility_suite_id: CompatibilitySuiteId,
    /// Bounded (`1..=MAX_CLAIM_SET_RECORD_COUNT`), duplicate-free claimed deployment IDs (`PC-06`).
    pub claimed_deployment_ids: Vec<DeploymentId>,
    /// `MerkleObjectRole::ClaimSet` Merkle root product (`PC-06`).
    pub claim_set_root: MerkleRootProduct,
    /// Simultaneous live parameter-set count bounded to `2..=32` (`PC-05`, `CD-06`, `LC-09`).
    pub live_parameter_set_count: u16,
    /// Non-`SagaRun` durable execution idempotency scope.
    pub execution_scope: ExecutionIdempotencyScopeKind,
    /// Durable output-slot custody mode.
    pub custody_mode: OutputSlotCustodyMode,
    /// Additive settlement outcome-record schema version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Lease fencing token authorizing this settlement write.
    pub fencing_token: FencingToken,
    /// Settlement timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub settled_at_unix_millis: u64,
}

/// Two-arm boundary admission return alias for [`ClaimAuthorityReceiptOutput::try_new`].
pub type ClaimAuthorityReceiptOutputReturn =
    Result<ClaimAuthorityReceiptOutput, ClaimStagePortValidationError>;

/// Validated settled authority receipt emitted by `ClaimStageOperation::ClaimEscrow` (`PC-03`, `PC-05`, `PC-06`, `PC-07`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimAuthorityReceiptOutput {
    pub(super) voucher_form: ClaimVoucherFormDescriptor,
    pub(super) spent_voucher_nonce: VoucherNonce,
    pub(super) verifier_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) claimant_principal: PrincipalId,
    pub(super) claimant_parameter_set_form: ParameterSetFormDescriptor,
    pub(super) claimant_parameter_set_digest: ParameterSetDigest,
    pub(super) compatibility_suite_id: CompatibilitySuiteId,
    pub(super) claimed_deployment_ids: Vec<DeploymentId>,
    pub(super) claim_set_root: MerkleRootProduct,
    pub(super) live_parameter_set_count: u16,
    pub(super) execution_scope: ExecutionIdempotencyScopeKind,
    pub(super) custody_mode: OutputSlotCustodyMode,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) fencing_token: FencingToken,
    pub(super) settled_at_unix_millis: u64,
}

/// Constructor parameters for [`ClaimHandoverAcceptanceOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimHandoverAcceptanceOutputConstructorParams {
    /// Handed-over escrow issuance-secret form descriptor.
    pub issuance_secret_form: IssuanceSecretFormDescriptor,
    /// Handover policy (must be [`IssuanceHandoverPolicy::EncryptedWithCompatibilityProof`]).
    pub handover_policy: IssuanceHandoverPolicy,
    /// Recipient envelope algebra protecting the handed-over secret.
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Single-use output custody mode (must be [`OutputSlotCustodyMode::EncryptedSingleUseClaimOnce`]).
    pub custody_mode: OutputSlotCustodyMode,
    /// Escrow parameter-set digest bound to the handed-over issuance secret.
    pub parameter_set_digest: ParameterSetDigest,
    /// Encrypted handover envelope matching `envelope_algebra`.
    pub encrypted_handover_envelope: EnvelopeProduct,
    /// Verified compatibility delivery statement.
    pub verified_compatibility_statement: DeliveryStatementProduct,
    /// Verified compatibility delivery proof matching `verified_compatibility_statement.form_descriptor().expected_proof_form()`.
    pub verified_compatibility_proof: DeliveryProofProduct,
}

/// Two-arm boundary admission return alias for [`ClaimHandoverAcceptanceOutput::try_new`].
pub type ClaimHandoverAcceptanceOutputReturn =
    Result<ClaimHandoverAcceptanceOutput, ClaimStagePortValidationError>;

/// Validated move-only (`!Clone`, `!Copy`) `CD-06` encrypted single-use handover acceptance output enforcing single delivery by move.
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimHandoverAcceptanceOutput {
    pub(super) issuance_secret_form: IssuanceSecretFormDescriptor,
    pub(super) handover_policy: IssuanceHandoverPolicy,
    pub(super) envelope_algebra: EnvelopeAlgebraIdentifier,
    pub(super) custody_mode: OutputSlotCustodyMode,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) encrypted_handover_envelope: EnvelopeProduct,
    pub(super) verified_compatibility_statement: DeliveryStatementProduct,
    pub(super) verified_compatibility_proof: DeliveryProofProduct,
}

/// Move-only (`!Clone`, `!Copy`) settled output bundle for `ClaimStageOperation::ClaimEscrow`.
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimEscrowOutput {
    /// Settled escrow-claim authority receipt.
    pub authority_receipt: ClaimAuthorityReceiptOutput,
    /// Optional move-only `CD-06` encrypted handover acceptance output.
    pub handover_acceptance: Option<ClaimHandoverAcceptanceOutput>,
}

/// Constructor parameters for [`AddedSidecarOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddedSidecarOutputConstructorParams {
    /// Target live deployment identifier.
    pub deployment_id: DeploymentId,
    /// Newly live parameter-set digest bound to the appended sidecar.
    pub parameter_set_digest: ParameterSetDigest,
    /// Uniform sidecar entry form descriptor.
    pub sidecar_entry_form: SidecarEntryFormDescriptor,
    /// Appended `MerkleObjectRole::Sidecar` Merkle root product.
    pub sidecar_root: MerkleRootProduct,
    /// Bounded (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`), uniform-form, duplicate-free `DeploymentSidecar` locators.
    pub sidecar_locators: Vec<SwarmLocatorProduct>,
    /// Unchanged `MerkleObjectRole::Ciphertext` Merkle root proving zero re-encryption (`LC-09`).
    pub unchanged_ciphertext_root: MerkleRootProduct,
    /// Sidecar mutation policy (must be [`SidecarMutationPolicy::AppendForNewlyLiveSet`]).
    pub mutation_policy: SidecarMutationPolicy,
    /// Lease fencing token authorizing this settlement write.
    pub fencing_token: FencingToken,
    /// Settlement timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub settled_at_unix_millis: u64,
}

/// Two-arm boundary admission return alias for [`AddedSidecarOutput::try_new`].
pub type AddedSidecarOutputReturn = Result<AddedSidecarOutput, ClaimStagePortValidationError>;

/// Validated settled output emitted by `ClaimStageOperation::AddSidecar` proving zero ciphertext re-encryption (`LC-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddedSidecarOutput {
    pub(super) deployment_id: DeploymentId,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) sidecar_entry_form: SidecarEntryFormDescriptor,
    pub(super) sidecar_root: MerkleRootProduct,
    pub(super) sidecar_locators: Vec<SwarmLocatorProduct>,
    pub(super) sidecar_locator_form: SwarmLocatorForm,
    pub(super) unchanged_ciphertext_root: MerkleRootProduct,
    pub(super) mutation_policy: SidecarMutationPolicy,
    pub(super) fencing_token: FencingToken,
    pub(super) settled_at_unix_millis: u64,
}

/// Constructor parameters for [`SuccessorHashCardOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccessorHashCardOutputConstructorParams {
    /// Published successor deployment hash-card product.
    pub hash_card: DeploymentHashCardProduct,
    /// Successor deployment identifier.
    pub deployment_id: DeploymentId,
    /// Successor piece-geometry product.
    pub piece_geometry: PieceGeometryProduct,
    /// `MerkleObjectRole::Plaintext` root whose disclosure mode is admitted by `hash_card.form_descriptor()`.
    pub plaintext_root: MerkleRootProduct,
    /// `MerkleObjectRole::Ciphertext` root product.
    pub ciphertext_root: MerkleRootProduct,
    /// Uniform covered sidecar entry form descriptor.
    pub sidecar_entry_form: SidecarEntryFormDescriptor,
    /// Bounded (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`), uniform-form, duplicate-free `DeploymentCiphertext` locators.
    pub ciphertext_locators: Vec<SwarmLocatorProduct>,
    /// Bounded (`1..=MAX_SUCCESSOR_SIDECAR_LOCATORS`), uniform-form, duplicate-free `DeploymentSidecar` locators.
    pub sidecar_locators: Vec<SwarmLocatorProduct>,
    /// Bounded (`2..=32`), duplicate-free covered live parameter-set digests.
    pub covered_parameter_set_digests: Vec<ParameterSetDigest>,
    /// Lease fencing token authorizing this settlement write.
    pub fencing_token: FencingToken,
    /// Settlement timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub settled_at_unix_millis: u64,
}

/// Two-arm boundary admission return alias for [`SuccessorHashCardOutput::try_new`].
pub type SuccessorHashCardOutputReturn =
    Result<SuccessorHashCardOutput, ClaimStagePortValidationError>;

/// Validated settled output emitted by `ClaimStageOperation::PublishSuccessor` covering all live parameter sets (`PC-05`, `CD-06`, `LC-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccessorHashCardOutput {
    pub(super) hash_card: DeploymentHashCardProduct,
    pub(super) deployment_id: DeploymentId,
    pub(super) piece_geometry: PieceGeometryProduct,
    pub(super) plaintext_root: MerkleRootProduct,
    pub(super) ciphertext_root: MerkleRootProduct,
    pub(super) sidecar_entry_form: SidecarEntryFormDescriptor,
    pub(super) ciphertext_locators: Vec<SwarmLocatorProduct>,
    pub(super) ciphertext_locator_form: SwarmLocatorForm,
    pub(super) sidecar_locators: Vec<SwarmLocatorProduct>,
    pub(super) sidecar_locator_form: SwarmLocatorForm,
    pub(super) covered_parameter_set_digests: Vec<ParameterSetDigest>,
    pub(super) fencing_token: FencingToken,
    pub(super) settled_at_unix_millis: u64,
}

/// Constructor parameters for [`MigratedCredentialOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigratedCredentialOutputConstructorParams {
    /// Verified delivery statement admitting [`DeliveryPurpose::Replacement`].
    pub delivery_statement: DeliveryStatementProduct,
    /// Verified delivery proof matching `delivery_statement.form_descriptor().expected_proof_form()` and admitting `Replacement`.
    pub delivery_proof: DeliveryProofProduct,
    /// Wrapped replacement credential envelope matching `delivery_statement.form_descriptor().envelope_form()`.
    pub wrapped_credential_envelope: EnvelopeProduct,
    /// Migrated entitlement identifier.
    pub entitlement_id: EntitlementId,
    /// Strictly post-genesis replacement interval (`PostGenesisPositive`).
    pub new_interval: IntervalIndex,
    /// Delivery purpose (must be [`DeliveryPurpose::Replacement`]).
    pub purpose: DeliveryPurpose,
    /// Target claimant parameter-set digest.
    pub claimant_parameter_set_digest: ParameterSetDigest,
    /// Lease fencing token authorizing this settlement write.
    pub fencing_token: FencingToken,
    /// Settlement timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub settled_at_unix_millis: u64,
}

/// Two-arm boundary admission return alias for [`MigratedCredentialOutput::try_new`].
pub type MigratedCredentialOutputReturn =
    Result<MigratedCredentialOutput, ClaimStagePortValidationError>;

/// Validated settled output emitted by `ClaimStageOperation::ReplaceCredential` (`CD-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigratedCredentialOutput {
    pub(super) delivery_statement: DeliveryStatementProduct,
    pub(super) delivery_proof: DeliveryProofProduct,
    pub(super) wrapped_credential_envelope: EnvelopeProduct,
    pub(super) entitlement_id: EntitlementId,
    pub(super) new_interval: IntervalIndex,
    pub(super) purpose: DeliveryPurpose,
    pub(super) claimant_parameter_set_digest: ParameterSetDigest,
    pub(super) fencing_token: FencingToken,
    pub(super) settled_at_unix_millis: u64,
}

/// Constructor parameters for [`RetiredParameterSetOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetiredParameterSetOutputConstructorParams {
    /// Retired parameter-set digest.
    pub retired_parameter_set_digest: ParameterSetDigest,
    /// Lifecycle action (must be [`ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements`]).
    pub lifecycle_action: ParameterSetLifecycleAction,
    /// Remaining live entitlement count (enforced `== 0`).
    pub remaining_live_entitlement_count: u64,
    /// Non-`SagaRun` durable execution idempotency scope.
    pub execution_scope: ExecutionIdempotencyScopeKind,
    /// Durable output-slot custody mode.
    pub custody_mode: OutputSlotCustodyMode,
    /// Additive settlement outcome-record schema version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Lease fencing token authorizing this settlement write.
    pub fencing_token: FencingToken,
    /// Settlement timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub settled_at_unix_millis: u64,
}

/// Two-arm boundary admission return alias for [`RetiredParameterSetOutput::try_new`].
pub type RetiredParameterSetOutputReturn =
    Result<RetiredParameterSetOutput, ClaimStagePortValidationError>;

/// Validated settled output emitted by `ClaimStageOperation::RetireParameterSet` enforcing zero remaining live entitlements (`LC-09`, `CD-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetiredParameterSetOutput {
    pub(super) retired_parameter_set_digest: ParameterSetDigest,
    pub(super) lifecycle_action: ParameterSetLifecycleAction,
    pub(super) remaining_live_entitlement_count: u64,
    pub(super) execution_scope: ExecutionIdempotencyScopeKind,
    pub(super) custody_mode: OutputSlotCustodyMode,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) fencing_token: FencingToken,
    pub(super) settled_at_unix_millis: u64,
}

/// Closed move-only (`!Clone`, `!Copy`) stage output sum returned directly from [`IClaimStagePort::invoke`].
#[derive(Debug, PartialEq, Eq)]
pub enum ClaimStageOutput {
    /// Settled `ClaimEscrow` authority receipt and optional single-use handover acceptance.
    ClaimEscrow(Box<ClaimEscrowOutput>),
    /// Settled `AddSidecar` zero-re-encryption sidecar append receipt.
    AddSidecar(Box<AddedSidecarOutput>),
    /// Settled `PublishSuccessor` live-set-complete hash-card publication receipt.
    PublishSuccessor(Box<SuccessorHashCardOutput>),
    /// Settled `ReplaceCredential` voluntary replacement receipt.
    ReplaceCredential(Box<MigratedCredentialOutput>),
    /// Settled `RetireParameterSet` zero-entitlement retirement receipt.
    RetireParameterSet(Box<RetiredParameterSetOutput>),
}

/// Closed move-only (`!Clone`, `!Copy`) settlement observation sum returned directly from [`IClaimStagePort::observe_settlement`].
#[derive(Debug, PartialEq, Eq)]
pub enum ClaimStageSettlementObservation {
    /// No prior settled output or refused outcome is recorded for the observed key and identity.
    Unrecorded,
    /// A settled [`ClaimStageOutput`] was observed for the queried key and identity.
    SettledOutput(Box<ClaimStageOutput>),
    /// A settled data-only refused [`ObservedSettlementOutcome`] was observed.
    RefusedOutcome(ObservedSettlementOutcome),
}

/// Direct two-arm return alias for [`IClaimStagePort::invoke`].
pub type ClaimStagePortReturn = Result<ClaimStageOutput, ClaimStageError>;

/// Named heap-allocated `Send`-future alias returned by [`IClaimStagePort::invoke`].
pub type ClaimStageCallFuture<'a> = Pin<Box<dyn Future<Output = ClaimStagePortReturn> + Send + 'a>>;

/// Direct two-arm return alias for [`IClaimStagePort::observe_settlement`].
pub type ClaimStageObservationReturn = Result<ClaimStageSettlementObservation, ClaimStageError>;

/// Named heap-allocated `Send`-future alias returned by [`IClaimStagePort::observe_settlement`].
pub type ClaimStageObservationFuture<'a> =
    Pin<Box<dyn Future<Output = ClaimStageObservationReturn> + Send + 'a>>;

/// Cohesive dynamically dispatchable `Send`-future port trait for `claim-stage-port` executing irreversible write-path claim operations and lapsed-lease settlement observation without leaking concrete or adapter types (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-04, X33, BRANCH-PORT-TRAIT-DYN-SEND-DISPATCH, BRANCH-OBSERVATION-KIND-ORDER-AND-PROJECTIONS
/// // Contract: any Send + Sync implementer of IClaimStagePort coerces to &dyn IClaimStagePort and resolves Send futures cleanly via invoke and observe_settlement.
/// // Arrange: a minimal Send + Sync stub implementing IClaimStagePort returning Unrecorded on observe_settlement.
/// // Act: coerce to &dyn IClaimStagePort, verify Send bound on the returned future, and poll observe_settlement to Ready.
/// // Assert: observe_settlement returns Ok(ClaimStageSettlementObservation::Unrecorded) with kind Unrecorded.
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, SettlementOutcomeRecordVersion,
/// };
/// use claim_stage_port::declaration::{
///     ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode, ClaimStageInputSlot,
///     ClaimStageOperation, ClaimStagePlanParameters, ClaimStagePlanParametersConstructorParams,
///     FirstFinderDependencyPolicy, IssuanceHandoverPolicy, MAX_CLAIM_SET_RECORD_COUNT,
///     MAX_VOUCHER_VALIDITY_WINDOW_SECONDS, MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
///     ParameterSetLifecycleAction, SidecarMutationPolicy, VerifierKeyStatusPolicy,
/// };
/// use claim_stage_port::error::{
///     ClaimStageError, ClaimStagePreEffectRefusalDetail, ClaimStagePreEffectRefusalParams,
///     ClaimStageSlot,
/// };
/// use claim_stage_port::port::{
///     ClaimStageCallFuture, ClaimStageDeduplicationIdentity,
///     ClaimStageDeduplicationIdentityConstructorParams, ClaimStageObservationFuture,
///     ClaimStageObservationKind, ClaimStageObservationParams, ClaimStageObservationPayload,
///     ClaimStagePayload, ClaimStagePortParams, ClaimStageSettlementObservation, IClaimStagePort,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentNonce,
///     IntentNonceConstructorParams,
/// };
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
///
/// struct UnrecordedStubPort;
///
/// impl IClaimStagePort for UnrecordedStubPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: ClaimStagePortParams,
///         payload: ClaimStagePayload,
///     ) -> ClaimStageCallFuture<'a> {
///         Box::pin(async move {
///             Err(ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
///                 detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
///                     operation: ClaimStageOperation::RetireParameterSet,
///                     expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Intent),
///                 },
///                 unconsumed_inputs: payload.into_unconsumed_inputs(),
///             }))
///         })
///     }
///
///     fn observe_settlement<'a>(
///         &'a self,
///         _params: ClaimStageObservationParams,
///         _payload: ClaimStageObservationPayload,
///     ) -> ClaimStageObservationFuture<'a> {
///         Box::pin(async { Ok(ClaimStageSettlementObservation::Unrecorded) })
///     }
/// }
///
/// fn assert_send_future<F: Future + Send>(future: F) -> F {
///     future
/// }
///
/// // Arrange
/// let stub = UnrecordedStubPort;
/// let port: &dyn IClaimStagePort = &stub;
/// let plan_params = ClaimStagePlanParameters::try_new(ClaimStagePlanParametersConstructorParams {
///     operation: ClaimStageOperation::RetireParameterSet,
///     finality_mode: ClaimStageFinalityMode::Terminal,
///     crash_repetition_policy: ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
///     first_finder_dependency: FirstFinderDependencyPolicy::Independent,
///     issuance_handover_policy: IssuanceHandoverPolicy::None,
///     verifier_key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
///     sidecar_mutation_policy: SidecarMutationPolicy::Unchanged,
///     parameter_set_lifecycle_action: ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
///     caip2_namespace: Caip2ChainNamespace::ChainPq,
///     max_claim_set_records: MAX_CLAIM_SET_RECORD_COUNT,
///     live_parameter_set_count: MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
///     max_voucher_validity_window_seconds: MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
///     execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
/// })
/// .expect("valid plan parameters");
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x33_u8; 32],
///         stage_identity_digest: [0x44_u8; 64],
///         issued_at_unix_millis: 1_900_000_000_000,
///     },
/// )
/// .expect("valid idempotency key");
/// let deduplication_identity = ClaimStageDeduplicationIdentity::try_new(
///     ClaimStageDeduplicationIdentityConstructorParams {
///         operation: ClaimStageOperation::RetireParameterSet,
///         caip2_chain_id: Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///             namespace: Caip2ChainNamespace::ChainPq,
///             chain_id: 512_001,
///         })
///         .expect("valid chain id"),
///         acting_identity: PrincipalId::try_new(PrincipalIdConstructorParams {
///             form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///             view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///                 bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///             }),
///         })
///         .expect("valid principal"),
///         intent_nonce: IntentNonce::try_new(IntentNonceConstructorParams {
///             replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///             counter: 1,
///         })
///         .expect("valid intent nonce"),
///         voucher_spend: None,
///     },
/// )
/// .expect("valid deduplication identity");
///
/// // Act
/// let mut fut = assert_send_future(port.observe_settlement(
///     ClaimStageObservationParams { plan_params },
///     ClaimStageObservationPayload {
///         idempotency_key,
///         deduplication_identity,
///     },
/// ));
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
/// let poll = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// match poll {
///     Poll::Ready(Ok(observation)) => {
///         assert_eq!(observation.kind(), ClaimStageObservationKind::Unrecorded);
///     }
///     Poll::Ready(Err(err)) => panic!("expected Ok(Unrecorded), got Err({err:?})"),
///     Poll::Pending => panic!("expected Ready(Ok(Unrecorded)), got Pending"),
/// }
/// ```
pub trait IClaimStagePort: Send + Sync {
    /// Executes or resumes a claim-stage operation under validated plan parameters and move-only execution payload, returning [`ClaimStageOutput`] or [`ClaimStageError`] directly inside a `Send` future.
    fn invoke<'a>(
        &'a self,
        params: ClaimStagePortParams,
        payload: ClaimStagePayload,
    ) -> ClaimStageCallFuture<'a>;

    /// Observes durable settlement state for lapsed-lease reconciliation under validated plan parameters and signature-byte-free explicit-nonce identity, returning [`ClaimStageSettlementObservation`] or [`ClaimStageError`] directly inside a `Send` future.
    fn observe_settlement<'a>(
        &'a self,
        params: ClaimStageObservationParams,
        payload: ClaimStageObservationPayload,
    ) -> ClaimStageObservationFuture<'a>;
}
