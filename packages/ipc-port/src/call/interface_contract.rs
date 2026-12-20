//! Internal `pub(super)` named structs and named `Result` aliases for `test-support` producer and consumer contract runners in [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use protocol_products::deployment_identity::PrincipalId;

use crate::acceptance::IpcAcceptedForms;
use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct,
    IpcFrameBoundFormDescriptor, IpcFrameEnvelopeFormDescriptor, IpcIdentifier,
    IpcOperationIdentifier, IpcPlanParameters, IpcPresenceConfirmationSurface,
    IpcPresenceNonceFormDescriptor, IpcPresenceReceiptFormDescriptor, SingleUsePresenceNonce,
};
use crate::port::IpcPortAuthorityBinding;

use super::interface::{
    IpcCallDeps, IpcCallParams, IpcCallPayload, IpcContractFixturePayload, IpcContractViolation,
};

/// Named authority-tier and idempotency-key policy extracted from declared outbound frame forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct OutboundFramePolicy {
    pub(super) authority_tier: IpcCallerAuthorityTier,
    pub(super) requires_idempotency_key: bool,
}

/// Enumerated structurally valid form combination and matching handle-scoped plan/authority bindings.
#[derive(Clone, Debug)]
pub(super) struct AcceptedFormCombination {
    pub(super) frame_bound: IpcFrameBoundFormDescriptor,
    pub(super) inbound_frame_form: IpcFrameEnvelopeFormDescriptor,
    pub(super) caller_principal_form: IpcControlPrincipalFormDescriptor,
    pub(super) presence_nonce_form: Option<IpcPresenceNonceFormDescriptor>,
    pub(super) presence_receipt_form: Option<IpcPresenceReceiptFormDescriptor>,
    pub(super) plan_params: IpcPlanParameters,
    pub(super) authority_binding: IpcPortAuthorityBinding,
}

/// Validated contract runner target member identifier and non-empty accepted form combinations.
pub(super) struct ValidatedContractFixtures {
    pub(super) member_id: IpcIdentifier,
    pub(super) combinations: Vec<AcceptedFormCombination>,
}

/// Aligned input fingerprint paired with optional keyed presence-nonce digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AlignedFingerprint {
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) nonce_digest: Option<KeyedDigest>,
}

/// Valid presence-nonce issuance and expiry timestamp window in Unix milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct NonceTimeWindow {
    pub(super) issued_at_unix_millis: u64,
    pub(super) expires_at_unix_millis: u64,
}

/// Parameters governing seeded multi-sample materialization for one accepted form combination.
pub(super) struct MaterializeSamplesParams<'a> {
    pub(super) member_id: IpcIdentifier,
    pub(super) combo: &'a AcceptedFormCombination,
    pub(super) accepted_forms: &'a IpcAcceptedForms,
    pub(super) fixture: &'a IpcContractFixturePayload,
    pub(super) seed: u64,
    pub(super) sample_count: usize,
    pub(super) combo_salt: u64,
}

/// Parameters governing single-sample materialization for one consumer contract check.
pub(super) struct SingleSampleParams<'a> {
    pub(super) member_id: IpcIdentifier,
    pub(super) combo: &'a AcceptedFormCombination,
    pub(super) accepted_forms: &'a IpcAcceptedForms,
    pub(super) fixture: &'a IpcContractFixturePayload,
    pub(super) seed: u64,
    pub(super) combo_salt: u64,
}

/// Seeded valid invocation sample and expected semantic metadata.
pub(super) struct MaterializedCallSample {
    pub(super) call_params: IpcCallParams,
    pub(super) call_payload: IpcCallPayload,
    pub(super) expected_operation: IpcOperationIdentifier,
    pub(super) expected_correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    pub(super) expected_frame_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) expected_principal: Option<PrincipalId>,
    pub(super) expected_surface: Option<IpcPresenceConfirmationSurface>,
    pub(super) expected_nonce_digest: Option<KeyedDigest>,
}

/// Malformed-encoding invocation case paired with exact twin unconsumed-input recovery baselines.
pub(super) struct MalformedCallCase {
    pub(super) call_params: IpcCallParams,
    pub(super) call_payload: IpcCallPayload,
    pub(super) expected_principal: IpcControlPrincipalProduct,
    pub(super) expected_nonce: Option<SingleUsePresenceNonce>,
    pub(super) fallback_operation: IpcOperationIdentifier,
}

/// Twin values materialized identically from the same RNG snapshot or product view (one dispatched, one held for recovery comparison).
pub(super) struct TwinValuePair<T> {
    pub(super) dispatched: T,
    pub(super) expected: T,
}

/// Twin unconsumed-input recovery baselines paired with an invocation under refusal testing.
pub(super) struct RecoveryBaselinePair {
    pub(super) expected_principal: IpcControlPrincipalProduct,
    pub(super) expected_nonce: Option<SingleUsePresenceNonce>,
}

/// Prepared producer contract combination pairing accepted forms with its materialized valid samples.
pub(super) struct PreparedProducerCombination {
    pub(super) accepted_forms: IpcAcceptedForms,
    pub(super) samples: Vec<MaterializedCallSample>,
}

/// Prepared producer contract plan pairing the target member identifier with all prepared combinations.
pub(super) struct PreparedProducerPlan {
    pub(super) member_id: IpcIdentifier,
    pub(super) combinations: Vec<PreparedProducerCombination>,
}

/// Expected semantic metadata verified against producer `IpcOutput` receipts.
pub(super) struct ExpectedSampleMetadata {
    pub(super) expected_operation: IpcOperationIdentifier,
    pub(super) expected_correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    pub(super) expected_frame_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) expected_principal: Option<PrincipalId>,
    pub(super) expected_surface: Option<IpcPresenceConfirmationSurface>,
    pub(super) expected_nonce_digest: Option<KeyedDigest>,
}

/// Accepted combination paired with its computed [`IpcAcceptedForms`].
pub(super) struct AcceptedConsumerCombination {
    pub(super) combination: AcceptedFormCombination,
    pub(super) accepted_forms: IpcAcceptedForms,
}

/// Prepared consumer contract plan holding accepted combinations, valid samples, and malformed cases.
pub(super) struct PreparedConsumerPlan {
    pub(super) member_id: IpcIdentifier,
    pub(super) combinations: Vec<AcceptedConsumerCombination>,
    pub(super) accepted_samples: Vec<MaterializedCallSample>,
    pub(super) malformed_cases: Vec<MalformedCallCase>,
}

/// Shared borrowed context passed across consumer runtime refusal checks.
pub(super) struct RuntimeRefusalContext<'a> {
    pub(super) deps: &'a IpcCallDeps,
    pub(super) member_id: IpcIdentifier,
    pub(super) fixture: &'a IpcContractFixturePayload,
    pub(super) seed: u64,
    pub(super) combinations: &'a [AcceptedConsumerCombination],
}

/// Named fallible unit result for internal contract verification helpers.
pub(super) type ContractUnitResult = Result<(), IpcContractViolation>;

/// Named fallible count result for internal contract verification phases.
pub(super) type ContractCountResult = Result<usize, IpcContractViolation>;

/// Named fallible validated-fixtures result.
pub(super) type ValidatedContractFixturesResult =
    Result<ValidatedContractFixtures, IpcContractViolation>;

/// Named fallible accepted-combinations vector result.
pub(super) type AcceptedFormCombinationsResult =
    Result<Vec<AcceptedFormCombination>, IpcContractViolation>;

/// Named fallible caller-principal product result.
pub(super) type AlignedCallerPrincipalResult =
    Result<IpcControlPrincipalProduct, IpcContractViolation>;

/// Named fallible aligned-fingerprint result.
pub(super) type AlignedFingerprintResult = Result<AlignedFingerprint, IpcContractViolation>;

/// Named fallible presence-nonce time-window result.
pub(super) type NonceTimeWindowResult = Result<NonceTimeWindow, IpcContractViolation>;

/// Named fallible materialized valid-samples vector result.
pub(super) type MaterializedCallSamplesResult =
    Result<Vec<MaterializedCallSample>, IpcContractViolation>;

/// Named fallible single materialized valid-sample result.
pub(super) type MaterializedCallSampleResult = Result<MaterializedCallSample, IpcContractViolation>;

/// Named fallible malformed-cases vector result.
pub(super) type MalformedCallCasesResult = Result<Vec<MalformedCallCase>, IpcContractViolation>;

/// Named fallible single cloned presence-nonce result.
pub(super) type ClonedNonceResult = Result<SingleUsePresenceNonce, IpcContractViolation>;

/// Named fallible optional cloned presence-nonce result.
pub(super) type OptionalClonedNonceResult =
    Result<Option<SingleUsePresenceNonce>, IpcContractViolation>;

/// Named fallible twin-recovery-baseline result.
pub(super) type RecoveryBaselinePairResult = Result<RecoveryBaselinePair, IpcContractViolation>;

/// Named fallible principal-identifier result.
pub(super) type ContractPrincipalIdResult = Result<PrincipalId, IpcContractViolation>;

/// Named fallible single strategy-drawn value result.
pub(super) type DrawnStrategyValueResult<T> = Result<T, IpcContractViolation>;

/// Named fallible twin strategy-drawn value-pair result.
pub(super) type DrawnTwinPairResult<T> = Result<TwinValuePair<T>, IpcContractViolation>;

/// Named fallible prepared producer-plan result.
pub(super) type PreparedProducerPlanResult = Result<PreparedProducerPlan, IpcContractViolation>;

/// Named fallible prepared consumer-plan result.
pub(super) type PreparedConsumerPlanResult = Result<PreparedConsumerPlan, IpcContractViolation>;
