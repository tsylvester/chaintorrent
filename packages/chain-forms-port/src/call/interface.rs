//! Production four-slot family-call collaborator, parameter, move-only payload, and function-pointer signature types for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::acceptance::ChainFormsSingleUseInspection;
use crate::declaration::{
    ChainFormsIdentifier, ChainFormsOperationInputForms, ChainFormsPlanParams,
};
use crate::error::ChainFormsInputSlot;
use crate::port::{
    ChainFormsInvocationEnvelope, ChainFormsOperationParams, ChainFormsPortReturn, IChainFormsPort,
};

/// Constructed `chain-forms-port` collaborators keyed deterministically by [`ChainFormsIdentifier`] (`Send + Sync + 'static`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09@v2, LC-13@v2, BRANCH-DEPS-DEBUG-IDENTIFIER-SUMMARY, BRANCH-CALL-UNSELECTED-MEMBER-IDENTIFIER
/// // Contract: ChainFormsCallDeps formats registered member names deterministically without requiring Debug on dyn IChainFormsPort, and call_chain_forms refuses an unselected ChainFormsIdentifier while recovering unconsumed move-only single-use inputs.
/// // Arrange: an empty ChainFormsCallDeps table, Pq ExtractSignedIntentTranscript ChainFormsCallParams, and a Fresh payload carrying a move-only PqNativeMlDsa87 SignedIntentProduct.
/// // Act: format Debug on ChainFormsCallDeps and invoke call_chain_forms for the unselected Pq identifier.
/// // Assert: Debug text names ChainFormsCallDeps, the call fails closed with PreEffectFailure, Unbound member context, ExtractSignedIntentTranscript operation, Bound(stage_key), UnselectedIdentifier { identifier: Pq }, and recovers the unconsumed SignedIntentProduct intact with an OutputEmission commit receipt.
/// use std::collections::BTreeMap;
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use chain_forms_port::call::{
///     ChainFormsCallDeps, ChainFormsCallParams, ChainFormsCallPayload, call_chain_forms,
/// };
/// use chain_forms_port::declaration::{
///     ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsPlanConstructorParams,
///     ChainFormsPlanParams, ChainIntentTranscriptFormDescriptor, ContentTermsFormExpectation,
///     HashCardFormExpectation, PaymentAssetFormExpectation,
/// };
/// use chain_forms_port::error::{
///     ChainFormsDisposition, ChainFormsMemberContext, ChainFormsRefusalDetail,
///     ChainFormsSingleUseInput, ChainFormsStageKeyContext,
/// };
/// use chain_forms_port::port::{
///     ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams,
///     ExtractSignedIntentTranscriptInput, ExtractSignedIntentTranscriptParams,
/// };
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::{
///     SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
///     build_signed_intent_product,
/// };
///
/// // Arrange
/// let deps = ChainFormsCallDeps {
///     members: BTreeMap::new(),
/// };
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x31_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x42_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_500,
/// })?;
/// let plan_params = ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
///     identifier: ChainFormsIdentifier::Pq,
///     release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
///     expected_hash_card_form: HashCardFormExpectation::Unconstrained,
///     expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
///     expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
/// });
/// let call_params = ChainFormsCallParams {
///     identifier: ChainFormsIdentifier::Pq,
///     operation_params: ChainFormsOperationParams::ExtractSignedIntentTranscript(
///         ExtractSignedIntentTranscriptParams {
///             plan_params,
///             accepted_signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///             expected_intent_transcript_form: ChainIntentTranscriptFormDescriptor::PqMlDsa87,
///         },
///     ),
/// };
/// let signed_intent = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
///     form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
///     view: None,
/// });
/// let payload = ChainFormsCallPayload {
///     idempotency_key: stage_key,
///     envelope: ChainFormsInvocationEnvelope::Fresh(
///         ChainFormsInput::ExtractSignedIntentTranscript(ExtractSignedIntentTranscriptInput {
///             signed_intent,
///         }),
///     ),
/// };
///
/// // Act
/// let debug_text = format!("{deps:?}");
/// let err = call_chain_forms(&deps, call_params, payload).unwrap_err();
///
/// // Assert
/// assert!(debug_text.contains("ChainFormsCallDeps"));
/// assert_eq!(err.disposition(), ChainFormsDisposition::PreEffectFailure);
/// assert_eq!(err.member(), ChainFormsMemberContext::Unbound);
/// assert_eq!(err.operation(), ChainFormsOperationKind::ExtractSignedIntentTranscript);
/// assert_eq!(err.stage_key(), ChainFormsStageKeyContext::Bound(stage_key));
/// assert_eq!(
///     err.refusal_detail(),
///     Some(&ChainFormsRefusalDetail::UnselectedIdentifier {
///         identifier: ChainFormsIdentifier::Pq,
///     })
/// );
/// let mut recovered = err.into_unconsumed_single_use_inputs();
/// assert_eq!(recovered.len(), 1);
/// assert!(matches!(
///     recovered.as_slice(),
///     [ChainFormsSingleUseInput::SignedIntent(_)]
/// ));
/// if let Some(ChainFormsSingleUseInput::SignedIntent(unconsumed_intent)) = recovered.pop() {
///     let receipt = unconsumed_intent.commit(SingleUseCommitParams {
///         mode: SingleUseCommitMode::OutputEmission,
///     })?;
///     assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct ChainFormsCallDeps {
    /// Deterministic map from selected [`ChainFormsIdentifier`] to constructed [`IChainFormsPort`] handle.
    pub members: BTreeMap<ChainFormsIdentifier, Arc<dyn IChainFormsPort>>,
}

/// Selected member identifier and per-operation stage parameters supplied to [`super::call_chain_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsCallParams {
    /// Target chain-forms member identifier (`Evm` vs `Pq`).
    pub identifier: ChainFormsIdentifier,
    /// Closed five-operation parameter bundle governing pre-decode acceptance and member dispatch.
    pub operation_params: ChainFormsOperationParams,
}

/// Move-only execution-context key and unified invocation envelope supplied to [`super::call_chain_forms`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ChainFormsCallPayload {
    /// Deterministic stage idempotency key bound onto [`crate::error::ChainFormsError`] attribution and instrumentation spans.
    pub idempotency_key: StageIdempotencyKey,
    /// Unified `Fresh` or `ResumeByKey` invocation envelope.
    pub envelope: ChainFormsInvocationEnvelope,
}

/// Standalone four-slot function-pointer signature for [`super::call_chain_forms`], returning [`ChainFormsPortReturn`] directly with zero per-function return wrapper structs.
pub type CallChainFormsFn =
    fn(&ChainFormsCallDeps, ChainFormsCallParams, ChainFormsCallPayload) -> ChainFormsPortReturn;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PreDecodeAcceptanceRequest {
    pub(super) plan_params: ChainFormsPlanParams,
    pub(super) input_forms: ChainFormsOperationInputForms,
    pub(super) single_use_inspection: ChainFormsSingleUseInspection,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PreDecodeInspectionOutcome {
    Matched(PreDecodeAcceptanceRequest),
    MismatchedSlot(ChainFormsInputSlot),
}
