//! Production family-call dependency map, fixed-plan call parameters, and family-call function-pointer alias for [`super`].

use std::collections::BTreeMap;

use crate::declaration::{SubmissionIdentifier, SubmissionPlanParameters};
use crate::port::{ISubmissionPort, SubmissionPortFuture, SubmissionPortPayload};

/// Borrowed member-dispatch dependencies mapping closed-set [`SubmissionIdentifier`] keys to dynamically dispatchable [`ISubmissionPort`] adapters (`LC-13@v3`, `LC07@v3`, `RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`).
///
/// Formats via a custom metadata-only [`std::fmt::Debug`] implementation emitting sorted bound [`SubmissionIdentifier`] keys alone without inspecting concrete adapter internals or secret state.
///
/// # Examples
///
/// ```
/// // Covers: LC-13@v3, RO-01@v3, RO-02@v2, BRANCH-CALL-DEPS-DEBUG-KEYS-ONLY
/// // Contract: SubmissionCallDeps formats sorted bound SubmissionIdentifier keys via Debug without exposing concrete adapter internals or secret state.
/// // Arrange: an empty SubmissionCallDeps and a SubmissionCallDeps binding Paymaster and SelfFunded to a stub ISubmissionPort.
/// // Act: format both values using std::fmt::Debug.
/// // Assert: empty Debug output lists members: [], populated Debug output lists SelfFunded ahead of Paymaster in ascending Ord order, and never exposes the concrete stub type name.
/// use std::collections::BTreeMap;
///
/// use submission_port::call::SubmissionCallDeps;
/// use submission_port::declaration::{SubmissionIdentifier, SubmissionSlotIdentifier};
/// use submission_port::error::{
///     PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail, SubmissionError,
///     TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
/// };
/// use submission_port::port::{
///     ISubmissionPort, SubmissionInvocationEnvelope, SubmissionPortFuture, SubmissionPortParams,
///     SubmissionPortPayload,
/// };
///
/// struct OpaqueDocAdapter;
/// impl ISubmissionPort for OpaqueDocAdapter {
///     fn invoke<'a>(
///         &'a self,
///         _params: SubmissionPortParams,
///         payload: SubmissionPortPayload,
///     ) -> SubmissionPortFuture<'a> {
///         let unconsumed_signed_intent = match payload.envelope {
///             SubmissionInvocationEnvelope::Fresh(fresh) => Some(fresh.signed_intent),
///             SubmissionInvocationEnvelope::ResumeByKey(_) => None,
///         };
///         let err = SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
///             refusal: TypedSubmissionRefusal::PreEffect {
///                 disposition: PreEffectSubmissionDisposition::ValueRefusal,
///                 identifier: Some(SubmissionIdentifier::SelfFunded),
///                 detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
///                     slot: SubmissionSlotIdentifier::SignedIntent,
///                 },
///                 unconsumed_signed_intent,
///             },
///         });
///         Box::pin(async move { Err(err) })
///     }
/// }
///
/// // Arrange
/// let adapter = OpaqueDocAdapter;
/// let port: &dyn ISubmissionPort = &adapter;
/// let empty_deps = SubmissionCallDeps {
///     members: BTreeMap::new(),
/// };
/// let populated_deps = SubmissionCallDeps {
///     members: BTreeMap::from([
///         (SubmissionIdentifier::Paymaster, port),
///         (SubmissionIdentifier::SelfFunded, port),
///     ]),
/// };
///
/// // Act
/// let empty_debug = format!("{empty_deps:?}");
/// let populated_debug = format!("{populated_deps:?}");
///
/// // Assert
/// assert!(empty_debug.contains("SubmissionCallDeps"));
/// assert!(empty_debug.contains("members: []"));
/// assert!(populated_debug.contains("SubmissionCallDeps"));
/// assert!(populated_debug.contains("members: [SelfFunded, Paymaster]"));
/// assert!(!populated_debug.contains("OpaqueDocAdapter"));
/// ```
#[derive(Clone)]
pub struct SubmissionCallDeps<'a> {
    /// Constructed dynamically dispatchable `submission-port` adapters keyed by closed-set [`SubmissionIdentifier`].
    pub members: BTreeMap<SubmissionIdentifier, &'a dyn ISubmissionPort>,
}

/// Fixed-plan family-call parameters selecting the bound adapter and pre-validated [`SubmissionPlanParameters`] (`LC-13@v3`, `LC07@v3`, `RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13@v3, LC07@v3, RO-01@v3, XA-11@v2, X33@v3, BRANCH-CALL-FRESH-SLOT-FORM-MISMATCH, BRANCH-CALL-DISPATCH-FRESH@v2
/// // Contract: SubmissionCallParams fixes LC07 Sponsored SponsorshipEnvelope and QuotaAllowance forms so call_submission refuses mismatched slots with intact move-only SignedIntentProduct recovery and dispatches aligned Paymaster Fresh payloads directly to the bound ISubmissionPort.
/// // Arrange: a bound Sponsored Paymaster adapter, SubmissionCallParams for Base ZeroPricedFreePath expecting BaseErc4337Paymaster sponsorship and AllowedActions quota, an omitted-sponsorship Fresh payload, and an aligned Sponsored Fresh payload.
/// // Act: invoke call_submission with the omitted-sponsorship payload, recover the unconsumed SignedIntentProduct, and dispatch the aligned Sponsored Fresh payload.
/// // Assert: omitted sponsorship returns whole-error ValueRefusal ReceiptFormRefusal(SponsorshipEnvelope) with recovered_intent.form_descriptor() == EvmEip712, and aligned dispatch returns a decodable Sponsored Paymaster receipt with sponsorship_units_consumed == 1.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
///     PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
///     SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, EIP712_HASH_BYTES,
///     EvmSignedIntentView, IntentActionKind, IntentNonce, IntentNonceConstructorParams,
///     MAX_SECP256K1_SIGNATURE_BYTES, SignedIntentConstructorParams, SignedIntentFormDescriptor,
///     SignedIntentProduct, SignedIntentReceiptParams, SignedIntentView,
/// };
/// use protocol_products::key_commitment::{
///     PinnedTlsProfileView, ReplayKeyingModeIdentifier, SignatureSchemeId,
///     TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode,
///     TlsProfileDescriptor, TlsProfileDescriptorConstructorParams,
///     TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView,
/// };
/// use submission_port::call::{SubmissionCallDeps, SubmissionCallParams, call_submission};
/// use submission_port::declaration::{
///     AllowedActionsQuotaView, QuotaAllowance, QuotaAllowanceConstructorParams,
///     QuotaAllowanceFormDescriptor, QuotaAllowanceView, SponsorshipEnvelope,
///     SponsorshipEnvelopeConstructorParams, SponsorshipEnvelopeFormDescriptor,
///     SponsorshipEnvelopeView, SubmissionDeduplicationKey, SubmissionFinalityMode,
///     SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
///     SubmissionPaymentClassForm, SubmissionPlanParameters,
///     SubmissionPlanParametersConstructorParams, SubmissionReceipt,
///     SubmissionReceiptConstructorParams, SubmissionReceiptFormDescriptor,
///     SubmissionReceiptReceiptParams, SubmissionReceiptView, SubmissionSettlementStatus,
///     SubmissionSlotIdentifier,
/// };
/// use submission_port::error::{
///     PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail, SubmissionError,
///     TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
/// };
/// use submission_port::port::{
///     ISubmissionPort, SubmissionFreshInput, SubmissionInvocationEnvelope, SubmissionOutput,
///     SubmissionPortFuture, SubmissionPortParams, SubmissionPortPayload,
/// };
///
/// struct SponsoredEchoAdapter;
/// impl ISubmissionPort for SponsoredEchoAdapter {
///     fn invoke<'a>(
///         &'a self,
///         params: SubmissionPortParams,
///         payload: SubmissionPortPayload,
///     ) -> SubmissionPortFuture<'a> {
///         Box::pin(async move {
///             let dedup = match payload.envelope {
///                 SubmissionInvocationEnvelope::Fresh(fresh) => {
///                     let view = fresh
///                         .signed_intent
///                         .decode_receipt(SignedIntentReceiptParams {
///                             accepted_form: params.plan_params.signed_intent_form(),
///                         })
///                         .unwrap_or_else(|_| unreachable!());
///                     SubmissionDeduplicationKey::from_signed_intent_view(&view)
///                         .unwrap_or_else(|_| unreachable!())
///                 }
///                 SubmissionInvocationEnvelope::ResumeByKey(keyed) => keyed.deduplication_key,
///             };
///             let receipt = SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
///                 form_descriptor: SubmissionReceiptFormDescriptor::OnChainCommit,
///                 view: SubmissionReceiptView {
///                     identifier: SubmissionIdentifier::Paymaster,
///                     funding_mode: SubmissionFundingMode::Sponsored,
///                     finality_mode: SubmissionFinalityMode::Terminal,
///                     settlement_status: SubmissionSettlementStatus::BroadcastCommitted,
///                     settlement_tier: params.plan_params.minimum_confirmation_tier(),
///                     deduplication_key: dedup,
///                     tx_or_operation_id: [0x8B_u8; BYTES64_IDENTIFIER_BYTES],
///                     settled_at_unix_millis: 1_700_000_020_000,
///                     sponsorship_units_consumed: 1,
///                 },
///             })
///             .unwrap_or_else(|_| unreachable!());
///             Ok(SubmissionOutput::Receipt(receipt))
///         })
///     }
/// }
///
/// // Arrange
/// let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8_453,
/// })?;
/// let plan = SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
///     funding_mode: SubmissionFundingMode::Sponsored,
///     target_chain_id: chain_id.clone(),
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     operation_kind: SubmissionOperationKind::SubmitIntent,
///     payment_class: SubmissionPaymentClassForm::ZeroPricedFreePath,
///     sponsorship_envelope_form: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
///     quota_allowance_form: Some(QuotaAllowanceFormDescriptor::AllowedActions),
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     minimum_confirmation_tier: SettlementTierIdentifier::Soft,
///     finality_mode: SubmissionFinalityMode::Terminal,
///     replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     max_call_payload_bytes: 4_096,
///     deadline_millis: 5_000,
///     max_sponsor_units: 100,
/// })?;
/// let nonce = IntentNonce::try_new(IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 2,
/// })?;
/// let intent_view = SignedIntentView::EvmEip712(EvmSignedIntentView {
///     chain_id: 8_453,
///     target_contract: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     acting_identity: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     action_kind: IntentActionKind::Grant,
///     intent_nonce: nonce,
///     expires_at_unix_seconds: 1_900_000_600,
///     eip712_domain_separator: [0x33_u8; EIP712_HASH_BYTES],
///     eip712_struct_hash: [0x44_u8; EIP712_HASH_BYTES],
///     call_payload: vec![0xAA, 0xBB],
///     signer_scheme: SignatureSchemeId::Secp256k1,
///     signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///     signature_bytes: vec![0x66_u8; MAX_SECP256K1_SIGNATURE_BYTES],
/// });
/// let dedup = SubmissionDeduplicationKey::from_signed_intent_view(&intent_view)?;
/// let signed_intent = SignedIntentProduct::try_new(SignedIntentConstructorParams {
///     form_descriptor: SignedIntentFormDescriptor::EvmEip712,
///     view: intent_view,
/// })?;
/// let sponsor_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x77_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let sponsorship = SponsorshipEnvelope::try_new(SponsorshipEnvelopeConstructorParams {
///     form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
///     view: SponsorshipEnvelopeView {
///         chain_id: chain_id.clone(),
///         sponsor_principal: sponsor_principal.clone(),
///         beneficiary_principal: dedup.acting_identity().clone(),
///         intent_nonce: nonce,
///         unsigned_intent_digest: *dedup.unsigned_intent_commitment(),
///         max_sponsor_units: 100,
///         valid_until_unix_seconds: 1_900_000_600,
///         sponsor_scheme: SignatureSchemeId::Secp256k1,
///         sponsor_key_commitment: [0x88_u8; BYTES64_IDENTIFIER_BYTES],
///         sponsor_signature: vec![0x99_u8; MAX_SECP256K1_SIGNATURE_BYTES],
///     },
/// })?;
/// let quota = QuotaAllowance::try_new(QuotaAllowanceConstructorParams {
///     form_descriptor: QuotaAllowanceFormDescriptor::AllowedActions,
///     view: QuotaAllowanceView::AllowedActions(AllowedActionsQuotaView {
///         chain_id,
///         granter_principal: sponsor_principal,
///         grantee_principal: dedup.acting_identity().clone(),
///         total_spend_limit_units: 1_000,
///         remaining_units: 500,
///         expires_at_unix_seconds: 1_900_000_600,
///         allowed_actions: BTreeSet::from([IntentActionKind::Grant]),
///     }),
/// })?;
/// let tls_profile = TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
///     form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     view: TlsProfileDescriptorView::PinnedMlDsa87Channel(PinnedTlsProfileView {
///         primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
///         fallback_floor_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
///         cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
///         peer_authentication_mode: TlsPeerAuthenticationMode::PinnedPureMlDsa87,
///         classical_only_ecdhe_enabled: false,
///         kyber_draft_enabled: false,
///         fips203_ek_validation_required: true,
///         hedged_encapsulation_rng_required: true,
///         zero_rtt_early_data_enabled: false,
///         pinned_peer_scheme: SignatureSchemeId::MlDsa87,
///         pinned_mldsa87_key_commitment: [0x77_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let idempotency_key =
///     ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x31_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x52_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?;
/// let adapter = SponsoredEchoAdapter;
/// let port: &dyn ISubmissionPort = &adapter;
/// let deps = SubmissionCallDeps {
///     members: BTreeMap::from([(SubmissionIdentifier::Paymaster, port)]),
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut mismatch_fut = call_submission(
///     &deps,
///     SubmissionCallParams {
///         identifier: SubmissionIdentifier::Paymaster,
///         plan_params: plan.clone(),
///     },
///     SubmissionPortPayload {
///         idempotency_key,
///         fencing_token: Some(FencingToken::initial()),
///         input_fingerprint: None,
///         envelope: SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
///             signed_intent,
///             tls_profile: tls_profile.clone(),
///             sponsorship_envelope: None,
///             quota_allowance: Some(quota.clone()),
///         }),
///     },
/// );
/// let mismatch_err = match mismatch_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(Err(err)) => err,
///     Poll::Ready(Ok(_)) | Poll::Pending => return Err("expected mismatch Err".into()),
/// };
/// let mismatch_split = mismatch_err.into_recovery_split();
/// let recovered_intent = mismatch_split
///     .unconsumed_signed_intent
///     .ok_or("expected recovered signed intent")?;
/// let recovered_form = recovered_intent.form_descriptor();
/// let mut ok_fut = call_submission(
///     &deps,
///     SubmissionCallParams {
///         identifier: SubmissionIdentifier::Paymaster,
///         plan_params: plan,
///     },
///     SubmissionPortPayload {
///         idempotency_key,
///         fencing_token: Some(FencingToken::initial()),
///         input_fingerprint: None,
///         envelope: SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
///             signed_intent: recovered_intent,
///             tls_profile,
///             sponsorship_envelope: Some(sponsorship),
///             quota_allowance: Some(quota),
///         }),
///     },
/// );
/// let ok_out = match ok_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("unexpected Pending".into()),
/// };
///
/// // Assert
/// assert_eq!(
///     mismatch_split.error_without_input,
///     SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
///         refusal: TypedSubmissionRefusal::PreEffect {
///             disposition: PreEffectSubmissionDisposition::ValueRefusal,
///             identifier: Some(SubmissionIdentifier::Paymaster),
///             detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
///                 slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
///             },
///             unconsumed_signed_intent: None,
///         },
///     })
/// );
/// assert_eq!(recovered_form, SignedIntentFormDescriptor::EvmEip712);
/// let receipt = match ok_out {
///     SubmissionOutput::Receipt(r) => r,
///     SubmissionOutput::Pending(_)
///     | SubmissionOutput::Absent(_)
///     | SubmissionOutput::ObservedRefusal(_) => return Err("expected Receipt".into()),
/// };
/// let decoded = receipt.decode_receipt(SubmissionReceiptReceiptParams {
///     accepted_form: SubmissionReceiptFormDescriptor::OnChainCommit,
/// })?;
/// assert_eq!(decoded.identifier, SubmissionIdentifier::Paymaster);
/// assert_eq!(decoded.funding_mode, SubmissionFundingMode::Sponsored);
/// assert_eq!(decoded.sponsorship_units_consumed, 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionCallParams {
    /// Selected closed-set [`SubmissionIdentifier`] indexing `deps.members` (`self_funded` paid routing `RO-02` or `paymaster`/`relayer` sponsored routing `RO-01`/`LC07`).
    pub identifier: SubmissionIdentifier,
    /// Pre-validated submission plan parameters fixing funding mode, target chain ID, slot form descriptors, operation kind, payment class, confirmation tier, finality mode, replay policy, bounds, and deadline ahead of execution.
    pub plan_params: SubmissionPlanParameters,
}

/// Family-call function-pointer alias matching [`super::call_submission`] across any borrowed [`SubmissionCallDeps`] lifetime.
pub type SubmissionCallFn = for<'a, 'b> fn(
    &'b SubmissionCallDeps<'a>,
    SubmissionCallParams,
    SubmissionPortPayload,
) -> SubmissionPortFuture<'a>;
