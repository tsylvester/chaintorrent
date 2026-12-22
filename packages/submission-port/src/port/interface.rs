//! Public interface surface, dynamically dispatchable [`ISubmissionPort`] trait, named two-arm return and `Send` future aliases, move-only invocation payloads, and concrete-independent outputs for [`super`].

use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedServiceSettlement,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;
use protocol_products::key_commitment::TlsProfileDescriptor;

use crate::declaration::{
    QuotaAllowance, SponsorshipEnvelope, SubmissionDeduplicationKey, SubmissionIdentifier,
    SubmissionPlanParameters, SubmissionReceipt,
};
use crate::error::SubmissionError;

/// Direct two-arm port invocation outcome returning [`SubmissionOutput`] or concrete-independent [`SubmissionError`].
pub type SubmissionPortReturn = Result<SubmissionOutput, SubmissionError>;

/// Heap-allocated, `Send`-bound future returned by [`ISubmissionPort::invoke`].
pub type SubmissionPortFuture<'a> = Pin<Box<dyn Future<Output = SubmissionPortReturn> + Send + 'a>>;

/// Cohesive, strictly `dyn`-compatible submission port routing nonzero paid intents via `self_funded` (`RO-02`), sponsored intents via `paymaster` or `relayer` (`RO-01`, `LC07`), and receipt or provisional-lifecycle queries (`LC-13`, `XA-11`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13, RO-02, XA-11, X33
/// // Contract: dyn ISubmissionPort is Send + Sync object-safe and dispatches a Send SubmissionPortFuture for a RO-02 SelfFunded NonzeroPaidNative SubmitIntent with a move-only SignedIntentProduct, XA-11 TlsProfileDescriptor, and narrowed ExecutionStageIdempotencyKey, returning a canonical SubmissionOutput::Receipt.
/// // Arrange: a thread-safe SelfFundedEchoPort behind Box<dyn ISubmissionPort>, SelfFunded NonzeroPaidNative SubmissionPortParams, and a lease-fenced Fresh SubmissionPortPayload carrying a Base EvmEip712 SignedIntentProduct and 0-RTT-rejecting PinnedMlDsa87Channel TlsProfileDescriptor.
/// // Act: invoke the port through Box<dyn ISubmissionPort> and poll the returned Send SubmissionPortFuture to completion.
/// // Assert: dyn ISubmissionPort satisfies Send + Sync, the future resolves to Ok(SubmissionOutput::Receipt) whose decoded SubmissionReceiptView carries SelfFunded, BroadcastCommitted, Soft tier, zero consumed sponsorship units, and the signature-independent SubmissionDeduplicationKey.
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, SettlementTierIdentifier,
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
/// use submission_port::declaration::{
///     SubmissionDeduplicationKey, SubmissionFinalityMode, SubmissionFundingMode,
///     SubmissionIdentifier, SubmissionOperationKind, SubmissionPaymentClassForm,
///     SubmissionPlanParameters, SubmissionPlanParametersConstructorParams, SubmissionReceipt,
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
/// struct SelfFundedEchoPort {
///     settled_at_unix_millis: u64,
/// }
///
/// impl ISubmissionPort for SelfFundedEchoPort {
///     fn invoke<'a>(
///         &'a self,
///         params: SubmissionPortParams,
///         payload: SubmissionPortPayload,
///     ) -> SubmissionPortFuture<'a> {
///         Box::pin(async move {
///             match payload.envelope {
///                 SubmissionInvocationEnvelope::Fresh(fresh) => {
///                     let decoded_intent = fresh
///                         .signed_intent
///                         .decode_receipt(SignedIntentReceiptParams {
///                             accepted_form: params.plan_params.signed_intent_form(),
///                         });
///                     let Ok(intent_view) = decoded_intent else {
///                         return Err(SubmissionError::from_typed_refusal(
///                             TypedSubmissionRefusalErrorParams {
///                                 refusal: TypedSubmissionRefusal::PreEffect {
///                                     disposition: PreEffectSubmissionDisposition::ValueRefusal,
///                                     identifier: Some(SubmissionIdentifier::SelfFunded),
///                                     detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
///                                         slot: SubmissionSlotIdentifier::SignedIntent,
///                                     },
///                                     unconsumed_signed_intent: Some(fresh.signed_intent),
///                                 },
///                             },
///                         ));
///                     };
///                     let dedup_key = SubmissionDeduplicationKey::from_signed_intent_view(&intent_view)
///                         .map_err(|err| {
///                             SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
///                                 refusal: TypedSubmissionRefusal::PreEffect {
///                                     disposition: PreEffectSubmissionDisposition::ValueRefusal,
///                                     identifier: Some(SubmissionIdentifier::SelfFunded),
///                                     detail: PreEffectSubmissionRefusalDetail::DeclarationValidation(
///                                         Box::new(err),
///                                     ),
///                                     unconsumed_signed_intent: None,
///                                 },
///                             })
///                         })?;
///                     let receipt = SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
///                         form_descriptor: SubmissionReceiptFormDescriptor::OnChainCommit,
///                         view: SubmissionReceiptView {
///                             identifier: SubmissionIdentifier::SelfFunded,
///                             funding_mode: params.plan_params.funding_mode(),
///                             finality_mode: params.plan_params.finality_mode(),
///                             settlement_status: SubmissionSettlementStatus::BroadcastCommitted,
///                             settlement_tier: params.plan_params.minimum_confirmation_tier(),
///                             deduplication_key: dedup_key,
///                             tx_or_operation_id: [0x9A_u8; BYTES64_IDENTIFIER_BYTES],
///                             settled_at_unix_millis: self.settled_at_unix_millis,
///                             sponsorship_units_consumed: 0,
///                         },
///                     })
///                     .map_err(|err| {
///                         SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
///                             refusal: TypedSubmissionRefusal::PreEffect {
///                                 disposition: PreEffectSubmissionDisposition::PreEffectFailure,
///                                 identifier: Some(SubmissionIdentifier::SelfFunded),
///                                 detail: PreEffectSubmissionRefusalDetail::DeclarationValidation(
///                                     Box::new(err),
///                                 ),
///                                 unconsumed_signed_intent: None,
///                             },
///                         })
///                     })?;
///                     Ok(SubmissionOutput::Receipt(receipt))
///                 }
///                 SubmissionInvocationEnvelope::ResumeByKey(_) => {
///                     Err(SubmissionError::from_typed_refusal(
///                         TypedSubmissionRefusalErrorParams {
///                             refusal: TypedSubmissionRefusal::PreEffect {
///                                 disposition: PreEffectSubmissionDisposition::ValueRefusal,
///                                 identifier: Some(SubmissionIdentifier::SelfFunded),
///                                 detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
///                                     slot: SubmissionSlotIdentifier::SignedIntent,
///                                 },
///                                 unconsumed_signed_intent: None,
///                             },
///                         },
///                     ))
///                 }
///             }
///         })
///     }
/// }
///
/// fn assert_send_sync<T: Send + Sync + ?Sized>() {}
///
/// // Arrange
/// let port: Box<dyn ISubmissionPort> = Box::new(SelfFundedEchoPort {
///     settled_at_unix_millis: 1_700_000_010_000,
/// });
/// let target_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8_453,
/// })?;
/// let plan_params = SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
///     funding_mode: SubmissionFundingMode::SelfFunded,
///     target_chain_id,
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     operation_kind: SubmissionOperationKind::SubmitIntent,
///     payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
///     sponsorship_envelope_form: None,
///     quota_allowance_form: None,
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     minimum_confirmation_tier: SettlementTierIdentifier::Soft,
///     finality_mode: SubmissionFinalityMode::Terminal,
///     replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     max_call_payload_bytes: 4_096,
///     deadline_millis: 5_000,
///     max_sponsor_units: 0,
/// })?;
/// let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 4,
/// })?;
/// let intent_view = SignedIntentView::EvmEip712(EvmSignedIntentView {
///     chain_id: 8_453,
///     target_contract: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     acting_identity: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     action_kind: IntentActionKind::Lock,
///     intent_nonce,
///     expires_at_unix_seconds: 1_900_000_600,
///     eip712_domain_separator: [0x33_u8; EIP712_HASH_BYTES],
///     eip712_struct_hash: [0x44_u8; EIP712_HASH_BYTES],
///     call_payload: vec![0xAA, 0xBB],
///     signer_scheme: SignatureSchemeId::Secp256k1,
///     signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///     signature_bytes: vec![0x66_u8; MAX_SECP256K1_SIGNATURE_BYTES],
/// });
/// let expected_dedup_key = SubmissionDeduplicationKey::from_signed_intent_view(&intent_view)?;
/// let signed_intent = SignedIntentProduct::try_new(SignedIntentConstructorParams {
///     form_descriptor: SignedIntentFormDescriptor::EvmEip712,
///     view: intent_view,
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
///         correlation_id: [0x21_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x42_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?;
/// let payload = SubmissionPortPayload {
///     idempotency_key,
///     fencing_token: Some(FencingToken::initial()),
///     input_fingerprint: None,
///     envelope: SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
///         signed_intent,
///         tls_profile,
///         sponsorship_envelope: None,
///         quota_allowance: None,
///     }),
/// };
///
/// // Act
/// let mut future = port.invoke(SubmissionPortParams { plan_params }, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let output = match future.as_mut().poll(&mut cx) {
///     Poll::Ready(result) => result?,
///     Poll::Pending => return Err("ready future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_send_sync::<dyn ISubmissionPort>();
/// let receipt = match output {
///     SubmissionOutput::Receipt(receipt) => receipt,
///     SubmissionOutput::Pending(_)
///     | SubmissionOutput::Absent(_)
///     | SubmissionOutput::ObservedRefusal(_) => return Err("expected Receipt output".into()),
/// };
/// let decoded = receipt.decode_receipt(SubmissionReceiptReceiptParams {
///     accepted_form: SubmissionReceiptFormDescriptor::OnChainCommit,
/// })?;
/// assert_eq!(decoded.identifier, SubmissionIdentifier::SelfFunded);
/// assert_eq!(decoded.funding_mode, SubmissionFundingMode::SelfFunded);
/// assert_eq!(decoded.settlement_status, SubmissionSettlementStatus::BroadcastCommitted);
/// assert_eq!(decoded.settlement_tier, SettlementTierIdentifier::Soft);
/// assert_eq!(decoded.deduplication_key, expected_dedup_key);
/// assert_eq!(decoded.sponsorship_units_consumed, 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait ISubmissionPort: Send + Sync {
    /// Executes one planned submission, receipt-query, or provisional-lifecycle operation governed by `params.plan_params`.
    fn invoke<'a>(
        &'a self,
        params: SubmissionPortParams,
        payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a>;
}

/// Fixed-plan parameters passed to [`ISubmissionPort::invoke`] ahead of execution (`RO-01`, `RO-02`, `LC07`, `XA-11`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionPortParams {
    /// Pre-validated submission plan parameters fixing funding mode, chain ID, slot forms, operation kind, payment class, confirmation tier, finality mode, replay policy, bounds, and deadline.
    pub plan_params: SubmissionPlanParameters,
}

/// Move-only fresh `SubmitIntent` invocation inputs holding every declared `SubmissionSlotIdentifier` slot (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SubmissionFreshInput {
    /// Move-only single-use signed intent enforcing explicit monotonic `IntentNonce` single-spend semantics (`LC-13`, `X33`).
    pub signed_intent: SignedIntentProduct,
    /// `0-RTT`-rejecting `RFC 10024` TLS 1.3 transport profile descriptor validated before outbound transport (`XA-11`).
    pub tls_profile: TlsProfileDescriptor,
    /// Optional per-intent `Base` `ERC-4337` or `Chain_PQ` native sponsorship envelope (`None` on `SelfFunded` and nonzero paid intents; `RO-01`, `RO-02`, `LC07`).
    pub sponsorship_envelope: Option<SponsorshipEnvelope>,
    /// Optional account-level quota allowance (`None` on `SelfFunded` and nonzero paid intents; `RO-02`, `LC07`).
    pub quota_allowance: Option<QuotaAllowance>,
}

/// Key-only invocation request for `QueryReceipt`, lapsed-lease reconciliation, `CompensateProvisional`, and `FinalizeProvisional` (`LC-13`, `XA-11`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionKeyedRequest {
    /// Signature-byte-independent explicit-`IntentNonce` deduplication key identifying the submission without re-supplying a moved [`SignedIntentProduct`] (`X33`).
    pub deduplication_key: SubmissionDeduplicationKey,
    /// `0-RTT`-rejecting `RFC 10024` TLS 1.3 transport profile descriptor governing the outbound request (`XA-11`).
    pub tls_profile: TlsProfileDescriptor,
}

/// Closed two-arm invocation envelope separating move-only fresh submissions from key-only queries and resumptions.
///
/// # Examples
///
/// ```
/// // Covers: RO-01, LC07, LC-13, XA-11, X33
/// // Contract: SubmissionInvocationEnvelope::Fresh binds RO-01/LC07 SponsorshipEnvelope and QuotaAllowance slots alongside a move-only SignedIntentProduct and XA-11 TlsProfileDescriptor on sponsored free-path routes, while SubmissionInvocationEnvelope::ResumeByKey carries only the X33 SubmissionDeduplicationKey and TlsProfileDescriptor for QueryReceipt returning Pending, Absent, or data-only ObservedRefusal outputs.
/// // Arrange: a Chain_PQ sponsored free-path SignedIntentProduct, ChainPqNativeMlDsa87 SponsorshipEnvelope, AllowedActions QuotaAllowance, PinnedMlDsa87Channel TlsProfileDescriptor, and derived SubmissionDeduplicationKey.
/// // Act: construct SubmissionInvocationEnvelope::Fresh and SubmissionInvocationEnvelope::ResumeByKey, plus SubmissionOutput::Pending, SubmissionOutput::Absent, and SubmissionOutput::ObservedRefusal.
/// // Assert: Fresh carries PqNativeMlDsa87 signed_intent plus Some ChainPqNativeMlDsa87 sponsorship and AllowedActions quota slots, ResumeByKey carries the exact signature-independent deduplication key without re-supplying SignedIntentProduct, Pending carries Relayer, Some(Included) tier, and nonzero observed_at, Absent carries Relayer, the exact deduplication key, and nonzero observed_at, and ObservedRefusal carries the exact data-only observation.
/// use std::collections::BTreeSet;
/// use std::num::NonZeroU64;
///
/// use boundary_wrappers::idempotency_primitives::{
///     ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
///     ObservedSettlementFactKind,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
///     SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentActionKind,
///     IntentNonce, IntentNonceConstructorParams, PqSignedIntentView, SignedIntentConstructorParams,
///     SignedIntentFormDescriptor, SignedIntentProduct, SignedIntentView,
/// };
/// use protocol_products::key_commitment::{
///     ML_DSA_87_SIGNATURE_BYTES, PinnedTlsProfileView, ReplayKeyingModeIdentifier,
///     SignatureSchemeId, TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier,
///     TlsPeerAuthenticationMode, TlsProfileDescriptor, TlsProfileDescriptorConstructorParams,
///     TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView,
/// };
/// use submission_port::declaration::{
///     AllowedActionsQuotaView, QuotaAllowance, QuotaAllowanceConstructorParams,
///     QuotaAllowanceFormDescriptor, QuotaAllowanceView, SponsorshipEnvelope,
///     SponsorshipEnvelopeConstructorParams, SponsorshipEnvelopeFormDescriptor,
///     SponsorshipEnvelopeView, SubmissionDeduplicationKey, SubmissionIdentifier,
/// };
/// use submission_port::port::{
///     SubmissionAbsentStatus, SubmissionFreshInput, SubmissionInvocationEnvelope,
///     SubmissionKeyedRequest, SubmissionObservedRefusal, SubmissionOutput, SubmissionPendingStatus,
/// };
///
/// // Arrange
/// let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::ChainPq,
///     chain_id: 512_001,
/// })?;
/// let sponsor = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0xA1_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let beneficiary = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0xB2_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 12,
/// })?;
/// let intent_view = SignedIntentView::PqNativeMlDsa87(PqSignedIntentView {
///     chain_id: 512_001,
///     target_contract: [0x12_u8; BYTES64_IDENTIFIER_BYTES],
///     acting_identity: [0xB2_u8; BYTES64_IDENTIFIER_BYTES],
///     action_kind: IntentActionKind::Grant,
///     intent_nonce,
///     expires_at_unix_seconds: 1_900_000_600,
///     unsigned_intent_digest: [0x34_u8; BYTES64_IDENTIFIER_BYTES],
///     call_payload: vec![0xDE, 0xAD],
///     signer_scheme: SignatureSchemeId::MlDsa87,
///     signer_key_commitment: [0x45_u8; BYTES64_IDENTIFIER_BYTES],
///     signature_bytes: vec![0x56_u8; ML_DSA_87_SIGNATURE_BYTES],
/// });
/// let deduplication_key = SubmissionDeduplicationKey::from_signed_intent_view(&intent_view)?;
/// let signed_intent = SignedIntentProduct::try_new(SignedIntentConstructorParams {
///     form_descriptor: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     view: intent_view,
/// })?;
/// let sponsorship = SponsorshipEnvelope::try_new(SponsorshipEnvelopeConstructorParams {
///     form_descriptor: SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
///     view: SponsorshipEnvelopeView {
///         chain_id: chain_id.clone(),
///         sponsor_principal: sponsor.clone(),
///         beneficiary_principal: beneficiary.clone(),
///         intent_nonce,
///         unsigned_intent_digest: [0x34_u8; BYTES64_IDENTIFIER_BYTES],
///         max_sponsor_units: 5_000,
///         valid_until_unix_seconds: 1_900_000_600,
///         sponsor_scheme: SignatureSchemeId::MlDsa87,
///         sponsor_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///         sponsor_signature: vec![0x88_u8; ML_DSA_87_SIGNATURE_BYTES],
///     },
/// })?;
/// let quota = QuotaAllowance::try_new(QuotaAllowanceConstructorParams {
///     form_descriptor: QuotaAllowanceFormDescriptor::AllowedActions,
///     view: QuotaAllowanceView::AllowedActions(AllowedActionsQuotaView {
///         chain_id,
///         granter_principal: sponsor,
///         grantee_principal: beneficiary,
///         total_spend_limit_units: 50_000,
///         remaining_units: 50_000,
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
/// let observed_at = NonZeroU64::MIN.saturating_add(1_700_000_010_000);
/// let observation = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
///     fact_kind: ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
///     observed_at_unix_millis: observed_at.get(),
///     observed_fact_bytes: b"deadline-elapsed".to_vec(),
/// })?;
///
/// // Act
/// let fresh = SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
///     signed_intent,
///     tls_profile: tls_profile.clone(),
///     sponsorship_envelope: Some(sponsorship),
///     quota_allowance: Some(quota),
/// });
/// let resume = SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
///     deduplication_key: deduplication_key.clone(),
///     tls_profile,
/// });
/// let pending = SubmissionOutput::Pending(SubmissionPendingStatus {
///     identifier: SubmissionIdentifier::Relayer,
///     deduplication_key: deduplication_key.clone(),
///     observed_tier: Some(SettlementTierIdentifier::Included),
///     observed_at_unix_millis: observed_at,
/// });
/// let absent = SubmissionOutput::Absent(SubmissionAbsentStatus {
///     identifier: SubmissionIdentifier::Relayer,
///     deduplication_key: deduplication_key.clone(),
///     observed_at_unix_millis: observed_at,
/// });
/// let refused = SubmissionOutput::ObservedRefusal(SubmissionObservedRefusal {
///     identifier: SubmissionIdentifier::Relayer,
///     deduplication_key: deduplication_key.clone(),
///     observation: observation.clone(),
/// });
///
/// // Assert
/// assert!(matches!(
///     fresh,
///     SubmissionInvocationEnvelope::Fresh(ref input)
///         if input.signed_intent.form_descriptor() == SignedIntentFormDescriptor::PqNativeMlDsa87
///             && input.sponsorship_envelope.as_ref().map(SponsorshipEnvelope::form_descriptor)
///                 == Some(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87)
///             && input.quota_allowance.as_ref().map(QuotaAllowance::form_descriptor)
///                 == Some(QuotaAllowanceFormDescriptor::AllowedActions)
/// ));
/// assert!(matches!(
///     resume,
///     SubmissionInvocationEnvelope::ResumeByKey(ref keyed)
///         if keyed.deduplication_key == deduplication_key
/// ));
/// assert!(matches!(
///     pending,
///     SubmissionOutput::Pending(ref status)
///         if status.identifier == SubmissionIdentifier::Relayer
///             && status.observed_tier == Some(SettlementTierIdentifier::Included)
///             && status.observed_at_unix_millis == observed_at
/// ));
/// assert!(matches!(
///     absent,
///     SubmissionOutput::Absent(ref status)
///         if status.identifier == SubmissionIdentifier::Relayer
///             && status.deduplication_key == deduplication_key
///             && status.observed_at_unix_millis == observed_at
/// ));
/// assert!(matches!(
///     refused,
///     SubmissionOutput::ObservedRefusal(ref refusal)
///         if refusal.observation == observation
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum SubmissionInvocationEnvelope {
    /// Fresh `SubmitIntent` invocation supplying the move-only [`SignedIntentProduct`] and declared slot products.
    Fresh(SubmissionFreshInput),
    /// Key-only invocation for `QueryReceipt`, lapsed-lease reconciliation, `CompensateProvisional`, and `FinalizeProvisional`.
    ResumeByKey(SubmissionKeyedRequest),
}

/// Move-only invocation payload pairing execution-stage idempotency metadata with a [`SubmissionInvocationEnvelope`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SubmissionPortPayload {
    /// Narrowed non-`SagaRun` execution-stage idempotency key with its caller-supplied issue timestamp.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Optional monotonic lease fencing token (`Some` on lease-fenced irreversible operations and reconciliation; `None` on unleased read-only `QueryReceipt`).
    pub fencing_token: Option<FencingToken>,
    /// Optional secret-safe `64`-byte `KMAC256` input fingerprint binding key-payload consistency without exposing raw secret bytes.
    pub input_fingerprint: Option<InputFingerprint>,
    /// Fresh or key-resumed submission invocation envelope.
    pub envelope: SubmissionInvocationEnvelope,
}

/// Non-terminal in-flight observation returned by `QueryReceipt` when the outside service recognizes `deduplication_key` below the requested confirmation tier (`LC-13`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionPendingStatus {
    /// Submission route member identifier that observed the pending submission.
    pub identifier: SubmissionIdentifier,
    /// Signature-byte-independent explicit-`IntentNonce` deduplication key (`X33`).
    pub deduplication_key: SubmissionDeduplicationKey,
    /// Optional currently observed confirmation tier below `plan_params.minimum_confirmation_tier()`, or `None` ahead of `Included`.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Strictly nonzero Unix observation timestamp in milliseconds.
    pub observed_at_unix_millis: NonZeroU64,
}

/// Absence observation returned by `QueryReceipt` when the outside service holds no record for `deduplication_key` (`LC-13`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionAbsentStatus {
    /// Submission route member identifier that observed absence.
    pub identifier: SubmissionIdentifier,
    /// Signature-byte-independent explicit-`IntentNonce` deduplication key (`X33`).
    pub deduplication_key: SubmissionDeduplicationKey,
    /// Strictly nonzero Unix observation timestamp in milliseconds.
    pub observed_at_unix_millis: NonZeroU64,
}

/// Objective negative outside-service settlement fact returned by `QueryReceipt` without reconstructing error objects (`LC-13`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionObservedRefusal {
    /// Submission route member identifier that observed the negative settlement fact.
    pub identifier: SubmissionIdentifier,
    /// Signature-byte-independent explicit-`IntentNonce` deduplication key (`X33`).
    pub deduplication_key: SubmissionDeduplicationKey,
    /// Strictly data-only outside-service settlement observation composable into `ObservedSettlementOutcome`.
    pub observation: ObservedServiceSettlement,
}

/// Closed concrete-independent four-arm port output surface exchanged across submission calls and reconciliation (`LC-13`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionOutput {
    /// Positive canonical receipt emitted by `SubmitIntent`, `QueryReceipt`, `CompensateProvisional`, or `FinalizeProvisional`.
    Receipt(SubmissionReceipt),
    /// Non-terminal in-flight observation returned by `QueryReceipt` below the requested confirmation tier.
    Pending(SubmissionPendingStatus),
    /// Absence observation returned by `QueryReceipt` when no outside-service record exists for `deduplication_key`.
    Absent(SubmissionAbsentStatus),
    /// Objective negative outside-service settlement fact returned by `QueryReceipt`.
    ObservedRefusal(SubmissionObservedRefusal),
}
