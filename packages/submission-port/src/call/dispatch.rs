//! Metadata-only [`SubmissionCallDeps`] `Debug` implementation and sole `submission-port` family call entrypoint [`call_submission`] for [`super`].

use std::fmt::{Debug, Formatter};

use crate::declaration::{
    QuotaAllowance, SponsorshipEnvelope, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionSlotIdentifier,
};
use crate::error::{
    PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail, SubmissionError,
    TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams, UnselectedIdentifierAttribution,
};
use crate::port::{
    SubmissionInvocationEnvelope, SubmissionPortFuture, SubmissionPortParams, SubmissionPortPayload,
};

use super::interface::{SubmissionCallDeps, SubmissionCallParams};
use super::telemetry::{TelemetryTimer, build_call_span, instrument_future};

impl Debug for SubmissionCallDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<SubmissionIdentifier> = self.members.keys().copied().collect();
        f.debug_struct("SubmissionCallDeps")
            .field("members", &keys)
            .finish()
    }
}

fn ready_refusal_inner<'a>(refusal: TypedSubmissionRefusal) -> SubmissionPortFuture<'a> {
    let error = SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams { refusal });
    Box::pin(async move { Err(error) })
}

/// Sole `submission-port` family call entrypoint validating member selection, envelope-vs-operation separation, and O(1) slot form-descriptor and chain alignment before dispatching directly to the bound [`crate::port::ISubmissionPort`] (`LC-13@v2`, `LC07@v2`, `RO-01@v2`, `RO-02`, `XA-11`, `X33@v2`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13@v2, RO-02, XA-11, X33@v2, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-DISPATCH-FRESH, BRANCH-CALL-DISPATCH-RESUME-BY-KEY
/// // Contract: call_submission refuses an unselected SubmissionIdentifier with ValueRefusal and intact move-only SignedIntentProduct recovery, and dispatches aligned Fresh and ResumeByKey payloads directly to the bound ISubmissionPort.
/// // Arrange: an empty SubmissionCallDeps and a SubmissionCallDeps binding SelfFunded to an in-memory echo adapter, SelfFunded Base SubmitIntent and QueryReceipt plans, and aligned Fresh and ResumeByKey payloads.
/// // Act: invoke call_submission on empty deps (Fresh), on populated deps (Fresh), and on populated deps (ResumeByKey), polling each returned Send future to completion.
/// // Assert: unbound Fresh returns whole-error ValueRefusal UnselectedIdentifier with recovered_intent.form_descriptor() == EvmEip712; bound Fresh returns a decodable OnChainCommit receipt; bound ResumeByKey returns a decodable ConfirmedSettlement receipt.
/// use std::collections::BTreeMap;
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
/// use submission_port::call::{SubmissionCallDeps, SubmissionCallParams, call_submission};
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
///     TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams, UnselectedIdentifierAttribution,
/// };
/// use submission_port::port::{
///     ISubmissionPort, SubmissionFreshInput, SubmissionInvocationEnvelope, SubmissionKeyedRequest,
///     SubmissionOutput, SubmissionPortFuture, SubmissionPortParams, SubmissionPortPayload,
/// };
///
/// struct EchoAdapter;
/// impl ISubmissionPort for EchoAdapter {
///     fn invoke<'a>(
///         &'a self,
///         params: SubmissionPortParams,
///         payload: SubmissionPortPayload,
///     ) -> SubmissionPortFuture<'a> {
///         Box::pin(async move {
///             let (dedup_key, form, status) = match payload.envelope {
///                 SubmissionInvocationEnvelope::Fresh(fresh) => {
///                     let Ok(view) = fresh.signed_intent.decode_receipt(SignedIntentReceiptParams {
///                         accepted_form: params.plan_params.signed_intent_form(),
///                     }) else {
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
///                     let dedup = SubmissionDeduplicationKey::from_signed_intent_view(&view)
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
///                     (
///                         dedup,
///                         SubmissionReceiptFormDescriptor::OnChainCommit,
///                         SubmissionSettlementStatus::BroadcastCommitted,
///                     )
///                 }
///                 SubmissionInvocationEnvelope::ResumeByKey(keyed) => (
///                     keyed.deduplication_key,
///                     SubmissionReceiptFormDescriptor::ConfirmedSettlement,
///                     SubmissionSettlementStatus::ConfirmedAtTier,
///                 ),
///             };
///             let receipt = SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
///                 form_descriptor: form,
///                 view: SubmissionReceiptView {
///                     identifier: SubmissionIdentifier::SelfFunded,
///                     funding_mode: params.plan_params.funding_mode(),
///                     finality_mode: params.plan_params.finality_mode(),
///                     settlement_status: status,
///                     settlement_tier: params.plan_params.minimum_confirmation_tier(),
///                     deduplication_key: dedup_key,
///                     tx_or_operation_id: [0x9A_u8; BYTES64_IDENTIFIER_BYTES],
///                     settled_at_unix_millis: 1_700_000_010_000,
///                     sponsorship_units_consumed: 0,
///                 },
///             })
///             .map_err(|err| {
///                 SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
///                     refusal: TypedSubmissionRefusal::PreEffect {
///                         disposition: PreEffectSubmissionDisposition::PreEffectFailure,
///                         identifier: Some(SubmissionIdentifier::SelfFunded),
///                         detail: PreEffectSubmissionRefusalDetail::DeclarationValidation(Box::new(
///                             err,
///                         )),
///                         unconsumed_signed_intent: None,
///                     },
///                 })
///             })?;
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
/// let submit_plan = SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
///     funding_mode: SubmissionFundingMode::SelfFunded,
///     target_chain_id: chain_id.clone(),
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
/// let query_plan = SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
///     funding_mode: SubmissionFundingMode::SelfFunded,
///     target_chain_id: chain_id,
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     operation_kind: SubmissionOperationKind::QueryReceipt,
///     payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
///     sponsorship_envelope_form: None,
///     quota_allowance_form: None,
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     minimum_confirmation_tier: SettlementTierIdentifier::Soft,
///     finality_mode: SubmissionFinalityMode::Resumable,
///     replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     max_call_payload_bytes: 4_096,
///     deadline_millis: 5_000,
///     max_sponsor_units: 0,
/// })?;
/// let nonce = IntentNonce::try_new(IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 1,
/// })?;
/// let intent_view = SignedIntentView::EvmEip712(EvmSignedIntentView {
///     chain_id: 8_453,
///     target_contract: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     acting_identity: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     action_kind: IntentActionKind::Lock,
///     intent_nonce: nonce,
///     expires_at_unix_seconds: 1_900_000_600,
///     eip712_domain_separator: [0x33_u8; EIP712_HASH_BYTES],
///     eip712_struct_hash: [0x44_u8; EIP712_HASH_BYTES],
///     call_payload: vec![0xAA, 0xBB],
///     signer_scheme: SignatureSchemeId::Secp256k1,
///     signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///     signature_bytes: vec![0x66_u8; MAX_SECP256K1_SIGNATURE_BYTES],
/// });
/// let dedup_key = SubmissionDeduplicationKey::from_signed_intent_view(&intent_view)?;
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
/// let empty_deps = SubmissionCallDeps {
///     members: BTreeMap::new(),
/// };
/// let adapter = EchoAdapter;
/// let port: &dyn ISubmissionPort = &adapter;
/// let bound_deps = SubmissionCallDeps {
///     members: BTreeMap::from([(SubmissionIdentifier::SelfFunded, port)]),
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut unbound_fut = call_submission(
///     &empty_deps,
///     SubmissionCallParams {
///         identifier: SubmissionIdentifier::SelfFunded,
///         plan_params: submit_plan.clone(),
///     },
///     SubmissionPortPayload {
///         idempotency_key,
///         fencing_token: Some(FencingToken::initial()),
///         input_fingerprint: None,
///         envelope: SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
///             signed_intent,
///             tls_profile: tls_profile.clone(),
///             sponsorship_envelope: None,
///             quota_allowance: None,
///         }),
///     },
/// );
/// let unbound_err = match unbound_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(Err(err)) => err,
///     Poll::Ready(Ok(_)) | Poll::Pending => return Err("expected unbound Err".into()),
/// };
/// let unbound_split = unbound_err.into_recovery_split();
/// let recovered_intent = unbound_split
///     .unconsumed_signed_intent
///     .ok_or("expected recovered signed intent")?;
/// let recovered_form = recovered_intent.form_descriptor();
/// let mut fresh_fut = call_submission(
///     &bound_deps,
///     SubmissionCallParams {
///         identifier: SubmissionIdentifier::SelfFunded,
///         plan_params: submit_plan,
///     },
///     SubmissionPortPayload {
///         idempotency_key,
///         fencing_token: Some(FencingToken::initial()),
///         input_fingerprint: None,
///         envelope: SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
///             signed_intent: recovered_intent,
///             tls_profile: tls_profile.clone(),
///             sponsorship_envelope: None,
///             quota_allowance: None,
///         }),
///     },
/// );
/// let fresh_out = match fresh_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(result) => result?,
///     Poll::Pending => return Err("unexpected Pending".into()),
/// };
/// let mut resume_fut = call_submission(
///     &bound_deps,
///     SubmissionCallParams {
///         identifier: SubmissionIdentifier::SelfFunded,
///         plan_params: query_plan,
///     },
///     SubmissionPortPayload {
///         idempotency_key,
///         fencing_token: None,
///         input_fingerprint: None,
///         envelope: SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
///             deduplication_key: dedup_key,
///             tls_profile,
///         }),
///     },
/// );
/// let resume_out = match resume_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(result) => result?,
///     Poll::Pending => return Err("unexpected Pending".into()),
/// };
///
/// // Assert
/// assert_eq!(
///     unbound_split.error_without_input,
///     SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
///         refusal: TypedSubmissionRefusal::UnselectedIdentifier {
///             disposition: PreEffectSubmissionDisposition::ValueRefusal,
///             identifier: SubmissionIdentifier::SelfFunded,
///             attribution: UnselectedIdentifierAttribution::Matched,
///             unconsumed_signed_intent: None,
///         },
///     })
/// );
/// assert_eq!(recovered_form, SignedIntentFormDescriptor::EvmEip712);
/// let fresh_receipt = match fresh_out {
///     SubmissionOutput::Receipt(r) => r,
///     SubmissionOutput::Pending(_)
///     | SubmissionOutput::Absent(_)
///     | SubmissionOutput::ObservedRefusal(_) => return Err("expected Receipt".into()),
/// };
/// let fresh_decoded = fresh_receipt.decode_receipt(SubmissionReceiptReceiptParams {
///     accepted_form: SubmissionReceiptFormDescriptor::OnChainCommit,
/// })?;
/// assert_eq!(fresh_decoded.identifier, SubmissionIdentifier::SelfFunded);
/// let resume_receipt = match resume_out {
///     SubmissionOutput::Receipt(r) => r,
///     SubmissionOutput::Pending(_)
///     | SubmissionOutput::Absent(_)
///     | SubmissionOutput::ObservedRefusal(_) => return Err("expected Receipt".into()),
/// };
/// let resume_decoded = resume_receipt.decode_receipt(SubmissionReceiptReceiptParams {
///     accepted_form: SubmissionReceiptFormDescriptor::ConfirmedSettlement,
/// })?;
/// assert_eq!(resume_decoded.finality_mode, SubmissionFinalityMode::Resumable);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_submission<'a>(
    deps: &SubmissionCallDeps<'a>,
    params: SubmissionCallParams,
    payload: SubmissionPortPayload,
) -> SubmissionPortFuture<'a> {
    let timer = TelemetryTimer::start();
    let identifier = params.identifier;
    let operation_kind = params.plan_params.operation_kind();
    let span = build_call_span(identifier, &params.plan_params, &payload);
    let inner = span.in_scope(|| dispatch_inner(deps, params, payload, identifier, operation_kind));
    instrument_future(span, timer, inner)
}

fn dispatch_inner<'a>(
    deps: &SubmissionCallDeps<'a>,
    params: SubmissionCallParams,
    payload: SubmissionPortPayload,
    identifier: SubmissionIdentifier,
    operation_kind: SubmissionOperationKind,
) -> SubmissionPortFuture<'a> {
    let Some(&member) = deps.members.get(&identifier) else {
        let unconsumed_signed_intent = match payload.envelope {
            SubmissionInvocationEnvelope::Fresh(fresh) => Some(fresh.signed_intent),
            SubmissionInvocationEnvelope::ResumeByKey(_) => None,
        };
        return ready_refusal_inner(TypedSubmissionRefusal::UnselectedIdentifier {
            disposition: PreEffectSubmissionDisposition::ValueRefusal,
            identifier,
            attribution: UnselectedIdentifierAttribution::Matched,
            unconsumed_signed_intent,
        });
    };

    let SubmissionPortPayload {
        idempotency_key,
        fencing_token,
        input_fingerprint,
        envelope,
    } = payload;

    match envelope {
        SubmissionInvocationEnvelope::Fresh(fresh) => {
            match operation_kind {
                SubmissionOperationKind::SubmitIntent => {}
                SubmissionOperationKind::QueryReceipt
                | SubmissionOperationKind::CompensateProvisional
                | SubmissionOperationKind::FinalizeProvisional => {
                    return ready_refusal_inner(TypedSubmissionRefusal::PreEffect {
                        disposition: PreEffectSubmissionDisposition::ValueRefusal,
                        identifier: Some(identifier),
                        detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                            slot: SubmissionSlotIdentifier::SignedIntent,
                        },
                        unconsumed_signed_intent: Some(fresh.signed_intent),
                    });
                }
            }

            let mismatch_detail = if fresh.signed_intent.form_descriptor()
                != params.plan_params.signed_intent_form()
            {
                Some(PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SignedIntent,
                })
            } else if fresh.tls_profile.form_descriptor() != params.plan_params.tls_profile_form() {
                Some(PreEffectSubmissionRefusalDetail::TlsProfileRefused {
                    form_descriptor: fresh.tls_profile.form_descriptor(),
                })
            } else if fresh
                .sponsorship_envelope
                .as_ref()
                .map(SponsorshipEnvelope::form_descriptor)
                != params.plan_params.sponsorship_envelope_form()
            {
                Some(PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
                })
            } else if fresh
                .quota_allowance
                .as_ref()
                .map(QuotaAllowance::form_descriptor)
                != params.plan_params.quota_allowance_form()
            {
                Some(PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                    slot: SubmissionSlotIdentifier::QuotaAllowance,
                })
            } else {
                None
            };

            if let Some(detail) = mismatch_detail {
                return ready_refusal_inner(TypedSubmissionRefusal::PreEffect {
                    disposition: PreEffectSubmissionDisposition::ValueRefusal,
                    identifier: Some(identifier),
                    detail,
                    unconsumed_signed_intent: Some(fresh.signed_intent),
                });
            }

            tracing::info!(
                member = identifier.name(),
                operation_kind = operation_kind.name(),
                funding_mode = params.plan_params.funding_mode().name(),
                finality_mode = params.plan_params.finality_mode().name(),
                envelope_kind = "fresh",
                signed_intent_form = params.plan_params.signed_intent_form().name(),
                tls_profile_form = params.plan_params.tls_profile_form().name(),
                "submission_port.call_submission dispatching Fresh envelope"
            );
            member.invoke(
                SubmissionPortParams {
                    plan_params: params.plan_params,
                },
                SubmissionPortPayload {
                    idempotency_key,
                    fencing_token,
                    input_fingerprint,
                    envelope: SubmissionInvocationEnvelope::Fresh(fresh),
                },
            )
        }
        SubmissionInvocationEnvelope::ResumeByKey(keyed) => {
            if keyed.tls_profile.form_descriptor() != params.plan_params.tls_profile_form() {
                return ready_refusal_inner(TypedSubmissionRefusal::PreEffect {
                    disposition: PreEffectSubmissionDisposition::ValueRefusal,
                    identifier: Some(identifier),
                    detail: PreEffectSubmissionRefusalDetail::TlsProfileRefused {
                        form_descriptor: keyed.tls_profile.form_descriptor(),
                    },
                    unconsumed_signed_intent: None,
                });
            }
            if keyed.deduplication_key.chain_id() != params.plan_params.target_chain_id() {
                return ready_refusal_inner(TypedSubmissionRefusal::PreEffect {
                    disposition: PreEffectSubmissionDisposition::ValueRefusal,
                    identifier: Some(identifier),
                    detail: PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                        slot: SubmissionSlotIdentifier::SignedIntent,
                    },
                    unconsumed_signed_intent: None,
                });
            }

            tracing::info!(
                member = identifier.name(),
                operation_kind = operation_kind.name(),
                funding_mode = params.plan_params.funding_mode().name(),
                finality_mode = params.plan_params.finality_mode().name(),
                envelope_kind = "resume_by_key",
                signed_intent_form = params.plan_params.signed_intent_form().name(),
                tls_profile_form = params.plan_params.tls_profile_form().name(),
                "submission_port.call_submission dispatching ResumeByKey envelope"
            );
            member.invoke(
                SubmissionPortParams {
                    plan_params: params.plan_params,
                },
                SubmissionPortPayload {
                    idempotency_key,
                    fencing_token,
                    input_fingerprint,
                    envelope: SubmissionInvocationEnvelope::ResumeByKey(keyed),
                },
            )
        }
    }
}
