//! Shared async polling and deterministic fixture builders for [`super`] unit tests.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    build_execution_stage_idempotency_key,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, SettlementTierIdentifier, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    EvmSignedIntentViewOverrides, IntentActionKind, IntentNonceConstructorParamsOverrides,
    PqSignedIntentViewOverrides, SignedIntentConstructorParams, SignedIntentFormDescriptor,
    SignedIntentProduct, SignedIntentView, build_caip2_chain_id, build_evm_signed_intent_view,
    build_intent_nonce, build_pq_signed_intent_view,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, TlsProfileDescriptor, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorReceiptParams, arb_malformed_tls_profile_descriptor,
    build_tls_profile_descriptor,
};

use crate::declaration::{
    AllowedActionsQuotaViewOverrides, QuotaAllowance, QuotaAllowanceConstructorParamsOverrides,
    QuotaAllowanceFormDescriptor, QuotaAllowanceView, SponsorshipEnvelope,
    SponsorshipEnvelopeConstructorParamsOverrides, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeViewOverrides, SubmissionDeduplicationKey, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier, SubmissionMemberDeclaration,
    SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParameters,
    SubmissionPlanParametersConstructorParamsOverrides, build_allowed_actions_quota_view,
    build_quota_allowance, build_sponsorship_envelope, build_sponsorship_envelope_view,
    build_submission_member_declaration, build_submission_plan_parameters,
};
use crate::port::{
    SubmissionFreshInput, SubmissionInvocationEnvelope, SubmissionKeyedRequest,
    SubmissionPortPayload,
};

pub(super) const TEST_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000;
pub(super) const TEST_BASE_CHAIN_ID: u64 = 8_453;
pub(super) const TEST_PQ_CHAIN_ID: u64 = 512_001;

struct TestThreadWaker(Thread);

impl Wake for TestThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

pub(super) fn block_on_test<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(TestThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut pinned = Box::pin(future);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

pub(super) fn build_base_chain_id() -> Caip2ChainId {
    build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(TEST_BASE_CHAIN_ID),
    })
}

pub(super) fn build_pq_chain_id() -> Caip2ChainId {
    build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(TEST_PQ_CHAIN_ID),
    })
}

pub(super) fn build_base_intent_and_dedup(
    action_kind: IntentActionKind,
    nonce_counter: u64,
    sig_fill: u8,
    call_payload: Vec<u8>,
) -> Result<(SignedIntentProduct, SubmissionDeduplicationKey), String> {
    let intent_nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        counter: Some(nonce_counter),
        ..Default::default()
    });
    let view =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            chain_id: Some(TEST_BASE_CHAIN_ID),
            action_kind: Some(action_kind),
            intent_nonce: Some(intent_nonce),
            call_payload: Some(call_payload),
            signature_bytes: Some(vec![
                sig_fill;
                protocol_products::intent_and_voucher_forms::MAX_SECP256K1_SIGNATURE_BYTES
            ]),
            ..Default::default()
        }));
    let dedup = SubmissionDeduplicationKey::from_signed_intent_view(&view)
        .map_err(|err| format!("dedup failed: {err}"))?;
    let product = SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor: SignedIntentFormDescriptor::EvmEip712,
        view,
    })
    .map_err(|err| format!("signed intent failed: {err}"))?;
    Ok((product, dedup))
}

pub(super) fn build_pq_intent_and_dedup(
    action_kind: IntentActionKind,
    nonce_counter: u64,
    sig_fill: u8,
) -> Result<(SignedIntentProduct, SubmissionDeduplicationKey), String> {
    let intent_nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        counter: Some(nonce_counter),
        ..Default::default()
    });
    let view = SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
        PqSignedIntentViewOverrides {
            chain_id: Some(TEST_PQ_CHAIN_ID),
            action_kind: Some(action_kind),
            intent_nonce: Some(intent_nonce),
            signature_bytes: Some(vec![
                sig_fill;
                protocol_products::key_commitment::ML_DSA_87_SIGNATURE_BYTES
            ]),
            ..Default::default()
        },
    ));
    let dedup = SubmissionDeduplicationKey::from_signed_intent_view(&view)
        .map_err(|err| format!("dedup failed: {err}"))?;
    let product = SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor: SignedIntentFormDescriptor::PqNativeMlDsa87,
        view,
    })
    .map_err(|err| format!("pq intent failed: {err}"))?;
    Ok((product, dedup))
}

pub(super) fn build_aligned_sponsorship_for_dedup(
    dedup: &SubmissionDeduplicationKey,
    max_sponsor_units: u64,
    valid_until_unix_seconds: u64,
) -> SponsorshipEnvelope {
    let (form, sponsor) = match dedup.chain_id().namespace() {
        Caip2ChainNamespace::Eip155 => (
            SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [0xA9_u8; EVM_PRINCIPAL_ID_BYTES],
                })),
            }),
        ),
        Caip2ChainNamespace::ChainPq => (
            SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                view: Some(PrincipalIdView::ProtocolBytes64(
                    ProtocolBytes64PrincipalView {
                        bytes: [0xA9_u8; BYTES64_IDENTIFIER_BYTES],
                    },
                )),
            }),
        ),
    };
    build_sponsorship_envelope(SponsorshipEnvelopeConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(build_sponsorship_envelope_view(
            SponsorshipEnvelopeViewOverrides {
                chain_id: Some(dedup.chain_id().clone()),
                sponsor_principal: Some(sponsor),
                beneficiary_principal: Some(dedup.acting_identity().clone()),
                intent_nonce: Some(dedup.intent_nonce()),
                unsigned_intent_digest: Some(*dedup.unsigned_intent_commitment()),
                max_sponsor_units: Some(max_sponsor_units),
                valid_until_unix_seconds: Some(valid_until_unix_seconds),
                ..Default::default()
            },
        )),
    })
}

pub(super) fn build_aligned_quota_for_dedup(
    dedup: &SubmissionDeduplicationKey,
    total_limit: u64,
    remaining_units: u64,
    expires_at_unix_seconds: u64,
    allowed_actions: BTreeSet<IntentActionKind>,
) -> QuotaAllowance {
    let granter: PrincipalId = match dedup.chain_id().namespace() {
        Caip2ChainNamespace::Eip155 => build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0xB9_u8; EVM_PRINCIPAL_ID_BYTES],
            })),
        }),
        Caip2ChainNamespace::ChainPq => build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            view: Some(PrincipalIdView::ProtocolBytes64(
                ProtocolBytes64PrincipalView {
                    bytes: [0xB9_u8; BYTES64_IDENTIFIER_BYTES],
                },
            )),
        }),
    };
    build_quota_allowance(QuotaAllowanceConstructorParamsOverrides {
        form_descriptor: Some(QuotaAllowanceFormDescriptor::AllowedActions),
        view: Some(QuotaAllowanceView::AllowedActions(
            build_allowed_actions_quota_view(AllowedActionsQuotaViewOverrides {
                chain_id: Some(dedup.chain_id().clone()),
                granter_principal: Some(granter),
                grantee_principal: Some(dedup.acting_identity().clone()),
                total_spend_limit_units: Some(total_limit),
                remaining_units: Some(remaining_units),
                expires_at_unix_seconds: Some(expires_at_unix_seconds),
                allowed_actions: Some(allowed_actions),
            }),
        )),
    })
}

pub(super) fn build_valid_tls_profile() -> TlsProfileDescriptor {
    build_tls_profile_descriptor(Default::default())
}

pub(super) fn build_zero_rtt_tls_profile() -> Result<TlsProfileDescriptor, String> {
    let form = TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel;
    let strategy = arb_malformed_tls_profile_descriptor(form);
    let mut fallback: Option<TlsProfileDescriptor> = None;
    for attempt in 0_u8..64_u8 {
        let seed = [attempt.wrapping_add(0x41); 32];
        let mut runner = TestRunner::new_with_rng(
            Config {
                cases: 1,
                failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
        );
        if let Ok(tree) = strategy.new_tree(&mut runner) {
            let candidate = tree.current();
            if let Err(err) = candidate.decode_receipt(TlsProfileDescriptorReceiptParams {
                accepted_form: form,
            }) {
                if err == KeyCommitmentError::ZeroRttEarlyDataEnabled {
                    return Ok(candidate);
                }
                if fallback.is_none() {
                    fallback = Some(candidate);
                }
            }
        }
    }
    fallback.ok_or_else(|| "failed to sample malformed 0-RTT TLS profile".to_owned())
}

pub(super) fn build_fresh_payload(
    signed_intent: SignedIntentProduct,
    tls_profile: TlsProfileDescriptor,
    sponsorship_envelope: Option<SponsorshipEnvelope>,
    quota_allowance: Option<QuotaAllowance>,
) -> SubmissionPortPayload {
    SubmissionPortPayload {
        idempotency_key: build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                issued_at_unix_millis: Some(TEST_INITIAL_UNIX_MILLIS),
                ..Default::default()
            },
        ),
        fencing_token: Some(FencingToken::initial()),
        input_fingerprint: None,
        envelope: SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
            signed_intent,
            tls_profile,
            sponsorship_envelope,
            quota_allowance,
        }),
    }
}

pub(super) fn build_keyed_payload(
    deduplication_key: SubmissionDeduplicationKey,
    tls_profile: TlsProfileDescriptor,
    fencing_token: Option<FencingToken>,
) -> SubmissionPortPayload {
    SubmissionPortPayload {
        idempotency_key: build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                issued_at_unix_millis: Some(TEST_INITIAL_UNIX_MILLIS),
                ..Default::default()
            },
        ),
        fencing_token,
        input_fingerprint: None,
        envelope: SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
            deduplication_key,
            tls_profile,
        }),
    }
}

pub(super) fn build_sponsored_declaration(
    identifier: SubmissionIdentifier,
    finality_mode: SubmissionFinalityMode,
) -> SubmissionMemberDeclaration {
    build_submission_member_declaration(SubmissionMemberDeclarationConstructorParamsOverrides {
        identifier: Some(identifier),
        funding_mode: Some(SubmissionFundingMode::Sponsored),
        finality_mode: Some(finality_mode),
        max_sponsor_units: Some(1_000),
        ..Default::default()
    })
}

pub(super) fn build_sponsored_submit_plan(
    chain_id: Caip2ChainId,
    finality_mode: SubmissionFinalityMode,
    include_quota: bool,
    max_sponsor_units: u64,
) -> SubmissionPlanParameters {
    let sponsorship = match chain_id.namespace() {
        Caip2ChainNamespace::Eip155 => {
            Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster)
        }
        Caip2ChainNamespace::ChainPq => {
            Some(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87)
        }
    };
    build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
        funding_mode: Some(SubmissionFundingMode::Sponsored),
        target_chain_id: Some(chain_id),
        operation_kind: Some(SubmissionOperationKind::SubmitIntent),
        payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
        sponsorship_envelope_form: Some(sponsorship),
        quota_allowance_form: Some(
            include_quota.then_some(QuotaAllowanceFormDescriptor::AllowedActions),
        ),
        finality_mode: Some(finality_mode),
        max_sponsor_units: Some(max_sponsor_units),
        ..Default::default()
    })
}

pub(super) fn build_query_plan(
    funding_mode: SubmissionFundingMode,
    chain_id: Caip2ChainId,
    minimum_tier: SettlementTierIdentifier,
) -> SubmissionPlanParameters {
    let payment_class = match funding_mode {
        SubmissionFundingMode::SelfFunded => SubmissionPaymentClassForm::NonzeroPaidNative,
        SubmissionFundingMode::Sponsored => SubmissionPaymentClassForm::ZeroPricedFreePath,
    };
    build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
        funding_mode: Some(funding_mode),
        target_chain_id: Some(chain_id),
        operation_kind: Some(SubmissionOperationKind::QueryReceipt),
        payment_class: Some(payment_class),
        sponsorship_envelope_form: None,
        quota_allowance_form: Some(None),
        minimum_confirmation_tier: Some(minimum_tier),
        finality_mode: Some(SubmissionFinalityMode::Resumable),
        max_sponsor_units: Some(match funding_mode {
            SubmissionFundingMode::SelfFunded => 0,
            SubmissionFundingMode::Sponsored => 1_000,
        }),
        ..Default::default()
    })
}
