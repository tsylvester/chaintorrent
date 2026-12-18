//! `.await` suspension span-release and `ProveMint` `Ok` completion telemetry unit test for [`super::call_delivery_proof`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::{
    C12MpMintWitnessMaterialViewOverrides, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    ReissueWitnessFormDescriptor, ReissueWitnessProductConstructorParamsOverrides,
    ReissueWitnessView, build_c12_mp_mint_witness_material_view, build_reissue_witness_product,
};
use protocol_products::delivery_statements::{
    DeliveryStatementCommonContextOverrides, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementFormDescriptor, DeliveryStatementView, UnchainedLnp22StatementViewOverrides,
    build_delivery_statement_common_context, build_delivery_statement_product,
    build_unchained_lnp22_statement_view,
};
use protocol_products::deployment_identity::{
    ParameterSetDigestConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    MIN_MLWE_WRAP_COINS_BYTES, MlweWrapCoinsViewOverrides, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView, build_mlwe_wrap_coins_view,
    build_wrap_coins_product,
};
use tracing::Level;

use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofMemberDeclarationOverrides,
    build_delivery_proof_member_declaration,
};
use crate::port::{
    DeliveryProofExecutionContextOverrides, DeliveryProofInvocationEnvelope,
    DeliveryProofOperationOutput, IDeliveryProofPort, ProveMintInputOverrides, ProveMintParams,
    ProveMintPayload, ProveMintPortFuture, ProveTransferParams, ProveTransferPayload,
    ProveTransferPortFuture, VerifyDeliveryParams, VerifyDeliveryPayload, VerifyDeliveryPortFuture,
    build_delivery_proof_execution_context, build_prove_mint_input,
};

use super::test_telemetry::{
    RecordedTelemetry, RecordingSubscriber, finalize_single_call, with_recording_subscriber,
};
use super::{
    DeliveryProofCallCaseOverrides, DeliveryProofCallDepsOverrides,
    DeliveryProofCallPayloadOverrides, DeliveryProofReferenceFaultMode,
    DeliveryProofReferencePortConstructorParamsOverrides, DeliveryProofRegisteredMemberOverrides,
    build_delivery_proof_call_case, build_delivery_proof_call_deps,
    build_delivery_proof_call_payload, build_delivery_proof_reference_port,
    build_delivery_proof_registered_member, call_delivery_proof,
};

struct PendingPollCapture {
    pre_snap: RecordedTelemetry,
    first_is_pending: bool,
    mid_snap: RecordedTelemetry,
    second_ok: bool,
    ready_snap: RecordedTelemetry,
}

struct YieldOnceFuture {
    yielded: bool,
}

impl Future for YieldOnceFuture {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

struct YieldOnceDelegatingPort {
    inner: super::DeliveryProofReferencePort,
}

impl IDeliveryProofPort for YieldOnceDelegatingPort {
    fn prove_mint<'a>(
        &'a self,
        params: ProveMintParams,
        payload: ProveMintPayload,
    ) -> ProveMintPortFuture<'a> {
        Box::pin(async move {
            YieldOnceFuture { yielded: false }.await;
            self.inner.prove_mint(params, payload).await
        })
    }

    fn prove_transfer<'a>(
        &'a self,
        params: ProveTransferParams,
        payload: ProveTransferPayload,
    ) -> ProveTransferPortFuture<'a> {
        self.inner.prove_transfer(params, payload)
    }

    fn verify<'a>(
        &'a self,
        params: VerifyDeliveryParams,
        payload: VerifyDeliveryPayload,
    ) -> VerifyDeliveryPortFuture<'a> {
        self.inner.verify(params, payload)
    }
}

/// Covers: CD-01, CR-09, BRANCH-CALL-PROVE-MINT-SUCCESS
/// Contract: call_delivery_proof attaches "proof_port.call" via tracing::Instrument::instrument holding zero span guard before polling or across a Poll::Pending .await suspension, and emits one structured secret-free INFO completion event carrying duration_micros and emitted ProveMint output form descriptors.
/// Arrange: YieldOnceDelegatingPort registered under Lnp22VeCat5 with a canary-bearing ProveMint case and a SagaCompensation StageIdempotencyKey ([0xAB; 32], [0xCD; 64], 1_700_000_055_000).
/// Act: poll ProveMint across pre-poll, Poll::Pending, and Poll::Ready snapshots under RecordingSubscriber.
/// Assert: pre-poll enter_count is 0; Poll::Pending has enter_count == 1, exit_count == 1, empty active_span_stack, and zero events; Ready ProveMint emits one child INFO event inside "proof_port.call" with exact lowercase-hex (run_key, stage_id), member_id, stage plan identifiers, duration_micros, canonical emitted form descriptors, zero Debug fields, and zero secret canary substrings.
#[test]
fn call_delivery_proof_releases_span_across_pending_await_and_emits_prove_mint_ok_telemetry() {
    // Arrange
    let mint_canary = "MINT_WITNESS_SECRET_CANARY_4242";
    let cat5_decl =
        build_delivery_proof_member_declaration(DeliveryProofMemberDeclarationOverrides::default());
    let yielding_port = YieldOnceDelegatingPort {
        inner: build_delivery_proof_reference_port(
            DeliveryProofReferencePortConstructorParamsOverrides {
                declaration: Some(cat5_decl.clone()),
                fault_mode: Some(DeliveryProofReferenceFaultMode::Canonical),
            },
        ),
    };
    let mut yielding_members = BTreeMap::new();
    yielding_members.insert(
        DeliveryProofIdentifier::Lnp22VeCat5,
        build_delivery_proof_registered_member(
            Box::new(yielding_port),
            DeliveryProofRegisteredMemberOverrides {
                declaration: Some(cat5_decl),
            },
        ),
    );
    let yielding_deps = build_delivery_proof_call_deps(DeliveryProofCallDepsOverrides {
        members: Some(yielding_members),
    });
    let aligned_statement =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
            view: Some(DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(
                build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
                    common: Some(build_delivery_statement_common_context(
                        DeliveryStatementCommonContextOverrides {
                            entitlement_contract: Some(build_principal_id(
                                PrincipalIdConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        PrincipalIdFormDescriptor::ProtocolBytes64,
                                    ),
                                    view: None,
                                },
                            )),
                            parameter_set_digest: Some(build_parameter_set_digest(
                                ParameterSetDigestConstructorParamsOverrides::default(),
                            )),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }),
            )),
        });
    let canary_witness =
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
            view: Some(ReissueWitnessView::C12MpCat5AssetMint(
                build_c12_mp_mint_witness_material_view(C12MpMintWitnessMaterialViewOverrides {
                    parameter_set_digest: None,
                    credential_e_rest: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                declared_byte_length: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
                            }),
                            secret_bytes: Some(
                                mint_canary
                                    .bytes()
                                    .cycle()
                                    .take(MIN_C12_MP_CREDENTIAL_E_REST_BYTES)
                                    .collect(),
                            ),
                        },
                    )),
                }),
            )),
        });
    let canary_wrap_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
        view: Some(WrapCoinsView::C12MpCat5AssetMlwe(
            build_mlwe_wrap_coins_view(MlweWrapCoinsViewOverrides {
                parameter_set_digest: None,
                lattice_wrap_coins: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                            declared_byte_length: MIN_MLWE_WRAP_COINS_BYTES,
                        }),
                        secret_bytes: Some(
                            mint_canary
                                .bytes()
                                .cycle()
                                .take(MIN_MLWE_WRAP_COINS_BYTES)
                                .collect(),
                        ),
                    },
                )),
            }),
        )),
    });
    let mint_case = build_delivery_proof_call_case(DeliveryProofCallCaseOverrides {
        params: None,
        payload: Some(build_delivery_proof_call_payload(
            DeliveryProofCallPayloadOverrides {
                context: Some(build_delivery_proof_execution_context(
                    DeliveryProofExecutionContextOverrides {
                        idempotency_key: Some(build_stage_idempotency_key(
                            StageIdempotencyKeyConstructorParamsOverrides {
                                scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                                correlation_id: Some([0xAB_u8; CORRELATION_ID_BYTE_LENGTH]),
                                stage_identity_digest: Some(
                                    [0xCD_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                                ),
                                issued_at_unix_millis: Some(1_700_000_055_000_u64),
                            },
                        )),
                        input_fingerprint: Some(None),
                    },
                )),
                envelope: Some(DeliveryProofInvocationEnvelope::ProveMint(
                    build_prove_mint_input(ProveMintInputOverrides {
                        statement: Some(aligned_statement),
                        witness: Some(canary_witness),
                        witness_single_use_descriptor: Some(None),
                        wrap_coins: Some(canary_wrap_coins),
                        wrap_coins_single_use_descriptor: Some(None),
                        ..Default::default()
                    }),
                )),
            },
        )),
    });

    // Act
    let captured_run = with_recording_subscriber(|| {
        let mut fut = call_delivery_proof(&yielding_deps, mint_case.params, mint_case.payload);
        let pre_snap = RecordingSubscriber::current_snapshot();
        let mut cx = Context::from_waker(Waker::noop());
        let first = fut.as_mut().poll(&mut cx);
        let mid_snap = RecordingSubscriber::current_snapshot();
        let second = fut.as_mut().poll(&mut cx);
        let ready_snap = RecordingSubscriber::current_snapshot();
        drop(fut);
        PendingPollCapture {
            pre_snap,
            first_is_pending: matches!(first, Poll::Pending),
            mid_snap,
            second_ok: matches!(
                second,
                Poll::Ready(Ok(DeliveryProofOperationOutput::MintProof(_)))
            ),
            ready_snap,
        }
    });
    let poll_capture = captured_run.value;
    let finalized_mint = finalize_single_call(captured_run.snapshot, Level::INFO);
    let mint_span = finalized_mint.span;
    let mint_event = finalized_mint.event;

    // Assert
    let pre_span = poll_capture
        .pre_snap
        .spans
        .get(&1_u64)
        .expect("span registered");
    assert_eq!(pre_span.enter_count, 0_usize);
    assert!(poll_capture.pre_snap.active_span_stack.is_empty());
    assert!(poll_capture.first_is_pending);
    let mid_span = poll_capture
        .mid_snap
        .spans
        .get(&1_u64)
        .expect("span suspended");
    assert_eq!(mid_span.enter_count, 1_usize);
    assert_eq!(mid_span.exit_count, 1_usize);
    assert!(poll_capture.mid_snap.active_span_stack.is_empty());
    assert!(poll_capture.mid_snap.events.is_empty());
    assert!(poll_capture.second_ok);
    let ready_span = poll_capture
        .ready_snap
        .spans
        .get(&1_u64)
        .expect("span completed");
    assert_eq!(ready_span.enter_count, 2_usize);
    assert_eq!(ready_span.exit_count, 2_usize);
    assert_eq!(mint_span.enter_count, 3_usize);
    assert_eq!(mint_span.exit_count, 3_usize);

    let expected_run_key = "ab".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = "cd".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH);
    for fields in [&mint_span.fields, &mint_event.fields] {
        assert_eq!(fields.str_field("run_key"), Some(expected_run_key.as_str()));
        assert_eq!(
            fields.str_field("stage_id"),
            Some(expected_stage_id.as_str())
        );
        assert_eq!(fields.str_field("member_id"), Some("lnp22_ve_cat5"));
        assert_eq!(fields.str_field("operation"), Some("prove_mint"));
        assert_eq!(fields.str_field("purpose"), Some("mint"));
        assert_eq!(
            fields.str_field("verifier_form"),
            Some("lnp22_ve_cat5_regime_b")
        );
        assert_eq!(fields.str_field("chain_forms"), Some("pq"));
        assert!(!fields.contains_substring(mint_canary));
    }
    assert_eq!(
        mint_span.fields.str_field("idempotency_scope"),
        Some("saga_compensation")
    );
    assert_eq!(
        mint_span.fields.u64_field("issued_at_unix_millis"),
        Some(1_700_000_055_000_u64)
    );
    assert_eq!(
        mint_span.fields.bool_field("has_input_fingerprint"),
        Some(false)
    );
    assert_eq!(mint_event.fields.str_field("outcome"), Some("ok"));
    assert_eq!(
        mint_event.fields.str_field("output_kind"),
        Some("mint_proof")
    );
    assert_eq!(
        mint_event.fields.str_field("statement_form"),
        Some("delivery_statement_unchained_lnp22_cat5_regime_b_asset")
    );
    assert_eq!(
        mint_event.fields.str_field("proof_form"),
        Some("delivery_proof_lnp22_ve_cat5_regime_b")
    );
    assert_eq!(
        mint_event.fields.str_field("witness_commit_mode"),
        Some("output_emission")
    );
    assert_eq!(
        mint_event.fields.str_field("wrap_coins_commit_mode"),
        Some("output_emission")
    );
} // call_delivery_proof_releases_span_across_pending_await_and_emits_prove_mint_ok_telemetry
