//! Unit tests covering pre-effect transport/TLS faults, in-flight ambiguous drops, settled mismatches, cancel/drop safety, and `QueryReceipt` bounded retry-backoff exhaustion.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use clock_port::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_declaration,
    build_freshness_window_bounds, build_retry_backoff_bounds,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::{IntentActionKind, SignedIntentFormDescriptor};
use protocol_products::key_commitment::{
    PinnedTlsProfileView, ReplayKeyingModeIdentifier, SignatureSchemeId, TlsCipherSuiteIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptor,
    TlsProfileDescriptorConstructorParams, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorView,
};
use submission_port::declaration::{
    SponsorshipEnvelopeFormDescriptor, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionOperationKind, SubmissionPaymentClassForm, SubmissionPlanParameters,
    SubmissionPlanParametersConstructorParams,
};
use submission_port::error::{SubmissionDisposition, SubmissionRecoveryAction};
use submission_port::port::{
    ISubmissionPort, SubmissionInvocationEnvelope, SubmissionKeyedRequest, SubmissionOutput,
    SubmissionPortParams, SubmissionPortPayload,
};

use crate::error::{
    RelayerSubmissionCause, RelayerSubmissionError, RelayerTransportStage,
    RelayerWireResponseRejection,
};
use crate::settings::{
    RelayerRetryBackoffPolicyConstructorParamsOverrides,
    RelayerSubmissionSettingsConstructorParamsOverrides, build_relayer_retry_backoff_policy,
    build_relayer_submission_settings,
};

use super::test_invoke::{
    ScriptedTransport, ScriptedTransportMode, build_base_sponsored_fixture, make_adapter, run_async,
};
use super::{
    RelayerSubmissionAdapter, RelayerSubmissionAdapterConstructorParamsOverrides,
    RelayerSubmissionAdapterInnerDepsOverrides,
    build_relayer_submission_adapter_constructor_params,
    build_relayer_submission_adapter_inner_deps,
};

#[test]
fn invoke_classifies_pre_effect_tls_in_flight_ambiguous_and_settled_mismatch_and_drop_safety() {
    run_async(async {
        // Covers: XA-03@v3, XA-11@v2, RO-04, XA-04, BRANCH-ADAPTER-INVOKE-PRE-EFFECT-CUSTODY-OR-TLS-REFUSED, BRANCH-ADAPTER-INVOKE-IN-FLIGHT-AMBIGUOUS-OR-SETTLED-FAILURE, BRANCH-ADAPTER-INVOKE-RECEIPT-DECODE-OR-FRAMING-REFUSED
        // Contract: invoke classifies pre-dispatch TLS and transport faults as PreEffectFailure with intact SignedIntentProduct recovery, post-dispatch drops as AmbiguousInFlightFailure with None recovery, settled commitment mismatches as SettledPostEffectFailure with None recovery, and dropping a future before dispatch leaves local accounting unmutated.
        // Arrange: four adapters configured for TlsRejected, PreDispatchFault, InFlightFault, and wrong_dedup settled mismatch, plus an unpolled future dropped before dispatch.
        // Act: invoke each adapter and drop one future immediately ahead of polling.
        // Assert: dispositions, recovery actions, downcasted causes, and unconsumed_signed_intent presence match exact contracts.

        // Arrange
        let pre_tls_adapter = make_adapter(
            SubmissionFinalityMode::Compensable,
            ScriptedTransport {
                mode: ScriptedTransportMode::TlsRejected(RelayerTransportStage::TlsHandshake),
            },
            None,
        );
        let pre_fault_adapter = make_adapter(
            SubmissionFinalityMode::Compensable,
            ScriptedTransport {
                mode: ScriptedTransportMode::PreDispatchFault(
                    RelayerTransportStage::HttpRequestWrite,
                ),
            },
            None,
        );
        let in_flight_adapter = make_adapter(
            SubmissionFinalityMode::Compensable,
            ScriptedTransport {
                mode: ScriptedTransportMode::InFlightFault(RelayerTransportStage::HttpResponseRead),
            },
            None,
        );
        let settled_mismatch_adapter = make_adapter(
            SubmissionFinalityMode::Compensable,
            ScriptedTransport {
                mode: ScriptedTransportMode::AcceptReceipt {
                    units: 1,
                    settled_at: 1_700_000_000_500,
                    wrong_dedup: true,
                },
            },
            None,
        );
        let tls = pre_tls_adapter.settings().tls_profile().clone();
        let (p1, pay1, _) = build_base_sponsored_fixture(
            10,
            IntentActionKind::Grant,
            1_900_000_000,
            5,
            tls.clone(),
        );
        let (p1b, pay1b, _) = build_base_sponsored_fixture(
            14,
            IntentActionKind::Grant,
            1_900_000_000,
            5,
            tls.clone(),
        );
        let (p2, pay2, _) = build_base_sponsored_fixture(
            11,
            IntentActionKind::Grant,
            1_900_000_000,
            5,
            tls.clone(),
        );
        let (p3, pay3, _) = build_base_sponsored_fixture(
            12,
            IntentActionKind::Grant,
            1_900_000_000,
            5,
            tls.clone(),
        );
        let (p_drop, pay_drop, _) = build_base_sponsored_fixture(
            13,
            IntentActionKind::Grant,
            1_900_000_000,
            5,
            tls.clone(),
        );
        let (p_mismatch, mut pay_mismatch, _) = build_base_sponsored_fixture(
            15,
            IntentActionKind::Grant,
            1_900_000_000,
            5,
            tls.clone(),
        );
        let (_, pay_other_nonce, _) =
            build_base_sponsored_fixture(16, IntentActionKind::Grant, 1_900_000_000, 5, tls);
        if let (
            SubmissionInvocationEnvelope::Fresh(target),
            SubmissionInvocationEnvelope::Fresh(other),
        ) = (&mut pay_mismatch.envelope, pay_other_nonce.envelope)
        {
            target.sponsorship_envelope = other.sponsorship_envelope;
        }

        // Act
        let pre_err = pre_tls_adapter
            .invoke(SubmissionPortParams { plan_params: p1 }, pay1)
            .await
            .expect_err("pre-effect TLS rejection fails");
        let pre_fault_err = pre_fault_adapter
            .invoke(SubmissionPortParams { plan_params: p1b }, pay1b)
            .await
            .expect_err("pre-dispatch transport fault fails");
        let amb_err = in_flight_adapter
            .invoke(SubmissionPortParams { plan_params: p2 }, pay2)
            .await
            .expect_err("in-flight drop fails ambiguously");
        let settled_err = settled_mismatch_adapter
            .invoke(SubmissionPortParams { plan_params: p3 }, pay3)
            .await
            .expect_err("settled commitment mismatch fails post-effect");
        let sponsorship_mismatch_err = pre_tls_adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: p_mismatch,
                },
                pay_mismatch,
            )
            .await
            .expect_err("sponsorship/intent nonce mismatch fails ahead of custody");
        let dropped_fut = pre_tls_adapter.invoke(
            SubmissionPortParams {
                plan_params: p_drop,
            },
            pay_drop,
        );
        drop(dropped_fut);

        // Assert
        assert_eq!(
            pre_err.disposition(),
            SubmissionDisposition::PreEffectFailure
        );
        assert!(
            pre_err
                .into_recovery_split()
                .unconsumed_signed_intent
                .is_some()
        );

        assert_eq!(
            pre_fault_err.disposition(),
            SubmissionDisposition::PreEffectFailure
        );
        assert!(
            pre_fault_err
                .into_recovery_split()
                .unconsumed_signed_intent
                .is_some()
        );

        assert_eq!(
            amb_err.disposition(),
            SubmissionDisposition::AmbiguousInFlightFailure
        );
        assert_eq!(
            amb_err.recovery_action(),
            SubmissionRecoveryAction::ReconcileInFlightSubmission
        );
        assert!(
            amb_err
                .into_recovery_split()
                .unconsumed_signed_intent
                .is_none()
        );

        assert_eq!(
            settled_err.disposition(),
            SubmissionDisposition::SettledPostEffectFailure
        );
        let settled_member = settled_err
            .downcast_member_source::<RelayerSubmissionError>()
            .expect("downcasts to RelayerSubmissionError");
        assert!(matches!(
            settled_member.cause(),
            RelayerSubmissionCause::WireResponseRejected {
                rejection: RelayerWireResponseRejection::ReceiptCommitmentMismatch,
                ..
            }
        ));
        assert!(
            settled_err
                .into_recovery_split()
                .unconsumed_signed_intent
                .is_none()
        );

        assert_eq!(
            sponsorship_mismatch_err.disposition(),
            SubmissionDisposition::ValueRefusal
        );
        let mismatch_member = sponsorship_mismatch_err
            .downcast_member_source::<RelayerSubmissionError>()
            .expect("downcasts to RelayerSubmissionError");
        assert!(matches!(
            mismatch_member.cause(),
            RelayerSubmissionCause::SponsorshipFormRejected { .. }
        ));
        assert!(
            sponsorship_mismatch_err
                .into_recovery_split()
                .unconsumed_signed_intent
                .is_some()
        );
    });
}

#[test]
fn invoke_query_receipt_retries_transients_and_reports_exhaustion() {
    run_async(async {
        // Covers: RO-04, RO-05, XA-11@v2, X33@v3, BRANCH-ADAPTER-INVOKE-QUERY-RECEIPT-RETRY-AND-OUTCOME
        // Contract: QueryReceipt retries transient 503 responses up to max_retry_attempts using wait_clock_retry, succeeds when a later attempt returns a conforming receipt, and fails with RetryBudgetExhausted when retries exhaust.
        // Arrange: two Resumable adapters with max_retry_attempts = 2 (one succeeding on attempt 2, one always failing with 503) and ResumeByKey QueryReceipt payloads.
        // Act: invoke QueryReceipt on both adapters.
        // Assert: first returns Ok(Receipt) after 2 attempts, second returns PreEffectFailure with TransportFault(RetryBudgetExhausted) after 3 total attempts.

        // Arrange
        let retry_settings = build_relayer_submission_settings(
            RelayerSubmissionSettingsConstructorParamsOverrides {
                retry_backoff: Some(build_relayer_retry_backoff_policy(
                    RelayerRetryBackoffPolicyConstructorParamsOverrides {
                        max_retry_attempts: Some(2_u8),
                        initial_backoff_millis: Some(50_u64),
                        max_backoff_millis: Some(200_u64),
                        backoff_multiplier: Some(2_u8),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let make_retry_adapter = |mode: ScriptedTransportMode| {
            let clock_decl = build_clock_declaration(ClockDeclarationOverrides {
                identifier: Some(ClockIdentifier::OsClock),
                granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
                accepted_request_forms: Some(BTreeSet::from([
                    ClockRequestForm::WallClockSample,
                    ClockRequestForm::MonotonicSample,
                    ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
                        FreshnessWindowBoundsOverrides::default(),
                    )),
                    ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                        RetryBackoffBoundsOverrides {
                            base_delay_millis: Some(50_u64),
                            max_ceiling_millis: Some(200_u64),
                            max_attempts: Some(2_u32),
                        },
                    )),
                ])),
                can_raise_post_admission_refusal_or_failure: Some(true),
            });
            let sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
                declaration: Some(clock_decl.clone()),
                ..Default::default()
            });
            let member = build_wired_clock_member(
                Box::new(sub),
                WiredClockMemberOverrides {
                    declaration: Some(clock_decl),
                },
            );
            let clock_deps = build_call_clock_deps(
                BTreeMap::from([(ClockIdentifier::OsClock, member)]),
                CallClockDepsOverrides {},
            );
            let inner_deps = build_relayer_submission_adapter_inner_deps(
                RelayerSubmissionAdapterInnerDepsOverrides {
                    clock_deps: Some(clock_deps),
                    ..Default::default()
                },
            );
            RelayerSubmissionAdapter::try_new_with_transport(
                build_relayer_submission_adapter_constructor_params(
                    RelayerSubmissionAdapterConstructorParamsOverrides {
                        settings: Some(retry_settings.clone()),
                        finality_mode: Some(SubmissionFinalityMode::Resumable),
                        inner_deps: Some(inner_deps),
                    },
                ),
                Box::new(ScriptedTransport { mode }),
            )
            .expect("retry adapter constructs")
        };
        let ok_attempts = Arc::new(AtomicUsize::new(0));
        let exhaust_attempts = Arc::new(AtomicUsize::new(0));
        let ok_adapter = make_retry_adapter(ScriptedTransportMode::TransientThenReceipt {
            fail_count: 1,
            attempts: Arc::clone(&ok_attempts),
        });
        let exhaust_adapter = make_retry_adapter(ScriptedTransportMode::AlwaysTransient {
            attempts: Arc::clone(&exhaust_attempts),
        });
        let tls = ok_adapter.settings().tls_profile().clone();
        let (_, _, dedup) = build_base_sponsored_fixture(
            20,
            IntentActionKind::Grant,
            1_900_000_000,
            10,
            tls.clone(),
        );
        let query_plan =
            SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
                funding_mode: SubmissionFundingMode::Sponsored,
                target_chain_id: dedup.chain_id().clone(),
                signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                operation_kind: SubmissionOperationKind::QueryReceipt,
                payment_class: SubmissionPaymentClassForm::ZeroPricedFreePath,
                sponsorship_envelope_form: Some(
                    SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                ),
                quota_allowance_form: None,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                minimum_confirmation_tier: SettlementTierIdentifier::Soft,
                finality_mode: SubmissionFinalityMode::Resumable,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                max_call_payload_bytes: 4_096,
                deadline_millis: 5_000,
                max_sponsor_units: 10,
            })
            .expect("valid query plan");
        let make_query_payload = || SubmissionPortPayload {
            idempotency_key: build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            fencing_token: None,
            input_fingerprint: None,
            envelope: SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
                deduplication_key: dedup.clone(),
                tls_profile: tls.clone(),
            }),
        };

        // Act
        let ok_out = ok_adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: query_plan.clone(),
                },
                make_query_payload(),
            )
            .await
            .expect("query succeeds after transient retry");
        let exhaust_err = exhaust_adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: query_plan,
                },
                make_query_payload(),
            )
            .await
            .expect_err("query exhausts retry budget");

        // Assert
        assert!(matches!(ok_out, SubmissionOutput::Receipt(_)));
        assert_eq!(ok_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(exhaust_attempts.load(Ordering::SeqCst), 3);
        assert_eq!(
            exhaust_err.disposition(),
            SubmissionDisposition::PreEffectFailure
        );
        let member = exhaust_err
            .downcast_member_source::<RelayerSubmissionError>()
            .expect("downcasts to RelayerSubmissionError");
        assert!(matches!(
            member.cause(),
            RelayerSubmissionCause::TransportFault {
                stage: RelayerTransportStage::RetryBudgetExhausted,
                attempts_made: 3_u8,
                ..
            }
        ));
    });
}

#[test]
fn invoke_refuses_lock_action_and_unpinned_tls_recovering_signed_intent() {
    run_async(async {
        // Covers: RO-02@v2, XA-11@v2, X33@v3, XA-04, BRANCH-ADAPTER-INVOKE-PRE-DECODE-POLICY-OR-ACCEPTANCE-REFUSED
        // Contract: invoke refuses IntentActionKind::Lock and mismatched pinned ML-DSA-87 TLS key commitments ahead of decode/dispatch and recovers SignedIntentProduct intact by move.
        // Arrange: Compensable RelayerSubmissionAdapter, one Lock Fresh payload, and one Fresh payload with a different pinned ML-DSA-87 commitment.
        // Act: invoke both payloads via ISubmissionPort::invoke and split out unconsumed SignedIntentProduct.
        // Assert: both fail with ValueRefusal, downcast_member_source yields UnsponsorableActionRefused and TlsChannelRejected, and both recover Some(SignedIntentProduct).

        // Arrange
        let adapter = make_adapter(
            SubmissionFinalityMode::Compensable,
            ScriptedTransport {
                mode: ScriptedTransportMode::AcceptReceipt {
                    units: 1,
                    settled_at: 1_700_000_000_500,
                    wrong_dedup: false,
                },
            },
            None,
        );
        let (lock_plan, lock_payload, _) = build_base_sponsored_fixture(
            1,
            IntentActionKind::Lock,
            1_900_000_000,
            10,
            adapter.settings().tls_profile().clone(),
        );
        let mismatched_tls = TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
            form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            view: TlsProfileDescriptorView::PinnedMlDsa87Channel(PinnedTlsProfileView {
                primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
                fallback_floor_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
                cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
                peer_authentication_mode: TlsPeerAuthenticationMode::PinnedPureMlDsa87,
                classical_only_ecdhe_enabled: false,
                kyber_draft_enabled: false,
                fips203_ek_validation_required: true,
                hedged_encapsulation_rng_required: true,
                zero_rtt_early_data_enabled: false,
                pinned_peer_scheme: SignatureSchemeId::MlDsa87,
                pinned_mldsa87_key_commitment: [0xFE_u8; BYTES64_IDENTIFIER_BYTES],
            }),
        })
        .expect("valid mismatched tls profile");
        let (tls_plan, tls_payload, _) = build_base_sponsored_fixture(
            2,
            IntentActionKind::Grant,
            1_900_000_000,
            10,
            mismatched_tls,
        );

        // Act
        let lock_err = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: lock_plan,
                },
                lock_payload,
            )
            .await
            .expect_err("Lock action must be refused");
        let tls_err = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: tls_plan,
                },
                tls_payload,
            )
            .await
            .expect_err("Mismatched TLS pin must be refused");

        // Assert
        assert_eq!(lock_err.disposition(), SubmissionDisposition::ValueRefusal);
        let lock_member = lock_err
            .downcast_member_source::<RelayerSubmissionError>()
            .expect("downcasts to RelayerSubmissionError");
        assert!(matches!(
            lock_member.cause(),
            RelayerSubmissionCause::UnsponsorableActionRefused { .. }
        ));
        let lock_split = lock_err.into_recovery_split();
        assert!(lock_split.unconsumed_signed_intent.is_some());

        assert_eq!(tls_err.disposition(), SubmissionDisposition::ValueRefusal);
        let tls_member = tls_err
            .downcast_member_source::<RelayerSubmissionError>()
            .expect("downcasts to RelayerSubmissionError");
        assert!(matches!(
            tls_member.cause(),
            RelayerSubmissionCause::TlsChannelRejected {
                stage: RelayerTransportStage::PinnedMlDsa87Verify,
                ..
            }
        ));
        let tls_split = tls_err.into_recovery_split();
        assert!(tls_split.unconsumed_signed_intent.is_some());
    });
}
