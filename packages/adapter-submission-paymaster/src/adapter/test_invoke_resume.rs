//! One-behavior-per-test unit tests for `QueryReceipt`, `CompensateProvisional`, `FinalizeProvisional`, and `ResumeByKey` error propagation.

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, FencingToken, InputFingerprint,
};
use chain_port::ledger_views::ChainIdentifier;
use chain_port::port_substitute::{
    ChainSubstituteActivePosture, ConfigureEndpointPostureParams, ConfigureEndpointPosturePayload,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::{
    TlsProfileDescriptorConstructorParamsOverrides, build_tls_profile_descriptor,
};
use submission_port::declaration::{
    SubmissionOperationKind, SubmissionPaymentClassForm, SubmissionSettlementStatus,
};
use submission_port::error::SubmissionDisposition;
use submission_port::port::{
    ISubmissionPort, SubmissionInvocationEnvelope, SubmissionKeyedRequest, SubmissionOutput,
    SubmissionPortParams, SubmissionPortPayload,
};

use crate::error::{PaymasterFailureCategory, PaymasterInnerFamily, PaymasterSubmissionError};

use super::test::{
    build_test_inner_deps, build_test_inner_deps_bundle, conforming_test_transport,
    make_base_fresh_input, make_base_plan, make_exec_key, run_async,
};
use super::{
    PaymasterSubmissionAdapter, PaymasterSubmissionAdapterParamsOverrides,
    build_paymaster_submission_adapter_params,
};

/// Covers: RO-01@v3, LC-13@v3, RO-04, BRANCH-INVOKE-RESUME-QUERY-RECEIPT
/// Contract: QueryReceipt maps wire responses to SubmissionOutput::Pending, Absent, and ObservedRefusal.
/// Arrange: three QueryReceipt adapters returning receipt_pending, receipt_absent, and observed_refusal envelopes.
/// Act: invoke QueryReceipt with ResumeByKey on each adapter.
/// Assert: outputs match Pending, Absent, and ObservedRefusal respectively.
#[test]
fn invoke_query_receipt_maps_pending_absent_and_observed_refusal() {
    run_async(async {
        // Arrange
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let (_, dedup_key) = make_base_fresh_input(IntentActionKind::Grant, 11, 4_200_000_000, 100);
        let query_plan = make_base_plan(
            SubmissionOperationKind::QueryReceipt,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            100,
        );
        let tls_profile =
            build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default());
        let fixtures = [
            r#"{"status":"receipt_pending","chain_namespace":"eip155","settlement_tier":"included"}"#,
            r#"{"status":"receipt_absent","chain_namespace":"eip155"}"#,
            r#"{"status":"observed_refusal","chain_namespace":"eip155","observed_fact_kind":"reverted_on_service_state","observed_at_unix_millis":1700000000001,"observed_fact_hex":"deadbeef"}"#,
        ];

        // Act
        let mut outputs = Vec::with_capacity(fixtures.len());
        for wire_json in fixtures {
            let raw_bytes = wire_json.as_bytes().to_vec();
            let query_adapter =
                PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params.clone())
                    .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
                    .with_test_transport(Arc::new(move |_, _, _| Ok(raw_bytes.clone())));
            let out = query_adapter
                .invoke(
                    SubmissionPortParams {
                        plan_params: query_plan.clone(),
                    },
                    SubmissionPortPayload {
                        idempotency_key: make_exec_key(0x42),
                        fencing_token: None,
                        input_fingerprint: None,
                        envelope: SubmissionInvocationEnvelope::ResumeByKey(
                            SubmissionKeyedRequest {
                                deduplication_key: dedup_key.clone(),
                                tls_profile: tls_profile.clone(),
                            },
                        ),
                    },
                )
                .await
                .unwrap_or_else(|err| unreachable!("query failed: {err}"));
            outputs.push(out);
        }

        // Assert
        assert!(matches!(outputs[0], SubmissionOutput::Pending(_)));
        assert!(matches!(outputs[1], SubmissionOutput::Absent(_)));
        assert!(matches!(outputs[2], SubmissionOutput::ObservedRefusal(_)));
    });
} // invoke_query_receipt_maps_pending_absent_and_observed_refusal

/// Covers: RO-01@v3, XA-04, RO-04, BRANCH-INVOKE-RESUME-QUERY-RECEIPT
/// Contract: QueryReceipt lifts chain-port errors via PaymasterSubmissionError::from_chain_error with None unconsumed signed intent.
/// Arrange: inner deps bundle with Base ChainPortSubstitute set to TransportUnavailable and QueryReceipt ResumeByKey request.
/// Act: invoke QueryReceipt.
/// Assert: returns PreEffectFailure, downcasts to PaymasterSubmissionError with InnerFamily(Chain) and preserved ChainError, and carries None unconsumed signed intent.
#[test]
fn invoke_query_receipt_lifts_unavailable_chain_error() {
    run_async(async {
        // Arrange
        let bundle = build_test_inner_deps_bundle();
        bundle
            .base_chain_sub
            .configure_endpoint_posture(
                ConfigureEndpointPostureParams {
                    expected_chain: ChainIdentifier::Base,
                },
                ConfigureEndpointPosturePayload {
                    posture: ChainSubstituteActivePosture::TransportUnavailable,
                },
            )
            .unwrap_or_else(|err| unreachable!("configure posture failed: {err}"));
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(bundle.deps, params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let (_, dedup_key) = make_base_fresh_input(IntentActionKind::Grant, 12, 4_200_000_000, 100);
        let query_plan = make_base_plan(
            SubmissionOperationKind::QueryReceipt,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            100,
        );
        let tls_profile =
            build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default());

        // Act
        let err = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: query_plan,
                },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x45),
                    fencing_token: None,
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
                        deduplication_key: dedup_key,
                        tls_profile,
                    }),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("unavailable chain must fail QueryReceipt"));

        // Assert
        assert_eq!(err.disposition(), SubmissionDisposition::PreEffectFailure);
        let downcast = err
            .downcast_member_source::<PaymasterSubmissionError>()
            .unwrap_or_else(|| unreachable!("expected PaymasterSubmissionError"));
        assert_eq!(downcast.category(), PaymasterFailureCategory::InnerFamily);
        assert_eq!(downcast.inner_family(), Some(PaymasterInnerFamily::Chain));
        assert!(downcast.chain_error().is_some());
        assert!(err.into_unconsumed_signed_intent().is_none());
    });
} // invoke_query_receipt_lifts_unavailable_chain_error

/// Covers: RO-01@v3, XA-03@v3, RO-04, BRANCH-INVOKE-RESUME-PROVISIONAL-OR-CUSTODY
/// Contract: CompensateProvisional and FinalizeProvisional ResumeByKey hooks execute idempotently and return Compensated and Finalized receipts.
/// Arrange: Compensable adapter with conforming test transport and ResumeByKey request.
/// Act: invoke CompensateProvisional and FinalizeProvisional.
/// Assert: both return Ok(SubmissionOutput::Receipt(_)) carrying Compensated and Finalized settlement statuses respectively.
#[test]
fn invoke_provisional_compensate_and_finalize_return_status_receipts() {
    run_async(async {
        // Arrange
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let (_, dedup_key) = make_base_fresh_input(IntentActionKind::Grant, 13, 4_200_000_000, 100);
        let tls_profile =
            build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default());

        // Act
        let comp_out = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: make_base_plan(
                        SubmissionOperationKind::CompensateProvisional,
                        SubmissionPaymentClassForm::ZeroPricedFreePath,
                        100,
                    ),
                },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x43),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
                        deduplication_key: dedup_key.clone(),
                        tls_profile: tls_profile.clone(),
                    }),
                },
            )
            .await
            .unwrap_or_else(|err| unreachable!("CompensateProvisional failed: {err}"));
        let fin_out = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: make_base_plan(
                        SubmissionOperationKind::FinalizeProvisional,
                        SubmissionPaymentClassForm::ZeroPricedFreePath,
                        100,
                    ),
                },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x44),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
                        deduplication_key: dedup_key,
                        tls_profile,
                    }),
                },
            )
            .await
            .unwrap_or_else(|err| unreachable!("FinalizeProvisional failed: {err}"));

        // Assert
        let SubmissionOutput::Receipt(comp_receipt) = comp_out else {
            unreachable!("expected Compensated receipt");
        };
        let SubmissionOutput::Receipt(fin_receipt) = fin_out else {
            unreachable!("expected Finalized receipt");
        };
        let comp_view = comp_receipt
            .decode_receipt(
                submission_port::declaration::SubmissionReceiptReceiptParams {
                    accepted_form: comp_receipt.form_descriptor(),
                },
            )
            .unwrap_or_else(|err| unreachable!("valid comp receipt: {err}"));
        let fin_view = fin_receipt
            .decode_receipt(
                submission_port::declaration::SubmissionReceiptReceiptParams {
                    accepted_form: fin_receipt.form_descriptor(),
                },
            )
            .unwrap_or_else(|err| unreachable!("valid fin receipt: {err}"));
        assert_eq!(
            comp_view.settlement_status,
            SubmissionSettlementStatus::Compensated
        );
        assert_eq!(
            fin_view.settlement_status,
            SubmissionSettlementStatus::Finalized
        );
    });
} // invoke_provisional_compensate_and_finalize_return_status_receipts

/// Covers: XA-03@v3, XA-04, BRANCH-INVOKE-IDEMPOTENCY-CUSTODY-OR-REPLAY, BRANCH-INVOKE-RESUME-PROVISIONAL-OR-CUSTODY
/// Contract: handle_resume_by_key propagates non-RecordNotFound errors from resume_custody_by_key (such as KeyPayloadMismatch) instead of swallowing them.
/// Arrange: adapter with stage key 0x64 settled for nonce 1, plus a ResumeByKey payload presenting a mismatched InputFingerprint.
/// Act: invoke SubmitIntent with ResumeByKey and mismatched input_fingerprint.
/// Assert: returns ValueRefusal, downcasts to PaymasterSubmissionError with InnerFamily(IdempotencyStore) and preserved IdempotencyStoreError, and carries None unconsumed signed intent.
#[test]
fn invoke_resume_by_key_propagates_idempotency_store_mismatch_error() {
    run_async(async {
        // Arrange
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            500,
        );
        let key = make_exec_key(0x64);
        let (fresh, dedup_key) =
            make_base_fresh_input(IntentActionKind::Grant, 1, 4_200_000_000, 500);
        let _ = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: plan.clone(),
                },
                SubmissionPortPayload {
                    idempotency_key: key,
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(fresh),
                },
            )
            .await
            .unwrap_or_else(|err| unreachable!("initial submit must succeed: {err}"));
        let wrong_fp = InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: b"adapter-submission-paymaster.test-mismatch.v1",
            customization: b"test.mismatch.v1",
            public_input_bytes: &[0xEE_u8; 32],
            secret_digests: &[],
        })
        .unwrap_or_else(|err| unreachable!("valid wrong fingerprint: {err}"));
        let tls_profile =
            build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default());

        // Act
        let err = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: key,
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: Some(wrong_fp),
                    envelope: SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
                        deduplication_key: dedup_key,
                        tls_profile,
                    }),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("mismatched resume fingerprint must propagate error"));

        // Assert
        assert_eq!(err.disposition(), SubmissionDisposition::ValueRefusal);
        let downcast = err
            .downcast_member_source::<PaymasterSubmissionError>()
            .unwrap_or_else(|| unreachable!("expected PaymasterSubmissionError"));
        assert_eq!(downcast.category(), PaymasterFailureCategory::InnerFamily);
        assert_eq!(
            downcast.inner_family(),
            Some(PaymasterInnerFamily::IdempotencyStore)
        );
        assert!(downcast.idempotency_store_error().is_some());
        assert!(err.into_unconsumed_signed_intent().is_none());
    });
} // invoke_resume_by_key_propagates_idempotency_store_mismatch_error
