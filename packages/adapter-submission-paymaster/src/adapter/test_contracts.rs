//! Reusable `submission-port` producer and consumer contract tests for [`super::PaymasterSubmissionAdapter`].

use std::collections::BTreeMap;

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
};
use submission_port::call::{
    SubmissionCallDeps, SubmissionConsumerContractDeps, SubmissionConsumerContractParams,
    SubmissionConsumerContractPayload, SubmissionProducerContractDeps,
    SubmissionProducerContractParams, SubmissionProducerContractPayload,
    run_submission_consumer_contract, run_submission_producer_contract,
};
use submission_port::declaration::SubmissionIdentifier;
use submission_port::port::ISubmissionPort;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use super::test::{build_test_inner_deps, conforming_test_transport, run_async};
use super::{
    PaymasterSubmissionAdapter, PaymasterSubmissionAdapterParamsOverrides,
    build_paymaster_submission_adapter_params,
};

/// Covers: RO-01@v3, RO-02@v2, LC-10, LC-13@v3, LC07@v3, XA-03@v3, XA-04, XA-11@v2, X33@v3, CR-03@v4, CR-09@v4, BRANCH-INVOKE-SUBMIT-FRESH-SUCCESS, BRANCH-INVOKE-ACCEPTANCE-OR-POLICY-REFUSED, BRANCH-INVOKE-RECEIPT-DECODE-OR-CRYPTO-REFUSED, BRANCH-INVOKE-RESUME-QUERY-RECEIPT, BRANCH-INVOKE-RESUME-PROVISIONAL-OR-CUSTODY
/// Contract: PaymasterSubmissionAdapter satisfies both run_submission_producer_contract and run_submission_consumer_contract from submission_port::call over Base and Chain_PQ.
/// Arrange: PaymasterSubmissionAdapter wired with real inner concretes/substitutes (including ChainFormsIdentifier::Pq) and conforming test transport, bound into SubmissionCallDeps under SubmissionIdentifier::Paymaster.
/// Act: execute run_submission_producer_contract and run_submission_consumer_contract sequentially against the same adapter instance.
/// Assert: both contract runners return Ok with positive verified combinations, samples, rejected variants, boundary cases, and malformed-input refusals.
#[test]
fn adapter_passes_submission_producer_and_consumer_contracts() {
    run_async(async {
        // Arrange
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport());

        let port: &dyn ISubmissionPort = &adapter;
        let call_deps = SubmissionCallDeps {
            members: BTreeMap::from([(SubmissionIdentifier::Paymaster, port)]),
        };
        let target_chain_ids = BTreeMap::from([
            (
                Caip2ChainNamespace::Eip155,
                Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                    namespace: Caip2ChainNamespace::Eip155,
                    chain_id: 8_453,
                })
                .unwrap_or_else(|err| unreachable!("valid base chain id: {err}")),
            ),
            (
                Caip2ChainNamespace::ChainPq,
                Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                    namespace: Caip2ChainNamespace::ChainPq,
                    chain_id: 512_001,
                })
                .unwrap_or_else(|err| unreachable!("valid pq chain id: {err}")),
            ),
        ]);
        let guard = arm(ArmCaptureParams {
            targets: vec!["adapter_submission_paymaster::adapter".to_owned()],
            max_records: 8_192,
        });

        // Act
        let producer_res = run_submission_producer_contract(
            &SubmissionProducerContractDeps {
                declaration: adapter.declaration(),
                call_deps: &call_deps,
            },
            SubmissionProducerContractParams {
                proptest_cases: 1,
                seed: 0x5041_594D_0001_u64,
            },
            SubmissionProducerContractPayload {
                target_chain_ids: target_chain_ids.clone(),
                regression_cases: Vec::new(),
            },
        )
        .await;
        let captured_producer = guard.finish();
        let producer_report = producer_res.unwrap_or_else(|err| {
            let last_err = captured_producer
                .events
                .iter()
                .rev()
                .find(|e| e.field("outcome") == Some("error"));
            unreachable!("producer contract failed: {err}; last_error_event={last_err:?}")
        });
        let consumer_report = run_submission_consumer_contract(
            &SubmissionConsumerContractDeps {
                declaration: adapter.declaration(),
                call_deps: &call_deps,
            },
            SubmissionConsumerContractParams {
                proptest_cases: 1,
                seed: 0x5041_594D_0002_u64,
            },
            SubmissionConsumerContractPayload {
                target_chain_ids,
                regression_cases: Vec::new(),
            },
        )
        .await
        .unwrap_or_else(|err| unreachable!("consumer contract failed: {err}"));

        // Assert
        assert!(producer_report.combinations_verified > 0);
        assert!(producer_report.samples_verified > 0);
        assert!(consumer_report.accepted_combinations_verified > 0);
        assert!(consumer_report.rejected_variant_cases_verified > 0);
        assert!(consumer_report.boundary_cases_verified > 0);
        assert!(consumer_report.malformed_cases_verified > 0);
    });
} // adapter_passes_submission_producer_and_consumer_contracts
