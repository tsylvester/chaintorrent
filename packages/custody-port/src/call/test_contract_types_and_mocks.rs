//! Unit tests covering contract closed-set ordering and spellings, contract error `Display`/`Error::source`, and standalone function mocks for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretMaterialKind, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use protocol_products::credential_forms::CredentialFormsError;
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, KeyCommitmentError, PqKeyCommitmentFormDescriptor,
};

use crate::acceptance::CustodyCompositionRefusal;
use crate::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyIdentifier, CustodyOperationKind,
    CustodyOutputFormDescriptor,
};
use crate::error::{
    CustodyDisposition, CustodyErrorConstructorParamsOverrides, CustodyUnconsumedInputsOverrides,
    build_custody_error, build_custody_unconsumed_inputs,
};

use super::interface::CustodyCallFn;
use super::interface_contract::{
    CustodyConsumerCaseExpectation, CustodyConsumerContractCheck, CustodyConsumerContractError,
    CustodyConsumerContractFn, CustodyConsumerContractSuccessReturn, CustodyProducerContractCheck,
    CustodyProducerContractError, CustodyProducerContractFn, CustodyProducerContractSuccessReturn,
};
use super::mock::{
    CustodyCallDepsOverrides, CustodyCallParamsOverrides, CustodyCallPayloadOverrides,
    CustodyConsumerContractDepsOverrides, CustodyConsumerContractParamsOverrides,
    CustodyConsumerContractPayloadOverrides, CustodyConsumerContractSuccessReturnOverrides,
    CustodyConsumerFailureSummaryOverrides, CustodyProducerContractDepsOverrides,
    CustodyProducerContractParamsOverrides, CustodyProducerContractPayloadOverrides,
    CustodyProducerContractSuccessReturnOverrides, CustodyProducerFailureSummaryOverrides,
    build_custody_call_deps, build_custody_call_params, build_custody_call_payload,
    build_custody_consumer_contract_deps, build_custody_consumer_contract_params,
    build_custody_consumer_contract_payload, build_custody_consumer_contract_success_return,
    build_custody_consumer_failure_summary, build_custody_producer_contract_deps,
    build_custody_producer_contract_params, build_custody_producer_contract_payload,
    build_custody_producer_contract_success_return, build_custody_producer_failure_summary,
    mock_call_custody, mock_run_custody_consumer_contract, mock_run_custody_producer_contract,
};
use super::test_support_port::poll_ready;

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-02@v4, IW-04@v4, IW-05@v4, CR-07@v4, BRANCH-CONTRACT-CLOSED-SET-ORDER-AND-SPELLING
/// Contract: ALL and name() on CustodyProducerContractCheck, CustodyConsumerContractCheck, and CustodyConsumerCaseExpectation match strictly ascending Ord and distinct snake-case spellings, and ordered contract records sort deterministically in BTreeSet.
/// Arrange: ALL arrays for all three closed sets and built pairs of ordered contract parameter, return, and summary records differing in one field.
/// Act: collect name() spellings, verify adjacent Ord pairs and BTreeSet iteration, and insert record pairs into BTreeSet in reverse order.
/// Assert: spellings match exact specifications, ALL matches BTreeSet iteration across all three closed sets, and all six record pairs sort deterministically.
#[test]
fn contract_closed_sets_and_ordered_records_have_canonical_order_and_spellings() {
    // Arrange
    let p1 = build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
        seed: Some(1),
        ..Default::default()
    });
    let p2 = build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
        seed: Some(2),
        ..Default::default()
    });
    let r1 = build_custody_producer_contract_success_return(
        CustodyProducerContractSuccessReturnOverrides {
            replayed_regression_count: Some(0),
            ..Default::default()
        },
    );
    let r2 = build_custody_producer_contract_success_return(
        CustodyProducerContractSuccessReturnOverrides {
            replayed_regression_count: Some(1),
            ..Default::default()
        },
    );
    let s1 = build_custody_producer_failure_summary(CustodyProducerFailureSummaryOverrides {
        case_index: Some(0),
        ..Default::default()
    });
    let s2 = build_custody_producer_failure_summary(CustodyProducerFailureSummaryOverrides {
        case_index: Some(1),
        ..Default::default()
    });
    let cp1 = build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
        sample_count: Some(2),
        ..Default::default()
    });
    let cp2 = build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
        sample_count: Some(3),
        ..Default::default()
    });
    let cr1 = build_custody_consumer_contract_success_return(
        CustodyConsumerContractSuccessReturnOverrides {
            accepted_case_count: Some(1),
            ..Default::default()
        },
    );
    let cr2 = build_custody_consumer_contract_success_return(
        CustodyConsumerContractSuccessReturnOverrides {
            accepted_case_count: Some(2),
            ..Default::default()
        },
    );
    let cs1 = build_custody_consumer_failure_summary(CustodyConsumerFailureSummaryOverrides {
        case_index: Some(0),
        ..Default::default()
    });
    let cs2 = build_custody_consumer_failure_summary(CustodyConsumerFailureSummaryOverrides {
        case_index: Some(1),
        ..Default::default()
    });

    // Act
    let producer_names: Vec<&'static str> = CustodyProducerContractCheck::ALL
        .into_iter()
        .map(CustodyProducerContractCheck::name)
        .collect();
    let consumer_names: Vec<&'static str> = CustodyConsumerContractCheck::ALL
        .into_iter()
        .map(CustodyConsumerContractCheck::name)
        .collect();
    let expectation_names: Vec<&'static str> = CustodyConsumerCaseExpectation::ALL
        .into_iter()
        .map(CustodyConsumerCaseExpectation::name)
        .collect();

    // Assert
    assert_eq!(
        producer_names,
        vec![
            "emitted_form_matches_acceptance",
            "blob_header_wire_round_trip",
            "product_wrapper_receipt_decode",
            "custody_protected_material_class",
        ]
    );
    assert!(
        CustodyProducerContractCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert_eq!(
        BTreeSet::from(CustodyProducerContractCheck::ALL)
            .into_iter()
            .collect::<Vec<_>>(),
        CustodyProducerContractCheck::ALL.to_vec()
    );
    assert_eq!(
        consumer_names,
        vec![
            "accepted_input_succeeds",
            "unaccepted_descriptor_refused",
            "boundary_threshold_enforced",
            "malformed_encoding_value_refusal",
            "unconsumed_wrapper_recovery",
        ]
    );
    assert!(
        CustodyConsumerContractCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert_eq!(
        BTreeSet::from(CustodyConsumerContractCheck::ALL)
            .into_iter()
            .collect::<Vec<_>>(),
        CustodyConsumerContractCheck::ALL.to_vec()
    );
    assert_eq!(
        expectation_names,
        vec!["accept_valid", "refuse_with_value_disposition"]
    );
    assert!(
        CustodyConsumerCaseExpectation::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert_eq!(
        BTreeSet::from(CustodyConsumerCaseExpectation::ALL)
            .into_iter()
            .collect::<Vec<_>>(),
        CustodyConsumerCaseExpectation::ALL.to_vec()
    );
    assert_eq!(
        BTreeSet::from([p2, p1]).into_iter().collect::<Vec<_>>(),
        vec![p1, p2]
    );
    assert_eq!(
        BTreeSet::from([r2, r1]).into_iter().collect::<Vec<_>>(),
        vec![r1, r2]
    );
    assert_eq!(
        BTreeSet::from([s2, s1]).into_iter().collect::<Vec<_>>(),
        vec![s1, s2]
    );
    assert_eq!(
        BTreeSet::from([cp2, cp1]).into_iter().collect::<Vec<_>>(),
        vec![cp1, cp2]
    );
    assert_eq!(
        BTreeSet::from([cr2, cr1]).into_iter().collect::<Vec<_>>(),
        vec![cr1, cr2]
    );
    assert_eq!(
        BTreeSet::from([cs2, cs1]).into_iter().collect::<Vec<_>>(),
        vec![cs1, cs2]
    );
} // contract_closed_sets_and_ordered_records_have_canonical_order_and_spellings

/// Covers: IW-02@v4, IW-04@v4, IW-05@v4, CR-07@v4, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: Every CustodyProducerContractError and CustodyConsumerContractError variant formats secret-free Display text and exposes Some(source) on callee-error arms and None on local arms.
/// Arrange: every variant of CustodyProducerContractError (11 variants) and CustodyConsumerContractError (6 variants), carrying marker secret bytes inside unconsumed-input wrappers.
/// Act: render Display and inspect Error::source() on each variant.
/// Assert: thread-safety holds, local arms return None from source(), callee-error arms return Some(source), and Display omits raw secret marker bytes.
#[test]
fn contract_errors_display_secret_free_and_expose_callee_sources() {
    // Arrange
    assert_send_sync_static::<CustodyProducerContractError>();
    assert_send_sync_static::<CustodyConsumerContractError>();

    let p_summary =
        build_custody_producer_failure_summary(CustodyProducerFailureSummaryOverrides::default());
    let c_summary =
        build_custody_consumer_failure_summary(CustodyConsumerFailureSummaryOverrides::default());
    let producer_cases: Vec<(CustodyProducerContractError, bool)> = vec![
        (
            CustodyProducerContractError::SampleCountOutOfBounds {
                actual_count: 0,
                min_count: 1,
                max_count: 64,
            },
            false,
        ),
        (
            CustodyProducerContractError::UnregisteredMember {
                identifier: CustodyIdentifier::Keyring,
            },
            false,
        ),
        (
            CustodyProducerContractError::Acceptance(Box::new(
                CustodyCompositionRefusal::UnsupportedOperation {
                    identifier: CustodyIdentifier::Keyring,
                    operation: CustodyOperationKind::ProvisionRootAuthority,
                },
            )),
            true,
        ),
        (
            CustodyProducerContractError::Call {
                summary: p_summary,
                source: build_custody_error(CustodyErrorConstructorParamsOverrides {
                    unconsumed_inputs: Some(build_custody_unconsumed_inputs(
                        CustodyUnconsumedInputsOverrides {
                            secrets: Some(vec![build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(
                                        b"CONTRACT_ERR_DISPLAY_SECRET_0000".to_vec(),
                                    ),
                                    ..Default::default()
                                },
                            )]),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }),
            },
            true,
        ),
        (
            CustodyProducerContractError::OutputFormMismatch {
                summary: p_summary,
                expected_form: Box::new(CustodyOutputFormDescriptor::ProvisionRootAuthority {
                    blob_version: CustodyBlobVersion::V1,
                    principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                    handshake_commitment_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                }),
                actual_form: Box::new(CustodyOutputFormDescriptor::ProvisionRootAuthority {
                    blob_version: CustodyBlobVersion::V1,
                    principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    handshake_commitment_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                }),
            },
            false,
        ),
        (
            CustodyProducerContractError::BlobHeaderCodec {
                summary: p_summary,
                source: Box::new(CustodyDeclarationError::EmptySupportedOperations),
            },
            true,
        ),
        (
            CustodyProducerContractError::DeploymentIdentityDecode {
                summary: p_summary,
                source: Box::new(DeploymentIdentityError::EmptyProductEncoding),
            },
            true,
        ),
        (
            CustodyProducerContractError::KeyCommitmentDecode {
                summary: p_summary,
                source: Box::new(KeyCommitmentError::EmptyProductEncoding),
            },
            true,
        ),
        (
            CustodyProducerContractError::CredentialFormsDecode {
                summary: p_summary,
                source: Box::new(CredentialFormsError::EmptyProductEncoding),
            },
            true,
        ),
        (
            CustodyProducerContractError::EnvelopeFormsDecode {
                summary: p_summary,
                source: Box::new(EnvelopeFormsError::EmptyProductEncoding),
            },
            true,
        ),
        (
            CustodyProducerContractError::SecretCustodyViolation {
                summary: p_summary,
                source: SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
            },
            true,
        ),
    ];
    let consumer_cases: Vec<(CustodyConsumerContractError, bool)> = vec![
        (
            CustodyConsumerContractError::SampleCountOutOfBounds {
                actual_count: 99,
                min_count: 1,
                max_count: 64,
            },
            false,
        ),
        (
            CustodyConsumerContractError::UnregisteredMember {
                identifier: CustodyIdentifier::Keyring,
            },
            false,
        ),
        (
            CustodyConsumerContractError::AcceptedCaseFailed {
                summary: c_summary,
                source: build_custody_error(CustodyErrorConstructorParamsOverrides::default()),
            },
            true,
        ),
        (
            CustodyConsumerContractError::RefusalCaseSucceeded {
                summary: c_summary,
                unexpected_operation: CustodyOperationKind::ProvisionRootAuthority,
            },
            false,
        ),
        (
            CustodyConsumerContractError::UnexpectedFailureDisposition {
                summary: c_summary,
                actual_disposition: CustodyDisposition::PreEffectFailure,
                source: build_custody_error(CustodyErrorConstructorParamsOverrides::default()),
            },
            true,
        ),
        (
            CustodyConsumerContractError::UnconsumedInputsMismatch {
                summary: c_summary,
                expected_inputs: Box::new(build_custody_unconsumed_inputs(
                    CustodyUnconsumedInputsOverrides {
                        secrets: Some(vec![build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(b"CONTRACT_ERR_DISPLAY_SECRET_0000".to_vec()),
                                ..Default::default()
                            },
                        )]),
                        ..Default::default()
                    },
                )),
                actual_inputs: Box::new(build_custody_unconsumed_inputs(
                    CustodyUnconsumedInputsOverrides::default(),
                )),
            },
            false,
        ),
    ];

    // Act & Assert
    for (err, expect_source) in producer_cases {
        // Act
        let rendered = err.to_string();
        let has_source = err.source().is_some();

        // Assert
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("CONTRACT_ERR_DISPLAY_SECRET"));
        assert_eq!(has_source, expect_source, "error: {rendered}");
    }
    for (err, expect_source) in consumer_cases {
        // Act
        let rendered = err.to_string();
        let has_source = err.source().is_some();

        // Assert
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("CONTRACT_ERR_DISPLAY_SECRET"));
        assert_eq!(has_source, expect_source, "error: {rendered}");
    }
} // contract_errors_display_secret_free_and_expose_callee_sources

/// Covers: IW-02@v4, IW-04@v4, IW-05@v4, CR-07@v4, BRANCH-CALL-FRESH-AND-RESUME-SUCCESS@v3
/// Contract: mock_call_custody, mock_run_custody_producer_contract, and mock_run_custody_consumer_contract bind to their exact production function-pointer types and resolve synchronously.
/// Arrange: function pointers assigned from the three mock functions and built inputs.
/// Act: invoke each function pointer and poll its returned future.
/// Assert: each resolves to Ok with the exact expected operation kind and whole return struct.
#[test]
fn standalone_function_mocks_conform_to_production_function_pointer_types() {
    // Arrange
    let call_fn: CustodyCallFn = mock_call_custody;
    let producer_fn: CustodyProducerContractFn = mock_run_custody_producer_contract;
    let consumer_fn: CustodyConsumerContractFn = mock_run_custody_consumer_contract;
    let call_deps = build_custody_call_deps(CustodyCallDepsOverrides::default());
    let call_params = build_custody_call_params(CustodyCallParamsOverrides::default());
    let call_payload = build_custody_call_payload(CustodyCallPayloadOverrides::default());
    let prod_deps =
        build_custody_producer_contract_deps(CustodyProducerContractDepsOverrides::default());
    let prod_params =
        build_custody_producer_contract_params(CustodyProducerContractParamsOverrides {
            sample_count: Some(3),
            ..Default::default()
        });
    let prod_payload =
        build_custody_producer_contract_payload(CustodyProducerContractPayloadOverrides::default());
    let cons_deps =
        build_custody_consumer_contract_deps(CustodyConsumerContractDepsOverrides::default());
    let cons_params =
        build_custody_consumer_contract_params(CustodyConsumerContractParamsOverrides {
            sample_count: Some(4),
            ..Default::default()
        });
    let cons_payload =
        build_custody_consumer_contract_payload(CustodyConsumerContractPayloadOverrides::default());

    // Act
    let call_out = poll_ready(call_fn(&call_deps, call_params, call_payload))
        .expect("mock_call_custody succeeds");
    let prod_out = poll_ready(producer_fn(&prod_deps, prod_params, prod_payload))
        .expect("mock_run_custody_producer_contract succeeds");
    let cons_out = poll_ready(consumer_fn(&cons_deps, cons_params, cons_payload))
        .expect("mock_run_custody_consumer_contract succeeds");

    // Assert
    assert_eq!(
        call_out.operation_kind(),
        CustodyOperationKind::ProvisionRootAuthority
    );
    assert_eq!(
        prod_out,
        CustodyProducerContractSuccessReturn {
            replayed_regression_count: 0,
            supplemental_case_count: 0,
            generated_sample_count: 3,
            verified_output_count: 3,
        }
    );
    assert_eq!(
        cons_out,
        CustodyConsumerContractSuccessReturn {
            replayed_regression_count: 0,
            supplemental_case_count: 0,
            accepted_case_count: 4,
            refused_descriptor_count: 4,
            boundary_check_count: 4,
            malformed_refusal_count: 4,
        }
    );
} // standalone_function_mocks_conform_to_production_function_pointer_types
