//! Unit tests for `ChainFormsCallDeps` / contract `Deps` `Debug` formatting, `test-support` function mocks, closed check spellings and ordering, contract error `Display`/`Error::source` chains, [`super::run_chain_forms_producer_contract`], and [`super::run_chain_forms_consumer_contract`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use protocol_products::compatibility_suite::CompatibilitySuiteError;
use protocol_products::credential_forms::CredentialFormsError;
use protocol_products::delivery_statements::DeliveryStatementsError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
use protocol_products::intent_and_voucher_forms::{
    IntentAndVoucherFormsError, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::KeyCommitmentError;
use protocol_products::merkle_commitment::MerkleCommitmentError;

use crate::declaration::{
    ChainFormsDeclarationError, ChainFormsIdentifier, ChainFormsOperationKind,
    ChainIdentityFormDescriptor, ChainIntentTranscriptFormDescriptor, ChainWordLayout,
    PQ_CHAIN_FORMS_DECLARATION,
};
use crate::error::{
    ChainFormsDisposition, ChainFormsErrorParamsOverrides, build_chain_forms_error,
};
use crate::port::{
    AssembleSignedIntentParamsOverrides, ChainFormsOperationParams, ChainFormsOutput,
    EncodeStatementTranscriptParamsOverrides, EncodeUnsignedIntentTranscriptParamsOverrides,
    ExtractSignedIntentTranscriptParamsOverrides, IChainFormsPort,
    build_assemble_signed_intent_params, build_encode_statement_transcript_params,
    build_encode_unsigned_intent_transcript_params, build_extract_signed_intent_transcript_params,
};

use super::interface::CallChainFormsFn;
use super::interface_contract::{
    ChainFormsConsumerContractCheck, ChainFormsConsumerContractError, ChainFormsConsumerContractFn,
    ChainFormsProducerContractCheck, ChainFormsProducerContractError, ChainFormsProducerContractFn,
    ChainFormsReceiptDecodeError,
};
use super::mock::{
    ChainFormsCallDepsOverrides, ChainFormsCallParamsOverrides, ChainFormsCallPayloadOverrides,
    ChainFormsConsumerContractDepsOverrides, ChainFormsConsumerContractParamsOverrides,
    ChainFormsConsumerContractPayloadOverrides, ChainFormsConsumerContractSuccessReturnOverrides,
    ChainFormsProducerContractDepsOverrides, ChainFormsProducerContractParamsOverrides,
    ChainFormsProducerContractPayloadOverrides, ChainFormsProducerContractSuccessReturnOverrides,
    build_chain_forms_call_deps, build_chain_forms_call_params, build_chain_forms_call_payload,
    build_chain_forms_consumer_contract_deps, build_chain_forms_consumer_contract_params,
    build_chain_forms_consumer_contract_payload,
    build_chain_forms_consumer_contract_success_return, build_chain_forms_producer_contract_deps,
    build_chain_forms_producer_contract_params, build_chain_forms_producer_contract_payload,
    build_chain_forms_producer_contract_success_return, mock_call_chain_forms,
    mock_run_chain_forms_consumer_contract, mock_run_chain_forms_producer_contract,
};
use super::test_fixture::ReferenceTestChainFormsPort;

/// Covers: CR-09@v4, BRANCH-DEPS-DEBUG-IDENTIFIER-SUMMARY
/// Contract: formatting ChainFormsCallDeps, ChainFormsProducerContractDeps, and ChainFormsConsumerContractDeps via std::fmt::Debug renders deterministic secret-free identifier names and opaque member-handle presence without requiring Debug on dyn IChainFormsPort.
/// Arrange: ChainFormsCallDeps registering Pq and Evm, ChainFormsProducerContractDeps, and ChainFormsConsumerContractDeps.
/// Act: format all three Deps values with {:?}.
/// Assert: ChainFormsCallDeps Debug lists "evm" ahead of "pq" in ascending BTreeMap key order, and producer/consumer Deps Debug name their struct without reading concrete state.
#[test]
fn deps_debug_renders_registered_identifier_names_in_ascending_order() {
    // Arrange
    let evm_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Evm,
    ));
    let pq_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Pq,
    ));
    let call_deps = build_chain_forms_call_deps(
        BTreeMap::from([
            (ChainFormsIdentifier::Pq, Arc::clone(&pq_member)),
            (ChainFormsIdentifier::Evm, evm_member),
        ]),
        ChainFormsCallDepsOverrides::default(),
    );
    let producer_deps = build_chain_forms_producer_contract_deps(
        Arc::clone(&pq_member),
        ChainFormsProducerContractDepsOverrides::default(),
    );
    let consumer_deps = build_chain_forms_consumer_contract_deps(
        pq_member,
        ChainFormsConsumerContractDepsOverrides::default(),
    );

    // Act
    let call_debug = format!("{call_deps:?}");
    let producer_debug = format!("{producer_deps:?}");
    let consumer_debug = format!("{consumer_deps:?}");

    // Assert
    let evm_pos = call_debug.find("\"evm\"").expect("contains evm spelling");
    let pq_pos = call_debug.find("\"pq\"").expect("contains pq spelling");
    assert!(evm_pos < pq_pos);
    assert!(producer_debug.contains("ChainFormsProducerContractDeps"));
    assert!(consumer_debug.contains("ChainFormsConsumerContractDeps"));
} // deps_debug_renders_registered_identifier_names_in_ascending_order

/// Covers: LC-13@v4, BRANCH-TEST-SUPPORT-FUNCTION-MOCKS
/// Contract: mock_call_chain_forms, mock_run_chain_forms_producer_contract, and mock_run_chain_forms_consumer_contract satisfy CallChainFormsFn, ChainFormsProducerContractFn, and ChainFormsConsumerContractFn and return valid built defaults matching params.identifier and operation_params.
/// Arrange: typed function pointers for all three mocks and Pq parameters across all five ChainFormsOperationParams arms.
/// Act: invoke mock_call_chain_forms across all five operation arms and invoke both contract function mocks for PQ_CHAIN_FORMS_DECLARATION.
/// Assert: each mock call returns Ok matching Pq and the requested operation variant.
#[test]
fn standalone_function_mocks_return_valid_member_aligned_defaults() {
    // Arrange
    let call_fn: CallChainFormsFn = mock_call_chain_forms;
    let prod_fn: ChainFormsProducerContractFn = mock_run_chain_forms_producer_contract;
    let cons_fn: ChainFormsConsumerContractFn = mock_run_chain_forms_consumer_contract;
    let deps = build_chain_forms_call_deps(BTreeMap::new(), ChainFormsCallDepsOverrides::default());
    let pq_member: Arc<dyn IChainFormsPort> = Arc::new(ReferenceTestChainFormsPort::compliant(
        ChainFormsIdentifier::Pq,
    ));
    let prod_deps = build_chain_forms_producer_contract_deps(
        Arc::clone(&pq_member),
        ChainFormsProducerContractDepsOverrides::default(),
    );
    let cons_deps = build_chain_forms_consumer_contract_deps(
        pq_member,
        ChainFormsConsumerContractDepsOverrides::default(),
    );

    // Act
    let out_derive = call_fn(
        &deps,
        build_chain_forms_call_params(ChainFormsCallParamsOverrides {
            identifier: Some(ChainFormsIdentifier::Pq),
            ..ChainFormsCallParamsOverrides::default()
        }),
        build_chain_forms_call_payload(ChainFormsCallPayloadOverrides::default()),
    )
    .expect("mock derive succeeds");
    let out_stmt = call_fn(
        &deps,
        build_chain_forms_call_params(ChainFormsCallParamsOverrides {
            identifier: Some(ChainFormsIdentifier::Pq),
            operation_params: Some(ChainFormsOperationParams::EncodeStatementTranscript(
                build_encode_statement_transcript_params(
                    EncodeStatementTranscriptParamsOverrides::default(),
                ),
            )),
        }),
        build_chain_forms_call_payload(ChainFormsCallPayloadOverrides::default()),
    )
    .expect("mock statement succeeds");
    let out_unsigned = call_fn(
        &deps,
        build_chain_forms_call_params(ChainFormsCallParamsOverrides {
            identifier: Some(ChainFormsIdentifier::Pq),
            operation_params: Some(ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
                build_encode_unsigned_intent_transcript_params(
                    EncodeUnsignedIntentTranscriptParamsOverrides {
                        expected_intent_transcript_form: Some(
                            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
                        ),
                        ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
                    },
                ),
            )),
        }),
        build_chain_forms_call_payload(ChainFormsCallPayloadOverrides::default()),
    )
    .expect("mock unsigned succeeds");
    let out_assemble = call_fn(
        &deps,
        build_chain_forms_call_params(ChainFormsCallParamsOverrides {
            identifier: Some(ChainFormsIdentifier::Pq),
            operation_params: Some(ChainFormsOperationParams::AssembleSignedIntent(
                build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides::default()),
            )),
        }),
        build_chain_forms_call_payload(ChainFormsCallPayloadOverrides::default()),
    )
    .expect("mock assemble succeeds");
    let out_extract = call_fn(
        &deps,
        build_chain_forms_call_params(ChainFormsCallParamsOverrides {
            identifier: Some(ChainFormsIdentifier::Pq),
            operation_params: Some(ChainFormsOperationParams::ExtractSignedIntentTranscript(
                build_extract_signed_intent_transcript_params(
                    ExtractSignedIntentTranscriptParamsOverrides::default(),
                ),
            )),
        }),
        build_chain_forms_call_payload(ChainFormsCallPayloadOverrides::default()),
    )
    .expect("mock extract succeeds");
    let prod_res = prod_fn(
        &prod_deps,
        build_chain_forms_producer_contract_params(ChainFormsProducerContractParamsOverrides {
            declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
            ..ChainFormsProducerContractParamsOverrides::default()
        }),
        build_chain_forms_producer_contract_payload(
            ChainFormsProducerContractPayloadOverrides::default(),
        ),
    )
    .expect("mock producer contract succeeds");
    let cons_res = cons_fn(
        &cons_deps,
        build_chain_forms_consumer_contract_params(ChainFormsConsumerContractParamsOverrides {
            declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
            ..ChainFormsConsumerContractParamsOverrides::default()
        }),
        build_chain_forms_consumer_contract_payload(
            ChainFormsConsumerContractPayloadOverrides::default(),
        ),
    )
    .expect("mock consumer contract succeeds");

    // Assert
    assert!(matches!(
        out_derive,
        ChainFormsOutput::DerivePrincipal(ref o)
            if o.identity_form == ChainIdentityFormDescriptor::PqBytes64Native
                && o.word_layout == ChainWordLayout::PqWords512
    ));
    assert!(matches!(
        out_stmt,
        ChainFormsOutput::EncodeStatementTranscript(ref o)
            if o.transcript_form.chain_forms_identifier() == ChainFormsIdentifier::Pq
                && o.word_layout == ChainWordLayout::PqWords512
    ));
    assert!(matches!(
        out_unsigned,
        ChainFormsOutput::EncodeUnsignedIntentTranscript(ref o)
            if o.intent_transcript_form == ChainIntentTranscriptFormDescriptor::PqMlDsa87
                && o.word_layout == ChainWordLayout::PqWords512
    ));
    assert!(matches!(
        out_assemble,
        ChainFormsOutput::AssembleSignedIntent(ref o)
            if o.signed_intent_form == SignedIntentFormDescriptor::PqNativeMlDsa87
    ));
    assert!(matches!(
        out_extract,
        ChainFormsOutput::ExtractSignedIntentTranscript(ref o)
            if o.intent_transcript_form == ChainIntentTranscriptFormDescriptor::PqMlDsa87
                && o.word_layout == ChainWordLayout::PqWords512
    ));
    assert_eq!(prod_res.identifier, ChainFormsIdentifier::Pq);
    assert_eq!(cons_res.identifier, ChainFormsIdentifier::Pq);
} // standalone_function_mocks_return_valid_member_aligned_defaults

/// Covers: CR-09@v4, LC-13@v4, BRANCH-CONTRACT-CHECK-SPELLING-AND-DISPLAY, BRANCH-CLOSED-SET-ORDER
/// Contract: ChainFormsProducerContractCheck::ALL and ChainFormsConsumerContractCheck::ALL expose distinct snake_case name()/Display spellings in strictly ascending Ord order matching BTreeSet iteration, and ordered call/contract structs sort deterministically by field order.
/// Arrange: ALL arrays for both check enums and pairs of ChainFormsCallParams, ChainFormsProducerContractParams, ChainFormsConsumerContractParams, ChainFormsProducerContractSuccessReturn, and ChainFormsConsumerContractSuccessReturn differing in declared fields.
/// Act: inspect name(), Display, adjacent Ord comparisons, BTreeSet collection, and struct ordering.
/// Assert: all 5 producer and 5 consumer spellings are distinct and match Display, ALL is strictly ascending and equals BTreeSet order, and every ordered struct compares deterministically.
#[test]
fn contract_checks_and_ordered_structs_satisfy_canonical_spellings_and_closed_set_order() {
    // Arrange
    let expected_producer_names = [
        "producer_principal_derivation",
        "producer_statement_transcript_frame",
        "producer_unsigned_intent_digest",
        "producer_signed_intent_assembly",
        "producer_intent_transcript_extraction",
    ];
    let expected_consumer_names = [
        "consumer_accepted_forms_and_bounds",
        "consumer_unaccepted_descriptor_variants",
        "consumer_outside_declared_limits",
        "consumer_malformed_encoding_value_refusal",
        "consumer_stateless_resume_key_mismatch",
    ];
    let low_call_params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Evm),
        ..ChainFormsCallParamsOverrides::default()
    });
    let high_call_params = build_chain_forms_call_params(ChainFormsCallParamsOverrides {
        identifier: Some(ChainFormsIdentifier::Pq),
        ..ChainFormsCallParamsOverrides::default()
    });
    let low_prod_params =
        build_chain_forms_producer_contract_params(ChainFormsProducerContractParamsOverrides {
            proptest_cases: Some(1),
            ..ChainFormsProducerContractParamsOverrides::default()
        });
    let high_prod_params =
        build_chain_forms_producer_contract_params(ChainFormsProducerContractParamsOverrides {
            proptest_cases: Some(2),
            ..ChainFormsProducerContractParamsOverrides::default()
        });
    let low_cons_params =
        build_chain_forms_consumer_contract_params(ChainFormsConsumerContractParamsOverrides {
            proptest_cases: Some(1),
            ..ChainFormsConsumerContractParamsOverrides::default()
        });
    let high_cons_params =
        build_chain_forms_consumer_contract_params(ChainFormsConsumerContractParamsOverrides {
            proptest_cases: Some(2),
            ..ChainFormsConsumerContractParamsOverrides::default()
        });
    let low_prod_ret = build_chain_forms_producer_contract_success_return(
        ChainFormsProducerContractSuccessReturnOverrides {
            cases_verified: Some(1),
            ..ChainFormsProducerContractSuccessReturnOverrides::default()
        },
    );
    let high_prod_ret = build_chain_forms_producer_contract_success_return(
        ChainFormsProducerContractSuccessReturnOverrides {
            cases_verified: Some(2),
            ..ChainFormsProducerContractSuccessReturnOverrides::default()
        },
    );
    let low_cons_ret = build_chain_forms_consumer_contract_success_return(
        ChainFormsConsumerContractSuccessReturnOverrides {
            cases_verified: Some(1),
            ..ChainFormsConsumerContractSuccessReturnOverrides::default()
        },
    );
    let high_cons_ret = build_chain_forms_consumer_contract_success_return(
        ChainFormsConsumerContractSuccessReturnOverrides {
            cases_verified: Some(2),
            ..ChainFormsConsumerContractSuccessReturnOverrides::default()
        },
    );

    // Act
    let prod_set: BTreeSet<ChainFormsProducerContractCheck> = ChainFormsProducerContractCheck::ALL
        .into_iter()
        .rev()
        .collect();
    let cons_set: BTreeSet<ChainFormsConsumerContractCheck> = ChainFormsConsumerContractCheck::ALL
        .into_iter()
        .rev()
        .collect();

    // Assert
    for (idx, check) in ChainFormsProducerContractCheck::ALL.iter().enumerate() {
        assert_eq!(check.name(), expected_producer_names[idx]);
        assert_eq!(format!("{check}"), expected_producer_names[idx]);
        if let Some(prev_idx) = idx.checked_sub(1) {
            assert!(ChainFormsProducerContractCheck::ALL[prev_idx] < *check);
        }
    }
    for (idx, check) in ChainFormsConsumerContractCheck::ALL.iter().enumerate() {
        assert_eq!(check.name(), expected_consumer_names[idx]);
        assert_eq!(format!("{check}"), expected_consumer_names[idx]);
        if let Some(prev_idx) = idx.checked_sub(1) {
            assert!(ChainFormsConsumerContractCheck::ALL[prev_idx] < *check);
        }
    }
    assert_eq!(
        prod_set.into_iter().collect::<Vec<_>>(),
        ChainFormsProducerContractCheck::ALL
    );
    assert_eq!(
        cons_set.into_iter().collect::<Vec<_>>(),
        ChainFormsConsumerContractCheck::ALL
    );
    assert!(low_call_params < high_call_params);
    assert!(low_prod_params < high_prod_params);
    assert!(low_cons_params < high_cons_params);
    assert!(low_prod_ret < high_prod_ret);
    assert!(low_cons_ret < high_cons_ret);
} // contract_checks_and_ordered_structs_satisfy_canonical_spellings_and_closed_set_order

/// Covers: CR-09@v4, LC-13@v4, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE-NONE, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE-WRAPPED
/// Contract: non-source variants of ChainFormsProducerContractError and ChainFormsConsumerContractError format secret-free identifier diagnostics and return None from Error::source, while ChainFormsReceiptDecodeError (all 9 arms) and source-wrapping contract error variants return Some(source) downcastable to the exact wrapped error type.
/// Arrange: all 9 ChainFormsReceiptDecodeError variants, all non-source variants of producer/consumer contract errors, and all source-wrapping variants of producer/consumer contract errors.
/// Act: format Display and evaluate std::error::Error::source() and downcast_ref on every variant.
/// Assert: every non-source variant returns None with non-empty identifier-bearing Display text, and every wrapped variant returns Some(source) matching the exact underlying error type.
#[test]
fn contract_and_receipt_decode_errors_format_secret_free_diagnostics_and_preserve_error_sources() {
    // Arrange
    let receipt_errors = [
        ChainFormsReceiptDecodeError::TranscriptDeclaration(
            ChainFormsDeclarationError::EmptyProductEncoding,
        ),
        ChainFormsReceiptDecodeError::DeploymentIdentity(
            DeploymentIdentityError::EmptyProductEncoding,
        ),
        ChainFormsReceiptDecodeError::MerkleRoot(MerkleCommitmentError::EmptyCanonicalEncoding),
        ChainFormsReceiptDecodeError::KeyAnchor(KeyCommitmentError::EmptyProductEncoding),
        ChainFormsReceiptDecodeError::CredentialMaterial(
            CredentialFormsError::EmptyProductEncoding,
        ),
        ChainFormsReceiptDecodeError::RecipientEnvelope(EnvelopeFormsError::EmptyProductEncoding),
        ChainFormsReceiptDecodeError::DeliveryStatement(
            DeliveryStatementsError::EmptyProductEncoding,
        ),
        ChainFormsReceiptDecodeError::IntentOrVoucher(
            IntentAndVoucherFormsError::EmptyProductEncoding,
        ),
        ChainFormsReceiptDecodeError::CompatibilitySuite(
            CompatibilitySuiteError::EmptyProductEncoding,
        ),
    ];
    let producer_none_variants = [
        ChainFormsProducerContractError::ZeroProptestCases {
            identifier: ChainFormsIdentifier::Pq,
        },
        ChainFormsProducerContractError::CaseCountOverflow {
            cases_verified: usize::MAX,
        },
        ChainFormsProducerContractError::EmittedDescriptorMismatch {
            check: ChainFormsProducerContractCheck::PrincipalDerivation,
            identifier: ChainFormsIdentifier::Pq,
            operation: ChainFormsOperationKind::DerivePrincipal,
        },
        ChainFormsProducerContractError::SingleUseAttachmentLostOrMutated {
            check: ChainFormsProducerContractCheck::UnsignedIntentDigest,
            identifier: ChainFormsIdentifier::Pq,
            operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
        },
        ChainFormsProducerContractError::NonDeterministicOutputOrTxid {
            check: ChainFormsProducerContractCheck::SignedIntentAssembly,
            identifier: ChainFormsIdentifier::Pq,
            operation: ChainFormsOperationKind::AssembleSignedIntent,
        },
    ];
    let consumer_none_variants = [
        ChainFormsConsumerContractError::ZeroProptestCases {
            identifier: ChainFormsIdentifier::Evm,
        },
        ChainFormsConsumerContractError::CaseCountOverflow {
            cases_verified: usize::MAX,
        },
        ChainFormsConsumerContractError::UnacceptedFormOrBoundAdmitted {
            check: ChainFormsConsumerContractCheck::UnacceptedDescriptorVariants,
            identifier: ChainFormsIdentifier::Evm,
            operation: ChainFormsOperationKind::DerivePrincipal,
        },
        ChainFormsConsumerContractError::MalformedOrResumeSamplePassed {
            check: ChainFormsConsumerContractCheck::StatelessResumeKeyMismatch,
            identifier: ChainFormsIdentifier::Evm,
            operation: ChainFormsOperationKind::DerivePrincipal,
        },
        ChainFormsConsumerContractError::UnexpectedErrorDispositionOrContext {
            check: ChainFormsConsumerContractCheck::MalformedEncodingValueRefusal,
            identifier: ChainFormsIdentifier::Evm,
            operation: ChainFormsOperationKind::DerivePrincipal,
            expected_disposition: ChainFormsDisposition::ValueRefusal,
            actual_error: build_chain_forms_error(ChainFormsErrorParamsOverrides::default()),
        },
        ChainFormsConsumerContractError::UnconsumedSingleUseRecoveryMismatch {
            check: ChainFormsConsumerContractCheck::OutsideDeclaredLimits,
            identifier: ChainFormsIdentifier::Evm,
            operation: ChainFormsOperationKind::ExtractSignedIntentTranscript,
            expected_inputs: 1,
            actual_error: build_chain_forms_error(ChainFormsErrorParamsOverrides::default()),
        },
    ];
    let prod_wrapped_decl = ChainFormsProducerContractError::InvalidMemberDeclaration {
        identifier: ChainFormsIdentifier::Evm,
        source: ChainFormsDeclarationError::InconsistentDeclaration {
            identifier: ChainFormsIdentifier::Evm,
        },
    };
    let prod_wrapped_refused = ChainFormsProducerContractError::AcceptedInputRefused {
        check: ChainFormsProducerContractCheck::PrincipalDerivation,
        identifier: ChainFormsIdentifier::Evm,
        operation: ChainFormsOperationKind::DerivePrincipal,
        source: build_chain_forms_error(ChainFormsErrorParamsOverrides::default()),
    };
    let prod_wrapped_receipt = ChainFormsProducerContractError::ReceiptConformanceFailed {
        check: ChainFormsProducerContractCheck::StatementTranscriptFrame,
        identifier: ChainFormsIdentifier::Pq,
        operation: ChainFormsOperationKind::EncodeStatementTranscript,
        source: ChainFormsReceiptDecodeError::TranscriptDeclaration(
            ChainFormsDeclarationError::EmptyProductEncoding,
        ),
    };
    let cons_wrapped_decl = ChainFormsConsumerContractError::InvalidMemberDeclaration {
        identifier: ChainFormsIdentifier::Pq,
        source: ChainFormsDeclarationError::InconsistentDeclaration {
            identifier: ChainFormsIdentifier::Pq,
        },
    };
    let cons_wrapped_refused = ChainFormsConsumerContractError::AcceptedBoundarySampleRefused {
        check: ChainFormsConsumerContractCheck::AcceptedFormsAndBounds,
        identifier: ChainFormsIdentifier::Pq,
        operation: ChainFormsOperationKind::DerivePrincipal,
        source: build_chain_forms_error(ChainFormsErrorParamsOverrides::default()),
    };

    // Act
    let receipt_displays: Vec<String> = receipt_errors.iter().map(ToString::to_string).collect();
    let producer_none_displays: Vec<String> = producer_none_variants
        .iter()
        .map(ToString::to_string)
        .collect();
    let consumer_none_displays: Vec<String> = consumer_none_variants
        .iter()
        .map(ToString::to_string)
        .collect();
    let prod_wrapped_decl_display = format!("{prod_wrapped_decl}");
    let prod_wrapped_refused_display = format!("{prod_wrapped_refused}");
    let prod_wrapped_receipt_display = format!("{prod_wrapped_receipt}");
    let cons_wrapped_decl_display = format!("{cons_wrapped_decl}");
    let cons_wrapped_refused_display = format!("{cons_wrapped_refused}");

    // Assert
    fn assert_source_is<E: Error + 'static>(err: &dyn Error) {
        assert!(err.source().and_then(|s| s.downcast_ref::<E>()).is_some());
    }
    for (err, display) in receipt_errors.iter().zip(receipt_displays.iter()) {
        assert!(!display.is_empty());
        assert!(err.source().is_some());
    }
    assert_source_is::<ChainFormsDeclarationError>(&receipt_errors[0]);
    assert_source_is::<DeploymentIdentityError>(&receipt_errors[1]);
    assert_source_is::<MerkleCommitmentError>(&receipt_errors[2]);
    assert_source_is::<KeyCommitmentError>(&receipt_errors[3]);
    assert_source_is::<CredentialFormsError>(&receipt_errors[4]);
    assert_source_is::<EnvelopeFormsError>(&receipt_errors[5]);
    assert_source_is::<DeliveryStatementsError>(&receipt_errors[6]);
    assert_source_is::<IntentAndVoucherFormsError>(&receipt_errors[7]);
    assert_source_is::<CompatibilitySuiteError>(&receipt_errors[8]);
    let expected_producer_tokens = [
        "pq",
        "cases_verified",
        "producer_principal_derivation",
        "producer_unsigned_intent_digest",
        "producer_signed_intent_assembly",
    ];
    for ((err, display), token) in producer_none_variants
        .iter()
        .zip(producer_none_displays.iter())
        .zip(expected_producer_tokens.iter())
    {
        assert!(!display.is_empty());
        assert!(display.contains(token));
        assert!(err.source().is_none());
    }
    let expected_consumer_tokens = [
        "evm",
        "cases_verified",
        "consumer_unaccepted_descriptor_variants",
        "consumer_stateless_resume_key_mismatch",
        "consumer_malformed_encoding_value_refusal",
        "consumer_outside_declared_limits",
    ];
    for ((err, display), token) in consumer_none_variants
        .iter()
        .zip(consumer_none_displays.iter())
        .zip(expected_consumer_tokens.iter())
    {
        assert!(!display.is_empty());
        assert!(display.contains(token));
        assert!(err.source().is_none());
    }
    assert!(!prod_wrapped_decl_display.is_empty());
    assert_source_is::<ChainFormsDeclarationError>(&prod_wrapped_decl);
    assert!(!prod_wrapped_refused_display.is_empty());
    assert_source_is::<crate::error::ChainFormsError>(&prod_wrapped_refused);
    assert!(!prod_wrapped_receipt_display.is_empty());
    assert_source_is::<ChainFormsReceiptDecodeError>(&prod_wrapped_receipt);
    assert!(!cons_wrapped_decl_display.is_empty());
    assert_source_is::<ChainFormsDeclarationError>(&cons_wrapped_decl);
    assert!(!cons_wrapped_refused_display.is_empty());
    assert_source_is::<crate::error::ChainFormsError>(&cons_wrapped_refused);
} // contract_and_receipt_decode_errors_format_secret_free_diagnostics_and_preserve_error_sources
