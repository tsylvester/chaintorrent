//! Unit tests for [`ChainFormsDeclarationError`] and [`ChainFormsDeclarationConformanceError`] diagnostics, `Error::source` opaque-source fidelity, thread safety, and [`run_chain_forms_declaration_conformance`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::compatibility_suite::CompatibilitySuiteError;
use protocol_products::credential_forms::CredentialFormsError;
use protocol_products::delivery_statements::DeliveryStatementsError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::KeyCommitmentError;
use protocol_products::merkle_commitment::MerkleCommitmentError;

use super::mock_malformed::wrap_raw_statement_transcript_encoding;
use super::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclarationConformanceCheck,
    ChainFormsDeclarationConformanceDepsOverrides, ChainFormsDeclarationConformanceError,
    ChainFormsDeclarationConformanceFn, ChainFormsDeclarationConformanceParamsOverrides,
    ChainFormsDeclarationConformancePayloadOverrides, ChainFormsDeclarationError,
    ChainFormsDeclarationProductSample, ChainFormsDeclarationRegressionCaseOverrides,
    ChainFormsDomain, ChainFormsIdentifier, ChainStatementTranscriptConstructorParamsOverrides,
    ChainStatementTranscriptFormDescriptor, ChainWordLayout,
    build_chain_forms_declaration_conformance_deps,
    build_chain_forms_declaration_conformance_params,
    build_chain_forms_declaration_conformance_payload,
    build_chain_forms_declaration_regression_case, build_chain_statement_transcript_product,
    mock_run_chain_forms_declaration_conformance, run_chain_forms_declaration_conformance,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: BS33, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE-NONE
/// Contract: domain-local ChainFormsDeclarationError variants and source-free ChainFormsDeclarationConformanceError variants format secret-free metadata from closed-set name() spellings and scalar bounds and return None from Error::source.
/// Arrange: representative domain-local ChainFormsDeclarationError variants and ChainFormsDeclarationConformanceError::{MalformedSampleAccepted, CaseCountOverflow}.
/// Act: format each error via Display and query Error::source, while checking Send + Sync + 'static bounds.
/// Assert: Display strings contain expected closed-set spellings and bounds, and Error::source returns None on every domain-local variant.
#[test]
fn domain_local_declaration_and_conformance_errors_render_secret_free_messages_with_no_source() {
    // Arrange
    assert_send_sync_static::<ChainFormsDeclarationError>();
    assert_send_sync_static::<ChainFormsDeclarationConformanceError>();

    let local_errors = [
        ChainFormsDeclarationError::UnknownIdentifierName {
            domain: ChainFormsDomain::MemberIdentifier,
            unrecognized_name: "solana".to_owned(),
        },
        ChainFormsDeclarationError::UnknownWireCode {
            domain: ChainFormsDomain::WordLayout,
            wire_code: 0_u8,
        },
        ChainFormsDeclarationError::EmptyProductEncoding,
        ChainFormsDeclarationError::UnsupportedEncodingVersion { wire_code: 9_u8 },
        ChainFormsDeclarationError::TranscriptNotWordAligned {
            word_layout: ChainWordLayout::PqWords512,
            word_bytes: 64,
            actual_bytes: 96,
        },
        ChainFormsDeclarationError::InconsistentPlanParams {
            identifier: ChainFormsIdentifier::Pq,
        },
        ChainFormsDeclarationError::InconsistentDeclaration {
            identifier: ChainFormsIdentifier::Evm,
        },
    ];
    let malformed_conformance = ChainFormsDeclarationConformanceError::MalformedSampleAccepted {
        check: ChainFormsDeclarationConformanceCheck::StatementTranscriptMalformedRefusal,
        minimized_regression: Box::new(build_chain_forms_declaration_regression_case(
            ChainFormsDeclarationRegressionCaseOverrides::default(),
        )),
    };
    let overflow_conformance = ChainFormsDeclarationConformanceError::CaseCountOverflow {
        accumulated_cases: usize::MAX,
        added_cases: 1,
    };

    // Act
    let malformed_rendered = malformed_conformance.to_string();
    let overflow_rendered = overflow_conformance.to_string();

    // Assert
    for err in &local_errors {
        let rendered = err.to_string();
        assert!(!rendered.is_empty());
        assert!(err.source().is_none());
    }
    assert!(
        local_errors[0]
            .to_string()
            .contains("chain_forms_identifier")
    );
    assert!(local_errors[4].to_string().contains("pq_words_512"));
    assert!(malformed_rendered.contains("statement_transcript_malformed_refusal"));
    assert!(malformed_conformance.source().is_none());
    assert!(overflow_rendered.contains("overflowed"));
    assert!(overflow_conformance.source().is_none());
} // domain_local_declaration_and_conformance_errors_render_secret_free_messages_with_no_source

/// Covers: BS33, BRANCH-DECLARATION-ERROR-SOURCE-UPSTREAM
/// Contract: every upstream-wrapping ChainFormsDeclarationError variant (all 10 upstream modules) surfaces its underlying error reference intact via std::error::Error::source for typed downcast_ref recovery.
/// Arrange: one expected error value from each of the 10 cross-referenced upstream modules wrapped in ChainFormsDeclarationError.
/// Act: query Error::source on each wrapped error and downcast_ref to the exact upstream error type.
/// Assert: every downcast_ref succeeds and equals the whole expected upstream error value.
#[test]
fn upstream_wrapping_declaration_errors_preserve_exact_typed_error_sources() {
    // Arrange
    let e_secret = SecretWrapperError::EmptyDigestKey;
    let e_single = SingleUseWrapperError::ZeroDeclaredByteLength;
    let e_deploy = DeploymentIdentityError::EmptyProductEncoding;
    let e_merkle = MerkleCommitmentError::EmptyCanonicalEncoding;
    let e_key = KeyCommitmentError::EmptyProductEncoding;
    let e_cred = CredentialFormsError::EmptyProductEncoding;
    let e_env = EnvelopeFormsError::EmptyProductEncoding;
    let e_deliv = DeliveryStatementsError::EmptyProductEncoding;
    let e_intent = IntentAndVoucherFormsError::EmptyProductEncoding;
    let e_suite = CompatibilitySuiteError::EmptyProductEncoding;

    let w_secret = ChainFormsDeclarationError::SecretWrapper(e_secret);
    let w_single = ChainFormsDeclarationError::SingleUseWrapper(e_single);
    let w_deploy = ChainFormsDeclarationError::DeploymentIdentity(e_deploy.clone());
    let w_merkle = ChainFormsDeclarationError::MerkleCommitment(e_merkle.clone());
    let w_key = ChainFormsDeclarationError::KeyCommitment(e_key.clone());
    let w_cred = ChainFormsDeclarationError::CredentialForms(e_cred.clone());
    let w_env = ChainFormsDeclarationError::EnvelopeForms(e_env.clone());
    let w_deliv = ChainFormsDeclarationError::DeliveryStatements(e_deliv.clone());
    let w_intent = ChainFormsDeclarationError::IntentAndVoucherForms(e_intent.clone());
    let w_suite = ChainFormsDeclarationError::CompatibilitySuite(e_suite.clone());

    // Act
    let secret_src = w_secret
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>());
    let suite_src = w_suite
        .source()
        .and_then(|s| s.downcast_ref::<CompatibilitySuiteError>());

    // Assert
    assert_eq!(secret_src, Some(&e_secret));
    assert_eq!(
        w_single
            .source()
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&e_single)
    );
    assert_eq!(
        w_deploy
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&e_deploy)
    );
    assert_eq!(
        w_merkle
            .source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>()),
        Some(&e_merkle)
    );
    assert_eq!(
        w_key
            .source()
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>()),
        Some(&e_key)
    );
    assert_eq!(
        w_cred
            .source()
            .and_then(|s| s.downcast_ref::<CredentialFormsError>()),
        Some(&e_cred)
    );
    assert_eq!(
        w_env
            .source()
            .and_then(|s| s.downcast_ref::<EnvelopeFormsError>()),
        Some(&e_env)
    );
    assert_eq!(
        w_deliv
            .source()
            .and_then(|s| s.downcast_ref::<DeliveryStatementsError>()),
        Some(&e_deliv)
    );
    assert_eq!(
        w_intent
            .source()
            .and_then(|s| s.downcast_ref::<IntentAndVoucherFormsError>()),
        Some(&e_intent)
    );
    assert_eq!(suite_src, Some(&e_suite));
} // upstream_wrapping_declaration_errors_preserve_exact_typed_error_sources

/// Covers: CR-09, LC-13, LC04, BS32, BS33, S32, X33, BRANCH-DECLARATION-CONFORMANCE-VALID-OR-REGRESSION-FAILURE, BRANCH-DECLARATION-CONFORMANCE-MALFORMED-SAMPLE-ACCEPTED, BRANCH-DECLARATION-CONFORMANCE-SUCCESS
/// Contract: run_chain_forms_declaration_conformance replays persisted regression fixtures before seeded proptest generation, returns ValidSampleRejected when a valid-check regression fails decode_receipt, returns MalformedSampleAccepted when a malformed-check regression passes decode_receipt, and succeeds across all 10 statement and 2 intent forms on valid suites.
/// Arrange: corrupted valid regression fixture, uncorrupted sample marked under StatementTranscriptMalformedRefusal, and full seeded conformance suite across all 12 closed product forms.
/// Act: execute run_chain_forms_declaration_conformance on both failing regression payloads and on the full seeded suite (plus mock_run_chain_forms_declaration_conformance via ChainFormsDeclarationConformanceFn).
/// Assert: corrupted valid regression fails with ValidSampleRejected carrying the exact EmptyProductEncoding source, accepted malformed regression fails with MalformedSampleAccepted, and the full seeded suite returns Ok(ChainFormsDeclarationConformanceSuccessReturn) with positive cases_verified.
#[test]
fn conformance_runner_replays_regressions_detects_counterexamples_and_verifies_all_twelve_forms() {
    // Arrange
    let deps = build_chain_forms_declaration_conformance_deps(
        ChainFormsDeclarationConformanceDepsOverrides,
    );
    let zero_seed_params = build_chain_forms_declaration_conformance_params(
        ChainFormsDeclarationConformanceParamsOverrides {
            proptest_cases: Some(0),
            seed: None,
        },
    );
    let form = ChainStatementTranscriptFormDescriptor::Delivery(
        ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
    );
    let broken_valid_case = build_chain_forms_declaration_regression_case(
        ChainFormsDeclarationRegressionCaseOverrides {
            check: Some(ChainFormsDeclarationConformanceCheck::StatementTranscriptValidRoundTrip),
            sample: Some(ChainFormsDeclarationProductSample::StatementTranscript(
                wrap_raw_statement_transcript_encoding(form, Vec::new()),
            )),
        },
    );
    let accepted_malformed_case = build_chain_forms_declaration_regression_case(
        ChainFormsDeclarationRegressionCaseOverrides {
            check: Some(ChainFormsDeclarationConformanceCheck::StatementTranscriptMalformedRefusal),
            sample: Some(ChainFormsDeclarationProductSample::StatementTranscript(
                build_chain_statement_transcript_product(
                    ChainStatementTranscriptConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: None,
                    },
                ),
            )),
        },
    );
    let full_params = build_chain_forms_declaration_conformance_params(
        ChainFormsDeclarationConformanceParamsOverrides {
            proptest_cases: Some(4),
            seed: Some([0x42_u8; 32]),
        },
    );
    let valid_regression_payload = build_chain_forms_declaration_conformance_payload(
        ChainFormsDeclarationConformancePayloadOverrides {
            regression_cases: Some(vec![build_chain_forms_declaration_regression_case(
                ChainFormsDeclarationRegressionCaseOverrides::default(),
            )]),
        },
    );
    let runner_fn: ChainFormsDeclarationConformanceFn = run_chain_forms_declaration_conformance;
    let mock_fn: ChainFormsDeclarationConformanceFn = mock_run_chain_forms_declaration_conformance;

    // Act
    let broken_valid_result = runner_fn(
        &deps,
        zero_seed_params,
        build_chain_forms_declaration_conformance_payload(
            ChainFormsDeclarationConformancePayloadOverrides {
                regression_cases: Some(vec![broken_valid_case.clone()]),
            },
        ),
    );
    let accepted_malformed_result = runner_fn(
        &deps,
        zero_seed_params,
        build_chain_forms_declaration_conformance_payload(
            ChainFormsDeclarationConformancePayloadOverrides {
                regression_cases: Some(vec![accepted_malformed_case.clone()]),
            },
        ),
    );
    let mock_result = mock_fn(&deps, zero_seed_params, valid_regression_payload.clone());
    let full_result = runner_fn(&deps, full_params, valid_regression_payload);

    // Assert
    let rejected_err = broken_valid_result.expect_err("broken valid sample must fail");
    assert_eq!(
        rejected_err,
        ChainFormsDeclarationConformanceError::ValidSampleRejected {
            check: ChainFormsDeclarationConformanceCheck::StatementTranscriptValidRoundTrip,
            minimized_regression: Box::new(broken_valid_case),
            source: ChainFormsDeclarationError::EmptyProductEncoding,
        }
    );
    assert_eq!(
        rejected_err
            .source()
            .and_then(|s| s.downcast_ref::<ChainFormsDeclarationError>()),
        Some(&ChainFormsDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        accepted_malformed_result,
        Err(
            ChainFormsDeclarationConformanceError::MalformedSampleAccepted {
                check: ChainFormsDeclarationConformanceCheck::StatementTranscriptMalformedRefusal,
                minimized_regression: Box::new(accepted_malformed_case),
            }
        )
    );
    assert_eq!(mock_result.expect("mock runner succeeds").cases_verified, 1);
    let summary = full_result.expect("full seeded conformance suite succeeds");
    assert!(summary.cases_verified >= 145);
} // conformance_runner_replays_regressions_detects_counterexamples_and_verifies_all_twelve_forms
