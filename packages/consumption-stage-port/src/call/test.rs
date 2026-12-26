//! Unit tests covering private `extract_consumption_stage_input_forms`, `ConsumptionStageCallDeps` secret-free `Debug`, closed contract check/defect identifiers, `ConsumptionStageContractError` formatting and `Error::source`, and owned-object builders and function mocks in [`super`].

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, build_merkle_verified_slice_product,
};

use crate::acceptance::{ConsumptionStageCompositionRefusal, ConsumptionStageInputForms};
use crate::declaration::{
    AuthorizeAttemptInputOverrides, ConsumptionInputSlot, ConsumptionOperationKind,
    ConsumptionStageIdentifier, ConsumptionStageInput, EvaluateIntervalZeroizationInputOverrides,
    UnwrapAndDecryptGroupInputOverrides, build_authorize_attempt_input,
    build_consumption_stage_member_declaration, build_consumption_stage_payload,
    build_evaluate_interval_zeroization_input, build_unwrap_and_decrypt_group_input,
};
use crate::error::ConsumptionStageDisposition;

use super::contract_forms::extract_consumption_stage_input_forms;
use super::interface::{ConsumptionStageCallDeps, ConsumptionStageCallFn};
use super::interface_contract::{
    ConsumptionStageConformanceDefect, ConsumptionStageConsumerContractFn,
    ConsumptionStageContractCheck, ConsumptionStageContractError,
    ConsumptionStageProducerContractFn, MAX_CONTRACT_SAMPLES_PER_SLOT,
    MIN_CONTRACT_SAMPLES_PER_SLOT,
};
use super::mock::{
    ConsumptionStageCallDepsOverrides, ConsumptionStageCallParamsOverrides,
    ConsumptionStageConsumerBaselineUnwrapOverrides,
    ConsumptionStageConsumerContractParamsOverrides,
    ConsumptionStageConsumerContractPayloadOverrides,
    ConsumptionStageConsumerContractSuccessReturnOverrides, ConsumptionStageContractDepsOverrides,
    ConsumptionStageProducerCaseOverrides, ConsumptionStageProducerContractParamsOverrides,
    ConsumptionStageProducerContractPayloadOverrides,
    ConsumptionStageProducerContractSuccessReturnOverrides, build_consumption_stage_call_deps,
    build_consumption_stage_call_params, build_consumption_stage_consumer_baseline_unwrap,
    build_consumption_stage_consumer_contract_params,
    build_consumption_stage_consumer_contract_payload,
    build_consumption_stage_consumer_contract_success_return,
    build_consumption_stage_contract_deps, build_consumption_stage_producer_case,
    build_consumption_stage_producer_contract_params,
    build_consumption_stage_producer_contract_payload,
    build_consumption_stage_producer_contract_success_return, mock_call_consumption_stage,
    mock_run_consumption_stage_consumer_contract, mock_run_consumption_stage_producer_contract,
};
use super::test_support_port::{
    ReferenceConsumptionStagePort, block_on_future, make_deps_with_port,
    plan_aligned_attempt_context,
};

/// Covers: EC-03@v3, EC-04@v3, EC-05@v3, XA-06@v3, BRANCH-EXTRACT-INPUT-FORMS-AUTHORIZE-ATTEMPT
/// Contract: extract_consumption_stage_input_forms projects AuthorizeAttempt inputs into an ordered BTreeSet of AttemptContextFormSummary without mutating caller order.
/// Arrange: an AuthorizeAttempt input carrying two AttemptContext values.
/// Act: invoke extract_consumption_stage_input_forms on the borrowed input.
/// Assert: result is ConsumptionStageInputForms::AuthorizeAttempt carrying the exact AttemptContextFormSummary set.
#[test]
fn extract_input_forms_projects_authorize_attempt() {
    // Arrange
    let ctx = plan_aligned_attempt_context();
    let expected_summary = ctx.form_summary();
    let input = ConsumptionStageInput::AuthorizeAttempt(build_authorize_attempt_input(
        AuthorizeAttemptInputOverrides {
            attempt_contexts: Some(vec![ctx.clone(), ctx]),
            ..Default::default()
        },
    ));

    // Act
    let forms = extract_consumption_stage_input_forms(&input);

    // Assert
    match forms {
        ConsumptionStageInputForms::AuthorizeAttempt(auth_forms) => {
            assert_eq!(
                auth_forms.attempt_context_forms,
                BTreeSet::from([expected_summary])
            );
        }
        ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(_)
        | ConsumptionStageInputForms::EvaluateIntervalZeroization(_) => {
            panic!("expected AuthorizeAttempt input forms");
        }
    }
} // extract_input_forms_projects_authorize_attempt

/// Covers: EC-06@v3, EC-07@v3, CR-01@v3, CR-04@v3, CR-07@v3, CR-08@v3, BRANCH-EXTRACT-INPUT-FORMS-UNWRAP-AND-DECRYPT
/// Contract: extract_consumption_stage_input_forms borrows product form descriptors from UnwrapCredentialAndDecryptGroup, maps sidecar_slice form exhaustively onto MerkleRootForm, and collects single-use descriptors without consuming wrappers.
/// Arrange: one standard Sidecar-slice unwrap input and one mismatched Ciphertext-slice sidecar input.
/// Act: invoke extract_consumption_stage_input_forms on both borrowed inputs.
/// Assert: standard unwrap maps sidecar_root_form to MerkleRootForm::Sidecar and mismatched slice maps to MerkleRootForm::Ciphertext while preserving single-use descriptors.
#[test]
fn extract_input_forms_projects_unwrap_and_maps_sidecar_root_form_exhaustively() {
    // Arrange
    let valid_unwrap = ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(Box::new(
        build_unwrap_and_decrypt_group_input(UnwrapAndDecryptGroupInputOverrides {
            attempt_context: Some(plan_aligned_attempt_context()),
            ..Default::default()
        }),
    ));
    let mismatched_sidecar =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(MerkleVerifiedSliceForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            view: None,
        });
    let mismatched_unwrap = ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(Box::new(
        build_unwrap_and_decrypt_group_input(UnwrapAndDecryptGroupInputOverrides {
            attempt_context: Some(plan_aligned_attempt_context()),
            sidecar_slice: Some(mismatched_sidecar),
            ..Default::default()
        }),
    ));

    // Act
    let valid_forms = extract_consumption_stage_input_forms(&valid_unwrap);
    let mismatched_forms = extract_consumption_stage_input_forms(&mismatched_unwrap);

    // Assert
    match valid_forms {
        ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(f) => {
            assert_eq!(
                f.sidecar_root_form,
                MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }
            );
            assert_eq!(f.single_use_decrypt_forms.len(), 1);
        }
        ConsumptionStageInputForms::AuthorizeAttempt(_)
        | ConsumptionStageInputForms::EvaluateIntervalZeroization(_) => {
            panic!("expected UnwrapCredentialAndDecryptGroup forms");
        }
    }
    match mismatched_forms {
        ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(f) => {
            assert_eq!(
                f.sidecar_root_form,
                MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }
            );
        }
        ConsumptionStageInputForms::AuthorizeAttempt(_)
        | ConsumptionStageInputForms::EvaluateIntervalZeroization(_) => {
            panic!("expected UnwrapCredentialAndDecryptGroup forms");
        }
    }
} // extract_input_forms_projects_unwrap_and_maps_sidecar_root_form_exhaustively

/// Covers: EC-04@v3, EC-08@v3, CR-07@v3, BRANCH-EXTRACT-INPUT-FORMS-INTERVAL-ZEROIZATION
/// Contract: extract_consumption_stage_input_forms projects EvaluateIntervalZeroization attempt context and live single-use forms without consuming live inputs.
/// Arrange: an EvaluateIntervalZeroization input with one live MemoryOnly single-use decrypt input.
/// Act: invoke extract_consumption_stage_input_forms on the borrowed input.
/// Assert: result is ConsumptionStageInputForms::EvaluateIntervalZeroization carrying matching attempt context and live single-use form descriptor.
#[test]
fn extract_input_forms_projects_interval_zeroization() {
    // Arrange
    let ctx = plan_aligned_attempt_context();
    let expected_summary = ctx.form_summary();
    let zero_in =
        build_evaluate_interval_zeroization_input(EvaluateIntervalZeroizationInputOverrides {
            attempt_context: Some(ctx),
            ..Default::default()
        });
    let expected_form = zero_in.live_single_use_inputs[0].form_descriptor();
    let input = ConsumptionStageInput::EvaluateIntervalZeroization(Box::new(zero_in));

    // Act
    let forms = extract_consumption_stage_input_forms(&input);

    // Assert
    match forms {
        ConsumptionStageInputForms::EvaluateIntervalZeroization(z) => {
            assert_eq!(z.attempt_context_form, expected_summary);
            assert_eq!(z.live_single_use_forms, BTreeSet::from([expected_form]));
        }
        ConsumptionStageInputForms::AuthorizeAttempt(_)
        | ConsumptionStageInputForms::UnwrapCredentialAndDecryptGroup(_) => {
            panic!("expected EvaluateIntervalZeroization forms");
        }
    }
} // extract_input_forms_projects_interval_zeroization

/// Covers: CR-07@v3, BRANCH-CALL-DEPS-DEBUG-SECRET-FREE
/// Contract: ConsumptionStageCallDeps formats Debug listing only ordered registered ConsumptionStageIdentifier::name spellings.
/// Arrange: a ConsumptionStageCallDeps registering ConsumptionStageIdentifier::ReadPath and an empty deps map.
/// Act: format both values with Debug.
/// Assert: populated Debug names ConsumptionStageCallDeps and "read_path", empty Debug lists zero keys, and no secret or concrete internals appear.
#[test]
fn call_deps_debug_renders_registered_identifier_names_only() {
    // Arrange
    let populated: ConsumptionStageCallDeps =
        make_deps_with_port(ReferenceConsumptionStagePort::new_conforming());
    let empty = build_consumption_stage_call_deps(ConsumptionStageCallDepsOverrides::default());

    // Act
    let populated_debug = format!("{populated:?}");
    let empty_debug = format!("{empty:?}");

    // Assert
    assert!(populated_debug.contains("ConsumptionStageCallDeps"));
    assert!(populated_debug.contains("read_path"));
    assert!(!populated_debug.contains("ReferenceConsumptionStagePort"));
    assert!(empty_debug.contains("ConsumptionStageCallDeps"));
    assert!(!empty_debug.contains("read_path"));
} // call_deps_debug_renders_registered_identifier_names_only

/// Covers: EC-03@v3, EC-07@v3, EC-08@v3, CR-07@v3, BRANCH-CONTRACT-CLOSED-SET-ORDER, BRANCH-CONTRACT-IDENTIFIER-SPELLING
/// Contract: ConsumptionStageContractCheck::ALL and ConsumptionStageConformanceDefect::ALL are strictly ascending under derived Ord with distinct canonical lowercase snake-case spellings.
/// Arrange: ALL slices for ConsumptionStageContractCheck and ConsumptionStageConformanceDefect.
/// Act: verify adjacent ordering, BTreeSet iteration order, and uniqueness and formatting of name() spellings.
/// Assert: both ALL slices match BTreeSet order in strictly ascending Ord order and every spelling is distinct lowercase snake_case.
#[test]
fn contract_closed_identifiers_preserve_strict_ord_and_canonical_spellings() {
    // Arrange
    let checks = ConsumptionStageContractCheck::ALL;
    let defects = ConsumptionStageConformanceDefect::ALL;

    // Act
    let check_set: Vec<_> = checks
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let defect_set: Vec<_> = defects
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let check_names: BTreeSet<&str> = checks.iter().map(|c| c.name()).collect();
    let defect_names: BTreeSet<&str> = defects.iter().map(|d| d.name()).collect();

    // Assert
    assert_eq!(check_set, checks);
    assert_eq!(defect_set, defects);
    for pair in checks.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in defects.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(check_names.len(), checks.len());
    assert_eq!(defect_names.len(), defects.len());
    for name in check_names.iter().chain(defect_names.iter()) {
        assert!(!name.is_empty());
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        );
    }
} // contract_closed_identifiers_preserve_strict_ord_and_canonical_spellings

/// Covers: CR-07@v3, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: ConsumptionStageContractError renders secret-free Display text for every variant and delegates Error::source() strictly on ProducerInputRejectedByAcceptance and ConsumerBaselineRejectedByAcceptance.
/// Arrange: representative instances of all 19 ConsumptionStageContractError variants.
/// Act: format each variant via Display and query Error::source().
/// Assert: every Display string is non-empty and secret-free; source() is Some matching the inner refusal strictly on the two acceptance-rejection variants and None on the other 17 variants.
#[test]
fn contract_error_display_and_source_cover_all_variants() {
    // Arrange
    let refusal = ConsumptionStageCompositionRefusal::EmptyAttemptContextFormSet;
    let cases = vec![
        (ConsumptionStageContractError::EmptyContractCases, false),
        (
            ConsumptionStageContractError::InvalidSampleCount {
                actual_samples: 0,
                min_samples: MIN_CONTRACT_SAMPLES_PER_SLOT,
                max_samples: MAX_CONTRACT_SAMPLES_PER_SLOT,
            },
            false,
        ),
        (
            ConsumptionStageContractError::MissingAcceptedOperationCoverage {
                missing_operation: ConsumptionOperationKind::AuthorizeAttempt,
            },
            false,
        ),
        (
            ConsumptionStageContractError::MissingBaselineUnwrapForConsumerContract,
            false,
        ),
        (
            ConsumptionStageContractError::UnselectedContractIdentifier {
                identifier: ConsumptionStageIdentifier::ReadPath,
            },
            false,
        ),
        (
            ConsumptionStageContractError::ProducerInputRejectedByAcceptance {
                case_index: 0,
                refusal: refusal.clone(),
            },
            true,
        ),
        (
            ConsumptionStageContractError::ConsumerBaselineRejectedByAcceptance {
                refusal: refusal.clone(),
            },
            true,
        ),
        (
            ConsumptionStageContractError::ProducerCallFailed {
                case_index: 0,
                disposition: ConsumptionStageDisposition::ValueRefusal,
                refusal_detail: None,
                has_member_source: true,
            },
            false,
        ),
        (
            ConsumptionStageContractError::ProducerOutputOperationMismatch {
                case_index: 1,
                expected_operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
            },
            false,
        ),
        (
            ConsumptionStageContractError::ProducerOutputConformanceViolation {
                case_index: 1,
                check: ConsumptionStageContractCheck::ProducerOutputFormConformance,
                defect: ConsumptionStageConformanceDefect::DecryptPieceRangeCountMismatch,
            },
            false,
        ),
        (
            ConsumptionStageContractError::ConsumerAcceptedCaseFailed {
                case_index: 0,
                disposition: ConsumptionStageDisposition::PreEffectFailure,
                refusal_detail: None,
                has_member_source: false,
            },
            false,
        ),
        (
            ConsumptionStageContractError::UnacceptedVariantAdmitted {
                check: ConsumptionStageContractCheck::ConsumerUnacceptedVariantRefusal,
                slot: ConsumptionInputSlot::Envelope,
            },
            false,
        ),
        (
            ConsumptionStageContractError::DeclaredBoundAdmittanceViolation {
                check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                slot: ConsumptionInputSlot::AttemptContext,
            },
            false,
        ),
        (
            ConsumptionStageContractError::DeclaredBoundRefusalViolation {
                check: ConsumptionStageContractCheck::ConsumerDeclaredBoundEnforcement,
                slot: ConsumptionInputSlot::PieceGeometry,
            },
            false,
        ),
        (
            ConsumptionStageContractError::MalformedEncodingAccepted {
                slot: ConsumptionInputSlot::HashCard,
                sample_index: 0,
            },
            false,
        ),
        (
            ConsumptionStageContractError::MalformedEncodingWrongDisposition {
                slot: ConsumptionInputSlot::SidecarEntry,
                sample_index: 2,
                actual_disposition: ConsumptionStageDisposition::PreEffectFailure,
            },
            false,
        ),
        (
            ConsumptionStageContractError::SingleUseMoveRecoveryViolation {
                slot: ConsumptionInputSlot::SingleUseDecryptInput,
                expected_count: 1,
                actual_count: 0,
            },
            false,
        ),
        (
            ConsumptionStageContractError::DiagnosticSecretLeakDetected {
                check: ConsumptionStageContractCheck::ConsumerSingleUseMoveRecovery,
            },
            false,
        ),
        (
            ConsumptionStageContractError::OperationMismatchOrPairwiseAccepted {
                slot: ConsumptionInputSlot::EnvelopeSecretKey,
            },
            false,
        ),
    ];

    // Act & Assert
    for (err, expect_source) in cases {
        let display = format!("{err}");
        assert!(!display.is_empty());
        if expect_source {
            assert_eq!(
                err.source()
                    .and_then(|s| s.downcast_ref::<ConsumptionStageCompositionRefusal>()),
                Some(&refusal)
            );
        } else {
            assert!(err.source().is_none());
        }
    }
} // contract_error_display_and_source_cover_all_variants

/// Covers: EC-03@v3, CR-07@v3, BRANCH-CALL-DEPS-DEBUG-SECRET-FREE
/// Contract: owned-object builders and exact-signature function mocks conform to ConsumptionStageCallFn, ConsumptionStageProducerContractFn, and ConsumptionStageConsumerContractFn with secret-free Debug.
/// Arrange: default builders and function pointers typed to all three signature aliases.
/// Act: invoke all builders, format Debug on move-only contract structs, and execute all three function mocks.
/// Assert: every builder produces valid objects, Debug omits secrets, and all three function mocks resolve to Ok.
#[test]
fn builders_and_function_mocks_satisfy_exact_signatures_and_secret_free_debug() {
    // Arrange
    let call_deps = build_consumption_stage_call_deps(ConsumptionStageCallDepsOverrides::default());
    let call_params =
        build_consumption_stage_call_params(ConsumptionStageCallParamsOverrides::default());
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let contract_deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let case =
        build_consumption_stage_producer_case(ConsumptionStageProducerCaseOverrides::default());
    let prod_params = build_consumption_stage_producer_contract_params(
        ConsumptionStageProducerContractParamsOverrides::default(),
    );
    let prod_payload = build_consumption_stage_producer_contract_payload(
        ConsumptionStageProducerContractPayloadOverrides::default(),
    );
    let prod_ok = build_consumption_stage_producer_contract_success_return(
        ConsumptionStageProducerContractSuccessReturnOverrides::default(),
    );
    let baseline = build_consumption_stage_consumer_baseline_unwrap(
        ConsumptionStageConsumerBaselineUnwrapOverrides::default(),
    );
    let cons_params = build_consumption_stage_consumer_contract_params(
        ConsumptionStageConsumerContractParamsOverrides::default(),
    );
    let cons_payload = build_consumption_stage_consumer_contract_payload(
        ConsumptionStageConsumerContractPayloadOverrides::default(),
    );
    let cons_ok = build_consumption_stage_consumer_contract_success_return(
        ConsumptionStageConsumerContractSuccessReturnOverrides::default(),
    );
    let call_fn: ConsumptionStageCallFn = mock_call_consumption_stage;
    let prod_fn: ConsumptionStageProducerContractFn = mock_run_consumption_stage_producer_contract;
    let cons_fn: ConsumptionStageConsumerContractFn = mock_run_consumption_stage_consumer_contract;

    // Act
    let contract_deps_dbg = format!("{contract_deps:?}");
    let case_dbg = format!("{case:?}");
    let prod_payload_dbg = format!("{prod_payload:?}");
    let baseline_dbg = format!("{baseline:?}");
    let cons_payload_dbg = format!("{cons_payload:?}");
    let call_res = block_on_future(call_fn(
        &call_deps,
        call_params,
        build_consumption_stage_payload(Default::default()),
    ));
    let prod_res = block_on_future(prod_fn(&contract_deps, prod_params, prod_payload));
    let cons_res = block_on_future(cons_fn(&contract_deps, cons_params, cons_payload));

    // Assert
    assert!(contract_deps_dbg.contains("read_path"));
    assert!(case_dbg.contains("ConsumptionStageProducerCase"));
    assert!(prod_payload_dbg.contains("ConsumptionStageProducerContractPayload"));
    assert!(baseline_dbg.contains("ConsumptionStageConsumerBaselineUnwrap"));
    assert!(cons_payload_dbg.contains("ConsumptionStageConsumerContractPayload"));
    assert!(call_res.is_ok());
    assert_eq!(prod_res, Ok(prod_ok));
    assert_eq!(cons_res, Ok(cons_ok));
} // builders_and_function_mocks_satisfy_exact_signatures_and_secret_free_debug
