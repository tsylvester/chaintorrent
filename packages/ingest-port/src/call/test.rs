//! Unit tests for closed-set ordering, check identifier spellings, secret-free `Debug`, contract error `Display` and `Error::source`, and standalone function mocks in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::acceptance::IngestCompositionRefusal;
use crate::declaration::{
    IngestAttestationSchemePolicy, IngestDeclarationError, IngestIdentifier, IngestOperationKind,
    IngestOutputSlot, IngestStagePlanParamsOverrides, build_ingest_stage_plan_params,
};
use crate::error::{
    IngestBoundarySlot, IngestDisposition, RecoverableRefusalIngestErrorParamsOverrides,
    build_recoverable_refusal_ingest_error,
};
use crate::port::{
    IngestInputFormDescriptor, IngestOutputFormDescriptor, IngestPortParams,
    IngestPortValidationError,
};

use super::interface::{
    CallIngestFn, IngestCallDeps, IngestCallParams, IngestConsumerContractCheck,
    IngestConsumerContractDeps, IngestConsumerContractError, IngestConsumerContractSuccess,
    IngestProducerContractCheck, IngestProducerContractDeps, IngestProducerContractError,
    IngestProducerContractSuccess, IngestRegisteredMember, RunIngestConsumerContractFn,
    RunIngestProducerContractFn,
};
use super::mock::{
    IngestCallDepsOverrides, IngestCallParamsOverrides, IngestCallPayloadOverrides,
    IngestConsumerContractDepsOverrides, IngestConsumerContractParamsOverrides,
    IngestConsumerContractPayloadOverrides, IngestConsumerContractSuccessOverrides,
    IngestProducerContractDepsOverrides, IngestProducerContractParamsOverrides,
    IngestProducerContractPayloadOverrides, IngestProducerContractSuccessOverrides,
    IngestRegisteredMemberOverrides, build_ingest_call_deps, build_ingest_call_params,
    build_ingest_call_payload, build_ingest_consumer_contract_deps,
    build_ingest_consumer_contract_params, build_ingest_consumer_contract_payload,
    build_ingest_consumer_contract_success, build_ingest_producer_contract_deps,
    build_ingest_producer_contract_params, build_ingest_producer_contract_payload,
    build_ingest_producer_contract_success, build_ingest_registered_member, mock_call_ingest,
    mock_run_ingest_consumer_contract, mock_run_ingest_producer_contract,
};
use super::test_harness::{TestIngestPort, assert_send_sync_static, poll_send_future};

/// Covers: FF-01@v2, PC-02@v2, LC08@v2, S30@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: IngestProducerContractCheck::ALL and IngestConsumerContractCheck::ALL are strictly ascending and match BTreeSet iteration order, and derived Ord on IngestCallParams, IngestProducerContractSuccess, and IngestConsumerContractSuccess is total and deterministic.
/// Arrange: ALL arrays for both check enums and distinct field variations of IngestCallParams, IngestProducerContractSuccess, and IngestConsumerContractSuccess.
/// Act: compare adjacent pairs, insert into BTreeSet, and collect sorted vectors.
/// Assert: adjacent pairs satisfy a < b, BTreeSet iteration matches ALL identically, and record orderings follow declared field order.
#[test]
fn closed_set_and_record_order_matches_declaration() {
    // Arrange
    let producer_all = IngestProducerContractCheck::ALL;
    let consumer_all = IngestConsumerContractCheck::ALL;
    let params_fetch = build_ingest_call_params(IngestCallParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                operation_kind: Some(IngestOperationKind::FetchUpstreamTarball),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let params_attest = build_ingest_call_params(IngestCallParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let params_escrow = build_ingest_call_params(IngestCallParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                operation_kind: Some(IngestOperationKind::BindEscrowProvenance),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let prod_s1 = build_ingest_producer_contract_success(IngestProducerContractSuccessOverrides {
        cases_verified: Some(1),
        ..Default::default()
    });
    let prod_s2 = build_ingest_producer_contract_success(IngestProducerContractSuccessOverrides {
        cases_verified: Some(2),
        ..Default::default()
    });
    let cons_s1 = build_ingest_consumer_contract_success(IngestConsumerContractSuccessOverrides {
        accepted_cases_verified: Some(1),
        refusal_cases_verified: Some(2),
        ..Default::default()
    });
    let cons_s2 = build_ingest_consumer_contract_success(IngestConsumerContractSuccessOverrides {
        accepted_cases_verified: Some(2),
        refusal_cases_verified: Some(1),
        ..Default::default()
    });

    // Act
    let producer_sorted: Vec<_> = producer_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let consumer_sorted: Vec<_> = consumer_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let params_sorted: Vec<IngestCallParams> =
        BTreeSet::from([params_escrow, params_fetch, params_attest])
            .into_iter()
            .collect();
    let prod_sorted: Vec<IngestProducerContractSuccess> =
        BTreeSet::from([prod_s2.clone(), prod_s1.clone()])
            .into_iter()
            .collect();
    let cons_sorted: Vec<IngestConsumerContractSuccess> =
        BTreeSet::from([cons_s2.clone(), cons_s1.clone()])
            .into_iter()
            .collect();

    // Assert
    assert!(producer_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(consumer_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(producer_sorted, producer_all);
    assert_eq!(consumer_sorted, consumer_all);
    assert_eq!(
        params_sorted,
        vec![params_fetch, params_attest, params_escrow]
    );
    assert_eq!(prod_sorted, vec![prod_s1, prod_s2]);
    assert_eq!(cons_sorted, vec![cons_s1, cons_s2]);
} // closed_set_and_record_order_matches_declaration

/// Covers: FF-01@v2, PC-02@v2, LC08@v2, S30@v2, BRANCH-CHECK-IDENTIFIER-SPELLING-AND-DEPS-DEBUG
/// Contract: Check identifiers expose distinct canonical snake-case names and deps structs implement secret-free Debug and Send + Sync + 'static without requiring IIngestPort: Debug.
/// Arrange: ALL check variants and built IngestRegisteredMember, IngestCallDeps, IngestProducerContractDeps, and IngestConsumerContractDeps over a non-Debug IIngestPort.
/// Act: collect .name() spellings, format every deps struct via Debug, and check Send + Sync + 'static bounds.
/// Assert: names match canonical snake-case spellings with zero duplicates and Debug output renders identifier and declaration metadata cleanly.
#[test]
fn check_identifier_spellings_and_deps_debug_are_canonical() {
    // Arrange
    assert_send_sync_static::<IngestRegisteredMember>();
    assert_send_sync_static::<IngestCallDeps>();
    assert_send_sync_static::<IngestProducerContractDeps>();
    assert_send_sync_static::<IngestConsumerContractDeps>();
    assert_send_sync_static::<IngestProducerContractError>();
    assert_send_sync_static::<IngestConsumerContractError>();

    let port: Arc<dyn crate::port::IIngestPort> = Arc::new(TestIngestPort::default_conformant());
    let registered = build_ingest_registered_member(
        Arc::clone(&port),
        IngestRegisteredMemberOverrides::default(),
    );
    let call_deps = build_ingest_call_deps(
        BTreeMap::from([(IngestIdentifier::Npm, registered.clone())]),
        IngestCallDepsOverrides::default(),
    );
    let producer_deps = build_ingest_producer_contract_deps(
        Arc::clone(&port),
        IngestProducerContractDepsOverrides::default(),
    );
    let consumer_deps =
        build_ingest_consumer_contract_deps(port, IngestConsumerContractDepsOverrides::default());

    // Act
    let producer_names = IngestProducerContractCheck::ALL.map(IngestProducerContractCheck::name);
    let consumer_names = IngestConsumerContractCheck::ALL.map(IngestConsumerContractCheck::name);
    let unique_producer: BTreeSet<_> = producer_names.into_iter().collect();
    let unique_consumer: BTreeSet<_> = consumer_names.into_iter().collect();
    let reg_debug = format!("{registered:?}");
    let deps_debug = format!("{call_deps:?}");
    let prod_debug = format!("{producer_deps:?}");
    let cons_debug = format!("{consumer_deps:?}");

    // Assert
    assert_eq!(
        producer_names,
        [
            "pre_run_composition_admission",
            "member_invocation_success",
            "emitted_form_alignment",
            "output_receipt_conformance",
        ]
    );
    assert_eq!(
        consumer_names,
        [
            "regression_fixture_replay",
            "accepted_forms_and_declared_bounds",
            "unaccepted_descriptor_variant",
            "outside_declared_bound",
            "malformed_encoding_value_disposition",
        ]
    );
    assert_eq!(
        unique_producer.len(),
        IngestProducerContractCheck::ALL.len()
    );
    assert_eq!(
        unique_consumer.len(),
        IngestConsumerContractCheck::ALL.len()
    );
    assert!(reg_debug.contains("IngestRegisteredMember"));
    assert!(reg_debug.contains(IngestIdentifier::Npm.name()));
    assert!(deps_debug.contains("IngestCallDeps"));
    assert!(deps_debug.contains(IngestIdentifier::Npm.name()));
    assert!(prod_debug.contains("IngestProducerContractDeps"));
    assert!(cons_debug.contains("IngestConsumerContractDeps"));
} // check_identifier_spellings_and_deps_debug_are_canonical

/// Covers: FF-01@v2, PC-02@v2, LC08@v2, S30@v2, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: Every variant of IngestProducerContractError and IngestConsumerContractError formats canonical secret-free Display text and exposes Some(inner) or None from std::error::Error::source.
/// Arrange: all 7 IngestProducerContractError variants and all 8 IngestConsumerContractError variants.
/// Act: render each via Display and inspect Error::source().is_some().
/// Assert: every rendered string contains its canonical identifier spellings and every Error::source() matches the wrapped-vs-local variant contract.
#[test]
fn contract_errors_format_canonical_display_and_source() {
    // Arrange
    let default_port_params = IngestPortParams {
        plan_params: build_ingest_stage_plan_params(IngestStagePlanParamsOverrides::default()),
    };
    let expected_in_form: IngestInputFormDescriptor = default_port_params.expected_input_form();
    let expected_out_form: IngestOutputFormDescriptor = default_port_params.expected_output_form();

    let producer_cases: Vec<(IngestProducerContractError, &str, bool)> = vec![
        (
            IngestProducerContractError::EmptyCorpusCoverage {
                missing_operation: IngestOperationKind::FetchUpstreamTarball,
                missing_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
            },
            IngestOperationKind::FetchUpstreamTarball.name(),
            false,
        ),
        (
            IngestProducerContractError::DeclarationComposition(
                IngestCompositionRefusal::UnsupportedAttestationSchemePolicy {
                    requested_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
                },
            ),
            IngestAttestationSchemePolicy::EcdsaP256OrP384.name(),
            true,
        ),
        (
            IngestProducerContractError::CorpusEncoding(
                IngestDeclarationError::MalformedCanonicalFrame,
            ),
            "corpus",
            true,
        ),
        (
            IngestProducerContractError::MemberReturnedFailure {
                check: IngestProducerContractCheck::MemberInvocationSuccess,
                operation_kind: IngestOperationKind::VerifyReleaseAttestation,
                error: Box::new(build_recoverable_refusal_ingest_error(
                    RecoverableRefusalIngestErrorParamsOverrides::default(),
                )),
            },
            IngestProducerContractCheck::MemberInvocationSuccess.name(),
            true,
        ),
        (
            IngestProducerContractError::EmittedFormMismatch {
                expected_form: expected_out_form,
                actual_form: expected_out_form,
                validation_error: IngestPortValidationError::ReceiptFormMismatch {
                    slot: IngestBoundarySlot::Output(IngestOutputSlot::VerifiedUpstreamTarball),
                },
            },
            IngestOutputSlot::VerifiedUpstreamTarball.name(),
            true,
        ),
        (
            IngestProducerContractError::OutputDecodeFailed {
                expected_form: expected_out_form,
                error: IngestDeclarationError::EmptyProductEncoding,
            },
            IngestOutputSlot::VerifiedUpstreamTarball.name(),
            true,
        ),
        (
            IngestProducerContractError::OutputRelationViolated {
                operation_kind: IngestOperationKind::BindEscrowProvenance,
                expected_output_slot: IngestOutputSlot::EscrowProvenanceRecord,
            },
            IngestOutputSlot::EscrowProvenanceRecord.name(),
            false,
        ),
    ];

    let consumer_cases: Vec<(IngestConsumerContractError, &str, bool)> = vec![
        (
            IngestConsumerContractError::EmptyCorpusCoverage {
                missing_operation: IngestOperationKind::BindEscrowProvenance,
                missing_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
            },
            IngestAttestationSchemePolicy::EcdsaP256OrP384.name(),
            false,
        ),
        (
            IngestConsumerContractError::CorpusEncoding(
                IngestDeclarationError::ZeroObservationTimestamp,
            ),
            "corpus",
            true,
        ),
        (
            IngestConsumerContractError::AcceptedCaseRejected {
                check: IngestConsumerContractCheck::AcceptedFormsAndDeclaredBounds,
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                error: Box::new(build_recoverable_refusal_ingest_error(
                    RecoverableRefusalIngestErrorParamsOverrides::default(),
                )),
            },
            IngestConsumerContractCheck::AcceptedFormsAndDeclaredBounds.name(),
            true,
        ),
        (
            IngestConsumerContractError::UnacceptedDescriptorAdmitted {
                operation_kind: IngestOperationKind::VerifyReleaseAttestation,
                presented_form: expected_in_form,
            },
            IngestOperationKind::VerifyReleaseAttestation.name(),
            false,
        ),
        (
            IngestConsumerContractError::DisallowedScopeAdmitted {
                scope_kind: IdempotencyScopeKind::SagaRun,
            },
            IdempotencyScopeKind::SagaRun.name(),
            false,
        ),
        (
            IngestConsumerContractError::OutOfBoundsPlanAdmitted {
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
            },
            IngestOperationKind::FetchUpstreamTarball.name(),
            false,
        ),
        (
            IngestConsumerContractError::MalformedInputAdmitted {
                check: IngestConsumerContractCheck::RegressionFixtureReplay,
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                accepted_form: expected_in_form,
            },
            IngestConsumerContractCheck::RegressionFixtureReplay.name(),
            false,
        ),
        (
            IngestConsumerContractError::WrongMalformedDisposition {
                check: IngestConsumerContractCheck::MalformedEncodingValueDisposition,
                operation_kind: IngestOperationKind::BindEscrowProvenance,
                actual_disposition: IngestDisposition::PreEffectFailure,
                error: Box::new(build_recoverable_refusal_ingest_error(
                    RecoverableRefusalIngestErrorParamsOverrides::default(),
                )),
            },
            IngestDisposition::PreEffectFailure.name(),
            true,
        ),
    ];

    // Act
    let rendered_producer: Vec<(String, &str, bool, bool)> = producer_cases
        .into_iter()
        .map(|(err, expected_substr, expected_has_source)| {
            let rendered = format!("{err}");
            let actual_has_source = err.source().is_some();
            (
                rendered,
                expected_substr,
                actual_has_source,
                expected_has_source,
            )
        })
        .collect();
    let rendered_consumer: Vec<(String, &str, bool, bool)> = consumer_cases
        .into_iter()
        .map(|(err, expected_substr, expected_has_source)| {
            let rendered = format!("{err}");
            let actual_has_source = err.source().is_some();
            (
                rendered,
                expected_substr,
                actual_has_source,
                expected_has_source,
            )
        })
        .collect();

    // Assert
    for (rendered, expected_substr, actual_has_source, expected_has_source) in rendered_producer {
        assert!(
            rendered.to_ascii_lowercase().contains(expected_substr),
            "expected '{rendered}' to contain '{expected_substr}'"
        );
        assert_eq!(actual_has_source, expected_has_source);
    }
    for (rendered, expected_substr, actual_has_source, expected_has_source) in rendered_consumer {
        assert!(
            rendered.to_ascii_lowercase().contains(expected_substr),
            "expected '{rendered}' to contain '{expected_substr}'"
        );
        assert_eq!(actual_has_source, expected_has_source);
    }
} // contract_errors_format_canonical_display_and_source

/// Covers: FF-01@v2, PC-02@v2, LC08@v2, S30@v2
/// Contract: mock_call_ingest, mock_run_ingest_producer_contract, and mock_run_ingest_consumer_contract conform to their Fn aliases with zero extra parameters and return aligned outputs.
/// Arrange: function pointers bound to CallIngestFn, RunIngestProducerContractFn, and RunIngestConsumerContractFn plus built deps, params, and payloads across all three operation kinds.
/// Act: poll each standalone function mock to completion.
/// Assert: mock_call_ingest returns Ok(output) matching params.plan_params's expected output form for every operation kind, and contract runner mocks return Ok summaries covering all checks.
#[test]
fn standalone_function_mocks_satisfy_fn_aliases_and_align_outputs() -> Result<(), String> {
    // Arrange
    let call_fn: CallIngestFn = mock_call_ingest;
    let prod_fn: RunIngestProducerContractFn = mock_run_ingest_producer_contract;
    let cons_fn: RunIngestConsumerContractFn = mock_run_ingest_consumer_contract;
    let port: Arc<dyn crate::port::IIngestPort> = Arc::new(TestIngestPort::default_conformant());
    let call_deps = build_ingest_call_deps(BTreeMap::new(), IngestCallDepsOverrides::default());
    let prod_deps = build_ingest_producer_contract_deps(
        Arc::clone(&port),
        IngestProducerContractDepsOverrides::default(),
    );
    let cons_deps =
        build_ingest_consumer_contract_deps(port, IngestConsumerContractDepsOverrides::default());
    let call_inputs: Vec<(IngestCallParams, IngestOutputFormDescriptor)> = IngestOperationKind::ALL
        .into_iter()
        .map(|op| {
            let params = build_ingest_call_params(IngestCallParamsOverrides {
                plan_params: Some(build_ingest_stage_plan_params(
                    IngestStagePlanParamsOverrides {
                        operation_kind: Some(op),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            });
            let expected_form = IngestPortParams {
                plan_params: params.plan_params,
            }
            .expected_output_form();
            (params, expected_form)
        })
        .collect();

    // Act
    let mut actual_forms = Vec::with_capacity(call_inputs.len());
    let mut expected_forms = Vec::with_capacity(call_inputs.len());
    for (params, expected_form) in call_inputs {
        let output = poll_send_future(call_fn(
            &call_deps,
            params,
            build_ingest_call_payload(IngestCallPayloadOverrides::default()),
        ))?
        .map_err(|e| format!("{e}"))?;
        actual_forms.push(output.form_descriptor());
        expected_forms.push(expected_form);
    }
    let prod_res = poll_send_future(prod_fn(
        &prod_deps,
        build_ingest_producer_contract_params(IngestProducerContractParamsOverrides::default()),
        build_ingest_producer_contract_payload(IngestProducerContractPayloadOverrides::default()),
    ))?
    .map_err(|e| format!("{e}"))?;
    let cons_res = poll_send_future(cons_fn(
        &cons_deps,
        build_ingest_consumer_contract_params(IngestConsumerContractParamsOverrides::default()),
        build_ingest_consumer_contract_payload(IngestConsumerContractPayloadOverrides::default()),
    ))?
    .map_err(|e| format!("{e}"))?;

    // Assert
    assert_eq!(actual_forms, expected_forms);
    assert_eq!(
        prod_res.verified_checks,
        IngestProducerContractCheck::ALL.into_iter().collect()
    );
    assert_eq!(
        cons_res.verified_checks,
        IngestConsumerContractCheck::ALL.into_iter().collect()
    );
    Ok(())
} // standalone_function_mocks_satisfy_fn_aliases_and_align_outputs
