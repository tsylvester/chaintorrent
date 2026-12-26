//! Unit tests for `PublishStageConsumerContractCaseKind` ordering/spelling, contract-error `Display`/`Error::source`, secret-free `Debug` redaction, `Send + Sync` thread safety, and `mock.rs` builders/mocks in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, build_secret_wrapper};

use crate::acceptance::PublishStageCompositionRefusal;
use crate::declaration::{
    PublishStageIdentifier, PublishStageInputSlotRole, PublishStageOperationKind,
    PublishStageOutputSlotRole,
};
use crate::error::{
    PublishStageDisposition, PublishStageRefusalDetail, PublishStageSingleUseInputForm,
};
use crate::port::{
    DerivePublisherKeysInputOverrides, PublishInvocationEnvelope, PublishStageInput,
    PublishStagePayloadOverrides, build_derive_publisher_keys_input, build_publish_stage_payload,
};

use super::test_harness::{AlignedSuccessPort, poll_ready};
use super::{
    CallPublishStageFn, PublishStageCallDeps, PublishStageCallDepsOverrides,
    PublishStageConsumerContractCaseKind, PublishStageConsumerContractDeps,
    PublishStageConsumerContractErrorReturn, PublishStageConsumerContractParams,
    PublishStageConsumerContractPayload, PublishStageConsumerRefusalCase,
    PublishStageMemberBinding, PublishStageProducerContractCase, PublishStageProducerContractDeps,
    PublishStageProducerContractErrorReturn, PublishStageProducerContractParams,
    PublishStageProducerContractPayload, RunPublishStageConsumerContractFn,
    RunPublishStageProducerContractFn, build_publish_stage_call_deps,
    build_publish_stage_call_params, build_publish_stage_consumer_contract_deps,
    build_publish_stage_consumer_contract_params, build_publish_stage_consumer_contract_payload,
    build_publish_stage_consumer_contract_success_return,
    build_publish_stage_consumer_refusal_case, build_publish_stage_member_binding,
    build_publish_stage_producer_contract_case, build_publish_stage_producer_contract_deps,
    build_publish_stage_producer_contract_params, build_publish_stage_producer_contract_payload,
    build_publish_stage_producer_contract_success_return, call_publish_stage,
    mock_call_publish_stage, mock_run_publish_stage_consumer_contract,
    mock_run_publish_stage_producer_contract, run_publish_stage_consumer_contract,
    run_publish_stage_producer_contract,
};

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-CONTRACT-CASE-KIND-ORDER-AND-SPELLING
/// Contract: PublishStageConsumerContractCaseKind::ALL is strictly ascending under derived Ord, matches BTreeSet iteration order, and projects every variant onto its distinct canonical lowercase snake-case name.
/// Arrange: the closed PublishStageConsumerContractCaseKind::ALL array.
/// Act: compare adjacent pairs, collect into a BTreeSet, and project name() across all five variants.
/// Assert: adjacent pairs strictly increase, BTreeSet iteration matches ALL, and all five names match exact canonical spellings with zero duplicates.
#[test]
fn consumer_contract_case_kind_all_order_and_canonical_spellings_match() {
    // Arrange
    let all = PublishStageConsumerContractCaseKind::ALL;

    // Act
    let adjacent_strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
    let ordered: Vec<PublishStageConsumerContractCaseKind> = all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let names: Vec<&'static str> = all
        .into_iter()
        .map(PublishStageConsumerContractCaseKind::name)
        .collect();
    let unique_names: BTreeSet<&'static str> = names.iter().copied().collect();

    // Assert
    assert!(adjacent_strictly_ascending);
    assert_eq!(ordered.as_slice(), &all);
    assert_eq!(
        names,
        vec![
            "accepted_form",
            "unaccepted_form",
            "at_declared_bound",
            "outside_declared_bound",
            "malformed_encoding",
        ]
    );
    assert_eq!(unique_names.len(), all.len());
} // consumer_contract_case_kind_all_order_and_canonical_spellings_match

/// Covers: PC-01@v3, PC-02@v3, PC-03@v3, CR-05@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: every PublishStageProducerContractErrorReturn and PublishStageConsumerContractErrorReturn variant formats secret-free Display text and exposes Error::source solely on CaseAdmissionRefused.
/// Arrange: all 6 producer contract error variants and all 8 consumer contract error variants.
/// Act: format Display and inspect std::error::Error::source across every variant.
/// Assert: every Display string is non-empty and cites its diagnostic discriminant; CaseAdmissionRefused downcasts its PublishStageCompositionRefusal source; all other variants return None from Error::source.
#[test]
fn contract_errors_format_secret_free_display_and_chain_only_admission_source() {
    // Arrange
    let admission_refusal = PublishStageCompositionRefusal::OperationNotAccepted {
        operation: PublishStageOperationKind::PublishDeployment,
    };
    let producer_errors = [
        PublishStageProducerContractErrorReturn::EmptyCaseList,
        PublishStageProducerContractErrorReturn::MemberNotRegistered {
            identifier: PublishStageIdentifier::ExplicitPublisher,
        },
        PublishStageProducerContractErrorReturn::CaseAdmissionRefused {
            case_index: 1,
            refusal: admission_refusal.clone(),
        },
        PublishStageProducerContractErrorReturn::InvocationFailed {
            case_index: 2,
            operation: PublishStageOperationKind::PublishDeployment,
            disposition: PublishStageDisposition::PreEffectFailure,
            refusal_detail: Some(PublishStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::ContentTerms,
            }),
            has_member_source: false,
        },
        PublishStageProducerContractErrorReturn::OutputOperationMismatch {
            case_index: 3,
            expected_operation: PublishStageOperationKind::PublishDeployment,
            actual_operation: PublishStageOperationKind::DerivePublisherKeys,
        },
        PublishStageProducerContractErrorReturn::OutputReceiptConformanceFailed {
            case_index: 4,
            slot: PublishStageOutputSlotRole::DeploymentHashCard,
            detail: String::from("hash card schema mismatch"),
        },
    ];
    let sample_form = PublishStageSingleUseInputForm::DeploymentAllocation(
        protocol_products::deployment_identity::DeploymentIdFormDescriptor::CanonicalBytes64,
    );
    let consumer_errors = [
        PublishStageConsumerContractErrorReturn::EmptyCaseSection {
            section: PublishStageConsumerContractCaseKind::MalformedEncoding,
        },
        PublishStageConsumerContractErrorReturn::MemberNotRegistered {
            identifier: PublishStageIdentifier::ExplicitPublisher,
        },
        PublishStageConsumerContractErrorReturn::AcceptedCaseFailed {
            section: PublishStageConsumerContractCaseKind::AcceptedForm,
            case_index: 0,
            operation: PublishStageOperationKind::DerivePublisherKeys,
            disposition: PublishStageDisposition::ValueRefusal,
            refusal_detail: None,
            has_member_source: true,
        },
        PublishStageConsumerContractErrorReturn::AcceptedCaseOutputOperationMismatch {
            section: PublishStageConsumerContractCaseKind::AtDeclaredBound,
            case_index: 1,
            expected_operation: PublishStageOperationKind::SetDynamicPricingAndMint,
            actual_operation: PublishStageOperationKind::PublishDeployment,
        },
        PublishStageConsumerContractErrorReturn::ExpectedRefusalSucceeded {
            section: PublishStageConsumerContractCaseKind::UnacceptedForm,
            case_index: 2,
            actual_operation: PublishStageOperationKind::PublishDeployment,
        },
        PublishStageConsumerContractErrorReturn::UnexpectedRefusalDisposition {
            section: PublishStageConsumerContractCaseKind::OutsideDeclaredBound,
            case_index: 3,
            actual_disposition: PublishStageDisposition::AmbiguousInFlightFailure,
        },
        PublishStageConsumerContractErrorReturn::UnconsumedSingleUseFormsMismatch {
            section: PublishStageConsumerContractCaseKind::MalformedEncoding,
            case_index: 4,
            expected_forms: vec![sample_form],
            actual_forms: Vec::new(),
        },
        PublishStageConsumerContractErrorReturn::UnconsumedSingleUseContentMismatch {
            section: PublishStageConsumerContractCaseKind::MalformedEncoding,
            case_index: 5,
            slot_index: 0,
            expected_form: sample_form,
        },
    ];

    // Act
    let producer_rendered: Vec<(String, bool)> = producer_errors
        .iter()
        .map(|err| (format!("{err}"), err.source().is_some()))
        .collect();
    let chained_refusal = producer_errors[2]
        .source()
        .and_then(|src| src.downcast_ref::<PublishStageCompositionRefusal>())
        .cloned();
    let consumer_rendered: Vec<(String, bool)> = consumer_errors
        .iter()
        .map(|err| (format!("{err}"), err.source().is_some()))
        .collect();

    // Assert
    assert!(producer_rendered.iter().all(|(text, _)| !text.is_empty()));
    assert_eq!(
        producer_rendered
            .iter()
            .map(|(_, has_src)| *has_src)
            .collect::<Vec<_>>(),
        vec![false, false, true, false, false, false]
    );
    assert_eq!(chained_refusal, Some(admission_refusal));
    assert!(producer_rendered[1].0.contains("explicit_publisher"));
    assert!(producer_rendered[4].0.contains("publish_deployment"));
    assert!(producer_rendered[5].0.contains("deployment_hash_card"));
    assert!(
        consumer_rendered
            .iter()
            .all(|(text, has_src)| !text.is_empty() && !*has_src)
    );
    assert!(consumer_rendered[0].0.contains("malformed_encoding"));
    assert!(
        consumer_rendered[5]
            .0
            .contains("ambiguous_in_flight_failure")
    );
} // contract_errors_format_secret_free_display_and_chain_only_admission_source

/// Covers: CR-05@v3, PC-01@v3, PC-02@v3, PC-03@v3, LC-03@v3, LI-01@v3, FF-09@v3, R10@v3
/// Contract: Debug formatting across binding, call deps, and contract case/payload types emits only metadata and form descriptors without leaking secret bytes, types satisfy Send + Sync bounds, and production-typed function mocks satisfy their aliases.
/// Arrange: a secret-bearing DerivePublisherKeys payload with an ASCII canary, registered deps, and default builders.
/// Act: format Debug across all metadata-only types, verify function pointer assignments, and invoke all three standalone function mocks.
/// Assert: Debug strings omit the secret canary while naming member identifiers and `<dyn IPublishStagePort>`; all function mocks resolve to Ok with expected defaults.
#[test]
fn debug_redaction_thread_safety_and_function_mocks_hold() {
    // Arrange
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PublishStageMemberBinding>();
    assert_send_sync::<PublishStageCallDeps>();
    assert_send_sync::<PublishStageProducerContractCase>();
    assert_send_sync::<PublishStageProducerContractPayload>();
    assert_send_sync::<PublishStageProducerContractErrorReturn>();
    assert_send_sync::<PublishStageConsumerRefusalCase>();
    assert_send_sync::<PublishStageConsumerContractPayload>();
    assert_send_sync::<PublishStageConsumerContractErrorReturn>();

    let call_fn: CallPublishStageFn = call_publish_stage;
    let mock_call_fn: CallPublishStageFn = mock_call_publish_stage;
    let prod_fn: RunPublishStageProducerContractFn = run_publish_stage_producer_contract;
    let mock_prod_fn: RunPublishStageProducerContractFn = mock_run_publish_stage_producer_contract;
    let cons_fn: RunPublishStageConsumerContractFn = run_publish_stage_consumer_contract;
    let mock_cons_fn: RunPublishStageConsumerContractFn = mock_run_publish_stage_consumer_contract;
    let _ = (call_fn, prod_fn, cons_fn);

    let canary = *b"CALL_SECRET_CANARY_MUST_NOT_LEAKCALL_SECRET_CANARY_MUST_NOT_LEAK";
    let seed = build_secret_wrapper(
        boundary_wrappers::secret_wrapper::SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: canary.len(),
            }),
            secret_bytes: Some(canary.to_vec()),
        },
    );
    let secret_payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::Fresh(
            PublishStageInput::DerivePublisherKeys(Box::new(build_derive_publisher_keys_input(
                DerivePublisherKeysInputOverrides {
                    publisher_derivation_seed: Some(seed),
                    ..Default::default()
                },
            ))),
        )),
        ..Default::default()
    });
    let binding =
        build_publish_stage_member_binding(Box::new(AlignedSuccessPort::new()), Default::default());
    let binding_dbg = format!("{binding:?}");
    let deps = build_publish_stage_call_deps(PublishStageCallDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_member_binding(
                Box::new(AlignedSuccessPort::new()),
                Default::default(),
            ),
        )])),
        ..Default::default()
    });
    let deps_dbg = format!("{deps:?}");
    let prod_deps: PublishStageProducerContractDeps<'_> =
        build_publish_stage_producer_contract_deps(&deps, Default::default());
    let cons_deps: PublishStageConsumerContractDeps<'_> =
        build_publish_stage_consumer_contract_deps(&deps, Default::default());
    let case_with_secret = build_publish_stage_producer_contract_case(
        super::PublishStageProducerContractCaseOverrides {
            payload: Some(secret_payload),
            ..Default::default()
        },
    );
    let case_dbg = format!("{case_with_secret:?}");
    let refusal_case = build_publish_stage_consumer_refusal_case(Default::default());
    let refusal_dbg = format!("{refusal_case:?}");
    let prod_payload = build_publish_stage_producer_contract_payload(Default::default());
    let cons_payload = build_publish_stage_consumer_contract_payload(Default::default());

    // Act
    let call_res = poll_ready(mock_call_fn(
        &build_publish_stage_call_deps(Default::default()),
        build_publish_stage_call_params(Default::default()),
        build_publish_stage_payload(Default::default()),
    ));
    let prod_res = poll_ready(mock_prod_fn(
        &prod_deps,
        build_publish_stage_producer_contract_params(Default::default()),
        prod_payload,
    ));
    let cons_res = poll_ready(mock_cons_fn(
        &cons_deps,
        build_publish_stage_consumer_contract_params(Default::default()),
        cons_payload,
    ));
    let prod_deps_dbg = format!("{prod_deps:?}");
    let cons_deps_dbg = format!("{cons_deps:?}");
    let prod_params_default: PublishStageProducerContractParams =
        build_publish_stage_producer_contract_params(Default::default());
    let cons_params_default: PublishStageConsumerContractParams =
        build_publish_stage_consumer_contract_params(Default::default());

    // Assert
    assert!(binding_dbg.contains("ExplicitPublisher"));
    assert!(binding_dbg.contains("<dyn IPublishStagePort>"));
    assert!(deps_dbg.contains("ExplicitPublisher"));
    assert!(prod_deps_dbg.contains("<CallPublishStageFn>"));
    assert!(cons_deps_dbg.contains("<CallPublishStageFn>"));
    assert!(!case_dbg.contains("CALL_SECRET_CANARY_MUST_NOT_LEAK"));
    assert!(!refusal_dbg.contains("CALL_SECRET_CANARY_MUST_NOT_LEAK"));
    assert_eq!(
        prod_params_default.identifier,
        PublishStageIdentifier::ExplicitPublisher
    );
    assert_eq!(
        cons_params_default.identifier,
        PublishStageIdentifier::ExplicitPublisher
    );
    assert_eq!(
        call_res
            .expect("mock_call_publish_stage returns Ok")
            .operation(),
        PublishStageOperationKind::PublishDeployment
    );
    assert_eq!(
        prod_res,
        Ok(build_publish_stage_producer_contract_success_return(
            Default::default()
        ))
    );
    assert_eq!(
        cons_res,
        Ok(build_publish_stage_consumer_contract_success_return(
            Default::default()
        ))
    );
} // debug_redaction_thread_safety_and_function_mocks_hold
