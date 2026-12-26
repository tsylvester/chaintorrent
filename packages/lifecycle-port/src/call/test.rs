//! Unit tests for `Debug` redaction, contract check ordering and diagnostics, and `test-support` builders/mocks (`SI-06`, `IC-03`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use crate::declaration::{LifecycleDeclarationError, LifecycleHostPlatform, LifecycleIdentifier};
use crate::error::{LifecycleDisposition, LifecycleReceiptSlot, LifecycleRefusalKind};
use crate::port::{
    ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePayloadOverrides,
    LifecyclePortParams, build_lifecycle_payload,
};

use super::test_harness::{poll_ready, pre_custody_refusal};
use super::{
    DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM, LifecycleCallDeps, LifecycleCallDepsOverrides,
    LifecycleCallFn, LifecycleCallParamsOverrides, LifecycleConsumerContractFn,
    LifecycleConsumerContractParamsOverrides, LifecycleConsumerContractPayloadOverrides,
    LifecycleConsumerContractSuccessReturnOverrides, LifecycleContractCheck,
    LifecycleContractError, LifecycleContractRegressionCaseOverrides, LifecycleProducerContractFn,
    LifecycleProducerContractParamsOverrides, LifecycleProducerContractPayloadOverrides,
    LifecycleProducerContractSuccessReturnOverrides, LifecycleRegisteredMember,
    LifecycleRegisteredMemberOverrides, MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
    build_lifecycle_call_deps, build_lifecycle_call_params,
    build_lifecycle_consumer_contract_params, build_lifecycle_consumer_contract_payload,
    build_lifecycle_consumer_contract_success_return, build_lifecycle_contract_regression_case,
    build_lifecycle_producer_contract_params, build_lifecycle_producer_contract_payload,
    build_lifecycle_producer_contract_success_return, build_lifecycle_registered_member,
    mock_call_lifecycle, mock_run_lifecycle_consumer_contract,
    mock_run_lifecycle_producer_contract,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-REGISTERED-MEMBER-DEBUG-METADATA-ONLY
/// Contract: LifecycleRegisteredMember and LifecycleCallDeps are Send + Sync + 'static and format via Debug with registration identifier and declaration metadata alone without requiring Debug on dyn ILifecyclePort or exposing secret state.
/// Arrange: an opaque non-Debug ILifecyclePort implementer carrying a secret marker string, wrapped inside LifecycleRegisteredMember and LifecycleCallDeps.
/// Act: format both LifecycleRegisteredMember and LifecycleCallDeps using Debug formatting.
/// Assert: both types satisfy Send + Sync + 'static, Debug output names LifecycleRegisteredMember, Systemd, and declaration metadata, and Debug output omits the opaque adapter secret marker.
#[test]
fn registered_member_and_deps_debug_format_metadata_only_without_adapter_state() {
    struct OpaqueSecretPort {
        _hidden_token: &'static str,
    }
    impl ILifecyclePort for OpaqueSecretPort {
        fn invoke<'a>(
            &'a self,
            _params: LifecyclePortParams,
            _payload: LifecyclePayload,
        ) -> LifecycleCallFuture<'a> {
            Box::pin(std::future::ready(Err(pre_custody_refusal(
                LifecycleReceiptSlot::Command,
                None,
            ))))
        }
    }

    // Arrange
    let member = build_lifecycle_registered_member(
        Box::new(OpaqueSecretPort {
            _hidden_token: "TOP_SECRET_ADAPTER_STATE_MARKER",
        }),
        LifecycleRegisteredMemberOverrides::default(),
    );
    let mut members = BTreeMap::new();
    let _ = members.insert(
        LifecycleIdentifier::Systemd,
        build_lifecycle_registered_member(
            Box::new(OpaqueSecretPort {
                _hidden_token: "TOP_SECRET_ADAPTER_STATE_MARKER",
            }),
            LifecycleRegisteredMemberOverrides::default(),
        ),
    );
    let deps = build_lifecycle_call_deps(LifecycleCallDepsOverrides {
        members: Some(members),
    });

    // Act
    let member_debug = format!("{member:?}");
    let deps_debug = format!("{deps:?}");

    // Assert
    assert_send_sync_static::<LifecycleRegisteredMember>();
    assert_send_sync_static::<LifecycleCallDeps>();
    assert!(member_debug.contains("LifecycleRegisteredMember"));
    assert!(member_debug.contains("identifier: Systemd"));
    assert!(member_debug.contains("declaration:"));
    assert!(!member_debug.contains("TOP_SECRET_ADAPTER_STATE_MARKER"));
    assert!(deps_debug.contains("LifecycleCallDeps"));
    assert!(deps_debug.contains("Systemd"));
    assert!(!deps_debug.contains("TOP_SECRET_ADAPTER_STATE_MARKER"));
} // registered_member_and_deps_debug_format_metadata_only_without_adapter_state

/// Covers: SI-06@v2, IC-03@v2, BRANCH-CONTRACT-CHECK-ORDER-AND-SPELLING
/// Contract: LifecycleContractCheck::ALL is strictly ascending under derived Ord with 12 distinct canonical snake-case names matching Display, and LifecycleContractError emits secret-free Display diagnostics and delegates Error::source only on declaration_error: Some(_).
/// Arrange: LifecycleContractCheck::ALL and all seven LifecycleContractError variants including InvalidRegressionCase and OutcomeConformanceFailure with and without declaration_error plus minimal_case carrying a marker nonce.
/// Act: verify adjacent Ord order, BTreeSet cardinality, name()/Display agreement, Display rendering, and Error::source delegation.
/// Assert: all 12 checks are strictly ordered with distinct names matching Display, all LifecycleContractError Display strings include canonical names and omit raw fixture bytes, and Error::source returns Some only for declaration_error: Some(_).
#[test]
fn contract_check_order_spellings_and_contract_error_display_and_source() {
    // Arrange
    let checks = LifecycleContractCheck::ALL;
    let marker_case =
        build_lifecycle_contract_regression_case(LifecycleContractRegressionCaseOverrides {
            raw_command_bytes: b"SECRET_COMMAND_BYTES_MARKER".to_vec().into(),
            raw_authorization_bytes: Some(Some(b"SECRET_AUTH_NONCE_MARKER".to_vec())),
            ..Default::default()
        });
    let expected_outcome_form = marker_case.plan_params.computed_outcome_form();
    let decl_err = LifecycleDeclarationError::ZeroConfirmationNonce;
    let errors = [
        LifecycleContractError::UnregisteredContractMember {
            identifier: LifecycleIdentifier::Launchd,
        },
        LifecycleContractError::CasesPerFormOutOfBounds {
            cases_per_form: 0,
            max_cases_per_form: MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
        },
        LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
            declaration_error: Some(decl_err.clone()),
        },
        LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ConsumerMalformedEncodingRefused,
            declaration_error: None,
        },
        LifecycleContractError::CaseCountOverflow,
        LifecycleContractError::UnexpectedCallDisposition {
            member: LifecycleIdentifier::Systemd,
            check: LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused,
            actual_disposition: Some(LifecycleDisposition::PreEffectFailure),
            actual_refusal_kind: Some(LifecycleRefusalKind::ReceiptFormRefusal),
            minimal_case: Some(marker_case.clone()),
        },
        LifecycleContractError::OutcomeConformanceFailure {
            member: LifecycleIdentifier::Systemd,
            check: LifecycleContractCheck::ProducerOutcomeFormAndInheritance,
            expected_outcome_form,
            actual_outcome_form: expected_outcome_form,
            declaration_error: Some(decl_err),
            minimal_case: Some(marker_case.clone()),
        },
        LifecycleContractError::OutcomeConformanceFailure {
            member: LifecycleIdentifier::Systemd,
            check: LifecycleContractCheck::ProducerSettledSlotRoundTrip,
            expected_outcome_form,
            actual_outcome_form: expected_outcome_form,
            declaration_error: None,
            minimal_case: None,
        },
        LifecycleContractError::MissingSingleUseAuthorizationRecovery {
            member: LifecycleIdentifier::WindowsService,
            check: LifecycleContractCheck::ConsumerSingleUseRecoveryPreserved,
            disposition: LifecycleDisposition::ValueRefusal,
            minimal_case: Some(marker_case),
        },
    ];

    // Act
    let unique_checks: BTreeSet<LifecycleContractCheck> = checks.into_iter().collect();
    let unique_names: BTreeSet<&'static str> = checks.iter().map(|check| check.name()).collect();
    let strictly_ascending = checks.windows(2).all(|pair| pair[0] < pair[1]);
    let display_matches_name = checks.iter().all(|check| check.to_string() == check.name());
    let rendered: Vec<String> = errors.iter().map(ToString::to_string).collect();
    let has_source: Vec<bool> = errors.iter().map(|err| err.source().is_some()).collect();

    // Assert
    assert_send_sync_static::<LifecycleContractError>();
    assert_eq!(checks.len(), 12);
    assert_eq!(unique_checks.len(), 12);
    assert_eq!(unique_names.len(), 12);
    assert!(strictly_ascending);
    assert!(display_matches_name);
    assert!(rendered[0].contains("launchd"));
    assert!(rendered[1].contains("256"));
    assert!(rendered[2].contains("producer_accepted_call_succeeds"));
    assert!(rendered[3].contains("consumer_malformed_encoding_refused"));
    assert!(rendered[5].contains("systemd") && rendered[5].contains("receipt_form_refusal"));
    assert!(rendered[8].contains("windows_service") && rendered[8].contains("value_refusal"));
    assert!(rendered.iter().all(|text| {
        !text.contains("SECRET_COMMAND_BYTES_MARKER") && !text.contains("SECRET_AUTH_NONCE_MARKER")
    }));
    assert_eq!(
        has_source,
        vec![false, false, true, false, false, false, true, false, false]
    );
} // contract_check_order_spellings_and_contract_error_display_and_source

/// Covers: SI-06@v2, IC-03@v2, BRANCH-TEST-SUPPORT-BUILDERS-AND-MOCKS
/// Contract: every owned-object builder defaults deterministically and honors overrides, and mock_call_lifecycle, mock_run_lifecycle_producer_contract, and mock_run_lifecycle_consumer_contract match their function-pointer types with zero extra parameters and resolve to valid default success records.
/// Arrange: default and overridden inputs for all call and contract-runner builders plus function pointers bound to the three standalone mocks.
/// Act: build fixtures, coerce mocks to LifecycleCallFn, LifecycleProducerContractFn, and LifecycleConsumerContractFn, and poll each mock future.
/// Assert: builder defaults match documented constants and forms, regression case defaults satisfy matching command/authorization forms, and all three mocks resolve to valid Ok success values.
#[test]
fn test_support_builders_and_standalone_function_mocks_conform_to_signatures()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let call_fn: LifecycleCallFn = mock_call_lifecycle;
    let producer_fn: LifecycleProducerContractFn = mock_run_lifecycle_producer_contract;
    let consumer_fn: LifecycleConsumerContractFn = mock_run_lifecycle_consumer_contract;
    let deps = build_lifecycle_call_deps(LifecycleCallDepsOverrides::default());
    let params = build_lifecycle_call_params(LifecycleCallParamsOverrides::default());
    let payload = build_lifecycle_payload(LifecyclePayloadOverrides::default());
    let regression = build_lifecycle_contract_regression_case(
        LifecycleContractRegressionCaseOverrides::default(),
    );
    let producer_params = build_lifecycle_producer_contract_params(
        LifecycleProducerContractParamsOverrides::default(),
    );
    let producer_payload = build_lifecycle_producer_contract_payload(
        LifecycleProducerContractPayloadOverrides::default(),
    );
    let producer_success = build_lifecycle_producer_contract_success_return(
        LifecycleProducerContractSuccessReturnOverrides {
            member: Some(LifecycleIdentifier::ScheduledTask),
            cases_verified: Some(7),
        },
    );
    let consumer_params = build_lifecycle_consumer_contract_params(
        LifecycleConsumerContractParamsOverrides::default(),
    );
    let consumer_payload = build_lifecycle_consumer_contract_payload(
        LifecycleConsumerContractPayloadOverrides::default(),
    );
    let consumer_success = build_lifecycle_consumer_contract_success_return(
        LifecycleConsumerContractSuccessReturnOverrides {
            member: Some(LifecycleIdentifier::Launchd),
            accepted_cases_verified: Some(3),
            refusal_cases_verified: Some(5),
        },
    );

    // Act
    let call_out = poll_ready(call_fn(&deps, params, payload))??;
    let producer_out = poll_ready(producer_fn(&deps, producer_params, producer_payload))??;
    let consumer_out = poll_ready(consumer_fn(&deps, consumer_params, consumer_payload))??;

    // Assert
    assert!(deps.members.is_empty());
    assert_eq!(params.identifier, LifecycleIdentifier::Systemd);
    assert_eq!(
        regression.check,
        LifecycleContractCheck::ProducerAcceptedCallSucceeds
    );
    assert_eq!(
        regression.command_form,
        regression.plan_params.expected_command_form()
    );
    assert_eq!(
        regression.authorization_slot,
        regression.plan_params.authorization_slot()
    );
    assert!(regression.raw_authorization_bytes.is_some());
    assert_eq!(regression.authorization_single_use_form, None);
    assert!(!regression.resume_by_key);
    assert_eq!(
        producer_params.cases_per_form,
        DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM
    );
    assert_eq!(
        consumer_params.cases_per_form,
        DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM
    );
    assert_eq!(producer_success.member, LifecycleIdentifier::ScheduledTask);
    assert_eq!(producer_success.cases_verified, 7);
    assert_eq!(consumer_success.member, LifecycleIdentifier::Launchd);
    assert_eq!(consumer_success.accepted_cases_verified, 3);
    assert_eq!(consumer_success.refusal_cases_verified, 5);
    assert_eq!(
        call_out.outcome.form_descriptor().host_platform(),
        LifecycleHostPlatform::Linux
    );
    assert_eq!(producer_out.member, LifecycleIdentifier::Systemd);
    assert_eq!(consumer_out.member, LifecycleIdentifier::Systemd);
    Ok(())
} // test_support_builders_and_standalone_function_mocks_conform_to_signatures
