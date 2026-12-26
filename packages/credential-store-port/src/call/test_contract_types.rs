//! Unit tests for closed-set contract check enums, contract-runner errors, and builders/function mocks in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};

use crate::acceptance::CredentialStoreCompositionRefusal;
use crate::declaration::{
    CredentialStoreDeclarationError, CredentialStoreIdentifier, CredentialStoreOperationKind,
    WrappingKeyWidthClass,
};
use crate::error::{
    CredentialStoreDisposition, CredentialStoreError, CredentialStoreUnconsumedInputs,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    PreEffectRefusalErrorParamsOverrides, build_pre_effect_refusal_credential_store_error,
};
use crate::port::{CredentialStorePortValidationError, build_credential_store_output};

use super::test_support_port::block_on_future;
use super::{
    CredentialStoreCallDepsOverrides, CredentialStoreCallFn, CredentialStoreCallParamsOverrides,
    CredentialStoreConsumerContractCheck, CredentialStoreConsumerContractError,
    CredentialStoreConsumerContractFn, CredentialStoreMemberMap,
    CredentialStoreProducerContractCheck, CredentialStoreProducerContractError,
    CredentialStoreProducerContractFn, MAX_CONTRACT_SAMPLE_COUNT, MIN_CONTRACT_SAMPLE_COUNT,
    build_credential_store_call_deps, build_credential_store_call_params,
    build_credential_store_call_payload, build_credential_store_consumer_contract_params,
    build_credential_store_consumer_contract_payload,
    build_credential_store_consumer_contract_success_return,
    build_credential_store_producer_contract_params,
    build_credential_store_producer_contract_payload,
    build_credential_store_producer_contract_success_return, call_credential_store,
    mock_call_credential_store, mock_run_credential_store_consumer_contract,
    mock_run_credential_store_producer_contract, run_credential_store_consumer_contract,
    run_credential_store_producer_contract,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-04@v2, CR-07@v2, BRANCH-CONTRACT-CHECK-CLOSED-SET-ORDER-SPELLING-AND-TAG
/// Contract: CredentialStoreProducerContractCheck::ALL and CredentialStoreConsumerContractCheck::ALL order every variant in strictly ascending Ord and nonzero tag order with distinct canonical snake-case names.
/// Arrange: ALL arrays for both contract-check enums.
/// Act: compare adjacent pairs, collect into BTreeSet, and read name() and tag().
/// Assert: adjacent pairs ascend strictly under Ord, BTreeSet iteration matches ALL, names equal the distinct canonical snake-case spellings, and tags equal 1..=6 and 1..=7 respectively.
#[test]
fn contract_check_closed_sets_preserve_canonical_order_names_and_tags() {
    // Arrange
    let prod_all = CredentialStoreProducerContractCheck::ALL;
    let cons_all = CredentialStoreConsumerContractCheck::ALL;

    // Act
    let prod_ascending = prod_all.windows(2).all(|pair| pair[0] < pair[1]);
    let cons_ascending = cons_all.windows(2).all(|pair| pair[0] < pair[1]);
    let prod_set: Vec<_> = prod_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cons_set: Vec<_> = cons_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let prod_names = prod_all.map(CredentialStoreProducerContractCheck::name);
    let cons_names = cons_all.map(CredentialStoreConsumerContractCheck::name);
    let prod_unique_names: BTreeSet<_> = prod_names.into_iter().collect();
    let cons_unique_names: BTreeSet<_> = cons_names.into_iter().collect();
    let prod_tags: Vec<_> = prod_all.into_iter().map(|c| c.tag()).collect();
    let cons_tags: Vec<_> = cons_all.into_iter().map(|c| c.tag()).collect();

    // Assert
    assert!(prod_ascending);
    assert!(cons_ascending);
    assert_eq!(prod_set.as_slice(), prod_all.as_slice());
    assert_eq!(cons_set.as_slice(), cons_all.as_slice());
    assert_eq!(
        prod_names,
        [
            "acceptance_admission",
            "call_execution",
            "output_slot_form_conformance",
            "receipt_principal_round_trip",
            "receipt_stage_attribution",
            "loaded_wrapping_key_custody_and_round_trip",
        ]
    );
    assert_eq!(
        cons_names,
        [
            "accepted_input_and_resume_execution",
            "unaccepted_principal_form_refused",
            "unaccepted_wrapping_key_width_refused",
            "non_wrapping_single_use_material_refused",
            "out_of_bounds_descriptor_and_scope_refused",
            "malformed_and_mismatched_principal_refused",
            "unselected_identifier_refused",
        ]
    );
    assert_eq!(prod_unique_names.len(), 6);
    assert_eq!(cons_unique_names.len(), 7);
    assert_eq!(prod_tags, vec![1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8]);
    assert_eq!(cons_tags, vec![1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8]);
} // contract_check_closed_sets_preserve_canonical_order_names_and_tags

/// Covers: IW-04@v2, CR-07@v2, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: CredentialStoreProducerContractError and CredentialStoreConsumerContractError format secret-free Display text for every variant and return Some(source) on callee-error variants and None on local variants.
/// Arrange: representative values of every variant of both contract error enums.
/// Act: format each via Display and inspect std::error::Error::source() with typed downcasts.
/// Assert: callee-error variants downcast to their exact underlying error types, local variants return source() == None, and Display contains canonical snake-case names or formatted bound summaries.
#[test]
fn contract_errors_format_secret_free_and_expose_exact_error_sources() {
    // Arrange
    assert_send_sync_static::<CredentialStoreProducerContractError>();
    assert_send_sync_static::<CredentialStoreConsumerContractError>();
    let sample_acceptance = CredentialStoreCompositionRefusal::Declaration {
        identifier: CredentialStoreIdentifier::MacosKeychain,
        source: CredentialStoreDeclarationError::PublicSingleUseMaterial,
    };
    let sample_port_err =
        CredentialStorePortValidationError::OutputSlotReceiptCustodyModeMismatch {
            expected_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            received_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
        };
    let sample_identity_err = DeploymentIdentityError::ZeroPrincipalId {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let sample_secret_err = SecretWrapperError::MemoryOnlySecretPersistenceRefused {
        material_kind: SecretMaterialKind::DecryptedCredential,
    };

    enum ExpectedDowncast {
        None,
        Acceptance(CredentialStoreCompositionRefusal),
        Call(CredentialStoreError),
        PortValidation(CredentialStorePortValidationError),
        PrincipalDecode(DeploymentIdentityError),
        SecretCustody(SecretWrapperError),
    }

    let producer_variants: Vec<(
        CredentialStoreProducerContractError,
        &'static str,
        ExpectedDowncast,
    )> = vec![
        (
            CredentialStoreProducerContractError::SampleCountOutOfBounds {
                sample_count_per_form: 0,
                min_samples: MIN_CONTRACT_SAMPLE_COUNT,
                max_samples: MAX_CONTRACT_SAMPLE_COUNT,
            },
            "sample_count_per_form=0",
            ExpectedDowncast::None,
        ),
        (
            CredentialStoreProducerContractError::MissingPreSeededActiveSlotForReadOnlyLoad {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                wrapping_key_width: WrappingKeyWidthClass::Bits256,
            },
            "linux_secret_service",
            ExpectedDowncast::None,
        ),
        (
            CredentialStoreProducerContractError::Acceptance {
                check: CredentialStoreProducerContractCheck::AcceptanceAdmission,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                source: sample_acceptance.clone(),
            },
            "acceptance_admission",
            ExpectedDowncast::Acceptance(sample_acceptance.clone()),
        ),
        (
            CredentialStoreProducerContractError::Call {
                check: CredentialStoreProducerContractCheck::CallExecution,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                source: build_pre_effect_refusal_credential_store_error(
                    PreEffectRefusalErrorParamsOverrides {
                        disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
                        operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                        detail: Some(PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch),
                        unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
                    },
                ),
            },
            "call_execution",
            ExpectedDowncast::Call(build_pre_effect_refusal_credential_store_error(
                PreEffectRefusalErrorParamsOverrides {
                    disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
                    operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                    detail: Some(PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch),
                    unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
                },
            )),
        ),
        (
            CredentialStoreProducerContractError::PortValidation {
                check: CredentialStoreProducerContractCheck::OutputSlotFormConformance,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                source: sample_port_err,
            },
            "output_slot_form_conformance",
            ExpectedDowncast::PortValidation(sample_port_err),
        ),
        (
            CredentialStoreProducerContractError::PrincipalReceiptDecode {
                check: CredentialStoreProducerContractCheck::ReceiptPrincipalRoundTrip,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                source: sample_identity_err.clone(),
            },
            "receipt_principal_round_trip",
            ExpectedDowncast::PrincipalDecode(sample_identity_err),
        ),
        (
            CredentialStoreProducerContractError::SecretCustody {
                check: CredentialStoreProducerContractCheck::LoadedWrappingKeyCustodyAndRoundTrip,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                source: sample_secret_err,
            },
            "loaded_wrapping_key_custody_and_round_trip",
            ExpectedDowncast::SecretCustody(sample_secret_err),
        ),
        (
            CredentialStoreProducerContractError::ContractViolation {
                check: CredentialStoreProducerContractCheck::ReceiptStageAttribution,
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                wrapping_key_width: WrappingKeyWidthClass::Bits512,
            },
            "receipt_stage_attribution",
            ExpectedDowncast::None,
        ),
    ];

    let consumer_variants: Vec<(
        CredentialStoreConsumerContractError,
        &'static str,
        ExpectedDowncast,
    )> = vec![
        (
            CredentialStoreConsumerContractError::SampleCountOutOfBounds {
                sample_count_per_form: 65,
                min_samples: MIN_CONTRACT_SAMPLE_COUNT,
                max_samples: MAX_CONTRACT_SAMPLE_COUNT,
            },
            "sample_count_per_form=65",
            ExpectedDowncast::None,
        ),
        (
            CredentialStoreConsumerContractError::MissingPreSeededActiveSlotForReadOnlyLoad {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                wrapping_key_width: WrappingKeyWidthClass::Bits512,
            },
            "macos_keychain",
            ExpectedDowncast::None,
        ),
        (
            CredentialStoreConsumerContractError::Acceptance {
                check: CredentialStoreConsumerContractCheck::AcceptedInputAndResumeExecution,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                source: sample_acceptance.clone(),
            },
            "accepted_input_and_resume_execution",
            ExpectedDowncast::Acceptance(sample_acceptance),
        ),
        (
            CredentialStoreConsumerContractError::Call {
                check: CredentialStoreConsumerContractCheck::AcceptedInputAndResumeExecution,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                source: build_pre_effect_refusal_credential_store_error(
                    PreEffectRefusalErrorParamsOverrides {
                        disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
                        operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                        detail: Some(PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch),
                        unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
                    },
                ),
            },
            "store_wrapping_key",
            ExpectedDowncast::Call(build_pre_effect_refusal_credential_store_error(
                PreEffectRefusalErrorParamsOverrides {
                    disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
                    operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                    detail: Some(PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch),
                    unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
                },
            )),
        ),
        (
            CredentialStoreConsumerContractError::PortValidation {
                check: CredentialStoreConsumerContractCheck::AcceptedInputAndResumeExecution,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                source: sample_port_err,
            },
            "public_multi_use",
            ExpectedDowncast::PortValidation(sample_port_err),
        ),
        (
            CredentialStoreConsumerContractError::UnexpectedAcceptanceAdmission {
                check: CredentialStoreConsumerContractCheck::UnacceptedPrincipalFormRefused,
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            },
            "unaccepted_principal_form_refused",
            ExpectedDowncast::None,
        ),
        (
            CredentialStoreConsumerContractError::UnexpectedCallSuccess {
                check: CredentialStoreConsumerContractCheck::UnselectedIdentifierRefused,
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
            },
            "unselected_identifier_refused",
            ExpectedDowncast::None,
        ),
        (
            CredentialStoreConsumerContractError::UnexpectedErrorDisposition {
                check: CredentialStoreConsumerContractCheck::MalformedAndMismatchedPrincipalRefused,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                expected_disposition: CredentialStoreDisposition::ValueRefusal,
                actual_disposition: CredentialStoreDisposition::PreEffectFailure,
            },
            "value_refusal",
            ExpectedDowncast::None,
        ),
        (
            CredentialStoreConsumerContractError::UnconsumedSingleUseInputNotRecovered {
                check: CredentialStoreConsumerContractCheck::NonWrappingSingleUseMaterialRefused,
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
            },
            "non_wrapping_single_use_material_refused",
            ExpectedDowncast::None,
        ),
    ];

    let check_downcast =
        |source: Option<&(dyn Error + 'static)>, expected: &ExpectedDowncast| -> bool {
            match expected {
                ExpectedDowncast::None => source.is_none(),
                ExpectedDowncast::Acceptance(exp) => {
                    source.and_then(|s| s.downcast_ref::<CredentialStoreCompositionRefusal>())
                        == Some(exp)
                }
                ExpectedDowncast::Call(exp) => {
                    source.and_then(|s| s.downcast_ref::<CredentialStoreError>()) == Some(exp)
                }
                ExpectedDowncast::PortValidation(exp) => {
                    source.and_then(|s| s.downcast_ref::<CredentialStorePortValidationError>())
                        == Some(exp)
                }
                ExpectedDowncast::PrincipalDecode(exp) => {
                    source.and_then(|s| s.downcast_ref::<DeploymentIdentityError>()) == Some(exp)
                }
                ExpectedDowncast::SecretCustody(exp) => {
                    source.and_then(|s| s.downcast_ref::<SecretWrapperError>()) == Some(exp)
                }
            }
        };

    // Act
    let producer_outcomes: Vec<_> = producer_variants
        .iter()
        .map(|(err, expected_token, expected_src)| {
            (
                err.to_string(),
                *expected_token,
                check_downcast(err.source(), expected_src),
            )
        })
        .collect();
    let consumer_outcomes: Vec<_> = consumer_variants
        .iter()
        .map(|(err, expected_token, expected_src)| {
            (
                err.to_string(),
                *expected_token,
                check_downcast(err.source(), expected_src),
            )
        })
        .collect();

    // Assert
    for (rendered, expected_token, downcast_matched) in producer_outcomes {
        assert!(rendered.contains(expected_token));
        assert!(downcast_matched);
    }
    for (rendered, expected_token, downcast_matched) in consumer_outcomes {
        assert!(rendered.contains(expected_token));
        assert!(downcast_matched);
    }
} // contract_errors_format_secret_free_and_expose_exact_error_sources

/// Covers: IW-04@v2, CR-07@v2
/// Contract: Production entrypoints and standalone function mocks conform identically to CredentialStoreCallFn, CredentialStoreProducerContractFn, and CredentialStoreConsumerContractFn, and builders produce valid defaults.
/// Arrange: assign production and mock functions to their function pointer aliases and construct default deps/params/payloads.
/// Act: invoke mock_call_credential_store, mock_run_credential_store_producer_contract, and mock_run_credential_store_consumer_contract.
/// Assert: every mock resolves to Ok with the expected default return values.
#[test]
fn builders_and_function_mocks_conform_to_production_function_signatures() {
    // Arrange
    let _prod_call_fn: CredentialStoreCallFn = call_credential_store;
    let mock_call_fn: CredentialStoreCallFn = mock_call_credential_store;
    let _prod_producer_fn: CredentialStoreProducerContractFn =
        run_credential_store_producer_contract;
    let mock_producer_fn: CredentialStoreProducerContractFn =
        mock_run_credential_store_producer_contract;
    let _prod_consumer_fn: CredentialStoreConsumerContractFn =
        run_credential_store_consumer_contract;
    let mock_consumer_fn: CredentialStoreConsumerContractFn =
        mock_run_credential_store_consumer_contract;

    let deps = build_credential_store_call_deps(
        CredentialStoreMemberMap::new(),
        CredentialStoreCallDepsOverrides {},
    );
    let call_params = build_credential_store_call_params(CredentialStoreCallParamsOverrides {
        identifier: None,
        plan_params: None,
    });
    let call_payload = build_credential_store_call_payload(Default::default());
    let prod_params = build_credential_store_producer_contract_params(Default::default());
    let prod_payload = build_credential_store_producer_contract_payload(Default::default());
    let cons_params = build_credential_store_consumer_contract_params(Default::default());
    let cons_payload = build_credential_store_consumer_contract_payload(Default::default());

    // Act
    let call_out = block_on_future(mock_call_fn(&deps, call_params, call_payload));
    let prod_out = block_on_future(mock_producer_fn(&deps, prod_params, prod_payload));
    let cons_out = block_on_future(mock_consumer_fn(&deps, cons_params, cons_payload));

    // Assert
    assert_eq!(
        call_out,
        Ok(build_credential_store_output(Default::default()))
    );
    assert_eq!(
        prod_out,
        Ok(build_credential_store_producer_contract_success_return(
            Default::default()
        ))
    );
    assert_eq!(
        cons_out,
        Ok(build_credential_store_consumer_contract_success_return(
            Default::default()
        ))
    );
} // builders_and_function_mocks_conform_to_production_function_signatures
