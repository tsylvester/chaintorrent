//! Unit tests for `Fresh` receipt-slot ordering, `AtRestCipherCallDeps::fmt`, closed check ordering, and function mocks.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherPlanParams, AtRestCipherPlanParamsOverrides, AtRestCipherSuiteIdentifier,
    AtRestCiphertextConstructorParamsOverrides, AtRestCiphertextFormDescriptor,
    AtRestContextConstructorParamsOverrides, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestCustodySubject, AtRestErasureReason, AtRestKeyBindingMode, AtRestPlaintextFormDescriptor,
    AtRestRecoverableInput, DeviceCustodyRole, build_at_rest_associated_data_context,
    build_at_rest_cipher_plan_params, build_at_rest_ciphertext_product,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition, AtRestReceiptSlot,
};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherPayloadOverrides,
    AtRestEraseInputOverrides, AtRestOpenInputOverrides, AtRestSealInput,
    build_at_rest_cipher_payload, build_at_rest_erase_input, build_at_rest_open_input,
};

use super::interface::{
    AtRestCipherCallDeps, AtRestCipherCallFn, AtRestCipherPortBindings,
    AtRestConsumerContractCheck, AtRestConsumerContractFn, AtRestProducerContractCheck,
    AtRestProducerContractFn,
};
use super::mock::{
    AtRestCipherCallParamsOverrides, build_at_rest_cipher_call_params,
    build_at_rest_consumer_contract_deps, build_at_rest_consumer_contract_params,
    build_at_rest_consumer_contract_payload, build_at_rest_consumer_contract_success_return,
    build_at_rest_producer_contract_deps, build_at_rest_producer_contract_params,
    build_at_rest_producer_contract_payload, build_at_rest_producer_contract_success_return,
    mock_call_at_rest_cipher, mock_run_at_rest_cipher_consumer_contract,
    mock_run_at_rest_cipher_producer_contract,
};
use super::test_support_port::{RoundTripTestPort, ScriptedTestPort, deps_for_port, poll_ready};
use super::{
    call_at_rest_cipher, run_at_rest_cipher_consumer_contract, run_at_rest_cipher_producer_contract,
};

fn build_single_use_issuance_subject(fill: u8) -> AtRestCustodySubject {
    let secret_form = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![fill; AT_REST_AES_256_KEY_BYTES]),
    });
    AtRestCustodySubject::SingleUseBuffer(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: Some(SingleUseMaterial::Secret(secret)),
        },
    ))
}

/// Covers: CR-07@v3, BRANCH-CALL-FRESH-RECEIPT-SLOT-MISMATCH@v3
/// Contract: call_at_rest_cipher checks Fresh payload descriptors in fixed slot order and refuses arm or slot mismatches on the first offending AtRestReceiptSlot while recovering unconsumed wrappers intact.
/// Arrange: a bound panic-on-invoke port and Fresh payloads mismatching context, pairwise session key, plaintext subject, ciphertext, erasure reason, and operation arm.
/// Act: invoke call_at_rest_cipher on each mismatched payload.
/// Assert: each returns whole expected ValueRefusal naming the first offending AtRestReceiptSlot with unconsumed wrappers recovered intact.
#[test]
fn fresh_receipt_slot_mismatch_refuses_in_fixed_slot_order_with_recovery() {
    // Arrange
    let guard_port = ScriptedTestPort::shared(|_, _| {
        panic!("port must not be called on Fresh receipt slot mismatch")
    });
    let deps = deps_for_port(AtRestCipherIdentifier::Aes256Gcm, guard_port);
    let seal_params = build_at_rest_cipher_call_params(Default::default());
    let wrong_context_seal = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(AtRestSealInput {
                subject: build_single_use_issuance_subject(0x9E),
                context: build_at_rest_associated_data_context(
                    AtRestContextConstructorParamsOverrides {
                        form_descriptor: Some(AtRestContextFormDescriptor::HolderKeyringRootPq),
                        view: None,
                    },
                ),
                pairwise_session_key: None,
            }),
        )),
        ..Default::default()
    });
    let wrong_subject_seal = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(AtRestSealInput {
                subject: build_single_use_issuance_subject(0xAF),
                context: build_at_rest_associated_data_context(
                    AtRestContextConstructorParamsOverrides {
                        form_descriptor: Some(AtRestContextFormDescriptor::HolderKeyringRootEvm),
                        view: None,
                    },
                ),
                pairwise_session_key: None,
            }),
        )),
        ..Default::default()
    });
    let open_params = build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
        plan_params: Some(build_at_rest_cipher_plan_params(
            AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Open),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let wrong_arm_open = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Erase(build_at_rest_erase_input(Default::default())),
        )),
        ..Default::default()
    });
    let extra_key_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let wrong_key_open = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                pairwise_session_key: Some(Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(extra_key_form),
                        secret_bytes: Some(vec![0xBC; AT_REST_AES_256_KEY_BYTES]),
                    },
                ))),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });
    let wrong_ct_open = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                ciphertext: Some(build_at_rest_ciphertext_product(
                    AtRestCiphertextConstructorParamsOverrides {
                        form_descriptor: Some(AtRestCiphertextFormDescriptor::HolderKeyringBlob {
                            suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                            context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
                            plaintext_form: AtRestPlaintextFormDescriptor::SecretBuffer {
                                secret_form: SecretFormDescriptor::WrappingKey {
                                    declared_byte_length: 16,
                                },
                            },
                        }),
                        view: None,
                    },
                )),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });
    let erase_params = build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
        plan_params: Some(build_at_rest_cipher_plan_params(
            AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Erase),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let wrong_reason_erase = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Erase(build_at_rest_erase_input(AtRestEraseInputOverrides {
                erasure_reason: Some(AtRestErasureReason::UpgradeRetired),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });

    // Act
    let err_ctx = poll_ready(call_at_rest_cipher(&deps, seal_params, wrong_context_seal))
        .expect_err("context mismatch must refuse");
    let err_subj = poll_ready(call_at_rest_cipher(&deps, seal_params, wrong_subject_seal))
        .expect_err("subject mismatch must refuse");
    let err_arm = poll_ready(call_at_rest_cipher(&deps, open_params, wrong_arm_open))
        .expect_err("arm mismatch must refuse");
    let err_key = poll_ready(call_at_rest_cipher(&deps, open_params, wrong_key_open))
        .expect_err("session key mismatch must refuse");
    let err_ct = poll_ready(call_at_rest_cipher(&deps, open_params, wrong_ct_open))
        .expect_err("ciphertext descriptor mismatch must refuse");
    let err_reason = poll_ready(call_at_rest_cipher(&deps, erase_params, wrong_reason_erase))
        .expect_err("erasure reason mismatch must refuse");

    // Assert
    assert_eq!(
        err_ctx,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Seal,
            failure: AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::AssociatedDataContext,
                },
                recoverable_input: Some(AtRestRecoverableInput::CustodySubject(
                    build_single_use_issuance_subject(0x9E),
                )),
            },
        })
    );
    assert_eq!(
        err_ctx
            .into_unconsumed_input()
            .and_then(|rec| rec.into_parts().subject),
        Some(build_single_use_issuance_subject(0x9E))
    );
    assert_eq!(
        err_subj,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Seal,
            failure: AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::PlaintextSubject,
                },
                recoverable_input: Some(AtRestRecoverableInput::CustodySubject(
                    build_single_use_issuance_subject(0xAF),
                )),
            },
        })
    );
    assert_eq!(
        err_subj
            .into_unconsumed_input()
            .and_then(|rec| rec.into_parts().subject),
        Some(build_single_use_issuance_subject(0xAF))
    );
    assert_eq!(
        err_arm,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Open,
            failure: AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::Ciphertext,
                },
                recoverable_input: None,
            },
        })
    );
    assert_eq!(
        err_key,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Open,
            failure: AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::PairwiseSessionKey,
                },
                recoverable_input: Some(AtRestRecoverableInput::PairwiseSessionKey(
                    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(extra_key_form),
                        secret_bytes: Some(vec![0xBC; AT_REST_AES_256_KEY_BYTES]),
                    }),
                )),
            },
        })
    );
    assert_eq!(
        err_key
            .into_unconsumed_input()
            .and_then(|rec| rec.into_parts().pairwise_session_key),
        Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(extra_key_form),
                secret_bytes: Some(vec![0xBC; AT_REST_AES_256_KEY_BYTES]),
            },
        ))
    );
    assert_eq!(
        err_ct,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Open,
            failure: AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::Ciphertext,
                },
                recoverable_input: None,
            },
        })
    );
    assert_eq!(
        err_reason,
        AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Erase,
            failure: AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::ValueRefusal,
                detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::ErasureReason,
                },
                recoverable_input: None,
            },
        })
    );
} // fresh_receipt_slot_mismatch_refuses_in_fixed_slot_order_with_recovery

/// Covers: CR-07@v3, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY
/// Contract: Debug on AtRestCipherCallDeps, AtRestProducerContractDeps, and AtRestConsumerContractDeps formats only ordered registered AtRestCipherIdentifier keys without requiring Debug on dyn IAtRestCipherPort.
/// Arrange: a non-Debug IAtRestCipherPort bound under Aes256Gcm wrapped in AtRestCipherCallDeps, AtRestProducerContractDeps, and AtRestConsumerContractDeps.
/// Act: format all three structs via Debug.
/// Assert: every formatted string names Aes256Gcm and reports the struct name cleanly.
#[test]
fn call_deps_debug_formats_registered_identifiers_only() {
    // Arrange
    let port = RoundTripTestPort::canonical();
    let call_deps = deps_for_port(AtRestCipherIdentifier::Aes256Gcm, port);
    let producer_deps = build_at_rest_producer_contract_deps(call_deps.clone(), Default::default());
    let consumer_deps = build_at_rest_consumer_contract_deps(call_deps.clone(), Default::default());

    // Act
    let call_dbg = format!("{call_deps:?}");
    let producer_dbg = format!("{producer_deps:?}");
    let consumer_dbg = format!("{consumer_deps:?}");

    // Assert
    assert!(call_dbg.contains("AtRestCipherCallDeps"));
    assert!(call_dbg.contains("Aes256Gcm"));
    assert!(producer_dbg.contains("AtRestProducerContractDeps"));
    assert!(producer_dbg.contains("Aes256Gcm"));
    assert!(consumer_dbg.contains("AtRestConsumerContractDeps"));
    assert!(consumer_dbg.contains("Aes256Gcm"));
} // call_deps_debug_formats_registered_identifiers_only

/// Covers: CR-07@v3, IW-05@v3, BRANCH-CONTRACT-CHECK-ORDER-AND-SPELLING
/// Contract: AtRestProducerContractCheck::ALL and AtRestConsumerContractCheck::ALL are strictly ascending under Ord with distinct lowercase snake-case name() spellings, AtRestCipherCallParams orders by (identifier, plan_params, expected_input_slots), and function mocks match their *Fn signatures.
/// Arrange: reversed ALL slices, distinct AtRestCipherCallParams values, and typed function pointers for production functions and mocks.
/// Act: collect reversed ALL into BTreeSet, inspect name() spellings, compare AtRestCipherCallParams via Ord, and poll the function mocks.
/// Assert: BTreeSet reproduces ALL identically, every spelling matches the contract, Ord orders CallParams by operation, and all three function mocks return Ok defaults.
#[test]
fn contract_check_order_spellings_params_ord_and_function_mocks() {
    // Arrange
    let producer_set: BTreeSet<AtRestProducerContractCheck> =
        AtRestProducerContractCheck::ALL.into_iter().rev().collect();
    let consumer_set: BTreeSet<AtRestConsumerContractCheck> =
        AtRestConsumerContractCheck::ALL.into_iter().rev().collect();
    let seal_params = build_at_rest_cipher_call_params(Default::default());
    let open_params = build_at_rest_cipher_call_params(AtRestCipherCallParamsOverrides {
        plan_params: Some(AtRestCipherPlanParams {
            operation: AtRestCipherOperation::Open,
            purpose: AtRestCustodyPurpose::HolderKeyring,
            suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
            device_role: Some(DeviceCustodyRole::Root),
        }),
        ..Default::default()
    });
    let prod_call_fn: AtRestCipherCallFn = call_at_rest_cipher;
    let mock_call_fn: AtRestCipherCallFn = mock_call_at_rest_cipher;
    let prod_runner_fn: AtRestProducerContractFn = run_at_rest_cipher_producer_contract;
    let mock_runner_fn: AtRestProducerContractFn = mock_run_at_rest_cipher_producer_contract;
    let cons_runner_fn: AtRestConsumerContractFn = run_at_rest_cipher_consumer_contract;
    let mock_cons_fn: AtRestConsumerContractFn = mock_run_at_rest_cipher_consumer_contract;
    let _ = (prod_call_fn, prod_runner_fn, cons_runner_fn);

    // Act
    let producer_ordered: Vec<AtRestProducerContractCheck> = producer_set.into_iter().collect();
    let consumer_ordered: Vec<AtRestConsumerContractCheck> = consumer_set.into_iter().collect();
    let producer_names: Vec<&str> = AtRestProducerContractCheck::ALL
        .into_iter()
        .map(AtRestProducerContractCheck::name)
        .collect();
    let consumer_names: Vec<&str> = AtRestConsumerContractCheck::ALL
        .into_iter()
        .map(AtRestConsumerContractCheck::name)
        .collect();
    let empty_deps = AtRestCipherCallDeps {
        members: AtRestCipherPortBindings::new(),
    };
    let mock_call_out = poll_ready(mock_call_fn(
        &empty_deps,
        seal_params,
        build_at_rest_cipher_payload(Default::default()),
    ));
    let p_deps = build_at_rest_producer_contract_deps(empty_deps.clone(), Default::default());
    let c_deps = build_at_rest_consumer_contract_deps(empty_deps, Default::default());
    let mock_p_out = poll_ready(mock_runner_fn(
        &p_deps,
        build_at_rest_producer_contract_params(Default::default()),
        build_at_rest_producer_contract_payload(Default::default()),
    ));
    let mock_c_out = poll_ready(mock_cons_fn(
        &c_deps,
        build_at_rest_consumer_contract_params(Default::default()),
        build_at_rest_consumer_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(producer_ordered, AtRestProducerContractCheck::ALL.to_vec());
    assert_eq!(consumer_ordered, AtRestConsumerContractCheck::ALL.to_vec());
    assert_eq!(
        producer_names,
        vec![
            "sealed_ciphertext_conformance",
            "opened_plaintext_round_trip",
            "erasure_receipt_zeroization",
        ]
    );
    assert_eq!(
        consumer_names,
        vec![
            "accepted_forms_and_relations",
            "unaccepted_variant_rejection",
            "declared_boundary_enforcement",
            "malformed_input_value_refusal_recovery",
        ]
    );
    assert!(seal_params < open_params);
    assert!(mock_call_out.is_ok());
    assert_eq!(
        mock_p_out,
        Ok(build_at_rest_producer_contract_success_return(
            Default::default()
        ))
    );
    assert_eq!(
        mock_c_out,
        Ok(build_at_rest_consumer_contract_success_return(
            Default::default()
        ))
    );
} // contract_check_order_spellings_params_ord_and_function_mocks
