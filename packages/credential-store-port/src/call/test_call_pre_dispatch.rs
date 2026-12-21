//! Unit tests for pre-dispatch member selection, execution-scope / envelope compatibility, and `Fresh` slot-form checks in [`super::call_credential_store`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, CredentialStoreOperationPlanInput,
    CredentialStoreStagePlanParamsConstructorParamsOverrides, WrappingKeyWidthClass,
    build_credential_store_declaration, build_credential_store_stage_plan_params,
    build_wrapping_key_slot_id,
};
use crate::error::{
    CredentialStoreReceiptFormMismatch, CredentialStoreUnconsumedInputs,
    CredentialStoreUnconsumedInputsOverrides, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectRefusalErrorParamsOverrides,
    build_credential_store_unconsumed_inputs, build_pre_effect_refusal_credential_store_error,
};
use crate::port::{
    CredentialStoreInputParamsOverrides, CredentialStoreInvocationEnvelope,
    build_credential_store_input,
};

use super::test_support_port::{TestKeystoreFault, TestKeystorePort, block_on_future};
use super::test_tracing::with_captured_telemetry;
use super::{
    CredentialStoreCallDepsOverrides, CredentialStoreCallParamsOverrides,
    CredentialStoreCallPayloadOverrides, CredentialStoreMemberHandle, CredentialStoreMemberMap,
    build_credential_store_call_deps, build_credential_store_call_params,
    build_credential_store_call_payload, call_credential_store,
};

/// Covers: IW-04, CR-07, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: call_credential_store refuses dispatch when params.identifier is absent from deps.members, returning PreEffectFailure UnselectedIdentifier with any Fresh SingleUseWrapper moved intact and emitting a secret-free tracing error event.
/// Arrange: empty deps, WindowsDpapi StoreWrappingKey params, and a Fresh payload holding a tagged 32-byte wrapping key.
/// Act: invoke call_credential_store under the tracing capture harness.
/// Assert: returns the exact whole PreEffectFailure UnselectedIdentifier error preserving the wrapping key intact, and captured tracing spans/events record run_key, stage_id, member, disposition, refusal_detail_kind, and refusal_detail with zero secret bytes.
#[test]
fn unselected_identifier_refused_pre_effect_with_key_recovery_and_secret_free_telemetry()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let marker = b"UNSELECTED_MEMBER_KEY_BYTES_0001";
    let key = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                secret_bytes: Some(marker.to_vec()),
            },
        ))),
    });
    let expected_key = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                secret_bytes: Some(marker.to_vec()),
            },
        ))),
    });
    let deps = build_credential_store_call_deps(
        CredentialStoreMemberMap::new(),
        CredentialStoreCallDepsOverrides {},
    );
    let params = build_credential_store_call_params(CredentialStoreCallParamsOverrides {
        identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
        plan_params: None,
    });
    let payload = build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
            build_credential_store_input(CredentialStoreInputParamsOverrides {
                holder_principal: None,
                single_use_wrapping_key: Some(Some(key)),
            }),
        )),
    });

    // Act
    let captured = with_captured_telemetry(|| {
        Box::new(block_on_future(call_credential_store(
            &deps, params, payload,
        )))
    });

    // Assert
    let expected_err =
        build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::PreEffectFailure),
            operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
            detail: Some(
                PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier {
                    identifier: CredentialStoreIdentifier::WindowsDpapi,
                },
            ),
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides {
                    single_use_wrapping_key: Some(Some(expected_key)),
                    secret_material: Some(None),
                },
            )),
        });
    assert_eq!(*captured.value, Err(expected_err));
    let first_span = captured
        .telemetry
        .spans
        .first()
        .ok_or("expected call span")?;
    assert_eq!(first_span.name, "credential_store_port.call");
    assert_eq!(
        first_span.fields.get("member").map(String::as_str),
        Some("windows_dpapi")
    );
    assert!(
        first_span
            .fields
            .get("run_key")
            .is_some_and(|v| v.starts_with("0x") && v.len() == 66)
    );
    assert!(
        first_span
            .fields
            .get("stage_id")
            .is_some_and(|v| v.starts_with("0x") && v.len() == 130)
    );
    let first_event = captured
        .telemetry
        .events
        .first()
        .ok_or("expected error event")?;
    assert_eq!(
        first_event.get("disposition").map(String::as_str),
        Some("pre_effect_failure")
    );
    assert_eq!(
        first_event.get("refusal_detail_kind").map(String::as_str),
        Some("unselected_identifier")
    );
    assert!(
        first_event
            .get("refusal_detail")
            .is_some_and(|v| v.contains("windows_dpapi"))
    );
    let telemetry_dump = format!("{:?}", captured.telemetry);
    assert!(!telemetry_dump.contains("UNSELECTED_MEMBER_KEY_BYTES_0001"));
    assert!(telemetry_dump.contains("windows_dpapi"));
    Ok(())
} // unselected_identifier_refused_pre_effect_with_key_recovery_and_secret_free_telemetry

/// Covers: IW-04, CR-07, BRANCH-CALL-EXECUTION-SCOPE-OR-RESUME-KEY-MISMATCH
/// Contract: call_credential_store refuses execution-key vs stage-plan scope disagreement, disallowed operation scopes, and ResumeByKey on non-irreversible LoadWrappingKey with ValueRefusal KeyPayloadMismatch while recovering any Fresh SingleUseWrapper.
/// Arrange: a registered MacosKeychain member tested against (1) disagreeing key vs plan scope, (2) disallowed SagaCompensation scope on StoreWrappingKey, and (3) ResumeByKey on LoadWrappingKey.
/// Act: invoke call_credential_store across all three refusal cases.
/// Assert: each case returns Err(ValueRefusal KeyPayloadMismatch) preserving any Fresh SingleUseWrapper intact and without invoking the member.
#[test]
fn execution_scope_and_resume_key_mismatches_refused_with_key_recovery() {
    // Arrange
    let decl = build_credential_store_declaration(Default::default());
    let port = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::None,
    ));
    let handle: CredentialStoreMemberHandle = port.clone();
    let deps = build_credential_store_call_deps(
        BTreeMap::from([(decl.identifier(), handle)]),
        CredentialStoreCallDepsOverrides {},
    );
    let slot_id = build_wrapping_key_slot_id(Default::default());
    let marker_a = b"SCOPE_MISMATCH_KEY_BYTES_0000001";
    let key_a = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                secret_bytes: Some(marker_a.to_vec()),
            },
        ))),
    });
    let expected_key_a = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                secret_bytes: Some(marker_a.to_vec()),
            },
        ))),
    });
    let cases = [
        (
            "disagreeing_key_vs_plan_scope",
            build_credential_store_call_params(Default::default()),
            build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
                idempotency_key: Some(build_execution_stage_idempotency_key(
                    ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
                        ..Default::default()
                    },
                )),
                envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                    build_credential_store_input(CredentialStoreInputParamsOverrides {
                        holder_principal: None,
                        single_use_wrapping_key: Some(Some(key_a)),
                    }),
                )),
            }),
            build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
                operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                detail: Some(PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch),
                unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                    CredentialStoreUnconsumedInputsOverrides {
                        single_use_wrapping_key: Some(Some(expected_key_a)),
                        secret_material: Some(None),
                    },
                )),
            }),
        ),
        (
            "disallowed_saga_compensation_scope_on_store",
            build_credential_store_call_params(CredentialStoreCallParamsOverrides {
                identifier: Some(decl.identifier()),
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                        ..Default::default()
                    },
                )),
            }),
            build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
                idempotency_key: Some(build_execution_stage_idempotency_key(
                    ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                        ..Default::default()
                    },
                )),
                envelope: Some(CredentialStoreInvocationEnvelope::ResumeByKey),
            }),
            build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
                operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                detail: Some(PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch),
                unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
            }),
        ),
        (
            "resume_by_key_on_non_irreversible_load",
            build_credential_store_call_params(CredentialStoreCallParamsOverrides {
                identifier: Some(decl.identifier()),
                plan_params: Some(build_credential_store_stage_plan_params(
                    CredentialStoreStagePlanParamsConstructorParamsOverrides {
                        operation_input: Some(CredentialStoreOperationPlanInput::LoadWrappingKey {
                            target_slot_id: slot_id,
                            expected_width: WrappingKeyWidthClass::Bits256,
                        }),
                        ..Default::default()
                    },
                )),
            }),
            build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CredentialStoreInvocationEnvelope::ResumeByKey),
            }),
            build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
                operation_kind: Some(CredentialStoreOperationKind::LoadWrappingKey),
                detail: Some(PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch),
                unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
            }),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, call_params, payload, expected_err)| {
            let actual = block_on_future(call_credential_store(&deps, call_params, payload));
            (case_name, actual, expected_err)
        })
        .collect();

    // Assert
    for (case_name, actual, expected_err) in results {
        assert_eq!(actual, Err(expected_err), "{case_name}");
    }
    assert!(port.observed_lease_authorities().is_empty());
} // execution_scope_and_resume_key_mismatches_refused_with_key_recovery

/// Covers: IW-04, CR-07, BRANCH-CALL-FRESH-HOLDER-PRINCIPAL-FORM-MISMATCH
/// Contract: call_credential_store refuses a Fresh envelope whose holder_principal_form disagrees with params.plan_params.holder_principal().form_descriptor() ahead of invoking the member, recovering any SingleUseWrapper by move.
/// Arrange: a registered MacosKeychain member, an EvmBytes20 StoreWrappingKey stage plan, and a Fresh input carrying a ProtocolBytes64 PrincipalId alongside a Bits256 SingleUseWrapper.
/// Act: invoke call_credential_store.
/// Assert: returns ValueRefusal ReceiptFormRefusal(HolderPrincipalInput { received_form: ProtocolBytes64 }) with the SingleUseWrapper recovered intact and zero member invocations.
#[test]
fn fresh_holder_principal_form_mismatch_refused_with_key_recovery() {
    // Arrange
    let decl = build_credential_store_declaration(Default::default());
    let port = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::None,
    ));
    let handle: CredentialStoreMemberHandle = port.clone();
    let deps = build_credential_store_call_deps(
        BTreeMap::from([(decl.identifier(), handle)]),
        CredentialStoreCallDepsOverrides {},
    );
    let wrong_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let marker = b"PRINCIPAL_FORM_MISMATCH_KEY_0001";
    let key = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                secret_bytes: Some(marker.to_vec()),
            },
        ))),
    });
    let expected_key = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                secret_bytes: Some(marker.to_vec()),
            },
        ))),
    });
    let payload = build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
            build_credential_store_input(CredentialStoreInputParamsOverrides {
                holder_principal: Some(wrong_principal),
                single_use_wrapping_key: Some(Some(key)),
            }),
        )),
    });

    // Act
    let result = block_on_future(call_credential_store(
        &deps,
        build_credential_store_call_params(Default::default()),
        payload,
    ));

    // Assert
    assert_eq!(
        result,
        Err(build_pre_effect_refusal_credential_store_error(
            PreEffectRefusalErrorParamsOverrides {
                disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
                operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                detail: Some(PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                        received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    },
                }),
                unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                    CredentialStoreUnconsumedInputsOverrides {
                        single_use_wrapping_key: Some(Some(expected_key)),
                        secret_material: Some(None),
                    },
                )),
            }
        ))
    );
    assert!(port.observed_lease_authorities().is_empty());
} // fresh_holder_principal_form_mismatch_refused_with_key_recovery

/// Covers: IW-04, CR-07, BRANCH-CALL-FRESH-SINGLE-USE-WRAPPING-KEY-FORM-MISMATCH
/// Contract: call_credential_store refuses missing, unexpected, public, scoped, memory-only, non-wrapping, and wrong-width SingleUseWrappingKey inputs ahead of member dispatch while preserving any moved SingleUseWrapper intact.
/// Arrange: a registered MacosKeychain member and a table of missing and malformed SingleUseWrappingKey forms on StoreWrappingKey plus an unexpected SingleUseWrapper on LoadWrappingKey.
/// Act: invoke call_credential_store for each case.
/// Assert: every case returns ValueRefusal ReceiptFormRefusal(SingleUseWrappingKeyInput { expected_form, received_form }) with constant-time-identical SingleUseWrapper recovery and zero member invocations.
#[test]
fn fresh_single_use_wrapping_key_form_mismatches_refused_with_key_recovery() {
    // Arrange
    let decl = build_credential_store_declaration(Default::default());
    let port = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::None,
    ));
    let handle: CredentialStoreMemberHandle = port.clone();
    let deps = build_credential_store_call_deps(
        BTreeMap::from([(decl.identifier(), handle)]),
        CredentialStoreCallDepsOverrides {},
    );
    let slot_id = build_wrapping_key_slot_id(Default::default());
    let store_params = build_credential_store_call_params(Default::default());
    let expected_store_form = Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor());
    let bad_store_forms = [
        (
            "public_unscoped_signed_intent",
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 32,
            },
        ),
        (
            "asset_scoped_decrypted_credential",
            SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: 32,
                },
            },
        ),
        (
            "entitlement_scoped_decrypted_credential",
            SingleUseFormDescriptor::EntitlementScoped {
                secret_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: 32,
                },
            },
        ),
        (
            "memory_only_piece_group_key",
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: 32,
                },
            },
        ),
        (
            "non_wrapping_identity_signing_key",
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 32,
                },
            },
        ),
        (
            "mismatched_bits512_wrapping_key_width",
            WrappingKeyWidthClass::Bits512.single_use_form_descriptor(),
        ),
    ];
    let mut cases = Vec::with_capacity(bad_store_forms.len().saturating_add(2));
    cases.push((
        "missing_key_on_store",
        store_params.clone(),
        build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                build_credential_store_input(CredentialStoreInputParamsOverrides {
                    holder_principal: None,
                    single_use_wrapping_key: Some(None),
                }),
            )),
        }),
        build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
            operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
            detail: Some(PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                mismatch: CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
                    expected_form: expected_store_form,
                    received_form: None,
                },
            }),
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
        }),
    ));
    for (case_name, bad_form) in bad_store_forms {
        let supplied = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(bad_form),
            material: None,
        });
        let expected_recovered =
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(bad_form),
                material: None,
            });
        cases.push((
            case_name,
            store_params.clone(),
            build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                    build_credential_store_input(CredentialStoreInputParamsOverrides {
                        holder_principal: None,
                        single_use_wrapping_key: Some(Some(supplied)),
                    }),
                )),
            }),
            build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
                operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                detail: Some(PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
                        expected_form: expected_store_form,
                        received_form: Some(bad_form),
                    },
                }),
                unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                    CredentialStoreUnconsumedInputsOverrides {
                        single_use_wrapping_key: Some(Some(expected_recovered)),
                        secret_material: Some(None),
                    },
                )),
            }),
        ));
    }
    let extra_form = WrappingKeyWidthClass::Bits256.single_use_form_descriptor();
    let extra_key = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(extra_form),
        material: None,
    });
    let expected_extra = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(extra_form),
        material: None,
    });
    cases.push((
        "unexpected_key_on_load",
        build_credential_store_call_params(CredentialStoreCallParamsOverrides {
            identifier: Some(decl.identifier()),
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    operation_input: Some(CredentialStoreOperationPlanInput::LoadWrappingKey {
                        target_slot_id: slot_id,
                        expected_width: WrappingKeyWidthClass::Bits256,
                    }),
                    ..Default::default()
                },
            )),
        }),
        build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                build_credential_store_input(CredentialStoreInputParamsOverrides {
                    holder_principal: None,
                    single_use_wrapping_key: Some(Some(extra_key)),
                }),
            )),
        }),
        build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
            operation_kind: Some(CredentialStoreOperationKind::LoadWrappingKey),
            detail: Some(PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                mismatch: CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
                    expected_form: None,
                    received_form: Some(extra_form),
                },
            }),
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides {
                    single_use_wrapping_key: Some(Some(expected_extra)),
                    secret_material: Some(None),
                },
            )),
        }),
    ));

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, call_params, payload, expected_err)| {
            let actual = block_on_future(call_credential_store(&deps, call_params, payload));
            (case_name, actual, expected_err)
        })
        .collect();

    // Assert
    for (case_name, actual, expected_err) in results {
        assert_eq!(actual, Err(expected_err), "{case_name}");
    }
    assert!(port.observed_lease_authorities().is_empty());
} // fresh_single_use_wrapping_key_form_mismatches_refused_with_key_recovery
