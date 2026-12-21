//! Unit tests for member error propagation and post-invoke output slot-form and receipt-attribution conformance in [`super::call_credential_store`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, CredentialStoreOperationPlanInput,
    CredentialStoreStagePlanParamsConstructorParamsOverrides, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotIdConstructorParamsOverrides, WrappingKeyWidthClass,
    build_credential_store_declaration, build_credential_store_stage_plan_params,
    build_wrapping_key_slot_id,
};
use crate::error::{
    CredentialStoreReceiptFormMismatch, CredentialStoreUnconsumedInputs,
    CredentialStoreUnconsumedInputsOverrides, PostCustodyCredentialStoreDisposition,
    PostCustodyMemberErrorParamsOverrides, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectMemberErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, SyntheticCredentialStoreMemberError,
    SyntheticCredentialStoreMemberErrorOverrides, build_credential_store_unconsumed_inputs,
    build_post_custody_member_credential_store_error,
    build_pre_effect_member_credential_store_error,
    build_pre_effect_refusal_credential_store_error, build_synthetic_credential_store_member_error,
};
use crate::port::{
    CredentialStoreInputParamsOverrides, CredentialStoreInvocationEnvelope,
    CredentialStorePortValidationError, build_credential_store_input,
};

use super::test_support_port::{TestKeystoreFault, TestKeystorePort, block_on_future};
use super::test_tracing::with_captured_telemetry;
use super::{
    CredentialStoreCallDepsOverrides, CredentialStoreCallOutputMismatchError,
    CredentialStoreCallParamsOverrides, CredentialStoreCallPayloadOverrides,
    CredentialStoreMemberHandle, build_credential_store_call_deps,
    build_credential_store_call_params, build_credential_store_call_payload, call_credential_store,
};

/// Covers: IW-04, CR-07, BRANCH-CALL-MEMBER-ERROR-PROPAGATED
/// Contract: call_credential_store propagates member.invoke errors unchanged, preserving whole-error equality, opaque member error source downcasting, and pre-effect unconsumed wrappers while emitting a secret-free tracing error event.
/// Arrange: a registered MacosKeychain port configured with MemberPreEffectError("keychain_locked") and a Fresh StoreWrappingKey payload holding tagged secret bytes.
/// Act: invoke call_credential_store under the tracing capture harness.
/// Assert: equals the whole expected PreEffectFailure member-source error, member_source_as::<SyntheticCredentialStoreMemberError>() equals Some("keychain_locked"), unconsumed SingleUseWrapper bytes match intact, and the captured error event records pre_effect_failure with refusal_detail_kind/refusal_detail "none" and zero secret bytes.
#[test]
fn member_error_propagated_unchanged_with_source_and_key_recovery()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let decl = build_credential_store_declaration(Default::default());
    let port: CredentialStoreMemberHandle = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::MemberPreEffectError("keychain_locked"),
    ));
    let deps = build_credential_store_call_deps(
        BTreeMap::from([(decl.identifier(), port)]),
        CredentialStoreCallDepsOverrides {},
    );
    let marker = b"PROPAGATED_ERR_SECRET_BYTES_0001";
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
                holder_principal: None,
                single_use_wrapping_key: Some(Some(key)),
            }),
        )),
    });

    // Act
    let captured = with_captured_telemetry(|| {
        Box::new(block_on_future(call_credential_store(
            &deps,
            build_credential_store_call_params(Default::default()),
            payload,
        )))
    });

    // Assert
    let err = (*captured.value)
        .err()
        .ok_or("expected propagated member error")?;
    let expected_outer =
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::PreEffectFailure),
            operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
            member_identifier: Some(decl.identifier()),
            source: Some(Box::new(build_synthetic_credential_store_member_error(
                SyntheticCredentialStoreMemberErrorOverrides {
                    label: Some("keychain_locked"),
                },
            ))),
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides {
                    single_use_wrapping_key: Some(Some(expected_key)),
                    secret_material: Some(None),
                },
            )),
        });
    assert_eq!(err, expected_outer);
    assert_eq!(
        err.member_source_as::<SyntheticCredentialStoreMemberError>(),
        Some(&SyntheticCredentialStoreMemberError {
            label: "keychain_locked",
        })
    );
    let recovered = err.into_unconsumed_inputs();
    assert_eq!(
        recovered
            .single_use_wrapping_key
            .as_ref()
            .map(SingleUseWrapper::expose_secret_bytes),
        Some(marker.as_slice())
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
        Some("none")
    );
    assert_eq!(
        first_event.get("refusal_detail").map(String::as_str),
        Some("none")
    );
    let telemetry_dump = format!("{:?}", captured.telemetry);
    assert!(!telemetry_dump.contains("PROPAGATED_ERR_SECRET_BYTES_0001"));
    Ok(())
} // member_error_propagated_unchanged_with_source_and_key_recovery

/// Covers: IW-04, CR-07, BRANCH-CALL-OUTPUT-SLOT-FORM-MISMATCH
/// Contract: call_credential_store scrubs and drops outputs failing verify_output_slot_forms, mapping Some(mismatch) into ValueRefusal ReceiptFormRefusal and None into ValueRefusal on LoadWrappingKey or SettledPostEffectFailure on irreversible operations.
/// Arrange: (1) StoreWrappingKey wrong custody (Some(SlotReceiptOutput)), (2) LoadWrappingKey wrong loaded-key width (Some(LoadedWrappingKeyOutput)), (3) LoadWrappingKey wrong principal form (None -> ValueRefusal), and (4) StoreWrappingKey wrong width (None -> SettledPostEffectFailure).
/// Act: invoke call_credential_store across all four faulty outputs.
/// Assert: cases 1 and 2 equal the whole ValueRefusal ReceiptFormRefusal errors with None member source, case 3 equals ValueRefusal downcasting to OutputHolderPrincipalFormMismatch, and case 4 equals SettledPostEffectFailure downcasting to OutputWrappingKeyWidthMismatch.
#[test]
fn output_slot_form_mismatch_maps_receipt_form_and_member_source_dispositions()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let decl = build_credential_store_declaration(Default::default());
    let principal = build_principal_id(Default::default());
    let proto_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let slot_id = build_wrapping_key_slot_id(Default::default());
    let load_params = build_credential_store_call_params(CredentialStoreCallParamsOverrides {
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
    });
    let custody_port: CredentialStoreMemberHandle = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::EmitOutputWrongCustodyOrLoadedKey,
    ));
    let load_key_port = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::EmitOutputWrongWidth,
    ));
    load_key_port.seed_active_slot(
        principal.clone(),
        slot_id,
        WrappingKeyWidthClass::Bits256,
        vec![0x42_u8; 32],
    );
    let load_key_handle: CredentialStoreMemberHandle = load_key_port;
    let load_principal_port = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::EmitOutputWrongHolderPrincipal(proto_principal),
    ));
    load_principal_port.seed_active_slot(
        principal,
        slot_id,
        WrappingKeyWidthClass::Bits256,
        vec![0x43_u8; 32],
    );
    let load_principal_handle: CredentialStoreMemberHandle = load_principal_port;
    let store_width_port: CredentialStoreMemberHandle = Arc::new(
        TestKeystorePort::from_declaration(&decl, TestKeystoreFault::EmitOutputWrongWidth),
    );
    let expected_principal_mismatch =
        CredentialStorePortValidationError::OutputHolderPrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        };
    let expected_width_mismatch =
        CredentialStorePortValidationError::OutputWrappingKeyWidthMismatch {
            expected_width: WrappingKeyWidthClass::Bits256,
            actual_width: WrappingKeyWidthClass::Bits512,
        };
    let cases = [
        (
            "store_output_custody_mismatch",
            build_credential_store_call_deps(
                BTreeMap::from([(decl.identifier(), custody_port)]),
                CredentialStoreCallDepsOverrides {},
            ),
            build_credential_store_call_params(Default::default()),
            build_credential_store_call_payload(Default::default()),
            build_pre_effect_refusal_credential_store_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
                operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                detail: Some(PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::SlotReceiptOutput {
                        expected_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                        received_custody_mode: OutputSlotCustodyMode::EncryptedMultiUse,
                    },
                }),
                unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
            }),
            None,
        ),
        (
            "load_output_key_form_mismatch",
            build_credential_store_call_deps(
                BTreeMap::from([(decl.identifier(), load_key_handle)]),
                CredentialStoreCallDepsOverrides {},
            ),
            load_params.clone(),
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
                operation_kind: Some(CredentialStoreOperationKind::LoadWrappingKey),
                detail: Some(PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::LoadedWrappingKeyOutput {
                        expected_form: Some(
                            WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                        ),
                        received_form: Some(
                            WrappingKeyWidthClass::Bits512.secret_form_descriptor(),
                        ),
                    },
                }),
                unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
            }),
            None,
        ),
        (
            "load_output_principal_form_mismatch",
            build_credential_store_call_deps(
                BTreeMap::from([(decl.identifier(), load_principal_handle)]),
                CredentialStoreCallDepsOverrides {},
            ),
            load_params,
            build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                    build_credential_store_input(CredentialStoreInputParamsOverrides {
                        holder_principal: None,
                        single_use_wrapping_key: Some(None),
                    }),
                )),
            }),
            build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
                disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
                operation_kind: Some(CredentialStoreOperationKind::LoadWrappingKey),
                member_identifier: Some(decl.identifier()),
                source: Some(Box::new(expected_principal_mismatch)),
                unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
            }),
            Some(expected_principal_mismatch),
        ),
        (
            "store_output_width_mismatch",
            build_credential_store_call_deps(
                BTreeMap::from([(decl.identifier(), store_width_port)]),
                CredentialStoreCallDepsOverrides {},
            ),
            build_credential_store_call_params(Default::default()),
            build_credential_store_call_payload(Default::default()),
            build_post_custody_member_credential_store_error(
                PostCustodyMemberErrorParamsOverrides {
                    disposition: Some(
                        PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                    ),
                    operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                    member_identifier: Some(decl.identifier()),
                    source: Some(Box::new(expected_width_mismatch)),
                },
            ),
            Some(expected_width_mismatch),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, deps, call_params, payload, expected_outer, expected_source)| {
                let res = block_on_future(call_credential_store(&deps, call_params, payload));
                (case_name, res, expected_outer, expected_source)
            },
        )
        .collect();

    // Assert
    for (case_name, res, expected_outer, expected_source) in results {
        let err = res.err().ok_or(case_name)?;
        assert_eq!(err, expected_outer, "{case_name}");
        assert_eq!(
            err.member_source_as::<CredentialStorePortValidationError>(),
            expected_source.as_ref(),
            "{case_name}"
        );
    }
    Ok(())
} // output_slot_form_mismatch_maps_receipt_form_and_member_source_dispositions

/// Covers: IW-04, CR-07, BRANCH-CALL-OUTPUT-RECEIPT-ATTRIBUTION-MISMATCH
/// Contract: call_credential_store verifies emitted slot_receipt stage attribution across member_identifier, operation_kind, holder_principal, primary_target_slot_id, and related_slot_id, dropping the output and wrapping CredentialStoreCallOutputMismatchError under ValueRefusal on LoadWrappingKey or SettledPostEffectFailure on irreversible operations.
/// Arrange: faulty members triggering each of the five CredentialStoreCallOutputMismatchError variants across LoadWrappingKey, StoreWrappingKey, and RotateWrappingKey.
/// Act: invoke call_credential_store against each faulty member.
/// Assert: each error equals the whole expected outer CredentialStoreError and downcasts member_source_as::<CredentialStoreCallOutputMismatchError>() to the exact expected variant.
#[test]
fn output_receipt_attribution_mismatches_surface_exact_mismatch_variants()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let decl = build_credential_store_declaration(Default::default());
    let principal = build_principal_id(Default::default());
    let other_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0xEE_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let slot_origin = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x11_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let slot_target = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x22_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let slot_wrong = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x33_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let load_port = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::EmitOutputWrongMemberIdentifier(CredentialStoreIdentifier::WindowsDpapi),
    ));
    load_port.seed_active_slot(
        principal,
        slot_target,
        WrappingKeyWidthClass::Bits256,
        vec![0x10_u8; 32],
    );
    let load_handle: CredentialStoreMemberHandle = load_port;
    let load_mismatch = CredentialStoreCallOutputMismatchError::MemberIdentifier {
        expected_identifier: decl.identifier(),
        actual_identifier: CredentialStoreIdentifier::WindowsDpapi,
    };
    let store_params = build_credential_store_call_params(Default::default());
    let rotate_params = build_credential_store_call_params(CredentialStoreCallParamsOverrides {
        identifier: Some(decl.identifier()),
        plan_params: Some(build_credential_store_stage_plan_params(
            CredentialStoreStagePlanParamsConstructorParamsOverrides {
                operation_input: Some(CredentialStoreOperationPlanInput::RotateWrappingKey {
                    prior_active_slot_id: slot_origin,
                    target_slot_id: slot_target,
                    expected_width: WrappingKeyWidthClass::Bits256,
                    saga_wiring_present: true,
                }),
                ..Default::default()
            },
        )),
    });
    let mut cases = vec![(
        "load_member_identifier_mismatch",
        build_credential_store_call_deps(
            BTreeMap::from([(decl.identifier(), load_handle)]),
            CredentialStoreCallDepsOverrides {},
        ),
        build_credential_store_call_params(CredentialStoreCallParamsOverrides {
            identifier: Some(decl.identifier()),
            plan_params: Some(build_credential_store_stage_plan_params(
                CredentialStoreStagePlanParamsConstructorParamsOverrides {
                    operation_input: Some(CredentialStoreOperationPlanInput::LoadWrappingKey {
                        target_slot_id: slot_target,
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
                    single_use_wrapping_key: Some(None),
                }),
            )),
        }),
        build_pre_effect_member_credential_store_error(PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
            operation_kind: Some(CredentialStoreOperationKind::LoadWrappingKey),
            member_identifier: Some(decl.identifier()),
            source: Some(Box::new(load_mismatch.clone())),
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
        }),
        load_mismatch,
    )];
    let irreversible_specs = [
        (
            "store_operation_kind_mismatch",
            TestKeystoreFault::EmitOutputWrongOperationKind,
            store_params.clone(),
            CredentialStoreCallOutputMismatchError::OperationKind {
                expected_operation: CredentialStoreOperationKind::StoreWrappingKey,
                actual_operation: CredentialStoreOperationKind::RotateWrappingKey,
            },
        ),
        (
            "store_holder_principal_mismatch",
            TestKeystoreFault::EmitOutputWrongHolderPrincipal(other_principal.clone()),
            store_params.clone(),
            CredentialStoreCallOutputMismatchError::HolderPrincipal {
                expected_principal: store_params.plan_params.holder_principal().clone(),
                actual_principal: other_principal,
            },
        ),
        (
            "store_primary_target_slot_mismatch",
            TestKeystoreFault::EmitOutputWrongPrimarySlot(slot_wrong),
            store_params,
            CredentialStoreCallOutputMismatchError::PrimaryTargetSlot {
                expected_slot_id: build_wrapping_key_slot_id(Default::default()),
                actual_slot_id: slot_wrong,
            },
        ),
        (
            "rotate_related_slot_mismatch",
            TestKeystoreFault::EmitOutputWrongRelatedSlot(Some(slot_wrong)),
            rotate_params,
            CredentialStoreCallOutputMismatchError::RelatedSlot {
                expected_related_slot_id: Some(slot_origin),
                actual_related_slot_id: Some(slot_wrong),
            },
        ),
    ];
    for (case_name, fault, call_params, expected_mismatch) in irreversible_specs {
        let op_kind = call_params.plan_params.operation_kind();
        let faulty_port: CredentialStoreMemberHandle =
            Arc::new(TestKeystorePort::from_declaration(&decl, fault));
        cases.push((
            case_name,
            build_credential_store_call_deps(
                BTreeMap::from([(decl.identifier(), faulty_port)]),
                CredentialStoreCallDepsOverrides {},
            ),
            call_params,
            build_credential_store_call_payload(Default::default()),
            build_post_custody_member_credential_store_error(
                PostCustodyMemberErrorParamsOverrides {
                    disposition: Some(
                        PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                    ),
                    operation_kind: Some(op_kind),
                    member_identifier: Some(decl.identifier()),
                    source: Some(Box::new(expected_mismatch.clone())),
                },
            ),
            expected_mismatch,
        ));
    }

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, deps, call_params, payload, expected_outer, expected_mismatch)| {
                let res = block_on_future(call_credential_store(&deps, call_params, payload));
                (case_name, res, expected_outer, expected_mismatch)
            },
        )
        .collect();

    // Assert
    for (case_name, res, expected_outer, expected_mismatch) in results {
        let err = res.err().ok_or(case_name)?;
        assert_eq!(err, expected_outer, "{case_name}");
        assert_eq!(
            err.member_source_as::<CredentialStoreCallOutputMismatchError>(),
            Some(&expected_mismatch),
            "{case_name}"
        );
    }
    Ok(())
} // output_receipt_attribution_mismatches_surface_exact_mismatch_variants
