//! Unit tests for pre-dispatch `accept_cipher_forms` refusals in `call_cipher` (`BRANCH-CALL-RECEIPT-FORM-REFUSED@v2`, `CR-01@v2`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductConstructorParamsOverrides,
    PieceGroupKeyViewOverrides, SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_piece_group_key_product, build_piece_group_key_view,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{
    AES_CTR_96_IV_BYTES, PayloadCipherIvOverrides, build_payload_cipher_iv,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout, EncodePieceGeometryParams,
    ExtentWireWidth, PieceGeometryConstructorParamsOverrides, PieceGeometryForm,
    PieceGeometryProduct, PieceGeometryView, build_addressable_extent, build_piece_geometry,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    CipherDeclarationError, CipherIdentifier, CipherInputSlot, CipherIvCustodyMode,
    CipherIvFormDescriptor, CipherIvProductConstructorParamsOverrides, CipherIvViewOverrides,
    CipherKeyCustodyMode, CipherKeySlotFormDescriptor, CipherOperation, CipherPlanParams,
    CipherSliceFormDescriptor, CipherSlicePayloadKind,
    CipherSliceProductConstructorParamsOverrides, CipherSliceViewOverrides,
    SingleUseCipherIvProductConstructorParamsOverrides, arb_malformed_single_use_cipher_iv_product,
    build_cipher_iv_product, build_cipher_iv_view, build_cipher_slice_product,
    build_cipher_slice_view, build_single_use_cipher_iv_product,
};
use crate::error::{
    CipherError, CipherReceiptRefusalReason, CipherRecoveredSingleUseInputs,
    CipherValidErrorParams, CipherValueRefusalCause,
};
use crate::port::{
    CipherInputOverrides, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput,
    CipherPortPayload, CipherPortPayloadOverrides, build_cipher_input, build_cipher_port_payload,
};

use super::test::NeverCalledPort;
use super::{
    CipherCallDepsOverrides, CipherCallParamsOverrides, CipherMemberMap, build_cipher_call_deps,
    build_cipher_call_params, call_cipher,
};

/// Covers: CR-01@v2, BRANCH-CALL-RECEIPT-FORM-REFUSED@v2
/// Contract: when pre-decode `accept_cipher_forms` over borrowed `&CipherInput` slot descriptors fails, `call_cipher` refuses ahead of `ICipherPort::invoke` with exact mapped `ReceiptFormRefusal { slot, reason }` and recovers all unconsumed single-use inputs by move.
/// Arrange: `CipherCallDeps` registering `NeverCalledPort` (`calls == 0`) and a table of ten pre-dispatch form, layout, operation, custody, and single-use IV wrapper-form mismatch cases.
/// Act: invoke `call_cipher` once per case and extract unconsumed single-use inputs by move.
/// Assert: `NeverCalledPort` records `0` invocations across all ten cases, every returned error equals whole expected `CipherError(ValueRefusal, ReceiptFormRefusal { slot, reason })`, and every recovered single-use input set matches expected single-use inputs under constant-time equality.
#[test]
fn call_cipher_refuses_unaccepted_forms_and_custody_mismatches_pre_dispatch() {
    // Arrange
    let calls = Arc::new(AtomicUsize::new(0));
    let mut members = CipherMemberMap::new();
    members.insert(
        CipherIdentifier::Aes256Ctr,
        Arc::new(NeverCalledPort {
            calls: calls.clone(),
        }),
    );
    let deps = build_cipher_call_deps(CipherCallDepsOverrides {
        members: Some(members),
    });
    let su_encrypt_plan = CipherPlanParams {
        operation: CipherOperation::Encrypt,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
        key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
    };
    let decrypt_plan = CipherPlanParams {
        operation: CipherOperation::Decrypt,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
        key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
    };
    let geom_96_form = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let geom_96_prod = PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: geom_96_form,
        view: PieceGeometryView {
            geometry: build_piece_geometry(PieceGeometryConstructorParamsOverrides {
                piece_size: None,
                piece_group_size: None,
                addressable_extent: Some(build_addressable_extent(
                    AddressableExtentConstructorParamsOverrides {
                        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                        total_bytes: None,
                    },
                )),
            }),
        },
    })
    .expect("valid 96/32 PieceGeometryProduct");
    let iv_96 = build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        bytes: Some(vec![0x7B_u8; AES_CTR_96_IV_BYTES]),
    });

    fn make_bad_wrapper_iv() -> crate::declaration::SingleUseCipherIvProduct {
        use proptest::strategy::{Strategy, ValueTree};
        let mut r = proptest::test_runner::TestRunner::deterministic();
        let strat =
            arb_malformed_single_use_cipher_iv_product(CipherIvFormDescriptor::SixtyFourBit);
        (0..64)
            .find_map(|_| {
                let candidate = strat.new_tree(&mut r).expect("malformed su iv").current();
                (candidate
                    .single_use_form_descriptor()
                    .public_material_kind()
                    == Some(PublicSingleUseMaterialKind::DeploymentId))
                .then_some(candidate)
            })
            .expect("expected PublicSingleUseMaterialKind::DeploymentId arm")
    }
    let bad_su_iv_form = make_bad_wrapper_iv().single_use_form_descriptor();

    struct PreDispatchRefusalCase {
        case_name: &'static str,
        branch_tag: &'static str,
        plan_params: CipherPlanParams,
        payload: CipherPortPayload,
        expected_slot: CipherInputSlot,
        expected_reason: CipherReceiptRefusalReason,
        expected_recovered: CipherRecoveredSingleUseInputs,
    }

    let cases = vec![
        PreDispatchRefusalCase {
            case_name: "unsupported_plan_counter_layout",
            branch_tag: "BRANCH-CALL-RECEIPT-FORM-REFUSED@v2",
            plan_params: CipherPlanParams {
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                ..su_encrypt_plan
            },
            payload: build_cipher_port_payload(CipherPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
                    build_cipher_input(CipherInputOverrides {
                        initialization_vector: Some(CipherIvSlotInput::SingleUseAllocation(
                            build_single_use_cipher_iv_product(Default::default()),
                        )),
                        piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(
                            build_single_use_piece_group_key_product(Default::default()),
                        )),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_slot: CipherInputSlot::PieceGeometry,
            expected_reason: CipherReceiptRefusalReason::Declaration(
                CipherDeclarationError::CounterLayoutMismatch {
                    expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                    actual_layout: CounterLayout::NinetySixIvThirtyTwo,
                },
            ),
            expected_recovered: CipherRecoveredSingleUseInputs {
                piece_group_key: Some(build_single_use_piece_group_key_product(Default::default())),
                initialization_vector: Some(build_single_use_cipher_iv_product(Default::default())),
            },
        },
        PreDispatchRefusalCase {
            case_name: "unaccepted_96_32_geometry_form",
            branch_tag: "BRANCH-CALL-RECEIPT-FORM-REFUSED@v2",
            plan_params: su_encrypt_plan,
            payload: build_cipher_port_payload(CipherPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
                    build_cipher_input(CipherInputOverrides {
                        piece_geometry: Some(geom_96_prod),
                        initialization_vector: Some(CipherIvSlotInput::SingleUseAllocation(
                            build_single_use_cipher_iv_product(Default::default()),
                        )),
                        piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(
                            build_single_use_piece_group_key_product(Default::default()),
                        )),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_slot: CipherInputSlot::PieceGeometry,
            expected_reason: CipherReceiptRefusalReason::GeometryFormUnaccepted {
                received_form: geom_96_form,
            },
            expected_recovered: CipherRecoveredSingleUseInputs {
                piece_group_key: Some(build_single_use_piece_group_key_product(Default::default())),
                initialization_vector: Some(build_single_use_cipher_iv_product(Default::default())),
            },
        },
        PreDispatchRefusalCase {
            case_name: "unaccepted_96_bit_iv_form",
            branch_tag: "BRANCH-CALL-RECEIPT-FORM-REFUSED@v2",
            plan_params: CipherPlanParams {
                iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                ..su_encrypt_plan
            },
            payload: build_cipher_port_payload(CipherPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
                    build_cipher_input(CipherInputOverrides {
                        initialization_vector: Some(CipherIvSlotInput::MultiUseDeployment(
                            build_cipher_iv_product(CipherIvProductConstructorParamsOverrides {
                                form_descriptor: Some(CipherIvFormDescriptor::NinetySixBit),
                                view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                                    deployment_id: None,
                                    initialization_vector: Some(iv_96),
                                })),
                            }),
                        )),
                        piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(
                            build_single_use_piece_group_key_product(Default::default()),
                        )),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_slot: CipherInputSlot::InitializationVector,
            expected_reason: CipherReceiptRefusalReason::IvFormUnaccepted {
                expected_form: CipherIvFormDescriptor::SixtyFourBit,
                received_form: CipherIvFormDescriptor::NinetySixBit,
            },
            expected_recovered: CipherRecoveredSingleUseInputs {
                piece_group_key: Some(build_single_use_piece_group_key_product(Default::default())),
                initialization_vector: None,
            },
        },
        PreDispatchRefusalCase {
            case_name: "unaccepted_96_32_key_slot_form",
            branch_tag: "BRANCH-CALL-RECEIPT-FORM-REFUSED@v2",
            plan_params: CipherPlanParams {
                key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
                ..su_encrypt_plan
            },
            payload: build_cipher_port_payload(CipherPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
                    build_cipher_input(CipherInputOverrides {
                        initialization_vector: Some(CipherIvSlotInput::SingleUseAllocation(
                            build_single_use_cipher_iv_product(Default::default()),
                        )),
                        piece_group_key: Some(CipherKeySlotInput::MultiUseInMemory(
                            build_piece_group_key_product(
                                PieceGroupKeyProductConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
                                    ),
                                    view: Some(build_piece_group_key_view(
                                        PieceGroupKeyViewOverrides {
                                            counter_layout: Some(
                                                CounterLayout::NinetySixIvThirtyTwo,
                                            ),
                                            ..Default::default()
                                        },
                                    )),
                                },
                            ),
                        )),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_slot: CipherInputSlot::PieceGroupKey,
            expected_reason: CipherReceiptRefusalReason::KeySlotFormUnaccepted {
                expected_form: CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                received_form: CipherKeySlotFormDescriptor::MultiUseNinetySixIvThirtyTwo,
            },
            expected_recovered: CipherRecoveredSingleUseInputs {
                piece_group_key: None,
                initialization_vector: Some(build_single_use_cipher_iv_product(Default::default())),
            },
        },
        PreDispatchRefusalCase {
            case_name: "unaccepted_96_32_slice_form",
            branch_tag: "BRANCH-CALL-RECEIPT-FORM-REFUSED@v2",
            plan_params: su_encrypt_plan,
            payload: build_cipher_port_payload(CipherPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
                    build_cipher_input(CipherInputOverrides {
                        initialization_vector: Some(CipherIvSlotInput::SingleUseAllocation(
                            build_single_use_cipher_iv_product(Default::default()),
                        )),
                        piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(
                            build_single_use_piece_group_key_product(Default::default()),
                        )),
                        input_slice: Some(build_cipher_slice_product(
                            CipherSliceProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    CipherSliceFormDescriptor::PlaintextNinetySixIvThirtyTwo,
                                ),
                                view: Some(build_cipher_slice_view(CipherSliceViewOverrides {
                                    payload_kind: Some(CipherSlicePayloadKind::Plaintext),
                                    counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                                    ..Default::default()
                                })),
                            },
                        )),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_slot: CipherInputSlot::InputSlice,
            expected_reason: CipherReceiptRefusalReason::SliceFormUnaccepted {
                expected_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
                received_form: CipherSliceFormDescriptor::PlaintextNinetySixIvThirtyTwo,
            },
            expected_recovered: CipherRecoveredSingleUseInputs {
                piece_group_key: Some(build_single_use_piece_group_key_product(Default::default())),
                initialization_vector: Some(build_single_use_cipher_iv_product(Default::default())),
            },
        },
        PreDispatchRefusalCase {
            case_name: "decrypt_disallows_single_use_iv_in_plan_and_slot",
            branch_tag: "BRANCH-CALL-RECEIPT-FORM-REFUSED@v2",
            plan_params: decrypt_plan,
            payload: build_cipher_port_payload(CipherPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
                    build_cipher_input(CipherInputOverrides {
                        initialization_vector: Some(CipherIvSlotInput::SingleUseAllocation(
                            build_single_use_cipher_iv_product(Default::default()),
                        )),
                        piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(
                            build_single_use_piece_group_key_product(Default::default()),
                        )),
                        input_slice: Some(build_cipher_slice_product(
                            CipherSliceProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
                                ),
                                view: Some(build_cipher_slice_view(CipherSliceViewOverrides {
                                    payload_kind: Some(CipherSlicePayloadKind::Ciphertext),
                                    ..Default::default()
                                })),
                            },
                        )),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_slot: CipherInputSlot::InitializationVector,
            expected_reason: CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
                operation: CipherOperation::Decrypt,
                received_mode: CipherIvCustodyMode::SingleUseAllocation,
            },
            expected_recovered: CipherRecoveredSingleUseInputs {
                piece_group_key: Some(build_single_use_piece_group_key_product(Default::default())),
                initialization_vector: Some(build_single_use_cipher_iv_product(Default::default())),
            },
        },
        PreDispatchRefusalCase {
            case_name: "encrypt_iv_custody_disagreement",
            branch_tag: "BRANCH-CALL-RECEIPT-FORM-REFUSED@v2",
            plan_params: su_encrypt_plan,
            payload: build_cipher_port_payload(CipherPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
                    build_cipher_input(CipherInputOverrides {
                        piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(
                            build_single_use_piece_group_key_product(Default::default()),
                        )),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_slot: CipherInputSlot::InitializationVector,
            expected_reason: CipherReceiptRefusalReason::IvCustodyModeMismatch {
                expected_mode: CipherIvCustodyMode::SingleUseAllocation,
                received_mode: CipherIvCustodyMode::MultiUseDeployment,
            },
            expected_recovered: CipherRecoveredSingleUseInputs {
                piece_group_key: Some(build_single_use_piece_group_key_product(Default::default())),
                initialization_vector: None,
            },
        },
        PreDispatchRefusalCase {
            case_name: "encrypt_key_custody_disagreement",
            branch_tag: "BRANCH-CALL-RECEIPT-FORM-REFUSED@v2",
            plan_params: su_encrypt_plan,
            payload: build_cipher_port_payload(CipherPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
                    build_cipher_input(CipherInputOverrides {
                        initialization_vector: Some(CipherIvSlotInput::SingleUseAllocation(
                            build_single_use_cipher_iv_product(Default::default()),
                        )),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_slot: CipherInputSlot::PieceGroupKey,
            expected_reason: CipherReceiptRefusalReason::KeyCustodyModeMismatch {
                expected_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
                received_mode: CipherKeyCustodyMode::MultiUseInMemory,
            },
            expected_recovered: CipherRecoveredSingleUseInputs {
                piece_group_key: None,
                initialization_vector: Some(build_single_use_cipher_iv_product(Default::default())),
            },
        },
        PreDispatchRefusalCase {
            case_name: "single_use_iv_wrapper_form_mismatch",
            branch_tag: "BRANCH-CALL-RECEIPT-FORM-REFUSED@v2",
            plan_params: su_encrypt_plan,
            payload: build_cipher_port_payload(CipherPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
                    build_cipher_input(CipherInputOverrides {
                        initialization_vector: Some(CipherIvSlotInput::SingleUseAllocation(
                            make_bad_wrapper_iv(),
                        )),
                        piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(
                            build_single_use_piece_group_key_product(Default::default()),
                        )),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_slot: CipherInputSlot::InitializationVector,
            expected_reason: CipherReceiptRefusalReason::SingleUsePayloadIvFormMismatch {
                expected_form: CipherIvFormDescriptor::SixtyFourBit.single_use_form_descriptor(),
                received_form: bad_su_iv_form,
            },
            expected_recovered: CipherRecoveredSingleUseInputs {
                piece_group_key: Some(build_single_use_piece_group_key_product(Default::default())),
                initialization_vector: Some(make_bad_wrapper_iv()),
            },
        },
        PreDispatchRefusalCase {
            case_name: "operation_input_slice_payload_kind_mismatch",
            branch_tag: "BRANCH-CALL-RECEIPT-FORM-REFUSED@v2",
            plan_params: su_encrypt_plan,
            payload: build_cipher_port_payload(CipherPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(CipherInvocationEnvelope::Fresh(Box::new(
                    build_cipher_input(CipherInputOverrides {
                        initialization_vector: Some(CipherIvSlotInput::SingleUseAllocation(
                            build_single_use_cipher_iv_product(Default::default()),
                        )),
                        piece_group_key: Some(CipherKeySlotInput::SingleUseMoveOnly(
                            build_single_use_piece_group_key_product(Default::default()),
                        )),
                        input_slice: Some(build_cipher_slice_product(
                            CipherSliceProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
                                ),
                                view: Some(build_cipher_slice_view(CipherSliceViewOverrides {
                                    payload_kind: Some(CipherSlicePayloadKind::Ciphertext),
                                    ..Default::default()
                                })),
                            },
                        )),
                        ..Default::default()
                    }),
                ))),
            }),
            expected_slot: CipherInputSlot::InputSlice,
            expected_reason: CipherReceiptRefusalReason::OperationSliceKindMismatch {
                operation: CipherOperation::Encrypt,
                expected_kind: CipherSlicePayloadKind::Plaintext,
                received_kind: CipherSlicePayloadKind::Ciphertext,
            },
            expected_recovered: CipherRecoveredSingleUseInputs {
                piece_group_key: Some(build_single_use_piece_group_key_product(Default::default())),
                initialization_vector: Some(build_single_use_cipher_iv_product(Default::default())),
            },
        },
    ];

    struct PreDispatchCaseOutcome {
        case_name: &'static str,
        branch_tag: &'static str,
        actual_error: CipherError,
        expected_error: CipherError,
        expected_recovered: CipherRecoveredSingleUseInputs,
    }

    // Act
    let outcomes: Vec<PreDispatchCaseOutcome> = cases
        .into_iter()
        .map(|case| {
            let params = build_cipher_call_params(CipherCallParamsOverrides {
                identifier: Some(CipherIdentifier::Aes256Ctr),
                plan_params: Some(case.plan_params),
            });
            let actual_error = call_cipher(&deps, params, case.payload)
                .expect_err("pre-dispatch form check must refuse invalid case");
            let expected_error = CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
                cause: CipherValueRefusalCause::ReceiptFormRefusal {
                    slot: case.expected_slot,
                    reason: case.expected_reason,
                },
                unconsumed_inputs: CipherRecoveredSingleUseInputs {
                    piece_group_key: case.expected_recovered.piece_group_key_form().map(|form| {
                        build_single_use_piece_group_key_product(
                            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(form),
                                ..SingleUsePieceGroupKeyProductConstructorParamsOverrides::default()
                            },
                        )
                    }),
                    initialization_vector: case
                        .expected_recovered
                        .initialization_vector_form()
                        .map(|form| {
                            build_single_use_cipher_iv_product(
                                SingleUseCipherIvProductConstructorParamsOverrides {
                                    form_descriptor: Some(form),
                                    ..SingleUseCipherIvProductConstructorParamsOverrides::default()
                                },
                            )
                        }),
                },
            });
            PreDispatchCaseOutcome {
                case_name: case.case_name,
                branch_tag: case.branch_tag,
                actual_error,
                expected_error,
                expected_recovered: case.expected_recovered,
            }
        })
        .collect();

    // Assert
    for outcome in outcomes {
        assert_eq!(
            outcome.actual_error, outcome.expected_error,
            "case `{}` ({}) outer error mismatch",
            outcome.case_name, outcome.branch_tag
        );
        let recovered = outcome.actual_error.into_unconsumed_single_use_inputs();
        assert!(
            bool::from(recovered.ct_eq(&outcome.expected_recovered)),
            "case `{}` ({}) constant-time single-use recovery mismatch",
            outcome.case_name,
            outcome.branch_tag
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
} // call_cipher_refuses_unaccepted_forms_and_custody_mismatches_pre_dispatch
