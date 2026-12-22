//! Unit tests for outer equality, secret-free `XA-04` `Debug`/`Display` formatting, and `std::error::Error::source` chaining in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_service_settlement,
    build_observed_settlement_outcome,
};
use protocol_products::intent_and_voucher_forms::{
    EvmSignedIntentViewOverrides, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentView, build_evm_signed_intent_view,
    build_signed_intent_product,
};

use crate::declaration::{
    PaymentDeclarationError, PaymentIdentifier, PaymentLockIdConstructorParamsOverrides,
    PaymentOperationKind, UnconsumedPaymentInputsConstructorParamsOverrides, build_payment_lock_id,
    build_unconsumed_payment_inputs,
};

use super::{
    PaymentDisposition, PaymentErrorConstructionErrorOverrides,
    PaymentErrorConstructionFailureKind, PaymentErrorDomain, PaymentErrorIdentifierError,
    PaymentErrorRecoverySplitOverrides, PaymentMemberErrorParamsOverrides, PaymentReceiptSlot,
    PaymentRefusalDetail, PaymentRefusalDetailKind, PaymentRefusalErrorParamsOverrides,
    StubPaymentMemberError, StubPaymentMemberErrorOverrides,
    build_payment_error_construction_error, build_payment_error_recovery_split,
    build_payment_member_error, build_payment_member_error_params, build_payment_refusal_error,
    build_payment_refusal_error_params, build_stub_payment_member_error,
};

/// Covers: LC-05, RO-02, XA-04, BRANCH-OUTER-EQUALITY-MATCH-AND-DIFF
/// Contract: outer PartialEq on PaymentError, PaymentErrorRecoverySplit, and PaymentErrorConstructionError compares owned metadata, refusal details, and unconsumed_input_form() while treating two MemberSource causes as equal without inspecting opaque member source identity and distinguishing MemberSource from RefusalDetail.
/// Arrange: pairs of matching and single-field-differing PaymentError, PaymentErrorRecoverySplit, and PaymentErrorConstructionError instances covering distinct opaque sources, disposition, member_id, operation_kind, lock_id, cross-kind cause, refusal detail, and signed_intent_form differences.
/// Act: evaluate equality and inequality comparisons across all constructed pairs.
/// Assert: matching pairs compare equal (including two MemberSource errors with different StubPaymentMemberError details) and every single-field or cross-kind difference compares unequal.
#[test]
fn outer_equality_compares_fields_and_treats_opaque_member_sources_by_kind() {
    // Arrange
    let member_a = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        source: Some(Box::new(build_stub_payment_member_error(
            StubPaymentMemberErrorOverrides {
                detail: Some("first opaque detail".to_owned()),
                ..StubPaymentMemberErrorOverrides::default()
            },
        ))),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let member_b_different_opaque = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        source: Some(Box::new(build_stub_payment_member_error(
            StubPaymentMemberErrorOverrides {
                detail: Some("second distinct opaque detail".to_owned()),
                ..StubPaymentMemberErrorOverrides::default()
            },
        ))),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let member_diff_disposition = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        disposition: Some(PaymentDisposition::ValueRefusal),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let member_diff_member_id = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        member_id: Some(Some(PaymentIdentifier::ContractAsset)),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let member_diff_operation = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        operation_kind: Some(Some(PaymentOperationKind::ReleaseOnDelivery)),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let member_diff_lock_id = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        lock_id: Some(Some(build_payment_lock_id(
            PaymentLockIdConstructorParamsOverrides {
                bytes: Some([0x99; 64]),
            },
        ))),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let member_no_inputs = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        unconsumed_inputs: Some(None),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let pq_inputs =
        build_unconsumed_payment_inputs(UnconsumedPaymentInputsConstructorParamsOverrides {
            signed_intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                    view: None,
                },
            )),
        });
    let member_pq_inputs = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        unconsumed_inputs: Some(Some(pq_inputs)),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let refusal_a = build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
        disposition: Some(PaymentDisposition::PreEffectFailure),
        detail: Some(PaymentRefusalDetail::LiveLeaseConflict),
        ..PaymentRefusalErrorParamsOverrides::default()
    });
    let refusal_a_copy = build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
        disposition: Some(PaymentDisposition::PreEffectFailure),
        detail: Some(PaymentRefusalDetail::LiveLeaseConflict),
        ..PaymentRefusalErrorParamsOverrides::default()
    });
    let refusal_diff_detail = build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
        disposition: Some(PaymentDisposition::PreEffectFailure),
        detail: Some(PaymentRefusalDetail::KeyPayloadMismatch),
        ..PaymentRefusalErrorParamsOverrides::default()
    });

    let split_a = build_payment_error_recovery_split(PaymentErrorRecoverySplitOverrides::default());
    let split_b = build_payment_error_recovery_split(PaymentErrorRecoverySplitOverrides::default());
    let split_diff_inputs =
        build_payment_error_recovery_split(PaymentErrorRecoverySplitOverrides {
            unconsumed_inputs: Some(None),
            ..PaymentErrorRecoverySplitOverrides::default()
        });
    let split_diff_error = build_payment_error_recovery_split(PaymentErrorRecoverySplitOverrides {
        error: Some(build_payment_member_error(
            PaymentMemberErrorParamsOverrides {
                disposition: Some(PaymentDisposition::ValueRefusal),
                unconsumed_inputs: Some(None),
                ..PaymentMemberErrorParamsOverrides::default()
            },
        )),
        ..PaymentErrorRecoverySplitOverrides::default()
    });

    let c_err_a =
        build_payment_error_construction_error(PaymentErrorConstructionErrorOverrides::default());
    let c_err_b =
        build_payment_error_construction_error(PaymentErrorConstructionErrorOverrides::default());
    let c_err_diff_kind =
        build_payment_error_construction_error(PaymentErrorConstructionErrorOverrides {
            kind: Some(
                PaymentErrorConstructionFailureKind::DisallowedUnconsumedInputs {
                    disposition: PaymentDisposition::AmbiguousInFlightFailure,
                },
            ),
            ..PaymentErrorConstructionErrorOverrides::default()
        });
    let c_err_diff_inputs =
        build_payment_error_construction_error(PaymentErrorConstructionErrorOverrides {
            unconsumed_inputs: Some(Some(build_unconsumed_payment_inputs(
                UnconsumedPaymentInputsConstructorParamsOverrides {
                    signed_intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                            view: None,
                        },
                    )),
                },
            ))),
            ..PaymentErrorConstructionErrorOverrides::default()
        });

    // Act
    let member_opaque_eq = member_a == member_b_different_opaque;
    let refusal_eq = refusal_a == refusal_a_copy;
    let split_eq = split_a == split_b;
    let construction_eq = c_err_a == c_err_b;

    // Assert
    assert!(member_opaque_eq);
    assert_ne!(member_a, member_diff_disposition);
    assert_ne!(member_a, member_diff_member_id);
    assert_ne!(member_a, member_diff_operation);
    assert_ne!(member_a, member_diff_lock_id);
    assert_ne!(member_a, member_no_inputs);
    assert_ne!(member_a, member_pq_inputs);
    assert_ne!(member_a, refusal_a);
    assert!(refusal_eq);
    assert_ne!(refusal_a, refusal_diff_detail);

    assert!(split_eq);
    assert_ne!(split_a, split_diff_inputs);
    assert_ne!(split_a, split_diff_error);

    assert!(construction_eq);
    assert_ne!(c_err_a, c_err_diff_kind);
    assert_ne!(c_err_a, c_err_diff_inputs);
} // outer_equality_compares_fields_and_treats_opaque_member_sources_by_kind

/// Covers: XA-04, LC-05, LC-10, RO-02, BS28, BRANCH-FORMAT-SECRET-FREE-AND-XA04
/// Contract: Debug and Display across PaymentError, PaymentRefusalDetail, PaymentErrorIdentifierError, PaymentErrorConstructionError, PaymentMemberErrorParams, PaymentRefusalErrorParams, and PaymentErrorRecoverySplit emit only closed identifiers, form descriptors, safe recovery actions, and opaque member display with zero raw signed-intent bytes or insecure bypass guidance.
/// Arrange: UnconsumedPaymentInputs carrying distinctive raw call_payload sentinel bytes [0xCA, 0xFE, 0xBA, 0xBE] and signature bytes [0xDE; 65], wrapped across all seven error and parameter types plus every PaymentRefusalDetail variant, with the ReplayedFailure observed fact bytes set to the payload sentinel.
/// Act: format Debug and Display strings across all seven types and all refusal detail variants.
/// Assert: zero formatted outputs contain raw payload, signature, or observed fact byte encodings ("cafebabe", "202, 254", "dedede", "222, 222") or insecure bypass terms ("bypass", "skip_verify"), while PaymentError::Display includes "payment-port", closed disposition spelling, member/operation spellings, safe recovery_action spelling, and the unconsumed input form descriptor.
#[test]
fn debug_and_display_emit_secret_free_xa04_diagnostics_without_raw_intent_bytes() {
    // Arrange
    let member_params = build_payment_member_error_params(PaymentMemberErrorParamsOverrides {
        unconsumed_inputs: Some(Some(build_unconsumed_payment_inputs(
            UnconsumedPaymentInputsConstructorParamsOverrides {
                signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                            EvmSignedIntentViewOverrides {
                                call_payload: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
                                signature_bytes: Some(vec![0xDE; 65]),
                                ..EvmSignedIntentViewOverrides::default()
                            },
                        ))),
                    },
                )),
            },
        ))),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let refusal_params = build_payment_refusal_error_params(PaymentRefusalErrorParamsOverrides {
        unconsumed_inputs: Some(Some(build_unconsumed_payment_inputs(
            UnconsumedPaymentInputsConstructorParamsOverrides {
                signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                            EvmSignedIntentViewOverrides {
                                call_payload: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
                                signature_bytes: Some(vec![0xDE; 65]),
                                ..EvmSignedIntentViewOverrides::default()
                            },
                        ))),
                    },
                )),
            },
        ))),
        ..PaymentRefusalErrorParamsOverrides::default()
    });
    let member_error = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        unconsumed_inputs: Some(Some(build_unconsumed_payment_inputs(
            UnconsumedPaymentInputsConstructorParamsOverrides {
                signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                            EvmSignedIntentViewOverrides {
                                call_payload: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
                                signature_bytes: Some(vec![0xDE; 65]),
                                ..EvmSignedIntentViewOverrides::default()
                            },
                        ))),
                    },
                )),
            },
        ))),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let split = build_payment_error_recovery_split(PaymentErrorRecoverySplitOverrides {
        unconsumed_inputs: Some(Some(build_unconsumed_payment_inputs(
            UnconsumedPaymentInputsConstructorParamsOverrides {
                signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                            EvmSignedIntentViewOverrides {
                                call_payload: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
                                signature_bytes: Some(vec![0xDE; 65]),
                                ..EvmSignedIntentViewOverrides::default()
                            },
                        ))),
                    },
                )),
            },
        ))),
        ..PaymentErrorRecoverySplitOverrides::default()
    });
    let construction_disallowed =
        build_payment_error_construction_error(PaymentErrorConstructionErrorOverrides {
            unconsumed_inputs: Some(Some(build_unconsumed_payment_inputs(
                UnconsumedPaymentInputsConstructorParamsOverrides {
                    signed_intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                            view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                                EvmSignedIntentViewOverrides {
                                    call_payload: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
                                    signature_bytes: Some(vec![0xDE; 65]),
                                    ..EvmSignedIntentViewOverrides::default()
                                },
                            ))),
                        },
                    )),
                },
            ))),
            ..PaymentErrorConstructionErrorOverrides::default()
        });
    let construction_incompatible =
        build_payment_error_construction_error(PaymentErrorConstructionErrorOverrides {
            kind: Some(
                PaymentErrorConstructionFailureKind::IncompatibleDispositionForDetail {
                    disposition: PaymentDisposition::ValueRefusal,
                    detail_kind: PaymentRefusalDetailKind::LiveLeaseConflict,
                },
            ),
            unconsumed_inputs: Some(None),
        });
    let id_err_name = PaymentErrorIdentifierError::UnrecognizedName {
        domain: PaymentErrorDomain::Disposition,
        unrecognized_name: "bogus".to_owned(),
    };
    let id_err_wire = PaymentErrorIdentifierError::InvalidWireCode {
        domain: PaymentErrorDomain::ReceiptSlot,
        wire_code: 0_u8,
    };
    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            observation: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    observed_fact_bytes: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
                    ..ObservedServiceSettlementConstructorParamsOverrides::default()
                },
            )),
            ..ObservedSettlementOutcomeConstructorParamsOverrides::default()
        });
    let refusal_variants = [
        (
            PaymentDisposition::ValueRefusal,
            PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::PaymentAsset,
            },
        ),
        (
            PaymentDisposition::PreEffectFailure,
            PaymentRefusalDetail::UnselectedIdentifier {
                identifier: PaymentIdentifier::ContractAsset,
            },
        ),
        (
            PaymentDisposition::SettledPostEffectFailure,
            PaymentRefusalDetail::ReplayedFailure { outcome },
        ),
        (
            PaymentDisposition::PreEffectFailure,
            PaymentRefusalDetail::LiveLeaseConflict,
        ),
        (
            PaymentDisposition::ValueRefusal,
            PaymentRefusalDetail::KeyPayloadMismatch,
        ),
        (
            PaymentDisposition::SettledPostEffectFailure,
            PaymentRefusalDetail::AlreadyClaimedSingleUseOutput,
        ),
        (
            PaymentDisposition::ValueRefusal,
            PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroPaymentAmount),
        ),
    ];

    // Act
    let member_display = format!("{member_error}");
    let mut rendered = vec![
        format!("{member_params:?}"),
        format!("{refusal_params:?}"),
        format!("{member_error:?}"),
        member_display.clone(),
        format!("{split:?}"),
        format!("{construction_disallowed:?}"),
        format!("{construction_disallowed}"),
        format!("{construction_incompatible:?}"),
        format!("{construction_incompatible}"),
        format!("{id_err_name:?}"),
        format!("{id_err_name}"),
        format!("{id_err_wire:?}"),
        format!("{id_err_wire}"),
    ];
    let mut refusal_displays = Vec::new();
    for (disposition, detail) in refusal_variants {
        rendered.push(format!("{detail:?}"));
        rendered.push(format!("{detail}"));
        let err = build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
            disposition: Some(disposition),
            detail: Some(detail),
            unconsumed_inputs: Some(disposition.admits_unconsumed_input_recovery().then(|| {
                build_unconsumed_payment_inputs(UnconsumedPaymentInputsConstructorParamsOverrides {
                    signed_intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                            view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                                EvmSignedIntentViewOverrides {
                                    call_payload: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
                                    signature_bytes: Some(vec![0xDE; 65]),
                                    ..EvmSignedIntentViewOverrides::default()
                                },
                            ))),
                        },
                    )),
                })
            })),
            ..PaymentRefusalErrorParamsOverrides::default()
        });
        let disp = format!("{err}");
        rendered.push(format!("{err:?}"));
        rendered.push(disp.clone());
        refusal_displays.push((disposition, err.recovery_action(), disp));
    }

    // Assert
    let forbidden_markers = [
        "cafebabe",
        "202, 254",
        "dedede",
        "222, 222",
        "bypass",
        "skip_verify",
    ];
    for text in &rendered {
        let lower = text.to_ascii_lowercase();
        for marker in forbidden_markers {
            assert!(
                !lower.contains(marker),
                "secret or bypass marker {marker:?} leaked in formatted output: {text}"
            );
        }
    }
    assert!(member_display.contains("payment-port"));
    assert!(member_display.contains(PaymentDisposition::PreEffectFailure.name()));
    assert!(member_display.contains(PaymentIdentifier::Native.name()));
    assert!(member_display.contains(PaymentOperationKind::CreateLock.name()));
    assert!(member_display.contains(member_error.recovery_action().name()));
    assert!(member_display.contains("signed_intent_evm_eip712"));

    for (disposition, action, text) in refusal_displays {
        assert!(text.contains("payment-port"), "{text}");
        assert!(text.contains(disposition.name()), "{text}");
        assert!(text.contains(action.name()), "{text}");
    }
} // debug_and_display_emit_secret_free_xa04_diagnostics_without_raw_intent_bytes

/// Covers: XA-04, LC-10, BS28, BRANCH-ERROR-SOURCE-CHAIN
/// Contract: Error::source returns Some(opaque_member_source) on MemberSource PaymentError, Some(inner_declaration_error) on PaymentRefusalDetail::Declaration, and None on all other refusal details, PaymentErrorIdentifierError, and PaymentErrorConstructionError.
/// Arrange: member-source PaymentError, Declaration refusal PaymentError, all six non-Declaration refusal PaymentError variants, both PaymentErrorIdentifierError variants, and a PaymentErrorConstructionError.
/// Act: invoke std::error::Error::source() on each error value and downcast returned sources.
/// Assert: MemberSource downcasts to the exact StubPaymentMemberError, Declaration downcasts to the exact PaymentDeclarationError, and all other refusal details and boundary errors return None.
#[test]
fn error_source_chain_preserves_member_source_and_declaration_error() {
    // Arrange
    let expected_stub = build_stub_payment_member_error(StubPaymentMemberErrorOverrides {
        detail: Some("opaque adapter failure".to_owned()),
        ..StubPaymentMemberErrorOverrides::default()
    });
    let member_error = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        source: Some(Box::new(expected_stub.clone())),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let decl_inner = PaymentDeclarationError::ZeroPaymentAmount;
    let decl_error = build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
        disposition: Some(PaymentDisposition::ValueRefusal),
        detail: Some(PaymentRefusalDetail::Declaration(decl_inner.clone())),
        ..PaymentRefusalErrorParamsOverrides::default()
    });
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let sourceless_refusals = [
        build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
            disposition: Some(PaymentDisposition::ValueRefusal),
            detail: Some(PaymentRefusalDetail::ReceiptFormRefusal {
                expected_slot: PaymentReceiptSlot::InputForm,
            }),
            ..PaymentRefusalErrorParamsOverrides::default()
        }),
        build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
            disposition: Some(PaymentDisposition::PreEffectFailure),
            detail: Some(PaymentRefusalDetail::UnselectedIdentifier {
                identifier: PaymentIdentifier::Native,
            }),
            ..PaymentRefusalErrorParamsOverrides::default()
        }),
        build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
            disposition: Some(PaymentDisposition::SettledPostEffectFailure),
            detail: Some(PaymentRefusalDetail::ReplayedFailure { outcome }),
            ..PaymentRefusalErrorParamsOverrides::default()
        }),
        build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
            disposition: Some(PaymentDisposition::PreEffectFailure),
            detail: Some(PaymentRefusalDetail::LiveLeaseConflict),
            ..PaymentRefusalErrorParamsOverrides::default()
        }),
        build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
            disposition: Some(PaymentDisposition::ValueRefusal),
            detail: Some(PaymentRefusalDetail::KeyPayloadMismatch),
            ..PaymentRefusalErrorParamsOverrides::default()
        }),
        build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
            disposition: Some(PaymentDisposition::SettledPostEffectFailure),
            detail: Some(PaymentRefusalDetail::AlreadyClaimedSingleUseOutput),
            ..PaymentRefusalErrorParamsOverrides::default()
        }),
    ];
    let id_err_name = PaymentErrorIdentifierError::UnrecognizedName {
        domain: PaymentErrorDomain::Domain,
        unrecognized_name: "invalid".to_owned(),
    };
    let id_err_wire = PaymentErrorIdentifierError::InvalidWireCode {
        domain: PaymentErrorDomain::Domain,
        wire_code: 99_u8,
    };
    let construction_err =
        build_payment_error_construction_error(PaymentErrorConstructionErrorOverrides::default());

    // Act
    let member_src = member_error
        .source()
        .and_then(|src| src.downcast_ref::<StubPaymentMemberError>());
    let decl_src = decl_error
        .source()
        .and_then(|src| src.downcast_ref::<PaymentDeclarationError>());
    let refusal_sources: Vec<_> = sourceless_refusals
        .iter()
        .map(|err| (err, err.source()))
        .collect();

    // Assert
    assert_eq!(member_src, Some(&expected_stub));
    assert_eq!(decl_src, Some(&decl_inner));
    for (err, source) in refusal_sources {
        assert!(source.is_none(), "{err:?}");
    }
    assert!(id_err_name.source().is_none());
    assert!(id_err_wire.source().is_none());
    assert!(construction_err.source().is_none());
} // error_source_chain_preserves_member_source_and_declaration_error
