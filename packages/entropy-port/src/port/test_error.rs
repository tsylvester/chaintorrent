//! Unit tests proving [`IEntropyPort`] receipt-form and decode `ValueRefusal` refusals and `PreEffectFailure` opaque member-source error recovery of [`super`].

use std::sync::Arc;

use crate::declaration::{
    EncodeEntropyRequestParamsOverrides, EntropyDeclarationConstructorParamsOverrides,
    EntropyDeclarationError, EntropyInputOverrides, EntropyPlanParamsOverrides,
    EntropyRequestFormDescriptorOverrides, build_entropy_declaration, build_entropy_input,
    build_entropy_plan_params, build_entropy_request_form_descriptor,
    build_entropy_request_product, wrap_malformed_entropy_request_product,
};
use crate::error::{
    EntropyCauseKind, EntropyDisposition, EntropyErrorCause,
    EntropyErrorConstructorParamsOverrides, EntropyRefusalDetail, EntropySlot, build_entropy_error,
};

use super::interface::{EntropyInvocationEnvelope, IEntropyPort};
use super::mock::{
    EntropyPortParamsOverrides, EntropyPortPayloadOverrides, build_entropy_port_params,
    build_entropy_port_payload,
};
use super::test::{TestBoundedEntropyPort, TestOsEntropyError, poll_pending_then_ready};

/// Covers: CR-05
/// Contract: IEntropyPort::invoke returns EntropyPortReturn Err(EntropyError) with EntropyDisposition::ValueRefusal and EntropyRefusalDetail::ReceiptFormRefusal { expected_slot: EntropySlot::Request } when plan parameters fall outside member draw bounds, request form descriptors mismatch plan parameters, or request wire bytes fail decode_receipt.
/// Arrange: a &dyn IEntropyPort bounded to [16, 64] bytes and a three-row table covering out-of-bounds 8-byte plan width, 24-vs-32 request descriptor mismatch, and a wrong-tag 0xE1 malformed 24-byte request frame.
/// Act: invoke the dynamic port handle on each row and poll the returned EntropyCallFuture across Pending to Ready.
/// Assert: every row resolves to whole-error equality with ValueRefusal ReceiptFormRefusal { expected_slot: Request }, reports RefusalDetail with zero member source, and downcasts to None.
#[test]
fn dyn_entropy_port_refuses_unaccepted_or_malformed_request_receipts_with_value_refusal() {
    // Arrange
    let port = TestBoundedEntropyPort {
        declaration: build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(16),
            max_draw_byte_length: Some(64),
            ..Default::default()
        }),
        fill_byte: b'R',
        pre_draw_error: None,
    };
    let handle: &dyn IEntropyPort = &port;
    let cases = [
        (
            "CR-05:plan_width_below_member_bounds",
            build_entropy_port_params(EntropyPortParamsOverrides {
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(8),
                })),
            }),
            build_entropy_port_payload(EntropyPortPayloadOverrides {
                envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
                    EntropyInputOverrides {
                        request: Some(build_entropy_request_product(
                            EncodeEntropyRequestParamsOverrides {
                                form_descriptor: Some(build_entropy_request_form_descriptor(
                                    EntropyRequestFormDescriptorOverrides {
                                        draw_byte_length: Some(8),
                                    },
                                )),
                                ..Default::default()
                            },
                        )),
                    },
                ))),
                ..Default::default()
            }),
        ),
        (
            "CR-05:request_descriptor_width_mismatches_plan_params",
            build_entropy_port_params(EntropyPortParamsOverrides {
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(24),
                })),
            }),
            build_entropy_port_payload(EntropyPortPayloadOverrides::default()),
        ),
        (
            "CR-05:malformed_request_encoding_refused_on_decode",
            build_entropy_port_params(EntropyPortParamsOverrides {
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(24),
                })),
            }),
            build_entropy_port_payload(EntropyPortPayloadOverrides {
                envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
                    EntropyInputOverrides {
                        request: Some(wrap_malformed_entropy_request_product(
                            build_entropy_request_form_descriptor(
                                EntropyRequestFormDescriptorOverrides {
                                    draw_byte_length: Some(24),
                                },
                            ),
                            vec![0xE1_u8, 1_u8, 24_u8, 0_u8, 0_u8, 0_u8],
                        )),
                    },
                ))),
                ..Default::default()
            }),
        ),
    ];
    let expected_error = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::ValueRefusal),
        cause: Some(EntropyErrorCause::refusal_detail(
            EntropyRefusalDetail::ReceiptFormRefusal {
                expected_slot: EntropySlot::Request,
            },
        )),
    });

    for (case_name, params, payload) in cases {
        // Act
        let future = handle.invoke(params, payload);
        let outcome = poll_pending_then_ready(future);

        // Assert
        let error = outcome
            .expect("EntropyCallFuture suspends once then resolves")
            .expect_err("invalid or unaccepted receipt must return Err(EntropyError)");
        assert_eq!(error, expected_error, "{case_name}");
        assert_eq!(
            error.disposition(),
            EntropyDisposition::ValueRefusal,
            "{case_name}"
        );
        assert_eq!(
            error.cause_kind(),
            EntropyCauseKind::RefusalDetail,
            "{case_name}"
        );
        assert!(!error.has_member_source(), "{case_name}");
        assert_eq!(
            error.downcast_member_source::<TestOsEntropyError>(),
            None,
            "{case_name}"
        );
    }
} // dyn_entropy_port_refuses_unaccepted_or_malformed_request_receipts_with_value_refusal

/// Covers: CR-05
/// Contract: IEntropyPort::invoke surfaces pre-draw operating-system entropy failures as EntropyError under EntropyDisposition::PreEffectFailure carrying a uniquely owned opaque member source recoverable by reference via downcast_member_source.
/// Arrange: table of two Arc<dyn IEntropyPort> handles configured with distinct TestOsEntropyError faults (KernelPoolUnavailable and DeviceReadInterrupted) over accepted 32-byte requests.
/// Act: invoke each Arc<dyn IEntropyPort> handle with built 32-byte params and payload and poll the returned EntropyCallFuture across Pending to Ready.
/// Assert: each row equals the expected outer PreEffectFailure MemberSource error, reports refusal_detail() == None, rejects mismatched EntropyDeclarationError downcasts, recovers the exact &TestOsEntropyError by reference, and formats secret-free Display text.
#[test]
fn dyn_entropy_port_surfaces_pre_effect_failure_with_recoverable_opaque_member_source() {
    // Arrange
    let declaration = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
        ..Default::default()
    });
    let kernel_handle: Arc<dyn IEntropyPort> = Arc::new(TestBoundedEntropyPort {
        declaration,
        fill_byte: b'X',
        pre_draw_error: Some(TestOsEntropyError::KernelPoolUnavailable),
    });
    let device_handle: Arc<dyn IEntropyPort> = Arc::new(TestBoundedEntropyPort {
        declaration,
        fill_byte: b'Y',
        pre_draw_error: Some(TestOsEntropyError::DeviceReadInterrupted),
    });
    let cases = [
        (
            "CR-05:kernel_pool_unavailable",
            kernel_handle,
            TestOsEntropyError::KernelPoolUnavailable,
            "entropy error (pre_effect_failure): kernel entropy pool unavailable",
        ),
        (
            "CR-05:device_read_interrupted",
            device_handle,
            TestOsEntropyError::DeviceReadInterrupted,
            "entropy error (pre_effect_failure): os random device read interrupted",
        ),
    ];
    let expected_outer = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::PreEffectFailure),
        cause: Some(EntropyErrorCause::member_source(
            EntropyDeclarationError::ZeroDrawByteLength,
        )),
    });

    for (case_name, handle, expected_source, expected_display) in cases {
        let params = build_entropy_port_params(EntropyPortParamsOverrides::default());
        let payload = build_entropy_port_payload(EntropyPortPayloadOverrides::default());

        // Act
        let future = handle.invoke(params, payload);
        let outcome = poll_pending_then_ready(future);

        // Assert
        let error = outcome
            .expect("EntropyCallFuture suspends once then resolves")
            .expect_err("pre-draw fault must return Err(EntropyError)");
        assert_eq!(error, expected_outer, "{case_name}");
        assert_eq!(
            error.disposition(),
            EntropyDisposition::PreEffectFailure,
            "{case_name}"
        );
        assert_eq!(
            error.cause_kind(),
            EntropyCauseKind::MemberSource,
            "{case_name}"
        );
        assert!(error.has_member_source(), "{case_name}");
        assert_eq!(error.refusal_detail(), None, "{case_name}");
        assert_eq!(
            error.downcast_member_source::<EntropyDeclarationError>(),
            None,
            "{case_name}"
        );
        assert_eq!(
            error.downcast_member_source::<TestOsEntropyError>(),
            Some(&expected_source),
            "{case_name}"
        );
        assert_eq!(format!("{error}"), expected_display, "{case_name}");
    }
} // dyn_entropy_port_surfaces_pre_effect_failure_with_recoverable_opaque_member_source
