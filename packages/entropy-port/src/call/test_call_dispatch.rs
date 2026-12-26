//! Unit tests proving [`super::call_entropy`] dispatch and error fidelity across `BRANCH-CALL-UNSELECTED-IDENTIFIER@v4`, `BRANCH-CALL-DISPATCH-MEMBER-SUCCESS@v4`, and `BRANCH-CALL-DISPATCH-MEMBER-ERROR@v4`.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    EncodeEntropyDrawParamsOverrides, EncodeEntropyRequestParamsOverrides,
    EntropyDeclarationConstructorParamsOverrides, EntropyDrawFormDescriptorOverrides,
    EntropyDrawViewOverrides, EntropyIdentifier, EntropyInputOverrides,
    EntropyOutputFormsOverrides, EntropyOutputOverrides, EntropyPlanParamsOverrides,
    EntropyRequestFormDescriptorOverrides, build_entropy_declaration,
    build_entropy_draw_form_descriptor, build_entropy_draw_product, build_entropy_draw_view,
    build_entropy_input, build_entropy_output, build_entropy_output_forms,
    build_entropy_plan_params, build_entropy_request_form_descriptor,
    build_entropy_request_product,
};
use crate::error::{
    EntropyCauseKind, EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides,
    EntropyRefusalDetail, EntropyRefusalParamsOverrides, EntropySlot,
    build_entropy_member_source_params, build_entropy_refusal_params,
};
use crate::port::{
    EntropyInvocationEnvelope, EntropyPortParamsOverrides, EntropyPortPayloadOverrides,
    build_entropy_port_params, build_entropy_port_payload,
};

use super::call_entropy;
use super::interface::{EntropyCallFn, EntropyMemberMap};
use super::mock::{
    EntropyCallDepsOverrides, EntropyCallParamsOverrides, build_entropy_call_deps,
    build_entropy_call_params,
};
use super::test::{
    TestEntropyMemberPort, TestMemberFault, TestMemberRngError, poll_future_to_completion,
};

/// Covers: CR-05@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v4
/// Contract: when params.identifier is absent from deps.members, call_entropy refuses dispatch before any port call with PreEffectFailure UnselectedIdentifier.
/// Arrange: empty EntropyCallDeps, 48-byte Os EntropyCallParams, and 48-byte EntropyPortPayload.
/// Act: evaluate call_entropy and poll the returned EntropyCallFuture to completion.
/// Assert: outcome equals Err(PreEffectFailure, UnselectedIdentifier { identifier: Os }) with RefusalDetail cause_kind and None downcast_member_source.
#[test]
fn call_entropy_refuses_unselected_identifier_before_port_invocation() {
    // Arrange
    let empty_deps =
        build_entropy_call_deps(EntropyMemberMap::new(), EntropyCallDepsOverrides::default());
    let params = build_entropy_call_params(EntropyCallParamsOverrides {
        identifier: Some(EntropyIdentifier::Os),
        plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(48),
        })),
    });
    let payload = build_entropy_port_payload(EntropyPortPayloadOverrides {
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(build_entropy_request_product(
                    EncodeEntropyRequestParamsOverrides {
                        form_descriptor: Some(build_entropy_request_form_descriptor(
                            EntropyRequestFormDescriptorOverrides {
                                draw_byte_length: Some(48),
                            },
                        )),
                        ..Default::default()
                    },
                )),
            },
        ))),
        ..Default::default()
    });
    let expected_error = EntropyError::from_refusal_detail(build_entropy_refusal_params(
        EntropyRefusalParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            detail: Some(EntropyRefusalDetail::UnselectedIdentifier {
                identifier: EntropyIdentifier::Os,
            }),
        },
    ));

    // Act
    let outcome = poll_future_to_completion(call_entropy(&empty_deps, params, payload));

    // Assert
    let actual_error = outcome.expect_err("unselected Os identifier must be refused");
    assert_eq!(actual_error, expected_error);
    assert_eq!(actual_error.cause_kind(), EntropyCauseKind::RefusalDetail);
    assert_eq!(
        actual_error.downcast_member_source::<TestMemberRngError>(),
        None
    );
} // call_entropy_refuses_unselected_identifier_before_port_invocation

/// Covers: CR-05@v3, BRANCH-CALL-DISPATCH-MEMBER-SUCCESS@v4
/// Contract: when params.identifier resolves a registered IEntropyPort member whose invoke returns Ok(output), call_entropy projects params.plan_params into EntropyPortParams without relaying params.identifier, polls across suspension, and forwards EntropyOutput intact.
/// Arrange: EntropyCallFn bound to call_entropy, a suspending TestEntropyMemberPort (fill_byte 0x7E) registered under Os, 24-byte Os EntropyCallParams, and 24-byte EntropyPortPayload.
/// Act: poll call_entropy once to Poll::Pending and poll a second time to Poll::Ready.
/// Assert: first poll yields Pending; second poll yields Ready(Ok(expected_output)) with 24-byte EntropyOutputForms and projected 24-byte EntropyPortParams recorded once on the member.
#[test]
fn call_entropy_dispatches_selected_member_across_await_and_forwards_output_intact() {
    // Arrange
    let call_fn: EntropyCallFn = call_entropy;
    let member_port = Arc::new(TestEntropyMemberPort::new(
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
        0x7E_u8,
        true,
        TestMemberFault::None,
    ));
    let mut members = EntropyMemberMap::new();
    let cloned_port = Arc::clone(&member_port);
    let port_dyn: Arc<dyn crate::port::IEntropyPort> = cloned_port;
    members.insert(EntropyIdentifier::Os, port_dyn);
    let deps = build_entropy_call_deps(members, EntropyCallDepsOverrides::default());
    let plan_params = build_entropy_plan_params(EntropyPlanParamsOverrides {
        draw_byte_length: Some(24),
    });
    let params = build_entropy_call_params(EntropyCallParamsOverrides {
        identifier: Some(EntropyIdentifier::Os),
        plan_params: Some(plan_params),
    });
    let payload = build_entropy_port_payload(EntropyPortPayloadOverrides {
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(build_entropy_request_product(
                    EncodeEntropyRequestParamsOverrides {
                        form_descriptor: Some(build_entropy_request_form_descriptor(
                            EntropyRequestFormDescriptorOverrides {
                                draw_byte_length: Some(24),
                            },
                        )),
                        ..Default::default()
                    },
                )),
            },
        ))),
        ..Default::default()
    });

    // Act
    let mut cx = Context::from_waker(Waker::noop());
    let mut future = call_fn(&deps, params, payload);
    let first_was_pending = matches!(future.as_mut().poll(&mut cx), Poll::Pending);
    let second_poll = future.as_mut().poll(&mut cx);

    // Assert
    assert!(first_was_pending);
    let expected_draw_form =
        build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
            draw_byte_length: Some(24),
        });
    let expected_output = build_entropy_output(EntropyOutputOverrides {
        random_bytes: Some(build_entropy_draw_product(
            EncodeEntropyDrawParamsOverrides {
                form_descriptor: Some(expected_draw_form),
                view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
                    random_bytes: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                                declared_byte_length: 24,
                            }),
                            secret_bytes: Some(vec![0x7E_u8; 24]),
                        },
                    )),
                })),
            },
        )),
    });
    assert_eq!(second_poll, Poll::Ready(Ok(expected_output)));
    if let Poll::Ready(Ok(ref actual_output)) = second_poll {
        assert_eq!(
            actual_output.output_forms(),
            build_entropy_output_forms(EntropyOutputFormsOverrides {
                random_bytes: Some(expected_draw_form),
            })
        );
    }
    assert_eq!(member_port.invocation_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        *member_port
            .last_port_params
            .lock()
            .expect("last_port_params mutex not poisoned"),
        Some(build_entropy_port_params(EntropyPortParamsOverrides {
            plan_params: Some(plan_params),
        }))
    );
} // call_entropy_dispatches_selected_member_across_await_and_forwards_output_intact

struct MemberErrorDispatchCase {
    label: &'static str,
    fault: TestMemberFault,
    error: EntropyError,
    cause_kind: EntropyCauseKind,
    member_source: Option<TestMemberRngError>,
}

/// Covers: CR-05@v3, BRANCH-CALL-DISPATCH-MEMBER-ERROR@v4
/// Contract: when the selected IEntropyPort member resolves to Err(error), call_entropy forwards EntropyError intact across ValueRefusal and PreEffectFailure dispositions while preserving opaque member-source type recovery.
/// Arrange: three-row MemberErrorDispatchCase table covering PreEffectFailure with opaque TestMemberRngError::OsPoolNotSeeded, ValueRefusal with ReceiptFormRefusal { expected_slot: Request }, and PreEffectFailure with LiveLeaseConflict, paired per row with a suspending TestEntropyMemberPort and 32-byte built EntropyCallParams and EntropyPortPayload.
/// Act: for each row, evaluate call_entropy and poll the returned EntropyCallFuture to completion.
/// Assert: each row resolves to Err equal to expected.error with matching cause_kind and downcast_member_source recovery.
#[test]
fn call_entropy_surfaces_member_errors_intact_preserving_opaque_sources() {
    // Arrange
    let cases = [
        MemberErrorDispatchCase {
            label: "BRANCH-CALL-DISPATCH-MEMBER-ERROR@v4:opaque-member-source",
            fault: TestMemberFault::FailOnWidthWithSource {
                trigger_width: 32,
                source: TestMemberRngError::OsPoolNotSeeded,
            },
            error: EntropyError::from_member_source(build_entropy_member_source_params(
                TestMemberRngError::OsPoolNotSeeded,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                },
            )),
            cause_kind: EntropyCauseKind::MemberSource,
            member_source: Some(TestMemberRngError::OsPoolNotSeeded),
        },
        MemberErrorDispatchCase {
            label: "BRANCH-CALL-DISPATCH-MEMBER-ERROR@v4:receipt-form-refusal-request-slot",
            fault: TestMemberFault::AlwaysFailWithRefusal {
                disposition: EntropyDisposition::ValueRefusal,
                detail: EntropyRefusalDetail::ReceiptFormRefusal {
                    expected_slot: EntropySlot::Request,
                },
            },
            error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                EntropyRefusalParamsOverrides {
                    disposition: Some(EntropyDisposition::ValueRefusal),
                    detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                        expected_slot: EntropySlot::Request,
                    }),
                },
            )),
            cause_kind: EntropyCauseKind::RefusalDetail,
            member_source: None,
        },
        MemberErrorDispatchCase {
            label: "BRANCH-CALL-DISPATCH-MEMBER-ERROR@v4:live-lease-conflict",
            fault: TestMemberFault::AlwaysFailWithRefusal {
                disposition: EntropyDisposition::PreEffectFailure,
                detail: EntropyRefusalDetail::LiveLeaseConflict,
            },
            error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                EntropyRefusalParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                    detail: Some(EntropyRefusalDetail::LiveLeaseConflict),
                },
            )),
            cause_kind: EntropyCauseKind::RefusalDetail,
            member_source: None,
        },
    ];

    for case in cases {
        let member_port = Arc::new(TestEntropyMemberPort::new(
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
            0x44_u8,
            true,
            case.fault,
        ));
        let mut members = EntropyMemberMap::new();
        let port_dyn: Arc<dyn crate::port::IEntropyPort> = member_port;
        members.insert(EntropyIdentifier::Os, port_dyn);
        let deps = build_entropy_call_deps(members, EntropyCallDepsOverrides::default());
        let params = build_entropy_call_params(EntropyCallParamsOverrides::default());
        let payload = build_entropy_port_payload(EntropyPortPayloadOverrides::default());

        // Act
        let outcome = poll_future_to_completion(call_entropy(&deps, params, payload));

        // Assert
        let label = case.label;
        let actual_error = outcome.expect_err(label);
        assert_eq!(actual_error, case.error, "{label}");
        assert_eq!(actual_error.cause_kind(), case.cause_kind, "{label}");
        assert_eq!(
            actual_error.downcast_member_source::<TestMemberRngError>(),
            case.member_source.as_ref(),
            "{label}"
        );
    }
} // call_entropy_surfaces_member_errors_intact_preserving_opaque_sources
