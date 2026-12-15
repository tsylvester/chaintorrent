//! Unit tests proving [`EntropyPortParams`], [`EntropyInvocationEnvelope`], [`EntropyPortPayload`], [`EntropyPortReturn`], [`EntropyCallFuture`], [`IEntropyPort`] dynamic dispatch across `&dyn`, `Box<dyn>`, and `Arc<dyn>` handles, and `test-support` builders of [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};

use crate::declaration::{
    EncodeEntropyDrawParamsOverrides, EncodeEntropyRequestParamsOverrides, EntropyDeclaration,
    EntropyDeclarationConstructorParamsOverrides, EntropyDrawFormDescriptorOverrides,
    EntropyDrawViewOverrides, EntropyInputOverrides, EntropyOutputOverrides,
    EntropyPlanParamsOverrides, EntropyRequestFormDescriptorOverrides, build_entropy_declaration,
    build_entropy_draw_form_descriptor, build_entropy_draw_product, build_entropy_draw_view,
    build_entropy_input, build_entropy_output, build_entropy_plan_params,
    build_entropy_request_form_descriptor, build_entropy_request_product,
};
use crate::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides, EntropyRefusalDetail,
    EntropyRefusalParamsOverrides, EntropySlot, build_entropy_member_source_params,
    build_entropy_refusal_params,
};

use super::interface::{
    EntropyCallFuture, EntropyInvocationEnvelope, EntropyPortParams, EntropyPortPayload,
    EntropyPortReturn, IEntropyPort,
};
use super::mock::{
    EntropyPortParamsOverrides, EntropyPortPayloadOverrides, build_entropy_port_params,
    build_entropy_port_payload,
};

const fn assert_send_sync<T: Send + Sync + ?Sized>() {}
const fn assert_send<T: Send>() {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TestOsEntropyError {
    KernelPoolUnavailable,
    DeviceReadInterrupted,
}

impl std::fmt::Display for TestOsEntropyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KernelPoolUnavailable => f.write_str("kernel entropy pool unavailable"),
            Self::DeviceReadInterrupted => f.write_str("os random device read interrupted"),
        }
    }
}

impl std::error::Error for TestOsEntropyError {}

struct YieldOnce {
    yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

pub(super) struct TestBoundedEntropyPort {
    pub(super) declaration: EntropyDeclaration,
    pub(super) fill_byte: u8,
    pub(super) pre_draw_error: Option<TestOsEntropyError>,
}

impl TestBoundedEntropyPort {
    fn evaluate(
        &self,
        params: EntropyPortParams,
        payload: EntropyPortPayload,
    ) -> EntropyPortReturn {
        let EntropyInvocationEnvelope::Fresh(input) = payload.envelope;
        let planned_width = params.plan_params.draw_byte_length;
        if !self
            .declaration
            .draw_bounds()
            .admits_draw_byte_length(planned_width)
            || input.input_forms().request.draw_byte_length() != planned_width
        {
            return Err(EntropyError::from_refusal_detail(
                build_entropy_refusal_params(EntropyRefusalParamsOverrides {
                    disposition: Some(EntropyDisposition::ValueRefusal),
                    detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                        expected_slot: EntropySlot::Request,
                    }),
                }),
            ));
        }
        let accepted_request_form =
            build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
                draw_byte_length: Some(planned_width),
            });
        let view = input
            .request
            .decode_receipt(accepted_request_form)
            .map_err(|_| {
                EntropyError::from_refusal_detail(build_entropy_refusal_params(
                    EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::ValueRefusal),
                        detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: EntropySlot::Request,
                        }),
                    },
                ))
            })?;
        if let Some(source) = self.pre_draw_error {
            return Err(EntropyError::from_member_source(
                build_entropy_member_source_params(
                    source,
                    EntropyMemberSourceParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                    },
                ),
            ));
        }
        let draw_form = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
            draw_byte_length: Some(view.draw_byte_length),
        });
        let random_bytes = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                declared_byte_length: view.draw_byte_length,
            }),
            secret_bytes: Some(vec![self.fill_byte; view.draw_byte_length]),
        });
        let draw_product = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
            form_descriptor: Some(draw_form),
            view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
                random_bytes: Some(random_bytes),
            })),
        });
        Ok(build_entropy_output(EntropyOutputOverrides {
            random_bytes: Some(draw_product),
        }))
    }
}

impl IEntropyPort for TestBoundedEntropyPort {
    fn invoke<'a>(
        &'a self,
        params: EntropyPortParams,
        payload: EntropyPortPayload,
    ) -> EntropyCallFuture<'a> {
        Box::pin(async move {
            YieldOnce { yielded: false }.await;
            self.evaluate(params, payload)
        })
    }
}

pub(super) fn poll_pending_then_ready(
    mut future: EntropyCallFuture<'_>,
) -> Option<EntropyPortReturn> {
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Pending => match future.as_mut().poll(&mut context) {
            Poll::Ready(outcome) => Some(outcome),
            Poll::Pending => None,
        },
        Poll::Ready(_) => None,
    }
}

/// Covers: CR-05
/// Contract: build_entropy_port_params defaults plan_params.draw_byte_length to 32, applies explicit plan_params overrides, dispatches matching widths through IEntropyPort::invoke, and preserves Copy, Eq, Hash, and identifier-free Debug.
/// Arrange: a &dyn IEntropyPort bounded to [16, 64] bytes, default 32-byte and overridden 64-byte EntropyPortParams (plus a duplicate 64-byte instance), and matching 32-byte and 64-byte EntropyPortPayload fixtures.
/// Act: copy the overridden params by value, invoke the port handle with default and copied overridden params, insert all three params into a BTreeSet, and format the copied overridden params with Debug.
/// Assert: default and overridden invocations resolve to 32-byte and 64-byte EntropyOutput form descriptors, plan widths equal 32 and 64 across original and copied values, default and overridden compare unequal while duplicates compare equal and deduplicate to two BTreeSet entries, and Debug renders exact EntropyPortParams fields without identifier fields.
#[test]
fn port_params_builder_and_value_traits_preserve_admitted_draw_width() {
    // Arrange
    let port = TestBoundedEntropyPort {
        declaration: build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(16),
            max_draw_byte_length: Some(64),
            ..Default::default()
        }),
        fill_byte: b'P',
        pre_draw_error: None,
    };
    let handle: &dyn IEntropyPort = &port;
    let default_params = build_entropy_port_params(EntropyPortParamsOverrides::default());
    let overridden_params = build_entropy_port_params(EntropyPortParamsOverrides {
        plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(64),
        })),
    });
    let duplicate_overridden = build_entropy_port_params(EntropyPortParamsOverrides {
        plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(64),
        })),
    });
    let default_payload = build_entropy_port_payload(EntropyPortPayloadOverrides::default());
    let overridden_payload = build_entropy_port_payload(EntropyPortPayloadOverrides {
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(build_entropy_request_product(
                    EncodeEntropyRequestParamsOverrides {
                        form_descriptor: Some(build_entropy_request_form_descriptor(
                            EntropyRequestFormDescriptorOverrides {
                                draw_byte_length: Some(64),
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
    let copied_overridden = overridden_params;
    let default_outcome = poll_pending_then_ready(handle.invoke(default_params, default_payload));
    let overridden_outcome =
        poll_pending_then_ready(handle.invoke(copied_overridden, overridden_payload));
    let mut distinct = BTreeSet::new();
    distinct.insert(default_params);
    distinct.insert(copied_overridden);
    distinct.insert(duplicate_overridden);
    let debug_text = format!("{copied_overridden:?}");

    // Assert
    let default_output = default_outcome
        .expect("EntropyCallFuture suspends once then resolves")
        .expect("default 32-byte params and payload resolve to Ok(EntropyOutput)");
    let overridden_output = overridden_outcome
        .expect("EntropyCallFuture suspends once then resolves")
        .expect("overridden 64-byte params and payload resolve to Ok(EntropyOutput)");
    assert_eq!(
        default_output.output_forms().random_bytes,
        build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
            draw_byte_length: Some(32),
        })
    );
    assert_eq!(
        overridden_output.output_forms().random_bytes,
        build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
            draw_byte_length: Some(64),
        })
    );
    assert_eq!(default_params.plan_params.draw_byte_length, 32);
    assert_eq!(overridden_params.plan_params.draw_byte_length, 64);
    assert_eq!(copied_overridden.plan_params.draw_byte_length, 64);
    assert_ne!(default_params, copied_overridden);
    assert_eq!(copied_overridden, duplicate_overridden);
    assert_eq!(distinct.len(), 2);
    assert_eq!(
        debug_text,
        "EntropyPortParams { plan_params: EntropyPlanParams { draw_byte_length: 64 } }"
    );
} // port_params_builder_and_value_traits_preserve_admitted_draw_width

/// Covers: CR-05
/// Contract: build_entropy_port_payload composes StageExecution idempotency-key and 32-byte EntropyInvocationEnvelope::Fresh defaults, applies selective field overrides, and dispatches valid requests through IEntropyPort::invoke.
/// Arrange: a &dyn IEntropyPort bounded to [16, 64] bytes and a three-row table of default payload (32 bytes), idempotency_key-only overridden payload (InnerFamilyCall at 1_700_000_099_000 ms, 32 bytes), and envelope-only overridden payload (48-byte Fresh request) paired with matching EntropyPortParams.
/// Act: project idempotency_key scope_kind, issued_at_unix_millis, and EntropyInvocationEnvelope::Fresh request width, invoke the port handle with matching params and cloned payload on each row, and compare all three payloads for equality.
/// Assert: each invocation resolves to Ok(EntropyOutput) with the expected SecretRandomBytes draw width, each row matches its expected scope kind, timestamp, and request width with non-overridden defaults preserved, and all three payloads are pairwise distinct.
#[test]
fn port_payload_builder_and_fresh_envelope_apply_selective_field_overrides() {
    // Arrange
    let port = TestBoundedEntropyPort {
        declaration: build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(16),
            max_draw_byte_length: Some(64),
            ..Default::default()
        }),
        fill_byte: b'L',
        pre_draw_error: None,
    };
    let handle: &dyn IEntropyPort = &port;
    let cases = [
        (
            "CR-05:default_payload",
            build_entropy_port_payload(EntropyPortPayloadOverrides::default()),
            build_entropy_port_params(EntropyPortParamsOverrides::default()),
            IdempotencyScopeKind::StageExecution,
            1_700_000_000_000_u64,
            32_usize,
        ),
        (
            "CR-05:key_override_preserves_default_envelope",
            build_entropy_port_payload(EntropyPortPayloadOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
                        issued_at_unix_millis: Some(1_700_000_099_000),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_entropy_port_params(EntropyPortParamsOverrides::default()),
            IdempotencyScopeKind::InnerFamilyCall,
            1_700_000_099_000_u64,
            32_usize,
        ),
        (
            "CR-05:envelope_override_preserves_default_key",
            build_entropy_port_payload(EntropyPortPayloadOverrides {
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
            }),
            build_entropy_port_params(EntropyPortParamsOverrides {
                plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                    draw_byte_length: Some(48),
                })),
            }),
            IdempotencyScopeKind::StageExecution,
            1_700_000_000_000_u64,
            48_usize,
        ),
    ];

    for (case_name, payload, params, expected_scope, expected_issued_at, expected_draw_width) in
        &cases
    {
        let expected_draw_form =
            build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
                draw_byte_length: Some(*expected_draw_width),
            });

        // Act
        let actual_scope = payload.idempotency_key.scope_kind();
        let actual_issued_at = payload.idempotency_key.issued_at_unix_millis();
        let actual_draw_width = match &payload.envelope {
            EntropyInvocationEnvelope::Fresh(input) => {
                input.input_forms().request.draw_byte_length()
            }
        };
        let outcome = poll_pending_then_ready(handle.invoke(*params, payload.clone()));

        // Assert
        let output = outcome
            .expect("EntropyCallFuture suspends once then resolves")
            .expect("matching port params and built payload resolve to Ok(EntropyOutput)");
        assert_eq!(
            output.output_forms().random_bytes,
            expected_draw_form,
            "{case_name}"
        );
        assert_eq!(actual_scope, *expected_scope, "{case_name}");
        assert_eq!(actual_issued_at, *expected_issued_at, "{case_name}");
        assert_eq!(actual_draw_width, *expected_draw_width, "{case_name}");
    }
    assert_ne!(cases[0].1, cases[1].1);
    assert_ne!(cases[0].1, cases[2].1);
    assert_ne!(cases[1].1, cases[2].1);
} // port_payload_builder_and_fresh_envelope_apply_selective_field_overrides

/// Covers: CR-05
/// Contract: &dyn IEntropyPort, Box<dyn IEntropyPort>, and Arc<dyn IEntropyPort> are Send + Sync handles whose invoke method returns a Send EntropyCallFuture<'a> borrowing &'a self and resolving to MemoryOnly secret-wrapped EntropyOutput with form-descriptor-only Debug and Display rendering.
/// Arrange: three TestBoundedEntropyPort instances bounded to [16, 64] bytes wrapped as &dyn IEntropyPort (fill b'K', width 16), Box<dyn IEntropyPort> (fill b'Q', width 24), and Arc<dyn IEntropyPort> (fill b'Z', width 32).
/// Act: invoke each dynamic handle with matching built params and payload, polling each future across Pending to Ready.
/// Assert: static Send + Sync / Send bounds hold, each handle resolves after one Pending suspension to Ok(EntropyOutput) under SecretCustodyClass::MemoryOnly, Debug and Display render descriptor summaries alone without secret canary bytes, and decode_receipt recovers the exact draw bytes while expose_for_custody is refused.
#[test]
fn dyn_entropy_port_handles_dispatch_pending_send_futures_to_memory_only_secret_outputs() {
    // Arrange
    assert_send_sync::<dyn IEntropyPort>();
    assert_send_sync::<Box<dyn IEntropyPort>>();
    assert_send_sync::<Arc<dyn IEntropyPort>>();
    assert_send::<EntropyCallFuture<'_>>();

    let declaration = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
        ..Default::default()
    });
    let borrowed_port = TestBoundedEntropyPort {
        declaration,
        fill_byte: b'K',
        pre_draw_error: None,
    };
    let borrowed_handle: &dyn IEntropyPort = &borrowed_port;
    let boxed_handle: Box<dyn IEntropyPort> = Box::new(TestBoundedEntropyPort {
        declaration,
        fill_byte: b'Q',
        pre_draw_error: None,
    });
    let shared_handle: Arc<dyn IEntropyPort> = Arc::new(TestBoundedEntropyPort {
        declaration,
        fill_byte: b'Z',
        pre_draw_error: None,
    });

    let cases = [
        (
            "CR-05:borrowed_dyn_handle_16",
            borrowed_handle,
            16_usize,
            b'K',
            "KKKK",
            "EntropyDrawProduct { form_descriptor: SecretRandomBytes { draw_byte_length: 16 } }",
            "EntropyDrawProduct(entropy_draw:secret_random_bytes:16B)",
        ),
        (
            "CR-05:boxed_dyn_handle_24",
            boxed_handle.as_ref(),
            24,
            b'Q',
            "QQQQ",
            "EntropyDrawProduct { form_descriptor: SecretRandomBytes { draw_byte_length: 24 } }",
            "EntropyDrawProduct(entropy_draw:secret_random_bytes:24B)",
        ),
        (
            "CR-05:arc_dyn_handle_32",
            shared_handle.as_ref(),
            32,
            b'Z',
            "ZZZZ",
            "EntropyDrawProduct { form_descriptor: SecretRandomBytes { draw_byte_length: 32 } }",
            "EntropyDrawProduct(entropy_draw:secret_random_bytes:32B)",
        ),
    ];

    for (
        case_name,
        handle,
        draw_width,
        expected_fill,
        forbidden_canary,
        expected_debug,
        expected_display,
    ) in cases
    {
        let params = build_entropy_port_params(EntropyPortParamsOverrides {
            plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                draw_byte_length: Some(draw_width),
            })),
        });
        let payload = build_entropy_port_payload(EntropyPortPayloadOverrides {
            envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
                EntropyInputOverrides {
                    request: Some(build_entropy_request_product(
                        EncodeEntropyRequestParamsOverrides {
                            form_descriptor: Some(build_entropy_request_form_descriptor(
                                EntropyRequestFormDescriptorOverrides {
                                    draw_byte_length: Some(draw_width),
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                },
            ))),
            ..Default::default()
        });
        let expected_draw_form =
            build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
                draw_byte_length: Some(draw_width),
            });

        // Act
        let future = handle.invoke(params, payload);
        let outcome = poll_pending_then_ready(future);

        // Assert
        let output = outcome
            .expect("EntropyCallFuture suspends once then resolves")
            .expect("accepted entropy request resolves to Ok(EntropyOutput)");
        assert_eq!(
            output.output_forms().random_bytes,
            expected_draw_form,
            "{case_name}"
        );
        assert_eq!(
            output.output_forms().random_bytes.custody_class(),
            SecretCustodyClass::MemoryOnly,
            "{case_name}"
        );
        let debug_rendered = format!("{:?}", output.random_bytes);
        let display_rendered = format!("{}", output.random_bytes);
        assert_eq!(debug_rendered, expected_debug, "{case_name}");
        assert_eq!(display_rendered, expected_display, "{case_name}");
        assert!(!debug_rendered.contains(forbidden_canary), "{case_name}");
        assert!(!display_rendered.contains(forbidden_canary), "{case_name}");
        let decoded = output
            .random_bytes
            .decode_receipt(expected_draw_form)
            .expect("returned EntropyDrawProduct decodes under accepted form");
        assert_eq!(
            decoded.random_bytes.expose_secret_bytes(),
            vec![expected_fill; draw_width].as_slice(),
            "{case_name}"
        );
        assert_eq!(
            decoded.random_bytes.expose_for_custody(),
            Err(SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::EntropyDraw,
            }),
            "{case_name}"
        );
    }
} // dyn_entropy_port_handles_dispatch_pending_send_futures_to_memory_only_secret_outputs
