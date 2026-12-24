//! Unit tests proving `OsClockAdapter::try_new`, read-only accessors, `Debug`, `Send + Sync + 'static`, `ResumeByKey` refusal, `accept_clock_forms` receipt refusals, and `decode_receipt` value refusals for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockRequestForm, ClockRequestProduct,
    ClockRequestProductOverrides, ClockRequestView, ClockStagePlanParamsOverrides,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_request_product,
    build_clock_stage_plan_params, build_freshness_window_bounds, build_retry_backoff_bounds,
    wrap_raw_clock_request_encoding_for_test,
};
use clock_port::error::{
    ClockDisposition, ClockErrorConstructorParamsOverrides, ClockProductSlot, ClockRefusalDetail,
    build_clock_error,
};
use clock_port::port::{
    ClockInvocationEnvelope, ClockPortParamsOverrides, ClockPortPayloadOverrides, IClockPort,
    build_clock_port_params, build_clock_port_payload,
};
use tokio::runtime::Runtime;

use crate::declaration::{
    OsClockDeclarationError, OsClockDeclarationOverrides, build_os_clock_declaration,
};
use crate::error::{OsClockError, OsClockErrorDetail, OsClockFailureKind};
use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, OsClockSettingsOverrides, build_os_clock_settings,
};

use super::interface::{InternalClockBackend, OsClockAdapter};
use super::mock::{
    OsClockAdapterConstructorParamsOverrides, build_os_clock_adapter,
    build_os_clock_adapter_constructor_params,
};

pub(super) fn build_paused_runtime() -> Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("current-thread Tokio runtime with paused virtual clock builds cleanly")
}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ADAPTER-TRY-NEW-AUTHORITY-WIDENING-REFUSED
/// Contract: OsClockAdapter::try_new refuses mismatched settings and declaration handles whose declaration scope exceeds settings.authority_scope() with AuthorityScopeWideningRefused.
/// Arrange: narrower WallClockReadOnly settings paired with a wider WallAndMonotonicReadOnly declaration and cross-domain MonotonicReadOnly settings paired with a WallClockReadOnly declaration.
/// Act: invoke OsClockAdapter::try_new on both mismatched parameter pairs.
/// Assert: both calls return Err(OsClockDeclarationError::AuthorityScopeWideningRefused) preserving exact current_scope and requested_scope.
#[test]
fn try_new_refuses_declaration_scope_exceeding_settings_scope() {
    // Arrange
    let wall_only_settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
        call_deadline_millis: None,
    });
    let wider_declaration = build_os_clock_declaration(OsClockDeclarationOverrides::default());
    let monotonic_only_settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::MonotonicReadOnly),
        call_deadline_millis: None,
    });
    let wall_declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(wall_only_settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
    });

    // Act
    let wider_outcome = OsClockAdapter::try_new(build_os_clock_adapter_constructor_params(
        OsClockAdapterConstructorParamsOverrides {
            settings: Some(wall_only_settings),
            declaration: Some(wider_declaration),
        },
    ));
    let cross_domain_outcome = OsClockAdapter::try_new(build_os_clock_adapter_constructor_params(
        OsClockAdapterConstructorParamsOverrides {
            settings: Some(monotonic_only_settings),
            declaration: Some(wall_declaration),
        },
    ));

    // Assert
    assert_eq!(
        wider_outcome.err(),
        Some(OsClockDeclarationError::AuthorityScopeWideningRefused {
            current_scope: ClockAuthorityScope::WallClockReadOnly,
            requested_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
        })
    );
    assert_eq!(
        cross_domain_outcome.err(),
        Some(OsClockDeclarationError::AuthorityScopeWideningRefused {
            current_scope: ClockAuthorityScope::MonotonicReadOnly,
            requested_scope: ClockAuthorityScope::WallClockReadOnly,
        })
    );
} // try_new_refuses_declaration_scope_exceeding_settings_scope

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ADAPTER-TRY-NEW-VALID, BRANCH-OS-CLOCK-ADAPTER-INSPECT-SETTINGS, BRANCH-OS-CLOCK-ADAPTER-INSPECT-DECLARATION, BRANCH-OS-CLOCK-ADAPTER-INSPECT-CLOCK-DECLARATION, BRANCH-OS-CLOCK-ADAPTER-DEBUG
/// Contract: OsClockAdapter::try_new constructs a Send+Sync+'static adapter both outside and inside a Tokio runtime, exposes settings/declaration/clock_declaration accessors, and formats non-exhaustive Debug output omitting the private clock origin and backend.
/// Arrange: default constructor params and wider settings with a narrower declaration, all constructed outside any Tokio runtime, plus a paused Tokio runtime.
/// Act: construct both adapters via try_new and build_os_clock_adapter, one outside any Tokio runtime and one inside the paused runtime, inspect accessors, and format Debug.
/// Assert: OsClockAdapter is Send+Sync+'static, construction succeeds outside and inside Tokio, accessors on both adapters return exact settings/declaration/clock_declaration, and Debug contains "OsClockAdapter", "settings", "declaration", and ".." but neither "monotonic_origin" nor "backend".
#[test]
fn try_new_accessors_and_debug_work_outside_and_inside_tokio_runtime() {
    // Arrange
    assert_send_sync_static::<OsClockAdapter>();
    let default_params = build_os_clock_adapter_constructor_params(
        OsClockAdapterConstructorParamsOverrides::default(),
    );
    let wider_settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let narrower_declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(wider_settings),
        narrowed_authority_scope: Some(Some(ClockAuthorityScope::WallClockReadOnly)),
        accepted_request_forms: Some(BTreeSet::from([ClockRequestForm::WallClockSample])),
    });
    let runtime = build_paused_runtime();

    // Act
    let outside_adapter =
        build_os_clock_adapter(OsClockAdapterConstructorParamsOverrides::default());
    let inside_adapter = runtime
        .block_on(async {
            OsClockAdapter::try_new(build_os_clock_adapter_constructor_params(
                OsClockAdapterConstructorParamsOverrides {
                    settings: Some(wider_settings),
                    declaration: Some(narrower_declaration.clone()),
                },
            ))
        })
        .expect("wider settings permit narrower declaration");
    let debug_text = format!("{outside_adapter:?}");

    // Assert
    assert_eq!(outside_adapter.settings(), default_params.settings);
    assert_eq!(outside_adapter.declaration(), &default_params.declaration);
    assert_eq!(
        outside_adapter.clock_declaration(),
        default_params.declaration.clock_declaration()
    );
    assert_eq!(inside_adapter.settings(), wider_settings);
    assert_eq!(inside_adapter.declaration(), &narrower_declaration);
    assert_eq!(
        inside_adapter.clock_declaration(),
        narrower_declaration.clock_declaration()
    );
    assert!(debug_text.contains("OsClockAdapter"));
    assert!(debug_text.contains("settings"));
    assert!(debug_text.contains("declaration"));
    assert!(debug_text.contains(".."));
    assert!(!debug_text.contains("monotonic_origin"));
    assert!(!debug_text.contains("backend"));
} // try_new_accessors_and_debug_work_outside_and_inside_tokio_runtime

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-INVOKE-RESUME-BY-KEY-REFUSED
/// Contract: <OsClockAdapter as IClockPort>::invoke refuses ClockInvocationEnvelope::ResumeByKey fail-closed on ClockProductSlot::RequestInput ahead of any OS clock call.
/// Arrange: four-form OsClockAdapter configured with OperationalDeadlineExpired backend (proving backend is never reached on ResumeByKey) and a valid WallClockSample stage plan with ResumeByKey envelope.
/// Act: invoke &dyn IClockPort with ClockInvocationEnvelope::ResumeByKey inside a paused Tokio runtime.
/// Assert: returns Err(ClockError) equal to ValueRefusal ReceiptFormRefusal on RequestInput with member_source() None (not PreEffectFailure from the fault backend).
#[test]
fn invoke_refuses_resume_by_key_fail_closed_ahead_of_backend() {
    // Arrange
    let runtime = build_paused_runtime();
    let expected_error = build_clock_error(ClockErrorConstructorParamsOverrides::default());
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: None,
    });

    // Act
    let actual_error = runtime.block_on(async {
        let adapter = OsClockAdapter::with_test_backend(
            build_os_clock_adapter_constructor_params(OsClockAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration),
            }),
            InternalClockBackend::OperationalDeadlineExpired,
        )
        .expect("matching settings and declaration construct adapter");
        let port: &dyn IClockPort = &adapter;
        port.invoke(
            build_clock_port_params(ClockPortParamsOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::ResumeByKey),
            }),
        )
        .await
        .expect_err("ResumeByKey must refuse fail-closed")
    });

    // Assert
    assert_eq!(actual_error, expected_error);
    assert_eq!(actual_error.disposition(), ClockDisposition::ValueRefusal);
    assert_eq!(
        actual_error.refusal_detail(),
        Some(&ClockRefusalDetail::ReceiptFormRefusal {
            expected_slot: ClockProductSlot::RequestInput,
        })
    );
    assert!(actual_error.member_source().is_none());
} // invoke_refuses_resume_by_key_fail_closed_ahead_of_backend

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-INVOKE-RECEIPT-FORM-REFUSED
/// Contract: <OsClockAdapter as IClockPort>::invoke refuses every accept_clock_forms refusal (StageScopeDeniesOperation, InsufficientGrantedAuthority, RequestedFormNotDeclared, UnacceptedSlotDescriptor, InputDivergesFromStagePlan) fail-closed on RequestInput ahead of decode and OS calls.
/// Arrange: WallAndMonotonicReadOnly adapter with OperationalDeadlineExpired backend, five cases exercising every ClockCompositionRefusal variant, and a sixth plan-divergent case carrying undecodable request bytes.
/// Act: invoke &dyn IClockPort across all six refusal cases inside a paused Tokio runtime.
/// Assert: every case returns Err(ClockError) equal to ValueRefusal ReceiptFormRefusal on RequestInput with member_source() None.
#[test]
fn invoke_refuses_all_accept_clock_forms_refusal_cases_before_decode_and_backend() {
    // Arrange
    let runtime = build_paused_runtime();
    let expected_error = build_clock_error(ClockErrorConstructorParamsOverrides::default());
    let undeclared_freshness = ClockRequestForm::FreshnessWindowCheck(
        build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
            declared_window_millis: Some(12_345_u64),
            stricter_local_cap_millis: Some(None),
        }),
    );
    let retry_form = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides::default(),
    ));
    let cases = [
        (
            "StageScopeDeniesOperation (BRANCH-OS-CLOCK-INVOKE-RECEIPT-FORM-REFUSED)",
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::MonotonicReadOnly),
                        requested_form: Some(ClockRequestForm::WallClockSample),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides::default()),
        ),
        (
            "InsufficientGrantedAuthority (BRANCH-OS-CLOCK-INVOKE-RECEIPT-FORM-REFUSED)",
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(
                            ClockAuthorityScope::WallAndMonotonicReadAndWait,
                        ),
                        requested_form: Some(ClockRequestForm::WallClockSample),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides::default()),
        ),
        (
            "RequestedFormNotDeclared (BRANCH-OS-CLOCK-INVOKE-RECEIPT-FORM-REFUSED)",
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: None,
                        requested_form: Some(undeclared_freshness),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                    ClockRequestProductOverrides {
                        form: Some(undeclared_freshness),
                        view: Some(ClockRequestView::FreshnessWindowCheck {
                            anchor_millis: 1_700_000_000_000_u64,
                            require_nonzero_unix_anchor: true,
                        }),
                    },
                ))),
            }),
        ),
        (
            "UnacceptedSlotDescriptor (BRANCH-OS-CLOCK-INVOKE-RECEIPT-FORM-REFUSED)",
            build_clock_port_params(ClockPortParamsOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                    ClockRequestProductOverrides {
                        form: Some(retry_form),
                        view: None,
                    },
                ))),
            }),
        ),
        (
            "InputDivergesFromStagePlan (BRANCH-OS-CLOCK-INVOKE-RECEIPT-FORM-REFUSED)",
            build_clock_port_params(ClockPortParamsOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                    ClockRequestProductOverrides {
                        form: Some(ClockRequestForm::MonotonicSample),
                        view: Some(ClockRequestView::MonotonicSample),
                    },
                ))),
            }),
        ),
        (
            "refusal ahead of decode (BRANCH-OS-CLOCK-INVOKE-RECEIPT-FORM-REFUSED)",
            build_clock_port_params(ClockPortParamsOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(
                    wrap_raw_clock_request_encoding_for_test(
                        ClockRequestForm::MonotonicSample,
                        vec![b'X', b'X', 1_u8, 1_u8],
                    ),
                )),
            }),
        ),
    ];

    runtime.block_on(async {
        let adapter = OsClockAdapter::with_test_backend(
            build_os_clock_adapter_constructor_params(
                OsClockAdapterConstructorParamsOverrides::default(),
            ),
            InternalClockBackend::OperationalDeadlineExpired,
        )
        .expect("default params build read-only adapter");
        let port: &dyn IClockPort = &adapter;
        for (case_name, port_params, port_payload) in cases {
            // Act
            let actual_error = port
                .invoke(port_params, port_payload)
                .await
                .expect_err("receipt refusal must fail closed");

            // Assert
            assert_eq!(actual_error, expected_error, "{case_name}");
            assert_eq!(
                actual_error.refusal_detail(),
                Some(&ClockRefusalDetail::ReceiptFormRefusal {
                    expected_slot: ClockProductSlot::RequestInput,
                }),
                "{case_name}"
            );
            assert!(actual_error.member_source().is_none(), "{case_name}");
        }
    });
} // invoke_refuses_all_accept_clock_forms_refusal_cases_before_decode_and_backend

/// Covers: XA-06, XA-10, BRANCH-OS-CLOCK-INVOKE-DECODE-VALUE-REFUSAL
/// Contract: <OsClockAdapter as IClockPort>::invoke wraps ClockRequestProduct::decode_receipt errors in OsClockError::from(source).into_clock_error() with ValueRefusal ahead of OS clock calls.
/// Arrange: four-form adapter with OperationalDeadlineExpired backend and a malformed raw WallClockSample ClockRequestProduct carrying wrong magic bytes.
/// Act: invoke &dyn IClockPort with the corrupt ClockRequestProduct inside a paused Tokio runtime.
/// Assert: returns the expected whole Err(ClockError) with ValueRefusal, refusal_detail() == None, and downcast_member_source::<OsClockError>() recovering the expected OsClockError with kind OsClockFailureKind::ClockDeclaration and detail OsClockErrorDetail::ClockDeclaration(ClockDeclarationError::InvalidDomainMagic { actual_magic: *b"XX" }).
#[test]
fn invoke_maps_corrupt_request_decode_receipt_to_os_clock_value_refusal() {
    // Arrange
    let runtime = build_paused_runtime();
    let corrupt_product: ClockRequestProduct = wrap_raw_clock_request_encoding_for_test(
        ClockRequestForm::WallClockSample,
        vec![b'X', b'X', 1_u8, 1_u8],
    );
    let expected_os_error = OsClockError::from(ClockDeclarationError::InvalidDomainMagic {
        actual_magic: *b"XX",
    });
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: None,
    });

    // Act
    let actual_error = runtime.block_on(async {
        let adapter = OsClockAdapter::with_test_backend(
            build_os_clock_adapter_constructor_params(OsClockAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration),
            }),
            InternalClockBackend::OperationalDeadlineExpired,
        )
        .expect("matching settings and declaration construct adapter");
        let port: &dyn IClockPort = &adapter;
        port.invoke(
            build_clock_port_params(ClockPortParamsOverrides::default()),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(corrupt_product)),
            }),
        )
        .await
        .expect_err("corrupt request bytes must fail decode_receipt")
    });

    // Assert
    assert_eq!(actual_error, expected_os_error.into_clock_error());
    assert_eq!(actual_error.disposition(), ClockDisposition::ValueRefusal);
    assert_eq!(actual_error.refusal_detail(), None);
    let recovered = actual_error
        .downcast_member_source::<OsClockError>()
        .expect("opaque member source downcasts to OsClockError");
    assert_eq!(recovered, &expected_os_error);
    assert_eq!(recovered.kind(), OsClockFailureKind::ClockDeclaration);
    assert_eq!(
        recovered.detail(),
        OsClockErrorDetail::ClockDeclaration(ClockDeclarationError::InvalidDomainMagic {
            actual_magic: *b"XX",
        })
    );
} // invoke_maps_corrupt_request_decode_receipt_to_os_clock_value_refusal
