//! Unit tests proving `<OsEntropyAdapter as IEntropyPort>::invoke` confined kernel CSPRNG failure surfacing (`BRANCH-INVOKE-CSPRNG-FAILURE@v2`), memory-only secret draw output (`BRANCH-INVOKE-DRAW-SUCCESS@v2`), malformed-receipt refusal (`BRANCH-INVOKE-MALFORMED-REQUEST-RECEIPT@v2`), and secret-free `tracing` telemetry via `telemetry_capture::capture::arm`.

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretMaterialKind, SecretWrapperError,
};
use entropy_port::declaration::{
    ENTROPY_REQUEST_ENCODING_TAG, EncodeEntropyRequestParamsOverrides, EntropyDeclarationError,
    EntropyDrawFormDescriptor, EntropyInputOverrides, EntropyPlanParamsOverrides,
    EntropyRequestFormDescriptor, EntropyRequestFormDescriptorOverrides, build_entropy_input,
    build_entropy_plan_params, build_entropy_request_form_descriptor,
    build_entropy_request_product, wrap_malformed_entropy_request_product,
};
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides,
    build_entropy_member_source_params,
};
use entropy_port::port::{
    EntropyInvocationEnvelope, EntropyPortParamsOverrides, EntropyPortPayloadOverrides,
    IEntropyPort, build_entropy_port_params, build_entropy_port_payload,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};
use tracing::Level;

use crate::declaration::{
    OsEntropyDeclarationConstructorParamsOverrides, build_os_entropy_declaration,
};
use crate::error::{OsCsprngFailureOverrides, OsEntropyError, build_os_csprng_failure};

use super::interface::{OS_ENTROPY_INVOKE_SPAN_NAME, OsEntropyAdapter};
use super::test::poll_future_to_completion;
use super::test_invoke::{
    ADAPTER_TELEMETRY_MAX_RECORDS, ADAPTER_TELEMETRY_TARGET, ExpectedMemberWarnCase,
    invoke_and_assert_member_error_warn,
};

/// Covers: CR-05@v2, BRANCH-INVOKE-CSPRNG-FAILURE@v2
/// Contract: when receipt validation and form resolution succeed and fill_os_csprng_bytes returns Err(error), <OsEntropyAdapter as IEntropyPort>::invoke emits a secret-free WARN event carrying disposition="pre_effect_failure", cause_kind="member_source", member_error_kind="kernel_csprng", and request_form (omitting duration_micros) inside the span, drops the span guard synchronously, and surfaces OsEntropyError::KernelCsprng intact.
/// Arrange: 32..=64 InjectedFailure OsEntropyAdapter (custom code 29), accepted 48-byte EntropyPortParams, and accepted 48-byte FreshDraw EntropyPortPayload.
/// Act: invoke the adapter under telemetry_capture::capture::arm and poll the returned EntropyCallFuture.
/// Assert: resolves to PreEffectFailure EntropyError recovering OsEntropyError::KernelCsprng(failure) with requested_byte_length() == 48 and custom code 29, with the span entered and exited once before polling and one child WARN event carrying member_error_kind="kernel_csprng" and omitting duration_micros.
#[test]
fn invoke_surfaces_confined_csprng_failure_as_pre_effect_member_source_with_warn_telemetry() {
    // Arrange
    let declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let adapter = OsEntropyAdapter::new_injected_failure_for_test(declaration, 29);
    let request_form =
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
            draw_byte_length: Some(48),
        });
    let params = build_entropy_port_params(EntropyPortParamsOverrides {
        plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(48),
        })),
    });
    let payload = build_entropy_port_payload(EntropyPortPayloadOverrides {
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(build_entropy_request_product(
                    EncodeEntropyRequestParamsOverrides {
                        form_descriptor: Some(request_form),
                        ..Default::default()
                    },
                )),
            },
        ))),
        ..Default::default()
    });
    let expected_failure = build_os_csprng_failure(OsCsprngFailureOverrides {
        requested_byte_length: Some(48),
        custom_error_code: Some(29),
    });
    let expected_member = OsEntropyError::KernelCsprng(expected_failure);
    let expected_case = ExpectedMemberWarnCase {
        expected_outer: EntropyError::from_member_source(build_entropy_member_source_params(
            expected_member,
            EntropyMemberSourceParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
            },
        )),
        expected_member,
        disposition: "pre_effect_failure",
        member_error_kind: "kernel_csprng",
        request_form,
    };

    // Act
    let actual_error =
        invoke_and_assert_member_error_warn(&adapter, params, payload, &expected_case);

    // Assert
    assert_eq!(
        OsEntropyError::recover_from_entropy_error(&actual_error),
        Some(&expected_member)
    );
    if let Some(OsEntropyError::KernelCsprng(failure)) =
        OsEntropyError::recover_from_entropy_error(&actual_error)
    {
        assert_eq!(failure.requested_byte_length(), 48);
    }
} // invoke_surfaces_confined_csprng_failure_as_pre_effect_member_source_with_warn_telemetry

/// Covers: CR-05@v2, BRANCH-INVOKE-DRAW-SUCCESS@v2
/// Contract: when receipt validation, form resolution, CSPRNG byte fill, and EntropyDrawProduct encoding succeed, <OsEntropyAdapter as IEntropyPort>::invoke emits a secret-free INFO event inside the (run_key, stage_id, member_id) span, drops the span guard synchronously, and resolves to memory-only SecretWrapper-backed EntropyOutput.
/// Arrange: 32..=64 SeededStream OsEntropyAdapter wrapped as Arc<dyn IEntropyPort>, InnerFamilyCall StageIdempotencyKey (0x34 correlation_id, 0x56 stage_identity_digest), and accepted 32-byte EntropyPortParams and EntropyPortPayload.
/// Act: arm telemetry_capture::capture::arm against "adapter_entropy_os::adapter", invoke the Arc<dyn IEntropyPort> handle, snapshot span enter/exit counts before polling, poll the returned EntropyCallFuture, and finish the capture guard.
/// Assert: resolves to Ok(EntropyOutput) with SecretRandomBytes(32) under MemoryOnly EntropyDraw custody refusing expose_for_custody, and emits one child INFO event inside "entropy_port.os.invoke" carrying member_id="os", request_form, and output_form, omitting duration_micros, and containing zero raw secret bytes.
#[test]
fn invoke_draws_memory_only_secret_wrapped_entropy_output_and_emits_secret_free_info_telemetry() {
    // Arrange
    let declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let handle: Arc<dyn IEntropyPort> = Arc::new(OsEntropyAdapter::new_seeded_for_test(
        declaration,
        0x1357_9BDF_2468_ACE0,
    ));
    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
            correlation_id: Some([0x34_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x56_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            ..Default::default()
        });
    let params = build_entropy_port_params(EntropyPortParamsOverrides::default());
    let payload = build_entropy_port_payload(EntropyPortPayloadOverrides {
        idempotency_key: Some(idempotency_key),
        ..Default::default()
    });
    let expected_request_form = EntropyRequestFormDescriptor::FreshDraw {
        draw_byte_length: 32,
    };
    let expected_output_form = EntropyDrawFormDescriptor::SecretRandomBytes {
        draw_byte_length: 32,
    };

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec![ADAPTER_TELEMETRY_TARGET.to_owned()],
        max_records: ADAPTER_TELEMETRY_MAX_RECORDS,
    });
    let future = handle.invoke(params, payload);
    let spans_before_poll = guard.spans();
    let outcome = poll_future_to_completion(future);
    let captured = guard.finish();

    // Assert
    assert_eq!(spans_before_poll.len(), 1);
    assert_eq!(spans_before_poll[0].enter_count, 1);
    assert_eq!(spans_before_poll[0].exit_count, 1);
    let output = outcome.expect("accepted 32-byte draw succeeds");
    assert_eq!(output.output_forms().random_bytes, expected_output_form);
    let decoded = output
        .random_bytes
        .decode_receipt(expected_output_form)
        .expect("output passes decode_receipt");
    let secret_bytes = decoded.random_bytes.expose_secret_bytes().to_vec();
    assert_eq!(secret_bytes.len(), 32);
    assert_eq!(
        decoded.random_bytes.form_descriptor().material_kind(),
        SecretMaterialKind::EntropyDraw
    );
    assert_eq!(
        decoded.random_bytes.form_descriptor().custody_class(),
        SecretCustodyClass::MemoryOnly
    );
    assert_eq!(
        decoded.random_bytes.expose_for_custody(),
        Err(SecretWrapperError::MemoryOnlySecretPersistenceRefused {
            material_kind: SecretMaterialKind::EntropyDraw,
        })
    );

    let secret_hex: String = secret_bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(captured.spans.len(), 1);
    let span = &captured.spans[0];
    assert_eq!(span.name, OS_ENTROPY_INVOKE_SPAN_NAME);
    assert_eq!(span.level, Level::INFO);
    assert_eq!(span.enter_count, 1);
    assert_eq!(span.exit_count, 1);
    assert!(!format!("{:?}", span.fields).contains(&secret_hex));

    assert_eq!(captured.events.len(), 1);
    let event = &captured.events[0];
    assert_eq!(event.level, Level::INFO);
    assert_eq!(event.parent_span_id, Some(span.id));
    assert_eq!(event.field("duration_micros"), None);
    assert_eq!(event.field("member_id"), Some("os"));
    assert_eq!(
        event.field("request_form"),
        Some(expected_request_form.to_string().as_str())
    );
    assert_eq!(
        event.field("output_form"),
        Some(expected_output_form.to_string().as_str())
    );
    assert!(!format!("{:?}", event.fields).contains(&secret_hex));
} // invoke_draws_memory_only_secret_wrapped_entropy_output_and_emits_secret_free_info_telemetry

/// Covers: CR-05@v2, BRANCH-INVOKE-MALFORMED-REQUEST-RECEIPT@v2
/// Contract: when accept_entropy admits the slot descriptors and EntropyRequestProduct::decode_receipt rejects a malformed canonical frame, <OsEntropyAdapter as IEntropyPort>::invoke packages OsEntropyError::RequestReceipt under ValueRefusal prior to any OS CSPRNG read, emits a structured WARN event omitting duration_micros, and drops the span guard synchronously.
/// Arrange: 32..=64 InjectedFailure OsEntropyAdapter, accepted 32-byte EntropyPortParams, and a malformed 32-byte FreshDraw EntropyRequestProduct carrying invalid leading tag 0xFF.
/// Act: invoke the adapter under telemetry_capture::capture::arm and poll the returned EntropyCallFuture.
/// Assert: resolves to ValueRefusal EntropyError recovering OsEntropyError::RequestReceipt(InvalidRequestEncodingTag { expected_tag: 0xE0, actual_tag: 0xFF }), with one "entropy_port.os.invoke" span exited before polling and one child WARN event carrying disposition="value_refusal", cause_kind="member_source", member_error_kind="request_receipt", and request_form="entropy_request:fresh_draw:32B" and omitting duration_micros.
#[test]
fn invoke_refuses_malformed_request_receipt_before_csprng_with_recoverable_member_error() {
    // Arrange
    let declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let adapter = OsEntropyAdapter::new_injected_failure_for_test(declaration, 73);
    let params = build_entropy_port_params(EntropyPortParamsOverrides::default());
    let request_form =
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides::default());
    let malformed_request =
        wrap_malformed_entropy_request_product(request_form, vec![0xFF_u8, 1, 32, 0, 0, 0]);
    let payload = build_entropy_port_payload(EntropyPortPayloadOverrides {
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(malformed_request),
            },
        ))),
        ..Default::default()
    });
    let expected_member =
        OsEntropyError::RequestReceipt(EntropyDeclarationError::InvalidRequestEncodingTag {
            expected_tag: ENTROPY_REQUEST_ENCODING_TAG,
            actual_tag: 0xFF_u8,
        });
    let expected_case = ExpectedMemberWarnCase {
        expected_outer: EntropyError::from_member_source(build_entropy_member_source_params(
            expected_member,
            EntropyMemberSourceParamsOverrides {
                disposition: Some(EntropyDisposition::ValueRefusal),
            },
        )),
        expected_member,
        disposition: "value_refusal",
        member_error_kind: "request_receipt",
        request_form,
    };

    // Act
    let actual_error =
        invoke_and_assert_member_error_warn(&adapter, params, payload, &expected_case);

    // Assert
    let recovered = OsEntropyError::recover_from_entropy_error(&actual_error);
    let recovered_kind = recovered.map(OsEntropyError::kind_name);
    assert_eq!(recovered, Some(&expected_member));
    assert_eq!(recovered_kind, Some("request_receipt"));
} // invoke_refuses_malformed_request_receipt_before_csprng_with_recoverable_member_error
