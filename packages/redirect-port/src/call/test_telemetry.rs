//! Unit tests verifying direct `tracing` span fields, structured outcome events, multi-poll span re-entry, and secret-free metadata emission for [`super::call_redirect`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use crate::declaration::{
    RedirectBackupPolicy, RedirectConsentInput, RedirectExecutionPayloadOverrides,
    RedirectInputOverrides, RedirectInvocationEnvelope, RedirectMemberDeclarationParamsOverrides,
    RedirectOperationKind, RedirectScope, RedirectStagePlanParamsOverrides,
    build_redirect_execution_payload, build_redirect_input, build_redirect_member_declaration,
    build_redirect_stage_plan_params,
};

use super::call_redirect;
use super::mock::{
    RedirectCallDepsOverrides, RedirectCallParamsOverrides, build_redirect_call_deps,
    build_redirect_call_params,
};
use super::test_harness::{TestPortBehavior, TestRedirectPort};
use super::test_telemetry_harness::{
    CallTelemetrySubscriber, SENTINEL_NONCE_BYTES, SENTINEL_SECRET_SUBSTRING,
    TELEMETRY_CORRELATION_ID, TELEMETRY_STAGE_DIGEST,
};

/// Covers: SI-07, IC-06, BRANCH-CALL-FRESH-AND-RESUME-SUCCESS
/// Contract: call_redirect instruments every call in a `redirect_port.call` tracing span carrying lowercase-hex run_key and stage_id plus canonical member_id, execution_scope, operation, scope, and backup_policy, re-entering across Poll::Pending and emitting one secret-free Ok event carrying duration_micros, lifecycle_state, and baseline_state.
/// Arrange: a YieldOnceConformant port registered under Npm, a Fresh BackupAndApply payload carrying sentinel nonce bytes, and telemetry correlation/stage digests.
/// Act: capture tracing spans and events across call_redirect.
/// Assert: returns Ok for BackupAndApply, span carries all 7 canonical fields with enter_count >= 2, INFO outcome event carries outcome = "ok", duration_micros, lifecycle_state = "provisional_applied", and baseline_state = "prior_present", and both span and event emit zero Debug fields and zero sentinel nonce bytes.
#[test]
fn call_redirect_success_telemetry_emits_canonical_span_and_ok_event() -> Result<(), String> {
    // Arrange
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let port = TestRedirectPort::new_handle(declaration, TestPortBehavior::YieldOnceConformant);
    let deps = build_redirect_call_deps(port, RedirectCallDepsOverrides::default());
    let params = build_redirect_call_params(RedirectCallParamsOverrides {
        plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                operation: Some(RedirectOperationKind::BackupAndApply),
                scope: Some(RedirectScope::Project),
                backup_policy: Some(RedirectBackupPolicy::FailClosedOnConfigDrift),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some(TELEMETRY_CORRELATION_ID),
            stage_identity_digest: Some(TELEMETRY_STAGE_DIGEST),
            ..Default::default()
        },
    );
    let sentinel_nonce =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: SENTINEL_NONCE_BYTES.len(),
            }),
            material: Some(SingleUseMaterial::Public(SENTINEL_NONCE_BYTES.to_vec())),
        });
    let payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        idempotency_key: Some(key),
        envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
            build_redirect_input(RedirectInputOverrides {
                consent: Some(RedirectConsentInput::PresenceConfirmed {
                    presence_nonce: sentinel_nonce,
                }),
                ..Default::default()
            }),
        ))),
    });
    let expected_run_key = "ab".repeat(32);
    let expected_stage_id = "cd".repeat(64);

    // Act
    let captured = CallTelemetrySubscriber::capture_ok(|| call_redirect(&deps, params, payload))?;

    // Assert
    assert_eq!(
        captured.outcome.operation,
        RedirectOperationKind::BackupAndApply
    );
    assert_eq!(captured.event.level, tracing::Level::INFO);
    assert!(captured.span.enter_count >= 2);
    assert_eq!(
        captured.span.fields.str_field("run_key"),
        Some(expected_run_key.as_str())
    );
    assert_eq!(
        captured.span.fields.str_field("stage_id"),
        Some(expected_stage_id.as_str())
    );
    assert_eq!(captured.span.fields.str_field("member_id"), Some("npm"));
    assert_eq!(
        captured.span.fields.str_field("execution_scope"),
        Some("stage_execution")
    );
    assert_eq!(
        captured.span.fields.str_field("operation"),
        Some("backup_and_apply")
    );
    assert_eq!(captured.span.fields.str_field("scope"), Some("project"));
    assert_eq!(
        captured.span.fields.str_field("backup_policy"),
        Some("fail_closed_on_config_drift")
    );
    assert_eq!(captured.event.fields.str_field("outcome"), Some("ok"));
    assert!(captured.event.fields.u64_field("duration_micros").is_some());
    assert_eq!(
        captured.event.fields.str_field("lifecycle_state"),
        Some("provisional_applied")
    );
    assert_eq!(
        captured.event.fields.str_field("baseline_state"),
        Some("prior_present")
    );
    assert!(captured.span.fields.debug_fields.is_empty());
    assert!(captured.event.fields.debug_fields.is_empty());
    assert!(
        !captured
            .span
            .fields
            .contains_substring(SENTINEL_SECRET_SUBSTRING)
    );
    assert!(
        !captured
            .event
            .fields
            .contains_substring(SENTINEL_SECRET_SUBSTRING)
    );
    Ok(())
} // call_redirect_success_telemetry_emits_canonical_span_and_ok_event

/// Covers: SI-07, IC-06, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-DISALLOWED-EXECUTION-SCOPE, BRANCH-CALL-PORT-ERROR-PROPAGATED, BRANCH-CALL-OUTPUT-RECEIPT-REFUSED
/// Contract: call_redirect emits secret-free Err events carrying disposition, cause_kind, optional refusal_kind, optional receipt_slot or unselected_identifier, and SingleUseFormDescriptor plus SecretFormDescriptor Display metadata without leaking raw bytes or Debug fields.
/// Arrange: four refusal scenarios (UnselectedIdentifier with public sentinel nonce, DisallowedExecutionScope with secret-backed sentinel wrapper, MemberSource error, and OutputActiveScope receipt refusal).
/// Act: capture tracing spans and events for each refusal scenario.
/// Assert: each refusal emits a WARN outcome = "err" event with duration_micros, exact canonical spellings, form-descriptor Display metadata where single-use custody remains unconsumed, zero Debug fields, and zero raw sentinel bytes.
#[test]
fn call_redirect_error_telemetry_emits_descriptor_metadata_without_raw_bytes() -> Result<(), String>
{
    // Arrange
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let base_port = TestRedirectPort::new_handle(declaration.clone(), TestPortBehavior::Conformant);
    let empty_deps = build_redirect_call_deps(
        base_port.clone(),
        RedirectCallDepsOverrides {
            members: Some(BTreeMap::new()),
        },
    );
    let ok_deps = build_redirect_call_deps(base_port, RedirectCallDepsOverrides::default());
    let member_err_deps = build_redirect_call_deps(
        TestRedirectPort::new_handle(
            declaration.clone(),
            TestPortBehavior::ReturnPreEffectMemberError,
        ),
        RedirectCallDepsOverrides::default(),
    );
    let bad_output_deps = build_redirect_call_deps(
        TestRedirectPort::new_handle(declaration, TestPortBehavior::EmitMismatchedPlanScope),
        RedirectCallDepsOverrides::default(),
    );
    let params = build_redirect_call_params(RedirectCallParamsOverrides::default());

    let public_sentinel =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: SENTINEL_NONCE_BYTES.len(),
            }),
            material: Some(SingleUseMaterial::Public(SENTINEL_NONCE_BYTES.to_vec())),
        });
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: SENTINEL_NONCE_BYTES.len(),
    };
    let secret_single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let secret_sentinel = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_single_use_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(SENTINEL_NONCE_BYTES.to_vec()),
            },
        ))),
    });

    let unselected_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
            build_redirect_input(RedirectInputOverrides {
                consent: Some(RedirectConsentInput::PresenceConfirmed {
                    presence_nonce: public_sentinel,
                }),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let bad_scope_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        idempotency_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                ..Default::default()
            },
        )),
        envelope: Some(RedirectInvocationEnvelope::Fresh(Box::new(
            build_redirect_input(RedirectInputOverrides {
                consent: Some(RedirectConsentInput::PresenceConfirmed {
                    presence_nonce: secret_sentinel,
                }),
                ..Default::default()
            }),
        ))),
    });
    let member_err_payload = build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
        envelope: Some(RedirectInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let bad_output_payload =
        build_redirect_execution_payload(RedirectExecutionPayloadOverrides::default());

    // Act
    let unselected_cap = CallTelemetrySubscriber::capture_err(|| {
        call_redirect(&empty_deps, params, unselected_payload)
    })?;
    let bad_scope_cap = CallTelemetrySubscriber::capture_err(|| {
        call_redirect(&ok_deps, params, bad_scope_payload)
    })?;
    let member_cap = CallTelemetrySubscriber::capture_err(|| {
        call_redirect(&member_err_deps, params, member_err_payload)
    })?;
    let output_cap = CallTelemetrySubscriber::capture_err(|| {
        call_redirect(&bad_output_deps, params, bad_output_payload)
    })?;

    // Assert
    assert_eq!(unselected_cap.event.level, tracing::Level::WARN);
    assert!(unselected_cap.outcome.has_unconsumed_single_use());
    assert_eq!(
        unselected_cap.event.fields.str_field("disposition"),
        Some("pre_effect_failure")
    );
    assert_eq!(
        unselected_cap.event.fields.str_field("cause_kind"),
        Some("refusal_detail")
    );
    assert_eq!(
        unselected_cap.event.fields.str_field("refusal_kind"),
        Some("unselected_identifier")
    );
    assert_eq!(
        unselected_cap
            .event
            .fields
            .str_field("unselected_identifier"),
        Some("npm")
    );
    assert!(
        unselected_cap
            .event
            .fields
            .str_field("unconsumed_single_use_form")
            .is_some()
    );
    assert!(
        unselected_cap
            .event
            .fields
            .str_field("unconsumed_secret_form")
            .is_none()
    );
    assert!(
        !unselected_cap
            .event
            .fields
            .contains_substring(SENTINEL_SECRET_SUBSTRING)
    );

    assert_eq!(
        bad_scope_cap.event.fields.str_field("disposition"),
        Some("value_refusal")
    );
    assert_eq!(
        bad_scope_cap.event.fields.str_field("refusal_kind"),
        Some("receipt_form_refusal")
    );
    assert_eq!(
        bad_scope_cap.event.fields.str_field("receipt_slot"),
        Some("execution_idempotency_scope")
    );
    assert_eq!(
        bad_scope_cap
            .event
            .fields
            .str_field("unconsumed_single_use_form"),
        Some(secret_single_use_form.to_string().as_str())
    );
    assert_eq!(
        bad_scope_cap
            .event
            .fields
            .str_field("unconsumed_secret_form"),
        Some(secret_form.to_string().as_str())
    );
    assert!(
        !bad_scope_cap
            .event
            .fields
            .contains_substring(SENTINEL_SECRET_SUBSTRING)
    );

    assert_eq!(member_cap.event.level, tracing::Level::WARN);
    assert_eq!(member_cap.event.fields.str_field("outcome"), Some("err"));
    assert!(
        member_cap
            .event
            .fields
            .u64_field("duration_micros")
            .is_some()
    );
    assert_eq!(
        member_cap.event.fields.str_field("cause_kind"),
        Some("member_source")
    );
    assert!(member_cap.event.fields.str_field("refusal_kind").is_none());
    assert!(member_cap.event.fields.debug_fields.is_empty());
    assert!(
        !member_cap
            .event
            .fields
            .contains_substring(SENTINEL_SECRET_SUBSTRING)
    );

    assert_eq!(output_cap.event.level, tracing::Level::WARN);
    assert_eq!(output_cap.event.fields.str_field("outcome"), Some("err"));
    assert!(
        output_cap
            .event
            .fields
            .u64_field("duration_micros")
            .is_some()
    );
    assert_eq!(
        output_cap.event.fields.str_field("disposition"),
        Some("settled_post_effect_failure")
    );
    assert_eq!(
        output_cap.event.fields.str_field("receipt_slot"),
        Some("output_active_scope")
    );
    assert!(
        output_cap
            .event
            .fields
            .str_field("unconsumed_single_use_form")
            .is_none()
    );
    assert!(output_cap.event.fields.debug_fields.is_empty());
    assert!(
        !output_cap
            .event
            .fields
            .contains_substring(SENTINEL_SECRET_SUBSTRING)
    );
    assert!(unselected_cap.event.fields.debug_fields.is_empty());
    assert_eq!(
        unselected_cap.event.fields.str_field("outcome"),
        Some("err")
    );
    assert!(
        unselected_cap
            .event
            .fields
            .u64_field("duration_micros")
            .is_some()
    );
    assert_eq!(bad_scope_cap.event.level, tracing::Level::WARN);
    assert_eq!(bad_scope_cap.event.fields.str_field("outcome"), Some("err"));
    assert!(
        bad_scope_cap
            .event
            .fields
            .u64_field("duration_micros")
            .is_some()
    );
    assert!(bad_scope_cap.event.fields.debug_fields.is_empty());
    Ok(())
} // call_redirect_error_telemetry_emits_descriptor_metadata_without_raw_bytes
