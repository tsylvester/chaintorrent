//! Unit tests for `Fresh` and `ResumeByKey` completion under `AdapterManagedLease` and secret-free `tracing` telemetry in [`super::call_credential_store`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{
    CredentialStoreOperationPlanInput, CredentialStoreStagePlanParamsConstructorParamsOverrides,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass, build_credential_store_declaration,
    build_credential_store_stage_plan_params, build_wrapping_key_slot_id,
};
use crate::port::{
    CredentialStoreInputParamsOverrides, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, build_credential_store_input,
};

use super::test_support_port::{TestKeystoreFault, TestKeystorePort, block_on_future};
use super::test_tracing::with_captured_telemetry;
use super::{
    CredentialStoreCallDepsOverrides, CredentialStoreCallParamsOverrides,
    CredentialStoreCallPayloadOverrides, CredentialStoreMemberHandle,
    build_credential_store_call_deps, build_credential_store_call_params,
    build_credential_store_call_payload, call_credential_store,
};

/// Covers: IW-04, CR-07, BRANCH-CALL-FRESH-SUCCESS, BRANCH-CALL-RESUME-BY-KEY-SUCCESS
/// Contract: call_credential_store binds AdapterManagedLease on Fresh and ResumeByKey invocations, returns conformant CredentialStoreOutput unwrapped, and emits secret-free tracing spans and completion events.
/// Arrange: a conformant registered MacosKeychain port, a StoreWrappingKey stage plan with a Fresh tagged wrapping key, a ResumeByKey replay using the same idempotency key, and a subsequent Finalize + LoadWrappingKey call.
/// Act: invoke call_credential_store for Fresh Store, ResumeByKey Store, Finalize, and Fresh Load under the tracing capture harness.
/// Assert: all calls succeed with exact AdapterManagedLease binding, loaded secret bytes match the stored key, and captured tracing spans/events record slot state, custody mode, and key form with zero secret bytes.
#[test]
fn fresh_and_resume_by_key_calls_succeed_with_adapter_managed_lease_and_secret_free_telemetry()
-> Result<(), Box<dyn std::error::Error>> {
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
    let secret_bytes = b"FRESH_SUCCESS_WRAPPING_KEY_00001";
    let store_key = build_execution_stage_idempotency_key(Default::default());
    let store_params = build_credential_store_call_params(Default::default());
    let fresh_store_payload =
        build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
            idempotency_key: Some(store_key),
            envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                build_credential_store_input(CredentialStoreInputParamsOverrides {
                    holder_principal: None,
                    single_use_wrapping_key: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
                            ),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                                    ),
                                    secret_bytes: Some(secret_bytes.to_vec()),
                                },
                            ))),
                        },
                    ))),
                }),
            )),
        });
    let resume_store_payload =
        build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
            idempotency_key: Some(store_key),
            envelope: Some(CredentialStoreInvocationEnvelope::ResumeByKey),
        });
    let finalize_params = build_credential_store_call_params(CredentialStoreCallParamsOverrides {
        identifier: Some(decl.identifier()),
        plan_params: Some(build_credential_store_stage_plan_params(
            CredentialStoreStagePlanParamsConstructorParamsOverrides {
                execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                operation_input: Some(CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                    target_slot_id: slot_id,
                    expected_width: WrappingKeyWidthClass::Bits256,
                }),
                ..Default::default()
            },
        )),
    });
    let finalize_payload =
        build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
            idempotency_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                    ..Default::default()
                },
            )),
            envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
                build_credential_store_input(CredentialStoreInputParamsOverrides {
                    holder_principal: None,
                    single_use_wrapping_key: Some(None),
                }),
            )),
        });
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
    let load_payload = build_credential_store_call_payload(CredentialStoreCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(CredentialStoreInvocationEnvelope::Fresh(
            build_credential_store_input(CredentialStoreInputParamsOverrides {
                holder_principal: None,
                single_use_wrapping_key: Some(None),
            }),
        )),
    });

    // Act
    let captured = with_captured_telemetry(|| {
        let fresh_out = block_on_future(call_credential_store(
            &deps,
            store_params.clone(),
            fresh_store_payload,
        ));
        let resume_out = block_on_future(call_credential_store(
            &deps,
            store_params,
            resume_store_payload,
        ));
        let finalize_out = block_on_future(call_credential_store(
            &deps,
            finalize_params,
            finalize_payload,
        ));
        let load_out = block_on_future(call_credential_store(&deps, load_params, load_payload));
        (fresh_out, resume_out, finalize_out, load_out)
    });

    // Assert
    let (fresh_out, resume_out, finalize_out, load_out) = captured.value;
    let fresh_output = fresh_out?;
    let resume_output = resume_out?;
    let finalize_output = finalize_out?;
    let load_output = load_out?;

    assert_eq!(fresh_output, resume_output);
    assert_eq!(
        fresh_output.slot_receipt().resulting_slot_state(),
        WrappingKeySlotLifecycleState::Provisional
    );
    assert_eq!(
        finalize_output.slot_receipt().resulting_slot_state(),
        WrappingKeySlotLifecycleState::Active
    );
    assert_eq!(
        load_output
            .loaded_wrapping_key()
            .map(SecretWrapper::expose_secret_bytes),
        Some(secret_bytes.as_slice())
    );
    assert_eq!(
        port.observed_lease_authorities(),
        vec![
            CredentialStoreLeaseAuthority::AdapterManagedLease,
            CredentialStoreLeaseAuthority::AdapterManagedLease,
            CredentialStoreLeaseAuthority::AdapterManagedLease,
            CredentialStoreLeaseAuthority::AdapterManagedLease,
        ]
    );
    let resume_span = captured
        .telemetry
        .spans
        .get(1)
        .ok_or("expected ResumeByKey call span")?;
    assert_eq!(
        resume_span.fields.get("envelope_kind").map(String::as_str),
        Some("resume_by_key")
    );
    let store_event = captured
        .telemetry
        .events
        .first()
        .ok_or("expected StoreWrappingKey completion event")?;
    assert_eq!(
        store_event.get("resulting_slot_state").map(String::as_str),
        Some("provisional")
    );
    assert_eq!(
        store_event.get("outcome_custody_mode").map(String::as_str),
        Some("public_multi_use")
    );
    assert_eq!(
        store_event
            .get("loaded_wrapping_key_form")
            .map(String::as_str),
        Some("none")
    );
    let load_event = captured
        .telemetry
        .events
        .get(3)
        .ok_or("expected LoadWrappingKey completion event")?;
    assert_eq!(
        load_event.get("resulting_slot_state").map(String::as_str),
        Some("active")
    );
    assert_eq!(
        load_event.get("outcome_custody_mode").map(String::as_str),
        Some("encrypted_multi_use")
    );
    assert_eq!(
        load_event
            .get("loaded_wrapping_key_form")
            .map(String::as_str),
        Some("wrapping_key:custody_protected:32B")
    );
    let telemetry_dump = format!("{:?}", captured.telemetry);
    assert!(!telemetry_dump.contains("FRESH_SUCCESS_WRAPPING_KEY_00001"));
    Ok(())
} // fresh_and_resume_by_key_calls_succeed_with_adapter_managed_lease_and_secret_free_telemetry
