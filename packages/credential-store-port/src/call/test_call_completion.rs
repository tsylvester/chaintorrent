//! Unit tests for `Fresh` and `ResumeByKey` completion under `AdapterManagedLease` in [`super::call_credential_store`].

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
use super::{
    CredentialStoreCallDepsOverrides, CredentialStoreCallParamsOverrides,
    CredentialStoreCallPayloadOverrides, CredentialStoreMemberHandle,
    build_credential_store_call_deps, build_credential_store_call_params,
    build_credential_store_call_payload, call_credential_store,
};

/// Covers: IW-04@v2, CR-07@v2, BRANCH-CALL-FRESH-SUCCESS@v2, BRANCH-CALL-RESUME-BY-KEY-SUCCESS@v2
/// Contract: call_credential_store binds AdapterManagedLease on Fresh and ResumeByKey invocations and returns conformant CredentialStoreOutput unwrapped.
/// Arrange: a conformant registered MacosKeychain port, a StoreWrappingKey stage plan with a Fresh tagged wrapping key, a ResumeByKey replay using the same idempotency key, and a subsequent Finalize + LoadWrappingKey call.
/// Act: invoke call_credential_store for Fresh Store, ResumeByKey Store, Finalize, and Fresh Load.
/// Assert: all calls succeed with exact AdapterManagedLease binding and loaded secret bytes match the stored key.
#[test]
fn fresh_and_resume_by_key_calls_succeed_with_adapter_managed_lease()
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

    // Assert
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
    Ok(())
} // fresh_and_resume_by_key_calls_succeed_with_adapter_managed_lease
