//! Unit tests for [`super::call_filesystem`] member selection, read-only `ResumeByKey` refusal, execution-context validation, `ResumeByKey` atomic-write descriptor checks, and pre-decode slot-form and stage-wide acceptance branches.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{
    AtomicWriteFormDescriptorOverrides, FilesystemDeclarationOverrides,
    FilesystemEffectDeclaration, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemInputSlotFormsOverrides, FilesystemOperationKind, FilesystemStagePlanParamsOverrides,
    PayloadPersistenceClass, build_atomic_write_form_descriptor, build_filesystem_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};
use crate::error::{
    FilesystemDisposition, FilesystemErrorCause, FilesystemErrorOverrides,
    FilesystemRecoveredInputsOverrides, FilesystemRefusalDetail,
    FilesystemStageErrorContextOverrides, build_filesystem_error,
    build_filesystem_recovered_inputs, build_filesystem_stage_error_context,
};
use crate::port::{
    FilesystemFreshInputOverrides, FilesystemInvocationEnvelope,
    FilesystemPortCallPayloadOverrides, FilesystemPortError, FilesystemSingleUseToken,
    FilesystemTargetPathOverrides, FilesystemTargetPathSpec, FilesystemWriteContent,
    FilesystemWritePayloadOverrides, SharedFilesystemPortRef, build_filesystem_fresh_input,
    build_filesystem_port_call_payload, build_filesystem_resume_input,
    build_filesystem_target_path, build_filesystem_write_payload, build_scoped_relative_path,
};

use super::{
    CallFilesystemDepsOverrides, FilesystemCallParamsOverrides, FilesystemCallValidationError,
    MockFilesystemPortOverrides, build_call_filesystem_deps, build_filesystem_call_params,
    build_mock_filesystem_port, call_filesystem,
};

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    let ready_value = match future.as_mut().poll(&mut cx) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    };
    ready_value.expect("in-memory filesystem call future is ready")
}

/// Covers: SI-05@v2, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: when deps.members omits the requested FilesystemIdentifier, call_filesystem refuses dispatch before receipt decode or port invocation with PreEffectFailure, UnselectedIdentifier, optional_member_identifier None, and unconsumed single-use and custody-secret wrappers recovered by move.
/// Arrange: CustodyKeyringStore stage plan carrying CustodyProtectedSecret and SingleUseWrapper, empty CallFilesystemDeps map, and Fresh call payload.
/// Act: invoke call_filesystem against the empty CallFilesystemDeps map.
/// Assert: returns Err(FilesystemError) matching PreEffectFailure, UnselectedIdentifier { identifier: Os }, optional_member_identifier None, and exact recovered SingleUseWrapper and SecretWrapper instances.
#[test]
fn call_filesystem_refuses_unselected_identifier_and_recovers_wrappers() {
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 24,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        payload_persistence: Some(PayloadPersistenceClass::CustodyProtectedSecret { secret_form }),
        optional_single_use_input: Some(Some(su_form)),
        ..Default::default()
    });
    let target_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(Default::default()),
        }),
    });
    let slots = build_filesystem_input_slot_forms(FilesystemInputSlotFormsOverrides {
        target_path_form: Some(target_path.path_form_descriptor()),
        principal_permission_form: Some(write_form.target_permission()),
        atomic_write_form: Some(Some(write_form)),
        single_use_input_form: Some(Some(su_form)),
        merkle_root_form: Some(None),
    });
    let plan_params = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        expected_input_forms: Some(slots),
        ..Default::default()
    });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_single_use_forms: Some(BTreeSet::from([su_form])),
        ..Default::default()
    });
    let mock_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(declaration.clone()),
        ..Default::default()
    });
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let empty_deps = build_call_filesystem_deps(
        &declaration,
        port_ref,
        CallFilesystemDepsOverrides {
            members: Some(BTreeMap::new()),
        },
    );
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![0x7A_u8; 16]),
    });
    let expected_secret = secret.clone();
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x8B_u8; 24])),
    });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x8B_u8; 24])),
    });
    let expected_wrapper_extract =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(vec![0x8B_u8; 24])),
        });
    let key = build_stage_idempotency_key(Default::default());
    let token = build_fencing_token(Default::default());
    let payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(key),
        optional_fencing_token: Some(Some(token)),
        envelope: Some(FilesystemInvocationEnvelope::Fresh(
            build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                target_path: Some(target_path),
                optional_write_payload: Some(Some(build_filesystem_write_payload(
                    FilesystemWritePayloadOverrides {
                        write_form: Some(write_form),
                        content: Some(FilesystemWriteContent::CustodyProtectedSecret(secret)),
                    },
                ))),
                optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(wrapper))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let params = build_filesystem_call_params(FilesystemCallParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let expected_error = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        stage_context: Some(build_filesystem_stage_error_context(
            FilesystemStageErrorContextOverrides {
                holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
                operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
                optional_member_identifier: Some(None),
                optional_idempotency_key: Some(Some(key)),
                optional_fencing_token: Some(Some(token)),
                ..Default::default()
            },
        )),
        cause: Some(FilesystemErrorCause::RefusalDetail(
            FilesystemRefusalDetail::UnselectedIdentifier {
                identifier: FilesystemIdentifier::Os,
            },
        )),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                single_use_wrappers: Some(vec![expected_wrapper]),
                optional_custody_secret_payload: Some(Some(expected_secret.clone())),
                ..Default::default()
            },
        ))),
    });

    // Act
    let outcome = poll_ready(call_filesystem(&empty_deps, params, payload));

    // Assert
    let actual_error = outcome.expect_err("unselected identifier must fail closed");
    assert_eq!(actual_error, expected_error);
    let recovered_parts = actual_error
        .into_recovered_inputs()
        .expect("wrappers must be recovered")
        .into_parts();
    assert_eq!(
        recovered_parts.optional_custody_secret_payload,
        Some(expected_secret)
    );
    assert_eq!(
        recovered_parts.single_use_wrappers,
        vec![expected_wrapper_extract]
    );
} // call_filesystem_refuses_unselected_identifier_and_recovers_wrappers

/// Covers: SI-05@v2, BRANCH-CALL-READ-ONLY-RESUME-BY-KEY-REFUSED
/// Contract: when a read-only stage plan receives a ResumeByKey envelope, call_filesystem refuses ahead of execution-context checks with ValueRefusal, MemberSource(ReadOnlyStageDisallowsKeyResume), and None recovered inputs.
/// Arrange: ReadCommittedEntry stage plan (ReadOnly effect), registered MockFilesystemPort, and ResumeByKey invocation payload.
/// Act: invoke call_filesystem with the read-only stage plan and ResumeByKey payload.
/// Assert: returns Err(FilesystemError) matching ValueRefusal, stage_context with Some(Os), None recovered inputs, and reference-downcast ReadOnlyStageDisallowsKeyResume { operation_kind: ReadCommittedEntry }.
#[test]
fn call_filesystem_refuses_resume_by_key_on_read_only_stage() {
    // Arrange
    let read_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        effect_declaration: Some(FilesystemEffectDeclaration::ReadOnly {
            can_refuse_after_admission: true,
        }),
        ..Default::default()
    });
    let declaration = build_filesystem_declaration(Default::default());
    let mock_port = build_mock_filesystem_port(Default::default());
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let key = build_stage_idempotency_key(Default::default());
    let payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(key),
        optional_fencing_token: Some(None),
        envelope: Some(FilesystemInvocationEnvelope::ResumeByKey(
            build_filesystem_resume_input(Default::default()),
        )),
        ..Default::default()
    });
    let params = build_filesystem_call_params(FilesystemCallParamsOverrides {
        plan_params: Some(read_plan),
        ..Default::default()
    });
    let expected_member = FilesystemCallValidationError::ReadOnlyStageDisallowsKeyResume {
        operation_kind: FilesystemOperationKind::ReadCommittedEntry,
    };
    let expected_outer = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        stage_context: Some(build_filesystem_stage_error_context(
            FilesystemStageErrorContextOverrides {
                holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
                optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
                optional_idempotency_key: Some(Some(key)),
                optional_fencing_token: Some(None),
                ..Default::default()
            },
        )),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            expected_member.clone(),
        ))),
        optional_recovered_inputs: Some(None),
    });

    // Act
    let outcome = poll_ready(call_filesystem(&deps, params, payload));

    // Assert
    let actual_error = outcome.expect_err("read-only ResumeByKey must fail closed");
    assert_eq!(actual_error, expected_outer);
    assert_eq!(
        actual_error.downcast_member_source_ref::<FilesystemCallValidationError>(),
        Some(&expected_member)
    );
    assert!(actual_error.into_recovered_inputs().is_none());
} // call_filesystem_refuses_resume_by_key_on_read_only_stage

/// Covers: SI-05@v2, BRANCH-CALL-EXECUTION-CONTEXT-INVALID
/// Contract: when payload.validate_execution_context rejects a SagaRun idempotency key or missing fencing token, call_filesystem returns ValueRefusal preserving FilesystemPortError unchanged and recovering unconsumed single-use inputs.
/// Arrange: default ConfigurationStore write stage plan, registered MockFilesystemPort, SagaRun StageIdempotencyKey, and Fresh payload carrying a SingleUseWrapper.
/// Act: invoke call_filesystem with the SagaRun payload.
/// Assert: returns Err(FilesystemError) with ValueRefusal, UnkeyedMutation stage context (optional_idempotency_key None, optional_fencing_token None), downcast FilesystemPortError::SagaRunScopeDisallowed, and recovered SingleUseWrapper.
#[test]
fn call_filesystem_refuses_invalid_execution_context_and_recovers_single_use_wrapper() {
    // Arrange
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: 16,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        optional_single_use_input: Some(Some(su_form)),
        ..Default::default()
    });
    let plan_params = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(Some(su_form)),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let declaration = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_single_use_forms: Some(BTreeSet::from([su_form])),
        ..Default::default()
    });
    let mock_port = build_mock_filesystem_port(MockFilesystemPortOverrides {
        declaration: Some(declaration.clone()),
        ..Default::default()
    });
    let port_ref: SharedFilesystemPortRef<'_> = &mock_port;
    let deps = build_call_filesystem_deps(&declaration, port_ref, Default::default());
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x5E_u8; 16])),
    });
    let expected_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x5E_u8; 16])),
    });
    let expected_wrapper_extract =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(vec![0x5E_u8; 16])),
        });
    let payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(saga_key),
        envelope: Some(FilesystemInvocationEnvelope::Fresh(
            build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                optional_write_payload: Some(Some(build_filesystem_write_payload(
                    FilesystemWritePayloadOverrides {
                        write_form: Some(write_form),
                        ..Default::default()
                    },
                ))),
                optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(wrapper))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let params = build_filesystem_call_params(FilesystemCallParamsOverrides {
        plan_params: Some(plan_params),
        ..Default::default()
    });
    let expected_outer = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        stage_context: Some(build_filesystem_stage_error_context(
            FilesystemStageErrorContextOverrides {
                holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
                optional_member_identifier: Some(Some(FilesystemIdentifier::Os)),
                optional_idempotency_key: Some(None),
                optional_fencing_token: Some(None),
                ..Default::default()
            },
        )),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            FilesystemPortError::SagaRunScopeDisallowed,
        ))),
        optional_recovered_inputs: Some(Some(build_filesystem_recovered_inputs(
            FilesystemRecoveredInputsOverrides {
                single_use_wrappers: Some(vec![expected_wrapper]),
                ..Default::default()
            },
        ))),
    });

    // Act
    let outcome = poll_ready(call_filesystem(&deps, params, payload));

    // Assert
    let actual_error = outcome.expect_err("SagaRun execution key must fail closed");
    assert_eq!(actual_error, expected_outer);
    assert_eq!(
        actual_error.downcast_member_source_ref::<FilesystemPortError>(),
        Some(&FilesystemPortError::SagaRunScopeDisallowed)
    );
    assert_eq!(
        actual_error
            .into_recovered_inputs()
            .expect("single-use wrapper must be recovered")
            .into_parts()
            .single_use_wrappers,
        vec![expected_wrapper_extract]
    );
} // call_filesystem_refuses_invalid_execution_context_and_recovers_single_use_wrapper
