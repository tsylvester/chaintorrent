//! Single `filesystem-port` family call entrypoint [`call_filesystem`] enforcing pre-dispatch acceptance, receipt-decoder conformance, post-invoke output auditing, and move-only wrapper recovery.

use crate::acceptance::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, accept_filesystem_stage,
};
use crate::declaration::FilesystemInputSlot;
use crate::error::{
    BoxedFilesystemMemberError, FilesystemError, FilesystemErrorNewParams,
    FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition,
    FilesystemPreCustodyRefusalDetail, FilesystemRecoveredInputs, FilesystemStageErrorContext,
    FilesystemTypedFailure,
};
use crate::port::{
    FilesystemInvocationEnvelope, FilesystemPortCallParams, FilesystemPortCallPayload,
    FilesystemResumeOperationDirective,
};

use super::interface::{
    CallFilesystemDeps, FilesystemCallFuture, FilesystemCallParams, FilesystemCallValidationError,
    StageContextInputs,
};
use super::pre_dispatch_and_audit::{
    audit_emitted_output, build_stage_error_context, project_acceptance_payload,
    validate_pre_dispatch_receipts,
};

fn ready_refusal_future<'a>(error: FilesystemError) -> FilesystemCallFuture<'a> {
    Box::pin(async move { Err(error) })
}

fn ready_member_value_refusal<'a>(
    stage_context: FilesystemStageErrorContext,
    source: BoxedFilesystemMemberError,
    optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
) -> FilesystemCallFuture<'a> {
    let error = FilesystemError::new(FilesystemErrorNewParams {
        stage_context,
        failure: FilesystemTypedFailure::PreCustodyMember {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            source,
            optional_recovered_inputs,
        },
    });
    ready_refusal_future(error)
}

/// Sole runtime entrypoint for `filesystem-port`, enforcing member selection, execution-context invariants, `accept_filesystem_stage` slot-form and holder-scope acceptance (`SI-05`, `PR-04`), borrow-only receipt decoders, cross-slot value agreement, post-invoke output conformance, and move-only single-use and secret recovery.
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v3, PR-04@v3, BRANCH-CALL-READ-ONLY-RESUME-BY-KEY-REFUSED
/// // Contract: call_filesystem refuses ResumeByKey envelopes on ReadCommittedEntry read-only stages with ValueRefusal and ReadOnlyStageDisallowsKeyResume.
/// // Arrange: an in-memory IFilesystemPort stub, ConfigurationStore ReadCommittedEntry FilesystemDeclaration and stage plan, and a ResumeByKey FilesystemPortCallPayload.
/// // Act: invoke call_filesystem and poll the returned sendable future to completion.
/// // Assert: future resolves to Err(FilesystemError) matching the whole expected ValueRefusal error, reference-downcasts ReadOnlyStageDisallowsKeyResume { operation_kind: ReadCommittedEntry }, and carries None recovered inputs.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use filesystem_port::call::{
///     CallFilesystemDeps, FilesystemCallParams, FilesystemCallValidationError,
///     FilesystemMemberBinding, call_filesystem,
/// };
/// use filesystem_port::declaration::{
///     FilesystemDeclaration, FilesystemDeclarationParams, FilesystemEffectDeclaration,
///     FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlotForms,
///     FilesystemInputSlotFormsParams, FilesystemOperationKind, FilesystemPathFormDescriptor,
///     FilesystemStagePlanParams, FilesystemStagePlanParamsConstructorParams,
///     PrincipalPermissionFormDescriptor,
/// };
/// use filesystem_port::error::{
///     FilesystemDisposition, FilesystemError, FilesystemErrorCause,
///     FilesystemErrorConstructorParams, FilesystemStageErrorContext,
///     FilesystemStageErrorContextConstructorParams,
/// };
/// use filesystem_port::port::{
///     FilesystemInvocationEnvelope, FilesystemPortCallFuture, FilesystemPortCallParams,
///     FilesystemPortCallPayload, FilesystemResumeInput, FilesystemResumeInputParams,
///     FilesystemResumeOperationDirective, FilesystemTargetPath, FilesystemTargetPathParams,
///     FilesystemTargetPathSpec, IFilesystemPort,
/// };
///
/// struct UnusedPort;
///
/// impl IFilesystemPort for UnusedPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: FilesystemPortCallParams,
///         _payload: FilesystemPortCallPayload,
///     ) -> FilesystemPortCallFuture<'a> {
///         unreachable!()
///     }
/// }
///
/// // Arrange
/// let path_form = FilesystemPathFormDescriptor::RootDirectory {
///     holder_scope: FilesystemHolderScope::ConfigurationStore,
///     includes_same_volume_staging_dir: false,
/// };
/// let slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
///     target_path_form: path_form,
///     principal_permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
///     atomic_write_form: None,
///     single_use_input_form: None,
///     merkle_root_form: None,
/// })?;
/// let plan_params = FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
///     holder_scope: FilesystemHolderScope::ConfigurationStore,
///     operation_kind: FilesystemOperationKind::ReadCommittedEntry,
///     expected_input_forms: slots,
///     effect_declaration: FilesystemEffectDeclaration::ReadOnly {
///         can_refuse_after_admission: true,
///     },
///     admits_crash_repetition: false,
///     max_io_bytes: 1_024,
///     call_deadline_millis: 1_000,
/// })?;
/// let declaration = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
///     identifier: FilesystemIdentifier::Os,
///     holder_scope: FilesystemHolderScope::ConfigurationStore,
///     admitted_operations: BTreeSet::from([FilesystemOperationKind::ReadCommittedEntry]),
///     admitted_path_forms: BTreeSet::from([path_form]),
///     admitted_permission_forms: BTreeSet::from([PrincipalPermissionFormDescriptor::DirectoryExclusive]),
///     admitted_atomic_write_forms: BTreeSet::new(),
///     admitted_single_use_forms: BTreeSet::new(),
///     admitted_finality_declarations: BTreeSet::new(),
///     max_supported_io_bytes: 4_096,
///     max_supported_deadline_millis: 5_000,
/// })?;
/// let port = UnusedPort;
/// let deps = CallFilesystemDeps {
///     members: BTreeMap::from([(
///         FilesystemIdentifier::Os,
///         FilesystemMemberBinding {
///             declaration: &declaration,
///             port: &port,
///         },
///     )]),
/// };
/// let target_path = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
///     spec: FilesystemTargetPathSpec::RootDirectory {
///         holder_scope: FilesystemHolderScope::ConfigurationStore,
///         includes_same_volume_staging_dir: false,
///     },
/// })?;
/// let resume = FilesystemResumeInput::try_new(FilesystemResumeInputParams {
///     directive: FilesystemResumeOperationDirective::EnsureDirectory,
///     target_path,
///     principal_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
///     optional_merkle_root: None,
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; 32],
///     stage_identity_digest: [0x22_u8; 64],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let payload = FilesystemPortCallPayload {
///     idempotency_key,
///     optional_fencing_token: None,
///     optional_input_fingerprint: None,
///     envelope: FilesystemInvocationEnvelope::ResumeByKey(resume),
/// };
/// let expected_member = FilesystemCallValidationError::ReadOnlyStageDisallowsKeyResume {
///     operation_kind: FilesystemOperationKind::ReadCommittedEntry,
/// };
/// let expected_err = FilesystemError::try_new(FilesystemErrorConstructorParams {
///     disposition: FilesystemDisposition::ValueRefusal,
///     stage_context: FilesystemStageErrorContext::try_new(
///         FilesystemStageErrorContextConstructorParams {
///             holder_scope: FilesystemHolderScope::ConfigurationStore,
///             operation_kind: FilesystemOperationKind::ReadCommittedEntry,
///             optional_member_identifier: Some(FilesystemIdentifier::Os),
///             optional_idempotency_key: Some(idempotency_key),
///             optional_fencing_token: None,
///             optional_principal_id: None,
///             optional_merkle_root: None,
///         },
///     )?,
///     cause: FilesystemErrorCause::MemberSource(Box::new(expected_member.clone())),
///     optional_recovered_inputs: None,
/// })
/// .map_err(|e| e.reason)?;
///
/// // Act
/// let mut fut = call_filesystem(
///     &deps,
///     FilesystemCallParams {
///         identifier: FilesystemIdentifier::Os,
///         plan_params,
///     },
///     payload,
/// );
/// let mut cx = Context::from_waker(Waker::noop());
/// let polled = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// assert!(matches!(polled, Poll::Ready(Err(_))));
/// if let Poll::Ready(Err(err)) = polled {
///     assert_eq!(err, expected_err);
///     assert_eq!(
///         err.downcast_member_source_ref::<FilesystemCallValidationError>(),
///         Some(&expected_member)
///     );
///     assert!(err.into_recovered_inputs().is_none());
/// }
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_filesystem<'a, 'port>(
    deps: &'a CallFilesystemDeps<'port>,
    params: FilesystemCallParams,
    payload: FilesystemPortCallPayload,
) -> FilesystemCallFuture<'a> {
    let plan_params = params.plan_params;
    let holder_scope = plan_params.holder_scope();
    let operation_kind = plan_params.operation_kind();
    let idempotency_key = payload.idempotency_key;
    let optional_fencing_token = payload.optional_fencing_token;

    let Some(&binding) = deps.members.get(&params.identifier) else {
        let stage_context = build_stage_error_context(StageContextInputs {
            holder_scope,
            operation_kind,
            target_path: payload.envelope.target_path(),
            idempotency_key,
            optional_fencing_token,
            optional_member_identifier: None,
        });
        let optional_recovered_inputs = payload.into_recovered_inputs();
        let error = FilesystemError::new(FilesystemErrorNewParams {
            stage_context,
            failure: FilesystemTypedFailure::PreCustodyRefusal {
                disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
                detail: FilesystemPreCustodyRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                },
                optional_recovered_inputs,
            },
        });
        return ready_refusal_future(error);
    };
    if binding.declaration.identifier() != params.identifier {
        let stage_context = build_stage_error_context(StageContextInputs {
            holder_scope,
            operation_kind,
            target_path: payload.envelope.target_path(),
            idempotency_key,
            optional_fencing_token,
            optional_member_identifier: None,
        });
        let optional_recovered_inputs = payload.into_recovered_inputs();
        let error = FilesystemError::new(FilesystemErrorNewParams {
            stage_context,
            failure: FilesystemTypedFailure::PreCustodyRefusal {
                disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
                detail: FilesystemPreCustodyRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                },
                optional_recovered_inputs,
            },
        });
        return ready_refusal_future(error);
    }

    let stage_context = build_stage_error_context(StageContextInputs {
        holder_scope,
        operation_kind,
        target_path: payload.envelope.target_path(),
        idempotency_key,
        optional_fencing_token,
        optional_member_identifier: Some(params.identifier),
    });

    if payload.envelope.is_resume_by_key() && !plan_params.effect_declaration().is_irreversible() {
        return ready_member_value_refusal(
            stage_context,
            Box::new(
                FilesystemCallValidationError::ReadOnlyStageDisallowsKeyResume { operation_kind },
            ),
            None,
        );
    }

    if let Err(port_error) = payload.validate_execution_context(operation_kind) {
        let recovered = payload.into_recovered_inputs();
        return ready_member_value_refusal(stage_context, Box::new(port_error), recovered);
    }

    if let FilesystemInvocationEnvelope::ResumeByKey(ref resume_input) = payload.envelope
        && let FilesystemResumeOperationDirective::AtomicWrite {
            replacement_policy,
            settled_output_custody,
            ..
        } = resume_input.directive()
    {
        let matches_expected_write = plan_params
            .expected_input_forms()
            .atomic_write_form()
            .is_some_and(|write_form| {
                write_form.replacement_policy() == *replacement_policy
                    && write_form.settled_output_custody() == *settled_output_custody
            });
        if !matches_expected_write {
            let error = FilesystemError::new(FilesystemErrorNewParams {
                stage_context,
                failure: FilesystemTypedFailure::ReceiptFormRefusal {
                    expected_slot: FilesystemInputSlot::AtomicWritePayload,
                    optional_recovered_inputs: None,
                },
            });
            return ready_refusal_future(error);
        }
    }

    let accept_payload = project_acceptance_payload(&plan_params, &payload);
    let expected_output_form = match accept_filesystem_stage(
        &AcceptFilesystemStageDeps,
        AcceptFilesystemStageParams {
            declaration: binding.declaration,
            plan_params,
        },
        accept_payload,
    ) {
        Ok(output_form) => output_form,
        Err(composition_refusal) => {
            let optional_recovered_inputs = payload.into_recovered_inputs();
            let failure = match composition_refusal.offending_slot() {
                Some(expected_slot) => FilesystemTypedFailure::ReceiptFormRefusal {
                    expected_slot,
                    optional_recovered_inputs,
                },
                None => FilesystemTypedFailure::PreCustodyMember {
                    disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                    source: Box::new(composition_refusal),
                    optional_recovered_inputs,
                },
            };
            let error = FilesystemError::new(FilesystemErrorNewParams {
                stage_context,
                failure,
            });
            return ready_refusal_future(error);
        }
    };

    if let Some(receipt_error) = validate_pre_dispatch_receipts(&plan_params, &payload) {
        let recovered = payload.into_recovered_inputs();
        return ready_member_value_refusal(stage_context, receipt_error, recovered);
    }

    let identifier = params.identifier;
    let invoke_future = binding
        .port
        .invoke(FilesystemPortCallParams { plan_params }, payload);

    Box::pin(async move {
        let output = match invoke_future.await {
            Ok(output) => output,
            Err(port_error) => return Err(port_error),
        };

        if let Some(conformance_error) = audit_emitted_output(expected_output_form, &output) {
            let post_stage_context = build_stage_error_context(StageContextInputs {
                holder_scope,
                operation_kind,
                target_path: output.target_path(),
                idempotency_key,
                optional_fencing_token,
                optional_member_identifier: Some(identifier),
            });
            let failure = if operation_kind.is_irreversible_mutation() {
                FilesystemTypedFailure::PostCustodyMember {
                    disposition: FilesystemPostCustodyDisposition::SettledPostEffect,
                    source: Box::new(conformance_error),
                }
            } else {
                FilesystemTypedFailure::PreCustodyMember {
                    disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                    source: Box::new(conformance_error),
                    optional_recovered_inputs: None,
                }
            };
            let error = FilesystemError::new(FilesystemErrorNewParams {
                stage_context: post_stage_context,
                failure,
            });
            return Err(error);
        }

        Ok(output)
    })
}
