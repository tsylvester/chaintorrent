//! Single `filesystem-port` family call entrypoint [`call_filesystem`] enforcing pre-dispatch acceptance, receipt-decoder conformance, post-invoke output auditing, move-only wrapper recovery, and secret-free `tracing` instrumentation.

use tracing::Instrument;

use crate::acceptance::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, accept_filesystem_stage,
};
use crate::declaration::FilesystemInputSlot;
use crate::error::{
    BoxedFilesystemMemberError, FilesystemError, FilesystemErrorNewParams,
    FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition,
    FilesystemPreCustodyRefusalDetail, FilesystemRecoveredInputs, FilesystemRefusalDetail,
    FilesystemRefusalKind, FilesystemStageErrorContext, FilesystemTypedFailure,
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
    audit_emitted_output, build_stage_error_context, encode_hex_slice, project_acceptance_payload,
    record_composition_ceiling_warning, validate_pre_dispatch_receipts,
};

#[derive(Clone, Copy)]
struct CallTelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl CallTelemetryTimer {
    fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    fn elapsed_micros(self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u64
        }
    }
}

#[derive(Clone, Copy)]
struct CallOutcomeTelemetry {
    timer: CallTelemetryTimer,
    target_path_kind: &'static str,
    permission_form: &'static str,
}

fn emit_refusal_warning(error: &FilesystemError, telemetry: CallOutcomeTelemetry) {
    let duration_micros = telemetry.timer.elapsed_micros();
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let refusal_kind = error
        .refusal_kind()
        .map_or("member_source", FilesystemRefusalKind::name);
    let holder_scope = error.stage_context().holder_scope().name();
    let operation_kind = error.stage_context().operation_kind().name();
    let target_path_kind = telemetry.target_path_kind;
    let permission_form = telemetry.permission_form;
    let has_recovered_inputs = error.has_recovered_inputs();
    match error.refusal_detail() {
        Some(FilesystemRefusalDetail::ReceiptFormRefusal { expected_slot }) => {
            tracing::warn!(
                outcome = "err",
                duration_micros,
                disposition,
                cause_kind,
                refusal_kind,
                refusal_detail = refusal_kind,
                expected_slot = expected_slot.name(),
                holder_scope,
                operation_kind,
                target_path_kind,
                permission_form,
                has_recovered_inputs,
            );
        }
        Some(FilesystemRefusalDetail::UnselectedIdentifier { identifier }) => {
            tracing::warn!(
                outcome = "err",
                duration_micros,
                disposition,
                cause_kind,
                refusal_kind,
                refusal_detail = refusal_kind,
                unselected_identifier = identifier.name(),
                holder_scope,
                operation_kind,
                target_path_kind,
                permission_form,
                has_recovered_inputs,
            );
        }
        Some(FilesystemRefusalDetail::ReplayedFailure { outcome }) => {
            tracing::warn!(
                outcome = "err",
                duration_micros,
                disposition,
                cause_kind,
                refusal_kind,
                refusal_detail = refusal_kind,
                outcome_record_version = outcome.record_version().name(),
                observed_fact_kind = outcome.observation().fact_kind().name(),
                settled_fencing_token = outcome.fencing_token().sequence(),
                settled_at_unix_millis = outcome.settled_at_unix_millis(),
                holder_scope,
                operation_kind,
                target_path_kind,
                permission_form,
                has_recovered_inputs,
            );
        }
        Some(
            FilesystemRefusalDetail::LiveLeaseConflict
            | FilesystemRefusalDetail::KeyPayloadMismatch
            | FilesystemRefusalDetail::AlreadyClaimedSingleUseOutput,
        )
        | None => {
            tracing::warn!(
                outcome = "err",
                duration_micros,
                disposition,
                cause_kind,
                refusal_kind,
                refusal_detail = refusal_kind,
                holder_scope,
                operation_kind,
                target_path_kind,
                permission_form,
                has_recovered_inputs,
            );
        }
    }
}

fn ready_refusal_future<'a>(
    span: tracing::Span,
    telemetry: CallOutcomeTelemetry,
    error: FilesystemError,
) -> FilesystemCallFuture<'a> {
    Box::pin(
        async move {
            emit_refusal_warning(&error, telemetry);
            Err(error)
        }
        .instrument(span),
    )
}

fn ready_member_value_refusal<'a>(
    span: tracing::Span,
    telemetry: CallOutcomeTelemetry,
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
    ready_refusal_future(span, telemetry, error)
}

/// Sole runtime entrypoint for `filesystem-port`, enforcing member selection, execution-context invariants, `accept_filesystem_stage` slot-form and holder-scope acceptance (`SI-05`, `PR-04`), borrow-only receipt decoders, cross-slot value agreement, post-invoke output conformance, and move-only single-use and secret recovery.
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-CALL-READ-ONLY-RESUME-BY-KEY-REFUSED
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
    let timer = CallTelemetryTimer::start();
    let plan_params = params.plan_params;
    let holder_scope = plan_params.holder_scope();
    let operation_kind = plan_params.operation_kind();
    let idempotency_key = payload.idempotency_key;
    let optional_fencing_token = payload.optional_fencing_token;
    let target_path_kind = plan_params
        .expected_input_forms()
        .target_path_form()
        .kind()
        .name();
    let permission_form = plan_params
        .expected_input_forms()
        .principal_permission_form()
        .name();
    let telemetry = CallOutcomeTelemetry {
        timer,
        target_path_kind,
        permission_form,
    };

    let correlation_hex = encode_hex_slice(idempotency_key.correlation_id());
    let stage_digest_hex = encode_hex_slice(idempotency_key.stage_identity_digest());
    let span = tracing::info_span!(
        "filesystem_port.call_filesystem",
        idempotency_scope = idempotency_key.scope_kind().name(),
        correlation_id = correlation_hex.as_str(),
        stage_identity_digest = stage_digest_hex.as_str(),
        issued_at_unix_millis = idempotency_key.issued_at_unix_millis(),
        member = params.identifier.name(),
        holder_scope = holder_scope.name(),
        operation_kind = operation_kind.name(),
        target_path_kind,
        permission_form,
        max_io_bytes = plan_params.max_io_bytes(),
        call_deadline_millis = plan_params.call_deadline_millis(),
    );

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
        return ready_refusal_future(span, telemetry, error);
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
        return ready_refusal_future(span, telemetry, error);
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
            span,
            telemetry,
            stage_context,
            Box::new(
                FilesystemCallValidationError::ReadOnlyStageDisallowsKeyResume { operation_kind },
            ),
            None,
        );
    }

    if let Err(port_error) = payload.validate_execution_context(operation_kind) {
        let recovered = payload.into_recovered_inputs();
        return ready_member_value_refusal(
            span,
            telemetry,
            stage_context,
            Box::new(port_error),
            recovered,
        );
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
            return ready_refusal_future(span, telemetry, error);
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
            record_composition_ceiling_warning(&span, &composition_refusal);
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
            return ready_refusal_future(span, telemetry, error);
        }
    };

    if let Some(receipt_error) = validate_pre_dispatch_receipts(&span, &plan_params, &payload) {
        let recovered = payload.into_recovered_inputs();
        return ready_member_value_refusal(
            span,
            telemetry,
            stage_context,
            receipt_error,
            recovered,
        );
    }

    let identifier = params.identifier;
    let invoke_future = span.in_scope(|| {
        binding
            .port
            .invoke(FilesystemPortCallParams { plan_params }, payload)
    });

    Box::pin(
        async move {
            let output = match invoke_future.await {
                Ok(output) => output,
                Err(port_error) => {
                    emit_refusal_warning(&port_error, telemetry);
                    return Err(port_error);
                }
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
                emit_refusal_warning(&error, telemetry);
                return Err(error);
            }

            let duration_micros = telemetry.timer.elapsed_micros();
            tracing::info!(
                outcome = "ok",
                duration_micros,
                member = identifier.name(),
                holder_scope = holder_scope.name(),
                operation_kind = operation_kind.name(),
                committed_path_kind = output.output_form().committed_path_form().kind().name(),
                applied_permission = output.applied_permission().name(),
                max_output_bytes = output.output_form().max_output_bytes(),
            );
            Ok(output)
        }
        .instrument(span),
    )
}
