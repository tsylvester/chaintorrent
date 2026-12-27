//! Construction (`try_new`), accessors, monotonic logical timestamp advancement, and deadline-bounded [`IRedirectPort`] implementation for [`NpmRedirectAdapter`].

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use filesystem_port::declaration::{FilesystemHolderScope, FilesystemIdentifier};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use redirect_port::declaration::{
    RedirectExecutionPayload, RedirectInvocationEnvelope, RedirectMemberDeclaration,
    RedirectOperationKind,
};
use redirect_port::error::{
    RedirectDispositionCustodyNarrowing, RedirectError, RedirectErrorCause,
    RedirectPostCustodyDisposition, RedirectPostCustodyMemberErrorParams,
    RedirectPostCustodyRefusalDetailParams, RedirectPreEffectDisposition,
    RedirectPreEffectMemberErrorParams, RedirectPreEffectRefusalDetailParams,
    RedirectRefusalDetailNarrowing, RedirectReplayDisposition, RedirectReplayedFailureParams,
};
use redirect_port::port::{
    IRedirectPort, RedirectObserveParams, RedirectObservePayload, RedirectPortCallFuture,
    RedirectPortObserveFuture, RedirectPortParams,
};

use crate::declaration::npm_redirect_member_declaration_for_settings;
use crate::error::{
    NpmRedirectError, NpmRedirectLocalDetail, NpmRedirectLocalPostCustodyParams,
    NpmRedirectLocalPreEffectParams,
};
use crate::settings::{NpmRedirectSettings, NpmRedirectSettingsField};

use super::interface::{
    AdapterJournalState, NPM_REDIRECT_DIGEST_KEY_BYTES, NpmRedirectAdapter,
    NpmRedirectAdapterParams, NpmRedirectAdapterReturn, NpmRedirectAdapterSetupError,
};
use super::invoke_fresh::execute_fresh_invoke;
use super::invoke_resume_and_observe::{execute_observe_settlement, execute_resume_invoke};
use super::telemetry::{
    emit_deadline_elapsed, emit_error_outcome, emit_invoke_ok, emit_observe_ok,
    format_correlation_id, invoke_span, observe_span,
};

impl NpmRedirectAdapter {
    /// Validates digest key, least-authority `PackageManagerConfigScope` filesystem collaborator, registered store collaborator, initial logical clock, and settings-projected declaration to construct [`NpmRedirectAdapter`].
    pub fn try_new(params: NpmRedirectAdapterParams) -> NpmRedirectAdapterReturn {
        let expected_key_form = SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: NPM_REDIRECT_DIGEST_KEY_BYTES,
        };
        let actual_form = params.digest_key.form_descriptor();
        if actual_form != expected_key_form {
            return Err(NpmRedirectAdapterSetupError::InvalidDigestKeyForm { actual_form });
        }
        if params
            .digest_key
            .expose_secret_bytes()
            .iter()
            .all(|byte| *byte == 0_u8)
        {
            return Err(NpmRedirectAdapterSetupError::AllZeroDigestKeyMaterial);
        }
        if params.filesystem.declaration.identifier() != params.filesystem_member {
            return Err(NpmRedirectAdapterSetupError::UnregisteredFilesystemMember {
                filesystem_member: params.filesystem_member,
            });
        }
        let actual_scope = params.filesystem.declaration.holder_scope();
        if actual_scope != FilesystemHolderScope::PackageManagerConfigScope {
            return Err(NpmRedirectAdapterSetupError::InvalidFilesystemHolderScope {
                actual_scope,
            });
        }
        if !params
            .idempotency_store
            .members
            .contains_key(&params.store_member)
        {
            return Err(NpmRedirectAdapterSetupError::UnregisteredStoreMember {
                store_member: params.store_member,
            });
        }
        if params.initial_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(NpmRedirectAdapterSetupError::ZeroInitialUnixMillis);
        }
        let declaration = npm_redirect_member_declaration_for_settings(&params.settings)
            .map_err(NpmRedirectAdapterSetupError::Declaration)?;

        Ok(Self {
            settings: params.settings,
            declaration,
            digest_key: params.digest_key,
            filesystem_member: params.filesystem_member,
            filesystem: params.filesystem,
            idempotency_store: params.idempotency_store,
            store_member: params.store_member,
            store_plan_params: params.store_plan_params,
            observed_unix_millis: Arc::new(AtomicU64::new(params.initial_unix_millis)),
            journal: Arc::new(Mutex::new(AdapterJournalState::default())),
        })
    }

    /// Borrows the validated operational [`NpmRedirectSettings`].
    #[must_use]
    pub const fn settings(&self) -> &NpmRedirectSettings {
        &self.settings
    }

    /// Borrows the settings-projected [`RedirectMemberDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &RedirectMemberDeclaration {
        &self.declaration
    }

    /// Returns the registered [`FilesystemIdentifier`] collaborator member.
    #[must_use]
    pub const fn filesystem_member(&self) -> FilesystemIdentifier {
        self.filesystem_member
    }

    /// Returns the registered [`IdempotencyStoreIdentifier`] collaborator member.
    #[must_use]
    pub const fn store_member(&self) -> IdempotencyStoreIdentifier {
        self.store_member
    }

    /// Monotonically advances the adapter's logical observation timestamp via `AtomicU64::fetch_max` without reading ambient OS wall clocks.
    #[must_use]
    pub fn advance_observed_unix_millis(&self, next_unix_millis: u64) -> u64 {
        let previous = self
            .observed_unix_millis
            .fetch_max(next_unix_millis, Ordering::AcqRel);
        previous.max(next_unix_millis)
    }

    pub(super) fn current_observed_unix_millis(&self) -> u64 {
        self.observed_unix_millis.load(Ordering::Acquire)
    }

    pub(super) const fn invoke_deadline_spec(
        &self,
        operation: RedirectOperationKind,
    ) -> (NpmRedirectSettingsField, Duration, u64) {
        let deadlines = self.settings.call_deadlines();
        match operation {
            RedirectOperationKind::BackupAndApply => (
                NpmRedirectSettingsField::ApplyDeadlineMillis,
                deadlines.apply_deadline(),
                deadlines.apply_deadline_millis(),
            ),
            RedirectOperationKind::CompensateRestore => (
                NpmRedirectSettingsField::RestoreDeadlineMillis,
                deadlines.restore_deadline(),
                deadlines.restore_deadline_millis(),
            ),
            RedirectOperationKind::FinalizeRedirect => (
                NpmRedirectSettingsField::FinalizeDeadlineMillis,
                deadlines.finalize_deadline(),
                deadlines.finalize_deadline_millis(),
            ),
        }
    }
}

impl IRedirectPort for NpmRedirectAdapter {
    fn invoke<'a>(
        &'a self,
        params: RedirectPortParams,
        payload: RedirectExecutionPayload,
    ) -> RedirectPortCallFuture<'a> {
        Box::pin(async move {
            let operation = params.plan_params.operation;
            let scope = params.plan_params.scope;
            let backup_policy = params.plan_params.backup_policy;
            let execution_scope = payload.idempotency_key.execution_scope_kind();
            let corr_hex = format_correlation_id(payload.idempotency_key.correlation_id());
            let is_resume_by_key =
                matches!(payload.envelope, RedirectInvocationEnvelope::ResumeByKey);
            let span = invoke_span(
                operation,
                scope,
                backup_policy,
                execution_scope,
                &corr_hex,
                is_resume_by_key,
            );

            let (deadline_field, deadline_duration, deadline_millis) =
                self.invoke_deadline_spec(operation);
            let custody_acquired = Arc::new(AtomicBool::new(false));
            let recoverable_nonce: Arc<Mutex<Option<SingleUseWrapper>>> =
                Arc::new(Mutex::new(None));

            let timed = tokio::time::timeout(deadline_duration, async {
                match payload.envelope {
                    RedirectInvocationEnvelope::Fresh(_) => {
                        execute_fresh_invoke(
                            self,
                            params,
                            payload,
                            deadline_millis,
                            &custody_acquired,
                            &recoverable_nonce,
                        )
                        .await
                    }
                    RedirectInvocationEnvelope::ResumeByKey => {
                        execute_resume_invoke(
                            self,
                            params,
                            payload,
                            deadline_millis,
                            &custody_acquired,
                        )
                        .await
                    }
                }
            })
            .await;

            match timed {
                Ok(Ok(output)) => {
                    emit_invoke_ok(&span, output.backup_snapshot.form().lifecycle_state);
                    Ok(output)
                }
                Ok(Err(boxed_err)) => {
                    let err = *boxed_err;
                    emit_error_outcome(&span, &err);
                    Err(err)
                }
                Err(_elapsed) => {
                    emit_deadline_elapsed(&span, deadline_field, deadline_millis);
                    let err = if custody_acquired.load(Ordering::Acquire) {
                        NpmRedirectError::from_local_post_custody(
                            NpmRedirectLocalPostCustodyParams {
                                operation,
                                scope: Some(scope),
                                execution_scope: Some(execution_scope),
                                disposition:
                                    RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
                                detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable {
                                    operation,
                                },
                            },
                        )
                        .into_redirect_error()
                    } else {
                        let recovered = match recoverable_nonce.lock() {
                            Ok(mut guard) => guard.take(),
                            Err(poisoned) => poisoned.into_inner().take(),
                        };
                        NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                            operation,
                            scope: Some(scope),
                            execution_scope: Some(execution_scope),
                            disposition: RedirectPreEffectDisposition::PreEffectFailure,
                            detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable { operation },
                            unconsumed_presence_nonce: recovered,
                        })
                        .into_redirect_error()
                    };
                    emit_error_outcome(&span, &err);
                    Err(err)
                }
            }
        })
    }

    fn observe_settlement<'a>(
        &'a self,
        params: RedirectObserveParams,
        payload: RedirectObservePayload,
    ) -> RedirectPortObserveFuture<'a> {
        Box::pin(async move {
            let operation = params.plan_params.operation;
            let scope = params.plan_params.scope;
            let backup_policy = params.plan_params.backup_policy;
            let execution_scope = payload.idempotency_key.execution_scope_kind();
            let corr_hex = format_correlation_id(payload.idempotency_key.correlation_id());
            let span = observe_span(
                operation,
                scope,
                backup_policy,
                execution_scope,
                &corr_hex,
                params.reclaimed_lease_token,
            );

            let deadline_duration = self.settings.call_deadlines().observe_deadline();
            let deadline_millis = self.settings.call_deadlines().observe_deadline_millis();

            let timed = tokio::time::timeout(
                deadline_duration,
                execute_observe_settlement(self, params, payload, deadline_millis),
            )
            .await;

            match timed {
                Ok(Ok(observation)) => {
                    emit_observe_ok(&span, observation.kind());
                    Ok(observation)
                }
                Ok(Err(boxed_err)) => {
                    let err = *boxed_err;
                    emit_error_outcome(&span, &err);
                    Err(err)
                }
                Err(_elapsed) => {
                    emit_deadline_elapsed(
                        &span,
                        NpmRedirectSettingsField::ObserveDeadlineMillis,
                        deadline_millis,
                    );
                    let err =
                        NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
                            operation,
                            scope: Some(scope),
                            execution_scope: Some(execution_scope),
                            disposition: RedirectPreEffectDisposition::PreEffectFailure,
                            detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable { operation },
                            unconsumed_presence_nonce: None,
                        })
                        .into_redirect_error();
                    emit_error_outcome(&span, &err);
                    Err(err)
                }
            }
        })
    }
}

pub(super) fn stash_nonce(cell: &Mutex<Option<SingleUseWrapper>>, nonce: Option<SingleUseWrapper>) {
    match cell.lock() {
        Ok(mut guard) => *guard = nonce,
        Err(poisoned) => *poisoned.into_inner() = nonce,
    }
}

pub(super) fn take_stashed_nonce(
    cell: &Mutex<Option<SingleUseWrapper>>,
) -> Option<SingleUseWrapper> {
    match cell.lock() {
        Ok(mut guard) => guard.take(),
        Err(poisoned) => poisoned.into_inner().take(),
    }
}

pub(super) fn attach_recovered_if_pre_effect(
    err: Box<RedirectError>,
    recovered: Option<SingleUseWrapper>,
) -> Box<RedirectError> {
    let Some(wrapper) = recovered else {
        return err;
    };
    if !err.disposition().admits_unconsumed_single_use() {
        return err;
    }
    let parts = err.into_parts();
    match (parts.disposition.into_custody_narrowing(), parts.cause) {
        (
            RedirectDispositionCustodyNarrowing::PreEffect(pre_disp),
            RedirectErrorCause::MemberSource(member_source),
        ) => Box::new(RedirectError::from_pre_effect_member(
            RedirectPreEffectMemberErrorParams {
                disposition: pre_disp,
                member_source,
                unconsumed_single_use: Some(wrapper),
            },
        )),
        (
            RedirectDispositionCustodyNarrowing::PreEffect(pre_disp),
            RedirectErrorCause::RefusalDetail(detail),
        ) => match detail.into_narrowing() {
            RedirectRefusalDetailNarrowing::Live(live) => {
                Box::new(RedirectError::from_pre_effect_refusal_detail(
                    RedirectPreEffectRefusalDetailParams {
                        disposition: pre_disp,
                        detail: live,
                        unconsumed_single_use: Some(wrapper),
                    },
                ))
            }
            RedirectRefusalDetailNarrowing::ReplayedFailure(outcome) => Box::new(
                RedirectError::from_replayed_failure(RedirectReplayedFailureParams {
                    disposition: RedirectReplayDisposition::ValueRefusal,
                    outcome,
                }),
            ),
        },
        (RedirectDispositionCustodyNarrowing::PostCustody(post_disp), cause) => match cause {
            RedirectErrorCause::MemberSource(member_source) => Box::new(
                RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                    disposition: post_disp,
                    member_source,
                }),
            ),
            RedirectErrorCause::RefusalDetail(detail) => match detail.into_narrowing() {
                RedirectRefusalDetailNarrowing::Live(live) => {
                    Box::new(RedirectError::from_post_custody_refusal_detail(
                        RedirectPostCustodyRefusalDetailParams {
                            disposition: post_disp,
                            detail: live,
                        },
                    ))
                }
                RedirectRefusalDetailNarrowing::ReplayedFailure(outcome) => Box::new(
                    RedirectError::from_replayed_failure(RedirectReplayedFailureParams {
                        disposition: RedirectReplayDisposition::SettledPostEffectFailure,
                        outcome,
                    }),
                ),
            },
        },
    }
}
