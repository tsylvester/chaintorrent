//! Inner `clock-port`, error-wrapping, deadline-enforcement, and secret-free `tracing` event helpers for [`super`].

use at_rest_cipher_port::error::AtRestCipherError;
use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyPrimitiveError, IdempotencyScopeKind,
    MIN_ISSUED_AT_UNIX_MILLIS, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use clock_port::call::{CallClockParams, CallClockPayload, call_clock};
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockRequestProduct, ClockRequestView,
    ClockStagePlanParams, ClockTimestampForm, ClockTimestampView, EncodeClockRequestParams,
};
use clock_port::port::ClockInvocationEnvelope;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    SingleUseCustodySlot,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreRefusalKind, IdempotencyStoreStageOperationKind, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, PreCustodyRefusalErrorParams, ReceiptFormRefusalContext,
    ScopedReceiptFormRefusalParams,
};

use crate::error::{
    PostCustodyRedbErrorParams, PreCustodyRedbErrorParams, RedbIdempotencyStoreError,
    RedbOperationErrorContext, RedbOperationErrorContextNewParams, RedbSagaRunTargetContext,
    RedbScanOperationKind, RedbStageTargetContext, RedbStorageFailureKind, RedbTypedFailureCause,
    RedbTypedOperationContext,
};
use crate::settings::RedbSettingKey;

use super::interface::{InnerCauseU64Return, RedbIdempotencyStoreAdapter};

/// Builds a deterministic non-`SagaRun` (`InnerFamilyCall`) idempotency key for inner `clock-port`, `filesystem-port`, and `at-rest-cipher-port` calls.
pub(super) fn inner_call_key(
    adapter: &RedbIdempotencyStoreAdapter,
    outer_key: Option<StageIdempotencyKey>,
    operation_kind: IdempotencyStoreOperationKind,
) -> Result<StageIdempotencyKey, RedbTypedFailureCause> {
    if let Some(key) = outer_key
        && let Ok(child) = key.derive_child(
            boundary_wrappers::idempotency_primitives::ChildIdempotencyKeyParams {
                child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
                child_identity_label: operation_kind.name().as_bytes(),
                issued_at_unix_millis: key.issued_at_unix_millis(),
            },
        )
    {
        return Ok(child);
    }
    let mut corr = [0x42_u8; CORRELATION_ID_BYTE_LENGTH];
    for (idx, b) in adapter
        .holder_namespace()
        .as_str()
        .as_bytes()
        .iter()
        .take(CORRELATION_ID_BYTE_LENGTH)
        .enumerate()
    {
        if let Some(slot) = corr.get_mut(idx) {
            *slot ^= *b;
            if *slot == 0 {
                *slot = 0x5A;
            }
        }
    }
    let mut digest = [0x37_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    for (idx, b) in operation_kind
        .name()
        .as_bytes()
        .iter()
        .take(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
        .enumerate()
    {
        if let Some(slot) = digest.get_mut(idx) {
            *slot ^= *b;
            if *slot == 0 {
                *slot = 0xA5;
            }
        }
    }
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::InnerFamilyCall,
        correlation_id: corr,
        stage_identity_digest: digest,
        issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
    })
    .map_err(RedbTypedFailureCause::Primitive)
}

/// Builds an infallible [`RedbOperationErrorContext`] bound to the holder namespace and operation kind.
pub(super) fn operation_error_context(
    adapter: &RedbIdempotencyStoreAdapter,
    operation_kind: IdempotencyStoreOperationKind,
    table_kind: Option<IdempotencyRecordTableKind>,
) -> RedbOperationErrorContext {
    let namespace = adapter.holder_namespace().clone();
    let target = match operation_kind {
        IdempotencyStoreOperationKind::AcquireStageLease => RedbTypedOperationContext::StageScope {
            operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
            target: RedbStageTargetContext::NamespaceOnly { namespace },
        },
        IdempotencyStoreOperationKind::ResumeStageByKey => RedbTypedOperationContext::StageScope {
            operation: IdempotencyStoreStageOperationKind::ResumeStageByKey,
            target: RedbStageTargetContext::NamespaceOnly { namespace },
        },
        IdempotencyStoreOperationKind::RenewStageLease => RedbTypedOperationContext::StageScope {
            operation: IdempotencyStoreStageOperationKind::RenewStageLease,
            target: RedbStageTargetContext::NamespaceOnly { namespace },
        },
        IdempotencyStoreOperationKind::SettleStageOutcome => {
            RedbTypedOperationContext::StageScope {
                operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                target: RedbStageTargetContext::NamespaceOnly { namespace },
            }
        }
        IdempotencyStoreOperationKind::ClaimSingleUseOutputs => {
            RedbTypedOperationContext::StageScope {
                operation: IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                target: RedbStageTargetContext::NamespaceOnly { namespace },
            }
        }
        IdempotencyStoreOperationKind::CheckpointSagaRun => {
            RedbTypedOperationContext::SagaRunScope {
                target: RedbSagaRunTargetContext::NamespaceOnly { namespace },
            }
        }
        IdempotencyStoreOperationKind::ListLapsedRecords => RedbTypedOperationContext::TableScan {
            operation: RedbScanOperationKind::ListLapsed,
            table_kind,
            namespace: Some(namespace),
        },
        IdempotencyStoreOperationKind::PurgeExpiredRecords => {
            RedbTypedOperationContext::TableScan {
                operation: RedbScanOperationKind::PurgeExpired,
                table_kind,
                namespace: Some(namespace),
            }
        }
    };
    RedbOperationErrorContext::new(RedbOperationErrorContextNewParams { target })
}

/// Lifts a pre-custody [`RedbTypedFailureCause`] directly into [`IdempotencyStoreError`] with unconsumed slots intact.
pub(super) fn lift_pre_custody_cause(
    adapter: &RedbIdempotencyStoreAdapter,
    operation_kind: IdempotencyStoreOperationKind,
    table_kind: Option<IdempotencyRecordTableKind>,
    disposition: IdempotencyStorePreCustodyDisposition,
    cause: RedbTypedFailureCause,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    RedbIdempotencyStoreError::from_pre_custody(PreCustodyRedbErrorParams {
        disposition,
        operation_context: operation_error_context(adapter, operation_kind, table_kind),
        cause,
        unconsumed_single_use_slots,
    })
    .into_family_error()
}

/// Lifts a post-custody [`RedbTypedFailureCause`] directly into [`IdempotencyStoreError`] with zero slots.
pub(super) fn lift_post_custody_cause(
    adapter: &RedbIdempotencyStoreAdapter,
    operation_kind: IdempotencyStoreOperationKind,
    table_kind: Option<IdempotencyRecordTableKind>,
    disposition: IdempotencyStorePostCustodyDisposition,
    cause: RedbTypedFailureCause,
) -> IdempotencyStoreError {
    RedbIdempotencyStoreError::from_post_custody(PostCustodyRedbErrorParams {
        disposition,
        operation_context: operation_error_context(adapter, operation_kind, table_kind),
        cause,
    })
    .into_family_error()
}

/// Returns `true` when `cause` guarantees no durable mutation occurred and admits pre-custody rollback and slot recovery.
pub(super) fn cause_admits_pre_custody_recovery(cause: &RedbTypedFailureCause) -> bool {
    match cause {
        RedbTypedFailureCause::Filesystem(fs_err) => {
            fs_err.disposition().admits_pre_custody_recovery()
        }
        RedbTypedFailureCause::AtRestCipher(cipher_err) => matches!(
            cipher_err.disposition(),
            at_rest_cipher_port::error::AtRestCipherDisposition::ValueRefusal
                | at_rest_cipher_port::error::AtRestCipherDisposition::PreEffectFailure
        ),
        RedbTypedFailureCause::Clock(_)
        | RedbTypedFailureCause::Declaration(_)
        | RedbTypedFailureCause::PortDeclaration(_)
        | RedbTypedFailureCause::Primitive(_)
        | RedbTypedFailureCause::SingleUseWrapper(_)
        | RedbTypedFailureCause::SecretWrapper(_)
        | RedbTypedFailureCause::Storage { .. } => true,
    }
}

/// Projects an unsettled or post-commit [`RedbTypedFailureCause`] onto its exact post-custody disposition.
pub(super) fn post_custody_disposition_for_cause(
    cause: &RedbTypedFailureCause,
) -> IdempotencyStorePostCustodyDisposition {
    match cause {
        RedbTypedFailureCause::Filesystem(fs_err)
            if fs_err.disposition()
                == filesystem_port::error::FilesystemDisposition::SettledPostEffectFailure =>
        {
            IdempotencyStorePostCustodyDisposition::SettledPostEffect
        }
        RedbTypedFailureCause::AtRestCipher(cipher_err)
            if cipher_err.disposition()
                == at_rest_cipher_port::error::AtRestCipherDisposition::SettledPostEffectFailure =>
        {
            IdempotencyStorePostCustodyDisposition::SettledPostEffect
        }
        RedbTypedFailureCause::Filesystem(_)
        | RedbTypedFailureCause::AtRestCipher(_)
        | RedbTypedFailureCause::Clock(_)
        | RedbTypedFailureCause::Declaration(_)
        | RedbTypedFailureCause::PortDeclaration(_)
        | RedbTypedFailureCause::Primitive(_)
        | RedbTypedFailureCause::SingleUseWrapper(_)
        | RedbTypedFailureCause::SecretWrapper(_)
        | RedbTypedFailureCause::Storage { .. } => {
            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight
        }
    }
}

/// Lifts a snapshot-persistence failure with zero input slots, preserving `AmbiguousInFlight` or `SettledPostEffect` when unsettled.
pub(super) fn lift_persist_failure(
    adapter: &RedbIdempotencyStoreAdapter,
    operation_kind: IdempotencyStoreOperationKind,
    table_kind: Option<IdempotencyRecordTableKind>,
    cause: RedbTypedFailureCause,
) -> IdempotencyStoreError {
    if cause_admits_pre_custody_recovery(&cause) {
        lift_pre_custody_cause(
            adapter,
            operation_kind,
            table_kind,
            IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            cause,
            Vec::new(),
        )
    } else {
        let disp = post_custody_disposition_for_cause(&cause);
        lift_post_custody_cause(adapter, operation_kind, table_kind, disp, cause)
    }
}

pub(super) fn pre_custody_storage_err(
    adapter: &RedbIdempotencyStoreAdapter,
    operation_kind: IdempotencyStoreOperationKind,
    table_kind: Option<IdempotencyRecordTableKind>,
    disposition: IdempotencyStorePreCustodyDisposition,
    failure_kind: RedbStorageFailureKind,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    lift_pre_custody_cause(
        adapter,
        operation_kind,
        table_kind,
        disposition,
        RedbTypedFailureCause::Storage {
            failure_kind,
            use_context_table: true,
        },
        unconsumed_single_use_slots,
    )
}

pub(super) fn post_custody_storage_err(
    adapter: &RedbIdempotencyStoreAdapter,
    operation_kind: IdempotencyStoreOperationKind,
    table_kind: Option<IdempotencyRecordTableKind>,
    disposition: IdempotencyStorePostCustodyDisposition,
    failure_kind: RedbStorageFailureKind,
) -> IdempotencyStoreError {
    lift_post_custody_cause(
        adapter,
        operation_kind,
        table_kind,
        disposition,
        RedbTypedFailureCause::Storage {
            failure_kind,
            use_context_table: true,
        },
    )
}

pub(super) fn pre_custody_primitive_err(
    adapter: &RedbIdempotencyStoreAdapter,
    operation_kind: IdempotencyStoreOperationKind,
    table_kind: Option<IdempotencyRecordTableKind>,
    primitive_error: IdempotencyPrimitiveError,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    lift_pre_custody_cause(
        adapter,
        operation_kind,
        table_kind,
        IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        RedbTypedFailureCause::Primitive(primitive_error),
        unconsumed_single_use_slots,
    )
}

pub(super) fn wrap_cipher_err(
    adapter: &RedbIdempotencyStoreAdapter,
    operation_kind: IdempotencyStoreOperationKind,
    table_kind: Option<IdempotencyRecordTableKind>,
    cipher_err: AtRestCipherError,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
    post_custody: bool,
) -> IdempotencyStoreError {
    let stripped = cipher_err.split_unconsumed_input().error;
    if post_custody {
        let disposition = match stripped.disposition() {
            at_rest_cipher_port::error::AtRestCipherDisposition::SettledPostEffectFailure => {
                IdempotencyStorePostCustodyDisposition::SettledPostEffect
            }
            at_rest_cipher_port::error::AtRestCipherDisposition::ValueRefusal
            | at_rest_cipher_port::error::AtRestCipherDisposition::PreEffectFailure
            | at_rest_cipher_port::error::AtRestCipherDisposition::AmbiguousInFlightFailure => {
                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight
            }
        };
        lift_post_custody_cause(
            adapter,
            operation_kind,
            table_kind,
            disposition,
            RedbTypedFailureCause::AtRestCipher(Box::new(stripped)),
        )
    } else {
        let disposition = match stripped.disposition() {
            at_rest_cipher_port::error::AtRestCipherDisposition::ValueRefusal => {
                IdempotencyStorePreCustodyDisposition::ValueRefusal
            }
            at_rest_cipher_port::error::AtRestCipherDisposition::PreEffectFailure
            | at_rest_cipher_port::error::AtRestCipherDisposition::SettledPostEffectFailure
            | at_rest_cipher_port::error::AtRestCipherDisposition::AmbiguousInFlightFailure => {
                IdempotencyStorePreCustodyDisposition::PreEffectFailure
            }
        };
        lift_pre_custody_cause(
            adapter,
            operation_kind,
            table_kind,
            disposition,
            RedbTypedFailureCause::AtRestCipher(Box::new(stripped)),
            unconsumed_single_use_slots,
        )
    }
}

pub(super) fn pre_custody_receipt_err(
    target: OperationScopedReceiptSlot,
    declaration_error: Option<
        idempotency_store_port::declaration::IdempotencyStoreDeclarationError,
    >,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    IdempotencyStoreError::from_pre_custody_receipt_refusal(PreCustodyReceiptRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
            ScopedReceiptFormRefusalParams {
                target,
                declaration_error,
            },
        ),
        unconsumed_single_use_slots,
    })
}

pub(super) fn pre_custody_refusal_err(
    operation_kind: IdempotencyStoreOperationKind,
    refusal: IdempotencyStorePreCustodyRefusal,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        refusal,
        unconsumed_single_use_slots,
    })
}

/// Emits a secret-free setting-named `tracing` event whenever a limit, deadline, lease lapse, or retention boundary fires.
pub(super) fn emit_setting_event(
    setting: &'static str,
    operation_kind: IdempotencyStoreOperationKind,
    table_kind: IdempotencyRecordTableKind,
) {
    tracing::warn!(
        setting = setting,
        operation_kind = operation_kind.name(),
        table_kind = table_kind.name(),
        member_identifier = IdempotencyStoreIdentifier::Redb.name(),
        "adapter_idempotency_store_redb_setting_event"
    );
}

/// Emits the mandatory secret-free exit outcome event carrying `clock-port`-measured `duration_millis`.
pub(super) fn emit_outcome_event(
    operation_kind: IdempotencyStoreOperationKind,
    table_kind: IdempotencyRecordTableKind,
    duration_millis: u64,
    result: &Result<idempotency_store_port::port::IdempotencyStoreOutput, IdempotencyStoreError>,
) {
    match result {
        Ok(_) => {
            tracing::info!(
                duration_millis = duration_millis,
                operation_kind = operation_kind.name(),
                table_kind = table_kind.name(),
                member_identifier = IdempotencyStoreIdentifier::Redb.name(),
                outcome = "ok",
                "adapter_idempotency_store_redb_outcome"
            );
        }
        Err(err) => {
            let member = err.downcast_member_source::<RedbIdempotencyStoreError>();
            let cause_name = member.map_or("family_refusal", |m| m.cause_kind().name());
            let storage_kind = member
                .and_then(RedbIdempotencyStoreError::storage_failure)
                .map_or("none", |d| d.failure_kind().name());
            let clock_disp = member
                .and_then(RedbIdempotencyStoreError::clock_error)
                .map_or("none", |e| e.disposition().name());
            let fs_disp = member
                .and_then(RedbIdempotencyStoreError::filesystem_error)
                .map_or("none", |e| e.disposition().name());
            let cipher_disp = member
                .and_then(RedbIdempotencyStoreError::at_rest_cipher_error)
                .map_or("none", |e| e.disposition().name());
            let refusal = err
                .refusal_kind()
                .map_or("none", IdempotencyStoreRefusalKind::name);
            tracing::warn!(
                duration_millis = duration_millis,
                operation_kind = operation_kind.name(),
                table_kind = table_kind.name(),
                member_identifier = IdempotencyStoreIdentifier::Redb.name(),
                disposition = err.disposition().name(),
                refusal_kind = refusal,
                cause_kind = cause_name,
                storage_failure_kind = storage_kind,
                inner_clock_disposition = clock_disp,
                inner_filesystem_disposition = fs_disp,
                inner_at_rest_disposition = cipher_disp,
                "adapter_idempotency_store_redb_outcome"
            );
        }
    }
}

/// Samples wall-clock Unix milliseconds via `call_clock` (`ClockIdentifier::OsClock`).
pub(super) async fn sample_wall_clock(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
) -> InnerCauseU64Return {
    let request = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::WallClockSample,
        view: ClockRequestView::WallClockSample,
    })
    .map_err(|_| RedbTypedFailureCause::Storage {
        failure_kind: RedbStorageFailureKind::CustodyInvariant,
        use_context_table: true,
    })?;
    let product = call_clock(
        &adapter.clock_deps,
        CallClockParams {
            identifier: ClockIdentifier::OsClock,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                requested_form: ClockRequestForm::WallClockSample,
            },
        },
        CallClockPayload {
            idempotency_key: call_key,
            envelope: ClockInvocationEnvelope::Fresh(request),
        },
    )
    .await
    .map_err(|err| RedbTypedFailureCause::Clock(Box::new(err)))?;
    match product.decode_receipt(ClockTimestampForm::WallClock) {
        Ok(ClockTimestampView::WallClock { unix_millis }) => Ok(unix_millis),
        Ok(
            ClockTimestampView::Monotonic { .. }
            | ClockTimestampView::FreshnessEvaluated { .. }
            | ClockTimestampView::RetryWindowCompleted { .. },
        )
        | Err(_) => Err(RedbTypedFailureCause::Storage {
            failure_kind: RedbStorageFailureKind::CustodyInvariant,
            use_context_table: true,
        }),
    }
}

/// Samples monotonic elapsed milliseconds via `call_clock` (`ClockIdentifier::OsClock`).
pub(super) async fn sample_monotonic_clock(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
) -> InnerCauseU64Return {
    let request = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::MonotonicSample,
        view: ClockRequestView::MonotonicSample,
    })
    .map_err(|_| RedbTypedFailureCause::Storage {
        failure_kind: RedbStorageFailureKind::CustodyInvariant,
        use_context_table: true,
    })?;
    let product = call_clock(
        &adapter.clock_deps,
        CallClockParams {
            identifier: ClockIdentifier::OsClock,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                requested_form: ClockRequestForm::MonotonicSample,
            },
        },
        CallClockPayload {
            idempotency_key: call_key,
            envelope: ClockInvocationEnvelope::Fresh(request),
        },
    )
    .await
    .map_err(|err| RedbTypedFailureCause::Clock(Box::new(err)))?;
    match product.decode_receipt(ClockTimestampForm::Monotonic) {
        Ok(ClockTimestampView::Monotonic { monotonic_millis }) => Ok(monotonic_millis),
        Ok(
            ClockTimestampView::WallClock { .. }
            | ClockTimestampView::FreshnessEvaluated { .. }
            | ClockTimestampView::RetryWindowCompleted { .. },
        )
        | Err(_) => Err(RedbTypedFailureCause::Storage {
            failure_kind: RedbStorageFailureKind::CustodyInvariant,
            use_context_table: true,
        }),
    }
}

/// Samples monotonic clock and checks `current.saturating_sub(started) <= call_deadline_millis`, returning elapsed millis.
pub(super) async fn check_call_deadline(
    adapter: &RedbIdempotencyStoreAdapter,
    call_key: StageIdempotencyKey,
    started_monotonic: u64,
    operation_kind: IdempotencyStoreOperationKind,
    table_kind: IdempotencyRecordTableKind,
) -> InnerCauseU64Return {
    let now_mono = sample_monotonic_clock(adapter, call_key).await?;
    let elapsed = now_mono.saturating_sub(started_monotonic);
    if elapsed > adapter.declaration.call_deadline_millis() {
        emit_setting_event(
            RedbSettingKey::CallDeadlineMillis.name(),
            operation_kind,
            table_kind,
        );
        return Err(RedbTypedFailureCause::Storage {
            failure_kind: RedbStorageFailureKind::CallDeadlineExceeded,
            use_context_table: true,
        });
    }
    Ok(elapsed)
}
