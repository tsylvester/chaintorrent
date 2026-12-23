//! Reusable `test-support` builders for [`super`] storage-failure details, operation contexts, causes, and member-error re-exports.

#![allow(clippy::expect_used)]

use at_rest_cipher_port::error::{
    AtRestCipherErrorConstructorParamsOverrides, build_at_rest_cipher_error,
};
use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, IdempotencyScopeKind, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use clock_port::error::{ClockErrorConstructorParamsOverrides, build_clock_error};
use filesystem_port::error::{FilesystemErrorOverrides, build_filesystem_error};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    IdempotencyStoreOperationKind, build_idempotency_namespace, build_namespaced_saga_run_key,
    build_namespaced_stage_key,
};
use idempotency_store_port::error::IdempotencyStoreStageOperationKind;

use crate::declaration::RedbDeclarationError;

use super::interface::{
    RedbErrorCauseKind, RedbIdempotencyStoreCause, RedbOperationErrorContext,
    RedbOperationErrorContextConstructorParams, RedbOperationErrorContextNewParams,
    RedbSagaRunTargetContext, RedbStageTargetContext, RedbStorageFailureDetail,
    RedbStorageFailureDetailParams, RedbStorageFailureKind, RedbTypedFailureCause,
    RedbTypedOperationContext,
};

pub use super::mock_error::{
    PostCustodyRedbErrorParamsOverrides, PreCustodyRedbErrorParamsOverrides,
    RedbErrorInstrumentationViewOverrides, RedbIdempotencyStoreErrorConstructorParamsOverrides,
    RedbIdempotencyStoreErrorOverrides, RedbIdempotencyStoreErrorRejectedErrorOverrides,
    RedbIdempotencyStoreErrorRejectedParamsOverrides, RedbIdempotencyStoreErrorSplitOverrides,
    build_post_custody_redb_error_params, build_pre_custody_redb_error_params,
    build_redb_error_instrumentation_view, build_redb_idempotency_store_error,
    build_redb_idempotency_store_error_constructor_params,
    build_redb_idempotency_store_error_rejected_error,
    build_redb_idempotency_store_error_rejected_params, build_redb_idempotency_store_error_split,
};

/// Optional field overrides for [`build_redb_storage_failure_detail_params`] and [`build_redb_storage_failure_detail`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RedbStorageFailureDetailParamsOverrides {
    /// Optional replacement [`RedbStorageFailureKind`].
    pub failure_kind: Option<RedbStorageFailureKind>,
    /// Optional replacement `table_kind`.
    pub table_kind: Option<Option<IdempotencyRecordTableKind>>,
}

/// Alias for [`RedbStorageFailureDetailParamsOverrides`].
pub type RedbStorageFailureDetailOverrides = RedbStorageFailureDetailParamsOverrides;

/// Builds valid [`RedbStorageFailureDetailParams`] defaulting to `KeyValueStorage` on `StageLeasesAndOutcomes`.
#[must_use]
pub fn build_redb_storage_failure_detail_params(
    overrides: RedbStorageFailureDetailParamsOverrides,
) -> RedbStorageFailureDetailParams {
    RedbStorageFailureDetailParams {
        failure_kind: overrides
            .failure_kind
            .unwrap_or(RedbStorageFailureKind::KeyValueStorage),
        table_kind: overrides
            .table_kind
            .unwrap_or(Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes)),
    }
}

/// Builds a valid [`RedbStorageFailureDetail`] via [`RedbStorageFailureDetail::new`].
#[must_use]
pub fn build_redb_storage_failure_detail(
    overrides: RedbStorageFailureDetailOverrides,
) -> RedbStorageFailureDetail {
    RedbStorageFailureDetail::new(build_redb_storage_failure_detail_params(overrides))
}

/// Optional field overrides for [`build_redb_stage_target_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbStageTargetContextOverrides {
    /// Optional explicit closed [`RedbStageTargetContext`] variant.
    pub target: Option<RedbStageTargetContext>,
}

/// Builds a valid [`RedbStageTargetContext`] defaulting to a keyed `StageLeasesAndOutcomes` target with an active fencing token.
#[must_use]
pub fn build_redb_stage_target_context(
    overrides: RedbStageTargetContextOverrides,
) -> RedbStageTargetContext {
    overrides
        .target
        .unwrap_or_else(|| RedbStageTargetContext::Keyed {
            stage_key: build_namespaced_stage_key(Default::default()),
            optional_fencing_token: Some(build_fencing_token(Default::default())),
        })
}

/// Optional field overrides for [`build_redb_saga_run_target_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbSagaRunTargetContextOverrides {
    /// Optional explicit closed [`RedbSagaRunTargetContext`] variant.
    pub target: Option<RedbSagaRunTargetContext>,
}

/// Builds a valid [`RedbSagaRunTargetContext`] defaulting to a keyed `SagaRuns` target with an active fencing token.
#[must_use]
pub fn build_redb_saga_run_target_context(
    overrides: RedbSagaRunTargetContextOverrides,
) -> RedbSagaRunTargetContext {
    overrides
        .target
        .unwrap_or_else(|| RedbSagaRunTargetContext::Keyed {
            run_key: build_namespaced_saga_run_key(Default::default()),
            optional_fencing_token: Some(build_fencing_token(Default::default())),
        })
}

/// Optional field overrides for [`build_redb_typed_operation_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbTypedOperationContextOverrides {
    /// Optional explicit closed [`RedbTypedOperationContext`] variant.
    pub context: Option<RedbTypedOperationContext>,
}

/// Builds a valid [`RedbTypedOperationContext`] defaulting to `StageScope` `AcquireStageLease`.
#[must_use]
pub fn build_redb_typed_operation_context(
    overrides: RedbTypedOperationContextOverrides,
) -> RedbTypedOperationContext {
    overrides
        .context
        .unwrap_or_else(|| RedbTypedOperationContext::StageScope {
            operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
            target: build_redb_stage_target_context(Default::default()),
        })
}

/// Optional field overrides for [`build_redb_operation_error_context_new_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbOperationErrorContextNewParamsOverrides {
    /// Optional replacement [`RedbTypedOperationContext`].
    pub target: Option<RedbTypedOperationContext>,
}

/// Builds valid [`RedbOperationErrorContextNewParams`] for infallible [`RedbOperationErrorContext::new`].
#[must_use]
pub fn build_redb_operation_error_context_new_params(
    overrides: RedbOperationErrorContextNewParamsOverrides,
) -> RedbOperationErrorContextNewParams {
    RedbOperationErrorContextNewParams {
        target: overrides
            .target
            .unwrap_or_else(|| build_redb_typed_operation_context(Default::default())),
    }
}

/// Optional field overrides for [`build_redb_operation_error_context_constructor_params`] and [`build_redb_operation_error_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbOperationErrorContextConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyStoreOperationKind`].
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional replacement `table_kind`.
    pub table_kind: Option<Option<IdempotencyRecordTableKind>>,
    /// Optional replacement `namespace`.
    pub namespace: Option<Option<IdempotencyNamespace>>,
    /// Optional replacement `stage_key`.
    pub stage_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `fencing_token`.
    pub fencing_token: Option<Option<FencingToken>>,
}

/// Alias for [`RedbOperationErrorContextConstructorParamsOverrides`].
pub type RedbOperationErrorContextOverrides = RedbOperationErrorContextConstructorParamsOverrides;

fn default_stage_key_for_table(table_kind: IdempotencyRecordTableKind) -> StageIdempotencyKey {
    let scope_kind = match table_kind {
        IdempotencyRecordTableKind::StageLeasesAndOutcomes => IdempotencyScopeKind::StageExecution,
        IdempotencyRecordTableKind::SagaRuns => IdempotencyScopeKind::SagaRun,
    };
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        ..Default::default()
    })
}

/// Builds [`RedbOperationErrorContextConstructorParams`], aligning unspecified fields to `operation_kind` while preserving explicit caller overrides verbatim.
#[must_use]
pub fn build_redb_operation_error_context_constructor_params(
    overrides: RedbOperationErrorContextConstructorParamsOverrides,
) -> RedbOperationErrorContextConstructorParams {
    let operation_kind = overrides
        .operation_kind
        .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease);
    let fixed_table = operation_kind.fixed_table_kind();
    let table_kind = overrides.table_kind.unwrap_or(fixed_table);
    let namespace = overrides
        .namespace
        .unwrap_or_else(|| Some(build_idempotency_namespace(Default::default())));
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        fixed_table.and_then(|table| {
            namespace
                .as_ref()
                .map(|_| default_stage_key_for_table(table))
        })
    });
    let fencing_token = overrides.fencing_token.unwrap_or_else(|| {
        if stage_key.is_some() && fixed_table.is_some() {
            Some(build_fencing_token(Default::default()))
        } else {
            None
        }
    });
    RedbOperationErrorContextConstructorParams {
        operation_kind,
        table_kind,
        namespace,
        stage_key,
        fencing_token,
    }
}

/// Builds a valid [`RedbOperationErrorContext`] via [`RedbOperationErrorContext::try_new`].
#[must_use]
pub fn build_redb_operation_error_context(
    overrides: RedbOperationErrorContextOverrides,
) -> RedbOperationErrorContext {
    RedbOperationErrorContext::try_new(build_redb_operation_error_context_constructor_params(
        overrides,
    ))
    .expect("built RedbOperationErrorContextConstructorParams satisfy context invariants")
}

/// Optional field overrides for [`build_redb_typed_failure_cause`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RedbTypedFailureCauseOverrides {
    /// Optional explicit closed [`RedbTypedFailureCause`] variant.
    pub cause: Option<RedbTypedFailureCause>,
    /// Optional [`RedbErrorCauseKind`] selecting a default fixture for that arm when `cause` is `None`.
    pub cause_kind: Option<RedbErrorCauseKind>,
}

/// Builds a valid [`RedbTypedFailureCause`] composing upstream `test-support` builders per cause arm.
#[must_use]
pub fn build_redb_typed_failure_cause(
    overrides: RedbTypedFailureCauseOverrides,
) -> RedbTypedFailureCause {
    if let Some(cause) = overrides.cause {
        return cause;
    }
    match overrides.cause_kind.unwrap_or(RedbErrorCauseKind::Storage) {
        RedbErrorCauseKind::Storage => RedbTypedFailureCause::Storage {
            failure_kind: RedbStorageFailureKind::KeyValueStorage,
            use_context_table: true,
        },
        RedbErrorCauseKind::Clock => RedbTypedFailureCause::Clock(Box::new(build_clock_error(
            ClockErrorConstructorParamsOverrides::default(),
        ))),
        RedbErrorCauseKind::Filesystem => RedbTypedFailureCause::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides::default()),
        )),
        RedbErrorCauseKind::AtRestCipher => RedbTypedFailureCause::AtRestCipher(Box::new(
            build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides::default()),
        )),
        RedbErrorCauseKind::Declaration => RedbTypedFailureCause::Declaration(Box::new(
            RedbDeclarationError::NamespaceNarrowingMismatch,
        )),
        RedbErrorCauseKind::PortDeclaration => RedbTypedFailureCause::PortDeclaration(Box::new(
            IdempotencyStoreDeclarationError::InvalidNamespaceSyntax,
        )),
        RedbErrorCauseKind::Primitive => {
            RedbTypedFailureCause::Primitive(IdempotencyPrimitiveError::ZeroFencingToken)
        }
        RedbErrorCauseKind::SingleUseWrapper => {
            RedbTypedFailureCause::SingleUseWrapper(SingleUseWrapperError::ZeroDeclaredByteLength)
        }
        RedbErrorCauseKind::SecretWrapper => {
            RedbTypedFailureCause::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength)
        }
    }
}

/// Optional field overrides for [`build_redb_idempotency_store_cause`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RedbIdempotencyStoreCauseOverrides {
    /// Optional explicit closed [`RedbIdempotencyStoreCause`] variant.
    pub cause: Option<RedbIdempotencyStoreCause>,
    /// Optional [`RedbErrorCauseKind`] selecting a default fixture for that arm when `cause` is `None`.
    pub cause_kind: Option<RedbErrorCauseKind>,
}

/// Builds a valid [`RedbIdempotencyStoreCause`] composing upstream `test-support` builders per cause arm.
#[must_use]
pub fn build_redb_idempotency_store_cause(
    overrides: RedbIdempotencyStoreCauseOverrides,
) -> RedbIdempotencyStoreCause {
    if let Some(cause) = overrides.cause {
        return cause;
    }
    match overrides.cause_kind.unwrap_or(RedbErrorCauseKind::Storage) {
        RedbErrorCauseKind::Storage => RedbIdempotencyStoreCause::Storage(
            build_redb_storage_failure_detail(Default::default()),
        ),
        RedbErrorCauseKind::Clock => RedbIdempotencyStoreCause::Clock(Box::new(build_clock_error(
            ClockErrorConstructorParamsOverrides::default(),
        ))),
        RedbErrorCauseKind::Filesystem => RedbIdempotencyStoreCause::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides::default()),
        )),
        RedbErrorCauseKind::AtRestCipher => RedbIdempotencyStoreCause::AtRestCipher(Box::new(
            build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides::default()),
        )),
        RedbErrorCauseKind::Declaration => RedbIdempotencyStoreCause::Declaration(Box::new(
            RedbDeclarationError::NamespaceNarrowingMismatch,
        )),
        RedbErrorCauseKind::PortDeclaration => RedbIdempotencyStoreCause::PortDeclaration(
            Box::new(IdempotencyStoreDeclarationError::InvalidNamespaceSyntax),
        ),
        RedbErrorCauseKind::Primitive => {
            RedbIdempotencyStoreCause::Primitive(IdempotencyPrimitiveError::ZeroFencingToken)
        }
        RedbErrorCauseKind::SingleUseWrapper => RedbIdempotencyStoreCause::SingleUseWrapper(
            SingleUseWrapperError::ZeroDeclaredByteLength,
        ),
        RedbErrorCauseKind::SecretWrapper => {
            RedbIdempotencyStoreCause::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength)
        }
    }
}
