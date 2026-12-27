//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders and production-typed
//! function mock [`mock_lift_redb_storage_error`] for [`super`].

#![allow(clippy::expect_used)]

use storage_port::declaration::{StorageRootIdentifier, StorageTableId};
use storage_port::error::{
    EmptyStorageUnconsumedInputsParams, SingleStorageUnconsumedInputParamsOverrides,
    StorageErrorOverrides, StorageFailureContext, StorageFailureContextOverrides,
    StorageUnconsumedInputs, build_single_storage_unconsumed_input_params, build_storage_error,
    build_storage_failure_context,
};

use super::interface::{
    LiftRedbStorageErrorDeps, LiftRedbStorageErrorParams, LiftRedbStorageErrorPayload,
    LiftRedbStorageErrorReturn, RedbCommitPhase, RedbEngineFailureKind, RedbEngineFailureStage,
    RedbStorageError, RedbStorageFailure, RedbStorageFailureConstructionError,
    RedbStorageFailureParams, RedbStorageFailureParts, RedbTableInvariantViolation,
};

/// Optional field overrides for [`build_lift_redb_storage_error_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LiftRedbStorageErrorDepsOverrides {}

/// Builds a valid fieldless [`LiftRedbStorageErrorDeps`].
#[must_use]
pub const fn build_lift_redb_storage_error_deps(
    overrides: LiftRedbStorageErrorDepsOverrides,
) -> LiftRedbStorageErrorDeps {
    let LiftRedbStorageErrorDepsOverrides {} = overrides;
    LiftRedbStorageErrorDeps {}
}

/// Optional field overrides for [`build_lift_redb_storage_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiftRedbStorageErrorParamsOverrides {
    /// Optional replacement `context` (`Some(None)` clears context; `Some(Some(ctx))` sets context).
    pub context: Option<Option<StorageFailureContext>>,
}

/// Builds valid [`LiftRedbStorageErrorParams`] defaulting to `Some(build_storage_failure_context(..))`.
#[must_use]
pub fn build_lift_redb_storage_error_params(
    overrides: LiftRedbStorageErrorParamsOverrides,
) -> LiftRedbStorageErrorParams {
    LiftRedbStorageErrorParams {
        context: overrides.context.unwrap_or_else(|| {
            Some(build_storage_failure_context(
                StorageFailureContextOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_redb_storage_failure_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RedbStorageFailureParamsOverrides {
    /// Optional replacement [`RedbStorageError`].
    pub error: Option<RedbStorageError>,
    /// Optional replacement [`StorageUnconsumedInputs`].
    pub unconsumed_inputs: Option<StorageUnconsumedInputs>,
}

/// Builds valid move-only [`RedbStorageFailureParams`] defaulting to a pre-custody `TableInvariant` refusal with empty unconsumed inputs.
#[must_use]
pub fn build_redb_storage_failure_params(
    overrides: RedbStorageFailureParamsOverrides,
) -> RedbStorageFailureParams {
    RedbStorageFailureParams {
        error: overrides.error.unwrap_or(RedbStorageError::TableInvariant {
            table_id: StorageTableId::Jobs,
            violation: RedbTableInvariantViolation::KeyEncodingMalformed,
        }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams)
        }),
    }
}

/// Optional field overrides for [`build_redb_storage_failure_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RedbStorageFailurePartsOverrides {
    /// Optional replacement [`RedbStorageError`].
    pub error: Option<RedbStorageError>,
    /// Optional replacement [`StorageUnconsumedInputs`].
    pub unconsumed_inputs: Option<StorageUnconsumedInputs>,
}

/// Builds valid move-only [`RedbStorageFailureParts`] aligned with [`build_redb_storage_failure_params`] defaults.
#[must_use]
pub fn build_redb_storage_failure_parts(
    overrides: RedbStorageFailurePartsOverrides,
) -> RedbStorageFailureParts {
    let params = build_redb_storage_failure_params(RedbStorageFailureParamsOverrides {
        error: overrides.error,
        unconsumed_inputs: overrides.unconsumed_inputs,
    });
    RedbStorageFailureParts {
        error: params.error,
        unconsumed_inputs: params.unconsumed_inputs,
    }
}

/// Optional field overrides for [`build_redb_storage_failure`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RedbStorageFailureOverrides {
    /// Optional replacement [`RedbStorageError`].
    pub error: Option<RedbStorageError>,
    /// Optional replacement [`StorageUnconsumedInputs`].
    pub unconsumed_inputs: Option<StorageUnconsumedInputs>,
}

/// Builds a validated [`RedbStorageFailure`] through [`RedbStorageFailure::try_new`].
#[must_use]
pub fn build_redb_storage_failure(overrides: RedbStorageFailureOverrides) -> RedbStorageFailure {
    RedbStorageFailure::try_new(build_redb_storage_failure_params(
        RedbStorageFailureParamsOverrides {
            error: overrides.error,
            unconsumed_inputs: overrides.unconsumed_inputs,
        },
    ))
    .expect("built RedbStorageFailureOverrides satisfy pre-custody recovery invariants")
}

/// Optional field overrides for [`build_redb_storage_failure_construction_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RedbStorageFailureConstructionErrorOverrides {
    /// Optional replacement post-custody [`RedbStorageError`].
    pub error: Option<RedbStorageError>,
    /// Optional replacement non-empty [`StorageUnconsumedInputs`].
    pub unconsumed_inputs: Option<StorageUnconsumedInputs>,
}

/// Builds a valid [`RedbStorageFailureConstructionError`] by pairing a post-custody [`RedbStorageError`] with non-empty [`StorageUnconsumedInputs`] through [`RedbStorageFailure::try_new`].
#[must_use]
pub fn build_redb_storage_failure_construction_error(
    overrides: RedbStorageFailureConstructionErrorOverrides,
) -> RedbStorageFailureConstructionError {
    let error = overrides.error.unwrap_or(RedbStorageError::Engine {
        store_root: StorageRootIdentifier::JobStore,
        stage: RedbEngineFailureStage::CommitSync,
        kind: RedbEngineFailureKind::IoFailure,
        phase: RedbCommitPhase::InFlightCommit,
    });
    let unconsumed_inputs = overrides.unconsumed_inputs.unwrap_or_else(|| {
        StorageUnconsumedInputs::from_single_input(build_single_storage_unconsumed_input_params(
            SingleStorageUnconsumedInputParamsOverrides::default(),
        ))
    });
    RedbStorageFailure::try_new(RedbStorageFailureParams {
        error,
        unconsumed_inputs,
    })
    .expect_err("post-custody RedbStorageError with non-empty inputs produces RedbStorageFailureConstructionError")
}

/// Optional field overrides for [`build_lift_redb_storage_error_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LiftRedbStorageErrorPayloadOverrides {
    /// Optional replacement [`RedbStorageFailure`].
    pub failure: Option<RedbStorageFailure>,
}

/// Builds a valid move-only [`LiftRedbStorageErrorPayload`] defaulting to [`build_redb_storage_failure`].
#[must_use]
pub fn build_lift_redb_storage_error_payload(
    overrides: LiftRedbStorageErrorPayloadOverrides,
) -> LiftRedbStorageErrorPayload {
    LiftRedbStorageErrorPayload {
        failure: overrides
            .failure
            .unwrap_or_else(|| build_redb_storage_failure(RedbStorageFailureOverrides::default())),
    }
}

/// Production-typed function mock matching [`super::LiftRedbStorageErrorFn`] and returning a built [`storage_port::error::StorageError`].
#[must_use]
pub fn mock_lift_redb_storage_error(
    _deps: &LiftRedbStorageErrorDeps,
    params: LiftRedbStorageErrorParams,
    _payload: LiftRedbStorageErrorPayload,
) -> LiftRedbStorageErrorReturn {
    build_storage_error(StorageErrorOverrides {
        context: Some(params.context),
        ..StorageErrorOverrides::default()
    })
}
