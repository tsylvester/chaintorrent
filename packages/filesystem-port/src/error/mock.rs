//! Reusable `test-support` builders (`*Overrides` and `build_*`) and deterministic [`SyntheticFilesystemMemberError`] for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, StageIdempotencyKey, build_execution_stage_idempotency_key, build_fencing_token,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseWrapper, build_single_use_wrapper};
use protocol_products::deployment_identity::{PrincipalId, SingleUseDeploymentId};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::{
    FilesystemHolderScope, FilesystemIdentifier, FilesystemInputSlot, FilesystemOperationKind,
};

use super::interface::{
    FilesystemDisposition, FilesystemError, FilesystemErrorCause, FilesystemErrorConstructionError,
    FilesystemErrorConstructionReason, FilesystemErrorConstructorParams,
    FilesystemErrorDecomposedParts, FilesystemErrorNewParams, FilesystemIdentityHolderScope,
    FilesystemMutatingOperationKind, FilesystemNonEmptyStageRecovery, FilesystemRecoveredInputs,
    FilesystemRecoveredInputsConstructorParams, FilesystemRecoveredInputsParts,
    FilesystemRefusalDetail, FilesystemStageErrorContext,
    FilesystemStageErrorContextConstructorParams, FilesystemStageErrorContextNewParams,
    FilesystemStageOperationContext, FilesystemStageRecoveredInputsParams,
    FilesystemStageScopeContext, FilesystemTypedFailure, FilesystemUnconsumedInputs,
};

const DEFAULT_SYNTHETIC_MEMBER_ERROR_LABEL: &str = "synthetic-filesystem-adapter-io-failure";
const DEFAULT_SYNTHETIC_MEMBER_ERROR_CODE: u32 = 17;

/// Deterministic secret-free member error used across `test` and `test-support` opaque `MemberSource` downcasting checks.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SyntheticFilesystemMemberError {
    /// Deterministic non-secret diagnostic label identifying the simulated adapter failure.
    pub label: String,
    /// Deterministic numeric diagnostic tag distinguishing synthetic failure instances.
    pub code: u32,
}

impl std::fmt::Display for SyntheticFilesystemMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "synthetic filesystem member error (code={}): {}",
            self.code, self.label
        )
    }
}

impl std::error::Error for SyntheticFilesystemMemberError {}

/// Optional field overrides for [`build_synthetic_filesystem_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SyntheticFilesystemMemberErrorOverrides {
    /// Optional replacement diagnostic `label`.
    pub label: Option<String>,
    /// Optional replacement numeric `code`.
    pub code: Option<u32>,
}

/// Builds a valid [`SyntheticFilesystemMemberError`] with deterministic non-secret defaults.
#[must_use]
pub fn build_synthetic_filesystem_member_error(
    overrides: SyntheticFilesystemMemberErrorOverrides,
) -> SyntheticFilesystemMemberError {
    SyntheticFilesystemMemberError {
        label: overrides
            .label
            .unwrap_or_else(|| DEFAULT_SYNTHETIC_MEMBER_ERROR_LABEL.to_owned()),
        code: overrides
            .code
            .unwrap_or(DEFAULT_SYNTHETIC_MEMBER_ERROR_CODE),
    }
}

/// Optional field overrides for [`build_filesystem_stage_error_context_new_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemStageErrorContextNewParamsOverrides {
    /// Optional replacement [`FilesystemStageScopeContext`].
    pub scope: Option<FilesystemStageScopeContext>,
    /// Optional replacement [`FilesystemStageOperationContext`].
    pub operation: Option<FilesystemStageOperationContext>,
    /// Optional replacement `optional_member_identifier`.
    pub optional_member_identifier: Option<Option<FilesystemIdentifier>>,
}

/// Builds a valid [`FilesystemStageErrorContextNewParams`] for infallible [`FilesystemStageErrorContext::new`] construction.
#[must_use]
pub fn build_filesystem_stage_error_context_new_params(
    overrides: FilesystemStageErrorContextNewParamsOverrides,
) -> FilesystemStageErrorContextNewParams {
    FilesystemStageErrorContextNewParams {
        scope: overrides
            .scope
            .unwrap_or(FilesystemStageScopeContext::IdentityPartitioned {
                holder_scope: FilesystemIdentityHolderScope::Configuration,
                optional_principal_id: None,
            }),
        operation: overrides.operation.unwrap_or_else(|| {
            FilesystemStageOperationContext::KeyedMutation {
                operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
                idempotency_key: build_execution_stage_idempotency_key(Default::default()),
                optional_fencing_token: Some(build_fencing_token(Default::default())),
            }
        }),
        optional_member_identifier: overrides
            .optional_member_identifier
            .unwrap_or(Some(FilesystemIdentifier::Os)),
    }
}

/// Optional field overrides for [`build_filesystem_stage_error_context_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FilesystemStageErrorContextConstructorParamsOverrides {
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement [`FilesystemOperationKind`].
    pub operation_kind: Option<FilesystemOperationKind>,
    /// Optional replacement `optional_member_identifier`.
    pub optional_member_identifier: Option<Option<FilesystemIdentifier>>,
    /// Optional replacement `optional_idempotency_key`.
    pub optional_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `optional_fencing_token`.
    pub optional_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `optional_principal_id`.
    pub optional_principal_id: Option<Option<PrincipalId>>,
    /// Optional replacement `optional_merkle_root`.
    pub optional_merkle_root: Option<Option<MerkleRoot>>,
}

/// Builds a valid [`FilesystemStageErrorContextConstructorParams`] with scope- and operation-aligned defaults.
#[must_use]
pub fn build_filesystem_stage_error_context_constructor_params(
    overrides: FilesystemStageErrorContextConstructorParamsOverrides,
) -> FilesystemStageErrorContextConstructorParams {
    let holder_scope = overrides
        .holder_scope
        .unwrap_or(FilesystemHolderScope::ConfigurationStore);
    let operation_kind = overrides
        .operation_kind
        .unwrap_or(FilesystemOperationKind::AtomicTempThenRenameWrite);
    let optional_member_identifier = overrides
        .optional_member_identifier
        .unwrap_or(Some(FilesystemIdentifier::Os));
    let optional_idempotency_key = overrides
        .optional_idempotency_key
        .unwrap_or_else(|| Some(build_stage_idempotency_key(Default::default())));
    let optional_fencing_token = overrides.optional_fencing_token.unwrap_or_else(|| {
        if optional_idempotency_key.is_some() && operation_kind.is_irreversible_mutation() {
            Some(build_fencing_token(Default::default()))
        } else {
            None
        }
    });
    let optional_principal_id = overrides.optional_principal_id.unwrap_or(None);
    let optional_merkle_root = overrides.optional_merkle_root.unwrap_or(None);
    FilesystemStageErrorContextConstructorParams {
        holder_scope,
        operation_kind,
        optional_member_identifier,
        optional_idempotency_key,
        optional_fencing_token,
        optional_principal_id,
        optional_merkle_root,
    }
}

/// Optional field overrides for [`build_filesystem_stage_error_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FilesystemStageErrorContextOverrides {
    /// Optional replacement [`FilesystemHolderScope`].
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement [`FilesystemOperationKind`].
    pub operation_kind: Option<FilesystemOperationKind>,
    /// Optional replacement `optional_member_identifier`.
    pub optional_member_identifier: Option<Option<FilesystemIdentifier>>,
    /// Optional replacement `optional_idempotency_key`.
    pub optional_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `optional_fencing_token`.
    pub optional_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `optional_principal_id`.
    pub optional_principal_id: Option<Option<PrincipalId>>,
    /// Optional replacement `optional_merkle_root`.
    pub optional_merkle_root: Option<Option<MerkleRoot>>,
}

/// Builds a valid [`FilesystemStageErrorContext`] via [`FilesystemStageErrorContext::try_new`].
#[must_use]
pub fn build_filesystem_stage_error_context(
    overrides: FilesystemStageErrorContextOverrides,
) -> FilesystemStageErrorContext {
    FilesystemStageErrorContext::try_new(build_filesystem_stage_error_context_constructor_params(
        FilesystemStageErrorContextConstructorParamsOverrides {
            holder_scope: overrides.holder_scope,
            operation_kind: overrides.operation_kind,
            optional_member_identifier: overrides.optional_member_identifier,
            optional_idempotency_key: overrides.optional_idempotency_key,
            optional_fencing_token: overrides.optional_fencing_token,
            optional_principal_id: overrides.optional_principal_id,
            optional_merkle_root: overrides.optional_merkle_root,
        },
    ))
    .expect("built FilesystemStageErrorContextConstructorParams satisfy stage-context invariants")
}

/// Optional field overrides for [`build_filesystem_stage_recovered_inputs_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemStageRecoveredInputsParamsOverrides {
    /// Optional replacement [`FilesystemNonEmptyStageRecovery`].
    pub recovery: Option<FilesystemNonEmptyStageRecovery>,
}

/// Builds a valid [`FilesystemStageRecoveredInputsParams`] defaulting to one [`SingleUseWrapper`] for infallible [`FilesystemRecoveredInputs::from_stage_inputs`] construction.
#[must_use]
pub fn build_filesystem_stage_recovered_inputs_params(
    overrides: FilesystemStageRecoveredInputsParamsOverrides,
) -> FilesystemStageRecoveredInputsParams {
    FilesystemStageRecoveredInputsParams {
        recovery: overrides.recovery.unwrap_or_else(|| {
            FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                single_use_wrapper: build_single_use_wrapper(Default::default()),
                optional_custody_secret_payload: None,
            }
        }),
    }
}

/// Optional field overrides for [`build_filesystem_recovered_inputs_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemRecoveredInputsConstructorParamsOverrides {
    /// Optional replacement `single_use_wrappers` vector.
    pub single_use_wrappers: Option<Vec<SingleUseWrapper>>,
    /// Optional replacement `single_use_deployment_ids` vector.
    pub single_use_deployment_ids: Option<Vec<SingleUseDeploymentId>>,
    /// Optional replacement `optional_custody_secret_payload`.
    pub optional_custody_secret_payload: Option<Option<SecretWrapper>>,
}

/// Builds a valid [`FilesystemRecoveredInputsConstructorParams`] defaulting to one [`SingleUseWrapper`].
#[must_use]
pub fn build_filesystem_recovered_inputs_constructor_params(
    overrides: FilesystemRecoveredInputsConstructorParamsOverrides,
) -> FilesystemRecoveredInputsConstructorParams {
    FilesystemRecoveredInputsConstructorParams {
        single_use_wrappers: overrides
            .single_use_wrappers
            .unwrap_or_else(|| vec![build_single_use_wrapper(Default::default())]),
        single_use_deployment_ids: overrides.single_use_deployment_ids.unwrap_or_default(),
        optional_custody_secret_payload: overrides.optional_custody_secret_payload.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_filesystem_recovered_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemRecoveredInputsOverrides {
    /// Optional replacement `single_use_wrappers` vector.
    pub single_use_wrappers: Option<Vec<SingleUseWrapper>>,
    /// Optional replacement `single_use_deployment_ids` vector.
    pub single_use_deployment_ids: Option<Vec<SingleUseDeploymentId>>,
    /// Optional replacement `optional_custody_secret_payload`.
    pub optional_custody_secret_payload: Option<Option<SecretWrapper>>,
}

/// Builds a valid [`FilesystemRecoveredInputs`] via [`FilesystemRecoveredInputs::try_new`].
#[must_use]
pub fn build_filesystem_recovered_inputs(
    overrides: FilesystemRecoveredInputsOverrides,
) -> FilesystemRecoveredInputs {
    FilesystemRecoveredInputs::try_new(build_filesystem_recovered_inputs_constructor_params(
        FilesystemRecoveredInputsConstructorParamsOverrides {
            single_use_wrappers: overrides.single_use_wrappers,
            single_use_deployment_ids: overrides.single_use_deployment_ids,
            optional_custody_secret_payload: overrides.optional_custody_secret_payload,
        },
    ))
    .expect("built FilesystemRecoveredInputsConstructorParams satisfy non-empty bounded invariants")
}

/// Optional field overrides for [`build_filesystem_recovered_inputs_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemRecoveredInputsPartsOverrides {
    /// Optional replacement `single_use_wrappers` vector.
    pub single_use_wrappers: Option<Vec<SingleUseWrapper>>,
    /// Optional replacement `single_use_deployment_ids` vector.
    pub single_use_deployment_ids: Option<Vec<SingleUseDeploymentId>>,
    /// Optional replacement `optional_custody_secret_payload`.
    pub optional_custody_secret_payload: Option<Option<SecretWrapper>>,
}

/// Builds a valid [`FilesystemRecoveredInputsParts`] via [`FilesystemRecoveredInputs::into_parts`].
#[must_use]
pub fn build_filesystem_recovered_inputs_parts(
    overrides: FilesystemRecoveredInputsPartsOverrides,
) -> FilesystemRecoveredInputsParts {
    build_filesystem_recovered_inputs(FilesystemRecoveredInputsOverrides {
        single_use_wrappers: overrides.single_use_wrappers,
        single_use_deployment_ids: overrides.single_use_deployment_ids,
        optional_custody_secret_payload: overrides.optional_custody_secret_payload,
    })
    .into_parts()
}

/// Optional field overrides for [`build_filesystem_unconsumed_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemUnconsumedInputsOverrides {
    /// Optional replacement `single_use_wrappers` vector.
    pub single_use_wrappers: Option<Vec<SingleUseWrapper>>,
    /// Optional replacement `single_use_deployment_ids` vector.
    pub single_use_deployment_ids: Option<Vec<SingleUseDeploymentId>>,
    /// Optional replacement `optional_custody_secret_payload`.
    pub optional_custody_secret_payload: Option<Option<SecretWrapper>>,
}

/// Builds a [`FilesystemUnconsumedInputs`] bundle defaulting to one [`SingleUseWrapper`].
#[must_use]
pub fn build_filesystem_unconsumed_inputs(
    overrides: FilesystemUnconsumedInputsOverrides,
) -> FilesystemUnconsumedInputs {
    FilesystemUnconsumedInputs {
        single_use_wrappers: overrides
            .single_use_wrappers
            .unwrap_or_else(|| vec![build_single_use_wrapper(Default::default())]),
        single_use_deployment_ids: overrides.single_use_deployment_ids.unwrap_or_default(),
        optional_custody_secret_payload: overrides.optional_custody_secret_payload.unwrap_or(None),
    }
}

fn default_cause_for_disposition(disposition: FilesystemDisposition) -> FilesystemErrorCause {
    match disposition {
        FilesystemDisposition::ValueRefusal => {
            FilesystemErrorCause::RefusalDetail(FilesystemRefusalDetail::ReceiptFormRefusal {
                expected_slot: FilesystemInputSlot::TargetPath,
            })
        }
        FilesystemDisposition::PreEffectFailure
        | FilesystemDisposition::SettledPostEffectFailure
        | FilesystemDisposition::AmbiguousInFlightFailure => FilesystemErrorCause::MemberSource(
            Box::new(build_synthetic_filesystem_member_error(Default::default())),
        ),
    }
}

/// Optional field overrides for [`build_filesystem_error_new_params`].
#[derive(Debug, Default)]
pub struct FilesystemErrorNewParamsOverrides {
    /// Optional replacement [`FilesystemStageErrorContext`].
    pub stage_context: Option<FilesystemStageErrorContext>,
    /// Optional replacement [`FilesystemTypedFailure`].
    pub failure: Option<FilesystemTypedFailure>,
}

/// Builds a valid [`FilesystemErrorNewParams`] for infallible [`FilesystemError::new`] construction.
#[must_use]
pub fn build_filesystem_error_new_params(
    overrides: FilesystemErrorNewParamsOverrides,
) -> FilesystemErrorNewParams {
    FilesystemErrorNewParams {
        stage_context: overrides.stage_context.unwrap_or_else(|| {
            FilesystemStageErrorContext::new(build_filesystem_stage_error_context_new_params(
                Default::default(),
            ))
        }),
        failure: overrides
            .failure
            .unwrap_or(FilesystemTypedFailure::ReceiptFormRefusal {
                expected_slot: FilesystemInputSlot::TargetPath,
                optional_recovered_inputs: None,
            }),
    }
}

/// Optional field overrides for [`build_filesystem_error_constructor_params`].
#[derive(Debug, Default)]
pub struct FilesystemErrorConstructorParamsOverrides {
    /// Optional replacement [`FilesystemDisposition`].
    pub disposition: Option<FilesystemDisposition>,
    /// Optional replacement [`FilesystemStageErrorContext`].
    pub stage_context: Option<FilesystemStageErrorContext>,
    /// Optional replacement [`FilesystemErrorCause`].
    pub cause: Option<FilesystemErrorCause>,
    /// Optional replacement `optional_recovered_inputs`.
    pub optional_recovered_inputs: Option<Option<FilesystemRecoveredInputs>>,
}

/// Builds a valid [`FilesystemErrorConstructorParams`] with disposition-aligned defaults.
#[must_use]
pub fn build_filesystem_error_constructor_params(
    overrides: FilesystemErrorConstructorParamsOverrides,
) -> FilesystemErrorConstructorParams {
    let disposition = overrides
        .disposition
        .unwrap_or(FilesystemDisposition::ValueRefusal);
    let stage_context = overrides
        .stage_context
        .unwrap_or_else(|| build_filesystem_stage_error_context(Default::default()));
    let cause = overrides
        .cause
        .unwrap_or_else(|| default_cause_for_disposition(disposition));
    let optional_recovered_inputs = overrides.optional_recovered_inputs.unwrap_or(None);
    FilesystemErrorConstructorParams {
        disposition,
        stage_context,
        cause,
        optional_recovered_inputs,
    }
}

/// Optional field overrides for [`build_filesystem_error`].
#[derive(Debug, Default)]
pub struct FilesystemErrorOverrides {
    /// Optional replacement [`FilesystemDisposition`].
    pub disposition: Option<FilesystemDisposition>,
    /// Optional replacement [`FilesystemStageErrorContext`].
    pub stage_context: Option<FilesystemStageErrorContext>,
    /// Optional replacement [`FilesystemErrorCause`].
    pub cause: Option<FilesystemErrorCause>,
    /// Optional replacement `optional_recovered_inputs`.
    pub optional_recovered_inputs: Option<Option<FilesystemRecoveredInputs>>,
}

/// Builds a valid [`FilesystemError`] via [`FilesystemError::try_new`].
#[must_use]
pub fn build_filesystem_error(overrides: FilesystemErrorOverrides) -> FilesystemError {
    FilesystemError::try_new(build_filesystem_error_constructor_params(
        FilesystemErrorConstructorParamsOverrides {
            disposition: overrides.disposition,
            stage_context: overrides.stage_context,
            cause: overrides.cause,
            optional_recovered_inputs: overrides.optional_recovered_inputs,
        },
    ))
    .expect("built FilesystemErrorConstructorParams satisfy disposition and recovery invariants")
}

/// Optional field overrides for [`build_filesystem_error_decomposed_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemErrorDecomposedPartsOverrides {
    /// Optional replacement outer [`FilesystemError`] (normalized via `into_parts` so `error_without_recovered_inputs` carries no recovered inputs).
    pub error_without_recovered_inputs: Option<FilesystemError>,
    /// Optional replacement extracted `optional_recovered_inputs`.
    pub optional_recovered_inputs: Option<Option<FilesystemRecoveredInputs>>,
}

/// Builds a valid [`FilesystemErrorDecomposedParts`] defaulting to an extracted [`FilesystemRecoveredInputs`] bundle.
#[must_use]
pub fn build_filesystem_error_decomposed_parts(
    overrides: FilesystemErrorDecomposedPartsOverrides,
) -> FilesystemErrorDecomposedParts {
    let base_error = overrides
        .error_without_recovered_inputs
        .unwrap_or_else(|| build_filesystem_error(Default::default()))
        .into_parts()
        .error_without_recovered_inputs;
    let optional_recovered_inputs = overrides
        .optional_recovered_inputs
        .unwrap_or_else(|| Some(build_filesystem_recovered_inputs(Default::default())));
    FilesystemErrorDecomposedParts {
        error_without_recovered_inputs: base_error,
        optional_recovered_inputs,
    }
}

/// Optional field overrides for [`build_filesystem_error_construction_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemErrorConstructionErrorOverrides {
    /// Optional replacement [`FilesystemErrorConstructionReason`].
    pub reason: Option<FilesystemErrorConstructionReason>,
    /// Optional replacement [`FilesystemUnconsumedInputs`].
    pub unconsumed_inputs: Option<FilesystemUnconsumedInputs>,
}

/// Builds a valid [`FilesystemErrorConstructionError`] pairing a secret-free reason with unconsumed inputs.
#[must_use]
pub fn build_filesystem_error_construction_error(
    overrides: FilesystemErrorConstructionErrorOverrides,
) -> FilesystemErrorConstructionError {
    FilesystemErrorConstructionError {
        reason: overrides
            .reason
            .unwrap_or(FilesystemErrorConstructionReason::EmptyRecoveredInputs),
        unconsumed_inputs: overrides
            .unconsumed_inputs
            .unwrap_or_else(|| build_filesystem_unconsumed_inputs(Default::default())),
    }
}
