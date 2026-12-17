//! Reusable `test-support` builders, `Overrides` structs, synthetic opaque member error fixtures, and move-only
//! single-use input builders for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    SingleUseDeploymentIdConstructorParamsOverrides, build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    SingleUseStorageCheckpointTicket, SingleUseStorageCheckpointTicketConstructorParamsOverrides,
    StorageIdentifier, StorageRootIdentifier, StorageSchemaVersion, StorageTableId,
    StorageTableSchemaForm, StorageTransactionForm, build_single_use_storage_checkpoint_ticket,
};

use super::interface::{
    BoxedStorageMemberError, CheckpointTicketUnconsumedInputParams,
    EmptyStorageUnconsumedInputsParams, ScopedStorageFailureContextParams,
    SingleStorageUnconsumedInputParams, StorageFailedOperationForm, StorageFailureContext,
    StorageFailureContextConstructorParams, StorageFailureScope, StorageSingleUseInput,
    StorageUnconsumedInputs, StorageUnconsumedInputsConstructorParams,
};
pub use super::mock_recovery::{
    PostCustodyMemberStorageErrorParamsOverrides, PreCustodyMemberStorageErrorParamsOverrides,
    PreCustodyRefusalStorageErrorParamsOverrides, StorageErrorConstructionErrorOverrides,
    StorageErrorConstructorParamsOverrides, StorageErrorOverrides, StorageErrorPartsOverrides,
    ZeroRecoveryRefusalStorageErrorParamsOverrides, build_post_custody_member_storage_error_params,
    build_pre_custody_member_storage_error_params, build_pre_custody_refusal_storage_error_params,
    build_storage_error, build_storage_error_construction_error,
    build_storage_error_constructor_params, build_storage_error_parts,
    build_zero_recovery_refusal_storage_error_params,
};

const DEFAULT_SYNTHETIC_DETAIL: &str = "synthetic redb transactional table failure";
const DEFAULT_CONTEXT_TABLE_SCHEMA: StorageTableSchemaForm = StorageTableSchemaForm::Jobs {
    schema_version: StorageSchemaVersion::V1,
};

/// Synthetic thread-safe opaque adapter member error fixture (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`,
/// `std::error::Error`, `Send + Sync + 'static`, zero error codes) for opaque-source downcast verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticStorageMemberError {
    /// Storage member identifier of the synthetic adapter failure.
    pub member_id: StorageIdentifier,
    /// Target storage table identifier associated with the synthetic adapter failure.
    pub table_id: StorageTableId,
    /// Non-secret human-readable diagnostic detail with zero error codes.
    pub detail: String,
}

impl Display for SyntheticStorageMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "synthetic storage member {} failure on table {}: {}",
            self.member_id.name(),
            self.table_id.name(),
            self.detail
        )
    }
}

impl Error for SyntheticStorageMemberError {}

/// Optional field overrides for [`build_synthetic_storage_member_error`] and [`build_boxed_storage_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SyntheticStorageMemberErrorOverrides {
    /// Optional replacement [`StorageIdentifier`].
    pub member_id: Option<StorageIdentifier>,
    /// Optional replacement [`StorageTableId`].
    pub table_id: Option<StorageTableId>,
    /// Optional replacement diagnostic detail text.
    pub detail: Option<String>,
}

/// Builds a valid [`SyntheticStorageMemberError`] with documented non-secret defaults.
#[must_use]
pub fn build_synthetic_storage_member_error(
    overrides: SyntheticStorageMemberErrorOverrides,
) -> SyntheticStorageMemberError {
    SyntheticStorageMemberError {
        member_id: overrides.member_id.unwrap_or(StorageIdentifier::Redb),
        table_id: overrides.table_id.unwrap_or(StorageTableId::Jobs),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from(DEFAULT_SYNTHETIC_DETAIL)),
    }
}

/// Builds a boxed [`BoxedStorageMemberError`] wrapping [`SyntheticStorageMemberError`].
#[must_use]
pub fn build_boxed_storage_member_error(
    overrides: SyntheticStorageMemberErrorOverrides,
) -> BoxedStorageMemberError {
    Box::new(build_synthetic_storage_member_error(overrides))
}

/// Optional field overrides for [`build_storage_failure_context_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageFailureContextConstructorParamsOverrides {
    /// Optional replacement `store_root`.
    pub store_root: Option<Option<StorageRootIdentifier>>,
    /// Optional replacement `table_schema`.
    pub table_schema: Option<Option<StorageTableSchemaForm>>,
    /// Optional replacement `operation_form`.
    pub operation_form: Option<Option<StorageFailedOperationForm>>,
    /// Optional replacement `stage_idempotency_key`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `fencing_token`.
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `target_object_root`.
    pub target_object_root: Option<Option<MerkleRoot>>,
    /// Optional replacement `commitment_scheme_id`.
    pub commitment_scheme_id: Option<Option<CommitmentSchemeId>>,
    /// Optional replacement `locator_kind`.
    pub locator_kind: Option<Option<SwarmLocatorKind>>,
}

/// Builds a valid [`StorageFailureContextConstructorParams`], aligning un-overridden dependent descriptors while
/// preserving every explicit override verbatim.
#[must_use]
pub fn build_storage_failure_context_constructor_params(
    overrides: StorageFailureContextConstructorParamsOverrides,
) -> StorageFailureContextConstructorParams {
    let table_schema = match overrides.table_schema {
        Some(explicit_schema) => explicit_schema,
        None => match overrides.operation_form {
            Some(Some(op_form)) => op_form.table_schema(),
            Some(None) => match overrides.store_root {
                Some(Some(root)) if root != DEFAULT_CONTEXT_TABLE_SCHEMA.store_root() => None,
                Some(Some(_) | None) | None => Some(DEFAULT_CONTEXT_TABLE_SCHEMA),
            },
            None => match overrides.store_root {
                Some(Some(root)) if root != DEFAULT_CONTEXT_TABLE_SCHEMA.store_root() => None,
                Some(Some(_) | None) | None => Some(DEFAULT_CONTEXT_TABLE_SCHEMA),
            },
        },
    };
    let operation_form = match overrides.operation_form {
        Some(explicit_op) => explicit_op,
        None => table_schema.map(|schema| {
            StorageFailedOperationForm::Transaction(StorageTransactionForm::AtomicWrite {
                table_schema: schema,
            })
        }),
    };
    let store_root = match overrides.store_root {
        Some(explicit_root) => explicit_root,
        None => table_schema
            .map(StorageTableSchemaForm::store_root)
            .or_else(|| operation_form.map(StorageFailedOperationForm::store_root))
            .or(Some(StorageRootIdentifier::JobStore)),
    };
    let commitment_scheme_id = match overrides.commitment_scheme_id {
        Some(explicit_scheme) => explicit_scheme,
        None => table_schema.and_then(StorageTableSchemaForm::commitment_scheme_id),
    };
    let locator_kind = match overrides.locator_kind {
        Some(explicit_locator) => explicit_locator,
        None => table_schema.and_then(StorageTableSchemaForm::locator_kind),
    };
    let target_object_root = match overrides.target_object_root {
        Some(explicit_root) => explicit_root,
        None => commitment_scheme_id.map(|scheme| {
            build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(scheme),
                bytes: None,
            })
        }),
    };
    StorageFailureContextConstructorParams {
        store_root,
        table_schema,
        operation_form,
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            ))
        }),
        target_object_root,
        commitment_scheme_id,
        locator_kind,
    }
}

/// Optional field overrides for [`build_scoped_storage_failure_context_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScopedStorageFailureContextParamsOverrides {
    /// Optional replacement [`StorageFailureScope`].
    pub scope: Option<StorageFailureScope>,
    /// Optional replacement `stage_idempotency_key`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `fencing_token`.
    pub fencing_token: Option<Option<FencingToken>>,
}

/// Builds a valid [`ScopedStorageFailureContextParams`] for [`StorageFailureContext::from_scope`].
#[must_use]
pub fn build_scoped_storage_failure_context_params(
    overrides: ScopedStorageFailureContextParamsOverrides,
) -> ScopedStorageFailureContextParams {
    ScopedStorageFailureContextParams {
        scope: overrides.scope.unwrap_or(StorageFailureScope::Transaction(
            StorageTransactionForm::AtomicWrite {
                table_schema: DEFAULT_CONTEXT_TABLE_SCHEMA,
            },
        )),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ))
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_storage_failure_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageFailureContextOverrides {
    /// Optional replacement `store_root`.
    pub store_root: Option<Option<StorageRootIdentifier>>,
    /// Optional replacement `table_schema`.
    pub table_schema: Option<Option<StorageTableSchemaForm>>,
    /// Optional replacement `operation_form`.
    pub operation_form: Option<Option<StorageFailedOperationForm>>,
    /// Optional replacement `stage_idempotency_key`.
    pub stage_idempotency_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `fencing_token`.
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `target_object_root`.
    pub target_object_root: Option<Option<MerkleRoot>>,
    /// Optional replacement `commitment_scheme_id`.
    pub commitment_scheme_id: Option<Option<CommitmentSchemeId>>,
    /// Optional replacement `locator_kind`.
    pub locator_kind: Option<Option<SwarmLocatorKind>>,
}

/// Builds a valid [`StorageFailureContext`] via [`StorageFailureContext::try_new`].
#[must_use]
pub fn build_storage_failure_context(
    overrides: StorageFailureContextOverrides,
) -> StorageFailureContext {
    StorageFailureContext::try_new(build_storage_failure_context_constructor_params(
        StorageFailureContextConstructorParamsOverrides {
            store_root: overrides.store_root,
            table_schema: overrides.table_schema,
            operation_form: overrides.operation_form,
            stage_idempotency_key: overrides.stage_idempotency_key,
            fencing_token: overrides.fencing_token,
            target_object_root: overrides.target_object_root,
            commitment_scheme_id: overrides.commitment_scheme_id,
            locator_kind: overrides.locator_kind,
        },
    ))
    .expect("built StorageFailureContextConstructorParams satisfy context coherence invariants")
}

/// Builds a [`StorageSingleUseInput::CheckpointTicket`] wrapping [`build_single_use_storage_checkpoint_ticket`].
#[must_use]
pub fn build_checkpoint_ticket_single_use_input(
    overrides: SingleUseStorageCheckpointTicketConstructorParamsOverrides,
) -> StorageSingleUseInput {
    StorageSingleUseInput::CheckpointTicket(build_single_use_storage_checkpoint_ticket(overrides))
}

/// Builds a [`StorageSingleUseInput::DeploymentId`] wrapping [`build_single_use_deployment_id`].
#[must_use]
pub fn build_deployment_id_single_use_input(
    overrides: SingleUseDeploymentIdConstructorParamsOverrides,
) -> StorageSingleUseInput {
    StorageSingleUseInput::DeploymentId(build_single_use_deployment_id(overrides))
}

/// Builds a secret-backed [`StorageSingleUseInput::BoundaryWrapper`] composing [`build_secret_wrapper`] and
/// [`build_single_use_wrapper`].
#[must_use]
pub fn build_secret_wrapper_single_use_input(
    overrides: SecretWrapperConstructorParamsOverrides,
) -> StorageSingleUseInput {
    let secret = build_secret_wrapper(overrides);
    let secret_form = secret.form_descriptor();
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    });
    StorageSingleUseInput::BoundaryWrapper(wrapper)
}

/// Optional field overrides for [`build_storage_unconsumed_inputs_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageUnconsumedInputsConstructorParamsOverrides {
    /// Optional replacement `inputs`.
    pub inputs: Option<Vec<StorageSingleUseInput>>,
}

/// Builds a valid [`StorageUnconsumedInputsConstructorParams`].
#[must_use]
pub fn build_storage_unconsumed_inputs_constructor_params(
    overrides: StorageUnconsumedInputsConstructorParamsOverrides,
) -> StorageUnconsumedInputsConstructorParams {
    StorageUnconsumedInputsConstructorParams {
        inputs: overrides.inputs.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_empty_storage_unconsumed_inputs_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyStorageUnconsumedInputsParamsOverrides;

/// Builds a valid [`EmptyStorageUnconsumedInputsParams`].
#[must_use]
pub const fn build_empty_storage_unconsumed_inputs_params(
    _overrides: EmptyStorageUnconsumedInputsParamsOverrides,
) -> EmptyStorageUnconsumedInputsParams {
    EmptyStorageUnconsumedInputsParams
}

/// Optional field overrides for [`build_single_storage_unconsumed_input_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleStorageUnconsumedInputParamsOverrides {
    /// Optional replacement move-only [`StorageSingleUseInput`].
    pub input: Option<StorageSingleUseInput>,
}

/// Builds a valid [`SingleStorageUnconsumedInputParams`].
#[must_use]
pub fn build_single_storage_unconsumed_input_params(
    overrides: SingleStorageUnconsumedInputParamsOverrides,
) -> SingleStorageUnconsumedInputParams {
    SingleStorageUnconsumedInputParams {
        input: overrides.input.unwrap_or_else(|| {
            build_checkpoint_ticket_single_use_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_checkpoint_ticket_unconsumed_input_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CheckpointTicketUnconsumedInputParamsOverrides {
    /// Optional replacement `migration_ticket`.
    pub migration_ticket: Option<Option<SingleUseStorageCheckpointTicket>>,
}

/// Builds a valid [`CheckpointTicketUnconsumedInputParams`].
#[must_use]
pub fn build_checkpoint_ticket_unconsumed_input_params(
    overrides: CheckpointTicketUnconsumedInputParamsOverrides,
) -> CheckpointTicketUnconsumedInputParams {
    CheckpointTicketUnconsumedInputParams {
        migration_ticket: overrides.migration_ticket.unwrap_or_else(|| {
            Some(build_single_use_storage_checkpoint_ticket(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_storage_unconsumed_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageUnconsumedInputsOverrides {
    /// Optional replacement `inputs`.
    pub inputs: Option<Vec<StorageSingleUseInput>>,
}

/// Builds a valid [`StorageUnconsumedInputs`] via [`StorageUnconsumedInputs::try_new`].
#[must_use]
pub fn build_storage_unconsumed_inputs(
    overrides: StorageUnconsumedInputsOverrides,
) -> StorageUnconsumedInputs {
    StorageUnconsumedInputs::try_new(build_storage_unconsumed_inputs_constructor_params(
        StorageUnconsumedInputsConstructorParamsOverrides {
            inputs: overrides.inputs,
        },
    ))
    .expect("built StorageUnconsumedInputsConstructorParams satisfy MAX_UNCONSUMED_SINGLE_USE_INPUTS bound")
}
