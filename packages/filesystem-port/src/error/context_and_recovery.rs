//! Stage error context validation and move-only pre-custody [`super::FilesystemRecoveredInputs`] implementation for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::{PrincipalId, SingleUseDeploymentId};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use crate::declaration::{FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind};

use super::interface::{
    FilesystemErrorConstructionError, FilesystemErrorConstructionReason, FilesystemRecoveredInputs,
    FilesystemRecoveredInputsConstructorParams, FilesystemRecoveredInputsParts,
    FilesystemRecoveredInputsTryNewReturn, FilesystemStageErrorContext,
    FilesystemStageErrorContextConstructorParams, FilesystemStageErrorContextError,
    FilesystemStageErrorContextTryNewReturn, FilesystemUnconsumedInputs,
    MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
};

impl FilesystemStageErrorContext {
    /// Validates execution scope, lease fencing-token anchoring, principal holder-scope confinement (`SI-05`), and `PR-04` Merkle-scheme invariants and constructs [`FilesystemStageErrorContext`].
    pub fn try_new(
        params: FilesystemStageErrorContextConstructorParams,
    ) -> FilesystemStageErrorContextTryNewReturn {
        if let Some(ref key) = params.optional_idempotency_key
            && key.scope_kind() == IdempotencyScopeKind::SagaRun
        {
            return Err(FilesystemStageErrorContextError::SagaRunScopeDisallowed);
        }
        if params.optional_idempotency_key.is_none() && params.optional_fencing_token.is_some() {
            return Err(FilesystemStageErrorContextError::FencingTokenWithoutIdempotencyKey);
        }
        if params.optional_fencing_token.is_some()
            && !params.operation_kind.is_irreversible_mutation()
        {
            return Err(FilesystemStageErrorContextError::ReadOnlyOperationCarriesFencingToken);
        }
        if params.optional_principal_id.is_some() {
            match params.holder_scope {
                FilesystemHolderScope::CustodyKeyringStore
                | FilesystemHolderScope::ConfigurationStore
                | FilesystemHolderScope::JobAndIdempotencyStore => {}
                FilesystemHolderScope::PlaintextCasStore
                | FilesystemHolderScope::CiphertextStore
                | FilesystemHolderScope::IpcEndpointDirectory
                | FilesystemHolderScope::LogsAndMetricsStore
                | FilesystemHolderScope::TemporaryDirectory
                | FilesystemHolderScope::ServiceLifecycleStore
                | FilesystemHolderScope::PackageManagerConfigScope => {
                    return Err(
                        FilesystemStageErrorContextError::PrincipalDisallowedForHolderScope {
                            holder_scope: params.holder_scope,
                        },
                    );
                }
            }
        }
        if let Some(ref root) = params.optional_merkle_root {
            match params.holder_scope {
                FilesystemHolderScope::PlaintextCasStore => {
                    if root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1 {
                        return Err(
                            FilesystemStageErrorContextError::PlaintextCasRequiresCtMerkle512Root {
                                actual_scheme: root.scheme_id(),
                            },
                        );
                    }
                }
                FilesystemHolderScope::CiphertextStore => {}
                FilesystemHolderScope::ConfigurationStore
                | FilesystemHolderScope::JobAndIdempotencyStore
                | FilesystemHolderScope::IpcEndpointDirectory
                | FilesystemHolderScope::LogsAndMetricsStore
                | FilesystemHolderScope::TemporaryDirectory
                | FilesystemHolderScope::CustodyKeyringStore
                | FilesystemHolderScope::ServiceLifecycleStore
                | FilesystemHolderScope::PackageManagerConfigScope => {
                    return Err(
                        FilesystemStageErrorContextError::MerkleRootDisallowedForHolderScope {
                            holder_scope: params.holder_scope,
                        },
                    );
                }
            }
        }
        Ok(Self {
            holder_scope: params.holder_scope,
            operation_kind: params.operation_kind,
            optional_member_identifier: params.optional_member_identifier,
            optional_idempotency_key: params.optional_idempotency_key,
            optional_fencing_token: params.optional_fencing_token,
            optional_principal_id: params.optional_principal_id,
            optional_merkle_root: params.optional_merkle_root,
        })
    }

    /// Returns the confined [`FilesystemHolderScope`].
    #[must_use]
    pub const fn holder_scope(&self) -> FilesystemHolderScope {
        self.holder_scope
    }

    /// Returns the closed [`FilesystemOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> FilesystemOperationKind {
        self.operation_kind
    }

    /// Returns the optional [`FilesystemIdentifier`] selected for the stage.
    #[must_use]
    pub const fn optional_member_identifier(&self) -> Option<FilesystemIdentifier> {
        self.optional_member_identifier
    }

    /// Returns the optional non-`SagaRun` [`StageIdempotencyKey`].
    #[must_use]
    pub const fn optional_idempotency_key(&self) -> Option<StageIdempotencyKey> {
        self.optional_idempotency_key
    }

    /// Returns the optional monotonic lease [`FencingToken`].
    #[must_use]
    pub const fn optional_fencing_token(&self) -> Option<FencingToken> {
        self.optional_fencing_token
    }

    /// Borrows the optional identity-partitioned [`PrincipalId`] without cloning its private encoding.
    #[must_use]
    pub const fn optional_principal_id(&self) -> Option<&PrincipalId> {
        self.optional_principal_id.as_ref()
    }

    /// Returns the optional content-addressed [`MerkleRoot`].
    #[must_use]
    pub const fn optional_merkle_root(&self) -> Option<MerkleRoot> {
        self.optional_merkle_root
    }
}

impl std::fmt::Display for FilesystemStageErrorContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FilesystemStageErrorContext(holder_scope={}, operation_kind={}, member=",
            self.holder_scope.name(),
            self.operation_kind.name(),
        )?;
        match self.optional_member_identifier {
            Some(id) => f.write_str(id.name())?,
            None => f.write_str("none")?,
        }
        f.write_str(", key_scope=")?;
        match self.optional_idempotency_key {
            Some(ref key) => write!(
                f,
                "{}@{}",
                key.scope_kind().name(),
                key.issued_at_unix_millis()
            )?,
            None => f.write_str("none")?,
        }
        f.write_str(", fencing_token=")?;
        match self.optional_fencing_token {
            Some(token) => write!(f, "{token}")?,
            None => f.write_str("none")?,
        }
        f.write_str(", principal_form=")?;
        match self.optional_principal_id {
            Some(ref principal) => f.write_str(principal.form_descriptor().name())?,
            None => f.write_str("none")?,
        }
        f.write_str(", merkle_scheme=")?;
        match self.optional_merkle_root {
            Some(ref root) => f.write_str(root.scheme_id().name())?,
            None => f.write_str("none")?,
        }
        f.write_str(")")
    }
}

impl std::fmt::Display for FilesystemStageErrorContextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SagaRunScopeDisallowed => write!(
                f,
                "filesystem stage error context disallows root {} idempotency keys",
                IdempotencyScopeKind::SagaRun.name()
            ),
            Self::FencingTokenWithoutIdempotencyKey => {
                f.write_str("filesystem stage error context cannot carry a fencing token without a stage idempotency key")
            }
            Self::ReadOnlyOperationCarriesFencingToken => {
                f.write_str("read-only filesystem operation cannot carry a lease fencing token")
            }
            Self::PrincipalDisallowedForHolderScope { holder_scope } => write!(
                f,
                "principal identifier is disallowed on holder scope {}",
                holder_scope.name()
            ),
            Self::MerkleRootDisallowedForHolderScope { holder_scope } => write!(
                f,
                "merkle root is disallowed on holder scope {}",
                holder_scope.name()
            ),
            Self::PlaintextCasRequiresCtMerkle512Root { actual_scheme } => write!(
                f,
                "plaintext_cas_store requires {} merkle root, received {}",
                CommitmentSchemeId::CtMerkle512_4kV1.name(),
                actual_scheme.name()
            ),
        }
    }
}

impl std::error::Error for FilesystemStageErrorContextError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

pub(super) fn format_wrapper_bundle_display(
    type_name: &str,
    single_use_wrappers: &[SingleUseWrapper],
    single_use_deployment_ids: &[SingleUseDeploymentId],
    optional_custody_secret_payload: Option<&SecretWrapper>,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    write!(f, "{type_name}(single_use_wrappers=[")?;
    for (idx, wrapper) in single_use_wrappers.iter().enumerate() {
        if idx > 0 {
            f.write_str(", ")?;
        }
        write!(f, "{wrapper}")?;
    }
    f.write_str("], single_use_deployment_ids=[")?;
    for (idx, deployment_id) in single_use_deployment_ids.iter().enumerate() {
        if idx > 0 {
            f.write_str(", ")?;
        }
        write!(f, "{deployment_id}")?;
    }
    f.write_str("], optional_custody_secret_payload=")?;
    match optional_custody_secret_payload {
        Some(secret) => write!(f, "{secret})"),
        None => f.write_str("none)"),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn wrapper_bundles_eq(
    lhs_wrappers: &[SingleUseWrapper],
    lhs_deployment_ids: &[SingleUseDeploymentId],
    lhs_secret: Option<&SecretWrapper>,
    rhs_wrappers: &[SingleUseWrapper],
    rhs_deployment_ids: &[SingleUseDeploymentId],
    rhs_secret: Option<&SecretWrapper>,
) -> bool {
    lhs_wrappers == rhs_wrappers
        && lhs_deployment_ids == rhs_deployment_ids
        && lhs_secret == rhs_secret
}

#[cfg(not(any(test, feature = "test-support")))]
pub(super) fn wrapper_bundles_eq(
    lhs_wrappers: &[SingleUseWrapper],
    lhs_deployment_ids: &[SingleUseDeploymentId],
    lhs_secret: Option<&SecretWrapper>,
    rhs_wrappers: &[SingleUseWrapper],
    rhs_deployment_ids: &[SingleUseDeploymentId],
    rhs_secret: Option<&SecretWrapper>,
) -> bool {
    lhs_wrappers.len() == rhs_wrappers.len()
        && lhs_wrappers
            .iter()
            .zip(rhs_wrappers.iter())
            .all(|(lhs, rhs)| lhs.form_descriptor() == rhs.form_descriptor())
        && lhs_deployment_ids.len() == rhs_deployment_ids.len()
        && lhs_deployment_ids
            .iter()
            .zip(rhs_deployment_ids.iter())
            .all(|(lhs, rhs)| lhs.form_descriptor() == rhs.form_descriptor())
        && lhs_secret.map(SecretWrapper::form_descriptor)
            == rhs_secret.map(SecretWrapper::form_descriptor)
}

impl FilesystemRecoveredInputs {
    /// Validates non-empty recovery custody and [`MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS`] (`16`) capacity bounds, returning every passed wrapper unconsumed inside [`FilesystemErrorConstructionError`] on refusal.
    pub fn try_new(
        params: FilesystemRecoveredInputsConstructorParams,
    ) -> FilesystemRecoveredInputsTryNewReturn {
        if params.single_use_wrappers.is_empty()
            && params.single_use_deployment_ids.is_empty()
            && params.optional_custody_secret_payload.is_none()
        {
            return Err(FilesystemErrorConstructionError {
                reason: FilesystemErrorConstructionReason::EmptyRecoveredInputs,
                unconsumed_inputs: FilesystemUnconsumedInputs {
                    single_use_wrappers: params.single_use_wrappers,
                    single_use_deployment_ids: params.single_use_deployment_ids,
                    optional_custody_secret_payload: params.optional_custody_secret_payload,
                },
            });
        }
        let wrapper_count = params.single_use_wrappers.len();
        if wrapper_count > MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS {
            return Err(FilesystemErrorConstructionError {
                reason: FilesystemErrorConstructionReason::SingleUseWrapperCountExceedsMaximum {
                    actual_count: wrapper_count,
                    max_count: MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
                },
                unconsumed_inputs: FilesystemUnconsumedInputs {
                    single_use_wrappers: params.single_use_wrappers,
                    single_use_deployment_ids: params.single_use_deployment_ids,
                    optional_custody_secret_payload: params.optional_custody_secret_payload,
                },
            });
        }
        let deployment_count = params.single_use_deployment_ids.len();
        if deployment_count > MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS {
            return Err(FilesystemErrorConstructionError {
                reason:
                    FilesystemErrorConstructionReason::SingleUseDeploymentIdCountExceedsMaximum {
                        actual_count: deployment_count,
                        max_count: MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
                    },
                unconsumed_inputs: FilesystemUnconsumedInputs {
                    single_use_wrappers: params.single_use_wrappers,
                    single_use_deployment_ids: params.single_use_deployment_ids,
                    optional_custody_secret_payload: params.optional_custody_secret_payload,
                },
            });
        }
        Ok(Self {
            single_use_wrappers: params.single_use_wrappers,
            single_use_deployment_ids: params.single_use_deployment_ids,
            optional_custody_secret_payload: params.optional_custody_secret_payload,
        })
    }

    /// Borrows the recovered [`SingleUseWrapper`] slice without consuming `self`.
    #[must_use]
    pub fn single_use_wrappers(&self) -> &[SingleUseWrapper] {
        &self.single_use_wrappers
    }

    /// Borrows the recovered [`SingleUseDeploymentId`] slice without consuming `self`.
    #[must_use]
    pub fn single_use_deployment_ids(&self) -> &[SingleUseDeploymentId] {
        &self.single_use_deployment_ids
    }

    /// Borrows the optional recovered [`SecretWrapper`] payload without consuming `self`.
    #[must_use]
    pub const fn optional_custody_secret_payload(&self) -> Option<&SecretWrapper> {
        self.optional_custody_secret_payload.as_ref()
    }

    /// Returns `true` when at least one unconsumed [`SingleUseWrapper`] or [`SingleUseDeploymentId`] is carried.
    #[must_use]
    pub fn has_single_use_inputs(&self) -> bool {
        !self.single_use_wrappers.is_empty() || !self.single_use_deployment_ids.is_empty()
    }

    /// Returns the total count of unconsumed single-use items via `usize::saturating_add`.
    #[must_use]
    pub fn single_use_input_count(&self) -> usize {
        self.single_use_wrappers
            .len()
            .saturating_add(self.single_use_deployment_ids.len())
    }

    /// Returns `true` when an unconsumed [`SecretWrapper`] write payload is carried.
    #[must_use]
    pub const fn has_custody_secret_payload(&self) -> bool {
        self.optional_custody_secret_payload.is_some()
    }

    /// Decomposes `self` by move into [`FilesystemRecoveredInputsParts`] without cloning wrappers.
    #[must_use]
    pub fn into_parts(self) -> FilesystemRecoveredInputsParts {
        FilesystemRecoveredInputsParts {
            single_use_wrappers: self.single_use_wrappers,
            single_use_deployment_ids: self.single_use_deployment_ids,
            optional_custody_secret_payload: self.optional_custody_secret_payload,
        }
    }
}

impl std::fmt::Debug for FilesystemRecoveredInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemRecoveredInputs")
            .field("single_use_wrappers", &self.single_use_wrappers)
            .field("single_use_deployment_ids", &self.single_use_deployment_ids)
            .field(
                "optional_custody_secret_payload",
                &self.optional_custody_secret_payload,
            )
            .finish()
    }
}

impl std::fmt::Display for FilesystemRecoveredInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        format_wrapper_bundle_display(
            "FilesystemRecoveredInputs",
            &self.single_use_wrappers,
            &self.single_use_deployment_ids,
            self.optional_custody_secret_payload.as_ref(),
            f,
        )
    }
}

impl PartialEq for FilesystemRecoveredInputs {
    fn eq(&self, other: &Self) -> bool {
        wrapper_bundles_eq(
            &self.single_use_wrappers,
            &self.single_use_deployment_ids,
            self.optional_custody_secret_payload.as_ref(),
            &other.single_use_wrappers,
            &other.single_use_deployment_ids,
            other.optional_custody_secret_payload.as_ref(),
        )
    }
}

impl Eq for FilesystemRecoveredInputs {}

impl std::fmt::Debug for FilesystemRecoveredInputsParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemRecoveredInputsParts")
            .field("single_use_wrappers", &self.single_use_wrappers)
            .field("single_use_deployment_ids", &self.single_use_deployment_ids)
            .field(
                "optional_custody_secret_payload",
                &self.optional_custody_secret_payload,
            )
            .finish()
    }
}

impl std::fmt::Display for FilesystemRecoveredInputsParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        format_wrapper_bundle_display(
            "FilesystemRecoveredInputsParts",
            &self.single_use_wrappers,
            &self.single_use_deployment_ids,
            self.optional_custody_secret_payload.as_ref(),
            f,
        )
    }
}

impl PartialEq for FilesystemRecoveredInputsParts {
    fn eq(&self, other: &Self) -> bool {
        wrapper_bundles_eq(
            &self.single_use_wrappers,
            &self.single_use_deployment_ids,
            self.optional_custody_secret_payload.as_ref(),
            &other.single_use_wrappers,
            &other.single_use_deployment_ids,
            other.optional_custody_secret_payload.as_ref(),
        )
    }
}

impl Eq for FilesystemRecoveredInputsParts {}

impl FilesystemUnconsumedInputs {
    /// Constructs an empty [`FilesystemUnconsumedInputs`] bundle when no pre-custody wrappers were supplied.
    #[must_use]
    pub(super) const fn empty() -> Self {
        Self {
            single_use_wrappers: Vec::new(),
            single_use_deployment_ids: Vec::new(),
            optional_custody_secret_payload: None,
        }
    }

    /// Moves extracted [`FilesystemRecoveredInputsParts`] fields into [`FilesystemUnconsumedInputs`].
    #[must_use]
    pub(super) fn from_parts(parts: FilesystemRecoveredInputsParts) -> Self {
        Self {
            single_use_wrappers: parts.single_use_wrappers,
            single_use_deployment_ids: parts.single_use_deployment_ids,
            optional_custody_secret_payload: parts.optional_custody_secret_payload,
        }
    }
}

impl std::fmt::Debug for FilesystemUnconsumedInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemUnconsumedInputs")
            .field("single_use_wrappers", &self.single_use_wrappers)
            .field("single_use_deployment_ids", &self.single_use_deployment_ids)
            .field(
                "optional_custody_secret_payload",
                &self.optional_custody_secret_payload,
            )
            .finish()
    }
}

impl std::fmt::Display for FilesystemUnconsumedInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        format_wrapper_bundle_display(
            "FilesystemUnconsumedInputs",
            &self.single_use_wrappers,
            &self.single_use_deployment_ids,
            self.optional_custody_secret_payload.as_ref(),
            f,
        )
    }
}

impl PartialEq for FilesystemUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        wrapper_bundles_eq(
            &self.single_use_wrappers,
            &self.single_use_deployment_ids,
            self.optional_custody_secret_payload.as_ref(),
            &other.single_use_wrappers,
            &other.single_use_deployment_ids,
            other.optional_custody_secret_payload.as_ref(),
        )
    }
}

impl Eq for FilesystemUnconsumedInputs {}
