//! Stage error context validation and infallible construction for [`super::FilesystemStageErrorContext`] and [`super::FilesystemStageErrorContextError`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, IdempotencyScopeKind, StageIdempotencyKey,
};
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::merkle_commitment::{CommitmentSchemeId, CtMerkle512Root, MerkleRoot};

use crate::declaration::{FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind};

use super::interface::{
    FilesystemStageErrorContext, FilesystemStageErrorContextConstructorParams,
    FilesystemStageErrorContextError, FilesystemStageErrorContextNewParams,
    FilesystemStageErrorContextTryNewReturn, FilesystemStageOperationContext,
    FilesystemStageScopeContext,
};

impl FilesystemStageErrorContext {
    /// Constructs [`FilesystemStageErrorContext`] infallibly from typed scope and operation sums without runtime checks.
    #[must_use]
    pub fn new(params: FilesystemStageErrorContextNewParams) -> Self {
        let (holder_scope, optional_principal_id, optional_merkle_root) = match params.scope {
            FilesystemStageScopeContext::IdentityPartitioned {
                holder_scope,
                optional_principal_id,
            } => (
                holder_scope.into_holder_scope(),
                optional_principal_id,
                None,
            ),
            FilesystemStageScopeContext::PlaintextCas {
                optional_merkle_root,
            } => (
                FilesystemHolderScope::PlaintextCasStore,
                None,
                optional_merkle_root.map(CtMerkle512Root::into_merkle_root),
            ),
            FilesystemStageScopeContext::Ciphertext {
                optional_merkle_root,
            } => (
                FilesystemHolderScope::CiphertextStore,
                None,
                optional_merkle_root,
            ),
            FilesystemStageScopeContext::Unindexed { holder_scope } => {
                (holder_scope.into_holder_scope(), None, None)
            }
        };
        let (operation_kind, optional_idempotency_key, optional_fencing_token) =
            match params.operation {
                FilesystemStageOperationContext::ReadCommittedEntry {
                    optional_idempotency_key,
                } => (
                    FilesystemOperationKind::ReadCommittedEntry,
                    optional_idempotency_key
                        .map(ExecutionStageIdempotencyKey::into_stage_idempotency_key),
                    None,
                ),
                FilesystemStageOperationContext::UnkeyedMutation { operation_kind } => {
                    (operation_kind.into_operation_kind(), None, None)
                }
                FilesystemStageOperationContext::KeyedMutation {
                    operation_kind,
                    idempotency_key,
                    optional_fencing_token,
                } => (
                    operation_kind.into_operation_kind(),
                    Some(idempotency_key.into_stage_idempotency_key()),
                    optional_fencing_token,
                ),
            };
        Self {
            holder_scope,
            operation_kind,
            optional_member_identifier: params.optional_member_identifier,
            optional_idempotency_key,
            optional_fencing_token,
            optional_principal_id,
            optional_merkle_root,
        }
    }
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
