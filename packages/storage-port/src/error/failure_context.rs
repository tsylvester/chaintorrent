//! Implementations for [`StorageFailedOperationForm`] and [`StorageFailureContext`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{StorageRootIdentifier, StorageTableSchemaForm};

use super::interface::{
    ScopedStorageFailureContextParams, StorageErrorConstructionReason, StorageFailedOperationForm,
    StorageFailureContext, StorageFailureContextConstructorParams,
    StorageFailureContextTryNewReturn, StorageFailureScope,
};

impl StorageFailedOperationForm {
    /// Projects this failed operation form onto its target [`StorageRootIdentifier`].
    #[must_use]
    pub const fn store_root(self) -> StorageRootIdentifier {
        match self {
            Self::Transaction(tx_form) => tx_form.table_schema().store_root(),
            Self::Checkpoint(cp_form) => cp_form.store_root(),
        }
    }

    /// Projects this failed operation form onto its optional [`StorageTableSchemaForm`] (`Some` on `Transaction`, `None` on `Checkpoint`).
    #[must_use]
    pub const fn table_schema(self) -> Option<StorageTableSchemaForm> {
        match self {
            Self::Transaction(tx_form) => Some(tx_form.table_schema()),
            Self::Checkpoint(_) => None,
        }
    }
}

impl StorageFailureContext {
    /// Infallibly constructs a coherent [`StorageFailureContext`] from a closed [`StorageFailureScope`] and optional idempotency/fencing metadata.
    #[must_use]
    pub const fn from_scope(params: ScopedStorageFailureContextParams) -> Self {
        let (
            store_root,
            table_schema,
            operation_form,
            target_object_root,
            commitment_scheme_id,
            locator_kind,
        ) = match params.scope {
            StorageFailureScope::Unscoped => (None, None, None, None, None, None),
            StorageFailureScope::StoreRoot(root) => (Some(root), None, None, None, None, None),
            StorageFailureScope::TableSchema(schema) => (
                Some(schema.store_root()),
                Some(schema),
                None,
                None,
                schema.commitment_scheme_id(),
                schema.locator_kind(),
            ),
            StorageFailureScope::Transaction(tx_form) => {
                let schema = tx_form.table_schema();
                (
                    Some(schema.store_root()),
                    Some(schema),
                    Some(StorageFailedOperationForm::Transaction(tx_form)),
                    None,
                    schema.commitment_scheme_id(),
                    schema.locator_kind(),
                )
            }
            StorageFailureScope::Checkpoint(cp_form) => (
                Some(cp_form.store_root()),
                None,
                Some(StorageFailedOperationForm::Checkpoint(cp_form)),
                None,
                None,
                None,
            ),
            StorageFailureScope::ObjectRoot {
                store_root: root,
                target_object_root: object_root,
                locator_kind: locator,
            } => (
                root,
                None,
                None,
                Some(object_root),
                Some(object_root.scheme_id()),
                locator,
            ),
            StorageFailureScope::CheckpointObjectRoot {
                checkpoint_form,
                target_object_root: object_root,
                locator_kind: locator,
            } => (
                Some(checkpoint_form.store_root()),
                None,
                Some(StorageFailedOperationForm::Checkpoint(checkpoint_form)),
                Some(object_root),
                Some(object_root.scheme_id()),
                locator,
            ),
            StorageFailureScope::CiphertextTableObject {
                schema_version,
                locator_kind: locator,
                target_object_root: object_root,
            } => {
                let scheme_id = object_root.scheme_id();
                let schema = StorageTableSchemaForm::CiphertextIndex {
                    schema_version,
                    scheme_id,
                    locator_kind: locator,
                };
                (
                    Some(schema.store_root()),
                    Some(schema),
                    None,
                    Some(object_root),
                    Some(scheme_id),
                    Some(locator),
                )
            }
            StorageFailureScope::CiphertextTransactionObject {
                schema_version,
                locator_kind: locator,
                transaction_kind,
                target_object_root: object_root,
            } => {
                let scheme_id = object_root.scheme_id();
                let schema = StorageTableSchemaForm::CiphertextIndex {
                    schema_version,
                    scheme_id,
                    locator_kind: locator,
                };
                let tx_form = transaction_kind.into_transaction_form(schema);
                (
                    Some(schema.store_root()),
                    Some(schema),
                    Some(StorageFailedOperationForm::Transaction(tx_form)),
                    Some(object_root),
                    Some(scheme_id),
                    Some(locator),
                )
            }
        };

        Self {
            store_root,
            table_schema,
            operation_form,
            stage_idempotency_key: params.stage_idempotency_key,
            fencing_token: params.fencing_token,
            target_object_root,
            commitment_scheme_id,
            locator_kind,
        }
    }

    /// Validates cross-field store-root, table-schema, operation-form, commitment-scheme, and locator-kind coherence and constructs [`StorageFailureContext`].
    pub fn try_new(
        params: StorageFailureContextConstructorParams,
    ) -> StorageFailureContextTryNewReturn {
        if let (Some(store_root), Some(table_schema)) = (params.store_root, params.table_schema) {
            let schema_store_root = table_schema.store_root();
            if schema_store_root != store_root {
                return Err(
                    StorageErrorConstructionReason::StoreRootDisagreesWithTableSchema {
                        store_root,
                        schema_store_root,
                    },
                );
            }
        }

        if let Some(op_form) = params.operation_form {
            if let (Some(operation_table_schema), Some(context_table_schema)) =
                (op_form.table_schema(), params.table_schema)
                && operation_table_schema != context_table_schema
            {
                return Err(
                    StorageErrorConstructionReason::OperationFormDisagreesWithTableSchema {
                        operation_table_schema,
                        context_table_schema,
                    },
                );
            }

            let context_store_root = params
                .store_root
                .or_else(|| params.table_schema.map(StorageTableSchemaForm::store_root));
            if let Some(context_store_root) = context_store_root {
                let operation_store_root = op_form.store_root();
                if operation_store_root != context_store_root {
                    return Err(
                        StorageErrorConstructionReason::OperationFormDisagreesWithStoreRoot {
                            operation_store_root,
                            context_store_root,
                        },
                    );
                }
            }
        }

        let effective_table_schema = params.table_schema.or_else(|| {
            params
                .operation_form
                .and_then(StorageFailedOperationForm::table_schema)
        });

        if let Some(root) = params.target_object_root {
            let root_scheme_id = root.scheme_id();
            if let Some(expected_scheme_id) = params.commitment_scheme_id
                && root_scheme_id != expected_scheme_id
            {
                return Err(
                    StorageErrorConstructionReason::ObjectRootSchemeDisagreesWithContext {
                        root_scheme_id,
                        expected_scheme_id,
                    },
                );
            }
            if let Some(expected_scheme_id) =
                effective_table_schema.and_then(StorageTableSchemaForm::commitment_scheme_id)
                && root_scheme_id != expected_scheme_id
            {
                return Err(
                    StorageErrorConstructionReason::ObjectRootSchemeDisagreesWithContext {
                        root_scheme_id,
                        expected_scheme_id,
                    },
                );
            }
        }

        if let (Some(context_scheme_id), Some(table_schema)) =
            (params.commitment_scheme_id, effective_table_schema)
            && table_schema.commitment_scheme_id() != Some(context_scheme_id)
        {
            return Err(
                StorageErrorConstructionReason::CommitmentSchemeDisagreesWithTableSchema {
                    context_scheme_id,
                    table_schema,
                },
            );
        }

        if let (Some(context_locator_kind), Some(table_schema)) =
            (params.locator_kind, effective_table_schema)
            && table_schema.locator_kind() != Some(context_locator_kind)
        {
            return Err(
                StorageErrorConstructionReason::LocatorKindDisagreesWithTableSchema {
                    context_locator_kind,
                    table_schema,
                },
            );
        }

        Ok(Self {
            store_root: params.store_root,
            table_schema: params.table_schema,
            operation_form: params.operation_form,
            stage_idempotency_key: params.stage_idempotency_key,
            fencing_token: params.fencing_token,
            target_object_root: params.target_object_root,
            commitment_scheme_id: params.commitment_scheme_id,
            locator_kind: params.locator_kind,
        })
    }

    /// Reads the optional explicit [`StorageRootIdentifier`].
    #[must_use]
    pub const fn store_root(&self) -> Option<StorageRootIdentifier> {
        self.store_root
    }

    /// Reads the optional explicit [`StorageTableSchemaForm`].
    #[must_use]
    pub const fn table_schema(&self) -> Option<StorageTableSchemaForm> {
        self.table_schema
    }

    /// Reads the optional failed [`StorageFailedOperationForm`].
    #[must_use]
    pub const fn operation_form(&self) -> Option<StorageFailedOperationForm> {
        self.operation_form
    }

    /// Reads the optional [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_idempotency_key(&self) -> Option<StageIdempotencyKey> {
        self.stage_idempotency_key
    }

    /// Reads the optional [`FencingToken`].
    #[must_use]
    pub const fn fencing_token(&self) -> Option<FencingToken> {
        self.fencing_token
    }

    /// Reads the optional target [`MerkleRoot`].
    #[must_use]
    pub const fn target_object_root(&self) -> Option<MerkleRoot> {
        self.target_object_root
    }

    /// Reads the optional [`CommitmentSchemeId`].
    #[must_use]
    pub const fn commitment_scheme_id(&self) -> Option<CommitmentSchemeId> {
        self.commitment_scheme_id
    }

    /// Reads the optional [`SwarmLocatorKind`].
    #[must_use]
    pub const fn locator_kind(&self) -> Option<SwarmLocatorKind> {
        self.locator_kind
    }

    /// Projects the explicit or operation-derived [`StorageTableSchemaForm`].
    #[must_use]
    pub const fn effective_table_schema(&self) -> Option<StorageTableSchemaForm> {
        match self.table_schema {
            Some(schema) => Some(schema),
            None => match self.operation_form {
                Some(op_form) => op_form.table_schema(),
                None => None,
            },
        }
    }

    /// Projects the explicit, table-derived, or operation-derived [`StorageRootIdentifier`].
    #[must_use]
    pub const fn effective_store_root(&self) -> Option<StorageRootIdentifier> {
        match self.store_root {
            Some(root) => Some(root),
            None => match self.table_schema {
                Some(schema) => Some(schema.store_root()),
                None => match self.operation_form {
                    Some(op_form) => Some(op_form.store_root()),
                    None => None,
                },
            },
        }
    }
}

impl Display for StorageFailureContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("StorageFailureContext(")?;
        let mut wrote_any = false;
        if let Some(store_root) = self.store_root {
            write!(f, "store_root={}", store_root.name())?;
            wrote_any = true;
        }
        if let Some(table_schema) = self.table_schema {
            if wrote_any {
                f.write_str(", ")?;
            }
            write!(f, "table_schema={}", table_schema.name())?;
            wrote_any = true;
        }
        if let Some(op_form) = self.operation_form {
            if wrote_any {
                f.write_str(", ")?;
            }
            match op_form {
                StorageFailedOperationForm::Transaction(tx_form) => {
                    write!(f, "transaction_form={}", tx_form.name())?;
                }
                StorageFailedOperationForm::Checkpoint(cp_form) => {
                    write!(f, "checkpoint_form={}", cp_form.name())?;
                }
            }
            wrote_any = true;
        }
        if let Some(stage_key) = self.stage_idempotency_key {
            if wrote_any {
                f.write_str(", ")?;
            }
            write!(f, "idempotency_scope={}", stage_key.scope_kind().name())?;
            wrote_any = true;
        }
        if let Some(token) = self.fencing_token {
            if wrote_any {
                f.write_str(", ")?;
            }
            write!(f, "fencing_token={token}")?;
            wrote_any = true;
        }
        if let Some(root) = self.target_object_root {
            if wrote_any {
                f.write_str(", ")?;
            }
            write!(f, "target_object_root_scheme={}", root.scheme_id().name())?;
            wrote_any = true;
        }
        if let Some(scheme_id) = self.commitment_scheme_id {
            if wrote_any {
                f.write_str(", ")?;
            }
            write!(f, "commitment_scheme_id={}", scheme_id.name())?;
            wrote_any = true;
        }
        if let Some(locator_kind) = self.locator_kind {
            if wrote_any {
                f.write_str(", ")?;
            }
            write!(f, "locator_kind={}", locator_kind.name())?;
            wrote_any = true;
        }
        if !wrote_any {
            f.write_str("empty")?;
        }
        f.write_str(")")
    }
}
