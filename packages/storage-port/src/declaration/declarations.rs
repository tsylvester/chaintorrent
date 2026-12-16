//! Implementations of [`StorageTableKeyView::canonical_sort_bytes`], [`StorageTableOperationView::operation_kind`],
//! [`StorageDeclaration`], and [`StoragePlanParams`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{EntitlementIdReceiptParams, EntitlementIdView};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    MAX_TRANSACTION_OPERATIONS_U16, STORAGE_BYTES64_WIDTH, StorageCheckpointOperationKind,
    StorageCrashRepetitionBehavior, StorageCrossSlotRelation, StorageDeclarationError,
    StorageFinalityMode, StorageIdentifier, StorageInnerBackingKind, StorageRecordOperationKind,
    StorageRootIdentifier, StorageSchemaVersion, StorageTransactionMode,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageDeclaration, StorageDeclarationConstructorParams,
    StorageDeclarationTryNewReturn, StoragePlanParams, StoragePlanParamsConstructorParams,
    StoragePlanParamsTryNewReturn, StorageStageOperationPlan, StorageTableSchemaForm,
    StorageTransactionForm,
};
use super::interface_products::{
    StorageCanonicalKeyBytesReturn, StorageTableKeyView, StorageTableOperationView,
};

impl StorageTableKeyView {
    /// Extracts canonical big-endian key sort bytes (`64` bytes for roots/`Bytes64Key`, `32` or `64` bytes for `EntitlementId`).
    pub fn canonical_sort_bytes(&self) -> StorageCanonicalKeyBytesReturn {
        match self {
            Self::CiphertextRoot(root) => Ok(root.to_bytes().to_vec()),
            Self::CasAssetRoot(root) => {
                if root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1 {
                    return Err(StorageDeclarationError::CasIndexRequiresCtMerkle512 {
                        actual_scheme_id: root.scheme_id(),
                    });
                }
                Ok(root.to_bytes().to_vec())
            }
            Self::Entitlement(entitlement_id) => {
                let view = entitlement_id
                    .decode_receipt(EntitlementIdReceiptParams {
                        accepted_form: entitlement_id.form_descriptor(),
                    })
                    .map_err(StorageDeclarationError::DeploymentIdentity)?;
                match view {
                    EntitlementIdView::EvmUint256(inner) => Ok(inner.bytes.to_vec()),
                    EntitlementIdView::ProtocolBytes64(inner) => Ok(inner.bytes.to_vec()),
                }
            }
            Self::Bytes64Key(bytes) => {
                if *bytes == [0_u8; STORAGE_BYTES64_WIDTH] {
                    return Err(StorageDeclarationError::AllZeroBytes64Value);
                }
                Ok(bytes.to_vec())
            }
        }
    }
}

impl StorageTableOperationView {
    /// Projects this per-record operation view onto its closed [`StorageRecordOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> StorageRecordOperationKind {
        match self {
            Self::GetByKey { .. } => StorageRecordOperationKind::GetByKey,
            Self::RangeScan { .. } => StorageRecordOperationKind::RangeScan,
            Self::UpsertRecord { .. } => StorageRecordOperationKind::UpsertRecord,
            Self::CompareAndSwapRecord { .. } => StorageRecordOperationKind::CompareAndSwapRecord,
            Self::DeleteByKey { .. } => StorageRecordOperationKind::DeleteByKey,
        }
    }
}

impl StorageDeclaration {
    /// Validates holder-scoped store roots, retained schema versions, form closure, batch bounds, cross-slot relations, and finality invariants.
    pub fn try_new(params: StorageDeclarationConstructorParams) -> StorageDeclarationTryNewReturn {
        if params.scoped_store_roots.is_empty()
            || !params.min_retained_schema_version.is_within_retained_range(
                params.min_retained_schema_version,
                params.max_supported_schema_version,
            )
        {
            return Err(StorageDeclarationError::InvalidStorageDeclaration);
        }

        if params.accepted_table_schemas.is_empty()
            || params.accepted_transaction_forms.is_empty()
            || params.accepted_checkpoint_forms.is_empty()
        {
            return Err(StorageDeclarationError::InvalidStorageDeclaration);
        }

        for schema in &params.accepted_table_schemas {
            if !params.scoped_store_roots.contains(&schema.store_root())
                || !schema.schema_version().is_within_retained_range(
                    params.min_retained_schema_version,
                    params.max_supported_schema_version,
                )
            {
                return Err(StorageDeclarationError::InvalidStorageDeclaration);
            }
        }

        for tx_form in &params.accepted_transaction_forms {
            if !params
                .accepted_table_schemas
                .contains(&tx_form.table_schema())
            {
                return Err(StorageDeclarationError::InvalidStorageDeclaration);
            }
        }

        for cp_form in &params.accepted_checkpoint_forms {
            if !params.scoped_store_roots.contains(&cp_form.store_root())
                || !cp_form.source_or_active_version().is_within_retained_range(
                    params.min_retained_schema_version,
                    params.max_supported_schema_version,
                )
                || !cp_form.target_version().is_within_retained_range(
                    params.min_retained_schema_version,
                    params.max_supported_schema_version,
                )
            {
                return Err(StorageDeclarationError::InvalidStorageDeclaration);
            }
        }

        if !(1_u16..=MAX_TRANSACTION_OPERATIONS_U16)
            .contains(&params.max_operations_per_transaction)
            || params.cross_slot_relations.is_empty()
            || params.performs_irreversible_effect != params.finality_mode.is_some()
        {
            return Err(StorageDeclarationError::InvalidStorageDeclaration);
        }

        let any_mutating_form = params
            .accepted_transaction_forms
            .iter()
            .any(|form| form.mode().mutates_state())
            || params
                .accepted_checkpoint_forms
                .iter()
                .any(|form| form.mutates_state());

        if params.crash_repetition == StorageCrashRepetitionBehavior::ReadOnlyIdempotent
            && (params.performs_irreversible_effect || any_mutating_form)
        {
            return Err(StorageDeclarationError::InvalidStorageDeclaration);
        }

        if params.refusal_can_follow_own_effect
            && !(params.performs_irreversible_effect
                && params.can_raise_post_admission_refusal
                && params.finality_mode == Some(StorageFinalityMode::Compensable))
        {
            return Err(StorageDeclarationError::InvalidStorageDeclaration);
        }

        Ok(Self {
            member_id: params.member_id,
            scoped_store_roots: params.scoped_store_roots,
            accepted_table_schemas: params.accepted_table_schemas,
            accepted_transaction_forms: params.accepted_transaction_forms,
            accepted_checkpoint_forms: params.accepted_checkpoint_forms,
            min_retained_schema_version: params.min_retained_schema_version,
            max_supported_schema_version: params.max_supported_schema_version,
            max_operations_per_transaction: params.max_operations_per_transaction,
            cross_slot_relations: params.cross_slot_relations,
            inner_backing: params.inner_backing,
            performs_irreversible_effect: params.performs_irreversible_effect,
            finality_mode: params.finality_mode,
            crash_repetition: params.crash_repetition,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            refusal_can_follow_own_effect: params.refusal_can_follow_own_effect,
        })
    }

    /// Reads the declared [`StorageIdentifier`].
    #[must_use]
    pub const fn member_id(&self) -> StorageIdentifier {
        self.member_id
    }

    /// Borrows the holder-scoped [`StorageRootIdentifier`] set (`1..=6` roots).
    #[must_use]
    pub const fn scoped_store_roots(&self) -> &BTreeSet<StorageRootIdentifier> {
        &self.scoped_store_roots
    }

    /// Borrows the accepted [`StorageTableSchemaForm`] set (`1..=17` forms).
    #[must_use]
    pub const fn accepted_table_schemas(&self) -> &BTreeSet<StorageTableSchemaForm> {
        &self.accepted_table_schemas
    }

    /// Borrows the accepted [`StorageTransactionForm`] set (`1..=51` forms).
    #[must_use]
    pub const fn accepted_transaction_forms(&self) -> &BTreeSet<StorageTransactionForm> {
        &self.accepted_transaction_forms
    }

    /// Borrows the accepted [`StorageCheckpointForm`] set (`1..=30` forms).
    #[must_use]
    pub const fn accepted_checkpoint_forms(&self) -> &BTreeSet<StorageCheckpointForm> {
        &self.accepted_checkpoint_forms
    }

    /// Reads the minimum retained [`StorageSchemaVersion`].
    #[must_use]
    pub const fn min_retained_schema_version(&self) -> StorageSchemaVersion {
        self.min_retained_schema_version
    }

    /// Reads the maximum supported [`StorageSchemaVersion`].
    #[must_use]
    pub const fn max_supported_schema_version(&self) -> StorageSchemaVersion {
        self.max_supported_schema_version
    }

    /// Reads the per-transaction atomic operation ceiling (`1..=MAX_TRANSACTION_OPERATIONS_U16`).
    #[must_use]
    pub const fn max_operations_per_transaction(&self) -> u16 {
        self.max_operations_per_transaction
    }

    /// Borrows the declared [`StorageCrossSlotRelation`] set (`1..=5` relations).
    #[must_use]
    pub const fn cross_slot_relations(&self) -> &BTreeSet<StorageCrossSlotRelation> {
        &self.cross_slot_relations
    }

    /// Reads the declared [`StorageInnerBackingKind`].
    #[must_use]
    pub const fn inner_backing(&self) -> StorageInnerBackingKind {
        self.inner_backing
    }

    /// Reads whether this member performs durable irreversible effects.
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.performs_irreversible_effect
    }

    /// Reads the optional [`StorageFinalityMode`].
    #[must_use]
    pub const fn finality_mode(&self) -> Option<StorageFinalityMode> {
        self.finality_mode
    }

    /// Reads the declared [`StorageCrashRepetitionBehavior`].
    #[must_use]
    pub const fn crash_repetition(&self) -> StorageCrashRepetitionBehavior {
        self.crash_repetition
    }

    /// Reads whether runtime conflicts or I/O failures can raise post-admission refusals.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Reads whether a post-admission refusal can follow the member's own compensable effect.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.refusal_can_follow_own_effect
    }
}

impl StoragePlanParams {
    /// Validates transaction batch/fencing invariants or checkpoint version-progression invariants.
    pub fn try_new(params: StoragePlanParamsConstructorParams) -> StoragePlanParamsTryNewReturn {
        match params.operation_plan {
            StorageStageOperationPlan::Transaction {
                required_mode,
                requires_fencing_token,
                max_batch_operations,
                ..
            } => {
                if !(1_u16..=MAX_TRANSACTION_OPERATIONS_U16).contains(&max_batch_operations)
                    || (required_mode == StorageTransactionMode::ReadOnlySnapshot
                        && requires_fencing_token)
                {
                    return Err(StorageDeclarationError::InvalidStorageDeclaration);
                }
            }
            StorageStageOperationPlan::Checkpoint {
                operation_kind,
                source_or_active_version,
                target_version,
                ..
            } => match operation_kind {
                StorageCheckpointOperationKind::CreateConsistentCheckpoint
                | StorageCheckpointOperationKind::VerifyCheckpointIntegrity
                | StorageCheckpointOperationKind::RollbackToCheckpoint => {
                    if source_or_active_version != target_version {
                        return Err(StorageDeclarationError::InvalidStorageDeclaration);
                    }
                }
                StorageCheckpointOperationKind::PrepareSchemaMigration
                | StorageCheckpointOperationKind::CommitSchemaMigration => {
                    if target_version.wire_code() < source_or_active_version.wire_code() {
                        return Err(StorageDeclarationError::InvalidStorageDeclaration);
                    }
                }
            },
        }
        Ok(Self {
            operation_plan: params.operation_plan,
        })
    }

    /// Reads the validated [`StorageStageOperationPlan`] by value.
    #[must_use]
    pub const fn operation_plan(&self) -> StorageStageOperationPlan {
        self.operation_plan
    }
}
