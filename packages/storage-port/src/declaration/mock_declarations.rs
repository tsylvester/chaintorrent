//! Reusable `test-support` `Overrides` and `build_*` builders for [`StorageDeclaration`],
//! [`StorageStageOperationPlan`], and [`StoragePlanParams`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;

use super::interface::{
    MAX_TRANSACTION_OPERATIONS_U16, StorageCrashRepetitionBehavior, StorageCrossSlotRelation,
    StorageFinalityMode, StorageIdentifier, StorageInheritedProperty, StorageInnerBackingKind,
    StorageInputSlot, StorageRootIdentifier, StorageSchemaVersion, StorageTransactionMode,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageDeclaration, StorageDeclarationConstructorParams,
    StorageFormInheritanceRule, StoragePlanParams, StoragePlanParamsConstructorParams,
    StorageStageOperationPlan, StorageTableSchemaForm, StorageTransactionForm,
};
use super::interface_products::{
    StorageKeyedRecordEntryView, StorageProductKeyedDigestParams, StorageTableKeyView,
    StorageTableOperationView, StorageTableRecordView, StorageTransactionFencingView,
};
use super::mock::{
    DEFAULT_TABLE_SCHEMA_FORM, StorageTableKeyViewOverrides, StorageTableRecordViewOverrides,
    build_storage_table_key_view, build_storage_table_record_view,
};

/// Optional field overrides for [`build_storage_declaration_constructor_params`] and [`build_storage_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageDeclarationConstructorParamsOverrides {
    /// Optional replacement `member_id`.
    pub member_id: Option<StorageIdentifier>,
    /// Optional replacement `scoped_store_roots`.
    pub scoped_store_roots: Option<BTreeSet<StorageRootIdentifier>>,
    /// Optional replacement `accepted_table_schemas`.
    pub accepted_table_schemas: Option<BTreeSet<StorageTableSchemaForm>>,
    /// Optional replacement `accepted_transaction_forms`.
    pub accepted_transaction_forms: Option<BTreeSet<StorageTransactionForm>>,
    /// Optional replacement `accepted_checkpoint_forms`.
    pub accepted_checkpoint_forms: Option<BTreeSet<StorageCheckpointForm>>,
    /// Optional replacement `min_retained_schema_version`.
    pub min_retained_schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement `max_supported_schema_version`.
    pub max_supported_schema_version: Option<StorageSchemaVersion>,
    /// Optional replacement `max_operations_per_transaction`.
    pub max_operations_per_transaction: Option<u16>,
    /// Optional replacement `cross_slot_relations`.
    pub cross_slot_relations: Option<BTreeSet<StorageCrossSlotRelation>>,
    /// Optional replacement `inner_backing`.
    pub inner_backing: Option<StorageInnerBackingKind>,
    /// Optional replacement `performs_irreversible_effect`.
    pub performs_irreversible_effect: Option<bool>,
    /// Optional replacement `finality_mode`.
    pub finality_mode: Option<Option<StorageFinalityMode>>,
    /// Optional replacement `crash_repetition`.
    pub crash_repetition: Option<StorageCrashRepetitionBehavior>,
    /// Optional replacement `can_raise_post_admission_refusal`.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement `refusal_can_follow_own_effect`.
    pub refusal_can_follow_own_effect: Option<bool>,
}

/// Builds valid [`StorageDeclarationConstructorParams`] covering all six store roots and all V1 forms by default.
pub fn build_storage_declaration_constructor_params(
    overrides: StorageDeclarationConstructorParamsOverrides,
) -> StorageDeclarationConstructorParams {
    let performs_irreversible_effect = overrides.performs_irreversible_effect.unwrap_or(true);
    StorageDeclarationConstructorParams {
        member_id: overrides.member_id.unwrap_or(StorageIdentifier::Redb),
        scoped_store_roots: overrides
            .scoped_store_roots
            .unwrap_or_else(|| StorageRootIdentifier::ALL.into_iter().collect()),
        accepted_table_schemas: overrides
            .accepted_table_schemas
            .unwrap_or_else(|| StorageTableSchemaForm::ALL.into_iter().collect()),
        accepted_transaction_forms: overrides
            .accepted_transaction_forms
            .unwrap_or_else(|| StorageTransactionForm::ALL.into_iter().collect()),
        accepted_checkpoint_forms: overrides
            .accepted_checkpoint_forms
            .unwrap_or_else(|| StorageCheckpointForm::ALL.into_iter().collect()),
        min_retained_schema_version: overrides
            .min_retained_schema_version
            .unwrap_or(StorageSchemaVersion::V1),
        max_supported_schema_version: overrides
            .max_supported_schema_version
            .unwrap_or(StorageSchemaVersion::V1),
        max_operations_per_transaction: overrides
            .max_operations_per_transaction
            .unwrap_or(MAX_TRANSACTION_OPERATIONS_U16),
        cross_slot_relations: overrides
            .cross_slot_relations
            .unwrap_or_else(|| StorageCrossSlotRelation::ALL.into_iter().collect()),
        inner_backing: overrides
            .inner_backing
            .unwrap_or(StorageInnerBackingKind::ScopedFilesystem),
        performs_irreversible_effect,
        finality_mode: overrides.finality_mode.unwrap_or_else(|| {
            performs_irreversible_effect.then_some(StorageFinalityMode::Compensable)
        }),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
        refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect.unwrap_or(false),
    }
}

/// Builds a valid real [`StorageDeclaration`] via [`StorageDeclaration::try_new`].
pub fn build_storage_declaration(
    overrides: StorageDeclarationConstructorParamsOverrides,
) -> StorageDeclaration {
    StorageDeclaration::try_new(build_storage_declaration_constructor_params(overrides))
        .expect("built StorageDeclarationConstructorParams satisfy declaration invariants")
}

/// Optional variant override for [`build_storage_stage_operation_plan`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageStageOperationPlanOverrides {
    /// Optional replacement [`StorageStageOperationPlan`].
    pub operation_plan: Option<StorageStageOperationPlan>,
}

/// Builds a valid [`StorageStageOperationPlan`] defaulting to an unfenced `ReadWriteAtomic` `Jobs` transaction.
pub fn build_storage_stage_operation_plan(
    overrides: StorageStageOperationPlanOverrides,
) -> StorageStageOperationPlan {
    overrides
        .operation_plan
        .unwrap_or(StorageStageOperationPlan::Transaction {
            expected_table_schema: DEFAULT_TABLE_SCHEMA_FORM,
            required_mode: StorageTransactionMode::ReadWriteAtomic,
            requires_fencing_token: false,
            max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
        })
}

/// Optional field overrides for [`build_storage_plan_params_constructor_params`] and [`build_storage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoragePlanParamsConstructorParamsOverrides {
    /// Optional replacement [`StorageStageOperationPlan`].
    pub operation_plan: Option<StorageStageOperationPlan>,
}

/// Builds valid [`StoragePlanParamsConstructorParams`].
pub fn build_storage_plan_params_constructor_params(
    overrides: StoragePlanParamsConstructorParamsOverrides,
) -> StoragePlanParamsConstructorParams {
    StoragePlanParamsConstructorParams {
        operation_plan: overrides.operation_plan.unwrap_or_else(|| {
            build_storage_stage_operation_plan(StorageStageOperationPlanOverrides::default())
        }),
    }
}

/// Builds a valid real [`StoragePlanParams`] via [`StoragePlanParams::try_new`].
pub fn build_storage_plan_params(
    overrides: StoragePlanParamsConstructorParamsOverrides,
) -> StoragePlanParams {
    StoragePlanParams::try_new(build_storage_plan_params_constructor_params(overrides))
        .expect("built StoragePlanParamsConstructorParams satisfy stage plan invariants")
}

/// Optional field overrides for [`build_storage_form_inheritance_rule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageFormInheritanceRuleOverrides {
    /// Optional replacement [`StorageInheritedProperty`].
    pub inherited_property: Option<StorageInheritedProperty>,
    /// Optional replacement [`StorageInputSlot`].
    pub source_slot: Option<StorageInputSlot>,
}

/// Builds a valid [`StorageFormInheritanceRule`].
pub fn build_storage_form_inheritance_rule(
    overrides: StorageFormInheritanceRuleOverrides,
) -> StorageFormInheritanceRule {
    StorageFormInheritanceRule {
        inherited_property: overrides
            .inherited_property
            .unwrap_or(StorageInheritedProperty::TableSchema),
        source_slot: overrides
            .source_slot
            .unwrap_or(StorageInputSlot::TransactionRequestSlot),
    }
}

/// Fieldless overrides struct for [`build_storage_product_keyed_digest_params`] whose borrowed fields are handed as leading arguments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageProductKeyedDigestParamsOverrides;

/// Builds [`StorageProductKeyedDigestParams`] taking handed borrows `secret`, `digest_key`, and `context` ahead of `overrides`.
pub fn build_storage_product_keyed_digest_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: StorageProductKeyedDigestParamsOverrides,
) -> StorageProductKeyedDigestParams<'a> {
    StorageProductKeyedDigestParams {
        secret,
        digest_key,
        context,
    }
}

/// Optional variant override for [`build_storage_table_operation_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageTableOperationViewOverrides {
    /// Optional replacement [`StorageTableOperationView`].
    pub operation: Option<StorageTableOperationView>,
}

/// Builds a valid [`StorageTableOperationView`] defaulting to `UpsertRecord` on `Jobs`.
pub fn build_storage_table_operation_view(
    overrides: StorageTableOperationViewOverrides,
) -> StorageTableOperationView {
    overrides
        .operation
        .unwrap_or_else(|| StorageTableOperationView::UpsertRecord {
            key: build_storage_table_key_view(StorageTableKeyViewOverrides::default()),
            record: build_storage_table_record_view(StorageTableRecordViewOverrides::default()),
        })
}

/// Optional field overrides for [`build_storage_keyed_record_entry_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageKeyedRecordEntryViewOverrides {
    /// Optional replacement `key`.
    pub key: Option<StorageTableKeyView>,
    /// Optional replacement `record`.
    pub record: Option<StorageTableRecordView>,
}

/// Builds a valid [`StorageKeyedRecordEntryView`].
pub fn build_storage_keyed_record_entry_view(
    overrides: StorageKeyedRecordEntryViewOverrides,
) -> StorageKeyedRecordEntryView {
    StorageKeyedRecordEntryView {
        key: overrides.key.unwrap_or_else(|| {
            build_storage_table_key_view(StorageTableKeyViewOverrides::default())
        }),
        record: overrides.record.unwrap_or_else(|| {
            build_storage_table_record_view(StorageTableRecordViewOverrides::default())
        }),
    }
}

/// Optional variant override for [`build_storage_transaction_fencing_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageTransactionFencingViewOverrides {
    /// Optional replacement [`StorageTransactionFencingView`].
    pub fencing: Option<StorageTransactionFencingView>,
}

/// Builds a valid [`StorageTransactionFencingView`] defaulting to `StageIdempotent`.
pub fn build_storage_transaction_fencing_view(
    overrides: StorageTransactionFencingViewOverrides,
) -> StorageTransactionFencingView {
    overrides
        .fencing
        .unwrap_or_else(|| StorageTransactionFencingView::StageIdempotent {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            input_fingerprint: build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides::default(),
            ),
        })
}
