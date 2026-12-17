//! Reusable `test-support` `Overrides`, `build_*` builders, and `mock_accept_storage_forms` for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    MAX_TRANSACTION_OPERATIONS_U16, SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    StorageBudgetDomain, StorageCheckpointForm, StorageCheckpointOperationKind,
    StorageCheckpointResultForm, StorageCrashRepetitionBehavior, StorageDeclaration,
    StorageFinalityMode, StorageFormInheritanceRule, StorageIdentifier, StorageInnerBackingKind,
    StorageInputSlot, StorageIsolationLevel, StoragePlanParams,
    StoragePlanParamsConstructorParamsOverrides, StorageRootIdentifier, StorageSchemaVersion,
    StorageTableSchemaForm, StorageTransactionForm, StorageTransactionResultForm,
    build_storage_plan_params,
};

use super::interface::{
    ADMITTED_STORAGE_IDEMPOTENCY_SCOPES, StorageAcceptanceDeps, StorageAcceptanceParams,
    StorageAcceptancePayload, StorageAcceptanceReturn, StorageAcceptedCheckpointForms,
    StorageAcceptedForms, StorageAcceptedTransactionForms, StorageCheckpointInputForms,
    StorageCompositionRefusal, StorageCompositionRefusalReason, StorageInputForms,
    StorageMigrationTicketSlotForm, StorageTransactionInputForms,
};

const DEFAULT_TABLE_SCHEMA_FORM: StorageTableSchemaForm = StorageTableSchemaForm::Jobs {
    schema_version: StorageSchemaVersion::V1,
};
const DEFAULT_CHECKPOINT_FORM: StorageCheckpointForm = StorageCheckpointForm::CreateCheckpoint {
    store_root: StorageRootIdentifier::JobStore,
    schema_version: StorageSchemaVersion::V1,
};
const DEFAULT_MIGRATION_CHECKPOINT_FORM: StorageCheckpointForm =
    StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
const DEFAULT_MIGRATION_SINGLE_USE_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    };
const DEFAULT_JOB_STORE_TABLE_SCHEMA_COUNT: u16 = 5;

/// Fieldless overrides struct for [`build_storage_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageAcceptanceDepsOverrides;

/// Builds [`StorageAcceptanceDeps`].
#[must_use]
pub fn build_storage_acceptance_deps(
    _overrides: StorageAcceptanceDepsOverrides,
) -> StorageAcceptanceDeps {
    StorageAcceptanceDeps
}

/// Optional field overrides for [`build_storage_acceptance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageAcceptanceParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<StoragePlanParams>,
}

/// Builds valid [`StorageAcceptanceParams`] defaulting to an unfenced `ReadWriteAtomic` `Jobs` stage plan.
#[must_use]
pub fn build_storage_acceptance_params(
    overrides: StorageAcceptanceParamsOverrides,
) -> StorageAcceptanceParams {
    StorageAcceptanceParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_storage_transaction_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageTransactionInputFormsOverrides {
    /// Optional replacement `table_schema_form`.
    pub table_schema_form: Option<StorageTableSchemaForm>,
    /// Optional replacement `transaction_request_form`.
    pub transaction_request_form: Option<StorageTransactionForm>,
    /// Optional replacement `expected_budget_domain`.
    pub expected_budget_domain: Option<Option<StorageBudgetDomain>>,
    /// Optional replacement `expected_commitment_scheme`.
    pub expected_commitment_scheme: Option<Option<CommitmentSchemeId>>,
    /// Optional replacement `expected_locator_kind`.
    pub expected_locator_kind: Option<Option<SwarmLocatorKind>>,
    /// Optional replacement `expected_principal_id_form`.
    pub expected_principal_id_form: Option<Option<PrincipalIdFormDescriptor>>,
    /// Optional replacement `expected_entitlement_id_form`.
    pub expected_entitlement_id_form: Option<Option<EntitlementIdFormDescriptor>>,
    /// Optional replacement `idempotency_scope`.
    pub idempotency_scope: Option<Option<IdempotencyScopeKind>>,
}

/// Builds valid [`StorageTransactionInputForms`] defaulting to an unfenced `AtomicWrite` over `Jobs` `V1`.
#[must_use]
pub fn build_storage_transaction_input_forms(
    overrides: StorageTransactionInputFormsOverrides,
) -> StorageTransactionInputForms {
    let table_schema_form = overrides
        .table_schema_form
        .unwrap_or(DEFAULT_TABLE_SCHEMA_FORM);
    StorageTransactionInputForms {
        table_schema_form,
        transaction_request_form: overrides.transaction_request_form.unwrap_or(
            StorageTransactionForm::AtomicWrite {
                table_schema: table_schema_form,
            },
        ),
        expected_budget_domain: overrides.expected_budget_domain.unwrap_or(None),
        expected_commitment_scheme: overrides.expected_commitment_scheme.unwrap_or(None),
        expected_locator_kind: overrides.expected_locator_kind.unwrap_or(None),
        expected_principal_id_form: overrides.expected_principal_id_form.unwrap_or(None),
        expected_entitlement_id_form: overrides.expected_entitlement_id_form.unwrap_or(None),
        idempotency_scope: overrides
            .idempotency_scope
            .unwrap_or(Some(IdempotencyScopeKind::StageExecution)),
    }
}

/// Optional field overrides for [`build_storage_migration_ticket_slot_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageMigrationTicketSlotFormOverrides {
    /// Optional replacement `ticket_checkpoint_form`.
    pub ticket_checkpoint_form: Option<StorageCheckpointForm>,
    /// Optional replacement `single_use_form`.
    pub single_use_form: Option<SingleUseFormDescriptor>,
}

/// Builds valid [`StorageMigrationTicketSlotForm`] defaulting to `PrepareMigration` on `JobStore` `V1 -> V1`.
#[must_use]
pub fn build_storage_migration_ticket_slot_form(
    overrides: StorageMigrationTicketSlotFormOverrides,
) -> StorageMigrationTicketSlotForm {
    StorageMigrationTicketSlotForm {
        ticket_checkpoint_form: overrides
            .ticket_checkpoint_form
            .unwrap_or(DEFAULT_MIGRATION_CHECKPOINT_FORM),
        single_use_form: overrides
            .single_use_form
            .unwrap_or(DEFAULT_MIGRATION_SINGLE_USE_FORM),
    }
}

/// Optional field overrides for [`build_storage_checkpoint_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageCheckpointInputFormsOverrides {
    /// Optional replacement `checkpoint_request_form`.
    pub checkpoint_request_form: Option<StorageCheckpointForm>,
    /// Optional replacement `migration_ticket_form`.
    pub migration_ticket_form: Option<Option<StorageMigrationTicketSlotForm>>,
    /// Optional replacement `idempotency_scope`.
    pub idempotency_scope: Option<Option<IdempotencyScopeKind>>,
}

/// Builds valid [`StorageCheckpointInputForms`] aligning `migration_ticket_form` with `checkpoint_request_form` by default.
#[must_use]
pub fn build_storage_checkpoint_input_forms(
    overrides: StorageCheckpointInputFormsOverrides,
) -> StorageCheckpointInputForms {
    let checkpoint_request_form = overrides
        .checkpoint_request_form
        .unwrap_or(DEFAULT_CHECKPOINT_FORM);
    let default_ticket = checkpoint_request_form
        .single_use_ticket_form()
        .map(|single_use_form| StorageMigrationTicketSlotForm {
            ticket_checkpoint_form: checkpoint_request_form,
            single_use_form,
        });
    StorageCheckpointInputForms {
        checkpoint_request_form,
        migration_ticket_form: overrides.migration_ticket_form.unwrap_or(default_ticket),
        idempotency_scope: overrides
            .idempotency_scope
            .unwrap_or(Some(IdempotencyScopeKind::StageExecution)),
    }
}

/// Optional variant override for [`build_storage_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageInputFormsOverrides {
    /// Optional replacement [`StorageInputForms`].
    pub input_forms: Option<StorageInputForms>,
}

/// Builds valid [`StorageInputForms`] defaulting to [`StorageInputForms::Transaction`].
#[must_use]
pub fn build_storage_input_forms(overrides: StorageInputFormsOverrides) -> StorageInputForms {
    overrides.input_forms.unwrap_or_else(|| {
        StorageInputForms::Transaction(build_storage_transaction_input_forms(
            StorageTransactionInputFormsOverrides::default(),
        ))
    })
}

/// Optional field overrides for [`build_storage_acceptance_payload`] whose borrowed `declaration` is handed ahead of `overrides`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageAcceptancePayloadOverrides {
    /// Optional replacement `input_forms`.
    pub input_forms: Option<StorageInputForms>,
}

/// Builds valid [`StorageAcceptancePayload`] taking handed `&'a StorageDeclaration` ahead of `overrides`.
#[must_use]
pub fn build_storage_acceptance_payload<'a>(
    declaration: &'a StorageDeclaration,
    overrides: StorageAcceptancePayloadOverrides,
) -> StorageAcceptancePayload<'a> {
    StorageAcceptancePayload {
        declaration,
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_storage_input_forms(StorageInputFormsOverrides::default())),
    }
}

/// Optional field overrides for [`build_storage_accepted_transaction_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageAcceptedTransactionFormsOverrides {
    /// Optional replacement `member_id`.
    pub member_id: Option<StorageIdentifier>,
    /// Optional replacement `store_root`.
    pub store_root: Option<StorageRootIdentifier>,
    /// Optional replacement `budget_domain`.
    pub budget_domain: Option<StorageBudgetDomain>,
    /// Optional replacement `table_schema_form`.
    pub table_schema_form: Option<StorageTableSchemaForm>,
    /// Optional replacement `request_form`.
    pub request_form: Option<StorageTransactionForm>,
    /// Optional replacement `result_form`.
    pub result_form: Option<StorageTransactionResultForm>,
    /// Optional replacement `isolation_level`.
    pub isolation_level: Option<StorageIsolationLevel>,
    /// Optional replacement `requires_fencing_token`.
    pub requires_fencing_token: Option<bool>,
    /// Optional replacement `max_batch_operations`.
    pub max_batch_operations: Option<u16>,
    /// Optional replacement `commitment_scheme_id`.
    pub commitment_scheme_id: Option<Option<CommitmentSchemeId>>,
    /// Optional replacement `locator_kind`.
    pub locator_kind: Option<Option<SwarmLocatorKind>>,
    /// Optional replacement `principal_id_form`.
    pub principal_id_form: Option<Option<PrincipalIdFormDescriptor>>,
    /// Optional replacement `entitlement_id_form`.
    pub entitlement_id_form: Option<Option<EntitlementIdFormDescriptor>>,
    /// Optional replacement `admitted_idempotency_scopes`.
    pub admitted_idempotency_scopes: Option<&'static [IdempotencyScopeKind]>,
    /// Optional replacement `inheritance_rules`.
    pub inheritance_rules: Option<&'static [StorageFormInheritanceRule]>,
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

/// Builds valid [`StorageAcceptedTransactionForms`] aligned with default `Redb` `Jobs` `V1` `AtomicWrite` acceptance.
#[must_use]
pub fn build_storage_accepted_transaction_forms(
    overrides: StorageAcceptedTransactionFormsOverrides,
) -> StorageAcceptedTransactionForms {
    let table_schema_form = overrides
        .table_schema_form
        .unwrap_or(DEFAULT_TABLE_SCHEMA_FORM);
    let request_form = overrides
        .request_form
        .unwrap_or(StorageTransactionForm::AtomicWrite {
            table_schema: table_schema_form,
        });
    let result_form = overrides
        .result_form
        .unwrap_or_else(|| StorageTransactionResultForm::from_request_form(request_form));
    let performs_irreversible_effect = overrides.performs_irreversible_effect.unwrap_or(true);
    StorageAcceptedTransactionForms {
        member_id: overrides.member_id.unwrap_or(StorageIdentifier::Redb),
        store_root: overrides
            .store_root
            .unwrap_or_else(|| table_schema_form.store_root()),
        budget_domain: overrides
            .budget_domain
            .unwrap_or_else(|| table_schema_form.budget_domain()),
        table_schema_form,
        request_form,
        result_form,
        isolation_level: overrides
            .isolation_level
            .unwrap_or_else(|| request_form.isolation_level()),
        requires_fencing_token: overrides
            .requires_fencing_token
            .unwrap_or_else(|| request_form.requires_fencing_token()),
        max_batch_operations: overrides
            .max_batch_operations
            .unwrap_or(MAX_TRANSACTION_OPERATIONS_U16),
        commitment_scheme_id: overrides
            .commitment_scheme_id
            .unwrap_or_else(|| table_schema_form.commitment_scheme_id()),
        locator_kind: overrides
            .locator_kind
            .unwrap_or_else(|| table_schema_form.locator_kind()),
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or_else(|| table_schema_form.principal_id_form()),
        entitlement_id_form: overrides
            .entitlement_id_form
            .unwrap_or_else(|| table_schema_form.entitlement_id_form()),
        admitted_idempotency_scopes: overrides
            .admitted_idempotency_scopes
            .unwrap_or(&ADMITTED_STORAGE_IDEMPOTENCY_SCOPES),
        inheritance_rules: overrides
            .inheritance_rules
            .unwrap_or_else(|| result_form.inherited_input_fields()),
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

/// Optional field overrides for [`build_storage_accepted_checkpoint_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageAcceptedCheckpointFormsOverrides {
    /// Optional replacement `member_id`.
    pub member_id: Option<StorageIdentifier>,
    /// Optional replacement `store_root`.
    pub store_root: Option<StorageRootIdentifier>,
    /// Optional replacement `request_form`.
    pub request_form: Option<StorageCheckpointForm>,
    /// Optional replacement `migration_ticket_single_use_form`.
    pub migration_ticket_single_use_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `consumes_single_use_migration_ticket`.
    pub consumes_single_use_migration_ticket: Option<bool>,
    /// Optional replacement `result_form`.
    pub result_form: Option<StorageCheckpointResultForm>,
    /// Optional replacement `operation_kind`.
    pub operation_kind: Option<StorageCheckpointOperationKind>,
    /// Optional replacement `source_or_active_version`.
    pub source_or_active_version: Option<StorageSchemaVersion>,
    /// Optional replacement `target_version`.
    pub target_version: Option<StorageSchemaVersion>,
    /// Optional replacement `mutates_state`.
    pub mutates_state: Option<bool>,
    /// Optional replacement `scoped_table_schema_count`.
    pub scoped_table_schema_count: Option<u16>,
    /// Optional replacement `admitted_idempotency_scopes`.
    pub admitted_idempotency_scopes: Option<&'static [IdempotencyScopeKind]>,
    /// Optional replacement `inheritance_rules`.
    pub inheritance_rules: Option<&'static [StorageFormInheritanceRule]>,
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

/// Builds valid [`StorageAcceptedCheckpointForms`] aligned with default `Redb` `JobStore` `CreateCheckpoint` acceptance.
#[must_use]
pub fn build_storage_accepted_checkpoint_forms(
    overrides: StorageAcceptedCheckpointFormsOverrides,
) -> StorageAcceptedCheckpointForms {
    let request_form = overrides.request_form.unwrap_or(DEFAULT_CHECKPOINT_FORM);
    let result_form = overrides
        .result_form
        .unwrap_or_else(|| StorageCheckpointResultForm::from_request_form(request_form));
    let performs_irreversible_effect = overrides.performs_irreversible_effect.unwrap_or(true);
    StorageAcceptedCheckpointForms {
        member_id: overrides.member_id.unwrap_or(StorageIdentifier::Redb),
        store_root: overrides
            .store_root
            .unwrap_or_else(|| request_form.store_root()),
        request_form,
        migration_ticket_single_use_form: overrides
            .migration_ticket_single_use_form
            .unwrap_or_else(|| request_form.single_use_ticket_form()),
        consumes_single_use_migration_ticket: overrides
            .consumes_single_use_migration_ticket
            .unwrap_or_else(|| request_form.requires_single_use_ticket()),
        result_form,
        operation_kind: overrides
            .operation_kind
            .unwrap_or_else(|| request_form.operation_kind()),
        source_or_active_version: overrides
            .source_or_active_version
            .unwrap_or_else(|| request_form.source_or_active_version()),
        target_version: overrides
            .target_version
            .unwrap_or_else(|| request_form.target_version()),
        mutates_state: overrides
            .mutates_state
            .unwrap_or_else(|| request_form.mutates_state()),
        scoped_table_schema_count: overrides
            .scoped_table_schema_count
            .unwrap_or(DEFAULT_JOB_STORE_TABLE_SCHEMA_COUNT),
        admitted_idempotency_scopes: overrides
            .admitted_idempotency_scopes
            .unwrap_or(&ADMITTED_STORAGE_IDEMPOTENCY_SCOPES),
        inheritance_rules: overrides
            .inheritance_rules
            .unwrap_or_else(|| result_form.inherited_input_fields()),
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

/// Optional variant override for [`build_storage_accepted_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageAcceptedFormsOverrides {
    /// Optional replacement [`StorageAcceptedForms`].
    pub accepted_forms: Option<StorageAcceptedForms>,
}

/// Builds valid [`StorageAcceptedForms`] defaulting to [`StorageAcceptedForms::Transaction`].
#[must_use]
pub fn build_storage_accepted_forms(
    overrides: StorageAcceptedFormsOverrides,
) -> StorageAcceptedForms {
    overrides.accepted_forms.unwrap_or_else(|| {
        StorageAcceptedForms::Transaction(build_storage_accepted_transaction_forms(
            StorageAcceptedTransactionFormsOverrides::default(),
        ))
    })
}

/// Optional field overrides for [`build_storage_composition_refusal`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageCompositionRefusalOverrides {
    /// Optional replacement `member_id`.
    pub member_id: Option<StorageIdentifier>,
    /// Optional replacement `refused_slot`.
    pub refused_slot: Option<Option<StorageInputSlot>>,
    /// Optional replacement `reason`.
    pub reason: Option<StorageCompositionRefusalReason>,
}

/// Builds a valid [`StorageCompositionRefusal`] defaulting to a stage-plan [`StorageCompositionRefusalReason::DisallowedSagaRunIdempotencyScope`].
#[must_use]
pub fn build_storage_composition_refusal(
    overrides: StorageCompositionRefusalOverrides,
) -> StorageCompositionRefusal {
    StorageCompositionRefusal {
        member_id: overrides.member_id.unwrap_or(StorageIdentifier::Redb),
        refused_slot: overrides.refused_slot.unwrap_or(None),
        reason: overrides
            .reason
            .unwrap_or(StorageCompositionRefusalReason::DisallowedSagaRunIdempotencyScope),
    }
}

/// Production-typed function mock matching [`super::StorageAcceptanceFn`] returning built defaults.
pub fn mock_accept_storage_forms(
    _deps: &StorageAcceptanceDeps,
    _params: StorageAcceptanceParams,
    _payload: StorageAcceptancePayload<'_>,
) -> StorageAcceptanceReturn {
    Ok(build_storage_accepted_forms(
        StorageAcceptedFormsOverrides::default(),
    ))
}
