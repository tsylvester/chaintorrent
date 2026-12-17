//! Public constants, closed operation-domain identifier, input and admitted output form descriptors,
//! composition refusal surface, and four-slot acceptance signature types for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    StorageBudgetDomain, StorageCheckpointForm, StorageCheckpointOperationKind,
    StorageCheckpointResultForm, StorageCrashRepetitionBehavior, StorageCrossSlotRelation,
    StorageDeclaration, StorageFinalityMode, StorageFormInheritanceRule, StorageIdentifier,
    StorageInnerBackingKind, StorageInputSlot, StorageIsolationLevel, StoragePlanParams,
    StorageRootIdentifier, StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
    StorageTransactionMode, StorageTransactionResultForm,
};

/// Strictly ascending [`IdempotencyScopeKind`] scopes admitted for `storage-port` stages and child calls,
/// excluding un-derived run-level [`IdempotencyScopeKind::SagaRun`] keys (`XA-03`).
pub const ADMITTED_STORAGE_IDEMPOTENCY_SCOPES: [IdempotencyScopeKind; 4] = [
    IdempotencyScopeKind::StageExecution,
    IdempotencyScopeKind::InnerFamilyCall,
    IdempotencyScopeKind::SagaCompensation,
    IdempotencyScopeKind::SagaFinalizer,
];

/// Static boundary slot label returned by [`StorageCompositionRefusal::expected_slot_name`] whenever
/// `refused_slot` is `None` because a refusal originates at stage-plan or member-declaration level.
pub const STORAGE_STAGE_PLAN_SLOT_LABEL: &str = "storage_stage_plan";

/// Closed operation-domain identifier distinguishing table transactions from store-root checkpoints (`1_u8..=2_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-OPERATION-DOMAIN-SPELLING, BRANCH-OPERATION-DOMAIN-WIRE-CODE, BRANCH-CLOSED-SET-ORDER
/// // Contract: StorageOperationDomain::ALL lists Transaction and Checkpoint in strictly ascending Ord and wire_code order with canonical snake-case spellings.
/// // Arrange: StorageOperationDomain::ALL.
/// // Act: project name() and wire_code() for both closed variants and compare adjacent variants under Ord.
/// // Assert: Transaction maps to ("transaction", 1_u8), Checkpoint maps to ("checkpoint", 2_u8), and Transaction < Checkpoint.
/// use storage_port::acceptance::StorageOperationDomain;
///
/// // Arrange
/// let [tx_domain, cp_domain] = StorageOperationDomain::ALL;
///
/// // Act
/// let tx_pair = (tx_domain.name(), tx_domain.wire_code());
/// let cp_pair = (cp_domain.name(), cp_domain.wire_code());
///
/// // Assert
/// assert_eq!(tx_pair, ("transaction", 1_u8));
/// assert_eq!(cp_pair, ("checkpoint", 2_u8));
/// assert!(tx_domain < cp_domain);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageOperationDomain {
    /// Table-scoped read snapshot or atomic write transaction domain (`"transaction"`, wire code `1`).
    Transaction,
    /// Store-root checkpoint, verification, additive migration, or rollback domain (`"checkpoint"`, wire code `2`).
    Checkpoint,
}

/// Closed input form descriptors and optional DAG cross-family/scope constraints for a table transaction stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageTransactionInputForms {
    /// Table-schema slot descriptor (`StorageInputSlot::TableSchemaSlot`).
    pub table_schema_form: StorageTableSchemaForm,
    /// Transaction-request product slot descriptor (`StorageInputSlot::TransactionRequestSlot`).
    pub transaction_request_form: StorageTransactionForm,
    /// Optional upstream `SW-05` budget-domain expectation (`PlaintextCas`, `CiphertextStore`, or `TransactionalMetadata`).
    pub expected_budget_domain: Option<StorageBudgetDomain>,
    /// Optional upstream Merkle commitment-scheme expectation ([`protocol_products::merkle_commitment`]).
    pub expected_commitment_scheme: Option<CommitmentSchemeId>,
    /// Optional upstream swarm-locator addressing expectation ([`protocol_products::swarm_locators`]).
    pub expected_locator_kind: Option<SwarmLocatorKind>,
    /// Optional upstream principal-identifier form expectation ([`protocol_products::deployment_identity`]).
    pub expected_principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional upstream entitlement-identifier form expectation ([`protocol_products::deployment_identity`]).
    pub expected_entitlement_id_form: Option<EntitlementIdFormDescriptor>,
    /// Optional stage or child idempotency execution scope ([`boundary_wrappers::idempotency_primitives`]).
    pub idempotency_scope: Option<IdempotencyScopeKind>,
}

/// Non-consuming single-use migration-ticket slot form pairing [`StorageCheckpointForm`] with [`SingleUseFormDescriptor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageMigrationTicketSlotForm {
    /// Migration checkpoint form carried on the received or declared `SingleUseStorageCheckpointTicket`.
    pub ticket_checkpoint_form: StorageCheckpointForm,
    /// Underlying single-use wrapper form descriptor (`StorageInputSlot::MigrationTicketSlot`).
    pub single_use_form: SingleUseFormDescriptor,
}

/// Closed input form descriptors and optional idempotency scope for a store-root checkpoint or migration stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageCheckpointInputForms {
    /// Checkpoint-request product slot descriptor (`StorageInputSlot::CheckpointRequestSlot`).
    pub checkpoint_request_form: StorageCheckpointForm,
    /// Optional single-use migration-ticket slot descriptor (`StorageInputSlot::MigrationTicketSlot`).
    pub migration_ticket_form: Option<StorageMigrationTicketSlotForm>,
    /// Optional stage or child idempotency execution scope ([`boundary_wrappers::idempotency_primitives`]).
    pub idempotency_scope: Option<IdempotencyScopeKind>,
}

/// Closed union of transaction and checkpoint input form descriptors evaluated by [`super::accept_storage_forms`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, XA-03, SW-05, BRANCH-INPUT-AND-ACCEPTED-FORMS-TRANSACTION-PROJECTIONS, BRANCH-INPUT-AND-ACCEPTED-FORMS-CHECKPOINT-PROJECTIONS
/// // Contract: StorageInputForms projects operation_domain and idempotency_scope across Transaction and Checkpoint variants without reading payload bytes.
/// // Arrange: one CiphertextIndex StorageInputForms::Transaction value and one PrepareMigration StorageInputForms::Checkpoint value.
/// // Act: query operation_domain() and idempotency_scope() on both input form descriptors.
/// // Assert: Transaction projects (Transaction, Some(StageExecution)) and Checkpoint projects (Checkpoint, None).
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::swarm_locators::SwarmLocatorKind;
/// use storage_port::acceptance::{
///     StorageCheckpointInputForms, StorageInputForms, StorageMigrationTicketSlotForm,
///     StorageOperationDomain, StorageTransactionInputForms,
/// };
/// use storage_port::declaration::{
///     SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES, StorageBudgetDomain, StorageCheckpointForm,
///     StorageRootIdentifier, StorageSchemaVersion, StorageTableSchemaForm,
///     StorageTransactionForm,
/// };
///
/// // Arrange
/// let ct_schema = StorageTableSchemaForm::CiphertextIndex {
///     schema_version: StorageSchemaVersion::V1,
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     locator_kind: SwarmLocatorKind::BitTorrentV1,
/// };
/// let cp_form = StorageCheckpointForm::PrepareMigration {
///     store_root: StorageRootIdentifier::OwnedCiphertext,
///     source_version: StorageSchemaVersion::V1,
///     target_version: StorageSchemaVersion::V1,
/// };
/// let tx_inputs = StorageInputForms::Transaction(StorageTransactionInputForms {
///     table_schema_form: ct_schema,
///     transaction_request_form: StorageTransactionForm::LeaseFencedAtomicWrite {
///         table_schema: ct_schema,
///     },
///     expected_budget_domain: Some(StorageBudgetDomain::CiphertextStore),
///     expected_commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
///     expected_locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
///     expected_principal_id_form: None,
///     expected_entitlement_id_form: None,
///     idempotency_scope: Some(IdempotencyScopeKind::StageExecution),
/// });
/// let cp_inputs = StorageInputForms::Checkpoint(StorageCheckpointInputForms {
///     checkpoint_request_form: cp_form,
///     migration_ticket_form: Some(StorageMigrationTicketSlotForm {
///         ticket_checkpoint_form: cp_form,
///         single_use_form: SingleUseFormDescriptor::PublicUnscoped {
///             material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///             declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
///         },
///     }),
///     idempotency_scope: None,
/// });
///
/// // Act
/// let tx_pair = (tx_inputs.operation_domain(), tx_inputs.idempotency_scope());
/// let cp_pair = (cp_inputs.operation_domain(), cp_inputs.idempotency_scope());
///
/// // Assert
/// assert_eq!(
///     tx_pair,
///     (StorageOperationDomain::Transaction, Some(IdempotencyScopeKind::StageExecution))
/// );
/// assert_eq!(cp_pair, (StorageOperationDomain::Checkpoint, None));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageInputForms {
    /// Table transaction input slot descriptors and upstream cross-family expectations.
    Transaction(StorageTransactionInputForms),
    /// Store-root checkpoint or migration input slot descriptors.
    Checkpoint(StorageCheckpointInputForms),
}

/// Admitted output form descriptor, table-schema projections, and fold finality metadata for a table transaction stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageAcceptedTransactionForms {
    /// Selected storage adapter member identifier.
    pub member_id: StorageIdentifier,
    /// Owning repointable store root projected from `table_schema_form`.
    pub store_root: StorageRootIdentifier,
    /// Isolated `SW-05` storage capacity budget domain projected from `table_schema_form`.
    pub budget_domain: StorageBudgetDomain,
    /// Admitted table-schema slot descriptor.
    pub table_schema_form: StorageTableSchemaForm,
    /// Admitted transaction-request slot descriptor.
    pub request_form: StorageTransactionForm,
    /// Computed transaction-response form descriptor inherited from `request_form`.
    pub result_form: StorageTransactionResultForm,
    /// Transactional isolation level projected from `request_form`.
    pub isolation_level: StorageIsolationLevel,
    /// Whether the stage requires an active lease `FencingToken`.
    pub requires_fencing_token: bool,
    /// Admitted per-transaction batch-operation ceiling (`1..=member_max_operations`).
    pub max_batch_operations: u16,
    /// Optional Merkle commitment scheme projected from `table_schema_form`.
    pub commitment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional swarm-locator addressing kind projected from `table_schema_form`.
    pub locator_kind: Option<SwarmLocatorKind>,
    /// Optional principal-identifier form projected from `table_schema_form`.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional entitlement-identifier form projected from `table_schema_form`.
    pub entitlement_id_form: Option<EntitlementIdFormDescriptor>,
    /// Ordered idempotency execution scopes admitted for `storage-port` invocations.
    pub admitted_idempotency_scopes: &'static [IdempotencyScopeKind],
    /// Ordered output-form inheritance rules for `result_form`.
    pub inheritance_rules: &'static [StorageFormInheritanceRule],
    /// Process-boundary inner backing classification declared by `member_id`.
    pub inner_backing: StorageInnerBackingKind,
    /// Whether `member_id` performs durable irreversible effects.
    pub performs_irreversible_effect: bool,
    /// Optional irreversible-effect finality mode declared by `member_id`.
    pub finality_mode: Option<StorageFinalityMode>,
    /// Crash-rollback and replay idempotence behavior declared by `member_id`.
    pub crash_repetition: StorageCrashRepetitionBehavior,
    /// Whether `member_id` can raise post-admission runtime refusals.
    pub can_raise_post_admission_refusal: bool,
    /// Whether a post-admission refusal on `member_id` can follow its own compensable effect.
    pub refusal_can_follow_own_effect: bool,
}

/// Admitted output form descriptor, single-use ticket metadata, and fold finality metadata for a checkpoint stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageAcceptedCheckpointForms {
    /// Selected storage adapter member identifier.
    pub member_id: StorageIdentifier,
    /// Target repointable store root.
    pub store_root: StorageRootIdentifier,
    /// Admitted checkpoint-request slot descriptor.
    pub request_form: StorageCheckpointForm,
    /// Optional single-use wrapper form descriptor required on `MigrationTicketSlot`.
    pub migration_ticket_single_use_form: Option<SingleUseFormDescriptor>,
    /// Whether executing this checkpoint stage consumes a `SingleUseStorageCheckpointTicket`.
    pub consumes_single_use_migration_ticket: bool,
    /// Computed checkpoint-response form descriptor inherited from `request_form`.
    pub result_form: StorageCheckpointResultForm,
    /// Closed checkpoint or migration operation classification.
    pub operation_kind: StorageCheckpointOperationKind,
    /// Active or pre-migration source schema version.
    pub source_or_active_version: StorageSchemaVersion,
    /// Active, restored, or post-migration target schema version.
    pub target_version: StorageSchemaVersion,
    /// Whether this checkpoint stage mutates store-root or checkpoint state.
    pub mutates_state: bool,
    /// Saturated count (`0..=17`) of accepted table schemas matching `(store_root, source_or_active_version)`.
    pub scoped_table_schema_count: u16,
    /// Ordered idempotency execution scopes admitted for `storage-port` invocations.
    pub admitted_idempotency_scopes: &'static [IdempotencyScopeKind],
    /// Ordered output-form inheritance rules for `result_form`.
    pub inheritance_rules: &'static [StorageFormInheritanceRule],
    /// Process-boundary inner backing classification declared by `member_id`.
    pub inner_backing: StorageInnerBackingKind,
    /// Whether `member_id` performs durable irreversible effects.
    pub performs_irreversible_effect: bool,
    /// Optional irreversible-effect finality mode declared by `member_id`.
    pub finality_mode: Option<StorageFinalityMode>,
    /// Crash-rollback and replay idempotence behavior declared by `member_id`.
    pub crash_repetition: StorageCrashRepetitionBehavior,
    /// Whether `member_id` can raise post-admission runtime refusals.
    pub can_raise_post_admission_refusal: bool,
    /// Whether a post-admission refusal on `member_id` can follow its own compensable effect.
    pub refusal_can_follow_own_effect: bool,
}

/// Closed union of admitted transaction and checkpoint output form descriptors returned directly by [`super::accept_storage_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageAcceptedForms {
    /// Admitted table transaction output forms and fold projections.
    Transaction(StorageAcceptedTransactionForms),
    /// Admitted store-root checkpoint or migration output forms and fold projections.
    Checkpoint(StorageAcceptedCheckpointForms),
}

/// Closed pre-run DAG fold and on-receipt descriptor composition refusal reason (`Send + Sync + 'static`, secret-free).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StorageCompositionRefusalReason {
    /// Stage operation plan domain disagreed with `payload.input_forms` domain.
    OperationDomainMismatch {
        /// Expected operation domain fixed by `StorageStageOperationPlan`.
        expected_domain: StorageOperationDomain,
        /// Actual operation domain supplied in `StorageInputForms`.
        actual_domain: StorageOperationDomain,
    },
    /// Un-derived run-level [`IdempotencyScopeKind::SagaRun`] scope was supplied instead of a stage or child scope.
    DisallowedSagaRunIdempotencyScope,
    /// Required [`StorageCrossSlotRelation`] invariant was omitted from [`StorageDeclaration::cross_slot_relations`].
    MissingRequiredCrossSlotRelation {
        /// Cross-slot relation required for this stage, budget domain, or migration ticket.
        required_relation: StorageCrossSlotRelation,
    },
    /// State-mutating transaction or checkpoint stage targeted a read-only [`StorageCrashRepetitionBehavior::ReadOnlyIdempotent`] member.
    MutatingStageOnReadOnlyCrashRepetition,
    /// Target [`StorageRootIdentifier`] lay outside the member's holder-scoped [`StorageDeclaration::scoped_store_roots`].
    StoreRootOutOfScope {
        /// Out-of-scope store-root identifier.
        store_root: StorageRootIdentifier,
    },
    /// `TableSchemaSlot` descriptor disagreed with `expected_table_schema` fixed in the stage plan.
    TableSchemaDisagreesWithPlan {
        /// Expected table-schema descriptor fixed by `StorageStageOperationPlan::Transaction`.
        expected_table_schema: StorageTableSchemaForm,
        /// Actual table-schema descriptor received on `TableSchemaSlot`.
        actual_table_schema: StorageTableSchemaForm,
    },
    /// `TableSchemaSlot` lay outside retained schema versions or [`StorageDeclaration::accepted_table_schemas`].
    UnacceptedTableSchemaForm {
        /// Unaccepted table-schema form descriptor.
        table_schema: StorageTableSchemaForm,
    },
    /// Table schema's `SW-05` [`StorageBudgetDomain`] disagreed with `expected_budget_domain`.
    BudgetDomainDisagreesWithExpectation {
        /// Table-schema form descriptor under evaluation.
        table_schema: StorageTableSchemaForm,
        /// Expected `SW-05` budget domain constraint.
        expected_budget_domain: StorageBudgetDomain,
        /// Actual `SW-05` budget domain projected by `table_schema`.
        actual_budget_domain: StorageBudgetDomain,
    },
    /// Table schema's [`CommitmentSchemeId`] disagreed with `expected_commitment_scheme`.
    CommitmentSchemeDisagreesWithExpectation {
        /// Table-schema form descriptor under evaluation.
        table_schema: StorageTableSchemaForm,
        /// Expected Merkle commitment scheme constraint.
        expected_scheme: CommitmentSchemeId,
        /// Actual optional commitment scheme projected by `table_schema`.
        actual_scheme: Option<CommitmentSchemeId>,
    },
    /// Table schema's [`SwarmLocatorKind`] disagreed with `expected_locator_kind`.
    LocatorKindDisagreesWithExpectation {
        /// Table-schema form descriptor under evaluation.
        table_schema: StorageTableSchemaForm,
        /// Expected swarm-locator addressing kind constraint.
        expected_locator_kind: SwarmLocatorKind,
        /// Actual optional swarm-locator kind projected by `table_schema`.
        actual_locator_kind: Option<SwarmLocatorKind>,
    },
    /// Table schema's [`PrincipalIdFormDescriptor`] disagreed with `expected_principal_id_form`.
    PrincipalIdFormDisagreesWithExpectation {
        /// Table-schema form descriptor under evaluation.
        table_schema: StorageTableSchemaForm,
        /// Expected principal-identifier form descriptor constraint.
        expected_principal_id_form: PrincipalIdFormDescriptor,
        /// Actual optional principal-identifier form projected by `table_schema`.
        actual_principal_id_form: Option<PrincipalIdFormDescriptor>,
    },
    /// Table schema's [`EntitlementIdFormDescriptor`] disagreed with `expected_entitlement_id_form`.
    EntitlementIdFormDisagreesWithExpectation {
        /// Table-schema form descriptor under evaluation.
        table_schema: StorageTableSchemaForm,
        /// Expected entitlement-identifier form descriptor constraint.
        expected_entitlement_id_form: EntitlementIdFormDescriptor,
        /// Actual optional entitlement-identifier form projected by `table_schema`.
        actual_entitlement_id_form: Option<EntitlementIdFormDescriptor>,
    },
    /// Stage `max_batch_operations` was zero or exceeded [`StorageDeclaration::max_operations_per_transaction`].
    BatchOperationsExceedMemberLimit {
        /// Stage-requested batch-operation ceiling.
        requested_max_operations: u16,
        /// Member's declared maximum operations per transaction.
        member_max_operations: u16,
    },
    /// `TransactionRequestSlot` table schema disagreed with `TableSchemaSlot`.
    TransactionTableSchemaCrossSlotConflict {
        /// Table-schema descriptor supplied on `TableSchemaSlot`.
        table_schema_slot: StorageTableSchemaForm,
        /// Conflicting table-schema descriptor embedded in `TransactionRequestSlot`.
        transaction_table_schema: StorageTableSchemaForm,
    },
    /// `TransactionRequestSlot` read/write mode disagreed with `required_mode` in the stage plan.
    TransactionModeDisagreesWithPlan {
        /// Required transaction mode fixed by `StorageStageOperationPlan::Transaction`.
        required_mode: StorageTransactionMode,
        /// Actual transaction mode projected by `TransactionRequestSlot`.
        actual_mode: StorageTransactionMode,
    },
    /// `TransactionRequestSlot` lease-fencing requirement disagreed with `requires_fencing_token` in the stage plan.
    TransactionFencingDisagreesWithPlan {
        /// Fencing-token requirement fixed by `StorageStageOperationPlan::Transaction`.
        required_fencing_token: bool,
        /// Actual fencing-token requirement projected by `TransactionRequestSlot`.
        actual_fencing_token: bool,
    },
    /// `TransactionRequestSlot` descriptor was omitted from [`StorageDeclaration::accepted_transaction_forms`].
    UnacceptedTransactionForm {
        /// Unaccepted transaction-request form descriptor.
        transaction_form: StorageTransactionForm,
    },
    /// `CheckpointRequestSlot` descriptor disagreed with `StorageStageOperationPlan::Checkpoint`.
    CheckpointDisagreesWithPlan {
        /// Expected store root fixed by `StorageStageOperationPlan::Checkpoint`.
        expected_store_root: StorageRootIdentifier,
        /// Expected checkpoint operation fixed by `StorageStageOperationPlan::Checkpoint`.
        expected_operation: StorageCheckpointOperationKind,
        /// Expected active or source schema version fixed by `StorageStageOperationPlan::Checkpoint`.
        expected_source_version: StorageSchemaVersion,
        /// Expected target schema version fixed by `StorageStageOperationPlan::Checkpoint`.
        expected_target_version: StorageSchemaVersion,
        /// Actual checkpoint-request form descriptor received on `CheckpointRequestSlot`.
        actual_checkpoint_form: StorageCheckpointForm,
    },
    /// `CheckpointRequestSlot` lay outside retained schema versions or [`StorageDeclaration::accepted_checkpoint_forms`].
    UnacceptedCheckpointForm {
        /// Unaccepted checkpoint-request form descriptor.
        checkpoint_form: StorageCheckpointForm,
    },
    /// Secret-bearing single-use descriptor was supplied on a storage input slot under `ZeroRawSecretAndZeroErrorPersistence`.
    SecretBearingSlotRefused {
        /// Refused storage input slot.
        slot: StorageInputSlot,
        /// Refused secret form descriptor.
        secret_form: SecretFormDescriptor,
        /// Secret persistence custody classification of `secret_form`.
        custody_class: SecretCustodyClass,
    },
    /// Non-migration checkpoint stage received an unexpected `MigrationTicketSlot` descriptor.
    UnexpectedMigrationTicketSlot {
        /// Non-migration checkpoint-request form descriptor.
        checkpoint_form: StorageCheckpointForm,
        /// Unexpected migration-ticket slot descriptor.
        unexpected_ticket_form: StorageMigrationTicketSlotForm,
    },
    /// Schema-migration checkpoint stage omitted the required `MigrationTicketSlot` descriptor.
    MissingMigrationTicketSlot {
        /// Migration checkpoint-request form descriptor requiring a single-use ticket.
        checkpoint_form: StorageCheckpointForm,
        /// Expected single-use wrapper form descriptor for `checkpoint_form`.
        expected_single_use_form: SingleUseFormDescriptor,
    },
    /// `MigrationTicketSlot` disagreed with `CheckpointRequestSlot` or its expected [`SingleUseFormDescriptor`].
    MigrationTicketCrossSlotConflict {
        /// Expected checkpoint-request form descriptor from `CheckpointRequestSlot`.
        expected_checkpoint_form: StorageCheckpointForm,
        /// Expected single-use wrapper form descriptor for `expected_checkpoint_form`.
        expected_single_use_form: SingleUseFormDescriptor,
        /// Conflicting migration-ticket slot descriptor received on `MigrationTicketSlot`.
        actual_ticket_form: StorageMigrationTicketSlotForm,
    },
}

/// Distinct pre-run fold and on-receipt descriptor composition refusal error (`Send + Sync + 'static`, secret-free).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-REFUSAL-EXPECTED-SLOT-NAME-TYPED-SLOT, BRANCH-REFUSAL-EXPECTED-SLOT-NAME-STAGE-PLAN, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-ERROR-SOURCE-NONE
/// // Contract: StorageCompositionRefusal maps typed slots to StorageInputSlot::name, None to STORAGE_STAGE_PLAN_SLOT_LABEL, renders secret-free Display text, and returns None from Error::source.
/// // Arrange: one TableSchemaSlot StoreRootOutOfScope refusal and one stage-plan DisallowedSagaRunIdempotencyScope refusal.
/// // Act: inspect expected_slot_name(), format via Display, and query std::error::Error::source().
/// // Assert: slot labels equal "table_schema_slot" and "storage_stage_plan", Display contains canonical spellings, and source() is None.
/// use std::error::Error;
/// use storage_port::acceptance::{
///     STORAGE_STAGE_PLAN_SLOT_LABEL, StorageCompositionRefusal,
///     StorageCompositionRefusalReason,
/// };
/// use storage_port::declaration::{
///     StorageIdentifier, StorageInputSlot, StorageRootIdentifier,
/// };
///
/// // Arrange
/// let slot_refusal = StorageCompositionRefusal {
///     member_id: StorageIdentifier::Redb,
///     refused_slot: Some(StorageInputSlot::TableSchemaSlot),
///     reason: StorageCompositionRefusalReason::StoreRootOutOfScope {
///         store_root: StorageRootIdentifier::PlaintextCas,
///     },
/// };
/// let stage_refusal = StorageCompositionRefusal {
///     member_id: StorageIdentifier::Redb,
///     refused_slot: None,
///     reason: StorageCompositionRefusalReason::DisallowedSagaRunIdempotencyScope,
/// };
///
/// // Act
/// let slot_label = slot_refusal.expected_slot_name();
/// let stage_label = stage_refusal.expected_slot_name();
/// let rendered = slot_refusal.to_string();
///
/// // Assert
/// assert_eq!(slot_label, "table_schema_slot");
/// assert_eq!(stage_label, STORAGE_STAGE_PLAN_SLOT_LABEL);
/// assert!(rendered.contains("redb"));
/// assert!(rendered.contains("table_schema_slot"));
/// assert!(rendered.contains("plaintext_cas"));
/// assert!(slot_refusal.source().is_none());
/// assert!(stage_refusal.source().is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StorageCompositionRefusal {
    /// Storage member identifier whose declaration or stage plan refused the forms.
    pub member_id: StorageIdentifier,
    /// Specific [`StorageInputSlot`] that triggered the refusal, or `None` for stage-plan/declaration refusals.
    pub refused_slot: Option<StorageInputSlot>,
    /// Closed composition refusal reason.
    pub reason: StorageCompositionRefusalReason,
}

/// Fieldless collaborator dependencies slot for [`super::accept_storage_forms`] (pure form acceptance calls zero ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageAcceptanceDeps;

/// Stage plan parameters slot for [`super::accept_storage_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageAcceptanceParams {
    /// Validated stage plan parameters fixed at DAG fold time.
    pub plan_params: StoragePlanParams,
}

/// Borrowed member declaration and input form descriptors payload slot for [`super::accept_storage_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageAcceptancePayload<'a> {
    /// Borrowed static capability and scope declaration of the target storage member.
    pub declaration: &'a StorageDeclaration,
    /// Closed input slot descriptors and optional DAG constraints under evaluation.
    pub input_forms: StorageInputForms,
}

/// Direct two-arm acceptance return type (`Result<StorageAcceptedForms, StorageCompositionRefusal>`).
pub type StorageAcceptanceReturn = Result<StorageAcceptedForms, StorageCompositionRefusal>;

/// Standalone four-slot acceptance function signature type for [`super::accept_storage_forms`].
pub type StorageAcceptanceFn = fn(
    &StorageAcceptanceDeps,
    StorageAcceptanceParams,
    StorageAcceptancePayload<'_>,
) -> StorageAcceptanceReturn;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct InternalTransactionStagePlan {
    pub(super) expected_table_schema: StorageTableSchemaForm,
    pub(super) required_mode: StorageTransactionMode,
    pub(super) requires_fencing_token: bool,
    pub(super) max_batch_operations: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct InternalCheckpointStagePlan {
    pub(super) target_store_root: StorageRootIdentifier,
    pub(super) operation_kind: StorageCheckpointOperationKind,
    pub(super) source_or_active_version: StorageSchemaVersion,
    pub(super) target_version: StorageSchemaVersion,
}

pub(super) type InternalStageInvariantReturn = Result<(), StorageCompositionRefusal>;
