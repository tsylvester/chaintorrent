//! Closed finite table-schema, transaction, and checkpoint form descriptors, form-inheritance rules, static
//! [`StorageDeclaration`] metadata, and [`StoragePlanParams`] stage plan parameters for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;

use super::interface::{
    StorageCheckpointOperationKind, StorageCrashRepetitionBehavior, StorageCrossSlotRelation,
    StorageDeclarationError, StorageFinalityMode, StorageIdentifier, StorageInheritedProperty,
    StorageInnerBackingKind, StorageInputSlot, StorageRootIdentifier, StorageSchemaVersion,
    StorageTransactionMode,
};

/// Closed output-form property inheritance rule pairing an inherited property with its authoritative input slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageFormInheritanceRule {
    /// Closed property inherited by the output form descriptor.
    pub inherited_property: StorageInheritedProperty,
    /// Authoritative [`StorageInputSlot`] from which `inherited_property` is inherited.
    pub source_slot: StorageInputSlot,
}

/// Closed finite table-schema form descriptor (`17` variants across wire codes `1_u8..=17_u8`).
///
/// # Examples
///
/// ```
/// // Covers: SW-05@v2, XA-03@v2, BRANCH-FORM-DESCRIPTOR-SPELLING-WIRE-CODE-AND-PROJECTIONS, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN, BRANCH-OUTPUT-FORM-COMPUTATION-AND-INHERITANCE
/// // Contract: StorageTableSchemaForm projects isolated SW-05 budget/commitment/locator metadata and StorageTransactionResultForm computes output forms from request forms.
/// // Arrange: CasIndex and Blake3Bao1k BitTorrentV1 CiphertextIndex table-schema forms and a LeaseFencedAtomicWrite transaction form.
/// // Act: project commitment_scheme_id, budget_domain, store_root, round-trip wire_code, and compute StorageTransactionResultForm::from_request_form.
/// // Assert: CasIndex projects PlaintextCas budget/store root and CtMerkle512_4kV1, CiphertextIndex round-trips wire_code and projects CiphertextStore, Blake3Bao1k, and BitTorrentV1, and LeaseFencedAtomicWrite maps to fenced CommittedWriteReceipt with 3 inherited input rules.
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::swarm_locators::SwarmLocatorKind;
/// use storage_port::declaration::{
///     StorageBudgetDomain, StorageDeclarationError, StorageRootIdentifier,
///     StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
///     StorageTransactionResultForm,
/// };
///
/// // Arrange
/// let cas_form = StorageTableSchemaForm::CasIndex {
///     schema_version: StorageSchemaVersion::V1,
/// };
/// let ct_form = StorageTableSchemaForm::CiphertextIndex {
///     schema_version: StorageSchemaVersion::V1,
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     locator_kind: SwarmLocatorKind::BitTorrentV1,
/// };
/// let tx_req_form = StorageTransactionForm::LeaseFencedAtomicWrite {
///     table_schema: ct_form,
/// };
///
/// // Act
/// let round_trip_ct = StorageTableSchemaForm::try_from_wire_code(ct_form.wire_code())?;
/// let tx_res_form = StorageTransactionResultForm::from_request_form(tx_req_form);
///
/// // Assert
/// assert_eq!(cas_form.budget_domain(), StorageBudgetDomain::PlaintextCas);
/// assert_eq!(cas_form.store_root(), StorageRootIdentifier::PlaintextCas);
/// assert_eq!(cas_form.commitment_scheme_id(), Some(CommitmentSchemeId::CtMerkle512_4kV1));
/// assert_eq!(round_trip_ct, ct_form);
/// assert_eq!(ct_form.budget_domain(), StorageBudgetDomain::CiphertextStore);
/// assert_eq!(ct_form.commitment_scheme_id(), Some(CommitmentSchemeId::Blake3Bao1k));
/// assert_eq!(ct_form.locator_kind(), Some(SwarmLocatorKind::BitTorrentV1));
/// assert_eq!(
///     tx_res_form,
///     StorageTransactionResultForm::CommittedWriteReceipt {
///         table_schema: ct_form,
///         fenced: true,
///     }
/// );
/// assert_eq!(tx_res_form.inherited_input_fields().len(), 3);
/// # Ok::<(), StorageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageTableSchemaForm {
    /// Content-addressed swarm ciphertext index bound to [`super::StorageBudgetDomain::CiphertextStore`] and [`StorageRootIdentifier::OwnedCiphertext`] (`SW-05`).
    CiphertextIndex {
        /// Persisted additive schema version.
        schema_version: StorageSchemaVersion,
        /// Verified-streaming commitment scheme governing ciphertext and sidecar roots.
        scheme_id: CommitmentSchemeId,
        /// Transport-independent swarm addressing family.
        locator_kind: SwarmLocatorKind,
    },
    /// Content-addressed plaintext CAS tarball index bound exclusively to [`CommitmentSchemeId::CtMerkle512_4kV1`], [`super::StorageBudgetDomain::PlaintextCas`], and [`StorageRootIdentifier::PlaintextCas`] (`SW-05`).
    CasIndex {
        /// Persisted additive schema version.
        schema_version: StorageSchemaVersion,
    },
    /// Entitlement metadata and opaque custody-slot reference table parameterized by [`EntitlementIdFormDescriptor`].
    Entitlements {
        /// Persisted additive schema version.
        schema_version: StorageSchemaVersion,
        /// Closed entitlement-identifier form accepted for table keys.
        entitlement_id_form: EntitlementIdFormDescriptor,
    },
    /// Principal-scoped settings table parameterized by [`PrincipalIdFormDescriptor`].
    Settings {
        /// Persisted additive schema version.
        schema_version: StorageSchemaVersion,
        /// Closed principal-identifier form accepted for `acting_principal`.
        principal_id_form: PrincipalIdFormDescriptor,
    },
    /// Principal-scoped operator consent-trace table parameterized by [`PrincipalIdFormDescriptor`].
    ConsentTrace {
        /// Persisted additive schema version.
        schema_version: StorageSchemaVersion,
        /// Closed principal-identifier form accepted for `acting_principal`.
        principal_id_form: PrincipalIdFormDescriptor,
    },
    /// Crash-consistent saga and background job execution state table.
    Jobs {
        /// Persisted additive schema version.
        schema_version: StorageSchemaVersion,
    },
    /// Package and dependency resolution state table.
    Resolutions {
        /// Persisted additive schema version.
        schema_version: StorageSchemaVersion,
    },
    /// Outbound and inbound protocol request tracking table.
    Requests {
        /// Persisted additive schema version.
        schema_version: StorageSchemaVersion,
    },
    /// Provider and relay independence verification state table.
    Independence {
        /// Persisted additive schema version.
        schema_version: StorageSchemaVersion,
    },
    /// `< 4 KiB` `CT-JMT-512` settlement-tier-bound state-view metadata table.
    StateViews {
        /// Persisted additive schema version.
        schema_version: StorageSchemaVersion,
    },
    /// Local storage and subsystem health telemetry metadata table.
    Health {
        /// Persisted additive schema version.
        schema_version: StorageSchemaVersion,
    },
}

/// Two-arm boundary admission return type for [`StorageTableSchemaForm`].
pub type StorageTableSchemaFormAdmissionReturn =
    Result<StorageTableSchemaForm, StorageDeclarationError>;

/// Closed finite transaction-request form descriptor (`51` variants across wire codes `1_u8..=51_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageTransactionForm {
    /// Non-mutating consistent read snapshot over `table_schema` (`1_u8..=17_u8`).
    ReadSnapshot {
        /// Target table-schema descriptor.
        table_schema: StorageTableSchemaForm,
    },
    /// Unfenced stage-idempotent atomic read-write batch over `table_schema` (`18_u8..=34_u8`).
    AtomicWrite {
        /// Target table-schema descriptor.
        table_schema: StorageTableSchemaForm,
    },
    /// Lease-fenced stage-idempotent atomic read-write batch over `table_schema` (`35_u8..=51_u8`).
    LeaseFencedAtomicWrite {
        /// Target table-schema descriptor.
        table_schema: StorageTableSchemaForm,
    },
}

/// Two-arm boundary admission return type for [`StorageTransactionForm`].
pub type StorageTransactionFormAdmissionReturn =
    Result<StorageTransactionForm, StorageDeclarationError>;

/// Closed finite transaction-response form descriptor (`51` variants across wire codes `1_u8..=51_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageTransactionResultForm {
    /// Snapshot record set ordered strictly by canonical key sort bytes (`1_u8..=17_u8`).
    SnapshotRecords {
        /// Inherited table-schema descriptor.
        table_schema: StorageTableSchemaForm,
    },
    /// Committed atomic write receipt carrying applied count, commit timestamp, and optional fencing/retention metadata (`18_u8..=51_u8`).
    CommittedWriteReceipt {
        /// Inherited table-schema descriptor.
        table_schema: StorageTableSchemaForm,
        /// Whether the committed write required and records an authoritative [`boundary_wrappers::idempotency_primitives::FencingToken`].
        fenced: bool,
    },
}

/// Two-arm boundary admission return type for [`StorageTransactionResultForm`].
pub type StorageTransactionResultFormAdmissionReturn =
    Result<StorageTransactionResultForm, StorageDeclarationError>;

/// Closed finite store-root checkpoint and migration request form descriptor (`30` variants across wire codes `1_u8..=30_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageCheckpointForm {
    /// Creates a consistent checkpoint of `store_root` at `schema_version` (`1_u8..=6_u8`).
    CreateCheckpoint {
        /// Target repointable store root.
        store_root: StorageRootIdentifier,
        /// Active schema version of tables included in the checkpoint.
        schema_version: StorageSchemaVersion,
    },
    /// Verifies checkpoint integrity on `store_root` at `schema_version` (`7_u8..=12_u8`).
    VerifyCheckpoint {
        /// Target repointable store root.
        store_root: StorageRootIdentifier,
        /// Active schema version verified by the checkpoint check.
        schema_version: StorageSchemaVersion,
    },
    /// Prepares an additive migration on `store_root` from `source_version` to `target_version` (`13_u8..=18_u8`).
    PrepareMigration {
        /// Target repointable store root.
        store_root: StorageRootIdentifier,
        /// Retained source schema version before migration.
        source_version: StorageSchemaVersion,
        /// Supported target schema version prepared by migration.
        target_version: StorageSchemaVersion,
    },
    /// Commits a prepared additive migration on `store_root` from `source_version` to `target_version` (`19_u8..=24_u8`).
    CommitMigration {
        /// Target repointable store root.
        store_root: StorageRootIdentifier,
        /// Retained source schema version prior to commit.
        source_version: StorageSchemaVersion,
        /// Supported target schema version activated on commit.
        target_version: StorageSchemaVersion,
    },
    /// Rolls `store_root` back to a verified checkpoint at `target_version` (`25_u8..=30_u8`).
    RollbackCheckpoint {
        /// Target repointable store root.
        store_root: StorageRootIdentifier,
        /// Retained checkpoint schema version restored on rollback.
        target_version: StorageSchemaVersion,
    },
}

/// Two-arm boundary admission return type for [`StorageCheckpointForm`].
pub type StorageCheckpointFormAdmissionReturn =
    Result<StorageCheckpointForm, StorageDeclarationError>;

/// Closed finite store-root checkpoint and migration response form descriptor (`30` variants across wire codes `1_u8..=30_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageCheckpointResultForm {
    /// Created checkpoint snapshot receipt (`1_u8..=6_u8`).
    CheckpointSnapshotReceipt {
        /// Inherited store root.
        store_root: StorageRootIdentifier,
        /// Inherited active schema version.
        schema_version: StorageSchemaVersion,
    },
    /// Verified checkpoint integrity receipt (`7_u8..=12_u8`).
    CheckpointVerifiedReceipt {
        /// Inherited store root.
        store_root: StorageRootIdentifier,
        /// Inherited verified schema version.
        schema_version: StorageSchemaVersion,
    },
    /// Prepared additive schema-migration receipt (`13_u8..=18_u8`).
    MigrationPreparedReceipt {
        /// Inherited store root.
        store_root: StorageRootIdentifier,
        /// Inherited source schema version.
        source_version: StorageSchemaVersion,
        /// Inherited target schema version.
        target_version: StorageSchemaVersion,
    },
    /// Committed additive schema-migration receipt (`19_u8..=24_u8`).
    MigrationCommittedReceipt {
        /// Inherited store root.
        store_root: StorageRootIdentifier,
        /// Inherited source schema version.
        source_version: StorageSchemaVersion,
        /// Inherited target schema version.
        target_version: StorageSchemaVersion,
    },
    /// Rolled-back checkpoint restore receipt (`25_u8..=30_u8`).
    CheckpointRolledBackReceipt {
        /// Inherited store root.
        store_root: StorageRootIdentifier,
        /// Inherited restored target schema version.
        target_version: StorageSchemaVersion,
    },
}

/// Two-arm boundary admission return type for [`StorageCheckpointResultForm`].
pub type StorageCheckpointResultFormAdmissionReturn =
    Result<StorageCheckpointResultForm, StorageDeclarationError>;

/// Constructor parameters for [`StorageDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageDeclarationConstructorParams {
    /// Production storage adapter identifier.
    pub member_id: StorageIdentifier,
    /// Non-empty holder-scoped `ST-02` store roots (`1..=6` roots).
    pub scoped_store_roots: BTreeSet<StorageRootIdentifier>,
    /// Non-empty accepted table-schema forms (`1..=17` forms within `scoped_store_roots` and retained versions).
    pub accepted_table_schemas: BTreeSet<StorageTableSchemaForm>,
    /// Non-empty accepted transaction forms (`1..=51` forms within `accepted_table_schemas`).
    pub accepted_transaction_forms: BTreeSet<StorageTransactionForm>,
    /// Non-empty accepted checkpoint forms (`1..=30` forms within `scoped_store_roots` and retained versions).
    pub accepted_checkpoint_forms: BTreeSet<StorageCheckpointForm>,
    /// Minimum retained persisted table-schema version (`<= max_supported_schema_version`).
    pub min_retained_schema_version: StorageSchemaVersion,
    /// Maximum supported persisted table-schema version (`>= min_retained_schema_version`).
    pub max_supported_schema_version: StorageSchemaVersion,
    /// Maximum atomic operations admitted per transaction (`1..=MAX_TRANSACTION_OPERATIONS_U16`).
    pub max_operations_per_transaction: u16,
    /// Non-empty cross-slot invariants enforced by this storage member (`1..=5` relations).
    pub cross_slot_relations: BTreeSet<StorageCrossSlotRelation>,
    /// Process-boundary inner backing classification.
    pub inner_backing: StorageInnerBackingKind,
    /// Whether this member performs durable state-mutating effects.
    pub performs_irreversible_effect: bool,
    /// Finality classification (`Some` iff `performs_irreversible_effect` is `true`).
    pub finality_mode: Option<StorageFinalityMode>,
    /// Crash-rollback and replay idempotence behavior.
    pub crash_repetition: StorageCrashRepetitionBehavior,
    /// Whether runtime conflicts or I/O failures can raise post-admission refusals.
    pub can_raise_post_admission_refusal: bool,
    /// Whether a post-admission refusal can follow the member's own compensable effect.
    pub refusal_can_follow_own_effect: bool,
}

/// Immutable static capability and scope declaration for a `storage-port` member (`XA-03`, `SW-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-DECLARATION-TRY-NEW-VALID, BRANCH-PLAN-PARAMS-TRY-NEW-VALID
/// // Contract: StorageDeclaration::try_new and StoragePlanParams::try_new admit holder-scoped store-root capabilities and valid transaction stage plans.
/// // Arrange: JobStore-scoped declaration accepting Jobs V1 forms and a ReadWriteAtomic Jobs stage plan.
/// // Act: construct StorageDeclaration and StoragePlanParams via try_new.
/// // Assert: member_id equals Redb, scoped_store_roots contains JobStore alone, and operation_plan matches the admitted Transaction plan.
/// use std::collections::BTreeSet;
/// use storage_port::declaration::{
///     MAX_TRANSACTION_OPERATIONS_U16, StorageCheckpointForm, StorageCrashRepetitionBehavior,
///     StorageCrossSlotRelation, StorageDeclaration, StorageDeclarationConstructorParams,
///     StorageDeclarationError, StorageFinalityMode, StorageIdentifier, StorageInnerBackingKind,
///     StoragePlanParams, StoragePlanParamsConstructorParams, StorageRootIdentifier,
///     StorageSchemaVersion, StorageStageOperationPlan, StorageTableSchemaForm,
///     StorageTransactionForm, StorageTransactionMode,
/// };
///
/// // Arrange
/// let jobs_schema = StorageTableSchemaForm::Jobs {
///     schema_version: StorageSchemaVersion::V1,
/// };
/// let tx_form = StorageTransactionForm::AtomicWrite {
///     table_schema: jobs_schema,
/// };
/// let cp_form = StorageCheckpointForm::CreateCheckpoint {
///     store_root: StorageRootIdentifier::JobStore,
///     schema_version: StorageSchemaVersion::V1,
/// };
/// let expected_plan = StorageStageOperationPlan::Transaction {
///     expected_table_schema: jobs_schema,
///     required_mode: StorageTransactionMode::ReadWriteAtomic,
///     requires_fencing_token: false,
///     max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
/// };
///
/// // Act
/// let declaration = StorageDeclaration::try_new(StorageDeclarationConstructorParams {
///     member_id: StorageIdentifier::Redb,
///     scoped_store_roots: BTreeSet::from([StorageRootIdentifier::JobStore]),
///     accepted_table_schemas: BTreeSet::from([jobs_schema]),
///     accepted_transaction_forms: BTreeSet::from([tx_form]),
///     accepted_checkpoint_forms: BTreeSet::from([cp_form]),
///     min_retained_schema_version: StorageSchemaVersion::V1,
///     max_supported_schema_version: StorageSchemaVersion::V1,
///     max_operations_per_transaction: MAX_TRANSACTION_OPERATIONS_U16,
///     cross_slot_relations: BTreeSet::from([
///         StorageCrossSlotRelation::TransactionOperationsMatchTableSchema,
///         StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence,
///     ]),
///     inner_backing: StorageInnerBackingKind::ScopedFilesystem,
///     performs_irreversible_effect: true,
///     finality_mode: Some(StorageFinalityMode::Compensable),
///     crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
///     can_raise_post_admission_refusal: true,
///     refusal_can_follow_own_effect: false,
/// })?;
/// let plan_params = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
///     operation_plan: expected_plan,
/// })?;
///
/// // Assert
/// assert_eq!(declaration.member_id(), StorageIdentifier::Redb);
/// assert_eq!(declaration.scoped_store_roots(), &BTreeSet::from([StorageRootIdentifier::JobStore]));
/// assert_eq!(plan_params.operation_plan(), expected_plan);
/// # Ok::<(), StorageDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageDeclaration {
    pub(super) member_id: StorageIdentifier,
    pub(super) scoped_store_roots: BTreeSet<StorageRootIdentifier>,
    pub(super) accepted_table_schemas: BTreeSet<StorageTableSchemaForm>,
    pub(super) accepted_transaction_forms: BTreeSet<StorageTransactionForm>,
    pub(super) accepted_checkpoint_forms: BTreeSet<StorageCheckpointForm>,
    pub(super) min_retained_schema_version: StorageSchemaVersion,
    pub(super) max_supported_schema_version: StorageSchemaVersion,
    pub(super) max_operations_per_transaction: u16,
    pub(super) cross_slot_relations: BTreeSet<StorageCrossSlotRelation>,
    pub(super) inner_backing: StorageInnerBackingKind,
    pub(super) performs_irreversible_effect: bool,
    pub(super) finality_mode: Option<StorageFinalityMode>,
    pub(super) crash_repetition: StorageCrashRepetitionBehavior,
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) refusal_can_follow_own_effect: bool,
}

/// Two-arm constructor return type for [`StorageDeclaration::try_new`].
pub type StorageDeclarationTryNewReturn = Result<StorageDeclaration, StorageDeclarationError>;

/// Closed two-arm stage operation plan wrapped inside [`StoragePlanParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageStageOperationPlan {
    /// Table-scoped read snapshot or atomic write stage plan.
    Transaction {
        /// Expected table-schema form fixed by the admitted plan.
        expected_table_schema: StorageTableSchemaForm,
        /// Required read-only or read-write transaction mode.
        required_mode: StorageTransactionMode,
        /// Whether callers must supply an active [`boundary_wrappers::idempotency_primitives::FencingToken`].
        requires_fencing_token: bool,
        /// Stage batch ceiling (`1..=MAX_TRANSACTION_OPERATIONS_U16`).
        max_batch_operations: u16,
    },
    /// Store-root checkpoint, verification, additive migration, or rollback stage plan.
    Checkpoint {
        /// Target repointable store root.
        target_store_root: StorageRootIdentifier,
        /// Checkpoint or schema-migration operation classification.
        operation_kind: StorageCheckpointOperationKind,
        /// Active or pre-migration source schema version.
        source_or_active_version: StorageSchemaVersion,
        /// Active, restored, or post-migration target schema version.
        target_version: StorageSchemaVersion,
    },
}

/// Constructor parameters for [`StoragePlanParams::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoragePlanParamsConstructorParams {
    /// Closed transaction or checkpoint operation plan validated at construction.
    pub operation_plan: StorageStageOperationPlan,
}

/// Validated stage plan parameters fixed at DAG fold time for a `storage-port` stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoragePlanParams {
    pub(super) operation_plan: StorageStageOperationPlan,
}

/// Two-arm constructor return type for [`StoragePlanParams::try_new`].
pub type StoragePlanParamsTryNewReturn = Result<StoragePlanParams, StorageDeclarationError>;
