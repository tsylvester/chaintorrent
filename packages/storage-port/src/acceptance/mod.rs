//! Pre-run fold and on-receipt storage table-schema, transaction, and checkpoint form acceptance function computing admitted output forms or composition refusals over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This family-acceptance folder owns the single `storage-port` form-acceptance function evaluated both during pre-run DAG plan folding (`plan-orchestrator`) and on receipt inside `storage-port` calls, adapters (`adapter-storage-redb`), and `test-support` substitutes ahead of any canonical byte decoding or single-use ticket consumption.
//! Returning a distinct `StorageCompositionRefusal` error separate from runtime `StorageError` keeps pre-run DAG composition refusals type-distinct from post-admission value refusals while recording typed `Option<StorageInputSlot>` provenance so receipt callers map descriptor mismatches onto `ReceiptFormRefusal` before decoding and recover move-only `SingleUseStorageCheckpointTicket` inputs intact.
//! Requiring each `StorageCrossSlotRelation` only on the operation, `SW-05` budget domain (`PlaintextCas` or `CiphertextStore`), or single-use migration-ticket slot it governs permits holder-scoped least-authority `StorageDeclaration` instances to omit unrelated domains while failing closed whenever a stage exercises an undeclared cross-slot invariant.
//!
//! Requirements:
//! - `IC-05`
//! - `XA-03`
//! - `SW-05`
//!
//! Architectural surface and owned types:
//! - Idempotency-scope and boundary slot-label constants:
//!   - `ADMITTED_STORAGE_IDEMPOTENCY_SCOPES` (`[IdempotencyScopeKind; 4]` in strictly ascending `Ord` order with zero repeated entries, enumerating `StageExecution`, `InnerFamilyCall`, `SagaCompensation`, and `SagaFinalizer` from [`boundary_wrappers::idempotency_primitives`], excluding un-derived run-level `SagaRun` keys).
//!   - `STORAGE_STAGE_PLAN_SLOT_LABEL` (`"storage_stage_plan"`, static boundary label returned by `StorageCompositionRefusal::expected_slot_name` whenever `refused_slot` is `None` because a refusal originates at stage-plan or member-declaration level rather than on one `StorageInputSlot`).
//! - Closed operation-domain identifier `StorageOperationDomain` (`Transaction`, `Checkpoint`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) exposing `ALL: [Self; 2]` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str` (`"transaction"`, `"checkpoint"`), and distinct nonzero `const fn wire_code(self) -> u8` (`1_u8`, `2_u8`, reserving `0_u8`).
//! - Closed `Copy` input form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying zero runtime payload bytes:
//!   - `StorageTransactionInputForms`:
//!     - Slot descriptors: `pub table_schema_form: StorageTableSchemaForm` (`StorageInputSlot::TableSchemaSlot`) and `pub transaction_request_form: StorageTransactionForm` (`StorageInputSlot::TransactionRequestSlot`) from [`crate::declaration`].
//!     - Optional DAG cross-family and scope constraints: `pub expected_budget_domain: Option<StorageBudgetDomain>`, `pub expected_commitment_scheme: Option<CommitmentSchemeId>` ([`protocol_products::merkle_commitment`]), `pub expected_locator_kind: Option<SwarmLocatorKind>` ([`protocol_products::swarm_locators`]), `pub expected_principal_id_form: Option<PrincipalIdFormDescriptor>` and `pub expected_entitlement_id_form: Option<EntitlementIdFormDescriptor>` ([`protocol_products::deployment_identity`]), and `pub idempotency_scope: Option<IdempotencyScopeKind>` ([`boundary_wrappers::idempotency_primitives`]).
//!   - `StorageMigrationTicketSlotForm { pub ticket_checkpoint_form: StorageCheckpointForm, pub single_use_form: SingleUseFormDescriptor }` pairing the non-consuming `StorageCheckpointForm` and `SingleUseFormDescriptor` ([`boundary_wrappers::single_use_wrapper`]) of a received or declared `SingleUseStorageCheckpointTicket`.
//!   - `StorageCheckpointInputForms { pub checkpoint_request_form: StorageCheckpointForm, pub migration_ticket_form: Option<StorageMigrationTicketSlotForm>, pub idempotency_scope: Option<IdempotencyScopeKind> }` covering `StorageInputSlot::CheckpointRequestSlot` and `StorageInputSlot::MigrationTicketSlot`.
//!   - `StorageInputForms` (`Transaction(StorageTransactionInputForms)`, `Checkpoint(StorageCheckpointInputForms)`) exposing `const fn operation_domain(&self) -> StorageOperationDomain` and `const fn idempotency_scope(&self) -> Option<IdempotencyScopeKind>`.
//! - Admitted output form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) returned directly on `Ok` with zero per-function return wrapper:
//!   - `StorageAcceptedTransactionForms`:
//!     - Computed forms and table projections: `pub member_id: StorageIdentifier`, `pub store_root: StorageRootIdentifier`, `pub budget_domain: StorageBudgetDomain`, `pub table_schema_form: StorageTableSchemaForm`, `pub request_form: StorageTransactionForm`, `pub result_form: StorageTransactionResultForm`, `pub isolation_level: StorageIsolationLevel`, `pub requires_fencing_token: bool`, `pub max_batch_operations: u16`, `pub commitment_scheme_id: Option<CommitmentSchemeId>`, `pub locator_kind: Option<SwarmLocatorKind>`, `pub principal_id_form: Option<PrincipalIdFormDescriptor>`, and `pub entitlement_id_form: Option<EntitlementIdFormDescriptor>`.
//!     - Fold metadata and member finality projections: `pub admitted_idempotency_scopes: &'static [IdempotencyScopeKind]`, `pub inheritance_rules: &'static [StorageFormInheritanceRule]`, `pub inner_backing: StorageInnerBackingKind`, `pub performs_irreversible_effect: bool`, `pub finality_mode: Option<StorageFinalityMode>`, `pub crash_repetition: StorageCrashRepetitionBehavior`, `pub can_raise_post_admission_refusal: bool`, and `pub refusal_can_follow_own_effect: bool`.
//!   - `StorageAcceptedCheckpointForms`:
//!     - Computed forms and single-use ticket metadata: `pub member_id: StorageIdentifier`, `pub store_root: StorageRootIdentifier`, `pub request_form: StorageCheckpointForm`, `pub migration_ticket_single_use_form: Option<SingleUseFormDescriptor>`, `pub consumes_single_use_migration_ticket: bool`, `pub result_form: StorageCheckpointResultForm`, `pub operation_kind: StorageCheckpointOperationKind`, `pub source_or_active_version: StorageSchemaVersion`, `pub target_version: StorageSchemaVersion`, `pub mutates_state: bool`, and `pub scoped_table_schema_count: u16` (saturated count `0..=17` of accepted table schemas matching `(store_root, source_or_active_version)`, allowing `0` on `StorageRootIdentifier::Temporary` checkpoints).
//!     - Fold metadata and member finality projections: `pub admitted_idempotency_scopes: &'static [IdempotencyScopeKind]`, `pub inheritance_rules: &'static [StorageFormInheritanceRule]`, `pub inner_backing: StorageInnerBackingKind`, `pub performs_irreversible_effect: bool`, `pub finality_mode: Option<StorageFinalityMode>`, `pub crash_repetition: StorageCrashRepetitionBehavior`, `pub can_raise_post_admission_refusal: bool`, and `pub refusal_can_follow_own_effect: bool`.
//!   - `StorageAcceptedForms` (`Transaction(StorageAcceptedTransactionForms)`, `Checkpoint(StorageAcceptedCheckpointForms)`) exposing `const fn operation_domain(&self) -> StorageOperationDomain`, `const fn member_id(&self) -> StorageIdentifier`, `const fn store_root(&self) -> StorageRootIdentifier`, and `const fn consumes_single_use_input(&self) -> bool`.
//! - Distinct pre-run and receipt-descriptor composition refusal types (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero stored strings, and zero raw secret bytes):
//!   - `StorageCompositionRefusalReason` (with zero shared prefix or suffix across variants):
//!     - Stage-domain, idempotency-scope, relation, crash-repetition, and root-scope variants: `OperationDomainMismatch { expected_domain: StorageOperationDomain, actual_domain: StorageOperationDomain }`, `DisallowedSagaRunIdempotencyScope`, `MissingRequiredCrossSlotRelation { required_relation: StorageCrossSlotRelation }`, `MutatingStageOnReadOnlyCrashRepetition`, and `StoreRootOutOfScope { store_root: StorageRootIdentifier }`.
//!     - Table-schema admission and budget-domain variants: `TableSchemaDisagreesWithPlan { expected_table_schema: StorageTableSchemaForm, actual_table_schema: StorageTableSchemaForm }`, `UnacceptedTableSchemaForm { table_schema: StorageTableSchemaForm }`, and `BudgetDomainDisagreesWithExpectation { table_schema: StorageTableSchemaForm, expected_budget_domain: StorageBudgetDomain, actual_budget_domain: StorageBudgetDomain }`.
//!     - Cross-family protocol-product expectation variants: `CommitmentSchemeDisagreesWithExpectation { table_schema: StorageTableSchemaForm, expected_scheme: CommitmentSchemeId, actual_scheme: Option<CommitmentSchemeId> }`, `LocatorKindDisagreesWithExpectation { table_schema: StorageTableSchemaForm, expected_locator_kind: SwarmLocatorKind, actual_locator_kind: Option<SwarmLocatorKind> }`, `PrincipalIdFormDisagreesWithExpectation { table_schema: StorageTableSchemaForm, expected_principal_id_form: PrincipalIdFormDescriptor, actual_principal_id_form: Option<PrincipalIdFormDescriptor> }`, and `EntitlementIdFormDisagreesWithExpectation { table_schema: StorageTableSchemaForm, expected_entitlement_id_form: EntitlementIdFormDescriptor, actual_entitlement_id_form: Option<EntitlementIdFormDescriptor> }`.
//!     - Transaction batch and request-slot variants: `BatchOperationsExceedMemberLimit { requested_max_operations: u16, member_max_operations: u16 }`, `TransactionTableSchemaCrossSlotConflict { table_schema_slot: StorageTableSchemaForm, transaction_table_schema: StorageTableSchemaForm }`, `TransactionModeDisagreesWithPlan { required_mode: StorageTransactionMode, actual_mode: StorageTransactionMode }`, `TransactionFencingDisagreesWithPlan { required_fencing_token: bool, actual_fencing_token: bool }`, and `UnacceptedTransactionForm { transaction_form: StorageTransactionForm }`.
//!     - Checkpoint request-slot and zero-secret persistence variants: `CheckpointDisagreesWithPlan { expected_store_root: StorageRootIdentifier, expected_operation: StorageCheckpointOperationKind, expected_source_version: StorageSchemaVersion, expected_target_version: StorageSchemaVersion, actual_checkpoint_form: StorageCheckpointForm }`, `UnacceptedCheckpointForm { checkpoint_form: StorageCheckpointForm }`, and `SecretBearingSlotRefused { slot: StorageInputSlot, secret_form: SecretFormDescriptor, custody_class: SecretCustodyClass }` (over [`boundary_wrappers::secret_wrapper`]).
//!     - Single-use migration-ticket slot variants: `UnexpectedMigrationTicketSlot { checkpoint_form: StorageCheckpointForm, unexpected_ticket_form: StorageMigrationTicketSlotForm }`, `MissingMigrationTicketSlot { checkpoint_form: StorageCheckpointForm, expected_single_use_form: SingleUseFormDescriptor }`, and `MigrationTicketCrossSlotConflict { expected_checkpoint_form: StorageCheckpointForm, expected_single_use_form: SingleUseFormDescriptor, actual_ticket_form: StorageMigrationTicketSlotForm }`.
//!   - `StorageCompositionRefusal { pub member_id: StorageIdentifier, pub refused_slot: Option<StorageInputSlot>, pub reason: StorageCompositionRefusalReason }` exposing `const fn expected_slot_name(&self) -> &'static str`, secret-free `std::fmt::Display`, and `std::error::Error` (`source` returning `None`).
//! - Standalone four-slot acceptance signature:
//!   - `StorageAcceptanceDeps` (fieldless `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, because pure form acceptance invokes zero process-boundary ports), `StorageAcceptanceParams { pub plan_params: StoragePlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), and `StorageAcceptancePayload<'a> { pub declaration: &'a StorageDeclaration, pub input_forms: StorageInputForms }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `StorageAcceptanceReturn` (`Result<StorageAcceptedForms, StorageCompositionRefusal>`), `StorageAcceptanceFn` (`fn(&StorageAcceptanceDeps, StorageAcceptanceParams, StorageAcceptancePayload<'_>) -> StorageAcceptanceReturn`), and `pub fn accept_storage_forms(deps: &StorageAcceptanceDeps, params: StorageAcceptanceParams, payload: StorageAcceptancePayload<'_>) -> StorageAcceptanceReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `StorageAcceptanceDeps`, `StorageAcceptanceParams`, `StorageTransactionInputForms`, `StorageMigrationTicketSlotForm`, `StorageCheckpointInputForms`, `StorageInputForms` (`build_storage_input_forms`), `StorageAcceptancePayload` (`build_storage_acceptance_payload` taking handed `&'a StorageDeclaration` ahead of `StorageAcceptancePayloadOverrides`), `StorageAcceptedTransactionForms`, `StorageAcceptedCheckpointForms`, `StorageAcceptedForms` (`build_storage_accepted_forms`), and `StorageCompositionRefusal`, plus `mock_accept_storage_forms` matching `StorageAcceptanceFn`.
//!
//! Branches (`StorageOperationDomain::name` and `StorageOperationDomain::wire_code`):
//! - `BRANCH-OPERATION-DOMAIN-SPELLING`: Condition: `self` is any closed `StorageOperationDomain` variant (`Transaction` or `Checkpoint`) queried via `name(self)`.
//!   Decision: exhaustive `match` maps `Transaction` to `"transaction"` and `Checkpoint` to `"checkpoint"`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-OPERATION-DOMAIN-WIRE-CODE`: Condition: `self` is any closed `StorageOperationDomain` variant (`Transaction` or `Checkpoint`) queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps `Transaction` to `1_u8` and `Checkpoint` to `2_u8` (`0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//!
//! Branches (`StorageInputForms` and `StorageAcceptedForms` domain, scope, member, root, and single-use projections):
//! - `BRANCH-INPUT-AND-ACCEPTED-FORMS-TRANSACTION-PROJECTIONS`: Condition: `StorageInputForms::Transaction(inner)` is queried via `operation_domain` or `idempotency_scope`, or `StorageAcceptedForms::Transaction(inner)` is queried via `operation_domain`, `member_id`, `store_root`, or `consumes_single_use_input`.
//!   Decision: exhaustive `match` projects `Transaction` onto `StorageOperationDomain::Transaction`, reads `inner.idempotency_scope` or `(inner.member_id, inner.store_root)`, and returns `false` for `consumes_single_use_input` because table transactions consume zero single-use inputs.
//!   Dependency: none.
//!   Outcome: returns `StorageOperationDomain::Transaction`, `Option<IdempotencyScopeKind>`, `StorageIdentifier`, `StorageRootIdentifier`, or `false`.
//! - `BRANCH-INPUT-AND-ACCEPTED-FORMS-CHECKPOINT-PROJECTIONS`: Condition: `StorageInputForms::Checkpoint(inner)` is queried via `operation_domain` or `idempotency_scope`, or `StorageAcceptedForms::Checkpoint(inner)` is queried via `operation_domain`, `member_id`, `store_root`, or `consumes_single_use_input`.
//!   Decision: exhaustive `match` projects `Checkpoint` onto `StorageOperationDomain::Checkpoint`, reads `inner.idempotency_scope` or `(inner.member_id, inner.store_root)`, and returns `inner.consumes_single_use_migration_ticket` for `consumes_single_use_input`.
//!   Dependency: none.
//!   Outcome: returns `StorageOperationDomain::Checkpoint`, `Option<IdempotencyScopeKind>`, `StorageIdentifier`, `StorageRootIdentifier`, or `inner.consumes_single_use_migration_ticket`.
//!
//! Branches (`StorageCompositionRefusal::expected_slot_name`, `StorageCompositionRefusal::fmt` for `std::fmt::Display`, and `StorageCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-EXPECTED-SLOT-NAME-TYPED-SLOT`: Condition: `self.refused_slot` is `Some(slot)` when `expected_slot_name(&self)` is called.
//!   Decision: renders the refused slot identifier's canonical spelling at the diagnostic or `ReceiptFormRefusal` boundary via `StorageInputSlot::name` from [`crate::declaration`].
//!   Dependency: `StorageInputSlot::name`.
//!   Outcome: returns `slot.name()` (`"table_schema_slot"`, `"transaction_request_slot"`, `"checkpoint_request_slot"`, or `"migration_ticket_slot"`).
//! - `BRANCH-REFUSAL-EXPECTED-SLOT-NAME-STAGE-PLAN`: Condition: `self.refused_slot` is `None` when `expected_slot_name(&self)` is called.
//!   Decision: classifies the refusal as stage-plan or member-declaration level rather than localized to one `StorageInputSlot`.
//!   Dependency: none.
//!   Outcome: returns `STORAGE_STAGE_PLAN_SLOT_LABEL` (`"storage_stage_plan"`).
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: `StorageCompositionRefusal` carrying any closed `StorageCompositionRefusalReason` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders `self.member_id.name()`, `self.expected_slot_name()`, and canonical identifier or form-descriptor summaries (`<Identifier>::name`, `<Form>::name`, `SecretCustodyClass::name`, `SecretFormDescriptor::fmt`, `SingleUseFormDescriptor::fmt`), batch counts, or fencing flags with zero raw payload or secret bytes.
//!   Dependency: `StorageIdentifier::name`, `StorageCompositionRefusal::expected_slot_name`, `StorageOperationDomain::name`, `StorageCrossSlotRelation::name`, `StorageRootIdentifier::name`, `StorageTableSchemaForm::name`, `StorageBudgetDomain::name`, `StorageTransactionMode::name`, `StorageTransactionForm::name`, `StorageCheckpointOperationKind::name`, `StorageSchemaVersion::name`, `StorageCheckpointForm::name`, `CommitmentSchemeId::name`, `SwarmLocatorKind::name`, `PrincipalIdFormDescriptor::name`, `EntitlementIdFormDescriptor::name`, `SecretCustodyClass::name`, `SecretFormDescriptor::fmt`, `SingleUseFormDescriptor::fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-ERROR-SOURCE-NONE`: Condition: `StorageCompositionRefusal` is queried via `std::error::Error::source`.
//!   Decision: identifies every composition refusal as originating directly in `storage_port::acceptance` with zero underlying callee error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`accept_storage_forms`):
//! - `BRANCH-ACCEPT-OPERATION-DOMAIN-MISMATCH`: Condition: `params.plan_params.operation_plan()` is `StorageStageOperationPlan::Transaction { .. }` while `payload.input_forms` is `StorageInputForms::Checkpoint(_)`, or `params.plan_params.operation_plan()` is `StorageStageOperationPlan::Checkpoint { .. }` while `payload.input_forms` is `StorageInputForms::Transaction(_)`.
//!   Decision: exhaustive `match` rejects cross-domain invocation pairing a transaction stage plan with checkpoint input slots (`refused_slot: Some(StorageInputSlot::CheckpointRequestSlot)`) or a checkpoint stage plan with transaction input slots (`refused_slot: Some(StorageInputSlot::TransactionRequestSlot)`) before slot-specific checks.
//!   Dependency: `StoragePlanParams::operation_plan`, `StorageInputForms::operation_domain`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot, reason: StorageCompositionRefusalReason::OperationDomainMismatch { expected_domain, actual_domain } })`.
//! - `BRANCH-ACCEPT-DISALLOWED-SAGA-RUN-IDEMPOTENCY-SCOPE`: Condition: stage plan and `payload.input_forms` share the same `StorageOperationDomain`, and `payload.input_forms.idempotency_scope()` equals `Some(IdempotencyScopeKind::SagaRun)`.
//!   Decision: refuses un-derived run-level `IdempotencyScopeKind::SagaRun` keys because `storage-port` family calls run strictly under stage- or child-scoped `ADMITTED_STORAGE_IDEMPOTENCY_SCOPES` keys from [`boundary_wrappers::idempotency_primitives`].
//!   Dependency: `StorageInputForms::idempotency_scope`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: None, reason: StorageCompositionRefusalReason::DisallowedSagaRunIdempotencyScope })`.
//! - `BRANCH-ACCEPT-MISSING-ZERO-SECRET-PERSISTENCE-RELATION`: Condition: operation domains match, `idempotency_scope` is `None` or in `ADMITTED_STORAGE_IDEMPOTENCY_SCOPES`, and `!payload.declaration.cross_slot_relations().contains(&StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence)`.
//!   Decision: requires every admitted `StorageDeclaration` to declare `StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence` so no storage member persists raw secrets or stored error objects across any table or checkpoint operation (`XA-03`).
//!   Dependency: `StorageDeclaration::cross_slot_relations`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: None, reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation { required_relation: StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence } })`.
//! - `BRANCH-ACCEPT-TX-TABLE-SCHEMA-DISAGREES-WITH-PLAN`: Condition: on `(StorageStageOperationPlan::Transaction { expected_table_schema, .. }, StorageInputForms::Transaction(tx_inputs))`, `tx_inputs.table_schema_form != expected_table_schema`.
//!   Decision: refuses `TableSchemaSlot` descriptor that disagrees with `expected_table_schema` fixed by the stage plan ahead of member capability checks.
//!   Dependency: `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: Some(StorageInputSlot::TableSchemaSlot), reason: StorageCompositionRefusalReason::TableSchemaDisagreesWithPlan { expected_table_schema, actual_table_schema: tx_inputs.table_schema_form } })`.
//! - `BRANCH-ACCEPT-TX-STORE-ROOT-OUT-OF-SCOPE`: Condition: `tx_inputs.table_schema_form == expected_table_schema` and `!payload.declaration.scoped_store_roots().contains(&tx_inputs.table_schema_form.store_root())`.
//!   Decision: enforces holder-scoped least-authority root containment so a storage member scoped to a subset of `StorageRootIdentifier`s cannot transact against tables outside its granted store roots.
//!   Dependency: `StorageTableSchemaForm::store_root`, `StorageDeclaration::scoped_store_roots`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: Some(StorageInputSlot::TableSchemaSlot), reason: StorageCompositionRefusalReason::StoreRootOutOfScope { store_root: tx_inputs.table_schema_form.store_root() } })`.
//! - `BRANCH-ACCEPT-TX-UNACCEPTED-TABLE-SCHEMA-FORM`: Condition: `tx_inputs.table_schema_form.store_root()` lies in `payload.declaration.scoped_store_roots()`, and either `!tx_inputs.table_schema_form.schema_version().is_within_retained_range(payload.declaration.min_retained_schema_version(), payload.declaration.max_supported_schema_version())` or `!payload.declaration.accepted_table_schemas().contains(&tx_inputs.table_schema_form)`.
//!   Decision: verifies retained schema-version range bounds and exact membership in `payload.declaration.accepted_table_schemas()`, refusing unaccepted `CommitmentSchemeId`, `SwarmLocatorKind`, `PrincipalIdFormDescriptor`, or `EntitlementIdFormDescriptor` table parameterizations (`XA-03`).
//!   Dependency: `StorageTableSchemaForm::schema_version`, `StorageSchemaVersion::is_within_retained_range`, `StorageDeclaration::min_retained_schema_version`, `StorageDeclaration::max_supported_schema_version`, `StorageDeclaration::accepted_table_schemas`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: Some(StorageInputSlot::TableSchemaSlot), reason: StorageCompositionRefusalReason::UnacceptedTableSchemaForm { table_schema: tx_inputs.table_schema_form } })`.
//! - `BRANCH-ACCEPT-TX-MISSING-REQUIRED-CROSS-SLOT-RELATION`: Condition: `tx_inputs.table_schema_form` is accepted by `payload.declaration`, and either `!payload.declaration.cross_slot_relations().contains(&StorageCrossSlotRelation::TransactionOperationsMatchTableSchema)` (checked first), or `tx_inputs.table_schema_form.budget_domain()` is `StorageBudgetDomain::PlaintextCas` or `StorageBudgetDomain::CiphertextStore` while `!payload.declaration.cross_slot_relations().contains(&StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets)`.
//!   Decision: requires `TransactionOperationsMatchTableSchema` on every transaction stage and requires `SeparateCasAndCiphertextBudgets` (`SW-05`) whenever transacting on `CasIndex` (`PlaintextCas`) or `CiphertextIndex` (`CiphertextStore`).
//!   Dependency: `StorageTableSchemaForm::budget_domain`, `StorageDeclaration::cross_slot_relations`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: None, reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation { required_relation } })`.
//! - `BRANCH-ACCEPT-TX-UPSTREAM-BUDGET-OR-PRODUCT-FORM-CONFLICT`: Condition: evaluated in fixed order across `expected_budget_domain`, `expected_commitment_scheme`, `expected_locator_kind`, `expected_principal_id_form`, and `expected_entitlement_id_form` on `tx_inputs`, any `Some(expected)` constraint disagrees with `tx_inputs.table_schema_form`'s `budget_domain()`, `commitment_scheme_id()` ([`protocol_products::merkle_commitment`], enforcing universal `CommitmentSchemeId::CtMerkle512_4kV1` on `CasIndex` and declared `scheme_id` on `CiphertextIndex`), `locator_kind()` ([`protocol_products::swarm_locators`]), `principal_id_form()`, or `entitlement_id_form()` ([`protocol_products::deployment_identity`]).
//!   Decision: enforces `SW-05` budget-domain isolation and cross-family DAG form alignment against `TableSchemaSlot`.
//!   Dependency: `StorageTableSchemaForm::budget_domain`, `StorageTableSchemaForm::commitment_scheme_id`, `StorageTableSchemaForm::locator_kind`, `StorageTableSchemaForm::principal_id_form`, `StorageTableSchemaForm::entitlement_id_form`.
//!   Outcome: returns `Err(StorageCompositionRefusal)` with `refused_slot: Some(StorageInputSlot::TableSchemaSlot)` and `BudgetDomainDisagreesWithExpectation`, `CommitmentSchemeDisagreesWithExpectation`, `LocatorKindDisagreesWithExpectation`, `PrincipalIdFormDisagreesWithExpectation`, or `EntitlementIdFormDisagreesWithExpectation`.
//! - `BRANCH-ACCEPT-TX-MUTATING-STAGE-ON-READ-ONLY-CRASH-REPETITION`: Condition: upstream table-schema constraints hold, `required_mode.mutates_state()` is `true` (`StorageTransactionMode::ReadWriteAtomic`), and `payload.declaration.crash_repetition() == StorageCrashRepetitionBehavior::ReadOnlyIdempotent`.
//!   Decision: refuses state-mutating atomic write stage plans against a read-only declaration lacking `StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent` (`XA-03`).
//!   Dependency: `StorageTransactionMode::mutates_state`, `StorageDeclaration::crash_repetition`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: None, reason: StorageCompositionRefusalReason::MutatingStageOnReadOnlyCrashRepetition })`.
//! - `BRANCH-ACCEPT-TX-BATCH-EXCEEDS-MEMBER-LIMIT`: Condition: crash-repetition posture holds and `max_batch_operations == 0 || max_batch_operations > payload.declaration.max_operations_per_transaction()`.
//!   Decision: refuses stage batch-operation ceilings exceeding the member's declared `max_operations_per_transaction` (`1..=MAX_TRANSACTION_OPERATIONS_U16`).
//!   Dependency: `StorageDeclaration::max_operations_per_transaction`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: None, reason: StorageCompositionRefusalReason::BatchOperationsExceedMemberLimit { requested_max_operations: max_batch_operations, member_max_operations: payload.declaration.max_operations_per_transaction() } })`.
//! - `BRANCH-ACCEPT-TX-CROSS-SLOT-TABLE-SCHEMA-CONFLICT`: Condition: batch bounds hold and `tx_inputs.transaction_request_form.table_schema() != tx_inputs.table_schema_form`.
//!   Decision: enforces `StorageCrossSlotRelation::TransactionOperationsMatchTableSchema` across `TableSchemaSlot` and `TransactionRequestSlot` before decoding.
//!   Dependency: `StorageTransactionForm::table_schema`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: Some(StorageInputSlot::TransactionRequestSlot), reason: StorageCompositionRefusalReason::TransactionTableSchemaCrossSlotConflict { table_schema_slot: tx_inputs.table_schema_form, transaction_table_schema: tx_inputs.transaction_request_form.table_schema() } })`.
//! - `BRANCH-ACCEPT-TX-MODE-OR-FENCING-DISAGREES-WITH-PLAN`: Condition: `tx_inputs.transaction_request_form.table_schema() == tx_inputs.table_schema_form`, and either `tx_inputs.transaction_request_form.mode() != required_mode` (checked first) or `tx_inputs.transaction_request_form.requires_fencing_token() != requires_fencing_token`.
//!   Decision: rejects `TransactionRequestSlot` descriptors whose read/write mode (`ReadSnapshot` vs `AtomicWrite`/`LeaseFencedAtomicWrite`) or fencing-token requirement disagrees with `StorageStageOperationPlan::Transaction`.
//!   Dependency: `StorageTransactionForm::mode`, `StorageTransactionForm::requires_fencing_token`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal)` with `refused_slot: Some(StorageInputSlot::TransactionRequestSlot)` and `TransactionModeDisagreesWithPlan { required_mode, actual_mode }` or `TransactionFencingDisagreesWithPlan { required_fencing_token: requires_fencing_token, actual_fencing_token }`.
//! - `BRANCH-ACCEPT-TX-UNACCEPTED-TRANSACTION-FORM`: Condition: `tx_inputs.transaction_request_form` matches `(tx_inputs.table_schema_form, required_mode, requires_fencing_token)` and `!payload.declaration.accepted_transaction_forms().contains(&tx_inputs.transaction_request_form)`.
//!   Decision: refuses a `StorageTransactionForm` variant (such as `LeaseFencedAtomicWrite` or `AtomicWrite`) omitted from `payload.declaration.accepted_transaction_forms()`.
//!   Dependency: `StorageDeclaration::accepted_transaction_forms`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: Some(StorageInputSlot::TransactionRequestSlot), reason: StorageCompositionRefusalReason::UnacceptedTransactionForm { transaction_form: tx_inputs.transaction_request_form } })`.
//! - `BRANCH-ACCEPT-TX-ADMITTED`: Condition: `tx_inputs.transaction_request_form` lies in `payload.declaration.accepted_transaction_forms()` with all table-schema, store-root, `SW-05` budget/product-form, cross-slot relation, crash-repetition, and batch-limit invariants satisfied.
//!   Decision: computes `result_form = StorageTransactionResultForm::from_request_form(tx_inputs.transaction_request_form)` and populates `StorageAcceptedTransactionForms` from `tx_inputs.table_schema_form`, `result_form.inherited_input_fields()`, `ADMITTED_STORAGE_IDEMPOTENCY_SCOPES`, and `payload.declaration`.
//!   Dependency: `StorageTransactionResultForm::from_request_form`, `StorageTransactionResultForm::inherited_input_fields`, `StorageTransactionForm::isolation_level`, `StorageTableSchemaForm::store_root`, `StorageTableSchemaForm::budget_domain`, `StorageTableSchemaForm::commitment_scheme_id`, `StorageTableSchemaForm::locator_kind`, `StorageTableSchemaForm::principal_id_form`, `StorageTableSchemaForm::entitlement_id_form`.
//!   Outcome: returns `Ok(StorageAcceptedForms::Transaction(StorageAcceptedTransactionForms { .. }))`.
//! - `BRANCH-ACCEPT-CP-REQUEST-DISAGREES-WITH-PLAN`: Condition: on `(StorageStageOperationPlan::Checkpoint { target_store_root, operation_kind, source_or_active_version, target_version }, StorageInputForms::Checkpoint(cp_inputs))`, `cp_inputs.checkpoint_request_form` disagrees on `store_root()`, `operation_kind()`, `source_or_active_version()`, or `target_version()`.
//!   Decision: refuses `CheckpointRequestSlot` descriptor that disagrees with `StorageStageOperationPlan::Checkpoint` ahead of member capability checks.
//!   Dependency: `StorageCheckpointForm::store_root`, `StorageCheckpointForm::operation_kind`, `StorageCheckpointForm::source_or_active_version`, `StorageCheckpointForm::target_version`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: Some(StorageInputSlot::CheckpointRequestSlot), reason: StorageCompositionRefusalReason::CheckpointDisagreesWithPlan { expected_store_root: target_store_root, expected_operation: operation_kind, expected_source_version: source_or_active_version, expected_target_version: target_version, actual_checkpoint_form: cp_inputs.checkpoint_request_form } })`.
//! - `BRANCH-ACCEPT-CP-STORE-ROOT-OUT-OF-SCOPE`: Condition: `cp_inputs.checkpoint_request_form` matches `StorageStageOperationPlan::Checkpoint` and `!payload.declaration.scoped_store_roots().contains(&target_store_root)`.
//!   Decision: enforces holder-scoped least-authority root containment on checkpoint, verification, migration, and rollback operations.
//!   Dependency: `StorageDeclaration::scoped_store_roots`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: Some(StorageInputSlot::CheckpointRequestSlot), reason: StorageCompositionRefusalReason::StoreRootOutOfScope { store_root: target_store_root } })`.
//! - `BRANCH-ACCEPT-CP-MISSING-REQUIRED-CROSS-SLOT-RELATION`: Condition: `target_store_root` lies in `payload.declaration.scoped_store_roots()`, and evaluated in fixed order, `!payload.declaration.cross_slot_relations().contains(&StorageCrossSlotRelation::CheckpointTablesWithinRetainedSchemaRange)`, `target_store_root` is `StorageRootIdentifier::PlaintextCas` or `StorageRootIdentifier::OwnedCiphertext` while `!payload.declaration.cross_slot_relations().contains(&StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets)` (`SW-05`), or `cp_inputs.checkpoint_request_form.requires_single_use_ticket()` is `true` while `!payload.declaration.cross_slot_relations().contains(&StorageCrossSlotRelation::MigrationTicketMatchesCheckpointForm)`.
//!   Decision: requires `CheckpointTablesWithinRetainedSchemaRange` on every checkpoint stage, `SeparateCasAndCiphertextBudgets` on CAS and ciphertext store roots, and `MigrationTicketMatchesCheckpointForm` on `PrepareMigration` and `CommitMigration`.
//!   Dependency: `StorageCheckpointForm::requires_single_use_ticket`, `StorageDeclaration::cross_slot_relations`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: None, reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation { required_relation } })`.
//! - `BRANCH-ACCEPT-CP-MUTATING-STAGE-ON-READ-ONLY-CRASH-REPETITION`: Condition: required checkpoint cross-slot relations hold, `cp_inputs.checkpoint_request_form.mutates_state()` is `true` (`CreateCheckpoint`, `PrepareMigration`, `CommitMigration`, or `RollbackCheckpoint`), and `payload.declaration.crash_repetition() == StorageCrashRepetitionBehavior::ReadOnlyIdempotent`.
//!   Decision: refuses state-mutating checkpoint, migration, and rollback stage plans against a read-only declaration lacking `StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent` (`XA-03`).
//!   Dependency: `StorageCheckpointForm::mutates_state`, `StorageDeclaration::crash_repetition`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: None, reason: StorageCompositionRefusalReason::MutatingStageOnReadOnlyCrashRepetition })`.
//! - `BRANCH-ACCEPT-CP-UNACCEPTED-CHECKPOINT-FORM`: Condition: crash-repetition posture holds, and `!source_or_active_version.is_within_retained_range(payload.declaration.min_retained_schema_version(), payload.declaration.max_supported_schema_version())`, `!target_version.is_within_retained_range(payload.declaration.min_retained_schema_version(), payload.declaration.max_supported_schema_version())`, or `!payload.declaration.accepted_checkpoint_forms().contains(&cp_inputs.checkpoint_request_form)`.
//!   Decision: enforces retained schema-version range bounds across source and target versions and verifies exact membership in `payload.declaration.accepted_checkpoint_forms()` (`XA-03`).
//!   Dependency: `StorageSchemaVersion::is_within_retained_range`, `StorageDeclaration::min_retained_schema_version`, `StorageDeclaration::max_supported_schema_version`, `StorageDeclaration::accepted_checkpoint_forms`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: Some(StorageInputSlot::CheckpointRequestSlot), reason: StorageCompositionRefusalReason::UnacceptedCheckpointForm { checkpoint_form: cp_inputs.checkpoint_request_form } })`.
//! - `BRANCH-ACCEPT-CP-SECRET-BEARING-TICKET-REFUSED`: Condition: `cp_inputs.checkpoint_request_form` is accepted and `cp_inputs.migration_ticket_form` is `Some(ticket_slot)` where `ticket_slot.single_use_form.secret_form()` returns `Some(secret_form)` (`SingleUsePayloadKind::Secret` from [`boundary_wrappers::single_use_wrapper`] carrying `SecretFormDescriptor` and `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`]).
//!   Decision: rejects secret-bearing single-use descriptors on `MigrationTicketSlot` ahead of ticket-presence or ticket-form comparison under `ZeroRawSecretAndZeroErrorPersistence`, because `storage-port` accepts and persists zero secret material.
//!   Dependency: `SingleUseFormDescriptor::secret_form`, `SecretFormDescriptor::custody_class`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: Some(StorageInputSlot::MigrationTicketSlot), reason: StorageCompositionRefusalReason::SecretBearingSlotRefused { slot: StorageInputSlot::MigrationTicketSlot, secret_form, custody_class: secret_form.custody_class() } })`.
//! - `BRANCH-ACCEPT-CP-UNEXPECTED-MIGRATION-TICKET`: Condition: `cp_inputs.checkpoint_request_form.single_use_ticket_form()` is `None` (`CreateCheckpoint`, `VerifyCheckpoint`, or `RollbackCheckpoint`) and `cp_inputs.migration_ticket_form` is `Some(ticket_slot)` with `ticket_slot.single_use_form.secret_form() == None`.
//!   Decision: refuses an unexpected `MigrationTicketSlot` input supplied to a non-migration checkpoint form without consuming any single-use ticket.
//!   Dependency: `StorageCheckpointForm::single_use_ticket_form`, `SingleUseFormDescriptor::secret_form`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: Some(StorageInputSlot::MigrationTicketSlot), reason: StorageCompositionRefusalReason::UnexpectedMigrationTicketSlot { checkpoint_form: cp_inputs.checkpoint_request_form, unexpected_ticket_form: ticket_slot } })`.
//! - `BRANCH-ACCEPT-CP-MISSING-MIGRATION-TICKET`: Condition: `cp_inputs.checkpoint_request_form.single_use_ticket_form()` is `Some(expected_single_use_form)` (`PrepareMigration` or `CommitMigration`) and `cp_inputs.migration_ticket_form` is `None`.
//!   Decision: refuses a schema-migration checkpoint stage or receipt lacking the required `SingleUseStorageCheckpointTicket` descriptor on `MigrationTicketSlot`.
//!   Dependency: `StorageCheckpointForm::single_use_ticket_form`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: Some(StorageInputSlot::MigrationTicketSlot), reason: StorageCompositionRefusalReason::MissingMigrationTicketSlot { checkpoint_form: cp_inputs.checkpoint_request_form, expected_single_use_form } })`.
//! - `BRANCH-ACCEPT-CP-MIGRATION-TICKET-CROSS-SLOT-CONFLICT`: Condition: `cp_inputs.checkpoint_request_form.single_use_ticket_form()` is `Some(expected_single_use_form)` and `cp_inputs.migration_ticket_form` is `Some(ticket_slot)` (with `ticket_slot.single_use_form.secret_form() == None`) where `ticket_slot.ticket_checkpoint_form != cp_inputs.checkpoint_request_form` or `ticket_slot.single_use_form != expected_single_use_form` (`SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES }`).
//!   Decision: enforces `StorageCrossSlotRelation::MigrationTicketMatchesCheckpointForm` across `CheckpointRequestSlot` and `MigrationTicketSlot` without consuming any single-use wrapper.
//!   Dependency: `StorageCheckpointForm::single_use_ticket_form`, `SingleUseFormDescriptor::secret_form`, `StorageDeclaration::member_id`.
//!   Outcome: returns `Err(StorageCompositionRefusal { member_id, refused_slot: Some(StorageInputSlot::MigrationTicketSlot), reason: StorageCompositionRefusalReason::MigrationTicketCrossSlotConflict { expected_checkpoint_form: cp_inputs.checkpoint_request_form, expected_single_use_form, actual_ticket_form: ticket_slot } })`.
//! - `BRANCH-ACCEPT-CP-ADMITTED`: Condition: `cp_inputs.checkpoint_request_form` lies in `payload.declaration.accepted_checkpoint_forms()` and `cp_inputs.migration_ticket_form` matches `cp_inputs.checkpoint_request_form.single_use_ticket_form()` with all store-root, cross-slot relation, retained schema-version, and crash-repetition checks satisfied.
//!   Decision: computes `result_form = StorageCheckpointResultForm::from_request_form(cp_inputs.checkpoint_request_form)`, counts `scoped_table_schema_count` across `payload.declaration.accepted_table_schemas()` matching `(target_store_root, source_or_active_version)` via `u16::saturating_add(1)` (bounded by `17` and admitting `0` on `StorageRootIdentifier::Temporary` without bare `+` or `as`), and populates `StorageAcceptedCheckpointForms` without consuming any `SingleUseStorageCheckpointTicket`.
//!   Dependency: `StorageCheckpointResultForm::from_request_form`, `StorageCheckpointResultForm::inherited_input_fields`, `StorageCheckpointForm::single_use_ticket_form`, `StorageCheckpointForm::requires_single_use_ticket`, `StorageCheckpointForm::mutates_state`, `StorageDeclaration::accepted_table_schemas`, `StorageTableSchemaForm::store_root`, `StorageTableSchemaForm::schema_version`, `u16::saturating_add`.
//!   Outcome: returns `Ok(StorageAcceptedForms::Checkpoint(StorageAcceptedCheckpointForms { .. }))`.
//!
//! Branches (canonical closed-set ordering across `StorageOperationDomain`, `StorageTransactionInputForms`, `StorageMigrationTicketSlotForm`, `StorageCheckpointInputForms`, `StorageInputForms`, `StorageAcceptedTransactionForms`, `StorageAcceptedCheckpointForms`, `StorageAcceptedForms`, `StorageAcceptanceDeps`, and `StorageAcceptanceParams`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values in `acceptance` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in declaration order matching `StorageOperationDomain::ALL`. Dependency: none. Outcome: returns `std::cmp::Ordering` with `StorageOperationDomain::ALL` strictly ascending.

mod evaluate;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_fmt;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_checkpoint;
#[cfg(test)]
mod test_checkpoint_tickets;
#[cfg(test)]
mod test_refusal_display;
#[cfg(test)]
mod test_transaction;
#[cfg(test)]
mod test_transaction_request;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{
    StorageIdentifier, StorageInputSlot, StorageRootIdentifier, StorageStageOperationPlan,
};

use self::evaluate::{
    accept_checkpoint_forms, accept_transaction_forms, validate_common_stage_invariants,
};
use self::interface::{InternalCheckpointStagePlan, InternalTransactionStagePlan};

pub use self::interface::{
    ADMITTED_STORAGE_IDEMPOTENCY_SCOPES, STORAGE_STAGE_PLAN_SLOT_LABEL, StorageAcceptanceDeps,
    StorageAcceptanceFn, StorageAcceptanceParams, StorageAcceptancePayload,
    StorageAcceptanceReturn, StorageAcceptedCheckpointForms, StorageAcceptedForms,
    StorageAcceptedTransactionForms, StorageCheckpointInputForms, StorageCompositionRefusal,
    StorageCompositionRefusalReason, StorageInputForms, StorageMigrationTicketSlotForm,
    StorageOperationDomain, StorageTransactionInputForms,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    StorageAcceptanceDepsOverrides, StorageAcceptanceParamsOverrides,
    StorageAcceptancePayloadOverrides, StorageAcceptedCheckpointFormsOverrides,
    StorageAcceptedFormsOverrides, StorageAcceptedTransactionFormsOverrides,
    StorageCheckpointInputFormsOverrides, StorageCompositionRefusalOverrides,
    StorageInputFormsOverrides, StorageMigrationTicketSlotFormOverrides,
    StorageTransactionInputFormsOverrides, build_storage_acceptance_deps,
    build_storage_acceptance_params, build_storage_acceptance_payload,
    build_storage_accepted_checkpoint_forms, build_storage_accepted_forms,
    build_storage_accepted_transaction_forms, build_storage_checkpoint_input_forms,
    build_storage_composition_refusal, build_storage_input_forms,
    build_storage_migration_ticket_slot_form, build_storage_transaction_input_forms,
    mock_accept_storage_forms,
};

impl StorageOperationDomain {
    /// Complete ordered array of all closed [`StorageOperationDomain`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Transaction, Self::Checkpoint];

    /// Total canonical lowercase snake-case spelling for this operation domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Transaction => "transaction",
            Self::Checkpoint => "checkpoint",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Transaction => 1_u8,
            Self::Checkpoint => 2_u8,
        }
    }
}

impl StorageInputForms {
    /// Projects this input-forms descriptor onto its closed [`StorageOperationDomain`].
    #[must_use]
    pub const fn operation_domain(&self) -> StorageOperationDomain {
        match self {
            Self::Transaction(_) => StorageOperationDomain::Transaction,
            Self::Checkpoint(_) => StorageOperationDomain::Checkpoint,
        }
    }

    /// Reads the optional stage or child [`IdempotencyScopeKind`].
    #[must_use]
    pub const fn idempotency_scope(&self) -> Option<IdempotencyScopeKind> {
        match self {
            Self::Transaction(inner) => inner.idempotency_scope,
            Self::Checkpoint(inner) => inner.idempotency_scope,
        }
    }
}

impl StorageAcceptedForms {
    /// Projects this admitted output-forms descriptor onto its closed [`StorageOperationDomain`].
    #[must_use]
    pub const fn operation_domain(&self) -> StorageOperationDomain {
        match self {
            Self::Transaction(_) => StorageOperationDomain::Transaction,
            Self::Checkpoint(_) => StorageOperationDomain::Checkpoint,
        }
    }

    /// Reads the admitted [`StorageIdentifier`].
    #[must_use]
    pub const fn member_id(&self) -> StorageIdentifier {
        match self {
            Self::Transaction(inner) => inner.member_id,
            Self::Checkpoint(inner) => inner.member_id,
        }
    }

    /// Reads the admitted [`StorageRootIdentifier`].
    #[must_use]
    pub const fn store_root(&self) -> StorageRootIdentifier {
        match self {
            Self::Transaction(inner) => inner.store_root,
            Self::Checkpoint(inner) => inner.store_root,
        }
    }

    /// Returns whether executing this admitted stage consumes a single-use boundary input (`false` on transactions).
    #[must_use]
    pub const fn consumes_single_use_input(&self) -> bool {
        match self {
            Self::Transaction(_) => false,
            Self::Checkpoint(inner) => inner.consumes_single_use_migration_ticket,
        }
    }
}

/// Evaluates pre-run DAG fold and on-receipt storage table-schema, transaction, and checkpoint form acceptance
/// ahead of canonical byte decoding or single-use ticket consumption (`IC-05`, `XA-03`, `SW-05`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, XA-03, SW-05, BRANCH-INPUT-AND-ACCEPTED-FORMS-TRANSACTION-PROJECTIONS, BRANCH-INPUT-AND-ACCEPTED-FORMS-CHECKPOINT-PROJECTIONS, BRANCH-ACCEPT-TX-ADMITTED, BRANCH-ACCEPT-CP-ADMITTED
/// // Contract: accept_storage_forms admits matching SW-05 CasIndex transaction and PlaintextCas migration checkpoint stages and projects operation_domain, member_id, store_root, consumes_single_use_input, and computed result forms.
/// // Arrange: PlaintextCas-scoped StorageDeclaration accepting CasIndex ReadSnapshot and PlaintextCas PrepareMigration, with matching Transaction and Checkpoint stage plans.
/// // Act: evaluate accept_storage_forms on both the CasIndex transaction stage and the PlaintextCas PrepareMigration checkpoint stage.
/// // Assert: Transaction projects (Transaction, Redb, PlaintextCas, false) with SnapshotRecords result_form, and Checkpoint projects (Checkpoint, Redb, PlaintextCas, true).
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use storage_port::acceptance::{
///     StorageAcceptanceDeps, StorageAcceptanceParams, StorageAcceptancePayload,
///     StorageAcceptedForms, StorageCheckpointInputForms, StorageInputForms,
///     StorageMigrationTicketSlotForm, StorageOperationDomain, StorageTransactionInputForms,
///     accept_storage_forms,
/// };
/// use storage_port::declaration::{
///     MAX_TRANSACTION_OPERATIONS_U16, SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
///     StorageBudgetDomain, StorageCheckpointForm, StorageCheckpointOperationKind,
///     StorageCrashRepetitionBehavior, StorageCrossSlotRelation, StorageDeclaration,
///     StorageDeclarationConstructorParams, StorageFinalityMode, StorageIdentifier,
///     StorageInnerBackingKind, StoragePlanParams, StoragePlanParamsConstructorParams,
///     StorageRootIdentifier, StorageSchemaVersion, StorageStageOperationPlan,
///     StorageTableSchemaForm, StorageTransactionForm, StorageTransactionMode,
///     StorageTransactionResultForm,
/// };
///
/// // Arrange
/// let cas_schema = StorageTableSchemaForm::CasIndex {
///     schema_version: StorageSchemaVersion::V1,
/// };
/// let tx_form = StorageTransactionForm::ReadSnapshot {
///     table_schema: cas_schema,
/// };
/// let cp_form = StorageCheckpointForm::PrepareMigration {
///     store_root: StorageRootIdentifier::PlaintextCas,
///     source_version: StorageSchemaVersion::V1,
///     target_version: StorageSchemaVersion::V1,
/// };
/// let declaration = StorageDeclaration::try_new(StorageDeclarationConstructorParams {
///     member_id: StorageIdentifier::Redb,
///     scoped_store_roots: BTreeSet::from([StorageRootIdentifier::PlaintextCas]),
///     accepted_table_schemas: BTreeSet::from([cas_schema]),
///     accepted_transaction_forms: BTreeSet::from([tx_form]),
///     accepted_checkpoint_forms: BTreeSet::from([cp_form]),
///     min_retained_schema_version: StorageSchemaVersion::V1,
///     max_supported_schema_version: StorageSchemaVersion::V1,
///     max_operations_per_transaction: MAX_TRANSACTION_OPERATIONS_U16,
///     cross_slot_relations: BTreeSet::from([
///         StorageCrossSlotRelation::TransactionOperationsMatchTableSchema,
///         StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets,
///         StorageCrossSlotRelation::MigrationTicketMatchesCheckpointForm,
///         StorageCrossSlotRelation::CheckpointTablesWithinRetainedSchemaRange,
///         StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence,
///     ]),
///     inner_backing: StorageInnerBackingKind::ScopedFilesystem,
///     performs_irreversible_effect: true,
///     finality_mode: Some(StorageFinalityMode::Compensable),
///     crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
///     can_raise_post_admission_refusal: true,
///     refusal_can_follow_own_effect: false,
/// })?;
/// let tx_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
///     operation_plan: StorageStageOperationPlan::Transaction {
///         expected_table_schema: cas_schema,
///         required_mode: StorageTransactionMode::ReadOnlySnapshot,
///         requires_fencing_token: false,
///         max_batch_operations: 4,
///     },
/// })?;
/// let cp_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
///     operation_plan: StorageStageOperationPlan::Checkpoint {
///         target_store_root: StorageRootIdentifier::PlaintextCas,
///         operation_kind: StorageCheckpointOperationKind::PrepareSchemaMigration,
///         source_or_active_version: StorageSchemaVersion::V1,
///         target_version: StorageSchemaVersion::V1,
///     },
/// })?;
///
/// // Act
/// let accepted_tx = accept_storage_forms(
///     &StorageAcceptanceDeps,
///     StorageAcceptanceParams { plan_params: tx_plan },
///     StorageAcceptancePayload {
///         declaration: &declaration,
///         input_forms: StorageInputForms::Transaction(StorageTransactionInputForms {
///             table_schema_form: cas_schema,
///             transaction_request_form: tx_form,
///             expected_budget_domain: Some(StorageBudgetDomain::PlaintextCas),
///             expected_commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
///             expected_locator_kind: None,
///             expected_principal_id_form: None,
///             expected_entitlement_id_form: None,
///             idempotency_scope: Some(IdempotencyScopeKind::StageExecution),
///         }),
///     },
/// )?;
/// let accepted_cp = accept_storage_forms(
///     &StorageAcceptanceDeps,
///     StorageAcceptanceParams { plan_params: cp_plan },
///     StorageAcceptancePayload {
///         declaration: &declaration,
///         input_forms: StorageInputForms::Checkpoint(StorageCheckpointInputForms {
///             checkpoint_request_form: cp_form,
///             migration_ticket_form: Some(StorageMigrationTicketSlotForm {
///                 ticket_checkpoint_form: cp_form,
///                 single_use_form: SingleUseFormDescriptor::PublicUnscoped {
///                     material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///                     declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
///                 },
///             }),
///             idempotency_scope: Some(IdempotencyScopeKind::StageExecution),
///         }),
///     },
/// )?;
///
/// // Assert
/// assert_eq!(
///     (
///         accepted_tx.operation_domain(),
///         accepted_tx.member_id(),
///         accepted_tx.store_root(),
///         accepted_tx.consumes_single_use_input(),
///     ),
///     (
///         StorageOperationDomain::Transaction,
///         StorageIdentifier::Redb,
///         StorageRootIdentifier::PlaintextCas,
///         false,
///     )
/// );
/// let result_form = match accepted_tx {
///     StorageAcceptedForms::Transaction(tx) => Some(tx.result_form),
///     StorageAcceptedForms::Checkpoint(_) => None,
/// };
/// assert_eq!(
///     result_form,
///     Some(StorageTransactionResultForm::SnapshotRecords {
///         table_schema: cas_schema,
///     })
/// );
/// assert_eq!(
///     (
///         accepted_cp.operation_domain(),
///         accepted_cp.member_id(),
///         accepted_cp.store_root(),
///         accepted_cp.consumes_single_use_input(),
///     ),
///     (
///         StorageOperationDomain::Checkpoint,
///         StorageIdentifier::Redb,
///         StorageRootIdentifier::PlaintextCas,
///         true,
///     )
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_storage_forms(
    deps: &StorageAcceptanceDeps,
    params: StorageAcceptanceParams,
    payload: StorageAcceptancePayload<'_>,
) -> StorageAcceptanceReturn {
    let _ = deps;
    let member_id = payload.declaration.member_id();
    let actual_domain = payload.input_forms.operation_domain();

    match (params.plan_params.operation_plan(), payload.input_forms) {
        (StorageStageOperationPlan::Transaction { .. }, StorageInputForms::Checkpoint(_)) => {
            Err(StorageCompositionRefusal {
                member_id,
                refused_slot: Some(StorageInputSlot::CheckpointRequestSlot),
                reason: StorageCompositionRefusalReason::OperationDomainMismatch {
                    expected_domain: StorageOperationDomain::Transaction,
                    actual_domain,
                },
            })
        }
        (StorageStageOperationPlan::Checkpoint { .. }, StorageInputForms::Transaction(_)) => {
            Err(StorageCompositionRefusal {
                member_id,
                refused_slot: Some(StorageInputSlot::TransactionRequestSlot),
                reason: StorageCompositionRefusalReason::OperationDomainMismatch {
                    expected_domain: StorageOperationDomain::Checkpoint,
                    actual_domain,
                },
            })
        }
        (
            StorageStageOperationPlan::Transaction {
                expected_table_schema,
                required_mode,
                requires_fencing_token,
                max_batch_operations,
            },
            StorageInputForms::Transaction(tx_inputs),
        ) => {
            validate_common_stage_invariants(payload.declaration, payload.input_forms)?;
            accept_transaction_forms(
                payload.declaration,
                InternalTransactionStagePlan {
                    expected_table_schema,
                    required_mode,
                    requires_fencing_token,
                    max_batch_operations,
                },
                tx_inputs,
            )
        }
        (
            StorageStageOperationPlan::Checkpoint {
                target_store_root,
                operation_kind,
                source_or_active_version,
                target_version,
            },
            StorageInputForms::Checkpoint(cp_inputs),
        ) => {
            validate_common_stage_invariants(payload.declaration, payload.input_forms)?;
            accept_checkpoint_forms(
                payload.declaration,
                InternalCheckpointStagePlan {
                    target_store_root,
                    operation_kind,
                    source_or_active_version,
                    target_version,
                },
                cp_inputs,
            )
        }
    }
}
