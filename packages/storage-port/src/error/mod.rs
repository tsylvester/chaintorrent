//! Concrete-independent `StorageDisposition` failure classification, `StorageRefusalDetail` family-level refusal causes, and uniquely owned thread-safe `StorageError` carrying opaque member sources and unconsumed single-use input recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This family-error folder sits immediately above [`crate::declaration`] inside `storage-port` with zero concrete, adapter, or `redb` vendor dependencies and owns the crash-consistent embedded storage failure surface consumed by sibling `storage-port` folders (`port`, `call`, `port_substitute`), implementing adapters (`adapter-storage-redb`), downstream storage consumers (`adapter-seed-host-owned`, `adapter-cas-filesystem`, `settings-catalogue`), and `plan-orchestrator`.
//! Every `StorageError` owns its state uniquely (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`), pairs one concrete-independent `StorageDisposition` with a closed two-arm `StorageErrorCause` (either an adapter's opaque member error recoverable by reference via standard error-trait downcasting or one of six closed `StorageRefusalDetail` causes), carries optional validated non-secret `StorageFailureContext` metadata, and returns all unconsumed move-only single-use inputs (`SingleUseStorageCheckpointTicket`, `SingleUseDeploymentId`, or `SingleUseWrapper`) on `ValueRefusal` and `PreEffectFailure` while rendering only canonical identifier spellings and closed form descriptors at diagnostic and direct-instrumentation boundaries.
//!
//! Requirements:
//! - `XA-03`
//!
//! Architectural surface and owned types:
//! - Capacity ceiling and named signature aliases (`interface.rs`):
//!   - `MAX_UNCONSUMED_SINGLE_USE_INPUTS` (`16`, aligning per-error single-use recovery vector capacity with `MAX_TRANSACTION_OPERATIONS` (`16`) from [`crate::declaration`] and `MAX_SETTLED_OUTPUT_SLOTS` (`16`) from [`boundary_wrappers::idempotency_primitives`] so per-error recovery allocation stays bounded while accommodating migration tickets and batched single-use inputs).
//!   - Named trait-object and two-arm return aliases (keeping composed generics and trait objects out of function signatures): `BoxedStorageMemberError` (`Box<dyn std::error::Error + Send + Sync + 'static>`), `BorrowedStorageMemberError<'a>` (`&'a (dyn std::error::Error + Send + Sync + 'static)`), `OptionalBorrowedStorageMemberError<'a>` (`Option<BorrowedStorageMemberError<'a>>`), `OptionalStdErrorSource<'a>` (`Option<&'a (dyn std::error::Error + 'static)>`), `StorageFailureContextTryNewReturn` (`Result<StorageFailureContext, StorageErrorConstructionReason>`), `StorageUnconsumedInputsTryNewReturn` (`Result<StorageUnconsumedInputs, StorageErrorConstructionError>`), and `StorageErrorTryNewReturn` (`Result<StorageError, StorageErrorConstructionError>`).
//! - Closed diagnostic, instrumentation, and narrowed constructor identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), each exposing `ALL` and total lowercase snake-case `const fn name(self) -> &'static str` (declaring zero wire codes and zero byte or text decoders because errors are strictly in-memory values rendered at diagnostic and instrumentation boundaries, never persisted or reconstructed from outcome records):
//!   - `StorageDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`; spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), exposing `const fn admits_unconsumed_single_use_recovery(self) -> bool` (`true` on `ValueRefusal` and `PreEffectFailure`, `false` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`), `const fn effect_may_have_occurred(self) -> bool` (`false` on `ValueRefusal` and `PreEffectFailure`, `true` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`), and consuming narrowing `const fn classify_custody(self) -> StorageCustodyDisposition`.
//!   - Narrowed pre-custody disposition `StoragePreCustodyDisposition` (`ValueRefusal`, `PreEffectFailure`; spellings `"value_refusal"`, `"pre_effect_failure"`, exposing `const fn into_disposition(self) -> StorageDisposition`) and narrowed post-custody disposition `StoragePostCustodyDisposition` (`SettledPostEffectFailure`, `AmbiguousInFlightFailure`; spellings `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, exposing `const fn into_disposition(self) -> StorageDisposition`), paired inside closed partition sum `StorageCustodyDisposition` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `PreCustody(StoragePreCustodyDisposition)` and `PostCustody(StoragePostCustodyDisposition)`).
//!   - `StorageRefusalKind` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`; spellings `"receipt_form_refusal"`, `"unselected_identifier"`, `"replayed_failure"`, `"live_lease_conflict"`, `"key_payload_mismatch"`, `"already_claimed_single_use_output"`), exposing `const fn forbids_unconsumed_single_use_recovery(self) -> bool` (`true` on `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`, `false` on `ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, and `KeyPayloadMismatch`).
//!   - `StorageSingleUseInputKind` (`CheckpointTicket`, `DeploymentId`, `BoundaryWrapper`; spellings `"checkpoint_ticket"`, `"deployment_id"`, `"boundary_wrapper"`).
//!   - `StorageTransactionScopeKind` (`ReadSnapshot`, `AtomicWrite`, `LeaseFencedAtomicWrite`; spellings `"read_snapshot"`, `"atomic_write"`, `"lease_fenced_atomic_write"`, exposing `const fn into_transaction_form(self, table_schema: StorageTableSchemaForm) -> StorageTransactionForm` over [`crate::declaration`]).
//! - Closed family-level refusal detail `StorageRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`) and narrowed recovery-partitioned refusal details, representing family refusals where no live adapter member error exists:
//!   - `StorageRefusalDetail` exposes `const fn kind(&self) -> StorageRefusalKind` and consuming narrowing `classify_recovery(self) -> StorageClassifiedRefusalDetail` over:
//!     - `ReceiptFormRefusal { expected_slot: StorageInputSlot }` (carrying closed `StorageInputSlot` from [`crate::declaration`] rather than raw `&'static str` text so input slots remain typed identifiers across assertions and comparisons).
//!     - `UnselectedIdentifier { identifier: StorageIdentifier }` (over `StorageIdentifier` from [`crate::declaration`], raised when a requested storage member is absent from `deps`).
//!     - `ReplayedFailure { outcome: SettlementOutcomeEnvelope }` (over additive-versioned data-only `SettlementOutcomeEnvelope` from [`boundary_wrappers::idempotency_primitives`], replaying settled failure observations with zero stored error objects, zero error codes, and zero single-use wrappers).
//!     - `LiveLeaseConflict` (retry arrived while an unsettled record holds a live `FencingToken` lease).
//!     - `KeyPayloadMismatch` (existing `StageIdempotencyKey` reused with a divergent `InputFingerprint`).
//!     - `AlreadyClaimedSingleUseOutput` (duplicate claim under a settled key whose single-use output was already delivered once by move and erased).
//!   - Narrowed recovery-permitting refusal detail `StorageRecoverableRefusalDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; enumerating `ReceiptFormRefusal { expected_slot: StorageInputSlot }`, `UnselectedIdentifier { identifier: StorageIdentifier }`, `LiveLeaseConflict`, and `KeyPayloadMismatch`, exposing `const fn kind(&self) -> StorageRefusalKind` and `const fn into_refusal_detail(self) -> StorageRefusalDetail`).
//!   - Narrowed zero-recovery refusal detail `StorageZeroRecoveryRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`; enumerating `ReplayedFailure { outcome: SettlementOutcomeEnvelope }` and `AlreadyClaimedSingleUseOutput`, exposing `const fn kind(&self) -> StorageRefusalKind` and `into_refusal_detail(self) -> StorageRefusalDetail`), paired with `StorageRecoverableRefusalDetail` inside `StorageClassifiedRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`; `RecoveryPermitted(StorageRecoverableRefusalDetail)` and `ZeroRecovery(StorageZeroRecoveryRefusalDetail)`).
//! - Closed failed-operation selector `StorageFailedOperationForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Transaction(StorageTransactionForm)` and `Checkpoint(StorageCheckpointForm)` from [`crate::declaration`], exposing `const fn store_root(self) -> StorageRootIdentifier` and `const fn table_schema(self) -> Option<StorageTableSchemaForm>`), closed coherent scope sum `StorageFailureScope` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), and validated non-secret failure context `StorageFailureContext` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`):
//!   - `StorageFailureScope` enumerates `Unscoped`, `StoreRoot(StorageRootIdentifier)`, `TableSchema(StorageTableSchemaForm)`, `Transaction(StorageTransactionForm)`, `Checkpoint(StorageCheckpointForm)`, `ObjectRoot { store_root: Option<StorageRootIdentifier>, target_object_root: MerkleRoot, locator_kind: Option<SwarmLocatorKind> }`, `CheckpointObjectRoot { checkpoint_form: StorageCheckpointForm, target_object_root: MerkleRoot, locator_kind: Option<SwarmLocatorKind> }`, `CiphertextTableObject { schema_version: StorageSchemaVersion, locator_kind: SwarmLocatorKind, target_object_root: MerkleRoot }`, and `CiphertextTransactionObject { schema_version: StorageSchemaVersion, locator_kind: SwarmLocatorKind, transaction_kind: StorageTransactionScopeKind, target_object_root: MerkleRoot }`.
//!   - `StorageFailureContext` keeps private `store_root: Option<StorageRootIdentifier>`, `table_schema: Option<StorageTableSchemaForm>`, `operation_form: Option<StorageFailedOperationForm>`, `stage_idempotency_key: Option<StageIdempotencyKey>`, `fencing_token: Option<FencingToken>`, `target_object_root: Option<MerkleRoot>`, `commitment_scheme_id: Option<CommitmentSchemeId>`, and `locator_kind: Option<SwarmLocatorKind>` over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`] (omitting `member_id` so member attribution resides solely on `StorageErrorCause::MemberSource` without duplicate or conflicting `StorageIdentifier` fields).
//!   - Pairs boundary validation `StorageFailureContext::try_new(params: StorageFailureContextConstructorParams) -> StorageFailureContextTryNewReturn` (refusing contradictory `(store_root, table_schema, operation_form, target_object_root, commitment_scheme_id, locator_kind)` combinations at construction) with infallible `StorageFailureContext::from_scope(params: ScopedStorageFailureContextParams) -> StorageFailureContext` (`ScopedStorageFailureContextParams { pub scope: StorageFailureScope, pub stage_idempotency_key: Option<StageIdempotencyKey>, pub fencing_token: Option<FencingToken> }`, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`).
//!   - Closed `StorageFailureScope` arms guarantee `(store_root, table_schema, operation_form, target_object_root, commitment_scheme_id, locator_kind)` coherence by construction with zero runtime checks, zero `unwrap`/`expect`/`panic!`, and zero defaulting or backfilling, while `StorageFailureContext` exposes read-only accessors (`store_root`, `table_schema`, `operation_form`, `stage_idempotency_key`, `fencing_token`, `target_object_root`, `commitment_scheme_id`, `locator_kind`, `effective_store_root`, `effective_table_schema`).
//! - Move-only single-use recovery union `StorageSingleUseInput` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`), closed secret-free descriptor summary `StorageSingleUseInputDescriptor` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), and bounded single-use recovery carrier `StorageUnconsumedInputs` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!   - `StorageSingleUseInput` enumerates `CheckpointTicket(SingleUseStorageCheckpointTicket)` (from [`crate::declaration`]), `DeploymentId(SingleUseDeploymentId)` (from [`protocol_products::deployment_identity`]), and `BoundaryWrapper(SingleUseWrapper)` (from [`boundary_wrappers::single_use_wrapper`]), paired with `StorageSingleUseInputDescriptor` (`CheckpointTicket { checkpoint_form: StorageCheckpointForm, single_use_form: SingleUseFormDescriptor }`, `DeploymentId { deployment_id_form: DeploymentIdFormDescriptor, single_use_form: SingleUseFormDescriptor }`, `BoundaryWrapper { single_use_form: SingleUseFormDescriptor }`).
//!   - `StorageSingleUseInput` exposes `const fn kind(&self) -> StorageSingleUseInputKind`, `descriptor(&self) -> StorageSingleUseInputDescriptor`, `single_use_form_descriptor(&self) -> SingleUseFormDescriptor`, `secret_form(&self) -> Option<SecretFormDescriptor>`, and `custody_class(&self) -> Option<SecretCustodyClass>` (over [`boundary_wrappers::secret_wrapper`]), form-descriptor-only `Debug` and `Display` (never reading wrapped payload bytes), and `#[cfg(any(test, feature = "test-support"))]` constant-time `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`.
//!   - `StorageUnconsumedInputs` keeps private `inputs: Vec<StorageSingleUseInput>` bounded to `0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS` (`16`), constructed at untrusted batch boundaries via `StorageUnconsumedInputs::try_new(params: StorageUnconsumedInputsConstructorParams) -> StorageUnconsumedInputsTryNewReturn` (`StorageUnconsumedInputsConstructorParams { pub inputs: Vec<StorageSingleUseInput> }`, refusing `> MAX_UNCONSUMED_SINGLE_USE_INPUTS` while preserving all rejected inputs intact inside `StorageErrorConstructionError`).
//!   - `StorageUnconsumedInputs` also exposes three infallible typed-params constructors: `StorageUnconsumedInputs::from_empty(params: EmptyStorageUnconsumedInputsParams) -> StorageUnconsumedInputs`, `StorageUnconsumedInputs::from_single_input(params: SingleStorageUnconsumedInputParams) -> StorageUnconsumedInputs` (`SingleStorageUnconsumedInputParams { pub input: StorageSingleUseInput }`), and `StorageUnconsumedInputs::from_checkpoint_ticket(params: CheckpointTicketUnconsumedInputParams) -> StorageUnconsumedInputs` (`CheckpointTicketUnconsumedInputParams { pub migration_ticket: Option<SingleUseStorageCheckpointTicket> }`).
//!   - `StorageUnconsumedInputs` exposes `as_slice(&self) -> &[StorageSingleUseInput]`, `len(&self) -> usize`, `is_empty(&self) -> bool`, consuming `into_vec(self) -> Vec<StorageSingleUseInput>`, form-descriptor-only `Debug` and `Display`, and `PartialEq` plus `Eq` across all build configurations (comparing closed `StorageSingleUseInputDescriptor` values outside `test`/`test-support` and constant-time `StorageSingleUseInput` payloads under `#[cfg(any(test, feature = "test-support"))]`).
//! - Closed two-arm family cause `StorageErrorCause` (`Send + Sync + 'static`, zero `Arc` or `Rc`, `Debug`, `Display`, `PartialEq`, `Eq`):
//!   - Enumerates `MemberSource { member_id: StorageIdentifier, source: BoxedStorageMemberError }` (carrying the adapter's member error unchanged behind an opaque trait object as the sole live `member_id` attribution carrier so `storage-port` declares zero concrete or `redb` vendor variants) and `RefusalDetail(StorageRefusalDetail)`.
//!   - Outer `PartialEq` and `Eq` compare `member_id` on `MemberSource` while excluding the opaque `BoxedStorageMemberError` payload (recovered by reference via standard error-trait downcasting) and compare `StorageRefusalDetail` on `RefusalDetail`.
//! - Secret-free construction validation reason `StorageErrorConstructionReason` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) and move-only construction recovery wrapper `StorageErrorConstructionError` (`!Clone`, `!Copy`, `Send + Sync + 'static`):
//!   - Context invariant variants: `StoreRootDisagreesWithTableSchema { store_root: StorageRootIdentifier, schema_store_root: StorageRootIdentifier }`, `OperationFormDisagreesWithTableSchema { operation_table_schema: StorageTableSchemaForm, context_table_schema: StorageTableSchemaForm }`, `OperationFormDisagreesWithStoreRoot { operation_store_root: StorageRootIdentifier, context_store_root: StorageRootIdentifier }`, `ObjectRootSchemeDisagreesWithContext { root_scheme_id: CommitmentSchemeId, expected_scheme_id: CommitmentSchemeId }`, `CommitmentSchemeDisagreesWithTableSchema { context_scheme_id: CommitmentSchemeId, table_schema: StorageTableSchemaForm }`, and `LocatorKindDisagreesWithTableSchema { context_locator_kind: SwarmLocatorKind, table_schema: StorageTableSchemaForm }`.
//!   - Error invariant variants: `UnconsumedSingleUseInputsExceedMaximum { actual_count: usize, max_count: usize }`, `UnconsumedInputsDisallowedForDisposition { disposition: StorageDisposition, input_count: usize }`, and `UnconsumedInputsDisallowedForRefusalKind { refusal_kind: StorageRefusalKind, input_count: usize }`.
//!   - `StorageErrorConstructionError` preserves private `reason: StorageErrorConstructionReason` and `unconsumed_single_use_inputs: Vec<StorageSingleUseInput>` by move whenever `StorageUnconsumedInputs::try_new` or `StorageError::try_new` rejects an invalid parameter combination, exposing `reason(&self) -> &StorageErrorConstructionReason`, `unconsumed_single_use_inputs(&self) -> &[StorageSingleUseInput]`, `into_unconsumed_single_use_inputs(self) -> Vec<StorageSingleUseInput>`, form-descriptor-only `Debug` and `Display`, `std::error::Error::source` returning `Some(&self.reason)`, and `PartialEq` plus `Eq`.
//! - Uniquely owned thread-safe family error `StorageError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!   - Keeps private `disposition: StorageDisposition`, `cause: StorageErrorCause`, `context: Option<StorageFailureContext>`, and `unconsumed_single_use_inputs: StorageUnconsumedInputs`, pairing boundary validation `StorageError::try_new(params: StorageErrorConstructorParams) -> StorageErrorTryNewReturn` with infallible typed-params constructors so every family error a `storage-port` family call or `IStoragePort` member returns is reachable infallibly without `try_new`, `unwrap`, `expect`, or `panic!`:
//!     - `StorageError::from_pre_custody_member(params: PreCustodyMemberStorageErrorParams) -> StorageError` (`PreCustodyMemberStorageErrorParams { pub disposition: StoragePreCustodyDisposition, pub member_id: StorageIdentifier, pub source: BoxedStorageMemberError, pub context: Option<StorageFailureContext>, pub unconsumed_single_use_inputs: StorageUnconsumedInputs }`).
//!     - `StorageError::from_pre_custody_refusal(params: PreCustodyRefusalStorageErrorParams) -> StorageError` (`PreCustodyRefusalStorageErrorParams { pub disposition: StoragePreCustodyDisposition, pub detail: StorageRecoverableRefusalDetail, pub context: Option<StorageFailureContext>, pub unconsumed_single_use_inputs: StorageUnconsumedInputs }`).
//!     - `StorageError::from_zero_recovery_refusal(params: ZeroRecoveryRefusalStorageErrorParams) -> StorageError` (`ZeroRecoveryRefusalStorageErrorParams { pub disposition: StorageDisposition, pub detail: StorageZeroRecoveryRefusalDetail, pub context: Option<StorageFailureContext> }`).
//!     - `StorageError::from_post_custody_member(params: PostCustodyMemberStorageErrorParams) -> StorageError` (`PostCustodyMemberStorageErrorParams { pub disposition: StoragePostCustodyDisposition, pub member_id: StorageIdentifier, pub source: BoxedStorageMemberError, pub context: Option<StorageFailureContext> }`).
//!   - Non-consuming inspection and downcasting: `disposition`, `cause`, `member_id` (returning `Some(member_id)` on `MemberSource` and `None` on `RefusalDetail`), `refusal_detail`, `refusal_kind`, `member_source(&self) -> OptionalBorrowedStorageMemberError<'_>`, `downcast_member_source<M: std::error::Error + 'static>(&self) -> Option<&M>`, `context`, `unconsumed_inputs(&self) -> &StorageUnconsumedInputs`, `unconsumed_single_use_inputs(&self) -> &[StorageSingleUseInput]`, and `has_unconsumed_single_use_inputs(&self) -> bool`.
//!   - Consuming by-value recovery: `into_unconsumed_inputs(self) -> StorageUnconsumedInputs`, `into_unconsumed_single_use_inputs(self) -> Vec<StorageSingleUseInput>`, and `into_parts(self) -> StorageErrorParts` (`StorageErrorParts { pub disposition: StorageDisposition, pub cause: StorageErrorCause, pub context: Option<StorageFailureContext>, pub unconsumed_single_use_inputs: Vec<StorageSingleUseInput> }`).
//!   - Diagnostics, source chain, and outer equality: form-descriptor-only `Debug` and `Display`, `std::error::Error::source` returning `Some(source.as_ref())` on `MemberSource` and `None` on `RefusalDetail`, and `PartialEq` plus `Eq` across all build configurations (comparing closed `StorageSingleUseInputDescriptor` values outside `test`/`test-support` so downstream member errors carrying `Storage(StorageError)` derive `PartialEq` and `Eq` in production without non-test secret byte comparisons, and comparing full constant-time `StorageSingleUseInput` payloads under `#[cfg(any(test, feature = "test-support"))]`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Synthetic opaque-source fixture `SyntheticStorageMemberError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding `pub member_id: StorageIdentifier`, `pub table_id: StorageTableId`, and `pub detail: String` with zero error codes), `SyntheticStorageMemberErrorOverrides`, `build_synthetic_storage_member_error`, and `build_boxed_storage_member_error`.
//!   - Standard `<Type>Overrides` and `build_<type>` builders for `StorageFailureContextConstructorParams`, `ScopedStorageFailureContextParams`, `StorageFailureContext`, `StorageUnconsumedInputsConstructorParams`, `EmptyStorageUnconsumedInputsParams`, `SingleStorageUnconsumedInputParams`, `CheckpointTicketUnconsumedInputParams`, `StorageUnconsumedInputs`, `StorageErrorConstructorParams`, `PreCustodyMemberStorageErrorParams`, `PreCustodyRefusalStorageErrorParams`, `ZeroRecoveryRefusalStorageErrorParams`, `PostCustodyMemberStorageErrorParams`, `StorageError`, `StorageErrorParts`, and `StorageErrorConstructionError`, plus single-use recovery builders `build_checkpoint_ticket_single_use_input`, `build_deployment_id_single_use_input`, and `build_secret_wrapper_single_use_input` (composing `build_secret_wrapper` from [`boundary_wrappers::secret_wrapper`] and `build_single_use_wrapper` from [`boundary_wrappers::single_use_wrapper`]).
//!
//! Branches (`StorageDisposition`, `StoragePreCustodyDisposition`, `StoragePostCustodyDisposition`, `StorageCustodyDisposition`, `StorageRefusalKind`, `StorageSingleUseInputKind`, and `StorageTransactionScopeKind`):
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING-AND-DISPLAY`: Condition: any closed variant of `StorageDisposition`, `StoragePreCustodyDisposition`, `StoragePostCustodyDisposition`, `StorageRefusalKind`, `StorageSingleUseInputKind`, or `StorageTransactionScopeKind` is queried via `name(self)` or formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling and writes that spelling directly in `Display::fmt`.
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns the variant's distinct `&'static str` spelling or `Ok(())` from `std::fmt::Result`.
//! - `BRANCH-DISPOSITION-PRE-CUSTODY-RECOVERY`: Condition: `self` is `StorageDisposition::ValueRefusal` or `StorageDisposition::PreEffectFailure`, or `StoragePreCustodyDisposition::into_disposition(self)` widens a pre-custody disposition.
//!   Decision: exhaustive `match` classifies pre-custody and zero-effect failures as admitting unconsumed single-use input move recovery (`true`) with zero irreversible effect performed (`false`), narrows `StorageDisposition` via `classify_custody` into `StorageCustodyDisposition::PreCustody(StoragePreCustodyDisposition)`, and maps `StoragePreCustodyDisposition` back to `StorageDisposition`.
//!   Dependency: none.
//!   Outcome: `admits_unconsumed_single_use_recovery` returns `true`, `effect_may_have_occurred` returns `false`, `classify_custody` returns `StorageCustodyDisposition::PreCustody`, and `into_disposition` returns `StorageDisposition`.
//! - `BRANCH-DISPOSITION-IN-FLIGHT-OR-SETTLED-CUSTODY`: Condition: `self` is `StorageDisposition::SettledPostEffectFailure` or `StorageDisposition::AmbiguousInFlightFailure`, or `StoragePostCustodyDisposition::into_disposition(self)` widens a post-custody disposition.
//!   Decision: exhaustive `match` classifies post-custody failures as forbidding unconsumed single-use input recovery (`false`) because single-use wrappers are already committed to durable custody, reports that an irreversible effect may have occurred (`true`), narrows `StorageDisposition` via `classify_custody` into `StorageCustodyDisposition::PostCustody(StoragePostCustodyDisposition)`, and maps `StoragePostCustodyDisposition` back to `StorageDisposition`.
//!   Dependency: none.
//!   Outcome: `admits_unconsumed_single_use_recovery` returns `false`, `effect_may_have_occurred` returns `true`, `classify_custody` returns `StorageCustodyDisposition::PostCustody`, and `into_disposition` returns `StorageDisposition`.
//! - `BRANCH-REFUSAL-KIND-FORBIDS-RECOVERY`: Condition: `self` is `StorageRefusalKind::ReplayedFailure` or `StorageRefusalKind::AlreadyClaimedSingleUseOutput`.
//!   Decision: exhaustive `match` forbids carrying unconsumed single-use inputs because `ReplayedFailure` already returned single-use inputs on the initial refusal and `AlreadyClaimedSingleUseOutput` arises only after committed settlement erased custodied inputs.
//!   Dependency: none.
//!   Outcome: `forbids_unconsumed_single_use_recovery` returns `true`.
//! - `BRANCH-REFUSAL-KIND-PERMITS-PRE-EFFECT-RECOVERY`: Condition: `self` is `ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, or `KeyPayloadMismatch`.
//!   Decision: exhaustive `match` permits carrying unconsumed single-use inputs when paired with a pre-custody `StorageDisposition`.
//!   Dependency: none.
//!   Outcome: `forbids_unconsumed_single_use_recovery` returns `false`.
//!
//! Branches (`StorageRefusalDetail`, `StorageRecoverableRefusalDetail`, and `StorageZeroRecoveryRefusalDetail`):
//! - `BRANCH-REFUSAL-DETAIL-KIND-AND-SECRET-FREE-DISPLAY`: Condition: any closed variant of `StorageRefusalDetail`, `StorageRecoverableRefusalDetail`, or `StorageZeroRecoveryRefusalDetail` is queried via `kind(&self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` projects the variant onto its matching `StorageRefusalKind` and formats canonical identifier spellings (`StorageRefusalKind::name`, `StorageInputSlot::name`, `StorageIdentifier::name`, `SettlementOutcomeRecordVersion::name`, `SettlementOutcomeKind::name`, and `FencingToken::fmt`) with zero raw payload or secret bytes.
//!   Dependency: `StorageRefusalKind::name`, `StorageInputSlot::name` and `StorageIdentifier::name` from [`crate::declaration`], `SettlementOutcomeEnvelope::record_version`, `SettlementOutcomeEnvelope::outcome_kind`, and `SettlementOutcomeEnvelope::fencing_token` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns the matching `StorageRefusalKind` or writes secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-DETAIL-CLASSIFY-AND-WIDEN-RECOVERY`: Condition: `StorageRefusalDetail::classify_recovery(self)` narrows any `StorageRefusalDetail` variant, or `StorageRecoverableRefusalDetail::into_refusal_detail(self)` / `StorageZeroRecoveryRefusalDetail::into_refusal_detail(self)` widens a narrowed refusal detail.
//!   Decision: exhaustive consuming `match` with zero runtime checks partitions `ReceiptFormRefusal`, `UnselectedIdentifier`, `LiveLeaseConflict`, and `KeyPayloadMismatch` into `StorageClassifiedRefusalDetail::RecoveryPermitted(StorageRecoverableRefusalDetail)` and partitions `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` into `StorageClassifiedRefusalDetail::ZeroRecovery(StorageZeroRecoveryRefusalDetail)`, while `into_refusal_detail` maps each narrowed arm back to its matching `StorageRefusalDetail` variant.
//!   Dependency: none.
//!   Outcome: returns `StorageClassifiedRefusalDetail` or `StorageRefusalDetail`.
//!
//! Branches (`StorageFailedOperationForm`, `StorageTransactionScopeKind::into_transaction_form`, `StorageFailureScope`, and `StorageFailureContext`):
//! - `BRANCH-FAILED-OPERATION-FORM-PROJECTIONS`: Condition: `self` is `StorageFailedOperationForm::Transaction(tx_form)` or `StorageFailedOperationForm::Checkpoint(cp_form)`, or `StorageTransactionScopeKind::into_transaction_form(self, table_schema)` builds a `StorageTransactionForm`.
//!   Decision: exhaustive `match` projects `Transaction(tx_form)` onto `(tx_form.table_schema().store_root(), Some(tx_form.table_schema()))`, projects `Checkpoint(cp_form)` onto `(cp_form.store_root(), None)`, and maps `ReadSnapshot`, `AtomicWrite`, and `LeaseFencedAtomicWrite` onto the corresponding `StorageTransactionForm` variant carrying `table_schema`.
//!   Dependency: `StorageTransactionForm::table_schema`, `StorageTableSchemaForm::store_root`, and `StorageCheckpointForm::store_root` from [`crate::declaration`].
//!   Outcome: returns the operation form's `StorageRootIdentifier`, `Option<StorageTableSchemaForm>`, or `StorageTransactionForm`.
//! - `BRANCH-FAILURE-CONTEXT-INFALLIBLE-FROM-SCOPE`: Condition: `StorageFailureContext::from_scope(params: ScopedStorageFailureContextParams)` is invoked with any closed `StorageFailureScope` arm (`Unscoped`, `StoreRoot`, `TableSchema`, `Transaction`, `Checkpoint`, `ObjectRoot`, `CheckpointObjectRoot`, `CiphertextTableObject`, or `CiphertextTransactionObject`), `params.stage_idempotency_key`, and `params.fencing_token`.
//!   Decision: exhaustive `match` over `params.scope` derives coherent `(store_root, table_schema, operation_form, target_object_root, commitment_scheme_id, locator_kind)` fields directly from the scope arm (`MerkleRoot::scheme_id` fixing `commitment_scheme_id` and `StorageTableSchemaForm::CiphertextIndex` on `MerkleRoot`-scoped arms, `StorageTableSchemaForm` projections fixing `(store_root, commitment_scheme_id, locator_kind)` on `TableSchema` and `Transaction`, and `StorageCheckpointForm::store_root` fixing `store_root` on `Checkpoint` and `CheckpointObjectRoot`) with zero runtime checks, zero `unwrap`/`expect`/`panic!`, and zero defaulting or backfilling.
//!   Dependency: `StorageTableSchemaForm::store_root`, `StorageTableSchemaForm::commitment_scheme_id`, `StorageTableSchemaForm::locator_kind`, `StorageTransactionForm::table_schema`, and `StorageCheckpointForm::store_root` from [`crate::declaration`], `StorageTransactionScopeKind::into_transaction_form`, and `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns coherent `StorageFailureContext` directly.
//! - `BRANCH-FAILURE-CONTEXT-STORE-ROOT-TABLE-SCHEMA-MISMATCH`: Condition: `params.store_root` is `Some(store_root)` and `params.table_schema` is `Some(table_schema)` where `table_schema.store_root() != store_root`.
//!   Decision: refuses contradictory explicit store root and table-schema root assignment at construction.
//!   Dependency: `StorageTableSchemaForm::store_root` from [`crate::declaration`].
//!   Outcome: returns `Err(StorageErrorConstructionReason::StoreRootDisagreesWithTableSchema { store_root, schema_store_root: table_schema.store_root() })`.
//! - `BRANCH-FAILURE-CONTEXT-OPERATION-FORM-MISMATCH`: Condition: explicit `(store_root, table_schema)` agree, and `params.operation_form` is `Some(op_form)` where either `op_form.table_schema()` is `Some(operation_table_schema)` disagreeing with `params.table_schema == Some(context_table_schema)` or `op_form.store_root()` disagrees with the explicit or table-derived store root.
//!   Decision: refuses operation forms contradicting the context's table schema or store root.
//!   Dependency: `StorageFailedOperationForm::table_schema`, `StorageFailedOperationForm::store_root`, and `StorageTableSchemaForm::store_root`.
//!   Outcome: returns `Err(StorageErrorConstructionReason::OperationFormDisagreesWithTableSchema { operation_table_schema, context_table_schema })` or `Err(StorageErrorConstructionReason::OperationFormDisagreesWithStoreRoot { operation_store_root, context_store_root })`.
//! - `BRANCH-FAILURE-CONTEXT-SCHEME-OR-LOCATOR-MISMATCH`: Condition: store-root, table-schema, and operation-form fields agree, and either `params.target_object_root` is `Some(root)` disagreeing with `params.commitment_scheme_id == Some(expected_scheme_id)` or with the effective table schema's `commitment_scheme_id() == Some(expected_scheme_id)`, `params.commitment_scheme_id` is `Some(context_scheme_id)` while the effective table schema has `table_schema.commitment_scheme_id() != Some(context_scheme_id)`, or `params.locator_kind` is `Some(context_locator_kind)` while the effective table schema has `table_schema.locator_kind() != Some(context_locator_kind)`.
//!   Decision: enforces commitment-scheme and multi-homed locator-kind coherence across `MerkleRoot`, `CommitmentSchemeId`, `SwarmLocatorKind`, and the effective `StorageTableSchemaForm`.
//!   Dependency: `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`], `StorageTableSchemaForm::commitment_scheme_id` and `StorageTableSchemaForm::locator_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(StorageErrorConstructionReason)` (`ObjectRootSchemeDisagreesWithContext`, `CommitmentSchemeDisagreesWithTableSchema`, or `LocatorKindDisagreesWithTableSchema`).
//! - `BRANCH-FAILURE-CONTEXT-VALID-AND-PROJECTIONS`: Condition: all supplied optional fields in `params` are mutually consistent (including an all-`None` context).
//!   Decision: constructs `StorageFailureContext`, exposes read-only accessors plus `effective_table_schema` and `effective_store_root`, and formats canonical identifier spellings in `Display::fmt` without raw secret bytes.
//!   Dependency: `StorageRootIdentifier::name`, `StorageTableSchemaForm::name`, `StorageTransactionForm::name`, `StorageCheckpointForm::name` from [`crate::declaration`], `CommitmentSchemeId::name` from [`protocol_products::merkle_commitment`], `SwarmLocatorKind::name` from [`protocol_products::swarm_locators`], and `FencingToken::fmt` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(StorageFailureContext)` and projects coherent optional descriptors and secret-free `Display` output.
//!
//! Branches (`StorageSingleUseInput`, `StorageUnconsumedInputs`, `StorageErrorCause`, `StorageErrorConstructionReason`, and `StorageErrorConstructionError`):
//! - `BRANCH-SINGLE-USE-INPUT-DESCRIPTOR-PROJECTIONS`: Condition: `self` is `StorageSingleUseInput::CheckpointTicket(ticket)`, `DeploymentId(deployment_id)`, or `BoundaryWrapper(wrapper)` queried via `kind`, `descriptor`, `single_use_form_descriptor`, `secret_form`, or `custody_class`.
//!   Decision: exhaustive `match` projects the closed `StorageSingleUseInputKind`, `StorageSingleUseInputDescriptor`, and `SingleUseFormDescriptor` without consuming `self`, delegating `secret_form` and `custody_class` to `SingleUseFormDescriptor::secret_form` and `SingleUseFormDescriptor::custody_class` over [`boundary_wrappers::secret_wrapper`].
//!   Dependency: `SingleUseStorageCheckpointTicket::checkpoint_form` and `single_use_form_descriptor` from [`crate::declaration`], `SingleUseDeploymentId::form_descriptor` and `single_use_form_descriptor` from [`protocol_products::deployment_identity`], `SingleUseWrapper::form_descriptor`, `SingleUseFormDescriptor::secret_form`, and `SingleUseFormDescriptor::custody_class` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns the matching closed identifier, `StorageSingleUseInputDescriptor`, `SingleUseFormDescriptor`, `Option<SecretFormDescriptor>`, or `Option<SecretCustodyClass>`.
//! - `BRANCH-SINGLE-USE-INPUT-DESCRIPTOR-ONLY-DEBUG-AND-DISPLAY`: Condition: any `StorageSingleUseInput` variant is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: exhaustive `match` delegates strictly to the carried wrapper's form-descriptor-only `Debug` and `Display` implementations without reading or formatting wrapped secret or public bytes.
//!   Dependency: `SingleUseStorageCheckpointTicket::fmt`, `SingleUseDeploymentId::fmt`, and `SingleUseWrapper::fmt`.
//!   Outcome: writes descriptor-only diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-SINGLE-USE-INPUT-TEST-CT-EQ`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `StorageSingleUseInput` values are compared via `subtle::ConstantTimeEq::ct_eq` or `PartialEq::eq`.
//!   Decision: exhaustive `match` over `(self, other)` delegates same-variant pairs to `SingleUseStorageCheckpointTicket::ct_eq`, `SingleUseDeploymentId::ct_eq`, or `SingleUseWrapper::ct_eq`, maps cross-variant pairs to `subtle::Choice::from(0_u8)`, and converts via `bool::from` in `PartialEq::eq`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`, `SingleUseStorageCheckpointTicket::ct_eq`, `SingleUseDeploymentId::ct_eq`, and `SingleUseWrapper::ct_eq`.
//!   Outcome: returns `subtle::Choice` `1_u8` (`true`) when variant, form descriptor, and wrapped payload bytes match, and `0_u8` (`false`) otherwise.
//! - `BRANCH-UNCONSUMED-INPUTS-INFALLIBLE-CONSTRUCTORS-AND-ACCESSORS`: Condition: `StorageUnconsumedInputs::from_empty(params: EmptyStorageUnconsumedInputsParams)`, `StorageUnconsumedInputs::from_single_input(params: SingleStorageUnconsumedInputParams)`, or `StorageUnconsumedInputs::from_checkpoint_ticket(params: CheckpointTicketUnconsumedInputParams)` constructs a bounded recovery carrier, or `StorageUnconsumedInputs` is inspected via `as_slice`, `len`, `is_empty`, `Debug`, `Display`, or `PartialEq::eq`, or consumed via `into_vec`.
//!   Decision: constructs private `inputs` of length `0` (`from_empty` and `from_checkpoint_ticket` with `None`) or `1` (`from_single_input` and `from_checkpoint_ticket` with `Some(ticket)` wrapped in `StorageSingleUseInput::CheckpointTicket`) within `MAX_UNCONSUMED_SINGLE_USE_INPUTS` (`16`) with zero runtime checks, borrows or moves `inputs` intact, formats closed `StorageSingleUseInputDescriptor` summaries in `Debug` and `Display`, and compares closed descriptors outside `test`/`test-support` and constant-time `StorageSingleUseInput::eq` under `#[cfg(any(test, feature = "test-support"))]`.
//!   Dependency: `StorageSingleUseInput::descriptor` and `StorageSingleUseInput::eq`.
//!   Outcome: returns `StorageUnconsumedInputs`, `&[StorageSingleUseInput]`, `usize`, `bool`, `Vec<StorageSingleUseInput>`, or `std::fmt::Result`.
//! - `BRANCH-UNCONSUMED-INPUTS-TRY-NEW-BOUND-CHECK`: Condition: `StorageUnconsumedInputs::try_new(params: StorageUnconsumedInputsConstructorParams)` is invoked with `params.inputs.len() <= MAX_UNCONSUMED_SINGLE_USE_INPUTS` (`0..=16`) or `params.inputs.len() > MAX_UNCONSUMED_SINGLE_USE_INPUTS` (`> 16`).
//!   Decision: admits batches within `0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS` into `Ok(StorageUnconsumedInputs)` and rejects oversized batches by moving `params.inputs` intact into `StorageErrorConstructionError` carrying `StorageErrorConstructionReason::UnconsumedSingleUseInputsExceedMaximum { actual_count, max_count: MAX_UNCONSUMED_SINGLE_USE_INPUTS }`.
//!   Dependency: none.
//!   Outcome: returns `Ok(StorageUnconsumedInputs)` or `Err(StorageErrorConstructionError)` preserving all unconsumed inputs by move.
//! - `BRANCH-CAUSE-OUTER-EQUALITY-EXCLUDING-OPAQUE-SOURCE`: Condition: `(self, other)` is compared via `PartialEq::eq` on `StorageErrorCause`.
//!   Decision: exhaustive `match` over `(self, other)` compares `left_member == right_member` on `(MemberSource { member_id: left_member, .. }, MemberSource { member_id: right_member, .. })` while excluding the opaque `BoxedStorageMemberError` payloads, compares `left_detail == right_detail` on `(RefusalDetail(left_detail), RefusalDetail(right_detail))`, and returns `false` on cross-arm pairs.
//!   Dependency: `StorageIdentifier::eq` and `StorageRefusalDetail::eq`.
//!   Outcome: returns `true` when both causes share the same outer arm and equal non-opaque fields, and `false` otherwise.
//! - `BRANCH-CAUSE-SECRET-FREE-DEBUG-AND-DISPLAY`: Condition: `StorageErrorCause` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: exhaustive `match` formats `member_id.name()` alongside `source` on `MemberSource` and delegates to `StorageRefusalDetail` on `RefusalDetail`.
//!   Dependency: `StorageIdentifier::name` from [`crate::declaration`] and `StorageRefusalDetail::fmt`.
//!   Outcome: writes diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-CONSTRUCTION-REASON-DISPLAY-AND-SOURCE`: Condition: any `StorageErrorConstructionReason` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`StorageRootIdentifier::name`, `StorageTableSchemaForm::name`, `CommitmentSchemeId::name`, `SwarmLocatorKind::name`, `StorageDisposition::name`, and `StorageRefusalKind::name`) and counts with zero raw payload bytes, and returns `None` from `Error::source`.
//!   Dependency: `StorageRootIdentifier::name` and `StorageTableSchemaForm::name` from [`crate::declaration`], `CommitmentSchemeId::name` from [`protocol_products::merkle_commitment`], `SwarmLocatorKind::name` from [`protocol_products::swarm_locators`], `StorageDisposition::name`, and `StorageRefusalKind::name`.
//!   Outcome: writes secret-free diagnostic text (`std::fmt::Result`) or returns `None`.
//! - `BRANCH-CONSTRUCTION-ERROR-RECOVERY-DIAGNOSTICS-AND-EQ`: Condition: `StorageErrorConstructionError` is inspected via `reason`, `unconsumed_single_use_inputs`, or `std::error::Error::source`, consumed via `into_unconsumed_single_use_inputs`, formatted via `Debug` or `Display`, or compared via `PartialEq::eq`.
//!   Decision: `reason` borrows `&self.reason`, `unconsumed_single_use_inputs` borrows `&self.unconsumed_single_use_inputs`, `Error::source` returns `Some(&self.reason)`, `into_unconsumed_single_use_inputs` moves out `self.unconsumed_single_use_inputs`, `Debug` and `Display` format `self.reason` plus closed `StorageSingleUseInputDescriptor` summaries without reading wrapped bytes, and `PartialEq::eq` compares `self.reason` plus closed descriptors outside `test`/`test-support` and full constant-time `StorageSingleUseInput` equality under `#[cfg(any(test, feature = "test-support"))]`.
//!   Dependency: `StorageErrorConstructionReason::fmt`, `StorageSingleUseInput::descriptor`, and `StorageSingleUseInput::eq`.
//!   Outcome: borrows or recovers the preserved construction error state by move, emits descriptor-only diagnostics, or returns `bool`.
//!
//! Branches (`StorageError`):
//! - `BRANCH-STORAGE-ERROR-INFALLIBLE-PRE-CUSTODY-CONSTRUCTORS`: Condition: `StorageError::from_pre_custody_member(params: PreCustodyMemberStorageErrorParams)` or `StorageError::from_pre_custody_refusal(params: PreCustodyRefusalStorageErrorParams)` is invoked.
//!   Decision: widens `params.disposition` via `StoragePreCustodyDisposition::into_disposition`, maps `(params.member_id, params.source)` to `StorageErrorCause::MemberSource` or `params.detail` via `StorageRecoverableRefusalDetail::into_refusal_detail` to `StorageErrorCause::RefusalDetail`, and moves `params.context` and bounded `params.unconsumed_single_use_inputs` into `StorageError` with zero runtime checks, zero `unwrap`/`expect`/`panic!`, and zero defaulting or backfilling.
//!   Dependency: `StoragePreCustodyDisposition::into_disposition` and `StorageRecoverableRefusalDetail::into_refusal_detail`.
//!   Outcome: returns uniquely owned `StorageError` carrying `ValueRefusal` or `PreEffectFailure` and `0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS` unconsumed single-use inputs.
//! - `BRANCH-STORAGE-ERROR-INFALLIBLE-ZERO-RECOVERY-AND-POST-CUSTODY-CONSTRUCTORS`: Condition: `StorageError::from_zero_recovery_refusal(params: ZeroRecoveryRefusalStorageErrorParams)` or `StorageError::from_post_custody_member(params: PostCustodyMemberStorageErrorParams)` is invoked.
//!   Decision: maps `params.detail` via `StorageZeroRecoveryRefusalDetail::into_refusal_detail` with `params.disposition` (on `from_zero_recovery_refusal`) or widens `params.disposition` via `StoragePostCustodyDisposition::into_disposition` with `StorageErrorCause::MemberSource { member_id: params.member_id, source: params.source }` (on `from_post_custody_member`), binds empty `StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams)` as required by the zero-recovery invariant, and moves `params.context` into `StorageError` with zero runtime checks, zero `unwrap`/`expect`/`panic!`, and zero defaulting or backfilling.
//!   Dependency: `StorageZeroRecoveryRefusalDetail::into_refusal_detail`, `StoragePostCustodyDisposition::into_disposition`, and `StorageUnconsumedInputs::from_empty`.
//!   Outcome: returns uniquely owned `StorageError` carrying zero unconsumed single-use inputs.
//! - `BRANCH-STORAGE-ERROR-TRY-NEW-EXCEEDS-MAX-SINGLE-USE-INPUTS`: Condition: `params.unconsumed_single_use_inputs.len() > MAX_UNCONSUMED_SINGLE_USE_INPUTS` (`16`).
//!   Decision: `StorageUnconsumedInputs::try_new` rejects the oversized single-use recovery vector ahead of error construction and moves `params.unconsumed_single_use_inputs` intact into `StorageErrorConstructionError`.
//!   Dependency: `StorageUnconsumedInputs::try_new`.
//!   Outcome: returns `Err(StorageErrorConstructionError)` carrying `StorageErrorConstructionReason::UnconsumedSingleUseInputsExceedMaximum { actual_count, max_count: MAX_UNCONSUMED_SINGLE_USE_INPUTS }` and preserved `unconsumed_single_use_inputs`.
//! - `BRANCH-STORAGE-ERROR-TRY-NEW-DISPOSITION-FORBIDS-RECOVERY`: Condition: `params.unconsumed_single_use_inputs.len()` lies within `1..=MAX_UNCONSUMED_SINGLE_USE_INPUTS` and `!params.disposition.admits_unconsumed_single_use_recovery()` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
//!   Decision: refuses carrying unconsumed single-use inputs on post-custody failure dispositions and moves `params.unconsumed_single_use_inputs` intact into `StorageErrorConstructionError`.
//!   Dependency: `StorageUnconsumedInputs::try_new` and `StorageDisposition::admits_unconsumed_single_use_recovery`.
//!   Outcome: returns `Err(StorageErrorConstructionError)` carrying `StorageErrorConstructionReason::UnconsumedInputsDisallowedForDisposition { disposition: params.disposition, input_count }` and preserved `unconsumed_single_use_inputs`.
//! - `BRANCH-STORAGE-ERROR-TRY-NEW-REFUSAL-KIND-FORBIDS-RECOVERY`: Condition: `params.unconsumed_single_use_inputs.len()` lies within `1..=MAX_UNCONSUMED_SINGLE_USE_INPUTS`, `params.disposition.admits_unconsumed_single_use_recovery()` is `true`, and `params.cause` is `StorageErrorCause::RefusalDetail(detail)` where `detail.kind().forbids_unconsumed_single_use_recovery()` (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`).
//!   Decision: refuses carrying unconsumed single-use inputs on settled-outcome replays or already-claimed single-use output refusals and moves `params.unconsumed_single_use_inputs` intact into `StorageErrorConstructionError`.
//!   Dependency: `StorageUnconsumedInputs::try_new`, `StorageDisposition::admits_unconsumed_single_use_recovery`, `StorageRefusalDetail::kind`, and `StorageRefusalKind::forbids_unconsumed_single_use_recovery`.
//!   Outcome: returns `Err(StorageErrorConstructionError)` carrying `StorageErrorConstructionReason::UnconsumedInputsDisallowedForRefusalKind { refusal_kind: detail.kind(), input_count }` and preserved `unconsumed_single_use_inputs`.
//! - `BRANCH-STORAGE-ERROR-TRY-NEW-VALID`: Condition: `params.unconsumed_single_use_inputs.len() <= MAX_UNCONSUMED_SINGLE_USE_INPUTS` and non-empty `unconsumed_single_use_inputs` appear only under `ValueRefusal` or `PreEffectFailure` outside `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`.
//!   Decision: admits bounded `StorageUnconsumedInputs` via `StorageUnconsumedInputs::try_new` and moves `params.disposition`, `params.cause`, `params.context`, and the bounded `StorageUnconsumedInputs` into uniquely owned `StorageError`.
//!   Dependency: `StorageUnconsumedInputs::try_new`, `StorageDisposition::admits_unconsumed_single_use_recovery`, `StorageRefusalDetail::kind`, and `StorageRefusalKind::forbids_unconsumed_single_use_recovery`.
//!   Outcome: returns `Ok(StorageError)`.
//! - `BRANCH-STORAGE-ERROR-INSPECT-MEMBER-SOURCE-AND-DOWNCAST`: Condition: `self.cause` is `StorageErrorCause::MemberSource { member_id, source }` and caller inspects `disposition`, `cause`, `member_id`, `refusal_detail`, `refusal_kind`, `member_source`, `downcast_member_source::<M>()`, `std::error::Error::source`, `context`, `unconsumed_inputs`, `unconsumed_single_use_inputs`, or `has_unconsumed_single_use_inputs`.
//!   Decision: returns `Some(member_id)` from `member_id()`, `None` from `refusal_detail()` and `refusal_kind()`, `Some(source.as_ref())` from `member_source()` and `Error::source()`, and `source.downcast_ref::<M>()` (`Some(&M)` when `M` matches the concrete adapter error type, `None` when `M` differs) from `downcast_member_source::<M>()` without consuming `self`.
//!   Dependency: `<dyn std::error::Error + Send + Sync + 'static>::downcast_ref` and `StorageUnconsumedInputs::as_slice`.
//!   Outcome: returns the borrowed opaque member error, typed `Option<&M>`, `Some(member_id)`, `None` refusal detail, optional `&StorageFailureContext`, borrowed `&StorageUnconsumedInputs`, and `&[StorageSingleUseInput]`.
//! - `BRANCH-STORAGE-ERROR-INSPECT-REFUSAL-DETAIL`: Condition: `self.cause` is `StorageErrorCause::RefusalDetail(detail)` and caller inspects `disposition`, `cause`, `member_id`, `refusal_detail`, `refusal_kind`, `member_source`, `downcast_member_source::<M>()`, `std::error::Error::source`, `context`, `unconsumed_inputs`, `unconsumed_single_use_inputs`, or `has_unconsumed_single_use_inputs`.
//!   Decision: returns `None` from `member_id()`, `member_source()`, `downcast_member_source::<M>()`, and `Error::source()`, and returns `Some(detail)` from `refusal_detail()` and `Some(detail.kind())` from `refusal_kind()` without consuming `self`.
//!   Dependency: `StorageRefusalDetail::kind` and `StorageUnconsumedInputs::as_slice`.
//!   Outcome: returns `Some(&StorageRefusalDetail)`, `Some(StorageRefusalKind)`, `None` member identifier/source/downcast/`Error::source`, optional `&StorageFailureContext`, borrowed `&StorageUnconsumedInputs`, and `&[StorageSingleUseInput]`.
//! - `BRANCH-STORAGE-ERROR-CONSUMING-SINGLE-USE-EXTRACTION`: Condition: caller consumes `StorageError` by value via `into_unconsumed_inputs(self)`, `into_unconsumed_single_use_inputs(self)`, or `into_parts(self)`.
//!   Decision: moves `self.unconsumed_single_use_inputs` out directly as `StorageUnconsumedInputs` (on `into_unconsumed_inputs`), unwraps `StorageUnconsumedInputs::into_vec` (on `into_unconsumed_single_use_inputs`), or moves `(self.disposition, self.cause, self.context, self.unconsumed_single_use_inputs.into_vec())` into `StorageErrorParts` (on `into_parts`) with zero cloning and zero raw secret exposure.
//!   Dependency: `StorageUnconsumedInputs::into_vec`.
//!   Outcome: returns `StorageUnconsumedInputs`, `Vec<StorageSingleUseInput>`, or `StorageErrorParts` by move.
//! - `BRANCH-STORAGE-ERROR-DESCRIPTOR-ONLY-DEBUG-AND-DISPLAY`: Condition: `StorageError` is formatted via `std::fmt::Debug` or `std::fmt::Display` (including at direct workspace instrumentation boundaries).
//!   Decision: formats `self.disposition.name()`, `self.cause`, optional `self.context`, and closed `StorageSingleUseInputDescriptor` summaries for `self.unconsumed_single_use_inputs` without reading, copying, or formatting raw secret or single-use payload bytes.
//!   Dependency: `StorageDisposition::name`, `StorageErrorCause::fmt`, `StorageFailureContext::fmt`, and `StorageSingleUseInput::descriptor`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-STORAGE-ERROR-OUTER-EQUALITY`: Condition: two `StorageError` values are compared via `PartialEq::eq`.
//!   Decision: compares `self.disposition == other.disposition`, `self.cause == other.cause` (excluding opaque `BoxedStorageMemberError` payloads), `self.context == other.context`, and `self.unconsumed_single_use_inputs == other.unconsumed_single_use_inputs` (comparing closed `StorageSingleUseInputDescriptor` values outside `test`/`test-support` and delegating to constant-time `StorageSingleUseInput::eq` over form descriptors and wrapped content under `#[cfg(any(test, feature = "test-support"))]`).
//!   Dependency: `StorageDisposition::eq`, `StorageErrorCause::eq`, `StorageFailureContext::eq`, `StorageUnconsumedInputs::eq`, `StorageSingleUseInput::descriptor`, and `StorageSingleUseInput::eq`.
//!   Outcome: returns `true` when all outer non-opaque fields and single-use recovery slots match, and `false` otherwise.
//!
//! Branches (canonical closed-set ordering across `StorageDisposition`, `StoragePreCustodyDisposition`, `StoragePostCustodyDisposition`, `StorageCustodyDisposition`, `StorageRefusalKind`, `StorageRecoverableRefusalDetail`, `StorageSingleUseInputKind`, `StorageTransactionScopeKind`, `StorageFailedOperationForm`, `StorageFailureScope`, and `StorageSingleUseInputDescriptor`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set values in `error` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in declaration order matching its `ALL` slice (for unit-variant closed sets) and by variant then declared fields (for parameterized closed sets). Dependency: none. Outcome: returns `std::cmp::Ordering` with every `ALL` slice and variant sequence strictly ascending.

mod context_and_causes;
mod error_fmt;
mod failure_context;
mod interface;
mod interface_recovery;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_recovery;
mod single_use_and_causes;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_failure_context;
#[cfg(test)]
mod test_failure_context_scope;
#[cfg(test)]
mod test_refusal_details;
#[cfg(test)]
mod test_single_use_and_causes;
#[cfg(test)]
mod test_storage_error;
#[cfg(test)]
mod test_storage_error_infallible;
#[cfg(test)]
mod test_unconsumed_inputs;

use std::error::Error;

use crate::declaration::StorageIdentifier;

pub use self::interface::{
    BorrowedStorageMemberError, BoxedStorageMemberError, CheckpointTicketUnconsumedInputParams,
    EmptyStorageUnconsumedInputsParams, MAX_UNCONSUMED_SINGLE_USE_INPUTS,
    OptionalBorrowedStorageMemberError, OptionalStdErrorSource,
    PostCustodyMemberStorageErrorParams, PreCustodyMemberStorageErrorParams,
    PreCustodyRefusalStorageErrorParams, ScopedStorageFailureContextParams,
    SingleStorageUnconsumedInputParams, StorageClassifiedRefusalDetail, StorageCustodyDisposition,
    StorageDisposition, StorageError, StorageErrorCause, StorageErrorConstructionError,
    StorageErrorConstructionReason, StorageErrorConstructorParams, StorageErrorParts,
    StorageErrorTryNewReturn, StorageFailedOperationForm, StorageFailureContext,
    StorageFailureContextConstructorParams, StorageFailureContextTryNewReturn, StorageFailureScope,
    StoragePostCustodyDisposition, StoragePreCustodyDisposition, StorageRecoverableRefusalDetail,
    StorageRefusalDetail, StorageRefusalKind, StorageSingleUseInput,
    StorageSingleUseInputDescriptor, StorageSingleUseInputKind, StorageTransactionScopeKind,
    StorageUnconsumedInputs, StorageUnconsumedInputsConstructorParams,
    StorageUnconsumedInputsTryNewReturn, StorageZeroRecoveryRefusalDetail,
    ZeroRecoveryRefusalStorageErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CheckpointTicketUnconsumedInputParamsOverrides, EmptyStorageUnconsumedInputsParamsOverrides,
    PostCustodyMemberStorageErrorParamsOverrides, PreCustodyMemberStorageErrorParamsOverrides,
    PreCustodyRefusalStorageErrorParamsOverrides, ScopedStorageFailureContextParamsOverrides,
    SingleStorageUnconsumedInputParamsOverrides, StorageErrorConstructionErrorOverrides,
    StorageErrorConstructorParamsOverrides, StorageErrorOverrides, StorageErrorPartsOverrides,
    StorageFailureContextConstructorParamsOverrides, StorageFailureContextOverrides,
    StorageUnconsumedInputsConstructorParamsOverrides, StorageUnconsumedInputsOverrides,
    SyntheticStorageMemberError, SyntheticStorageMemberErrorOverrides,
    ZeroRecoveryRefusalStorageErrorParamsOverrides, build_boxed_storage_member_error,
    build_checkpoint_ticket_single_use_input, build_checkpoint_ticket_unconsumed_input_params,
    build_deployment_id_single_use_input, build_empty_storage_unconsumed_inputs_params,
    build_post_custody_member_storage_error_params, build_pre_custody_member_storage_error_params,
    build_pre_custody_refusal_storage_error_params, build_scoped_storage_failure_context_params,
    build_secret_wrapper_single_use_input, build_single_storage_unconsumed_input_params,
    build_storage_error, build_storage_error_construction_error,
    build_storage_error_constructor_params, build_storage_error_parts,
    build_storage_failure_context, build_storage_failure_context_constructor_params,
    build_storage_unconsumed_inputs, build_storage_unconsumed_inputs_constructor_params,
    build_synthetic_storage_member_error, build_zero_recovery_refusal_storage_error_params,
};

impl StorageError {
    /// Infallibly constructs a pre-custody [`StorageError`] carrying an adapter's opaque member error and bounded unconsumed single-use inputs.
    #[must_use]
    pub fn from_pre_custody_member(params: PreCustodyMemberStorageErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            cause: StorageErrorCause::MemberSource {
                member_id: params.member_id,
                source: params.source,
            },
            context: params.context,
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        }
    }

    /// Infallibly constructs a pre-custody [`StorageError`] carrying a recovery-permitting family refusal detail and bounded unconsumed single-use inputs.
    #[must_use]
    pub fn from_pre_custody_refusal(params: PreCustodyRefusalStorageErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            cause: StorageErrorCause::RefusalDetail(params.detail.into_refusal_detail()),
            context: params.context,
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        }
    }

    /// Infallibly constructs a zero-recovery [`StorageError`] carrying `ReplayedFailure` or `AlreadyClaimedSingleUseOutput` and zero unconsumed single-use inputs.
    #[must_use]
    pub fn from_zero_recovery_refusal(params: ZeroRecoveryRefusalStorageErrorParams) -> Self {
        Self {
            disposition: params.disposition,
            cause: StorageErrorCause::RefusalDetail(params.detail.into_refusal_detail()),
            context: params.context,
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        }
    }

    /// Infallibly constructs a post-custody [`StorageError`] carrying an adapter's opaque member error and zero unconsumed single-use inputs.
    #[must_use]
    pub fn from_post_custody_member(params: PostCustodyMemberStorageErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            cause: StorageErrorCause::MemberSource {
                member_id: params.member_id,
                source: params.source,
            },
            context: params.context,
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        }
    }

    /// Validates bounded single-use recovery invariants and moves parameters into [`StorageError`].
    pub fn try_new(params: StorageErrorConstructorParams) -> StorageErrorTryNewReturn {
        let unconsumed_inputs =
            StorageUnconsumedInputs::try_new(StorageUnconsumedInputsConstructorParams {
                inputs: params.unconsumed_single_use_inputs,
            })?;

        let input_count = unconsumed_inputs.len();
        if input_count > 0 && !params.disposition.admits_unconsumed_single_use_recovery() {
            return Err(StorageErrorConstructionError {
                reason: StorageErrorConstructionReason::UnconsumedInputsDisallowedForDisposition {
                    disposition: params.disposition,
                    input_count,
                },
                unconsumed_single_use_inputs: unconsumed_inputs.into_vec(),
            });
        }

        if input_count > 0
            && let StorageErrorCause::RefusalDetail(detail) = &params.cause
        {
            let refusal_kind = detail.kind();
            if refusal_kind.forbids_unconsumed_single_use_recovery() {
                return Err(StorageErrorConstructionError {
                    reason:
                        StorageErrorConstructionReason::UnconsumedInputsDisallowedForRefusalKind {
                            refusal_kind,
                            input_count,
                        },
                    unconsumed_single_use_inputs: unconsumed_inputs.into_vec(),
                });
            }
        }

        Ok(Self {
            disposition: params.disposition,
            cause: params.cause,
            context: params.context,
            unconsumed_single_use_inputs: unconsumed_inputs,
        })
    }

    /// Reads the concrete-independent [`StorageDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> StorageDisposition {
        self.disposition
    }

    /// Borrows the closed two-arm [`StorageErrorCause`].
    #[must_use]
    pub const fn cause(&self) -> &StorageErrorCause {
        &self.cause
    }

    /// Reads the attributed [`StorageIdentifier`] on `MemberSource`, or `None` on `RefusalDetail`.
    #[must_use]
    pub const fn member_id(&self) -> Option<StorageIdentifier> {
        match &self.cause {
            StorageErrorCause::MemberSource { member_id, .. } => Some(*member_id),
            StorageErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows the [`StorageRefusalDetail`] when `cause` is `RefusalDetail`, or `None` on `MemberSource`.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&StorageRefusalDetail> {
        match &self.cause {
            StorageErrorCause::MemberSource { .. } => None,
            StorageErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Projects the [`StorageRefusalKind`] when `cause` is `RefusalDetail`, or `None` on `MemberSource`.
    #[must_use]
    pub const fn refusal_kind(&self) -> Option<StorageRefusalKind> {
        match &self.cause {
            StorageErrorCause::MemberSource { .. } => None,
            StorageErrorCause::RefusalDetail(detail) => Some(detail.kind()),
        }
    }

    /// Borrows the opaque thread-safe adapter member error on `MemberSource`, or `None` on `RefusalDetail`.
    #[must_use]
    pub fn member_source(&self) -> OptionalBorrowedStorageMemberError<'_> {
        match &self.cause {
            StorageErrorCause::MemberSource { source, .. } => Some(source.as_ref()),
            StorageErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Downcasts the opaque adapter member error by reference to `&M` without consuming `self`.
    #[must_use]
    pub fn downcast_member_source<M: Error + 'static>(&self) -> Option<&M> {
        match &self.cause {
            StorageErrorCause::MemberSource { source, .. } => source.downcast_ref::<M>(),
            StorageErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows the optional validated [`StorageFailureContext`].
    #[must_use]
    pub const fn context(&self) -> Option<&StorageFailureContext> {
        self.context.as_ref()
    }

    /// Borrows the bounded [`StorageUnconsumedInputs`] recovery carrier without consuming `self`.
    #[must_use]
    pub const fn unconsumed_inputs(&self) -> &StorageUnconsumedInputs {
        &self.unconsumed_single_use_inputs
    }

    /// Borrows the unconsumed move-only [`StorageSingleUseInput`] slice without consuming `self`.
    #[must_use]
    pub fn unconsumed_single_use_inputs(&self) -> &[StorageSingleUseInput] {
        self.unconsumed_single_use_inputs.as_slice()
    }

    /// Returns `true` when this error carries at least one unconsumed [`StorageSingleUseInput`].
    #[must_use]
    pub fn has_unconsumed_single_use_inputs(&self) -> bool {
        !self.unconsumed_single_use_inputs.is_empty()
    }

    /// Consumes this error and extracts the bounded [`StorageUnconsumedInputs`] recovery carrier by move.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> StorageUnconsumedInputs {
        self.unconsumed_single_use_inputs
    }

    /// Consumes this error and extracts all unconsumed [`StorageSingleUseInput`] items by move.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<StorageSingleUseInput> {
        self.unconsumed_single_use_inputs.into_vec()
    }

    /// Consumes this error and moves all owned fields into [`StorageErrorParts`] with zero cloning.
    #[must_use]
    pub fn into_parts(self) -> StorageErrorParts {
        StorageErrorParts {
            disposition: self.disposition,
            cause: self.cause,
            context: self.context,
            unconsumed_single_use_inputs: self.unconsumed_single_use_inputs.into_vec(),
        }
    }
}
