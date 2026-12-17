//! Cohesive dynamically dispatchable `IStoragePort` trait, port call parameters, invocation payload envelope, and heap-allocated `Send` future alias for crash-consistent tables, transactions, and checkpoints with zero vendor leakage over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This public family-port folder sits immediately above [`crate::declaration`] and [`crate::error`] inside `storage-port` with zero concrete, adapter, or `redb` vendor dependencies and defines the sole trait and call-boundary object contract implemented by embedded transactional storage adapters (`adapter-storage-redb`) and the `test-support` stateful in-memory substitute (`storage-port/port_substitute`), and invoked exclusively through `storage-port/call` by downstream consumers (`adapter-seed-host-owned`, `adapter-cas-filesystem`, `adapter-package-host-npm`, `settings-catalogue`, and `plan-orchestrator`).
//! Every call across `IStoragePort` exchanges only closed typed plan parameters, per-run idempotency and lease-fencing metadata, move-only invocation envelopes preserving unconsumed single-use inputs for pre-effect move recovery, additive-versioned canonical boundary product wrappers, and uniquely owned thread-safe `StorageError` values — never vendor handles, database transactions, cursors, callbacks, raw secret bytes, or stored error codes.
//!
//! Requirements:
//! - `XA-03`
//! - `SW-05`
//!
//! Architectural surface and owned types:
//! - Port call parameters `StoragePortParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Carries `pub plan_params: StoragePlanParams` (from [`crate::declaration`], encapsulating `StorageStageOperationPlan::Transaction { expected_table_schema, required_mode, requires_fencing_token, max_batch_operations }` or `StorageStageOperationPlan::Checkpoint { target_store_root, operation_kind, source_or_active_version, target_version }`).
//!   - Rationale: holds `StoragePlanParams` alone without `StorageIdentifier`, per-call deadlines, or collaborator handles because `storage-port/call` already resolves member selection onto the `&dyn IStoragePort` receiver, deadlines and cache bounds belong to each adapter's constructor-admitted settings rather than per-call arguments, and `StoragePlanParams` already fixes every fold-admitted table-schema, store-root, transaction-mode, fencing, batch-ceiling, and schema-version constraint.
//! - Move-only fresh transaction bundle `StorageTransactionInvocationInputs`, constructor parameters `StorageTransactionInvocationInputsConstructorParams`, decomposed parts `StorageTransactionInvocationInputsParts`, move-preserving refusal error `StorageTransactionInvocationInputsError`, and named constructor return alias `StorageTransactionInvocationInputsReturn`:
//!   - `StorageTransactionInvocationInputsConstructorParams` (`Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!     - `pub request: StorageTransactionRequestProduct` (from [`crate::declaration`], carrying closed `StorageTransactionForm` and `StorageEncodingVersion::V1`-prefixed canonical operations over `StorageTableSchemaForm` — covering `SW-05` `MerkleRoot`-keyed `CiphertextIndex` entries sharing multi-homed `SwarmLocatorProduct`s across `CommitmentSchemeId` and `SwarmLocatorKind` under [`protocol_products::merkle_commitment`] and [`protocol_products::swarm_locators`] with `StorageHoldingKind` `Obligated`/`Voluntary`, `CommitmentSchemeId::CtMerkle512_4kV1` `CasIndex` entries separately budgeted under `StorageBudgetDomain::PlaintextCas`, `EntitlementId`- and `PrincipalId`-parameterized tables over [`protocol_products::deployment_identity`], and transactional metadata tables).
//!     - `pub attached_single_use_inputs: Vec<StorageSingleUseInput>` (from [`crate::error`], carrying move-only `SingleUseDeploymentId` allocations from [`protocol_products::deployment_identity`], `SingleUseWrapper` tokens from [`boundary_wrappers::single_use_wrapper`] over [`boundary_wrappers::secret_wrapper`], or `SingleUseStorageCheckpointTicket` tokens from [`crate::declaration`]).
//!   - `StorageTransactionInvocationInputs` (`Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!     - Keeps private `request: StorageTransactionRequestProduct` and private `attached_single_use_inputs: StorageUnconsumedInputs` (from [`crate::error`], bounded to `0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS` (`16`, aligned with `MAX_TRANSACTION_OPERATIONS` (`16`) from [`crate::declaration`])).
//!     - Pairs boundary validation `StorageTransactionInvocationInputs::try_new(params: StorageTransactionInvocationInputsConstructorParams) -> StorageTransactionInvocationInputsReturn` (`pub type StorageTransactionInvocationInputsReturn = Result<StorageTransactionInvocationInputs, StorageTransactionInvocationInputsError>;`), validating unvalidated `params.attached_single_use_inputs` batches once at the boundary via `StorageUnconsumedInputs::try_new(StorageUnconsumedInputsConstructorParams { inputs: params.attached_single_use_inputs })` from [`crate::error`] and mapping `Err(construction_error)` onto `Err(StorageTransactionInvocationInputsError)` preserving `actual_count`, `max_count: MAX_UNCONSUMED_SINGLE_USE_INPUTS`, and `construction_error.into_unconsumed_single_use_inputs()` by move,
//!       with infallible `StorageTransactionInvocationInputs::from_parts(params: StorageTransactionInvocationInputsParts) -> StorageTransactionInvocationInputs`, moving validated `params.request` and bounded `params.attached_single_use_inputs` directly into private fields with zero runtime checks, zero `unwrap`/`expect`/`panic!`, and zero defaulting or backfilling so production callers holding typed state (including `StorageUnconsumedInputs::from_empty` and `StorageUnconsumedInputs::from_single_input` from [`crate::error`]) never call `try_new`.
//!     - Exposes non-consuming inspection accessors `const fn request(&self) -> &StorageTransactionRequestProduct`, `const fn attached_unconsumed_inputs(&self) -> &StorageUnconsumedInputs`, `attached_single_use_inputs(&self) -> &[StorageSingleUseInput]` (delegating to `StorageUnconsumedInputs::as_slice`), and `has_attached_single_use_inputs(&self) -> bool` (delegating to `!StorageUnconsumedInputs::is_empty`).
//!     - Exposes consuming extraction `into_unconsumed_inputs(self) -> StorageUnconsumedInputs` and consuming destructuring `into_parts(self) -> StorageTransactionInvocationInputsParts` (`StorageTransactionInvocationInputsParts { pub request: StorageTransactionRequestProduct, pub attached_single_use_inputs: StorageUnconsumedInputs }`, `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
//!   - `StorageTransactionInvocationInputsError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!     - Raised whenever `StorageUnconsumedInputs::try_new` inside `StorageTransactionInvocationInputs::try_new` rejects `params.attached_single_use_inputs.len() > MAX_UNCONSUMED_SINGLE_USE_INPUTS` (`16`), keeping private `actual_count: usize`, `max_count: usize` (`MAX_UNCONSUMED_SINGLE_USE_INPUTS`), and `unconsumed_single_use_inputs: Vec<StorageSingleUseInput>` recovered via `StorageErrorConstructionError::into_unconsumed_single_use_inputs` to preserve the entire oversized single-use vector intact by move (distinct from `StorageError`, whose pre-custody constructors carry bounded `StorageUnconsumedInputs` of at most `MAX_UNCONSUMED_SINGLE_USE_INPUTS` items).
//!     - Exposes `const fn actual_count(&self) -> usize`, `const fn max_count(&self) -> usize`, `unconsumed_single_use_inputs(&self) -> &[StorageSingleUseInput]`, consuming `into_unconsumed_single_use_inputs(self) -> Vec<StorageSingleUseInput>`, form-descriptor-only `Debug` and `Display` rendering `(actual_count, max_count)` and closed `StorageSingleUseInputDescriptor` summaries without reading wrapped payload bytes, `std::error::Error` (`source` returning `None`), and `PartialEq` plus `Eq` across all build configurations (comparing `(actual_count, max_count)` plus closed `StorageSingleUseInputDescriptor` values outside `test`/`test-support` and constant-time `StorageSingleUseInput` equality under `#[cfg(any(test, feature = "test-support"))]`).
//!   - Rationale: validating raw `Vec<StorageSingleUseInput>` batches once at the boundary via `StorageUnconsumedInputs::try_new` in `StorageTransactionInvocationInputs::try_new`, admitting already-validated `StorageTransactionInvocationInputsParts` infallibly via `StorageTransactionInvocationInputs::from_parts`, and storing private `attached_single_use_inputs: StorageUnconsumedInputs` makes oversized single-use batches unrepresentable at the `IStoragePort` boundary (`XA-03`).
//!     Production callers holding typed state build `StorageTransactionInvocationInputs` infallibly without `try_new`, pre-custody family refusals and adapter failures transfer `StorageUnconsumedInputs` infallibly into `StorageError::from_pre_custody_refusal` and `StorageError::from_pre_custody_member` with zero runtime re-validation, `unwrap`, `expect`, or `panic!`, and `StorageTransactionInvocationInputsError` returns every unconsumed `StorageSingleUseInput` intact by move when `try_new` refuses an oversized batch.
//!   - Rationale: pairing `attached_single_use_inputs` alongside `StorageTransactionRequestProduct` keeps `StorageTransactionRequestProduct` `Clone` for product-form conformance and deterministic re-encoding checks while ensuring move-only tokens accompanying an atomic write cannot be cloned, render only closed form descriptors in `Debug`, and compare via constant-time equality strictly under `#[cfg(any(test, feature = "test-support"))]`.
//! - Closed fresh boundary input `StorageInput` (`Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!   - Enumerates `Transaction(StorageTransactionInvocationInputs)` and `Checkpoint(StorageCheckpointInvocationInputs)` (reusing move-only `StorageCheckpointInvocationInputs { pub request: StorageCheckpointRequestProduct, pub migration_ticket: Option<SingleUseStorageCheckpointTicket> }` directly from [`crate::declaration`] without minting a duplicate checkpoint-input wrapper).
//!   - Exposes consuming `into_unconsumed_inputs(self) -> StorageUnconsumedInputs`, delegating `StorageInput::Transaction(tx_inputs)` to `tx_inputs.into_unconsumed_inputs()` and `StorageInput::Checkpoint(cp_inputs)` to `StorageUnconsumedInputs::from_checkpoint_ticket(CheckpointTicketUnconsumedInputParams { migration_ticket: cp_inputs.migration_ticket })` from [`crate::error`].
//!   - Rationale: unifying table transactions and store-root checkpoints into one closed sum type pairs with the two-arm `StorageStageOperationPlan` in `StoragePlanParams` so `IStoragePort` declares one cohesive `invoke` capability implemented whole across all repointable `StorageRootIdentifier` store roots.
//! - Closed stage invocation envelope `StorageInvocationEnvelope` (`Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!   - Enumerates `Fresh(StorageInput)` (delivering a fresh move-only `StorageInput` whose form descriptors are verified ahead of receipt decoding and ahead of committing consumption of any single-use wrapper) and `ResumeByKey` (resuming or reconciling an in-flight or settled mutating transaction or checkpoint by `StageIdempotencyKey` alone when move-only single-use inputs are already held in durable store custody).
//!   - Exposes consuming `into_unconsumed_inputs(self) -> StorageUnconsumedInputs`, delegating `StorageInvocationEnvelope::Fresh(input)` to `input.into_unconsumed_inputs()` and returning `StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams)` from [`crate::error`] on `StorageInvocationEnvelope::ResumeByKey`.
//!   - Rationale: representing `ResumeByKey` as a distinct payload-free arm prevents callers from cloning or fabricating placeholder single-use wrappers (`SingleUseStorageCheckpointTicket`, `SingleUseDeploymentId`, or `SingleUseWrapper`) during crash recovery and lapsed-lease reconciliation (`XA-03`).
//! - Per-call execution payload `StoragePayload` (`Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!   - `pub idempotency_key: StageIdempotencyKey` (from [`boundary_wrappers::idempotency_primitives`], carrying execution scope, non-zero correlation identity, non-zero stage identity digest, and clock-issued `issued_at_unix_millis`).
//!   - `pub fencing_token: Option<FencingToken>` (from [`boundary_wrappers::idempotency_primitives`]; `Some(FencingToken)` on `LeaseFencedAtomicWrite`, fenced checkpoints, and lease-fenced `ResumeByKey` calls so the port rejects superseded tokens and refuses concurrent retries while an active lease is live with `StorageRefusalDetail::LiveLeaseConflict`, and `None` on `ReadOnlySnapshot` and unfenced stage-idempotent calls).
//!   - `pub input_fingerprint: Option<InputFingerprint>` (from [`boundary_wrappers::idempotency_primitives`], `64`-byte `KMAC256` `KeyedDigest`-backed payload fingerprint over [`boundary_wrappers::secret_wrapper`]; `Some(InputFingerprint)` when verifying idempotent retries against `StorageRefusalDetail::KeyPayloadMismatch`, and `None` on `ReadOnlySnapshot` or key-only `ResumeByKey` resumptions).
//!   - `pub envelope: StorageInvocationEnvelope` (`Fresh(StorageInput)` or `ResumeByKey`).
//!   - Rationale: placing `(idempotency_key, fencing_token, input_fingerprint)` on the outer `StoragePayload` beside `envelope` presents uniform lease-fencing and payload-fingerprint metadata at the port boundary across both `Fresh` calls and `ResumeByKey` resumptions without decoding inner request frames ahead of lease checks or re-supplying moved single-use inputs.
//! - Closed boundary output `StorageOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!   - Enumerates `Transaction(StorageTransactionResponseProduct)` (from [`crate::declaration`], carrying `StorageTransactionResultForm` — `SnapshotRecords { table_schema }` in strictly ascending canonical key order or `CommittedWriteReceipt { table_schema, fenced }` recording `authoritative_fencing_token: Option<FencingToken>` and `SW-05` `retained_holding_kind: Option<StorageHoldingKind>`) and `Checkpoint(StorageCheckpointResponseProduct)` (from [`crate::declaration`], carrying `StorageCheckpointResultForm` across `CheckpointSnapshotReceipt`, `CheckpointVerifiedReceipt`, `MigrationPreparedReceipt`, `MigrationCommittedReceipt`, and `CheckpointRolledBackReceipt`).
//!   - Rationale: wraps only additive-versioned data-only canonical response products from [`crate::declaration`] so consumers read outputs exclusively through `decode_receipt` conformance checks with zero vendor cursors, zero callbacks, zero persisted error objects, and zero per-function `SuccessReturn` wrapper struct.
//! - Named two-arm return alias, heap-allocated `Send` future alias, and cohesive `dyn`-compatible port trait (`interface.rs`):
//!   - `pub type StoragePortReturn = Result<StorageOutput, StorageError>;` returning `StorageOutput` or `StorageError` from [`crate::error`] directly with zero per-function return wrapper.
//!   - `pub type StorageCallFuture<'a> = Pin<Box<dyn Future<Output = StoragePortReturn> + Send + 'a>>;` over `std::pin::Pin` and `std::future::Future`, tying `'a` strictly to the shared `&'a self` receiver borrow.
//!   - `pub trait IStoragePort: Send + Sync` declaring the single cohesive method `fn invoke<'a>(&'a self, params: StoragePortParams, payload: StoragePayload) -> StorageCallFuture<'a>;`.
//!   - Rationale: naming `StoragePortReturn` and `StorageCallFuture<'a>` in `interface.rs` keeps composed nested generics out of trait signatures while guaranteeing `dyn IStoragePort` object safety (`Send + Sync` supertraits alone, zero `Sized` bound, zero associated constants or types, zero generic methods, zero `async fn`, and zero `impl Trait` opaque return).
//!   - Rationale: taking `&'a self` by shared reference with fixed `(&'a self, params, payload)` arity and returning a heap-allocated `Send` future lets async process-boundary adapters (`adapter-storage-redb` over holder-scoped `filesystem-port`) run under constructor-admitted deadlines without blocking runtime threads, holding lock guards or borrowed cells across `await` points, or forcing concurrent read snapshots behind `&mut self`, while omitting any runtime declaration getter because `StorageDeclaration` is collected pre-fold ahead of post-fold adapter construction.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`):
//!   - Parameter, fresh-input, parts, and refusal-error builders (`#[derive(Default)]` `<Type>Overrides` plus `build_<type>`):
//!     - `StoragePortParamsOverrides` and `build_storage_port_params` (defaulting `plan_params` via `build_storage_plan_params` from [`crate::declaration`]).
//!     - `StorageTransactionInvocationInputsConstructorParamsOverrides`, `build_storage_transaction_invocation_inputs_constructor_params`, and `build_storage_transaction_invocation_inputs` (defaulting `request` via `build_storage_transaction_request_product` from [`crate::declaration`] and `attached_single_use_inputs` to `Vec::new()`, composable with `build_deployment_id_single_use_input`, `build_secret_wrapper_single_use_input`, and `build_checkpoint_ticket_single_use_input` from [`crate::error`] over [`protocol_products::deployment_identity`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::single_use_wrapper`], with `build_storage_transaction_invocation_inputs` constructing a real validated instance via `StorageTransactionInvocationInputs::try_new` and declaring zero standalone function mock because `try_new` and `from_parts` are owned-value constructors).
//!     - `StorageTransactionInvocationInputsPartsOverrides` (`pub request: Option<StorageTransactionRequestProduct>`, `pub attached_single_use_inputs: Option<StorageUnconsumedInputs>`) and `build_storage_transaction_invocation_inputs_parts` (defaulting `request` via `build_storage_transaction_request_product` from [`crate::declaration`] and `attached_single_use_inputs` via `StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams)` from [`crate::error`]).
//!     - `StorageTransactionInvocationInputsErrorOverrides` (`pub unconsumed_single_use_inputs: Option<Vec<StorageSingleUseInput>>`) and `build_storage_transaction_invocation_inputs_error` (defaulting to `MAX_UNCONSUMED_SINGLE_USE_INPUTS + 1` built `StorageSingleUseInput` items and extending any shorter override vector to `MAX_UNCONSUMED_SINGLE_USE_INPUTS + 1` so `StorageTransactionInvocationInputs::try_new` constructs a real move-preserving refusal error).
//!     - `StorageInputOverrides` (`pub input: Option<StorageInput>`) and `build_storage_input` (defaulting to `StorageInput::Transaction` via `build_storage_transaction_invocation_inputs` and overridable with `StorageInput::Checkpoint` via `build_storage_checkpoint_invocation_inputs` from [`crate::declaration`]).
//!   - Envelope, payload, and output builders (`#[derive(Default)]` `<Type>Overrides` plus `build_<type>`):
//!     - `StorageInvocationEnvelopeOverrides` (`pub envelope: Option<StorageInvocationEnvelope>`) and `build_storage_invocation_envelope` (defaulting to `StorageInvocationEnvelope::Fresh` via `build_storage_input` and overridable with `StorageInvocationEnvelope::ResumeByKey`).
//!     - `StoragePayloadOverrides` (typing optional fields as `Option<Option<FencingToken>>` and `Option<Option<InputFingerprint>>` so callers can override either `None` or `Some` states) and `build_storage_payload` (composing `build_stage_idempotency_key`, `build_fencing_token`, and `build_input_fingerprint` from [`boundary_wrappers::idempotency_primitives`]).
//!     - `StorageOutputOverrides` (`pub output: Option<StorageOutput>`) and `build_storage_output` (defaulting to `StorageOutput::Transaction` via `build_storage_transaction_response_product` and overridable with `StorageOutput::Checkpoint` via `build_storage_checkpoint_response_product` from [`crate::declaration`]).
//!   - Rationale: exports zero mock member variant on `StorageIdentifier` and zero stateless `IStoragePort` stub in `mock.rs` because the stateful transactional in-memory `IStoragePort` substitute and reusable port-contract runner are owned by `storage-port/port_substitute`.
//! - Obligation proof surface:
//!   - Proves `XA-03`, `SW-05`, and every branch contract tag in `port` through `///` executable documentation examples (`Covers: XA-03`, `Covers: SW-05`, plus branch tags) and `#[cfg(test)]` unit tests.
//!   - Covered public-surface and unit assertions:
//!     - `&dyn IStoragePort` and `Box<dyn IStoragePort>` `Send + Sync` dynamic dispatch, plus `Fresh` versus `ResumeByKey` envelopes and consuming `StorageInput::into_unconsumed_inputs` / `StorageInvocationEnvelope::into_unconsumed_inputs` extraction.
//!     - `StorageTransactionInvocationInputs::try_new` bound admission (`0` and `1..=MAX_UNCONSUMED_SINGLE_USE_INPUTS`) and oversized refusal (`> MAX_UNCONSUMED_SINGLE_USE_INPUTS`) recovering every unconsumed `StorageSingleUseInput` by move, infallible `StorageTransactionInvocationInputs::from_parts` construction from validated `StorageTransactionInvocationInputsParts`, non-consuming inspection (`request`, `attached_unconsumed_inputs`, `attached_single_use_inputs`, `has_attached_single_use_inputs`), `into_unconsumed_inputs`, and `into_parts` destructuring.
//!     - `SW-05` `MerkleRoot`-keyed multi-homed `SwarmLocatorProduct` `CiphertextIndex` and `CommitmentSchemeId::CtMerkle512_4kV1` `CasIndex` transactions (over [`protocol_products::merkle_commitment`] and [`protocol_products::swarm_locators`]), form-descriptor-only `Debug` and `Display` secret safety over `SecretWrapper`-backed `SingleUseWrapper` attachments, and infallible pre-custody `StorageUnconsumedInputs` transfer into `StorageError::from_pre_custody_refusal` and `StorageError::from_pre_custody_member`.
//!
//! Branches (`StorageTransactionInvocationInputs::try_new`, `StorageTransactionInvocationInputs::from_parts`, inspection accessors, `into_unconsumed_inputs`, `into_parts`, and `StorageTransactionInvocationInputsError`):
//! - `BRANCH-TX-INVOCATION-INPUTS-TRY-NEW-ZERO-SINGLE-USE-INPUTS`: Condition: `params.attached_single_use_inputs.is_empty()` (`0` attached single-use inputs).
//!   Decision: validates `params.attached_single_use_inputs` once at the boundary via `StorageUnconsumedInputs::try_new(StorageUnconsumedInputsConstructorParams { inputs: params.attached_single_use_inputs })` (`0 <= MAX_UNCONSUMED_SINGLE_USE_INPUTS` (`16`)) and moves `params.request` and the validated empty `StorageUnconsumedInputs` into private fields of `StorageTransactionInvocationInputs`.
//!   Dependency: `StorageUnconsumedInputs::try_new` from [`crate::error`].
//!   Outcome: returns `Ok(StorageTransactionInvocationInputs)` with `attached_unconsumed_inputs().is_empty()`, `attached_single_use_inputs().is_empty()`, and `has_attached_single_use_inputs() == false`.
//! - `BRANCH-TX-INVOCATION-INPUTS-TRY-NEW-BOUNDED-SINGLE-USE-INPUTS`: Condition: `params.attached_single_use_inputs.len()` lies within `1..=MAX_UNCONSUMED_SINGLE_USE_INPUTS` (`1..=16`, including lower edge `1` and upper ceiling `MAX_UNCONSUMED_SINGLE_USE_INPUTS` across `CheckpointTicket`, `DeploymentId`, and `BoundaryWrapper` variants).
//!   Decision: validates `params.attached_single_use_inputs` once at the boundary via `StorageUnconsumedInputs::try_new(StorageUnconsumedInputsConstructorParams { inputs: params.attached_single_use_inputs })` and moves `params.request` and the validated `StorageUnconsumedInputs` holding all `1..=16` move-only `StorageSingleUseInput` items in submission order into private fields of `StorageTransactionInvocationInputs` with zero cloning and zero secret-byte inspection.
//!   Dependency: `StorageUnconsumedInputs::try_new` from [`crate::error`].
//!   Outcome: returns `Ok(StorageTransactionInvocationInputs)` preserving every attached `StorageSingleUseInput` inside `attached_unconsumed_inputs()` in submission order with `has_attached_single_use_inputs() == true`.
//! - `BRANCH-TX-INVOCATION-INPUTS-TRY-NEW-EXCEEDS-MAX-SINGLE-USE-INPUTS`: Condition: `params.attached_single_use_inputs.len() > MAX_UNCONSUMED_SINGLE_USE_INPUTS` (`>= 17`, including boundary `MAX_UNCONSUMED_SINGLE_USE_INPUTS + 1`), or a resulting `StorageTransactionInvocationInputsError` is queried via `actual_count`, `max_count`, `unconsumed_single_use_inputs`, or `std::error::Error::source`, formatted via `Debug` or `Display`, compared via `PartialEq::eq`, or consumed via `into_unconsumed_single_use_inputs(self)`.
//!   Decision: `StorageUnconsumedInputs::try_new` rejects the oversized batch fail-closed with `Err(construction_error)`, and `StorageTransactionInvocationInputs::try_new` maps `construction_error` onto `StorageTransactionInvocationInputsError` (`actual_count`, `max_count: MAX_UNCONSUMED_SINGLE_USE_INPUTS`, `unconsumed_single_use_inputs: construction_error.into_unconsumed_single_use_inputs()`) by move ahead of `StorageTransactionInvocationInputs` construction.
//!   `StorageTransactionInvocationInputsError` renders counts and closed `StorageSingleUseInputDescriptor` summaries in `Debug` and `Display` without reading wrapped payload bytes, returns `None` from `Error::source`, compares `(actual_count, max_count)` plus closed `StorageSingleUseInputDescriptor` values outside `test`/`test-support` and constant-time `StorageSingleUseInput::eq` under `#[cfg(any(test, feature = "test-support"))]`, and recovers the complete `Vec<StorageSingleUseInput>` by move via `into_unconsumed_single_use_inputs(self)`.
//!   Dependency: `StorageUnconsumedInputs::try_new`, `StorageErrorConstructionError::into_unconsumed_single_use_inputs`, `StorageSingleUseInput::descriptor`, and (under `#[cfg(any(test, feature = "test-support"))]`) `StorageSingleUseInput::eq` from [`crate::error`].
//!   Outcome: returns `Err(StorageTransactionInvocationInputsError)` preserving all `actual_count` unconsumed `StorageSingleUseInput` items in submission order for by-move recovery via `into_unconsumed_single_use_inputs(self)`.
//! - `BRANCH-TX-INVOCATION-INPUTS-FROM-PARTS`: Condition: `StorageTransactionInvocationInputs::from_parts(params: StorageTransactionInvocationInputsParts)` is invoked with a validated `StorageTransactionRequestProduct` and a bounded `StorageUnconsumedInputs` (`0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS`, including `StorageUnconsumedInputs::from_empty`, `StorageUnconsumedInputs::from_single_input`, and `StorageUnconsumedInputs::from_checkpoint_ticket`).
//!   Decision: moves `params.request` and `params.attached_single_use_inputs` directly into the private fields of `StorageTransactionInvocationInputs` with zero runtime checks, zero cloning, zero `unwrap`/`expect`/`panic!`, and zero defaulting or backfilling.
//!   Dependency: none.
//!   Outcome: returns `StorageTransactionInvocationInputs` preserving `params.request` and every attached `StorageSingleUseInput` inside `attached_unconsumed_inputs()` in submission order.
//! - `BRANCH-TX-INVOCATION-INPUTS-INSPECT-AND-INTO-PARTS`: Condition: a validated `StorageTransactionInvocationInputs` is borrowed via `request(&self)`, `attached_unconsumed_inputs(&self)`, `attached_single_use_inputs(&self)`, or `has_attached_single_use_inputs(&self)`, formatted via `Debug`, compared under `#[cfg(any(test, feature = "test-support"))]`, or consumed by value via `into_unconsumed_inputs(self)` or `into_parts(self)`.
//!   Decision: `request(&self)` borrows `&self.request`, `attached_unconsumed_inputs(&self)` borrows `&self.attached_single_use_inputs`, `attached_single_use_inputs(&self)` delegates to `self.attached_single_use_inputs.as_slice()`, `has_attached_single_use_inputs(&self)` delegates to `!self.attached_single_use_inputs.is_empty()`, `Debug` delegates to `StorageTransactionRequestProduct::fmt` and form-descriptor-only `StorageUnconsumedInputs::fmt`, test-configuration `PartialEq::eq` delegates to `StorageTransactionRequestProduct::eq` and constant-time `StorageUnconsumedInputs::eq`, `into_unconsumed_inputs(self)` moves out `self.attached_single_use_inputs` directly, and `into_parts(self)` moves `(self.request, self.attached_single_use_inputs)` into `StorageTransactionInvocationInputsParts` with zero cloning.
//!   Dependency: `StorageTransactionRequestProduct::fmt` and `StorageTransactionRequestProduct::eq` from [`crate::declaration`], `StorageUnconsumedInputs::as_slice`, `StorageUnconsumedInputs::is_empty`, `StorageUnconsumedInputs::fmt`, and `StorageUnconsumedInputs::eq` from [`crate::error`].
//!   Outcome: returns `&StorageTransactionRequestProduct`, `&StorageUnconsumedInputs`, `&[StorageSingleUseInput]`, `bool`, descriptor-only `std::fmt::Result`, test-configuration `bool`, `StorageUnconsumedInputs` by move, or `StorageTransactionInvocationInputsParts` by move.
//!
//! Branches (`StorageInput::into_unconsumed_inputs` and `StorageInvocationEnvelope::into_unconsumed_inputs`):
//! - `BRANCH-INVOCATION-ENVELOPE-AND-INPUT-INTO-UNCONSUMED-INPUTS`: Condition: `StorageInput::into_unconsumed_inputs(self)` consumes `StorageInput::Transaction(tx_inputs)` or `StorageInput::Checkpoint(cp_inputs)`, or `StorageInvocationEnvelope::into_unconsumed_inputs(self)` consumes `StorageInvocationEnvelope::Fresh(input)` or `StorageInvocationEnvelope::ResumeByKey`.
//!   Decision: exhaustive consuming `match` delegates `StorageInput::Transaction(tx_inputs)` to `tx_inputs.into_unconsumed_inputs()`, delegates `StorageInput::Checkpoint(cp_inputs)` to `StorageUnconsumedInputs::from_checkpoint_ticket(CheckpointTicketUnconsumedInputParams { migration_ticket: cp_inputs.migration_ticket })`, delegates `StorageInvocationEnvelope::Fresh(input)` to `input.into_unconsumed_inputs()`, and maps `StorageInvocationEnvelope::ResumeByKey` to `StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams)` with zero runtime checks, zero cloning, and zero `unwrap`/`expect`/`panic!`.
//!   Dependency: `StorageTransactionInvocationInputs::into_unconsumed_inputs`, `StorageUnconsumedInputs::from_checkpoint_ticket`, and `StorageUnconsumedInputs::from_empty` from [`crate::error`].
//!   Outcome: returns bounded `StorageUnconsumedInputs` carrying all unconsumed single-use inputs from `Fresh(Transaction(..))` (`0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS`) or `Fresh(Checkpoint(..))` (`0` or `1` migration ticket), or an empty `StorageUnconsumedInputs` on `ResumeByKey`, for infallible pre-custody transfer into `StorageError::from_pre_custody_refusal` or `StorageError::from_pre_custody_member`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_envelope_recovery;
#[cfg(test)]
mod test_port_dispatch;

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::declaration::StorageTransactionRequestProduct;
use crate::error::{
    CheckpointTicketUnconsumedInputParams, EmptyStorageUnconsumedInputsParams,
    MAX_UNCONSUMED_SINGLE_USE_INPUTS, OptionalStdErrorSource, StorageSingleUseInput,
    StorageSingleUseInputDescriptor, StorageUnconsumedInputs,
    StorageUnconsumedInputsConstructorParams,
};

pub use self::interface::{
    IStoragePort, StorageCallFuture, StorageInput, StorageInvocationEnvelope, StorageOutput,
    StoragePayload, StoragePortParams, StoragePortReturn, StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsConstructorParams, StorageTransactionInvocationInputsError,
    StorageTransactionInvocationInputsParts, StorageTransactionInvocationInputsReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    StorageInputOverrides, StorageInvocationEnvelopeOverrides, StorageOutputOverrides,
    StoragePayloadOverrides, StoragePortParamsOverrides,
    StorageTransactionInvocationInputsConstructorParamsOverrides,
    StorageTransactionInvocationInputsErrorOverrides,
    StorageTransactionInvocationInputsPartsOverrides, build_storage_input,
    build_storage_invocation_envelope, build_storage_output, build_storage_payload,
    build_storage_port_params, build_storage_transaction_invocation_inputs,
    build_storage_transaction_invocation_inputs_constructor_params,
    build_storage_transaction_invocation_inputs_error,
    build_storage_transaction_invocation_inputs_parts,
};

impl StorageTransactionInvocationInputs {
    /// Validates an unvalidated `attached_single_use_inputs` batch once at the boundary via
    /// [`StorageUnconsumedInputs::try_new`], or returns [`StorageTransactionInvocationInputsError`] preserving every
    /// rejected [`StorageSingleUseInput`] intact by move.
    pub fn try_new(
        params: StorageTransactionInvocationInputsConstructorParams,
    ) -> StorageTransactionInvocationInputsReturn {
        let attached_single_use_inputs =
            match StorageUnconsumedInputs::try_new(StorageUnconsumedInputsConstructorParams {
                inputs: params.attached_single_use_inputs,
            }) {
                Ok(validated) => validated,
                Err(construction_error) => {
                    let unconsumed_single_use_inputs =
                        construction_error.into_unconsumed_single_use_inputs();
                    let actual_count = unconsumed_single_use_inputs.len();
                    return Err(StorageTransactionInvocationInputsError {
                        actual_count,
                        max_count: MAX_UNCONSUMED_SINGLE_USE_INPUTS,
                        unconsumed_single_use_inputs,
                    });
                }
            };
        Ok(Self {
            request: params.request,
            attached_single_use_inputs,
        })
    }

    /// Infallibly constructs [`StorageTransactionInvocationInputs`] from validated [`StorageTransactionInvocationInputsParts`]
    /// with zero runtime checks, zero cloning, and zero `unwrap`/`expect`/`panic!`.
    #[must_use]
    pub fn from_parts(params: StorageTransactionInvocationInputsParts) -> Self {
        Self {
            request: params.request,
            attached_single_use_inputs: params.attached_single_use_inputs,
        }
    }

    /// Borrows the canonical [`StorageTransactionRequestProduct`] without consuming `self`.
    #[must_use]
    pub const fn request(&self) -> &StorageTransactionRequestProduct {
        &self.request
    }

    /// Borrows the bounded [`StorageUnconsumedInputs`] single-use attachment carrier without consuming `self`.
    #[must_use]
    pub const fn attached_unconsumed_inputs(&self) -> &StorageUnconsumedInputs {
        &self.attached_single_use_inputs
    }

    /// Borrows the attached [`StorageSingleUseInput`] slice without consuming `self`.
    #[must_use]
    pub fn attached_single_use_inputs(&self) -> &[StorageSingleUseInput] {
        self.attached_single_use_inputs.as_slice()
    }

    /// Returns `true` when at least one move-only [`StorageSingleUseInput`] accompanies `request`.
    #[must_use]
    pub fn has_attached_single_use_inputs(&self) -> bool {
        !self.attached_single_use_inputs.is_empty()
    }

    /// Consumes `self` and extracts the bounded [`StorageUnconsumedInputs`] carrier by move.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> StorageUnconsumedInputs {
        self.attached_single_use_inputs
    }

    /// Consumes `self` and moves `(request, attached_single_use_inputs)` into [`StorageTransactionInvocationInputsParts`].
    #[must_use]
    pub fn into_parts(self) -> StorageTransactionInvocationInputsParts {
        StorageTransactionInvocationInputsParts {
            request: self.request,
            attached_single_use_inputs: self.attached_single_use_inputs,
        }
    }
}

struct SingleUseDescriptorDebugList<'a>(&'a [StorageSingleUseInput]);

impl Debug for SingleUseDescriptorDebugList<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(StorageSingleUseInput::descriptor))
            .finish()
    }
}

impl StorageTransactionInvocationInputsError {
    /// Reads the rejected `attached_single_use_inputs` count (`> MAX_UNCONSUMED_SINGLE_USE_INPUTS`).
    #[must_use]
    pub const fn actual_count(&self) -> usize {
        self.actual_count
    }

    /// Reads the maximum permitted single-use attachment count ([`MAX_UNCONSUMED_SINGLE_USE_INPUTS`]).
    #[must_use]
    pub const fn max_count(&self) -> usize {
        self.max_count
    }

    /// Borrows all preserved unconsumed [`StorageSingleUseInput`] items in submission order.
    #[must_use]
    pub fn unconsumed_single_use_inputs(&self) -> &[StorageSingleUseInput] {
        &self.unconsumed_single_use_inputs
    }

    /// Consumes `self` and recovers all preserved unconsumed [`StorageSingleUseInput`] items by move.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<StorageSingleUseInput> {
        self.unconsumed_single_use_inputs
    }
}

impl Debug for StorageTransactionInvocationInputsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageTransactionInvocationInputsError")
            .field("actual_count", &self.actual_count)
            .field("max_count", &self.max_count)
            .field(
                "unconsumed_single_use_input_descriptors",
                &SingleUseDescriptorDebugList(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl Display for StorageTransactionInvocationInputsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "storage transaction attached single-use input count {} exceeds maximum {}; preserved_single_use_inputs=[",
            self.actual_count, self.max_count
        )?;
        for (idx, input) in self.unconsumed_single_use_inputs.iter().enumerate() {
            if idx > 0 {
                f.write_str(", ")?;
            }
            match input.descriptor() {
                StorageSingleUseInputDescriptor::CheckpointTicket {
                    checkpoint_form,
                    single_use_form,
                } => write!(
                    f,
                    "checkpoint_ticket(form={}, single_use={single_use_form})",
                    checkpoint_form.name()
                )?,
                StorageSingleUseInputDescriptor::DeploymentId {
                    deployment_id_form,
                    single_use_form,
                } => write!(
                    f,
                    "deployment_id(form={}, single_use={single_use_form})",
                    deployment_id_form.name()
                )?,
                StorageSingleUseInputDescriptor::BoundaryWrapper { single_use_form } => {
                    write!(f, "boundary_wrapper(single_use={single_use_form})")?;
                }
            }
        }
        f.write_str("]")
    }
}

impl Error for StorageTransactionInvocationInputsError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        None
    }
}

impl PartialEq for StorageTransactionInvocationInputsError {
    fn eq(&self, other: &Self) -> bool {
        if self.actual_count != other.actual_count || self.max_count != other.max_count {
            return false;
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            self.unconsumed_single_use_inputs == other.unconsumed_single_use_inputs
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            self.unconsumed_single_use_inputs.len() == other.unconsumed_single_use_inputs.len()
                && self
                    .unconsumed_single_use_inputs
                    .iter()
                    .zip(other.unconsumed_single_use_inputs.iter())
                    .all(|(lhs, rhs)| lhs.descriptor() == rhs.descriptor())
        }
    }
}

impl Eq for StorageTransactionInvocationInputsError {}

impl StorageInput {
    /// Consumes `self` and extracts a bounded [`StorageUnconsumedInputs`] carrier across fresh transaction and checkpoint inputs.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> StorageUnconsumedInputs {
        match self {
            Self::Transaction(tx_inputs) => tx_inputs.into_unconsumed_inputs(),
            Self::Checkpoint(cp_inputs) => StorageUnconsumedInputs::from_checkpoint_ticket(
                CheckpointTicketUnconsumedInputParams {
                    migration_ticket: cp_inputs.migration_ticket,
                },
            ),
        }
    }
}

impl StorageInvocationEnvelope {
    /// Consumes `self` and extracts a bounded [`StorageUnconsumedInputs`] carrier across [`StorageInvocationEnvelope::Fresh`]
    /// and payload-free [`StorageInvocationEnvelope::ResumeByKey`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> StorageUnconsumedInputs {
        match self {
            Self::Fresh(input) => input.into_unconsumed_inputs(),
            Self::ResumeByKey => {
                StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams)
            }
        }
    }
}
